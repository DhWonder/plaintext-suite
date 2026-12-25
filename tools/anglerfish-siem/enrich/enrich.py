#!/usr/bin/env python3
"""Anglerfish log enricher — apply tag_rules.yaml, emit tagged JSONL for Loki.

Tags are for Grafana filtering only. Never pages. Never touches CloudWatch alarms
or the live sensor. Safe to re-run: reads raw exports, writes *.tagged.jsonl, then
atomically replaces the Promtail-watched files.

Usage:
  python3 enrich/enrich.py [--root DIR] [--rules PATH] [--report]
  Exit 0 always unless rules/files are unreadable.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

try:
    import yaml
except ImportError:  # pragma: no cover
    print("PyYAML required: pip install pyyaml", file=sys.stderr)
    sys.exit(2)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_yaml(path: Path) -> dict:
    with path.open() as f:
        return yaml.safe_load(f) or {}


def _ip_in(ip: str, nets: list[ipaddress._BaseNetwork]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


def _compile_cidrs(raw: Iterable[str]) -> list:
    out = []
    for c in raw or []:
        try:
            out.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            pass
    return out


def _sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", errors="replace")).hexdigest()


def _as_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]


def _day_key(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


# ---------------------------------------------------------------------------
# ASN / network
# ---------------------------------------------------------------------------

class AsnDb:
    def __init__(self, path: Path | None):
        self.starts: list[int] = []
        self.rows: list[tuple[int, int, str, str, str]] = []
        if path and path.is_file():
            import gzip
            opener = gzip.open if path.suffix == ".gz" else open
            with opener(path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.rstrip("\n").split("\t")
                    if len(parts) < 5:
                        continue
                    a, b, asn, cc, name = parts[:5]
                    try:
                        start = int(ipaddress.ip_address(a))
                        end = int(ipaddress.ip_address(b))
                    except ValueError:
                        continue
                    self.starts.append(start)
                    self.rows.append((start, end, asn, cc, name))

    def lookup(self, ip: str) -> tuple[str, str, str] | None:
        if not self.rows:
            return None
        try:
            n = int(ipaddress.ip_address(ip))
        except ValueError:
            return None
        import bisect
        i = bisect.bisect_right(self.starts, n) - 1
        if i < 0:
            return None
        start, end, asn, cc, name = self.rows[i]
        if start <= n <= end:
            return asn, cc, name
        return None


# ---------------------------------------------------------------------------
# State (returning_visitor / multi_service)
# ---------------------------------------------------------------------------

class State:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path))
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS ip_day ("
            "ip TEXT NOT NULL, day TEXT NOT NULL, PRIMARY KEY(ip, day))"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS ip_svc ("
            "ip TEXT NOT NULL, service TEXT NOT NULL, PRIMARY KEY(ip, service))"
        )
        self.conn.commit()

    def observe(self, ip: str, day: str, service: str | None):
        self.conn.execute(
            "INSERT OR IGNORE INTO ip_day(ip, day) VALUES (?, ?)", (ip, day)
        )
        if service:
            self.conn.execute(
                "INSERT OR IGNORE INTO ip_svc(ip, service) VALUES (?, ?)",
                (ip, service),
            )

    def flush(self):
        self.conn.commit()

    def days(self, ip: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) FROM ip_day WHERE ip=?", (ip,)
        ).fetchone()
        return int(row[0]) if row else 0

    def services(self, ip: str) -> set[str]:
        rows = self.conn.execute(
            "SELECT service FROM ip_svc WHERE ip=?", (ip,)
        ).fetchall()
        return {r[0] for r in rows}


# ---------------------------------------------------------------------------
# Enricher
# ---------------------------------------------------------------------------

class Enricher:
    def __init__(self, rules: dict, root: Path):
        self.rules = rules
        self.root = root
        self.self_ips = set(rules.get("self", {}).get("ips", []))
        self.self_ips |= set(rules.get("self", {}).get("aws_smoke_ips", []))
        self.self_usernames = set(rules.get("self", {}).get("usernames", []))
        self.self_user_prefixes = list(rules.get("self", {}).get("username_prefixes", []))
        self.self_ua = list(rules.get("self", {}).get("user_agents", []))
        self.self_egress = []
        for item in rules.get("self", {}).get("egress_prefixes_with_ua", []) or []:
            self.self_egress.append(
                (
                    ipaddress.ip_network(item["prefix"], strict=False),
                    [u.lower() for u in item.get("user_agent_contains", [])],
                )
            )

        net = rules.get("network", {})
        asn_rel = net.get("asn_db", "enrich/ip2asn-v4.tsv.gz")
        asn_path = (root / asn_rel) if not Path(asn_rel).is_absolute() else Path(asn_rel)
        if not asn_path.is_file():
            # also try next to this script
            asn_path = Path(__file__).resolve().parent / Path(asn_rel).name
        self.asn = AsnDb(asn_path if asn_path.is_file() else None)
        self.cloud_org = [s.upper() for s in net.get("cloud_org_contains", [])]
        self.cloud_cidrs = _compile_cidrs(net.get("cloud_cidrs", []))

        st = rules.get("state", {})
        db_rel = st.get("db", "enrich/state.sqlite")
        db_path = (root / db_rel) if not Path(db_rel).is_absolute() else Path(db_rel)
        self.state = State(db_path)
        self.ret_min = int(st.get("returning_visitor_min_days", 2))
        self.ms_svcs = set(st.get("multi_service_services", []))
        self.ms_min = int(st.get("multi_service_min", 2))

        intent = rules.get("intent", {})
        self.domain_hosts = {h.lower() for h in intent.get("domain_hosts", [])}
        self.honeypot_ips = set(intent.get("honeypot_ips", []))
        self.planted_users = {u.lower() for u in intent.get("planted_usernames", [])}
        self.planted_pws = set(intent.get("planted_passwords", []))
        self.themed_pw = [re.compile(p) for p in intent.get("themed_password_regexes", [])]
        self.themed_user = [re.compile(p) for p in intent.get("themed_username_regexes", [])]
        self.preserve = set(intent.get("preserve_sensor_tags", []))
        self.page_paths = set(intent.get("page_view_paths", []))

        self.intent_priority = list(rules.get("intent_priority", []))
        self.actor_order = list(rules.get("actor_class_order", []))
        tc = rules.get("targeted_candidate", {})
        self.tc_any = set(tc.get("require_any_intent", []))
        self.tc_combo = [set(c) for c in tc.get("require_combo", [])]

        # Precompile campaign regexes
        self.campaigns = rules.get("campaigns", {}) or {}
        self.camp_path_re: dict[str, list[re.Pattern]] = {}
        for name, cfg in self.campaigns.items():
            self.camp_path_re[name] = [
                re.compile(p) for p in cfg.get("path_regexes", []) or []
            ]

        self.research = rules.get("research_scanners", {}) or {}

        # Per-IP accumulators (filled on first pass, used for actor_class)
        self.ip_tags: dict[str, set[str]] = defaultdict(set)
        self.ip_intents: dict[str, set[str]] = defaultdict(set)
        self.ip_actor_hints: dict[str, set[str]] = defaultdict(set)
        self.ip_meta: dict[str, dict] = {}

        self.counts = Counter()
        self.tag_counts = Counter()
        self.actor_counts = Counter()
        self.intent_counts = Counter()
        self.network_counts = Counter()
        self.campaign_hits: dict[str, set[str]] = defaultdict(set)
        self.self_hits: set[str] = set()
        self.targeted_ips: dict[str, list[str]] = {}

    # ---- network class -----------------------------------------------------

    def network_class(self, ip: str) -> tuple[str, str | None, str | None]:
        """Return (network, asn, asn_org)."""
        if _ip_in(ip, self.cloud_cidrs):
            info = self.asn.lookup(ip)
            asn = info[0] if info else None
            org = info[2] if info else None
            return "cloud", asn, org
        info = self.asn.lookup(ip)
        if info:
            asn, cc, org = info
            up = (org or "").upper()
            if any(k in up for k in self.cloud_org):
                return "cloud", asn, org
            if asn and asn != "0":
                return "residential", asn, org
        return "unknown", None, None

    # ---- self --------------------------------------------------------------

    def is_self(self, ip: str, username: str | None, ua: str | None) -> bool:
        if ip in self.self_ips:
            return True
        if username:
            ul = username.lower()
            if ul in {u.lower() for u in self.self_usernames}:
                return True
            if any(ul.startswith(p.lower()) for p in self.self_user_prefixes):
                return True
        ua_l = (ua or "").lower()
        if any(s.lower() in ua_l for s in self.self_ua):
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for net, uas in self.self_egress:
            if addr in net and uas and any(u in ua_l for u in uas):
                return True
        return False

    # ---- campaigns ---------------------------------------------------------

    def campaign_tags(self, fields: dict) -> set[str]:
        tags: set[str] = set()
        path = fields.get("http_path") or fields.get("path") or ""
        body = fields.get("body_first_bytes") or fields.get("body") or ""
        query = fields.get("http_query") or ""
        ua = fields.get("user_agent") or fields.get("http_user_agent") or ""
        first = fields.get("first_bytes") or ""
        detail_blob = fields.get("_detail_blob") or ""
        ssh_client = fields.get("ssh_client_version") or fields.get("ssh_client") or ""
        username = fields.get("username") or ""
        body_hash = fields.get("_body_sha256")
        if body and not body_hash:
            body_hash = _sha256_text(body)

        for name, cfg in self.campaigns.items():
            hit = False
            if body_hash and body_hash in set(cfg.get("body_sha256") or []):
                hit = True
            for rx in self.camp_path_re.get(name, []):
                if rx.search(path) or rx.search(detail_blob):
                    hit = True
                    break
            for s in cfg.get("body_contains") or []:
                if s and (s in body or s in detail_blob):
                    hit = True
            for s in cfg.get("query_contains") or []:
                if s and s in query:
                    hit = True
            for s in cfg.get("user_agents") or []:
                if s and s.lower() in ua.lower():
                    hit = True
            for s in cfg.get("first_bytes_contains") or []:
                if s and s.lower() in first.lower():
                    hit = True
            for s in cfg.get("detail_contains") or []:
                if s and s in detail_blob:
                    hit = True
            for s in cfg.get("path_contains") or []:
                if s and s in path:
                    hit = True
            for s in cfg.get("ssh_clients") or []:
                if s and s == ssh_client:
                    # Banner alone is too weak (libssh2 is common). Require a
                    # username from the campaign list when ssh_usernames is set.
                    ulist = cfg.get("ssh_usernames") or []
                    if ulist:
                        if username and str(username).lower() in {u.lower() for u in ulist}:
                            hit = True
                    else:
                        hit = True
            if fields.get("src_ip") in set(cfg.get("known_ips") or []):
                hit = True
            if hit:
                tags.add(f"campaign:{name}")
                tags.add(name)  # bare alias for easy LogQL
        return tags

    # ---- research scanners -------------------------------------------------

    def research_tags(self, fields: dict, asn_org: str | None) -> set[str]:
        tags: set[str] = set()
        ua = fields.get("user_agent") or fields.get("http_user_agent") or ""
        ssh = fields.get("ssh_client_version") or fields.get("ssh_client") or ""
        for item in self.research.get("by_ua") or []:
            if any(c.lower() in ua.lower() for c in item.get("contains") or []):
                tags.add(f"scanner:{item['tag']}")
                tags.add("research_scanner")
        for item in self.research.get("by_ssh_client") or []:
            if any(c.lower() in ssh.lower() for c in item.get("contains") or []):
                tags.add(f"scanner:{item['tag']}")
                tags.add("research_scanner")
        if asn_org:
            up = asn_org.upper()
            for item in self.research.get("by_asn_org") or []:
                if any(c.upper() in up for c in item.get("org_contains") or []):
                    tags.add(f"scanner:{item['tag']}")
                    tags.add("research_scanner")
        return tags

    # ---- intent ------------------------------------------------------------

    def intent_tags(self, fields: dict, sensor_tags: list) -> set[str]:
        tags: set[str] = set()
        host_h = (fields.get("host_header") or fields.get("http_host") or "").split(":")[0].lower()
        sni = (fields.get("tls_sni") or "").lower()
        path = fields.get("http_path") or ""
        method = (fields.get("http_method") or "").upper()
        username = fields.get("username")
        password = fields.get("password")
        auth_ok = fields.get("auth_ok")
        cred_source = fields.get("cred_source")
        event = fields.get("event") or fields.get("kind")
        service = fields.get("service") or fields.get("protocol") or ""

        # Preserve selected sensor tags as intent-ish labels
        for t in sensor_tags:
            if t in self.preserve:
                if t == "https-redirect":
                    tags.add("https_redirect")
                tags.add(t.replace("-", "_"))

        # domain vs ip host
        if host_h in self.domain_hosts or sni in self.domain_hosts:
            tags.add("domain_host")
        elif host_h in self.honeypot_ips or host_h.replace(".", "").isdigit() is False and host_h in self.honeypot_ips:
            tags.add("ip_host")
        elif host_h in self.honeypot_ips or any(host_h.startswith(ip) for ip in self.honeypot_ips):
            tags.add("ip_host")
        elif host_h and re.match(r"^\d+\.\d+\.\d+\.\d+", host_h):
            tags.add("ip_host")

        # auth / login
        if event in ("auth",) or (username is not None and password is not None and service in ("ssh", "telnet", "ftp", "http", "https", "web")):
            if username is not None:
                tags.add("login_attempt")
        if method == "POST" and path in ("/", "/login", "/webapi/auth.cgi", "/webman/login.cgi"):
            tags.add("login_attempt")
        # session credentials list
        for c in fields.get("credentials") or []:
            if isinstance(c, dict) and (c.get("username") is not None):
                tags.add("login_attempt")
                username = username or c.get("username")
                password = password or c.get("password")

        # planted success
        if auth_ok is True or auth_ok == "true" or auth_ok == 1:
            if cred_source == "planted" or (
                username and password and password in self.planted_pws
            ):
                tags.add("planted_cred_success")
            elif username and str(username).lower() in self.planted_users and password in self.planted_pws:
                tags.add("planted_cred_success")

        # themed creds (not planted)
        if password and password not in self.planted_pws:
            if any(rx.search(str(password)) for rx in self.themed_pw):
                tags.add("decoy_themed_creds")
        if username and any(rx.search(str(username)) for rx in self.themed_user):
            tags.add("decoy_themed_creds")

        # bait / gotcha / path_read
        if event in ("path_read",) or fields.get("kind") == "gotcha":
            tags.add("bait_access")
        if fields.get("gotchas") or fields.get("read_files"):
            if fields.get("gotchas") or any(
                "/notes/" in str(p) or "/shares/" in str(p) or "vault" in str(p).lower()
                for p in (fields.get("read_files") or [])
            ):
                tags.add("bait_access")
        # session events kinds
        for ev in fields.get("events") or []:
            if isinstance(ev, dict) and ev.get("kind") in ("gotcha", "read-file", "guestbook"):
                tags.add("bait_access")

        # page view only (weak)
        if event == "http" and method in ("GET", "HEAD", "") and path in self.page_paths:
            tags.add("page_view_only")

        return tags

    # ---- pick strongest intent --------------------------------------------

    def pick_intent(self, tags: set[str]) -> str:
        for name in self.intent_priority:
            if name == "none":
                continue
            if name in tags:
                return name
        return "none"

    # ---- actor class -------------------------------------------------------

    def classify_actor(self, ip: str) -> str:
        hints = self.ip_actor_hints[ip]
        intents = self.ip_intents[ip]
        tags = self.ip_tags[ip]
        for cls in self.actor_order:
            if cls == "self_test" and "self_test" in hints:
                return "self_test"
            if cls == "research_scanner" and "research_scanner" in hints:
                return "research_scanner"
            if cls == "botnet" and (
                "botnet" in hints
                or any(t.startswith("campaign:redtail") or t == "redtail" for t in tags)
                or any(t.startswith("campaign:androxgh0st") or t == "androxgh0st" for t in tags)
                or any(t.startswith("campaign:mirai_telnet") or t == "mirai_telnet" for t in tags)
                or any(t.startswith("campaign:libssh_spray") or t == "libssh_spray" for t in tags)
            ):
                return "botnet"
            if cls == "mass_scanner" and "mass_scanner" in hints:
                return "mass_scanner"
            if cls == "targeted_candidate":
                if "self_test" in hints or "research_scanner" in hints:
                    continue
                if intents & self.tc_any:
                    return "targeted_candidate"
                for combo in self.tc_combo:
                    if combo <= intents:
                        return "targeted_candidate"
        # default bucket
        if "research_scanner" in hints:
            return "research_scanner"
        if any(t.startswith("campaign:") for t in tags):
            return "botnet"
        if "mass_scanner" in hints or "login_attempt" in intents or "synology_fingerprint" in tags or "campaign:synology_fingerprint" in tags:
            return "mass_scanner"
        return "mass_scanner"

    # ---- per-record enrichment --------------------------------------------

    def enrich_record(self, rec: dict, stream: str) -> dict:
        ip = rec.get("src_ip") or rec.get("peer_ip") or ""
        service = rec.get("service") or rec.get("protocol") or ""
        ts = rec.get("ts") or rec.get("at") or rec.get("started") or time.time()
        try:
            ts_f = float(ts)
        except (TypeError, ValueError):
            ts_f = time.time()

        # Flatten session event details for campaign matching
        details = []
        for ev in rec.get("events") or []:
            if isinstance(ev, dict):
                details.append(str(ev.get("detail") or ""))
                details.append(str(ev.get("kind") or ""))
        # http-post detail often embeds body after path
        detail_blob = "\n".join(details)
        if stream == "sessions" and rec.get("first_bytes"):
            detail_blob += "\n" + str(rec.get("first_bytes"))

        # Body sha from http-post detail "(body)" pattern
        body = rec.get("body_first_bytes") or ""
        m = re.search(r"\((wget .*?\| sh[^)]*)\)", detail_blob)
        if m and not body:
            body = m.group(1)
        # Also try full detail after first space for http-post
        for d in details:
            if d.startswith("/cgi-bin/") and "wget" in d:
                # "/path (body)"
                if " (" in d:
                    body = d.split(" (", 1)[1].rstrip(")")
                    break

        fields = dict(rec)
        fields["_detail_blob"] = detail_blob
        if body:
            fields["body_first_bytes"] = body
            fields["_body_sha256"] = _sha256_text(body)
        # pull username/password from credentials[0]
        if not fields.get("username"):
            for c in rec.get("credentials") or []:
                if isinstance(c, dict) and c.get("username") is not None:
                    fields["username"] = c.get("username")
                    fields["password"] = c.get("password")
                    break

        ua = fields.get("user_agent") or fields.get("http_user_agent")
        username = fields.get("username")
        sensor_tags = list(rec.get("tags") or [])

        net, asn, asn_org = self.network_class(ip) if ip else ("unknown", None, None)

        tags: set[str] = set()
        # keep sensor tags (normalized)
        for t in sensor_tags:
            tags.add(str(t).replace("-", "_"))

        is_self = self.is_self(ip, str(username) if username is not None else None, ua)
        if is_self:
            tags.add("self_test")
            self.ip_actor_hints[ip].add("self_test")
            self.self_hits.add(ip)

        camps = self.campaign_tags(fields)
        tags |= camps
        for t in camps:
            name = t.split(":", 1)[-1]
            self.campaign_hits[name].add(ip)
            if name in ("redtail", "androxgh0st", "mirai_telnet", "libssh_spray"):
                self.ip_actor_hints[ip].add("botnet")

        research = self.research_tags(fields, asn_org)
        tags |= research
        if "research_scanner" in research:
            self.ip_actor_hints[ip].add("research_scanner")

        intents = self.intent_tags(fields, sensor_tags)
        tags |= intents

        # synology path → scanner_type mass-ish
        if any(t.endswith("synology_fingerprint") or t == "synology_fingerprint" for t in camps):
            tags.add("scanner:synology")
            if "research_scanner" not in self.ip_actor_hints[ip]:
                self.ip_actor_hints[ip].add("mass_scanner")

        # generic mass exploit signals
        if fields.get("event") == "http" or any(
            isinstance(ev, dict) and ev.get("kind") == "http-exploit"
            for ev in (rec.get("events") or [])
        ):
            if "self_test" not in tags and "research_scanner" not in tags:
                path = fields.get("http_path") or ""
                if any(x in path for x in ("/.env", "/wp-login", "/actuator", "/cgi-bin/", "/.git/")):
                    tags.add("scanner:mass_exploit")
                    self.ip_actor_hints[ip].add("mass_scanner")

        # credential spray heuristic: many auth fails, no other intent
        if fields.get("event") == "auth" and not fields.get("auth_ok"):
            tags.add("scanner:cred_spray")
            if "self_test" not in tags and "botnet" not in self.ip_actor_hints[ip]:
                self.ip_actor_hints[ip].add("mass_scanner")

        # state updates
        if ip and not ip.startswith("127."):
            day = _day_key(ts_f)
            svc_norm = service.split("-")[0] if service else None
            if svc_norm in self.ms_svcs or (svc_norm and svc_norm in self.ms_svcs):
                self.state.observe(ip, day, svc_norm)
            else:
                self.state.observe(ip, day, svc_norm if svc_norm else None)

        # stateful tags (read current + in-memory)
        if ip:
            days_n = self.state.days(ip)
            # also count day from this event
            # State.observe already inserted
            days_n = self.state.days(ip)
            if days_n >= self.ret_min:
                tags.add("returning_visitor")
                intents.add("returning_visitor")
            svcs = {s for s in self.state.services(ip) if s in self.ms_svcs}
            if len(svcs) >= self.ms_min:
                tags.add("multi_service")
                intents.add("multi_service")

        # accumulate
        self.ip_tags[ip] |= tags
        self.ip_intents[ip] |= {t for t in tags if t in set(self.intent_priority)}
        if "domain_host" in tags:
            self.ip_intents[ip].add("domain_host")
        if "login_attempt" in tags:
            self.ip_intents[ip].add("login_attempt")
        if "planted_cred_success" in tags:
            self.ip_intents[ip].add("planted_cred_success")
        if "bait_access" in tags:
            self.ip_intents[ip].add("bait_access")
        if "decoy_themed_creds" in tags:
            self.ip_intents[ip].add("decoy_themed_creds")
        if "returning_visitor" in tags:
            self.ip_intents[ip].add("returning_visitor")
        if "multi_service" in tags:
            self.ip_intents[ip].add("multi_service")

        if ip not in self.ip_meta:
            self.ip_meta[ip] = {"network": net, "asn": asn, "asn_org": asn_org}
        else:
            self.ip_meta[ip].update({"network": net, "asn": asn, "asn_org": asn_org})

        intent = self.pick_intent(tags | intents)
        # actor left as placeholder; filled in second pass
        out = dict(rec)
        out["tags"] = sorted(tags)
        out["intent"] = intent
        out["network"] = net
        if asn:
            out["asn"] = asn
        if asn_org:
            out["asn_org"] = asn_org
        out["actor_class"] = "pending"
        out["_enrich_stream"] = stream
        out["_enrich_ip"] = ip
        return out

    def finalize_actor(self, out: dict) -> dict:
        ip = out.get("_enrich_ip") or out.get("src_ip") or out.get("peer_ip") or ""
        actor = self.classify_actor(ip) if ip else "mass_scanner"
        out["actor_class"] = actor
        # ensure actor tag present in tags list
        tags = set(out.get("tags") or [])
        tags.add(f"actor:{actor}")
        out["tags"] = sorted(tags)
        # scrub internal keys
        out.pop("_enrich_stream", None)
        out.pop("_enrich_ip", None)
        return out

    def finalize_targeted(self):
        for ip in list(self.ip_tags.keys()):
            actor = self.classify_actor(ip)
            self.actor_counts[actor] += 1
            if actor == "targeted_candidate":
                why = sorted(self.ip_intents[ip] & (
                    self.tc_any
                    | {"returning_visitor", "multi_service", "login_attempt", "domain_host"}
                ))
                self.targeted_ips[ip] = why



def load_file(enricher: Enricher, path: Path, stream: str) -> list[dict]:
    records = []
    with path.open() as fin:
        for line in fin:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            records.append(enricher.enrich_record(rec, stream))
    return records


def write_tagged(enricher: Enricher, records: list[dict], stream: str, logs: Path) -> Path:
    final_tagged = logs / f"{stream}.tagged.jsonl"
    tmp = logs / f"{stream}.tagged.jsonl.tmp"
    with tmp.open("w") as fout:
        for rec in records:
            out = enricher.finalize_actor(rec)
            enricher.counts[stream] += 1
            enricher.tag_counts.update(out.get("tags") or [])
            enricher.intent_counts[out.get("intent") or "none"] += 1
            enricher.network_counts[out.get("network") or "unknown"] += 1
            fout.write(json.dumps(out, ensure_ascii=False) + "\n")
    tmp.replace(final_tagged)
    return final_tagged



def install_for_promtail(root: Path, tagged: dict[str, Path]):
    """Copy tagged files over the Promtail-watched names (keep *.raw.jsonl backup)."""
    logs = root / "logs"
    for stream, tagged_path in tagged.items():
        dest = logs / f"{stream}.jsonl"
        raw = logs / f"{stream}.raw.jsonl"
        if dest.is_file() and not raw.is_file():
            dest.replace(raw)
        # write tagged content to dest
        data = tagged_path.read_bytes()
        dest.write_bytes(data)


def report(enricher: Enricher, out_path: Path | None = None) -> str:
    lines = []
    lines.append("=== Anglerfish enrich report ===")
    lines.append(f"events/streams processed: {dict(enricher.counts)}")
    lines.append("")
    lines.append("-- actor_class (unique IPs) --")
    # recompute unique IP actors cleanly
    actors = Counter()
    for ip in enricher.ip_tags:
        actors[enricher.classify_actor(ip)] += 1
    for k, v in actors.most_common():
        lines.append(f"  {k:22} {v}")
    lines.append("")
    lines.append("-- top tags (event occurrences) --")
    for k, v in enricher.tag_counts.most_common(40):
        lines.append(f"  {k:32} {v}")
    lines.append("")
    lines.append("-- intent (event occurrences) --")
    for k, v in enricher.intent_counts.most_common():
        lines.append(f"  {k:22} {v}")
    lines.append("")
    lines.append("-- network (event occurrences) --")
    for k, v in enricher.network_counts.most_common():
        lines.append(f"  {k:22} {v}")
    lines.append("")
    lines.append("-- campaign IP hits --")
    for name, ips in sorted(enricher.campaign_hits.items()):
        sample = ", ".join(sorted(ips)[:8])
        more = f" (+{len(ips)-8})" if len(ips) > 8 else ""
        lines.append(f"  {name:22} n={len(ips)}  e.g. {sample}{more}")
    lines.append("")
    lines.append(f"-- self_test IPs ({len(enricher.self_hits)}) --")
    lines.append("  " + ", ".join(sorted(enricher.self_hits)[:20]))
    lines.append("")
    lines.append("-- targeted_candidate IPs --")
    if not enricher.targeted_ips:
        # rebuild
        enricher.finalize_targeted()
    # filter to true targeted
    tc = {ip: why for ip, why in enricher.targeted_ips.items()
          if enricher.classify_actor(ip) == "targeted_candidate"}
    if not tc:
        lines.append("  (none)")
    else:
        for ip, why in sorted(tc.items(), key=lambda x: (-len(x[1]), x[0])):
            meta = enricher.ip_meta.get(ip, {})
            lines.append(
                f"  {ip:18} why={why}  net={meta.get('network')} asn={meta.get('asn')} {meta.get('asn_org')}"
            )
    # sanity checks
    lines.append("")
    lines.append("-- sanity --")
    red = enricher.campaign_hits.get("redtail", set())
    andx = enricher.campaign_hits.get("androxgh0st", set())
    lines.append(f"  redtail IPs: {sorted(red) or '(none)'}")
    lines.append(f"  androxgh0st IPs: {sorted(andx)[:12]}{'...' if len(andx)>12 else ''}")
    bad_self = [ip for ip in enricher.self_hits if enricher.classify_actor(ip) == "targeted_candidate"]
    lines.append(f"  self_test wrongly targeted: {bad_self or 'ok'}")
    red_actor = {ip: enricher.classify_actor(ip) for ip in red}
    lines.append(f"  redtail actors: {red_actor}")
    text = "\n".join(lines) + "\n"
    if out_path:
        out_path.write_text(text)
    return text


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=None, help="grafana-loki root (default: parent of enrich/)")
    ap.add_argument("--rules", default=None, help="path to tag_rules.yaml")
    ap.add_argument("--report", action="store_true", help="print/write enrichment report")
    ap.add_argument("--no-install", action="store_true", help="do not overwrite logs/*.jsonl")
    args = ap.parse_args(argv)

    here = Path(__file__).resolve().parent
    root = Path(args.root) if args.root else here.parent
    rules_path = Path(args.rules) if args.rules else here / "tag_rules.yaml"
    if not rules_path.is_file():
        print(f"rules not found: {rules_path}", file=sys.stderr)
        return 1
    rules = _load_yaml(rules_path)
    enricher = Enricher(rules, root)

    logs = root / "logs"
    streams = ("events", "reveals", "sessions")
    loaded: dict[str, list] = {}
    for stream in streams:
        src = logs / f"{stream}.raw.jsonl"
        if not src.is_file():
            src = logs / f"{stream}.jsonl"
        if not src.is_file() or src.stat().st_size == 0:
            print(f"skip {stream}: missing/empty {src}")
            continue
        print(f"enriching {stream} from {src} ...")
        loaded[stream] = load_file(enricher, src, stream)

    enricher.state.flush()
    # Stateful tags (returning_visitor / multi_service) need a second intent pass
    for stream, records in loaded.items():
        for rec in records:
            ip = rec.get("_enrich_ip") or ""
            tags = set(rec.get("tags") or [])
            if ip:
                if enricher.state.days(ip) >= enricher.ret_min:
                    tags.add("returning_visitor")
                    enricher.ip_intents[ip].add("returning_visitor")
                svcs = {s for s in enricher.state.services(ip) if s in enricher.ms_svcs}
                if len(svcs) >= enricher.ms_min:
                    tags.add("multi_service")
                    enricher.ip_intents[ip].add("multi_service")
            # refresh primary intent
            rec["tags"] = sorted(tags)
            rec["intent"] = enricher.pick_intent(tags)

    enricher.finalize_targeted()
    tagged_paths = {}
    for stream, records in loaded.items():
        tagged_paths[stream] = write_tagged(enricher, records, stream, logs)

    if not args.no_install and tagged_paths:
        install_for_promtail(root, tagged_paths)
        print("installed tagged JSONL into logs/ (raw kept as *.raw.jsonl)")

    text = report(enricher, root / "enrich" / "last_report.txt")
    if args.report or True:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
