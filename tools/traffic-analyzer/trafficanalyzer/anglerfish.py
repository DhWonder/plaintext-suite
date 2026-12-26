r"""
Anglerfish honeypot logs as a SIEM source for traffic-analyzer.

The packet engine watches a network card. This module watches the honeypot's
own records instead: events.jsonl (one line per thing that happened) and
sessions.jsonl (one line per connection, with bait events, cookies and
credentials). Both come from the Anglerfish sensor, already enriched with
actor_class, intent, network and tags, and those fields are kept as metadata
on every alert rather than flattened away.

Each detection becomes an alert with the same shape as the packet alerts, plus
the fields a SIEM needs to join and sort them:

    ts          the real event time (unix seconds), not the time we read it
    logged_at   that same time, local, as "YYYY-MM-DD HH:MM:SS"
    level       CRITICAL / HIGH / WATCH
    rule        SESSION.COOKIE.REUSE, SSRF.IMDS.PROBE, SHELL.INTERACTIVE.BAIT,
                RECON.LOOT.CHAIN, BRUTE.CRED.SPRAY, SHELL.LLM.AGENT,
                CRED.BAIT.HANDOFF, PROXY.POOL.ROTATION, SHELL.EVASION,
                RECON.CT.THEMED, INFRA.KNOWN.CLUSTER
    ip/src_ip   the source address
    source      "anglerfish"
    zone        "external"
    direction   "inbound"

Rules
-----
SESSION.COOKIE.REUSE   one LFSESSID (or a truncated prefix of it) presented by
                       several different source addresses
SSRF.IMDS.PROBE        a request that names 169.254.169.254, latest/meta-data
                       or another cloud metadata endpoint
SHELL.INTERACTIVE.BAIT fake_shell entries in a session's bait_events
RECON.LOOT.CHAIN       probes or downloads of /.env, /.git, /staff/loot/,
                       backups and planted credential files
BRUTE.CRED.SPRAY       many login attempts from one address against one service
SHELL.LLM.AGENT        fake-shell commands from one address in sub-second bursts
                       separated by 15-90 s pauses (an agent thinking between
                       steps), or honeypot sanity checks such as reading an
                       obviously missing path or repeating "echo test123"/"help"
CRED.BAIT.HANDOFF      a planted bait credential file is read by one address and
                       the bait credential is then tried by a different address
                       within 30 minutes
PROXY.POOL.ROTATION    the same User-Agent (and JA3, when a TLS handshake from
                       that address is logged nearby) from 15 or more distinct
                       ASNs within 30 minutes
SHELL.EVASION          fake-shell commands that hide what they do: \${IFS} or
                       $IFS, ?/*/[] globs inside a path, base64 decoded into a
                       shell, hex or octal escapes
RECON.CT.THEMED        login attempts whose username or password is built from
                       the decoy's own brand name (tagged *_themed_creds by the
                       enrichment step)
INFRA.KNOWN.CLUSTER    any activity from an address on the IOC list in
                       data/ioc_contabo_artex.txt

Bait credential values are deployment specific, so CRED.BAIT.HANDOFF reads them
from a JSON config outside the repository (ANGLERFISH_DETECT_CONFIG, default
~/.config/traffic-analyzer/anglerfish-detect.json) and stays off without one.
"""

import bisect
import json
import os
import re
import time
from collections import Counter, defaultdict

SOURCE = "anglerfish"
DEFAULT_LOG_DIR = os.path.expanduser("~/grafana-loki/logs")

RULES = ("SESSION.COOKIE.REUSE", "SSRF.IMDS.PROBE", "SHELL.INTERACTIVE.BAIT",
         "RECON.LOOT.CHAIN", "BRUTE.CRED.SPRAY", "CRED.BAIT.HANDOFF",
         "SHELL.LLM.AGENT", "INFRA.KNOWN.CLUSTER", "SHELL.EVASION",
         "PROXY.POOL.ROTATION", "RECON.CT.THEMED")

COOKIE_RE = re.compile(r"LFSESSID=([0-9A-Za-z_-]{6,128})")
IMDS_MARKERS = ("169.254.169.254", "latest/meta-data", "latest/api/token",
                "metadata.google.internal", "computemetadata/v1",
                "100.100.100.200/latest")
LOOT_PATH_RE = re.compile(
    r"/\.env|/\.git\b|/\.git/|/staff/loot/|/\.aws/|/\.ssh/|id_rsa|wp-config|"
    r"config\.php\.(bak|old|save)|/backups?/|\.bak\b|\.sql\b|\.zip\b|"
    r"/actuator/env|/\.svn/|/\.hg/|credentials|/\.docker/config",
    re.IGNORECASE)
LOOT_BAIT_KINDS = {"bait_bak_download", "bait_zip_download", "bait_js_leak",
                   "privesc_bait_read", "gotcha", "docs_read"}

COOKIE_MIN_IPS = 3
SPRAY_MIN_ATTEMPTS = 10
SPRAY_HIGH_ATTEMPTS = 50
LOOT_CHAIN_DISTINCT = 3

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
DEFAULT_IOC_FILE = os.path.join(DATA_DIR, "ioc_contabo_artex.txt")
DEFAULT_DETECT_CONFIG = os.path.expanduser(
    "~/.config/traffic-analyzer/anglerfish-detect.json")

# SHELL.LLM.AGENT
AGENT_BURST_GAP = 1.0          # seconds: commands this close belong to one burst
AGENT_PAUSE_MIN = 15.0         # seconds: a pause between bursts
AGENT_PAUSE_MAX = 90.0
AGENT_MIN_COMMANDS = 8
AGENT_MIN_BURST_GAPS = 3
AGENT_MIN_PAUSES = 2
AGENT_MIN_CHECKS = 2
AGENT_SANITY_RE = re.compile(
    r"nonexist|does_?not_?exist|not_?a_?real|/no_?such_?file|"
    r"^\s*(?:echo|printf)\s+[']?test[0-9]*[']?\s*$|^\s*help\s*$",
    re.IGNORECASE)

# CRED.BAIT.HANDOFF
HANDOFF_WINDOW = 1800.0
BAIT_READ_KINDS = {"bait_bak_download", "bait_js_leak", "bait_zip_download"}

# PROXY.POOL.ROTATION
PROXY_WINDOW = 1800.0
PROXY_MIN_ASNS = 15
PROXY_JA3_SLACK = 120.0

# SHELL.EVASION
EVASION_PATTERNS = (
    ("IFS splitting", re.compile(r"\$\{?IFS\}?")),
    # A ? or [...] wildcard inside a path token; a plain trailing * (ls dir/*) is
    # ordinary use and is not counted.
    ("glob in path", re.compile(r"(?:^|\s|=)[^\s;|&]*[/.][^\s;|&]*\?|"
                                r"(?:^|\s|=)/?\?[^\s;|&]*/|"
                                r"(?:^|\s|=)[^\s;|&]*/[^\s;|&]*\[[^\]]+\]")),
    ("base64 to shell", re.compile(r"base64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*"
                                   r"(?:/\S+/)?(?:ba|z|da)?sh\b|"
                                   r"\|\s*base64\s+(?:-d|--decode)\b[^\n]*\|\s*"
                                   r"(?:/\S+/)?(?:ba)?sh\b")),
    ("hex/octal escapes", re.compile(r"\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}|"
                                     r"\\[0-7]{3}\\[0-7]{3}|"
                                     r"\$'\\(?:x[0-9a-fA-F]{2}|[0-7]{2,3})|"
                                     r"echo\s+-e\s+.*\\(?:x[0-9a-fA-F]{2}|[0-7]{2,3})")),
)

THEMED_TAG_SUFFIX = "_themed_creds"


def load_ioc_list(path=None):
    """Addresses from an IOC file: one per line, '#' starts a comment."""
    path = path or os.environ.get("ANGLERFISH_IOC_FILE") or DEFAULT_IOC_FILE
    ips = set()
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                item = line.split("#", 1)[0].strip()
                if item:
                    ips.add(item)
    except OSError:
        pass
    return ips


def load_detect_config(path=None):
    """Deployment-specific bait values for CRED.BAIT.HANDOFF (may be absent)."""
    path = path or os.environ.get("ANGLERFISH_DETECT_CONFIG") or DEFAULT_DETECT_CONFIG
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _local_stamp(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))


def _request_target(text):
    """The path (with query) from an HTTP request line, or ''."""
    if not text:
        return ""
    first = text.split("\r\n", 1)[0].split("\n", 1)[0]
    parts = first.split(" ")
    if len(parts) >= 2 and parts[0].isalpha() and parts[0].isupper():
        return parts[1]
    return ""


class _IpProfile(object):
    __slots__ = ("ip", "events", "sessions", "first", "last", "services",
                 "actor_classes", "intents", "networks", "tags", "rules",
                 "paths", "commands", "cookies", "credentials", "alerts",
                 "logins", "session_ids", "asn", "asn_org", "ports")

    def __init__(self, ip):
        self.ip = ip
        self.events = 0
        self.sessions = 0
        self.first = None
        self.last = None
        self.services = Counter()
        self.actor_classes = Counter()
        self.intents = Counter()
        self.networks = Counter()
        self.tags = Counter()
        self.rules = Counter()
        self.paths = Counter()
        self.commands = []
        self.cookies = set()
        self.credentials = []
        self.alerts = []
        self.logins = Counter()
        self.session_ids = []
        self.asn = ""
        self.asn_org = ""
        self.ports = Counter()

    def touch(self, ts):
        if not isinstance(ts, (int, float)):
            return
        if self.first is None or ts < self.first:
            self.first = ts
        if self.last is None or ts > self.last:
            self.last = ts


class AnglerfishAnalyzer(object):
    """Accumulates Anglerfish records and turns them into alerts and sources."""

    def __init__(self, since=None, until=None, ioc_path=None, detect_config=None):
        self.since = since
        self.until = until
        self.ioc_ips = load_ioc_list(ioc_path)
        cfg = load_detect_config() if detect_config is None else detect_config
        self.bait_creds = []
        for item in cfg.get("bait_credentials") or []:
            if isinstance(item, dict) and (item.get("username") or item.get("password")):
                self.bait_creds.append((str(item.get("username") or ""),
                                        str(item.get("password") or "")))
        self.bait_paths = set(str(p) for p in cfg.get("bait_credential_paths") or [])
        self.ioc_hits = {}
        self.shell_cmds = defaultdict(list)     # ip -> [(at, cmd)]
        self.bait_reads = []                    # (at, ip, path)
        self.bait_uses = {}                     # (ip, second, user, pass) -> (at, ip, service, user)
        self.http_obs = {}                      # (ip, second, ua) -> [ts, ip, asn, ua, ja3]
        self.tls_fp = defaultdict(list)         # ip -> [(ts, ja3)]
        self.themed = {}
        self.themed_seen = set()
        self.profiles = {}
        self.cookies = defaultdict(lambda: {"ips": set(), "sessions": 0,
                                            "first": None, "last": None,
                                            "paths": Counter()})
        self.spray = defaultdict(lambda: {"attempts": 0, "users": set(),
                                          "passwords": set(), "first": None,
                                          "last": None, "ok": 0})
        self.imds = {}
        self.shells = {}
        self.loot = {}
        self.session_ids = set()
        self.event_sessions_seen = set()
        self.counted = set()
        self.sessions_read = 0
        self.events_read = 0
        self.bad_lines = 0
        self.first_ts = None
        self.last_ts = None

    # ------------------------------------------------------------------
    def _in_range(self, ts):
        if not isinstance(ts, (int, float)):
            return False
        if self.since is not None and ts < self.since:
            return False
        if self.until is not None and ts > self.until:
            return False
        return True

    def _profile(self, ip):
        p = self.profiles.get(ip)
        if p is None:
            p = self.profiles[ip] = _IpProfile(ip)
        return p

    def _note_time(self, ts):
        if self.first_ts is None or ts < self.first_ts:
            self.first_ts = ts
        if self.last_ts is None or ts > self.last_ts:
            self.last_ts = ts

    @staticmethod
    def _meta(p, record):
        if record.get("service"):
            p.services[record["service"]] += 1
        if record.get("actor_class"):
            p.actor_classes[record["actor_class"]] += 1
        if record.get("intent"):
            p.intents[record["intent"]] += 1
        if record.get("network"):
            p.networks[record["network"]] += 1
        for tag in record.get("tags") or []:
            p.tags[tag] += 1
        if record.get("asn") and not p.asn:
            p.asn = str(record.get("asn"))
            p.asn_org = record.get("asn_org") or ""

    def _ioc(self, ip, ts, what):
        if ip not in self.ioc_ips:
            return
        entry = self.ioc_hits.setdefault(ip, {"count": 0, "first": ts, "last": ts,
                                              "what": Counter()})
        entry["count"] += 1
        entry["first"] = min(entry["first"], ts)
        entry["last"] = max(entry["last"], ts)
        entry["what"][what or "connection"] += 1

    def _shell_command(self, ip, at, cmd):
        self.shell_cmds[ip].append((at, cmd or ""))

    def _bait_read(self, ip, at, path):
        if self.bait_creds and path in self.bait_paths:
            self.bait_reads.append((at, ip, path))

    def _bait_use(self, ip, ts, service, username, password, sid):
        if not self.bait_creds:
            return
        user = _clean(username)
        pw = _clean(password)
        for bait_user, bait_pw in self.bait_creds:
            if (bait_user and bait_user in user) or (bait_pw and pw == bait_pw):
                if not self._once("baituse:%s:%s" % (user, pw), sid):
                    return
                self.bait_uses[(ip, int(ts), user, pw)] = (ts, ip, service, bait_user or "bait")
                return

    def _themed_login(self, ip, ts, service, username, password, tags, sid=None):
        if not any(str(t).endswith(THEMED_TAG_SUFFIX) for t in tags or []):
            return
        # The session record is stamped with its start, the auth event with the
        # attempt itself, so pair them by session id when there is one.
        key = (sid or ip, None if sid else int(ts), _clean(username), _clean(password))
        if key in self.themed_seen:
            return          # the same attempt is recorded in events and sessions
        self.themed_seen.add(key)
        entry = self.themed.setdefault(ip, {"count": 0, "first": ts, "last": ts,
                                            "users": set(), "services": Counter(),
                                            "samples": []})
        entry["count"] += 1
        entry["first"] = min(entry["first"], ts)
        entry["last"] = max(entry["last"], ts)
        entry["users"].add(_clean(username)[:60])
        entry["services"][service or "unknown"] += 1
        sample = "%s/%s" % (_clean(username)[:40], _clean(password)[:40])
        if sample not in entry["samples"] and len(entry["samples"]) < 3:
            entry["samples"].append(sample)

    def _http_observation(self, ip, ts, ua, asn, ja3=""):
        if not ua:
            return
        key = (ip, int(ts), ua)
        old = self.http_obs.get(key)
        if old is None:
            self.http_obs[key] = [ts, ip, str(asn or ""), ua, ja3 or ""]
        elif ja3 and not old[4]:
            old[4] = ja3

    # ------------------------------------------------------------------
    def add_event(self, e):
        ts = e.get("ts")
        if not self._in_range(ts):
            return
        ip = e.get("src_ip")
        if not ip:
            return
        self._ioc(ip, ts, e.get("service") or e.get("event"))
        if e.get("tls_ja3"):
            self.tls_fp[ip].append((ts, e["tls_ja3"]))
        if e.get("user_agent") is not None:
            self._http_observation(ip, ts, e.get("user_agent"), e.get("asn"),
                                   e.get("tls_ja3") or "")
        if e.get("event") == "http" and e.get("http_status") == 200:
            self._bait_read(ip, ts, (e.get("http_path") or "").split("?", 1)[0])
        if e.get("event") == "auth":
            self._themed_login(ip, ts, e.get("service"), e.get("username"),
                               e.get("password"), e.get("tags"), e.get("session_id"))
            self._bait_use(ip, ts, e.get("service") or "unknown", e.get("username"),
                           e.get("password"), e.get("session_id"))
        self.events_read += 1
        self._note_time(ts)
        p = self._profile(ip)
        p.events += 1
        p.touch(ts)
        self._meta(p, e)
        if e.get("dst_port") is not None:
            p.ports[e["dst_port"]] += 1
        sid = e.get("session_id")
        if sid:
            self.event_sessions_seen.add(sid)

        if e.get("event") == "auth":
            self._login(ip, e.get("service") or "unknown", ts,
                        e.get("username"), e.get("password"), e.get("auth_ok"),
                        e.get("session_id"))

        target = e.get("http_path") or ""
        if target and e.get("http_query"):
            target = target + "?" + str(e.get("http_query"))
        text = target + " " + (e.get("first_bytes") or "")
        if not target:
            target = _request_target(e.get("first_bytes") or "")
        self._http_signals(ip, ts, target, text, sid)

        cookie = e.get("http_cookie") or ""
        for value in COOKIE_RE.findall(cookie + " " + (e.get("first_bytes") or "")):
            self._cookie(value, ip, ts, target, sid)

    def add_session(self, s):
        ts = s.get("started")
        if not self._in_range(ts):
            return
        ip = s.get("peer_ip")
        sid = s.get("id")
        if not ip:
            return
        self._ioc(ip, ts, s.get("service") or s.get("protocol"))
        if s.get("http_user_agent"):
            self._http_observation(ip, ts, s.get("http_user_agent"), s.get("asn"))
        self.sessions_read += 1
        self._note_time(ts)
        if sid:
            self.session_ids.add(sid)
        p = self._profile(ip)
        p.sessions += 1
        p.touch(ts)
        self._meta(p, s)
        if s.get("local_port") is not None:
            p.ports[s["local_port"]] += 1
        if len(p.session_ids) < 200 and sid:
            p.session_ids.append(sid)

        service = s.get("service") or s.get("protocol") or "unknown"
        for cred in s.get("credentials") or []:
            if isinstance(cred, dict):
                self._login(ip, cred.get("service") or service, ts,
                            cred.get("username"), cred.get("password"),
                            s.get("auth_ok"), sid)
                self._bait_use(ip, ts, cred.get("service") or service,
                               cred.get("username"), cred.get("password"), sid)
                self._themed_login(ip, ts, cred.get("service") or service,
                                   cred.get("username"), cred.get("password"),
                                   s.get("tags"), sid)
                if len(p.credentials) < 50:
                    p.credentials.append({"service": cred.get("service") or service,
                                          "username": _clean(cred.get("username")),
                                          "password": _clean(cred.get("password"))})

        fb = s.get("first_bytes") or ""
        target = _request_target(fb)
        text = fb
        for ev in s.get("events") or []:
            if isinstance(ev, dict) and ev.get("kind") in ("http", "http-exploit", "http-post"):
                detail = ev.get("detail") or ""
                t = _request_target(detail)
                if t and not target:
                    target = t
                text += "\n" + detail
        self._http_signals(ip, ts, target, text + " " + (s.get("http_cookie") or ""), sid)
        for value in COOKIE_RE.findall((s.get("http_cookie") or "") + " " + fb):
            self._cookie(value, ip, ts, target, sid)

        for ev in s.get("bait_events") or []:
            if not isinstance(ev, dict):
                continue
            kind = ev.get("kind")
            at = ev.get("at") if isinstance(ev.get("at"), (int, float)) else ts
            if kind == "fake_shell":
                entry = self.shells.setdefault(ip, {"commands": [], "first": at,
                                                    "last": at, "sessions": set(),
                                                    "paths": Counter()})
                entry["commands"].append(_clean(ev.get("cmd") or ""))
                entry["first"] = min(entry["first"], at)
                entry["last"] = max(entry["last"], at)
                if sid:
                    entry["sessions"].add(sid)
                if ev.get("path"):
                    entry["paths"][ev["path"]] += 1
                self._shell_command(ip, at, _clean(ev.get("cmd") or ""))
                if len(p.commands) < 200:
                    p.commands.append({"at": at, "cmd": _clean(ev.get("cmd") or ""),
                                       "path": ev.get("path") or ""})
            if kind in BAIT_READ_KINDS:
                self._bait_read(ip, at, ev.get("path") or "")
            if kind in LOOT_BAIT_KINDS or (ev.get("path") and LOOT_PATH_RE.search(ev["path"])):
                if kind in ("http",) and not (ev.get("path") and LOOT_PATH_RE.search(ev["path"])):
                    continue
                self._loot(ip, at, ev.get("path") or kind, sid, downloaded=kind in (
                    "bait_bak_download", "bait_zip_download", "bait_js_leak",
                    "privesc_bait_read", "docs_read", "gotcha"))

    # ------------------------------------------------------------------
    def _login(self, ip, service, ts, username, password, ok, sid=None):
        if not self._once("login:%s:%s:%s" % (service, username, password), sid):
            return
        key = (ip, service)
        entry = self.spray[key]
        entry["attempts"] += 1
        if username is not None:
            entry["users"].add(_clean(username)[:80])
        if password is not None:
            entry["passwords"].add(_clean(password)[:80])
        if ok:
            entry["ok"] += 1
        entry["first"] = ts if entry["first"] is None else min(entry["first"], ts)
        entry["last"] = ts if entry["last"] is None else max(entry["last"], ts)
        self._profile(ip).logins[service] += 1

    def _once(self, kind, sid):
        """True the first time this session contributes to this signal."""
        if not sid:
            return True
        key = (kind, sid)
        if key in self.counted:
            return False
        self.counted.add(key)
        return True

    def _http_signals(self, ip, ts, target, text, sid):
        low = text.lower()
        if any(marker in low for marker in IMDS_MARKERS) and self._once("imds", sid):
            entry = self.imds.setdefault(ip, {"count": 0, "first": ts, "last": ts,
                                              "targets": Counter(), "sessions": set()})
            entry["count"] += 1
            entry["first"] = min(entry["first"], ts)
            entry["last"] = max(entry["last"], ts)
            entry["targets"][(target or "")[:160]] += 1
            if sid:
                entry["sessions"].add(sid)
        path = (target or "").split("?", 1)[0]
        if path:
            self._profile(ip).paths[path[:120]] += 1
        if target and LOOT_PATH_RE.search(target) and self._once("loot", sid):
            self._loot(ip, ts, path or target, sid)

    def _loot(self, ip, ts, path, sid, downloaded=False):
        entry = self.loot.setdefault(ip, {"count": 0, "first": ts, "last": ts,
                                          "paths": Counter(), "sessions": set(),
                                          "downloads": 0, "seen": set()})
        key = (sid, path)
        if sid and key in entry["seen"]:
            return
        if sid:
            entry["seen"].add(key)
        entry["count"] += 1
        entry["first"] = min(entry["first"], ts)
        entry["last"] = max(entry["last"], ts)
        entry["paths"][(path or "")[:120]] += 1
        if downloaded:
            entry["downloads"] += 1
        if sid:
            entry["sessions"].add(sid)

    def _cookie(self, value, ip, ts, target, sid):
        if not self._once("cookie:" + value, sid):
            return
        entry = self.cookies[value]
        entry["ips"].add(ip)
        entry["sessions"] += 1
        entry["first"] = ts if entry["first"] is None else min(entry["first"], ts)
        entry["last"] = ts if entry["last"] is None else max(entry["last"], ts)
        if target:
            entry["paths"][target.split("?", 1)[0][:80]] += 1
        self._profile(ip).cookies.add(value)

    # ------------------------------------------------------------------
    def _cookie_groups(self):
        """Merge truncated cookie values into the full value they prefix."""
        values = sorted(self.cookies, key=len, reverse=True)
        canonical = {}
        for value in values:
            target = value
            for longer in values:
                if len(longer) > len(value) and longer.startswith(value):
                    target = canonical.get(longer, longer)
                    break
            canonical[value] = target
        groups = defaultdict(lambda: {"ips": set(), "sessions": 0, "first": None,
                                      "last": None, "values": set(), "paths": Counter()})
        for value, entry in self.cookies.items():
            g = groups[canonical[value]]
            g["ips"] |= entry["ips"]
            g["sessions"] += entry["sessions"]
            g["values"].add(value)
            g["paths"].update(entry["paths"])
            g["first"] = entry["first"] if g["first"] is None else min(g["first"], entry["first"])
            g["last"] = entry["last"] if g["last"] is None else max(g["last"], entry["last"])
        return groups

    def alerts(self):
        out = []
        cookie_members = defaultdict(list)
        for cookie, g in self._cookie_groups().items():
            if len(g["ips"]) < COOKIE_MIN_IPS:
                continue
            level = "CRITICAL" if len(g["ips"]) >= 20 else "HIGH"
            for ip in sorted(g["ips"]):
                cookie_members[ip].append(cookie)
                out.append(self._alert(
                    g["last"], level, "SESSION.COOKIE.REUSE", ip,
                    "presented LFSESSID %s, a session cookie also used by %d other "
                    "addresses (%d sessions in total)"
                    % (cookie[:32], len(g["ips"]) - 1, g["sessions"]),
                    cookie=cookie, cookie_ip_count=len(g["ips"]),
                    first_event=g["first"], sessions=g["sessions"]))

        for ip, e in self.imds.items():
            target = e["targets"].most_common(1)[0][0] if e["targets"] else ""
            out.append(self._alert(
                e["last"], "HIGH", "SSRF.IMDS.PROBE", ip,
                "asked the decoy %d time%s to fetch cloud instance metadata (%s)"
                % (e["count"], "" if e["count"] == 1 else "s", target or "metadata endpoint"),
                count=e["count"], first_event=e["first"],
                targets=[t for t, _ in e["targets"].most_common(5)]))

        for ip, e in self.shells.items():
            cmds = [c for c in e["commands"] if c]
            notable = [c for c in cmds if re.search(
                r"\.env|\.ssh|id_rsa|/root|shadow|passwd|curl|wget|chmod|aws|key|token",
                c, re.IGNORECASE)]
            sample = "; ".join((notable or cmds)[:3])[:240]
            out.append(self._alert(
                e["last"], "CRITICAL" if notable else "HIGH", "SHELL.INTERACTIVE.BAIT", ip,
                "typed %d command%s into the fake shell at %s%s"
                % (len(cmds), "" if len(cmds) == 1 else "s",
                   (e["paths"].most_common(1)[0][0] if e["paths"] else "the bait terminal"),
                   (": " + sample) if sample else ""),
                commands=len(cmds), notable_commands=len(notable),
                first_event=e["first"], paths=[p for p, _ in e["paths"].most_common(3)]))

        for ip, e in self.loot.items():
            distinct = len(e["paths"])
            if e["downloads"]:
                level = "CRITICAL"
            elif distinct >= LOOT_CHAIN_DISTINCT:
                level = "HIGH"
            else:
                level = "WATCH"
            paths = [p for p, _ in e["paths"].most_common(5)]
            out.append(self._alert(
                e["last"], level, "RECON.LOOT.CHAIN", ip,
                "probed %d loot path%s (%d distinct%s): %s"
                % (e["count"], "" if e["count"] == 1 else "s", distinct,
                   ", %d downloaded or read" % e["downloads"] if e["downloads"] else "",
                   ", ".join(paths)),
                count=e["count"], distinct_paths=distinct, downloads=e["downloads"],
                first_event=e["first"], paths=paths))

        for (ip, service), e in self.spray.items():
            if e["attempts"] < SPRAY_MIN_ATTEMPTS:
                continue
            level = "HIGH" if e["attempts"] >= SPRAY_HIGH_ATTEMPTS or e["ok"] else "WATCH"
            out.append(self._alert(
                e["last"], level, "BRUTE.CRED.SPRAY", ip,
                "tried %d logins on %s with %d usernames and %d passwords%s"
                % (e["attempts"], service, len(e["users"]), len(e["passwords"]),
                   ", %d accepted by the decoy" % e["ok"] if e["ok"] else ""),
                service=service, attempts=e["attempts"], usernames=len(e["users"]),
                passwords=len(e["passwords"]), accepted=e["ok"], first_event=e["first"]))

        self._agent_alerts(out)
        self._evasion_alerts(out)
        self._handoff_alerts(out)
        self._proxy_alerts(out)
        self._themed_alerts(out)
        self._ioc_alerts(out)

        out.sort(key=lambda a: (a["ts"], a["rule"], a["ip"]))
        return out

    # ------------------------------------------------------------------
    # New rules
    def _agent_alerts(self, out):
        for ip, cmds in self.shell_cmds.items():
            cmds = sorted(cmds, key=lambda c: c[0])
            if len(cmds) < 2:
                continue
            gaps = [cmds[i][0] - cmds[i - 1][0] for i in range(1, len(cmds))]
            burst = sum(1 for g in gaps if g <= AGENT_BURST_GAP)
            pauses = sum(1 for g in gaps if AGENT_PAUSE_MIN <= g <= AGENT_PAUSE_MAX)
            checks = [c for _, c in cmds if AGENT_SANITY_RE.search(c)]
            paced = (len(cmds) >= AGENT_MIN_COMMANDS and burst >= AGENT_MIN_BURST_GAPS
                     and pauses >= AGENT_MIN_PAUSES)
            checked = len(checks) >= AGENT_MIN_CHECKS
            if not (paced or checked):
                continue
            why = []
            if paced:
                why.append("%d commands in sub-second bursts separated by %d pauses of "
                           "%d-%d s" % (len(cmds), pauses, AGENT_PAUSE_MIN, AGENT_PAUSE_MAX))
            if checked:
                why.append("%d honeypot sanity checks (%s)" % (
                    len(checks), "; ".join(dict.fromkeys(checks))[:120]))
            out.append(self._alert(
                cmds[-1][0], "HIGH", "SHELL.LLM.AGENT", ip,
                "fake-shell activity paced like an automated agent: " + ", and ".join(why),
                commands=len(cmds), burst_gaps=burst, pauses=pauses,
                sanity_checks=len(checks), first_event=cmds[0][0]))

    def _evasion_alerts(self, out):
        for ip, cmds in self.shell_cmds.items():
            hits = []
            kinds = Counter()
            for at, cmd in sorted(cmds, key=lambda c: c[0]):
                for name, pattern in EVASION_PATTERNS:
                    if pattern.search(cmd):
                        kinds[name] += 1
                        hits.append((at, cmd))
                        break
            if not hits:
                continue
            sample = "; ".join(dict.fromkeys(c for _, c in hits))[:200]
            out.append(self._alert(
                hits[-1][0], "HIGH", "SHELL.EVASION", ip,
                "typed %d fake-shell command%s using evasion tricks (%s): %s"
                % (len(hits), "" if len(hits) == 1 else "s",
                   ", ".join("%s %d" % kv for kv in kinds.most_common()), sample),
                commands=len(hits), tricks=dict(kinds), first_event=hits[0][0],
                samples=list(dict.fromkeys(c for _, c in hits))[:5]))

    def _handoff_alerts(self, out):
        if not self.bait_creds or not self.bait_reads:
            return
        reads = sorted(self.bait_reads)
        pairs = {}
        for ts, ip, service, bait_user in sorted(self.bait_uses.values()):
            prior = [r for r in reads if r[1] != ip and 0 <= ts - r[0] <= HANDOFF_WINDOW]
            if not prior:
                continue
            read = prior[-1]
            key = (read[1], ip)
            if key in pairs:
                pairs[key]["uses"] += 1
                pairs[key]["last"] = ts
                pairs[key]["services"].add(service or "unknown")
                continue
            pairs[key] = {"read": read, "first_use": ts, "last": ts, "uses": 1,
                          "services": {service or "unknown"}, "user": bait_user}
        for (reader, user_ip), h in pairs.items():
            delay = h["first_use"] - h["read"][0]
            services = ", ".join(sorted(h["services"]))
            common = dict(reader_ip=reader, user_ip=user_ip, bait_path=h["read"][2],
                          read_at=h["read"][0], first_use=h["first_use"],
                          delay_seconds=round(delay, 1), uses=h["uses"],
                          first_event=h["read"][0])
            out.append(self._alert(
                h["last"], "CRITICAL", "CRED.BAIT.HANDOFF", user_ip,
                "tried the planted bait credential (%s) on %s %d time%s, %.0f s after "
                "%s read the bait file %s"
                % (h["user"], services, h["uses"], "" if h["uses"] == 1 else "s",
                   delay, reader, h["read"][2]),
                role="used", **common))
            out.append(self._alert(
                h["last"], "CRITICAL", "CRED.BAIT.HANDOFF", reader,
                "read the bait file %s, and %.0f s later %s tried the planted bait "
                "credential (%s) on %s"
                % (h["read"][2], delay, user_ip, h["user"], services),
                role="read", **common))

    def _ja3_near(self, ip, ts):
        fps = self.tls_fp.get(ip)
        if not fps:
            return ""
        best = None
        for t, ja3 in fps:
            d = abs(t - ts)
            if d <= PROXY_JA3_SLACK and (best is None or d < best[0]):
                best = (d, ja3)
        return best[1] if best else ""

    def _proxy_alerts(self, out):
        groups = defaultdict(list)
        for ts, ip, asn, ua, ja3 in self.http_obs.values():
            if not ja3:
                ja3 = self._ja3_near(ip, ts)
            groups[(ua, ja3)].append((ts, ip, asn))
        flagged = {}   # ip -> info about the strongest wave it joined
        for (ua, ja3), rows in groups.items():
            rows.sort()
            # Largest number of distinct ASNs inside any PROXY_WINDOW span.
            counts = Counter()
            left = 0
            best = (0, None, None)
            for right, row in enumerate(rows):
                if row[2]:
                    counts[row[2]] += 1
                while rows[left][0] < row[0] - PROXY_WINDOW:
                    a = rows[left][2]
                    if a:
                        counts[a] -= 1
                        if counts[a] <= 0:
                            del counts[a]
                    left += 1
                if len(counts) > best[0]:
                    best = (len(counts), left, right)
            if best[0] < PROXY_MIN_ASNS:
                continue
            window = rows[best[1]:best[2] + 1]
            ips = sorted(set(r[1] for r in window))
            for ip in ips:
                mine = [r[0] for r in window if r[1] == ip]
                info = {"ua": ua, "ja3": ja3, "asns": best[0], "ips": len(ips),
                        "start": window[0][0], "end": window[-1][0], "last": max(mine),
                        "members": ips}
                if ip not in flagged or info["asns"] > flagged[ip]["asns"]:
                    flagged[ip] = info
        for ip, info in flagged.items():
            fp = "JA3 %s" % info["ja3"][:12] if info["ja3"] else "no JA3 logged"
            out.append(self._alert(
                info["last"], "HIGH", "PROXY.POOL.ROTATION", ip,
                "part of a wave sending User-Agent '%s' (%s) from %d addresses in "
                "%d ASNs within %d minutes"
                % (info["ua"][:80], fp, info["ips"], info["asns"], PROXY_WINDOW // 60),
                user_agent=info["ua"][:160], ja3=info["ja3"], asn_count=info["asns"],
                ip_count=info["ips"], wave_start=info["start"], wave_end=info["end"],
                first_event=info["start"]))

    def _themed_alerts(self, out):
        for ip, e in self.themed.items():
            services = ", ".join(s for s, _ in e["services"].most_common(3))
            out.append(self._alert(
                e["last"], "WATCH", "RECON.CT.THEMED", ip,
                "tried %d login%s on %s with credentials built from the decoy's own "
                "name (%s)"
                % (e["count"], "" if e["count"] == 1 else "s", services,
                   "; ".join(e["samples"])),
                attempts=e["count"], usernames=len(e["users"]),
                first_event=e["first"], samples=e["samples"]))

    def _ioc_alerts(self, out):
        for ip, e in self.ioc_hits.items():
            what = ", ".join("%s %d" % kv for kv in e["what"].most_common(4))
            out.append(self._alert(
                e["last"], "HIGH", "INFRA.KNOWN.CLUSTER", ip,
                "activity from an address on the known-infrastructure IOC list: "
                "%d record%s (%s)" % (e["count"], "" if e["count"] == 1 else "s", what),
                count=e["count"], first_event=e["first"]))

    def _alert(self, ts, level, rule, ip, message, **extra):
        p = self.profiles.get(ip)
        record = {
            "ts": round(float(ts), 3),
            "logged_at": _local_stamp(ts),
            "level": level,
            "rule": rule,
            "ip": ip,
            "src_ip": ip,
            "message": message,
            "source": SOURCE,
            "zone": "external",
            "direction": "inbound",
        }
        if p is not None:
            record["actor_class"] = _top(p.actor_classes)
            record["intent"] = _top(p.intents)
            record["network"] = _top(p.networks)
            record["tags"] = [t for t, _ in p.tags.most_common(8)]
            if p.asn:
                record["asn"] = p.asn
                record["asn_org"] = p.asn_org
        record.update(extra)
        return record

    # ------------------------------------------------------------------
    LEVEL_FOR = {"CRITICAL": "critical", "HIGH": "high", "WATCH": "watch"}
    SCORE_FOR = {"CRITICAL": 90, "HIGH": 60, "WATCH": 25}

    def _alerts_by_ip(self, alerts):
        by_ip = defaultdict(list)
        for a in alerts:
            by_ip[a["ip"]].append(a)
        return by_ip

    def _row_for(self, ip, p, alerts, by_ip=None):
        order = {"critical": 0, "high": 1, "watch": 2, "normal": 3}
        if by_ip is None:
            by_ip = self._alerts_by_ip(alerts)
        mine = by_ip.get(ip, [])
        levels = [self.LEVEL_FOR.get(a["level"], "watch") for a in mine]
        level = min(levels, key=lambda l: order[l]) if levels else "normal"
        score = max([self.SCORE_FOR.get(a["level"], 25) for a in mine] or [0])
        if level == "critical":
            score = max(score, 90)
        rules = []
        rank = {"CRITICAL": 3, "HIGH": 2, "WATCH": 1}
        # Most severe first; ties follow the rule priority order.
        for a in sorted(mine, key=lambda a: (-rank.get(a["level"], 0),
                                             RULES.index(a["rule"]) if a["rule"] in RULES else 9)):
            if a["rule"] not in rules:
                rules.append(a["rule"])
        duration = max((p.last or 0) - (p.first or 0), 1.0)
        packets = p.events + p.sessions
        top_service = _top(p.services) or ""
        return {
            "ip": ip,
            "level": level,
            "score": score,
            "packets": packets,
            "bytes": 0,
            "rate": round(packets / duration, 3),
            "protocol": top_service,
            "top_dport": (p.ports.most_common(1)[0][0] if p.ports else None),
            "top_sport": None,
            "ports_touched": len(p.ports),
            "region": (p.asn_org or "")[:60],
            "network": _network_of(ip),
            "fingerprint": "anglerfish|" + (top_service or "-") + "|" + (_top(p.actor_classes) or "-"),
            "hostname": "",
            "family": 6 if ":" in ip else 4,
            "first": p.first,
            "last": p.last,
            "syn": 0,
            "ack": 0,
            "zone": "external",
            "direction": "inbound",
            "rule": rules[0] if rules else "TRAFFIC.OBSERVED",
            "rules": rules,
            "reasons": [a["message"] for a in mine] or ["no Anglerfish rule matched this address"],
            "scan": False,
        }

    def sources(self, alerts=None):
        """One row per source address, shaped like the packet engine's rows."""
        alerts = self.alerts() if alerts is None else alerts
        by_ip = self._alerts_by_ip(alerts)
        rows = [self._row_for(ip, p, alerts, by_ip) for ip, p in self.profiles.items()]
        rows.sort(key=lambda r: (r["score"], r["packets"]), reverse=True)
        return rows

    def detail(self, ip, alerts=None):
        p = self.profiles.get(ip)
        if p is None:
            return None
        row = self._row_for(ip, p, alerts)
        alerts = self.alerts() if alerts is None else alerts
        mine = self._alerts_by_ip(alerts).get(ip, [])
        duration = max((p.last or 0) - (p.first or 0), 0.0)
        return {
            "ip": ip, "level": row["level"], "score": row["score"],
            "reasons": row["reasons"], "rate": row["rate"],
            "packets": row["packets"], "bytes": 0,
            "region": row["region"], "network": row["network"],
            "hostname": "", "family": row["family"],
            "first": p.first, "last": p.last, "duration": round(duration, 1),
            "private": False, "share_of_capture": 0,
            "main_target": "anglerfish honeypot",
            "fingerprint": row["fingerprint"],
            "dports": [[port, n] for port, n in p.ports.most_common(12)],
            "targets": [], "recent": [], "timeline": [],
            "peers": [], "neighbours": [], "co_targets": [],
            "flags": {"syn": 0, "ack": 0, "rst": 0, "fin": 0, "other": 0},
            "siem": {
                "source": SOURCE,
                "zone": "external",
                "direction": "inbound",
                "events": p.events,
                "sessions": p.sessions,
                "rules": row["rules"],
                "alerts": mine,
                "services": p.services.most_common(8),
                "actor_class": p.actor_classes.most_common(5),
                "intent": p.intents.most_common(5),
                "network": p.networks.most_common(3),
                "tags": p.tags.most_common(12),
                "asn": p.asn, "asn_org": p.asn_org,
                "paths": p.paths.most_common(25),
                "commands": p.commands[:100],
                "cookies": sorted(p.cookies),
                "credentials": p.credentials[:50],
                "logins": p.logins.most_common(8),
                "session_ids": p.session_ids[:50],
            },
        }

    def summary(self, alerts=None, rows=None, label="anglerfish logs"):
        alerts = self.alerts() if alerts is None else alerts
        rows = self.sources(alerts) if rows is None else rows
        counts = Counter(r["level"] for r in rows)
        rule_counts = Counter(a["rule"] for a in alerts)
        level_counts = Counter(a["level"] for a in alerts)
        hostile = [r for r in rows if r["level"] in ("critical", "high")]
        hostile_packets = sum(r["packets"] for r in hostile)
        total = sum(r["packets"] for r in rows)
        per_hour = Counter()
        for a in alerts:
            per_hour[int(a["ts"] // 3600) * 3600] += 1
        timeline = []
        if self.first_ts is not None:
            start = int(self.first_ts // 3600) * 3600
            end = int(self.last_ts // 3600) * 3600
            step = 3600
            span_hours = max(1, (end - start) // 3600 + 1)
            if span_hours > 1500:
                step = 3600 * 24
            t = start - (start % step)
            while t <= end:
                timeline.append([t - start, sum(v for k, v in per_hour.items()
                                                if t <= k < t + step)])
                t += step
        n_alerts = len(alerts)
        if n_alerts:
            head = "%s alerts from %s hostile addresses in the Anglerfish logs" % (
                "{:,}".format(n_alerts), "{:,}".format(len(hostile)))
        else:
            head = "No Anglerfish rule matched these logs"
        body = ("Read %s events and %s sessions. Alerts by rule: %s."
                % ("{:,}".format(self.events_read), "{:,}".format(self.sessions_read),
                   ", ".join("%s %d" % (k, v) for k, v in rule_counts.most_common()) or "none"))
        return {
            "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "origin": label,
            "mode": "siem",
            "connector": SOURCE,
            "local_ips": [],
            "dropped_loopback": 0,
            "duration_seconds": round((self.last_ts or 0) - (self.first_ts or 0), 1),
            "started_at": self.first_ts,
            "ended_at": self.last_ts,
            "total_packets": max(total, 1),
            "total_bytes": 0,
            "sources_total": len(rows),
            "counts": dict(counts),
            "hostile_sources": len(hostile),
            "hostile_packets": hostile_packets,
            "hostile_share": round(100.0 * hostile_packets / max(total, 1), 1),
            "peak_per_second": max([v for _, v in timeline] or [0]),
            "average_per_second": 0,
            "main_target": "anglerfish honeypot",
            "targets": [],
            "timeline": timeline,
            "timeline_step": 3600,
            "sources": rows[:50],
            "all_source_count": len(rows),
            "regions": Counter(r["region"] for r in rows).most_common(8),
            "hostile_regions": Counter(r["region"] for r in hostile).most_common(8),
            "protocols": Counter(r["protocol"] for r in rows).most_common(6),
            "ports": [],
            "vectors": sorted(rule_counts),
            "cohorts": [],
            "verdict": [head, body],
            "recommendations": [],
            "siem": {
                "alerts": n_alerts,
                "by_rule": dict(rule_counts),
                "by_level": dict(level_counts),
                "events_read": self.events_read,
                "sessions_read": self.sessions_read,
                "bad_lines": self.bad_lines,
            },
        }


def _top(counter):
    return counter.most_common(1)[0][0] if counter else ""


def _clean(value):
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return "".join(ch if ch.isprintable() else "?" for ch in value)


def _network_of(ip):
    if ":" in ip:
        return ip
    parts = ip.split(".")
    if len(parts) != 4:
        return ip
    return ".".join(parts[:3]) + ".0/24"


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------
class JsonlTail(object):
    """Reads complete lines from a JSONL file, remembering where it stopped.

    Handles rotation and truncation (the file becoming shorter than the saved
    offset) by starting again from the beginning.
    """

    def __init__(self, path, offset=0):
        self.path = path
        self.offset = offset
        self.inode = None

    def read_new(self):
        records = []
        try:
            st = os.stat(self.path)
        except OSError:
            return records
        if self.inode is not None and st.st_ino != self.inode:
            self.offset = 0
        self.inode = st.st_ino
        if st.st_size < self.offset:
            self.offset = 0
        if st.st_size == self.offset:
            return records
        with open(self.path, "rb") as fh:
            fh.seek(self.offset)
            data = fh.read()
        cut = data.rfind(b"\n")
        if cut < 0:
            return records
        chunk = data[:cut + 1]
        self.offset += len(chunk)
        for line in chunk.split(b"\n"):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line.decode("utf-8", "replace")))
            except ValueError:
                records.append(None)
        return records


def alert_key(alert):
    extra = alert.get("cookie") or alert.get("service") or ""
    return "%s|%s|%s" % (alert["rule"], alert["ip"], extra)


def format_line(alert):
    return "%s  %-8s %-24s %-39s %s\n" % (
        alert["logged_at"], alert["level"], alert["rule"], alert["ip"],
        alert["message"].replace("\n", " "))


class AlertWriter(object):
    """Appends alerts once each to the text log and optional JSONL file."""

    def __init__(self, log_path=None, jsonl_path=None, state_path=None,
                 min_level="WATCH"):
        self.log_path = log_path
        self.jsonl_path = jsonl_path
        self.state_path = state_path
        self.order = {"WATCH": 1, "HIGH": 2, "CRITICAL": 3}
        self.min_level = min_level
        self.emitted = {}
        if state_path and os.path.exists(state_path):
            try:
                with open(state_path, encoding="utf-8") as fh:
                    self.emitted = json.load(fh).get("emitted", {})
            except (OSError, ValueError):
                self.emitted = {}

    def write(self, alerts):
        fresh = []
        for a in alerts:
            if self.order.get(a["level"], 0) < self.order.get(self.min_level, 1):
                continue
            key = alert_key(a)
            prev = self.emitted.get(key)
            # Re-emit only when the severity went up.
            if prev is not None and self.order.get(prev, 0) >= self.order.get(a["level"], 0):
                continue
            self.emitted[key] = a["level"]
            fresh.append(a)
        if fresh and self.log_path:
            _append(self.log_path, [format_line(a) for a in fresh])
        if fresh and self.jsonl_path:
            _append(self.jsonl_path, [json.dumps(a, sort_keys=True) + "\n" for a in fresh])
        self.save()
        return fresh

    def save(self):
        if not self.state_path:
            return
        tmp = self.state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"emitted": self.emitted}, fh)
        os.replace(tmp, self.state_path)


def _append(path, lines):
    folder = os.path.dirname(os.path.abspath(path))
    if folder and not os.path.isdir(folder):
        os.makedirs(folder, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.writelines(lines)


def load(analyzer, events_path=None, sessions_path=None):
    tails = []
    if sessions_path:
        t = JsonlTail(sessions_path)
        for rec in t.read_new():
            if rec is None:
                analyzer.bad_lines += 1
            else:
                analyzer.add_session(rec)
        tails.append(("sessions", t))
    if events_path:
        t = JsonlTail(events_path)
        for rec in t.read_new():
            if rec is None:
                analyzer.bad_lines += 1
            else:
                analyzer.add_event(rec)
        tails.append(("events", t))
    return tails
