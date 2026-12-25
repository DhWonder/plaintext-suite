#!/usr/bin/env python3
"""Anglerfish CloudWatch live sync — append-only incremental tailer for Promtail/Loki.

Modes
  --init            Seed state after the historical backfill (export-from-cloudwatch.sh).
                    Reads CloudWatch from the head, records how many events each stream has,
                    the forward token at the end, and the last timestamp. Writes NOTHING to
                    logs/*.jsonl (history is already there).
  (default)         Incremental: continue from each stream's saved forward token, append only
                    new raw lines to logs/<name>.raw.jsonl, enrich the new batch with the
                    bundle's enrich.py (full raw history loaded into a scratch dir so tags
                    match a full re-enrich), and APPEND only the new enriched lines to the
                    Promtail-watched logs/<name>.jsonl. Never truncates or rewrites them.
  --status          Print state + line counts.

State: logs/.cw_state.json   Lock: logs/.cw_sync.lock (overlapping runs just exit).
Needs: aws CLI (optionally AWS_PROFILE), python3 + PyYAML (for enrich.py).
Env:   AWS_REGION, CW_GROUP (default /anglerfish/sessions), AWS_PROFILE (optional).
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOGS = ROOT / "logs"
STATE = LOGS / ".cw_state.json"
LOCK = LOGS / ".cw_sync.lock"
REGION = os.environ.get("AWS_REGION", "us-east-1")
GROUP = os.environ.get("CW_GROUP", "/anglerfish/sessions")
PROFILE = os.environ.get("AWS_PROFILE", "")
# CloudWatch stream suffix -> local file stem (Promtail watches <stem>.jsonl)
STREAMS = {"events": "events", "reveals": "reveals", "sessions-legacy": "sessions"}


def log(msg: str) -> None:
    print(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} {msg}", flush=True)


def aws_json(args: list[str]) -> dict:
    cmd = ["aws"]
    if PROFILE:
        cmd += ["--profile", PROFILE]
    cmd += args + ["--region", REGION, "--output", "json"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"aws {' '.join(args[:2])} failed: {r.stderr.strip()[:400]}")
    return json.loads(r.stdout or "{}")


def discover_streams() -> dict[str, list[str]]:
    """suffix -> [full stream names] (all instance prefixes, in case the EC2 id changed)."""
    out: dict[str, list[str]] = {s: [] for s in STREAMS}
    token = None
    while True:
        args = ["logs", "describe-log-streams", "--log-group-name", GROUP]
        if token:
            args += ["--next-token", token]
        d = aws_json(args)
        for s in d.get("logStreams", []):
            name = s["logStreamName"]
            suffix = name.rsplit("/", 1)[-1]
            if suffix in out:
                out[suffix].append(name)
        token = d.get("nextToken")
        if not token:
            break
    return out


def h(ts: int, msg: str) -> str:
    return hashlib.sha1(f"{ts}\x00{msg}".encode("utf-8", "replace")).hexdigest()[:16]


def read_from_head(stream: str) -> tuple[list[dict], str]:
    events: list[dict] = []
    tok = None
    empty = 0
    while True:
        args = ["logs", "get-log-events", "--log-group-name", GROUP,
                "--log-stream-name", stream, "--start-from-head"]
        if tok:
            args += ["--next-token", tok]
        d = aws_json(args)
        page = d.get("events", [])
        events += page
        empty = empty + 1 if not page else 0
        nt = d.get("nextForwardToken")
        if empty >= 2:
            return events, nt or tok or ""
        if not nt or nt == tok:
            return events, nt or tok or ""
        tok = nt


def read_after(stream: str, token: str) -> tuple[list[dict], str]:
    events: list[dict] = []
    tok = token
    empty = 0
    while True:
        d = aws_json(["logs", "get-log-events", "--log-group-name", GROUP,
                      "--log-stream-name", stream, "--start-from-head", "--next-token", tok])
        page = d.get("events", [])
        events += page
        empty = empty + 1 if not page else 0
        nt = d.get("nextForwardToken")
        if empty >= 2:
            return events, nt or tok or ""
        if not nt or nt == tok:
            return events, nt or tok
        tok = nt


def read_since(stream: str, start_ms: int) -> list[dict]:
    """Fallback when a saved token is rejected: events with timestamp >= start_ms."""
    events: list[dict] = []
    tok = None
    empty = 0
    while True:
        args = ["logs", "get-log-events", "--log-group-name", GROUP,
                "--log-stream-name", stream, "--start-time", str(start_ms)]
        if tok:
            args += ["--next-token", tok]
        d = aws_json(args)
        page = d.get("events", [])
        events += page
        empty = empty + 1 if not page else 0
        nt = d.get("nextForwardToken")
        if empty >= 2:
            return events
        if not nt or nt == tok:
            return events
        tok = nt


def boundary(events: list[dict]) -> tuple[int, list[str]]:
    if not events:
        return 0, []
    last = max(e["timestamp"] for e in events)
    return last, sorted(h(e["timestamp"], e.get("message", "")) for e in events if e["timestamp"] == last)


def load_state() -> dict | None:
    if STATE.is_file():
        return json.loads(STATE.read_text())
    return None


def save_state(st: dict) -> None:
    tmp = STATE.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(st, indent=1, sort_keys=True))
    tmp.replace(STATE)


def count_lines(p: Path) -> int:
    if not p.is_file():
        return 0
    with p.open("rb") as f:
        return sum(1 for _ in f)


def msg_lines(events: list[dict]) -> list[str]:
    lines = []
    for e in events:
        m = (e.get("message") or "").rstrip("\r\n")
        if m.strip():
            lines.append(m.replace("\n", " ").replace("\r", " "))
    return lines


def append_lines(path: Path, lines: list[str]) -> None:
    if not lines:
        return
    # make sure the file ends with a newline before appending
    if path.is_file() and path.stat().st_size > 0:
        with path.open("rb") as f:
            f.seek(-1, 2)
            if f.read(1) != b"\n":
                with path.open("a") as fa:
                    fa.write("\n")
    with path.open("a", encoding="utf-8") as f:
        f.write("".join(l + "\n" for l in lines))
        f.flush()
        os.fsync(f.fileno())


def ensure_raw(stem: str) -> Path:
    raw = LOGS / f"{stem}.raw.jsonl"
    if not raw.is_file():
        cur = LOGS / f"{stem}.jsonl"
        if cur.is_file():
            shutil.copyfile(cur, raw)
        else:
            raw.touch()
    return raw


def load_enricher():
    spec = importlib.util.spec_from_file_location("anglerfish_enrich", ROOT / "enrich" / "enrich.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def enrich_new(new_raw: dict[str, list[str]]) -> dict[str, list[str]]:
    """Tag new raw lines. Full raw history is loaded in a scratch root so actor/intent
    classification sees every IP; the sqlite state is shared with the real root.
    Returns stem -> tagged lines for the new batch only (same order)."""
    mod = load_enricher()
    scratch = LOGS / ".enrich_scratch"
    (scratch / "logs").mkdir(parents=True, exist_ok=True)
    for suffix, stem in STREAMS.items():
        raw = LOGS / f"{stem}.raw.jsonl"
        dst = scratch / "logs" / f"{stem}.raw.jsonl"
        if raw.is_file():
            shutil.copyfile(raw, dst)
        elif dst.exists():
            dst.unlink()
    rules = mod._load_yaml(ROOT / "enrich" / "tag_rules.yaml")
    enricher = mod.Enricher(rules, ROOT)
    loaded = {}
    offsets = {}
    for suffix, stem in STREAMS.items():
        src = scratch / "logs" / f"{stem}.raw.jsonl"
        if not src.is_file() or src.stat().st_size == 0:
            continue
        recs = mod.load_file(enricher, src, stem)
        loaded[stem] = recs
        offsets[stem] = len(recs) - len(new_raw.get(stem, []))
    enricher.state.flush()
    for stem, records in loaded.items():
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
            rec["tags"] = sorted(tags)
            rec["intent"] = enricher.pick_intent(tags)
    enricher.finalize_targeted()
    out = {}
    for stem, batch in new_raw.items():
        recs = loaded.get(stem, [])
        tail = recs[offsets.get(stem, 0):] if batch else []
        out[stem] = [json.dumps(enricher.finalize_actor(r), ensure_ascii=False) for r in tail]
    shutil.rmtree(scratch, ignore_errors=True)
    return out


def do_init(force: bool) -> int:
    if load_state() and not force:
        log("state already exists; use --init --force to reseed")
        return 0
    found = discover_streams()
    st = {"version": 1, "group": GROUP, "streams": {}, "seeded_at": int(time.time())}
    for suffix, names in found.items():
        stem = STREAMS[suffix]
        for name in sorted(names):
            ev, tok = read_from_head(name)
            last, bh = boundary(ev)
            st["streams"][name] = {"stem": stem, "token": tok, "count": len(ev),
                                   "last_ts": last, "boundary": bh}
            log(f"seed {name}: {len(ev)} events in CloudWatch, local {stem}.jsonl lines={count_lines(LOGS / (stem + '.jsonl'))}")
        ensure_raw(stem)
    save_state(st)
    log(f"state written to {STATE}")
    return 0


def do_sync() -> int:
    st = load_state()
    if not st:
        log("no state yet — run with --init after the historical backfill")
        return 2
    found = discover_streams()
    new_raw: dict[str, list[str]] = {}
    pending_state = {}
    for suffix, names in found.items():
        stem = STREAMS[suffix]
        for name in sorted(names):
            s = st["streams"].get(name)
            if s is None:
                # new stream (e.g. new instance prefix): take everything from it
                ev, tok = read_from_head(name)
                fresh = ev
                log(f"new stream {name}: {len(ev)} events")
            else:
                try:
                    fresh, tok = read_after(name, s["token"])
                except RuntimeError as ex:
                    log(f"token read failed for {name} ({ex}); falling back to timestamp")
                    cand = read_since(name, s.get("last_ts", 0) or 0)
                    seen = set(s.get("boundary", []))
                    fresh = [e for e in cand if not (e["timestamp"] == s.get("last_ts") and h(e["timestamp"], e.get("message", "")) in seen)]
                    _, tok = read_from_head(name)
            fresh.sort(key=lambda e: e["timestamp"])
            lines = msg_lines(fresh)
            if lines:
                new_raw.setdefault(stem, []).extend(lines)
            prev_last = (s or {}).get("last_ts", 0)
            prev_b = (s or {}).get("boundary", [])
            if fresh:
                last, bh = boundary(fresh)
                if last == prev_last:
                    bh = sorted(set(bh) | set(prev_b))
                elif last < prev_last:
                    last, bh = prev_last, prev_b
            else:
                last, bh = prev_last, prev_b
            pending_state[name] = {"stem": stem, "token": tok, "count": (s or {}).get("count", 0) + len(fresh),
                                   "last_ts": last, "boundary": bh}
    if not new_raw:
        st["streams"].update(pending_state)
        st["last_run"] = int(time.time())
        save_state(st)
        log("no new events")
        return 0
    for stem in new_raw:
        ensure_raw(stem)
    # append raw first, then enrich (enrich reads the full raw history)
    for stem, lines in new_raw.items():
        append_lines(LOGS / f"{stem}.raw.jsonl", lines)
    tagged = enrich_new(new_raw)
    summary = []
    for stem, lines in new_raw.items():
        tl = tagged.get(stem, [])
        if len(tl) != len(lines):
            log(f"warning {stem}: {len(lines)} new raw lines but {len(tl)} tagged (unparseable JSON skipped)")
        append_lines(LOGS / f"{stem}.jsonl", tl)
        summary.append(f"{stem}+{len(tl)}")
    st["streams"].update(pending_state)
    st["last_run"] = int(time.time())
    save_state(st)
    log("appended " + ", ".join(summary))
    return 0


def do_status() -> int:
    st = load_state()
    print(json.dumps(st, indent=1, sort_keys=True) if st else "no state")
    for suffix, stem in STREAMS.items():
        print(f"{stem}: jsonl={count_lines(LOGS / (stem + '.jsonl'))} raw={count_lines(LOGS / (stem + '.raw.jsonl'))}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--init", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--status", action="store_true")
    a = ap.parse_args()
    LOGS.mkdir(parents=True, exist_ok=True)
    with LOCK.open("w") as lf:
        try:
            fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log("another sync is running; skipping")
            return 0
        if a.status:
            return do_status()
        if a.init:
            return do_init(a.force)
        return do_sync()


if __name__ == "__main__":
    sys.exit(main())
