"""
A small web server so the browser view can read the database.

This exists so the same page can show you a capture from last month and the
traffic going past right now, without either of them being a different tool.

It binds to 127.0.0.1 on purpose. This thing can show you every address talking
to a machine, which is exactly the sort of thing that should not be reachable
from the network by accident. Binding it anywhere else takes an explicit flag
and prints a warning, because if you are going to do that you should have to
mean it.

Standard library only. No framework, no dependencies, nothing to keep updated.
"""

import json
import os
import posixpath
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

from . import analyse, capture, live, store as store_module

HERE = os.path.dirname(os.path.abspath(__file__))

# Where the browser page might be sitting, in order of preference.
# Where the browser page might be sitting, in order of preference. The tool has
# to work whether it is run from inside the project, from a copy of just this
# folder, or from wherever somebody unpacked it.
UI_CANDIDATES = [
    os.path.join(HERE, "..", "web", "traffic-analyzer.html"),
    os.path.join(HERE, "..", "traffic-analyzer.html"),
    os.path.join(HERE, "..", "..", "..", "website", "traffic-analyzer.html"),
    os.path.join(HERE, "..", "..", "..", "..", "website", "traffic-analyzer.html"),
]


PACKET_UI_CANDIDATES = [
    os.path.join(HERE, "..", "web", "traffic-analyzer-packets.html"),
    os.path.join(HERE, "..", "traffic-analyzer-packets.html"),
    os.path.join(HERE, "..", "..", "..", "website", "traffic-analyzer-packets.html"),
]


def find_packet_ui():
    for path in PACKET_UI_CANDIDATES:
        full = os.path.abspath(path)
        if os.path.exists(full):
            return full
    return None


def find_ui():
    for path in UI_CANDIDATES:
        full = os.path.abspath(path)
        if os.path.exists(full):
            return full
    return None


class State(object):
    """Everything the request handlers need, in one place."""

    def __init__(self, db_path, ui_path=None, allow_live=True, monitor=None,
                 notifier=None, packet_log=None):
        # A capture may already be running, started before the server came up.
        # In that case share its database handle rather than opening a second.
        self.store = monitor.store if monitor is not None and monitor.store else \
            store_module.Store(db_path)
        self.db_path = db_path
        self.ui_path = ui_path or find_ui()
        self.allow_live = allow_live
        self.monitor = monitor
        # A capture started from the browser should email you the same way one
        # started from the command line does, so the notifier is held here and
        # handed to every monitor this server creates.
        self.notifier = notifier
        # The packet browser's data. Only present when the tool was started with
        # a capture to browse, because keeping every packet is opt-in.
        self._packet_log = packet_log
        self.lock = threading.Lock()
        # Packet logs rebuilt from saved file sessions, by session id. Opening a
        # saved capture in the browser view used to leave the Packets tab saying
        # nothing was loaded, because only "browse" ever kept the packets.
        self._session_logs = {}
        self._session_log_order = []

    @property
    def packet_log(self):
        """Whichever packets are there to look at right now.

        A browsed capture if one was loaded, otherwise the running live
        capture's own log. Without this the packet browser worked for a file
        and came back empty during a live capture, which is the moment
        somebody most wants to look at an actual packet.
        """
        if self._packet_log is not None:
            return self._packet_log
        monitor = self.monitor
        if monitor is not None and getattr(monitor, "packet_log", None) is not None:
            return monitor.packet_log
        return None

    def packet_log_for(self, session_id=None):
        """The packets to browse, optionally for one saved session.

        Returns (log, problem). A saved file session is re-read from its capture
        file when that file can still be found, because the database keeps the
        analysis but not the packets themselves.
        """
        if session_id in (None, ""):
            log = self.packet_log
            if log is not None:
                return log, None
            # Nothing browsed and nothing live: fall back to the newest saved
            # file session whose capture is still on disk.
            try:
                sessions = self.store.sessions(limit=50)
            except Exception:
                sessions = []
            for record in sessions:
                if record.get("kind") == "file" and not record.get("running"):
                    log, _problem = self._session_packet_log(record["id"])
                    if log is not None:
                        return log, None
            return None, ("No capture is loaded for browsing. Start the tool with: "
                          "python3 traffic_analyzer.py browse <capture>, or open a saved "
                          "capture from the main view and use its Packets tab.")

        try:
            session_id = int(session_id)
        except (TypeError, ValueError):
            return None, "Session ids are numbers."

        monitor = self.monitor
        if (monitor is not None and getattr(monitor, "packet_log", None) is not None
                and monitor.session_id == session_id):
            return monitor.packet_log, None
        record = self.store.session(session_id)
        if record is None:
            return None, "No session %d." % session_id
        if record.get("kind") != "file":
            return None, ("Session %d was a live capture. Live packets are only kept while "
                          "that capture is running." % session_id)
        return self._session_packet_log(session_id, record)

    def _session_packet_log(self, session_id, record=None):
        from . import packets as packets_module

        with self.lock:
            cached = self._session_logs.get(session_id)
        if cached is not None:
            return cached, None
        if record is None:
            record = self.store.session(session_id)
            if record is None:
                return None, "No session %d." % session_id
        path = self._find_capture(record.get("label") or "")
        if not path:
            return None, ("The capture file for session %d (%s) is no longer where the tool "
                          "can find it, so its packets cannot be shown. Run: python3 "
                          "traffic_analyzer.py browse <capture>"
                          % (session_id, record.get("label") or "unnamed"))

        log = packets_module.PacketLog(path=path)
        stats = capture.ReadStats()
        budget = packets_module.LIVE_BYTE_BUDGET
        used = 0
        try:
            for packet in capture.read_packets(path, stats, keep_bytes=packets_module.LIVE_SNAP):
                raw = packet.get("raw")
                if raw is not None and used + len(raw) > budget:
                    raw = None
                elif raw is not None:
                    used += len(raw)
                log.add(packet, caplen=packet.get("caplen"), link=packet.get("link"), raw=raw)
        except capture.CaptureError as exc:
            return None, "Could not read %s: %s" % (os.path.basename(path), exc)
        except OSError as exc:
            return None, "Could not read %s: %s" % (os.path.basename(path), exc)
        if not len(log):
            return None, stats.explain() or "Nothing usable in that capture."

        with self.lock:
            self._session_logs[session_id] = log
            self._session_log_order.append(session_id)
            # Keep at most two rebuilt captures in memory.
            while len(self._session_log_order) > 2:
                old = self._session_log_order.pop(0)
                self._session_logs.pop(old, None)
        return log, None

    def _find_capture(self, label):
        """Where a saved file session's capture is, if it is still around."""
        if not label:
            return None
        if os.path.isabs(label):
            return label if os.path.isfile(label) else None
        name = os.path.basename(label)
        tool_root = os.path.abspath(os.path.join(HERE, ".."))
        folders = [os.getcwd(), tool_root, os.path.join(tool_root, "samples"),
                   os.path.dirname(os.path.abspath(self.db_path))]
        for folder in folders:
            candidate = os.path.join(folder, name)
            if os.path.isfile(candidate):
                return os.path.abspath(candidate)
        return None

    @staticmethod
    def rule_from_detail(detail, ports_touched=None):
        """The rule name for a saved address, rebuilt from its stored detail.

        Saved sessions keep the drill down panel but not the rule, so the panel
        for a saved capture was missing the "rule matched" box that the same
        address shows when the capture is opened in the browser.
        """
        if not detail:
            return None
        siem = detail.get("siem")
        if siem:
            rules = siem.get("rules") or []
            if not rules:
                return ["TRAFFIC.OBSERVED", "no Anglerfish rule matched this address"]
            messages = detail.get("reasons") or []
            return [rules[0], messages[0] if messages else "matched " + ", ".join(rules)]
        flags = detail.get("flags") or {}
        dports = detail.get("dports") or []
        sports = detail.get("sports") or []
        protocols = detail.get("protocols") or []

        def first_key(items):
            try:
                return items[0][0] if items else None
            except (TypeError, IndexError, KeyError):
                return None

        syn = flags.get("syn", 0) or 0
        ack = flags.get("ack", 0) or 0
        scan = detail.get("scan")
        if scan is None:
            scan = syn >= 15 and len(dports) >= 10 and ack < syn / 5.0
        beacon = bool(detail.get("beacon"))
        row = {
            "beacon": beacon,
            "beacon_interval": detail.get("beacon_interval"),
            "beacon_checkins": detail.get("beacon_checkins", 0),
            "scan": bool(scan),
            "ports_touched": ports_touched if ports_touched is not None
                             else detail.get("ports_touched", len(dports)),
            "top_sport": first_key(sports),
            "top_dport": first_key(dports),
            "packets": detail.get("packets", 0) or 0,
            "bytes": detail.get("bytes", 0) or 0,
            "syn": syn,
            "ack": ack,
            "protocol": first_key(protocols),
            "level": detail.get("level"),
        }
        return list(analyse.rule_for(row))

    # -- the packet browser ---------------------------------------------
    def packet_page(self, filter_text="", offset=0, limit=200, session_id=None):
        """A page of packets, after the filter has had its say."""
        from . import filters, packets as packets_module

        log, problem = self.packet_log_for(session_id)
        if log is None:
            return {"error": problem}

        try:
            match = filters.compile_filter(filter_text)
        except filters.FilterError as exc:
            # A filter that will not parse must not quietly show nothing.
            return {"error": exc.message, "position": exc.position, "hint": exc.hint,
                    "bad_filter": True}

        def payload_of(record):
            data, _note = log.frame_bytes(record["n"])
            return data

        rows, scanned, matched = [], 0, 0
        for record in log.records:
            scanned += 1
            try:
                if not match(record, payload_of):
                    continue
            except Exception:
                continue
            matched += 1
            if matched <= offset:
                continue
            if len(rows) >= limit:
                continue
            row = dict(record)
            row.pop("at", None)
            row["summary"] = packets_module.summary(record)
            row["protocol"] = packets_module.proto_name(record["proto"])
            rows.append(row)

        return {
            "rows": rows,
            "matched": matched,
            "total": len(log.records),
            "offset": offset,
            "dropped": log.dropped,
            "reading": filters.describe(filter_text),
            "path": os.path.basename(log.path) if log.path else "live capture",
        }

    def packet_detail(self, number, session_id=None):
        """One packet: its layers, its bytes, and what it is doing."""
        from . import packets as packets_module

        log, problem = self.packet_log_for(session_id)
        if log is None:
            return {"error": problem}
        record = log.get(number)
        if record is None:
            return {"error": "There is no packet number %d in this capture." % number}

        data, note = log.frame_bytes(number)
        layers = packets_module.dissect(data, record.get("link") or 1) if data else []
        return {
            "packet": dict(record, summary=packets_module.summary(record),
                           protocol=packets_module.proto_name(record["proto"])),
            "explain": packets_module.explain(record),
            "layers": layers,
            "hex": packets_module.hexdump(data),
            "bytes": len(data),
            "note": note,
        }

    def packet_stream(self, number, limit=500, session_id=None):
        """Every packet in one conversation, and the readable part of it."""
        from . import packets as packets_module

        log, problem = self.packet_log_for(session_id)
        if log is None:
            return {"error": problem}
        record = log.get(number)
        if record is None:
            return {"error": "There is no packet number %d in this capture." % number}

        members = log.stream(number)
        entry = log.stream_list[record["stream"]]

        # Which direction each packet went, and any readable payload, so a
        # conversation can be read the way it happened.
        a_side = (entry["a"], entry.get("a_port"))
        pieces = []
        for member in members[:limit]:
            data, _note = log.frame_bytes(member["n"])
            text = ""
            if data:
                layers = packets_module.dissect(data, member.get("link") or 1)
                for layer in layers:
                    if layer["name"] == "Payload" and layer.get("text"):
                        text = layer["text"]
            pieces.append({
                "n": member["n"],
                "ts": member["ts"],
                "from_a": (member["src"], member.get("sport")) == a_side,
                "summary": packets_module.summary(member),
                "size": member["size"],
                "text": text,
            })
        return {
            "stream": record["stream"],
            "conversation": entry,
            "packets": pieces,
            "shown": len(pieces),
            "total": len(members),
        }

    def packet_streams(self, limit=200, session_id=None):
        from . import packets as packets_module

        log, problem = self.packet_log_for(session_id)
        if log is None:
            return {"error": problem}
        rows = []
        for entry in log.streams_summary(limit):
            row = dict(entry)
            row["protocol"] = packets_module.proto_name(entry["proto"])
            rows.append(row)
        return {"streams": rows, "total": len(log.stream_list)}

    # -- live control ---------------------------------------------------
    def start_live(self, interface, log_path=None, note=""):
        with self.lock:
            if self.monitor is not None and self.monitor.running:
                return {"ok": False, "error": "A live capture is already running."}
            monitor = live.LiveMonitor(interface, store=self.store,
                                       log_path=log_path, note=note,
                                       notifier=self.notifier,
                                       keep_packets=True)
            monitor.start_background()
            self.monitor = monitor

        # Give it a moment so an immediate permission failure is reported here
        # rather than silently leaving a dead capture behind.
        for _ in range(20):
            if monitor.running or monitor.error:
                break
            time.sleep(0.05)
        if monitor.error:
            return {"ok": False, "error": monitor.error}
        return {"ok": True, "session_id": monitor.session_id, "interface": interface}

    def stop_live(self):
        with self.lock:
            monitor = self.monitor
        if monitor is None or not monitor.running:
            return {"ok": False, "error": "Nothing is running."}
        monitor.stop()
        monitor.join(5.0)
        return {"ok": True, "session_id": monitor.session_id}

    def live_source(self, ip):
        """Everything known about one address in the capture running right now.

        The live analysis lives in the monitor's own analyzer, in memory, not in
        the database yet, so the browser cannot reach it the way it reaches a
        saved session. Without this the detail panel for a live address came back
        empty and the page said "nothing recorded for that address", which is the
        one moment you most want to know what it is doing.
        """
        with self.lock:
            monitor = self.monitor
        if monitor is None or monitor.analyzer is None:
            return {"detail": None, "related": {}, "rule": None,
                    "error": "No live capture is running."}
        analyzer = monitor.analyzer
        with monitor._lock:
            detail = analyzer.detail(ip)
            if detail is None:
                return {"detail": None, "related": {}, "rule": None}
            rows = analyzer.rows()
            related = analyzer.context_for(ip, rows=rows)
        row = next((r for r in rows if r["ip"] == ip), None)
        rule = list(analyse.rule_for(row)) if row is not None else None
        return {"detail": detail, "related": related, "rule": rule}

    def import_file(self, path, note=""):
        if not os.path.exists(path):
            return {"ok": False, "error": "No such file: %s" % path}
        analyzer = analyse.Analyzer()
        analyzer.origin = os.path.basename(path)
        stats = capture.ReadStats()
        try:
            for packet in capture.read_packets(path, stats):
                analyzer.ingest(packet["ts"], packet)
        except capture.CaptureError as exc:
            return {"ok": False, "error": str(exc)}
        if not analyzer.total_packets:
            return {"ok": False, "error": stats.explain() or "Nothing usable in that file."}
        analyzer.names = stats.names
        rows = analyzer.rows()
        summary = analyzer.summarise(rows=rows)
        summary["read"] = read_stats_dict(stats)
        session_id = self.store.record_analysis(os.path.basename(path), "file",
                                                analyzer, summary, rows, note)
        return {"ok": True, "session_id": session_id,
                "packets": analyzer.total_packets, "sources": len(analyzer.sources)}


def read_stats_dict(stats):
    return {
        "format": stats.format,
        "compressed": stats.compressed,
        "frames": stats.frames,
        "used": stats.used,
        "truncated": stats.truncated,
        "skipped": stats.skipped,
        "interfaces": stats.interfaces,
        "link_types": {str(k): v for k, v in stats.link_types.items()},
        "explain": stats.explain(),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "traffic-analyzer"
    state = None                      # set on the server instance

    # Quieten the default logging, it writes a line per request to stderr.
    def log_message(self, fmt, *args):
        pass

    # ------------------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = posixpath.normpath(unquote(parsed.path))
        query = parse_qs(parsed.query)

        try:
            if path in ("/", "/index.html", "/ui"):
                return self.serve_ui()
            if path == "/favicon.ico":
                # Browsers ask for this on their own. Answering 404 put a red
                # error in the console of every page the tool served.
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/api/health":
                return self.json({"ok": True, "database": self.state.db_path,
                                  "ui": bool(self.state.ui_path),
                                  "interfaces": capture.list_interfaces()})
            if path == "/api/sessions":
                sessions = self.state.store.sessions(limit=int(first(query, "limit", 100)))
                siem = [x["id"] for x in sessions if x.get("kind") == "siem"]
                return self.json({"sessions": sessions,
                                  "siem_session": siem[0] if siem else None})
            if path == "/api/live":
                monitor = self.state.monitor
                if monitor is None:
                    return self.json({"running": False, "never_started": True})
                return self.json(monitor.snapshot(top_n=int(first(query, "top", 250))))
            if path.startswith("/api/live/source/"):
                ip = unquote(path[len("/api/live/source/"):])
                return self.json(self.state.live_source(ip))

            # The packet browser.
            if path == "/packets" or path == "/packets.html":
                return self.serve_packet_ui()
            if path == "/api/packets":
                return self.json(self.state.packet_page(
                    session_id=first(query, "session", None),
                    filter_text=first(query, "filter", ""),
                    offset=int(first(query, "offset", 0) or 0),
                    limit=min(int(first(query, "limit", 200) or 200), 1000)))
            if path == "/api/packets/fields":
                from . import filters as filters_module
                return self.json({"fields": [
                    {"name": name, "note": note}
                    for name, note in filters_module.help_text()]})
            if path == "/api/packets/streams":
                return self.json(self.state.packet_streams(
                    limit=int(first(query, "limit", 200) or 200),
                    session_id=first(query, "session", None)))
            if path.startswith("/api/packet/"):
                rest = path[len("/api/packet/"):].strip("/").split("/")
                try:
                    number = int(rest[0])
                except (ValueError, IndexError):
                    return self.error_json(400, "Packet numbers are numbers.")
                if len(rest) > 1 and rest[1] == "stream":
                    return self.json(self.state.packet_stream(
                        number, session_id=first(query, "session", None)))
                return self.json(self.state.packet_detail(
                    number, session_id=first(query, "session", None)))

            if path.startswith("/api/session/"):
                return self.session_route(path, query)

            return self.error_json(404, "No such endpoint: %s" % path)
        except BrokenPipeError:
            return
        except Exception as exc:                      # never take the server down
            return self.error_json(500, "%s: %s" % (type(exc).__name__, exc))

    # ------------------------------------------------------------------
    def session_route(self, path, query):
        parts = [p for p in path.split("/") if p]
        # api / session / <id> / [rest...]
        if len(parts) < 3:
            return self.error_json(400, "Which session?")
        try:
            session_id = int(parts[2])
        except ValueError:
            return self.error_json(400, "Session ids are numbers.")

        rest = parts[3:]
        db = self.state.store

        if not rest:
            record = db.session(session_id)
            if record is None:
                return self.error_json(404, "No session %d." % session_id)
            return self.json(record)

        if rest[0] == "sources":
            return self.json(db.sources(
                session_id,
                offset=int(first(query, "offset", 0)),
                limit=min(int(first(query, "limit", 100)), 1000),
                order=first(query, "order", "score"),
                level=first(query, "level", None),
                zone=first(query, "zone", None),
                rule=first(query, "rule", None),
                query=first(query, "q", None),
                network=first(query, "network", None),
                fingerprint=first(query, "fingerprint", None)))

        if rest[0] == "source" and len(rest) > 1:
            ip = unquote("/".join(rest[1:]))
            detail = db.source_detail(session_id, ip)
            if detail is None:
                return self.error_json(404, "%s is not in that session." % ip)
            related = db.related(session_id, ip) or {}
            # The drill down lists only the busiest 12 ports, so take the real
            # port count from the source row for the scan rule's sentence.
            row = db.db.execute("SELECT ports_touched FROM source WHERE session_id=? AND ip=?",
                                (session_id, ip)).fetchone()
            ports_touched = row["ports_touched"] if row is not None else None
            return self.json({"detail": detail, "related": related,
                              "rule": self.state.rule_from_detail(detail, ports_touched)})

        if rest[0] == "buckets":
            return self.json({"buckets": db.buckets(
                session_id,
                since=first(query, "since", None),
                until=first(query, "until", None),
                points=int(first(query, "points", 1200)))})

        if rest[0] == "alerts":
            since = first(query, "since", None)
            return self.json({"alerts": db.alerts(
                session_id, limit=int(first(query, "limit", 200)),
                since=float(since) if since else None)})

        if rest[0] == "networks":
            return self.json({"networks": db.networks(session_id)})

        return self.error_json(404, "No such endpoint.")

    # ------------------------------------------------------------------
    def do_POST(self):
        parsed = urlparse(self.path)
        path = posixpath.normpath(unquote(parsed.path))
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return self.error_json(400, "Content-Length must be a number.")
        if length < 0 or length > 1024 * 1024:
            return self.error_json(413, "Request body is too large.")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return self.error_json(400, "That was not valid JSON.")
        if not isinstance(body, dict):
            return self.error_json(400, "Request body must be a JSON object.")

        try:
            if path == "/api/live/start":
                if not self.state.allow_live:
                    return self.error_json(403, "Live capture is switched off on this server.")
                return self.json(self.state.start_live(
                    body.get("interface", "any"),
                    log_path=body.get("log"),
                    note=body.get("note", "")))
            if path == "/api/live/stop":
                return self.json(self.state.stop_live())
            if path == "/api/import":
                return self.json(self.state.import_file(body.get("path", ""),
                                                        body.get("note", "")))
            if path == "/api/session/delete":
                self.state.store.delete_session(int(body.get("id", 0)))
                return self.json({"ok": True})
            return self.error_json(404, "No such endpoint: %s" % path)
        except Exception as exc:
            return self.error_json(500, "%s: %s" % (type(exc).__name__, exc))

    # ------------------------------------------------------------------
    def serve_ui(self):
        if not self.state.ui_path or not os.path.exists(self.state.ui_path):
            return self.error_json(
                404, "The browser page was not found. Point --ui at traffic-analyzer-ui.html.")
        with open(self.state.ui_path, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def serve_packet_ui(self):
        """The packet browser page, which sits next to the other one."""
        path = find_packet_ui()
        if not path:
            return self.error_json(
                404, "The packet browser page was not found. It should be at "
                     "web/traffic-analyzer-packets.html next to this tool.")
        with open(path, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def json(self, payload, code=200):
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def error_json(self, code, message):
        self.json({"error": message}, code)


def first(query, key, default=None):
    values = query.get(key)
    if not values:
        return default
    return values[0]


def serve(db_path, host="127.0.0.1", port=8724, ui_path=None, allow_live=True,
          open_browser=False, monitor=None, notifier=None, packet_log=None,
          landing="/"):
    state = State(db_path, ui_path=ui_path, allow_live=allow_live, monitor=monitor,
                  notifier=notifier, packet_log=packet_log)

    handler = type("BoundHandler", (Handler,), {"state": state})
    httpd = ThreadingHTTPServer((host, port), handler)

    if host not in ("127.0.0.1", "localhost", "::1"):
        print("")
        print("  WARNING: this is listening on %s, not just this machine." % host)
        print("  Anyone who can reach that address can see every address in your")
        print("  captures. Only do this on a network you control, and stop it after.")
        print("")

    base = "http://%s:%d" % (host if host != "0.0.0.0" else "127.0.0.1", port)
    where = base + landing
    print("traffic-analyzer is at %s" % where)
    print("Database: %s" % db_path)
    if packet_log is not None:
        print("Packets:  %s browsable at %s/packets"
              % ("{:,}".format(len(packet_log)), base))
        if packet_log.dropped:
            print("          %s more were read but not kept, so the list stops there."
                  % "{:,}".format(packet_log.dropped))
    if state.ui_path:
        print("Page:     %s" % state.ui_path)
    elif landing == "/":
        print("Page:     not found. The API works, but there is no browser view.")
        print("          Pass --ui /path/to/traffic-analyzer-ui.html to fix that.")
    print("Press Ctrl+C to stop.")

    if open_browser:
        try:
            import webbrowser
            threading.Timer(0.6, lambda: webbrowser.open(where)).start()
        except Exception:
            pass

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        if state.monitor is not None and state.monitor.running:
            state.monitor.stop()
            state.monitor.join(5.0)
        httpd.server_close()
        state.store.close()
