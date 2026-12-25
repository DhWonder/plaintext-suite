#!/usr/bin/env python3
"""
traffic-analyzer: work out who is flooding you, and say so in plain English.

Reads a capture file, or listens to a network card, works out which sources are
a problem and why, and tells you what to change. Every finding comes with the
sentence that explains it, because a score nobody understands is a score nobody
acts on.

USAGE

  Read a capture file
      python3 traffic_analyzer.py attack.pcap
      python3 traffic_analyzer.py attack.pcapng.gz --html report.html
      python3 traffic_analyzer.py attack.pcap --save

  Watch a network card as it happens (Linux, needs sudo)
      sudo python3 traffic_analyzer.py live eth0
      sudo python3 traffic_analyzer.py live any --seconds 60 --save

  Replay a capture file through the live alert log pipeline (no sudo needed)
      python3 traffic_analyzer.py replay attack.pcap --log alerts.log
      python3 traffic_analyzer.py replay attack.pcap --log alerts.log --jsonl alerts.jsonl

  Open the browser view, which shows both the past and the present
      python3 traffic_analyzer.py watch
      sudo python3 traffic_analyzer.py watch --live eth0

  Look at the packets themselves, the way Wireshark does
      python3 traffic_analyzer.py packets attack.pcap
      python3 traffic_analyzer.py packets attack.pcap --filter "tcp.flags.syn == 1"
      python3 traffic_analyzer.py packets attack.pcap --show 42
      python3 traffic_analyzer.py packets attack.pcap --follow 42
      python3 traffic_analyzer.py browse attack.pcap        the same, in a browser

  Check that websites are up and their certificates are not about to expire
      python3 traffic_analyzer.py sites shop.example.com mail.example.com
      python3 traffic_analyzer.py sites clients.txt --save

  See what has been recorded already
      python3 traffic_analyzer.py sessions
      python3 traffic_analyzer.py show 3
      python3 traffic_analyzer.py sites --history shop.example.com

  Get an email when somebody is attacking you, or a site of yours is down
      python3 traffic_analyzer.py notify setup     write the settings file
      python3 traffic_analyzer.py notify test      prove it can send
      sudo python3 traffic_analyzer.py live eth0 --notify
      python3 traffic_analyzer.py sites clients.txt --notify

OPTIONS

  --html FILE      also write the self contained HTML dashboard
  --json FILE      also write the raw findings as JSON
  --save           record this run in the database so you can look at it later
  --db FILE        which database to use (default ~/.traffic-analyzer/history.db)
  --seconds N      stop a live capture after N seconds
  --log FILE       append alerts to a plain text log (live, replay, or file)
  --jsonl FILE     also append structured JSONL alerts (live, replay, or file)
  --cooldown N     seconds before repeating an alert for the same IP (default 300)
  --realtime       pace replay to match original capture timestamps
  --port N         port for the browser view (default 8724)
  --host ADDRESS   what to listen on (default 127.0.0.1, and leave it there)
  --ui FILE        path to traffic-analyzer-ui.html if it is not found automatically
  --open           open the browser once the view is up
  --top N          how many sources to print (default 12)

OPTIONS FOR packets AND browse

  --filter TEXT    a display filter, the same language Wireshark uses:
                   ip.addr == 10.0.0.5, tcp.port == 443, tcp.flags.syn == 1,
                   frame.len > 1400, joined with && || and !. A filter that
                   does not parse is refused with the reason, never silently
                   applied as "nothing matched".
  --show N         take packet number N apart: layers, fields and bytes
  --follow N       show the whole conversation packet N belongs to
  --limit N        how many packets to print (default 40)
  --keep N         how many bytes of each packet to hold on to (default 2048)
  --reputation     ask the reputation databases about the flagged sources, and
                   cross what they say. GreyNoise and the Spamhaus and DroneBL
                   blocklists need no key at all, so this works on its own. Only
                   the address is sent, never any traffic, and only for sources
                   the analysis already flagged.
  --vt-key KEY     a VirusTotal key, adding "how many of about seventy vendors
                   call this address malicious" to the crossing
  --abuseipdb-key KEY  an AbuseIPDB key, adding "how many people have reported it"
  --greynoise-key KEY  a GreyNoise key, if you have one. It is asked either way.

                   Keys can also come from VT_API_KEY, ABUSEIPDB_API_KEY and
                   GREYNOISE_API_KEY, to keep them out of your shell history.
                   Answers are cached so a re-run costs nothing, and the lookups
                   pace themselves to stay inside the free limits.
  --notify         email you when a live capture finds a hostile source, or a
                   site check finds one down or with a dying certificate. Off
                   unless you pass it, and it needs ~/.plaintext/notify.conf,
                   which `notify setup` writes for you.
  --notify-config FILE  use a different settings file than the default one

It reads pcap and pcapng, either of them gzipped, IPv4 and IPv6, over Ethernet,
raw IP, Linux cooked capture and loopback. Nothing needs installing.

Written by DhWonder for Plaintext IT. MIT licensed.
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from trafficanalyzer import analyse, capture, notify, report
from trafficanalyzer import store as store_module


def main():
    args = sys.argv[1:]
    if not args or args[0] in ("-h", "--help", "help"):
        print(__doc__.strip())
        return 0

    try:
        options, positional = parse_options(args)
    except OptionError as exc:
        print(exc)
        return 2

    command = positional[0] if positional else ""
    if command == "notify":
        # Setting up, testing and inspecting the notification email settings
        # is the same job for every tool in the suite, so it is the same code.
        return notify.main(positional[1:] or ["show"])
    if command in ("live", "--live"):
        return command_live(positional[1:], options)
    if command == "replay":
        return command_replay(positional[1:], options)
    if command in ("anglerfish", "siem"):
        return command_anglerfish(positional[1:], options)
    if command in ("watch", "serve", "--serve"):
        return command_watch(options)
    if command == "packets":
        return command_packets(positional[1:], options)
    if command == "browse":
        return command_browse(positional[1:], options)
    if command == "sites":
        return command_sites(positional[1:], options)
    if command in ("sessions", "--list"):
        return command_sessions(options)
    if command == "show":
        return command_show(positional[1:], options)
    return command_file(positional, options)


# ---------------------------------------------------------------------------
class OptionError(ValueError):
    """Raised when command line flags are unknown or missing a required value."""


def parse_int_option(options, key, default, minimum=None):
    raw = options.get(key)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise OptionError("--%s expects a whole number, got %r." % (key, raw))
    if minimum is not None and value < minimum:
        raise OptionError("--%s must be at least %d." % (key, minimum))
    return value


def parse_options(args):
    """Pull the --flags out, leave everything else alone."""
    takes_value = {"--html", "--json", "--jsonl", "--db", "--seconds", "--cooldown",
                   "--log", "--port", "--host", "--ui", "--top", "--note",
                   "--events", "--sessions", "--days", "--since", "--interval",
                   "--state", "--min-level", "--alert-jsonl",
                   "--notify-config", "--vt-key", "--filter", "--show", "--follow",
                   "--limit", "--keep", "--abuseipdb-key", "--greynoise-key"}
    optional_value = {"--live", "--history"}
    boolean_flags = {"--save", "--open", "--reputation", "--notify", "--realtime",
                     "--include-loopback", "--no-public-ip", "--list", "--serve",
                     "--help", "--tail", "--include-docker", "--no-save"}
    options = {}
    positional = []
    index = 0
    while index < len(args):
        item = args[index]
        if item == "--":
            positional.extend(args[index + 1:])
            break
        if item.startswith("--") and "=" in item:
            flag, value = item.split("=", 1)
            if flag in takes_value or flag in optional_value:
                options[flag.lstrip("-")] = value
                index += 1
                continue
            raise OptionError("Unknown option: %s" % flag)
        if item in takes_value:
            if index + 1 >= len(args) or args[index + 1].startswith("--"):
                raise OptionError("%s needs a value." % item)
            options[item.lstrip("-")] = args[index + 1]
            index += 2
            continue
        if item in optional_value:
            if index + 1 < len(args) and not args[index + 1].startswith("-"):
                options[item.lstrip("-")] = args[index + 1]
                index += 2
            else:
                options[item.lstrip("-")] = True
                index += 1
            continue
        if item in boolean_flags:
            options[item.lstrip("-")] = True
            index += 1
            continue
        if item.startswith("--"):
            raise OptionError("Unknown option: %s (run with --help to see valid options)" % item)
        positional.append(item)
        index += 1
    return options, positional


def database(options):
    return store_module.Store(options.get("db") or store_module.DEFAULT_PATH)


# ---------------------------------------------------------------------------
# Reading a file
# ---------------------------------------------------------------------------
def command_file(positional, options):
    if not positional:
        print("Which file? Try: python3 traffic_analyzer.py attack.pcap")
        return 2
    path = positional[0]
    if not os.path.exists(path):
        print("No such file: %s" % path)
        return 2

    analyzer = analyse.Analyzer()
    analyzer.origin = os.path.basename(path)
    stats = capture.ReadStats()

    size = os.path.getsize(path)
    show_progress = size > 20 * 1024 * 1024 and sys.stdout.isatty()
    started = time.time()

    def tick(current):
        elapsed = max(time.time() - started, 0.001)
        sys.stdout.write("\r  reading... %s frames, %s used, %s per second   "
                         % ("{:,}".format(current.frames), "{:,}".format(current.used),
                            "{:,.0f}".format(current.frames / elapsed)))
        sys.stdout.flush()

    try:
        for packet in capture.read_packets(path, stats, tick if show_progress else None):
            analyzer.ingest(packet["ts"], packet)
    except capture.CaptureError as exc:
        print("Could not read that capture: %s" % exc)
        return 2
    except KeyboardInterrupt:
        print("\n  stopped early, reporting on what was read so far")

    if show_progress:
        sys.stdout.write("\r" + " " * 70 + "\r")

    analyzer.names = stats.names

    if not analyzer.total_packets:
        print("\nNothing usable in that capture.")
        print()
        for line in report.wrap(stats.explain(), 72):
            print("  " + line)
        print()
        return 1

    try:
        top = parse_int_option(options, "top", 12, minimum=1)
    except OptionError as exc:
        print(exc)
        return 2

    rows = analyzer.rows()
    summary = analyzer.summarise(top_n=max(top, 12), rows=rows)
    summary["read"] = {
        "format": stats.format, "compressed": stats.compressed,
        "frames": stats.frames, "used": stats.used, "truncated": stats.truncated,
        "skipped": stats.skipped, "interfaces": stats.interfaces,
    }

    enrich_reputation(summary, options)

    report.print_report(summary, show=top)
    print_read_notes(stats)
    write_outputs(summary, options)
    if options.get("log") or options.get("jsonl"):
        from trafficanalyzer import live as live_module
        written = live_module.write_alert_log(
            rows, log_path=options.get("log"), jsonl_path=options.get("jsonl"),
            source_label=os.path.basename(path))
        if options.get("log"):
            print("  Alert log appended (%d alerts) to %s" % (written, options["log"]))
        if options.get("jsonl"):
            print("  JSONL alerts appended (%d alerts) to %s" % (written, options["jsonl"]))

    if options.get("save"):
        db = database(options)
        session_id = db.record_analysis(os.path.basename(path), "file", analyzer,
                                        summary, rows, options.get("note", ""))
        db.close()
        print("  Saved as session %d in %s"
              % (session_id, options.get("db") or store_module.DEFAULT_PATH))
        print("  See it again with: python3 traffic_analyzer.py watch")
    print()
    return 0


# ---------------------------------------------------------------------------
# The packet browser: every packet, filtered, and one packet in full
# ---------------------------------------------------------------------------
def load_packets(path, options, quiet=False):
    """Read a capture keeping each packet, so it can be listed and shown."""
    from trafficanalyzer import packets as packets_module

    keep = int(options.get("keep") or packets_module.LIVE_SNAP)
    log = packets_module.PacketLog(path=path)
    stats = capture.ReadStats()
    budget = packets_module.LIVE_BYTE_BUDGET
    used = 0

    if not quiet:
        print("  Reading %s, keeping each packet so it can be looked at."
              % os.path.basename(path))
    try:
        for packet in capture.read_packets(path, stats, keep_bytes=keep):
            raw = packet.get("raw")
            if raw is not None and used + len(raw) > budget:
                raw = None                    # budget spent, keep counting anyway
            elif raw is not None:
                used += len(raw)
            log.add(packet, caplen=packet.get("caplen"), link=packet.get("link"), raw=raw)
    except capture.CaptureError as exc:
        print("Could not read that capture: %s" % exc)
        return None, None
    return log, stats


def command_packets(positional, options):
    """List packets in the terminal, the way tshark does, with a filter."""
    from trafficanalyzer import filters, packets as packets_module

    if not positional:
        print("Which capture? Try: python3 traffic_analyzer.py packets attack.pcap")
        print("Then narrow it down:  --filter \"tcp.port == 443 && tcp.flags.syn == 1\"")
        return 2
    path = positional[0]
    if not os.path.exists(path):
        print("No such file: %s" % path)
        return 2

    log, _stats = load_packets(path, options)
    if log is None:
        return 2

    # Showing one packet in full, or following a whole conversation, are both
    # about a single packet number, so they come before the list.
    if options.get("show"):
        return show_one_packet(log, int(options["show"]))
    if options.get("follow"):
        return follow_stream(log, int(options["follow"]))

    filter_text = options.get("filter") or ""
    if filter_text is True:
        filter_text = ""
    try:
        match = filters.compile_filter(filter_text)
    except filters.FilterError as exc:
        print()
        print("  That filter did not parse, so nothing was filtered.")
        print("  %s" % exc.message)
        if exc.hint:
            print("  %s" % exc.hint)
        print()
        return 2

    def payload_of(record):
        data, _note = log.frame_bytes(record["n"])
        return data

    limit = int(options.get("limit") or 40)
    # Seconds since the first packet, the way every packet tool shows it. An
    # absolute epoch stamp is 17 characters of noise nobody reads.
    start = log.records[0]["ts"] if log.records else 0.0

    print()
    if filter_text:
        reading = filters.describe(filter_text)
        print("  Showing packets where %s." % reading)
    print("  %-7s %-10s %-21s %-21s %-8s %s"
          % ("NO", "TIME", "FROM", "TO", "PROTOCOL", "WHAT"))
    print("  " + "-" * 100)

    shown = matched = 0
    for record in log.records:
        try:
            if not match(record, payload_of):
                continue
        except Exception:
            continue
        matched += 1
        if shown >= limit:
            continue
        shown += 1
        print("  %-7d %-10.3f %-21s %-21s %-8s %s"
              % (record["n"], record["ts"] - start, _endpoint(record, "src"),
                 _endpoint(record, "dst"), packets_module.proto_name(record["proto"]),
                 packets_module.summary(record)))

    print()
    print("  %s of %s packets matched%s."
          % ("{:,}".format(matched), "{:,}".format(len(log)),
             (", showing the first %d" % shown) if matched > shown else ""))
    if log.dropped:
        print("  %s further packets were read but not kept, so this list stops there."
              % "{:,}".format(log.dropped))
    print()
    print("  Look at one:      python3 traffic_analyzer.py packets %s --show 1" % path)
    print("  Follow its chat:  python3 traffic_analyzer.py packets %s --follow 1" % path)
    print("  In the browser:   python3 traffic_analyzer.py browse %s" % path)
    print()
    return 0


def _endpoint(record, side):
    address = record.get(side, "")
    port = record.get("sport" if side == "src" else "dport")
    return "%s:%s" % (address, port) if port is not None else address


def show_one_packet(log, number):
    """One packet, taken apart: what it is doing, its layers, and its bytes."""
    from trafficanalyzer import packets as packets_module

    record = log.get(number)
    if record is None:
        print("There is no packet number %d. This capture has %s."
              % (number, "{:,}".format(len(log))))
        return 2

    print()
    print("=" * 74)
    print("  Packet %d of %s" % (number, "{:,}".format(len(log))))
    print("=" * 74)
    print()
    print("  %-12s %s" % ("From:", _endpoint(record, "src")))
    print("  %-12s %s" % ("To:", _endpoint(record, "dst")))
    print("  %-12s %s" % ("Protocol:", packets_module.proto_name(record["proto"])))
    print("  %-12s %s bytes on the wire" % ("Size:", "{:,}".format(record["size"])))
    print("  %-12s %s" % ("Conversation:", record["stream"]))
    print()
    for line in report.wrap(packets_module.explain(record), 70):
        print("  " + line)
    print()

    data, note = log.frame_bytes(number)
    if note:
        for line in report.wrap(note, 70):
            print("  " + line)
        print()
    if not data:
        return 0

    print("  How it is put together")
    print("  " + "-" * 70)
    for layer in packets_module.dissect(data, record.get("link") or 1):
        print("  %s  (bytes %d to %d)  %s"
              % (layer["name"], layer["start"], layer["start"] + layer["length"] - 1,
                 layer["summary"]))
        for field in layer.get("fields", []):
            print("      %-20s %s" % (field["name"] + ":", field["value"]))
            if field.get("note"):
                for line in report.wrap(field["note"], 58):
                    print("          %s" % line)
        if layer.get("text"):
            print("      readable text:")
            for line in layer["text"].splitlines()[:12]:
                print("          %s" % line[:70])
    print()
    print("  The bytes themselves")
    print("  " + "-" * 70)
    for line in packets_module.hexdump(data):
        print("  %04x  %-49s  %s" % (line["offset"], line["hex"], line["text"]))
    print()
    return 0


def follow_stream(log, number):
    """Everything both sides said in one conversation, in order."""
    from trafficanalyzer import packets as packets_module

    record = log.get(number)
    if record is None:
        print("There is no packet number %d." % number)
        return 2
    members = log.stream(number)
    entry = log.stream_list[record["stream"]]

    print()
    print("=" * 74)
    print("  Conversation %d: %s and %s" % (record["stream"],
                                            _pair(entry["a"], entry.get("a_port")),
                                            _pair(entry["b"], entry.get("b_port"))))
    print("=" * 74)
    print()
    print("  %s packets, %s bytes, over %.3f seconds."
          % ("{:,}".format(entry["packets"]), "{:,}".format(entry["bytes"]),
             max(entry["last"] - entry["first"], 0)))
    print()

    a_side = (entry["a"], entry.get("a_port"))
    for member in members[:200]:
        arrow = "->" if (member["src"], member.get("sport")) == a_side else "<-"
        print("  %-7d %s  %s" % (member["n"], arrow, packets_module.summary(member)))
        data, _note = log.frame_bytes(member["n"])
        if not data:
            continue
        for layer in packets_module.dissect(data, member.get("link") or 1):
            if layer["name"] == "Payload" and layer.get("text"):
                for line in layer["text"].splitlines()[:6]:
                    if line.strip():
                        print("              %s" % line[:66])
    if len(members) > 200:
        print("  ... and %d more packets in this conversation." % (len(members) - 200))
    print()
    return 0


def _pair(address, port):
    return "%s:%s" % (address, port) if port is not None else address


def command_browse(positional, options):
    """Load a capture and open the packet browser on it."""
    from trafficanalyzer import server

    if not positional:
        print("Which capture? Try: python3 traffic_analyzer.py browse attack.pcap")
        return 2
    path = positional[0]
    if not os.path.exists(path):
        print("No such file: %s" % path)
        return 2

    log, _stats = load_packets(path, options)
    if log is None:
        return 2
    if not len(log):
        print("Nothing usable in that capture, so there is nothing to browse.")
        return 1

    db_path = options.get("db") or store_module.DEFAULT_PATH
    port = int(options.get("port") or 8724)
    host = options.get("host") or "127.0.0.1"
    return server.serve(db_path, host=host, port=port, ui_path=options.get("ui"),
                        open_browser=bool(options.get("open")),
                        packet_log=log, landing="/packets")


def enrich_reputation(summary, options):
    """If a VirusTotal key is given, look up the flagged sources and only those.

    The key can come from --vt-key or, so it stays out of shell history, from the
    VT_API_KEY or VIRUSTOTAL_API_KEY environment variable. Without one, nothing
    here runs and the report is exactly as it was.
    """
    from trafficanalyzer import analyse, reputation

    def pick(option, *names):
        value = options.get(option)
        if value is True or not value:
            for name in names:
                if os.environ.get(name):
                    return os.environ[name]
            return ""
        return value

    keys = {
        "vt": pick("vt-key", "VT_API_KEY", "VIRUSTOTAL_API_KEY"),
        "abuseipdb": pick("abuseipdb-key", "ABUSEIPDB_API_KEY"),
        "greynoise": pick("greynoise-key", "GREYNOISE_API_KEY"),
    }
    # GreyNoise and the blocklists need no key at all, so the lookups are worth
    # doing whenever they are asked for, even with nothing configured. `--reputation`
    # is how you say "ask the free ones".
    wanted = bool(options.get("reputation")) or any(keys.values())
    if not wanted:
        return

    local = set(summary.get("local_ips") or ())

    def is_public(ip):
        return (not analyse.is_private(ip) and not analyse.is_loopback(ip)
                and ip not in local)

    sources = summary.get("sources") or []
    flagged = [r for r in sources
               if r.get("level") in ("critical", "high") and is_public(r["ip"])]
    if not flagged:
        print("  Reputation: no flagged public addresses to look up.")
        print()
        return

    # Each live lookup waits its turn, so checking a hundred flagged sources
    # would sit there for half an hour. In a flood the flagged sources are
    # usually the same botnet anyway, so the first handful already tell the
    # story. Check the busiest ones (sorted worst first) and say plainly when
    # more were flagged than were looked up.
    LOOKUP_CAP = 10
    extra = 0
    if len(flagged) > LOOKUP_CAP:
        extra = len(flagged) - LOOKUP_CAP
        flagged = flagged[:LOOKUP_CAP]

    db = database(options)
    checker = reputation.Checker(keys=keys, store=db, is_public=is_public)

    total = len(flagged)

    def progress(ip, n):
        sys.stdout.write("\r  Reputation: looking up %s (%d of %d)      " % (ip, n, total))
        sys.stdout.flush()

    print("  Reputation: crossing %d flagged address%s against several databases."
          % (total, "" if total == 1 else "es"))
    for name, note in checker.sources_asked():
        print("              %-14s %s" % (name, note))
    print("              Only the address is sent, never any traffic.")
    if extra:
        print("              %d more were flagged but not looked up, to stay inside the"
              % extra)
        print("              free limits.")
    results = checker.enrich([r["ip"] for r in flagged], progress=progress)
    sys.stdout.write("\r" + " " * 72 + "\r")

    for row in sources:
        found = results.get(row["ip"])
        if found:
            row["reputation"] = found
    coverage = checker.coverage()
    if extra:
        coverage = (coverage + ", " if coverage else "") + \
            "%d more flagged sources not looked up" % extra
    summary["reputation_coverage"] = coverage
    db.close()


def print_read_notes(stats):
    """Say what the file actually was, and mention anything that was dropped."""
    what = stats.format
    if stats.compressed:
        what += ", gzipped"
    links = ", ".join(sorted(set(
        capture.LINK_NAMES.get(lt, "link type %d" % lt) for lt in stats.link_types)))
    print("  Capture format:   %s over %s" % (what, links or "unknown"))
    if stats.frames != stats.used:
        dropped = stats.frames - stats.used
        print("  Frames not used:  %s of %s" % ("{:,}".format(dropped),
                                                "{:,}".format(stats.frames)))
        for reason, count in sorted(stats.skipped.items(), key=lambda kv: -kv[1])[:3]:
            print("                    %s: %s" % (reason, "{:,}".format(count)))
    if stats.truncated:
        print("  Note:             the file ends mid packet, so it was cut short when")
        print("                    it was saved. Everything up to that point was read.")
    if stats.names:
        print("  Hostnames:        %d carried inside the capture file" % len(stats.names))
    print()


def write_outputs(summary, options):
    if options.get("html"):
        report.render_html(summary, options["html"])
        print("  Dashboard written to %s" % options["html"])
    if options.get("json"):
        import json
        with open(options["json"], "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=1, default=str)
        print("  Data written to %s" % options["json"])


# ---------------------------------------------------------------------------
# Live capture in the terminal
# ---------------------------------------------------------------------------
def command_live(positional, options):
    from trafficanalyzer import live as live_module

    interface = positional[0] if positional else "any"
    try:
        seconds = parse_int_option(options, "seconds", 0, minimum=0)
        cooldown = parse_int_option(options, "cooldown", live_module.ALERT_REPEAT_SECONDS, minimum=0)
    except OptionError as exc:
        print(exc)
        return 2

    available = capture.list_interfaces()
    if available and interface != "any" and interface not in available:
        print("There is no interface called %s on this machine." % interface)
        print("Available: %s" % ", ".join(available))
        return 2

    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("Live capture needs administrator rights. Try:")
        print("  sudo python3 traffic_analyzer.py live %s" % interface)
        print()

    db = database(options) if options.get("save") else None
    log_path = options.get("log")
    jsonl_path = options.get("jsonl")

    # Say where the emails will go, or why they will not, before the capture
    # starts. Finding out afterwards that nothing was ever going to arrive is
    # the failure worth designing out.
    notifier, said = notify.from_options("traffic-analyzer", options)
    if said:
        print(said)
        print()

    summary = live_module.run_terminal(interface, seconds, store=db, log_path=log_path,
                                       notifier=notifier, jsonl_path=jsonl_path,
                                       alert_repeat=cooldown)
    if summary is None:
        if db:
            db.close()
        return 1

    report.print_report(summary)
    write_outputs(summary, options)
    if db:
        print("  Saved to %s" % (options.get("db") or store_module.DEFAULT_PATH))
        db.close()
    print()
    return 0


def command_replay(positional, options):
    from trafficanalyzer import live as live_module

    if not positional:
        print("Which file? Try: python3 traffic_analyzer.py replay attack.pcap --log alerts.log")
        return 2
    path = positional[0]
    if not os.path.exists(path):
        print("No such file: %s" % path)
        return 2

    try:
        cooldown = parse_int_option(options, "cooldown", live_module.ALERT_REPEAT_SECONDS, minimum=0)
        top = parse_int_option(options, "top", 12, minimum=1)
    except OptionError as exc:
        print(exc)
        return 2

    db = database(options) if options.get("save") else None
    notifier, said = notify.from_options("traffic-analyzer", options)
    if said:
        print(said)
        print()

    monitor = live_module.LiveMonitor(
        interface="replay",
        store=db,
        log_path=options.get("log"),
        jsonl_path=options.get("jsonl"),
        label="replay: " + os.path.basename(path),
        note=options.get("note", ""),
        include_loopback=bool(options.get("include-loopback")),
        include_docker=bool(options.get("include-docker")),
        find_public=False,
        notifier=notifier,
        alert_repeat=cooldown,
    )
    try:
        summary, stats = monitor.replay_file(path, realtime=bool(options.get("realtime")))
    except capture.CaptureError as exc:
        print("Could not read that capture: %s" % exc)
        if db:
            db.close()
        return 2

    if not monitor.packets_seen:
        print("\nNothing usable in that capture.")
        for line in report.wrap(stats.explain(), 72):
            print("  " + line)
        if db:
            db.close()
        return 1

    report.print_report(summary, show=top)
    print_read_notes(stats)
    write_outputs(summary, options)
    if options.get("log"):
        print("  Replayed %s packets; alert log written to %s"
              % ("{:,}".format(monitor.packets_seen), options["log"]))
    if options.get("jsonl"):
        print("  JSONL alerts written to %s" % options["jsonl"])
    if db:
        print("  Saved to %s" % (options.get("db") or store_module.DEFAULT_PATH))
        db.close()
    print()
    return 0



# ---------------------------------------------------------------------------
# Anglerfish SIEM connector
# ---------------------------------------------------------------------------
SIEM_LABEL = "anglerfish SIEM connector"
DEFAULT_ANGLERFISH_DIR = os.path.expanduser("~/grafana-loki/logs")


def _parse_since(options):
    if options.get("since"):
        raw = options["since"]
        try:
            return float(raw)
        except ValueError:
            pass
        for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                return time.mktime(time.strptime(raw, fmt))
            except ValueError:
                continue
        raise OptionError("--since expects a date like 2026-11-22 or unix seconds.")
    if options.get("days"):
        try:
            days = float(options["days"])
        except ValueError:
            raise OptionError("--days expects a number.")
        return time.time() - days * 86400.0
    return None


def save_siem_session(db, analyzer, alerts, label=SIEM_LABEL):
    """Write the Anglerfish analysis into the history database for the UI."""
    rows = analyzer.sources(alerts)
    summary = analyzer.summary(alerts=alerts, rows=rows, label=label)
    sid = db.replace_named_session(label, "siem", "Anglerfish events and sessions")
    payload_rows = []
    for row in rows:
        payload_rows.append(row)
    # details: store.detail is normally computed from the packet analyser, so
    # write SIEM details straight into the detail column afterwards.
    db.save_sources(sid, payload_rows, None)
    for row in payload_rows:
        detail = analyzer.detail(row["ip"], alerts)
        if detail:
            db.db.execute("UPDATE source SET detail=? WHERE session_id=? AND ip=?",
                          (json.dumps(detail, default=str), sid, row["ip"]))
    if alerts:
        db.add_alerts(sid, [(a["ts"], a["level"].lower(), a["rule"], a["ip"], a["message"])
                            for a in alerts])
    buckets = {}
    for a in alerts:
        hour = int(a["ts"] // 3600) * 3600
        b = buckets.setdefault(hour, [0, 0])
        b[0] += 1
        if a["level"] in ("CRITICAL", "HIGH"):
            b[1] += 1
    if buckets:
        db.save_buckets(sid, [(h, v[0], 0, v[1], 0) for h, v in sorted(buckets.items())])
    db.finish_session(sid, summary)
    db.db.commit()
    return sid, rows, summary


def command_anglerfish(positional, options):
    from trafficanalyzer import anglerfish as af

    folder = positional[0] if positional else DEFAULT_ANGLERFISH_DIR
    if os.path.isdir(folder):
        events = options.get("events") or os.path.join(folder, "events.jsonl")
        sessions = options.get("sessions") or os.path.join(folder, "sessions.jsonl")
    else:
        events = options.get("events") or (folder if "event" in os.path.basename(folder) else None)
        sessions = options.get("sessions") or (folder if "session" in os.path.basename(folder) else None)
    for path in (events, sessions):
        if path and not os.path.exists(path):
            print("No such file: %s" % path)
            return 2
    try:
        since = _parse_since(options)
        interval = parse_int_option(options, "interval", 30, minimum=1)
    except OptionError as exc:
        print(exc)
        return 2

    log_path = options.get("log")
    jsonl_path = options.get("jsonl") or options.get("alert-jsonl")
    min_level = (options.get("min-level") or "WATCH").upper()
    state_path = options.get("state")
    if state_path is None and (log_path or jsonl_path):
        base = log_path or jsonl_path
        state_path = base + ".anglerfish-state.json"
    writer = af.AlertWriter(log_path, jsonl_path, state_path, min_level=min_level)
    save = not options.get("no-save")
    db = store_module.Store(options.get("db") or store_module.DEFAULT_PATH) if save else None

    analyzer = af.AnglerfishAnalyzer(since=since)
    tails = af.load(analyzer, events, sessions)
    alerts = analyzer.alerts()
    fresh = writer.write(alerts)
    sid = None
    if db is not None:
        sid, rows, summary = save_siem_session(db, analyzer, alerts)

    by_rule = {}
    for a in alerts:
        by_rule.setdefault(a["rule"], {}).setdefault(a["level"], 0)
        by_rule[a["rule"]][a["level"]] += 1
    print("Anglerfish SIEM connector")
    print("  events read:    %s" % "{:,}".format(analyzer.events_read))
    print("  sessions read:  %s" % "{:,}".format(analyzer.sessions_read))
    print("  source addresses: %s" % "{:,}".format(len(analyzer.profiles)))
    if analyzer.first_ts:
        print("  time range:     %s to %s" % (
            time.strftime("%Y-%m-%d %H:%M", time.localtime(analyzer.first_ts)),
            time.strftime("%Y-%m-%d %H:%M", time.localtime(analyzer.last_ts))))
    print("  alerts:         %s" % "{:,}".format(len(alerts)))
    for rule in af.RULES:
        levels = by_rule.get(rule, {})
        print("    %-24s %6d   %s" % (rule, sum(levels.values()),
                                     ", ".join("%s %d" % (k.lower(), v)
                                               for k, v in sorted(levels.items()))))
    if log_path:
        print("  new alert lines written to %s: %d" % (log_path, len(fresh)))
    if jsonl_path:
        print("  JSONL alerts: %s" % jsonl_path)
    if sid is not None:
        print("  saved for the UI as session %d (%s)" % (sid, SIEM_LABEL))

    if not options.get("tail"):
        if db is not None:
            db.close()
        return 0

    print("  tailing for new records every %ds, Ctrl+C to stop" % interval)
    try:
        while True:
            time.sleep(interval)
            changed = False
            for kind, tail in tails:
                for rec in tail.read_new():
                    if rec is None:
                        analyzer.bad_lines += 1
                        continue
                    if kind == "sessions":
                        analyzer.add_session(rec)
                    else:
                        analyzer.add_event(rec)
                    changed = True
            if not changed:
                continue
            alerts = analyzer.alerts()
            fresh = writer.write(alerts)
            if db is not None:
                save_siem_session(db, analyzer, alerts)
            if fresh:
                print("  %s  %d new alerts" % (time.strftime("%H:%M:%S"), len(fresh)))
    except KeyboardInterrupt:
        pass
    if db is not None:
        db.close()
    return 0


# ---------------------------------------------------------------------------
# The browser view
# ---------------------------------------------------------------------------
def command_watch(options):
    from trafficanalyzer import server

    db_path = options.get("db") or store_module.DEFAULT_PATH
    try:
        port = parse_int_option(options, "port", 8724, minimum=1)
    except OptionError as exc:
        print(exc)
        return 2
    host = options.get("host") or "127.0.0.1"

    interface = options.get("live")
    if interface is True:
        interface = "any"

    notifier, said = notify.from_options("traffic-analyzer", options)
    if said:
        print(said)

    monitor = None
    if interface:
        # Start capturing straight away rather than making them click a button.
        from trafficanalyzer import live as live_module
        monitor = live_module.LiveMonitor(interface,
                                          store=store_module.Store(db_path),
                                          log_path=options.get("log"),
                                          notifier=notifier,
                                          keep_packets=True)
        monitor.start_background()
        time.sleep(0.5)
        if monitor.error:
            print(monitor.error)
            return 2
        print("Live capture running on %s." % interface)

    return server.serve(db_path, host=host, port=port,
                        ui_path=options.get("ui"),
                        open_browser=bool(options.get("open")),
                        monitor=monitor, notifier=notifier)


# ---------------------------------------------------------------------------
# Looking at what was recorded before
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Websites and certificates
# ---------------------------------------------------------------------------
def command_sites(positional, options):
    from trafficanalyzer import services

    if options.get("history"):
        db = database(options)
        host = services.tidy(options["history"] if isinstance(options["history"], str)
                             else (positional[0] if positional else ""))
        rows = db.check_history(host)
        db.close()
        if not rows:
            print("Nothing recorded for %s yet." % host)
            return 1
        print()
        print("  %-20s %-11s %-9s %-8s %s" % ("WHEN", "STATE", "ANSWERED", "CERT", "HEADLINE"))
        print("  " + "-" * 72)
        for row in rows:
            print("  %-20s %-11s %-9s %-8s %s"
                  % (time.strftime("%d %b %H:%M", time.localtime(row["checked_at"])),
                     row["level"], row["status"] or "-",
                     ("%dd" % row["cert_days"]) if row["cert_days"] is not None else "-",
                     row["headline"]))
        print()
        return 0

    hosts = services.load_hosts(positional)
    if not hosts:
        print("Which sites? Try: python3 traffic_analyzer.py sites shop.example.com")
        print("Or put one hostname per line in a file and pass the file.")
        return 2

    print()
    print("  Checking %d site%s. This asks each one for its front page, the same as a browser."
          % (len(hosts), "" if len(hosts) == 1 else "s"))
    print()

    results = services.check_all(hosts)
    worst = {"critical": 0, "high": 0, "watch": 0, "normal": 0}

    for result in results:
        worst[result["level"]] = worst.get(result["level"], 0) + 1
        print("  %s  %s" % (report.paint("%-11s" % result["level"].upper(), result["level"]),
                            result["host"]))
        for note in result["notes"]:
            if not note:
                continue
            for index, line in enumerate(report.wrap(note, 66)):
                print("      %s%s" % ("- " if index == 0 else "  ", line))
        print()

    trouble = worst["critical"] + worst["high"]
    if trouble:
        print("  %d of %d need attention." % (trouble, len(results)))
    else:
        print("  All %d fine." % len(results))

    if options.get("save"):
        db = database(options)
        db.save_checks(results)
        db.close()
        print("  Saved to %s" % (options.get("db") or store_module.DEFAULT_PATH))
    if options.get("notify"):
        notify_sites(results, options)
    print()
    return 1 if trouble else 0


def notify_sites(results, options):
    """Email about sites that are down, or whose certificate is going.

    One message for all of them, because five sites behind the same failing
    server is one problem and five emails about it is one problem too many.

    A site that is merely slow does not email. That is worth knowing at nine in
    the morning, not at three, and the report on screen already says it. Only
    the two things a customer would notice get you woken up: the site is not
    answering, or the browser is telling visitors it is dangerous.
    """
    notifier, said = notify.from_options("traffic-analyzer", options)
    if said:
        print(said)
    if not notifier.available:
        print()
        return

    worth_saying = []
    for result in results:
        if result["level"] not in ("critical", "high"):
            continue
        # A certificate with three weeks left does not need a daily reminder.
        # A site that is down right now does. The headline is part of the key,
        # so a site that gets worse emails again straight away rather than
        # waiting out the quiet period it earned while it was merely expiring.
        gap = 6 * 3600 if result["level"] == "critical" else 24 * 3600
        if notifier.allow("site:%s:%s" % (result["host"], result["headline"]), gap):
            worth_saying.append(result)

    if not worth_saying:
        print("  Nothing emailed: these were all in the last notification.")
        print()
        return

    lines = []
    for result in worth_saying:
        lines.append("%s  %s" % (result["level"].upper(), result["host"]))
        lines.append("  %s" % result["headline"])
        for note in result["notes"]:
            if not note:
                continue
            for index, line in enumerate(report.wrap(note, 68)):
                lines.append("    %s%s" % ("- " if index == 0 else "  ", line))
        lines.append("")
    lines.append("Checked the way a browser checks: asked each site for its front")
    lines.append("page and read the certificate it presented. Nothing was scanned.")

    if len(worth_saying) == 1:
        subject = "%s: %s" % (worth_saying[0]["host"],
                              worth_saying[0]["headline"].lower())
    else:
        subject = "%d sites need attention" % len(worth_saying)

    print("  %s" % notifier.send(subject, lines).detail)


def command_sessions(options):
    db = database(options)
    sessions = db.sessions()
    if not sessions:
        print("Nothing recorded yet. Add --save when you read a capture, or run:")
        print("  sudo python3 traffic_analyzer.py live any --save --seconds 60")
        db.close()
        return 0

    print()
    print("  %-4s %-11s %-26s %-11s %-9s %-8s %s"
          % ("ID", "WHEN", "WHAT", "PACKETS", "SOURCES", "HOSTILE", "STATE"))
    print("  " + "-" * 84)
    for record in sessions:
        when = time.strftime("%d %b %H:%M", time.localtime(record["created_at"]))
        state = "running" if record["running"] else "finished"
        print("  %-4d %-11s %-26s %-11s %-9s %-8s %s"
              % (record["id"], when, record["label"][:26],
                 "{:,}".format(record["packets"] or 0),
                 "{:,}".format(record["sources"] or 0),
                 "{:,}".format(record["hostile"] or 0), state))
    print()
    print("  Look at one with:  python3 traffic_analyzer.py show <id>")
    print("  Or in the browser: python3 traffic_analyzer.py watch")
    print()
    db.close()
    return 0


def command_show(positional, options):
    if not positional:
        print("Which session? Run: python3 traffic_analyzer.py sessions")
        return 2
    db = database(options)
    try:
        record = db.session(int(positional[0]))
    except ValueError:
        print("Session ids are numbers.")
        db.close()
        return 2
    if record is None:
        print("No session with that id.")
        db.close()
        return 2

    summary = record["summary"]
    if not summary:
        print("That session has no saved report. It may still be running.")
        db.close()
        return 1
    report.print_report(summary, show=int(options.get("top", 12) or 12))
    write_outputs(summary, options)
    db.close()
    print()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        sys.exit(130)
