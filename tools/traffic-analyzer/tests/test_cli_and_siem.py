"""
Tests for CLI option parsing, detection/SIEM rule classification, malformed
packet handling, live/replay alert logging, and Promtail regex compatibility.

    python3 tests/test_cli_and_siem.py
    python3 -m unittest discover -s tests -v
"""

import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import traffic_analyzer as cli
from trafficanalyzer import analyse, capture, live

# Exact regex used by the anglerfish-siem Promtail config (promtail/config.yml)
PROMTAIL_ALERT_RE = re.compile(
    r"^(?P<logged_at>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?:(?P<level>CRITICAL|HIGH|WATCH|NORMAL)\s+"
    r"(?P<rule>[A-Z0-9._-]+)\s+"
    r"(?P<ip>\S+)\s+"
    r"(?P<message>.*))?.*$"
)
PROMTAIL_STRICT_ALERT_RE = re.compile(
    r"^(?P<logged_at>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<level>CRITICAL|HIGH|WATCH|NORMAL)\s+"
    r"(?P<rule>[A-Z0-9._-]+)\s+"
    r"(?P<ip>\S+)\s+"
    r"(?P<message>.+)$"
)


def _ipv4_tcp(src="198.51.100.5", dst="203.0.113.10", sport=40000, dport=80, flags=0x02, size=60):
    return {
        "src": src, "dst": dst, "proto": 6, "ttl": 64, "size": size,
        "sport": sport, "dport": dport, "flags": flags, "family": 4,
    }


def _ipv4_udp(src="198.51.100.9", dst="203.0.113.10", sport=53000, dport=53, size=180):
    return {
        "src": src, "dst": dst, "proto": 17, "ttl": 64, "size": size,
        "sport": sport, "dport": dport, "flags": 0, "family": 4,
    }


def _build_ipv4_udp_bytes(src_ip, dst_ip, sport, dport):
    src = bytes(int(x) for x in src_ip.split("."))
    dst = bytes(int(x) for x in dst_ip.split("."))
    udp = struct.pack("!HHHH", sport, dport, 12, 0) + b"test"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, src, dst)
    return ip + udp


class TestOptionParsing(unittest.TestCase):
    def test_optional_live_without_value(self):
        opts, pos = cli.parse_options(["watch", "--live", "--port", "9000"])
        self.assertEqual(pos, ["watch"])
        self.assertIs(opts["live"], True)
        self.assertEqual(opts["port"], "9000")

    def test_optional_live_with_interface(self):
        opts, pos = cli.parse_options(["watch", "--live", "eth0", "--port=9001"])
        self.assertEqual(pos, ["watch"])
        self.assertEqual(opts["live"], "eth0")
        self.assertEqual(opts["port"], "9001")

    def test_equals_syntax(self):
        opts, pos = cli.parse_options(["replay", "a.pcap", "--log=/tmp/x.log", "--cooldown=60"])
        self.assertEqual(pos, ["replay", "a.pcap"])
        self.assertEqual(opts["log"], "/tmp/x.log")
        self.assertEqual(opts["cooldown"], "60")

    def test_unknown_flag_rejected(self):
        with self.assertRaises(cli.OptionError):
            cli.parse_options(["samples/attack.pcap", "--bogus-flag"])

    def test_missing_required_value_rejected(self):
        with self.assertRaises(cli.OptionError):
            cli.parse_options(["samples/attack.pcap", "--log"])
        with self.assertRaises(cli.OptionError):
            cli.parse_options(["samples/attack.pcap", "--log", "--save"])

    def test_parse_int_option_validation(self):
        self.assertEqual(cli.parse_int_option({"seconds": "30"}, "seconds", 0, minimum=0), 30)
        with self.assertRaises(cli.OptionError):
            cli.parse_int_option({"seconds": "abc"}, "seconds", 0, minimum=0)
        with self.assertRaises(cli.OptionError):
            cli.parse_int_option({"seconds": "-5"}, "seconds", 0, minimum=0)


class TestDetectionAndRules(unittest.TestCase):
    def test_port_scan_with_rare_ack_not_downgraded(self):
        a = analyse.Analyzer()
        for i in range(25):
            a.ingest(1000.0 + i * 0.05, _ipv4_tcp(dport=100 + i, flags=0x02))
        # Target replies a few times and scanner completes 1 handshake
        for i in range(5):
            a.ingest(1001.5 + i * 0.05, _ipv4_tcp(src="203.0.113.10", dst="198.51.100.5", sport=100, dport=40000, flags=0x12))
        a.ingest(1002.0, _ipv4_tcp(dport=100, flags=0x10))
        row = next(r for r in a.rows() if r["ip"] == "198.51.100.5")
        self.assertTrue(row["scan"])
        self.assertIn(row["level"], ("high", "critical"))
        rule, _ = analyse.rule_for(row)
        self.assertEqual(rule, "FLOOD.SCAN.PORTSWEEP")

    def test_established_multiport_client_not_flagged_as_scan(self):
        a = analyse.Analyzer()
        for i in range(20):
            a.ingest(1000.0 + i * 0.2, _ipv4_tcp(dport=8000 + i, flags=0x02))
            a.ingest(1000.05 + i * 0.2, _ipv4_tcp(dport=8000 + i, flags=0x10))
            a.ingest(1000.1 + i * 0.2, _ipv4_tcp(src="203.0.113.10", dst="198.51.100.5", sport=8000 + i, dport=40000, flags=0x10))
        row = next(r for r in a.rows() if r["ip"] == "198.51.100.5")
        self.assertFalse(row["scan"])
        self.assertEqual(row["level"], "normal")

    def test_dns_tunnel_rule(self):
        a = analyse.Analyzer()
        for i in range(90):
            a.ingest(1000.0 + i * 0.1, _ipv4_udp(dport=53, size=180))
        row = next(r for r in a.rows() if r["ip"] == "198.51.100.9")
        self.assertIn(row["level"], ("high", "critical"))
        rule, _ = analyse.rule_for(row)
        self.assertEqual(rule, "EXFIL.DNS.TUNNEL")

    def test_admin_brute_force_rule(self):
        a = analyse.Analyzer()
        for i in range(30):
            a.ingest(1000.0 + i * 0.5, _ipv4_tcp(src="198.51.100.22", dport=22, flags=0x02))
            a.ingest(1000.1 + i * 0.5, _ipv4_tcp(src="198.51.100.22", dport=22, flags=0x10))
            a.ingest(1000.15 + i * 0.5, _ipv4_tcp(src="203.0.113.10", dst="198.51.100.22", sport=22, dport=40000, flags=0x12))
        row = next(r for r in a.rows() if r["ip"] == "198.51.100.22")
        self.assertIn(row["level"], ("high", "critical"))
        rule, _ = analyse.rule_for(row)
        self.assertEqual(rule, "BRUTE.ADMIN.LOGIN")


class TestMalformedAndLinkParsing(unittest.TestCase):
    def test_bounds_guards(self):
        stats = capture.ReadStats()
        self.assertIsNone(capture.parse_frame(b"", 0, 0, capture.LINK_ETHERNET, stats))
        self.assertIsNone(capture.parse_frame(b"\x00" * 10, -1, 10, capture.LINK_ETHERNET, stats))
        self.assertIsNone(capture.parse_frame(b"\x00" * 10, 20, 10, capture.LINK_ETHERNET, stats))
        self.assertIsNone(capture.parse_frame(b"\x00" * 10, 0, 50, capture.LINK_ETHERNET, stats))

    def test_pppoe_ipv4_decoding(self):
        stats = capture.ReadStats()
        ip_payload = _build_ipv4_udp_bytes("198.51.100.1", "203.0.113.10", 12345, 53)
        pppoe_hdr = struct.pack("!BBHHH", 0x11, 0x00, 1, len(ip_payload) + 2, 0x0021)
        pkt = capture.parse_frame(pppoe_hdr + ip_payload, 0, len(pppoe_hdr) + len(ip_payload),
                                  capture.LINK_PPP_ETHER, stats)
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt["src"], "198.51.100.1")
        self.assertEqual(pkt["dport"], 53)
        self.assertIsNone(capture.parse_frame(b"\x11\x00", 0, 2, capture.LINK_PPP_ETHER, stats))

    def test_sll_vlan_decoding(self):
        stats = capture.ReadStats()
        ip_payload = _build_ipv4_udp_bytes("198.51.100.2", "203.0.113.10", 5555, 80)
        sll_hdr = b"\x00" * 14 + struct.pack("!H", 0x8100) + struct.pack("!HH", 100, 0x0800)
        pkt = capture.parse_frame(sll_hdr + ip_payload, 0, len(sll_hdr) + len(ip_payload),
                                  capture.LINK_SLL, stats)
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt["src"], "198.51.100.2")
        self.assertEqual(pkt["dport"], 80)

    def test_hatype_mapping(self):
        self.assertEqual(capture.link_type_for_hatype(1), capture.LINK_ETHERNET)
        self.assertEqual(capture.link_type_for_hatype(65534), capture.LINK_RAW_101)
        self.assertEqual(capture.link_type_for_hatype(519), capture.LINK_RAW_101)


class TestReplayAndPromtailCompatibility(unittest.TestCase):
    def test_replay_attack_pcap_and_promtail_regex(self):
        pcap = os.path.join(ROOT, "samples", "attack.pcap")
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "alerts.log")
            jsonl_path = os.path.join(tmp, "alerts.jsonl")
            mon = live.LiveMonitor("replay", log_path=log_path, jsonl_path=jsonl_path,
                                   find_public=False, alert_repeat=300)
            summary, stats = mon.replay_file(pcap)
            self.assertEqual(summary["total_packets"], 16470)
            self.assertEqual(summary["hostile_sources"], 146)

            with open(log_path, "r", encoding="utf-8") as fh:
                lines = [l.rstrip("\n") for l in fh if l.strip()]
            self.assertEqual(len(lines), 148)  # 1 start + 146 alerts + 1 stop
            alert_lines = lines[1:-1]
            for line in lines:
                self.assertIsNotNone(PROMTAIL_ALERT_RE.match(line), f"Promtail regex failed on: {line}")
            for line in alert_lines:
                m = PROMTAIL_STRICT_ALERT_RE.match(line)
                self.assertIsNotNone(m, f"Strict alert regex failed on: {line}")
                self.assertIn(m.group("level"), ("CRITICAL", "HIGH"))

            with open(jsonl_path, "r", encoding="utf-8") as fh:
                records = [json.loads(l) for l in fh if l.strip()]
            self.assertEqual(len(records), 146)
            self.assertIn("rule", records[0])
            self.assertIn("ip", records[0])

    def test_alert_cooldown(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "cool.log")
            mon = live.LiveMonitor("test", log_path=log_path, find_public=False, alert_repeat=300)
            for i in range(60):
                mon.analyzer.ingest(1000.0 + i * 0.01, _ipv4_tcp(src="198.51.100.77", dport=80, flags=0x02))
            mon.flush()
            mon.flush()  # second flush within cooldown must not duplicate
            with open(log_path, "r", encoding="utf-8") as fh:
                lines = [l for l in fh if "198.51.100.77" in l]
            self.assertEqual(len(lines), 1)

    def test_cli_subcommands_end_to_end(self):
        script = os.path.join(ROOT, "traffic_analyzer.py")
        pcap = os.path.join(ROOT, "samples", "attack.pcap")
        with tempfile.TemporaryDirectory() as tmp:
            log1 = os.path.join(tmp, "file.log")
            jsonl1 = os.path.join(tmp, "file.jsonl")
            r1 = subprocess.run([sys.executable, script, pcap, "--log", log1, "--jsonl", jsonl1],
                                capture_output=True, text=True)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            with open(log1, "r", encoding="utf-8") as fh:
                file_alerts = [l.rstrip("\n") for l in fh if l.strip()]
            self.assertEqual(len(file_alerts), 146)
            for line in file_alerts:
                self.assertIsNotNone(PROMTAIL_STRICT_ALERT_RE.match(line))

            log2 = os.path.join(tmp, "replay.log")
            r2 = subprocess.run([sys.executable, script, "replay", pcap, "--log", log2],
                                capture_output=True, text=True)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertTrue(os.path.exists(log2))

            r_bad_opt = subprocess.run([sys.executable, script, pcap, "--nope"],
                                       capture_output=True, text=True)
            self.assertEqual(r_bad_opt.returncode, 2)

            r_bad_int = subprocess.run([sys.executable, script, "live", "any", "--seconds", "abc"],
                                       capture_output=True, text=True)
            self.assertEqual(r_bad_int.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
