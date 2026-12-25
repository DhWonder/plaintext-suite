#!/usr/bin/env python3
"""Tests for the SIEM connector overhaul.

  - Anglerfish log rules (cookie reuse, IMDS, fake shell, loot, cred spray)
  - tightened C2.BEACON.PERIODIC (no Loki/Grafana, Promtail, NTP, SSDP alerts)
  - honeypot ports, handshake accounting, sensitive path probes
  - rule_for respecting severity, amplification requiring large replies
  - zone / direction, docker chatter exclusion
  - numeric IP sorting and zone/rule filters in the store
  - alert log format compatible with the Promtail regex
"""

import json
import os
import re
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from trafficanalyzer import analyse, anglerfish, capture, live, store  # noqa: E402

PROMTAIL_RE = re.compile(
    r'^(?P<logged_at>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+'
    r'(?:(?P<level>CRITICAL|HIGH|WATCH|NORMAL)\s+(?P<rule>[A-Z0-9._-]+)\s+'
    r'(?P<ip>\S+)\s+(?P<message>.*))?.*$')

HOST = "192.168.1.10"
LOCAL = {HOST, "172.17.0.1", "127.0.0.1"}
DOCKER_NETS = [analyse.ipaddress.ip_network("172.28.0.0/16"),
               analyse.ipaddress.ip_network("172.17.0.0/16")]


def _ip4(s):
    return bytes(int(x) for x in s.split("."))


def frame(src, dst, sport, dport, flags, proto=6, payload=b""):
    eth = b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00"
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, flags, 65535, 0, 0) + payload
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0x4000, 64, proto, 0,
                      _ip4(src), _ip4(dst))
    return eth + iph + l4


def write_pcap(path, packets):
    packets = sorted(packets, key=lambda item: item[0])
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, data in packets:
            sec = int(ts)
            fh.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)),
                                 len(data), len(data)) + data)


def analyze(packets, local=LOCAL):
    tmp = tempfile.mkdtemp()
    try:
        path = os.path.join(tmp, "t.pcap")
        write_pcap(path, packets)
        a = analyse.Analyzer(local_ips=set(local), docker_networks=DOCKER_NETS)
        stats = capture.ReadStats()
        for p in capture.read_packets(path, stats):
            a.ingest(p["ts"], p)
        return a, {r["ip"]: r for r in a.rows()}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def completed(t, client, server, cport, sport, payload=b""):
    out = [(t, frame(client, server, cport, sport, 0x02)),
           (t + 0.01, frame(server, client, sport, cport, 0x12)),
           (t + 0.02, frame(client, server, cport, sport, 0x10))]
    if payload:
        out.append((t + 0.03, frame(client, server, cport, sport, 0x18, payload=payload)))
    return out


class TestBeaconTightened(unittest.TestCase):
    def test_loki_replies_to_grafana_not_beacon(self):
        pk = []
        t = 1000.0
        for i in range(400):
            sp = 38000 + (i % 20)
            pk.append((t, frame("172.28.0.4", "172.28.0.2", sp, 3100, 0x18, payload=b"GET /loki")))
            pk.append((t + 0.005, frame("172.28.0.2", "172.28.0.4", 3100, sp, 0x18, payload=b"HTTP/1.1 200" * 20)))
            t += 0.25
        _, rows = analyze(pk)
        self.assertFalse([r for r in rows.values() if r["beacon"]])
        self.assertFalse([r for r in rows.values() if r["level"] in ("high", "critical")])

    def test_promtail_push_not_beacon(self):
        pk = []
        t = 1000.0
        for i in range(120):
            sp = 39000 + (i % 5)
            pk.append((t, frame("172.28.0.5", "172.28.0.2", sp, 3100, 0x18, payload=b"POST /push")))
            pk.append((t + 0.002, frame("172.28.0.2", "172.28.0.5", 3100, sp, 0x10)))
            t += 1.0
        _, rows = analyze(pk)
        self.assertFalse([r for r in rows.values() if r["beacon"]])

    def test_ntp_sync_not_beacon(self):
        pk = []
        t = 1000.0
        for i in range(12):
            pk.append((t, frame(HOST, "216.239.35.0", 45000, 123, 0, proto=17, payload=b"\x1b" + b"\0" * 47)))
            pk.append((t + 0.05, frame("216.239.35.0", HOST, 123, 45000, 0, proto=17, payload=b"\x1c" + b"\0" * 47)))
            t += 64
        _, rows = analyze(pk)
        self.assertFalse([r for r in rows.values() if r["beacon"]], rows)
        for r in rows.values():
            self.assertEqual(r["level"], "normal")
            self.assertEqual(analyse.rule_for(r)[0], "TRAFFIC.OBSERVED")

    def test_xiaomi_ssdp_not_beacon(self):
        pk = [(1000.0 + i * 10, frame("192.168.1.40", "239.255.255.250", 1900, 1900, 0,
                                      proto=17, payload=b"NOTIFY * HTTP/1.1\r\n" * 6))
              for i in range(30)]
        _, rows = analyze(pk)
        r = rows["192.168.1.40"]
        self.assertFalse(r["beacon"])
        self.assertEqual(r["level"], "normal")
        self.assertEqual(r["zone"], "lan")

    def test_browser_polling_grafana_not_beacon(self):
        pk = []
        t = 1000.0
        for i in range(100):
            pk += completed(t, HOST, "172.28.0.3", 41000 + i, 3000)
            t += 5
        _, rows = analyze(pk)
        self.assertFalse([r for r in rows.values() if r["beacon"]])

    def test_lan_host_beacon_to_external_service_still_found(self):
        pk = []
        for i in range(30):
            pk += completed(1000.0 + i * 10.0, "10.0.0.50", "198.51.100.200", 40000 + i, 443)
        _, rows = analyze(pk)
        r = rows["10.0.0.50"]
        self.assertTrue(r["beacon"])
        self.assertEqual(analyse.rule_for(r)[0], "C2.BEACON.PERIODIC")
        self.assertEqual(r["direction"], "outbound")

    def test_local_host_beacon_flagged_in_live_mode(self):
        pk = []
        for i in range(30):
            pk += completed(1000.0 + i * 10.0, HOST, "198.51.100.200", 40000 + i, 443)
        _, rows = analyze(pk)
        self.assertTrue(rows[HOST]["beacon"])
        self.assertEqual(rows[HOST]["level"], "high")

    def test_beacon_does_not_override_bruteforce(self):
        pk = []
        for i in range(60):
            pk += completed(1000.0 + i * 3.0, "135.26.116.41", "10.0.0.20", 30000 + i, 2323,
                            payload=b"root\r\n123456\r\n")
        _, rows = analyze(pk)
        r = rows["135.26.116.41"]
        self.assertFalse(r["beacon"])
        self.assertEqual(r["level"], "high")
        self.assertEqual(analyse.rule_for(r)[0], "BRUTE.ADMIN.LOGIN")


class TestProbeScoring(unittest.TestCase):
    def test_synack_is_not_counted_as_ack(self):
        a = analyse.Analyzer()
        a.ingest(1.0, {"src": "203.0.113.1", "dst": "10.0.0.1", "proto": 6, "sport": 80,
                       "dport": 5000, "flags": 0x12, "size": 60, "ttl": 64})
        s = a.sources["203.0.113.1"]
        self.assertEqual(s["ack"], 0)
        self.assertEqual(s["synack"], 1)

    def test_env_probes_on_8080_not_normal(self):
        pk = []
        for i in range(40):
            pk += completed(1000.0 + i * 2, "198.51.100.9", "10.0.0.20", 31000 + i, 8080,
                            payload=b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        _, rows = analyze(pk)
        r = rows["198.51.100.9"]
        self.assertEqual(r["probes"], 40)
        self.assertEqual(r["level"], "high")
        self.assertEqual(analyse.rule_for(r)[0], "RECON.LOOT.CHAIN")

    def test_honeypot_ports_known(self):
        for port in (2323, 2222, 2121):
            self.assertIn(port, analyse.LOGIN_PORTS)
        for port in (8080, 8443, 2525):
            self.assertIn(port, analyse.HONEYPOT_WEB_PORTS)

    def test_http_path_parsed(self):
        data = frame("198.51.100.9", "10.0.0.2", 1234, 80, 0x18,
                     payload=b"GET /.git/config?x=1 HTTP/1.1\r\nHost: a\r\n\r\n")
        p = capture.parse_frame(data, 0, len(data), capture.LINK_ETHERNET, capture.ReadStats())
        self.assertEqual(p.get("http_path"), "/.git/config")


class TestRulesAndAmplification(unittest.TestCase):
    def test_rule_for_respects_level(self):
        pk = []
        t = 1000.0
        for i in range(40):
            q = b"\x12\x34\x01\x00" + b"\0" * 20
            pk.append((t, frame(HOST, "8.8.8.8", 40000 + i, 53, 0, proto=17, payload=q)))
            pk.append((t + 0.02, frame("8.8.8.8", HOST, 53, 40000 + i, 0, proto=17, payload=q + b"\0" * 16)))
            t += 1.5
        _, rows = analyze(pk)
        r = rows["8.8.8.8"]
        self.assertEqual(r["level"], "normal")
        self.assertEqual(analyse.rule_for(r)[0], "TRAFFIC.OBSERVED")
        self.assertEqual(analyse.rule_for(rows[HOST])[0], "TRAFFIC.OBSERVED")

    def test_small_unsolicited_dns_not_amplification(self):
        a = analyse.Analyzer()
        for i in range(10):
            a.ingest(1000.0 + i, {"src": "203.0.113.53", "dst": HOST, "proto": 17, "sport": 53,
                                  "dport": 40000, "flags": 0, "size": 90, "ttl": 50})
        r = {x["ip"]: x for x in a.rows()}["203.0.113.53"]
        self.assertFalse(r["amplified"])
        self.assertNotIn(r["level"], ("high", "critical"))

    def test_large_dns_replies_are_amplification(self):
        a = analyse.Analyzer()
        for i in range(50):
            a.ingest(1000.0 + i * 0.01, {"src": "203.0.113.53", "dst": HOST, "proto": 17, "sport": 53,
                                         "dport": 40000, "flags": 0, "size": 1400, "ttl": 50})
        r = {x["ip"]: x for x in a.rows()}["203.0.113.53"]
        self.assertTrue(r["amplified"])
        self.assertIn(r["level"], ("high", "critical"))
        self.assertEqual(analyse.rule_for(r)[0], "FLOOD.AMP.DNS")


class TestZones(unittest.TestCase):
    def test_zone_classification(self):
        analyse.set_docker_networks(DOCKER_NETS)
        self.assertEqual(analyse.zone_of(HOST, LOCAL), "local")
        self.assertEqual(analyse.zone_of("127.0.0.1", LOCAL), "local")
        self.assertEqual(analyse.zone_of("172.28.0.2", LOCAL), "docker")
        self.assertEqual(analyse.zone_of("192.168.1.40", LOCAL), "lan")
        self.assertEqual(analyse.zone_of("10.0.0.20", LOCAL), "lan")
        self.assertEqual(analyse.zone_of("8.8.8.8", LOCAL), "external")

    def test_direction(self):
        self.assertEqual(analyse.direction_of("external", {"local"}), "inbound")
        self.assertEqual(analyse.direction_of("local", {"external"}), "outbound")
        self.assertEqual(analyse.direction_of("docker", {"docker"}), "internal")
        self.assertEqual(analyse.direction_of("lan", {"lan"}), "internal")

    def test_docker_internal_dropped_when_asked(self):
        a = analyse.Analyzer(local_ips=LOCAL, docker_networks=DOCKER_NETS, drop_docker_internal=True)
        base = {"proto": 6, "sport": 40000, "dport": 3100, "flags": 0x18, "size": 100, "ttl": 64}
        a.ingest(1.0, dict(base, src="172.28.0.4", dst="172.28.0.2"))
        a.ingest(1.1, dict(base, src="8.8.4.4", dst=HOST))
        self.assertEqual(a.dropped_docker_internal, 1)
        self.assertEqual(a.total_packets, 1)

    def test_live_any_drops_docker_by_default(self):
        m = live.LiveMonitor(interface="any", find_public=False)
        self.assertTrue(m.analyzer.drop_docker_internal)
        m2 = live.LiveMonitor(interface="wlp8s0", find_public=False)
        self.assertFalse(m2.analyzer.drop_docker_internal)


def _session(sid, ip, started, **kw):
    s = {"id": sid, "peer_ip": ip, "started": started, "protocol": "http", "service": "http",
         "events": [], "credentials": [], "bait_events": [], "first_bytes": "",
         "tags": ["actor:mass_scanner"], "actor_class": "mass_scanner", "intent": "multi_service",
         "network": "cloud", "local_port": 8080}
    s.update(kw)
    return s


class TestAnglerfishRules(unittest.TestCase):
    def build(self):
        a = anglerfish.AnglerfishAnalyzer()
        t = 1797600000.0
        # cookie reuse across 4 IPs, with a truncated copy
        for i, ip in enumerate(["45.1.1.1", "45.1.1.2", "45.1.1.3", "45.1.1.4"]):
            a.add_session(_session("c%d" % i, ip, t + i, http_cookie="LFSESSID=a0ddd9e88dd6896e9690a113541be699",
                                   first_bytes="GET /staff/dashboard.php HTTP/1.1\r\n"))
        a.add_session(_session("c9", "45.1.1.5", t + 9, http_cookie="LFSESSID=a0ddd9e88dd6896e9690"))
        # cookie used by one IP only
        a.add_session(_session("c8", "45.9.9.9", t + 10, http_cookie="LFSESSID=41ad2ee2754e0be2260428875b22f0fb"))
        # IMDS
        a.add_session(_session("i1", "34.58.195.92", t + 20,
                               first_bytes="GET /fetch?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n"))
        a.add_event({"ts": t + 20, "event": "http", "service": "http", "src_ip": "34.58.195.92",
                     "session_id": "i1", "http_path": "/fetch",
                     "http_query": "url=http://169.254.169.254/latest/meta-data/"})
        # fake shell
        a.add_session(_session("s1", "45.81.5.53", t + 30, bait_events=[
            {"kind": "fake_shell", "path": "/staff/admin/term.php", "cmd": "id", "at": t + 31},
            {"kind": "fake_shell", "path": "/staff/admin/term.php", "cmd": "cat /var/www/html/.env", "at": t + 32}]))
        # loot chain with downloads
        a.add_session(_session("l1", "203.0.113.77", t + 40, first_bytes="GET /.env HTTP/1.1\r\n",
                               bait_events=[{"kind": "bait_bak_download", "path": "/uploads/tmp/portal-config.bak"}]))
        a.add_event({"ts": t + 41, "event": "http", "service": "http", "src_ip": "203.0.113.77",
                     "session_id": "l2", "http_path": "/.git/config"})
        # single loot probe
        a.add_event({"ts": t + 50, "event": "http", "service": "http", "src_ip": "203.0.113.78",
                     "session_id": "l3", "http_path": "/.env"})
        # cred spray
        for i in range(60):
            a.add_event({"ts": t + 60 + i, "event": "auth", "service": "telnet", "src_ip": "109.57.97.247",
                         "session_id": "b%d" % i, "username": "root", "password": "p%d" % i, "auth_ok": False})
        # the same attempts recorded again in sessions must not double count
        for i in range(60):
            a.add_session(_session("b%d" % i, "109.57.97.247", t + 60 + i, protocol="telnet",
                                   service="telnet", local_port=2323,
                                   credentials=[{"username": "root", "password": "p%d" % i, "service": "telnet"}]))
        for i in range(3):
            a.add_event({"ts": t + 200 + i, "event": "auth", "service": "ssh", "src_ip": "198.51.100.3",
                         "session_id": "q%d" % i, "username": "root", "password": "x", "auth_ok": False})
        return a

    def rules_for(self, alerts, ip):
        return sorted(a["rule"] for a in alerts if a["ip"] == ip)

    def test_cookie_reuse(self):
        alerts = self.build().alerts()
        reuse = [a for a in alerts if a["rule"] == "SESSION.COOKIE.REUSE"]
        self.assertEqual(sorted(a["ip"] for a in reuse),
                         ["45.1.1.1", "45.1.1.2", "45.1.1.3", "45.1.1.4", "45.1.1.5"])
        self.assertTrue(all(a["cookie_ip_count"] == 5 for a in reuse))
        self.assertNotIn("45.9.9.9", [a["ip"] for a in reuse])

    def test_imds_once_per_session(self):
        alerts = self.build().alerts()
        imds = [a for a in alerts if a["rule"] == "SSRF.IMDS.PROBE"]
        self.assertEqual(len(imds), 1)
        self.assertEqual(imds[0]["count"], 1)
        self.assertEqual(imds[0]["ts"], 1797600020.0)

    def test_fake_shell(self):
        alerts = self.build().alerts()
        shell = [a for a in alerts if a["rule"] == "SHELL.INTERACTIVE.BAIT"]
        self.assertEqual(len(shell), 1)
        self.assertEqual(shell[0]["commands"], 2)
        self.assertEqual(shell[0]["level"], "CRITICAL")

    def test_loot(self):
        alerts = self.build().alerts()
        loot = {a["ip"]: a for a in alerts if a["rule"] == "RECON.LOOT.CHAIN"}
        self.assertEqual(loot["203.0.113.77"]["level"], "CRITICAL")
        self.assertEqual(loot["203.0.113.78"]["level"], "WATCH")

    def test_spray_not_double_counted(self):
        alerts = self.build().alerts()
        spray = [a for a in alerts if a["rule"] == "BRUTE.CRED.SPRAY"]
        self.assertEqual(len(spray), 1)
        self.assertEqual(spray[0]["attempts"], 60)
        self.assertEqual(spray[0]["level"], "HIGH")
        self.assertEqual(spray[0]["service"], "telnet")

    def test_alert_fields_and_format(self):
        a = self.build()
        for alert in a.alerts():
            for key in ("ts", "logged_at", "level", "rule", "ip", "src_ip", "source",
                        "zone", "direction", "actor_class", "intent", "tags"):
                self.assertIn(key, alert)
            self.assertEqual(alert["source"], "anglerfish")
            self.assertEqual(alert["zone"], "external")
            self.assertEqual(alert["direction"], "inbound")
            self.assertEqual(alert["ip"], alert["src_ip"])
            m = PROMTAIL_RE.match(anglerfish.format_line(alert).rstrip("\n"))
            self.assertIsNotNone(m)
            self.assertEqual(m.group("rule"), alert["rule"])
            self.assertEqual(m.group("level"), alert["level"])

    def test_sources_detail_summary(self):
        a = self.build()
        alerts = a.alerts()
        rows = {r["ip"]: r for r in a.sources(alerts)}
        self.assertEqual(rows["45.81.5.53"]["level"], "critical")
        self.assertEqual(rows["198.51.100.3"]["level"], "normal")
        d = a.detail("45.81.5.53", alerts)
        self.assertEqual(len(d["siem"]["commands"]), 2)
        s = a.summary(alerts=alerts)
        self.assertEqual(s["verdict"][0].split()[0], "{:,}".format(len(alerts)))
        self.assertEqual(s["mode"], "siem")

    def test_writer_dedups_and_tail_reads_appends(self):
        tmp = tempfile.mkdtemp()
        try:
            log = os.path.join(tmp, "alerts.log")
            state = os.path.join(tmp, "state.json")
            alerts = self.build().alerts()
            w = anglerfish.AlertWriter(log, None, state)
            first = w.write(alerts)
            self.assertEqual(len(first), len(alerts))
            w2 = anglerfish.AlertWriter(log, None, state)
            self.assertEqual(w2.write(alerts), [])
            path = os.path.join(tmp, "sessions.jsonl")
            with open(path, "w") as fh:
                fh.write(json.dumps(_session("a", "1.2.3.4", 1.0)) + "\n")
                fh.write('{"partial": ')
            tail = anglerfish.JsonlTail(path)
            self.assertEqual(len(tail.read_new()), 1)
            with open(path, "a") as fh:
                fh.write('"x"}\n' + json.dumps(_session("b", "1.2.3.5", 2.0)) + "\n")
            self.assertEqual(len(tail.read_new()), 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestStoreSorting(unittest.TestCase):
    def test_numeric_ip_sort_and_filters(self):
        tmp = tempfile.mkdtemp()
        try:
            db = store.Store(os.path.join(tmp, "h.db"))
            sid = db.start_session("t", "siem")
            rows = []
            for ip, zone, rule in [("10.0.0.10", "lan", "A.B"), ("10.0.0.9", "lan", "A.B"),
                                   ("9.9.9.9", "external", "C.D"), ("192.168.1.2", "lan", "C.D")]:
                rows.append({"ip": ip, "level": "normal", "score": 0, "packets": 1, "bytes": 0,
                             "rate": 0, "protocol": "TCP", "top_dport": 80, "top_sport": 1,
                             "region": "", "network": "", "fingerprint": "", "zone": zone,
                             "rule": rule})
            db.save_sources(sid, rows, None)
            got = [r["ip"] for r in db.sources(sid, order="ip")["rows"]]
            self.assertEqual(got, ["9.9.9.9", "10.0.0.9", "10.0.0.10", "192.168.1.2"])
            self.assertEqual(db.sources(sid, zone="external")["total"], 1)
            self.assertEqual(db.sources(sid, rule="C.D")["total"], 2)
            row = db.sources(sid, order="ip")["rows"][1]
            self.assertEqual(row["zone"], "lan")
            self.assertEqual(row["rule"], "A.B")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
