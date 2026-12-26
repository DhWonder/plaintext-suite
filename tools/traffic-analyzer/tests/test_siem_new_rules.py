#!/usr/bin/env python3
"""Tests for the added Anglerfish SIEM rules.

  SHELL.LLM.AGENT, CRED.BAIT.HANDOFF, PROXY.POOL.ROTATION, SHELL.EVASION,
  RECON.CT.THEMED, INFRA.KNOWN.CLUSTER

All fixtures are synthetic and use documentation addresses (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24).
"""

import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from trafficanalyzer import anglerfish  # noqa: E402

T = 1797600000.0
BAIT_CFG = {"bait_credentials": [{"username": "svc-backup", "password": "Bait!Pass42"}],
            "bait_credential_paths": ["/assets/js/portal-config.js",
                                      "/uploads/tmp/portal-config.bak"]}


def _session(sid, ip, started, **kw):
    s = {"id": sid, "peer_ip": ip, "started": started, "protocol": "http", "service": "http",
         "events": [], "credentials": [], "bait_events": [], "first_bytes": "",
         "tags": [], "local_port": 8443}
    s.update(kw)
    return s


def _shell(a, ip, commands, sid_prefix="sh"):
    """One fake-shell command per session, as the sensor records them."""
    for i, (at, cmd) in enumerate(commands):
        a.add_session(_session("%s-%s-%d" % (sid_prefix, ip, i), ip, at, bait_events=[
            {"kind": "fake_shell", "path": "/staff/admin/term.php", "cmd": cmd, "at": at}]))


def _rules(alerts, rule):
    return [x for x in alerts if x["rule"] == rule]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.ioc = os.path.join(self.tmp, "ioc.txt")
        with open(self.ioc, "w") as fh:
            fh.write("# test list\n203.0.113.10   # core\n\n203.0.113.11\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def analyzer(self, cfg=None):
        return anglerfish.AnglerfishAnalyzer(ioc_path=self.ioc,
                                             detect_config=BAIT_CFG if cfg is None else cfg)


class TestLlmAgent(Base):
    def test_bursts_and_pauses_flagged(self):
        a = self.analyzer()
        cmds = []
        at = T
        for burst in range(4):
            for k in range(4):
                cmds.append((at, "ls /var/www/%d%d" % (burst, k)))
                at += 0.3
            at += 35
        _shell(a, "192.0.2.10", cmds)
        hits = _rules(a.alerts(), "SHELL.LLM.AGENT")
        self.assertEqual([h["ip"] for h in hits], ["192.0.2.10"])
        self.assertEqual(hits[0]["commands"], 16)
        self.assertGreaterEqual(hits[0]["pauses"], 2)

    def test_sanity_checks_flagged(self):
        a = self.analyzer()
        _shell(a, "192.0.2.11", [(T, "id"), (T + 20, "cat /nonexistent_abc_1"),
                                 (T + 50, "echo test123"), (T + 80, "help")])
        hits = _rules(a.alerts(), "SHELL.LLM.AGENT")
        self.assertEqual([h["ip"] for h in hits], ["192.0.2.11"])
        self.assertEqual(hits[0]["sanity_checks"], 3)

    def test_slow_human_typing_not_flagged(self):
        a = self.analyzer()
        _shell(a, "192.0.2.12", [(T + i * 7, c) for i, c in enumerate(
            ["id", "ls", "pwd", "whoami", "uname -a", "cat /etc/passwd", "ls /",
             "ps", "df -h", "env", "history"])])
        self.assertEqual(_rules(a.alerts(), "SHELL.LLM.AGENT"), [])

    def test_single_help_not_flagged(self):
        a = self.analyzer()
        _shell(a, "192.0.2.13", [(T, "help")])
        self.assertEqual(_rules(a.alerts(), "SHELL.LLM.AGENT"), [])


class TestBaitHandoff(Base):
    def _read(self, a, ip, at, path="/assets/js/portal-config.js"):
        a.add_session(_session("r-%s-%d" % (ip, at), ip, at, bait_events=[
            {"kind": "bait_js_leak", "path": path, "at": at}]))

    def _use(self, a, ip, at, user="svc-backup", pw="Bait!Pass42"):
        a.add_event({"ts": at, "event": "auth", "service": "ssh", "src_ip": ip,
                     "session_id": "u-%s-%d" % (ip, at), "username": user,
                     "password": pw, "auth_ok": False})

    def test_read_then_other_ip_uses(self):
        a = self.analyzer()
        self._read(a, "192.0.2.20", T)
        self._use(a, "198.51.100.20", T + 160)
        hits = _rules(a.alerts(), "CRED.BAIT.HANDOFF")
        self.assertEqual(sorted(h["ip"] for h in hits), ["192.0.2.20", "198.51.100.20"])
        self.assertTrue(all(h["level"] == "CRITICAL" for h in hits))
        used = [h for h in hits if h["role"] == "used"][0]
        self.assertEqual(used["reader_ip"], "192.0.2.20")
        self.assertEqual(used["delay_seconds"], 160.0)

    def test_http_200_event_counts_as_read(self):
        a = self.analyzer()
        a.add_event({"ts": T, "event": "http", "service": "https", "src_ip": "192.0.2.21",
                     "session_id": "h1", "http_path": "/uploads/tmp/portal-config.bak",
                     "http_status": 200})
        self._use(a, "198.51.100.21", T + 60)
        self.assertEqual(len(_rules(a.alerts(), "CRED.BAIT.HANDOFF")), 2)

    def test_same_ip_use_is_not_handoff(self):
        a = self.analyzer()
        self._read(a, "192.0.2.22", T)
        self._use(a, "192.0.2.22", T + 60)
        self.assertEqual(_rules(a.alerts(), "CRED.BAIT.HANDOFF"), [])

    def test_use_after_window_or_before_read_not_handoff(self):
        a = self.analyzer()
        self._read(a, "192.0.2.23", T)
        self._use(a, "198.51.100.23", T + 1801)
        self._use(a, "198.51.100.24", T - 60)
        self.assertEqual(_rules(a.alerts(), "CRED.BAIT.HANDOFF"), [])

    def test_other_credentials_ignored(self):
        a = self.analyzer()
        self._read(a, "192.0.2.25", T)
        self._use(a, "198.51.100.25", T + 60, user="root", pw="toor")
        self.assertEqual(_rules(a.alerts(), "CRED.BAIT.HANDOFF"), [])

    def test_rule_off_without_config(self):
        a = self.analyzer(cfg={})
        self._read(a, "192.0.2.26", T)
        self._use(a, "198.51.100.26", T + 60)
        self.assertEqual(_rules(a.alerts(), "CRED.BAIT.HANDOFF"), [])


class TestProxyPool(Base):
    def _wave(self, a, n_asns, ua="python-requests/2.25.1",
              ja3="aaaabbbbccccddddeeeeffff00001111", base="192.0.2", step=60):
        for i in range(n_asns):
            ip = "%s.%d" % (base, 30 + i)
            at = T + i * step
            a.add_event({"ts": at, "event": "tls", "service": "https", "src_ip": ip,
                         "session_id": "", "tls_ja3": ja3})
            a.add_event({"ts": at + 0.5, "event": "http", "service": "https", "src_ip": ip,
                         "session_id": "p%d" % i, "http_path": "/", "user_agent": ua,
                         "asn": str(1000 + i)})

    def test_many_asns_same_ua_and_ja3(self):
        a = self.analyzer()
        self._wave(a, 16)
        hits = _rules(a.alerts(), "PROXY.POOL.ROTATION")
        self.assertEqual(len(hits), 16)
        self.assertEqual(hits[0]["asn_count"], 16)
        self.assertEqual(hits[0]["ja3"], "aaaabbbbccccddddeeeeffff00001111")

    def test_below_threshold_not_flagged(self):
        a = self.analyzer()
        self._wave(a, 14)
        self.assertEqual(_rules(a.alerts(), "PROXY.POOL.ROTATION"), [])

    def test_spread_over_time_not_flagged(self):
        a = self.analyzer()
        self._wave(a, 20, step=900)      # 20 ASNs over about 5 hours
        self.assertEqual(_rules(a.alerts(), "PROXY.POOL.ROTATION"), [])

    def test_same_asn_many_ips_not_flagged(self):
        a = self.analyzer()
        for i in range(30):
            a.add_event({"ts": T + i, "event": "http", "service": "https",
                         "src_ip": "198.51.100.%d" % (50 + i), "session_id": "q%d" % i,
                         "http_path": "/", "user_agent": "curl/8.0", "asn": "64500"})
        self.assertEqual(_rules(a.alerts(), "PROXY.POOL.ROTATION"), [])


class TestShellEvasion(Base):
    def test_evasion_tricks_flagged(self):
        a = self.analyzer()
        _shell(a, "192.0.2.40", [(T, "cat$" + "{IFS}/etc/passwd"), (T + 2, "cat /etc/passw?"),
                                 (T + 4, "echo Y2F0 | base64 -d | sh"),
                                 (T + 6, "printf '\\x2f\\x65\\x74\\x63'")])
        hits = _rules(a.alerts(), "SHELL.EVASION")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["commands"], 4)
        self.assertEqual(set(hits[0]["tricks"]),
                         {"IFS splitting", "glob in path", "base64 to shell",
                          "hex/octal escapes"})

    def test_plain_commands_not_flagged(self):
        a = self.analyzer()
        _shell(a, "192.0.2.41", [(T, "ls /var/www/html/staff/loot/*"), (T + 1, "id"),
                                 (T + 2, "cat /etc/passwd"), (T + 3, "echo $PATH"),
                                 (T + 4, "help")])
        self.assertEqual(_rules(a.alerts(), "SHELL.EVASION"), [])


class TestThemedCreds(Base):
    def test_tagged_attempts_once_per_attempt(self):
        a = self.analyzer()
        sid = "t-1"
        a.add_session(_session(sid, "192.0.2.50", T, protocol="ssh", service="ssh",
                               tags=["login_attempt", "decoy_themed_creds"],
                               credentials=[{"username": "examplecorp", "password": "Example1!",
                                             "service": "ssh"}]))
        a.add_event({"ts": T + 3, "event": "auth", "service": "ssh", "src_ip": "192.0.2.50",
                     "session_id": sid, "username": "examplecorp", "password": "Example1!",
                     "tags": ["login_attempt", "decoy_themed_creds"]})
        a.add_event({"ts": T + 9, "event": "auth", "service": "ssh", "src_ip": "192.0.2.51",
                     "session_id": "t-2", "username": "root", "password": "toor",
                     "tags": ["login_attempt"]})
        hits = _rules(a.alerts(), "RECON.CT.THEMED")
        self.assertEqual([h["ip"] for h in hits], ["192.0.2.50"])
        self.assertEqual(hits[0]["attempts"], 1)
        self.assertEqual(hits[0]["level"], "WATCH")


class TestKnownCluster(Base):
    def test_ioc_hits_flagged_and_loaded_from_file(self):
        a = self.analyzer()
        self.assertEqual(a.ioc_ips, {"203.0.113.10", "203.0.113.11"})
        a.add_event({"ts": T, "event": "http", "service": "https", "src_ip": "203.0.113.10",
                     "session_id": "k1", "http_path": "/"})
        a.add_session(_session("k2", "203.0.113.11", T + 5))
        a.add_event({"ts": T + 6, "event": "http", "service": "https", "src_ip": "203.0.113.12",
                     "session_id": "k3", "http_path": "/"})
        hits = _rules(a.alerts(), "INFRA.KNOWN.CLUSTER")
        self.assertEqual(sorted(h["ip"] for h in hits), ["203.0.113.10", "203.0.113.11"])

    def test_bundled_list_loads(self):
        ips = anglerfish.load_ioc_list(anglerfish.DEFAULT_IOC_FILE)
        self.assertGreaterEqual(len(ips), 50)
        self.assertTrue(all(p.count(".") == 3 for p in ips))

    def test_new_rules_listed(self):
        for rule in ("SHELL.LLM.AGENT", "CRED.BAIT.HANDOFF", "PROXY.POOL.ROTATION",
                     "SHELL.EVASION", "RECON.CT.THEMED", "INFRA.KNOWN.CLUSTER"):
            self.assertIn(rule, anglerfish.RULES)


if __name__ == "__main__":
    unittest.main()
