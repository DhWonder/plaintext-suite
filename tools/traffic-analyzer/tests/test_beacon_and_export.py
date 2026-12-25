"""
Beacon detection (C2.BEACON.PERIODIC) in the Python engine and the browser
worker, plus the browser export helpers (CSV cells and the firewall blocklist).

    python3 tests/test_beacon_and_export.py
"""

import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from trafficanalyzer import analyse, capture

PAGE = os.path.join(ROOT, "web", "traffic-analyzer.html")
T0 = 1765000000.0


def _ip4(s):
    return bytes(int(x) for x in s.split("."))


def _frame(src, dst, sport, dport, flags, proto=6, payload=b""):
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
    if proto == 6:
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 0x50, flags, 8192, 0, 0) + payload
    else:
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0,
                      _ip4(src), _ip4(dst))
    return eth + iph + l4


def _write_pcap(path, packets):
    packets = sorted(packets, key=lambda item: item[0])
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, data in packets:
            sec = int(ts)
            fh.write(struct.pack("<IIII", sec, int(round((ts - sec) * 1e6)),
                                 len(data), len(data)) + data)


def tcp_beacon():
    """Completed connections to one port every 10 s for 5 minutes."""
    out = []
    for i in range(30):
        t = T0 + i * 10.0
        sp = 40000 + i
        out.append((t, _frame("10.0.0.50", "198.51.100.200", sp, 443, 0x02)))
        out.append((t + 0.05, _frame("198.51.100.200", "10.0.0.50", 443, sp, 0x12)))
        out.append((t + 0.06, _frame("10.0.0.50", "198.51.100.200", sp, 443, 0x10)))
        out.append((t + 0.1, _frame("10.0.0.50", "198.51.100.200", sp, 443, 0x18, payload=b"x" * 40)))
        out.append((t + 0.3, _frame("10.0.0.50", "198.51.100.200", sp, 443, 0x11)))
    return out


def udp_beacon_jitter():
    rng = random.Random(7)
    out, t = [], T0
    for _ in range(20):
        out.append((t, _frame("10.0.0.51", "198.51.100.201", 53000, 8443, 0, proto=17, payload=b"beacon")))
        t += 30.0 * rng.uniform(0.95, 1.05)
    return out


def jittery_irregular():
    rng = random.Random(7)
    out, t = [], T0
    for i in range(30):
        out.append((t, _frame("10.0.0.52", "198.51.100.202", 51000 + i, 443, 0x02)))
        t += rng.uniform(2, 60)
    return out


def bursty_browsing():
    rng = random.Random(7)
    out, t = [], T0
    for _ in range(40):
        for k in range(rng.randint(2, 8)):
            out.append((t + k * 0.05, _frame("192.168.1.20", "203.0.113.80", 52000, 443, 0x18, payload=b"y" * 100)))
            out.append((t + k * 0.05 + 0.02, _frame("203.0.113.80", "192.168.1.20", 443, 52000, 0x18, payload=b"z" * 800)))
        t += rng.choice([0.5, 1.5, 4, 9, 20, 45]) * rng.random() + 0.3
    return out


def syn_flood():
    return [(T0 + i * 0.01, _frame("203.0.113.66", "192.168.1.10", 10000 + i, 80, 0x02))
            for i in range(2000)]


def port_scan():
    return [(T0 + i * 4.0, _frame("203.0.113.67", "192.168.1.10", 20000 + i, 1 + i, 0x02))
            for i in range(40)]


CAPTURES = {
    "beacon-tcp-10s.pcap": (tcp_beacon, True),
    "beacon-udp-30s-jitter.pcap": (udp_beacon_jitter, True),
    "jittery-irregular.pcap": (jittery_irregular, False),
    "bursty-browsing.pcap": (bursty_browsing, False),
    "syn-flood.pcap": (syn_flood, False),
    "port-scan.pcap": (port_scan, False),
}


def python_rows(path):
    analyzer = analyse.Analyzer()
    stats = capture.ReadStats()
    for packet in capture.read_packets(path, stats):
        analyzer.ingest(packet["ts"], packet)
    rows = analyzer.rows()
    return [{"ip": r["ip"], "level": r["level"], "score": r["score"],
             "beacon": bool(r.get("beacon")), "interval": r.get("beacon_interval"),
             "checkins": r.get("beacon_checkins"), "rule": analyse.rule_for(r)[0],
             "reasons": r["reasons"]} for r in rows]


BROWSER_JS = r"""
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const fs = require('fs');
(async () => {
  const [pagePath, ...captures] = process.argv.slice(2);
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || '/opt/pw-browsers/chromium', args: ['--no-sandbox'] });
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(String(e.message)));
  await page.goto('file://' + pagePath, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(() => typeof window.__state !== 'undefined', { timeout: 30000 });
  const out = {};
  for (const capture of captures) {
    await page.evaluate(() => { document.getElementById('k1').textContent = 'PENDING'; });
    await page.setInputFiles('#file', capture);
    await page.waitForFunction(() => {
      const k = document.getElementById('k1').textContent;
      return document.getElementById('err').classList.contains('on') || (k !== 'PENDING' && k !== '0');
    }, { timeout: 120000 });
    out[capture.split('/').pop()] = await page.evaluate(async () => {
      const rows = await window.__exports.allRowsForExport(false);
      return rows.map(r => ({ ip: r.ip, level: r.level, score: r.score, beacon: !!r.beacon,
        interval: r.beacon_interval, checkins: r.beacon_checkins, reasons: r.reasons }));
    });
  }
  out.__errors = errors;
  console.log(JSON.stringify(out));
  await browser.close();
})().catch(e => { console.error(e); process.exit(1); });
"""


def browser_rows(paths):
    if not shutil.which("node"):
        return None, "node is not installed"
    env = dict(os.environ)
    playwright = os.path.expanduser("~/ld-o11y-qa/node_modules")
    if os.path.isdir(os.path.join(playwright, "playwright")):
        env["NODE_PATH"] = playwright
        env.setdefault("PLAYWRIGHT_MODULE", "playwright")
    chrome = os.path.expanduser("~/.cache/ms-playwright/chromium-1259/chrome-linux64/chrome")
    if os.path.exists(chrome):
        env.setdefault("CHROMIUM", chrome)
    with tempfile.TemporaryDirectory() as tmp:
        script = os.path.join(tmp, "beacon_browser.js")
        with open(script, "w") as fh:
            fh.write(BROWSER_JS)
        try:
            result = subprocess.run(["node", script, PAGE] + paths, capture_output=True,
                                    text=True, timeout=600, env=env, cwd=ROOT)
        except subprocess.TimeoutExpired:
            return None, "browser run timed out"
    if result.returncode != 0:
        return None, (result.stderr or "node failed").strip().splitlines()[-1]
    return json.loads(result.stdout), None


class TestBeaconMath(unittest.TestCase):
    def test_regular_times_are_a_beacon(self):
        stats = analyse.beacon_stats([T0 + 10 * i for i in range(12)])
        self.assertIsNotNone(stats)
        self.assertAlmostEqual(stats["interval"], 10.0)
        self.assertLessEqual(stats["jitter"], analyse.BEACON_MAX_JITTER)

    def test_one_missed_checkin_still_counts(self):
        times = [T0 + 10 * i for i in range(14) if i != 6]
        self.assertIsNotNone(analyse.beacon_stats(times))

    def test_too_few_checkins(self):
        self.assertIsNone(analyse.beacon_stats([T0 + 10 * i for i in range(5)]))

    def test_short_span(self):
        self.assertIsNone(analyse.beacon_stats([T0 + 4 * i for i in range(6)]))

    def test_fast_regular_traffic_is_not_a_beacon(self):
        self.assertIsNone(analyse.beacon_stats([T0 + 1.5 * i for i in range(40)]))

    def test_irregular_times(self):
        rng = random.Random(3)
        times, t = [], T0
        for _ in range(30):
            times.append(t)
            t += rng.uniform(2, 60)
        self.assertIsNone(analyse.beacon_stats(times))

    def test_memory_is_bounded(self):
        a = analyse.Analyzer()
        for i in range(5000):
            a.ingest(T0 + i * 5.0, {"src": "10.0.0.9", "dst": "198.51.100.9", "proto": 17,
                                    "ttl": 64, "size": 60, "sport": 5000, "dport": 53, "flags": 0})
        source = a.sources["10.0.0.9"]
        self.assertLessEqual(len(source["checkins"]), analyse.BEACON_MAX_FLOWS)
        for flow in source["checkins"].values():
            self.assertLessEqual(len(flow["times"]), analyse.BEACON_KEEP_TIMES)
        for i in range(200):
            a.ingest(T0 + 30000 + i, {"src": "10.0.0.8", "dst": "198.51.100.9", "proto": 6,
                                      "ttl": 64, "size": 60, "sport": 5000, "dport": i, "flags": 2})
        self.assertLessEqual(len(a.sources["10.0.0.8"]["checkins"]), analyse.BEACON_MAX_FLOWS)


class TestBeaconCaptures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="beacon-test-")
        cls.paths = []
        for name, (builder, _) in CAPTURES.items():
            path = os.path.join(cls.tmp, name)
            _write_pcap(path, builder())
            cls.paths.append(path)
        cls.python = {os.path.basename(p): python_rows(p) for p in cls.paths}
        cls.browser, cls.browser_skip = browser_rows(cls.paths)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_expected_python_results(self):
        for name, (_, expect) in CAPTURES.items():
            flagged = [r for r in self.python[name] if r["beacon"]]
            self.assertEqual(bool(flagged), expect, "%s: %s" % (name, self.python[name]))
            for r in flagged:
                self.assertEqual(r["rule"], "C2.BEACON.PERIODIC")
                self.assertIn(r["level"], ("high", "critical"))
                self.assertTrue(any("automated beaconing" in s for s in r["reasons"]))

    def test_rule_name_matches_promtail(self):
        import re
        self.assertRegex("C2.BEACON.PERIODIC", r"^[A-Z0-9._-]+$")

    def test_attack_sample_has_no_beacons(self):
        rows = python_rows(os.path.join(ROOT, "samples", "attack.pcap"))
        self.assertFalse([r for r in rows if r["beacon"]])

    def test_browser_matches_python(self):
        if self.browser is None:
            self.skipTest("browser half skipped: %s" % self.browser_skip)
        self.assertEqual(self.browser.get("__errors"), [])
        for name in CAPTURES:
            py = {r["ip"]: r for r in self.python[name]}
            js = {r["ip"]: r for r in self.browser[name]}
            self.assertEqual(set(py), set(js), name)
            for ip in py:
                for key in ("level", "score", "beacon", "interval", "checkins"):
                    self.assertEqual(py[ip][key], js[ip][key], "%s %s %s" % (name, ip, key))
                self.assertEqual([s for s in py[ip]["reasons"] if "beacon" in s],
                                 [s for s in js[ip]["reasons"] if "beacon" in s])


HELPER_JS = r"""
const fs = require('fs');
const html = fs.readFileSync(process.argv[2], 'utf8');
const grab = (name) => {
  const start = html.indexOf('function ' + name + '(');
  if (start < 0) throw new Error('missing ' + name);
  let depth = 0, i = html.indexOf('{', start);
  for (; i < html.length; i++) {
    if (html[i] === '{') depth++;
    else if (html[i] === '}') { depth--; if (depth === 0) break; }
  }
  return html.slice(start, i + 1);
};
const src = ['csvCell', 'parseIpv4', 'validIpv6', 'blockSkipReason', 'rowIsHostile', 'buildBlocklist']
  .map(grab).join('\n');
const f = new Function(src + '; return { csvCell, blockSkipReason, buildBlocklist };')();
const ips = JSON.parse(process.argv[3]);
const rows = [
  { ip: '203.0.113.9', level: 'critical' }, { ip: '198.51.100.7', level: 'high' },
  { ip: '192.168.1.50', level: 'critical' }, { ip: '10.1.2.3', level: 'high' },
  { ip: '2001:db8::5', level: 'high' }, { ip: 'fe80::1', level: 'critical' },
  { ip: '8.8.8.8', level: 'normal' }, { ip: '203.0.113.9', level: 'critical' },
  { ip: '1.2.3.4 -j ACCEPT', level: 'critical' }
];
console.log(JSON.stringify({
  skip: ips.map(ip => f.blockSkipReason(ip)),
  csv: ['plain', 'a,b', 'say "hi"', '=SUM(A1)', '-5', '@cmd'].map(f.csvCell),
  block: f.buildBlocklist(rows)
}));
"""


class TestExportHelpers(unittest.TestCase):
    IPS = ["8.8.8.8", "10.0.0.1", "192.168.1.1", "172.16.0.1", "172.31.255.255", "172.15.0.1",
           "127.0.0.1", "169.254.1.1", "169.1.1.1", "999.1.1.1", "1.2.3", "01.2.3.4",
           "1.2.3.4; rm -rf /", "224.0.0.1", "0.0.0.0", "2001:db8::1", "fe80::1", "fd00::1",
           "::1", "::", "2001:::1", "gggg::1", "1:2:3:4:5:6:7:8", "::ffff:192.168.1.1",
           "2001:db8::1:"]

    @classmethod
    def setUpClass(cls):
        if not shutil.which("node"):
            raise unittest.SkipTest("node is not installed")
        with tempfile.TemporaryDirectory() as tmp:
            script = os.path.join(tmp, "helpers.js")
            with open(script, "w") as fh:
                fh.write(HELPER_JS)
            result = subprocess.run(["node", script, PAGE, json.dumps(cls.IPS)],
                                    capture_output=True, text=True, timeout=60)
        if result.returncode != 0:
            raise AssertionError(result.stderr)
        cls.out = json.loads(result.stdout)

    def test_skip_reasons(self):
        got = dict(zip(self.IPS, self.out["skip"]))
        for ip in ("8.8.8.8", "172.15.0.1", "169.1.1.1", "2001:db8::1", "1:2:3:4:5:6:7:8"):
            self.assertEqual(got[ip], "", ip)
        for ip in ("10.0.0.1", "192.168.1.1", "172.16.0.1", "172.31.255.255", "127.0.0.1",
                   "169.254.1.1", "224.0.0.1", "0.0.0.0", "fe80::1", "fd00::1", "::1", "::",
                   "::ffff:192.168.1.1"):
            self.assertEqual(got[ip], "private", ip)
        for ip in ("999.1.1.1", "1.2.3", "01.2.3.4", "1.2.3.4; rm -rf /", "2001:::1",
                   "gggg::1", "2001:db8::1:"):
            self.assertEqual(got[ip], "invalid", ip)

    def test_csv_escaping(self):
        self.assertEqual(self.out["csv"], ["plain", '"a,b"', '"say ""hi"""', "'=SUM(A1)", "-5", "'@cmd"])

    def test_blocklist_contents(self):
        block = self.out["block"]
        self.assertEqual(block["block"], ["198.51.100.7", "2001:db8::5", "203.0.113.9"])
        self.assertEqual(sorted(block["skippedPrivate"]), ["10.1.2.3", "192.168.1.50", "fe80::1"])
        self.assertEqual(block["skippedInvalid"], ["1.2.3.4 -j ACCEPT"])
        ufw = block["ufw"].splitlines()[1:]
        self.assertEqual(ufw, ["ufw deny from 198.51.100.7 to any",
                               "ufw deny from 2001:db8::5 to any",
                               "ufw deny from 203.0.113.9 to any"])
        ipt = block["iptables"].splitlines()[1:]
        self.assertEqual(ipt, ["iptables -I INPUT -s 198.51.100.7 -j DROP",
                               "ip6tables -I INPUT -s 2001:db8::5 -j DROP",
                               "iptables -I INPUT -s 203.0.113.9 -j DROP"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

