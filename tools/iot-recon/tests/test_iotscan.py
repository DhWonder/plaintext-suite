#!/usr/bin/env python3
"""Offline tests for iotscan.py: target parsing, fingerprint collection and
CVE matching against the bundled database and the synthetic example.
Nothing here opens a socket or touches a network."""

import json
import os
import socket
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import iotscan  # noqa: E402

failures = 0


def check(name, ok):
    global failures
    print("  %-64s %s" % (name, "ok" if ok else "FAILED"))
    if not ok:
        failures += 1


def no_network(*args, **kwargs):
    raise AssertionError("a test tried to open a network connection")


socket.socket.connect = no_network
socket.create_connection = no_network


def main():
    print("Target parsing")
    check("a single address stays one target",
          iotscan.expand_targets("192.0.2.5") == ["192.0.2.5"])
    check("a /30 gives its two usable hosts",
          iotscan.expand_targets("192.0.2.0/30") == ["192.0.2.1", "192.0.2.2"])
    check("a dashed range is inclusive",
          iotscan.expand_targets("192.0.2.10-12") == ["192.0.2.10", "192.0.2.11", "192.0.2.12"])

    print("\nThe offline CVE database")
    entries = iotscan.load_cve_db(quiet=True)
    check("the bundled database loads and is not empty", len(entries) > 0)
    check("every entry names a CVE and has match rules",
          all(e.get("cve") and e.get("match") for e in entries))
    check("a missing database returns nothing instead of raising",
          iotscan.load_cve_db(os.path.join(HERE, "does-not-exist.json"), quiet=True) == [])

    print("\nCVE matching")
    huawei = {"ports": {"23": {"service": "telnet", "banner": "Huawei Home Gateway"}}}
    hits = [h["cve"] for h in iotscan.match_cves(huawei, entries, quiet=True)]
    check("a Huawei HG532 banner matches CVE-2017-17215", "CVE-2017-17215" in hits)
    check("open telnet is flagged as the Mirai default-credential exposure",
          "MIRAI-TELNET-DEFAULT" in hits)

    plain = {"ports": {"443": {"service": "https", "banner": ""}},
             "http": [{"port": 443, "server": "nginx", "paths": []}]}
    hits = [h["cve"] for h in iotscan.match_cves(plain, entries, quiet=True)]
    check("an unrelated web server matches neither",
          "CVE-2017-17215" not in hits and "MIRAI-TELNET-DEFAULT" not in hits)

    rules = [{"cve": "TEST-AND", "match": {"service": "telnet", "banner": "acme"}}]
    only_one = {"ports": {"23": {"service": "telnet", "banner": "other"}}}
    both = {"ports": {"23": {"service": "telnet", "banner": "ACME router"}}}
    check("every rule in an entry must match (AND)",
          iotscan.match_cves(only_one, rules, quiet=True) == []
          and len(iotscan.match_cves(both, rules, quiet=True)) == 1)
    bad_regex = [{"cve": "TEST-BAD", "match": {"banner": "("}}]
    check("a broken regex in the database is treated as plain text",
          iotscan.match_cves({"ports": {"1": {"banner": "x"}}}, bad_regex, quiet=True) == [])

    print("\nThe synthetic example")
    with open(os.path.join(os.path.dirname(HERE), "examples", "host-example.json")) as fh:
        example = json.load(fh)
    device = example["devices"][0]
    fp = iotscan.collect_fingerprints(device)
    check("fingerprints pick up the telnet service", "telnet" in fp["service"])
    check("fingerprints pick up the HTTP server header", "Example-Embedded/1.0" in fp["server"])
    hits = [h["cve"] for h in iotscan.match_cves(device, entries, quiet=True)]
    check("the example device's open telnet is matched", "MIRAI-TELNET-DEFAULT" in hits)

    print("\nParsing helpers")
    check("a page title is pulled out of HTML",
          iotscan.extract_title("<html><head><title>Router Login</title></head>") == "Router Login")
    check("a page without a title gives nothing",
          not iotscan.extract_title("<html><body>hi</body></html>"))

    print()
    if failures:
        print("%d checks failed." % failures)
        return 1
    print("All iot-recon checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
