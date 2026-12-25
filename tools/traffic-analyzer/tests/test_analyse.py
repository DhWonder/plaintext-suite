"""
Private ranges and IPv6 prefixes, without touching the network.

    python3 tests/test_analyse.py
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from trafficanalyzer import analyse


def check(name, condition):
    print("  %-64s %s" % (name, "ok" if condition else "FAILED"))
    return 0 if condition else 1


def main():
    failures = 0
    failures += check("10/8 is private", analyse.region_of("10.1.2.3") == "private or local")
    failures += check("172.16/12 is private", analyse.region_of("172.16.0.1") == "private or local")
    failures += check("172.15 is not the private block",
                      analyse.region_of("172.15.0.1") != "private or local")
    failures += check("192.168/16 is private",
                      analyse.region_of("192.168.1.1") == "private or local")
    failures += check("192.0.2 is not called private",
                      analyse.region_of("192.0.2.1") != "private or local")
    failures += check("127/8 is private", analyse.region_of("127.0.0.1") == "private or local")
    failures += check("169.254/16 is private",
                      analyse.region_of("169.254.1.1") == "private or local")
    failures += check("an unlisted first octet is unknown, not ARIN",
                      analyse.region_of("8.8.8.8") == "unknown"
                      and "ARIN" not in analyse.region_of("8.8.8.8"))
    failures += check("2001:db8::1 is its own /48",
                      analyse.network_of("2001:db8::1") == "2001:db8::/48")
    failures += check("a compressed address is not sliced into a broken prefix",
                      ":::" not in analyse.network_of("2001:db8::1"))
    failures += check("IPv4 still groups by /24",
                      analyse.network_of("203.0.113.9") == "203.0.113.0/24")
    print()
    if failures:
        print("%d checks failed." % failures)
        return 1
    print("All analyse helper checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
