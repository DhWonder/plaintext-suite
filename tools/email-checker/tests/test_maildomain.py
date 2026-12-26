#!/usr/bin/env python3
"""
The mail-domain copy of the SPF and DMARC reading.

No network. The lookup is replaced.

    python3 tests/test_maildomain.py
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from emailchecker import maildomain


def check(name, condition):
    print("  %-64s %s" % (name, "ok" if condition else "FAILED"))
    return 0 if condition else 1


def main():
    failures = 0
    real = maildomain.dns_txt

    def use(mapping):
        def dns_txt(name, timeout=None):
            value = mapping[name]
            if isinstance(value, Exception):
                raise value
            return value
        maildomain.dns_txt = dns_txt

    try:
        use({"example.com": ["v=spf1 include:_spf.example-all.com ~all"]})
        status, msg = maildomain.check_spf("example.com")
        failures += check("'-all' inside another token is not strict",
                          status == "weak" and "strict" not in msg)

        use({"example.com": ["v=spf1 all"]})
        failures += check("a bare all is +all",
                          maildomain.check_spf("example.com")[0] == "bad")

        use({"example.com": ["v=spf1 -all", "v=spf1 ~all"]})
        status, msg = maildomain.check_spf("example.com")
        failures += check("two SPF records are ambiguous",
                          status == "bad" and "ambiguous" in msg)

        use({"_dmarc.example.com": ["v=DMARC1; sp=reject; p=none"]})
        failures += check("sp=reject is not p=reject",
                          maildomain.check_dmarc("example.com")[0] == "weak")

        use({"_dmarc.example.com": ["v=DMARC1; p=reject"]})
        failures += check("p=reject is the policy",
                          maildomain.check_dmarc("example.com")[0] == "good")

        use({"shop.example": maildomain.LookupFailed("down"),
             "_dmarc.shop.example": ["v=DMARC1; p=none"]})
        result = maildomain.check("shop.example")
        failures += check("one failed lookup is not partly protected",
                          result["checked"] is False
                          and "partly" not in result["verdict"][0].lower()
                          and "could not check" in result["verdict"][0].lower())
    finally:
        maildomain.dns_txt = real

    print()
    if failures:
        print("%d checks failed." % failures)
        return 1
    print("All mail-domain checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
