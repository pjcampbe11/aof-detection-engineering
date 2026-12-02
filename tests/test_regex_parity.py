"""
Regex parity tests: the SPL macros, KQL helpers and PowerShell patterns all
encode the same indicator lists by hand. These tests pull the regexes out of
those files and run them against the same payload ladder, so a fix in one
platform that never made it into another fails CI.

Python's `re` is close enough to PCRE / RE2 / .NET for these patterns.
"""

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
from gen_samples import SSRF_LADDER  # noqa: E402

METADATA_PAYLOADS = [u for u in SSRF_LADDER if any(s in u for s in (
    "169.254", "2852039166", "0xa9fea9fe", "0251.", "metadata.google", "a9fea9fe", "a9feaa02"))]
BENIGN = ["url=https://en.wikipedia.org/wiki/Chicago", "q=weather+lake+zurich", "url=https://github.com/"]
REBIND_HOSTS = ["http://cb01.a9fea9fe.rbndr.us/", "http://169.254.169.254.nip.io/", "http://a9fea9fe.sslip.io/"]
SECRET_KEYS = [".env.production", "app/.aws/credentials", "state.tfstate", "deploy/kubeconfig", ".git/config"]
NOT_SECRET = ["index.html", "assets/app.js", "env/readme.txt"]


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as fh:
        return fh.read()


def splunk_macro(name):
    m = re.search(rf"^\[{name}\]\s*\ndefinition\s*=\s*\"(.*)\"\s*$", read("detections", "splunk", "macros.conf"), re.M)
    return m.group(1)


def kql_let(name):
    m = re.search(rf'^let {name} = @"(.*)";\s*$', read("detections", "kql", "aof_sentinel_cloud_web.kql"), re.M)
    return m.group(1)


def ps_var(name):
    m = re.search(rf"^\${name}\s*=\s*'(.*)'\s*$", read("detections", "powershell", "Invoke-AOFHunt.ps1"), re.M)
    return m.group(1)


class TestParity(unittest.TestCase):
    def check(self, pattern, positives, negatives, label):
        rx = re.compile(pattern)
        for p in positives:
            with self.subTest(label=label, positive=p):
                self.assertTrue(rx.search(p), f"{label} missed {p}")
        for n in negatives:
            with self.subTest(label=label, negative=n):
                self.assertFalse(rx.search(n), f"{label} false positive on {n}")

    def test_metadata(self):
        payloads = [p.replace("\\", "/") for p in METADATA_PAYLOADS]
        self.check(splunk_macro("aof_ssrf_metadata_rx"), payloads, BENIGN, "SPL")
        self.check(kql_let("AOF_MetadataRx"), payloads, BENIGN, "KQL")
        self.check(ps_var("MetadataRx"), payloads, BENIGN, "PowerShell")

    def test_rebinding(self):
        self.check(splunk_macro("aof_ssrf_dns_rx"), REBIND_HOSTS, BENIGN, "SPL")
        self.check(kql_let("AOF_RebindRx"), REBIND_HOSTS, BENIGN, "KQL")
        self.check(ps_var("DnsInUrlRx"), REBIND_HOSTS, BENIGN, "PowerShell")

    def test_secret_keys(self):
        from aof_hunter.cloudtrail import SECRET_KEY_RE
        self.check(splunk_macro("aof_secret_key_rx"), SECRET_KEYS, NOT_SECRET, "SPL")
        self.check(kql_let("AOF_SecretKeyRx"), SECRET_KEYS, NOT_SECRET, "KQL")
        self.check(SECRET_KEY_RE.pattern, SECRET_KEYS, NOT_SECRET, "Python")


if __name__ == "__main__":
    unittest.main()
