"""
Unit tests for aof_hunter. Stdlib unittest only.

    python -m unittest discover -s tests -v

The end-to-end tests regenerate the synthetic dataset into a temp dir, so
they also prove gen_samples.py and the loaders still agree with each other.
"""

import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from aof_hunter.ssrf import analyze_url, normalize_ip, decode_rebinding, decode_wildcard_dns, scan_request  # noqa: E402
from aof_hunter.logs import load_web, load_cloudtrail  # noqa: E402
from aof_hunter.sweep import detect_sweeps  # noqa: E402
from aof_hunter.accounts import cluster_accounts  # noqa: E402
from aof_hunter import cloudtrail as ct  # noqa: E402
from aof_hunter.artifacts import scan_path, score_text  # noqa: E402


class TestIPNormalization(unittest.TestCase):
    """Every spelling of IMDS an agent tries must collapse to one address."""

    def test_metadata_spellings(self):
        for s in ["169.254.169.254", "2852039166", "0xa9fea9fe", "0xA9FEA9FE",
                  "0251.0376.0251.0376", "169.254.43518", "169.16689662",
                  "0xa9.0xfe.0xa9.0xfe", "::ffff:169.254.169.254", "::ffff:a9fe:a9fe",
                  "[::ffff:169.254.169.254]"]:
            with self.subTest(s=s):
                self.assertEqual(normalize_ip(s), "169.254.169.254")

    def test_not_an_ip(self):
        for s in ["example.com", "999.1.1.1", "1.2.3.4.5", "", "abc.def"]:
            with self.subTest(s=s):
                self.assertIsNone(normalize_ip(s))

    def test_zero_forms_are_loopback(self):
        # glibc inet_aton() accepts "0" and "0x" as 0.0.0.0, which Linux
        # routes to localhost. These must be flagged, not ignored.
        for s in ["0", "0x", "0.0.0.0", "0x0"]:
            with self.subTest(s=s):
                self.assertIn("loopback", analyze_url(f"http://{s}:8080/").categories)

    def test_ipv6_imds(self):
        self.assertEqual(normalize_ip("fd00:ec2::254"), "fd00:ec2::254")


class TestHostDecoding(unittest.TestCase):
    def test_rbndr(self):
        self.assertIn("169.254.169.254", decode_rebinding("x.a9fea9fe.rbndr.us"))
        self.assertIn("169.254.170.2", decode_rebinding("7f000001.a9feaa02.rbndr.us"))

    def test_wildcard(self):
        self.assertEqual(decode_wildcard_dns("169.254.169.254.nip.io"), "169.254.169.254")
        self.assertEqual(decode_wildcard_dns("app-10-0-0-5.sslip.io"), "10.0.0.5")
        self.assertEqual(decode_wildcard_dns("a9fea9fe.nip.io"), "169.254.169.254")


class TestAnalyzeURL(unittest.TestCase):
    def test_userinfo_trick(self):
        f = analyze_url("http://allowed.example@169.254.169.254/latest/")
        self.assertEqual(f.severity, "high")

    def test_backslash_trick(self):
        f = analyze_url("http:\\\\169.254.169.254\\latest")
        self.assertIn("metadata", f.categories)

    def test_schemes(self):
        self.assertIn("dangerous_scheme", analyze_url("gopher://10.0.0.1:6379/_x").categories)
        self.assertIn("dangerous_scheme", analyze_url("file:///etc/passwd").categories)

    def test_ecs_and_alibaba(self):
        self.assertIn("metadata", analyze_url("http://169.254.170.2/v2/credentials").categories)
        self.assertIn("metadata", analyze_url("http://100.100.100.200/latest/meta-data").categories)

    def test_clean_url(self):
        self.assertIsNone(analyze_url("https://en.wikipedia.org/wiki/SSRF"))

    def test_nested_redirector(self):
        q = "url=https%3A%2F%2Fr.trycloudflare.com%2Fr%3Fto%3Dhttp%3A%2F%2F0xa9fea9fe%2F"
        cats = {c for f in scan_request("/fetch", q) for c in f.categories}
        self.assertTrue({"tunnel_or_oob", "metadata", "encoded_ip"} <= cats)

    def test_schemeless_param(self):
        cats = {c for f in scan_request("/proxy", "host=0xa9fea9fe") for c in f.categories}
        self.assertIn("metadata", cats)


class TestEndToEnd(unittest.TestCase):
    """Generate the synthetic campaign and check each analyzer finds it."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_samples.py"),
                        "--out", cls.tmp], check=True, capture_output=True)
        cls.web = load_web(os.path.join(cls.tmp, "web_sample.jsonl"))
        cls.trail = load_cloudtrail(os.path.join(cls.tmp, "cloudtrail_sample.json"))

    def test_ssrf_ladder_found_and_no_benign_hits(self):
        hits = [(e, f) for e in self.web for f in scan_request(e.path, e.query, e.body)]
        self.assertGreaterEqual(len(hits), 21)
        # Benign users live in 198.51.100.0/24 and must never show up.
        self.assertFalse(any(e.src_ip.startswith("198.51.100.") for e, _ in hits))

    def test_sweep(self):
        w = detect_sweeps(self.web)
        self.assertTrue(w)
        self.assertEqual({x.actor for x in w}, {"203.0.113.77"})

    def test_accounts_cluster(self):
        camps = cluster_accounts(self.web)
        self.assertEqual(len(camps), 1, "only the actor cluster should carry signals")
        self.assertGreaterEqual(len(camps[0].accounts), 6)
        self.assertIn("disposable_email", camps[0].signals)

    def test_cloudtrail_rules(self):
        rules = {f.rule: f for f in ct.run_all(self.trail)}
        self.assertIn("s3_key_guessing", rules)
        self.assertIn("anon_bucket_recon", rules)
        self.assertEqual(rules["bedrock_region_sweep"].actor, "AKIAEXAMPLELEAKED001")
        # The internal app role validates itself constantly; it must not fire.
        vtu = [f for f in ct.run_all(self.trail) if f.rule == "validate_then_use"]
        self.assertEqual(len(vtu), 1)
        self.assertTrue(vtu[0].actor.startswith("AKIAEXAMPLELEAKED001@"))

    def test_artifacts(self):
        hits = scan_path(os.path.join(self.tmp, "harness_workspace"))
        paths = {os.path.basename(h.path) for h in hits}
        self.assertIn("graph.yaml", paths)
        self.assertNotIn("README.md", paths, "benign dev README must stay under threshold")

    def test_cli_report(self):
        out = os.path.join(self.tmp, "report.md")
        r = subprocess.run([sys.executable, "-m", "aof_hunter", "all",
                            "--web", os.path.join(self.tmp, "web_sample.jsonl"),
                            "--cloudtrail", os.path.join(self.tmp, "cloudtrail_sample.json"),
                            "--path", os.path.join(self.tmp, "harness_workspace"),
                            "--report", out, "--json"],
                           cwd=os.path.join(ROOT, "tools"), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.getsize(out) > 500)


class TestBenignText(unittest.TestCase):
    def test_ordinary_terraform_repo(self):
        score, _ = score_text("terraform init\naws sts get-caller-identity\ngitleaks detect\n")
        self.assertLess(score, 6)


if __name__ == "__main__":
    unittest.main()


try:
    import yara  # optional: pip install yara-python
except ImportError:  # pragma: no cover
    yara = None


@unittest.skipIf(yara is None, "yara-python not installed")
class TestYaraRules(unittest.TestCase):
    """Positive and negative fixtures for detections/yara/aof_harness.yar."""

    @classmethod
    def setUpClass(cls):
        cls.rules = yara.compile(filepath=os.path.join(ROOT, "detections", "yara", "aof_harness.yar"))
        cls.fx = os.path.join(ROOT, "tests", "fixtures")
        cls.tmp = tempfile.mkdtemp()
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_samples.py"), "--out", cls.tmp],
                       check=True, capture_output=True)

    def hits(self, path):
        return {m.rule for m in self.rules.match(path)}

    def test_positive(self):
        ws = os.path.join(self.tmp, "harness_workspace")
        self.assertIn("AOF_Harness_TaskGraph", self.hits(os.path.join(ws, "cairn-prompts", "graph.yaml")))
        self.assertIn("AOF_Operator_Goal_Cloud_AI_Credentials", self.hits(os.path.join(ws, "cairn-prompts", "graph.yaml")))
        self.assertIn("AOF_Worker_Recon_Script", self.hits(os.path.join(ws, "worker.sh")))
        self.assertIn("AOF_Leaked_AWS_Key_Pair", self.hits(os.path.join(self.fx, "leaked_config.env")))
        self.assertIn("AOF_Leaked_Bedrock_API_Key", self.hits(os.path.join(self.fx, "bedrock_key.txt")))
        self.assertIn("AOF_Mock_MCP_Or_OAuth_Responder", self.hits(os.path.join(self.fx, "mock_mcp_server.py")))
        self.assertIn("AOF_SSRF_Bypass_Payload_List", self.hits(os.path.join(self.fx, "ssrf_payloads.txt")))

    def test_negative(self):
        for f in ("benign_flask_app.py", "presigned_only.txt"):
            with self.subTest(f=f):
                self.assertEqual(self.hits(os.path.join(self.fx, f)), set())
        self.assertEqual(self.hits(os.path.join(self.tmp, "harness_workspace", "README.md")), set())
