"""Offline unit tests for Sleuth (no network, no tools, no keys)."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sleuth import dedup as dedup_mod
from sleuth import gateway
from sleuth import report as report_mod
from sleuth import triage


class TestDedup(unittest.TestCase):
    def test_same_template_same_path_merges(self):
        a = {"template_id": "t1", "name": "X", "severity": "high",
             "host": "a.example.com", "matched_at": "https://a.example.com/p?q=1"}
        b = dict(a, matched_at="https://a.example.com/p?q=2")
        c = dict(a, matched_at="https://a.example.com/other")
        out = dedup_mod.dedup([a, b, c])
        self.assertEqual(len(out), 2)
        self.assertEqual(len(out[0]["seen_on"]), 2)

    def test_empty(self):
        self.assertEqual(dedup_mod.dedup([]), [])


class TestDeterministicKill(unittest.TestCase):
    def test_missing_header_killed(self):
        f = {"template_id": "http-missing-security-headers",
             "name": "Missing Security Headers"}
        self.assertIsNotNone(triage.deterministic_kill(f))

    def test_real_finding_survives(self):
        f = {"template_id": "http-exposed-git-config",
             "name": "Exposed .git config"}
        self.assertIsNone(triage.deterministic_kill(f))

    def test_no_llm_hold(self):
        f = {"template_id": "x", "name": "Something", "severity": "high",
             "host": "h", "matched_at": "https://h/"}
        out = triage.triage_finding(None, "model", "example.com", f)
        self.assertEqual(out["verdict"], "HOLD")
        self.assertEqual(out["triage_mode"], "deterministic-no-llm")


class TestGateway(unittest.TestCase):
    def test_direct_connector_headers(self):
        os.environ["OPENROUTER_API_KEY"] = "test-key"
        try:
            conn = gateway.resolve("openrouter")
            self.assertIsNotNone(conn)
            self.assertFalse(conn.via_gateway)
            self.assertIn("Bearer test-key", conn.headers()["Authorization"])
            self.assertTrue(conn.url("chat/completions").endswith("chat/completions"))
        finally:
            del os.environ["OPENROUTER_API_KEY"]

    def test_unconfigured(self):
        os.environ.pop("OPENROUTER_API_KEY", None)
        os.environ.pop("SLEUTH_OPENROUTER_GATEWAY_URL", None)
        self.assertIsNone(gateway.resolve("openrouter"))

    def test_sprite_env_find_uses_bare_query(self):
        # Regression: sprite-env rejects extra flags -- `find github --json`
        # fails with "too many arguments". The call must be bare.
        fake_out = json.dumps({
            "match": "connected",
            "connector": {"gateway_base_url":
                          "http://sprite.internal/v1/gateway/github/xyz"},
        })
        completed = mock.Mock(returncode=0, stdout=fake_out)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SLEUTH_GITHUB_GATEWAY_URL", None)
            os.environ.pop("GITHUB_TOKEN", None)
            with mock.patch("sleuth.gateway.shutil.which",
                            return_value="/.sprite/bin/sprite-env"), \
                 mock.patch("sleuth.gateway.subprocess.run",
                            return_value=completed) as run_mock:
                conn = gateway.resolve("github")
        self.assertIsNotNone(conn)
        self.assertTrue(conn.via_gateway)
        self.assertEqual(conn.base_url,
                         "http://sprite.internal/v1/gateway/github/xyz")
        run_mock.assert_called_once()
        argv = run_mock.call_args[0][0]
        self.assertEqual(argv, ["/.sprite/bin/sprite-env",
                                "connectors", "find", "github"])


class TestReport(unittest.TestCase):
    def test_renders_counts_and_banner(self):
        findings = [{"verdict": "PASS", "severity": "high",
                     "template_id": "t1", "name": "Bug", "host": "h",
                     "matched_at": "https://h/", "seen_on": ["https://h/"],
                     "q": {"q1": True, "q2": True, "q3": True, "q4": True,
                           "q5": True, "q6": True, "q7": True},
                     "triage_mode": "llm", "title": "Bug", "impact": "Bad.",
                     "kill_reason": "", "next_proof": "", "fix": "",
                     "evidence": ""}]
        text = report_mod.render("example.com",
                                 {"subdomains": ["a.example.com"], "live": [],
                                  "raw_findings": 1},
                                 findings, "model-x", "llm")
        self.assertIn("DRAFT ONLY", text)
        self.assertIn("1 PASS / 0 HOLD / 0 KILL", text)


if __name__ == "__main__":
    unittest.main()
