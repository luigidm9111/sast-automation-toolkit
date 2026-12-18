import io
import json
import unittest
import urllib.parse
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest import mock

from sast_toolkit import cli, report, triage
from sast_toolkit.adapter import CheckmarxOneAdapter, SastError
from sast_toolkit.llm import LLMClient
from sast_toolkit.pipeline import run_scan

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample_results.json"


def J(o, st=200):
    return st, json.dumps(o).encode()


class FakeTransport:
    """Scripted responses matched on (method, url fragment); records every request."""

    def __init__(self, script):
        self.script, self.calls = script, []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers, body))
        for m, frag, resp in self.script:
            if m == method and frag in url:
                return resp.pop(0) if isinstance(resp, list) else resp
        raise AssertionError("unexpected %s %s" % (method, url))


def adapter(script, **kw):
    t = FakeTransport([("POST", "openid-connect/token", J({"access_token": "tok"}))] + script)
    return CheckmarxOneAdapter(region="eu", tenant="demo-tenant", api_key="key", transport=t, **kw), t


PROJ = ("GET", "/api/projects?names", J({"projects": [{"id": "p", "name": "app"}]}))


class AdapterTests(unittest.TestCase):
    def test_auth_api_key_and_client_credentials(self):
        a, t = adapter([])
        a.authenticate()
        method, url, headers, body = t.calls[0]
        self.assertEqual(url, "https://eu.iam.checkmarx.net/auth/realms/demo-tenant/protocol/openid-connect/token")
        q = urllib.parse.parse_qs(body.decode())
        self.assertEqual((q["grant_type"], q["client_id"]), (["refresh_token"], ["ast-app"]))
        t2 = FakeTransport([("POST", "token", J({"access_token": "x"}))])
        CheckmarxOneAdapter("us", "t", client_id="cid", client_secret="sec", transport=t2).authenticate()
        self.assertEqual(urllib.parse.parse_qs(t2.calls[0][3].decode())["grant_type"], ["client_credentials"])

    def test_no_credentials(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(SastError):
                CheckmarxOneAdapter(transport=FakeTransport([])).authenticate()

    def test_ensure_project_existing_and_new(self):
        a, t = adapter([("GET", "/api/projects?names=app", J({"projects": [{"id": "p1", "name": "app"}]})),
                        ("GET", "/api/projects?names=new", J({"projects": []})),
                        ("POST", "/api/projects", J({"id": "p2"}, 201))])
        self.assertEqual(a.ensure_project("app", []), "p1")
        self.assertEqual(a.ensure_project("new", ["g1"]), "p2")
        post = [c for c in t.calls if c[0] == "POST" and c[1].endswith("/api/projects")][0]
        self.assertEqual(json.loads(post[3]), {"name": "new", "groups": ["g1"]})
        self.assertEqual(post[2]["Authorization"], "Bearer tok")

    def test_start_scan_payload(self):
        a, t = adapter([("POST", "/api/scans", J({"id": "s1"}, 201))])
        self.assertEqual(a.start_scan("p1", "https://git.invalid/r.git", "dev"), "s1")
        body = json.loads(t.calls[-1][3])
        self.assertEqual(body["handler"], {"repoUrl": "https://git.invalid/r.git", "branch": "dev"})
        self.assertEqual(body["config"][0]["type"], "sast")

    def test_groups(self):
        a, _ = adapter([("GET", "access-management/groups", J([{"id": "g9", "name": "team-a"}]))])
        self.assertEqual(a.resolve_groups(["team-a"]), ["g9"])
        a, _ = adapter([("GET", "access-management/groups", J([]))])
        with self.assertRaises(SastError):
            a.resolve_groups(["missing"])

    def test_results_pagination(self):
        pages = [J({"totalCount": 3, "results": [{"id": 1}, {"id": 2}]}), J({"totalCount": 3, "results": [{"id": 3}]})]
        a, t = adapter([("GET", "/api/results", pages)], page_size=2)
        self.assertEqual(len(a.get_results("s1")), 3)
        self.assertIn("offset=2", t.calls[-1][1])

    def test_reauth_on_401(self):
        a, t = adapter([("GET", "/api/scans/s1", [(401, b""), J({"status": "Running"})])])
        self.assertEqual(a.scan_status("s1"), "Running")
        self.assertEqual(sum(1 for c in t.calls if "openid-connect" in c[1]), 2)

    def test_export_report(self):
        a, t = adapter([("POST", "/api/reports", J({"reportId": "r1"})),
                        ("GET", "/reports/r1/status", [J({"status": "pending"}), J({"status": "completed"})]),
                        ("GET", "/api/reports/r1", (200, b"%PDF-demo"))])
        sleeps = []
        self.assertEqual(a.export_report("s1", "p1", sleep=sleeps.append), b"%PDF-demo")
        self.assertEqual(len(sleeps), 1)

    def test_http_error(self):
        a, _ = adapter([("GET", "/api/scans/s1", (500, b""))])
        with self.assertRaises(SastError):
            a.scan_status("s1")


class PipelineTests(unittest.TestCase):
    def test_polling(self):
        a, _ = adapter([PROJ, ("POST", "/api/scans", J({"id": "s"}, 201)),
                        ("GET", "/api/scans/s", [J({"status": "Queued"}), J({"status": "Running"}), J({"status": "Completed"})]),
                        ("GET", "/api/results", J({"totalCount": 1, "results": [{"id": 1}]}))])
        sleeps = []
        res = run_scan(a, "app", "u", "main", poll=5, sleep=sleeps.append, log=lambda m: None)
        self.assertEqual(sleeps, [5, 5])
        self.assertEqual(res["status"], "Completed")

    def test_timeout_and_failure(self):
        a, _ = adapter([PROJ, ("POST", "/api/scans", J({"id": "s"})), ("GET", "/api/scans/s", J({"status": "Running"}))])
        with self.assertRaises(SastError):
            run_scan(a, "app", "u", "main", poll=10, timeout=20, sleep=lambda s: None, log=lambda m: None)
        a, _ = adapter([PROJ, ("POST", "/api/scans", J({"id": "s"})), ("GET", "/api/scans/s", J({"status": "Failed"}))])
        with self.assertRaises(SastError):
            run_scan(a, "app", "u", "main", sleep=lambda s: None, log=lambda m: None)


class TriageTests(unittest.TestCase):
    def setUp(self):
        self.f = triage.parse_results(json.loads(SAMPLE.read_text()))

    def test_parse_skips_non_sast(self):
        self.assertEqual(len(self.f), 7)

    def test_prioritise(self):
        ranked = triage.prioritise(self.f)
        self.assertEqual(ranked[0].query, "Command_Injection")      # 70 * 1.5 = 105
        self.assertEqual(ranked[1].similarity_id, "s1")            # dedup keeps the NEW one, 60
        self.assertEqual(sum(1 for r in ranked if r.similarity_id == "s1"), 1)
        self.assertNotIn("s4", [r.similarity_id for r in ranked])  # NOT_EXPLOITABLE => score 0

    def test_gate(self):
        ok, reasons = triage.gate(self.f)
        self.assertFalse(ok)
        self.assertEqual(len(reasons), 2)
        self.assertTrue(triage.gate(self.f, max_critical=1, max_high=1)[0])

    def test_summary(self):
        s = triage.summarise(self.f)
        self.assertEqual(s["total_unique_actionable"], 5)
        self.assertEqual(s["by_severity"]["HIGH"], 1)

    def test_reports_and_ai_prompt(self):
        g = triage.gate(self.f)
        md = report.to_markdown("demo", self.f, g, "AI text")
        self.assertIn("Quality gate: **FAIL**", md)
        self.assertIn("AI text", md)
        self.assertFalse(json.loads(report.to_json(self.f, g))["gate"]["passed"])
        self.assertNotIn("/src/", report.ai_prompt(triage.summarise(self.f)))  # no paths to the LLM


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict("os.environ", {}, clear=True), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_summarize(self):
        code, out, _ = self.run_cli("summarize", str(SAMPLE), "--no-ai")
        self.assertEqual(code, 1)
        self.assertIn("# SAST summary", out)
        self.assertEqual(self.run_cli("summarize", str(SAMPLE), "--no-ai", "--max-critical", "5",
                                      "--max-high", "5", "--format", "json")[0], 0)

    def test_dry_run(self):
        code, out, err = self.run_cli("run", "--project", "demo", "--repo", "https://git.invalid/r.git",
                                      "--dry-run", "--sample", str(SAMPLE), "--group", "team-a", "--no-ai")
        self.assertIn("[dry-run] POST /api/scans", err)
        self.assertIn("Command_Injection", out)

    def test_missing_file(self):
        self.assertEqual(self.run_cli("summarize", "/nonexistent.json", "--no-ai")[0], 2)


class LLMTests(unittest.TestCase):
    def test_disabled_and_mocked(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertFalse(LLMClient().enabled)
        resp = mock.MagicMock()
        resp.read.return_value = json.dumps({"choices": [{"message": {"content": "hi"}}]}).encode()
        resp.__enter__.return_value = resp
        with mock.patch("urllib.request.urlopen", return_value=resp):
            self.assertEqual(LLMClient(base="http://x.invalid/v1", key="k").chat("s", "u"), "hi")


if __name__ == "__main__":
    unittest.main()
