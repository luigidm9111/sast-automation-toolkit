import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from sast_toolkit import cli, pipeline_compliance, rbac, report, triage
from sast_toolkit.adapter import CheckmarxOneAdapter, DryRunAdapter
from sast_toolkit.gitlab import DryRunGitLabAdapter, GitLabAdapter, GitLabError

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample_results.json"
BASELINE = ROOT / "examples" / "sample_baseline_results.json"
POLICY_YAML = ROOT / "examples" / "rbac_policy.yaml"
RBAC_FIXTURE = ROOT / "examples" / "rbac_state_fixture.json"
GL_FIXTURE = ROOT / "examples" / "gitlab_compliance_fixture.json"
CX_FIXTURE = ROOT / "examples" / "cx_compliance_fixture.json"


def J(obj, st=200, headers=None):
    return st, (headers or {}), json.dumps(obj).encode()


class ScriptedTransport:
    def __init__(self, script):
        self.script = script
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers, body))
        for m, frag, resp in self.script:
            if m == method and frag in url:
                return resp.pop(0) if isinstance(resp, list) else resp
        raise AssertionError(f"unexpected {method} {url}")


class RbacTests(unittest.TestCase):
    def setUp(self):
        self.policy = rbac.load_policy(POLICY_YAML)
        self.fx = json.loads(RBAC_FIXTURE.read_text())

    def test_load_yaml_and_json_policy(self):
        self.assertEqual(self.policy["tenant"], "demo-tenant")
        self.assertEqual(len(self.policy["assignments"]), 3)
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "pol.json"
            jp.write_text(json.dumps(self.policy))
            loaded = rbac.load_policy(jp)
            self.assertEqual(loaded["assignments"], self.policy["assignments"])

    def test_plan_diff_dry_run_and_idempotent_apply(self):
        state_store = json.loads(json.dumps(self.fx))
        cx_scripts = [
            ("POST", "openid-connect/token", J({"access_token": "tok"})),
            ("GET", "/api/access-management/users", lambda: J(state_store["users"])),
        ]

        # Build stateful scripted transport for CheckmarxOneAdapter
        calls = []

        def transport(method, url, headers, body):
            calls.append((method, url, headers, body))
            if method == "POST" and "openid-connect/token" in url:
                return 200, json.dumps({"access_token": "tok"}).encode()
            if method == "GET" and "/api/access-management/users" in url:
                return 200, json.dumps(state_store["users"]).encode()
            if method == "GET" and "/api/access-management/groups" in url:
                return 200, json.dumps(state_store["groups"]).encode()
            if method == "GET" and "/api/access-management/clients" in url:
                return 200, json.dumps(state_store["clients"]).encode()
            if method == "GET" and "/api/projects" in url:
                return 200, json.dumps({"projects": state_store["projects"], "totalCount": len(state_store["projects"])}).encode()
            if method == "GET" and "/api/applications" in url:
                return 200, json.dumps({"applications": state_store["applications"], "totalCount": len(state_store["applications"])}).encode()
            if method == "GET" and "/api/access-management/entities-for" in url:
                rid = url.split("resource-id=")[1].split("&")[0]
                rows = [a for a in state_store["assignments"] if a["resourceID"] == rid]
                return 200, json.dumps(rows).encode()
            if method == "DELETE" and "/api/access-management/" in url:
                eid = url.split("entity-id=")[1].split("&")[0]
                rid = url.split("resource-id=")[1].split("&")[0]
                state_store["assignments"] = [
                    a for a in state_store["assignments"]
                    if not (a["entityID"] == eid and a["resourceID"] == rid)
                ]
                return 200, b"{}"
            if method == "POST" and url.endswith("/api/access-management/"):
                p = json.loads(body)
                state_store["assignments"].append({
                    "entityID": p["entityID"], "entityType": p["entityType"],
                    "entityName": p.get("entityName", ""),
                    "resourceID": p["resourceID"], "resourceType": p["resourceType"],
                    "resourceName": p.get("resourceName", ""),
                    "entityRoles": [{"id": r, "name": r} for r in p["entityRoles"]],
                })
                return 201, json.dumps(p).encode()
            raise AssertionError(f"unexpected {method} {url}")

        adapter = CheckmarxOneAdapter("eu", "demo-tenant", api_key="k", transport=transport)
        state1 = rbac.fetch_state(adapter, self.policy)
        plan1 = rbac.plan_rbac(self.policy, state1, prune=True)
        self.assertEqual(plan1["counts"]["update"], 1)
        self.assertEqual(plan1["counts"]["create"], 2)
        self.assertEqual(plan1["counts"]["delete"], 1)

        # Dry-run makes zero mutating HTTP calls
        dry_res = rbac.apply_rbac(adapter, plan1, dry_run=True)
        self.assertTrue(dry_res["dry_run"])
        self.assertFalse(any(m in ("POST", "DELETE") and "/api/access-management/" in u for m, u, _, _ in calls))

        # Apply mutates state, second run is completely idempotent (0 changes)
        live_res = rbac.apply_rbac(adapter, plan1, dry_run=False)
        self.assertTrue(live_res["applied"])
        state2 = rbac.fetch_state(adapter, self.policy)
        plan2 = rbac.plan_rbac(self.policy, state2, prune=True)
        self.assertTrue(plan2["in_sync"])
        self.assertEqual(plan2["counts"]["create"] + plan2["counts"]["update"] + plan2["counts"]["delete"], 0)

    def test_audit_flags_disabled_user_and_drift(self):
        adapter = DryRunAdapter(fixture=self.fx)
        state = rbac.fetch_state(adapter, self.policy)
        audit = rbac.audit_rbac(self.policy, state)
        self.assertEqual(audit["status"], "FAIL")
        codes = {f["code"] for f in audit["findings"]}
        self.assertIn("DISABLED_USER_WITH_ACCESS", codes)
        self.assertIn("ROLE_DRIFT", codes)
        self.assertIn("UNMANAGED_ASSIGNMENT", codes)


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.cur = triage.parse_results(json.loads(SAMPLE.read_text()), default_project="payments-api")
        self.base = triage.parse_results(json.loads(BASELINE.read_text()), default_project="payments-api")

    def test_filters_trend_html_csv_sections(self):
        only_high = triage.filter_findings(self.cur, severities=["CRITICAL", "HIGH"])
        self.assertTrue(all(f.severity in ("CRITICAL", "HIGH") for f in only_high))
        trend = triage.compare_scans(self.cur, self.base, "cur", "base")
        self.assertEqual(trend["resolved_count"], 1)  # Path_Traversal fixed
        self.assertGreater(trend["new_count"], 0)

        g = triage.gate(self.cur)
        html_doc = report.to_html("payments-api", self.cur, g, trend=trend, sections="summary,gate,trend,findings")
        self.assertIn("<!doctype html>", html_doc)
        self.assertIn("Scan Trend", html_doc)
        self.assertNotIn("Hotspots", html_doc)

        csv_text = report.to_csv(self.cur)
        rows = list(csv.reader(io.StringIO(csv_text)))
        self.assertEqual(rows[0][0], "score")
        self.assertEqual(len(rows), 6)  # header + 5 actionable


class GitLabAndComplianceTests(unittest.TestCase):
    def test_gitlab_adapter_rest_and_pagination(self):
        t = ScriptedTransport([
            ("GET", "&page=1", J([{"id": 1, "name": "p1"}], headers={"x-next-page": "2"})),
            ("GET", "&page=2", J([{"id": 2, "name": "p2"}], headers={})),
            ("GET", "/repository/files/.gitlab-ci.yml", J({"encoding": "base64", "content": "c3RhZ2VzOgogIC0gdGVzdAo="})),
            ("POST", "/pipeline", J({"id": 77, "status": "created"}, 201)),
        ])
        gl = GitLabAdapter("https://gitlab.invalid", token="secret-tok", transport=t, per_page=1)
        projs = gl.list_projects()
        self.assertEqual([p["id"] for p in projs], [1, 2])
        self.assertEqual(t.calls[0][2]["PRIVATE-TOKEN"], "secret-tok")
        self.assertIn("stages:", gl.get_file(1, ".gitlab-ci.yml"))
        pip = gl.trigger_pipeline(1, "main", {"SCAN_MODE": "manual"})
        self.assertEqual(pip["id"], 77)
        self.assertEqual(json.loads(t.calls[-1][3])["variables"][0]["key"], "SCAN_MODE")

    def test_gitlab_missing_token_raises(self):
        with mock.patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(GitLabError):
                GitLabAdapter(token="").list_projects()

    def test_compliance_check_remediation_and_manual_trigger(self):
        gl_fx = json.loads(GL_FIXTURE.read_text())
        cx_fx = json.loads(CX_FIXTURE.read_text())
        gl = DryRunGitLabAdapter(fixture=gl_fx)
        cx = DryRunAdapter(fixture=cx_fx)
        now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)

        rep = pipeline_compliance.check_all_compliance(gl, cx, max_age_days=14, now=now)
        self.assertEqual(rep["total_projects"], 3)
        self.assertEqual(rep["compliant_count"], 1)
        self.assertEqual(rep["non_compliant_count"], 2)
        by_name = {p["project"]: p for p in rep["projects"]}
        self.assertTrue(by_name["fintech/payments-api"]["compliant"])
        self.assertIn("missing_ci_scan_job", by_name["fintech/checkout-web"]["reasons"])
        self.assertIn("no_completed_cx_scan", by_name["fintech/checkout-web"]["reasons"])
        self.assertTrue(any(r.startswith("stale_scan_") for r in by_name["fintech/legacy-ledger"]["reasons"]))

        # Remediation is dry-run by default: zero mutating calls
        rem_dry = pipeline_compliance.plan_remediation(gl, rep, dry_run=True)
        self.assertTrue(rem_dry["dry_run"])
        self.assertEqual(rem_dry["remediation_count"], 1)
        self.assertFalse(any("create_merge_request" in x or "POST /api/v4/projects/102/merge_requests" in x for x in gl.log))

        # Manual scan trigger dry-run vs apply
        trig_dry = pipeline_compliance.trigger_manual_scan(cx, gl, 102, target="both", dry_run=True)
        self.assertTrue(trig_dry["dry_run"])
        self.assertEqual(len(trig_dry["planned"]), 2)
        trig_live = pipeline_compliance.trigger_manual_scan(cx, gl, 102, target="both", dry_run=False)
        self.assertIn("checkmarx", trig_live["triggered"])
        self.assertIn("gitlab", trig_live["triggered"])


class ExtendedCliTests(unittest.TestCase):
    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict("os.environ", {}, clear=True), redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def test_cli_rbac_and_compliance_and_report_defaults(self):
        code, out, _ = self.run_cli("rbac", "plan", "--policy", str(POLICY_YAML), "--fixture", str(RBAC_FIXTURE))
        self.assertEqual(code, 0)
        self.assertIn("DRY-RUN", out)
        self.assertIn("CREATE", out)

        code, out, _ = self.run_cli("rbac", "audit", "--policy", str(POLICY_YAML), "--fixture", str(RBAC_FIXTURE))
        self.assertEqual(code, 1)
        self.assertIn("DISABLED_USER_WITH_ACCESS", out)

        code, out, _ = self.run_cli(
            "compliance", "check", "--gitlab-fixture", str(GL_FIXTURE), "--cx-fixture", str(CX_FIXTURE),
            "--reference-date", "2026-12-20T12:00:00Z", "--remediate"
        )
        self.assertEqual(code, 1)
        self.assertIn("checkout-web", out)
        self.assertIn("Remediation (DRY-RUN)", out)

        code, out, _ = self.run_cli(
            "compliance", "trigger-scan", "--project", "102", "--gitlab-fixture", str(GL_FIXTURE),
            "--cx-fixture", str(CX_FIXTURE), "--target", "both"
        )
        self.assertEqual(code, 0)
        self.assertIn("DRY-RUN", out)

        code, out, _ = self.run_cli(
            "report", str(SAMPLE), "--baseline", str(BASELINE), "--format", "html", "--sections", "summary,gate,trend,findings"
        )
        self.assertEqual(code, 1)
        self.assertIn("SAST Custom Report", out)

    def test_report_filters_csv_outfile_and_ai_default_off(self):
        with tempfile.TemporaryDirectory() as td:
            out_csv = Path(td) / "filtered.csv"
            with mock.patch.dict("os.environ", {"LLM_API_KEY": "should-not-run"}, clear=True):
                with mock.patch("urllib.request.urlopen") as m_open:
                    out, err = io.StringIO(), io.StringIO()
                    with redirect_stdout(out), redirect_stderr(err):
                        code = cli.main([
                            "report", str(SAMPLE), "--severity", "CRITICAL",
                            "--format", "csv", "--out-file", str(out_csv),
                        ])
                    m_open.assert_not_called()
            self.assertEqual(code, 1)
            self.assertTrue(out_csv.exists())
            csv_rows = list(csv.reader(io.StringIO(out_csv.read_text(encoding="utf-8"))))
            self.assertEqual(len(csv_rows), 2)
            self.assertEqual(csv_rows[1][1], "CRITICAL")

    def test_remediation_apply_and_idempotency(self):
        gl_fx = json.loads(GL_FIXTURE.read_text())
        cx_fx = json.loads(CX_FIXTURE.read_text())
        gl = DryRunGitLabAdapter(fixture=gl_fx)
        cx = DryRunAdapter(fixture=cx_fx)
        now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
        rep = pipeline_compliance.check_all_compliance(gl, cx, max_age_days=14, now=now)
        rem_live = pipeline_compliance.plan_remediation(gl, rep, dry_run=False)
        self.assertFalse(rem_live["dry_run"])
        self.assertEqual(rem_live["actions"][0]["mode"], "applied")
        self.assertEqual(rem_live["actions"][0]["mr_iid"], 999)

        # If an open remediation MR already exists, plan_remediation does not duplicate it
        gl_fx.setdefault("merge_requests", {})["102"] = [{"iid": 42, "source_branch": "chore/add-checkmarx-sast-ci", "web_url": "https://gitlab.example.invalid/mr/42"}]
        rem_idem = pipeline_compliance.plan_remediation(DryRunGitLabAdapter(fixture=gl_fx), rep, dry_run=False)
        self.assertEqual(rem_idem["actions"][0]["mode"], "noop-open-mr")
        self.assertEqual(rem_idem["actions"][0]["mr_iid"], 42)

    def test_compliance_check_reference_date_flag(self):
        # Pinned before 2027-01-02 expiry: fintech/payments-api stays COMPLIANT
        code, out, _ = self.run_cli(
            "compliance", "check", "--gitlab-fixture", str(GL_FIXTURE), "--cx-fixture", str(CX_FIXTURE),
            "--reference-date", "2026-12-20T12:00:00Z", "--format", "json",
        )
        self.assertEqual(code, 1)
        data = json.loads(out)["compliance"]
        by_name = {p["project"]: p for p in data["projects"]}
        self.assertTrue(by_name["fintech/payments-api"]["compliant"])

        # After 2027-01-02 via --now alias: fintech/payments-api becomes stale / NON_COMPLIANT
        code, out, _ = self.run_cli(
            "compliance", "check", "--gitlab-fixture", str(GL_FIXTURE), "--cx-fixture", str(CX_FIXTURE),
            "--now", "2027-01-10T12:00:00Z", "--format", "json",
        )
        self.assertEqual(code, 1)
        data_late = json.loads(out)["compliance"]
        by_name_late = {p["project"]: p for p in data_late["projects"]}
        self.assertFalse(by_name_late["fintech/payments-api"]["compliant"])
        self.assertTrue(any(r.startswith("stale_scan_") for r in by_name_late["fintech/payments-api"]["reasons"]))

        # Invalid ISO string fails cleanly with exit code 2
        code, _, err = self.run_cli(
            "compliance", "check", "--gitlab-fixture", str(GL_FIXTURE), "--cx-fixture", str(CX_FIXTURE),
            "--reference-date", "not-a-date",
        )
        self.assertEqual(code, 2)
        self.assertIn("invalid --reference-date", err)


if __name__ == "__main__":
    unittest.main()
