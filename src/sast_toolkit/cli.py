"""CLI entrypoint for sast-automation-toolkit."""
import argparse
import json
import sys
from pathlib import Path

from . import pipeline_compliance, rbac, report, triage
from .adapter import CheckmarxOneAdapter, DryRunAdapter, SastError
from .gitlab import DryRunGitLabAdapter, GitLabAdapter, GitLabError
from .llm import LLMClient
from .pipeline import run_scan


def _add_report_flags(p):
    p.add_argument("--format", choices=["md", "json", "html", "csv"], default="md")
    p.add_argument("--max-critical", type=int, default=0)
    p.add_argument("--max-high", type=int, default=0)
    p.add_argument("--baseline", help="baseline results JSON for scan trend comparison")
    p.add_argument("--severity", help="comma-separated severity filter (e.g. CRITICAL,HIGH)")
    p.add_argument("--status", help="comma-separated status filter (e.g. NEW,RECURRENT)")
    p.add_argument("--state", help="comma-separated state filter (e.g. CONFIRMED,TO_VERIFY)")
    p.add_argument("--project-filter", help="filter findings by project substring")
    p.add_argument("--query", help="filter findings by query substring")
    p.add_argument("--sections", help="comma-separated report sections (summary,gate,severity,trend,findings,hotspots,ai)")
    p.add_argument("--out-file", help="write rendered report to file in addition to stdout")
    p.add_argument("--ai", action="store_true", help="enable optional AI summary (off by default)")
    p.add_argument("--no-ai", action="store_true", help="explicitly disable AI summary (default)")


def build_parser():
    p = argparse.ArgumentParser(prog="sast-toolkit")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("summarize", help="triage an exported results JSON (offline)")
    s.add_argument("results")
    _add_report_flags(s)

    rp = sub.add_parser("report", help="generate custom filtered/trend report (MD/HTML/CSV/JSON)")
    rp.add_argument("results")
    rp.add_argument("--project", help="project label shown in report header")
    _add_report_flags(rp)

    r = sub.add_parser("run", help="create project, scan, poll, triage (dry-run by default)")
    r.add_argument("--project", required=True)
    r.add_argument("--repo", required=True)
    r.add_argument("--branch", default="main")
    r.add_argument("--group", action="append", default=[])
    r.add_argument("--dry-run", action="store_true", help="simulate without network (default)")
    r.add_argument("--apply", action="store_true", help="execute live Checkmarx API calls")
    r.add_argument("--sample", help="results JSON used in dry-run mode")
    r.add_argument("--export", choices=["pdf", "csv", "json"], help="also export a vendor report")
    r.add_argument("--out", default="reports")
    r.add_argument("--poll", type=float, default=10.0)
    _add_report_flags(r)

    rb = sub.add_parser("rbac", help="declarative Checkmarx One RBAC: plan, apply, audit")
    rb_sub = rb.add_subparsers(dest="rbac_cmd", required=True)
    for name in ("plan", "apply", "audit"):
        sp = rb_sub.add_parser(name)
        sp.add_argument("--policy", required=True, help="JSON or YAML RBAC policy file")
        sp.add_argument("--fixture", help="synthetic Checkmarx IAM fixture JSON for offline dry-run")
        sp.add_argument("--format", choices=["md", "json"], default="md")
        if name == "apply":
            sp.add_argument("--apply", action="store_true", help="execute changes (dry-run by default)")
            sp.add_argument("--prune", action="store_true", help="remove unmanaged assignments on target resources")
        elif name == "plan":
            sp.add_argument("--prune", action="store_true")

    cp = sub.add_parser("compliance", help="GitLab pipeline compliance and manual scan triggers")
    cp_sub = cp.add_subparsers(dest="comp_cmd", required=True)
    cc = cp_sub.add_parser("check", help="audit GitLab CI configs, scan recency, and quality gates")
    cc.add_argument("--search", help="filter GitLab projects by search term")
    cc.add_argument("--gitlab-fixture", help="synthetic GitLab fixture JSON")
    cc.add_argument("--cx-fixture", help="synthetic Checkmarx fixture JSON")
    cc.add_argument("--max-age-days", type=int, default=14)
    cc.add_argument("--max-critical", type=int, default=0)
    cc.add_argument("--max-high", type=int, default=0)
    cc.add_argument("--reference-date", "--now", dest="reference_date", help="ISO date/datetime reference for scan recency (default: current UTC time)")
    cc.add_argument("--remediate", action="store_true", help="plan (or apply with --apply) CI MR for non-compliant projects")
    cc.add_argument("--apply", action="store_true", help="execute remediation MRs (dry-run by default)")
    cc.add_argument("--format", choices=["md", "json"], default="md")

    ts = cp_sub.add_parser("trigger-scan", help="manually trigger Checkmarx scan and/or GitLab pipeline")
    ts.add_argument("--project", required=True, help="GitLab project ID or path_with_namespace")
    ts.add_argument("--repo", help="Git repo URL (override)")
    ts.add_argument("--branch", help="branch/ref (defaults to project default branch)")
    ts.add_argument("--target", choices=["checkmarx", "gitlab", "both"], default="checkmarx")
    ts.add_argument("--gitlab-fixture", help="synthetic GitLab fixture JSON")
    ts.add_argument("--cx-fixture", help="synthetic Checkmarx fixture JSON")
    ts.add_argument("--apply", action="store_true", help="actually trigger scan/pipeline (dry-run by default)")
    ts.add_argument("--format", choices=["md", "json"], default="md")

    return p


def _split_csv(val):
    return [x.strip() for x in val.split(",") if x.strip()] if val else None


def _emit(project, findings, a):
    filtered = triage.filter_findings(
        findings,
        severities=_split_csv(getattr(a, "severity", None)),
        states=_split_csv(getattr(a, "state", None)),
        statuses=_split_csv(getattr(a, "status", None)),
        project=getattr(a, "project_filter", None),
        query=getattr(a, "query", None),
    )
    trend = None
    if getattr(a, "baseline", None):
        base_raw = json.loads(Path(a.baseline).read_text(encoding="utf-8"))
        base_findings = triage.filter_findings(
            triage.parse_results(base_raw, default_project=project),
            severities=_split_csv(getattr(a, "severity", None)),
            states=_split_csv(getattr(a, "state", None)),
            statuses=_split_csv(getattr(a, "status", None)),
            project=getattr(a, "project_filter", None),
            query=getattr(a, "query", None),
        )
        trend = triage.compare_scans(filtered, base_findings, current_label=project, baseline_label=Path(a.baseline).stem)

    gate = triage.gate(filtered, a.max_critical, a.max_high)
    ai = None
    use_ai = bool(getattr(a, "ai", False)) and not bool(getattr(a, "no_ai", False))
    client = LLMClient(enabled=use_ai)
    if client.enabled:
        try:
            ai = client.chat(report.SYSTEM, report.ai_prompt(triage.summarise(filtered)))
        except Exception as e:
            print("warning: AI summary skipped (%s)" % type(e).__name__, file=sys.stderr)

    sections = getattr(a, "sections", None)
    if a.format == "json":
        rendered = report.to_json(filtered, gate, trend=trend, sections=sections)
    elif a.format == "html":
        rendered = report.to_html(project, filtered, gate, ai, trend=trend, sections=sections)
    elif a.format == "csv":
        rendered = report.to_csv(filtered)
    else:
        rendered = report.to_markdown(project, filtered, gate, ai, trend=trend, sections=sections)

    if getattr(a, "out_file", None):
        out_p = Path(a.out_file)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")

    sys.stdout.write(rendered)
    return 0 if gate[0] else 1


def _cx_adapter(fixture_path=None, apply=False):
    if fixture_path or not apply:
        fx = json.loads(Path(fixture_path).read_text(encoding="utf-8")) if fixture_path else {}
        return DryRunAdapter(fixture=fx), True
    return CheckmarxOneAdapter.from_env(), False


def _gl_adapter(fixture_path=None, apply=False):
    if fixture_path or not apply:
        fx = json.loads(Path(fixture_path).read_text(encoding="utf-8")) if fixture_path else {}
        return DryRunGitLabAdapter(fixture=fx), True
    return GitLabAdapter.from_env(), False


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        if a.cmd in ("summarize", "report"):
            raw = json.loads(Path(a.results).read_text(encoding="utf-8"))
            proj = getattr(a, "project", None) or Path(a.results).stem
            return _emit(proj, triage.parse_results(raw, default_project=proj), a)

        if a.cmd == "run":
            dry = not a.apply
            if dry:
                sample = json.loads(Path(a.sample).read_text(encoding="utf-8")) if a.sample else {"results": []}
                adapter = DryRunAdapter(sample.get("results", sample) if isinstance(sample, dict) else sample)
            else:
                adapter = CheckmarxOneAdapter.from_env()
            res = run_scan(adapter, a.project, a.repo, a.branch, a.group, poll=a.poll,
                           log=lambda m: print(m, file=sys.stderr))
            if a.export and not dry:
                data = adapter.export_report(res["scan_id"], res["project_id"], a.export)
                out = Path(a.out)
                out.mkdir(parents=True, exist_ok=True)
                (out / ("%s.%s" % (res["scan_id"], a.export))).write_bytes(data)
            if dry:
                print("\n".join("[dry-run] " + m for m in adapter.log), file=sys.stderr)
            return _emit(a.project, triage.parse_results(res["results"], default_project=a.project), a)

        if a.cmd == "rbac":
            policy = rbac.load_policy(a.policy)
            apply_mode = (a.rbac_cmd == "apply") and bool(getattr(a, "apply", False))
            adapter, _ = _cx_adapter(a.fixture, apply=apply_mode)
            state = rbac.fetch_state(adapter, policy)
            if a.rbac_cmd == "audit":
                res = rbac.audit_rbac(policy, state)
                out = json.dumps(res, indent=2) if a.format == "json" else rbac.audit_to_markdown(res)
                sys.stdout.write(out)
                return 0 if res["status"] == "PASS" else 1
            plan = rbac.plan_rbac(policy, state, prune=bool(getattr(a, "prune", False)))
            exec_res = rbac.apply_rbac(adapter, plan, dry_run=not apply_mode) if a.rbac_cmd == "apply" else None
            if a.format == "json":
                sys.stdout.write(json.dumps({"plan": plan, "execution": exec_res}, indent=2))
            else:
                sys.stdout.write(rbac.plan_to_markdown(plan, exec_res))
            return 0

        if a.cmd == "compliance":
            if a.comp_cmd == "check":
                gl, gl_dry = _gl_adapter(a.gitlab_fixture, apply=bool(a.apply))
                cx, _ = _cx_adapter(a.cx_fixture, apply=bool(a.apply))
                ref_now = None
                if a.reference_date:
                    ref_now = pipeline_compliance._parse_iso(a.reference_date)
                    if ref_now is None:
                        raise ValueError(f"invalid --reference-date value: {a.reference_date!r} (expected ISO date/datetime)")
                rep = pipeline_compliance.check_all_compliance(
                    gl, cx, search=a.search, max_age_days=a.max_age_days,
                    max_critical=a.max_critical, max_high=a.max_high, now=ref_now,
                )
                rem = None
                if a.remediate:
                    rem = pipeline_compliance.plan_remediation(gl, rep, dry_run=(gl_dry or not a.apply))
                if a.format == "json":
                    sys.stdout.write(json.dumps({"compliance": rep, "remediation": rem}, indent=2))
                else:
                    sys.stdout.write(pipeline_compliance.compliance_to_markdown(rep, rem))
                return 0 if rep["non_compliant_count"] == 0 else 1

            if a.comp_cmd == "trigger-scan":
                gl, gl_dry = _gl_adapter(a.gitlab_fixture, apply=bool(a.apply))
                cx, cx_dry = _cx_adapter(a.cx_fixture, apply=bool(a.apply))
                res = pipeline_compliance.trigger_manual_scan(
                    cx, gl, a.project, repo_url=a.repo, branch=a.branch,
                    target=a.target, dry_run=(gl_dry or cx_dry or not a.apply),
                )
                if a.format == "json":
                    sys.stdout.write(json.dumps(res, indent=2))
                else:
                    lines = [f"# Manual Scan Trigger: {res['project']}", "",
                             f"Mode: **{'DRY-RUN' if res['dry_run'] else 'APPLIED'}** · Target: **{res['target']}** · Branch: `{res['branch']}`", ""]
                    lines += [f"- `{p}`" for p in res["planned"]]
                    if res["triggered"]:
                        lines.append(f"- Triggered: `{json.dumps(res['triggered'])}`")
                    sys.stdout.write("\n".join(lines) + "\n")
                return 0
    except (SastError, GitLabError, OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
