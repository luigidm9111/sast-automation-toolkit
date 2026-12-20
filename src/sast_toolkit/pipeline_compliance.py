"""GitLab pipeline compliance checker, dry-run remediation, and manual scan trigger.

Checks every GitLab project for:
1. SAST/Checkmarx scan job presence in `.gitlab-ci.yml`
2. Recent completed pipeline/Checkmarx scan within `max_age_days`
3. Checkmarx quality gate thresholds (`max_critical`, `max_high`)

Never mutates GitLab repositories/pipelines or triggers scans unless `dry_run=False` (--apply).
"""
from datetime import datetime, timezone
import json
import re

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

from . import triage

DEFAULT_SCAN_PATTERNS = ("checkmarx", "cx-flow", "cx_scan", "cx-one", "ast-cli", "sast")

REMEDIATION_SNIPPET = """
checkmarx_one_sast:
  stage: test
  image: checkmarx/ast-cli:latest
  script:
    - cx scan create --project-name "$CI_PROJECT_PATH" -s . --branch "$CI_COMMIT_REF_NAME"
  rules:
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH || $CI_PIPELINE_SOURCE == "merge_request_event"
"""


def _parse_iso(ts):
    if not ts:
        return None
    s = str(ts).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def evaluate_ci_config(ci_yaml_text, patterns=DEFAULT_SCAN_PATTERNS):
    """Inspect `.gitlab-ci.yml` text for SAST/Checkmarx scan jobs or templates."""
    if not ci_yaml_text or not ci_yaml_text.strip():
        return {"has_ci_file": False, "has_scan_job": False, "matched_jobs": []}

    pats = [p.lower() for p in patterns]
    matched_jobs = []

    parsed = None
    if yaml is not None:
        try:
            parsed = yaml.safe_load(ci_yaml_text)
        except Exception:
            parsed = None

    if isinstance(parsed, dict):
        reserved = {"stages", "variables", "default", "workflow", "include", "image", "services", "cache"}
        for key, val in parsed.items():
            if key.startswith(".") or key in reserved:
                if key == "include" and any(p in json.dumps(val).lower() for p in pats):
                    matched_jobs.append("include:sast-template")
                continue
            blob = (key + " " + json.dumps(val, default=str)).lower()
            if any(p in blob for p in pats):
                matched_jobs.append(key)
    else:
        for line in ci_yaml_text.splitlines():
            m = re.match(r"^([A-Za-z0-9_.-]+):\s*$", line)
            if m and any(p in m.group(1).lower() for p in pats):
                matched_jobs.append(m.group(1))
        if not matched_jobs and any(p in ci_yaml_text.lower() for p in pats):
            matched_jobs.append("inline-scan-step")

    return {
        "has_ci_file": True,
        "has_scan_job": bool(matched_jobs),
        "matched_jobs": sorted(set(matched_jobs)),
    }


def _match_cx_project(cx_projects, gl_project):
    name = gl_project.get("name", "")
    full = gl_project.get("path_with_namespace", "")
    for p in cx_projects:
        if p.get("name") in (full, name):
            return p
    return None


def check_project_compliance(gitlab, cx_adapter, project, max_age_days=14, max_critical=0, max_high=0,
                             scan_patterns=DEFAULT_SCAN_PATTERNS, now=None, _cx_projects=None):
    now = now or datetime.now(timezone.utc)
    pid = project["id"]
    name = project.get("path_with_namespace") or project.get("name") or str(pid)
    branch = project.get("default_branch") or "main"

    ci_text = gitlab.get_file(pid, ".gitlab-ci.yml", ref=branch)
    ci_eval = evaluate_ci_config(ci_text, patterns=scan_patterns)

    pipelines = gitlab.list_pipelines(pid, ref=branch, per_page=5)
    latest_pipeline = pipelines[0] if pipelines else None
    pipeline_ok = bool(latest_pipeline and str(latest_pipeline.get("status", "")).lower() == "success")
    pipeline_scan_job_ok = False
    if latest_pipeline:
        jobs = gitlab.list_pipeline_jobs(pid, latest_pipeline["id"])
        pats = [p.lower() for p in scan_patterns]
        scan_jobs = [j for j in jobs if any(p in str(j.get("name", "")).lower() for p in pats)]
        if scan_jobs:
            pipeline_scan_job_ok = any(str(j.get("status", "")).lower() == "success" for j in scan_jobs)

    cx_projects = _cx_projects if _cx_projects is not None else cx_adapter.list_projects()
    cx_proj = _match_cx_project(cx_projects, project)
    latest_scan = None
    scan_age_days = None
    scan_recent = False
    gate_result = None

    if cx_proj:
        scans = cx_adapter.list_scans(project_id=cx_proj["id"], limit=10)
        completed = [s for s in scans if str(s.get("status", "")).lower() == "completed"]
        if completed:
            completed.sort(key=lambda s: str(s.get("createdAt") or s.get("updatedAt") or ""), reverse=True)
            latest_scan = completed[0]
            ts = _parse_iso(latest_scan.get("createdAt") or latest_scan.get("updatedAt"))
            if ts is not None:
                scan_age_days = round((now - ts).total_seconds() / 86400.0, 2)
                scan_recent = scan_age_days <= max_age_days
            else:
                scan_recent = True
            raw_res = cx_adapter.get_results(latest_scan["id"])
            findings = triage.parse_results(raw_res, default_project=name)
            passed, g_reasons = triage.gate(findings, max_critical=max_critical, max_high=max_high)
            gate_result = {"passed": passed, "reasons": g_reasons}

    reasons = []
    if not ci_eval["has_ci_file"]:
        reasons.append("missing_gitlab_ci")
    elif not ci_eval["has_scan_job"]:
        reasons.append("missing_ci_scan_job")
    if not latest_pipeline:
        reasons.append("no_pipeline_history")
    elif not pipeline_ok:
        reasons.append(f"latest_pipeline_{latest_pipeline.get('status', 'unknown')}")
    elif ci_eval["has_scan_job"] and not pipeline_scan_job_ok:
        reasons.append("scan_job_not_executed_in_latest_pipeline")

    if not cx_proj or not latest_scan:
        reasons.append("no_completed_cx_scan")
    elif not scan_recent:
        reasons.append(f"stale_scan_{scan_age_days}d_gt_{max_age_days}d")

    if gate_result and not gate_result["passed"]:
        reasons.append("quality_gate_failed:" + ",".join(gate_result["reasons"]))

    return {
        "project_id": pid,
        "project": name,
        "default_branch": branch,
        "repo_url": project.get("http_url_to_repo") or "",
        "compliant": len(reasons) == 0,
        "reasons": reasons,
        "ci_has_file": ci_eval["has_ci_file"],
        "ci_has_scan_job": ci_eval["has_scan_job"],
        "matched_jobs": ci_eval["matched_jobs"],
        "latest_pipeline": {
            "id": latest_pipeline.get("id"),
            "status": latest_pipeline.get("status"),
            "created_at": latest_pipeline.get("created_at"),
        } if latest_pipeline else None,
        "cx_project_id": cx_proj.get("id") if cx_proj else None,
        "latest_cx_scan": {
            "id": latest_scan.get("id"),
            "status": latest_scan.get("status"),
            "age_days": scan_age_days,
        } if latest_scan else None,
        "gate": gate_result,
    }


def check_all_compliance(gitlab, cx_adapter, search=None, max_age_days=14, max_critical=0, max_high=0,
                         scan_patterns=DEFAULT_SCAN_PATTERNS, now=None):
    cx_projects = cx_adapter.list_projects()
    gl_projects = gitlab.list_projects(search=search)
    results = [
        check_project_compliance(
            gitlab, cx_adapter, p, max_age_days=max_age_days, max_critical=max_critical,
            max_high=max_high, scan_patterns=scan_patterns, now=now, _cx_projects=cx_projects,
        )
        for p in gl_projects
    ]
    non_compliant = [r for r in results if not r["compliant"]]
    return {
        "total_projects": len(results),
        "compliant_count": len(results) - len(non_compliant),
        "non_compliant_count": len(non_compliant),
        "max_age_days": max_age_days,
        "max_critical": max_critical,
        "max_high": max_high,
        "projects": results,
        "non_compliant": non_compliant,
    }


def plan_remediation(gitlab, compliance_report, dry_run=True):
    """Propose or apply `.gitlab-ci.yml` SAST MR for non-compliant projects missing scan job.

    Dry-run by default: never modifies GitLab branches, files or MRs unless dry_run=False.
    """
    actions = []
    branch_name = "chore/add-checkmarx-sast-ci"
    for p in compliance_report["non_compliant"]:
        if p["ci_has_scan_job"]:
            continue
        pid = p["project_id"]
        target_branch = p["default_branch"] or "main"
        existing_ci = gitlab.get_file(pid, ".gitlab-ci.yml", ref=target_branch)
        new_ci = ((existing_ci.rstrip() + "\n\n") if existing_ci else "stages:\n  - test\n\n") + REMEDIATION_SNIPPET.lstrip()
        if dry_run:
            actions.append({
                "project": p["project"],
                "project_id": pid,
                "mode": "dry-run",
                "planned": [
                    f"POST /api/v4/projects/{pid}/repository/branches branch={branch_name} ref={target_branch}",
                    f"{'POST' if existing_ci is None else 'PUT'} /api/v4/projects/{pid}/repository/files/.gitlab-ci.yml branch={branch_name}",
                    f"POST /api/v4/projects/{pid}/merge_requests {branch_name}->{target_branch}",
                ],
            })
        else:
            open_mrs = gitlab.list_merge_requests(pid, state="opened")
            existing_mr = next((m for m in open_mrs if m.get("source_branch") == branch_name), None)
            if existing_mr:
                actions.append({
                    "project": p["project"], "project_id": pid, "mode": "noop-open-mr",
                    "branch": branch_name, "mr_iid": existing_mr.get("iid"), "mr_url": existing_mr.get("web_url"),
                })
                continue
            gitlab.create_branch(pid, branch_name, target_branch)
            gitlab.upsert_file(
                pid, ".gitlab-ci.yml", branch_name, new_ci,
                "chore(ci): add Checkmarx One SAST scan job", create=(existing_ci is None),
            )
            mr = gitlab.create_merge_request(
                pid, branch_name, target_branch,
                "chore(security): add Checkmarx One SAST pipeline job",
                "Automated compliance remediation MR adding Checkmarx One SAST scanning.",
            )
            actions.append({
                "project": p["project"], "project_id": pid, "mode": "applied",
                "branch": branch_name, "mr_iid": mr.get("iid"), "mr_url": mr.get("web_url"),
            })
    return {"dry_run": dry_run, "remediation_count": len(actions), "actions": actions}


def trigger_manual_scan(cx_adapter, gitlab_adapter, project_ref, repo_url=None, branch=None,
                        target="checkmarx", variables=None, dry_run=True):
    """Manually trigger a Checkmarx One scan and/or GitLab CI pipeline. Dry-run by default."""
    gl_proj = gitlab_adapter.get_project(project_ref) if gitlab_adapter else {"id": project_ref, "name": str(project_ref), "default_branch": "main"}
    proj_name = gl_proj.get("path_with_namespace") or gl_proj.get("name") or str(project_ref)
    use_branch = branch or gl_proj.get("default_branch") or "main"
    use_repo = repo_url or gl_proj.get("http_url_to_repo") or f"https://gitlab.example.invalid/{proj_name}.git"

    planned, triggered = [], {}
    if target in ("checkmarx", "both"):
        if dry_run:
            planned.append(f"[dry-run] ensure Checkmarx project '{proj_name}' and POST /api/scans branch={use_branch}")
        else:
            cx_adapter.authenticate()
            cx_pid = cx_adapter.ensure_project(proj_name, [])
            scan_id = cx_adapter.start_scan(cx_pid, use_repo, use_branch)
            triggered["checkmarx"] = {"project_id": cx_pid, "scan_id": scan_id, "branch": use_branch}
    if target in ("gitlab", "both"):
        if dry_run:
            planned.append(f"[dry-run] POST /api/v4/projects/{gl_proj['id']}/pipeline ref={use_branch}")
        else:
            pip = gitlab_adapter.trigger_pipeline(gl_proj["id"], use_branch, variables=variables)
            triggered["gitlab"] = {"pipeline_id": pip.get("id"), "status": pip.get("status"), "web_url": pip.get("web_url")}

    return {
        "project": proj_name,
        "branch": use_branch,
        "target": target,
        "dry_run": dry_run,
        "planned": planned,
        "triggered": triggered,
    }


def compliance_to_markdown(rep, remediation=None):
    L = [
        "# Pipeline Compliance Report",
        "",
        f"Projects: **{rep['total_projects']}** · Compliant: **{rep['compliant_count']}** · "
        f"Non-compliant: **{rep['non_compliant_count']}** "
        f"(policy: scan <= {rep['max_age_days']}d, max_critical={rep['max_critical']}, max_high={rep['max_high']})",
        "",
        "| Project | Status | CI Job | Latest Pipeline | Latest Cx Scan | Gate | Reasons |",
        "|---|---|---|---|---|---|---|",
    ]
    for p in rep["projects"]:
        st = "COMPLIANT" if p["compliant"] else "NON_COMPLIANT"
        ci = ", ".join(p["matched_jobs"]) if p["ci_has_scan_job"] else "MISSING"
        pip = p["latest_pipeline"]["status"] if p["latest_pipeline"] else "-"
        cxs = f"{p['latest_cx_scan']['status']} ({p['latest_cx_scan']['age_days']}d)" if p["latest_cx_scan"] else "-"
        gt = ("PASS" if p["gate"]["passed"] else "FAIL") if p["gate"] else "-"
        rs = ", ".join(p["reasons"]) or "-"
        L.append(f"| {p['project']} | {st} | {ci} | {pip} | {cxs} | {gt} | {rs} |")
    if rep["non_compliant"]:
        L += ["", "## Non-Compliant Projects", ""]
        for p in rep["non_compliant"]:
            L.append(f"- **{p['project']}** (`{p['project_id']}`): {', '.join(p['reasons'])}")
    if remediation and remediation["actions"]:
        L += ["", f"## Remediation ({'DRY-RUN' if remediation['dry_run'] else 'APPLIED'})", ""]
        for a in remediation["actions"]:
            detail = "; ".join(a.get("planned", [])) or a.get("mr_url", a.get("branch", ""))
            L.append(f"- **{a['project']}**: {detail}")
    return "\n".join(L) + "\n"
