"""Parse results, filter, deduplicate, score, compare trends, and apply a quality gate."""
from collections import Counter
from dataclasses import dataclass, asdict

SEV_WEIGHT = {"CRITICAL": 70, "HIGH": 40, "MEDIUM": 15, "LOW": 3, "INFO": 1}
STATE_FACTOR = {"URGENT": 2.0, "CONFIRMED": 1.5, "TO_VERIFY": 1.0,
                "PROPOSED_NOT_EXPLOITABLE": 0.3, "NOT_EXPLOITABLE": 0.0}
STATUS_FACTOR = {"NEW": 1.5, "RECURRENT": 1.0, "FIXED": 0.0}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


@dataclass
class Finding:
    id: str
    similarity_id: str
    severity: str
    state: str
    status: str
    query: str
    language: str
    file: str
    line: int
    score: float = 0.0
    project: str = ""


def parse_results(raw, default_project=""):
    """Accepts a list of result dicts or {'results': [...]}; skips non-SAST entries."""
    items = raw.get("results", []) if isinstance(raw, dict) else raw
    out = []
    for r in items:
        if r.get("type", "sast") != "sast":
            continue
        d = r.get("data") or {}
        node = (d.get("nodes") or [{}])[0]
        proj = str(r.get("projectName") or r.get("project") or default_project or "")
        f = Finding(
            str(r.get("id", "")),
            str(r.get("similarityId") or r.get("id", "")),
            str(r.get("severity", "INFO")).upper(),
            str(r.get("state", "TO_VERIFY")).upper(),
            str(r.get("status", "RECURRENT")).upper(),
            d.get("queryName", "unknown"),
            d.get("languageName", ""),
            node.get("fileName", ""),
            int(node.get("line") or 0),
            project=proj,
        )
        f.score = round(
            SEV_WEIGHT.get(f.severity, 1)
            * STATE_FACTOR.get(f.state, 1.0)
            * STATUS_FACTOR.get(f.status, 1.0),
            1,
        )
        out.append(f)
    return out


def filter_findings(findings, severities=None, states=None, statuses=None, project=None, query=None):
    """Filter findings by severity, state, status, project name, or query substring."""
    sev_set = {s.upper() for s in severities} if severities else None
    state_set = {s.upper() for s in states} if states else None
    status_set = {s.upper() for s in statuses} if statuses else None
    proj_l = project.lower() if project else None
    query_l = query.lower() if query else None
    out = []
    for f in findings:
        if sev_set and f.severity.upper() not in sev_set:
            continue
        if state_set and f.state.upper() not in state_set:
            continue
        if status_set and f.status.upper() not in status_set:
            continue
        if proj_l and proj_l not in (f.project or "").lower():
            continue
        if query_l and query_l not in (f.query or "").lower():
            continue
        out.append(f)
    return out


def prioritise(findings, include_zero=False):
    """Deduplicate on similarity id (keep highest score), drop score 0 unless asked, sort desc."""
    best = {}
    for f in findings:
        if f.similarity_id not in best or f.score > best[f.similarity_id].score:
            best[f.similarity_id] = f
    res = [f for f in best.values() if include_zero or f.score > 0]
    return sorted(res, key=lambda f: (-f.score, f.file, f.line))


def summarise(findings, top=5):
    ranked = prioritise(findings)
    return {
        "total_raw": len(findings),
        "total_unique_actionable": len(ranked),
        "by_severity": dict(Counter(f.severity for f in ranked)),
        "by_status": dict(Counter(f.status for f in ranked)),
        "top_queries": Counter(f.query for f in ranked).most_common(top),
        "hotspots": Counter(f.file for f in ranked).most_common(top),
        "top_findings": [asdict(f) for f in ranked[:top]],
    }


def _finding_key(f):
    return f.similarity_id or f"{f.query}:{f.file}:{f.line}"


def compare_scans(current_findings, baseline_findings, current_label="current", baseline_label="baseline"):
    """Compare two scans (deduplicated actionable findings) and compute trend deltas."""
    cur_ranked = prioritise(current_findings)
    base_ranked = prioritise(baseline_findings)
    cur_map = {_finding_key(f): f for f in cur_ranked}
    base_map = {_finding_key(f): f for f in base_ranked}

    new_keys = [k for k in cur_map if k not in base_map]
    resolved_keys = [k for k in base_map if k not in cur_map]
    persistent_keys = [k for k in cur_map if k in base_map]

    cur_sev = Counter(f.severity for f in cur_ranked)
    base_sev = Counter(f.severity for f in base_ranked)
    sev_delta = {s: cur_sev[s] - base_sev[s] for s in SEVERITIES if cur_sev[s] or base_sev[s]}

    cur_risk = round(sum(f.score for f in cur_ranked), 1)
    base_risk = round(sum(f.score for f in base_ranked), 1)
    risk_delta = round(cur_risk - base_risk, 1)

    if len(new_keys) == 0 and len(resolved_keys) == 0 and risk_delta == 0:
        direction = "unchanged"
    elif risk_delta < 0 or (len(resolved_keys) > len(new_keys) and risk_delta <= 0):
        direction = "improved"
    elif risk_delta > 0 or len(new_keys) > len(resolved_keys):
        direction = "worsened"
    else:
        direction = "mixed"

    return {
        "baseline_label": baseline_label,
        "current_label": current_label,
        "baseline_total": len(base_ranked),
        "current_total": len(cur_ranked),
        "net_findings_delta": len(cur_ranked) - len(base_ranked),
        "baseline_risk_score": base_risk,
        "current_risk_score": cur_risk,
        "risk_score_delta": risk_delta,
        "direction": direction,
        "severity_delta": sev_delta,
        "new_count": len(new_keys),
        "resolved_count": len(resolved_keys),
        "persistent_count": len(persistent_keys),
        "new_findings": [asdict(cur_map[k]) for k in new_keys],
        "resolved_findings": [asdict(base_map[k]) for k in resolved_keys],
    }


def gate(findings, max_critical=0, max_high=0):
    """Return (passed, reasons). Counts unique, actionable findings only."""
    sev = Counter(f.severity for f in prioritise(findings))
    reasons = []
    if sev["CRITICAL"] > max_critical:
        reasons.append("CRITICAL %d > %d" % (sev["CRITICAL"], max_critical))
    if sev["HIGH"] > max_high:
        reasons.append("HIGH %d > %d" % (sev["HIGH"], max_high))
    return not reasons, reasons
