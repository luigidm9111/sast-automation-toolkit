"""Parse results, deduplicate, score, prioritise and apply a quality gate."""
from collections import Counter
from dataclasses import dataclass, asdict

SEV_WEIGHT = {"CRITICAL": 70, "HIGH": 40, "MEDIUM": 15, "LOW": 3, "INFO": 1}
STATE_FACTOR = {"URGENT": 2.0, "CONFIRMED": 1.5, "TO_VERIFY": 1.0,
                "PROPOSED_NOT_EXPLOITABLE": 0.3, "NOT_EXPLOITABLE": 0.0}
STATUS_FACTOR = {"NEW": 1.5, "RECURRENT": 1.0, "FIXED": 0.0}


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


def parse_results(raw):
    """Accepts a list of result dicts or {'results': [...]}; skips non-SAST entries."""
    items = raw.get("results", []) if isinstance(raw, dict) else raw
    out = []
    for r in items:
        if r.get("type", "sast") != "sast":
            continue
        d = r.get("data") or {}
        node = (d.get("nodes") or [{}])[0]
        f = Finding(str(r.get("id", "")), str(r.get("similarityId") or r.get("id", "")),
                    str(r.get("severity", "INFO")).upper(), str(r.get("state", "TO_VERIFY")).upper(),
                    str(r.get("status", "RECURRENT")).upper(), d.get("queryName", "unknown"),
                    d.get("languageName", ""), node.get("fileName", ""), int(node.get("line") or 0))
        f.score = round(SEV_WEIGHT.get(f.severity, 1) * STATE_FACTOR.get(f.state, 1.0)
                        * STATUS_FACTOR.get(f.status, 1.0), 1)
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
        "total_raw": len(findings), "total_unique_actionable": len(ranked),
        "by_severity": dict(Counter(f.severity for f in ranked)),
        "by_status": dict(Counter(f.status for f in ranked)),
        "top_queries": Counter(f.query for f in ranked).most_common(top),
        "hotspots": Counter(f.file for f in ranked).most_common(top),
        "top_findings": [asdict(f) for f in ranked[:top]],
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
