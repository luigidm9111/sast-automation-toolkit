import json

from .triage import summarise

SYSTEM = ("You summarise static-analysis statistics for a development team. Use only the "
          "provided numbers and query names; do not invent vulnerabilities, files or fixes "
          "that are not in the input. Be concise.")


def ai_prompt(summary):
    """Only aggregate data leaves the machine: counts and query names, never source paths."""
    slim = {k: summary[k] for k in ("total_unique_actionable", "by_severity", "by_status", "top_queries")}
    return ("Statistics:\n%s\nWrite 1) a 3-sentence summary, 2) a recommended fix order for the "
            "top query types, 3) one process improvement." % json.dumps(slim))


def to_json(findings, gate_result=None):
    s = summarise(findings)
    if gate_result:
        s["gate"] = {"passed": gate_result[0], "reasons": gate_result[1]}
    return json.dumps(s, indent=2)


def to_markdown(project, findings, gate_result=None, ai=None):
    s = summarise(findings, top=10)
    L = ["# SAST summary: %s" % project, "",
         "Unique actionable findings: **%d** (raw: %d)" % (s["total_unique_actionable"], s["total_raw"]), ""]
    if gate_result:
        L.append("Quality gate: **%s** %s" % ("PASS" if gate_result[0] else "FAIL", "; ".join(gate_result[1])))
        L.append("")
    L += ["| Severity | Count |", "|---|---|"] + ["| %s | %d |" % kv for kv in sorted(s["by_severity"].items())]
    if ai:
        L += ["", "## AI-assisted summary (unverified)", "", ai]
    L += ["", "## Top findings", "", "| Score | Sev | Status | Query | Location |", "|---|---|---|---|---|"]
    for f in s["top_findings"]:
        L.append("| %s | %s | %s/%s | %s | %s:%d |" % (f["score"], f["severity"], f["status"], f["state"],
                                                     f["query"], f["file"], f["line"]))
    L += ["", "## Hotspots", ""] + ["- %s (%d)" % kv for kv in s["hotspots"]]
    return "\n".join(L) + "\n"
