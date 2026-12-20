"""Custom SAST reporting: configurable sections, filters, scan-to-scan trends, MD/HTML/CSV/JSON."""
import csv
import html
import io
import json

from .triage import SEVERITIES, prioritise, summarise

ALL_SECTIONS = ("summary", "gate", "severity", "trend", "findings", "hotspots", "ai")

SYSTEM = (
    "You summarise static-analysis statistics for a development team. Use only the "
    "provided numbers and query names; do not invent vulnerabilities, files or fixes "
    "that are not in the input. Be concise."
)


def parse_sections(raw):
    if not raw:
        return ALL_SECTIONS
    if isinstance(raw, str):
        items = [s.strip().lower() for s in raw.split(",") if s.strip()]
    else:
        items = [str(s).strip().lower() for s in raw if str(s).strip()]
    valid = tuple(s for s in items if s in ALL_SECTIONS)
    return valid or ALL_SECTIONS


def ai_prompt(summary):
    """Only aggregate data leaves the machine: counts and query names, never source paths."""
    slim = {k: summary[k] for k in ("total_unique_actionable", "by_severity", "by_status", "top_queries")}
    return (
        "Statistics:\n%s\nWrite 1) a 3-sentence summary, 2) a recommended fix order for the "
        "top query types, 3) one process improvement." % json.dumps(slim)
    )


def to_json(findings, gate_result=None, trend=None, sections=None):
    sec = set(parse_sections(sections))
    s = summarise(findings)
    out = {}
    if "summary" in sec:
        out.update({
            "total_raw": s["total_raw"],
            "total_unique_actionable": s["total_unique_actionable"],
        })
    if "severity" in sec:
        out["by_severity"] = s["by_severity"]
        out["by_status"] = s["by_status"]
    if "findings" in sec:
        out["top_queries"] = s["top_queries"]
        out["top_findings"] = s["top_findings"]
    if "hotspots" in sec:
        out["hotspots"] = s["hotspots"]
    if "gate" in sec and gate_result is not None:
        out["gate"] = {"passed": gate_result[0], "reasons": gate_result[1]}
    if "trend" in sec and trend is not None:
        out["trend"] = trend
    return json.dumps(out, indent=2)


def to_csv(findings, include_zero=False):
    ranked = prioritise(findings, include_zero=include_zero)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["score", "severity", "status", "state", "query", "language", "project", "file", "line", "similarity_id"])
    for f in ranked:
        w.writerow([f.score, f.severity, f.status, f.state, f.query, f.language, f.project, f.file, f.line, f.similarity_id])
    return buf.getvalue()


def to_markdown(project, findings, gate_result=None, ai=None, trend=None, sections=None, top=10):
    sec = set(parse_sections(sections))
    s = summarise(findings, top=top)
    L = ["# SAST summary: %s" % project, ""]
    if "summary" in sec:
        L += ["Unique actionable findings: **%d** (raw: %d)" % (s["total_unique_actionable"], s["total_raw"]), ""]
    if "gate" in sec and gate_result is not None:
        L += ["Quality gate: **%s** %s" % ("PASS" if gate_result[0] else "FAIL", "; ".join(gate_result[1])), ""]
    if "severity" in sec:
        L += ["| Severity | Count |", "|---|---|"] + ["| %s | %d |" % kv for kv in sorted(s["by_severity"].items())]
    if "trend" in sec and trend is not None:
        L += [
            "",
            "## Trend (%s -> %s)" % (trend["baseline_label"], trend["current_label"]),
            "",
            "Direction: **%s** · Findings: %d -> %d (%+d) · Risk score: %.1f -> %.1f (%+.1f) · New: **%d** · Resolved: **%d**"
            % (trend["direction"].upper(), trend["baseline_total"], trend["current_total"],
               trend["net_findings_delta"], trend["baseline_risk_score"], trend["current_risk_score"],
               trend["risk_score_delta"], trend["new_count"], trend["resolved_count"]),
        ]
        if trend["severity_delta"]:
            L += ["", "| Severity | Delta |", "|---|---|"] + [
                "| %s | %+d |" % (sev, trend["severity_delta"][sev])
                for sev in SEVERITIES if sev in trend["severity_delta"]
            ]
    if "ai" in sec and ai:
        L += ["", "## AI-assisted summary (unverified)", "", ai]
    if "findings" in sec:
        L += ["", "## Top findings", "", "| Score | Sev | Status | Query | Location |", "|---|---|---|---|---|"]
        for f in s["top_findings"]:
            L.append("| %s | %s | %s/%s | %s | %s:%d |" % (
                f["score"], f["severity"], f["status"], f["state"], f["query"], f["file"], f["line"]
            ))
    if "hotspots" in sec:
        L += ["", "## Hotspots", ""] + ["- %s (%d)" % kv for kv in s["hotspots"]]
    return "\n".join(L) + "\n"


def to_html(project, findings, gate_result=None, ai=None, trend=None, sections=None, top=15):
    sec = set(parse_sections(sections))
    s = summarise(findings, top=top)
    esc = html.escape
    sev_colors = {
        "CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308", "LOW": "#3b82f6", "INFO": "#64748b",
    }
    gate_badge = ""
    if "gate" in sec and gate_result is not None:
        ok = gate_result[0]
        reasons = esc("; ".join(gate_result[1])) if gate_result[1] else "Thresholds satisfied"
        cls = "pass" if ok else "fail"
        lbl = "PASS" if ok else "FAIL"
        gate_badge = f'<div class="gate {cls}"><strong>Quality Gate: {lbl}</strong> — {reasons}</div>'

    sev_rows = ""
    if "severity" in sec:
        max_c = max(s["by_severity"].values(), default=1)
        for sev in SEVERITIES:
            cnt = s["by_severity"].get(sev, 0)
            pct = int((cnt / max_c) * 100) if max_c else 0
            col = sev_colors[sev]
            sev_rows += (
                f'<div class="bar-row"><span class="pill" style="background:{col}">{sev}</span>'
                f'<div class="bar-track"><div class="bar-fill" style="width:{pct}%;background:{col}"></div></div>'
                f'<span class="bar-val">{cnt}</span></div>'
            )

    trend_html = ""
    if "trend" in sec and trend is not None:
        t_rows = "".join(
            f"<tr><td>{esc(sev)}</td><td>{trend['severity_delta'][sev]:+d}</td></tr>"
            for sev in SEVERITIES if sev in trend["severity_delta"]
        )
        trend_html = f"""
        <section class="card">
          <h2>Scan Trend ({esc(trend['baseline_label'])} → {esc(trend['current_label'])})</h2>
          <div class="kpis">
            <div class="kpi"><span>Direction</span><strong>{esc(trend['direction'].upper())}</strong></div>
            <div class="kpi"><span>Findings Delta</span><strong>{trend['net_findings_delta']:+d}</strong></div>
            <div class="kpi"><span>Risk Score Delta</span><strong>{trend['risk_score_delta']:+.1f}</strong></div>
            <div class="kpi"><span>New / Resolved</span><strong>+{trend['new_count']} / -{trend['resolved_count']}</strong></div>
          </div>
          <table><thead><tr><th>Severity</th><th>Delta</th></tr></thead><tbody>{t_rows or '<tr><td colspan="2">No delta</td></tr>'}</tbody></table>
        </section>"""

    finding_rows = ""
    if "findings" in sec:
        for f in s["top_findings"]:
            col = sev_colors.get(f["severity"], "#64748b")
            finding_rows += (
                f"<tr><td>{f['score']}</td>"
                f"<td><span class='pill' style='background:{col}'>{esc(f['severity'])}</span></td>"
                f"<td>{esc(f['status'])}/{esc(f['state'])}</td>"
                f"<td>{esc(f['query'])}</td>"
                f"<td><code>{esc(f['file'])}:{f['line']}</code></td></tr>"
            )

    hotspots_html = ""
    if "hotspots" in sec:
        items = "".join(f"<li><code>{esc(fp)}</code> <strong>({cnt})</strong></li>" for fp, cnt in s["hotspots"])
        hotspots_html = f'<section class="card"><h2>Hotspots</h2><ul>{items or "<li>None</li>"}</ul></section>'

    ai_html = ""
    if "ai" in sec and ai:
        ai_html = f'<section class="card"><h2>AI-assisted summary (unverified)</h2><p>{esc(ai)}</p></section>'

    summary_html = ""
    if "summary" in sec:
        summary_html = f"""
        <div class="kpis">
          <div class="kpi"><span>Unique Actionable</span><strong>{s['total_unique_actionable']}</strong></div>
          <div class="kpi"><span>Raw Findings</span><strong>{s['total_raw']}</strong></div>
          <div class="kpi"><span>Critical</span><strong>{s['by_severity'].get('CRITICAL', 0)}</strong></div>
          <div class="kpi"><span>High</span><strong>{s['by_severity'].get('HIGH', 0)}</strong></div>
        </div>"""

    findings_sec = ""
    if "findings" in sec:
        findings_sec = f"""
        <section class="card">
          <h2>Top Findings</h2>
          <table><thead><tr><th>Score</th><th>Severity</th><th>Status</th><th>Query</th><th>Location</th></tr></thead>
          <tbody>{finding_rows or '<tr><td colspan="5">No actionable findings</td></tr>'}</tbody></table>
        </section>"""

    sev_sec = f'<section class="card"><h2>Severity Breakdown</h2>{sev_rows}</section>' if "severity" in sec else ""

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>SAST Report - {esc(project)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0f172a; color:#e2e8f0; margin:0; padding:24px; }}
  .wrap {{ max-width:1040px; margin:0 auto; }}
  h1 {{ margin:0 0 6px; font-size:24px; }}
  h2 {{ margin:0 0 12px; font-size:16px; color:#93c5fd; }}
  .sub {{ color:#94a3b8; margin-bottom:16px; font-size:13px; }}
  .gate {{ padding:12px 16px; border-radius:8px; margin-bottom:16px; font-size:14px; }}
  .gate.pass {{ background:#064e3b; border:1px solid #10b981; color:#a7f3d0; }}
  .gate.fail {{ background:#450a0a; border:1px solid #ef4444; color:#fecaca; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:16px; }}
  .kpi {{ background:#1e293b; border:1px solid #334155; border-radius:8px; padding:12px; }}
  .kpi span {{ display:block; font-size:11px; color:#94a3b8; text-transform:uppercase; }}
  .kpi strong {{ font-size:22px; color:#f8fafc; }}
  .card {{ background:#1e293b; border:1px solid #334155; border-radius:10px; padding:16px; margin-bottom:16px; }}
  .bar-row {{ display:flex; align-items:center; gap:10px; margin:8px 0; }}
  .bar-track {{ flex:1; background:#0f172a; height:10px; border-radius:99px; overflow:hidden; }}
  .bar-fill {{ height:100%; border-radius:99px; }}
  .bar-val {{ width:32px; text-align:right; font-weight:600; }}
  .pill {{ display:inline-block; min-width:68px; text-align:center; padding:2px 8px; border-radius:99px; font-size:11px; font-weight:700; color:#fff; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #334155; }}
  th {{ color:#94a3b8; font-weight:600; }}
  code {{ color:#cbd5e1; font-family:ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; }}
  ul {{ margin:0; padding-left:18px; }}
  li {{ margin:4px 0; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>SAST Custom Report: {esc(project)}</h1>
  <div class="sub">sast-automation-toolkit · deterministic triage &amp; trend analysis</div>
  {gate_badge}
  {summary_html}
  {sev_sec}
  {trend_html}
  {findings_sec}
  {hotspots_html}
  {ai_html}
</div>
</body>
</html>
"""
