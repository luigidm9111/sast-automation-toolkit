import argparse
import json
import sys
from pathlib import Path

from . import report, triage
from .adapter import CheckmarxOneAdapter, DryRunAdapter, SastError
from .llm import LLMClient
from .pipeline import run_scan


def build_parser():
    p = argparse.ArgumentParser(prog="sast-toolkit")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("summarize", help="triage an exported results JSON (offline)")
    s.add_argument("results")
    r = sub.add_parser("run", help="create project, scan, poll, triage")
    r.add_argument("--project", required=True)
    r.add_argument("--repo", required=True)
    r.add_argument("--branch", default="main")
    r.add_argument("--group", action="append", default=[])
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("--sample", help="results JSON used by --dry-run")
    r.add_argument("--export", choices=["pdf", "csv", "json"], help="also export a vendor report")
    r.add_argument("--out", default="reports")
    r.add_argument("--poll", type=float, default=10.0)
    for x in (s, r):
        x.add_argument("--format", choices=["md", "json"], default="md")
        x.add_argument("--max-critical", type=int, default=0)
        x.add_argument("--max-high", type=int, default=0)
        x.add_argument("--no-ai", action="store_true")
    return p


def _emit(project, findings, a):
    gate = triage.gate(findings, a.max_critical, a.max_high)
    ai = None
    client = LLMClient(enabled=not a.no_ai)
    if client.enabled:
        try:
            ai = client.chat(report.SYSTEM, report.ai_prompt(triage.summarise(findings)))
        except Exception as e:
            print("warning: AI summary skipped (%s)" % type(e).__name__, file=sys.stderr)
    sys.stdout.write(report.to_json(findings, gate) if a.format == "json" else report.to_markdown(project, findings, gate, ai))
    return 0 if gate[0] else 1


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        if a.cmd == "summarize":
            return _emit(Path(a.results).stem, triage.parse_results(json.loads(Path(a.results).read_text())), a)
        if a.dry_run:
            sample = json.loads(Path(a.sample).read_text()) if a.sample else {"results": []}
            adapter = DryRunAdapter(sample.get("results", sample) if isinstance(sample, dict) else sample)
        else:
            adapter = CheckmarxOneAdapter.from_env()
        res = run_scan(adapter, a.project, a.repo, a.branch, a.group, poll=a.poll,
                       log=lambda m: print(m, file=sys.stderr))
        if a.export and not a.dry_run:
            data = adapter.export_report(res["scan_id"], res["project_id"], a.export)
            out = Path(a.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / ("%s.%s" % (res["scan_id"], a.export))).write_bytes(data)
        if a.dry_run:
            print("\n".join("[dry-run] " + m for m in adapter.log), file=sys.stderr)
        return _emit(a.project, triage.parse_results(res["results"]), a)
    except (SastError, OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 2
