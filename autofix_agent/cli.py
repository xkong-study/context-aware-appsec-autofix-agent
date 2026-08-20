from __future__ import annotations

import argparse
import json
from pathlib import Path

from .callgraph import build_call_graph
from .impact import analyse
from .models import Finding
from .orchestrator import AutoFixAgent
from .telemetry import Telemetry
from .triage import triage, triage_savings


ROOT = Path(__file__).resolve().parents[1]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Context-aware AppSec Auto-Fix Agent")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Generate and verify isolated patches for SAST/SCA findings")
    scan.add_argument("--repo", type=Path, required=True)
    scan.add_argument("--findings", type=Path, required=True)
    scan.add_argument("--output", type=Path)
    triage_cmd = sub.add_parser("triage", help="Route findings without patching anything")
    triage_cmd.add_argument("--repo", type=Path, required=True)
    triage_cmd.add_argument("--findings", type=Path, required=True)

    graph_cmd = sub.add_parser("callgraph", help="Print the AST call graph and what is unreachable")
    graph_cmd.add_argument("--repo", type=Path, required=True)

    serve = sub.add_parser("serve", help="Run the FastAPI service")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)

    metrics = sub.add_parser("metrics", help="Summarize agent runtime events")
    metrics.add_argument("--runtime-dir", type=Path, default=ROOT / "runtime")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "metrics":
        print(json.dumps(Telemetry(args.runtime_dir / "agent-events.jsonl").summary(), indent=2))
        return 0
    if args.command == "serve":
        import uvicorn

        uvicorn.run("autofix_agent.api:app", host=args.host, port=args.port)
        return 0

    if args.command == "callgraph":
        graph = build_call_graph(args.repo)
        reachable = graph.reachable_from_entrypoints()
        print(json.dumps({
            "summary": graph.summary(),
            "entrypoints": sorted(graph.entrypoints),
            "unreachable": sorted(set(graph.symbols) - reachable),
        }, indent=2))
        return 0

    agent = AutoFixAgent(ROOT / "policies", ROOT / "runtime")

    if args.command == "triage":
        payload = json.loads(args.findings.read_text(encoding="utf-8"))
        findings = [Finding.from_dict(item) for item in payload.get("findings", payload)]
        graph = agent.call_graph(args.repo)
        verdicts = [triage(f, analyse(graph, f, args.repo)) for f in findings]
        print(json.dumps({
            "call_graph": graph.summary(),
            "savings": triage_savings(verdicts),
            "verdicts": [{"finding_id": f.id, **v.to_dict()} for f, v in zip(findings, verdicts)],
        }, indent=2))
        return 0

    report = agent.run_file(args.repo, args.findings)
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if report["summary"]["verification_failed"] == 0 else 1
