from __future__ import annotations

import argparse
import json
from pathlib import Path

from .orchestrator import AutoFixAgent
from .telemetry import Telemetry


ROOT = Path(__file__).resolve().parents[1]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Context-aware AppSec Auto-Fix Agent")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Generate and verify isolated patches for SAST/SCA findings")
    scan.add_argument("--repo", type=Path, required=True)
    scan.add_argument("--findings", type=Path, required=True)
    scan.add_argument("--output", type=Path)
    metrics = sub.add_parser("metrics", help="Summarize agent runtime events")
    metrics.add_argument("--runtime-dir", type=Path, default=ROOT / "runtime")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    if args.command == "metrics":
        print(json.dumps(Telemetry(args.runtime_dir / "agent-events.jsonl").summary(), indent=2))
        return 0
    agent = AutoFixAgent(ROOT / "policies", ROOT / "runtime")
    report = agent.run_file(args.repo, args.findings)
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    print(rendered)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    return 0 if report["summary"]["verification_failed"] == 0 else 1
