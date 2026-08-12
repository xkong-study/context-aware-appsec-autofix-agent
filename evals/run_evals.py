from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from autofix_agent.orchestrator import AutoFixAgent  # noqa: E402


def main() -> int:
    expected = {item["finding_id"]: item for item in json.loads((ROOT / "evals/cases.json").read_text())}
    with tempfile.TemporaryDirectory() as directory:
        report = AutoFixAgent(ROOT / "policies", Path(directory)).run_file(ROOT / "fixtures/vulnerable_app", ROOT / "fixtures/vulnerable_app/findings.json")
    rows = []
    for result in report["results"]:
        case = expected[result["finding"]["id"]]
        rows.append({
            "finding_id": result["finding"]["id"],
            "skill_ok": result["skill"] == case["expected_skill"],
            "decision_ok": result["status"] == case["expected_status"],
            "patch_ok": case["patch_contains"] in result["patch"],
            "verified": result["verification"].get("passed", False),
            "latency_ms": result["latency_ms"],
        })
    count = len(rows)
    auto_fix_rows = [row for row in rows if expected[row["finding_id"]]["expected_status"] == "verified"]
    output = {
        "cases": count,
        "skill_accuracy": round(sum(row["skill_ok"] for row in rows) / count, 3),
        "decision_accuracy": round(sum(row["decision_ok"] for row in rows) / count, 3),
        "patch_expectation_rate": round(sum(row["patch_ok"] for row in rows) / count, 3),
        "auto_fix_verification_rate": round(sum(row["verified"] for row in auto_fix_rows) / len(auto_fix_rows), 3),
        "rows": rows,
    }
    print(json.dumps(output, indent=2))
    return 0 if all(output[key] == 1.0 for key in ("skill_accuracy", "decision_accuracy", "patch_expectation_rate", "auto_fix_verification_rate")) else 1


if __name__ == "__main__":
    raise SystemExit(main())
