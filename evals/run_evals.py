"""Versioned evaluation of routing, remediation and verification.

Every number this prints describes the checked-in fixture and nothing else.
That is stated here rather than only in the README because an eval score
detached from its dataset is the easiest metric in the world to misquote.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from autofix_agent.orchestrator import AutoFixAgent  # noqa: E402


# Measures that must be perfect for the suite to pass. Triage reduction is
# deliberately absent: it is a property of the fixture's mix of live and dead
# code, so gating on it would mean the suite fails whenever a realistic case is
# added.
GATING_MEASURES = (
    "route_accuracy",
    "skill_accuracy",
    "decision_accuracy",
    "patch_expectation_rate",
    "auto_fix_verification_rate",
    "reachability_accuracy",
    "no_unreviewed_escapes",
)


def main() -> int:
    expected = {item["finding_id"]: item for item in json.loads((ROOT / "evals/cases.json").read_text())}
    with tempfile.TemporaryDirectory() as directory:
        report = AutoFixAgent(ROOT / "policies", Path(directory)).run_file(
            ROOT / "fixtures/vulnerable_app", ROOT / "fixtures/vulnerable_app/findings.json"
        )

    rows = []
    for result in report["results"]:
        case = expected[result["finding"]["id"]]
        rows.append({
            "finding_id": result["finding"]["id"],
            "route_ok": result["triage"].get("route") == case["expected_route"],
            "skill_ok": result["skill"] == case["expected_skill"],
            "decision_ok": result["status"] == case["expected_status"],
            "patch_ok": case["patch_contains"] in result["patch"],
            "reachability_ok": result["impact"].get("reachability") == case["expected_reachability"],
            "verified": result["verification"].get("passed", False),
            "latency_ms": result["latency_ms"],
        })

    count = len(rows)
    auto_fix_rows = [row for row in rows if expected[row["finding_id"]]["expected_status"] == "verified"]

    # The safety property that matters more than any accuracy score: nothing
    # the fixture marks as needing a human may have been silently dismissed.
    escapes = [
        row["finding_id"] for row in rows
        if expected[row["finding_id"]]["expected_route"] == "human_review"
        and not row["route_ok"]
    ]

    output = {
        "cases": count,
        "route_accuracy": round(sum(row["route_ok"] for row in rows) / count, 3),
        "skill_accuracy": round(sum(row["skill_ok"] for row in rows) / count, 3),
        "decision_accuracy": round(sum(row["decision_ok"] for row in rows) / count, 3),
        "patch_expectation_rate": round(sum(row["patch_ok"] for row in rows) / count, 3),
        "reachability_accuracy": round(sum(row["reachability_ok"] for row in rows) / count, 3),
        "auto_fix_verification_rate": round(
            sum(row["verified"] for row in auto_fix_rows) / max(1, len(auto_fix_rows)), 3
        ),
        "no_unreviewed_escapes": 1.0 if not escapes else 0.0,
        "escaped_findings": escapes,
        # Descriptive, not gating: how much of this fixture a human never opens.
        "triage_reduction": report["summary"]["triage_reduction"],
        "dismissed_unreachable": report["summary"]["dismissed_unreachable"],
        "call_graph": report["call_graph"],
        "rows": rows,
        "note": "All figures describe fixtures/vulnerable_app only, not production effectiveness.",
    }
    print(json.dumps(output, indent=2))
    return 0 if all(output[key] == 1.0 for key in GATING_MEASURES) else 1


if __name__ == "__main__":
    raise SystemExit(main())
