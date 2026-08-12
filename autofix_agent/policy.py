from __future__ import annotations

from pathlib import Path

from .models import Finding


BLOCKED_PREFIXES = (".github/", ".git/", "infra/prod/", "secrets/")


def evaluate_patch(finding: Finding, patch: str, changed_path: str) -> dict[str, object]:
    reasons = []
    if not patch:
        reasons.append("no deterministic patch produced")
    if changed_path.startswith(BLOCKED_PREFIXES):
        reasons.append("target path is outside the auto-fix trust boundary")
    if len(patch.splitlines()) > 100:
        reasons.append("patch exceeds the 100-line review budget")
    if finding.severity == "critical" and finding.rule_id not in {"PY-SUBPROCESS-SHELL-TRUE", "PY-YAML-UNSAFE-LOAD"}:
        reasons.append("unsupported critical finding requires human review")
    return {"passed": not reasons, "reasons": reasons, "risk_tier": "bounded-auto-fix" if not reasons else "human-review"}
