"""Explicit context engineering for remediation decisions."""

from __future__ import annotations

from typing import Any

from .models import Finding


def assemble_context(finding: Finding, architecture: dict[str, Any], source: str, policies: list[dict[str, object]], memory: list[dict[str, object]], budget: int = 9000) -> dict[str, object]:
    candidates = [
        ("finding", f"{finding.rule_id} {finding.severity} {finding.path}:{finding.line} {finding.message}"),
        ("architecture", str(architecture)),
        ("source", source),
        ("policy", "\n".join(str(item.get("content", "")) for item in policies)),
        ("memory", str(memory)),
    ]
    blocks = []
    remaining = budget
    for kind, text in candidates:
        if remaining <= 0:
            break
        selected = text[:remaining]
        blocks.append({"type": kind, "content": selected})
        remaining -= len(selected)
    return {"budget": budget, "used": budget - remaining, "compacted": remaining == 0, "blocks": blocks}
