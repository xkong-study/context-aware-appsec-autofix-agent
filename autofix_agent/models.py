from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class Finding:
    id: str
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "Finding":
        return cls(
            id=str(value["id"]),
            rule_id=str(value["rule_id"]),
            severity=str(value.get("severity", "medium")).lower(),
            path=str(value["path"]),
            line=int(value.get("line", 1)),
            message=str(value.get("message", "")),
            metadata=dict(value.get("metadata", {})),
        )


@dataclass
class FixResult:
    finding: Finding
    status: str
    skill: str
    decision_reason: str
    patch: str = ""
    evidence: list[dict[str, Any]] = field(default_factory=list)
    verification: dict[str, Any] = field(default_factory=dict)
    policy: dict[str, Any] = field(default_factory=dict)
    trace_id: str = ""
    latency_ms: float = 0
    workspace: str = ""
    agent_steps: list[str] = field(default_factory=list)
    # Where triage sent this finding, and the call-graph evidence behind it.
    triage: dict[str, Any] = field(default_factory=dict)
    impact: dict[str, Any] = field(default_factory=dict)
    # Present whenever a patch was written and then withdrawn.
    rollback: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "finding": asdict(self.finding)}
