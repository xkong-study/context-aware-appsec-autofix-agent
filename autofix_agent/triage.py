"""Routing decision: auto-fix, human review, or dismiss.

This is the step the whole project is named after. A scanner hands over a list
of findings with no notion of which ones matter; triage turns that list into
three much smaller ones by combining the call graph's reachability verdict with
the impact analysis and the set of remediations that actually exist.

The routing is asymmetric on purpose. Sending a real vulnerability to the
dismissed pile is a security incident; sending a dead-code finding to a human
costs ten minutes. Every rule below resolves ties toward the human.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .impact import (
    ImpactReport,
    POSSIBLY_REACHABLE,
    REACHABLE,
    UNKNOWN_SYMBOL,
    UNREACHABLE,
)
from .models import Finding
from .skills import select_skill


# Routes a finding can take out of triage.
AUTO_FIX = "auto_fix"
HUMAN_REVIEW = "human_review"
DISMISSED = "dismissed_unreachable"

# Above this many transitive callers, a change stops being a local edit. The
# number is deliberately low: the agent's remediations are one-line rewrites,
# and if a one-line rewrite has thirty dependents it deserves a reviewer.
BLAST_RADIUS_LIMIT = 25

# Rule families whose remediation cannot be decided from a single line of
# source, whatever the call graph says about reachability.
NEVER_AUTOMATED_PREFIXES = ("PY-SQL", "PY-AUTH", "PY-CRYPTO", "PY-SECRET", "PY-SSRF", "PY-DESERIAL")


@dataclass
class TriageVerdict:
    route: str
    reasons: list[str] = field(default_factory=list)
    confidence: str = "medium"
    skill: str = "manual_security_review"
    impact: dict[str, object] = field(default_factory=dict)

    @property
    def needs_human(self) -> bool:
        return self.route == HUMAN_REVIEW

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def triage(finding: Finding, impact: ImpactReport) -> TriageVerdict:
    """Decide where a finding goes, and record why."""
    skill = select_skill(finding)
    reasons: list[str] = []

    # 1. Rules that are never automated, regardless of anything else. Checked
    #    first so a dead-code SQL injection is still reported rather than
    #    dismissed -- dead code gets called again, and the finding is a real
    #    defect either way.
    if finding.rule_id.startswith(NEVER_AUTOMATED_PREFIXES):
        return TriageVerdict(
            route=HUMAN_REVIEW,
            reasons=[f"{finding.rule_id} requires data-flow review that a single-line rewrite cannot provide"],
            confidence="high",
            skill="manual_security_review",
            impact=impact.to_dict(),
        )

    # 2. Unreachable code. This is where the triage saving comes from: a real
    #    pattern that nothing can execute is not worth a human's attention.
    if impact.reachability == UNREACHABLE:
        if impact.caveats:
            # The graph admitted it might be incomplete, so "nothing reaches
            # this" is not something we are entitled to conclude.
            reasons.append("reachability is unproven: " + "; ".join(impact.caveats))
            return TriageVerdict(HUMAN_REVIEW, reasons, "low", skill.name, impact.to_dict())
        return TriageVerdict(
            route=DISMISSED,
            reasons=[
                f"{impact.symbol_key} has no call path from any entrypoint",
                f"{impact.direct_callers} direct callers, {impact.blast_radius} transitive",
            ],
            confidence="high",
            skill="none_required",
            impact=impact.to_dict(),
        )

    # 3. The finding could not be placed in the graph at all. Dependency
    #    findings land here -- a vulnerable package in requirements.txt has no
    #    symbol -- so they fall through to the skill check rather than being
    #    dismissed for having no call path.
    if impact.reachability == UNKNOWN_SYMBOL:
        reasons.append("no call-graph position; reachability not established")
        if skill.name == "manual_security_review":
            return TriageVerdict(HUMAN_REVIEW, reasons, "low", skill.name, impact.to_dict())
        return TriageVerdict(
            route=AUTO_FIX,
            reasons=reasons + [f"bounded remediation available: {skill.name}"],
            confidence="medium",
            skill=skill.name,
            impact=impact.to_dict(),
        )

    # 4. Reachable, or possibly reachable through an edge the resolver dropped.
    if impact.reachability == POSSIBLY_REACHABLE:
        reasons.append("reachable only through an ambiguous call; treated as live")
        confidence = "low"
    else:
        chain = " -> ".join(part.split(":")[-1] for part in impact.entry_paths[0]) if impact.entry_paths else ""
        reasons.append(f"reachable from an entrypoint{': ' + chain if chain else ''}")
        confidence = "high"

    if skill.name == "manual_security_review":
        reasons.append("no bounded remediation exists for this rule")
        return TriageVerdict(HUMAN_REVIEW, reasons, confidence, skill.name, impact.to_dict())

    if impact.blast_radius > BLAST_RADIUS_LIMIT:
        reasons.append(
            f"blast radius {impact.blast_radius} exceeds the automation limit of {BLAST_RADIUS_LIMIT}"
        )
        return TriageVerdict(HUMAN_REVIEW, reasons, confidence, skill.name, impact.to_dict())

    if not impact.test_covered:
        # The test gate can only prove a change is safe for code the tests
        # execute. Passing tests on untested code proves nothing, so the gate
        # would be reporting false assurance.
        reasons.append("no test reaches this symbol, so the test gate cannot verify the change")
        return TriageVerdict(HUMAN_REVIEW, reasons, confidence, skill.name, impact.to_dict())

    reasons.append(f"bounded remediation available: {skill.name}")
    return TriageVerdict(AUTO_FIX, reasons, confidence, skill.name, impact.to_dict())


def triage_savings(verdicts: list[TriageVerdict]) -> dict[str, object]:
    """How much manual triage the routing removed.

    Findings a human never has to open are the dismissed ones plus the
    auto-fixed ones that passed every gate. This function reports the ratio on
    whatever set it is given; it is a property of that set, not a claim about
    any particular production deployment.
    """
    total = len(verdicts)
    if not total:
        return {"findings": 0, "manual_review": 0, "auto_routed": 0, "triage_reduction": 0.0}
    manual = sum(1 for verdict in verdicts if verdict.route == HUMAN_REVIEW)
    return {
        "findings": total,
        "manual_review": manual,
        "auto_routed": total - manual,
        "dismissed_unreachable": sum(1 for v in verdicts if v.route == DISMISSED),
        "auto_fix": sum(1 for v in verdicts if v.route == AUTO_FIX),
        "triage_reduction": round((total - manual) / total, 3),
    }
