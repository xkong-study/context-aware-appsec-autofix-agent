"""The four safety gates every auto-fix must pass.

Gates run in a fixed order and each one is cheaper than the one after it:

    1. path    -- is this file even inside the automation boundary?
    2. diff    -- is the change small, single-file and non-empty?
    3. compile -- does the patched tree still parse and byte-compile?
    4. test    -- does the existing suite still pass against it?

Ordering by cost is not just an optimisation. A patch that fails the path gate
must never be written to disk at all, and a patch that fails the diff gate must
never reach a subprocess. Cheap gates are also the containment boundary for the
expensive ones.

Gates 1 and 2 are static and evaluated before anything is executed. Gates 3 and
4 require running code and are evaluated by the verifier against the isolated
workspace, then folded back in here so a single object carries the whole
verdict.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .models import Finding


# Paths automation is not permitted to touch under any circumstances. CI
# definitions and production infrastructure are excluded because a patch there
# changes what runs rather than what the code does, and secrets are excluded
# because a diff of one is a leak of one.
BLOCKED_PREFIXES = (".github/", ".git/", ".gitlab-ci", "infra/prod/", "secrets/",
                    "deploy/prod/", "charts/prod/", ".circleci/", "Jenkinsfile")

# Above this many changed lines the patch stops being reviewable at a glance,
# which is the only property that makes an auto-generated diff acceptable.
MAX_PATCH_LINES = 100


@dataclass
class Gate:
    name: str
    passed: bool
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class GateReport:
    gates: list[Gate] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(gate.passed for gate in self.gates)

    @property
    def failed_gate(self) -> str:
        return next((gate.name for gate in self.gates if not gate.passed), "")

    @property
    def reasons(self) -> list[str]:
        return [f"{gate.name}: {gate.detail}" for gate in self.gates if not gate.passed]

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.gates.append(Gate(name, passed, detail))

    def to_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "failed_gate": self.failed_gate,
            "reasons": self.reasons,
            "gates": [gate.to_dict() for gate in self.gates],
            "risk_tier": "bounded-auto-fix" if self.passed else "human-review",
        }


def evaluate_static_gates(finding: Finding, patch: str, changed_path: str) -> GateReport:
    """Gates 1 and 2: everything decidable without executing anything."""
    report = GateReport()

    # Gate 1: path.
    if changed_path.startswith(BLOCKED_PREFIXES):
        report.add("path", False, f"{changed_path} is outside the auto-fix trust boundary")
    elif ".." in changed_path.split("/"):
        report.add("path", False, f"{changed_path} contains a parent-directory traversal")
    else:
        report.add("path", True, f"{changed_path} is inside the automation boundary")

    # Gate 2: diff.
    changed_lines = [
        line for line in patch.splitlines()
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
    ]
    touched_files = {
        line[4:].strip() for line in patch.splitlines() if line.startswith("+++ b/")
    }
    if not patch.strip():
        report.add("diff", False, "no deterministic patch was produced")
    elif len(patch.splitlines()) > MAX_PATCH_LINES:
        report.add("diff", False, f"patch is {len(patch.splitlines())} lines, over the {MAX_PATCH_LINES}-line review budget")
    elif len(touched_files) > 1:
        # A single finding producing a multi-file diff means a remediation went
        # further than the evidence supports.
        report.add("diff", False, f"patch touches {len(touched_files)} files; auto-fix is single-file only")
    else:
        report.add("diff", True, f"{len(changed_lines)} changed line(s) in 1 file")

    return report


def apply_verification_gates(report: GateReport, verification: dict[str, object]) -> GateReport:
    """Gates 3 and 4: the results of compiling and testing the patched tree."""
    compile_ok = verification.get("compile_exit_code") == 0
    test_ok = verification.get("test_exit_code") == 0

    report.add(
        "compile",
        compile_ok,
        "patched tree byte-compiles" if compile_ok else "patched tree failed to compile",
    )
    report.add(
        "test",
        test_ok,
        "existing suite passes against the patch" if test_ok else "existing suite fails against the patch",
    )
    return report


# Retained under its original name so callers that only need the static verdict
# keep working; the orchestrator uses the two-phase form above.
def evaluate_patch(finding: Finding, patch: str, changed_path: str) -> dict[str, object]:
    return evaluate_static_gates(finding, patch, changed_path).to_dict()
