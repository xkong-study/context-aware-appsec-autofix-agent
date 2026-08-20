"""Repository impact analysis for a single finding.

Two questions, asked of the call graph:

1. *Can anything reach this code?* If nothing does, the finding is a real
   pattern in code that never runs, and a human reading it is wasted effort.
2. *If we change it, what else moves?* A one-line fix to a leaf function is a
   different proposition from the same fix to something forty call sites away.

The second question is what stops "reachable" from meaning "safe to automate".
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .callgraph import CallGraph, Symbol
from .models import Finding


# Reachability verdicts, ordered from most to least confident.
REACHABLE = "reachable"
POSSIBLY_REACHABLE = "possibly_reachable"
UNREACHABLE = "unreachable"
UNKNOWN_SYMBOL = "unknown_symbol"


@dataclass
class ImpactReport:
    """What the call graph knows about one finding's location."""

    symbol_key: str = ""
    symbol_path: str = ""
    reachability: str = UNKNOWN_SYMBOL

    # Call chains proving reachability. Empty for anything not reachable.
    entry_paths: list[list[str]] = field(default_factory=list)

    # Transitive callers: how much of the repository depends on this symbol.
    blast_radius: int = 0
    modules_touched: int = 0
    direct_callers: int = 0
    fan_out: int = 0

    # Whether a test reaches this symbol. A change to covered code can be
    # verified by the test gate; a change to uncovered code cannot, whatever
    # the test suite's exit code says.
    test_covered: bool = False

    # Why the analysis is uncertain, when it is.
    caveats: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _transitive_callers(graph: CallGraph, key: str, limit: int = 500) -> set[str]:
    """Every symbol that can, directly or indirectly, reach `key`."""
    seen: set[str] = set()
    queue = deque(graph.callers(key))
    while queue and len(seen) < limit:
        current = queue.popleft()
        if current in seen:
            continue
        seen.add(current)
        queue.extend(graph.callers(current) - seen)
    return seen


def _possibly_reachable(graph: CallGraph, symbol: Symbol, reachable: set[str]) -> bool:
    """Would a dropped edge have made this symbol reachable?

    Python's dynamic dispatch means the resolver sometimes cannot tell which of
    several same-named methods a call refers to, and it records the call as
    ambiguous rather than guessing. If any *reachable* symbol has an ambiguous
    call whose name matches this one, the honest answer is "maybe", and maybe
    must never be dismissed as dead code.
    """
    name = symbol.qualname.split(".")[-1]
    for caller, raw_calls in graph.unresolved.items():
        if caller not in reachable:
            continue
        for raw in raw_calls:
            if raw.split(".")[-1] == name:
                return True
    return False


def analyse(graph: CallGraph, finding: Finding, repo_root: Path) -> ImpactReport:
    """Locate a finding in the call graph and measure what depends on it."""
    report = ImpactReport()

    symbol = graph.symbol_at(finding.path, finding.line)
    if symbol is None:
        # Findings on non-Python files -- a requirements.txt pin, a YAML config
        # -- have no call-graph position at all. That is not a failure of the
        # analysis, so say so precisely rather than implying dead code.
        suffix = Path(finding.path).suffix
        report.caveats.append(
            f"no Python symbol encloses {finding.path}:{finding.line}"
            + (f" ({suffix} is not analysed for reachability)" if suffix != ".py" else "")
        )
        if finding.path in graph.parse_errors:
            report.caveats.append(f"file failed to parse: {graph.parse_errors[finding.path]}")
        return report

    report.symbol_key = symbol.key
    report.symbol_path = symbol.path

    reachable = graph.reachable_from_entrypoints()
    callers = _transitive_callers(graph, symbol.key)

    report.blast_radius = len(callers)
    report.modules_touched = len({graph.symbols[key].module for key in callers if key in graph.symbols})
    report.direct_callers = len(graph.callers(symbol.key))
    report.fan_out = len(graph.callees(symbol.key))
    report.test_covered = any(
        key in graph.symbols and graph.symbols[key].is_test for key in callers
    ) or symbol.is_test

    if symbol.key in reachable:
        report.reachability = REACHABLE
        report.entry_paths = graph.paths_to(symbol.key)
    elif _possibly_reachable(graph, symbol, reachable):
        report.reachability = POSSIBLY_REACHABLE
        report.caveats.append(
            "an ambiguous call from reachable code may target this symbol; "
            "treated as reachable so it is not dismissed on an unresolved edge"
        )
    else:
        report.reachability = UNREACHABLE
        if graph.parse_errors:
            # A file that failed to parse contributes no edges, so anything it
            # would have called looks dead. Refusing to dismiss on an
            # incomplete graph is the whole point of tracking parse errors.
            report.caveats.append(
                f"{len(graph.parse_errors)} file(s) failed to parse; the graph may be incomplete"
            )

    return report
