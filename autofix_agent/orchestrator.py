"""LangGraph-based end-to-end AppSec remediation workflow.

The graph has four nodes and three ways out, and the exits are the point:

    prepare -> triage --> dismiss   (nothing can reach it)
                    \\--> manual    (a human has to decide)
                     \\-> patch --> manual   (a static gate refused)
                              \\--> verify --> verified / rolled back

Most findings never reach `patch`. That is the design working, not the agent
failing to do its job.
"""

from __future__ import annotations

import difflib
import json
import time
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from .callgraph import CallGraph, build_call_graph
from .context import assemble_context
from .impact import ImpactReport, analyse
from .mcp_client import call_tool
from .memory import FixMemory
from .models import Finding, FixResult
from .policy import apply_verification_gates, evaluate_static_gates
from .repository import inspect_architecture, isolated_copy, safe_path
from .retrieval import PolicyRetriever
from .rollback import GuardedEdit
from .skills import apply_skill, select_skill
from .telemetry import Telemetry
from .tool_impl import read_repo_file, verify_python
from .triage import AUTO_FIX, DISMISSED, HUMAN_REVIEW, TriageVerdict, triage


class FixState(TypedDict, total=False):
    repo_root: str
    finding: Finding
    architecture: dict[str, object]
    source: str
    evidence: list[dict[str, object]]
    context: dict[str, object]
    skill: str
    tool_backend: str
    workspace: str
    patch: str
    decision_reason: str
    policy: dict[str, object]
    verification: dict[str, object]
    status: str
    agent_steps: list[str]
    triage: dict[str, object]
    impact: dict[str, object]
    rollback: dict[str, object]


class AutoFixAgent:
    def __init__(self, policy_dir: Path, runtime_dir: Path):
        self.retriever = PolicyRetriever(policy_dir)
        self.memory = FixMemory(runtime_dir / "fix-memory.json")
        self.telemetry = Telemetry(runtime_dir / "agent-events.jsonl")
        self.runtime_dir = runtime_dir
        # One call graph per repository, not per finding. Parsing a repo is the
        # most expensive thing the agent does, and a batch of findings from one
        # scan all describe the same tree.
        self._graphs: dict[str, CallGraph] = {}
        self.graph = self._build_graph()

    # -- shared analysis -------------------------------------------------

    def call_graph(self, repo_root: Path) -> CallGraph:
        key = str(repo_root.resolve())
        if key not in self._graphs:
            self._graphs[key] = build_call_graph(repo_root)
        return self._graphs[key]

    def _tool(self, name: str, arguments: dict[str, Any]) -> tuple[dict[str, object], str]:
        try:
            return call_tool(name, arguments), "mcp"
        except Exception:
            import os

            previous = os.environ.get("AUTOFIX_ALLOWED_ROOT")
            os.environ["AUTOFIX_ALLOWED_ROOT"] = str(arguments.get("repo_root", ""))
            try:
                fallback = read_repo_file(**arguments) if name == "read_repo_file" else verify_python(**arguments)
            finally:
                if previous is None:
                    os.environ.pop("AUTOFIX_ALLOWED_ROOT", None)
                else:
                    os.environ["AUTOFIX_ALLOWED_ROOT"] = previous
            return fallback, "local-tool-fallback"

    # -- nodes -----------------------------------------------------------

    def _prepare(self, state: FixState) -> dict[str, object]:
        repo_root = Path(state["repo_root"])
        finding = state["finding"]

        architecture = inspect_architecture(repo_root)
        source_payload, tool_backend = self._tool(
            "read_repo_file", {"repo_root": str(repo_root), "relative_path": finding.path}
        )
        source = str(source_payload["content"])
        evidence = self.retriever.search(
            f"{finding.rule_id} {finding.severity} {finding.message} "
            f"{' '.join(architecture.get('languages', []))}"
        )
        context = assemble_context(
            finding, architecture, source, evidence, self.memory.recall(finding.rule_id)
        )
        return {
            "architecture": architecture,
            "source": source,
            "evidence": evidence,
            "context": context,
            "tool_backend": tool_backend,
            "status": "pending",
            "agent_steps": [
                "ingest_finding",
                "inspect_architecture",
                "mcp_read_source" if tool_backend == "mcp" else "fallback_read_source",
                "policy_rag",
                "recall_fix_memory",
                "build_context",
            ],
            # Surfaced so a truncated read cannot silently become a decision
            # made on a partial file.
            "decision_reason": (
                "Source exceeds the MCP read budget; refusing a partial-file rewrite."
                if source_payload.get("truncated") else ""
            ),
        }

    def _triage(self, state: FixState) -> dict[str, object]:
        repo_root = Path(state["repo_root"])
        finding = state["finding"]

        graph = self.call_graph(repo_root)
        impact = analyse(graph, finding, repo_root)
        verdict = triage(finding, impact)

        # A truncated source read overrides any auto-fix verdict: the agent
        # would be rewriting a file it has only partly seen.
        if state.get("decision_reason") and verdict.route == AUTO_FIX:
            verdict = TriageVerdict(
                route=HUMAN_REVIEW,
                reasons=verdict.reasons + [state["decision_reason"]],
                confidence="low",
                skill=verdict.skill,
                impact=impact.to_dict(),
            )

        status = {
            AUTO_FIX: "pending",
            HUMAN_REVIEW: "human_review",
            DISMISSED: "dismissed_unreachable",
        }[verdict.route]

        return {
            "triage": verdict.to_dict(),
            "impact": impact.to_dict(),
            "skill": verdict.skill,
            "status": status,
            "decision_reason": "; ".join(verdict.reasons),
            "agent_steps": state["agent_steps"] + ["build_call_graph", "impact_analysis", f"triage:{verdict.route}"],
        }

    @staticmethod
    def _after_triage(state: FixState) -> str:
        route = str(state.get("triage", {}).get("route", HUMAN_REVIEW))
        return {AUTO_FIX: "patch", HUMAN_REVIEW: "manual", DISMISSED: "dismiss"}[route]

    def _patch(self, state: FixState) -> dict[str, object]:
        finding = state["finding"]
        skill = select_skill(finding)
        workspace = isolated_copy(Path(state["repo_root"]))
        updated, reason = apply_skill(skill, finding, state["source"])

        # Gate 1 and 2 run before the write, so a patch that fails them never
        # reaches the filesystem.
        patch = "".join(
            difflib.unified_diff(
                state["source"].splitlines(keepends=True),
                updated.splitlines(keepends=True),
                fromfile=f"a/{finding.path}",
                tofile=f"b/{finding.path}",
            )
        )
        report = evaluate_static_gates(finding, patch, finding.path)

        if report.passed and updated != state["source"]:
            safe_path(workspace, finding.path).write_text(updated, encoding="utf-8")

        gate = report.to_dict()
        gate.update({
            "context": {
                "used": state["context"]["used"],
                "budget": state["context"]["budget"],
                "compacted": state["context"]["compacted"],
            },
            "retriever": self.retriever.last_backend,
            "retrieval_error": self.retriever.last_error,
        })
        return {
            "workspace": str(workspace),
            "patch": patch,
            "decision_reason": reason,
            "policy": gate,
            "status": "pending" if report.passed else "human_review",
            "agent_steps": state["agent_steps"] + ["isolated_patch", "gate:path", "gate:diff"],
        }

    @staticmethod
    def _after_patch(state: FixState) -> str:
        return "verify" if state["policy"].get("passed") else "manual"

    def _verify(self, state: FixState) -> dict[str, object]:
        verification, backend = self._tool("verify_python", {"repo_root": state["workspace"]})
        verification["tool_backend"] = backend

        report = evaluate_static_gates(state["finding"], state["patch"], state["finding"].path)
        report = apply_verification_gates(report, verification)

        gate = report.to_dict()
        gate.update({key: value for key, value in state["policy"].items()
                     if key in {"context", "retriever", "retrieval_error"}})

        rollback: dict[str, object] = {"rolled_back": False, "applied_to": "isolated-workspace"}
        if not report.passed:
            # The patch only ever landed in a throwaway copy, so "rollback" here
            # is discarding the workspace. The journal is still written so that
            # a failed fix is auditable in exactly the same shape as one that
            # had been applied to a real tree.
            rollback = self._discard_workspace(state)

        return {
            "verification": verification,
            "policy": gate,
            "rollback": rollback,
            "status": "verified" if report.passed else "verification_failed",
            "agent_steps": state["agent_steps"]
            + ["mcp_verify" if backend == "mcp" else "fallback_verify", "gate:compile", "gate:test"]
            + ([] if report.passed else ["automatic_rollback"]),
        }

    def _discard_workspace(self, state: FixState) -> dict[str, object]:
        workspace = Path(state["workspace"])
        finding = state["finding"]
        with GuardedEdit(workspace, journal_path=self.runtime_dir / "rollback-journal.jsonl") as edit:
            # Re-capture and restore the original source, so the journal records
            # a real restoration rather than an assertion that one happened.
            edit.write(finding.path, state["source"])
            edit.fail(f"verification gate failed: {state['policy'].get('failed_gate', 'unknown')}")
        return {**edit.result, "applied_to": "isolated-workspace"}

    @staticmethod
    def _dismiss(state: FixState) -> dict[str, object]:
        return {
            "status": "dismissed_unreachable",
            "agent_steps": state["agent_steps"] + ["dismiss_unreachable"],
        }

    def _build_graph(self):
        graph = StateGraph(FixState)
        graph.add_node("prepare", self._prepare)
        graph.add_node("triage", self._triage)
        graph.add_node("patch", self._patch)
        graph.add_node("verify", self._verify)
        graph.add_node("dismiss", self._dismiss)
        graph.add_edge(START, "prepare")
        graph.add_edge("prepare", "triage")
        graph.add_conditional_edges(
            "triage", self._after_triage,
            {"patch": "patch", "manual": END, "dismiss": "dismiss"},
        )
        graph.add_conditional_edges("patch", self._after_patch, {"verify": "verify", "manual": END})
        graph.add_edge("verify", END)
        graph.add_edge("dismiss", END)
        return graph.compile()

    # -- entry points ----------------------------------------------------

    def fix(self, repo_root: Path, finding: Finding) -> FixResult:
        started = time.perf_counter()
        trace_id = self.telemetry.trace_id()
        state = self.graph.invoke({"repo_root": str(repo_root.resolve()), "finding": finding})

        result = FixResult(
            finding=finding,
            status=state.get("status", "human_review"),
            skill=state.get("skill", "manual_security_review"),
            decision_reason=state.get("decision_reason", ""),
            patch=state.get("patch", ""),
            evidence=state.get("evidence", []),
            verification=state.get("verification", {}),
            policy=state.get("policy", {}),
            trace_id=trace_id,
            workspace=state.get("workspace", ""),
            agent_steps=state.get("agent_steps", []),
            triage=state.get("triage", {}),
            impact=state.get("impact", {}),
            rollback=state.get("rollback", {}),
        )
        result.latency_ms = round((time.perf_counter() - started) * 1000, 2)

        self.memory.remember({
            "finding_id": finding.id,
            "rule_id": finding.rule_id,
            "status": result.status,
            "skill": result.skill,
            "route": result.triage.get("route", ""),
            "verification": result.verification.get("passed", False),
        })
        self.telemetry.emit({
            "trace_id": trace_id,
            "finding_id": finding.id,
            "rule_id": finding.rule_id,
            "status": result.status,
            "skill": result.skill,
            "route": result.triage.get("route", ""),
            "reachability": result.impact.get("reachability", ""),
            "failed_gate": result.policy.get("failed_gate", ""),
            "rolled_back": bool(result.rollback.get("rolled_back")),
            "retriever": self.retriever.last_backend,
            "latency_ms": result.latency_ms,
        })
        return result

    def run_file(self, repo_root: Path, findings_path: Path) -> dict[str, object]:
        payload = json.loads(findings_path.read_text(encoding="utf-8"))
        findings = [Finding.from_dict(item) for item in payload.get("findings", payload)]
        results = [self.fix(repo_root, finding) for finding in findings]
        return {
            "repository": str(repo_root.resolve()),
            "call_graph": self.call_graph(repo_root).summary(),
            "summary": self._batch_summary(results),
            "results": [result.to_dict() for result in results],
        }

    @staticmethod
    def _batch_summary(results: list[FixResult]) -> dict[str, object]:
        total = max(1, len(results))
        manual = sum(r.status == "human_review" for r in results)
        return {
            "findings": len(results),
            "verified": sum(r.status == "verified" for r in results),
            "human_review": manual,
            "dismissed_unreachable": sum(r.status == "dismissed_unreachable" for r in results),
            "verification_failed": sum(r.status == "verification_failed" for r in results),
            "rolled_back": sum(bool(r.rollback.get("rolled_back")) for r in results),
            "verified_fix_rate": round(sum(r.status == "verified" for r in results) / total, 3),
            # The headline triage number: the share of findings a human never
            # had to open. It describes this scan only.
            "triage_reduction": round((len(results) - manual) / total, 3),
        }
