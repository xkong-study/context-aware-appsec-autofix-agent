"""LangGraph-based end-to-end AppSec remediation workflow."""

from __future__ import annotations

import difflib
import json
import time
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from .context import assemble_context
from .mcp_client import call_tool
from .memory import FixMemory
from .models import Finding, FixResult
from .policy import evaluate_patch
from .repository import inspect_architecture, isolated_copy, safe_path
from .retrieval import PolicyRetriever
from .skills import apply_skill, select_skill
from .telemetry import Telemetry
from .tool_impl import read_repo_file, verify_python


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


class AutoFixAgent:
    def __init__(self, policy_dir: Path, runtime_dir: Path):
        self.retriever = PolicyRetriever(policy_dir)
        self.memory = FixMemory(runtime_dir / "fix-memory.json")
        self.telemetry = Telemetry(runtime_dir / "agent-events.jsonl")
        self.graph = self._build_graph()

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

    def _prepare(self, state: FixState) -> dict[str, object]:
        repo_root = Path(state["repo_root"])
        finding = state["finding"]
        architecture = inspect_architecture(repo_root)
        source_payload, tool_backend = self._tool("read_repo_file", {"repo_root": str(repo_root), "relative_path": finding.path})
        source = str(source_payload["content"])
        evidence = self.retriever.search(f"{finding.rule_id} {finding.severity} {finding.message} {' '.join(architecture.get('languages', []))}")
        context = assemble_context(finding, architecture, source, evidence, self.memory.recall(finding.rule_id))
        skill = select_skill(finding)
        truncated = bool(source_payload.get("truncated"))
        requires_review = truncated or skill.name == "manual_security_review"
        return {
            "architecture": architecture,
            "source": source,
            "evidence": evidence,
            "context": context,
            "skill": skill.name,
            "tool_backend": tool_backend,
            "status": "human_review" if requires_review else "pending",
            "decision_reason": "Source exceeds the MCP read budget; refusing a partial-file rewrite." if truncated else ("No bounded skill supports this finding." if skill.name == "manual_security_review" else ""),
            "policy": {"passed": False, "reasons": ["source truncated" if truncated else "unsupported finding"], "context": {"used": context["used"], "budget": context["budget"]}} if requires_review else {},
            "agent_steps": ["ingest_finding", "inspect_architecture", "mcp_read_source" if tool_backend == "mcp" else "fallback_read_source", "policy_rag", "recall_fix_memory", "build_context", f"skill:{skill.name}"],
        }

    @staticmethod
    def _after_prepare(state: FixState) -> str:
        return "manual" if state["status"] == "human_review" else "patch"

    def _patch(self, state: FixState) -> dict[str, object]:
        finding = state["finding"]
        skill = select_skill(finding)
        workspace = isolated_copy(Path(state["repo_root"]))
        updated, reason = apply_skill(skill, finding, state["source"])
        target = safe_path(workspace, finding.path)
        if updated != state["source"]:
            target.write_text(updated, encoding="utf-8")
        patch = "".join(difflib.unified_diff(state["source"].splitlines(keepends=True), updated.splitlines(keepends=True), fromfile=f"a/{finding.path}", tofile=f"b/{finding.path}"))
        gate = evaluate_patch(finding, patch, finding.path)
        gate.update({"context": {"used": state["context"]["used"], "budget": state["context"]["budget"], "compacted": state["context"]["compacted"]}, "retriever": self.retriever.last_backend, "retrieval_error": self.retriever.last_error})
        return {"workspace": str(workspace), "patch": patch, "decision_reason": reason, "policy": gate, "status": "pending" if gate["passed"] else "human_review", "agent_steps": state["agent_steps"] + ["isolated_patch", "policy_gate"]}

    @staticmethod
    def _after_patch(state: FixState) -> str:
        return "verify" if state["policy"].get("passed") else "manual"

    def _verify(self, state: FixState) -> dict[str, object]:
        verification, backend = self._tool("verify_python", {"repo_root": state["workspace"]})
        verification["tool_backend"] = backend
        return {"verification": verification, "status": "verified" if verification.get("passed") else "verification_failed", "agent_steps": state["agent_steps"] + ["mcp_verify" if backend == "mcp" else "fallback_verify"]}

    def _build_graph(self):
        graph = StateGraph(FixState)
        graph.add_node("prepare", self._prepare)
        graph.add_node("patch", self._patch)
        graph.add_node("verify", self._verify)
        graph.add_edge(START, "prepare")
        graph.add_conditional_edges("prepare", self._after_prepare, {"patch": "patch", "manual": END})
        graph.add_conditional_edges("patch", self._after_patch, {"verify": "verify", "manual": END})
        graph.add_edge("verify", END)
        return graph.compile()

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
        )
        result.latency_ms = round((time.perf_counter() - started) * 1000, 2)
        self.memory.remember({"finding_id": finding.id, "rule_id": finding.rule_id, "status": result.status, "skill": result.skill, "verification": result.verification.get("passed", False)})
        self.telemetry.emit({"trace_id": trace_id, "finding_id": finding.id, "rule_id": finding.rule_id, "status": result.status, "skill": result.skill, "retriever": self.retriever.last_backend, "latency_ms": result.latency_ms})
        return result

    def run_file(self, repo_root: Path, findings_path: Path) -> dict[str, object]:
        payload = json.loads(findings_path.read_text(encoding="utf-8"))
        findings = [Finding.from_dict(item) for item in payload.get("findings", payload)]
        results = [self.fix(repo_root, finding) for finding in findings]
        return {"repository": str(repo_root.resolve()), "summary": self._batch_summary(results), "results": [result.to_dict() for result in results]}

    @staticmethod
    def _batch_summary(results: list[FixResult]) -> dict[str, object]:
        total = max(1, len(results))
        return {"findings": len(results), "verified": sum(r.status == "verified" for r in results), "human_review": sum(r.status == "human_review" for r in results), "verification_failed": sum(r.status == "verification_failed" for r in results), "verified_fix_rate": round(sum(r.status == "verified" for r in results) / total, 3)}
