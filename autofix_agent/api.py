"""FastAPI surface for the agent.

The CLI is how a developer runs one scan; this is how CI runs thousands. The
endpoints are deliberately thin -- every one of them delegates to the same
`AutoFixAgent` the CLI uses, so there is exactly one implementation of the
workflow and the HTTP layer cannot drift away from it.

Repository access is the security boundary here. A service that accepts a path
and reads it is a file-disclosure primitive unless the paths are constrained,
so `ALLOWED_REPO_ROOTS` is enforced on every request rather than trusted from
the caller.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException
from pydantic import BaseModel, Field

from .callgraph import build_call_graph
from .impact import analyse
from .models import Finding
from .orchestrator import AutoFixAgent
from .telemetry import Telemetry
from .triage import triage, triage_savings


ROOT = Path(__file__).resolve().parents[1]


def _allowed_roots() -> list[Path]:
    """Repository roots this service may read.

    Defaults to the bundled fixtures so the demo works out of the box without
    exposing the filesystem. Production deployments set AUTOFIX_ALLOWED_REPOS.
    """
    raw = os.getenv("AUTOFIX_ALLOWED_REPOS", str(ROOT / "fixtures"))
    return [Path(item).expanduser().resolve() for item in raw.split(os.pathsep) if item.strip()]


def _resolve_repo(repo: str) -> Path:
    candidate = Path(repo).expanduser().resolve()
    for allowed in _allowed_roots():
        if candidate == allowed or allowed in candidate.parents:
            if candidate.is_dir():
                return candidate
            raise HTTPException(status_code=404, detail=f"repository not found: {repo}")
    raise HTTPException(status_code=403, detail="repository is outside AUTOFIX_ALLOWED_REPOS")


class FindingIn(BaseModel):
    id: str
    rule_id: str
    path: str
    line: int = 1
    severity: str = "medium"
    message: str = ""
    metadata: dict = Field(default_factory=dict)

    def to_finding(self) -> Finding:
        return Finding.from_dict(self.model_dump())


class ScanRequest(BaseModel):
    repo: str = Field(description="Absolute path to a repository inside the allow-list")
    findings: list[FindingIn]


class TriageRequest(BaseModel):
    repo: str
    findings: list[FindingIn]


def create_app(agent: AutoFixAgent | None = None) -> FastAPI:
    app = FastAPI(
        title="Context-Aware AppSec Auto-Fix Agent",
        version="0.2.0",
        summary="Triages SAST/SCA findings against an AST call graph, then auto-fixes the bounded ones.",
    )
    agent = agent or AutoFixAgent(ROOT / "policies", ROOT / "runtime")

    @app.get("/healthz")
    def healthz() -> dict[str, object]:
        return {"status": "ok", "allowed_roots": [str(p) for p in _allowed_roots()]}

    @app.post("/v1/triage")
    def triage_only(request: TriageRequest = Body(...)) -> dict[str, object]:
        """Route findings without patching anything.

        Cheap and side-effect free, so CI can call it on every pull request to
        decide what deserves a human, and call /v1/scan only for what does not.
        """
        repo = _resolve_repo(request.repo)
        graph = agent.call_graph(repo)
        verdicts = []
        rows = []
        for item in request.findings:
            finding = item.to_finding()
            impact = analyse(graph, finding, repo)
            verdict = triage(finding, impact)
            verdicts.append(verdict)
            rows.append({"finding_id": finding.id, **verdict.to_dict()})
        return {
            "repository": str(repo),
            "call_graph": graph.summary(),
            "savings": triage_savings(verdicts),
            "verdicts": rows,
        }

    @app.post("/v1/scan")
    def scan(request: ScanRequest = Body(...)) -> dict[str, object]:
        """Full workflow: triage, patch the bounded findings, verify, report."""
        repo = _resolve_repo(request.repo)
        results = [agent.fix(repo, item.to_finding()) for item in request.findings]
        return {
            "repository": str(repo),
            "call_graph": agent.call_graph(repo).summary(),
            "summary": agent._batch_summary(results),
            "results": [result.to_dict() for result in results],
        }

    @app.get("/v1/callgraph")
    def callgraph(repo: str) -> dict[str, object]:
        """Inspect the graph itself, for debugging a triage decision nobody believes."""
        root = _resolve_repo(repo)
        graph = build_call_graph(root)
        reachable = graph.reachable_from_entrypoints()
        return {
            "repository": str(root),
            "summary": graph.summary(),
            "entrypoints": sorted(graph.entrypoints),
            "unreachable": sorted(set(graph.symbols) - reachable),
        }

    @app.get("/v1/metrics")
    def metrics() -> dict[str, object]:
        return Telemetry(ROOT / "runtime" / "agent-events.jsonl").summary()

    return app


app = create_app()
