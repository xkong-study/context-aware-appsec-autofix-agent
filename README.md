# Context-Aware AppSec Auto-Fix Agent

An evidence-first remediation agent that turns SAST/SCA findings into verified, reviewable patches when the change is bounded—and stops for human review when it is not.

This is more than a RAG demo. The working runtime combines **Skills, MCP, Memory, Context Engineering, RAGFlow, LangGraph, evaluation, and monitoring** around an explicit AppSec safety boundary.

## Business problem

Security scanners find vulnerabilities, but engineering teams still have to understand repository structure, locate the affected code, interpret internal policy, choose a safe remediation, modify the code, and prove that tests still pass. A retrieval-only assistant can explain a finding; it cannot safely execute that workflow or show why automation should be trusted.

This agent automates only approved, deterministic remediations. It generates patches inside an isolated copy, applies path and diff policy, and runs compilation and tests. Findings involving unsupported critical changes—such as SQL data flow, authentication, authorization, secrets, cryptography, or production infrastructure—return evidence for human review without modifying code.

## Stack and responsibilities

| Layer | Technology | Responsibility |
|---|---|---|
| Workflow | Python, LangGraph | Conditional prepare → patch → verify graph |
| Skills | Typed Python registry | Reusable subprocess, YAML, dependency, and manual-review strategies |
| Tool boundary | Official MCP Python SDK | Source reads and verification through discovered, permission-scoped tools |
| Policy RAG | RAGFlow HTTP API | Retrieve internal remediation standards and security policy |
| Resilience | Local lexical policy RAG | Explicit degraded mode for local development and RAGFlow outages |
| Memory | Atomic JSON store | Recall outcomes from prior fixes by scanner rule |
| Context | Budgeted assembler | Combine finding, architecture, source, policy, and memory without unbounded context |
| Patch safety | Temp workspace, unified diff | Keep the source repository unchanged and produce IDE/PR-ready evidence |
| Quality | unittest, versioned evals | Validate routing, patch content, safety decisions, and verification |
| Observability | JSONL traces, metrics CLI | Track status, skill, backend, trace ID, latency, and aggregate rates |
| Packaging | Docker, pyproject | Reproducible CLI execution |

## Functional chain

```text
SAST / SCA finding
        |
        v
inspect repo architecture + test surface
        |
MCP read source -------- permission-scoped tool discovery and call
        |
RAGFlow policy retrieval + prior-fix Memory
        |
budgeted Context assembly
        |
LangGraph Skill decision
      /   \
 bounded   unsupported/high-risk
    |              |
isolated patch   human review + evidence
    |
path/diff policy gate
    |
MCP compile + tests
    |
verified patch + trace + metrics
```

## What is implemented

- `PY-SUBPROCESS-SHELL-TRUE`: adds `shlex`, converts a simple command string to an argument vector, and disables shell expansion.
- `PY-YAML-UNSAFE-LOAD`: replaces unsafe YAML construction with `safe_load`.
- `SCA-PYTHON-VULNERABLE-PACKAGE`: pins the scanner-provided fixed version.
- Unsupported findings: route to `manual_security_review` with no patch.
- Path traversal protection, blocked sensitive path prefixes, and a 100-line patch budget.
- Real MCP stdio sessions for tool discovery, source reads, compilation, and tests.
- RAGFlow primary retrieval when configured, with a visible local policy fallback.
- Isolated workspaces; the scanned repository is not edited.

## Quick start

```bash
python3 -m pip install -e .
python3 -m autofix_agent scan \
  --repo fixtures/vulnerable_app \
  --findings fixtures/vulnerable_app/findings.json \
  --output reports/demo.json
```

The report includes the selected Skill, unified diff, policy evidence, verification output, context usage, trace ID, latency, tool backend, and all agent steps.

### RAGFlow

The demo runs without credentials using local policy retrieval. To use RAGFlow, add the variables from `config/ragflow.env.example` to an ignored `.env` or your runtime secret manager, upload the Markdown policies to the configured dataset, export the variables, and rerun the CLI. The response records `ragflow` or `local-policy-rag` plus any fallback error.

RAGFlow is called through `POST /api/v1/retrieval` with the configured dataset IDs. The adapter does not expose the API key in logs or reports.

## Evaluation

```bash
python3 -m unittest discover -s tests -v
python3 evals/run_evals.py
```

The checked-in evaluation set covers three bounded fixes and one critical manual-review case. It measures:

- Skill Accuracy;
- Decision Accuracy (`verified` vs `human_review`);
- Patch Expectation Rate;
- Auto-Fix Verification Rate among findings approved for automation.

The current deterministic fixture produces 1.0 on all four measures. These are regression results for the included synthetic cases, not production effectiveness claims.

## Monitoring

Every run writes an ignored `runtime/agent-events.jsonl` event with the trace ID, finding/rule, selected Skill, status, retriever, and latency.

```bash
python3 -m autofix_agent metrics
```

The metrics command reports total runs, verified-fix rate, human-review rate, and p95 latency. Individual scan results retain full evidence and verification output for audit and debugging.

## Docker

```bash
docker build -t appsec-autofix-agent .
docker run --rm \
  -v "$PWD/fixtures:/work/fixtures:ro" \
  appsec-autofix-agent scan \
  --repo /work/fixtures/vulnerable_app \
  --findings /work/fixtures/vulnerable_app/findings.json
```

## Repository map

- `autofix_agent/orchestrator.py`: LangGraph workflow and conditional safety branches.
- `autofix_agent/skills.py`: bounded remediation Skills.
- `autofix_agent/mcp_server.py`, `mcp_client.py`: permission-scoped MCP boundary.
- `autofix_agent/retrieval.py`: RAGFlow adapter and local policy RAG.
- `autofix_agent/memory.py`, `context.py`: dynamic Memory and bounded Context.
- `autofix_agent/policy.py`: patch policy gate.
- `evals/`, `tests/`, `fixtures/`: reproducible quality evidence.
- `docs/project-description.md`: detailed Chinese business and resume narrative.

## Resume version

**Context-Aware AppSec Auto-Fix Agent — Python, LangGraph, RAGFlow, MCP, Docker**

- Built a context-aware AppSec remediation agent that correlates SAST/SCA findings with repository architecture, source context, internal security policy, and prior fix outcomes to decide whether a vulnerability is safe to auto-remediate.
- Orchestrated reusable remediation Skills with LangGraph and permission-scoped MCP tools; combined RAGFlow policy retrieval, bounded cross-run Memory, and explicit Context budgeting across long-running fix workflows.
- Generated reviewable Git patches in isolated workspaces and enforced path/diff policy, compilation, and test gates; added versioned evals and trace metrics for skill accuracy, verified-fix rate, human-review rate, and p95 latency.
