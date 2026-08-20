# Context-Aware AppSec Auto-Fix Agent

An evidence-first remediation agent that turns SAST/SCA findings into verified, reviewable patches when the change is bounded—and stops for human review when it is not.

This is more than a RAG demo. The working runtime combines **Skills, MCP, Memory, Context Engineering, RAGFlow, LangGraph, evaluation, and monitoring** around an explicit AppSec safety boundary.

## Business problem

Security scanners find vulnerabilities, but engineering teams still have to understand repository structure, locate the affected code, interpret internal policy, choose a safe remediation, modify the code, and prove that tests still pass. A retrieval-only assistant can explain a finding; it cannot safely execute that workflow or show why automation should be trusted.

This agent automates only approved, deterministic remediations. It generates patches inside an isolated copy, applies path and diff policy, and runs compilation and tests. Findings involving unsupported critical changes—such as SQL data flow, authentication, authorization, secrets, cryptography, or production infrastructure—return evidence for human review without modifying code.

## Stack and responsibilities

| Layer | Technology | Responsibility |
|---|---|---|
| Triage | Python `ast` | Call graph, reachability, blast radius — decides what a human ever sees |
| Workflow | Python, LangGraph | Conditional prepare → triage → patch → verify graph |
| Service | FastAPI | `/v1/triage`, `/v1/scan`, `/v1/callgraph`, `/v1/metrics` |
| Recovery | Snapshot journal | Automatic rollback when a gate fails after a write |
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
build AST call graph -> reachability + blast radius + test coverage
        |
        v
      TRIAGE ------------------------------> dismissed_unreachable
        |   \                                (nothing can execute it)
        |    \---------------------------->  human_review
        |                                    (unsupported rule, big blast
        v                                     radius, or untested symbol)
   isolated patch
        |
   gate 1 path -> gate 2 diff              (static, before any write)
        |
   gate 3 compile -> gate 4 test           (in the isolated workspace)
        |                    \
   verified patch             \--> automatic rollback + journal
```

Most findings never reach the patch step. That is the design working.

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
python3 -m unittest discover -s tests   # 34 tests
python3 evals/run_evals.py
```

The fixture is a small service containing seven real findings across live and
abandoned code. Routing them produces:

| finding | location | reachability | route |
|---|---|---|---|
| `PY-SUBPROCESS-SHELL-TRUE` | `run_diagnostic` | reachable (`main → handle_request → run_diagnostic`) | **auto_fix** → verified |
| `PY-YAML-UNSAFE-LOAD` | `parse_config` | reachable | **auto_fix** → verified |
| `SCA-PYTHON-VULNERABLE-PACKAGE` | `requirements.txt` | no call-graph position | **auto_fix** → verified |
| `PY-SQL-INJECTION` | `lookup_user` | unreachable | **human_review** |
| `PY-SUBPROCESS-SHELL-TRUE` | `rebuild_search_index` | unreachable | **dismissed** |
| `PY-YAML-UNSAFE-LOAD` | `parse_vendor_manifest` | unreachable | **dismissed** |
| `PY-SUBPROCESS-SHELL-TRUE` | `import_legacy_dump` | unreachable | **dismissed** |

One of seven reaches a human: a **triage reduction of 0.857** on this fixture.
The SQL finding is the case worth reading twice — it is in dead code, and it is
*still* escalated, because dead code gets called again and a never-automated
rule outranks reachability.

Gating measures, all 1.0: route accuracy, skill accuracy, decision accuracy,
patch expectation rate, reachability accuracy, auto-fix verification rate, and
`no_unreviewed_escapes` — the last asserts that nothing the fixture marks as
needing a human was silently dismissed. Triage reduction is reported but
deliberately not gated, since it is a property of the fixture's mix of live and
dead code rather than of the code under test.

**These are regression results for the included synthetic cases. They are not
production effectiveness claims, and the triage reduction on any real
repository depends entirely on how much dead code it carries.**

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

**Context-Aware AppSec Auto-Fix Agent — Python, LangGraph, FastAPI, RAGFlow, MCP**

- Built an AST call graph over the target repository and used reachability,
  blast radius and test coverage to triage SAST/SCA findings before
  remediation; on the benchmark fixture 6 of 7 findings are routed without
  human review, and unreachable findings are dismissed with the call-path
  evidence for the decision.
- Enforced four ordered safety gates — path, diff, compile, test — with the
  static gates evaluated before anything is written to disk, and a snapshot
  journal that automatically restores the working tree when a gate fails after
  a write.
- Orchestrated bounded remediation Skills with LangGraph and permission-scoped
  MCP tools, combining RAGFlow policy retrieval, cross-run Memory and explicit
  context budgeting; exposed the workflow over FastAPI with versioned evals
  covering routing, reachability and verification.
