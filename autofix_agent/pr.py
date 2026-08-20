"""Turn a verified patch into a pull request.

This is the only code path that writes to a repository a human owns, so it is
the only one where rollback is load-bearing. The sequence is fixed:

    branch -> guarded write -> re-verify -> commit -> push -> open PR

Re-verifying *after* applying to the real tree is not redundant with the
workspace verification. The workspace was a copy taken at triage time; the real
branch may have moved since. If the second verification fails, `GuardedEdit`
restores the working tree before anything is committed.

Every step defaults to dry-run. A tool that can open pull requests should not
be able to do so by accident.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .models import FixResult
from .rollback import GuardedEdit
from .tool_impl import verify_python


@dataclass
class PullRequestPlan:
    """What would be done, and what actually was."""

    branch: str
    title: str
    body: str
    files: list[str] = field(default_factory=list)
    dry_run: bool = True
    executed_steps: list[str] = field(default_factory=list)
    rolled_back: bool = False
    error: str = ""
    url: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "branch": self.branch,
            "title": self.title,
            "body": self.body,
            "files": self.files,
            "dry_run": self.dry_run,
            "executed_steps": self.executed_steps,
            "rolled_back": self.rolled_back,
            "error": self.error,
            "url": self.url,
        }


def _git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=root, capture_output=True, text=True, timeout=60)


def build_plan(result: FixResult) -> PullRequestPlan:
    """Describe the pull request a verified fix deserves.

    The body carries the triage evidence rather than just the diff, because the
    reviewer's real question is "why did a machine decide this was safe?" and
    the call chain answers it in one line.
    """
    finding = result.finding
    impact = result.impact or {}
    gates = (result.policy or {}).get("gates", [])

    chains = impact.get("entry_paths") or []
    chain = " -> ".join(part.split(":")[-1] for part in chains[0]) if chains else "not established"

    body = "\n".join([
        f"Automated remediation for `{finding.rule_id}` at `{finding.path}:{finding.line}`.",
        "",
        f"> {finding.message}",
        "",
        "### Why this was safe to automate",
        f"- Reachability: **{impact.get('reachability', 'unknown')}** ({chain})",
        f"- Blast radius: {impact.get('blast_radius', 0)} transitive callers "
        f"across {impact.get('modules_touched', 0)} module(s)",
        f"- Test coverage reaches this symbol: {impact.get('test_covered', False)}",
        f"- Remediation skill: `{result.skill}`",
        "",
        "### Safety gates",
        *[f"- {'PASS' if g.get('passed') else 'FAIL'} **{g.get('name')}** — {g.get('detail')}" for g in gates],
        "",
        "### Verification",
        "```",
        str(result.verification.get("output", ""))[-1200:],
        "```",
        "",
        f"Trace: `{result.trace_id}`",
    ])

    return PullRequestPlan(
        branch=f"kqos-autofix/{finding.rule_id.lower()}-{finding.id}",
        title=f"fix({finding.rule_id.lower()}): {finding.path}",
        body=body,
        files=[finding.path],
    )


def open_pull_request(
    repo_root: Path,
    result: FixResult,
    patched_source: str,
    *,
    dry_run: bool = True,
    base: str = "main",
    journal_path: Path | None = None,
) -> PullRequestPlan:
    """Apply a verified patch to a real branch and open a PR for it."""
    plan = build_plan(result)
    plan.dry_run = dry_run
    root = Path(repo_root).resolve()

    if result.status != "verified":
        plan.error = f"refusing to open a PR for a {result.status} result"
        return plan

    if dry_run:
        plan.executed_steps.append("dry-run: no branch created, no files written, no PR opened")
        return plan

    if _git(root, "rev-parse", "--git-dir").returncode != 0:
        plan.error = f"{root} is not a git repository"
        return plan

    checkout = _git(root, "checkout", "-b", plan.branch)
    if checkout.returncode != 0:
        plan.error = f"branch creation failed: {checkout.stderr.strip()}"
        return plan
    plan.executed_steps.append(f"created branch {plan.branch}")

    # From here on the working tree is modified, so every exit path must either
    # commit or roll back.
    with GuardedEdit(root, trace_id=result.trace_id, journal_path=journal_path) as edit:
        edit.write(result.finding.path, patched_source)
        plan.executed_steps.append(f"applied patch to {result.finding.path}")

        recheck = verify_python(str(root))
        if not recheck.get("passed"):
            edit.fail("re-verification against the real branch failed")
            plan.error = "re-verification failed on the target branch; working tree restored"
        else:
            plan.executed_steps.append("re-verified against the target branch")

    plan.rolled_back = bool(edit.result.get("rolled_back"))
    if plan.rolled_back:
        _git(root, "checkout", base)
        _git(root, "branch", "-D", plan.branch)
        plan.executed_steps.append("deleted the branch after rollback")
        return plan

    _git(root, "add", result.finding.path)
    commit = _git(root, "commit", "-m", plan.title, "-m", plan.body)
    if commit.returncode != 0:
        plan.error = f"commit failed: {commit.stderr.strip()}"
        return plan
    plan.executed_steps.append("committed")

    push = _git(root, "push", "-u", "origin", plan.branch)
    if push.returncode != 0:
        plan.error = f"push failed: {push.stderr.strip()}"
        return plan
    plan.executed_steps.append("pushed")

    created = subprocess.run(
        ["gh", "pr", "create", "--base", base, "--head", plan.branch,
         "--title", plan.title, "--body", plan.body],
        cwd=root, capture_output=True, text=True, timeout=120,
    )
    if created.returncode != 0:
        plan.error = f"gh pr create failed: {created.stderr.strip()}"
        return plan
    plan.url = created.stdout.strip().splitlines()[-1] if created.stdout.strip() else ""
    plan.executed_steps.append("opened pull request")
    return plan
