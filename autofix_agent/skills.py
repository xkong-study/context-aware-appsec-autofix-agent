"""Reusable remediation skills with deterministic, reviewable transformations."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .models import Finding


@dataclass(frozen=True)
class Skill:
    name: str
    rule_ids: tuple[str, ...]
    risk: str

    def supports(self, finding: Finding) -> bool:
        return finding.rule_id in self.rule_ids


SKILLS = (
    Skill("python_subprocess_hardening", ("PY-SUBPROCESS-SHELL-TRUE",), "medium"),
    Skill("python_yaml_safe_load", ("PY-YAML-UNSAFE-LOAD",), "low"),
    Skill("dependency_upgrade", ("SCA-PYTHON-VULNERABLE-PACKAGE",), "medium"),
    Skill("manual_security_review", (), "high"),
)


def select_skill(finding: Finding) -> Skill:
    return next((skill for skill in SKILLS if skill.supports(finding)), SKILLS[-1])


def _ensure_import(source: str, import_line: str) -> str:
    if import_line in source.splitlines():
        return source
    lines = source.splitlines()
    insert_at = 1 if lines and lines[0].startswith("#!") else 0
    lines.insert(insert_at, import_line)
    return "\n".join(lines) + ("\n" if source.endswith("\n") else "")


def apply_skill(skill: Skill, finding: Finding, source: str) -> tuple[str, str]:
    if skill.name == "python_subprocess_hardening":
        pattern = re.compile(r"subprocess\.run\(([^,\n]+),\s*shell\s*=\s*True")
        updated, count = pattern.subn(r"subprocess.run(shlex.split(\1), shell=False", source, count=1)
        if count:
            return _ensure_import(updated, "import shlex"), "Converted shell execution to an argument vector and disabled shell expansion."
        return source, "Expected subprocess pattern was not found; refusing an uncertain rewrite."

    if skill.name == "python_yaml_safe_load":
        updated, count = re.subn(r"yaml\.load\(([^\n\)]*)\)", r"yaml.safe_load(\1)", source, count=1)
        if count:
            return updated, "Replaced unsafe YAML object construction with safe_load."
        return source, "Expected yaml.load pattern was not found; refusing an uncertain rewrite."

    if skill.name == "dependency_upgrade":
        package = str(finding.metadata.get("package", ""))
        fixed = str(finding.metadata.get("fixed_version", ""))
        if not package or not fixed:
            return source, "Finding lacks package or fixed_version metadata."
        updated, count = re.subn(rf"(?m)^{re.escape(package)}(?:==|>=|~=)[^\s]+", f"{package}=={fixed}", source, count=1)
        return (updated, f"Pinned {package} to the scanner-provided fixed version {fixed}.") if count else (source, "Dependency declaration was not found.")

    return source, "No bounded auto-fix skill exists; manual review is required."
