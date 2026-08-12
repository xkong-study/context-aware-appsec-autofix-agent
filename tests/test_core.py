from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from autofix_agent.context import assemble_context
from autofix_agent.memory import FixMemory
from autofix_agent.models import Finding
from autofix_agent.policy import evaluate_patch
from autofix_agent.repository import safe_path
from autofix_agent.skills import apply_skill, select_skill
from autofix_agent.tool_impl import read_repo_file


class CoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.finding = Finding("1", "PY-SUBPROCESS-SHELL-TRUE", "high", "app.py", 1, "shell")

    def test_subprocess_skill_produces_bounded_patch_content(self) -> None:
        skill = select_skill(self.finding)
        updated, _ = apply_skill(skill, self.finding, "import subprocess\nsubprocess.run(command, shell=True, check=True)\n")
        self.assertIn("import shlex", updated)
        self.assertIn("shlex.split(command), shell=False", updated)

    def test_unknown_critical_finding_routes_to_human(self) -> None:
        finding = Finding("2", "PY-SQL-INJECTION", "critical", "db.py", 1, "sql")
        self.assertEqual(select_skill(finding).name, "manual_security_review")
        self.assertFalse(evaluate_patch(finding, "", finding.path)["passed"])

    def test_path_escape_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                safe_path(Path(directory), "../secret.txt")

    def test_mcp_tool_requires_root_capability(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "file.py"
            path.write_text("pass\n")
            with self.assertRaises(PermissionError):
                read_repo_file(directory, "file.py")

    def test_context_budget_is_enforced(self) -> None:
        context = assemble_context(self.finding, {"languages": ["py"]}, "x" * 2000, [{"content": "y" * 2000}], [], budget=500)
        self.assertLessEqual(context["used"], 500)
        self.assertTrue(context["compacted"])

    def test_fix_memory_is_rule_scoped(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            memory = FixMemory(Path(directory) / "memory.json")
            memory.remember({"rule_id": "A", "status": "verified"})
            memory.remember({"rule_id": "B", "status": "human_review"})
            self.assertEqual(len(memory.recall("A")), 1)


if __name__ == "__main__":
    unittest.main()
