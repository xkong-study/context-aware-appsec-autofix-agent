from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from autofix_agent.models import Finding
from autofix_agent.orchestrator import AutoFixAgent


ROOT = Path(__file__).resolve().parents[1]


class IntegrationTests(unittest.TestCase):
    def test_verified_patch_and_manual_review_branches(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            agent = AutoFixAgent(ROOT / "policies", Path(directory))
            verified = agent.fix(ROOT / "fixtures/vulnerable_app", Finding("1", "PY-SUBPROCESS-SHELL-TRUE", "high", "app.py", 5, "shell injection"))
            manual = agent.fix(ROOT / "fixtures/vulnerable_app", Finding("2", "PY-SQL-INJECTION", "critical", "app.py", 1, "data flow"))
            self.assertEqual(verified.status, "verified")
            self.assertTrue(verified.verification["passed"])
            self.assertIn("mcp_verify", verified.agent_steps)
            self.assertEqual(manual.status, "human_review")
            self.assertFalse(manual.patch)


if __name__ == "__main__":
    unittest.main()
