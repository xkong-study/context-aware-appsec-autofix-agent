"""Smoke tests for the FastAPI surface, including its access boundary."""

from __future__ import annotations

import os
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from autofix_agent.api import create_app


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures/vulnerable_app"


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["AUTOFIX_ALLOWED_REPOS"] = str(ROOT / "fixtures")
        self.client = TestClient(create_app())

    def test_healthz(self) -> None:
        self.assertEqual(self.client.get("/healthz").status_code, 200)

    def test_triage_routes_without_patching(self) -> None:
        response = self.client.post("/v1/triage", json={
            "repo": str(FIXTURE),
            "findings": [
                {"id": "a", "rule_id": "PY-SUBPROCESS-SHELL-TRUE", "path": "app.py", "line": 30, "severity": "high"},
                {"id": "b", "rule_id": "PY-SUBPROCESS-SHELL-TRUE", "path": "app.py", "line": 39, "severity": "high"},
            ],
        })
        self.assertEqual(response.status_code, 200)
        routes = {row["finding_id"]: row["route"] for row in response.json()["verdicts"]}
        self.assertEqual(routes["a"], "auto_fix")
        self.assertEqual(routes["b"], "dismissed_unreachable")

    def test_repository_outside_the_allow_list_is_refused(self) -> None:
        # A service that reads any path it is handed is a file-disclosure
        # primitive, so this must be a hard 403 rather than a best-effort check.
        response = self.client.post("/v1/triage", json={"repo": "/etc", "findings": []})
        self.assertEqual(response.status_code, 403)

    def test_callgraph_endpoint_lists_dead_symbols(self) -> None:
        response = self.client.get("/v1/callgraph", params={"repo": str(FIXTURE)})
        self.assertEqual(response.status_code, 200)
        self.assertIn("app:rebuild_search_index", response.json()["unreachable"])


if __name__ == "__main__":
    unittest.main()
