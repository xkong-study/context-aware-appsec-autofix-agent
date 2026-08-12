"""Durable remediation memory, separate from static policy RAG."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path


class FixMemory:
    def __init__(self, path: Path):
        self.path = path

    def recall(self, rule_id: str, limit: int = 3) -> list[dict[str, object]]:
        if not self.path.exists():
            return []
        try:
            rows = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        return [row for row in rows if row.get("rule_id") == rule_id][-limit:]

    def remember(self, row: dict[str, object]) -> None:
        rows = []
        if self.path.exists():
            try:
                rows = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                rows = []
        rows = (rows + [row])[-500:]
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(dir=self.path.parent, prefix="fix-memory-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(rows, handle, indent=2, ensure_ascii=False)
            os.replace(temp_name, self.path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
