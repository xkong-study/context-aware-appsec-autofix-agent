from __future__ import annotations

import json
import time
import uuid
from pathlib import Path


class Telemetry:
    def __init__(self, path: Path):
        self.path = path

    @staticmethod
    def trace_id() -> str:
        return uuid.uuid4().hex[:16]

    def emit(self, record: dict[str, object]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"timestamp": round(time.time(), 3), **record}, ensure_ascii=False) + "\n")

    def summary(self) -> dict[str, object]:
        if not self.path.exists():
            return {"runs": 0, "verified_fix_rate": 0.0, "human_review_rate": 0.0, "p95_latency_ms": 0}
        rows = [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        latencies = sorted(float(row.get("latency_ms", 0)) for row in rows)
        p95 = latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))] if latencies else 0
        return {"runs": len(rows), "verified_fix_rate": round(sum(row.get("status") == "verified" for row in rows) / len(rows), 3), "human_review_rate": round(sum(row.get("status") == "human_review" for row in rows) / len(rows), 3), "p95_latency_ms": round(p95, 2)}
