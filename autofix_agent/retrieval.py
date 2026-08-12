"""Security-policy retrieval with optional RAGFlow and a local fallback."""

from __future__ import annotations

import json
import math
import os
import re
from collections import Counter
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


TOKEN_RE = re.compile(r"[a-zA-Z0-9_-]+")


def _tokens(text: str) -> list[str]:
    return [match.group(0).casefold() for match in TOKEN_RE.finditer(text)]


class PolicyRetriever:
    def __init__(self, policy_dir: Path):
        self.documents = [(path.name, path.read_text(encoding="utf-8")) for path in sorted(policy_dir.glob("*.md"))]
        self.last_backend = "local-policy-rag"
        self.last_error = ""

    def _local(self, query: str, top_k: int) -> list[dict[str, object]]:
        query_tokens = _tokens(query)
        frequencies = Counter(token for _, text in self.documents for token in set(_tokens(text)))
        scored = []
        for source, text in self.documents:
            tokens = _tokens(text)
            counts = Counter(tokens)
            score = sum((counts[token] / max(1, len(tokens))) * (math.log((len(self.documents) + 1) / (frequencies[token] + 1)) + 1) for token in query_tokens)
            scored.append((score, source, text))
        return [{"source": source, "score": round(score, 4), "content": text[:1400]} for score, source, text in sorted(scored, reverse=True)[:top_k] if score > 0]

    def _ragflow(self, query: str, top_k: int) -> list[dict[str, object]]:
        key = os.getenv("RAGFLOW_API_KEY", "").strip()
        dataset_ids = [item.strip() for item in os.getenv("RAGFLOW_DATASET_IDS", "").split(",") if item.strip()]
        if not key or not dataset_ids:
            raise RuntimeError("RAGFlow is not configured")
        base_url = os.getenv("RAGFLOW_BASE_URL", "http://127.0.0.1:9380").rstrip("/")
        data = json.dumps({"question": query, "dataset_ids": dataset_ids, "page": 1, "page_size": max(2, top_k), "similarity_threshold": 0.2}).encode()
        request = Request(f"{base_url}/api/v1/retrieval", data=data, headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=8) as response:
                payload = json.loads(response.read())
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise RuntimeError(type(exc).__name__) from exc
        if payload.get("code") != 0:
            raise RuntimeError(f"RAGFlow code={payload.get('code')}")
        return [{"source": chunk.get("document_keyword", "RAGFlow"), "score": round(float(chunk.get("similarity", 0)), 4), "content": chunk.get("content", "")[:1400]} for chunk in payload.get("data", {}).get("chunks", [])[:top_k]]

    def search(self, query: str, top_k: int = 3) -> list[dict[str, object]]:
        if os.getenv("RAGFLOW_API_KEY") and os.getenv("RAGFLOW_DATASET_IDS"):
            try:
                results = self._ragflow(query, top_k)
                self.last_backend = "ragflow"
                self.last_error = ""
                return results
            except RuntimeError as exc:
                self.last_error = str(exc)
        self.last_backend = "local-policy-rag"
        return self._local(query, top_k)
