"""Permission-scoped repository operations shared by the MCP server."""

from __future__ import annotations

import subprocess
import sys
import os
from pathlib import Path

from .repository import safe_path


def _authorized_root(repo_root: str) -> Path:
    requested = Path(repo_root).resolve()
    allowed = os.getenv("AUTOFIX_ALLOWED_ROOT", "").strip()
    if not allowed or requested != Path(allowed).resolve():
        raise PermissionError("MCP session is not authorized for this repository root")
    return requested


def read_repo_file(repo_root: str, relative_path: str, max_chars: int = 12000) -> dict[str, object]:
    path = safe_path(_authorized_root(repo_root), relative_path)
    return {"path": relative_path, "content": path.read_text(encoding="utf-8")[:max_chars], "truncated": path.stat().st_size > max_chars}


def verify_python(repo_root: str) -> dict[str, object]:
    root = _authorized_root(repo_root)
    compile_result = subprocess.run([sys.executable, "-m", "compileall", "-q", "."], cwd=root, capture_output=True, text=True, timeout=30)
    test_result = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"], cwd=root, capture_output=True, text=True, timeout=30)
    return {
        "compile_exit_code": compile_result.returncode,
        "test_exit_code": test_result.returncode,
        "passed": compile_result.returncode == 0 and test_result.returncode == 0,
        "output": (compile_result.stderr + test_result.stdout + test_result.stderr)[-5000:],
    }
