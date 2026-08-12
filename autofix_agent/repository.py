from __future__ import annotations

import shutil
import tempfile
from pathlib import Path


ALLOWED_EXTENSIONS = {".py", ".js", ".ts", ".json", ".toml", ".yaml", ".yml", ".txt"}


def safe_path(root: Path, relative: str) -> Path:
    root = root.resolve()
    candidate = (root / relative).resolve()
    if root not in candidate.parents and candidate != root:
        raise ValueError("path escapes repository root")
    return candidate


def inspect_architecture(root: Path) -> dict[str, object]:
    files = [path for path in root.rglob("*") if path.is_file() and ".git" not in path.parts and path.suffix in ALLOWED_EXTENSIONS]
    languages = sorted({path.suffix.lstrip(".") for path in files})
    manifests = [str(path.relative_to(root)) for path in files if path.name in {"requirements.txt", "pyproject.toml", "package.json", "package-lock.json"}]
    return {"file_count": len(files), "languages": languages, "manifests": manifests, "test_files": [str(path.relative_to(root)) for path in files if "test" in path.name][:30]}


def isolated_copy(root: Path) -> Path:
    parent = Path(tempfile.mkdtemp(prefix="appsec-autofix-"))
    target = parent / "repo"
    shutil.copytree(root, target, ignore=shutil.ignore_patterns(".git", "__pycache__", ".venv", "runtime"))
    return target
