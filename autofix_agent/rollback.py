"""Automatic rollback for applied patches.

The agent's default mode patches an isolated copy, so a failed verification
costs nothing -- the copy is discarded and the source repository was never
touched. Rollback matters for the other mode: when a verified patch is applied
to a real working tree in order to open a pull request.

There, a patch can pass every gate and still need to come back out, because the
gates only prove what they measure. The journal below records the exact bytes
of every file before it was modified, so restoring is a write of known content
rather than an attempt to reverse a diff -- reversing can fail, and a failed
reversal on someone's working tree is the worst outcome this project has.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class FileSnapshot:
    """The state of one file before the agent touched it."""

    path: str
    existed: bool
    sha256: str = ""
    content: str = ""
    # The hash the agent left after its own write, so a later drift check can
    # tell "we changed this" apart from "somebody else changed this".
    post_write_sha: str = ""

    def to_dict(self) -> dict[str, object]:
        # The content is deliberately excluded: a journal entry is metadata for
        # humans and logs, while the bytes stay in memory and on the restore
        # path only.
        return {"path": self.path, "existed": self.existed, "sha256": self.sha256}


@dataclass
class RollbackJournal:
    """An ordered record of what a single fix changed, and how to undo it."""

    root: Path
    trace_id: str = ""
    snapshots: list[FileSnapshot] = field(default_factory=list)
    rolled_back: bool = False
    reason: str = ""
    created_at: float = field(default_factory=time.time)

    def capture(self, relative_path: str) -> FileSnapshot:
        """Record a file's current contents before it is modified."""
        target = self.root / relative_path
        if target.exists():
            content = target.read_text(encoding="utf-8")
            snapshot = FileSnapshot(
                path=relative_path,
                existed=True,
                sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
                content=content,
            )
        else:
            snapshot = FileSnapshot(path=relative_path, existed=False)
        self.snapshots.append(snapshot)
        return snapshot

    def drifted(self) -> list[str]:
        """Files that changed underneath us since they were captured.

        If a file no longer matches its snapshot, something other than this
        agent wrote to it, and restoring would silently destroy that work.
        """
        drift = []
        for snapshot in self.snapshots:
            target = self.root / snapshot.path
            if not snapshot.existed:
                continue
            if not target.exists():
                drift.append(snapshot.path)
                continue
            current = hashlib.sha256(target.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
            if current not in {snapshot.sha256, snapshot.post_write_sha}:
                drift.append(snapshot.path)
        return drift

    def note_write(self, relative_path: str) -> None:
        """Record the hash the agent itself left behind, to distinguish its own
        change from a third party's."""
        target = self.root / relative_path
        if not target.exists():
            return
        digest = hashlib.sha256(target.read_text(encoding="utf-8").encode("utf-8")).hexdigest()
        for snapshot in self.snapshots:
            if snapshot.path == relative_path:
                snapshot.post_write_sha = digest

    def rollback(self, reason: str) -> dict[str, object]:
        """Restore every captured file to its pre-patch contents."""
        restored: list[str] = []
        skipped: list[str] = []

        # Restore in reverse order so that a later change layered on an earlier
        # one unwinds cleanly.
        for snapshot in reversed(self.snapshots):
            target = self.root / snapshot.path
            try:
                if snapshot.existed:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(snapshot.content, encoding="utf-8")
                elif target.exists():
                    target.unlink()
                restored.append(snapshot.path)
            except OSError as exc:
                skipped.append(f"{snapshot.path}: {exc}")

        self.rolled_back = True
        self.reason = reason
        return {
            "rolled_back": True,
            "reason": reason,
            "restored": restored,
            "failed": skipped,
            "complete": not skipped,
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "root": str(self.root),
            "trace_id": self.trace_id,
            "created_at": round(self.created_at, 3),
            "files": [snapshot.to_dict() for snapshot in self.snapshots],
            "rolled_back": self.rolled_back,
            "reason": self.reason,
        }

    def persist(self, path: Path) -> None:
        """Append the journal to a durable log.

        A rollback that nobody can see afterwards is indistinguishable from a
        patch that was never applied, which makes incident review impossible.
        """
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(self.to_dict(), ensure_ascii=False) + "\n")


class GuardedEdit:
    """Context manager that rolls back automatically on failure.

    Used around any write to a real working tree. If the block raises, or if
    the caller marks the edit failed, every touched file goes back to how it
    was found before the exception propagates.
    """

    def __init__(self, root: Path, trace_id: str = "", journal_path: Path | None = None):
        self.journal = RollbackJournal(root=Path(root), trace_id=trace_id)
        self.journal_path = journal_path
        self._failed = False
        self._failure_reason = ""
        self.result: dict[str, object] = {}

    def __enter__(self) -> "GuardedEdit":
        return self

    def write(self, relative_path: str, content: str) -> None:
        """Snapshot a file, then write to it."""
        self.journal.capture(relative_path)
        target = self.journal.root / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.journal.note_write(relative_path)

    def fail(self, reason: str) -> None:
        """Mark the edit unsuccessful so the exit path rolls it back."""
        self._failed = True
        self._failure_reason = reason

    def __exit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            self.result = self.journal.rollback(f"exception: {exc_type.__name__}: {exc}")
        elif self._failed:
            self.result = self.journal.rollback(self._failure_reason)
        else:
            self.result = {"rolled_back": False, "restored": [], "complete": True}

        if self.journal_path is not None and self.journal.snapshots:
            self.journal.persist(self.journal_path)
        return False  # never swallow the exception; the caller must still see it
