"""Bounded local source collection for the opt-in immutable scan profile."""

from __future__ import annotations

from collections import Counter
import hashlib
from pathlib import Path
import time

from .fsutil import RepoFile, SKIP_DIRS, WalkResult, classify_context
from .git_snapshot import GitSnapshot, GitSnapshotDeadline, GitSnapshotError


MAX_TOTAL_BYTES = 64_000_000


def _canonical_path(raw: bytes) -> str | None:
    try:
        rel = raw.decode("utf-8")
    except UnicodeError:
        return None
    if (len(raw) > 4096 or "\\" in rel or ":" in rel
            or any(ord(char) < 32 or ord(char) == 127 for char in rel)
            or any(part in ("", ".", "..") for part in rel.split("/"))):
        return None
    return rel


class SnapshotSources:
    def __init__(self, snapshot: GitSnapshot, *, max_files: int, max_file_bytes: int, deadline: float):
        self.walk = WalkResult()
        self.content: dict[str, bytes] = {}
        self.skipped: Counter[str] = Counter()
        self.bytes_read = 0
        self.selection_sha256 = hashlib.sha256()
        self.traversal_complete = True
        # Reuse only verified bytes within this scan. Keep counting every path
        # against all limits, since downstream checks still inspect every path.
        verified: dict[tuple[str, int], tuple[bytes, bytes]] = {}
        for entry in snapshot.entries():
            if time.monotonic() >= deadline:
                self.walk.truncated = True
                self.traversal_complete = False
                self.skipped["deadline"] += 1
                break
            rel = _canonical_path(entry.path)
            if rel is None:
                self.skipped["unsupported_path"] += 1
                continue
            if not entry.regular:
                self.skipped["nonregular_or_submodule"] += 1
                self.walk.skipped_symlinks += int(entry.mode == "120000")
                continue
            parts = rel.split("/")
            excluded = next((i for i, part in enumerate(parts[:-1]) if part in SKIP_DIRS), None)
            if excluded is not None:
                self.skipped["excluded_directory"] += 1
                if len(self.walk.skipped_dirs) < 10:
                    self.walk.skipped_dirs.append("/".join(parts[:excluded + 1]))
                continue
            if entry.size is None:
                self.skipped["unavailable_blob"] += 1
                continue
            if entry.size > max_file_bytes:
                self.skipped["file_byte_limit"] += 1
                if len(self.walk.skipped_large) < 10:
                    self.walk.skipped_large.append(rel)
                continue
            if len(self.content) >= max_files:
                self.skipped["file_count_limit"] += 1
                self.walk.truncated = True
                continue
            if self.bytes_read + entry.size > MAX_TOTAL_BYTES:
                self.skipped["total_byte_limit"] += 1
                self.walk.truncated = True
                continue
            key = (entry.oid, entry.size)
            cached = verified.get(key)
            if cached is None:
                try:
                    data = snapshot.read_blob(entry, max_bytes=min(max_file_bytes, MAX_TOTAL_BYTES - self.bytes_read))
                except GitSnapshotDeadline:
                    self.walk.truncated = True
                    self.traversal_complete = False
                    self.skipped["deadline"] += 1
                    break
                except GitSnapshotError:
                    self.skipped["unavailable_blob"] += 1
                    continue
                cached = (data, hashlib.sha256(data).digest())
                verified[key] = cached
            data, digest = cached
            self.content[rel] = data
            self.bytes_read += len(data)
            self.selection_sha256.update(entry.path + b"\0" + digest)
            self.walk.files.append(RepoFile(rel, snapshot.root / rel, len(data), classify_context(rel)))
