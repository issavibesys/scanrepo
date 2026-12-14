"""Verify source coordinates against an explicit Git object snapshot, not the worktree.

The result binds a location, not a producer claim or identity. No analysis tool
or target program is run. Intended for locally provisioned Git object stores.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re

from .git_snapshot import GitSnapshot, GitSnapshotDeadline, GitSnapshotError, is_full_oid

_DIGEST = re.compile(r"[a-f0-9]{64}", re.ASCII)
MAX_SOURCE_BYTES = 16 * 1024 * 1024


class SourceBindingError(ValueError):
    """Source cannot be bound to the selected snapshot."""


@dataclass(frozen=True)
class SourceBinding:
    commit: str
    path: str
    blob_sha256: str
    start_line: int
    end_line: int


def _relative_path(path: str) -> bytes:
    if (not isinstance(path, str) or not path or "\\" in path or ":" in path
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
            or any(part in ("", ".", "..") for part in path.split("/"))):
        raise SourceBindingError("expected a canonical repository-relative path")
    try:
        encoded = path.encode("utf-8")
    except UnicodeError as exc:
        raise SourceBindingError("path is not UTF-8") from exc
    if len(encoded) > 4096:
        raise SourceBindingError("path exceeds source binding limit")
    return encoded


def bind_source(root: Path, selected_commit: str, reported: SourceBinding, *,
                max_source_bytes: int = MAX_SOURCE_BYTES, deadline: float | None = None) -> SourceBinding:
    """Match exact commit, blob SHA-256 and inclusive 1-based LF coordinates.

    The selected commit must come from the caller's trusted scan context, not
    from the producer record. Source text is never included in the return value.
    """
    if (not is_full_oid(selected_commit)
            or reported.commit != selected_commit):
        raise SourceBindingError("evidence must name the exact selected commit")
    path_bytes = _relative_path(reported.path)
    if not isinstance(reported.blob_sha256, str) or not _DIGEST.fullmatch(reported.blob_sha256):
        raise SourceBindingError("expected a full SHA-256 source digest")
    if (type(reported.start_line) is not int or type(reported.end_line) is not int
            or not 1 <= reported.start_line <= reported.end_line):
        raise SourceBindingError("expected an ordered positive line range")
    if type(max_source_bytes) is not int or not 1 <= max_source_bytes <= MAX_SOURCE_BYTES:
        raise SourceBindingError("invalid maximum source size")

    try:
        snapshot = GitSnapshot(root, selected_commit, deadline=deadline)
        entry = snapshot.lookup(reported.path, path_bytes)
        data = snapshot.read_blob(entry, max_bytes=max_source_bytes)
    except GitSnapshotDeadline:
        if deadline is not None:
            raise
        raise SourceBindingError("Git snapshot read deadline exceeded") from None
    except GitSnapshotError as exc:
        raise SourceBindingError(str(exc)) from exc
    if hashlib.sha256(data).hexdigest() != reported.blob_sha256:
        raise SourceBindingError("source digest does not match the selected commit")
    try:
        data.decode("utf-8")
    except UnicodeError as exc:
        raise SourceBindingError("source coordinates require UTF-8 text") from exc
    if b"\0" in data:
        raise SourceBindingError("source coordinates require text, not binary data")
    line_count = data.count(b"\n") + int(bool(data) and not data.endswith(b"\n"))
    if reported.end_line > line_count:
        raise SourceBindingError("source line range exceeds the committed blob")
    return reported
