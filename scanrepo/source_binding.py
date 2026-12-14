"""Verify source coordinates against an explicit Git object snapshot, not the worktree.

The result binds a location, not a producer claim or identity. No analysis tool
or target program is run. Intended for locally provisioned Git object stores.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import subprocess


_OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", re.ASCII)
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


def _git(root: Path, *args: str) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1",
               GIT_ALLOW_PROTOCOL="", GIT_OPTIONAL_LOCKS="0")
    try:
        result = subprocess.run(
            ["git", "--no-replace-objects", "--literal-pathspecs",
             "-c", "core.fsmonitor=false", "-C", str(root), *args],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL, env=env, timeout=10, check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise SourceBindingError("Git snapshot object is unavailable") from exc
    return result.stdout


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
                max_source_bytes: int = MAX_SOURCE_BYTES) -> SourceBinding:
    """Match exact commit, blob SHA-256 and inclusive 1-based LF coordinates.

    The selected commit must come from the caller's trusted scan context, not
    from the producer record. Source text is never included in the return value.
    """
    if (not isinstance(selected_commit, str) or not _OID.fullmatch(selected_commit)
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

    if _git(root, "cat-file", "-t", selected_commit).strip() != b"commit":
        raise SourceBindingError("selected object is not a commit")
    entry = _git(root, "ls-tree", "-z", selected_commit, "--", reported.path)
    metadata, separator, name = entry.partition(b"\t")
    fields = metadata.split()
    if (not separator or name != path_bytes + b"\0" or len(fields) != 3
            or fields[0] not in (b"100644", b"100755") or fields[1] != b"blob"):
        raise SourceBindingError("source is not a regular tracked blob in the selected commit")
    oid = fields[2].decode("ascii", errors="replace")
    if not _OID.fullmatch(oid) or len(oid) != len(selected_commit):
        raise SourceBindingError("invalid Git blob identifier")
    size_text = _git(root, "cat-file", "-s", oid).strip()
    if not size_text.isdigit() or len(size_text) > 20:
        raise SourceBindingError("invalid Git blob size")
    size = int(size_text)
    if size > max_source_bytes:
        raise SourceBindingError("source exceeds binding size limit")
    data = _git(root, "cat-file", "blob", oid)
    if len(data) != size or hashlib.sha256(data).hexdigest() != reported.blob_sha256:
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
