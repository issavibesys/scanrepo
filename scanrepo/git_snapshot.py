"""Read selected local Git objects without consulting the index or worktree."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import subprocess
import threading
import time
from typing import Iterator


MAX_TREE_BYTES = 16 * 1024 * 1024
MAX_TREE_ENTRIES = 100_000
GIT_COMMAND_SECONDS = 30


_OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", re.ASCII)


class GitSnapshotError(ValueError):
    """The selected snapshot or a requested object could not be read."""


def is_full_oid(value: object) -> bool:
    return type(value) is str and _OID.fullmatch(value) is not None


class GitSnapshotDeadline(GitSnapshotError):
    """The available time for Git snapshot reading elapsed."""


class GitSnapshotOutputLimit(GitSnapshotError):
    """The Git response exceeded the caller's byte budget."""


def _verify_blob_identity(data: bytes, entry: GitTreeEntry) -> None:
    if entry.size != len(data):
        raise GitSnapshotError("Git blob length differs from the tree inventory")
    # SHA-1 is required for compatibility with Git's legacy object format;
    # neither object format authenticates the repository or producer.
    digest = hashlib.sha1(usedforsecurity=False) if len(entry.oid) == 40 else hashlib.sha256()
    digest.update(f"blob {len(data)}\0".encode("ascii"))
    digest.update(data)
    if digest.hexdigest() != entry.oid:
        raise GitSnapshotError("Git blob identity differs from the tree inventory")


def _bounded_output(cmd: list[str], env: dict[str, str], *,
                    max_bytes: int, deadline: float) -> bytes:
    if time.monotonic() >= deadline:
        raise GitSnapshotDeadline("Git snapshot read deadline exceeded")
    data = bytearray()
    errors: list[Exception] = []
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            stdin=subprocess.DEVNULL, env=env, bufsize=0)
    assert proc.stdout is not None
    stdout = proc.stdout

    def drain() -> None:
        try:
            while len(data) <= max_bytes:
                chunk = os.read(stdout.fileno(), min(65_536, max_bytes + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
        except (OSError, ValueError) as exc:
            errors.append(exc)

    reader = threading.Thread(target=drain, daemon=True)
    try:
        reader.start()
        reader.join(max(0.0, deadline - time.monotonic()))
        if reader.is_alive() or time.monotonic() >= deadline:
            raise GitSnapshotDeadline("Git snapshot read deadline exceeded")
        if len(data) > max_bytes:
            raise GitSnapshotOutputLimit("Git snapshot command output exceeds its byte limit")
        if errors:
            raise GitSnapshotError("Git snapshot output is unavailable") from errors[0]
        if proc.wait(timeout=max(0.0, deadline - time.monotonic())) != 0:
            raise GitSnapshotError("Git snapshot object is unavailable")
        return bytes(data)
    except subprocess.TimeoutExpired as exc:
        raise GitSnapshotDeadline("Git snapshot read deadline exceeded") from exc
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if reader.is_alive():
            reader.join(1)
        stdout.close()


def _git(root: Path, *args: str, max_bytes: int = 8192, deadline: float | None = None) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1",
               GIT_ALLOW_PROTOCOL="", GIT_OPTIONAL_LOCKS="0")
    until = time.monotonic() + GIT_COMMAND_SECONDS
    if deadline is not None:
        until = min(until, deadline)
    try:
        return _bounded_output(
            ["git", "--no-replace-objects", "--literal-pathspecs", "-c", "core.fsmonitor=false",
             "-C", str(root), *args], env, max_bytes=max_bytes, deadline=until)
    except OSError as exc:
        raise GitSnapshotError("Git snapshot object is unavailable") from exc


@dataclass(frozen=True)
class GitTreeEntry:
    path: bytes
    mode: str
    kind: str
    oid: str
    size: int | None

    @property
    def regular(self) -> bool:
        return self.mode in ("100644", "100755") and self.kind == "blob"


class GitSnapshot:
    """An exact commit in a caller-provisioned, local Git object store."""

    def __init__(self, root: Path, commit: str, *, deadline: float | None = None):
        if not is_full_oid(commit):
            raise GitSnapshotError("expected an exact Git commit identifier")
        root = root.resolve()
        if _git(root, "cat-file", "-t", commit, deadline=deadline).strip() != b"commit":
            raise GitSnapshotError("selected object is not a commit")
        self.root, self.commit, self.deadline = root, commit, deadline

    @classmethod
    def from_checkout_root(cls, root: Path, commit: str, *, deadline: float | None = None) -> GitSnapshot:
        output = _git(root, "rev-parse", "--show-toplevel", deadline=deadline)
        if Path(os.fsdecode(output.rstrip(b"\n"))).resolve() != root.resolve():
            raise GitSnapshotError("snapshot target must be the local Git checkout root")
        return cls(root, commit, deadline=deadline)

    @classmethod
    def at_head(cls, root: Path, *, deadline: float | None = None) -> GitSnapshot:
        commit = _git(root, "rev-parse", "--verify", "HEAD", deadline=deadline).strip().decode("ascii", "replace")
        return cls(root, commit, deadline=deadline)

    def _parse(self, item: bytes) -> GitTreeEntry:
        header, separator, path = item.partition(b"\t")
        fields = header.decode("ascii", "replace").split()
        if not separator or not path or len(fields) != 4:
            raise GitSnapshotError("invalid Git tree entry")
        mode, kind, oid, size = fields
        if not is_full_oid(oid) or len(oid) != len(self.commit):
            raise GitSnapshotError("invalid Git object identifier")
        if size in ("-", "BAD"):
            num = None
        elif size.isascii() and size.isdigit() and len(size) <= 20:
            num = int(size)
        else:
            raise GitSnapshotError("invalid Git blob size")
        return GitTreeEntry(path, mode, kind, oid, num)

    def entries(self) -> Iterator[GitTreeEntry]:
        try:
            packed = _git(self.root, "ls-tree", "-rlz", "--full-tree", self.commit,
                          deadline=self.deadline, max_bytes=MAX_TREE_BYTES)
        except GitSnapshotOutputLimit as exc:
            raise GitSnapshotOutputLimit("Git tree metadata exceeds its byte limit") from exc
        if packed.count(b"\0") > MAX_TREE_ENTRIES:
            raise GitSnapshotOutputLimit("Git tree metadata exceeds its entry limit")
        if packed and not packed.endswith(b"\0"):
            raise GitSnapshotError("Git tree metadata is incomplete")
        pos = 0
        while pos < len(packed):
            end = packed.index(b"\0", pos)
            yield self._parse(packed[pos:end])
            pos = end + 1

    def find_entry(self, path: str, expected_bytes: bytes) -> GitTreeEntry | None:
        """Find one exact tracked path; distinguish absence from a non-regular entry."""
        output = _git(self.root, "ls-tree", "-lz", "--full-tree", self.commit, "--", path, deadline=self.deadline)
        if not output:
            return None
        if not output.endswith(b"\0") or output.count(b"\0") != 1:
            raise GitSnapshotError("Git lookup did not return one exact tree entry")
        item = self._parse(output[:-1])
        if item.path != expected_bytes:
            raise GitSnapshotError("Git lookup returned a different path")
        return item

    def lookup(self, path: str, expected_bytes: bytes) -> GitTreeEntry:
        item = self.find_entry(path, expected_bytes)
        if item is None or not item.regular:
            raise GitSnapshotError("source is not a regular tracked blob in the selected commit")
        return item

    def read_blob(self, entry: GitTreeEntry, *, max_bytes: int) -> bytes:
        if (not entry.regular or entry.size is None or not is_full_oid(entry.oid)
                or len(entry.oid) != len(self.commit)):
            raise GitSnapshotError("source is not an available regular tracked blob")
        if not 0 <= entry.size <= max_bytes:
            raise GitSnapshotError("source exceeds binding size limit")
        data = _git(self.root, "cat-file", "blob", entry.oid, deadline=self.deadline, max_bytes=entry.size)
        _verify_blob_identity(data, entry)
        return data
