"""Read selected local Git objects without consulting the index or worktree."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
from typing import Iterator


_OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", re.ASCII)


class GitSnapshotError(ValueError):
    """The selected snapshot or a requested object could not be read."""


def is_full_oid(value: object) -> bool:
    return type(value) is str and _OID.fullmatch(value) is not None


def _git(root: Path, *args: str) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1",
               GIT_ALLOW_PROTOCOL="", GIT_OPTIONAL_LOCKS="0")
    try:
        return subprocess.run(
            ["git", "--no-replace-objects", "--literal-pathspecs", "-c", "core.fsmonitor=false",
             "-C", str(root), *args],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
            env=env, timeout=30, check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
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

    def __init__(self, root: Path, commit: str):
        if not is_full_oid(commit):
            raise GitSnapshotError("expected an exact Git commit identifier")
        root = root.resolve()
        if _git(root, "cat-file", "-t", commit).strip() != b"commit":
            raise GitSnapshotError("selected object is not a commit")
        self.root, self.commit = root, commit

    @classmethod
    def from_checkout_root(cls, root: Path, commit: str) -> GitSnapshot:
        output = _git(root, "rev-parse", "--show-toplevel")
        if Path(os.fsdecode(output.rstrip(b"\n"))).resolve() != root.resolve():
            raise GitSnapshotError("snapshot target must be the local Git checkout root")
        return cls(root, commit)

    @classmethod
    def at_head(cls, root: Path) -> GitSnapshot:
        commit = _git(root, "rev-parse", "--verify", "HEAD").strip().decode("ascii", "replace")
        return cls(root, commit)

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
        # Tree enumeration is timed, but its output is not globally size-bounded yet.
        for item in _git(self.root, "ls-tree", "-rlz", "--full-tree", self.commit).split(b"\0"):
            if item:
                yield self._parse(item)

    def lookup(self, path: str, expected_bytes: bytes) -> GitTreeEntry:
        output = _git(self.root, "ls-tree", "-lz", "--full-tree", self.commit, "--", path)
        if not output.endswith(b"\0") or output.count(b"\0") != 1:
            raise GitSnapshotError("source is not a regular tracked blob in the selected commit")
        item = self._parse(output[:-1])
        if item.path != expected_bytes or not item.regular:
            raise GitSnapshotError("source is not a regular tracked blob in the selected commit")
        return item

    def read_blob(self, entry: GitTreeEntry, *, max_bytes: int) -> bytes:
        if (not entry.regular or entry.size is None or not is_full_oid(entry.oid)
                or len(entry.oid) != len(self.commit)):
            raise GitSnapshotError("source is not an available regular tracked blob")
        if not 0 <= entry.size <= max_bytes:
            raise GitSnapshotError("source exceeds binding size limit")
        data = _git(self.root, "cat-file", "blob", entry.oid)
        if len(data) != entry.size:
            raise GitSnapshotError("Git blob length differs from the tree inventory")
        return data
