"""Compare static Git inventory identities without reading or executing source."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import time

from .git_snapshot import GitSnapshot, GitSnapshotDeadline, GitSnapshotError
from .snapshot_scan import _canonical_path

SCHEMA = 1
INVENTORY_SECONDS = 120


def inventory(snapshot, *, deadline):
    entries = {}
    seen = set()
    excluded = Counter()
    for entry in snapshot.entries():
        if time.monotonic() >= deadline:
            raise GitSnapshotDeadline("Git inventory deadline exceeded")
        if entry.path in seen:
            raise GitSnapshotError("Git inventory contains duplicate paths")
        seen.add(entry.path)
        if not entry.regular:
            excluded["nonregular_or_submodule"] += 1
            continue
        path = _canonical_path(entry.path)
        if path is None:
            excluded["unsupported_path"] += 1
            continue
        if entry.size is None:
            excluded["unavailable_blob"] += 1
            continue
        entries[path] = (entry.mode, entry.oid, entry.size)
    digest = hashlib.sha256()
    for path in sorted(entries):
        row = json.dumps([path, *entries[path]], ensure_ascii=True, separators=(",", ":"))
        digest.update((row + "\n").encode("ascii"))
    state = {"commit": snapshot.commit, "inventory_sha256": digest.hexdigest(),
             "comparable_files": len(entries), "excluded": dict(sorted(excluded.items()))}
    incomplete = any(excluded[r] for r in ("unsupported_path", "unavailable_blob"))
    return entries, state, incomplete


def delta(root, before, after):
    deadline = time.monotonic() + INVENTORY_SECONDS
    old = GitSnapshot.from_checkout_root(root, before, deadline=deadline)
    new = GitSnapshot.from_checkout_root(root, after, deadline=deadline)
    left, start, partial_left = inventory(old, deadline=deadline)
    right, end, partial_right = inventory(new, deadline=deadline)
    added = sorted(right.keys() - left.keys())
    deleted = sorted(left.keys() - right.keys())
    changed = sorted(p for p in left.keys() & right.keys() if left[p] != right[p])
    return {"schema": SCHEMA, "scope": "tracked_regular_git_metadata",
            "before": start, "after": end, "provisional": partial_left or partial_right,
            "added": added, "deleted": deleted, "changed": changed}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("before", help="Full baseline Git commit ID")
    parser.add_argument("after", help="Full new Git commit ID")
    args = parser.parse_args(argv)
    try:
        # A partial side leaves path absence ambiguous, so lists are provisional.
        report = delta(args.target, args.before, args.after)
    except (OSError, GitSnapshotError) as exc:
        print(f"scanrepo.snapshot_delta: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 2 if report["provisional"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
