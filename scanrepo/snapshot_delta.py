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
PARTITION_SCHEME = "sha256-utf8-path-first-byte-v1"


def partition_id(path):
    return hashlib.sha256(path.encode("utf-8")).hexdigest()[:2]


def inventory(snapshot, *, deadline, partitions=False):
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
    buckets = {}
    counts = Counter()
    for path in sorted(entries):
        if time.monotonic() >= deadline:
            raise GitSnapshotDeadline("Git inventory deadline exceeded")
        row = json.dumps([path, *entries[path]], ensure_ascii=True, separators=(",", ":"))
        data = (row + "\n").encode("ascii")
        digest.update(data)
        if partitions:
            bucket = partition_id(path)
            if bucket not in buckets:
                buckets[bucket] = hashlib.sha256()
            buckets[bucket].update(data)
            counts[bucket] += 1
    state = {"commit": snapshot.commit, "inventory_sha256": digest.hexdigest(),
             "comparable_files": len(entries), "excluded": dict(sorted(excluded.items()))}
    incomplete = any(excluded[r] for r in ("unsupported_path", "unavailable_blob"))
    if partitions:
        state["partitions"] = {key: {"inventory_sha256": buckets[key].hexdigest(),
                                     "comparable_files": counts[key]}
                               for key in sorted(buckets)}
    return entries, state, incomplete


def delta(root, before, after, *, partitions=False):
    deadline = time.monotonic() + INVENTORY_SECONDS
    old = GitSnapshot.from_checkout_root(root, before, deadline=deadline)
    new = GitSnapshot.from_checkout_root(root, after, deadline=deadline)
    left, start, partial_left = inventory(old, deadline=deadline, partitions=partitions)
    right, end, partial_right = inventory(new, deadline=deadline, partitions=partitions)
    added = sorted(right.keys() - left.keys())
    deleted = sorted(left.keys() - right.keys())
    changed = sorted(p for p in left.keys() & right.keys() if left[p] != right[p])
    report = {"schema": SCHEMA, "scope": "tracked_regular_git_metadata",
              "before": start, "after": end, "provisional": partial_left or partial_right,
              "added": added, "deleted": deleted, "changed": changed}
    if partitions:
        previous, current = start["partitions"], end["partitions"]
        report["partition_scheme"] = PARTITION_SCHEME
        # A partial side cannot establish equality or absence in any bucket.
        report["changed_partition_ids"] = None if report["provisional"] else sorted(
            key for key in previous.keys() | current.keys()
            if previous.get(key) != current.get(key)
        )
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("before", help="Full baseline Git commit ID")
    parser.add_argument("after", help="Full new Git commit ID")
    parser.add_argument("--partitions", action="store_true",
                        help="Include stable metadata partition identities, not evidence cache keys")
    args = parser.parse_args(argv)
    try:
        # A partial side leaves path absence ambiguous, so lists are provisional.
        report = delta(args.target, args.before, args.after, partitions=args.partitions)
    except (OSError, GitSnapshotError) as exc:
        print(f"scanrepo.snapshot_delta: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 2 if report["provisional"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
