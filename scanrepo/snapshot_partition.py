"""Verify committed blob identities for one planned offline Git partition."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import time

from .git_snapshot import GitSnapshot, GitSnapshotDeadline, GitSnapshotError, GitTreeEntry
from .snapshot_delta import PARTITION_SCHEME, inventory, partition_id

MAX_PARTITION_FILES = 1024
MAX_BLOB_BYTES = 1024 * 1024
MAX_PARTITION_BYTES = 16 * 1024 * 1024


def verify_partition(root, commit, bucket, expected_sha256):
    if not re.fullmatch(r"[a-f0-9]{2}", bucket) or not re.fullmatch(r"[a-f0-9]{64}", expected_sha256):
        raise GitSnapshotError("expected a lowercase partition ID and full SHA-256 digest")
    deadline = time.monotonic() + 120
    snapshot = GitSnapshot.from_checkout_root(root, commit, deadline=deadline)
    entries, state, provisional = inventory(snapshot, deadline=deadline, partitions=True)
    if provisional:
        raise GitSnapshotError("Git inventory is incomplete; partition identity is not verified")
    plan = state["partitions"].get(bucket)
    if not plan or plan["inventory_sha256"] != expected_sha256:
        raise GitSnapshotError("partition digest does not match the selected commit")
    scope = sorted(path for path in entries if partition_id(path) == bucket)
    total_bytes = sum(entries[path][2] for path in scope)
    if (len(scope) > MAX_PARTITION_FILES or total_bytes > MAX_PARTITION_BYTES
            or any(entries[path][2] > MAX_BLOB_BYTES for path in scope)):
        raise GitSnapshotError("partition exceeds verification budget")
    digest = hashlib.sha256()
    verified_hashes: dict[tuple[str, int], str] = {}
    for path in scope:
        if time.monotonic() >= deadline:
            raise GitSnapshotDeadline("Git partition deadline exceeded")
        mode, oid, size = entries[path]
        key = (oid, size)
        if key not in verified_hashes:
            entry = GitTreeEntry(path.encode("utf-8"), mode, "blob", oid, size)
            data = snapshot.read_blob(entry, max_bytes=MAX_BLOB_BYTES)
            verified_hashes[key] = hashlib.sha256(data).hexdigest()
        row = json.dumps([path, mode, oid, size, verified_hashes[key]],
                         ensure_ascii=True, separators=(",", ":"))
        digest.update((row + "\n").encode("ascii"))
    return {
        "schema": 1, "scope": "tracked_regular_git_partition_blobs",
        "partition_scheme": PARTITION_SCHEME, "partition_id": bucket,
        "commit": snapshot.commit, "inventory_sha256": expected_sha256,
        "payload_rows_sha256": digest.hexdigest(), "verified_files": len(scope),
        "verified_bytes": total_bytes,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("commit", help="Full Git commit ID")
    parser.add_argument("partition_id", help="Partition ID from snapshot_delta --partitions")
    parser.add_argument("inventory_sha256", help="Exact planned partition inventory digest")
    args = parser.parse_args(argv)
    try:
        result = verify_partition(args.target, args.commit, args.partition_id, args.inventory_sha256)
    except (OSError, GitSnapshotError) as exc:
        print(f"scanrepo.snapshot_partition: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
