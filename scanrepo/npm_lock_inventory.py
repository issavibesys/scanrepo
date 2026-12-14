"""Inspect a root npm lockfile from an immutable local commit, without npm or network."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
import time

from .git_snapshot import GitSnapshot, GitSnapshotError

MAX_BYTES = 4 * 1024 * 1024
MAX_PACKAGES = 20_000
ROOT_NAMES = (b"npm-shrinkwrap.json", b"package-lock.json")
NAME = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
LOCATION = re.compile(rf"(?:node_modules/{NAME}/)*node_modules/({NAME})", re.ASCII)
VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?"
    r"(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?",
    re.ASCII,
)


class LockError(ValueError):
    """Report only fixed errors: lockfile strings may contain secrets."""


def _unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise LockError("duplicate JSON key")
        obj[key] = value
    return obj


def _no_constant(_):
    raise LockError("non-JSON constant")


def _parse(data, deadline):
    try:
        lock = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_pairs,
                          parse_constant=_no_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise LockError("invalid or ambiguous npm lockfile JSON") from None
    if not isinstance(lock, dict):
        raise LockError("npm lockfile root must be an object")
    version = lock.get("lockfileVersion")
    if type(version) is not int or version not in (2, 3):
        raise LockError("only npm lockfile versions 2 and 3 are supported")
    packages = lock.get("packages")
    if not isinstance(packages, dict) or not isinstance(packages.get(""), dict):
        raise LockError("npm lockfile requires a packages map and project root")
    if len(packages) - 1 > MAX_PACKAGES:
        raise LockError("npm packages entry limit exceeded")
    rows = []
    skipped = Counter()
    for path in sorted(packages):
        if time.monotonic() >= deadline:
            raise LockError("npm inventory deadline exceeded")
        if not path:
            continue
        row = packages[path]
        if not isinstance(row, dict):
            skipped["invalid_descriptor"] += 1
            continue
        if row.get("link") is True:
            skipped["link_not_resolved"] += 1
            continue
        match = LOCATION.fullmatch(path) if len(path) <= 1024 else None
        if not match:
            skipped["non_node_modules_location"] += 1
            continue
        name = row.get("name", match[1])
        exact = row.get("version")
        if (not isinstance(name, str) or len(name) > 214 or not re.fullmatch(NAME, name)
                or not isinstance(exact, str) or len(exact) > 128 or not VERSION.fullmatch(exact)):
            skipped["unsupported_package_identity"] += 1
            continue
        resolved = row.get("resolved")
        source = ("embedded" if row.get("inBundle") is True and "resolved" not in row
                  else "not_recorded" if "resolved" not in row
                  else "location_redacted" if isinstance(resolved, str) and resolved
                  else "invalid_location")
        if source == "invalid_location":
            skipped["invalid_location"] += 1
            continue
        # These are npm's lockfile flags, not proof of installed/runtime scope.
        if any(flag in row and type(row[flag]) is not bool
               for flag in ("dev", "optional", "devOptional", "inBundle")):
            skipped["invalid_scope_flags"] += 1
            continue
        rows.append({"location": path, "name": name, "version": exact, "source": source,
                     "dev": row.get("dev", False), "optional": row.get("optional", False),
                     "dev_optional": row.get("devOptional", False)})
    return version, rows, dict(sorted(skipped.items()))


def inventory(root, commit):
    deadline = time.monotonic() + 120
    snapshot = GitSnapshot.from_checkout_root(root, commit, deadline=deadline)
    entries = {}
    for entry in snapshot.entries():
        if time.monotonic() >= deadline:
            raise LockError("npm inventory deadline exceeded")
        if entry.path in ROOT_NAMES:
            if entry.path in entries:
                raise LockError("duplicate root lockfile entry")
            entries[entry.path] = entry
    entry = next((entries[name] for name in ROOT_NAMES if name in entries), None)
    if entry is None:
        raise LockError("no root npm lockfile in this commit")
    if not entry.regular or entry.size is None or entry.size > MAX_BYTES:
        raise LockError("authoritative npm lockfile is unsupported, missing, or oversized")
    data = snapshot.read_blob(entry, max_bytes=MAX_BYTES)
    version, rows, skipped = _parse(data, deadline)
    return {
        "schema": 1, "scope": "npm_root_lockfile_declared_resolutions",
        "commit": snapshot.commit, "lockfile": entry.path.decode("ascii"),
        "lockfile_sha256": hashlib.sha256(data).hexdigest(),
        "lockfile_version": version, "packages": rows, "skipped": skipped,
        "provisional": bool(skipped), "vulnerability_status": "not_checked",
        "license_status": "not_checked", "runtime_status": "not_verified",
    }


def cyclonedx(report):
    """Export a conservative inventory, not a resolved dependency graph."""
    properties = {
        "scanrepo:scope": report["scope"],
        "scanrepo:git:commit": report["commit"],
        "scanrepo:npm:lockfile": report["lockfile"],
        "scanrepo:npm:lockfile_sha256": report["lockfile_sha256"],
        "scanrepo:npm:lockfile_version": str(report["lockfile_version"]),
        "scanrepo:npm:provisional": str(report["provisional"]).lower(),
        "scanrepo:licenses": report["license_status"],
        "scanrepo:vulnerabilities": report["vulnerability_status"],
        "scanrepo:runtime": report["runtime_status"],
        "scanrepo:dependency_relationships": "not_resolved",
    }
    properties.update({f"scanrepo:npm:skip:{reason}": str(count)
                       for reason, count in report["skipped"].items()})
    components = []
    for package in report["packages"]:
        # Unique per lockfile location, including distinct copies of the same
        # version. Do not copy the path or its registry URL into the BOM.
        identity = json.dumps([package["location"], package["name"], package["version"]],
                              ensure_ascii=True, separators=(",", ":"))
        ref = "scanrepo:npm:" + hashlib.sha256(identity.encode("ascii")).hexdigest()
        flags = {"source": package["source"]}
        flags.update({flag: str(package[flag]).lower()
                      for flag in ("dev", "optional", "dev_optional")})
        components.append({
            "type": "library", "bom-ref": ref, "name": package["name"],
            "version": package["version"], "properties": [
                {"name": f"scanrepo:npm:{key}", "value": flags[key]} for key in sorted(flags)
            ],
        })
    return {
        "$schema": "https://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "Root npm project",
                          "bom-ref": "scanrepo:root"},
            "properties": [{"name": key, "value": properties[key]} for key in sorted(properties)],
        },
        "components": components,
        "compositions": [{"assemblies": ["scanrepo:root"],
                          "aggregate": "incomplete" if report["provisional"] else "unknown"}],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("commit", help="Full Git commit ID")
    parser.add_argument("--format", choices=("inventory", "cyclonedx"), default="inventory")
    args = parser.parse_args(argv)
    try:
        report = inventory(args.target, args.commit)
    except LockError as exc:
        print(f"scanrepo.npm_lock_inventory: {exc}", file=sys.stderr)
        return 2
    except (OSError, GitSnapshotError):
        print("scanrepo.npm_lock_inventory: cannot read the requested Git snapshot", file=sys.stderr)
        return 2
    print(json.dumps(cyclonedx(report) if args.format == "cyclonedx" else report, sort_keys=True))
    return 2 if report["provisional"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
