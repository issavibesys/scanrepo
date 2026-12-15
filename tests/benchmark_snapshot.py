"""Reproducible, credential-free snapshot scale regression (not certification)."""

import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

from tests.gitutil import git_init


REPO = Path(__file__).resolve().parents[1]
CASES = (
    ("small", 1, 64),
    ("large", 1, 1024),
    ("monorepo", 12, 128),
)


def create_fixture(root, units, files_per_unit):
    (root / "README.md").write_bytes(b"# Synthetic snapshot benchmark\n")
    for unit in range(units):
        src = root / "packages" / f"unit_{unit:02d}"
        src.mkdir(parents=True)
        for i in range(files_per_unit):
            (src / f"module_{i:04d}.py").write_bytes(
                f"def item_{i}():\n    return {i + unit}\n".encode("ascii")
            )
    return git_init(root)


def observe(root, commit, *, limit=None):
    cmd = [sys.executable, "-m", "scanrepo", str(root), "--snapshot-commit",
           commit, "--timeout", "90", "-f", "json", "-q"]
    if limit is not None:
        cmd.extend(["--max-files", str(limit)])
    started = time.monotonic()
    run = subprocess.run(cmd, cwd=REPO, capture_output=True, encoding="utf-8", timeout=120)
    seconds = time.monotonic() - started
    if not run.stdout:
        raise RuntimeError(f"Scanner returned no JSON (exit {run.returncode})")
    report = json.loads(run.stdout)
    if report["commit"] != commit:
        raise RuntimeError("Unexpected snapshot commit")
    snap = report["stats"]["snapshot"]
    return {
        "commit": commit, "elapsed_s": round(seconds, 3), "exit_status": run.returncode,
        "selected_files": snap["selected_files"], "selected_bytes": snap["selected_bytes"],
        "selection_sha256": snap["selection_sha256"],
        "coverage": snap["coverage_status"], "coverage_gaps": snap["coverage_gaps"],
        "provisional": report["risk"].get("provisional", False),
    }


def require_complete(result, expected_files):
    if (result["exit_status"], result["coverage"], result["selected_files"], result["provisional"]) != (
        0, "within_configured_static_scope", expected_files, False
    ) or result["coverage_gaps"]:
        raise RuntimeError("Expected complete static coverage")


def main():
    report = {"python": platform.python_version(),
              "git": subprocess.check_output(["git", "--version"], encoding="utf-8").strip(),
              "cases": []}
    with tempfile.TemporaryDirectory(prefix="scanrepo-scale-") as tmp:
        for name, units, files_per_unit in CASES:
            root = Path(tmp) / name
            root.mkdir()
            commit = create_fixture(root, units, files_per_unit)
            expected = 1 + units * files_per_unit
            result = observe(root, commit)
            require_complete(result, expected)
            report["cases"].append({"name": name, "expected_files": expected, **result})
            if name == "monorepo":
                # Preserve the committed identity even when the checkout has
                # a changed file, a deletion and an untracked package source.
                package = root / "packages" / "unit_00"
                (package / "module_0000.py").write_bytes(b"DIRTY = True\n")
                (package / "module_0001.py").unlink()
                (package / "untracked.py").write_bytes(b"UNTRACKED = True\n")
                replay = observe(root, commit)
                require_complete(replay, expected)
                stable = {key: value for key, value in result.items() if key != "elapsed_s"}
                if stable != {key: value for key, value in replay.items() if key != "elapsed_s"}:
                    raise RuntimeError("Dirty monorepo changed the committed selection")
                report["cases"].append({"name": "monorepo_dirty_replay", "expected_files": expected, **replay})
            if name == "small":
                capped = observe(root, commit, limit=8)
                if (capped["exit_status"], capped["coverage"], capped["selected_files"], capped["provisional"]) != (
                    2, "incomplete", 8, True
                ) or capped["coverage_gaps"] != [{"kind": "source", "reason": "file_count_limit", "count": expected - 8}]:
                    raise RuntimeError("File cap did not produce the expected incomplete report")
                report["cases"].append({"name": "small_capped", "expected_files": expected, **capped})
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
