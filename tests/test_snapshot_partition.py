import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scanrepo.git_snapshot import GitSnapshot, GitSnapshotError
from scanrepo.snapshot_partition import verify_partition

from tests.gitutil import git_init


class SnapshotPartitionTests(unittest.TestCase):
    def run_module(self, name, *args):
        return subprocess.run([sys.executable, "-m", name, *map(str, args)],
                              capture_output=True, text=True, timeout=30, check=False)

    def plan(self, repo, commit):
        run = self.run_module("scanrepo.snapshot_delta", repo, commit, commit, "--partitions")
        self.assertEqual(run.returncode, 0, run.stderr)
        return json.loads(run.stdout)["after"]["partitions"]

    def test_planner_to_blob_verifier_is_reproducible_and_ignores_dirty_source(self):
        with tempfile.TemporaryDirectory() as path:
            repo = Path(path)
            b = b"synthetic_secret_marker = 1\n"
            (repo / "fixture.py").write_bytes(b)

            key = hashlib.sha256(b"fixture.py").hexdigest()[:2]
            unrelated = next(f"large{i}.bin" for i in range(256)
                             if hashlib.sha256(f"large{i}.bin".encode()).hexdigest()[:2] != key)
            (repo / unrelated).write_bytes(b"x" * (1024 * 1024 + 1))
            commit = git_init(repo)
            plan = self.plan(repo, commit)
            self.assertEqual(len(plan), 2)
            row = plan[key]
            args = (repo, commit, key, row["inventory_sha256"])
            baseline = self.run_module("scanrepo.snapshot_partition", *args)
            self.assertEqual(baseline.returncode, 0, baseline.stderr)
            (repo / "fixture.py").write_bytes(b"dirty = True\n")
            replay = self.run_module("scanrepo.snapshot_partition", *args)
            self.assertEqual(replay.returncode, 0, replay.stderr)
            self.assertEqual(baseline.stdout, replay.stdout)
            self.assertNotIn("fixture.py", replay.stdout)
            self.assertNotIn("synthetic_secret_marker", replay.stdout)
            doc = json.loads(replay.stdout)
            git_oid = hashlib.sha1(f"blob {len(b)}\0".encode() + b, usedforsecurity=False).hexdigest()
            expected = json.dumps(["fixture.py", "100644", git_oid, len(b), hashlib.sha256(b).hexdigest()],
                                  separators=(",", ":")) + "\n"
            self.assertEqual(doc["payload_rows_sha256"], hashlib.sha256(expected.encode("ascii")).hexdigest())
            self.assertEqual((doc["commit"], doc["verified_files"], doc["verified_bytes"]), (commit, 1, len(b)))
            self.assertEqual(doc["inventory_sha256"], row["inventory_sha256"])

            mismatch = self.run_module("scanrepo.snapshot_partition", repo, commit, key, "0" * 64)
            self.assertEqual(mismatch.returncode, 2, mismatch.stderr)
            self.assertEqual(mismatch.stdout, "")
            self.assertIn("partition digest does not match", mismatch.stderr)

    def test_shared_blob_is_verified_once_but_each_path_is_in_the_digest(self):
        with tempfile.TemporaryDirectory() as path:
            repo = Path(path)
            names = ["first.py"]
            key = hashlib.sha256(names[0].encode()).hexdigest()[:2]
            for i in range(10_000):
                name = f"copy-{i}.py"
                if hashlib.sha256(name.encode()).hexdigest()[:2] == key:
                    names.append(name)
                    if len(names) == 3:
                        break
            self.assertEqual(len(names), 3)
            payload = b"fixture = 1\n"
            for name in names:
                (repo / name).write_bytes(payload)
            commit = git_init(repo)
            plan = self.plan(repo, commit)[key]
            args = (repo, commit, key, plan["inventory_sha256"])
            with patch.object(GitSnapshot, "read_blob", autospec=True,
                              side_effect=GitSnapshot.read_blob) as read:
                result = verify_partition(*args)
            self.assertEqual(read.call_count, 1)
            rows = [
                json.dumps([name, "100644", read.call_args.args[1].oid, len(payload),
                            hashlib.sha256(payload).hexdigest()], separators=(",", ":"))
                for name in sorted(names)
            ]
            self.assertEqual(result["payload_rows_sha256"],
                             hashlib.sha256(("\n".join(rows) + "\n").encode()).hexdigest())
            self.assertEqual((result["verified_files"], result["verified_bytes"]),
                             (3, 3 * len(payload)))
            cli = self.run_module("scanrepo.snapshot_partition", *args)
            self.assertEqual(cli.returncode, 0, cli.stderr)
            self.assertEqual(json.loads(cli.stdout), result)
            with patch("scanrepo.snapshot_partition.MAX_PARTITION_BYTES", 2 * len(payload)):
                with self.assertRaisesRegex(GitSnapshotError, "exceeds verification budget"):
                    verify_partition(*args)

    def test_overbudget_or_missing_blob_does_not_emit_verification(self):
        with tempfile.TemporaryDirectory() as path:
            repo = Path(path)
            (repo / "large.bin").write_bytes(b"x" * (1024 * 1024 + 1))
            commit = git_init(repo)
            key, row = next(iter(self.plan(repo, commit).items()))
            run = self.run_module("scanrepo.snapshot_partition", repo, commit, key, row["inventory_sha256"])
            self.assertEqual(run.returncode, 2, run.stderr)
            self.assertEqual(run.stdout, "")
            self.assertIn("verification budget", run.stderr)

            oid = subprocess.check_output(["git", "-C", str(repo), "rev-parse", f"{commit}:large.bin"],
                                          text=True, timeout=10).strip()
            (repo / ".git" / "objects" / oid[:2] / oid[2:]).unlink()
            missing = self.run_module("scanrepo.snapshot_partition", repo, commit, key, row["inventory_sha256"])
            self.assertEqual(missing.returncode, 2, missing.stderr)
            self.assertEqual(missing.stdout, "")
            self.assertIn("inventory is incomplete", missing.stderr)
