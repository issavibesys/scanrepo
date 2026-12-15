"""End-to-end tests for the identity-only delta helper."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.gitutil import git_init


class SnapshotDeltaTests(unittest.TestCase):
    def run_delta(self, repo, before, after, *options):
        return subprocess.run(
            [sys.executable, "-m", "scanrepo.snapshot_delta", str(repo), before, after, *options],
            capture_output=True, encoding="utf-8", timeout=30,
        )

    def test_exact_delta_ignores_dirty_checkout_and_tracks_mode(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            for name in ("change.py", "delete.py", "mode.py", "stable.py"):
                (repo / name).write_text("answer = 42\n", encoding="utf-8")
            (repo / "ignored-link").symlink_to("stable.py")
            before = git_init(repo)
            (repo / "change.py").write_text("answer = 43\n", encoding="utf-8")
            (repo / "delete.py").unlink()
            (repo / "mode.py").chmod(0o755)
            subprocess.run(["git", "-C", str(repo), "add", "--chmod=+x", "mode.py"], check=True)
            (repo / "new.py").write_text("answer = 44\n", encoding="utf-8")
            after = git_init(repo)
            (repo / "stable.py").write_text("worktree_only = 1\n", encoding="utf-8")
            (repo / "untracked.py").write_text("untracked = 1\n", encoding="utf-8")
            result = self.run_delta(repo, before, after)
            self.assertEqual(result.returncode, 0, result.stderr)
            repeated = self.run_delta(repo, before, after)
            self.assertEqual(result.stdout, repeated.stdout)
            doc = json.loads(result.stdout)
            self.assertEqual(doc["before"]["commit"], before)
            self.assertEqual(doc["after"]["commit"], after)
            self.assertEqual(doc["before"]["comparable_files"], 4)
            self.assertEqual(doc["after"]["comparable_files"], 4)
            self.assertEqual(doc["after"]["excluded"], {"nonregular_or_submodule": 1})
            self.assertEqual(doc["added"], ["new.py"])
            self.assertEqual(doc["deleted"], ["delete.py"])
            self.assertEqual(doc["changed"], ["change.py", "mode.py"])
            self.assertNotEqual(doc["before"]["inventory_sha256"], doc["after"]["inventory_sha256"])
            self.assertFalse(doc["provisional"])
            self.assertNotIn("partitions", doc["before"])
            self.assertNotIn("answer", result.stdout)

    def test_noncanonical_path_marks_result_provisional_and_short_id_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            (repo / "file.py").write_text("pass\n", encoding="utf-8")
            before = git_init(repo)
            (repo / "bad\tpath.py").write_text("pass\n", encoding="utf-8")
            after = git_init(repo)
            result = self.run_delta(repo, before, after)
            self.assertEqual(result.returncode, 2, result.stderr)
            doc = json.loads(result.stdout)
            self.assertTrue(doc["provisional"])
            self.assertEqual(doc["after"]["excluded"], {"unsupported_path": 1})
            self.assertEqual(doc["added"], [])
            partial = self.run_delta(repo, before, after, "--partitions")
            self.assertEqual(partial.returncode, 2, partial.stderr)
            plan = json.loads(partial.stdout)
            self.assertIsNone(plan["changed_partition_ids"])
            self.assertEqual(plan["before"]["partitions"], plan["after"]["partitions"])
            short = self.run_delta(repo, before[:7], after)
            self.assertEqual(short.returncode, 2)
            self.assertEqual(short.stdout, "")

    def test_partition_changes_are_local_and_digest_is_independent_of_dirty_state(self):
        def bucket(path):
            return hashlib.sha256(path.encode("utf-8")).hexdigest()[:2]

        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            names = {}
            for i in range(1000):
                name = f"fixture_{i}.py"
                names.setdefault(bucket(name), []).append(name)
            group, members = next((k, v) for k, v in names.items() if len(v) >= 3)
            other, retained = next((k, v[0]) for k, v in names.items() if k != group)
            changed, deleted, added = members[:3]
            for name in (changed, deleted, retained):
                (repo / name).write_bytes(b"snapshot = 1\n")
            before = git_init(repo)
            (repo / changed).write_bytes(b"snapshot = 2\n")
            (repo / deleted).unlink()
            (repo / added).write_bytes(b"snapshot = 3\n")
            after = git_init(repo)
            (repo / retained).write_bytes(b"private_worktree_marker = 4\n")

            run = self.run_delta(repo, before, after, "--partitions")
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertNotIn("private_worktree_marker", run.stdout)
            self.assertEqual(run.stdout, self.run_delta(repo, before, after, "--partitions").stdout)
            result = json.loads(run.stdout)
            self.assertEqual(result["partition_scheme"], "sha256-utf8-path-first-byte-v1")
            self.assertEqual(result["changed_partition_ids"], [group])
            left, right = result["before"]["partitions"], result["after"]["partitions"]
            self.assertEqual(left[other], right[other])
            stored = subprocess.check_output(
                ["git", "-C", str(repo), "rev-parse", f"{after}:{retained}"],
                text=True, timeout=10,
            ).strip()
            row = json.dumps([retained, "100644", stored, len(b"snapshot = 1\n")],
                             ensure_ascii=True, separators=(",", ":")) + "\n"
            self.assertEqual(right[other]["inventory_sha256"],
                             hashlib.sha256(row.encode("ascii")).hexdigest())
            self.assertEqual((left[group]["comparable_files"], right[group]["comparable_files"]), (2, 2))
            self.assertNotEqual(left[group]["inventory_sha256"], right[group]["inventory_sha256"])

            zero = self.run_delta(repo, after, after, "--partitions")
            self.assertEqual(zero.returncode, 0, zero.stderr)
            self.assertEqual(json.loads(zero.stdout)["changed_partition_ids"], [])
