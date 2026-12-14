"""End-to-end tests for the identity-only delta helper."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.gitutil import git_init


class SnapshotDeltaTests(unittest.TestCase):
    def run_delta(self, repo, before, after):
        return subprocess.run(
            [sys.executable, "-m", "scanrepo.snapshot_delta", str(repo), before, after],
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
            short = self.run_delta(repo, before[:7], after)
            self.assertEqual(short.returncode, 2)
            self.assertEqual(short.stdout, "")
