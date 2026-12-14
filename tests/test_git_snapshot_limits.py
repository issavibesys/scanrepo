import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from scanrepo.cli import main
from scanrepo.git_snapshot import (
    GitSnapshot, GitSnapshotDeadline, GitSnapshotError, GitSnapshotOutputLimit,
    _bounded_output, _verify_blob_identity,
)
from tests.gitutil import git_init


class SnapshotLimitTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        for i in range(12):
            (self.root / f"{i:02}.txt").write_text(f"fixture {i}\n", encoding="utf-8")
        self.commit = git_init(self.root)
        self.snapshot = GitSnapshot(self.root, self.commit)

    def test_limit_rejects_entire_enumeration_before_first_row(self):
        for limit, error in (("MAX_TREE_BYTES", "byte limit"), ("MAX_TREE_ENTRIES", "entry limit")):
            with self.subTest(limit=limit), patch(f"scanrepo.git_snapshot.{limit}", 10):
                with self.assertRaisesRegex(GitSnapshotOutputLimit, error):
                    next(self.snapshot.entries())
        self.assertEqual(len(list(self.snapshot.entries())), 12)

    def test_cli_tree_limit_is_not_a_successful_partial_or_clean_scan(self):
        output, error = io.StringIO(), io.StringIO()
        with patch("scanrepo.git_snapshot.MAX_TREE_BYTES", 10), contextlib.redirect_stdout(output), \
             contextlib.redirect_stderr(error):
            code = main([str(self.root), "--snapshot-commit", self.commit, "-q", "-f", "json"])
        self.assertEqual(code, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("Git tree metadata exceeds its byte limit", error.getvalue())

    def test_reader_accepts_exact_limit_and_detects_one_extra_byte(self):
        exact = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'x' * 4096)"]
        self.assertEqual(_bounded_output(exact, dict(os.environ), max_bytes=4096,
                                         deadline=time.monotonic() + 10), b"x" * 4096)
        with self.assertRaises(GitSnapshotOutputLimit):
            _bounded_output(exact, dict(os.environ), max_bytes=4095, deadline=time.monotonic() + 10)

    def test_reader_kills_a_stalled_child_and_does_not_start_at_expired_deadline(self):
        cmd = [sys.executable, "-c", "import time; time.sleep(20)"]
        started = time.monotonic()
        with self.assertRaises(GitSnapshotDeadline):
            _bounded_output(cmd, dict(os.environ), max_bytes=8, deadline=started + 0.1)
        self.assertLess(time.monotonic() - started, 5)
        with patch.object(subprocess, "Popen", side_effect=AssertionError("spawned after deadline")):
            with self.assertRaises(GitSnapshotDeadline):
                _bounded_output(cmd, dict(os.environ), max_bytes=8, deadline=time.monotonic() - 1)

    def test_selected_commit_does_not_restart_the_budget_per_command(self):
        deadline = time.monotonic() + 10
        with patch("scanrepo.git_snapshot._bounded_output", wraps=_bounded_output) as execute:
            snap = GitSnapshot.from_checkout_root(self.root, self.commit, deadline=deadline)
            entry = next(snap.entries())
            snap.read_blob(entry, max_bytes=100)
        self.assertEqual(len(execute.call_args_list), 4)
        self.assertTrue(all(c.kwargs["deadline"] == deadline for c in execute.call_args_list))

    def test_blob_identity_agrees_with_git_in_both_object_formats(self):
        for fmt, oid_length in (("sha1", 40), ("sha256", 64)):
            with self.subTest(object_format=fmt), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                files = {"empty.txt": b"", "multibyte.txt": "café\r\n".encode("utf-8")}
                for name, content in files.items():
                    (root / name).write_bytes(content)
                commit = git_init(root, object_format=fmt)
                self.assertEqual(len(commit), oid_length)
                snapshot = GitSnapshot(root, commit)
                for name, content in files.items():
                    entry = snapshot.lookup(name, name.encode("ascii"))
                    self.assertEqual(snapshot.read_blob(entry, max_bytes=1024), content)
                entry = snapshot.lookup("multibyte.txt", b"multibyte.txt")
                with self.assertRaisesRegex(GitSnapshotError, "identity differs"):
                    _verify_blob_identity(b"0" * entry.size, entry)
                with self.assertRaisesRegex(GitSnapshotError, "length differs"):
                    _verify_blob_identity(b"", entry)

                result = subprocess.run(
                    [sys.executable, "-m", "scanrepo", str(root), "--snapshot-commit",
                     commit, "-q", "-f", "json"],
                    capture_output=True, text=True, check=True,
                )
                report = json.loads(result.stdout)
                self.assertEqual(report["stats"]["snapshot"]["commit"], commit)
