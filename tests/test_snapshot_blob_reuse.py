"""Offline proof of actual Git read reuse without changing path coverage."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from scanrepo.git_snapshot import GitSnapshot
from scanrepo.snapshot_scan import SnapshotSources
from tests.gitutil import git_init


class SnapshotBlobReuseTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        self.data = b"def hello():\n    return 'hi'\n"
        self.paths = ["a.py", "b.py", "c.py"]
        for rel in self.paths:
            (self.root / rel).write_bytes(self.data)
        self.commit = git_init(self.root)
        self.snapshot = GitSnapshot(self.root, self.commit)

    def test_reads_one_blob_and_keeps_each_path_and_digest(self):
        with patch.object(self.snapshot, "read_blob", wraps=self.snapshot.read_blob) as read:
            sources = SnapshotSources(self.snapshot, max_files=9, max_file_bytes=1024,
                                      deadline=time.monotonic() + 10)
            self.assertEqual(read.call_count, 1)
            self.assertEqual(sources.bytes_read, 3 * len(self.data))
            self.assertEqual(sources.content, dict.fromkeys(self.paths, self.data))
            expected = hashlib.sha256()
            for rel in self.paths:
                expected.update(rel.encode("ascii") + b"\0" + hashlib.sha256(self.data).digest())
            self.assertEqual(sources.selection_sha256.hexdigest(), expected.hexdigest())
            cli = subprocess.run(
                [sys.executable, "-m", "scanrepo", str(self.root), "--snapshot-commit",
                 self.commit, "-q", "-f", "json"], check=True, capture_output=True, timeout=30,
            )
            stats = json.loads(cli.stdout)["stats"]["snapshot"]
            self.assertEqual(stats["selection_sha256"], expected.hexdigest())
            self.assertEqual(stats["selected_files"], 3)
            SnapshotSources(self.snapshot, max_files=9, max_file_bytes=1024,
                            deadline=time.monotonic() + 10)
            self.assertEqual(read.call_count, 2, "verified bytes must not leak across scans")

    def test_duplicates_still_count_toward_the_file_and_byte_limits(self):
        for limit, reason in ((1, "file_count_limit"), (9, "total_byte_limit")):
            with self.subTest(reason=reason), patch("scanrepo.snapshot_scan.MAX_TOTAL_BYTES", len(self.data)):
                sources = SnapshotSources(self.snapshot, max_files=limit, max_file_bytes=1024,
                                          deadline=time.monotonic() + 10)
                self.assertEqual(list(sources.content), ["a.py"])
                self.assertEqual(sources.bytes_read, len(self.data))
                self.assertTrue(sources.walk.truncated)
                self.assertEqual(sources.skipped, {reason: 2})
