import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scanrepo.git_snapshot import GitSnapshot, GitSnapshotError
from scanrepo.source_binding import SourceBinding, bind_source
from tests.gitutil import git_init


REPO = Path(__file__).resolve().parents[1]
ACTION = REPO / ".github/actions/repository-intelligence"


class SnapshotParityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)
        self.root = self.temp / "target"
        self.root.mkdir()
        self.original = b"def original():\n    return 'fixture'\n"
        (self.root / "sample.py").write_bytes(self.original)
        (self.root / "README.md").write_text("# A fixture\n\nNo telemetry, ever.\n", encoding="utf-8")
        self.commit = git_init(self.root)
        self.digest = hashlib.sha256(self.original).hexdigest()

    def test_isolated_action_and_cli_citation_agree_on_dirty_checkout(self):
        (self.root / "sample.py").write_text("def dirty(): pass\n", encoding="utf-8")
        (self.root / "untracked.py").write_text("# not tracked\n", encoding="utf-8")
        report = self.temp / "report"
        audit_env = {**os.environ, "RUNNER_TEMP": str(self.temp),
                     "AUDIT_OUTPUT": report.name, "AUDIT_MODE": "static",
                     "AUDIT_REQUIRE_COMPLETE": "false", "AUDIT_EXCLUDE": "",
                     "AUDIT_MAX_CALLS": "40"}
        audit_env.pop("GITHUB_OUTPUT", None)
        subprocess.run([sys.executable, "-I", str(ACTION / "audit.py")], env=audit_env,
                       cwd=self.root, capture_output=True, timeout=30, check=True)
        subprocess.run([sys.executable, "-I", str(ACTION / "verify_report.py"),
                        str(report), "--commit", self.commit],
                       capture_output=True, timeout=30, check=True)

        manifest = json.loads((report / "manifest.json").read_text())
        rows = {r["path"]: r for r in json.loads((report / "inventory.json").read_text())}
        self.assertEqual(manifest["commit"], self.commit)
        self.assertEqual(manifest["ai_calls"], 0)
        self.assertNotIn("untracked.py", rows)
        self.assertEqual(rows["sample.py"]["blob_sha256"], self.digest)
        symbols = json.loads((report / "symbols.json").read_text())
        names = {s["name"] for s in symbols if s["path"] == "sample.py"}
        self.assertEqual(names, {"original"})
        citation = SourceBinding(self.commit, "sample.py", rows["sample.py"]["blob_sha256"], 1, 2)
        self.assertEqual(bind_source(self.root, self.commit, citation), citation)
        evidence_dir = self.temp / "external"
        evidence_dir.mkdir()
        record = {"schema": 2, "mode": "static", "class": "C", "type": "claim",
                  "observation": "fixture locates original declaration", "target_commit": self.commit,
                  "producer": {"name": "manual", "version": "1", "config_sha256": "a" * 64, "tool_sha256": None},
                  "source": {"path": citation.path, "blob_sha256": citation.blob_sha256,
                             "start_line": citation.start_line, "end_line": citation.end_line}}
        (evidence_dir / "record.json").write_text(json.dumps(record), encoding="utf-8")
        legacy = subprocess.run([sys.executable, "-m", "scanrepo", str(self.root),
                                 "--no-external", "--evidence", str(evidence_dir), "-f", "json"],
                                cwd=REPO, capture_output=True, timeout=30, check=True)
        results = json.loads(legacy.stdout)
        claims = next(step for step in results["steps"] if step["name"] == "claims")
        self.assertEqual(claims["data"]["evidence"]["schema_2_advisory"]["snapshot-bound"], 1)

    def test_shared_reader_ignores_git_directory_environment_and_bounds_blob_reads(self):
        with patch.dict(os.environ, {"GIT_DIR": str(self.temp / "unrelated")}):
            snapshot = GitSnapshot.at_head(self.root)
            row = snapshot.lookup("sample.py", b"sample.py")
            self.assertEqual(snapshot.commit, self.commit)
            self.assertIn(row, list(snapshot.entries()))
            self.assertEqual(snapshot.read_blob(row, max_bytes=len(self.original)), self.original)
            with self.assertRaisesRegex(GitSnapshotError, "size limit"):
                snapshot.read_blob(row, max_bytes=len(self.original) - 1)
