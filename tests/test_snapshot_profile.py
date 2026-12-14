import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scanrepo.context import ScanOptions
from scanrepo.engine import scan
from scanrepo.fsutil import TargetError
from scanrepo.report import to_markdown, to_sarif
from tests.gitutil import git_init


TOOLS = Path(__file__).resolve().parents[1]
AUDIT = TOOLS / ".github/actions/repository-intelligence"


class SnapshotProfileTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.temp = Path(fixture.name)
        self.root = self.temp / "repo"
        self.root.mkdir()
        (self.root / "README.md").write_text("# A fixture\n\nNo telemetry, ever.\n", encoding="utf-8")
        self.module = self.root / "hello.py"
        self.original = b"def original():\n    return 'fixture'\n"
        self.module.write_bytes(self.original)
        (self.root / "linked.txt").symlink_to(self.module)
        self.commit = git_init(self.root)
        self.module.write_text("def newer(): pass\n", encoding="utf-8")
        subprocess.run(["git", "add", "hello.py"], cwd=self.root, check=True, capture_output=True)
        subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                        "commit", "-m", "newer fixture"], cwd=self.root, check=True, capture_output=True)
        self.module.write_text("def dirty(): pass\n", encoding="utf-8")
        (self.root / "untracked.py").write_text("# local only\n", encoding="utf-8")

    def snapshot_json(self):
        result = subprocess.run([sys.executable, "-m", "scanrepo", str(self.root),
                                 "--snapshot-commit", self.commit, "-q", "-f", "json"],
                                cwd=TOOLS, capture_output=True, timeout=30, check=True)
        return json.loads(result.stdout)

    def test_cli_mcp_and_bilingual_action_share_commit_and_source_bytes(self):
        cli = self.snapshot_json()
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "scan_repo", "arguments": {
                       "target": str(self.root), "snapshot_commit": self.commit, "format": "json"}}}
        call = subprocess.run([sys.executable, "-m", "scanrepo.mcp_server"], cwd=TOOLS,
                              input=json.dumps(request) + "\n", text=True, capture_output=True,
                              timeout=30, check=True)
        mcp = json.loads(call.stdout)["result"]
        self.assertFalse(mcp["isError"])
        result = json.loads(mcp["content"][0]["text"])
        self.assertEqual(cli["stats"]["snapshot"], result["stats"]["snapshot"])
        self.assertEqual(cli["claims"], result["claims"])
        self.assertEqual(cli["findings"], result["findings"])
        self.assertEqual(cli["stats"]["snapshot"]["selected_files"], 2)

        env = {**os.environ, "RUNNER_TEMP": str(self.temp),
               "AUDIT_OUTPUT": "report", "AUDIT_MODE": "static",
               "AUDIT_SNAPSHOT_COMMIT": self.commit, "AUDIT_EXCLUDE": "",
               "AUDIT_REQUIRE_COMPLETE": "false"}
        env.pop("GITHUB_OUTPUT", None)
        subprocess.run([sys.executable, "-I", str(AUDIT / "audit.py")], env=env, cwd=self.root,
                       capture_output=True, timeout=30, check=True)
        subprocess.run([sys.executable, "-I", str(AUDIT / "verify_report.py"),
                        str(self.temp / "report"), "--commit", self.commit],
                       capture_output=True, timeout=30, check=True)
        rows = json.loads((self.temp / "report" / "inventory.json").read_text())
        selected = [(r["path"], r["blob_sha256"]) for r in rows if "blob_sha256" in r]
        digest = hashlib.sha256()
        for path, sha in selected:
            digest.update(path.encode() + b"\0" + bytes.fromhex(sha))
        self.assertEqual(cli["stats"]["snapshot"]["selection_sha256"], digest.hexdigest())
        self.assertEqual(dict(selected)["hello.py"], hashlib.sha256(self.original).hexdigest())
        self.assertNotIn("untracked.py", [r["path"] for r in rows])

    def test_no_worktree_reads_no_external_tools_and_report_metadata(self):
        with patch("scanrepo.fsutil.walk_repo", side_effect=AssertionError("not a snapshot read")), \
             patch("scanrepo.steps.deps._run", side_effect=AssertionError("external tool called")) as ext:
            report = scan(str(self.root), ScanOptions(snapshot_commit=self.commit, skip=frozenset({"inventory"})))
        ext.assert_not_called()
        self.assertEqual(report.commit, self.commit)
        self.assertEqual(report.stats["snapshot"]["skipped"], {"nonregular_or_submodule": 1})
        self.assertIn(self.commit, to_markdown(report))
        sarif = json.loads(to_sarif(report))
        self.assertEqual(sarif["runs"][0]["properties"]["scanrepoSnapshot"]["commit"], self.commit)

    def test_ref_remote_and_unpinned_legacy_evidence_refused(self):
        with patch("scanrepo.engine.resolve_target", side_effect=AssertionError("clone attempted")):
            with self.assertRaisesRegex(TargetError, "existing local"):
                scan("https://example.invalid/project", ScanOptions(snapshot_commit=self.commit))
        with self.assertRaisesRegex(TargetError, "exact Git commit"):
            scan(str(self.root), ScanOptions(snapshot_commit="HEAD"))
        ev = self.temp / "evidence"
        ev.mkdir()
        (ev / "record.json").write_text(json.dumps({
            "schema": 1, "producer": "rea", "class": "B", "type": "claim",
            "claim_category": "no_telemetry", "effect": "contradicts",
            "command": "analyze-javascript-application --json", "observation": "producer-declared only",
            "target_commit": self.commit[:12], "file": None, "line": None,
        }), encoding="utf-8")
        report = scan(str(self.root), ScanOptions(snapshot_commit=self.commit, evidence_dir=str(ev)))
        self.assertTrue(report.claims)
        self.assertNotEqual(report.claims[0].status, "contradicted")
        self.assertIn("only schema 2", "\n".join(note for step in report.steps for note in step.notes))

    def test_file_count_limit_and_subdirectory_are_explicit(self):
        limited = scan(str(self.root), ScanOptions(snapshot_commit=self.commit, max_files=1))
        self.assertEqual(limited.stats["snapshot"]["selected_files"], 1)
        self.assertEqual(limited.stats["snapshot"]["skipped"]["file_count_limit"], 1)
        self.assertTrue(any("file_count_limit" in s for s in limited.not_checked))
        subdir = self.root / "subdir"
        subdir.mkdir()
        with self.assertRaisesRegex(TargetError, "checkout root"):
            scan(str(subdir), ScanOptions(snapshot_commit=self.commit))
