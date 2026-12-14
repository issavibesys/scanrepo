import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scanrepo.context import ScanOptions
from scanrepo.engine import STEPS, scan
from scanrepo.mcp_server import handle
from scanrepo.report import to_markdown, to_sarif
from tests.gitutil import git_init


REPO = Path(__file__).resolve().parents[1]


class SnapshotCoverageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "README.md").write_text("# A fixture\n", encoding="utf-8")
        (self.root / "note.txt").write_text("fixture\n", encoding="utf-8")
        self.commit = git_init(self.root)

    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "scanrepo", str(self.root),
                               "--snapshot-commit", self.commit, "-q", "-f", "json", *args],
                              cwd=REPO, capture_output=True, timeout=30, text=True)

    def mcp(self, **args):
        return handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": "scan_repo", "arguments": {
                           "target": str(self.root), "snapshot_commit": self.commit,
                           "format": "json", **args}}})["result"]

    def test_limit_has_nonzero_cli_status_and_provisional_renderings(self):
        cli = self.cli("--max-files", "1")
        self.assertEqual(cli.returncode, 2)
        data = json.loads(cli.stdout)
        self.assertEqual(data["stats"]["snapshot"]["coverage_status"], "incomplete")
        self.assertEqual(data["stats"]["snapshot"]["coverage_gaps"],
                         [{"kind": "source", "reason": "file_count_limit", "count": 1}])
        self.assertTrue(data["risk"]["provisional"])
        report = scan(str(self.root), ScanOptions(snapshot_commit=self.commit, max_files=1))
        self.assertIn("only the checked subset", to_markdown(report))
        sarif = json.loads(to_sarif(report))
        self.assertEqual(sarif["runs"][0]["properties"]["scanrepoSnapshot"]["coverage_status"], "incomplete")

    def test_offline_policy_exclusions_do_not_fail_complete_static_run(self):
        cli = self.cli()
        self.assertEqual(cli.returncode, 0)
        data = json.loads(cli.stdout)
        self.assertEqual(data["stats"]["snapshot"]["coverage_status"], "within_configured_static_scope")
        self.assertNotIn("provisional", data["risk"])
        self.assertTrue(any("Known-vulnerability lookup was skipped" in s for s in data["not_checked"]))

    def test_failed_step_cannot_pass_snapshot_and_legacy_contract_stays_unchanged(self):
        def error(*_):
            raise ValueError("fixture failure")
        steps = [(STEPS[0][0], STEPS[0][1], error), *STEPS[1:]]
        with patch("scanrepo.engine.STEPS", steps):
            mcp = self.mcp()
            self.assertTrue(mcp["isError"])
            report = json.loads(mcp["content"][0]["text"])
            self.assertIn({"kind": "step", "reason": "error", "step": "inventory"},
                          report["stats"]["snapshot"]["coverage_gaps"])
            legacy = scan(str(self.root), ScanOptions(use_external=False))
            self.assertNotIn("snapshot", legacy.stats)
            self.assertNotIn("provisional", legacy.to_dict()["risk"])

    def test_mcp_oversize_is_valid_json_and_deliberate_skip_is_not_green(self):
        skipped = self.mcp(skip=["inventory"])
        self.assertTrue(skipped["isError"])
        full = json.loads(skipped["content"][0]["text"])
        self.assertEqual(full["stats"]["snapshot"]["coverage_status"], "incomplete")
        with patch("scanrepo.mcp_server.MAX_OUTPUT_CHARS", 512):
            capped = self.mcp()
        self.assertTrue(capped["isError"])
        body = json.loads(capped["content"][0]["text"])
        self.assertIn("MCP output limit", body["error"])
        self.assertEqual(body["commit"], self.commit)
