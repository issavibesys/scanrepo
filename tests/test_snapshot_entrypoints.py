"""Offline release evidence exercised through the real CLI and MCP stdio."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.gitutil import git_init


REPO = Path(__file__).resolve().parents[1]


class SnapshotEntrypointTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.marker = self.root / "executed.txt"
        (self.root / "README.md").write_text("# Kwaliteitsproef\n", encoding="utf-8")
        (self.root / "sample.py").write_text(
            "from pathlib import Path\n"
            f"Path({str(self.marker)!r}).write_text('fixture executed', encoding='utf-8')\n",
            encoding="utf-8",
        )
        self.commit = git_init(self.root)

    def cli(self, *args, commit=None):
        return subprocess.run(
            [sys.executable, "-m", "scanrepo", str(self.root),
             "--snapshot-commit", self.commit if commit is None else commit,
             "-q", "-f", "json", *args],
            cwd=REPO, capture_output=True, timeout=30, encoding="utf-8",
        )

    def mcp(self, **args):
        frames = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "scan_repo", "arguments": {
                 "target": str(self.root), "snapshot_commit": self.commit,
                 "format": "json", **args}}},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        ]
        run = subprocess.run(
            [sys.executable, "-m", "scanrepo.mcp_server"],
            cwd=REPO, input="".join(json.dumps(frame) + "\n" for frame in frames),
            capture_output=True, timeout=30, encoding="utf-8",
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stderr, "")
        replies = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual([reply["id"] for reply in replies], [1, 2, 3])
        self.assertTrue(all(reply["jsonrpc"] == "2.0" for reply in replies))
        self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "scanrepo")
        self.assertEqual(replies[2]["result"], {})
        return replies[1]["result"]

    @staticmethod
    def normalized(report):
        # Execution time is not part of the evidence or verdict contract.
        del report["scanned_at"]
        for step in report["steps"]:
            del step["duration_s"]
        return report

    def test_dirty_checkout_has_identical_cli_and_stdio_evidence(self):
        clean = self.cli()
        self.assertEqual(clean.returncode, 0, clean.stderr)
        (self.root / "README.md").write_text("# Dirty checkout\n", encoding="utf-8")
        (self.root / "untracked.py").write_text("# not in the snapshot\n", encoding="utf-8")
        cli = self.cli()
        self.assertEqual(cli.returncode, 0, cli.stderr)
        mcp = self.mcp()
        self.assertFalse(mcp["isError"])
        report = self.normalized(json.loads(cli.stdout))
        self.assertEqual(report, self.normalized(json.loads(clean.stdout)))
        self.assertEqual(report, self.normalized(json.loads(mcp["content"][0]["text"])))
        self.assertEqual(report["commit"], self.commit)
        snapshot = report["stats"]["snapshot"]
        self.assertEqual(snapshot["coverage_status"], "within_configured_static_scope")
        self.assertEqual(snapshot["selected_files"], 2)
        self.assertFalse(self.marker.exists(), "scanned Python source was executed")

    def test_intentional_skip_is_provisional_on_both_entrypoints(self):
        cli = self.cli("--skip", "inventory")
        self.assertEqual(cli.returncode, 2, cli.stderr)
        self.assertIn("coverage incomplete", cli.stderr)
        mcp = self.mcp(skip=["inventory"])
        self.assertTrue(mcp["isError"])
        report = self.normalized(json.loads(cli.stdout))
        self.assertEqual(report, self.normalized(json.loads(mcp["content"][0]["text"])))
        self.assertEqual(report["stats"]["snapshot"]["coverage_gaps"],
                         [{"kind": "step", "reason": "skipped", "step": "inventory"}])
        self.assertTrue(report["risk"]["provisional"])
        self.assertFalse(self.marker.exists(), "scanned Python source was executed")

    def test_short_commit_fails_without_emitting_a_report(self):
        short = self.commit[:7]
        cli = self.cli(commit=short)
        self.assertEqual(cli.returncode, 2, cli.stderr)
        self.assertEqual(cli.stdout, "")
        mcp = self.mcp(snapshot_commit=short)
        self.assertTrue(mcp["isError"])
        self.assertEqual(cli.stderr.strip(), "scan-repo: " + mcp["content"][0]["text"])
        self.assertFalse(self.marker.exists(), "scanned Python source was executed")

    def add_root_readmes(self, count):
        for i in range(count):
            (self.root / f"README.{i}.md").write_text(f"# Fixture {i}\n", encoding="utf-8")
        self.commit = git_init(self.root)

    def test_exactly_five_root_readmes_does_not_make_coverage_incomplete(self):
        self.add_root_readmes(4)
        cli = self.cli()
        self.assertEqual(cli.returncode, 0, cli.stderr)
        report = json.loads(cli.stdout)
        claims = next(step for step in report["steps"] if step["name"] == "claims")
        self.assertEqual(len(claims["data"]["readmes"]), 5)
        self.assertNotIn("root_readmes_skipped", claims["data"])

    def test_readme_cap_is_provisional_on_both_entrypoints_but_legacy_is_unchanged(self):
        self.add_root_readmes(5)
        cli = self.cli()
        self.assertEqual(cli.returncode, 2, cli.stderr)
        mcp = self.mcp()
        self.assertTrue(mcp["isError"])
        report = self.normalized(json.loads(cli.stdout))
        self.assertEqual(report, self.normalized(json.loads(mcp["content"][0]["text"])))
        self.assertEqual(report["stats"]["snapshot"]["coverage_gaps"],
                         [{"kind": "step", "reason": "partial", "step": "claims"}])
        self.assertTrue(report["risk"]["provisional"])
        claims = next(step for step in report["steps"] if step["name"] == "claims")
        self.assertEqual(len(claims["data"]["readmes"]), 5)
        self.assertEqual(claims["data"]["root_readmes_skipped"], 1)

        legacy = subprocess.run(
            [sys.executable, "-m", "scanrepo", str(self.root), "--no-external", "-q", "-f", "json"],
            cwd=REPO, capture_output=True, timeout=30, encoding="utf-8",
        )
        self.assertEqual(legacy.returncode, 0, legacy.stderr)
        legacy_report = json.loads(legacy.stdout)
        legacy_claims = next(step for step in legacy_report["steps"] if step["name"] == "claims")
        self.assertNotIn("root_readmes_skipped", legacy_claims["data"])
        self.assertNotIn("provisional", legacy_report["risk"])
