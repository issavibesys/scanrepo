"""Offline snapshot rules input acceptance through the actual CLI."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.gitutil import git_init


REPO = Path(__file__).resolve().parents[1]
CAP = 1024 * 1024


class SnapshotRulesInputTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        outer = Path(temp.name)
        self.root = outer / "checkout"
        self.root.mkdir()
        (self.root / "README.md").write_text("# Rules fixture\n", encoding="utf-8")
        self.commit = git_init(self.root)
        self.rules = outer / "rules.json"

    def cli(self, *, snapshot=True):
        cmd = [sys.executable, "-m", "scanrepo", str(self.root), "--rules", str(self.rules),
               "--no-external", "-f", "json", "-q"]
        if snapshot:
            cmd.extend(["--snapshot-commit", self.commit])
        return subprocess.run(cmd, cwd=REPO, capture_output=True, encoding="utf-8", timeout=10)

    def test_limit_is_inclusive_and_legacy_larger_input_still_works(self):
        self.rules.write_bytes(b"{}" + b" " * (CAP - 2))
        exact = self.cli()
        self.assertEqual(exact.returncode, 0, exact.stderr)
        self.assertEqual(json.loads(exact.stdout)["commit"], self.commit)
        self.rules.write_bytes(b"{}" + b" " * (CAP - 1))
        capped = self.cli()
        self.assertEqual(capped.returncode, 2, capped.stderr)
        self.assertEqual(capped.stdout, "")
        self.assertIn("1 MiB input limit", capped.stderr)
        legacy = self.cli(snapshot=False)
        self.assertEqual(legacy.returncode, 0, legacy.stderr)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO fixture requires POSIX")
    def test_fifo_is_rejected_without_waiting_for_a_writer(self):
        os.mkfifo(self.rules)
        run = self.cli()
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertEqual(run.stdout, "")
        self.assertIn("must be a regular file", run.stderr)

    def test_invalid_unicode_does_not_echo_local_path(self):
        self.rules.write_bytes(b"\xff")
        run = self.cli()
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertEqual(run.stdout, "")
        self.assertNotIn(str(self.rules), run.stderr)

    def test_bad_rule_shapes_and_duplicate_keys_have_clean_errors(self):
        for config in (
            '{"code": 42}',
            '{"code": [{"id":"marker-private","pattern":"x","severity":[]}]}',
            '{"ignore_domains":"example.invalid"}',
            '{"popular_packages":{"pypi":12}}',
            '{"claims":[{"id":"marker-private","pattern":"x"}]}',
            '{"code":[],"code":[]}',
            '{"code":[{"id":"marker-private","pattern":"("}]}',
            '{"code":[{"id":"marker-private","pattern":"x","confidence":NaN}]}',
        ):
            with self.subTest(config=config):
                self.rules.write_text(config, encoding="utf-8")
                run = self.cli()
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertEqual(run.stdout, "")
                self.assertNotIn("Traceback", run.stderr)
                self.assertNotIn("marker-private", run.stderr)
                self.assertNotIn(str(self.rules), run.stderr)

    def test_valid_operator_rule_applies_to_committed_source(self):
        (self.root / "source.py").write_text("value = 271828\n", encoding="utf-8")
        self.commit = git_init(self.root)
        self.rules.write_text(json.dumps({"code": [{
            "id": "fixture-number", "pattern": "271828", "exts": ["py"],
            "title": "Synthetic fixture hit", "severity": "info",
        }]}), encoding="utf-8")
        run = self.cli()
        self.assertEqual(run.returncode, 0, run.stderr)
        findings = json.loads(run.stdout)["findings"]
        self.assertIn("fixture-number", [f["rule_id"] for f in findings])
