import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from scanrepo.evidence_v2 import normalize_advisory

from .gitutil import git_init
from .test_evidence_ingest import base, claim, run_scan


class AdvisoryEvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "target"
        self.root.mkdir()
        (self.root / "README.md").write_text("# Project\n\nNo telemetry, ever.\n", encoding="utf-8")
        self.fixture = self.root / "notes.txt"
        self.original = b"first\nsecond\n"
        self.fixture.write_bytes(self.original)
        self.commit = git_init(self.root)
        self.evidence = Path(tmp.name) / "evidence"
        self.evidence.mkdir()

    def record(self, **overrides):
        return {
            "schema": 2, "mode": "static", "class": "B", "type": "claim",
            "observation": "private-producer-note", "target_commit": self.commit,
            "producer": {"name": "rea", "version": "6.8.0",
                         "config_sha256": "a" * 64, "tool_sha256": "b" * 64},
            "source": {"path": "notes.txt", "blob_sha256": hashlib.sha256(self.original).hexdigest(),
                       "start_line": 1, "end_line": 2},
            **overrides,
        }

    def scan(self, *records):
        (self.evidence / "records.json").write_text(json.dumps(records), encoding="utf-8")
        report = run_scan([], self.root, self.evidence)
        return report, next(s.data["evidence"] for s in report.steps if s.name == "claims")

    def test_exact_commit_citation_ignores_worktree_and_does_not_verify_observation(self):
        self.fixture.write_text("changed\n", encoding="utf-8")
        entry = normalize_advisory(self.root, self.commit, self.record())
        self.assertEqual(entry.citation_status, "snapshot-bound")
        self.assertEqual(entry.source.end_line, 2)
        self.assertFalse(hasattr(entry, "observation"))

    def test_invalid_claims_to_provenance_never_become_bound(self):
        good = self.record()
        for bad in (
            self.record(schema=2.0), self.record(verified=True), self.record(command="anything"),
            self.record(**{"class": "A"}), self.record(mode="runtime"),
            self.record(target_commit=self.commit[:12]), self.record(target_commit="e" * 40),
            self.record(producer={**good["producer"], "tool_sha256": None}),
            self.record(producer={**good["producer"], "name": "agent"}),
            self.record(producer={**good["producer"], "config_sha256": "unknown"}),
            self.record(source={**good["source"], "blob_sha256": "e" * 64}),
            self.record(source={**good["source"], "end_line": 3}),
            self.record(source={**good["source"], "start_line": True}),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                normalize_advisory(self.root, self.commit, bad)
        with self.assertRaises(ValueError):
            normalize_advisory(self.root, None, good)

    def test_report_and_legacy_behavior_are_independent(self):
        report, evidence = self.scan(self.record(), self.record(source=None),
                                     self.record(target_commit=self.commit[:12]))
        self.assertEqual(evidence["schema_2_advisory"],
                         {"snapshot-bound": 1, "producer-reported": 1, "rejected": 1, "not_checked": 0})
        self.assertEqual(evidence["accepted"], 0)
        self.assertNotEqual(claim(report).status, "contradicted")
        self.assertFalse(any(f.rule_id.startswith("ext.") for f in report.findings))
        legacy, mixed = self.scan(base(target_commit=self.commit[:12]), self.record())
        self.assertEqual(claim(legacy).status, "contradicted")
        self.assertEqual(mixed["accepted"], 1)
        self.assertEqual(mixed["schema_2_advisory"]["snapshot-bound"], 1)

    def test_advisory_budget_is_visible(self):
        _, evidence = self.scan(*(self.record(source=None) for _ in range(34)))
        self.assertEqual(evidence["schema_2_advisory"]["producer-reported"], 32)
        self.assertEqual(evidence["schema_2_advisory"]["not_checked"], 2)

    def test_cli_json_only_reports_provenance_totals(self):
        self.scan(self.record(type="finding"))
        cli = subprocess.run([sys.executable, "-m", "scanrepo", str(self.root),
                              "--evidence", str(self.evidence), "--no-external", "-f", "json"],
                             capture_output=True, text=True, timeout=30, check=True)
        self.assertNotIn("private-producer-note", cli.stdout + cli.stderr)
        result = json.loads(cli.stdout)
        step = next(s for s in result["steps"] if s["name"] == "claims")
        self.assertEqual(step["data"]["evidence"]["schema_2_advisory"]["snapshot-bound"], 1)
        self.assertNotEqual(result["claims"][0]["status"], "contradicted")
        self.assertFalse(any(f["rule_id"].startswith("ext.") for f in result["findings"]))
