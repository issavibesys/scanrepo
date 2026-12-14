import json
import os
import subprocess
import sys
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from scanrepo.advisory_input import AdvisoryInputError, load_snapshot_records, _strict_json
from scanrepo.evidence import apply_evidence
from tests.gitutil import git_init


@unittest.skipUnless(os.open in os.supports_dir_fd and os.scandir in os.supports_fd
                     and all(hasattr(os, x) for x in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK", "mkfifo")),
                     "bounded POSIX advisory intake unavailable")
class BoundedAdvisoryInputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)
        self.directory = self.temp / "advisory"
        self.directory.mkdir()
        self.root = self.temp / "checkout"
        self.root.mkdir()
        self.file = self.directory / "fixture.json"
        self.commit = "d" * 40

    def advisory(self):
        return {"schema": 2, "mode": "static", "class": "C", "type": "claim",
                "observation": "private-fixture-canary", "target_commit": self.commit,
                "producer": {"name": "manual", "version": "1", "config_sha256": "a" * 64,
                             "tool_sha256": None}, "source": None}

    def ingest(self):
        return apply_evidence(self.root, self.directory, [], self.commit, set(), advisory_only=True,
                              deadline=time.monotonic() + 10)

    def test_accepts_bounded_json_and_jsonl_without_emitting_text(self):
        self.file.write_text(json.dumps(self.advisory()), encoding="utf-8")
        (self.directory / "lines.jsonl").write_text(json.dumps(self.advisory()) + "\n\n", encoding="utf-8")
        result = self.ingest()
        self.assertEqual(result.summary["snapshot_evidence_input"], "bounded_batch_read")
        self.assertEqual(result.summary["schema_2_advisory"]["producer-reported"], 2)
        self.assertNotIn("private-fixture-canary", repr(result))
        self.assertFalse(result.findings)

    def test_bad_json_rejects_batch_without_exporting_earlier_source_or_key(self):
        self.file.write_text(json.dumps(self.advisory()), encoding="utf-8")
        cases = (b'{"private-key":1,"private-key":2}', b'{"value":NaN}',
                 b'{"value":1e9999}', b'\xff', b'[' * 33 + b'0' + b']' * 33)
        bad = self.directory / "z-private-name.json"
        for text in cases:
            with self.subTest(text=text):
                bad.write_bytes(text)
                result = self.ingest()
                self.assertEqual(result.summary, {"snapshot_evidence_input": "not_checked", "accepted": 0})
                self.assertNotIn("schema_2_advisory", result.summary)
                self.assertTrue(result.not_checked)
                self.assertNotIn("private-", repr(result))
        self.assertEqual(_strict_json('{"value":"[[]]\\""}'), {"value": '[[]]"'})

    def test_refuses_symlink_and_fifo_without_reading(self):
        self.file.write_text("{}", encoding="utf-8")
        source = self.temp / "external"
        source.write_text(json.dumps(self.advisory()), encoding="utf-8")
        bad = self.directory / "link.json"
        bad.symlink_to(source)
        with self.assertRaisesRegex(AdvisoryInputError, "not a regular file"):
            load_snapshot_records(self.directory, deadline=time.monotonic() + 2)
        bad.unlink()
        os.mkfifo(bad)
        with self.assertRaisesRegex(AdvisoryInputError, "not a regular file"):
            load_snapshot_records(self.directory, deadline=time.monotonic() + 2)

    def test_byte_entry_record_and_deadline_limits_are_visible(self):
        self.file.write_text("[{},{}]", encoding="utf-8")
        (self.directory / "other.json").write_text("{}", encoding="utf-8")
        for constant, limit, error in (
                ("MAX_DIRECTORY_ENTRIES", 1, "entry limit"),
                ("MAX_FILE_BYTES", 6, "byte limit"),
                ("MAX_INPUT_BYTES", 8, "byte limit"),
                ("MAX_RECORDS", 1, "record limit")):
            with self.subTest(constant=constant), patch(f"scanrepo.advisory_input.{constant}", limit):
                out = self.ingest()
                self.assertEqual(out.summary["snapshot_evidence_input"], "not_checked")
                self.assertIn(error, " ".join(out.not_checked))
        with self.assertRaisesRegex(AdvisoryInputError, "deadline"):
            load_snapshot_records(self.directory, deadline=time.monotonic() - 0.1)

    def test_cli_reports_batch_refusal_and_never_renders_input(self):
        (self.root / "README.md").write_text("# Test fixture\n", encoding="utf-8")
        self.commit = git_init(self.root)
        obj = self.advisory()
        self.file.write_text(json.dumps(obj), encoding="utf-8")
        cmd = [sys.executable, "-m", "scanrepo", str(self.root), "--snapshot-commit", self.commit,
               "--evidence", str(self.directory), "-q", "-f", "json"]
        def run(expected=0):
            r = subprocess.run(cmd, capture_output=True, timeout=30, text=True)
            self.assertEqual(r.returncode, expected)
            self.assertNotIn(obj["observation"], r.stdout + r.stderr)
            return next(step for step in json.loads(r.stdout)["steps"] if step["name"] == "claims")
        self.assertEqual(run()["data"]["evidence"]["schema_2_advisory"]["producer-reported"], 1)
        self.file.write_text('{"schema":2,"schema":1}', encoding="utf-8")
        rejected = run(expected=2)
        self.assertEqual(rejected["data"]["evidence"]["snapshot_evidence_input"], "not_checked")
        self.assertTrue(any("duplicate keys" in x for x in rejected["not_checked"]))
