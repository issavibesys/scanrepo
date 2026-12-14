"""Release evidence for the offline report verifier's metadata contract."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


VERIFY = Path(__file__).resolve().parents[1] / ".github/actions/repository-intelligence/verify_report.py"
REQUIRED_ARRAYS = ("symbols", "edges", "slices", "dependencies", "python-graph")


class ReportIntegrityContractTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.commit = "a" * 40
        self.manifest = {
            "schema_version": 2, "commit": self.commit,
            "runtime_verified": False, "semantic_completeness_verified": False,
            "tracked_files": 1, "statuses": {"static_only": 1},
        }
        self.rows = [{"path": "notes.txt", "status": "static_only"}]
        for name in REQUIRED_ARRAYS:
            self.write(name + ".json", "[]")
        for locale in ("en", "nl"):
            (self.root / locale).mkdir()
            self.write(locale + "/README.md", "# Offline fixture\n")

    def write(self, name, data):
        (self.root / name).write_text(data, encoding="utf-8")

    def seal(self, manifest_text=None):
        self.write("manifest.json", json.dumps(self.manifest) if manifest_text is None else manifest_text)
        self.write("inventory.json", json.dumps(self.rows))
        entries = {
            path.relative_to(self.root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in self.root.rglob("*")
            if path.is_file() and path.name != "checksums.json"
        }
        self.write("checksums.json", json.dumps({"algorithm": "sha256", "files": entries}))

    def verify(self, *args):
        return subprocess.run(
            [sys.executable, "-I", str(VERIFY), str(self.root), *args],
            capture_output=True, encoding="utf-8", timeout=10,
        )

    def assert_rejected(self, *args):
        run = self.verify(*args)
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        self.assertIn("integrity verification failed", run.stdout)
        self.assertEqual(run.stderr, "")

    def test_exact_sha1_and_sha256_commit_lengths(self):
        for size in (40, 64):
            with self.subTest(size=size):
                commit = "a" * size
                self.manifest["commit"] = commit
                self.seal()
                run = self.verify("--commit", commit)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assert_rejected("--commit", "")

    def test_intermediate_commit_length_rejected_even_with_matching_checksum(self):
        self.manifest["commit"] = "a" * 41
        self.seal()
        self.assert_rejected()

    def test_duplicate_manifest_key_rejected_even_with_matching_checksum(self):
        self.seal('{"commit":"' + self.commit + '",' + json.dumps(self.manifest)[1:])
        self.assert_rejected("--commit", self.commit)

    def test_duplicate_inventory_paths_rejected_even_with_matching_counts(self):
        self.rows.append(dict(self.rows[0]))
        self.manifest.update(tracked_files=2, statuses={"static_only": 2})
        self.seal()
        self.assert_rejected()

    def test_boolean_counts_are_not_integer_counts(self):
        for fields in ({"tracked_files": True}, {"statuses": {"static_only": True}}):
            with self.subTest(fields=fields):
                original = self.manifest.copy()
                self.manifest.update(fields)
                self.seal()
                self.assert_rejected()
                self.manifest = original
