import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from scanrepo.source_binding import SourceBinding, SourceBindingError, bind_source
from tests.gitutil import git_init


class SourceBindingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "sample.js"
        self.source = b"export const one = 1;\nexport const two = 2;\n"
        self.path.write_bytes(self.source)
        (self.root / "blank.txt").write_bytes(b"")
        (self.root / "final.txt").write_bytes(b"one\r\ntwo")
        self.commit = git_init(self.root)
        self.ref = SourceBinding(self.commit, "sample.js", self.digest(self.source), 1, 2)

    @staticmethod
    def digest(blob):
        return hashlib.sha256(blob).hexdigest()

    def test_committed_bytes_not_changed_worktree(self):
        self.path.write_bytes(b"unsaved draft\n")
        self.assertEqual(bind_source(self.root, self.commit, self.ref), self.ref)
        altered = replace(self.ref, blob_sha256=self.digest(self.path.read_bytes()), end_line=1)
        with self.assertRaisesRegex(SourceBindingError, "digest does not match"):
            bind_source(self.root, self.commit, altered)

    def test_full_commit_identity_required(self):
        for value in (self.commit[:7], "0" * len(self.commit)):
            with self.subTest(value=value), self.assertRaisesRegex(SourceBindingError, "exact"):
                bind_source(self.root, self.commit, replace(self.ref, commit=value))

    def test_untracked_text_is_not_source_evidence(self):
        (self.root / "notes.js").write_bytes(self.source)
        with self.assertRaisesRegex(SourceBindingError, "regular tracked blob"):
            bind_source(self.root, self.commit, replace(self.ref, path="notes.js"))

    def test_line_range_checked_in_committed_text(self):
        with self.assertRaisesRegex(SourceBindingError, "line range exceeds"):
            bind_source(self.root, self.commit, replace(self.ref, end_line=3))
        with self.assertRaisesRegex(SourceBindingError, "line range exceeds"):
            bind_source(self.root, self.commit, SourceBinding(
                self.commit, "blank.txt", self.digest(b""), 1, 1
            ))
        last_line = SourceBinding(self.commit, "final.txt", self.digest(b"one\r\ntwo"), 2, 2)
        self.assertEqual(bind_source(self.root, self.commit, last_line), last_line)

    def test_maximum_is_checked_before_source_read(self):
        with self.assertRaisesRegex(SourceBindingError, "size limit"):
            bind_source(self.root, self.commit, self.ref, max_source_bytes=8)


if __name__ == "__main__":
    unittest.main()
