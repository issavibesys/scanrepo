import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.gitutil import _ENV


def git(root, *args):
    return subprocess.run(["git", *args], cwd=root, env=_ENV, capture_output=True,
                          text=True, check=True).stdout


class NpmLockInventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        git(self.root, "init", "-q")
        git(self.root, "config", "user.email", "fixture@example.invalid")
        git(self.root, "config", "user.name", "Offline fixture")

    def commit(self):
        git(self.root, "add", ".")
        git(self.root, "commit", "-qm", "snapshot")
        return git(self.root, "rev-parse", "HEAD").strip()

    def lock(self, packages, version=3, name="package-lock.json"):
        data = json.dumps({"lockfileVersion": version, "packages": {"": {}, **packages}})
        (self.root / name).write_text(data, encoding="utf-8")
        return data.encode()

    def run_inventory(self, sha, *options):
        return subprocess.run(
            [sys.executable, "-m", "scanrepo.npm_lock_inventory", str(self.root), sha, *options],
            capture_output=True, text=True, timeout=15, check=False,
        )

    def test_exact_snapshot_nested_versions_redaction_and_drift(self):
        raw = self.lock({
            "node_modules/@scope/a": {
                "version": "1.0.0", "resolved": "https://fake-token@packages.example.invalid/a",
                "integrity": "not-an-integrity-proof", "dev": True,
            },
            "node_modules/shared": {"version": "3.0.0", "optional": True},
            "node_modules/@scope/a/node_modules/shared": {"version": "2.0.0"},
            "node_modules/local-alias": {"version": "1.2.3", "name": "@scope/actual"},
        })
        old = self.commit()
        self.lock({"node_modules/new": {"version": "4.0.0"}}, version=2)
        run = self.run_inventory(old)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("fake-token", run.stdout + run.stderr)
        self.assertNotIn("packages.example.invalid", run.stdout + run.stderr)
        report = json.loads(run.stdout)
        self.assertEqual(run.stdout, self.run_inventory(old).stdout)
        self.assertEqual(report["commit"], old)
        self.assertEqual(report["lockfile_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(report["vulnerability_status"], "not_checked")
        self.assertEqual(report["runtime_status"], "not_verified")
        self.assertEqual([(p["name"], p["version"]) for p in report["packages"]],
                         [("@scope/a", "1.0.0"), ("shared", "2.0.0"),
                          ("@scope/actual", "1.2.3"), ("shared", "3.0.0")])
        self.assertEqual(report["packages"][0]["source"], "location_redacted")
        self.assertTrue(report["packages"][0]["dev"])
        new = self.run_inventory(self.commit())
        self.assertEqual(new.returncode, 0, new.stderr)
        newer = json.loads(new.stdout)
        self.assertEqual(newer["lockfile_version"], 2)
        self.assertNotEqual(newer["lockfile_sha256"], report["lockfile_sha256"])
        self.assertEqual([p["name"] for p in newer["packages"]], ["new"])

    def test_shrinkwrap_authority_and_partial_workspace(self):
        self.lock({"node_modules/wrong": {"version": "1.0.0"}})
        self.lock({
            "node_modules/workspace": {"link": True, "resolved": "packages/internal-fixture"},
            "packages/internal-fixture": {"version": "1.0.0"},
            "node_modules/ok": {"version": "1.0.0", "inBundle": True},
            "node_modules/invalid": {"version": "1.0.0", "dev": "yes"},
        }, name="npm-shrinkwrap.json")
        run = self.run_inventory(self.commit())
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertNotIn("internal-fixture", run.stdout + run.stderr)
        report = json.loads(run.stdout)
        self.assertTrue(report["provisional"])
        self.assertEqual(report["lockfile"], "npm-shrinkwrap.json")
        self.assertEqual(report["skipped"], {"link_not_resolved": 1, "non_node_modules_location": 1,
                                             "invalid_scope_flags": 1})
        self.assertEqual(report["packages"][0]["source"], "embedded")

    def test_invalid_authoritative_lockfile_never_falls_back(self):
        self.lock({})
        shrink = self.root / "npm-shrinkwrap.json"
        for content in (
            b'{"lockfileVersion":1,"packages":{"":{}}}',
            b'{"lockfileVersion":3,"packages":{"":{},"":{}}}',
            b'{"lockfileVersion":3,"packages":{"":{},"node_modules/x":{"version":NaN}}}',
            b'{"lockfileVersion":3,"packages":{"":{}}, "internal-fixture": "\xff"}',
            b" " * (4 * 1024 * 1024 + 1),
        ):
            with self.subTest(case=content[:40]):
                shrink.write_bytes(content)
                run = self.run_inventory(self.commit())
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertEqual(run.stdout, "")
                self.assertNotIn("internal-fixture", run.stderr)
        shrink.unlink()
        shrink.symlink_to("package-lock.json")
        run = self.run_inventory(self.commit())
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertEqual(run.stdout, "")

    def test_missing_root_lockfile_and_abbreviated_commit_fail(self):
        (self.root / "fixture.txt").write_text("fixture", encoding="utf-8")
        sha = self.commit()
        for revision in (sha, sha[:8]):
            run = self.run_inventory(revision)
            self.assertEqual(run.returncode, 2, run.stderr)
            self.assertEqual(run.stdout, "")

    def test_cyclonedx_deterministic_component_identity_and_no_invented_edges(self):
        raw = self.lock({
            "node_modules/local-alias": {"name": "shared", "version": "2.0.0",
                                         "resolved": "https://canary-token@private.example.invalid/file"},
            "node_modules/parent/node_modules/shared": {"version": "2.0.0", "optional": True},
        })
        sha = self.commit()
        run = self.run_inventory(sha, "--format", "cyclonedx")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(self.run_inventory(sha, "--format", "cyclonedx").stdout, run.stdout)
        for hidden in ("local-alias", "node_modules", "canary-token", "private.example.invalid"):
            self.assertNotIn(hidden, run.stdout)
        bom = json.loads(run.stdout)
        self.assertEqual((bom["bomFormat"], bom["specVersion"], bom["version"]),
                         ("CycloneDX", "1.7", 1))
        self.assertEqual([(p["name"], p["version"]) for p in bom["components"]],
                         [("shared", "2.0.0"), ("shared", "2.0.0")])
        self.assertEqual(len({p["bom-ref"] for p in bom["components"]}), 2)
        self.assertNotIn("dependencies", bom)
        self.assertNotIn("vulnerabilities", bom)
        self.assertTrue(all("purl" not in p and "licenses" not in p for p in bom["components"]))
        props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(props["scanrepo:git:commit"], sha)
        self.assertEqual(props["scanrepo:npm:lockfile_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(props["scanrepo:vulnerabilities"], "not_checked")
        self.assertEqual(bom["compositions"], [{"assemblies": ["scanrepo:root"], "aggregate": "unknown"}])

    def test_cyclonedx_partial_remains_nonzero(self):
        self.lock({"node_modules/local-package": {"link": True, "resolved": "workspace/local-package"}})
        sha = self.commit()
        run = self.run_inventory(sha, "--format", "cyclonedx")
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertNotIn("workspace", run.stdout + run.stderr)
        bom = json.loads(run.stdout)
        self.assertEqual(bom["components"], [])
        self.assertEqual(bom["compositions"][0]["aggregate"], "incomplete")
        props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(props["scanrepo:npm:skip:link_not_resolved"], "1")
        self.assertEqual(props["scanrepo:npm:provisional"], "true")
