import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ACTION = ROOT / ".github/actions/repository-intelligence"
spec = importlib.util.spec_from_file_location("cargo_graph", ACTION / "cargo_graph.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class CargoGraphTests(unittest.TestCase):
    def fixture(self):
        return {
            "backend/Cargo.toml": '[workspace]\nmembers=["crates/api","crates/db"]\n[workspace.dependencies]\nstore={package="db",path="crates/db"}\n',
            "backend/crates/api/Cargo.toml": '[package]\nname="api"\n[dependencies]\nstore={workspace=true}\nserde="1"\n[dev-dependencies]\nother={package="db",path="../db"}\n[target.\'cfg(unix)\'.build-dependencies]\nplatform={package="db",path="../db"}\n',
            "backend/crates/db/Cargo.toml": '[package]\nname="db"\n',
        }

    def test_workspace_alias_direct_and_target_scope(self):
        result = module.cargo_graph(self.fixture())
        self.assertEqual(len(result["edges"]), 3)
        self.assertTrue(all(e["target"] == "backend/crates/db/Cargo.toml" for e in result["edges"]))
        self.assertEqual({e["scope"] for e in result["edges"]},
                         {"dependencies", "dev-dependencies", "target:build-dependencies"})
        self.assertEqual(result["edges"][0]["certainty"], "inferred_workspace_candidate")
        self.assertEqual(result["external"][0]["package"], "serde")
        self.assertFalse(result["unresolved"])
        self.assertFalse(result["runtime_verified"])

    def test_missing_escape_rename_and_parse_errors_are_unknown(self):
        sources = self.fixture()
        sources["backend/crates/api/Cargo.toml"] += (
            '\n[build-dependencies]\nmissing={path="../none"}\n'
            'escape={path="../../../../outside"}\nwrong={path="../db"}\n'
            'remote={git="https://user:password@example.invalid/repo"}\n'
        )
        sources["broken/Cargo.toml"] = "[package"
        graph = module.cargo_graph(sources)
        reasons = {e["reason"] for e in graph["unresolved"]}
        self.assertTrue({"path_target_unavailable", "unsafe_or_external_path",
                         "package_name_mismatch", "manifest_parse_failed"} <= reasons)
        self.assertNotIn("password", json.dumps(graph))
        self.assertNotIn("outside", json.dumps(graph))

    def test_explicit_workspace_and_conflicting_inheritance(self):
        sources = self.fixture()
        sources["consumer/Cargo.toml"] = (
            '[package]\nname="consumer"\nworkspace="../backend"\n'
            '[dependencies]\nstore={workspace=true}\n'
        )
        graph = module.cargo_graph(sources)
        self.assertTrue(any(e["source"] == "consumer/Cargo.toml" for e in graph["edges"]))
        sources["consumer/Cargo.toml"] = sources["consumer/Cargo.toml"].replace(
            "workspace=true", 'workspace=true,path="wrong"')
        graph = module.cargo_graph(sources)
        self.assertIn("conflicting_workspace_dependency", {e["reason"] for e in graph["unresolved"]})

    def test_actual_static_action_produces_verified_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "repo"
            target.mkdir()
            for path, source in self.fixture().items():
                file = target / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(source, encoding="utf-8")
            def git(*args):
                return subprocess.check_output(["git", "-C", str(target), *args], text=True).strip()
            git("init", "-q")
            git("add", ".")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "cargo graph")
            sha = git("rev-parse", "HEAD")
            (target / "backend/crates/db/Cargo.toml").write_text('[package]\nname="dirty"\n')
            env = {**os.environ, "RUNNER_TEMP": tmp, "AUDIT_MODE": "static",
                   "AUDIT_OUTPUT": "report", "AUDIT_SNAPSHOT_COMMIT": sha,
                   "AUDIT_REQUIRE_COMPLETE": "false", "AUDIT_MAX_CALLS": "1", "AUDIT_EXCLUDE": ""}
            env.pop("GITHUB_OUTPUT", None)
            subprocess.run([sys.executable, "-I", str(ACTION / "audit.py")], cwd=target,
                           env=env, check=True, capture_output=True, timeout=60)
            report = root / "report"
            subprocess.run([sys.executable, "-I", str(ACTION / "verify_report.py"),
                            str(report), "--commit", sha], check=True, timeout=30)
            graph = json.loads((report / "cargo-graph.json").read_text())
            self.assertEqual(len(graph["edges"]), 3)
            self.assertEqual(graph["skipped_by_graph_budget"], [])
            self.assertEqual(graph["commit"], sha)
            self.assertFalse(graph["semantic_completeness_verified"])
            manifest = json.loads((report / "manifest.json").read_text())
            self.assertEqual(manifest["cargo_candidate_edges"], 3)
            self.assertEqual(manifest["ai_calls"], 0)


if __name__ == "__main__":
    unittest.main()
