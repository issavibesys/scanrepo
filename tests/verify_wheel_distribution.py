"""Build the ScanRepo wheel twice and exercise its installed entry points offline."""

import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import venv

from tests.gitutil import git_init


REPO = Path(__file__).resolve().parents[1]
SOURCE_DATE_EPOCH = "1700000000"


def run(argv, cwd, env, input=None):
    result = subprocess.run(argv, cwd=cwd, env=env, input=input, text=True,
                            encoding="utf-8", capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError(f"{Path(argv[0]).name} exit {result.returncode}: {result.stderr[-2000:]}")
    return result.stdout


def build(root, env):
    root.mkdir()
    source = root / "source"
    source.mkdir()
    shutil.copytree(REPO / "scanrepo", source / "scanrepo", ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        shutil.copyfile(REPO / name, source / name)
    run([sys.executable, "-m", "pip", "wheel", "--no-index", "--no-deps",
         "--no-build-isolation", "--wheel-dir", str(root), str(source)], root, env)
    wheels = list(root.glob("scanrepo-*.whl"))
    if len(wheels) != 1:
        raise RuntimeError("Expected exactly one ScanRepo wheel")
    return wheels[0]


def check_installed(root, wheel, env):
    install = root / "isolated"
    venv.EnvBuilder(with_pip=True).create(install)
    scripts = install / ("Scripts" if os.name == "nt" else "bin")
    suffix = ".exe" if os.name == "nt" else ""
    target = root / "target"
    target.mkdir()
    (target / "README.md").write_text("# Distribution check\n", encoding="utf-8")
    (target / "module.py").write_text("answer = 42\n", encoding="utf-8")
    commit = git_init(target)
    run([str(scripts / ("python" + suffix)), "-I", "-m", "pip", "install",
         "--no-index", "--no-deps", str(wheel)], root, env)

    cli = json.loads(run([str(scripts / ("scan-repo" + suffix)), str(target),
                         "--snapshot-commit", commit, "-q", "-f", "json"], root, env))
    frame = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "scan_repo", "arguments": {
                 "target": str(target), "snapshot_commit": commit, "format": "json"}}}
    reply = json.loads(run([str(scripts / ("scanrepo-mcp" + suffix))], root, env,
                           json.dumps(frame) + "\n"))
    result = reply["result"]
    mcp = json.loads(result["content"][0]["text"])
    if result["isError"] or reply["id"] != 1:
        raise RuntimeError("Installed MCP entry point returned an error")
    for report in (cli, mcp):
        snap = report["stats"]["snapshot"]
        if (report["commit"], snap["mode"], snap["selected_files"], snap["coverage_status"]) != (
            commit, "local_git_offline", 2, "within_configured_static_scope"
        ):
            raise RuntimeError("Unexpected installed snapshot result")
        del report["scanned_at"]
        for step in report["steps"]:
            del step["duration_s"]
    if cli != mcp:
        raise RuntimeError("Installed CLI and MCP stable reports differ")
    return cli["stats"]["snapshot"]["selected_files"]


def main():
    env = {key: value for key, value in os.environ.items() if not key.startswith("PIP_")}
    env.update(PIP_NO_INDEX="1", PIP_DISABLE_PIP_VERSION_CHECK="1",
               PIP_NO_CACHE_DIR="1", PIP_CONFIG_FILE=os.devnull,
               SOURCE_DATE_EPOCH=SOURCE_DATE_EPOCH)
    for name in ("PYTHONPATH", "PYTHONHOME"):
        env.pop(name, None)
    with tempfile.TemporaryDirectory(prefix="scanrepo-wheel-") as tmp:
        root = Path(tmp)
        first = build(root / "first", env)
        second = build(root / "second", env)
        first_bytes, second_bytes = first.read_bytes(), second.read_bytes()
        if first.name != second.name or first_bytes != second_bytes:
            raise RuntimeError("Wheel rebuild was not byte-for-byte identical")
        selected = check_installed(root, first, env)
        print(json.dumps({"wheel": first.name, "sha256": hashlib.sha256(first_bytes).hexdigest(),
                          "bytes": len(first_bytes), "same_toolchain_rebuild": True,
                          "python": sys.version.split()[0], "pip": version("pip"),
                          "setuptools": version("setuptools"), "wheel_tool": version("wheel"),
                          "installed_entrypoints": ["scan-repo", "scanrepo-mcp"],
                          "fixture_files": selected}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
