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


def run(argv, cwd, env, input=None, *, expected_exit=0):
    result = subprocess.run(argv, cwd=cwd, env=env, input=input, text=True,
                            encoding="utf-8", capture_output=True, timeout=60)
    if result.returncode != expected_exit:
        raise RuntimeError(f"{Path(argv[0]).name} exit {result.returncode} (expected {expected_exit}): "
                           f"{result.stderr[-2000:]}")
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

    for partial in (False, True):
        cli_args = [str(scripts / ("scan-repo" + suffix)), str(target),
                    "--snapshot-commit", commit, "-q", "-f", "json"]
        args = {"target": str(target), "snapshot_commit": commit, "format": "json"}
        if partial:
            cli_args += ["--skip", "inventory"]
            args["skip"] = ["inventory"]
        cli = json.loads(run(cli_args, root, env, expected_exit=2 if partial else 0))
        frame = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "scan_repo", "arguments": args}}
        ping = {"jsonrpc": "2.0", "id": 2, "method": "ping"}
        wire = json.dumps(frame) + "\n" + json.dumps(ping) + "\n"
        reply, ping_reply = map(json.loads, run([str(scripts / ("scanrepo-mcp" + suffix))],
                                               root, env, wire).splitlines())
        if reply["id"] != 1 or ping_reply != {"jsonrpc": "2.0", "id": 2, "result": {}}:
            raise RuntimeError("Unexpected installed MCP response sequence")
        result = reply["result"]
        if result["isError"] is not partial:
            raise RuntimeError("Installed MCP entry point returned the wrong coverage status")
        mcp = json.loads(result["content"][0]["text"])
        for report in (cli, mcp):
            snap = report["stats"]["snapshot"]
            status = "incomplete" if partial else "within_configured_static_scope"
            expected_gaps = [{"kind": "step", "reason": "skipped", "step": "inventory"}] if partial else []
            if ((report["commit"], snap["mode"], snap["selected_files"], snap["coverage_status"],
                 snap["coverage_gaps"]) != (commit, "local_git_offline", 2, status, expected_gaps)
                    or report["risk"].get("provisional", False) is not partial):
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
                          "fixture_files": selected, "installed_provisional_parity": True}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
