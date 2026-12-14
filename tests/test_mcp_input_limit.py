"""Offline acceptance tests for the MCP stdio frame boundary."""
import json
import subprocess
import sys
import unittest


class MCPInputLimitTests(unittest.TestCase):
    def run_mcp(self, wire):
        return subprocess.run(
            [sys.executable, "-m", "scanrepo.mcp_server"],
            input=wire, capture_output=True, timeout=10, check=False,
        )

    def test_exact_limit_is_accepted(self):
        message = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        wire = message + b" " * (64 * 1024 - len(message) - 1) + b"\n"
        run = self.run_mcp(wire)
        self.assertEqual(run.returncode, 0)
        self.assertEqual(json.loads(run.stdout), {"jsonrpc": "2.0", "id": 1, "result": {}})

    def test_oversized_frame_fails_closed(self):
        run = self.run_mcp(b" " * (64 * 1024) + b"\n")
        self.assertEqual(run.returncode, 2)
        response = json.loads(run.stdout)
        self.assertEqual(response["error"]["code"], -32600)
        self.assertIsNone(response["id"])
        self.assertFalse(run.stderr)

    def test_invalid_utf8_does_not_prevent_later_valid_frame(self):
        run = self.run_mcp(b'{"id":"\xff"}\n{"jsonrpc":"2.0","id":2,"method":"ping"}\n')
        self.assertEqual(run.returncode, 0)
        first, second = map(json.loads, run.stdout.splitlines())
        self.assertEqual(first["error"]["code"], -32700)
        self.assertEqual(second, {"jsonrpc": "2.0", "id": 2, "result": {}})
