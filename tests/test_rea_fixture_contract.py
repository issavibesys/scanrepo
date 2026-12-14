"""Offline contract checks for ScanRepo's captured-REA fixture validator."""
import copy
import hashlib
import io
import json
import unittest
from unittest.mock import patch

from . import rea_fixture_contract as contract


class ReaFixtureCheckerTest(unittest.TestCase):
    def setUp(self):
        expected = json.loads((contract.FIXTURE / "expected.json").read_text())
        source_hash = hashlib.sha256((contract.FIXTURE / "index.js").read_bytes()).hexdigest()
        nodes = ["root", "resolved", "unresolved"]
        edges = [
            {"edge_id": str(i), "source_node_id": nodes[0], "target_node_id": nodes[i + 1],
             "relation": "imports",
             "properties": {"kind": "static-import", "resolved_path": row["to"],
                            "resolution_status": row["resolution"]},
             "evidence": {"authority": "static-relationship-inference", "state": row["state"],
                          "artifact": {"sha256": source_hash},
                          "location": {"available": True, "value": {
                              "source": row["from"], "start": {"line": row["start_line"]}}}}}
            for i, row in enumerate(expected["syntax_imports"])
        ]
        self.graph = {"schema": "JavaScriptApplicationGraph", "coverage": expected["coverage"],
                      "nodes": [{"node_id": n} for n in nodes], "edges": edges,
                      "root_node_ids": [nodes[0]]}
        self.document = {"authority": "shipped-artifact", "confidence": "derived",
                         "operation": "analyze_javascript_application",
                         "predicate_type": "rea.javascript-application-analysis",
                         "provider": {"id": "rea-javascript-application"},
                         "normalized_result": {"graph": self.graph}}

    def test_valid_fixture_contract(self):
        self.assertEqual(contract.assert_contract(self.document), 2)

    def test_refuses_wrong_authority_and_confidence(self):
        for key in ("authority", "confidence"):
            with self.subTest(key=key):
                variant = copy.deepcopy(self.document)
                variant[key] = "unexpected"
                with self.assertRaisesRegex(ValueError, "unexpected REA CLI envelope"):
                    contract.assert_contract(variant)

    def test_refuses_duplicate_node_or_edge_identifier(self):
        for key in ("nodes", "edges"):
            with self.subTest(key=key):
                variant = copy.deepcopy(self.document)
                items = variant["normalized_result"]["graph"][key]
                items.append(items[0])
                with self.assertRaisesRegex(ValueError, "duplicate graph identifier"):
                    contract.assert_contract(variant)

    def test_refuses_invalid_root_inventory(self):
        for roots in ([], ["unlisted"], ["root", "root"]):
            with self.subTest(roots=roots):
                self.graph["root_node_ids"] = roots
                with self.assertRaisesRegex(ValueError, "invalid graph roots"):
                    contract.assert_contract(self.document)

    def test_entrypoint_refuses_duplicate_json_keys(self):
        raw = b'{"authority":"unrecognized",' + json.dumps(self.document).encode()[1:]
        with patch.object(contract.Path, "open", return_value=io.BytesIO(raw)):
            with self.assertRaisesRegex(ValueError, "duplicate key"):
                contract.main("capture.json")
