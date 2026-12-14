"""Verify a previously captured REA JSON result for our authored fixture.

Usage: python -m tests.rea_fixture_contract /tmp/rea-output.json
No producer or fixture code is run here. This is not a general REA adapter.
"""

import hashlib
import json
from pathlib import Path
import sys


FIXTURE = Path(__file__).parent / "fixtures" / "rea-static"
MAX_BYTES = 512 * 1024


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in REA fixture output")
        result[key] = value
    return result


def _graph_ids(items, field):
    ids = {item[field] for item in items}
    if len(ids) != len(items):
        raise ValueError("duplicate graph identifier")
    return ids


def assert_contract(data):
    expected = json.loads((FIXTURE / "expected.json").read_text(encoding="utf-8"))
    if (data["operation"] != "analyze_javascript_application"
            or data["predicate_type"] != "rea.javascript-application-analysis"
            or data["authority"] != "shipped-artifact"
            or data["confidence"] != "derived"
            or data["provider"]["id"] != "rea-javascript-application"):
        raise ValueError("unexpected REA CLI envelope")
    graph = data["normalized_result"]["graph"]
    if graph["schema"] != "JavaScriptApplicationGraph":
        raise ValueError("unexpected graph schema")
    coverage = {key: graph["coverage"][key] for key in expected["coverage"]}
    if coverage != expected["coverage"]:
        raise ValueError("fixture graph coverage changed")
    expected_source_sha = hashlib.sha256((FIXTURE / "index.js").read_bytes()).hexdigest()
    nodes = _graph_ids(graph["nodes"], "node_id")
    _graph_ids(graph["edges"], "edge_id")
    roots = graph["root_node_ids"]
    if not roots or len(roots) != len(set(roots)) or not set(roots) <= nodes:
        raise ValueError("invalid graph roots")
    syntax_imports = []
    for edge in graph["edges"]:
        props = edge["properties"]
        if edge["relation"] != "imports" or props.get("kind") != "static-import":
            continue
        if not {edge["source_node_id"], edge["target_node_id"]} <= nodes:
            raise ValueError("fixture import points outside the graph")
        proof = edge["evidence"]
        if (proof["artifact"]["sha256"] != expected_source_sha
                or proof["authority"] != "static-relationship-inference"
                or proof["location"]["available"] is not True):
            raise ValueError("import does not cite the expected static fixture bytes")
        point = proof["location"]["value"]
        syntax_imports.append({
            "from": point["source"], "start_line": point["start"]["line"],
            "to": props["resolved_path"], "resolution": props["resolution_status"],
            "state": proof["state"],
        })
    if sorted(syntax_imports, key=lambda row: row["start_line"]) != expected["syntax_imports"]:
        raise ValueError("fixture import relationship or unresolved state changed")
    return len(syntax_imports)


def main(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("fixture output exceeds test bound")
    count = assert_contract(json.loads(raw, object_pairs_hook=_unique_pairs))
    print(f"REA static fixture contract verified: {count} syntax imports (1 unresolved)")


if __name__ == "__main__":
    main(sys.argv[1])
