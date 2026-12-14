"""Advisory source provenance. A checked citation never verifies an assertion."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Literal

from .source_binding import SourceBinding, bind_source


SCHEMA_V2 = 2
_MAX_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}", re.ASCII)
_OID = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", re.ASCII)
_SHA256 = re.compile(r"[a-f0-9]{64}", re.ASCII)
_FIELDS = {"schema", "producer", "class", "mode", "target_commit", "type", "observation", "source"}
_PRODUCER_FIELDS = {"name", "version", "config_sha256", "tool_sha256"}
_LOCATOR_FIELDS = {"path", "blob_sha256", "start_line", "end_line"}

# Static citation inputs only; a producer label does not authenticate a tool.
_CLASSES = {"rea": ("B", "C", "D"), "semgrep": ("B", "C", "D"),
            "manual": ("C", "D"), "agent": ("D",)}


@dataclass(frozen=True)
class AdvisoryEvidence:
    producer: str
    producer_version: str
    tool_sha256: str | None
    config_sha256: str
    evidence_class: str
    observation_type: str
    target_commit: str
    citation_status: Literal["producer-reported", "snapshot-bound"]
    source: SourceBinding | None
    # No producer field can set independent verification.


def _matches(pattern: re.Pattern, value: object) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def normalize_advisory(root: Path, selected_commit: str | None,
                       raw: object, *, deadline: float | None = None) -> AdvisoryEvidence:
    """Check a producer-declared advisory record against a caller-selected commit.

    A source is optional; when supplied it must bind or the record is rejected.
    Free-text observations are not returned or rendered. A commitment to bytes,
    config or tool hash does not authenticate the producer or verify its result.
    """
    if (type(raw) is not dict or set(raw) != _FIELDS
            or type(raw.get("schema")) is not int or raw["schema"] != SCHEMA_V2):
        raise ValueError("invalid schema 2 record fields")
    if raw["mode"] != "static" or raw["class"] == "A":
        raise ValueError("only static B, C or D advisory evidence is accepted")
    producer = raw["producer"]
    if type(producer) is not dict or set(producer) != _PRODUCER_FIELDS:
        raise ValueError("invalid producer metadata fields")
    name = producer["name"]
    if type(name) is not str or name not in _CLASSES or raw["class"] not in _CLASSES[name]:
        raise ValueError("invalid producer or evidence class")
    if not _matches(_MAX_LABEL, producer["version"]):
        raise ValueError("invalid producer version")
    tool_sha = producer["tool_sha256"]
    if tool_sha is not None or name in ("rea", "semgrep"):
        if not _matches(_SHA256, tool_sha):
            raise ValueError("expected a full SHA-256 producer tool digest")
    if not _matches(_SHA256, producer["config_sha256"]):
        raise ValueError("expected a full SHA-256 producer configuration digest")
    target = raw["target_commit"]
    if not _matches(_OID, selected_commit) or type(target) is not str or target != selected_commit:
        raise ValueError("expected the exact caller-selected commit")
    if raw["type"] not in ("claim", "finding", "relationship"):
        raise ValueError("invalid advisory observation type")
    obs = raw["observation"]
    if type(obs) is not str or len(obs) > 4000 or not obs.strip():
        raise ValueError("invalid advisory observation")
    locator = raw["source"]
    source = None
    if locator is not None:
        if type(locator) is not dict or set(locator) != _LOCATOR_FIELDS:
            raise ValueError("invalid source locator fields")
        source = bind_source(root, selected_commit, SourceBinding(target, **locator), deadline=deadline)
    return AdvisoryEvidence(name, producer["version"], tool_sha, producer["config_sha256"],
                            raw["class"], raw["type"], target,
                            "snapshot-bound" if source is not None else "producer-reported", source)
