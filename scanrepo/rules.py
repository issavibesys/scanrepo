"""Rule loading. Detection rules are data (JSON), so they can be updated without code changes."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from typing import Any, Optional

MAX_SNAPSHOT_RULES_BYTES = 1024 * 1024
BUILTIN_RULES = Path(__file__).parent / "data" / "rules.json"

RULE_GROUPS = ("secrets", "code", "behavior", "sensitive_files", "claims")
LIST_GROUPS = ("telemetry_domains", "telemetry_prefixes", "ignore_domains", "ignore_url_substrings")
VALID_SEVERITIES = {"info", "low", "medium", "high", "critical"}


class Rules:
    def __init__(self) -> None:
        self.groups: dict[str, list[dict[str, Any]]] = {g: [] for g in RULE_GROUPS}
        self.lists: dict[str, list[str]] = {g: [] for g in LIST_GROUPS}
        self.popular: dict[str, set[str]] = {}
        self.errors: list[str] = []

    def merge(self, data: dict[str, Any], source: str) -> None:
        for group in RULE_GROUPS:
            for raw in data.get(group, []) or []:
                rule = self._validate(raw, group, source)
                if rule is None:
                    continue
                existing = self.groups[group]
                for i, old in enumerate(existing):
                    if old["id"] == rule["id"]:
                        existing[i] = rule  # later sources override by id
                        break
                else:
                    existing.append(rule)
        for name in LIST_GROUPS:
            for item in data.get(name, []) or []:
                if isinstance(item, str) and item.lower() not in self.lists[name]:
                    self.lists[name].append(item.lower())
        for eco, names in (data.get("popular_packages") or {}).items():
            self.popular.setdefault(eco, set()).update(str(n).lower() for n in names)

    def _validate(self, raw: Any, group: str, source: str) -> Optional[dict[str, Any]]:
        if not isinstance(raw, dict) or not isinstance(raw.get("id"), str) or not isinstance(raw.get("pattern"), str):
            self.errors.append(f"{source}: a {group} rule needs string 'id' and 'pattern'")
            return None
        rule = dict(raw)
        try:
            rule["_re"] = re.compile(rule["pattern"])
        except re.error as exc:
            self.errors.append(f"{source}: rule {rule['id']}: invalid pattern ({exc})")
            return None
        if group != "claims":
            sev = rule.get("severity", "low")
            if sev not in VALID_SEVERITIES:
                self.errors.append(f"{source}: rule {rule['id']}: invalid severity {sev!r}")
                return None
            rule["severity"] = sev
            try:
                conf = float(rule.get("confidence", 0.5))
            except (TypeError, ValueError):
                conf = -1.0
            if not 0.0 <= conf <= 1.0:
                self.errors.append(f"{source}: rule {rule['id']}: confidence must be between 0 and 1")
                return None
            rule["confidence"] = conf
        exts = rule.get("exts")
        rule["exts"] = frozenset(str(e).lower().lstrip(".") for e in exts) if exts else None
        rule["skip_contexts"] = frozenset(rule.get("skip_contexts") or ())
        return rule


class _SnapshotRulesInputError(ValueError):
    pass


def _read_snapshot_rules(path: Path) -> str:
    # Nonblocking and no-follow flags are available on POSIX. Check the
    # opened object and cap the bytes read, not just its observed size.
    if not stat.S_ISREG(path.lstat().st_mode):
        raise _SnapshotRulesInputError("snapshot rules must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise _SnapshotRulesInputError("snapshot rules must be a regular file")
        if info.st_size > MAX_SNAPSHOT_RULES_BYTES:
            raise _SnapshotRulesInputError("snapshot rules exceed the 1 MiB input limit")
        data = stream.read(MAX_SNAPSHOT_RULES_BYTES + 1)
    if len(data) > MAX_SNAPSHOT_RULES_BYTES:
        raise _SnapshotRulesInputError("snapshot rules exceed the 1 MiB input limit")
    return data.decode("utf-8")


def _unique_rule_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _SnapshotRulesInputError("duplicate key in snapshot rules")
        result[key] = value
    return result


def _invalid_constant(_: str) -> None:
    raise _SnapshotRulesInputError("snapshot rules must use finite JSON numbers")


def _validate_snapshot_rule_shape(data: dict[str, Any]) -> None:
    def strings(values: Any) -> bool:
        return isinstance(values, list) and all(isinstance(value, str) for value in values)

    for name in LIST_GROUPS:
        values = data.get(name)
        if values is not None and not strings(values):
            raise ValueError("snapshot rule lists must contain strings")
    packages = data.get("popular_packages")
    if packages is not None and (
        not isinstance(packages, dict) or not all(strings(values) for values in packages.values())
    ):
        raise ValueError("snapshot popular_packages must map ecosystems to string lists")
    for group in RULE_GROUPS:
        values = data.get(group)
        if values is None:
            continue
        if not isinstance(values, list) or not all(isinstance(value, dict) for value in values):
            raise ValueError("snapshot rule groups must contain rule objects")
        for rule in values:
            for name in ("exts", "skip_contexts"):
                if rule.get(name) is not None and not strings(rule[name]):
                    raise ValueError("snapshot rule ext and context filters must contain strings")
            if group == "claims":
                if not isinstance(rule.get("category"), str) or not rule["category"]:
                    raise ValueError("snapshot claim rule requires a category")
            else:
                if not isinstance(rule.get("severity", "low"), str):
                    raise ValueError("snapshot rule severity must be a string")


def load_rules(extra_path: Optional[str] = None, *, snapshot: bool = False) -> Rules:
    rules = Rules()
    rules.merge(json.loads(BUILTIN_RULES.read_text(encoding="utf-8")), "built-in rules")
    if extra_path:
        try:
            path = Path(extra_path)
            text = _read_snapshot_rules(path) if snapshot else path.read_text(encoding="utf-8")
            data = (json.loads(text, object_pairs_hook=_unique_rule_keys, parse_constant=_invalid_constant)
                    if snapshot else json.loads(text))
        except (OSError, ValueError, RecursionError) as exc:
            if snapshot:
                # Avoid reflecting local paths or input content to report consumers.
                detail = str(exc) if isinstance(exc, _SnapshotRulesInputError) else "invalid or unreadable configuration"
                raise ValueError(f"cannot read snapshot rules: {detail}") from exc
            raise ValueError(f"cannot read rules file {extra_path}: {exc}") from exc
        if not isinstance(data, dict):
            if snapshot:
                raise ValueError("snapshot rules must contain a JSON object")
            raise ValueError(f"rules file {extra_path} must contain a JSON object")
        if snapshot:
            _validate_snapshot_rule_shape(data)
            # Do not let a partly accepted operator configuration produce a report.
            prior_errors = len(rules.errors)
            try:
                rules.merge(data, "custom snapshot rules")
            except (TypeError, ValueError, RecursionError, OverflowError) as exc:
                raise ValueError("invalid custom snapshot rule configuration") from exc
            if len(rules.errors) != prior_errors:
                raise ValueError("invalid custom snapshot rule configuration")
        else:
            rules.merge(data, extra_path)
    return rules
