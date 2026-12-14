"""Bounded reading and strict JSON decoding for snapshot advisory input."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import stat
import time
from typing import Any, Iterator


MAX_DIRECTORY_ENTRIES = 128
MAX_FILE_BYTES = 1024 * 1024
MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_RECORDS = 256
MAX_JSON_DEPTH = 32


class AdvisoryInputError(ValueError):
    """The snapshot evidence batch was not admitted."""


def _check_deadline(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise AdvisoryInputError("advisory input deadline exceeded")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise AdvisoryInputError("advisory JSON contains duplicate keys")
        value[key] = item
    return value


def _nonfinite(_: str) -> None:
    raise AdvisoryInputError("advisory JSON contains a nonfinite number")


def _float(s: str) -> float:
    v = float(s)
    if not math.isfinite(v):
        _nonfinite(s)
    return v


def _strict_json(text: str) -> Any:
    depth = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise AdvisoryInputError("advisory JSON exceeds its nesting limit")
        elif ch in "]}":
            depth -= 1
            if depth < 0:
                raise AdvisoryInputError("advisory input is not valid JSON")
    try:
        return json.loads(text, object_pairs_hook=_pairs,
                          parse_constant=_nonfinite, parse_float=_float)
    except AdvisoryInputError:
        raise
    except (ValueError, RecursionError) as exc:
        raise AdvisoryInputError("advisory input is not valid JSON") from exc


def _read_file(dir_fd: int, name: str, budget: int, deadline: float | None) -> bytes:
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    # Inspect before opening, then check the opened handle as well.
    hint = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    if not stat.S_ISREG(hint.st_mode):
        raise AdvisoryInputError("advisory candidate is not a regular file")
    fd = os.open(name, flags, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (hint.st_dev, hint.st_ino) or not stat.S_ISREG(st.st_mode):
            raise AdvisoryInputError("advisory candidate changed before reading")
        if st.st_size > budget:
            raise AdvisoryInputError("advisory input exceeds its byte limit")
        data = bytearray()
        while len(data) <= budget:
            _check_deadline(deadline)
            chunk = os.read(fd, min(budget + 1 - len(data), 65_536))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > budget:
            raise AdvisoryInputError("advisory input exceeds its byte limit")
        after = os.fstat(fd)
        if ((st.st_size, st.st_mtime_ns, st.st_ctime_ns)
                != (after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(data) != st.st_size):
            raise AdvisoryInputError("advisory candidate changed during reading")
        return bytes(data)
    finally:
        os.close(fd)


def load_snapshot_records(path: Path, *, deadline: float | None) -> list[tuple[str, int, Any]]:
    """Read an entire bounded batch or decline it without exporting partial content."""
    _check_deadline(deadline)
    if (os.open not in os.supports_dir_fd or os.scandir not in os.supports_fd
            or not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK"))):
        raise AdvisoryInputError("bounded advisory intake is unavailable on this platform")
    try:
        dir_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise AdvisoryInputError("could not open a regular advisory input directory") from exc
    try:
        names: list[str] = []
        with os.scandir(dir_fd) as entries:
            for index, entry in enumerate(entries, 1):
                _check_deadline(deadline)
                if index > MAX_DIRECTORY_ENTRIES:
                    raise AdvisoryInputError("advisory directory exceeds its entry limit")
                if entry.name.endswith((".json", ".jsonl")):
                    names.append(entry.name)
        if not names:
            raise AdvisoryInputError("no advisory JSON or JSONL input was found")

        rows: list[tuple[str, int, Any]] = []
        remaining = MAX_INPUT_BYTES
        for name in sorted(names):
            raw = _read_file(dir_fd, name, min(MAX_FILE_BYTES, remaining), deadline)
            remaining -= len(raw)
            text = raw.decode("utf-8", errors="strict")
            if name.endswith(".jsonl"):
                parts = ((i, _strict_json(line)) for i, line in enumerate(_iter_lines(text), 1) if line.strip())
            else:
                value = _strict_json(text)
                parts = enumerate(value if isinstance(value, list) else [value], 1)
            for i, record in parts:
                _check_deadline(deadline)
                if len(rows) >= MAX_RECORDS:
                    raise AdvisoryInputError("advisory input exceeds its record limit")
                rows.append(("", i, record))
        return rows
    except UnicodeError as exc:
        raise AdvisoryInputError("advisory input is not UTF-8") from exc
    except OSError as exc:
        raise AdvisoryInputError("could not read advisory input") from exc
    finally:
        os.close(dir_fd)


def _iter_lines(text: str) -> Iterator[str]:
    """LF-delimited JSONL without a separate unbounded list of lines."""
    start = 0
    while start < len(text):
        end = text.find("\n", start)
        if end == -1:
            yield text[start:]
            return
        yield text[start:end]
        start = end + 1
