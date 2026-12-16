"""Conservative Cargo manifest path-dependency graph. Never invokes Cargo."""
from __future__ import annotations

import posixpath
import re
import tomllib
from pathlib import PurePosixPath

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\Z")


def name_ok(value):
    return isinstance(value, str) and bool(NAME.fullmatch(value))


def resolve_manifest(base, relative):
    """Resolve lexically inside the tracked snapshot, never the filesystem."""
    if (not isinstance(relative, str) or not relative or len(relative) > 4096
            or "\\" in relative or ":" in relative or relative.startswith("/")
            or any(ord(c) < 32 or ord(c) == 127 for c in relative)):
        return None
    target = posixpath.normpath(posixpath.join(posixpath.dirname(base), relative, "Cargo.toml"))
    if target == ".." or target.startswith("../") or target.startswith("/"):
        return None
    return target


def cargo_graph(sources):
    documents, packages, edges, unresolved, external = {}, {}, [], [], []
    for path, source in sorted(sources.items()):
        if PurePosixPath(path).name != "Cargo.toml":
            continue
        try:
            doc = tomllib.loads(source)
        except (ValueError, RecursionError):
            unresolved.append(dict(source=path, reason="manifest_parse_failed"))
            continue
        documents[path] = doc
        pkg = doc.get("package")
        if isinstance(pkg, dict):
            if name_ok(pkg.get("name")):
                packages[path] = pkg["name"]
            else:
                unresolved.append(dict(source=path, reason="invalid_package_name"))

    def workspace_for(path, doc):
        package = doc.get("package", {})
        if isinstance(package, dict) and "workspace" in package:
            candidate = resolve_manifest(path, package["workspace"])
            return candidate if candidate in documents and isinstance(documents[candidate].get("workspace"), dict) else None
        # Nearest tracked workspace is a candidate, not proven membership.
        for parent in PurePosixPath(path).parents:
            candidate = (parent / "Cargo.toml").as_posix()
            if candidate in documents and isinstance(documents[candidate].get("workspace"), dict):
                return candidate
        return None

    def tables(doc):
        for scope in ("dependencies", "dev-dependencies", "build-dependencies"):
            yield scope, doc.get(scope, {})
        targets = doc.get("target", {})
        if isinstance(targets, dict):
            for _, target in sorted(targets.items()):
                if isinstance(target, dict):
                    for scope in ("dependencies", "dev-dependencies", "build-dependencies"):
                        yield "target:" + scope, target.get(scope, {})

    for path in sorted(packages):
        doc = documents[path]
        for scope, table in tables(doc):
            if not isinstance(table, dict):
                unresolved.append(dict(source=path, scope=scope, reason="invalid_dependency_table"))
                continue
            for alias, raw in sorted(table.items()):
                row = dict(source=path, scope=scope, certainty="declared")
                if not name_ok(alias):
                    unresolved.append(dict(row, reason="invalid_dependency_name"))
                    continue
                row["alias"] = alias
                spec, origin = raw, path
                if isinstance(raw, dict) and raw.get("workspace") is True:
                    if any(key in raw for key in ("path", "package", "git", "version", "registry")):
                        unresolved.append(dict(row, reason="conflicting_workspace_dependency"))
                        continue
                    origin = workspace_for(path, doc)
                    workspace = documents.get(origin, {}).get("workspace", {})
                    inherited = workspace.get("dependencies", {}) if isinstance(workspace, dict) else {}
                    if not isinstance(inherited, dict) or alias not in inherited:
                        unresolved.append(dict(row, reason="workspace_dependency_unresolved"))
                        continue
                    spec = inherited[alias]
                    row["workspace_manifest"] = origin
                    row["certainty"] = "inferred_workspace_candidate"
                if isinstance(spec, str):
                    external.append(dict(row, package=alias, reason="external_declaration"))
                    continue
                if not isinstance(spec, dict):
                    unresolved.append(dict(row, reason="invalid_dependency_spec"))
                    continue
                package = spec.get("package", alias)
                if not name_ok(package):
                    unresolved.append(dict(row, reason="invalid_package_name"))
                    continue
                row["package"] = package
                row["optional"] = (isinstance(raw, dict) and raw.get("optional") is True) or spec.get("optional") is True
                if "path" not in spec:
                    external.append(dict(row, reason="external_declaration"))
                    continue
                target = resolve_manifest(origin, spec["path"])
                if target is None:
                    unresolved.append(dict(row, reason="unsafe_or_external_path"))
                elif target not in packages:
                    unresolved.append(dict(row, reason="path_target_unavailable"))
                elif packages[target] != package:
                    unresolved.append(dict(row, reason="package_name_mismatch"))
                else:
                    edges.append(dict(row, target=target, kind="cargo_path_dependency_candidate"))
    return dict(schema_version=1, language="rust", scope="processed Cargo manifests only",
                manifest_count=len(sources), parsed_manifest_count=len(documents),
                packages=[dict(path=p, name=n) for p, n in sorted(packages.items())],
                edges=edges, unresolved=unresolved, external=external,
                runtime_verified=False, semantic_completeness_verified=False,
                limitations=["Path declarations only; no Cargo execution, registry, lockfile or feature resolution.",
                             "Workspace inheritance is a nearest/explicit manifest candidate, not membership proof.",
                             "Target-specific declarations are retained but conditions are not evaluated.",
                             "Excluded or unreadable manifests, patches, replacements and dynamic calls are not resolved."])
