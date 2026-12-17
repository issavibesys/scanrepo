# Offline Git inventory delta

```sh
python3 -m scanrepo.snapshot_delta /absolute/local/repo BEFORE_SHA AFTER_SHA
```

This optional command compares two exact local Git commits without reading
file contents, executing target code, or calling a provider. It does not
change the default CLI, MCP, or Action. The compared scope is canonical
tracked regular paths. Nonregular entries, including submodules and
symlinks, are counted separately and are outside the comparison. A rename
appears as a path added and a path deleted.

Schema 1 lists deterministic added, deleted, and changed paths. Changes
include differing Git blob IDs, sizes, or regular file modes. Each side
also carries an inventory SHA-256 over newline-delimited compact ASCII
JSON arrays `[path, mode, git_oid, byte_size]` sorted by canonical path.
The digest is metadata identity, not proof of available bytes, authorship,
source analysis, or unchanged dependencies.

Unsupported paths and unavailable blobs yield a provisional report and
exit 2. Invalid commits, malformed or oversized tree metadata, and a Git
read deadline produce exit 2 without a report. A provisional delta must
not be used to approve evidence reuse. Standard output contains paths
and should be handled as repository data.

This is a first input to incremental invalidation (#5), not a persistent
cache, dependency analysis, or interruption/resume implementation.
`python3 -m unittest -v tests.test_snapshot_delta` exercises the real
entry point with disposable local commits and dirty worktree controls.

The separate `scanrepo.snapshot_partition` verifier reads and checks each
distinct Git blob once per invocation. Each tracked path still contributes
its own row and byte count; repeated blobs do not increase the allowed
partition size. The temporary SHA-256 values are discarded after the
invocation and are never reused across commits or runs.
