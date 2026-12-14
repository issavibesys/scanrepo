# Local offline snapshot profile

The legacy entry points remain available. Opt in to the snapshot profile to
run the scanner's checks on tracked source from an exact, locally available
Git commit, regardless of dirty files, staged changes or the current HEAD.
No checkout, target code execution, clone, model calls, npm audit or OSV
requests are needed. Mutable history and origin checks are not performed.

- CLI: `scan-repo /path/to/checkout --snapshot-commit <full-sha> -f json`.
  JSON, Markdown and SARIF identify the selected commit. JSON and SARIF add
  the source selection counts, limit reasons and digest. The digest hashes,
  in Git tree order, the UTF-8 path, a NUL delimiter, and the 32 byte SHA-256
  digest of each selected blob. It is not a signature.
- MCP: call `scan_repo` with `target`, `snapshot_commit` and optionally
  `format: "json"`. The profile forces offline even if `no_external` was
  omitted. Prefer the CLI for reports above MCP's output cap.
- GitHub Actions: pass the locally checked-out full commit as
  `snapshot-commit` to the root action and `snapshot_commit` to the bilingual
  action. Keep the bilingual action in `static` for offline use. The two
  actions read the same Git source objects, but can exclude different files
  and do not produce equivalent analyses.

URLs, abbreviated hashes, refs and checkout subdirectories are refused.
Files tracked as symlinks or submodules are not read as source. Rules and
advisory evidence must be supplied outside the scanned checkout. Schema 1
external evidence is not applied in this profile; schema 2 is advisory only.
See [bounded advisory intake](advisory-evidence-v2.md#offline-snapshot-intake)
for limits and platform behavior.
File count, individual size and total source bytes are bounded and
exclusions reported. Git tree metadata is capped at 16 MiB and 100,000
entries; if either bound is exceeded the scan stops with an error, not a
clean or successful truncated inventory. Individual Git commands have a
time cap and blob output cannot exceed its expected size. Snapshot Git
reads share the CLI time budget; static bilingual Action reads use a
five-minute Git budget. These are not hard end-to-end limits on Python
analysis, report rendering, filesystem calls or total process
memory.

The dirty-checkout fixture uses a newer HEAD, a changed worktree, an untracked
file and a tracked symlink. CLI and MCP agree on snapshot findings and source
selection; the bilingual Action agrees on source digests for files included
by all three. This is not a certification of identical parser or report
coverage, authenticated external evidence, or production readiness.


## Incomplete results and exit status

An offline snapshot report declares `stats.snapshot.coverage_status` and
structured `coverage_gaps`. Missing/unreadable content, processing limits,
skipped or interrupted steps, invalid rules and unchecked requested
advisory evidence make coverage incomplete. Intentional offline boundaries
such as external vulnerability feeds and nonregular or vendored files remain
visible exclusions, not failures of the static profile. Claim analysis reads
at most five root README variants; exceeding that limit marks the claims
step partial and records the omitted count as `root_readmes_skipped`.

An incomplete snapshot keeps the findings collected so far as provisional
JSON, Markdown and SARIF, but the CLI exits **2** (including with `--fail-on
none`). MCP flags this report as an error while still returning it, or
returns valid JSON explaining that the CLI is required when the MCP size
cap would truncate a JSON report. These rules do not change the legacy
worktree mode. A completed offline static profile is not a clean security
verdict or a production certification.
