# Production readiness / Productiegereedheid

Status: **NOT CERTIFIED FOR PRODUCTION**. This document defines gates, not a declaration of completeness. PR #1 introduces the intelligence action and first hardening; each gate requires independently inspectable evidence.

## Operating modes

| Mode | Trust boundary | Verification |
|---|---|---|
| Static offline | Immutable Git tree, no target execution or model calls | Inventory and parser evidence only |
| AI-assisted | Approved provider receives selected code | Model observations are hypotheses until independently corroborated |
| Verified runtime (future) | Separate isolated sandbox or signed evidence from trusted CI | Explicit command, environment, commit, test result and provenance |

No privileged pull_request_target workflow. No automatic changes, deployments or deletes. Repository text and AI output are untrusted; do not execute commands from either.

## Release gates

| Gate | Owner issue | Evidence needed |
|---|---|---|
| G01 immutable snapshot, no target execution, unified scanner | #2 | Adversarial filesystem/clone fixtures, compatibility tests |
| G02 language and framework wiring accuracy | #3 | Ground-truth symbol and edge metrics; unknowns, supported scope |
| G03 confidentiality and AI isolation | #4 | Threat model, canary tests, live opt-in provider test, egress/spend policy |
| G04 scale/resume and resource exhaustion | #5 | Reproducible benchmarks, interrupted/resumed audit, bounded resources |
| G05 release integrity and QA | #6 | CI success at exact release SHA, schema compatibility, signed artifacts, rollback |
| G06 feature and decision intelligence | #7 | Requirements traceability, verified evidence, decision impact fixtures |
| G07 dependency and supply-chain quality | #8 | Resolved lockfile SBOM, license/vulnerability coverage, offline gate |
| G08 delivery and operational readiness | #9 | Cross-repository integration, least privilege, operational drills |

G01–G05 are release blockers. G06–G08 are additionally required before claiming the full product scope. No gate may be closed solely because code was committed. Record test evidence and residual risk in its issue. Absence of test evidence is UNKNOWN, not PASS.

## Snapshot and REA follow-up (#10)

- [ADR 0001](adr/0001-snapshot-evidence.md) proposes one snapshot and separates
  producer assertions, source binding and independent corroboration. The first
  standalone source-binding API checks exact commit, blob digest and line range.
  [Schema 2 advisory input](advisory-evidence-v2.md) reports citation status
  without changing verdicts. The shared immutable scan path and Action
  integration remain open (#2); neither schema authenticates producers.
- The Action and citation validator now share local Git object reads. A dirty
  fixture passed source digest parity with no model requests. The opt-in
  offline CLI/MCP profile now analyzes committed blobs, and both Actions can
  select the same commit explicitly. The default CLI/MCP remains legacy.
  Git tree metadata and individual Git reads have explicit bounds. Selected
  blobs are checked against the tree object ID using Git's SHA-1 or SHA-256
  format before analysis. This verifies consistency, not origin or authenticity.
  Parser/report parity beyond source selection, complete runner bounds and
  the broader adversarial fixture matrix are still open (#2). Incomplete
  snapshot coverage is reported as provisional and cannot pass CI via CLI exit 0.
- [REA static fixture](rea-static-fixture.md) records the first pinned CLI
  contract measurement on an authored import fixture, not JavaScript
  framework coverage or a production adapter (#3).
- The offline Python Action graph fixture checks cross-file import/call
  coordinates and refuses to choose a target for duplicate declarations.
  These are inferred candidates in one authored fixture, not runtime proof (#3).
- Development baseline `cc686c2` passed [post-merge development CI](https://github.com/issavibesys/scanrepo/actions/runs/49173544267).
  There is no certified release or signed reproducible release artifact.
  **No production gate is closed.**

## Offline CLI and MCP acceptance evidence (#6, #9)

Run `python3 -m unittest -v tests.test_snapshot_entrypoints` from the source
checkout. This starts the public CLI and MCP stdio entry points in separate
processes against an authored local Git fixture, with no external providers.

- A dirty checkout and untracked file must not affect committed evidence.
  The two reports must match, ignoring only scan timestamps and durations.
- An explicitly skipped check must return CLI exit 2 and MCP `isError`;
  both must still return the same valid, provisional JSON report.
- An abbreviated commit must be rejected without a report. A following MCP
  ping must still succeed, and the fixture's execution marker must be absent.

This is single-host, source-checkout acceptance. It does not certify an
installed distribution, two independent external consumers, or a release.

## Hardening implemented in PR #1

- Separate original scanrepo and read-only Git snapshot analysis; integration remains open (#2).
- Python AST declarations, unique static module/import/call candidates, declared dependency names (not resolved dependencies).
- Static 64 MB and Python graph 16 MB input limits; excluded/unprocessed entries remain visible.
- AI request limit and fail-closed circuit breaker on selected provider errors; AI edges retain claimed certainty but are stored as unverified.
- SHA-256 integrity index, manifest/snapshot consistency and EN/NL paired artifact verification. A checksum is not an authenticated signature.
- Original scanner regression tests plus new graph, dependency, provider and artifact tests in CI. Final CI and live provider evidence must be verified before release.

## Threats and remaining work

Offline snapshot advisory intake adds byte, record and JSON bounds, rejects
malformed batches, and reports unchecked evidence without emitting raw
observations. Linux fixtures cover this boundary, not a provider, cross-
platform isolation or live approval gate. Legacy intake is unchanged.

The offline CLI accepts a custom rules file only outside the checkout and
caps it at 1 MiB. It rejects nonregular inputs before parsing. Duplicate JSON
keys, invalid rule shapes and rejected rule definitions fail the entire
custom configuration with exit 2, without a partial report. This does not bound the cost of executing an
operator-supplied regular expression.

Untrusted inputs include Git names/blobs, dependency manifests, documentation, model responses and external evidence. Secret regexes cannot guarantee confidentiality. Default to static mode; restrict artifacts and provider use. Large repository trees, pathological parser inputs, dynamic bindings, lockfile resolution and dirty-worktree evidence still need explicit validation. Never mark potential dead code safe to remove without independent consumer checks.

## Operational runbook

1. Pin the reviewed action commit and preserve the default-branch manual dispatch.
2. Run static analysis first; confirm exact commit, coverage and unresolved/excluded entries.
3. Review the provider policy and explicit source disclosure before enabling AI; configure scoped credentials, spending limits and artifact retention.
4. Verify report checksums and manifest, then corroborate model output against source and CI evidence.
5. Track findings in issues with owner, acceptance criteria, risk and rollback; never auto-apply findings.
6. Roll back by pinning the last reviewed action commit and disable AI secrets if exposure is suspected. Rotate affected credentials and review artifact/provider retention.

### G07: Offline root npm lockfile inventory

Run `python3 -m scanrepo.npm_lock_inventory /absolute/path/to/local/repo FULL_COMMIT_SHA`.
It reads the tracked root `npm-shrinkwrap.json`, or `package-lock.json` if shrinkwrap
is absent, from that commit. Literal Git lookups do not enumerate unrelated
subtrees, so the full-snapshot tree-entry cap does not block this root-only
query. A present but unsupported shrinkwrap fails closed rather than falling
back. The command never uses the working copy, contacts a registry,
runs npm, installs dependencies or executes target code. It reads the
[`packages` map documented by npm](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/#packages)
in versions 2 and 3. Location and version distinguish nested copies and aliases;
npm's dev/optional flags are recorded, not treated as runtime evidence.
Source locations are never copied to output. Keep the report private if names
or versions themselves are sensitive.

The adapter caps the lockfile at 4 MiB and the map at 20,000 package entries
(excluding the project root). Missing, malformed, unsupported or oversized input
exits 2 without a report. A report with unsupported descriptors or workspace
links exits 2 and marks coverage provisional. Exit 0 means only that this
adapter could enumerate the recorded locations in the supported root lockfile.
Add `--format cyclonedx` to export the bounded inventory as
[CycloneDX 1.7 JSON](https://cyclonedx.org/docs/1.7/json/). The format does not
change exit codes. The BOM contains a commit and lockfile digest, opaque
references to each lockfile instance (including duplicate versions at different
locations), and explicit coverage: `incomplete` if records were skipped,
`unknown` otherwise. Package names and versions are still visible. Source
locations, URL text, dependency edges and registry identifiers are not emitted.
License and vulnerability checks, runtime scope, installed bytes, dependency
topology and non-npm ecosystems are not established by this export. G07 remains
open.

### G04/G05: Hosted synthetic snapshot scale regression

The repository test workflow runs `python3 -m tests.benchmark_snapshot` against
authored Git fixtures with 65, 1,025 and 1,537 tracked files. It verifies selection
counts and complete status within the configured static scope, confirms that
a capped run exits 2 with exactly 57 excluded files, and replays the monorepo
after dirty writes, a deletion and an untracked file. The pinned commit,
selection digest, counts, byte totals and coverage must match on replay.
Elapsed time is diagnostic, not a latency threshold. This does not test
checkpoint interruption/resumption, dependency-aware invalidation, runtime
behavior or production scale.

### G04: Deterministic metadata partitions

`python3 -m scanrepo.snapshot_delta REPO BEFORE_SHA AFTER_SHA --partitions`
adds a versioned work partition plan without changing the default delta schema.
Canonical UTF-8 paths go to one of 256 buckets by the first byte of SHA-256.
Only nonempty buckets are emitted; each digest covers sorted path, mode, Git
object ID and size rows. Insertions do not shift unrelated paths between
buckets. If either inventory is provisional, `changed_partition_ids` is null
and the command still exits 2. Equal metadata digests do not authorize reuse of
analysis, reports or evidence. Dependency invalidation, verified payload reuse
and interrupted/resumed audit are not implemented by this command.

`python3 -m scanrepo.snapshot_partition REPO COMMIT BUCKET INVENTORY_SHA256`
rechecks a planned nonempty partition for the pinned commit. It fails before
reporting a success if the inventory is provisional, the plan disagrees, a
blob is unavailable or does not match its Git identity, or budgets are exceeded
(1,024 files, 16 MiB per partition, 1 MiB per blob). It outputs counts and a
digest over canonical `[path, mode, Git object ID, size, content SHA-256]` rows,
not paths or source. The digest confirms only this local read; it is not a
signature, an analyzed report, a persisted checkpoint or permission to reuse
evidence across commits.
