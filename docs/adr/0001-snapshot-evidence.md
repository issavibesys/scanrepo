# ADR 0001: One immutable snapshot, separate evidence and conclusions

Status: proposed (#2, #3, #10). This ADR records a migration, not certification.

## Context and decision

The legacy scanner walks the filesystem, then uses Git metadata and optional
external evidence. The bilingual Action inventories a Git tree and analyzes
its blobs. They can look at different bytes for the same nominal revision.
Keep both surfaces while migrating to one caller-selected Git commit,
canonical repository-relative paths, bounded regular blobs and byte digests.
Dirty and non-Git observations must remain explicitly unbound; never
label them as version-matched merely because a checkout has a HEAD.

Separate four layers:

1. **Target snapshot.** Use a full SHA in a local provisioned Git object store.
   Record the commit, relative paths, Git object/type, SHA-256 of analyzed bytes,
   size, exclusions and collection limits. No checkout filters or target code
   are needed for a blob read. Missing data remains unknown.
2. **Normalized evidence and graph.** Version a common record containing producer
   name/version, tool integrity/config digest, static mode, capability and
   observation type, commit, file, SHA-256 and coordinates where available.
   Graph nodes and edges use stable identities. Keep unresolved, ambiguous
   and truncated states. Claims without locators may be retained as leads.
3. **Policy.** Source binding checks the cited bytes and line range, not what the
   producer did or whether a finding is correct. Keep producer-reported,
   snapshot-bound and independently corroborated as separate states, along
   with failure reasons. A digest is not a signature. AI output stays a
   hypothesis unless corroborated. Class A runtime evidence remains refused.
4. **Delivery.** Reuse the same graph/evidence to render CLI/MCP reports and
   bilingual Action artifacts. Do not mix scores from separate scans or
   identify missing coverage as a clean bill of health.

## First implementation boundary

`scanrepo/source_binding.py` introduces a standalone internal primitive. It
compares a supplied source locator to the caller's full commit and checks
the tracked Git blob's bytes, documented text limits and 1-based inclusive
line range. It does not expose source text or execute the target. It is not
a replacement for runner/process isolation or the existing evidence policy.
[Schema 2 advisory input](advisory-evidence-v2.md) makes these distinctions
visible in the existing evidence report without changing claim verdicts or
scores. It checks citations to an exact HEAD commit, not whether the legacy
scanner analyzed the committed bytes. The CLI and MCP still use the
working-tree engine, legacy v1 remains unchanged, and the Action does not
ingest advisory v2. Normalized reporting never upgrades a schema v1 record
to bound or verified.

## Shared Git object reader

The Action inventory and advisory citation binding now use
`scanrepo/git_snapshot.py` for exact commit selection, regular tracked object
metadata and bounded individual blob reads. The Action adds a digest of the
source bytes it actually accepted to the corresponding inventory row. An
authored dirty-worktree fixture confirms that its digest and the CLI advisory
citation check refer to the committed file; an untracked file is not included.
The opt-in offline profile runs the legacy checks on the shared Git sources
without checkout or materialization; see [snapshot mode](../snapshot-mode.md).
The default legacy scan still reads the working tree. A shared commit and
selected source digests do not imply identical parser findings or coverage.
Git tree metadata now has byte and entry limits, but whole-run Python work,
evidence intake and overall runner bounds remain separate work.

## REA adapter direction

REA is optional and complementary. Compare its published static JavaScript
graph on authored fixtures with ground truth and a pinned parser. Consume a
small versioned projection only after the actual published CLI envelope has
been checked against the pinned registry artifact. Start with modules and
static imports; expand to entrypoints, IPC, worker and source-map facts only as
fixtures verify each capability. Preserve ambiguity. Do not run native,
runtime, attach or capture modes. Keep the existing Electron converter
separate until its input and semantics are verified against actual output.

## Remaining release-gate work

| Issue | Still required |
|---|---|
| #2 | Both engines read one bound snapshot; normalize and wire producer evidence to policy/CLI/MCP; prove legacy compatibility and offline/no-execution boundaries. |
| #3 | Measured parser and graph coverage by supported language, exact and unresolved edges, end-to-end traces. |
| #4 | Versioned provider/data policy, isolation and redaction, offline guarantees and explicitly authorized live contract evidence. |
| #5 | Resumable stores and bounded queues with exact resume/invalidation and benchmark evidence. |
| #6 | Ground truth metrics, compatibility, signed reproducible artifacts, exact release SHA CI and rollback. |
| #7–#9 | Evidence-backed readiness, resolved SBOM/licensing, and reusable delivery plus operational drills. |

Releasing now is not an alternative. Replacing the scanner with REA is also
rejected: REA does not own ScanRepo's policy or production gates.
