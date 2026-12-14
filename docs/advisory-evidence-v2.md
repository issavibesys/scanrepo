# Schema 2: advisory evidence and source citations

Use the existing out-of-repository evidence directory with
`scan-repo <local-repo> --no-external --evidence <evidence-dir> --format json`.
A v2 record contributes only to separate advisory totals. It cannot change a
claim, finding, confidence, or risk score. There is no independent verification
or signature check. Legacy schema 1 still follows its original policy and
counts; mixing formats does not promote legacy records to schema 2.

## JSON input fields

| Field | Accepted values |
|---|---|
| `schema` | Integer 2 |
| `mode` | `static`; no runtime inputs or commands |
| `producer` | Object with `name`, `version`, `config_sha256`, and `tool_sha256`. Names: `rea`, `semgrep`, `manual`, `agent`. Version is a 1–64 character ASCII token (letters, digits, dot, plus, underscore or hyphen; starts alphanumeric). Digests are lowercase SHA-256; only manual and agent inputs can leave the tool digest null. IDs are producer-declared, not authenticated. |
| `class` | `B`, `C`, or `D` for REA/Semgrep; `C` or `D` for manual; `D` for agents. Class A is refused. |
| `target_commit` | Exact full lowercase Git SHA matching the caller's selected commit, not a prefix or ref. For the existing CLI ingest this is the target's observed HEAD. |
| `type` | `claim`, `finding`, or `relationship` |
| `observation` | Nonblank text, at most 4,000 characters; not copied to results, notes, or findings. |
| `source` | Null for a producer-reported advisory, or an object with `path`, `blob_sha256`, `start_line` and `end_line`. The latter must locate a bounded regular tracked UTF-8 blob with the claimed digest; line numbers are 1-based inclusive and LF-delimited. |

Unknown fields are rejected, including a producer asserting `verified`.
An invalid citation is rejected, not downgraded into an unlocated advisory.
`snapshot-bound` means the cited bytes and lines match the selected commit.
It does **not** mean the scanned working tree matches HEAD, the named tool
actually ran, or the user's requirement was met.

Under the claim step, `data.evidence.schema_2_advisory` reports
`producer-reported`, `snapshot-bound`, `rejected`, and `not_checked`.
The first 32 v2 records offered for validation after existing input limits are
checked; skipped v2 records at that stage increment `not_checked`. The
upstream v1 evidence file/directory parser retains its existing overall limits
and validation behavior; this is not comprehensive untrusted-input isolation.
The bilingual Action does not yet ingest this format.


## Offline snapshot intake

With `--snapshot-commit`, evidence comes from a caller-owned local directory
outside the checkout. The bounded loader requires directory-descriptor and
no-follow support (verified on Linux; without it evidence is marked unchecked).
The directory and its parents must be under the caller's control; this is
not isolation from an adversary who can replace parent directories.

Limits: 128 directory entries, 1 MiB per file, 8 MiB total, 256 records,
32 JSON nesting levels, and 32 advisory validations within the scan's
remaining time. JSON and LF-delimited JSONL must be UTF-8. Duplicate keys,
non-finite numbers, symlinks, nonregular input and oversized or malformed
batches cause the advisory batch to be `not_checked`, not partly accepted.
The scan can still describe its own source analysis separately. Observation
text and evidence filenames are not emitted by this loader. A batch that
parses is not thereby valid: each record still goes through schema and
source-binding checks, and schema 1 cannot affect snapshot verdicts.
The legacy worktree intake remains unchanged.
