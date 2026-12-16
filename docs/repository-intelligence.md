# Repository Intelligence / Repository-inzicht

Read-only composite action, production-hardening development branch (not yet a production release). This is a GitHub Action, not a registered GitHub App. The existing scanrepo scanner is unchanged.

## Run / Uitvoeren

After merge: Actions > Repository Intelligence > Run workflow (default branch).
Static is the default: no AI API requests and no repository code execution. Reports are uploaded as artifacts for seven days. The test workflow runs unit tests and a static smoke test without secrets.

## Use from other repositories / Centraal hergebruik

Copy the caller workflow at .github/workflows/repository-intelligence.yml into the target repository. Replace the local action reference with:

```yaml
uses: issavibesys/scanrepo/.github/actions/repository-intelligence@VERIFIED_FULL_COMMIT_SHA
```

Replace the placeholder with a reviewed full commit SHA after merge. Keep the target checkout, manual dispatch, contents: read, default-branch guard, and artifact upload. No changes are needed to the application itself.

## Optional AI / Optionele AI

Settings > Secrets and variables > Actions:

| Name | Type | Value |
|---|---|---|
| AUDIT_API_KEY | Secret | Approved provider API key |
| AUDIT_API_URL | Variable | HTTPS API base URL, e.g. https://api.openai.com/v1 |
| AUDIT_MODEL | Variable | Provider-supported chat-completions model |
| AUDIT_EXCLUDE | Variable | Optional comma-separated glob patterns |

Explicitly select ai only if source-code disclosure to the configured provider is approved. The request cap (default 40) is not a monetary limit. Use provider-side spending limits. Never commit secrets. Secret detection is heuristic, not a DLP guarantee. Reports may contain sensitive architectural information and untrusted model text; control access and review before sharing.

## Output / Uitvoer

- manifest.json: snapshot commit, coverage, request usage, processing gate and verification flags.
- inventory.json: tracked files, exclusions and processing status.
  For accepted source rows in `inventory.json`, `blob_sha256` hashes the bytes read from
  the reported Git object. Excluded and unreadable rows have no source digest.
- symbols.json: Python AST declarations and other-language heuristic candidates.
- edges.json: imports, call candidates and model-inferred wiring.
- slices.json: slice results, failures, unresolved references.
- python-graph.json: unique Python module/import/call candidates, ambiguity and graph-budget exclusions; inferred, not proof of binding. Multiple top-level declarations of the same symbol in a uniquely named module are recorded as unresolved (`ambiguous_symbol`), not silently replaced by the last declaration.
- dependencies.json: declared dependency names/scopes from package.json, pyproject.toml and requirements files; no resolved versions or transitive SBOM.
- checksums.json: SHA-256 digest of every report file; integrity check, not a signature.
- en/README.md and nl/README.md: bilingual inventory and coverage.
- en/slices/ and nl/slices/: detailed AI documentation where generated.
- en/architecture.md and nl/architecture.md: bounded cross-slice synthesis when available.

The master prompt is in .github/actions/repository-intelligence/PROMPT.md. It requires functions, contracts, end-to-end flows, dependencies, readiness, change impact, alternatives, risk, acceptance criteria and rollback considerations.

## Limitations / Beperkingen

Static inventory covers tracked entries only. Binary, oversized, sensitive and policy-excluded files are explicitly recorded. No runtime tests of target code are executed. Python AST and conservative cross-file import/alias candidates are supported; other languages use incomplete heuristics. Calls are candidates, not a resolved call graph. Static content is capped at 64 MB and Python graph source at 16 MB; omissions are recorded. Provider authorization, bad request, missing endpoint and rate-limit errors stop further requests for the run. AI edge claims are preserved as unverified, never upgraded to observed facts. AI coverage is limited by request cap, slice size and synthesis input size; no resume or hierarchical cross-file resolver yet. The strict require_complete gate measures processing, not semantic or runtime correctness, and intentionally fails for exclusions or unresolved symbols. Never treat missing static references as proof of dead code. Full live provider validation remains required.

## Local validation

```bash
python3 -m unittest discover -s tests -p test_repository_intelligence.py -v
RUNNER_TEMP="$(mktemp -d)" AUDIT_MODE=static python3 .github/actions/repository-intelligence/audit.py
```

## Verify an artifact / Verifieer een rapport

```bash
python3 .github/actions/repository-intelligence/verify_report.py /path/to/report --commit FULL_EXPECTED_COMMIT_SHA
```

This detects missing/extra/tampered files, inconsistent coverage and incomplete bilingual pairs. It cannot authenticate the producer: a malicious producer could recompute hashes. Review AI text as untrusted and do not execute commands from reports. See `docs/production-readiness.md` for release gates.

## Cargo declaration graph (static, experimental)

`cargo-graph.json` adds a commit-bound graph of declared path dependencies from processed Cargo.toml files, including dependency aliases, dev/build/target scopes, and workspace inheritance candidates. The graph is included in the existing checksum index; it does not change the default scanner CLI or MCP. Cargo manifest input has a separate 4 MB graph budget and omissions remain explicit. Consult inventory.json for all exclusions. Registry and Git dependencies are names only; dependency URLs are not copied. No Cargo commands, feature evaluation, patch resolution, lockfile resolution or target code execution. Workspace membership and runtime call paths are not established. Missing target manifests are unresolved, not proof of missing code. This is additive evidence toward issue #3, not closure or a production readiness claim.
