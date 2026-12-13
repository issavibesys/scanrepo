# Repository Intelligence / Repository-inzicht

Read-only composite action, version 0.1. This is a GitHub Action, not a registered GitHub App. The existing scanrepo scanner is unchanged.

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
- symbols.json: Python AST declarations and other-language heuristic candidates.
- edges.json: imports, call candidates and model-inferred wiring.
- slices.json: slice results, failures, unresolved references.
- en/README.md and nl/README.md: bilingual inventory and coverage.
- en/slices/ and nl/slices/: detailed AI documentation where generated.
- en/architecture.md and nl/architecture.md: bounded cross-slice synthesis when available.

The master prompt is in .github/actions/repository-intelligence/PROMPT.md. It requires functions, contracts, end-to-end flows, dependencies, readiness, change impact, alternatives, risk, acceptance criteria and rollback considerations.

## Limitations / Beperkingen

Static inventory covers tracked entries only. Binary, oversized, sensitive and policy-excluded files are explicitly recorded. No runtime tests of target code are executed. Python AST is supported; other languages use incomplete heuristics. Calls are candidates, not a resolved call graph. AI coverage is limited by request cap, slice size and synthesis input size; no resume or hierarchical cross-file resolver yet. The strict require_complete gate measures processing, not semantic or runtime correctness, and intentionally fails for exclusions or unresolved symbols. Never treat missing static references as proof of dead code. Full live provider validation remains required.

## Local validation

```bash
python3 -m unittest discover -s tests -p test_repository_intelligence.py -v
RUNNER_TEMP="$(mktemp -d)" AUDIT_MODE=static python3 .github/actions/repository-intelligence/audit.py
```
