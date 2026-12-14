# REA 6.8.0 static fixture contract

Status: measured on one authored fixture; not a production adapter or a
runtime verification. Refs #3 and #10.

## Provenance and scope

- [Official npm registry metadata](https://registry.npmjs.org/rea-agents/6.8.0);
  [official tag](https://github.com/morluto/rea/tree/rea-agents-6.8.0) is commit
  `160d821ac9a0310afcb8d1fc427862dd6508add5`.
- The downloaded tarball matched the SHA-512 SRI in
  [the fixture contract](../tests/fixtures/rea-static/expected.json).
  Both npm registry signatures verified against the npm registry public key.
  The decoded SLSA statement names the same digest and source commit; the
  Sigstore/DSSE chain was **not** independently verified.
- Tested with Node 24.24.0 on Linux. Installation was in a disposable tools
  directory outside the fixture with lifecycle scripts disabled. The static
  command only read the authored fixture; no user repository, API secrets,
  live services, native analysis or execution of the target was needed.
  This is not a verified egress sandbox or a committed transitive lock.

## Replay the fixture check

Provision only the pinned release in an isolated tools directory, checking
the registry integrity pin before use. Copy **only** `index.js`, `greet.js`
and `package.json` from `tests/fixtures/rea-static` to an empty fixture
directory. With no credentials, capped resource usage and no network at
analysis time, run the preprovisioned CLI:

```sh
/path/to/tools/node_modules/.bin/rea analyze-javascript-application /path/to/fixture --json > /tmp/rea-output.json
python3 -m tests.rea_fixture_contract /tmp/rea-output.json
```

We tested the direct Evidence envelope, not `--full`, which uses a wrapper.
The [tagged graph contract](https://github.com/morluto/rea/blob/rea-agents-6.8.0/docs/javascript-application-graph.md)
and measured response place the graph under `normalized_result.graph`.
The fixture found a resolved import from `index.js` to `greet.js` and retained
one missing import as `not-found`, with no invented destination. Both cite
the measured source SHA-256 and report static inference. There are also
separate semantic import edges: counting both layers as separate syntax
imports would double-count the fixture. The checker reports two syntax
imports (one unresolved).

Do not treat graph coverage marked complete by REA as application
completeness. The fixture says nothing about runtime, TS/JSX frameworks,
IPC, worker behavior, binaries or actual package/client performance. Verified
transitive lockfiles, signed provenance, isolation and integration with the
ScanRepo evidence boundary remain separate work.
