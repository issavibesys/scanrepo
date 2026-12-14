# Offline Python wheel acceptance probe

Run `python3 -m tests.verify_wheel_distribution` from the source checkout
with Python 3.11 or newer, Git, pip, setuptools 68 or newer, and wheel
already installed in the invoking environment. The probe does not fetch
build or runtime dependencies. It copies only packaging inputs, builds
the wheel in two independent temporary directories with a fixed
`SOURCE_DATE_EPOCH`, and requires byte-identical output. It then installs
one wheel in a separate temporary environment and runs the installed CLI
and MCP stdio scripts outside the source checkout against a two-file
authored Git repository. The tests require the same commit, source
selection and stable JSON report. The probe repeats the scan with one
check explicitly skipped and requires matching provisional reports, CLI
exit 2, MCP `isError`, and a successful ping on the same connection.

Save the printed tool versions, SHA-256 and size with any tested release
candidate. This verifies reproducibility within a given toolchain and
one offline installation. It is not a cross-runner reproducibility
claim, authenticated provenance, a signed artifact or a package release.

The separate Linux CI job `Offline wheel acceptance` runs this probe on
pull requests and main updates affecting packaging or scanner inputs. The
bootstrap step contacts public PyPI only to install the four approved
build tools listed in `tests/wheel-ci-requirements.txt`, with exact version
and wheel hashes. The probe then runs without a package index. CI records
the digest and tool versions in the job log; it does not upload, publish,
sign, or deploy a package. A passing job covers one runner environment;
comparing checksums across independent toolchains is separate work.
