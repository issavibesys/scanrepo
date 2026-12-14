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
