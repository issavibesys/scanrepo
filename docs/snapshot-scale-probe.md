# Offline snapshot scale probe

Run `python3 -m tests.benchmark_snapshot` from the source checkout. The probe
generates three temporary Git repositories, then invokes the actual ScanRepo
CLI by exact commit. No external service, provider, or target execution is
needed. The temporary repositories are deleted on exit.

| Fixture | Shape | Expected tracked files |
| --- | --- | ---: |
| Small | One unit, 64 Python modules | 65 |
| Large | One unit, 1,024 Python modules | 1,025 |
| Monorepo | Twelve units, 128 modules each | 1,537 |

Output includes toolchain versions, elapsed wall time, selected files and
bytes, source selection digest, and coverage and exit status. Missing
coverage or a wrong count fails the probe. For the small fixture a second
scan caps selection at eight files and requires exit 2, provisional results
and exactly 57 excluded files. The reported Git commit may change between
runs because fixture commits have timestamps; the selected bytes are fixed.

These measurements are a synthetic baseline, not a latency or memory SLA,
proof of interruption and resume, or broader language/framework coverage.
The probe limits its own waiting time, not the process budget of a deployed
scanner. Run under comparable conditions before comparing elapsed times.
