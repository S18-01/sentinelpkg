# Running SentinelPkg at registry scale

## What was added

| Capability | Command | Why it matters |
|---|---|---|
| Safe archive extraction | `scan pkg.tgz` / `batch dir/` | Distribution files are hostile input: zip-slip, absolute paths, symlinks, hard links and devices are refused; size, per-file and entry caps stop tar/zip bombs; nothing is written executable |
| Concurrent batch scanning | `batch dir/ --workers N` | Worker pool, results streamed as JSON lines, archives deduplicated by SHA-256 |
| Registry feed watcher | `watch --interval 60s` | Scans every new PyPI release from the newest-releases feed within one poll interval |
| Real-world corpus fetch | `fetch --ecosystem pypi\|npm --top N` | Pulls the most-downloaded packages, verifying PyPI sha256 / npm sha512 integrity and keeping downloads on registry hosts |
| SARIF | `scan --format sarif` | Findings land in GitHub code scanning next to the offending line |
| Signed attestation predicate | `attest results.jsonl` | "Every dependency was scanned and none was malicious" as an in-toto predicate for `cosign attest`; fails closed on any unscannable package |
| Reusable GitHub Action | `uses: S18-01/sentinelpkg@main` | Any repository can scan vendored packages in CI |

## Throughput (synthetic corpus, measured)

`go run ./tools/gencorpus gen --n 10000` then `sentinelpkg batch`, on a 2-vCPU Linux VM:

| Packages | Files | Duplicates deduped | Throughput | p50 | p95 | p99 |
|---|---|---|---|---|---|---|
| 10,000 (56 MB of .tgz) | 176,677 | 522 (5%) | ~195 packages/s | 7.7 ms | 27.7 ms | 35.6 ms |

At that rate two cores cover roughly 16 million package scans a day, far above
PyPI's and npm's combined daily upload volume, so a single small worker keeps
up with both feeds. CI re-runs a 2,000-package version of this on every push.

The corpus is synthetic (mutated copies of the defanged fixtures plus filler
files), so it measures speed and robustness to renaming and reformatting, not
real-world accuracy. Accuracy numbers on it are an artifact of how the corpus
was built and are not reported as results.

## Real-world false-positive run (your machine)

```powershell
powershell -ExecutionPolicy Bypass -File tools\realworld\run.ps1 -Top 1000
```

This downloads the 1,000 most-downloaded PyPI and npm packages and scans them.
They are legitimate, so every `malicious` verdict is a false positive to
investigate. Record the result here only after running it.

## Malicious samples

Real malware (for example the DataDog malicious-software-packages dataset) is
only handled inside a disposable VM. SentinelPkg never executes package code,
but extracted samples are still live malware and endpoint protection will
quarantine them on a normal workstation.
