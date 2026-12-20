# Real-world false-positive run on your own machine (needs internet).
# Downloads the most popular PyPI and npm packages (digest-verified, never installed)
# and scans them. These are legitimate packages: every "malicious" verdict is a
# false positive to investigate, which is exactly what this measures.
#
#   cd sentinelpkg; powershell -ExecutionPolicy Bypass -File tools\realworld\run.ps1 -Top 1000
param([int]$Top = 1000)
$ErrorActionPreference = "Stop"
go build -o sentinelpkg.exe ./cmd/sentinelpkg
New-Item -ItemType Directory -Force results | Out-Null
.\sentinelpkg.exe fetch --ecosystem pypi --top $Top --out data\pypi-top
.\sentinelpkg.exe fetch --ecosystem npm  --top $Top --out data\npm-top
.\sentinelpkg.exe batch data\pypi-top --out results\pypi-top.jsonl --summary results\pypi-top-summary.json
.\sentinelpkg.exe batch data\npm-top  --out results\npm-top.jsonl  --summary results\npm-top-summary.json
Write-Host "`nSummaries (malicious = false positives on popular packages):"
Get-Content results\pypi-top-summary.json, results\npm-top-summary.json
