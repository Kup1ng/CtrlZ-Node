# Verifies this copy of shared against its CHECKSUMS, and against the Panel copy
# when the two repositories sit side by side. No logic here.
$ErrorActionPreference = 'Stop'
$here = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$panel = Join-Path (Split-Path $here -Parent) 'Ctrl Z Panel\shared'
if (Test-Path $panel) {
    & go -C $panel run ./cmd/sharedtool verify $panel (Join-Path $here 'shared')
} else {
    & go -C (Join-Path $here 'shared') run ./cmd/sharedtool verify (Join-Path $here 'shared')
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
# CHECKSUMS only says the files are the ones that were synced. A generated
# vector file that was not regenerated passes that, so it is compared with a
# fresh run of its generator as well (SC 8a.10). One copy is enough: the
# verify above holds the other one to it.
& go -C (Join-Path $here 'shared') run ./cmd/sharedtool failover-vectors --check (Join-Path $here 'shared\vectors\zone-failover.json')
exit $LASTEXITCODE
