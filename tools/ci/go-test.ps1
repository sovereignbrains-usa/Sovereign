# gocore's Go tests (gocore/*_test.go), built the way sovereign-gocore.dll is
# (src/service/CMakeLists.txt): the pinned sing-box's Windows build tags and
# linker flags, read from vendor/sing-box, and cgo on - main.go's //export
# needs it, so a MinGW-w64 gcc must be on PATH.
#
# ctest never runs these: it drives the C++ side against a stub DLL. These
# start real sing-box boxes on loopback - the smart race, sov-auto, the DNS
# guard, the flows tracker - so a change there is caught here, not on a
# user's machine. Tests that need a live server (SOVEREIGN_PROBE_CONFIG) skip.
#
#   pwsh tools/ci/go-test.ps1                  # go vet, then every test
#   pwsh tools/ci/go-test.ps1 -Run TestSmart   # only the matching tests
#   pwsh tools/ci/go-test.ps1 -Race            # every test under the race detector
param(
  [string]$Run = '',
  [switch]$Race
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$release = Join-Path $root 'vendor/sing-box/release'
$tagsFile = Join-Path $release 'DEFAULT_BUILD_TAGS_WINDOWS'
if (-not (Test-Path $tagsFile)) { throw 'vendor/sing-box is missing - run tools/ci/fetch-singbox.ps1 first' }
$tags = (Get-Content $tagsFile -Raw).Trim()
$ldflags = (Get-Content (Join-Path $release 'LDFLAGS') -Raw).Trim()
if (-not (Get-Command gcc -ErrorAction SilentlyContinue)) { throw 'no gcc on PATH: gocore needs cgo (MinGW-w64)' }
# The Go release upstream builds the pinned sing-box with, as the DLL is
# built: the go command fetches it whatever Go is on PATH.
$workflow = Join-Path $root 'vendor/sing-box/.github/workflows/build.yml'
$goVersions = @(Select-String -Path $workflow -Pattern '^\s*go-version:\s*(\S+)' |
  ForEach-Object { $_.Matches[0].Groups[1].Value } | Sort-Object -Unique)
if ($goVersions.Count -ne 1 -or $goVersions[0] -notmatch '^\d+\.\d+\.\d+$') {
  throw "${workflow}: expected one exact go-version, got '$($goVersions -join ', ')'"
}
$env:GOTOOLCHAIN = "go$($goVersions[0])"

$env:CGO_ENABLED = '1'
$common = @("-tags=$tags", "-ldflags=$ldflags")

Push-Location (Join-Path $root 'gocore')
try {
  & go version
  if (-not $Run -and -not $Race) {
    & go vet @common .
    if ($LASTEXITCODE -ne 0) { throw "go vet failed (exit $LASTEXITCODE)" }
  }
  $test = @('test', '-count=1', '-timeout=15m') + $common
  if ($Run) { $test += "-run=$Run" }
  if ($Race) { $test += '-race' }
  & go @test .
  if ($LASTEXITCODE -ne 0) { throw "go test failed (exit $LASTEXITCODE)" }
} finally {
  Pop-Location
}
