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
param(
  [string]$Run = ''
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$release = Join-Path $root 'vendor/sing-box/release'
$tagsFile = Join-Path $release 'DEFAULT_BUILD_TAGS_WINDOWS'
if (-not (Test-Path $tagsFile)) { throw 'vendor/sing-box is missing - run tools/ci/fetch-singbox.ps1 first' }
$tags = (Get-Content $tagsFile -Raw).Trim()
$ldflags = (Get-Content (Join-Path $release 'LDFLAGS') -Raw).Trim()
if (-not (Get-Command gcc -ErrorAction SilentlyContinue)) { throw 'no gcc on PATH: gocore needs cgo (MinGW-w64)' }

$env:CGO_ENABLED = '1'
$common = @("-tags=$tags", "-ldflags=$ldflags")

Push-Location (Join-Path $root 'gocore')
try {
  & go version
  if (-not $Run) {
    & go vet @common .
    if ($LASTEXITCODE -ne 0) { throw "go vet failed (exit $LASTEXITCODE)" }
  }
  $test = @('test', '-count=1', '-timeout=15m') + $common
  if ($Run) { $test += "-run=$Run" }
  & go @test .
  if ($LASTEXITCODE -ne 0) { throw "go test failed (exit $LASTEXITCODE)" }
} finally {
  Pop-Location
}
