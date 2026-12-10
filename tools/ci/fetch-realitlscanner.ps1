<#
.SYNOPSIS
  Fetches the pinned RealiTLScanner into vendor/realitlscanner, and checks it is the pinned build.

.DESCRIPTION
  RealiTLScanner (github.com/XTLS/RealiTLScanner, MPL-2.0) is XTLS's own tool for finding a
  REALITY target: TLS 1.3 + h2 sites next to a server. The tray runs it when "Свой сервер" puts
  REALITY on (src/tray/sni_scan.h); the installer ships it as realitlscanner.exe.
  tools/codegen/realitlscanner.version names the release on line 1 and the sha256 of its
  RealiTLScanner-windows-64.exe on line 2: a release's file can be replaced by whoever holds the
  upstream repository, the hash can't. Nothing is fetched when the file there already matches.

.EXAMPLE
  pwsh tools/ci/fetch-realitlscanner.ps1
#>
param([string]$Dest = 'vendor/realitlscanner')
$ErrorActionPreference = 'Stop'

$lines = @(Get-Content (Join-Path $PSScriptRoot '../codegen/realitlscanner.version'))
$tag = $lines[0].Trim()
$hash = if ($lines.Count -gt 1) { $lines[1].Trim().ToLower() } else { '' }
if ($tag -notmatch '^v\d+\.\d+\.\d+$') { throw "tools/codegen/realitlscanner.version: line 1 must be a vX.Y.Z tag, got '$tag'" }
if ($hash -notmatch '^[0-9a-f]{64}$') { throw "tools/codegen/realitlscanner.version: line 2 must be the exe's sha256, got '$hash'" }

New-Item -ItemType Directory -Force -Path $Dest | Out-Null
$exe = Join-Path $Dest 'realitlscanner.exe'
if ((Test-Path $exe) -and (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower() -eq $hash) {
  Write-Host "RealiTLScanner $tag already in $Dest"
  return
}
$part = "$exe.part"
$url = "https://github.com/XTLS/RealiTLScanner/releases/download/$tag/RealiTLScanner-windows-64.exe"
curl.exe -fsSL --retry 5 --retry-all-errors --retry-delay 5 --connect-timeout 20 -o $part $url
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $part)) { throw "RealiTLScanner $tag download failed (curl exit $LASTEXITCODE)" }
$actual = (Get-FileHash $part -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $hash) {
  Remove-Item $part -Force
  throw "RealiTLScanner $tag sha256 mismatch: expected $hash, got $actual"
}
Move-Item $part $exe -Force
Write-Host "RealiTLScanner $tag ($hash)"
