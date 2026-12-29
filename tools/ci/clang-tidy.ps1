# clang-tidy (.clang-tidy) over every C++ source of the project, several at a
# time. The list is git's, not one kept by hand: a hand-written one had missed
# nine files of src/tray and seven tests by 29.12.2026. A source CMake doesn't
# compile has no flags to be read with, and that is an error too: nothing
# builds it.
#
#   pwsh tools/ci/clang-tidy.ps1                     # everything
#   pwsh tools/ci/clang-tidy.ps1 src/tray/lan.cpp    # only these
[CmdletBinding(PositionalBinding = $false)]
param(
  [Parameter(Position = 0, ValueFromRemainingArguments)][string[]]$Files = @(),
  [string]$Build = 'build/ci',
  [string]$ClangTidy = 'clang-tidy',
  [int]$Jobs = [Environment]::ProcessorCount
)
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Push-Location $root
try {
  $database = Join-Path $Build 'compile_commands.json'
  if (-not (Test-Path $database)) { throw "$database is missing - configure first (cmake --preset ci)" }
  $tracked = @(git ls-files '*.cpp')
  if ($LASTEXITCODE -ne 0 -or $tracked.Count -eq 0) { throw "git lists no sources (exit $LASTEXITCODE)" }
  $prefix = ($root -replace '\\', '/').TrimEnd('/') + '/'
  $compiled = @{}
  foreach ($entry in (Get-Content $database -Raw | ConvertFrom-Json)) {
    $path = $entry.file -replace '\\', '/'
    if ($path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { $compiled[$path.Substring($prefix.Length)] = $true }
  }
  $orphans = @($tracked | Where-Object { -not $compiled.ContainsKey($_) })
  if ($orphans.Count) { throw "in the repository, but nothing builds them: $($orphans -join ', ')" }

  $wanted = if ($Files.Count) { @($Files | ForEach-Object { $_ -replace '\\', '/' }) } else { $tracked }
  $unknown = @($wanted | Where-Object { -not $compiled.ContainsKey($_) })
  if ($unknown.Count) { throw "not sources of this project: $($unknown -join ', ')" }

  # The big ones first, or one of them ends alone long after the rest.
  $queue = [System.Collections.Generic.Queue[string]]::new()
  $wanted | Sort-Object { (Get-Item -LiteralPath $_).Length } -Descending | ForEach-Object { $queue.Enqueue($_) }

  $work = Join-Path ([IO.Path]::GetTempPath()) "sovereign-tidy-$PID"
  New-Item -ItemType Directory -Force $work | Out-Null
  $running = [System.Collections.Generic.List[object]]::new()
  $failed = [System.Collections.Generic.List[string]]::new()
  $done = 0
  try {
    while ($queue.Count -or $running.Count) {
      while ($queue.Count -and $running.Count -lt $Jobs) {
        $file = $queue.Dequeue()
        $log = Join-Path $work (($file -replace '/', '_') + '.log')
        $process = Start-Process $ClangTidy -ArgumentList '-p', $Build, '--quiet', $file -PassThru -NoNewWindow `
          -RedirectStandardOutput $log -RedirectStandardError "$log.err"
        $null = $process.Handle  # without it the exit code is lost in Windows PowerShell
        $running.Add([pscustomobject]@{ File = $file; Log = $log; Process = $process })
      }
      Start-Sleep -Milliseconds 100
      foreach ($one in @($running | Where-Object { $_.Process.HasExited })) {
        [void]$running.Remove($one)
        $done++
        if ($one.Process.ExitCode -eq 0) { continue }
        $failed.Add($one.File)
        Write-Host "== $($one.File) (exit $($one.Process.ExitCode))"
        Get-Content $one.Log, "$($one.Log).err" | Write-Host
      }
    }
  } finally {
    foreach ($one in $running) { Stop-Process -Id $one.Process.Id -Force -ErrorAction SilentlyContinue }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
  }
  if ($failed.Count) { throw "clang-tidy: $($failed.Count) of $done files have something to say: $($failed -join ', ')" }
  Write-Host "clang-tidy: $done files, nothing to say"
} finally {
  Pop-Location
}
