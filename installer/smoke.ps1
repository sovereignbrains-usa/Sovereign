<#
.SYNOPSIS
  Installs Sovereign with the given installer the way the updater does
  (silently, elevated), checks the result, runs the same installer again as
  an update, uninstalls, checks nothing is left. Needs admin (CI runners are).

.EXAMPLE
  pwsh installer/smoke.ps1 -Installer out/Sovereign-Setup-0.2.0.exe
#>
param([Parameter(Mandatory)][string]$Installer)
$ErrorActionPreference = 'Stop'
$app = Join-Path $env:ProgramFiles 'Sovereign'
$data = Join-Path $env:ProgramData 'Sovereign'
$failures = 0

function Expect([bool]$ok, [string]$what) {
  if ($ok) { Write-Host "  ok   $what" } else { Write-Host "  FAIL $what"; $script:failures++ }
}

function Send-PipeCommand([string]$json) {
  $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'sovereign-control', [System.IO.Pipes.PipeDirection]::InOut)
  try {
    $pipe.Connect(10000)
    $request = [System.Text.Encoding]::UTF8.GetBytes($json)
    $pipe.Write($request, 0, $request.Length)
    $pipe.Flush()
    $buffer = New-Object byte[] 65536
    $read = $pipe.Read($buffer, 0, $buffer.Length)
    return [System.Text.Encoding]::UTF8.GetString($buffer, 0, $read)
  } finally {
    $pipe.Dispose()
  }
}

function Run-Setup([string]$file, [string]$arguments) {
  $process = Start-Process -FilePath $file -ArgumentList $arguments -PassThru -Wait
  return $process.ExitCode
}

function Check-Installed([string]$when) {
  Write-Host "== installed ($when)"
  foreach ($file in 'sovereign-core.exe', 'sovereign-gocore.dll', 'wintun.dll', 'libcronet.dll', 'sovereign-tray.exe', 'unins000.exe') {
    Expect (Test-Path (Join-Path $app $file)) "$file in Program Files"
  }
  # 0.6.66 shipped XTLS's RealiTLScanner beside the tray; the tray scans by itself since 0.6.67.
  Expect (-not (Test-Path (Join-Path $app 'realitlscanner.exe'))) 'no realitlscanner.exe in Program Files'
  $service = Get-Service SovereignCore -ErrorAction SilentlyContinue
  Expect ($null -ne $service) 'the service is registered'
  if ($service) {
    Expect ($service.StartType -eq 'Automatic') 'it starts with Windows'
    Expect ($service.Status -eq 'Running') 'it runs'
  }
  $pong = ''
  try { $pong = Send-PipeCommand '{"cmd":"box_ping"}' } catch { Write-Host "  pipe: $_" }
  Expect ($pong -match 'box_pong') "the core answers over the pipe ($pong)"
  # The kill switch: off, and the filtering engine reachable (nothing is
  # blocked here - the runner's own connections would go too).
  $kill = ''
  try { $kill = Send-PipeCommand '{"cmd":"kill_switch","enabled":false}' } catch { Write-Host "  pipe: $_" }
  Expect ($kill -match '"active":false') "the kill switch is off ($kill)"
  # The local network's lock with the VPN off: a client's that ends right after
  # asking, and it goes with the client - nobody told the service to let go.
  $client = "function Send-PipeCommand {${function:Send-PipeCommand}}`nSend-PipeCommand '{`"cmd`":`"kill_switch`",`"enabled`":false,`"lan_guard`":true}'"
  $lock = & (Get-Process -Id $PID).Path -NoProfile -NonInteractive -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($client)))
  Expect ("$lock" -match '"lan_guard":true') "the local network's lock is up ($lock)"
  $stats = ''
  foreach ($attempt in 1..20) {
    try { $stats = Send-PipeCommand '{"cmd":"box_stats"}' } catch { Write-Host "  pipe: $_" }
    if ($stats -match '"lan_guard":false') { break }
    Start-Sleep -Milliseconds 500
  }
  Expect ($stats -match '"lan_guard":false') 'it went with the client that asked'
  $unblock = Start-Process -FilePath (Join-Path $app 'sovereign-core.exe') -ArgumentList '--unblock' -PassThru -Wait -WindowStyle Hidden
  Expect ($unblock.ExitCode -eq 0) '--unblock opens the filtering engine'
  $shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Sovereign.lnk'
  Expect (Test-Path $shortcut) 'a Start menu shortcut'
  # The service's folder (src/service/data_folder.h): SYSTEM's and administrators', and nobody else's.
  $acl = Get-Acl $data
  $who = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
  Expect ($acl.AreAccessRulesProtected -and "$who" -eq 'S-1-5-18 S-1-5-32-544') "the data folder is closed to other users ($($acl.Sddl))"
}

# LocalService stands in for another user: any of them may make a folder in ProgramData.
function Give-Away([string]$path) {
  icacls $path /setowner '*S-1-5-19' /T /Q | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "icacls /setowner on ${path}: $LASTEXITCODE" }
}

# The folder made by another user before Sovereign came: moved aside whole.
New-Item -ItemType Directory -Path $data -Force | Out-Null
Set-Content -Path (Join-Path $data 'planted.txt') -Value 'planted'
Give-Away $data

Write-Host "== install $Installer"
Expect ((Run-Setup $Installer '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=setup-install.log') -eq 0) 'setup exit code 0'
Check-Installed 'first install'
Expect (-not (Test-Path (Join-Path $data 'planted.txt'))) "another user's data folder isn't taken as ours"
Expect (Test-Path "$data.not-ours-1\planted.txt") 'it is beside, whole'

# What an older version left open: another user's file goes, ours stays.
foreach ($name in 'planted.txt', 'ours.txt') { Set-Content -Path (Join-Path $data $name) -Value $name }
icacls (Join-Path $data 'ours.txt') /setowner '*S-1-5-32-544' /Q | Out-Null
Give-Away (Join-Path $data 'planted.txt')
icacls $data /inheritance:e /Q | Out-Null

# What the tray's updater runs; the running service and tray must be stopped
# and brought back by the installer itself.
Write-Host "== update over a running install"
Expect ((Run-Setup $Installer '/SILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /LOG=setup-update.log') -eq 0) 'setup exit code 0'
Check-Installed 'after the update'
Expect (-not (Test-Path (Join-Path $data 'planted.txt'))) "another user's file in the data folder is gone"
Expect (Test-Path (Join-Path $data 'ours.txt')) 'ours is there'

# Other users' autostart (sovereign.iss, DeleteAutostarts): LocalService's and
# NetworkService's hives stand in for them - always loaded on the runner. Ours
# (with Task Manager's mark) must go, a foreign value of the same name stay.
$runKey = 'Software\Microsoft\Windows\CurrentVersion\Run'
$approvedKey = 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'
$ours = "Registry::HKEY_USERS\S-1-5-19\$runKey"
$oursApproved = "Registry::HKEY_USERS\S-1-5-19\$approvedKey"
$foreign = "Registry::HKEY_USERS\S-1-5-20\$runKey"
# Not New-Item -Force on a key that exists: that empties it.
foreach ($key in $ours, $oursApproved, $foreign) { if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null } }
New-ItemProperty -Path $ours -Name Sovereign -Value "`"$app\sovereign-tray.exe`" --background" -Force | Out-Null
New-ItemProperty -Path $oursApproved -Name Sovereign -PropertyType Binary -Value ([byte[]](3,0,0,0,0,0,0,0,0,0,0,0)) -Force | Out-Null
New-ItemProperty -Path $foreign -Name Sovereign -Value '"C:\Other\sovereign.exe"' -Force | Out-Null

Write-Host "== uninstall"
Expect ((Run-Setup (Join-Path $app 'unins000.exe') '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART') -eq 0) 'uninstaller exit code 0'
Start-Sleep -Seconds 3  # the uninstaller removes itself from a copy that is still exiting
Expect ($null -eq (Get-Service SovereignCore -ErrorAction SilentlyContinue)) 'the service is gone'
Expect (-not (Test-Path (Join-Path $app 'sovereign-core.exe'))) 'the files are gone'
Expect ($null -eq (Get-ItemProperty -Path $ours -Name Sovereign -ErrorAction SilentlyContinue)) "another user's autostart is gone"
Expect ($null -eq (Get-ItemProperty -Path $oursApproved -Name Sovereign -ErrorAction SilentlyContinue)) "another user's Task Manager mark is gone"
Expect ($null -ne (Get-ItemProperty -Path $foreign -Name Sovereign -ErrorAction SilentlyContinue)) 'a foreign Run value of the same name stays'
Remove-ItemProperty -Path $foreign -Name Sovereign -ErrorAction SilentlyContinue
Get-Process sovereign-tray -ErrorAction SilentlyContinue | Stop-Process -Force

if ($failures -gt 0) {
  Get-Content setup-install.log, setup-update.log -ErrorAction SilentlyContinue | Select-Object -Last 80
  throw "$failures check(s) failed"
}
Write-Host 'installer smoke: OK'
