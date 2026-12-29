<#
.SYNOPSIS
  Installs Sovereign with the given installer the way the updater does
  (silently, elevated), checks the result, runs the same installer again as
  an update, then as one that fails half-way, uninstalls, checks nothing is
  left; then once more into a folder another user has made. Needs admin (CI
  runners are).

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

# Setup ends once the service is told to start, not once it has.
function Wait-Service {
  $service = Get-Service SovereignCore -ErrorAction SilentlyContinue
  if ($service) {
    try { $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(15)) } catch { Write-Host "  service: $_" }
    $service.Refresh()
  }
  return $service
}

function Check-Installed([string]$when) {
  Write-Host "== installed ($when)"
  foreach ($file in 'sovereign-core.exe', 'sovereign-gocore.dll', 'wintun.dll', 'libcronet.dll', 'sovereign-tray.exe', 'unins000.exe') {
    Expect (Test-Path (Join-Path $app $file)) "$file in Program Files"
  }
  # 0.6.66 shipped XTLS's RealiTLScanner beside the tray; the tray scans by itself since 0.6.67.
  Expect (-not (Test-Path (Join-Path $app 'realitlscanner.exe'))) 'no realitlscanner.exe in Program Files'
  $service = Wait-Service
  Expect ($null -ne $service) 'the service is registered'
  if ($service) {
    Expect ($service.StartType -eq 'Automatic') 'it starts with Windows'
    Expect ($service.Status -eq 'Running') "it runs ($($service.Status))"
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

# A setup that can't replace a file (sovereign.iss, DeinitializeSetup): it has stopped the tray and
# the service by then, and brings them back. A text file is held: Setup closes whoever holds an exe
# or a DLL.
Write-Host "== an update that fails"
$service = Get-CimInstance Win32_Service -Filter "Name='SovereignCore'"
if (-not (Get-Process sovereign-tray -ErrorAction SilentlyContinue)) { Start-Process (Join-Path $app 'sovereign-tray.exe') '--background' }
foreach ($attempt in 1..20) { if (Get-Process sovereign-tray -ErrorAction SilentlyContinue) { break }; Start-Sleep -Milliseconds 500 }
$trayBefore = @(Get-Process sovereign-tray -ErrorAction SilentlyContinue | ForEach-Object Id)
Expect ($trayBefore.Count -gt 0) 'the tray runs before it'
$held = [IO.File]::Open((Join-Path $app 'LICENSE'), 'Open', 'Read', 'Read')
try {
  $code = Run-Setup $Installer '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=setup-failed.log'
} finally {
  $held.Dispose()
}
Expect ($code -ne 0) "setup says it failed ($code)"
$log = Get-Content setup-failed.log -Raw
Expect ($log -match 'sovereign-core\.exe --check: 0') 'the new core was tried'
Expect ($log.IndexOf('--check') -lt $log.IndexOf('stop SovereignCore') -and $log.IndexOf('--check') -ge 0) 'before the old one was stopped'
$trayAfter = @()
foreach ($attempt in 1..40) {
  $trayAfter = @(Get-Process sovereign-tray -ErrorAction SilentlyContinue | Where-Object { $_.Id -notin $trayBefore })
  if ($trayAfter.Count -gt 0) { break }
  Start-Sleep -Milliseconds 500
}
Expect ($trayAfter.Count -gt 0) 'the tray is back'
$after = Get-CimInstance Win32_Service -Filter "Name='SovereignCore'"
Expect ($after.ProcessId -ne $service.ProcessId) 'the service was stopped'
Check-Installed 'after the update that failed'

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
Expect (-not (Test-Path $app)) 'and their folder'
Get-Process sovereign-tray -ErrorAction SilentlyContinue | Stop-Process -Force

# A folder picked by hand, with someone's files in it: Sovereign takes one of its own inside. That
# one another user has made already, open to everybody and theirs (sovereign.iss, LockAppDir).
Write-Host '== install into a folder with other files in it'
$picked = Join-Path $env:SystemDrive 'Sovereign smoke'
$custom = Join-Path $picked 'Sovereign'
New-Item -ItemType Directory -Path $custom -Force | Out-Null
Set-Content -Path (Join-Path $picked 'mine.txt') -Value 'mine'
icacls $custom /grant '*S-1-1-0:(OI)(CI)F' '*S-1-5-19:(OI)(CI)F' /Q | Out-Null
icacls $custom /setowner '*S-1-5-19' /Q | Out-Null
$pickedAcl = (Get-Acl $picked).Sddl

function Check-Rights([string]$path, [string]$what) {
  $acl = Get-Acl $path
  $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
  $rights = @($acl.Access | ForEach-Object {
      '{0}={1}' -f $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value, $_.FileSystemRights
    } | Sort-Object -Unique)
  Expect ("$rights" -eq 'S-1-5-18=FullControl S-1-5-32-544=FullControl S-1-5-32-545=ReadAndExecute, Synchronize') "${what}: nobody else writes ($($acl.Sddl))"
  Expect ($owner -in 'S-1-5-32-544', 'S-1-5-18') "${what}: not another user's ($owner)"
}

Expect ((Run-Setup $Installer "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR=`"$picked`" /LOG=setup-custom.log") -eq 0) 'setup exit code 0'
Expect (Test-Path (Join-Path $custom 'sovereign-core.exe')) 'it is in a folder of its own'
Expect (-not (Test-Path (Join-Path $picked 'sovereign-core.exe'))) "not among the user's files"
Expect ((Get-Acl $picked).Sddl -eq $pickedAcl) "the user's folder keeps its rights"
Check-Rights $custom 'the folder'
Check-Rights (Join-Path $custom 'sovereign-core.exe') 'the core'
$service = Wait-Service
Expect ($service.Status -eq 'Running') "the service runs from there ($($service.Status))"

# What an older version left open to everybody is closed by an update.
icacls $custom /grant '*S-1-1-0:(OI)(CI)F' /Q | Out-Null
Set-Content -Path (Join-Path $custom 'mine.txt') -Value 'mine'
Expect ((Run-Setup $Installer '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=setup-custom-update.log') -eq 0) 'setup exit code 0, the update'
Expect (-not (Test-Path (Join-Path $custom 'Sovereign'))) 'the update is in the same folder'
Check-Rights $custom 'after the update, the folder'

Expect ((Run-Setup (Join-Path $custom 'unins000.exe') '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART') -eq 0) 'uninstaller exit code 0'
Start-Sleep -Seconds 3
$left = @(Get-ChildItem $picked -Recurse -Force | ForEach-Object { $_.FullName.Substring($picked.Length + 1) } | Sort-Object)
Expect ("$left" -eq 'mine.txt Sovereign Sovereign\mine.txt') "the user's files are all that's left ($left)"
Get-Process sovereign-tray -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item $picked -Recurse -Force

if ($failures -gt 0) {
  foreach ($name in 'install', 'update', 'failed', 'custom', 'custom-update') {
    Write-Host "-- setup-$name.log"
    Get-Content "setup-$name.log" -ErrorAction SilentlyContinue | Select-Object -Last 60
  }
  throw "$failures check(s) failed"
}
Write-Host 'installer smoke: OK'
