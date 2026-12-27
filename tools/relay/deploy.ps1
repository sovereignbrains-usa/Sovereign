# Deploys the subscription relay (worker.js) to your own Cloudflare account.
#
#   $env:CLOUDFLARE_API_TOKEN = '<token>'   # Account: Workers Scripts Edit, Account Settings Read
#   .\deploy.ps1 [-Script fetch] [-Out relay.json] [-Account <id>]
#
# Writes the relay's address and a new random key to -Out (keep it private;
# re-running keeps the key that's there). Open that file in Sovereign:
# Подписки -> Из файла. The address is
# https://<script>.<your workers.dev subdomain>.workers.dev/ - that subdomain is
# what a subscription's server sees in the CF-Worker header, so pick a neutral
# one (dash.cloudflare.com -> Workers -> your subdomain).
# -Account: which one, for a token that opens several.
param([string]$Script = 'fetch', [string]$Out = (Join-Path $PSScriptRoot 'relay.json'), [string]$Account = '')
$ErrorActionPreference = 'Stop'
$OutputEncoding = [Text.Encoding]::ASCII  # what curl reads the token from: UTF-8's would start with a BOM
if (-not $env:CLOUDFLARE_API_TOKEN) { throw 'set CLOUDFLARE_API_TOKEN first' }
# (Whole: .NET takes a relative path from the process's folder, not from the shell's.)
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)
$api = 'https://api.cloudflare.com/client/v4'
$h = @{ Authorization = "Bearer $env:CLOUDFLARE_API_TOKEN" }
$accounts = @((Invoke-RestMethod -Headers $h "$api/accounts").result)
if ($Account) { $accounts = @($accounts | Where-Object { $_.id -eq $Account }) }
if ($accounts.Count -eq 0) { throw 'the token opens no such account (Account -> Account Settings: Read)' }
if ($accounts.Count -gt 1) {
    throw "the token opens several accounts, name one with -Account: $(($accounts | ForEach-Object { "$($_.id) ($($_.name))" }) -join ', ')"
}
$acc = $accounts[0].id
$sub = (Invoke-RestMethod -Headers $h "$api/accounts/$acc/workers/subdomain").result.subdomain
if (-not $sub) { throw 'no workers.dev subdomain yet: open Workers in the dashboard once and pick one' }

function Upload([bool]$withMigration) {
    # JOBS: a big answer's pieces (Durable Object, SQLite-backed: on the free plan too).
    # LIMIT: 12 fetches a minute per address (and location) - for a relay others use too.
    $meta = @{
        main_module        = 'worker.js'
        compatibility_date = '2026-09-01'
        bindings           = @(
            @{ type = 'durable_object_namespace'; name = 'JOBS'; class_name = 'Job' },
            @{ type = 'ratelimit'; name = 'LIMIT'; namespace_id = '1001'; simple = @{ limit = 12; period = 60 } }
        )
    }
    if ($withMigration) { $meta.migrations = @{ new_tag = 'v1'; new_sqlite_classes = @('Job') } }
    $metaFile = [IO.Path]::GetTempFileName()
    try {
        [IO.File]::WriteAllText($metaFile, ($meta | ConvertTo-Json -Depth 5 -Compress))
        # The token goes to curl's input: a command line is there for every program to read.
        $answer = "header = `"Authorization: Bearer $env:CLOUDFLARE_API_TOKEN`"" |
            & curl.exe -sS -K - -X PUT "$api/accounts/$acc/workers/scripts/$Script" `
                -F "metadata=@$metaFile;type=application/json" `
                -F "worker.js=@$(Join-Path $PSScriptRoot 'worker.js');filename=worker.js;type=application/javascript+module"
    } finally { Remove-Item $metaFile -ErrorAction SilentlyContinue }
    if (-not $answer) { throw "upload failed: no answer from Cloudflare (curl $LASTEXITCODE)" }
    return ($answer -join "`n") | ConvertFrom-Json
}
# The Durable Object class is created once (migration v1); later deploys just update the code.
$first = Upload $true
$result = if ($first.success) { $first } else { Upload $false }
if (-not $result.success) {
    throw "upload failed: $($result.errors | ConvertTo-Json -Compress); with the migration: $($first.errors | ConvertTo-Json -Compress)"
}

$url = "https://$Script.$sub.workers.dev/"
$key = if (Test-Path -LiteralPath $Out) { (Get-Content -LiteralPath $Out -Raw | ConvertFrom-Json).key }
if (-not $key) {
    $alphabet = 'abcdefghijkmnpqrstuvwxyz23456789'  # 32 of them: a byte's remainder is even
    $bytes = New-Object byte[] 40
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $random.GetBytes($bytes)
    $random.Dispose()
    $key = -join ($bytes | ForEach-Object { $alphabet[$_ % 32] })
}
# Before it's Cloudflare's: a key that is only there can't be read back.
[IO.File]::WriteAllText($Out, (@{ url = $url; key = $key } | ConvertTo-Json))
Invoke-RestMethod -Method Put -Headers $h -ContentType 'application/json' `
    -Body (@{ name = 'KEY'; text = $key; type = 'secret_text' } | ConvertTo-Json) "$api/accounts/$acc/workers/scripts/$Script/secrets" | Out-Null
Invoke-RestMethod -Method Post -Headers $h -ContentType 'application/json' -Body '{"enabled":true}' `
    "$api/accounts/$acc/workers/scripts/$Script/subdomain" | Out-Null

"deployed: $url (key in $Out). A new workers.dev name may take a minute to get its certificate."
