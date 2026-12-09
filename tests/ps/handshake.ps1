<#
  The launcher and the restart script must find out what is listening on the
  dashboard's port before they send it anything. This runs each script's own
  Test-Dashboard against a port the test controls and prints the verdicts as
  JSON, with a ticket from the launcher's New-Ticket for the Python side to
  check. Nothing here starts a browser or a scheduled task.
#>
param(
    [Parameter(Mandatory)][string]$Repo,
    [Parameter(Mandatory)][int]$Port,
    [Parameter(Mandatory)][string]$Key,
    [int]$TimeoutMs = 1500
)
$ErrorActionPreference = 'Stop'
$result = [ordered]@{}
foreach ($name in 'launch.ps1', 'restart.ps1') {
    $names = @('New-Nonce', 'Get-HmacHex', 'Test-Dashboard')
    if ($name -eq 'launch.ps1') { $names += 'New-Ticket' }
    . (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo $name) -Names $names)
    $answers = [ordered]@{}

    $answers.state = Test-Dashboard -Port $Port -Key $Key -TimeoutMs $TimeoutMs
    $answers.withoutKey = Test-Dashboard -Port $Port -Key '' -TimeoutMs $TimeoutMs
    $answers.nonces = @((New-Nonce), (New-Nonce))
    # a published test vector for HMAC-SHA256
    $answers.hmac = Get-HmacHex -Key 'key' -Message 'The quick brown fox jumps over the lazy dog'
    if ($name -eq 'launch.ps1') {
        $answers.ticket = New-Ticket -Port $Port -Key $Key
        $answers.madeAtMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    }

    $result[$name] = $answers
    foreach ($function in $names) { Remove-Item "function:$function" }
}
$result | ConvertTo-Json -Compress -Depth 4
