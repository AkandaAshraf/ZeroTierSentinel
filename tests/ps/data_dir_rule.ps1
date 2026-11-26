<#
  The launcher and the restart script each decide where state lives. They must
  agree with ztmon/core.py, or the shortcut reads a different access key from
  the one the dashboard is using. Prints each script's answer as JSON.
#>
param([Parameter(Mandatory)][string]$Repo)
$ErrorActionPreference = 'Stop'
$result = [ordered]@{}
foreach ($name in 'launch.ps1', 'restart.ps1') {
    . (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo $name) -Names 'Get-DataDir')
    $answers = [ordered]@{}

    $env:ZTSENTINEL_DATA = $null
    $root = Join-Path $env:ProgramFiles 'ZeroTierSentinel'
    $answers.installed = Get-DataDir
    $root = (Join-Path $env:ProgramFiles 'zerotiersentinel').ToUpper()      # case must not matter
    $answers.installedOtherCase = Get-DataDir
    $root = 'C:\Somewhere\Else\ZeroTierSentinel'
    $answers.checkout = Get-DataDir
    $env:ZTSENTINEL_DATA = 'C:\Custom\State'
    $root = Join-Path $env:ProgramFiles 'ZeroTierSentinel'
    $answers.override = Get-DataDir
    $env:ZTSENTINEL_DATA = $null

    $result[$name] = $answers
    Remove-Item function:Get-DataDir
}
$result.programData = Join-Path $env:ProgramData 'ZeroTierSentinel'
$result | ConvertTo-Json -Compress -Depth 4
