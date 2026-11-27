<#
  Runs the installer's module-path repair and then a command from a built-in
  module, and prints what happened as JSON. The test starts this with a module
  folder in the path that Windows PowerShell cannot load from, the way it is
  when the installer is started from PowerShell 7.
#>
param([Parameter(Mandatory)][string]$Repo)
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'setup.ps1') `
        -Names 'Repair-ModulePath')

$before = @($env:PSModulePath -split ';' | Where-Object { $_ })
Repair-ModulePath
$after = @($env:PSModulePath -split ';' | Where-Object { $_ })

[ordered]@{
    before = $before
    after  = $after
    owner  = (Get-Acl -LiteralPath $env:SystemRoot).Owner
} | ConvertTo-Json -Compress
