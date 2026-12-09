<#
  Every script that runs elevated begins by setting the module path. This
  takes that first statement out of the given script, runs it, and prints
  what the module path was and became, and where the commands the program
  uses would now be loaded from. The test starts it with folders in the path
  that must not be loaded from: one Windows PowerShell cannot use (the way it
  is when started from PowerShell 7) or one holding a planted module.
#>
param([Parameter(Mandatory)][string]$Script)
$ErrorActionPreference = 'Stop'
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$errors)
if ($errors -and $errors.Count) { throw "$Script does not parse: $($errors[0].Message)" }
$first = $ast.EndBlock.Statements[0].Extent.Text

$before = @($env:PSModulePath -split ';' | Where-Object { $_ })
. ([scriptblock]::Create($first))
$after = @($env:PSModulePath -split ';' | Where-Object { $_ })

$bases = [ordered]@{}
foreach ($name in 'Get-Acl', 'Get-ScheduledTask', 'Get-NetFirewallRule', 'Get-NetFirewallProfile',
                  'Get-NetFirewallPortFilter', 'Get-SmbSession', 'Get-SmbShare', 'Get-VpnConnection',
                  'Get-NetAdapter', 'Get-NetIPAddress', 'Get-NetTCPConnection', 'Get-CimInstance',
                  'Get-WinEvent', 'Get-LocalGroupMember') {
    $command = Get-Command $name -ErrorAction SilentlyContinue
    $bases[$name] = ''
    if ($command -and $command.Module) { $bases[$name] = [string]$command.Module.ModuleBase }
}

[ordered]@{
    first  = $first
    before = $before
    after  = $after
    owner  = (Get-Acl -LiteralPath ([Environment]::GetFolderPath('Windows'))).Owner
    bases  = $bases
    system = [Environment]::GetFolderPath('System')
    programFiles = [Environment]::GetFolderPath('ProgramFiles')
} | ConvertTo-Json -Compress -Depth 4
