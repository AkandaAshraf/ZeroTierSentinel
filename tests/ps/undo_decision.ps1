<#
  Asks harden.ps1's own decision function which rules -Undo would switch back
  on, using made-up rule objects. No firewall rule is read or changed.
#>
param([Parameter(Mandatory)][string]$Repo)
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'harden.ps1') `
        -Names 'Test-OpenToPublic', 'Get-UndoRefusal')

function New-Rule($change = @{}) {
    # what harden.ps1 disables: inbound, Allow, off, on Public
    $rule = @{ Name = 'made-up'; Direction = 'Inbound'; Action = 'Allow'; Enabled = 'False'; Profile = 'Public' }
    foreach ($key in $change.Keys) { $rule[$key] = $change[$key] }
    return [PSCustomObject]$rule
}

[ordered]@{
    disabledByThisScript = Get-UndoRefusal (New-Rule) 'Any' 'Any'
    noFiltersAtAll       = Get-UndoRefusal (New-Rule) $null $null
    anyProfile           = Get-UndoRefusal (New-Rule @{ Profile = 'Any' }) 'Any' 'Any'
    publicAndPrivate     = Get-UndoRefusal (New-Rule @{ Profile = 'Private, Public' }) 'Any' 'Any'
    portSpecific         = Get-UndoRefusal (New-Rule) 'Any' '3389'
    severalPorts         = Get-UndoRefusal (New-Rule) 'Any' @('80', '443')
    programSpecific      = Get-UndoRefusal (New-Rule) 'C:\Somewhere\server.exe' 'Any'
    privateOnly          = Get-UndoRefusal (New-Rule @{ Profile = 'Domain, Private' }) 'Any' 'Any'
    alreadyOn            = Get-UndoRefusal (New-Rule @{ Enabled = 'True' }) 'Any' 'Any'
    unknownState         = Get-UndoRefusal (New-Rule @{ Enabled = '' }) 'Any' 'Any'
    outbound             = Get-UndoRefusal (New-Rule @{ Direction = 'Outbound' }) 'Any' 'Any'
    blockRule            = Get-UndoRefusal (New-Rule @{ Action = 'Block' }) 'Any' 'Any'
    missing              = Get-UndoRefusal $null 'Any' 'Any'
    survey = [ordered]@{
        open        = Test-OpenToPublic 'Public' 'Any' 'Any'
        emptyFilter = Test-OpenToPublic 'Any' '' ''
        port        = Test-OpenToPublic 'Public' 'Any' '445'
        program     = Test-OpenToPublic 'Public' 'C:\Somewhere\server.exe' 'Any'
        privateOnly = Test-OpenToPublic 'Private' 'Any' 'Any'
    }
} | ConvertTo-Json -Compress -Depth 4
