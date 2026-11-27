<#
  Runs the installer's permission functions against a throwaway folder and
  prints what happened as JSON. Needs no administrator rights: the folder is
  created by, and so owned by, whoever runs the test.
#>
param(
    [Parameter(Mandatory)][string]$Repo,
    [Parameter(Mandatory)][string]$Work
)
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'setup.ps1') `
        -Names 'Protect-DataDir', 'Test-WritableByNonAdmins', 'Test-ForeignOwner', 'Repair-ModulePath')
Repair-ModulePath            # as setup.ps1 does first, so Get-Acl works when started from PowerShell 7

# The variables setup.ps1 defines before it calls these functions.
$sidSystem = '*S-1-5-18'
$sidAdmins = '*S-1-5-32-544'
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$ForUser   = $identity.Name
$dataDir   = Join-Path $Work 'state'
$elevated  = (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$isAdmin   = $elevated

function Get-Sids($path) {
    $rules = (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    return @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
}

function Get-OwnerSid($path) {
    return (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
}

function Get-UnreadableCount {
    $bad = 0
    foreach ($f in Get-ChildItem $dataDir -File -Recurse -Force) {
        try { [IO.File]::OpenRead($f.FullName).Dispose() } catch { $bad++ }
    }
    return $bad
}

function Test-CanWrite {
    try { Set-Content -LiteralPath (Join-Path $dataDir 'probe.txt') -Value 'x' -ErrorAction Stop; return $true }
    catch { return $false }
}

New-Item -ItemType Directory -Force (Join-Path $dataDir 'sub') | Out-Null
'one'   | Set-Content (Join-Path $dataDir 'events.jsonl')
'two'   | Set-Content (Join-Path $dataDir 'allowlist.json')
'three' | Set-Content (Join-Path $dataDir 'sub\nested.txt')

$result = [ordered]@{ elevated = $elevated }
try {
    $result.writableBefore = Test-WritableByNonAdmins $dataDir
    $result.missingFolder  = Test-WritableByNonAdmins (Join-Path $Work 'does-not-exist')
    $result.windowsFolder  = Test-WritableByNonAdmins $env:SystemRoot
    $result.programFiles   = Test-WritableByNonAdmins $env:ProgramFiles

    # A folder that was there before setup ran can carry anything: here an
    # entry that lets every account change it, and (where the test is allowed
    # to set one) an owner that is not the Administrators group.
    & icacls $dataDir /grant '*S-1-1-0:(OI)(CI)M' /Q | Out-Null
    if ($elevated) { & icacls $dataDir /setowner $ForUser /Q | Out-Null }
    $result.sidsBefore  = Get-Sids $dataDir
    $result.ownerBefore = Get-OwnerSid $dataDir
    $result.foreignOwner = [ordered]@{
        ownFolder     = Test-ForeignOwner $dataDir
        missingFolder = Test-ForeignOwner (Join-Path $Work 'does-not-exist')
        windowsFolder = Test-ForeignOwner $env:SystemRoot      # TrustedInstaller's, not ours
    }

    Protect-DataDir
    $result.ownerAfter = Get-OwnerSid $dataDir
    $result.unreadableAfterFirstRun = Get-UnreadableCount

    # What the first release did by mistake: a folder-style grant applied to a
    # file leaves it with permissions nobody can use.
    & icacls (Join-Path $dataDir 'events.jsonl') /inheritance:r /grant:r "${sidSystem}:(OI)(CI)F" /Q | Out-Null
    $result.brokenFileCount = Get-UnreadableCount

    Protect-DataDir                                   # must repair it
    $result.unreadableAfterRepair = Get-UnreadableCount
    Protect-DataDir                                   # and stay correct when run again
    $result.unreadableAfterThirdRun = Get-UnreadableCount

    $result.writableAfter = Test-WritableByNonAdmins $dataDir
    $result.canWrite = Test-CanWrite
    $acl = Get-Acl -LiteralPath $dataDir
    $result.inheritanceOff = $acl.AreAccessRulesProtected
    $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    $result.sids = Get-Sids $dataDir
    $result.mySid = $identity.User.Value
    $result.myRights = @($rules | Where-Object { $_.IdentityReference.Value -eq $identity.User.Value } |
        ForEach-Object { $_.FileSystemRights.ToString() })
    $fileAcl = Get-Acl -LiteralPath (Join-Path $dataDir 'events.jsonl')
    $result.fileInherits = -not $fileAcl.AreAccessRulesProtected
} finally {
    # hand the folder back to its owner so it can be deleted
    & icacls $dataDir /grant "${ForUser}:(OI)(CI)F" /T /C /Q | Out-Null
    Remove-Item -LiteralPath $dataDir -Recurse -Force -ErrorAction SilentlyContinue
    $result.cleanedUp = -not (Test-Path -LiteralPath $dataDir)
}
$result | ConvertTo-Json -Compress
