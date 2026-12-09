<#
  Runs the installer's permission functions against throwaway folders and
  prints what happened as JSON. Needs no administrator rights: the folders are
  created by, and so owned by, whoever runs the test.

  The installer only trusts what Windows itself or the Administrators group
  owns. Unelevated, a test cannot give a folder to Administrators, so where a
  scenario needs "a folder an administrator made" the account running the test
  is counted as one ($testOwner). Run elevated, the real rule is used
  throughout.
#>
param(
    [Parameter(Mandatory)][string]$Repo,
    [Parameter(Mandatory)][string]$Work
)
$env:PSModulePath = [Environment]::GetFolderPath('ProgramFiles') + '\WindowsPowerShell\Modules;' + $PSHOME + '\Modules'
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'setup.ps1') `
        -Names 'Test-WritableByNonAdmins', 'Test-AdminOnlyPath', 'Get-LockedAcl', 'Test-LockedDir',
               'Move-Aside', 'Initialize-StateDir', 'Protect-DataDir', 'Copy-History', 'Remove-Tree')

# The variables setup.ps1 defines before it calls these functions.
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$mySid     = $identity.User.Value
$ForUser   = $identity.Name
$elevated  = (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$isAdmin   = $elevated
$sys32     = [Environment]::GetFolderPath('System')
$realCodeOwners  = @('S-1-5-18', 'S-1-5-32-544',
                     'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$realStateOwners = @('S-1-5-18', 'S-1-5-32-544')
$testOwner = @()
if (-not $elevated) { $testOwner = @($mySid) }
$codeOwners  = $realCodeOwners
$stateOwners = $realStateOwners + $testOwner

# setup.ps1 prints its notes; here they are kept, so stdout stays one JSON object.
$notes = @()
function Say($text, $colour) { $script:notes += [string]$text }

$system   = '*S-1-5-18:(OI)(CI)F'
$admins   = '*S-1-5-32-544:(OI)(CI)F'
$meRead   = "*${mySid}:(OI)(CI)RX"
$everyone = '*S-1-1-0:(OI)(CI)M'

$made = @()
function Set-AdminOwner($path) {
    # Elevated, say outright that Administrators own it; Windows does not
    # always make them the owner of what an administrator creates.
    if ($elevated) { & icacls $path /setowner '*S-1-5-32-544' /Q | Out-Null }
}
function New-Folder($name) {
    $path = Join-Path $Work $name
    New-Item -ItemType Directory -Force $path | Out-Null
    Set-AdminOwner $path
    $script:made += $path
    return $path
}
function Set-Dacl($path, [string[]]$grants) {
    # Exactly these grants and no others. The folder is emptied of permissions
    # first: icacls only replaces entries for the accounts it is given, and a
    # new folder can start with one for whoever made it.
    $empty = New-Object Security.AccessControl.DirectorySecurity
    $empty.SetAccessRuleProtection($true, $false)
    (New-Object IO.DirectoryInfo $path).SetAccessControl($empty)
    & icacls $path /grant:r @grants /Q | Out-Null
}
function Set-ForeignOwner($path) {
    # Unelevated the folder is already the tester's own, not Administrators'.
    if ($elevated) { & icacls $path /setowner $ForUser /Q | Out-Null }
}
function Get-Sids($path) {
    $rules = (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    return @($rules | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
}
function Get-OwnerSid($path) {
    return (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
}
function Get-Sddl($path) { return (Get-Acl -LiteralPath $path).Sddl }
function Get-Names($path) {
    # every file under $path, relative, without following links
    $names = @()
    $pending = New-Object Collections.Stack
    $pending.Push($path)
    while ($pending.Count) {
        foreach ($entry in (New-Object IO.DirectoryInfo $pending.Pop()).GetFileSystemInfos()) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { $names += $entry.FullName.Substring($path.Length + 1) + ' (link)' }
            elseif ($entry -is [IO.DirectoryInfo]) { $pending.Push($entry.FullName) }
            else { $names += $entry.FullName.Substring($path.Length + 1) }
        }
    }
    return @($names | Sort-Object)
}
function Get-UnreadableCount($path) {
    $bad = 0
    foreach ($name in Get-Names $path) {
        if ($name -like '* (link)') { continue }
        try { [IO.File]::OpenRead((Join-Path $path $name)).Dispose() } catch { $bad++ }
    }
    return $bad
}
# The locked folder is read-only to the account that installed it. To put
# test files in, let that account write for a moment, then lock it again the
# way setup does.
function Open-State  { & icacls $dataDir /grant "*${mySid}:(OI)(CI)F" /Q | Out-Null }
function Close-State { [IO.Directory]::SetAccessControl($dataDir, (Get-LockedAcl $ForUser)) }
function Test-CanWrite {
    $probe = Join-Path $dataDir 'probe.txt'
    try { Set-Content -LiteralPath $probe -Value 'x' -ErrorAction Stop }
    catch { return $false }
    Remove-Item -LiteralPath $probe -Force
    return $true
}

$result = [ordered]@{ elevated = $elevated; mySid = $mySid }
try {
    # ------------------------------------------- who can change a code folder
    $plain = New-Folder 'plain'
    & icacls $plain /grant $everyone /Q | Out-Null
    $result.writableBefore = Test-WritableByNonAdmins $plain
    $result.missingFolder  = Test-WritableByNonAdmins (Join-Path $Work 'does-not-exist')
    $result.windowsFolder  = Test-WritableByNonAdmins ([Environment]::GetFolderPath('Windows'))
    $result.programFiles   = Test-WritableByNonAdmins ([Environment]::GetFolderPath('ProgramFiles'))

    # Permissions that let nobody else in are worth nothing on a folder an
    # ordinary account owns: its owner can put any permission back.
    $owned = New-Folder 'owned'
    Set-ForeignOwner $owned
    Set-Dacl $owned $system, $admins
    $result.ownerSid = Get-OwnerSid $owned
    $result.sidsOnOwned = Get-Sids $owned
    $result.ownedByOrdinaryAccount = Test-WritableByNonAdmins $owned
    $codeOwners = $realCodeOwners + $mySid              # the same folder, had its owner been trusted
    $result.sameFolderTrustedOwner = Test-WritableByNonAdmins $owned

    # A locked folder inside one that others can rename is not safe either.
    $codeOwners = $realCodeOwners + $testOwner
    $openParent = New-Folder 'open-parent'
    $leaf = Join-Path $openParent 'leaf'
    New-Item -ItemType Directory $leaf | Out-Null
    Set-AdminOwner $leaf
    Set-Dacl $leaf $system, $admins, $meRead
    Set-Dacl $openParent $system, $admins, $meRead, $everyone
    $result.leafAlone        = Test-WritableByNonAdmins $leaf
    $result.parentSwappable  = Test-WritableByNonAdmins $openParent -SwapOnly
    $result.leafUnderOpenParent = Test-AdminOnlyPath $leaf
    # What C:\ looks like: anyone may add a folder, nobody may replace one.
    $addOnly = New-Folder 'add-only'
    Set-Dacl $addOnly $system, $admins, $meRead, '*S-1-1-0:(AD)', '*S-1-1-0:(OI)(CI)(IO)(M)'
    $result.addOnlyWritable  = Test-WritableByNonAdmins $addOnly
    $result.addOnlySwappable = Test-WritableByNonAdmins $addOnly -SwapOnly
    $codeOwners = $realCodeOwners
    $result.adminOnly = [ordered]@{
        system32     = Test-AdminOnlyPath $sys32
        programFiles = Test-AdminOnlyPath ([Environment]::GetFolderPath('ProgramFiles'))
        plain        = Test-AdminOnlyPath $plain
        missing      = Test-AdminOnlyPath (Join-Path $Work 'does-not-exist')
    }

    # ----------------------------------------------- a first install: no folder
    $outside = New-Folder 'outside'                     # what a planted link points to
    'precious' | Set-Content (Join-Path $outside 'target.txt')
    $outsideBefore = @((Get-Sddl $outside), (Get-Sddl (Join-Path $outside 'target.txt')))
    function Test-OutsideUntouched {
        $now = @((Get-Sddl $outside), (Get-Sddl (Join-Path $outside 'target.txt')))
        return (($now -join '|') -eq ($outsideBefore -join '|')) -and
               ((Get-Content (Join-Path $outside 'target.txt') -Raw).Trim() -eq 'precious')
    }

    $dataDir = Join-Path $Work 'state'
    $made += $dataDir
    $aside = Initialize-StateDir $dataDir $ForUser
    Protect-DataDir
    $acl = Get-Acl -LiteralPath $dataDir
    $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    $result.fresh = [ordered]@{
        movedAside     = [bool]$aside
        locked         = Test-LockedDir $dataDir
        entries        = @(Get-Names $dataDir).Count
        owner          = Get-OwnerSid $dataDir
        sids           = Get-Sids $dataDir
        inheritanceOff = $acl.AreAccessRulesProtected
        myRights       = @($rules | Where-Object { $_.IdentityReference.Value -eq $mySid } |
                            ForEach-Object { $_.FileSystemRights.ToString() })
        writable       = Test-WritableByNonAdmins $dataDir
        canWrite       = Test-CanWrite
    }

    # ------------------------- an update: the folder is there, and locked down
    Open-State
    New-Item -ItemType Directory (Join-Path $dataDir 'sub') | Out-Null
    'key-A'   | Set-Content (Join-Path $dataDir 'api.key')
    'history' | Set-Content (Join-Path $dataDir 'events.jsonl')
    'trusted' | Set-Content (Join-Path $dataDir 'allowlist.json')
    'undo'    | Set-Content (Join-Path $dataDir 'harden-log.json')
    'three'   | Set-Content (Join-Path $dataDir 'sub\nested.txt')
    New-Item -ItemType Junction -Path (Join-Path $dataDir 'link') -Target $outside | Out-Null
    Close-State
    # What the first release did by mistake: a folder-style grant applied to a
    # file leaves it with permissions nobody can use.
    & icacls (Join-Path $dataDir 'events.jsonl') /inheritance:r /grant:r $system /Q | Out-Null
    $brokenFileCount = Get-UnreadableCount $dataDir

    $notes = @()
    $aside = Initialize-StateDir $dataDir $ForUser
    Protect-DataDir                                   # must repair it
    $afterRepair = Get-UnreadableCount $dataDir
    Protect-DataDir                                   # and stay correct when run again
    $result.update = [ordered]@{
        movedAside            = [bool]$aside
        brokenFileCount       = $brokenFileCount
        unreadableAfterRepair = $afterRepair
        unreadableAfterSecondRun = Get-UnreadableCount $dataDir
        names                 = Get-Names $dataDir
        key                   = (Get-Content (Join-Path $dataDir 'api.key') -Raw).Trim()
        fileInherits          = -not (Get-Acl -LiteralPath (Join-Path $dataDir 'events.jsonl')).AreAccessRulesProtected
        fileSids              = Get-Sids (Join-Path $dataDir 'sub\nested.txt')
        locked                = Test-LockedDir $dataDir
        sids                  = Get-Sids $dataDir
        canWrite              = Test-CanWrite
        # the link planted inside was reported and left alone, and so was what it points to
        linkNoted             = [bool](@($notes | Where-Object { $_ -like '*link*left alone*' }).Count)
        linkTargetUntouched   = Test-OutsideUntouched
    }

    # ----------------------------------------------- what counts as locked down
    $viaLink = Join-Path $Work 'state-link'
    New-Item -ItemType Junction -Path $viaLink -Target $dataDir | Out-Null
    $readers = New-Folder 'readers'
    Set-Dacl $readers $system, $admins, '*S-1-1-0:(OI)(CI)RX'
    $writers = New-Folder 'writers'
    Set-Dacl $writers $system, $admins, $everyone
    $inheriting = New-Folder 'inheriting'
    # said outright: where the test folder itself is private, a new folder
    # in it does not always come out marked as inheriting
    & icacls $inheriting /inheritance:e /Q | Out-Null
    $result.lockedDir = [ordered]@{
        lockedFolder  = Test-LockedDir $dataDir
        linkToIt      = Test-LockedDir $viaLink             # never through a link
        othersCanRead = Test-LockedDir $readers
        othersCanWrite = Test-LockedDir $writers
        inheritsPermissions = Test-LockedDir $inheriting
        missing       = Test-LockedDir (Join-Path $Work 'does-not-exist')
    }
    [IO.Directory]::Delete($viaLink)
    # the same, correctly locked folder is refused when an ordinary account owns it
    $ordinary = New-Folder 'ordinary-owner'
    [IO.Directory]::SetAccessControl($ordinary, (Get-LockedAcl $ForUser))
    $result.lockedDir.beforeOwnerChange = Test-LockedDir $ordinary
    Set-ForeignOwner $ordinary
    $stateOwners = $realStateOwners
    $result.lockedDir.ordinaryOwner = Test-LockedDir $ordinary
    $stateOwners = $realStateOwners + $testOwner

    # ------------- a folder that was there first, made by an ordinary program
    $dataDir = Join-Path $Work 'planted'
    New-Item -ItemType Directory $dataDir | Out-Null
    'attacker-key' | Set-Content (Join-Path $dataDir 'api.key')
    'old history'  | Set-Content (Join-Path $dataDir 'events.jsonl')
    'everything'   | Set-Content (Join-Path $dataDir 'allowlist.json')
    'any rule'     | Set-Content (Join-Path $dataDir 'harden-log.json')
    New-Item -ItemType Junction -Path (Join-Path $dataDir 'link') -Target $outside | Out-Null
    & icacls $dataDir /grant $everyone /Q | Out-Null
    Set-ForeignOwner $dataDir
    $plantedBefore = [ordered]@{ locked = Test-LockedDir $dataDir; sids = Get-Sids $dataDir; owner = Get-OwnerSid $dataDir }

    $aside = Initialize-StateDir $dataDir $ForUser
    $made += $dataDir
    if ($aside) { $made += $aside }
    Protect-DataDir
    $emptyAtFirst = @(Get-Names $dataDir).Count
    Open-State
    $carried = Copy-History $aside $dataDir
    $carriedAgain = Copy-History $aside $dataDir        # never over what is there
    $carriedFromNowhere = Copy-History (Join-Path $Work 'does-not-exist') $dataDir
    Close-State
    Protect-DataDir
    $result.planted = [ordered]@{
        lockedBefore   = $plantedBefore.locked
        sidsBefore     = $plantedBefore.sids
        ownerBefore    = $plantedBefore.owner
        movedAside     = [bool]$aside
        asideName      = [string](Split-Path ([string]$aside) -Leaf)
        asideNames     = $(if ($aside) { Get-Names $aside } else { @() })
        entriesAtFirst = $emptyAtFirst
        locked         = Test-LockedDir $dataDir
        owner          = Get-OwnerSid $dataDir
        sids           = Get-Sids $dataDir
        carried        = @($carried, $carriedAgain, $carriedFromNowhere)
        names          = Get-Names $dataDir
        history        = (Get-Content (Join-Path $dataDir 'events.jsonl') -Raw).Trim()
        linkTargetUntouched = Test-OutsideUntouched
    }

    # ---------- something puts a folder back between the move and the create
    $dataDir = Join-Path $Work 'raced'
    $made += $dataDir
    New-Item -ItemType Directory $dataDir | Out-Null
    $realMove = ${function:Move-Aside}
    function Move-Aside($path) {
        $moved = & $realMove $path
        $script:made += $moved
        New-Item -ItemType Directory $path | Out-Null
        'planted-key' | Set-Content (Join-Path $path 'api.key')
        return $moved
    }
    $result.raced = [ordered]@{ refused = $false; message = '' }
    try { Initialize-StateDir $dataDir $ForUser | Out-Null }
    catch { $result.raced.refused = $true; $result.raced.message = $_.Exception.Message }
    Set-Item function:Move-Aside $realMove
    $result.raced.protectRefuses = $false
    try { Protect-DataDir } catch { $result.raced.protectRefuses = $true }

    # ------------------------------------ deleting a folder with a link in it
    $doomed = New-Folder 'doomed'
    New-Item -ItemType Junction -Path (Join-Path $doomed 'link') -Target $outside | Out-Null
    'x' | Set-Content (Join-Path $doomed 'read-only.txt')
    (Get-Item (Join-Path $doomed 'read-only.txt')).IsReadOnly = $true
    Remove-Tree $doomed
    $result.removeTree = [ordered]@{
        gone = -not (Test-Path -LiteralPath $doomed)
        linkTargetUntouched = Test-OutsideUntouched
    }
} finally {
    # hand every folder back to its owner so it can be deleted
    foreach ($path in $made) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        & icacls $path /grant "*${mySid}:(OI)(CI)F" /Q | Out-Null
        try { Remove-Tree $path } catch { }
    }
    $result.cleanedUp = -not (@($made | Where-Object { Test-Path -LiteralPath $_ }).Count)
}
$result | ConvertTo-Json -Compress -Depth 5
