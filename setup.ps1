<#
.SYNOPSIS
  Install, update or remove ZeroTier Sentinel. Needs administrator rights.

.DESCRIPTION
  Installing copies the program to "C:\Program Files\ZeroTierSentinel", builds
  its own Python environment there, registers the dashboards as scheduled
  tasks, and puts two shortcuts on your desktop.

  Why it is copied instead of run from where you downloaded it: the dashboards
  run with administrator rights so they can read the Security log and the
  firewall. Anything that runs elevated must not be changeable by ordinary
  programs, or any program you run could rewrite it and inherit those rights.
  Program Files can only be written by administrators.

  For the same reason setup only uses a Python that is installed for all
  users, in a folder ordinary programs cannot change. -AllowUserPython lifts
  that, with a warning.

  State (alert history, the trusted list, the access key) is kept in
  "C:\ProgramData\ZeroTierSentinel", readable only by administrators and by
  the account that installed it.

  Re-running this script updates the installed copy in place.

.EXAMPLE
  .\setup.ps1                 # install or update
  .\setup.ps1 -Advisor        # also start the optional AI advisor at sign-in
  .\setup.ps1 -AllowUserPython    # accept a Python that ordinary programs can modify (not recommended)
  .\setup.ps1 -Uninstall      # remove the program; keeps your alert history
  .\setup.ps1 -Uninstall -Purge   # remove everything, including history and block rules
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$Purge,          # with -Uninstall: also delete state and firewall blocks
    [switch]$NoAutoStart,    # do not start the sentinel at sign-in
    [switch]$Advisor,        # register the optional AI advisor task (unelevated)
    [switch]$AllowUserPython,  # accept a Python that is not admin-only (per-user installs)
    [switch]$NoPause,        # do not wait for Enter at the end (for scripted installs)
    # Filled in automatically when the script relaunches itself elevated.
    [string]$ForUser,
    [string]$DesktopDir
)

# Must stay the first statement. Windows PowerShell looks for modules in the
# user's Documents folder first and loads one the first time a command of that
# name is used; this script runs elevated, so a module planted there would run
# as administrator. Load them only from where administrators alone can write.
# Setting this also drops the folders PowerShell 7 hands down, which Windows
# PowerShell cannot load its own built-in modules from.
$env:PSModulePath = [Environment]::GetFolderPath('ProgramFiles') + '\WindowsPowerShell\Modules;' + $PSHOME + '\Modules'

$ErrorActionPreference = 'Stop'

# The elevated window closes the moment the script ends. If something fails,
# keep it open so the reason can be read.
trap {
    Write-Host ''
    Write-Host "  Setup stopped: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host '  Fix the problem above and run setup again; it is safe to re-run.'
    Write-Host ''
    if (-not $NoPause) { try { Read-Host '  Press Enter to close' | Out-Null } catch { } }
    exit 1
}

# Where Windows keeps its own folders is asked of Windows. %SystemRoot%,
# %ProgramFiles% and %ProgramData% are environment variables, and an ordinary
# program running as you can set those for the programs you start.
$sys32 = [Environment]::GetFolderPath('System')
$psExe = Join-Path $sys32 'WindowsPowerShell\v1.0\powershell.exe'

$isAdmin = (New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# Not elevated, or running in PowerShell 7 (whose own modules were just taken
# off the path): start again, elevated, in Windows PowerShell.
if (-not $isAdmin -or $PSVersionTable.PSVersion.Major -gt 5) {
    Write-Host ''
    if (-not $isAdmin) {
        Write-Host '  This script needs administrator rights. Asking Windows for them...' -ForegroundColor Yellow
    }
    # Remember who asked: if another administrator's password is typed at the
    # prompt, the install must still belong to the person who will use it.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $desk = [Environment]::GetFolderPath('Desktop')
    if ($ForUser)    { $me = $ForUser }
    if ($DesktopDir) { $desk = $DesktopDir }
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"",
                 '-ForUser', "`"$me`"", '-DesktopDir', "`"$desk`"")
    if ($Uninstall)       { $argList += '-Uninstall' }
    if ($Purge)           { $argList += '-Purge' }
    if ($NoAutoStart)     { $argList += '-NoAutoStart' }
    if ($Advisor)         { $argList += '-Advisor' }
    if ($AllowUserPython) { $argList += '-AllowUserPython' }
    if ($NoPause)         { $argList += '-NoPause' }
    Start-Process $psExe -Verb RunAs -ArgumentList $argList
    exit 0
}

if (-not $ForUser)    { $ForUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
if (-not $DesktopDir) { $DesktopDir = [Environment]::GetFolderPath('Desktop') }

$src     = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest    = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ZeroTierSentinel'
$dataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ZeroTierSentinel'
$pythonw = Join-Path $dest '.venv\Scripts\pythonw.exe'

# Well-known SIDs, so this works on a non-English Windows: SYSTEM, the
# Administrators group, and TrustedInstaller (which owns Windows' own files).
# $codeOwners may own a folder that elevated code is run from; $stateOwners
# may own the state folder.
$codeOwners  = @('S-1-5-18', 'S-1-5-32-544',
                 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$stateOwners = @('S-1-5-18', 'S-1-5-32-544')

# How the dashboards are started. -E and -s: ignore PYTHONPATH, PYTHONSTARTUP
# and the other PYTHON* variables, the per-user registry module paths and the
# per-user site-packages folder. The tasks run elevated with your environment,
# and all of those can be set by an ordinary program running as you.
$pythonFlags = '-E -s'

$apps = @(
    @{ Key = 'sentinel'; Task = 'ZeroTier Sentinel';       Script = 'sentinel_app.py'; Port = 5055
       Link = 'ZeroTier Sentinel.lnk'; Icon = 'sentinel.ico'; AutoStart = $true
       Desc = 'Alerts you when another ZeroTier node tries to reach this PC' },
    @{ Key = 'sessions'; Task = 'Active Sessions Monitor'; Script = 'sessions_app.py'; Port = 5056
       Link = 'Active Sessions.lnk';  Icon = 'sessions.ico'; AutoStart = $false
       Desc = 'Shows every sign-in, share and network session on this PC' }
)
$advisorTask = 'ZeroTier Sentinel Advisor'

function Say($text, $colour = 'Gray') { Write-Host "  $text" -ForegroundColor $colour }

function Stop-Sentinel {
    foreach ($t in @($apps | ForEach-Object { $_.Task }) + $advisorTask) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
        }
    }
    Start-Sleep -Seconds 2
    # The venv launcher starts a child interpreter, so stop anything still
    # running out of the install folder before files are replaced. An earlier
    # version ran straight from the download folder; stop that copy too, or it
    # would keep the port and the new one would never take over.
    $scripts = @($apps | ForEach-Object { $_.Script }) + 'advisor.py'
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue)) {
        $cmd = [string]$p.CommandLine
        if (-not $cmd) { continue }
        $ours = $false
        foreach ($root in @($dest, $src)) {
            foreach ($script in $scripts) {
                if ($cmd.IndexOf((Join-Path $root $script), [StringComparison]::OrdinalIgnoreCase) -ge 0) { $ours = $true }
            }
        }
        # the venv's own interpreter, whatever it was started with
        if ($cmd.IndexOf((Join-Path $dest '.venv'), [StringComparison]::OrdinalIgnoreCase) -ge 0) { $ours = $true }
        if ($ours) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    }
}

# ------------------------------------------- who can change what runs elevated
function Test-WritableByNonAdmins($path, [switch]$SwapOnly) {
    # True if an ordinary (unelevated) program could change what is in $path,
    # or if that cannot be ruled out. With -SwapOnly the question is narrower,
    # and is the one that matters for the folders above: could it replace what
    # is in $path with something else of the same name?
    try {
        if ([IO.Directory]::Exists($path)) { $item = New-Object IO.DirectoryInfo $path }
        else                               { $item = New-Object IO.FileInfo $path }
        $acl   = $item.GetAccessControl('Access, Owner')
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    } catch { return $true }                  # missing or unreadable: not known to be safe
    # An owner can always grant itself whatever the permissions leave out.
    if ($codeOwners -notcontains $owner) { return $true }
    # Write-type rights only. (Modify and FullControl include read bits, so
    # testing against them would flag every reader.) In hexadecimal because
    # that is how they are documented: WriteData 2, AppendData 4, Delete
    # 10000, DeleteSubdirectoriesAndFiles 40, ChangePermissions 40000,
    # TakeOwnership 80000, and the generic write and generic all rights that
    # inherit-only entries are stored with, 40000000 and 10000000.
    $mask = 0x500D0046
    # Creating something new beside what is there does not replace it; deleting
    # or renaming it (or changing the permissions to allow that) does.
    if ($SwapOnly) { $mask = 0x100D0040 }
    # the CREATOR OWNER placeholder stands for whoever makes a file later, and
    # the checks above already established who can
    $trusted = @($codeOwners) + 'S-1-3-0'
    foreach ($rule in $rules) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if ($trusted -contains $rule.IdentityReference.Value) { continue }
        # an inherit-only entry says nothing about this folder itself
        if ($SwapOnly -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        if (([int]$rule.FileSystemRights -band $mask) -ne 0) { return $true }
    }
    return $false
}

function Test-AdminOnlyPath($path) {
    # True if only administrators can change $path: nobody else can write to
    # it, and nobody else can swap it, or any folder above it, for another.
    # (Checking only the last folder would pass C:\Tools\Python when C:\Tools
    # itself can be renamed by anyone.)
    try { $full = [IO.Path]::GetFullPath($path) } catch { return $false }
    if (Test-WritableByNonAdmins $full) { return $false }
    $parent = [IO.Path]::GetDirectoryName($full)
    while ($parent) {
        if (Test-WritableByNonAdmins $parent -SwapOnly) { return $false }
        $parent = [IO.Path]::GetDirectoryName($parent)
    }
    return $true
}

# ------------------------------------------------------------------- Python
function Clear-PythonEnvironment {
    # Variables that change what Python or pip loads or where pip downloads
    # from. Removed from this process only; nothing is written to the registry.
    foreach ($name in @([Environment]::GetEnvironmentVariables('Process').Keys)) {
        if ($name -match '^(PYTHON|PIP_|PY_PYTHON|CONDA_|SSL_CERT_|VIRTUAL_ENV$|__PYVENV_LAUNCHER__$|REQUESTS_CA_BUNDLE$|CURL_CA_BUNDLE$)') {
            [Environment]::SetEnvironmentVariable($name, $null, 'Process')
        }
    }
}

function Get-PythonCandidates([switch]$IncludeUser) {
    # Every python.exe that Windows knows as installed, best first: the
    # versions this program is tested on (3.10 to 3.14), newest first, then
    # anything newer. Nothing is run to find this out. Without -IncludeUser
    # only places that administrators control are looked in: the all-users
    # registrations (both the 64-bit and the 32-bit view) and Program Files.
    # The "py" launcher and "python" on the PATH are deliberately not used:
    # both can be pointed anywhere by an ordinary program.
    $paths = New-Object Collections.ArrayList
    $hives = @(@('LocalMachine', 'Registry64'), @('LocalMachine', 'Registry32'))
    if ($IncludeUser) { $hives += ,@('CurrentUser', 'Default') }
    foreach ($hive in $hives) {
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive[0], $hive[1])
            $core = $base.OpenSubKey('SOFTWARE\Python\PythonCore')
            if (-not $core) { continue }
            foreach ($tag in $core.GetSubKeyNames()) {
                $install = $core.OpenSubKey("$tag\InstallPath")
                if (-not $install) { continue }
                $exe = [string]$install.GetValue('ExecutablePath')
                $dir = [string]$install.GetValue('')
                if (-not $exe -and $dir) { $exe = Join-Path $dir 'python.exe' }
                if ($exe) { [void]$paths.Add($exe) }
            }
        } catch { }
    }
    $folders = @([Environment]::GetFolderPath('ProgramFiles'), [Environment]::GetFolderPath('ProgramFilesX86'))
    if ($IncludeUser) {
        $folders += Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Programs\Python'
    }
    foreach ($folder in $folders) {
        if (-not $folder -or -not [IO.Directory]::Exists($folder)) { continue }
        try {
            foreach ($pythonDir in [IO.Directory]::GetDirectories($folder, 'Python3*')) {
                [void]$paths.Add((Join-Path $pythonDir 'python.exe'))
            }
        } catch { }
    }

    $seen = @{}
    $order = 0
    $found = @()
    foreach ($exe in $paths) {
        try { $exe = [IO.Path]::GetFullPath($exe) } catch { continue }
        if ($seen.ContainsKey($exe.ToLowerInvariant()) -or -not [IO.File]::Exists($exe)) { continue }
        $seen[$exe.ToLowerInvariant()] = $true
        $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
        if ($version.FileMajorPart -ne 3 -or $version.FileMinorPart -lt 10) { continue }
        $found += [PSCustomObject]@{
            Exe    = $exe
            Minor  = $version.FileMinorPart
            Tested = [int]($version.FileMinorPart -le 14)
            Order  = $order++           # as found: 64-bit before 32-bit, all users before per-user
        }
    }
    return @($found | Sort-Object @{ Expression = 'Tested'; Descending = $true },
                                  @{ Expression = 'Minor';  Descending = $true },
                                  @{ Expression = 'Order';  Descending = $false })
}

function Test-PythonRuns($exe) {
    # -I: ignore the PYTHON* variables and the per-user site folder, and do
    # not look for modules in the current folder.
    $ErrorActionPreference = 'Continue'      # here only: anything on stderr must not count as a failure
    try {
        & $exe -I -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>$null | Out-Null
        return ($LASTEXITCODE -eq 0)
    } catch { return $false }
}

function Get-VenvHome($venv) {
    # The folder of the Python an environment was built from, as it records it.
    try {
        foreach ($line in [IO.File]::ReadAllLines((Join-Path $venv 'pyvenv.cfg'))) {
            if ($line -match '^\s*home\s*=\s*(.+?)\s*$') { return $matches[1].TrimEnd('\') }
        }
    } catch { }
    return ''
}

# ------------------------------------------------------------- state folder
# The next four functions are repeated, character for character, in
# harden.ps1, so that each script still works when it is the only one you
# have. A test compares the two copies.
function Get-LockedAcl($user) {
    # SYSTEM and Administrators: full control. $user: read only, so the
    # desktop shortcut can read the access key. Nobody else, nothing
    # inherited, and Administrators as owner (an owner can always rewrite
    # permissions).
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $grants = @(@((New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'), 'FullControl'),
                @($admins, 'FullControl'))
    if ($user) { $grants += ,@((New-Object Security.Principal.NTAccount $user), 'ReadAndExecute') }
    foreach ($grant in $grants) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $grant[0], $grant[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    # Only an elevated process may name Administrators as owner. (The tests
    # run unelevated, on folders that are their own.)
    if ($isAdmin) { $acl.SetOwner($admins) }
    return $acl
}

function Test-LockedDir($path) {
    # True only if $path is a real folder that nobody but Windows itself and
    # administrators can have put anything into: they own it, it inherits no
    # permissions, and nobody else is granted any kind of write. A link to a
    # folder is never accepted, whatever it points to.
    try {
        $info = New-Object IO.DirectoryInfo $path
        if (-not $info.Exists) { return $false }
        if ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        $acl = $info.GetAccessControl('Access, Owner')
        if ($stateOwners -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return $false }
        if (-not $acl.AreAccessRulesProtected) { return $false }
        foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -ne 'Allow') { continue }
            if (@('S-1-5-18', 'S-1-5-32-544') -contains $rule.IdentityReference.Value) { continue }
            # any write-type right, including the generic ones: see Test-WritableByNonAdmins in setup.ps1
            if (([int]$rule.FileSystemRights -band 0x500D0046) -ne 0) { return $false }
        }
        return $true
    } catch { return $false }
}

function Move-Aside($path) {
    # Renames $path out of the way and returns its new name. A link is renamed
    # itself; what it points to is not touched.
    $aside = "$path.set-aside-$(Get-Date -Format 'yyyyMMdd-HHmmss')-$([Guid]::NewGuid().ToString('N').Substring(0, 8))"
    try { [IO.Directory]::Move($path, $aside) }
    catch { throw "could not move $path out of the way (is a program using it?): $($_.Exception.Message)" }
    return $aside
}

function Initialize-StateDir($path, $user) {
    # Makes sure $path is a locked-down folder whose contents can be trusted.
    # Any account can create a folder in ProgramData, and so can an ordinary
    # program running as you. A folder that is already there is therefore
    # trusted only if it is ALREADY locked down (Test-LockedDir): then only
    # administrators can have written what is in it. Anything else may hold an
    # access key someone else knows, or a list of firewall rules to switch
    # back on, so it is moved aside whole and a new folder takes its place.
    # Returns where the old one went, or nothing.
    if (Test-LockedDir $path) { return $null }
    $aside = $null
    if ([IO.Directory]::Exists($path) -or [IO.File]::Exists($path)) { $aside = Move-Aside $path }
    # Created with its permissions in one step, so there is no moment at which
    # it exists unprotected. If something appeared under this name since it
    # was moved aside, CreateDirectory returns without complaint and changes
    # nothing - so what is there now is checked: it must be locked down, which
    # only something an administrator made can be, and it must be empty.
    [void][IO.Directory]::CreateDirectory($path, (Get-LockedAcl $user))
    if (-not (Test-LockedDir $path) -or @([IO.Directory]::GetFileSystemEntries($path)).Count) {
        throw "$path could not be created as a new, empty, locked-down folder: something else put a folder there first. Try again."
    }
    return $aside
}

function Protect-DataDir {
    # Re-applies the permissions to a folder Initialize-StateDir has accepted
    # or made, and makes everything inside inherit them.
    if (-not (Test-LockedDir $dataDir)) { throw "$dataDir is not locked down; refusing to use it" }
    try { [IO.Directory]::SetAccessControl($dataDir, (Get-LockedAcl $ForUser)) }
    catch { throw "could not lock down ${dataDir}: $($_.Exception.Message)" }
    # Everything inside drops its own permissions and inherits the folder's.
    # The folder is walked here, one entry at a time, and a link (junction or
    # symbolic link) is never followed or changed: "icacls /T" and
    # "takeown /R" follow them, and would re-permission whatever a link
    # planted in here points to.
    $admins = New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $files = @()
    $pending = New-Object Collections.Stack
    $pending.Push($dataDir)
    while ($pending.Count) {
        foreach ($entry in (New-Object IO.DirectoryInfo $pending.Pop()).GetFileSystemInfos()) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                Say "NOTE: $($entry.FullName) is a link; it was left alone and is not used." 'Yellow'
                continue
            }
            if ($entry -is [IO.DirectoryInfo]) { $inherit = New-Object Security.AccessControl.DirectorySecurity }
            else                               { $inherit = New-Object Security.AccessControl.FileSecurity }
            $inherit.SetAccessRuleProtection($false, $false)
            if ($isAdmin) { $inherit.SetOwner($admins) }
            try { $entry.SetAccessControl($inherit) }
            catch {
                # Not ours to change yet. An administrator can take it, this
                # one entry only; it has just been checked not to be a link.
                if (-not $isAdmin) { throw "could not reset permissions on $($entry.FullName): $($_.Exception.Message)" }
                & (Join-Path $sys32 'takeown.exe') /F $entry.FullName /A | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "could not take ownership of $($entry.FullName) (takeown exit $LASTEXITCODE)" }
                # Administrators own it now, and an owner may always rewrite
                # permissions - but may not name an owner again unless the
                # old permissions said so. So: permissions only this time.
                if ($entry -is [IO.DirectoryInfo]) { $inherit = New-Object Security.AccessControl.DirectorySecurity }
                else                               { $inherit = New-Object Security.AccessControl.FileSecurity }
                $inherit.SetAccessRuleProtection($false, $false)
                $entry.SetAccessControl($inherit)
            }
            if ($entry -is [IO.DirectoryInfo]) { $pending.Push($entry.FullName) } else { $files += $entry.FullName }
        }
    }
    # Prove it: a state file the dashboards cannot open means lost history.
    foreach ($f in $files) {
        try { [IO.File]::OpenRead($f).Dispose() }
        catch { throw "state file $(Split-Path $f -Leaf) cannot be read after setting permissions: $($_.Exception.Message)" }
    }
}

function Copy-History($fromDir, $toDir) {
    # Alert history from a folder that was not locked down is carried over as
    # data: the dashboards only ever display it. The access key, the trusted
    # list (which silences alerts) and the firewall undo log are NOT carried
    # over, because whoever could write that folder could have written them.
    # Returns $true if a file was copied.
    $copied = $false
    foreach ($name in 'events.jsonl', 'alerts.jsonl') {   # notes and alerts
        try {
            $from = New-Object IO.FileInfo (Join-Path $fromDir $name)
            $to = Join-Path $toDir $name
            if (-not $from.Exists -or [IO.File]::Exists($to)) { continue }
            if ($from.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }   # a link: not followed
            if ($from.Length -gt 16MB) { continue }                                      # the program caps it at 5 MB
            [IO.File]::Copy($from.FullName, $to, $false)
            $copied = $true
        } catch { }
    }
    return $copied
}

function Remove-Tree($path) {
    # Deletes a folder and what is in it. A link inside is removed as a link;
    # what it points to is left alone.
    $info = New-Object IO.DirectoryInfo $path
    if (-not $info.Exists) { return }
    if (-not ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        foreach ($entry in $info.GetFileSystemInfos()) {
            if ($entry -is [IO.DirectoryInfo]) { Remove-Tree $entry.FullName; continue }
            if (($entry.Attributes -band [IO.FileAttributes]::ReadOnly) -and
                -not ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $entry.Attributes = 'Normal' }
            $entry.Delete()
        }
    }
    $info.Delete()
}

# The Firewall card's record of the rules switched off from the dashboard.
function Get-SwitchedOffRules {
    $path = Join-Path $dataDir 'firewall-off.json'
    if (-not (Test-Path -LiteralPath $path)) { return @() }
    try { return @((Get-Content -LiteralPath $path -Raw | ConvertFrom-Json).off | Where-Object { $_ }) }
    catch { return @() }
}

function Show-SwitchedOffRules {
    # Uninstalling never switches a firewall rule on: whether a rule is still
    # the one that was switched off is checked by the dashboard, and a rule
    # turned back on here unchecked could let in more than it did. So the
    # rules stay off, and this says which they are.
    $entries = @(Get-SwitchedOffRules)
    if (-not $entries.Count) { return }
    Say "$($entries.Count) firewall rule(s) switched off on the dashboard stay off:" 'Yellow'
    foreach ($entry in ($entries | Select-Object -First 30)) {
        $label = ([string]$entry.displayName) -replace '[^\x20-\x7E]', '?'
        if ($label.Length -gt 100) { $label = $label.Substring(0, 100) }
        Say "  $label" 'Yellow'
    }
    Say 'Switch them back on in Windows Defender Firewall if you want them.' 'Yellow'
}

# ---------------------------------------------------------------- uninstall
if ($Uninstall) {
    Write-Host ''
    Say 'ZeroTier Sentinel - uninstall' 'Cyan'
    Stop-Sentinel
    foreach ($t in @($apps | ForEach-Object { $_.Task }) + $advisorTask) {
        if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
            Unregister-ScheduledTask -TaskName $t -Confirm:$false
            Say "removed task      $t" 'DarkGray'
        }
    }
    foreach ($a in $apps) {
        $lnk = Join-Path $DesktopDir $a.Link
        if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force; Say "removed shortcut  $($a.Link)" 'DarkGray' }
    }
    if (Test-Path -LiteralPath $dest) {
        Remove-Tree $dest
        Say "removed program   $dest" 'DarkGray'
    }
    if ($Purge) {
        Show-SwitchedOffRules
        if (Test-Path -LiteralPath $dataDir) { Remove-Tree $dataDir; Say "removed state     $dataDir" 'DarkGray' }
        $blocks = @(Get-NetFirewallRule -DisplayName 'ZTSentinel Block *' -ErrorAction SilentlyContinue)
        if ($blocks.Count) {
            $blocks | Remove-NetFirewallRule -Confirm:$false
            Say "removed $($blocks.Count) firewall block rule(s)" 'DarkGray'
        }
    } else {
        Say ''
        Say "Kept your alert history and trusted list in $dataDir"
        Say 'Kept any firewall blocks you added. Use -Uninstall -Purge to remove those too.'
        $off = @(Get-SwitchedOffRules).Count
        if ($off) {
            Say "$off firewall rule(s) you switched off on the dashboard stay off. Reinstall to"
            Say 'switch them on from the dashboard, or use Windows Defender Firewall.'
        }
    }
    Write-Host ''
    Say 'Uninstalled.' 'Green'
    Write-Host ''
    if (-not $NoPause) { Read-Host '  Press Enter to close' | Out-Null }
    exit 0
}

# ------------------------------------------------------------------ install
Write-Host ''
Say 'ZeroTier Sentinel - setup' 'Cyan'
Say "from        : $src"
Say "program     : $dest"
Say "state       : $dataDir"
Say "for account : $ForUser"
Write-Host ''

if ($env:OS -ne 'Windows_NT') { throw 'ZeroTier Sentinel only runs on Windows.' }

# --- find Python ----------------------------------------------------------
# The dashboards run with administrator rights and load Python from wherever
# it is installed. So before any python.exe is even started here, its folder
# and every folder above it must be changeable by administrators only.
Clear-PythonEnvironment
$basePython = $null
$userPython = $false
$rejected = @()
foreach ($candidate in Get-PythonCandidates -IncludeUser:$AllowUserPython) {
    $exe = $candidate.Exe
    if (-not (Test-AdminOnlyPath (Split-Path -Parent $exe)) -or (Test-WritableByNonAdmins $exe)) {
        $rejected += $exe
        continue
    }
    if (Test-PythonRuns $exe) { $basePython = $exe; break }
}
if (-not $basePython -and $AllowUserPython) {
    foreach ($exe in $rejected) {
        if (Test-PythonRuns $exe) { $basePython = $exe; $userPython = $true; break }
    }
}
if (-not $basePython) {
    if ($rejected.Count -and -not $AllowUserPython) {
        Say 'Python was found, but only where ordinary programs can modify it:' 'Yellow'
        foreach ($exe in $rejected) { Say "    $exe" 'Yellow' }
        Say 'The dashboards run with administrator rights and load Python from there,' 'Yellow'
        Say 'so a program running as you could tamper with it to gain those rights.' 'Yellow'
        Write-Host ''
        throw 'No Python that only administrators can change was found. Install Python 3.10 or newer from https://www.python.org/downloads/ and choose "Install for all users" (it then lives under C:\Program Files), then run setup again. To use the Python above regardless, run setup with -AllowUserPython.'
    }
    throw 'Python 3.10 or newer, installed for all users, was not found. Install it from https://www.python.org/downloads/ and choose "Install for all users", then run setup again.'
}
Say "python      : $basePython"
if ($userPython) {
    Write-Host ''
    Say 'WARNING: that Python is installed where ordinary programs can modify it.' 'Yellow'
    Say 'The dashboards run with administrator rights and load Python from there,' 'Yellow'
    Say 'so a program running as you could tamper with it to gain those rights.' 'Yellow'
    Say 'Continuing because -AllowUserPython was given. For a clean install,' 'Yellow'
    Say 'reinstall Python with "Install for all users" (it then lives under' 'Yellow'
    Say 'C:\Program Files) and run setup again without that switch.' 'Yellow'
    Write-Host ''
}

# --- copy the program -----------------------------------------------------
Stop-Sentinel
New-Item -ItemType Directory -Force $dest | Out-Null
# Administrators own the install folder, whichever of them ran this. (Windows
# usually arranges that by itself; with User Account Control switched off it
# names the account instead, and the check below would then refuse.)
$destInfo = New-Object IO.DirectoryInfo $dest
$destAcl = $destInfo.GetAccessControl('Owner')
$destAcl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
$destInfo.SetAccessControl($destAcl)
if (-not (Test-AdminOnlyPath $dest)) {
    throw "$dest is writable by non-administrators; refusing to register an elevated task that runs from it."
}
if ((Resolve-Path $src).Path -ne (Resolve-Path $dest).Path) {
    foreach ($dir in 'ztmon', 'static', 'templates') {
        $target = Join-Path $dest $dir
        if (Test-Path $target) { Remove-Item $target -Recurse -Force }
        Copy-Item (Join-Path $src $dir) $target -Recurse -Force
    }
    Get-ChildItem $dest -Recurse -Directory -Filter '__pycache__' -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    foreach ($file in 'sentinel_app.py', 'sessions_app.py', 'advisor.py', 'launch.ps1',
                      'restart.ps1', 'harden.ps1', 'setup.ps1', 'requirements.txt',
                      'README.md', 'SECURITY.md', 'LICENSE') {
        $from = Join-Path $src $file
        if (Test-Path $from) { Copy-Item $from (Join-Path $dest $file) -Force }
    }
}
Say 'program files copied' 'Green'

# --- its own Python environment -------------------------------------------
# Python and pip unpack what they install through a temporary folder. The
# usual one is yours, and writable by every program you run; use one inside
# the install folder for as long as this takes.
$safeTemp = Join-Path $dest '.setup-tmp'
if (Test-Path -LiteralPath $safeTemp) { Remove-Tree $safeTemp }
New-Item -ItemType Directory -Force $safeTemp | Out-Null
$oldTemp = @($env:TEMP, $env:TMP)
$env:TEMP = $safeTemp
$env:TMP  = $safeTemp
try {
    $venv = Join-Path $dest '.venv'
    $venvPython = Join-Path $venv 'Scripts\python.exe'
    $venvOk = $false
    # An environment built from a different Python (an earlier install may
    # have used a per-user one) is rebuilt, not reused.
    $sameBase = [string]::Equals((Get-VenvHome $venv), (Split-Path -Parent $basePython).TrimEnd('\'),
                                 [StringComparison]::OrdinalIgnoreCase)
    if ($sameBase -and (Test-Path -LiteralPath $venvPython)) { $venvOk = Test-PythonRuns $venvPython }
    if (-not $venvOk) {
        if (Test-Path -LiteralPath $venv) { Remove-Item -LiteralPath $venv -Recurse -Force }
        & $basePython -I -m venv $venv
        if ($LASTEXITCODE -ne 0) { throw 'could not create the Python environment' }
    }
    Say 'installing dependencies (needs internet the first time)...'
    # Exactly the files that were tested, or nothing: every wheel must match a
    # SHA-256 recorded in requirements.txt, come from pypi.org, and be a wheel
    # (a source package would run its own build script as administrator).
    # --isolated and the empty configuration file keep out pip.ini files
    # (one of the places pip reads, C:\ProgramData\pip, can be created by any
    # account) and the PIP_* variables; nothing comes from a download cache.
    $env:PIP_CONFIG_FILE = 'nul'
    & $venvPython -I -m pip install --isolated --require-hashes --only-binary :all: --no-cache-dir `
        --index-url https://pypi.org/simple --disable-pip-version-check --no-input --quiet `
        -r (Join-Path $dest 'requirements.txt')
    if ($LASTEXITCODE -ne 0) { throw 'pip could not install the dependencies - check your internet connection and run setup again' }
} finally {
    $env:TEMP = $oldTemp[0]
    $env:TMP  = $oldTemp[1]
    [Environment]::SetEnvironmentVariable('PIP_CONFIG_FILE', $null, 'Process')
    try { Remove-Tree $safeTemp } catch { }
}
Say 'python environment ready' 'Green'

# --- state folder ---------------------------------------------------------
$aside = Initialize-StateDir $dataDir $ForUser
Protect-DataDir
if ($aside) {
    Say "NOTE: $dataDir already existed and was not locked down, so nothing in" 'Yellow'
    Say 'it could be trusted: any program could have put an access key or a' 'Yellow'
    Say "trusted list there. It was moved to $aside" 'Yellow'
    Say 'and a new, empty folder was created. The trusted list starts empty.' 'Yellow'
}
# Places ordinary programs can write: the folder just moved aside, and the
# download folder (an earlier version kept its state there).
$carryFrom = @()
if ($aside) { $carryFrom += $aside }
$carryFrom += Join-Path $src 'data'
foreach ($from in $carryFrom) {
    if (Copy-History $from $dataDir) { Say "carried over the alert history from $from" 'DarkGray' }
}
Protect-DataDir   # re-apply so carried-over files inherit the locked-down ACL

# --- scheduled tasks and shortcuts ----------------------------------------
$shell = New-Object -ComObject WScript.Shell
foreach ($a in $apps) {
    # Runs elevated, in your interactive session, with no UAC prompt per launch.
    $action = New-ScheduledTaskAction -Execute $pythonw `
        -Argument "$pythonFlags `"$(Join-Path $dest $a.Script)`" --port $($a.Port)" `
        -WorkingDirectory $dest
    $principal = New-ScheduledTaskPrincipal -UserId $ForUser -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -MultipleInstances IgnoreNew -StartWhenAvailable `
        -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    $params = @{
        TaskName = $a.Task; Action = $action; Principal = $principal
        Settings = $settings; Description = $a.Desc; Force = $true
    }
    if ($a.AutoStart -and -not $NoAutoStart) {
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $ForUser
        $trigger.Delay = 'PT30S'      # let the desktop settle before polling starts
        $params.Trigger = $trigger
    }
    Register-ScheduledTask @params | Out-Null
    $auto = 'on demand'
    if ($params.ContainsKey('Trigger')) { $auto = 'starts at sign-in' }
    Say "task      $($a.Task.PadRight(26)) port $($a.Port)  ($auto)" 'Green'

    $lnk = $shell.CreateShortcut((Join-Path $DesktopDir $a.Link))
    $lnk.TargetPath = $psExe
    $lnk.Arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$(Join-Path $dest 'launch.ps1')`" -App $($a.Key)"
    $lnk.WorkingDirectory = $dest
    $lnk.IconLocation = Join-Path $dest "static\$($a.Icon)"
    $lnk.Description = $a.Desc
    $lnk.WindowStyle = 7           # start minimised; the browser window is the UI
    $lnk.Save()
    Say "shortcut  $($a.Link)" 'Green'
}

# --- optional AI advisor: an ordinary, unelevated task ---------------------
if ($Advisor) {
    $action = New-ScheduledTaskAction -Execute $pythonw `
        -Argument "$pythonFlags `"$(Join-Path $dest 'advisor.py')`"" -WorkingDirectory $dest
    $principal = New-ScheduledTaskPrincipal -UserId $ForUser -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $ForUser
    $trigger.Delay = 'PT2M'
    Register-ScheduledTask -TaskName $advisorTask -Action $action -Principal $principal `
        -Settings $settings -Trigger $trigger -Force `
        -Description 'Optional AI second opinion on ZeroTier Sentinel findings (runs without admin rights)' | Out-Null
    Say "task      $($advisorTask.PadRight(26)) (unelevated, starts at sign-in)" 'Green'
    Say '          choose a provider first:  advisor.py --init agy   (see README)' 'DarkGray'
} elseif (Get-ScheduledTask -TaskName $advisorTask -ErrorAction SilentlyContinue) {
    Say "task      $advisorTask left as it was" 'DarkGray'
}

$isAdminAccount = $false
try {
    $isAdminAccount = [bool](Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop |
        Where-Object { $_.Name -eq $ForUser })
} catch { $isAdminAccount = $true }   # cannot tell (domain, older Windows): do not nag
if (-not $isAdminAccount) {
    Write-Host ''
    Say "NOTE: $ForUser is not an administrator, so the dashboards will run without" 'Yellow'
    Say 'admin rights and cannot read sign-in history or change the firewall.' 'Yellow'
}

try {
    Start-ScheduledTask -TaskName 'ZeroTier Sentinel'
    Write-Host ''
    Say 'Sentinel started - it is watching your ZeroTier perimeter now.' 'Cyan'
} catch {
    Write-Host ''
    Say "Could not start the sentinel automatically: $($_.Exception.Message)" 'Yellow'
}
# Setup stopped the advisor along with everything else; start it again rather
# than leave it off until the next sign-in. With no provider chosen it exits.
if (Get-ScheduledTask -TaskName $advisorTask -ErrorAction SilentlyContinue) {
    try { Start-ScheduledTask -TaskName $advisorTask } catch { }
}

Write-Host ''
Say 'Done. Two shortcuts are on your desktop:' 'Green'
Say '"ZeroTier Sentinel" shows who is reaching in; "Active Sessions" shows who is signed in.'
Say 'You can delete the folder you downloaded - the installed copy does not use it.'
Write-Host ''
if (-not $NoPause) { Read-Host '  Press Enter to close' | Out-Null }
