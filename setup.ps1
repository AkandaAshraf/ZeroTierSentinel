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

  State (alert history, the trusted list, the access key) is kept in
  "C:\ProgramData\ZeroTierSentinel", readable only by administrators and by
  the account that installed it.

  Re-running this script updates the installed copy in place.

.EXAMPLE
  .\setup.ps1                 # install or update
  .\setup.ps1 -Advisor        # also start the optional AI advisor at sign-in
  .\setup.ps1 -Uninstall      # remove the program; keeps your alert history
  .\setup.ps1 -Uninstall -Purge   # remove everything, including history and block rules
#>
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$Purge,          # with -Uninstall: also delete state and firewall blocks
    [switch]$NoAutoStart,    # do not start the sentinel at sign-in
    [switch]$Advisor,        # register the optional AI advisor task (unelevated)
    [switch]$NoPause,        # do not wait for Enter at the end (for scripted installs)
    # Filled in automatically when the script relaunches itself elevated.
    [string]$ForUser,
    [string]$DesktopDir
)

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

function Repair-ModulePath {
    # Started from PowerShell 7, Windows PowerShell inherits PowerShell 7's
    # module folders, finds its own built-in modules there first and cannot
    # load them: Get-Acl fails, and the permission checks below would pass
    # without having looked. Drop those folders; Windows PowerShell's own
    # (...\WindowsPowerShell\...) stay.
    if ($PSVersionTable.PSVersion.Major -gt 5) { return }
    $env:PSModulePath = @($env:PSModulePath -split ';' |
        Where-Object { $_ -and $_ -notmatch '\\PowerShell\\' }) -join ';'
}
Repair-ModulePath

$isAdmin = (New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $isAdmin) {
    Write-Host ''
    Write-Host '  This script needs administrator rights. Asking Windows for them...' -ForegroundColor Yellow
    # Remember who asked: if another administrator's password is typed at the
    # prompt, the install must still belong to the person who will use it.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $desk = [Environment]::GetFolderPath('Desktop')
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"",
                 '-ForUser', "`"$me`"", '-DesktopDir', "`"$desk`"")
    if ($Uninstall)   { $argList += '-Uninstall' }
    if ($Purge)       { $argList += '-Purge' }
    if ($NoAutoStart) { $argList += '-NoAutoStart' }
    if ($Advisor)     { $argList += '-Advisor' }
    if ($NoPause)     { $argList += '-NoPause' }
    Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Verb RunAs -ArgumentList $argList
    exit 0
}

if (-not $ForUser)    { $ForUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
if (-not $DesktopDir) { $DesktopDir = [Environment]::GetFolderPath('Desktop') }

$src     = Split-Path -Parent $MyInvocation.MyCommand.Path
$dest    = Join-Path $env:ProgramFiles 'ZeroTierSentinel'
$dataDir = Join-Path $env:ProgramData  'ZeroTierSentinel'
$pythonw = Join-Path $dest '.venv\Scripts\pythonw.exe'
$psExe   = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"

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

# Well-known SIDs, so this works on a non-English Windows.
$sidSystem = '*S-1-5-18'
$sidAdmins = '*S-1-5-32-544'

function Test-ForeignOwner($path) {
    # True if $path exists and belongs to anyone other than Windows itself,
    # the Administrators group or the installing account.
    if (-not (Test-Path -LiteralPath $path)) { return $false }
    $owner = (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
    $mine = ([Security.Principal.NTAccount]$ForUser).Translate([Security.Principal.SecurityIdentifier]).Value
    return (@('S-1-5-18', 'S-1-5-32-544', $mine) -notcontains $owner)
}

function Protect-DataDir {
    New-Item -ItemType Directory -Force $dataDir | Out-Null
    # Administrators own the folder and what is in it: an owner can always
    # rewrite permissions. (Setup runs elevated. The tests may not, and then
    # the folder is their own anyway.)
    if ($isAdmin) {
        & takeown /F $dataDir /A /R /D Y | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "could not take ownership of $dataDir (takeown exit $LASTEXITCODE)" }
    }
    # Administrators and SYSTEM: full control. The installing account: read
    # only, so the desktop shortcut can read the access key. Nobody else.
    # The permissions are replaced outright, not added to, so nothing that was
    # already on the folder survives. This is set on the folder alone:
    # applying a folder-style grant to the files inside leaves them with
    # permissions nobody can use.
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($grant in @(@($sidSystem, 'FullControl'), @($sidAdmins, 'FullControl'), @($ForUser, 'ReadAndExecute'))) {
        $who = if ($grant[0].StartsWith('*')) { New-Object Security.Principal.SecurityIdentifier $grant[0].Substring(1) }
               else { New-Object Security.Principal.NTAccount $grant[0] }
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            $who, $grant[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    try { [IO.Directory]::SetAccessControl($dataDir, $acl) }
    catch { throw "could not lock down ${dataDir}: $($_.Exception.Message)" }
    # Everything inside drops its own permissions and inherits the folder's.
    if (Get-ChildItem $dataDir -Force | Select-Object -First 1) {
        $inside = Join-Path $dataDir '*'
        & icacls $inside /reset /T /C /Q | Out-Null
        if ($LASTEXITCODE -ne 0) {
            & takeown /F $dataDir /R /A /D Y | Out-Null
            & icacls $inside /reset /T /C /Q | Out-Null
        }
    }
    # Prove it: a state file the dashboards cannot open means lost history.
    foreach ($f in @(Get-ChildItem $dataDir -File -Recurse -Force)) {
        try { [IO.File]::OpenRead($f.FullName).Dispose() }
        catch { throw "state file $($f.Name) cannot be read after setting permissions: $($_.Exception.Message)" }
    }
}

function Test-WritableByNonAdmins($path) {
    # True if an ordinary (unelevated) program could change files under $path.
    try {
        $acl = Get-Acl -LiteralPath $path
    } catch { return $false }
    # Write-type rights only. (Modify and FullControl include read bits, so
    # testing against them would flag every reader.) The two high bits are the
    # generic write/all rights that inherit-only entries are stored with.
    $write = [int]([Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')
    $write = $write -bor 0x40000000 -bor 0x10000000
    # SYSTEM, Administrators, TrustedInstaller, and the CREATOR OWNER placeholder
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-0',
                 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if ($trusted -contains $rule.IdentityReference.Value) { continue }
        if (([int]$rule.FileSystemRights -band $write) -ne 0) { return $true }
    }
    return $false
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
        if (Test-Path $lnk) { Remove-Item $lnk -Force; Say "removed shortcut  $($a.Link)" 'DarkGray' }
    }
    if (Test-Path $dest) {
        Remove-Item $dest -Recurse -Force
        Say "removed program   $dest" 'DarkGray'
    }
    if ($Purge) {
        if (Test-Path $dataDir) { Remove-Item $dataDir -Recurse -Force; Say "removed state     $dataDir" 'DarkGray' }
        $blocks = @(Get-NetFirewallRule -DisplayName 'ZTSentinel Block *' -ErrorAction SilentlyContinue)
        if ($blocks.Count) {
            $blocks | Remove-NetFirewallRule -Confirm:$false
            Say "removed $($blocks.Count) firewall block rule(s)" 'DarkGray'
        }
    } else {
        Say ''
        Say "Kept your alert history and trusted list in $dataDir"
        Say 'Kept any firewall blocks you added. Use -Uninstall -Purge to remove those too.'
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
$basePython = $null
$candidates = @()
if (Get-Command py -ErrorAction SilentlyContinue)     { $candidates += ,@('py', '-3') }
if (Get-Command python -ErrorAction SilentlyContinue) { $candidates += ,@('python') }
foreach ($c in $candidates) {
    try {
        $exe = $c[0]; $pre = @($c | Select-Object -Skip 1)
        $found = & $exe @pre -c "import sys; print(sys.executable if sys.version_info >= (3, 10) else '')" 2>$null
        if ($LASTEXITCODE -eq 0 -and $found -and (Test-Path $found.Trim())) { $basePython = $found.Trim(); break }
    } catch { }
}
if (-not $basePython) {
    throw 'Python 3.10 or newer was not found. Install it from https://www.python.org/downloads/ and choose "Install for all users", then run setup again.'
}
Say "python      : $basePython"

$baseDir = Split-Path -Parent $basePython
if (Test-WritableByNonAdmins $baseDir) {
    Write-Host ''
    Say 'WARNING: that Python is installed where ordinary programs can modify it.' 'Yellow'
    Say 'The dashboards run with administrator rights and load Python from there,' 'Yellow'
    Say 'so a program running as you could tamper with it to gain those rights.' 'Yellow'
    Say 'For a clean install, reinstall Python with "Install for all users"' 'Yellow'
    Say '(it then lives under C:\Program Files) and run setup again.' 'Yellow'
    Write-Host ''
    $answer = Read-Host '  Continue anyway? (y/N)'
    if ($answer -notmatch '^[Yy]') { Say 'Stopped. Nothing was installed.'; exit 1 }
}

# --- copy the program -----------------------------------------------------
Stop-Sentinel
New-Item -ItemType Directory -Force $dest | Out-Null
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
if (Test-WritableByNonAdmins $dest) {
    throw "$dest is writable by non-administrators; refusing to register an elevated task that runs from it."
}
Say 'program files copied' 'Green'

# --- its own Python environment -------------------------------------------
$venvPython = Join-Path $dest '.venv\Scripts\python.exe'
$venvOk = $false
if (Test-Path $venvPython) {
    & $venvPython -c "import sys" 2>$null
    $venvOk = ($LASTEXITCODE -eq 0)
}
if (-not $venvOk) {
    if (Test-Path (Join-Path $dest '.venv')) { Remove-Item (Join-Path $dest '.venv') -Recurse -Force }
    & $basePython -m venv (Join-Path $dest '.venv')
    if ($LASTEXITCODE -ne 0) { throw 'could not create the Python environment' }
}
Say 'installing dependencies (needs internet the first time)...'
& $venvPython -m pip install --disable-pip-version-check --no-input --quiet -r (Join-Path $dest 'requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'pip could not install the dependencies - check your internet connection and run setup again' }
Say 'python environment ready' 'Green'

# --- state folder ---------------------------------------------------------
# Any account may create a folder in ProgramData. If ours is already there
# and belongs to some other account, nothing in it can be trusted, least of
# all an access key that account already knows. Keep it for inspection and
# start with a clean one.
if (Test-ForeignOwner $dataDir) {
    $aside = "$dataDir.set-aside-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    Move-Item -LiteralPath $dataDir -Destination $aside
    Say "NOTE: $dataDir already existed and belonged to another account." 'Yellow'
    Say "It was moved to $aside and a new, empty one was created." 'Yellow'
}
Protect-DataDir
$oldData = Join-Path $src 'data'
foreach ($file in 'allowlist.json', 'events.jsonl') {
    $from = Join-Path $oldData $file
    $to   = Join-Path $dataDir $file
    if ((Test-Path $from) -and -not (Test-Path $to)) {
        Copy-Item $from $to
        Say "carried over $file from the download folder" 'DarkGray'
    }
}
Protect-DataDir   # re-apply so carried-over files inherit the locked-down ACL

# --- scheduled tasks and shortcuts ----------------------------------------
$shell = New-Object -ComObject WScript.Shell
foreach ($a in $apps) {
    # Runs elevated, in your interactive session, with no UAC prompt per launch.
    $action = New-ScheduledTaskAction -Execute $pythonw `
        -Argument "`"$(Join-Path $dest $a.Script)`" --port $($a.Port)" `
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
        -Argument "`"$(Join-Path $dest 'advisor.py')`"" -WorkingDirectory $dest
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
