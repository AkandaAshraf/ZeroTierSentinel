<#
.SYNOPSIS
  Close inbound holes so nothing reaches this PC unless this PC opened the
  connection. Reversible: every change is logged and -Undo restores it.

.DESCRIPTION
  Windows Firewall is stateful and normally set to BlockInbound on all three
  profiles, so replies to connections YOU open are always allowed back in and
  are never affected by this script. What this closes is the other path in:
  enabled inbound *Allow* rules that name neither a program nor a port, and so
  permit unsolicited traffic to arrive. Those are the only way a peer can reach
  this machine without you starting the conversation.

  If another security product has taken over the firewall, Windows Firewall's
  rules are not applied, and what this script changes has no effect until it is
  in charge again. The script says so when that is the case, or when it cannot
  tell.

  Only rules that apply on the **Public** profile are touched, because that is
  the profile the ZeroTier adapter sits on - the untrusted perimeter. Rules
  scoped to Domain/Private only are left alone, as are every port-specific and
  program-specific rule (so an app's real, narrow rules keep working).

  Nothing is deleted. Rules are *disabled*, and their names are written to
  harden-log.json so -Undo re-enables exactly what was changed and nothing
  else. The log is kept in C:\ProgramData\ZeroTierSentinel, which only
  administrators can write. -Undo does not take the log's word for it: a rule
  is switched back on only if it is one this script would have switched off.

.EXAMPLE
  .\harden.ps1 -List      # show what would change, touch nothing
  .\harden.ps1            # disable them
  .\harden.ps1 -Undo      # put everything back
#>
[CmdletBinding()]
param(
  [switch]$List,
  [switch]$Undo,
  # ZeroTier writes an ICMPv4 rule so peers can ping each other. Ping exposes
  # nothing but reachability, so it stays unless you ask for it too.
  [switch]$IncludePing
)

# Must stay the first statement. Windows PowerShell looks for modules in the
# user's Documents folder first and loads one the first time a command of that
# name is used; this script runs elevated, so a module planted there would run
# as administrator. Load them only from where administrators alone can write.
$env:PSModulePath = [Environment]::GetFolderPath('ProgramFiles') + '\WindowsPowerShell\Modules;' + $PSHOME + '\Modules'

$ErrorActionPreference = 'Stop'

# Where Windows keeps its own folders is asked of Windows, not read from
# %SystemRoot% or %ProgramData%: an ordinary program can set those variables.
$sys32 = [Environment]::GetFolderPath('System')
$psExe = Join-Path $sys32 'WindowsPowerShell\v1.0\powershell.exe'

# Self-elevate, mirroring setup.ps1 - changing firewall rules needs admin.
# Started from PowerShell 7 (whose own modules were just taken off the path),
# it starts again in Windows PowerShell as well.
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -or $PSVersionTable.PSVersion.Major -gt 5) {
  if ($List -and -not $isAdmin) {
    Write-Host "Listing needs admin too (reading rule filters). Re-launching elevated..." -ForegroundColor Yellow
  }
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
  if ($List)        { $argList += '-List' }
  if ($Undo)        { $argList += '-Undo' }
  if ($IncludePing) { $argList += '-IncludePing' }
  Start-Process $psExe -ArgumentList $argList -Verb RunAs
  return
}

# The undo log lives where only administrators can write. -Undo re-enables the
# rules it names, so a log that any program could edit would let that program
# switch firewall rules back on by waiting for you to run -Undo.
$logDir  = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ZeroTierSentinel'
$logPath = Join-Path $logDir 'harden-log.json'
# Who may own that folder: SYSTEM and the Administrators group.
$stateOwners = @('S-1-5-18', 'S-1-5-32-544')

# ------------------------------------------------------------- state folder
# The next four functions are repeated, character for character, in
# setup.ps1, so that each script still works when it is the only one you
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

# ------------------------------------------------------------ which rules
function Test-OpenToPublic($ruleProfile, $program, $localPort) {
    # A rule is only a hole if it restricts neither the program nor the port,
    # and only on the untrusted perimeter: Public, or Any (which includes it).
    if ($program -and $program -ne 'Any') { return $false }
    if ($localPort -and $localPort -ne 'Any') { return $false }
    return ($ruleProfile -match 'Public' -or $ruleProfile -eq 'Any')
}

function Get-UndoRefusal($rule, $program, $localPort) {
    # Why -Undo must not switch this rule on, or '' if it may. The undo log
    # only says which rules to look at. A rule is switched back on only if it
    # is still exactly what this script disables: an inbound Allow rule that
    # is off, names no program and no port, and applies on Public. So a log
    # that named something else - a port a program was deliberately denied,
    # say - could not be used to open it.
    if (-not $rule) { return 'no such rule' }
    if ([string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Allow') { return 'not an inbound Allow rule' }
    if ([string]$rule.Enabled -eq 'True') { return 'already on' }
    if ([string]$rule.Enabled -ne 'False') { return 'cannot tell whether it is on' }
    if (-not (Test-OpenToPublic ([string]$rule.Profile) ([string]$program) ([string]$localPort))) {
        return 'names a program or a port, or does not apply on Public: not a rule this script switches off'
    }
    return ''
}

function Show-OtherFirewall {
  # An antivirus suite can take over the job of Windows Firewall, which then
  # still says it is on. 2 is NET_FW_RULE_CATEGORY_FIREWALL.
  $names = @()
  $unread = $false
  try {
    foreach ($product in @(New-Object -ComObject HNetCfg.FwProducts -ErrorAction Stop)) {
      foreach ($one in $product) {
        if ($null -eq $one) { continue }
        if ($null -eq $one.RuleCategories) { $unread = $true }
        elseif (@($one.RuleCategories) -contains 2) { $names += [string]$one.DisplayName }
      }
    }
  } catch { $unread = $true }
  if ($unread -and -not $names.Count) {
    Write-Host "`nNote: could not tell whether another product has taken over the firewall. If one" -ForegroundColor Yellow
    Write-Host "has, changing Windows Firewall's rules has no effect while that lasts." -ForegroundColor Yellow
  }
  if ($names.Count) {
    Write-Host "`
Note: $($names -join ', ') has taken over the firewall. Windows Firewall's rules are" -ForegroundColor Yellow
    Write-Host "not being applied, so changing them has no effect while that lasts." -ForegroundColor Yellow
  }
}

function Show-Posture {
  Write-Host "`nCurrent inbound posture:" -ForegroundColor Cyan
  foreach ($line in (& (Join-Path $sys32 'netsh.exe') advfirewall show allprofiles)) {
    if ($line -match '^(Domain|Private|Public)\s+Profile|^State\s|^Firewall Policy\s') {
      Write-Host "  $($line.Trim())"
    }
  }
}

Show-OtherFirewall

# ---------------------------------------------------------------------- undo
if ($Undo) {
  if (-not (Test-Path -LiteralPath $logPath)) {
    Write-Host "Nothing to undo: no $logPath" -ForegroundColor Yellow
    return
  }
  # A log in a folder that other programs can write to proves nothing.
  $logFile = New-Object IO.FileInfo $logPath
  if (-not (Test-LockedDir $logDir) -or ($logFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    Write-Host "Not undoing anything: $logDir is not locked down, so the undo log in it" -ForegroundColor Red
    Write-Host "cannot be trusted. Run setup.ps1 to repair the folder, and switch the rules" -ForegroundColor Red
    Write-Host "back on by hand in Windows Defender Firewall if you need them." -ForegroundColor Red
    Read-Host "`nPress Enter to close"
    return
  }
  $log = Get-Content -LiteralPath $logPath -Raw | ConvertFrom-Json
  $n = 0
  foreach ($entry in @($log.disabled)) {
    $name = [string]$entry.name
    try {
      # -Name takes wildcards; a log entry is one rule's exact name or nothing.
      if (-not $name -or [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($name)) {
        Write-Host "  skipped     an entry that is not a rule name" -ForegroundColor Yellow
        continue
      }
      $rule = @(Get-NetFirewallRule -Name $name -ErrorAction Stop)[0]
      $program = ($rule | Get-NetFirewallApplicationFilter -ErrorAction Stop).Program
      $port    = ($rule | Get-NetFirewallPortFilter -ErrorAction Stop).LocalPort
      $why = Get-UndoRefusal $rule $program $port
      if ($why -eq 'already on') {
        Write-Host "  already on  $($rule.DisplayName)" -ForegroundColor DarkGray
        continue
      }
      if ($why) {
        Write-Host "  skipped     $($rule.DisplayName) ($why)" -ForegroundColor Yellow
        continue
      }
      Enable-NetFirewallRule -Name $rule.Name -ErrorAction Stop
      Write-Host "  re-enabled  $($rule.DisplayName)" -ForegroundColor Green
      $n++
    } catch {
      Write-Host "  could not re-enable ${name}: $($_.Exception.Message)" -ForegroundColor Red
    }
  }
  Remove-Item -LiteralPath $logPath -Force
  Write-Host "`nRestored $n rule(s)." -ForegroundColor Cyan
  Show-Posture
  Read-Host "`nPress Enter to close"
  return
}

# -------------------------------------------------------------------- survey
Write-Host "Surveying enabled inbound Allow rules (this takes a minute)..." -ForegroundColor Cyan

$rules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True)
$apps = @{}; $ports = @{}
foreach ($a in @($rules | Get-NetFirewallApplicationFilter)) { $apps[[string]$a.InstanceID] = $a }
foreach ($p in @($rules | Get-NetFirewallPortFilter))        { $ports[[string]$p.InstanceID] = $p }

$targets = @()
foreach ($r in $rules) {
  $id2 = [string]$r.InstanceID
  $prog = [string]$apps[$id2].Program
  $port = [string]$ports[$id2].LocalPort
  $proto = [string]$ports[$id2].Protocol
  $prof = [string]$r.Profile

  if (-not (Test-OpenToPublic $prof $prog $port)) { continue }

  if (-not $IncludePing -and $proto -match 'ICMP') { continue }

  $targets += [PSCustomObject]@{
    name = $r.Name; displayName = $r.DisplayName; profile = $prof
    proto = $(if ($proto) { $proto } else { 'Any' })
    owner = [string]$r.Owner
  }
}

if (-not $targets.Count) {
  Write-Host "`nNothing to close: no unrestricted inbound Allow rule applies on Public." -ForegroundColor Green
  Show-Posture
  Read-Host "`nPress Enter to close"
  return
}

Write-Host "`n$($targets.Count) rule(s) let unsolicited traffic in on the Public profile:" -ForegroundColor Yellow
$targets | Sort-Object displayName |
  Format-Table @{n='Rule';e={$_.displayName.Substring(0, [Math]::Min(52, $_.displayName.Length))}},
               proto, profile -AutoSize | Out-Host

if ($List) {
  Write-Host "-List given: nothing was changed. Re-run without -List to disable these." -ForegroundColor Cyan
  Show-Posture
  Read-Host "`nPress Enter to close"
  return
}

# ------------------------------------------------------------------- disable
# The folder for the undo log first: if it cannot be made safe, nothing has
# been changed yet. A folder that is there but not locked down is moved aside,
# and any undo log in it is not used (see Initialize-StateDir).
$aside = Initialize-StateDir $logDir $id.Name
if ($aside) {
  Write-Host "NOTE: $logDir was not locked down, so nothing in it could be trusted." -ForegroundColor Yellow
  Write-Host "It was moved to $aside and a new, empty folder was created." -ForegroundColor Yellow
  Write-Host "Run setup.ps1 afterwards if ZeroTier Sentinel is installed." -ForegroundColor Yellow
}

$disabled = @()
foreach ($t in $targets) {
  try {
    Disable-NetFirewallRule -Name $t.name -ErrorAction Stop
    Write-Host "  closed  $($t.displayName)" -ForegroundColor Green
    $disabled += $t
  } catch {
    Write-Host "  FAILED  $($t.displayName): $($_.Exception.Message)" -ForegroundColor Red
  }
}

# Running it twice must not lose the first run's list, or -Undo could no
# longer restore those rules.
if (Test-Path -LiteralPath $logPath) {
  try {
    $known = @($disabled | ForEach-Object { $_.name })
    foreach ($old in @((Get-Content -LiteralPath $logPath -Raw | ConvertFrom-Json).disabled)) {
      if ($old.name -and $known -notcontains $old.name) { $disabled += $old }
    }
  } catch { }
}
[ordered]@{
  ts = (Get-Date).ToString('o')
  note = 'Written by harden.ps1. Run harden.ps1 -Undo to re-enable these.'
  disabled = $disabled
} | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $logPath -Encoding UTF8

Write-Host "`nClosed $($disabled.Count) rule(s). Logged to $logPath" -ForegroundColor Cyan
Write-Host "Connections you open are unaffected - the firewall is stateful, so replies always come back in." -ForegroundColor Gray
Write-Host "Run  .\harden.ps1 -Undo  to put everything back." -ForegroundColor Gray
Show-Posture
Read-Host "`nPress Enter to close"
