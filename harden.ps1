<#
.SYNOPSIS
  Close inbound holes so nothing reaches this PC unless this PC opened the
  connection. Reversible: every change is logged and -Undo restores it.

.DESCRIPTION
  Windows Firewall is already stateful and set to BlockInbound on all three
  profiles, so replies to connections YOU open are always allowed back in and
  are never affected by this script. What this closes is the other path in:
  enabled inbound *Allow* rules that name neither a program nor a port, and so
  permit unsolicited traffic to arrive. Those are the only way a peer can reach
  this machine without you starting the conversation.

  Only rules that apply on the **Public** profile are touched, because that is
  the profile the ZeroTier adapter sits on - the untrusted perimeter. Rules
  scoped to Domain/Private only are left alone, as are every port-specific and
  program-specific rule (so an app's real, narrow rules keep working).

  Nothing is deleted. Rules are *disabled*, and their names are written to
  harden-log.json so -Undo re-enables exactly what was changed and nothing
  else. The log is kept in C:\ProgramData\ZeroTierSentinel, which only
  administrators can write.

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

$ErrorActionPreference = 'Stop'

# Self-elevate, mirroring setup.ps1 - changing firewall rules needs admin.
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)) {
  if ($List) {
    Write-Host "Listing needs admin too (reading rule filters). Re-launching elevated..." -ForegroundColor Yellow
  }
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
  if ($List)        { $argList += '-List' }
  if ($Undo)        { $argList += '-Undo' }
  if ($IncludePing) { $argList += '-IncludePing' }
  Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $argList -Verb RunAs
  return
}

# The undo log lives where only administrators can write. -Undo re-enables the
# rules it names, so a log that any program could edit would let that program
# switch firewall rules back on by waiting for you to run -Undo.
$logDir  = Join-Path $env:ProgramData 'ZeroTierSentinel'
$logPath = Join-Path $logDir 'harden-log.json'

function Protect-LogDir {
  if (-not (Test-Path $logDir)) {
    New-Item -ItemType Directory -Force $logDir | Out-Null
    # SYSTEM and Administrators: full control. This account: read only.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    & icacls $logDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "${me}:(OI)(CI)RX" /Q | Out-Null
  }
}

function Show-Posture {
  Write-Host "`nCurrent inbound posture:" -ForegroundColor Cyan
  foreach ($line in (netsh advfirewall show allprofiles)) {
    if ($line -match '^(Domain|Private|Public)\s+Profile|^State\s|^Firewall Policy\s') {
      Write-Host "  $($line.Trim())"
    }
  }
}

# ---------------------------------------------------------------------- undo
if ($Undo) {
  if (-not (Test-Path $logPath)) {
    Write-Host "Nothing to undo: no $logPath" -ForegroundColor Yellow
    return
  }
  $log = Get-Content $logPath -Raw | ConvertFrom-Json
  $n = 0
  foreach ($entry in @($log.disabled)) {
    try {
      # Only ever switch back on a rule that is what this script disables: an
      # inbound Allow rule that exists and is currently off.
      $rule = Get-NetFirewallRule -Name ([string]$entry.name) -ErrorAction Stop
      if ([string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Allow') {
        Write-Host "  skipped     $($rule.DisplayName) (not an inbound Allow rule)" -ForegroundColor Yellow
        continue
      }
      if ([string]$rule.Enabled -eq 'True') {
        Write-Host "  already on  $($rule.DisplayName)" -ForegroundColor DarkGray
        continue
      }
      Enable-NetFirewallRule -Name $rule.Name -ErrorAction Stop
      Write-Host "  re-enabled  $($rule.DisplayName)" -ForegroundColor Green
      $n++
    } catch {
      Write-Host "  could not re-enable $($entry.displayName): $($_.Exception.Message)" -ForegroundColor Red
    }
  }
  Remove-Item $logPath -Force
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

  # A rule is only a hole if it restricts neither the program nor the port.
  if ($prog -and $prog -ne 'Any') { continue }
  if ($port -and $port -ne 'Any') { continue }

  # Only the untrusted perimeter: Public, or Any (which includes Public).
  $prof = [string]$r.Profile
  if ($prof -notmatch 'Public' -and $prof -ne 'Any') { continue }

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

Protect-LogDir
# Running it twice must not lose the first run's list, or -Undo could no
# longer restore those rules.
if (Test-Path $logPath) {
  try {
    $known = @($disabled | ForEach-Object { $_.name })
    foreach ($old in @((Get-Content $logPath -Raw | ConvertFrom-Json).disabled)) {
      if ($old.name -and $known -notcontains $old.name) { $disabled += $old }
    }
  } catch { }
}
[ordered]@{
  ts = (Get-Date).ToString('o')
  note = 'Written by harden.ps1. Run harden.ps1 -Undo to re-enable these.'
  disabled = $disabled
} | ConvertTo-Json -Depth 5 | Set-Content $logPath -Encoding UTF8

Write-Host "`nClosed $($disabled.Count) rule(s). Logged to $logPath" -ForegroundColor Cyan
Write-Host "Connections you open are unaffected - the firewall is stateful, so replies always come back in." -ForegroundColor Gray
Write-Host "Run  .\harden.ps1 -Undo  to put everything back." -ForegroundColor Gray
Show-Posture
Read-Host "`nPress Enter to close"
