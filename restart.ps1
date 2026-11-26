<#
  restart.ps1 - stop both dashboards cleanly and start them again.

  A clean stop-kill-start is the quickest way back to a known-good state when
  a dashboard is stuck, and this reports whether the first collector pass
  actually succeeded instead of leaving you to guess from a blank page.

  Note on process counts: the Python environment's pythonw.exe is a launcher
  that starts a child interpreter, so ONE dashboard shows up as TWO pythonw.exe
  processes. Two per dashboard is correct, not a duplicate.
#>
[CmdletBinding()]
param(
  [switch]$StopOnly,
  # The sessions dashboard is on-demand by design; -All starts it too.
  [switch]$All
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
      [Security.Principal.WindowsBuiltInRole]::Administrator)) {
  $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
  if ($StopOnly) { $argList += '-StopOnly' }
  if ($All)      { $argList += '-All' }
  Start-Process "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $argList -Verb RunAs
  return
}

function Get-DataDir {
  if ($env:ZTSENTINEL_DATA) { return $env:ZTSENTINEL_DATA }
  foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432)) {
    if ($pf -and $root.StartsWith($pf, [StringComparison]::OrdinalIgnoreCase)) {
      return (Join-Path $env:ProgramData 'ZeroTierSentinel')
    }
  }
  return (Join-Path $root 'data')
}

$tasks = 'ZeroTier Sentinel', 'Active Sessions Monitor'

foreach ($t in $tasks) {
  try { Stop-ScheduledTask -TaskName $t -ErrorAction Stop; Write-Host "stopped task  $t" }
  catch { Write-Host "task not running: $t" -ForegroundColor DarkGray }
}
Start-Sleep -Seconds 2

# Kill leftovers. Match on this folder in the command line, so a pythonw.exe
# belonging to anything else on the machine is never touched.
$killed = 0
foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" -ErrorAction SilentlyContinue)) {
  $cmd = [string]$p.CommandLine
  if ($cmd -and $cmd.IndexOf($root, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and
      ($cmd -like '*sentinel_app.py*' -or $cmd -like '*sessions_app.py*')) {
    Write-Host ("killed PID {0}" -f $p.ProcessId) -ForegroundColor Yellow
    Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
    $killed++
  }
}
Write-Host "cleaned up $killed leftover process(es)"

if ($StopOnly) {
  Write-Host "`nBoth dashboards are stopped." -ForegroundColor Cyan
  Read-Host "Press Enter to close"
  return
}

Start-Sleep -Seconds 2
Start-ScheduledTask -TaskName 'ZeroTier Sentinel'
Write-Host "started  ZeroTier Sentinel (port 5055)" -ForegroundColor Green
if ($All) {
  Start-ScheduledTask -TaskName 'Active Sessions Monitor'
  Write-Host "started  Active Sessions Monitor (port 5056)" -ForegroundColor Green
}

# The first pass audits firewall rules, which is the slow one.
Write-Host "`nWaiting for the first collector pass (can take a minute or two)..." -ForegroundColor Cyan
$keyFile = Join-Path (Get-DataDir) 'api.key'
$deadline = (Get-Date).AddSeconds(240)
$ok = $false
while ((Get-Date) -lt $deadline) {
  Start-Sleep -Seconds 5
  try {
    $key = (Get-Content -LiteralPath $keyFile -Raw -ErrorAction Stop).Trim()
    $r = Invoke-RestMethod 'http://127.0.0.1:5055/api/state' -Headers @{ 'X-ZTS-Key' = $key } -TimeoutSec 20
    if ($r.ok) {
      Write-Host ("healthy: poll {0}ms, threat level {1}, elevated {2}" -f
        $r.pollDurationMs, $r.threatLevel, $r.elevated) -ForegroundColor Green
      $ok = $true
      break
    }
    Write-Host ("  still starting: {0}" -f $r.fatal) -ForegroundColor DarkGray
  } catch { Write-Host "  not answering yet" -ForegroundColor DarkGray }
}
if (-not $ok) { Write-Host "did not come up healthy in 4 minutes - check Task Scheduler" -ForegroundColor Red }

Read-Host "`nPress Enter to close"
