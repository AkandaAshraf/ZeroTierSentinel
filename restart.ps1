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

$env:PSModulePath = [Environment]::GetFolderPath('ProgramFiles') + '\WindowsPowerShell\Modules;' + $PSHOME + '\Modules'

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

# Same rule as launch.ps1 and ztmon/core.py. An installed copy ignores
# ZTSENTINEL_DATA: this script runs elevated and sends the access key, so the
# key must come from the folder setup locked down.
function Get-DataDir {
  foreach ($pf in @([Environment]::GetFolderPath('ProgramFiles'),
                    [Environment]::GetFolderPath('ProgramFilesX86'), $env:ProgramW6432)) {
    if ($pf -and ($root.TrimEnd('\') + '\').StartsWith($pf.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
      return (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ZeroTierSentinel')
    }
  }
  if ($env:ZTSENTINEL_DATA) { return $env:ZTSENTINEL_DATA }
  return (Join-Path $root 'data')
}

function New-Nonce {
  $bytes = New-Object byte[] 16
  $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
  try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
  return -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Get-HmacHex {
  param([string]$Key, [string]$Message)
  $mac = New-Object Security.Cryptography.HMACSHA256 (, [Text.Encoding]::UTF8.GetBytes($Key))
  try {
    return -join ($mac.ComputeHash([Text.Encoding]::UTF8.GetBytes($Message)) | ForEach-Object { $_.ToString('x2') })
  } finally { $mac.Dispose() }
}

# What is listening on the port: 'free' (nothing), 'ours' (a dashboard that
# proved it holds the key) or 'stranger' (anything else). Only a random number
# is sent - never the key - so asking a stranger costs nothing. The same
# function as in launch.ps1.
function Test-Dashboard {
  param([int]$Port, [string]$Key, [int]$TimeoutMs = 4000)
  try {
    $probe = New-Object Net.Sockets.TcpClient
    try { $probe.Connect('127.0.0.1', $Port) } finally { $probe.Close() }
  } catch { return 'free' }
  if (-not $Key) { return 'stranger' }      # without the key nothing can be proved
  $nonce = New-Nonce
  $answer = ''
  try {
    $req = [Net.HttpWebRequest]::Create("http://127.0.0.1:$Port/hello?n=$nonce")
    $req.Proxy = $null                      # loopback, never through a proxy
    $req.AllowAutoRedirect = $false
    $req.KeepAlive = $false
    $req.Timeout = $TimeoutMs
    $req.ReadWriteTimeout = $TimeoutMs
    $resp = $req.GetResponse()
    try {
      if ([int]$resp.StatusCode -ne 200) { return 'stranger' }
      $reader = New-Object IO.StreamReader ($resp.GetResponseStream())
      $buffer = New-Object char[] 65
      $count = $reader.ReadBlock($buffer, 0, $buffer.Length)
      $answer = (New-Object string ($buffer, 0, $count)).Trim()
    } finally { $resp.Close() }
  } catch { return 'stranger' }
  if ($answer -ceq (Get-HmacHex -Key $Key -Message "zts-hello|$Port|$nonce")) { return 'ours' }
  return 'stranger'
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
$stranger = $false
$strangerAnswers = 0
while ((Get-Date) -lt $deadline) {
  Start-Sleep -Seconds 5
  try {
    $key = (Get-Content -LiteralPath $keyFile -Raw -ErrorAction Stop).Trim()
    # The key is sent only to a listener that has just proved it holds it.
    $listener = Test-Dashboard -Port 5055 -Key $key
    if ($listener -eq 'free') { Write-Host "  not answering yet" -ForegroundColor DarkGray; continue }
    if ($listener -ne 'ours') {
      if (-not $stranger) {
        Write-Host ("  another program is answering on port 5055 and is not ZeroTier Sentinel;" +
          " the access key was not sent to it") -ForegroundColor Yellow
      }
      $stranger = $true
      $strangerAnswers++
      if ($strangerAnswers -ge 6) { break }     # half a minute of it is not a slow start
      continue
    }
    $stranger = $false
    $strangerAnswers = 0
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
if (-not $ok -and $stranger) {
  Write-Host ("Another program is using port 5055, so the dashboard cannot be shown. Nothing was sent to it." +
    " Alerts still work. Close that program (netstat -ano | findstr :5055 shows its process id);" +
    " the dashboard takes the port back within half a minute.") -ForegroundColor Red
} elseif (-not $ok) { Write-Host "did not come up healthy in 4 minutes - check Task Scheduler" -ForegroundColor Red }

Read-Host "`nPress Enter to close"
