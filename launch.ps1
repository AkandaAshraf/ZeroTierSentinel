<#
  launch.ps1 - opens a dashboard.

  Starts the scheduled task if the dashboard is not already up, waits for it
  to answer, then opens it in a browser window of its own (a separate browser
  profile, isolated from your everyday browsing).

  The dashboard only answers requests that carry its access key. This script
  reads the key from the state folder - which only your account and
  administrators can read - and hands it to the browser once.
#>
[CmdletBinding()]
param(
    [ValidateSet('sentinel', 'sessions')]
    [string]$App = 'sentinel',
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$cfg = @{
    sentinel = @{ Port = 5055; Task = 'ZeroTier Sentinel';        Title = 'ZeroTier Sentinel' }
    sessions = @{ Port = 5056; Task = 'Active Sessions Monitor';  Title = 'Active Sessions' }
}[$App]

$port = $cfg.Port

# Same rule as ztmon/core.py: an installed copy keeps state in ProgramData, a
# checkout keeps it beside the code.
function Get-DataDir {
    if ($env:ZTSENTINEL_DATA) { return $env:ZTSENTINEL_DATA }
    foreach ($pf in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432)) {
        if ($pf -and $root.StartsWith($pf, [StringComparison]::OrdinalIgnoreCase)) {
            return (Join-Path $env:ProgramData 'ZeroTierSentinel')
        }
    }
    return (Join-Path $root 'data')
}

function Show-Message($text, $title, $icon) {
    [void][Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')
    [Windows.Forms.MessageBox]::Show($text, $title, 'OK', $icon) | Out-Null
}

function Test-Port {
    param([int]$Port)
    try {
        $c = New-Object Net.Sockets.TcpClient
        $c.Connect('127.0.0.1', $Port)
        $c.Close()
        return $true
    } catch { return $false }
}

# 1. bring the dashboard up if it is not already listening
if (-not (Test-Port -Port $port)) {
    try {
        Start-ScheduledTask -TaskName $cfg.Task -ErrorAction Stop
    } catch {
        Show-Message ("The scheduled task '$($cfg.Task)' is not registered yet.`n`n" +
            "Right-click setup.ps1 and choose 'Run with PowerShell' to finish installing.") `
            'ZeroTier Sentinel - setup needed' 'Warning'
        exit 1
    }
    $deadline = (Get-Date).AddSeconds(45)
    while ((Get-Date) -lt $deadline -and -not (Test-Port -Port $port)) {
        Start-Sleep -Milliseconds 500
    }
}

if (-not (Test-Port -Port $port)) {
    Show-Message ("$($cfg.Title) did not start within 45 seconds.`n`n" +
        "Check Task Scheduler for '$($cfg.Task)', or run restart.ps1.") `
        'ZeroTier Sentinel - start failed' 'Error'
    exit 1
}

if ($NoBrowser) { exit 0 }

# 2. read the access key (the app writes it on first start, so allow a moment)
$keyFile = Join-Path (Get-DataDir) 'api.key'
$key = $null
$deadline = (Get-Date).AddSeconds(10)
while (-not $key -and (Get-Date) -lt $deadline) {
    try { $key = (Get-Content -LiteralPath $keyFile -Raw -ErrorAction Stop).Trim() } catch { Start-Sleep -Milliseconds 400 }
}
if (-not $key -or $key -notmatch '^[A-Za-z0-9_-]{32,}$') {
    Show-Message ("The access key could not be read from`n$keyFile`n`n" +
        "The dashboard is running but will show as locked. If it was installed by a " +
        "different Windows account, sign in as that account or run setup.ps1 again.") `
        'ZeroTier Sentinel - locked' 'Warning'
    $url = "http://127.0.0.1:$port/"
} else {
    $url = "http://127.0.0.1:$port/?k=$key"
}

# 3. open in a browser profile reserved for these dashboards
$profileDir = Join-Path $env:LOCALAPPDATA 'ZeroTierSentinel\browser'
$browsers = @(
    "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe",
    "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\Application\brave.exe",
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles\Chromium\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
)
$exe = $browsers | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

if ($exe) {
    Start-Process -FilePath $exe -ArgumentList @(
        "--user-data-dir=`"$profileDir`"",
        "--app=$url",
        '--no-first-run',
        '--no-default-browser-check',
        '--disable-background-networking',
        '--window-size=1500,980'
    )
} else {
    Start-Process $url   # fall back to whatever the system default is
}
