<#
  launch.ps1 - opens a dashboard.

  Starts the scheduled task if the dashboard is not already up, waits for it
  to answer, then opens it in a browser window of its own (a separate browser
  profile, isolated from your everyday browsing).

  The dashboard only answers a browser that has signed in. This script reads
  the access key from the state folder - which only your account and
  administrators can read - and uses it twice, without ever sending it:

  1. it asks whatever is listening on the port to prove that it holds the
     same key (a random number goes out, a keyed hash of it must come back).
     If the proof is wrong, another program has the port: the script says so
     and stops, and that program is sent nothing;
  2. it makes a one-time sign-in ticket from the key and opens the browser
     with that. The ticket works once, for a minute, on this port only.
#>
[CmdletBinding()]
param(
    [ValidateSet('sentinel', 'sessions')]
    [string]$App = 'sentinel',
    [switch]$NoBrowser
)

$env:PSModulePath = [Environment]::GetFolderPath('ProgramFiles') + '\WindowsPowerShell\Modules;' + $PSHOME + '\Modules'

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$cfg = @{
    sentinel = @{ Port = 5055; Task = 'ZeroTier Sentinel';        Title = 'ZeroTier Sentinel' }
    sessions = @{ Port = 5056; Task = 'Active Sessions Monitor';  Title = 'Active Sessions' }
}[$App]

$port = $cfg.Port

# Same rule as ztmon/core.py: an installed copy keeps state in ProgramData, a
# checkout keeps it beside the code. ZTSENTINEL_DATA moves a checkout's state
# and is ignored by an installed copy, whose key must come from the folder
# setup locked down and from nowhere a stray environment variable points.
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

function Show-Message($text, $title, $icon) {
    [void][Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')
    [Windows.Forms.MessageBox]::Show($text, $title, 'OK', $icon) | Out-Null
}

# The access key, or nothing if it is missing, unreadable or not a key.
function Read-AccessKey {
    param([string]$Path)
    try {
        $text = (Get-Content -LiteralPath $Path -Raw -ErrorAction Stop).Trim()
        if ($text -cmatch '^[A-Za-z0-9_-]{32,}$') { return $text }
    } catch { }
    return $null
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
# is sent - no key, no ticket, no cookie - so asking a stranger costs nothing.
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
        $req.Proxy = $null                    # loopback, never through a proxy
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

# A one-time sign-in ticket: <milliseconds>.<nonce>.<keyed hash of both and the port>
function New-Ticket {
    param([int]$Port, [string]$Key)
    $ms = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $nonce = New-Nonce
    return "$ms.$nonce." + (Get-HmacHex -Key $Key -Message "zts-ticket|$Port|$ms|$nonce")
}

$keyFile = Join-Path (Get-DataDir) 'api.key'
$key = Read-AccessKey -Path $keyFile

# 1. bring the dashboard up if nothing is listening
$state = Test-Dashboard -Port $port -Key $key
if ($state -eq 'free') {
    try {
        Start-ScheduledTask -TaskName $cfg.Task -ErrorAction Stop
    } catch {
        Show-Message ("The scheduled task '$($cfg.Task)' is not registered yet.`n`n" +
            "Right-click setup.ps1 and choose 'Run with PowerShell' to finish installing.") `
            'ZeroTier Sentinel - setup needed' 'Warning'
        exit 1
    }
    # The app writes the key on its first start, so keep looking for it too.
    $deadline = (Get-Date).AddSeconds(45)
    do {
        Start-Sleep -Milliseconds 500
        if (-not $key) { $key = Read-AccessKey -Path $keyFile }
        $state = Test-Dashboard -Port $port -Key $key
    } while ($state -ne 'ours' -and (Get-Date) -lt $deadline)
}

if ($state -eq 'free') {
    Show-Message ("$($cfg.Title) did not start within 45 seconds.`n`n" +
        "Check Task Scheduler for '$($cfg.Task)', or run restart.ps1.") `
        'ZeroTier Sentinel - start failed' 'Error'
    exit 1
}

if ($state -ne 'ours' -and -not $key) {
    Show-Message ("The access key could not be read from`n$keyFile`n`n" +
        "Without it this shortcut cannot tell whether the program on port $port is the " +
        "dashboard, so nothing was opened. If the dashboard was installed by a different " +
        "Windows account, sign in as that account or run setup.ps1 again.") `
        'ZeroTier Sentinel - locked' 'Warning'
    exit 1
}

# 2. never hand anything to a listener that could not prove it is the dashboard
if ($state -ne 'ours') {
    Show-Message ("Another program is using port $port.`n`n" +
        "Something is listening on 127.0.0.1:$port, but it is not this copy of $($cfg.Title): " +
        "it could not prove that it holds the access key. The dashboard was not opened and " +
        "nothing was sent to that program.`n`n" +
        "Close the program that is using the port (netstat -ano | findstr :$port shows its " +
        "process id), then use this shortcut again. Alerts are not affected.") `
        'ZeroTier Sentinel - port in use' 'Error'
    exit 1
}

if ($NoBrowser) { exit 0 }

# 3. sign the browser in with a ticket. The key itself never leaves this script.
$url = "http://127.0.0.1:$port/?t=" + (New-Ticket -Port $port -Key $key)

# 4. open in a browser profile reserved for these dashboards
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
    # No Chromium-family browser: fall back to whatever the system default is.
    # That browser keeps the address in its history and may sync it, which is
    # harmless here: the address holds a ticket, not the key. The ticket is
    # spent by this first visit and expires after a minute regardless, and the
    # dashboard answers it with a redirect to the bare address. What the
    # browser is left holding is a session cookie that dies with the
    # dashboard process.
    Start-Process $url
}
