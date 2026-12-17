<#
  One-pass collector for ZeroTier Sentinel / Active Sessions Monitor.

  Emits a SINGLE JSON object on stdout and nothing else - the Python side
  (ztmon/core.py) parses stdout wholesale, so every diagnostic has to go into
  the `errors` map instead of being written out. Each section is independently
  guarded: a section that needs elevation we do not have degrades to an empty
  list plus an entry in `errors`, never a hard failure.
#>
[CmdletBinding()]
param(
  [int]$LogonLookbackMinutes = 1440,
  [int]$MaxEvents = 400,
  [switch]$IncludeFirewallRules
)

# Must stay the first statement. Windows PowerShell looks for modules in the
# user's Documents folder first, and this runs elevated: load them only from
# where administrators alone can write. (ztmon/core.py: PS_MODULE_PATH.)
$env:PSModulePath = [Environment]::GetFolderPath('ProgramFiles') + '\WindowsPowerShell\Modules;' + $PSHOME + '\Modules'

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
# Account and share names are not always ASCII. Without this PowerShell writes
# stdout in the console's legacy code page and the Python side reads mojibake.
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }

$errors = [ordered]@{}
function Note($key, $msg) { if (-not $errors.Contains($key)) { $errors[$key] = [string]$msg } }

# PowerShell renders a 1-element array as a bare object and an empty one as {};
# core.py normalises that, but emitting real arrays keeps the payload honest.
function AsArray($v) {
  if ($null -eq $v) { return @() }
  # @() around a generic list fails in Windows PowerShell 5.1 ("Argument
  # types do not match"); its own ToArray does not.
  if ($v -is [System.Collections.Generic.List[object]]) { return ,$v.ToArray() }
  return @($v)
}

# Rows are gathered in lists. `$rows += $row` copies the whole array each time,
# which is fine for ten rows and takes minutes for the tens of thousands a
# flood of connections or sign-in events produces - exactly when a pass must
# not be late.
function NewList { return ,(New-Object System.Collections.Generic.List[object]) }

$elevated = $false
try {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $elevated = (New-Object Security.Principal.WindowsPrincipal $id).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
} catch { Note 'elevated' $_.Exception.Message }

# ---------------------------------------------------------------- interfaces
# Every address this host owns. threat.py treats traffic whose remote end is
# one of these as the PC talking to itself, so this list must be complete.
$localIps = @()
$allAddrs = @()
try {
  $allAddrs = @(Get-NetIPAddress -EA Stop |
    Where-Object { $_.IPAddress -and $_.AddressState -ne 'Invalid' })
  $localIps = @($allAddrs |
    ForEach-Object { ($_.IPAddress -split '%')[0] } | Sort-Object -Unique)
} catch { Note 'localIps' $_.Exception.Message }

# NetworkCategory names differ from firewall profile names; the detector keys
# exposure decisions off the firewall's vocabulary.
$catToProfile = @{ 'Public' = 'Public'; 'Private' = 'Private'; 'DomainAuthenticated' = 'Domain' }

$ztInterfaces = NewList
$nwidByIf = @{}
try {
  foreach ($a in @(Get-NetAdapter -EA Stop |
      Where-Object { $_.InterfaceDescription -like '*ZeroTier*' -or $_.Name -like 'ZeroTier*' })) {
    # The adapter name carries the 16-hex-digit network id in square brackets.
    $nwid = $null
    if ($a.Name -match '\[([0-9a-fA-F]{16})\]') { $nwid = $matches[1].ToLower() }
    # Addresses plus their real prefix lengths: a ZeroTier network is not
    # always a /24, and the detector decides "is this peer on my mesh" from it.
    $ips = NewList
    $nets = NewList
    try {
      foreach ($addr in @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -EA Stop |
          Where-Object { $_.IPAddress })) {
        $bare = ($addr.IPAddress -split '%')[0]
        $ips.Add($bare)
        $nets.Add(('{0}/{1}' -f $bare, [int]$addr.PrefixLength))
      }
    } catch { }
    $prof = $null
    try {
      $cat = [string](Get-NetConnectionProfile -InterfaceIndex $a.ifIndex -EA Stop).NetworkCategory
      if ($cat) {
        $prof = $catToProfile[$cat]
        if (-not $prof) { $prof = $cat }
      }
    } catch { }
    $nwidByIf[[int]$a.ifIndex] = $nwid
    $ztInterfaces.Add([ordered]@{
      name = $a.Name; ifIndex = [int]$a.ifIndex; nwid = $nwid
      ips = AsArray $ips; nets = AsArray $nets; profile = $prof; status = [string]$a.Status
    })
  }
} catch { Note 'ztInterfaces' $_.Exception.Message }

# Lookups by key, not `-contains` over an array: these are asked once per
# connection, and there can be thousands of connections.
$nwidByIp = @{}
foreach ($i in $ztInterfaces) { foreach ($ip in $i.ips) { $nwidByIp[[string]$ip] = $i.nwid } }

# A peer that signs in over IPv6 link-local shows up as fe80::..., an address
# every adapter has and no subnet test can place. The neighbour table of the
# ZeroTier adapter can: an fe80 address seen there is a ZeroTier peer.
$ztNeighbors = NewList
if ($ztInterfaces.Count -gt 0) {
  try {
    foreach ($n in @(Get-NetNeighbor -AddressFamily IPv6 -EA Stop)) {
      $i = [int]$n.ifIndex
      if (-not $nwidByIf.ContainsKey($i)) { continue }
      $ip = ([string]$n.IPAddress -split '%')[0]
      if ($ip -notlike 'fe80:*') { continue }
      $state = [string]$n.State
      if ($state -eq 'Unreachable' -or $state -eq 'Incomplete') { continue }
      $ztNeighbors.Add([ordered]@{ ip = $ip; nwid = $nwidByIf[$i] })
    }
  } catch { Note 'ztNeighbors' $_.Exception.Message }
}

# ------------------------------------------------- other VPNs and overlays
# Raw facts only: which adapters, built-in VPN profiles and running services
# exist. Deciding which of them is a VPN happens in ztmon/vpn.py, where the
# matching can be unit-tested without a Windows machine.
$vpnConnections = NewList
if (Get-Command Get-VpnConnection -EA SilentlyContinue) {
  foreach ($allUsers in @($false, $true)) {
    try {
      $profiles = @()
      if ($allUsers) { $profiles = @(Get-VpnConnection -AllUserConnection -EA Stop) }
      else { $profiles = @(Get-VpnConnection -EA Stop) }
      foreach ($v in $profiles) {
        $vpnConnections.Add([ordered]@{
          name = [string]$v.Name; server = [string]$v.ServerAddress
          status = [string]$v.ConnectionStatus; tunnelType = [string]$v.TunnelType
          allUsers = [bool]$allUsers
        })
      }
    } catch { Note 'vpnConnections' $_.Exception.Message }
  }
} else {
  Note 'vpnConnections' 'this edition of Windows has no built-in VPN client to list'
}

# Interfaces that carry a default route. A VPN that takes all traffic either
# owns 0.0.0.0/0 (or ::/0) or splits it into two halves that together cover
# everything, which outranks the real default route without replacing it.
$defaultRouteIf = @{}
try {
  $halves = @{}
  foreach ($r in @(Get-NetRoute -EA Stop)) {
    $prefix = [string]$r.DestinationPrefix
    $i = [int]$r.ifIndex
    if ($prefix -eq '0.0.0.0/0' -or $prefix -eq '::/0') { $defaultRouteIf[$i] = $true }
    elseif ($prefix -eq '0.0.0.0/1' -or $prefix -eq '128.0.0.0/1') {
      if (-not $halves.ContainsKey($i)) { $halves[$i] = @{} }
      $halves[$i][$prefix] = $true
      if ($halves[$i].Count -eq 2) { $defaultRouteIf[$i] = $true }
    }
  }
} catch { Note 'netRoutes' $_.Exception.Message }

$netAdapters = NewList
try {
  $ipsByIf = @{}
  foreach ($addr in $allAddrs) {
    $i = [int]$addr.InterfaceIndex
    if (-not $ipsByIf.ContainsKey($i)) { $ipsByIf[$i] = NewList }
    $ipsByIf[$i].Add(($addr.IPAddress -split '%')[0])
  }
  $adapterNames = @{}
  # Get-NetAdapter leaves out the loopback interface and the hidden WAN
  # miniports every PC has, which is exactly the list wanted here.
  foreach ($a in @(Get-NetAdapter -EA Stop)) {
    $i = [int]$a.ifIndex
    $adapterNames[[string]$a.Name] = $true
    $netAdapters.Add([ordered]@{
      name = [string]$a.Name; description = [string]$a.InterfaceDescription
      status = [string]$a.Status; ifIndex = $i
      ips = AsArray $ipsByIf[$i]; defaultRoute = [bool]$defaultRouteIf[$i]
    })
  }
  # A connected built-in VPN is a dial-up style interface, not an adapter, so
  # it is missing from the list above. Windows names that interface after the
  # profile; report its addresses and routing under the profile's name.
  foreach ($v in $vpnConnections) {
    if ($v.status -ne 'Connected' -or $adapterNames.ContainsKey($v.name)) { continue }
    $own = @($allAddrs | Where-Object { [string]$_.InterfaceAlias -eq $v.name })
    if ($own.Count -eq 0) { continue }
    $i = [int]$own[0].InterfaceIndex
    $adapterNames[$v.name] = $true
    $netAdapters.Add([ordered]@{
      name = $v.name; description = ''; status = 'Up'; ifIndex = $i
      ips = AsArray $ipsByIf[$i]; defaultRoute = [bool]$defaultRouteIf[$i]
    })
  }
} catch { Note 'netAdapters' $_.Exception.Message }

$runningServices = NewList
try {
  foreach ($s in @(Get-Service -EA SilentlyContinue | Where-Object { $_.Status -eq 'Running' })) {
    $runningServices.Add([ordered]@{ name = [string]$s.Name; displayName = [string]$s.DisplayName })
  }
} catch { Note 'runningServices' $_.Exception.Message }

# ------------------------------------------- OpenVPN and WireGuard tunnels
# Both keep their tunnels where this collector can read them, and that says
# more than an adapter can: whether this PC waits for others to connect in.
# Only facts leave this script; ztmon/vpn.py decides what they mean.
#
# An OpenVPN config file can hold private keys and certificates between
# <tags>. Nothing between tags leaves this script (only the tag's name does,
# so the Python side knows a static key is there), and of the settings outside
# tags only those named below. Some are passed as their name alone: their
# arguments can name a password file or carry a plugin's settings.
#
# The file is read the way OpenVPN reads it (options.c), because a config that
# reads one way here and another way to OpenVPN would let a server pass for a
# client: 255 bytes at a time, so a longer line is several lines; words split
# by parse_line's rules; a block opened by a line that is one word in <>,
# however quoted, and closed only by a line starting with exactly </name>;
# setting names matched exactly, case included.
function Split-OvpnLine([string]$line) {
  # One line as OpenVPN's parse_line splits it: words between whitespace,
  # "double quotes" with backslash escapes, 'single quotes' without, a
  # backslash escaping the next character, and a # or ; at the start of a word
  # ending the line. $null for a line OpenVPN refuses (an unclosed quote).
  $words = New-Object Collections.Generic.List[string]
  if ($line.IndexOfAny([char[]]'"''\') -lt 0) {
    foreach ($w in ($line -split '\s+')) {
      if ($w -eq '') { continue }
      if ($w[0] -eq '#' -or $w[0] -eq ';') { break }
      $words.Add($w)
    }
    return ,$words.ToArray()
  }
  $state = 0      # 0 between words, 1 in "quotes", 2 in a plain word, 4 in 'quotes'
  $escape = $false
  $word = New-Object Text.StringBuilder
  foreach ($ch in ($line + ' ').ToCharArray()) {
    if (-not $escape -and $ch -eq '\' -and $state -ne 4) { $escape = $true; continue }
    $out = $null
    $space = [char]::IsWhiteSpace($ch)
    if ($state -eq 0) {
      if (-not $space) {
        if ($ch -eq '#' -or $ch -eq ';') { break }
        if (-not $escape -and $ch -eq '"') { $state = 1 }
        elseif (-not $escape -and $ch -eq "'") { $state = 4 }
        else { $out = $ch; $state = 2 }
      }
    } elseif ($state -eq 2) {
      if (-not $escape -and $space) { $state = 3 } else { $out = $ch }
    } elseif ($state -eq 1) {
      if (-not $escape -and $ch -eq '"') { $state = 3 } else { $out = $ch }
    } else {
      if ($ch -eq "'") { $state = 3 } else { $out = $ch }
    }
    if ($state -eq 3) { $words.Add($word.ToString()); [void]$word.Clear(); $state = 0 }
    if ($null -ne $out) { [void]$word.Append($out) }
    $escape = $false
  }
  if ($state -eq 1 -or $state -eq 4) { return $null }
  return ,$words.ToArray()
}

function Read-OvpnText([string]$text) {
  # The settings of one config file that say what it sets up, each as its
  # words, at the place of its last appearance (the last one is the one that
  # counts); the first few `remote` lines; and the names of its blocks.
  $keepWords = @('client', 'tls-client', 'tls-server', 'pull', 'mode', 'server', 'server-ipv6',
                 'server-bridge', 'port', 'lport', 'proto', 'dev', 'dev-type', 'local',
                 'management', 'verify-client-cert', 'client-cert-not-required', 'duplicate-cn',
                 'client-to-client', 'redirect-gateway', 'nobind', 'float')
  $nameOnly = @('secret', 'tls-auth', 'tls-crypt', 'tls-crypt-v2', 'auth-user-pass-verify',
                'plugin', 'management-client-auth', 'config')
  $settings = New-Object Collections.Specialized.OrderedDictionary
  $remotes = NewList
  $blocks = NewList
  $block = $null
  $nested = $null
  foreach ($raw in $text.Split("`n")) {
    for ($at = 0; $at -eq 0 -or $at -lt $raw.Length; $at += 255) {
      $chunk = ''
      if ($raw.Length -gt $at) { $chunk = $raw.Substring($at, [Math]::Min(255, $raw.Length - $at)) }
      $trimmed = $chunk.TrimStart()
      if ($block) {
        if ($trimmed.StartsWith("</$block>", [StringComparison]::Ordinal)) { $block = $null; $nested = $null; continue }
        # key or certificate material; only a <connection> holds settings
        if ($block -cne 'connection') { continue }
        if ($nested) {
          if ($trimmed.StartsWith("</$nested>", [StringComparison]::Ordinal)) { $nested = $null }
          continue
        }
      }
      $words = Split-OvpnLine $chunk.Trim()
      if ($null -eq $words -or $words.Count -eq 0) { continue }
      # OpenVPN drops a leading -- before it looks for a tag or a setting
      if ($words[0].Length -ge 3 -and $words[0].StartsWith('--')) { $words[0] = $words[0].Substring(2) }
      $first = $words[0]
      if ($words.Count -eq 1 -and $first.Length -ge 2 -and $first.StartsWith('<') -and $first.EndsWith('>')) {
        $tag = $first.Substring(1, $first.Length - 2)
        if ($block) { $nested = $tag }
        else {
          $block = $tag
          if ($blocks.Count -lt 32) { $blocks.Add($(if ($tag.Length -gt 32) { $tag.Substring(0, 32) } else { $tag })) }
        }
        continue
      }
      # "setenv opt" applies the setting after it, if OpenVPN knows it
      if ($words.Count -gt 2 -and $first -ceq 'setenv' -and $words[1] -ceq 'opt') {
        $words = @($words[2..($words.Count - 1)])
      }
      $name = $words[0]
      $kept = $null
      if ($name -ceq 'remote' -or ($keepWords -ccontains $name -and -not $block)) {
        $kept = NewList
        $kept.Add($name)
        foreach ($w in @($words | Select-Object -Skip 1 -First 6)) {
          $kept.Add($(if ($w.Length -gt 96) { $w.Substring(0, 96) } else { $w }))
        }
      } elseif ($nameOnly -ccontains $name -and -not $block) {
        $kept = NewList
        $kept.Add($name)
      }
      if ($null -eq $kept) { continue }
      if ($name -ceq 'remote') {
        if ($remotes.Count -lt 8) { $remotes.Add($kept.ToArray()) }
        continue
      }
      if ($settings.Contains($name)) { $settings.Remove($name) }
      $settings.Add($name, $kept.ToArray())
    }
  }
  $lines = NewList
  foreach ($v in $settings.Values) { $lines.Add($v) }
  foreach ($v in $remotes) { $lines.Add($v) }
  return [ordered]@{ lines = AsArray $lines; blocks = AsArray $blocks }
}

function Read-OvpnFile([string]$path, [int]$maxBytes) {
  # The file's text, one character per byte as OpenVPN counts them, opened so
  # that a program holding it open for writing does not stop the read.
  $stream = New-Object IO.FileStream $path, 'Open', 'Read', 'ReadWrite, Delete'
  try {
    if ($stream.Length -gt $maxBytes) { return $null }
    $bytes = New-Object byte[] ([int]$stream.Length)
    $read = 0
    while ($read -lt $bytes.Length) {
      $n = $stream.Read($bytes, $read, $bytes.Length - $read)
      if ($n -le 0) { break }
      $read += $n
    }
  } finally { $stream.Dispose() }
  $start = 0
  if ($read -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $start = 3 }
  return [Text.Encoding]::GetEncoding(28591).GetString($bytes, $start, $read - $start)
}

function Test-NoLinkBetween([string]$base, [string]$path) {
  # True if no folder from $base down to $path, nor $path itself, is a link.
  # Checked again right before a file is opened, not only when its folder was
  # listed: a folder can be swapped for a link in between.
  $at = $path
  while ($at.Length -ge $base.Length) {
    $attrs = [IO.File]::GetAttributes($at)
    if ($attrs -band [IO.FileAttributes]::ReparsePoint) { return $false }
    if ($at.Length -eq $base.Length) { break }
    $at = [IO.Path]::GetDirectoryName($at)
    if (-not $at) { return $false }
  }
  return $true
}

function Read-OvpnFolder([string]$dir, [string]$kind, $into, [string[]]$extensions = @('.ovpn')) {
  # Config files two folders deep, as OpenVPN GUI finds them. A link (file
  # or folder) is never followed: this runs elevated, and a link planted in
  # a folder the user can write could point at a file only administrators
  # may read. A file that cannot be read is still listed, as unreadable.
  if (-not $dir) { return }
  $maxFiles = 64
  $maxBytes = 262144
  $base = (New-Object IO.DirectoryInfo $dir).FullName.TrimEnd('\')
  $pending = New-Object Collections.Queue
  $pending.Enqueue(@($base, 0))
  while ($pending.Count -gt 0) {
    $item = $pending.Dequeue()
    $info = New-Object IO.DirectoryInfo ([string]$item[0])
    if (-not $info.Exists -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
    $entries = @()
    try { $entries = @($info.GetFileSystemInfos() | Sort-Object Name) }
    catch { Note 'openvpnConfigs' $_.Exception.Message; continue }
    foreach ($entry in $entries) {
      if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
      if ($entry -is [IO.DirectoryInfo]) {
        if ([int]$item[1] -lt 2) { $pending.Enqueue(@($entry.FullName, ([int]$item[1] + 1))) }
        continue
      }
      if ($extensions -notcontains $entry.Extension) { continue }
      if ($into.Count -ge $maxFiles) { Note 'openvpnConfigs' "more than $maxFiles config files; the rest were not read"; return }
      $row = [ordered]@{
        folder = $kind; name = $entry.BaseName
        file = $entry.FullName.Substring($base.Length).TrimStart('\')
        lines = @(); blocks = @(); tooBig = $false; unreadable = $false
      }
      try {
        if (-not (Test-NoLinkBetween $base $entry.FullName)) { continue }
        $text = Read-OvpnFile $entry.FullName $maxBytes
        if ($null -eq $text) { $row.tooBig = $true }
        else {
          $parsed = Read-OvpnText $text
          $row.lines = $parsed.lines; $row.blocks = $parsed.blocks
        }
      } catch {
        $row.unreadable = $true
        Note 'openvpnConfigs' $_.Exception.Message
      }
      $into.Add($row)
    }
  }
}

$openvpnConfigs = NewList
$openvpnAutoStart = $false
$ovpnExtensions = @('.ovpn')
try {
  $pfDir = [Environment]::GetFolderPath('ProgramFiles')
  $systemDir = Join-Path $pfDir 'OpenVPN\config'
  $autoDir = Join-Path $pfDir 'OpenVPN\config-auto'
  # Where the installer put them; HKLM is written by administrators only.
  try {
    $key = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64').OpenSubKey('SOFTWARE\OpenVPN')
    if ($key) {
      $v = [string]$key.GetValue('config_dir'); if ($v) { $systemDir = $v }
      $v = [string]$key.GetValue('autostart_config_dir'); if ($v) { $autoDir = $v }
      # the extension OpenVPN GUI and the service look for, if not .ovpn
      $v = [string]$key.GetValue('config_ext')
      if ($v -match '^[A-Za-z0-9]{1,8}$') { $ovpnExtensions += ".$v" }
    }
  } catch { }
  # The configs in config-auto are started by this service when Windows
  # starts, before anyone signs in.
  try {
    $svc = Get-Service -Name 'OpenVPNService' -EA Stop
    $openvpnAutoStart = ([string]$svc.StartType) -eq 'Automatic'
  } catch { }
  Read-OvpnFolder $autoDir 'auto' $openvpnConfigs $ovpnExtensions
  Read-OvpnFolder $systemDir 'system' $openvpnConfigs $ovpnExtensions
  if ($env:USERPROFILE) { Read-OvpnFolder (Join-Path $env:USERPROFILE 'OpenVPN\config') 'user' $openvpnConfigs $ovpnExtensions }
  if ($env:APPDATA) { Read-OvpnFolder (Join-Path $env:APPDATA 'OpenVPN Connect\profiles') 'connect' $openvpnConfigs }
} catch { Note 'openvpnConfigs' $_.Exception.Message }

# Which configs are running: OpenVPN names its config on its command line.
# Another account's process (a config-auto tunnel runs as SYSTEM) only shows
# its command line to an elevated collector.
$openvpnProcesses = NewList
try {
  foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='openvpn.exe'" -EA Stop)) {
    $cmd = [string]$p.CommandLine
    if ($cmd.Length -gt 2000) { $cmd = $cmd.Substring(0, 2000) }
    $openvpnProcesses.Add([ordered]@{ pid = [int]$p.ProcessId; path = [string]$p.ExecutablePath; commandLine = $cmd })
  }
} catch { Note 'openvpnProcesses' $_.Exception.Message }

# Each WireGuard tunnel is a service named after it, there whether or not
# the tunnel is up; its start type says whether it comes up with Windows.
$wireguardTunnels = NewList
try {
  foreach ($s in @(Get-Service -Name 'WireGuardTunnel$*' -EA Stop)) {
    $name = [string]$s.Name
    $wireguardTunnels.Add([ordered]@{
      name = $name.Substring($name.IndexOf('$') + 1)
      status = [string]$s.Status; startType = [string]$s.StartType
    })
  }
} catch { Note 'wireguardTunnels' $_.Exception.Message }

function Invoke-Bounded([string]$exe, [string]$arguments, [int]$ms) {
  # A program's output, or an error if it does not finish in time: a tunnel
  # that does not answer must cost seconds, not the pass.
  $psi = New-Object Diagnostics.ProcessStartInfo $exe, $arguments
  $psi.UseShellExecute = $false
  $psi.CreateNoWindow = $true
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $proc = [Diagnostics.Process]::Start($psi)
  $out = $proc.StandardOutput.ReadToEndAsync()
  $null = $proc.StandardError.ReadToEndAsync()
  if (-not $proc.WaitForExit($ms)) {
    try { $proc.Kill() } catch { }
    throw "$(Split-Path $exe -Leaf) did not answer within $([int]($ms / 1000)) s"
  }
  if ($proc.ExitCode -ne 0) { throw "$(Split-Path $exe -Leaf) exited with $($proc.ExitCode)" }
  return $out.Result
}

# What the running tunnels look like from inside: their listening port and
# their peers. "wg show <field>" prints one field per line and never the
# private keys ("wg show" alone and "dump" would). Only the copy in Program
# Files is run, and only elevated, which is what wg.exe needs anyway.
$wgShow = [ordered]@{}
$wgExe = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'WireGuard\wg.exe'
if (@($wireguardTunnels | Where-Object { $_.status -eq 'Running' }).Count -gt 0) {
  if (-not $elevated) {
    Note 'wgShow' 'reading WireGuard tunnels needs an elevated collector'
  } elseif (-not (Test-Path -LiteralPath $wgExe -PathType Leaf)) {
    Note 'wgShow' 'wg.exe is not in the WireGuard folder in Program Files'
  } else {
    foreach ($field in 'listen-port', 'endpoints', 'allowed-ips', 'latest-handshakes', 'persistent-keepalive') {
      try {
        $text = Invoke-Bounded $wgExe "show all $field" 5000
        # Each line is tab-separated; it is sent as its parts, because the
        # Python side drops control characters such as tabs.
        $rows = NewList
        foreach ($line in @(($text -split "`r?`n") | Where-Object { $_ } | Select-Object -First 512)) {
          $rows.Add(@($line -split "`t"))
        }
        $wgShow[$field] = AsArray $rows
      } catch { Note 'wgShow' $_.Exception.Message; break }
    }
  }
}

# -------------------------------------------------------------- ZeroTier API
# The service keeps its API token under ProgramData (admin-only). The ZeroTier
# desktop UI keeps a copy the signed-in user can read, so fall back to that and
# the mesh view survives an unelevated run.
$zt = [ordered]@{
  ok = $false; address = $null; version = $null; online = $null
  networks = @(); peers = @(); peerCount = 0; directPeers = 0
}
try {
  $ztDir = Join-Path $env:ProgramData 'ZeroTier\One'
  $token = $null
  foreach ($tokenFile in @((Join-Path $ztDir 'authtoken.secret'),
                           (Join-Path $env:LOCALAPPDATA 'ZeroTier\authtoken.secret'))) {
    try {
      $token = (Get-Content $tokenFile -Raw -EA Stop).Trim()
      if ($token) { break }
    } catch { }
  }
  if (-not $token) { throw 'no readable ZeroTier API token' }
  $port  = 9993
  try { $port = [int]((Get-Content (Join-Path $ztDir 'zerotier-one.port') -Raw -EA Stop).Trim()) } catch { }
  $hdr  = @{ 'X-ZT1-Auth' = $token }
  $base = "http://127.0.0.1:$port"
  $status = Invoke-RestMethod -Uri "$base/status" -Headers $hdr -TimeoutSec 5 -EA Stop
  $zt.ok      = $true
  $zt.address = $status.address
  $zt.version = $status.version
  $zt.online  = [bool]$status.online

  $nets = NewList
  foreach ($n in AsArray (Invoke-RestMethod -Uri "$base/network" -Headers $hdr -TimeoutSec 5 -EA Stop)) {
    $nets.Add([ordered]@{
      nwid = $n.id; name = $n.name; status = $n.status; type = $n.type
      assignedAddresses = AsArray $n.assignedAddresses
      routes = AsArray ($n.routes | ForEach-Object { $_.target })
      allowDefault = $n.allowDefault; allowGlobal = $n.allowGlobal; bridge = $n.bridge
    })
  }
  $zt.networks = AsArray $nets

  $peers = NewList
  foreach ($p in AsArray (Invoke-RestMethod -Uri "$base/peer" -Headers $hdr -TimeoutSec 5 -EA Stop)) {
    $active = @($p.paths | Where-Object { $_.active })
    $pathAddr = $null
    if ($active.Count -gt 0) { $pathAddr = $active[0].address }
    $peers.Add([ordered]@{
      address = $p.address; role = $p.role; version = $p.version; latency = $p.latency
      pathActive = [bool]($active.Count -gt 0); pathAddress = $pathAddr
    })
  }
  $zt.peers = AsArray $peers
  $zt.peerCount   = @($peers | Where-Object { $_.role -ne 'PLANET' }).Count
  $zt.directPeers = @($peers | Where-Object { $_.pathActive -and $_.role -ne 'PLANET' }).Count
} catch {
  $ztErr = [string]$_.Exception.Message
  $ztState = $null
  try { $ztState = [string](Get-Service ZeroTierOneService -EA Stop).Status } catch { }
  if (-not $ztState) { Note 'zt' 'ZeroTier does not appear to be installed (no ZeroTierOneService)' }
  elseif ($ztState -ne 'Running') { Note 'zt' "the ZeroTier service is $ztState, so there is no mesh to watch" }
  else { Note 'zt' ('the ZeroTier API did not answer: ' + $ztErr) }
}

# ------------------------------------------------------------------- sockets
$procNames = @{}
try {
  foreach ($p in Get-Process -EA Stop) { $procNames[[int]$p.Id] = $p.ProcessName }
} catch { Note 'processes' $_.Exception.Message }

# The program file behind a listening port. A firewall rule made by the "Allow
# access" prompt admits a program, not a port, so whether a listener is
# reachable depends on which program owns it. Asked only for listeners; a
# protected process, or any other user's process when not elevated, gives none.
$procPaths = @{}
function ProcPath([int]$procId) {
  if ($procId -eq 4) { return 'System' }
  if ($procId -le 0) { return $null }
  if ($procPaths.ContainsKey($procId)) { return $procPaths[$procId] }
  $found = $null
  try { $found = [string][Diagnostics.Process]::GetProcessById($procId).MainModule.FileName } catch { }
  $procPaths[$procId] = $found
  return $found
}

# A desktop holds a few hundred connections. Past this many, listing each one
# costs more time than a pass has, which would make a flood of connections the
# way to blind the sentinel. Listeners are always listed; other rows stop at
# the limit and are counted per remote address instead.
$TcpRowLimit = 5000
$tcp = NewList
$tcpTotal = 0
$tcpFlood = $false
$tcpRemoteCounts = NewList
try {
  $conns = @(Get-NetTCPConnection -EA Stop)
  $tcpTotal = $conns.Count
  $tcpFlood = $tcpTotal -gt $TcpRowLimit
  $perRemote = @{}
  $listed = 0
  foreach ($c in $conns) {
    $state  = [string]$c.State
    $local  = ([string]$c.LocalAddress  -split '%')[0]
    $remote = ([string]$c.RemoteAddress -split '%')[0]
    $isListener = $state -eq 'Listen'
    if (-not $isListener) {
      if ($tcpFlood) { $perRemote[$remote] = 1 + [int]$perRemote[$remote] }
      if ($listed -ge $TcpRowLimit) { continue }
      $listed++
    }
    $onZt = $false
    $nwid = $null
    if ($nwidByIp.ContainsKey($local)) { $onZt = $true; $nwid = $nwidByIp[$local] }
    elseif ($nwidByIp.ContainsKey($remote)) { $onZt = $true; $nwid = $nwidByIp[$remote] }
    $owner = [int]$c.OwningProcess
    $row = [ordered]@{
      local = $local; lport = [int]$c.LocalPort
      remote = $remote; rport = [int]$c.RemotePort
      state = $state; pid = $owner
      proc = $procNames[$owner]; onZt = $onZt; ztNwid = $nwid
    }
    if ($isListener) { $row['path'] = ProcPath $owner }
    $tcp.Add($row)
  }
  if ($tcpFlood) {
    foreach ($e in @($perRemote.GetEnumerator() | Sort-Object -Property Value -Descending |
        Select-Object -First 20)) {
      $tcpRemoteCounts.Add([ordered]@{ remote = [string]$e.Key; count = [int]$e.Value })
    }
  }
} catch { Note 'tcp' $_.Exception.Message }

$udp = NewList
try {
  foreach ($u in @(Get-NetUDPEndpoint -EA Stop)) {
    $owner = [int]$u.OwningProcess
    $udp.Add([ordered]@{
      local = ($u.LocalAddress -split '%')[0]; lport = [int]$u.LocalPort
      pid = $owner; proc = $procNames[$owner]
    })
  }
} catch { Note 'udp' $_.Exception.Message }

# ------------------------------------------------------- Security event log
# 4625/4624 need elevation; say so plainly rather than implying "nothing found".
$failedLogons = NewList
$netLogons = NewList
$logonEventsCapped = [ordered]@{ failed = $false; succeeded = $false; cap = [int]$MaxEvents }
$since = (Get-Date).AddMinutes(-[Math]::Abs($LogonLookbackMinutes))
$lookbackMs = [int64][Math]::Abs($LogonLookbackMinutes) * 60000

# Failures and successes are read separately, each with its own budget. One
# combined query returns the newest N events of either kind, and a normal PC
# logs service and local sign-ins constantly - so the failures a brute force
# leaves behind get crowded out of the window exactly when they matter.
function Read-SecurityEvents([string]$xpath) {
  try {
    return @(Get-WinEvent -LogName 'Security' -FilterXPath $xpath -MaxEvents $MaxEvents -EA Stop)
  } catch {
    if ($_.Exception.Message -match 'No events were found') { return @() }
    throw
  }
}

function Get-FailedLogonXPath([int64]$ms) {
  return "*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= $ms]]]"
}

# Which successful sign-ins are worth reading. Everything is decided inside the
# query, because the budget applies to what the query returns: filtering
# afterwards let SYSTEM's own sign-ins use up the budget.
#   - never SYSTEM (S-1-5-18) or ANONYMOUS LOGON (S-1-5-7);
#   - network (3), remote desktop (10) and unlock (7) sign-ins that name a
#     source address;
#   - every cleartext network sign-in (8): a password given to an SSH or web
#     server on this PC, which often records no address at all;
#   - network sign-ins without an address that no program on this PC asked for
#     (the subject is the null SID), which is how a remote sign-in looks when
#     Windows did not keep where it came from.
function Get-RemoteLogonXPath([int64]$ms) {
  return "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $ms]]" +
    " and EventData[Data[@Name='TargetUserSid']!='S-1-5-18' and Data[@Name='TargetUserSid']!='S-1-5-7'" +
    " and (((Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='7')" +
    " and Data[@Name='IpAddress']!='-')" +
    " or Data[@Name='LogonType']='8'" +
    " or (Data[@Name='LogonType']='3' and Data[@Name='IpAddress']='-'" +
    " and Data[@Name='SubjectUserSid']='S-1-0-0'))]]"
}

function LeafName([string]$path) {
  if (-not $path -or $path -eq '-') { return '' }
  try { return [IO.Path]::GetFileName($path) } catch { return '' }
}

# Windows' own sign-in screens, the lock screen and UAC all live in the Windows
# folder. A caller recorded anywhere else is a program that asked Windows to
# check a password - a browser checking for a blank one, for instance - not a
# person at the sign-in screen.
$windowsDir = ([string]$env:SystemRoot).TrimEnd('\')
if (-not $windowsDir) { $windowsDir = [Environment]::GetFolderPath('Windows').TrimEnd('\') }
function Test-OutsideWindows([string]$path) {
  if (-not $path -or $path -eq '-' -or -not $windowsDir) { return $false }
  return -not $path.StartsWith($windowsDir + '\', [StringComparison]::OrdinalIgnoreCase)
}

try {
  # Field positions are fixed by the 4624/4625 event templates. The record id
  # lets the detector tell a new event from one it has already alerted on.
  $found = @(Read-SecurityEvents (Get-FailedLogonXPath $lookbackMs))
  $logonEventsCapped.failed = [bool]($found.Count -ge $MaxEvents)
  foreach ($r in $found) {
    $x = $r.Properties
    $failedLogons.Add([ordered]@{
      id = [int64]$r.RecordId
      time = $r.TimeCreated.ToString('o'); user = [string]$x[5].Value
      srcIp = [string]$x[19].Value; workstation = [string]$x[13].Value
      logonType = [string]$x[10].Value
      # asked for by a program on this PC (a subject other than the null SID)
      localCaller = [bool]([string]$x[0].Value -ne 'S-1-0-0')
      process = LeafName ([string]$x[18].Value)
      callerOutsideWindows = [bool](Test-OutsideWindows ([string]$x[18].Value))
      logonProcess = ([string]$x[11].Value).Trim()
    })
  }
  $found = @(Read-SecurityEvents (Get-RemoteLogonXPath $lookbackMs))
  $logonEventsCapped.succeeded = [bool]($found.Count -ge $MaxEvents)
  foreach ($r in $found) {
    $x = $r.Properties
    $netLogons.Add([ordered]@{
      id = [int64]$r.RecordId
      time = $r.TimeCreated.ToString('o'); user = [string]$x[5].Value
      srcIp = [string]$x[18].Value; workstation = [string]$x[11].Value
      logonType = [string]$x[8].Value
      remoteCaller = [bool]([string]$x[0].Value -eq 'S-1-0-0')
      process = LeafName ([string]$x[17].Value)
      logonProcess = ([string]$x[9].Value).Trim()
    })
  }
} catch {
  if ($elevated) { Note 'securityLog' $_.Exception.Message }
  else { Note 'securityLog' 'the Security event log needs an elevated collector' }
}

# ----------------------------------------------------------------- RDP log
$rdpEvents = NewList
try {
  $map = @{ 21 = 'logon'; 22 = 'shell-start'; 23 = 'logoff'; 24 = 'disconnect'; 25 = 'reconnect' }
  foreach ($r in @(Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
        Id = 21, 22, 23, 24, 25; StartTime = $since
      } -MaxEvents 100 -EA Stop)) {
    $kind = [string]$r.Id
    if ($map.ContainsKey([int]$r.Id)) { $kind = $map[[int]$r.Id] }
    $rdpEvents.Add([ordered]@{
      time = $r.TimeCreated.ToString('o'); kind = $kind
      msg  = ($r.Message -replace '\s+', ' ').Trim()
    })
  }
} catch {
  if ($_.Exception.Message -notmatch 'No events were found') { Note 'rdpLog' $_.Exception.Message }
}

# -------------------------------------------------------------------- SMB
$smbSessions = NewList
$smbOpenFiles = NewList
$smbShares = NewList
try {
  foreach ($s in @(Get-SmbSession -EA Stop)) {
    $ip = ([string]$s.ClientComputerName -split '%')[0]
    $smbSessions.Add([ordered]@{
      clientIp = $ip; clientUser = [string]$s.ClientUserName
      numOpens = [int]$s.NumOpens; secondsIdle = [int]$s.SecondsIdle
      sessionId = [string]$s.SessionId; onZt = [bool]$nwidByIp.ContainsKey($ip)
    })
  }
} catch {
  if ($elevated) { Note 'smbSessions' $_.Exception.Message }
  else { Note 'smbSessions' 'file-share sessions need an elevated collector' }
}

try {
  foreach ($f in @(Get-SmbOpenFile -EA Stop)) {
    $smbOpenFiles.Add([ordered]@{
      path = [string]$f.Path; clientUser = [string]$f.ClientUserName
      clientIp = ([string]$f.ClientComputerName -split '%')[0]
    })
  }
} catch {
  if ($elevated) { Note 'smbOpenFiles' $_.Exception.Message }
  else { Note 'smbOpenFiles' 'the open-file list needs an elevated collector' }
}

try {
  foreach ($sh in @(Get-SmbShare -EA Stop)) {
    $smbShares.Add([ordered]@{
      name = [string]$sh.Name; path = [string]$sh.Path
      type = [string]$sh.ShareType; special = [bool]$sh.Special
    })
  }
} catch {
  if ($elevated) { Note 'smbShares' $_.Exception.Message }
  else { Note 'smbShares' 'the share list needs an elevated collector' }
}

# --------------------------------------------------------- logon sessions
# quser.exe is NOT shipped on Windows 11 Home, so use CIM. Windows emits one
# row per token, so the same sign-in repeats; sessions_app.py dedupes.
$logonSessions = NewList
$userSessions = @()
$typeNames = @{
  0 = 'System'; 2 = 'Interactive'; 3 = 'Network'; 4 = 'Batch'; 5 = 'Service'
  7 = 'Unlock'; 8 = 'NetworkCleartext'; 9 = 'NewCredentials'
  10 = 'RemoteInteractive (RDP)'; 11 = 'CachedInteractive'
}
try {
  $byId = @{}
  foreach ($s in @(Get-CimInstance Win32_LogonSession -EA Stop)) { $byId[[string]$s.LogonId] = $s }
  foreach ($l in @(Get-CimInstance Win32_LoggedOnUser -EA Stop)) {
    $lid = $null
    if ($l.Dependent.LogonId) { $lid = [string]$l.Dependent.LogonId }
    elseif ("$($l.Dependent)" -match 'LogonId\s*=\s*"?(\d+)"?') { $lid = $matches[1] }
    if (-not $lid -or -not $byId.ContainsKey($lid)) { continue }
    $s = $byId[$lid]
    $t = [int]$s.LogonType
    if ($t -eq 0 -or $t -eq 5) { continue }   # SYSTEM and service tokens are noise
    $tname = "Type $t"
    if ($typeNames.ContainsKey($t)) { $tname = $typeNames[$t] }
    $start = $null
    if ($s.StartTime) { $start = ([datetime]$s.StartTime).ToString('o') }
    $logonSessions.Add([ordered]@{
      account = ('{0}\{1}' -f $l.Antecedent.Domain, $l.Antecedent.Name)
      typeNum = $t; type = $tname; startTime = $start; logonId = $lid
    })
  }
  # Interactive/RDP sign-ins only: the closest stand-in for quser's output.
  $userSessions = AsArray (@($logonSessions |
    Where-Object { $_.typeNum -eq 2 -or $_.typeNum -eq 10 -or $_.typeNum -eq 11 } |
    Group-Object { $_.account } | ForEach-Object {
      $first = @($_.Group | Sort-Object { $_.startTime })[0]
      [ordered]@{ user = $_.Name; type = $first.type; typeNum = $first.typeNum
                  startTime = $first.startTime; logonId = $first.logonId }
    }))
} catch { Note 'logonSessions' $_.Exception.Message }

# ---------------------------------------------------------------- firewall
# What is in force, not what the local settings page says. Group Policy or
# device management can switch a profile off or change its default while the
# local store still reads "on / not configured", so the profile is read from
# the active policy store, and netsh - which also reports what is in force -
# is asked as a second opinion. Where the two disagree the less safe answer
# is reported: saying "on" about a firewall that is off is the worse mistake.
$firewall = NewList
try {
  $netshPolicy = @{}
  $netshState = @{}
  try {
    $cur = $null
    foreach ($line in (netsh advfirewall show allprofiles)) {
      if ($line -match '^(Domain|Private|Public)\s+Profile\s+Settings') { $cur = $matches[1] }
      elseif ($cur -and $line -match '^State\s+(ON|OFF)\s*$') { $netshState[$cur] = $matches[1] }
      elseif ($cur -and $line -match '^Firewall Policy\s+(.+)$') {
        $netshPolicy[$cur] = ($matches[1] -split ',')[0].Trim()
        $cur = $null
      }
    }
  } catch { Note 'netshFirewall' $_.Exception.Message }

  $profileRows = @()
  $fromActiveStore = $true
  try { $profileRows = @(Get-NetFirewallProfile -PolicyStore ActiveStore -EA Stop) }
  catch {
    # Get-NetFirewallProfile reports DefaultInboundAction = NotConfigured from
    # the local store when no policy sets it; netsh then has the only answer.
    $fromActiveStore = $false
    $profileRows = @(Get-NetFirewallProfile -EA Stop)
  }
  foreach ($p in $profileRows) {
    $name = [string]$p.Name
    $on = ([string]$p.Enabled -eq 'True')
    if ($netshState.ContainsKey($name) -and $netshState[$name] -eq 'OFF') { $on = $false }
    $inbound = [string]$p.DefaultInboundAction
    $eff = $null
    if ($netshPolicy.ContainsKey($name)) { $eff = $netshPolicy[$name] }
    if ($fromActiveStore) {
      if ($inbound -eq 'Allow') { $eff = 'AllowInbound' }
      elseif (-not $eff -and $inbound -eq 'Block') { $eff = 'BlockInbound' }
    }
    $firewall.Add([ordered]@{
      profile = $name; enabled = [bool]$on
      inbound = $inbound
      effectiveInbound = $eff
      outbound = [string]$p.DefaultOutboundAction
      # False: "block all incoming", even what an Allow rule lets in
      allowRules = ([string]$p.AllowInboundRules -ne 'False')
      # adapters this profile is switched off for, one by one
      disabledInterfaces = AsArray @($p.DisabledInterfaceAliases | ForEach-Object { [string]$_ } |
        Where-Object { $_ -and $_ -ne 'NotConfigured' })
    })
  }
} catch { Note 'firewall' $_.Exception.Message }

# Who filters the traffic. An antivirus suite can register itself as the
# firewall. Windows Firewall then still reports every profile as "on" and
# lists all its rules, and applies none of them. RuleCategories says which
# jobs a product took over; 2 is the firewall rules (NET_FW_RULE_CATEGORY).
$firewallOwners = NewList
$firewallOwnersRead = $false
try {
  $unread = 0
  foreach ($product in @(New-Object -ComObject HNetCfg.FwProducts -EA Stop)) {
    foreach ($one in $product) {
      if ($null -eq $one) { continue }
      # PowerShell turns a property that fails into $null without an error
      if ($null -eq $one.RuleCategories) { $unread++; continue }
      if (@($one.RuleCategories) -notcontains 2) { continue }
      $firewallOwners.Add([ordered]@{ name = [string]$one.DisplayName; state = 'unknown' })
    }
  }
  if ($unread) { throw "$unread firewall product(s) did not say what they took over" }
  $firewallOwnersRead = $true
} catch { Note 'firewallOwners' $_.Exception.Message }
if ($firewallOwners.Count) {
  # Whether that product is switched on is kept by Windows Security Center
  # (not present on Windows Server). Bits 12-15 of productState: 0 off, 1 on,
  # 2 snoozed, 3 expired.
  $saidBefore = @{}
  try {
    foreach ($row in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName FirewallProduct -EA Stop)) {
      if ($null -eq $row.productState) { continue }
      $word = switch (([int64]$row.productState -shr 12) -band 15) { 0 { 'off' } 1 { 'on' } 2 { 'snoozed' } 3 { 'expired' } default { 'unknown' } }
      # An old entry can be left behind under the same name. Which one is old
      # is not said, so if they disagree the answer is not known.
      $name = [string]$row.displayName
      if ($saidBefore.ContainsKey($name) -and $saidBefore[$name] -ne $word) { $word = 'unknown' }
      $saidBefore[$name] = $word
      foreach ($owner in $firewallOwners) {
        if ($owner.name -eq $name) { $owner.state = $word }
      }
    }
  } catch { Note 'firewallOwnerState' $_.Exception.Message }
}

# The two services without which Windows Firewall filters nothing.
$firewallServices = [ordered]@{}
foreach ($svc in 'mpssvc', 'BFE') {
  try { $firewallServices[$svc] = [string](Get-Service -Name $svc -EA Stop).Status }
  catch { Note 'firewallServices' $_.Exception.Message }
}

# The profiles in use right now (bits: 1 Domain, 2 Private, 4 Public).
$firewallActiveProfiles = NewList
try {
  $bits = [int](New-Object -ComObject HNetCfg.FwPolicy2 -EA Stop).CurrentProfileTypes
  if ($bits -band 1) { $firewallActiveProfiles.Add('Domain') }
  if ($bits -band 2) { $firewallActiveProfiles.Add('Private') }
  if ($bits -band 4) { $firewallActiveProfiles.Add('Public') }
} catch { Note 'firewallActiveProfiles' $_.Exception.Message }

# Enabled inbound Allow rules, sorted by how they admit traffic, so that the
# detector can match each listener against every rule that could let a peer
# reach it:
#   firewallAllowPorts     a port or a range of ports (lo..hi), for one program
#                          or for any; a rule with no program and no port at all
#                          is the range 0..65535
#   firewallAllowPrograms  a program, on whatever port it listens (what the
#                          "Allow access" prompt and most installers create)
#   firewallAllowOther     ports named by a keyword Windows resolves at run
#                          time (RPC, IPHTTPS, ...)
#   firewallOwnedProfiles  profiles with a rule confined to one Store app or
#                          user by its Owner or Package. Those look wide open
#                          (Program=Any, LocalPort=Any) and are not.
#   firewallUnclassified   rules whose detail could not be read. While any
#                          exist nothing on their profile is called "blocked".
# Rules come from the active policy store, so that rules pushed by Group Policy
# or device management count as well as the local ones.
$firewallAllowPorts = NewList
$firewallAllowPrograms = NewList
$firewallAllowOther = NewList
$firewallUnclassified = NewList
$firewallWideAllows = NewList
$firewallOwnedProfiles = @{}
# The same four for UDP: the port an OpenVPN or WireGuard server waits on.
$firewallUdpAllowPorts = NewList
$firewallUdpAllowPrograms = NewList
$firewallUdpAllowOther = NewList
$firewallUdpOwnedProfiles = @{}
$fwByProtocol = @{
  tcp = @{ ports = $firewallAllowPorts; programs = $firewallAllowPrograms; other = $firewallAllowOther; owned = $firewallOwnedProfiles }
  udp = @{ ports = $firewallUdpAllowPorts; programs = $firewallUdpAllowPrograms; other = $firewallUdpAllowOther; owned = $firewallUdpOwnedProfiles }
}
$firewallRulesTotal = 0
$firewallRulesScanned = $false
$skipRuleScan = $false
if ($IncludeFirewallRules) {
  try {
    $activeStore = $true
    $allInbound = @()
    try {
      $allInbound = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -Action Allow -EA Stop)
    } catch {
      $activeStore = $false
      Note 'firewallPolicyStore' $_.Exception.Message
      $allInbound = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -EA Stop)
    }
    $firewallRulesTotal = $allInbound.Count

    # One call per kind of filter. The per-rule pipe over ~300 rules takes
    # minutes and would blow run_collector's timeout.
    $portFilters = @{}
    $appFilters = @{}
    $addrFilters = @{}
    $ambiguous = @{}
    function LoadFilters($rows, $into) {
      foreach ($f in $rows) {
        $key = [string]$f.InstanceID
        # the same id in two policy sources: no telling which filter is whose
        if ($into.ContainsKey($key)) { $ambiguous[$key] = $true }
        $into[$key] = $f
      }
    }
    try {
      if ($activeStore) { LoadFilters @(Get-NetFirewallPortFilter -All -PolicyStore ActiveStore -EA Stop) $portFilters }
      else { LoadFilters @(Get-NetFirewallPortFilter -All -EA Stop) $portFilters }
    } catch {
      # -All needs elevation. The per-rule pipe does work unelevated, but over
      # ~300 rules it costs 60-110s - and unelevated the verdict stays
      # "unconfirmed" regardless, which is what the detector already reports.
      # So skip it rather than stall the poll.
      Note 'firewallPortFilters' $(if ($elevated) { $_.Exception.Message }
                                   else { 'firewall rule detail needs an elevated collector' })
      $skipRuleScan = $true
    }
    if ($skipRuleScan) {
      # The port filters could not be read, so every rule would look as if it
      # named no port. Reporting that would be a false statement about the
      # firewall; say the audit could not run instead.
      Note 'firewallWideAllows' $(if ($elevated) { 'the inbound allow rules could not be audited' }
                                  else { 'auditing inbound allow rules needs an elevated collector' })
    } else {
      try {
        if ($activeStore) { LoadFilters @(Get-NetFirewallApplicationFilter -All -PolicyStore ActiveStore -EA Stop) $appFilters }
        else { LoadFilters @(Get-NetFirewallApplicationFilter -All -EA Stop) $appFilters }
      } catch { Note 'firewallAppFilters' $_.Exception.Message }
      # RemoteAddress scopes a rule to specific peers. A rule admitting one
      # host is not the same exposure as one admitting anybody, and ranking
      # them alike puts the harmless rule at the top of the list.
      $addrRead = $true
      try {
        if ($activeStore) { LoadFilters @(Get-NetFirewallAddressFilter -All -PolicyStore ActiveStore -EA Stop) $addrFilters }
        else { LoadFilters @(Get-NetFirewallAddressFilter -All -EA Stop) $addrFilters }
      } catch { $addrRead = $false; Note 'firewallAddressFilters' $_.Exception.Message }

      if (-not $activeStore) {
        $firewallUnclassified.Add([ordered]@{
          rule = 'rules set by Group Policy or device management (not readable)'
          profiles = @('Any') })
      }

      foreach ($r in $allInbound) {
        $rid = [string]$r.InstanceID
        $profiles = @([string]$r.Profile -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        if (-not $profiles) { $profiles = @('Any') }
        $pf = $portFilters[$rid]
        $af = $appFilters[$rid]
        if (-not $pf -or -not $af -or $ambiguous.ContainsKey($rid)) {
          $firewallUnclassified.Add([ordered]@{ rule = [string]$r.DisplayName; profiles = AsArray $profiles })
          continue
        }
        $proto = [string]$pf.Protocol
        $program = [string]$af.Program
        if ($program -eq 'Any') { $program = '' }
        elseif ($program) { $program = [Environment]::ExpandEnvironmentVariables($program) }
        $package = [string]$af.Package
        $owned = [bool]$r.Owner -or [bool]$package
        $specs = @($pf.LocalPort | ForEach-Object { [string]$_ } |
          ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        $anyPort = ($specs.Count -eq 0) -or ($specs -contains 'Any')
        $remote = @()
        if ($addrFilters.ContainsKey($rid)) {
          $remote = @($addrFilters[$rid].RemoteAddress | Where-Object { $_ } | ForEach-Object { [string]$_ })
        } elseif (-not $addrRead) {
          # unknown scope is reported as no scope: open, never "only from"
          $remote = @('Any')
        }

        # A rule that names neither a program nor a port permits unsolicited
        # inbound traffic outright, whatever the protocol. Those on Public
        # (the ZeroTier profile) are the only path in that does not require
        # this PC to open the connection first.
        if (-not $program -and $anyPort) {
          $prof = [string]$r.Profile
          if ($prof -match 'Public' -or $prof -eq 'Any') {
            $firewallWideAllows.Add([ordered]@{
              rule = [string]$r.DisplayName; name = [string]$r.Name
              profiles = AsArray $profiles
              protocol = $(if ($proto) { $proto } else { 'Any' })
              owner = [string]$r.Owner
              package = $package
              remoteAddresses = AsArray $remote
            })
          }
        }

        # The rest is about listeners: TCP ones, and the UDP port a VPN
        # server waits on. A rule for any protocol counts for both.
        $protocols = @()
        if ($proto -eq 'TCP' -or $proto -eq 'Any' -or $proto -eq '6') { $protocols += 'tcp' }
        if ($proto -eq 'UDP' -or $proto -eq 'Any' -or $proto -eq '17') { $protocols += 'udp' }
        foreach ($protocol in $protocols) {
          $fw = $fwByProtocol[$protocol]
          if ($anyPort) {
            if ($program) {
              $fw.programs.Add([ordered]@{
                program = $program; profiles = AsArray $profiles; rule = [string]$r.DisplayName
                protocol = $proto; remoteAddresses = AsArray $remote
              })
            } elseif ($owned) {
              foreach ($p in $profiles) { $fw.owned[$p] = $true }
            } else {
              $fw.ports.Add([ordered]@{
                lo = 0; hi = 65535; profiles = AsArray $profiles; rule = [string]$r.DisplayName
                program = ''; owned = $false; remoteAddresses = AsArray $remote
              })
            }
            continue
          }
          foreach ($spec in $specs) {
            $lo = $null; $hi = $null
            if ($spec -match '^(\d+)-(\d+)$') { $lo = [int]$matches[1]; $hi = [int]$matches[2] }
            elseif ($spec -match '^\d+$') { $lo = [int]$spec; $hi = $lo }
            elseif ($spec -eq 'RPC-EPMap') { $lo = 135; $hi = 135 }
            if ($null -ne $lo) {
              $row = [ordered]@{
                lo = $lo; hi = $hi; profiles = AsArray $profiles; rule = [string]$r.DisplayName
                program = $program; owned = [bool]$owned; remoteAddresses = AsArray $remote
              }
              if ($lo -eq $hi) { $row['port'] = $lo }
              $fw.ports.Add($row)
            } else {
              $fw.other.Add([ordered]@{
                keyword = $spec; program = $program; profiles = AsArray $profiles
                rule = [string]$r.DisplayName; remoteAddresses = AsArray $remote
              })
            }
          }
        }
      }
    }
    $firewallRulesScanned = -not $skipRuleScan
  } catch { Note 'firewallRules' $_.Exception.Message }
}

# ------------------------------------------------- posture (audit pass only)
# Things that change when software is installed, not minute to minute. They
# ride on the audit pass and core.py carries them forward in between.
$portProxies = NewList
$auditPolicy = $null
$dynamicPortStart = $null
if ($IncludeFirewallRules) {
  # A port forwarder (netsh interface portproxy) hands whatever reaches a local
  # port to another address: a local service exposed inward, or a way through
  # this PC to somewhere else.
  try {
    foreach ($line in @(netsh interface portproxy show all)) {
      if ([string]$line -match '^\s*(\S+)\s+(\d+)\s+(\S+)\s+(\d+)\s*$') {
        $portProxies.Add([ordered]@{
          listen = $matches[1]; lport = [int]$matches[2]
          connect = $matches[3]; cport = [int]$matches[4]
        })
      }
    }
  } catch { Note 'portProxies' $_.Exception.Message }

  # Where Windows starts handing out temporary local ports. A connection whose
  # local port is below this was not opened by this PC.
  try {
    $setting = @(Get-NetTCPSetting -EA Stop | Where-Object { $_.DynamicPortRangeStartPort } |
      Select-Object -First 1)
    if ($setting.Count -gt 0) { $dynamicPortStart = [int]$setting[0].DynamicPortRangeStartPort }
  } catch { Note 'dynamicPorts' $_.Exception.Message }

  # Is Windows recording sign-ins at all? If not, "no failed sign-ins" means
  # nothing. auditpol needs elevation. The subcategory is asked for by its
  # GUID; the answer's wording is English-only, and anything else is reported
  # as unknown rather than guessed.
  if ($elevated) {
    try {
      $rows = @(auditpol /get /subcategory:'{0CCE9215-69AE-11D9-BED3-505054503030}' /r |
        Where-Object { [string]$_ -match '0CCE9215-69AE-11D9-BED3-505054503030' })
      if ($rows.Count -gt 0) {
        $setting = ([string]$rows[$rows.Count - 1] -split ',')[4]
        $success = $null; $failure = $null
        if ($setting -eq 'Success and Failure') { $success = $true; $failure = $true }
        elseif ($setting -eq 'Success') { $success = $true; $failure = $false }
        elseif ($setting -eq 'Failure') { $success = $false; $failure = $true }
        elseif ($setting -eq 'No Auditing') { $success = $false; $failure = $false }
        $auditPolicy = [ordered]@{ logonSuccess = $success; logonFailure = $failure }
      }
    } catch { Note 'auditPolicy' $_.Exception.Message }
  }
}

# ------------------------------------------------------------------ output
$console = $null
try { $console = (Get-CimInstance Win32_ComputerSystem -EA Stop).UserName } catch { }

$payload = [ordered]@{
  ok = $true
  ts = (Get-Date).ToString('o')
  host = $env:COMPUTERNAME
  elevated = $elevated
  currentUser = ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME)
  consoleUser = $console
  errors = $errors
  localIps = AsArray $localIps
  zt = $zt
  ztInterfaces = AsArray $ztInterfaces
  ztNeighbors = AsArray $ztNeighbors
  tcp = AsArray $tcp
  tcpTotal = [int]$tcpTotal
  tcpFlood = [bool]$tcpFlood
  tcpRemoteCounts = AsArray $tcpRemoteCounts
  udp = AsArray $udp
  failedLogons = AsArray $failedLogons
  netLogons = AsArray $netLogons
  logonEventsCapped = $logonEventsCapped
  rdpEvents = AsArray $rdpEvents
  smbSessions = AsArray $smbSessions
  smbOpenFiles = AsArray $smbOpenFiles
  smbShares = AsArray $smbShares
  userSessions = AsArray $userSessions
  logonSessions = AsArray $logonSessions
  firewall = AsArray $firewall
  firewallOwners = AsArray $firewallOwners
  firewallOwnersRead = [bool]$firewallOwnersRead
  firewallServices = $firewallServices
  firewallActiveProfiles = AsArray $firewallActiveProfiles
  firewallAllowPorts = AsArray $firewallAllowPorts
  firewallAllowPrograms = AsArray $firewallAllowPrograms
  firewallAllowOther = AsArray $firewallAllowOther
  firewallUnclassified = AsArray $firewallUnclassified
  firewallOwnedProfiles = AsArray @($firewallOwnedProfiles.Keys | Sort-Object)
  firewallUdpAllowPorts = AsArray $firewallUdpAllowPorts
  firewallUdpAllowPrograms = AsArray $firewallUdpAllowPrograms
  firewallUdpAllowOther = AsArray $firewallUdpAllowOther
  firewallUdpOwnedProfiles = AsArray @($firewallUdpOwnedProfiles.Keys | Sort-Object)
  firewallWideAllows = AsArray $firewallWideAllows
  firewallRulesTotal = [int]$firewallRulesTotal
  firewallRulesScanned = $firewallRulesScanned
  auditPass = [bool]$IncludeFirewallRules
  netAdapters = AsArray $netAdapters
  vpnConnections = AsArray $vpnConnections
  runningServices = AsArray $runningServices
  openvpnConfigs = AsArray $openvpnConfigs
  openvpnAutoStart = [bool]$openvpnAutoStart
  openvpnProcesses = AsArray $openvpnProcesses
  wireguardTunnels = AsArray $wireguardTunnels
  wgShow = $wgShow
}
if ($IncludeFirewallRules) {
  $payload['portProxies'] = AsArray $portProxies
  $payload['auditPolicy'] = $auditPolicy
  $payload['dynamicPortStart'] = $dynamicPortStart
}

$payload | ConvertTo-Json -Depth 8 -Compress
