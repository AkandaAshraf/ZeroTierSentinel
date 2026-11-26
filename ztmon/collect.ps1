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

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'
# Account and share names are not always ASCII. Without this PowerShell writes
# stdout in the console's legacy code page and the Python side reads mojibake.
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch { }

$errors = [ordered]@{}
function Note($key, $msg) { if (-not $errors.Contains($key)) { $errors[$key] = [string]$msg } }

# PowerShell renders a 1-element array as a bare object and an empty one as {};
# core.py normalises that, but emitting real arrays keeps the payload honest.
function AsArray($v) { if ($null -eq $v) { return @() } return @($v) }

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
try {
  $localIps = @(Get-NetIPAddress -EA Stop |
    Where-Object { $_.IPAddress -and $_.AddressState -ne 'Invalid' } |
    ForEach-Object { ($_.IPAddress -split '%')[0] } | Sort-Object -Unique)
} catch { Note 'localIps' $_.Exception.Message }

# NetworkCategory names differ from firewall profile names; the detector keys
# exposure decisions off the firewall's vocabulary.
$catToProfile = @{ 'Public' = 'Public'; 'Private' = 'Private'; 'DomainAuthenticated' = 'Domain' }

$ztInterfaces = @()
$ztIfIndexes  = @()
try {
  foreach ($a in @(Get-NetAdapter -EA Stop |
      Where-Object { $_.InterfaceDescription -like '*ZeroTier*' -or $_.Name -like 'ZeroTier*' })) {
    # The adapter name carries the 16-hex-digit network id in square brackets.
    $nwid = $null
    if ($a.Name -match '\[([0-9a-fA-F]{16})\]') { $nwid = $matches[1].ToLower() }
    # Addresses plus their real prefix lengths: a ZeroTier network is not
    # always a /24, and the detector decides "is this peer on my mesh" from it.
    $ips = @()
    $nets = @()
    try {
      foreach ($addr in @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -EA Stop |
          Where-Object { $_.IPAddress })) {
        $bare = ($addr.IPAddress -split '%')[0]
        $ips += $bare
        $nets += ('{0}/{1}' -f $bare, [int]$addr.PrefixLength)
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
    $ztIfIndexes += $a.ifIndex
    $ztInterfaces += [ordered]@{
      name = $a.Name; ifIndex = [int]$a.ifIndex; nwid = $nwid
      ips = AsArray $ips; nets = AsArray $nets; profile = $prof; status = [string]$a.Status
    }
  }
} catch { Note 'ztInterfaces' $_.Exception.Message }

$ztIps = @($ztInterfaces | ForEach-Object { $_.ips } | Where-Object { $_ })
$nwidByIp = @{}
foreach ($i in $ztInterfaces) { foreach ($ip in $i.ips) { $nwidByIp[$ip] = $i.nwid } }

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

  $nets = @()
  foreach ($n in AsArray (Invoke-RestMethod -Uri "$base/network" -Headers $hdr -TimeoutSec 5 -EA Stop)) {
    $nets += [ordered]@{
      nwid = $n.id; name = $n.name; status = $n.status; type = $n.type
      assignedAddresses = AsArray $n.assignedAddresses
      routes = AsArray ($n.routes | ForEach-Object { $_.target })
      allowDefault = $n.allowDefault; allowGlobal = $n.allowGlobal; bridge = $n.bridge
    }
  }
  $zt.networks = AsArray $nets

  $peers = @()
  foreach ($p in AsArray (Invoke-RestMethod -Uri "$base/peer" -Headers $hdr -TimeoutSec 5 -EA Stop)) {
    $active = @($p.paths | Where-Object { $_.active })
    $pathAddr = $null
    if ($active.Count -gt 0) { $pathAddr = $active[0].address }
    $peers += [ordered]@{
      address = $p.address; role = $p.role; version = $p.version; latency = $p.latency
      pathActive = [bool]($active.Count -gt 0); pathAddress = $pathAddr
    }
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

$tcp = @()
try {
  foreach ($c in @(Get-NetTCPConnection -EA Stop)) {
    $local  = ($c.LocalAddress  -split '%')[0]
    $remote = ($c.RemoteAddress -split '%')[0]
    $onZt = $false
    $nwid = $null
    if ($ztIps -contains $local) { $onZt = $true; $nwid = $nwidByIp[$local] }
    elseif ($ztIps -contains $remote) { $onZt = $true; $nwid = $nwidByIp[$remote] }
    elseif ($c.InterfaceIndex -and ($ztIfIndexes -contains [int]$c.InterfaceIndex)) { $onZt = $true }
    $owner = [int]$c.OwningProcess
    $tcp += [ordered]@{
      local = $local; lport = [int]$c.LocalPort
      remote = $remote; rport = [int]$c.RemotePort
      state = [string]$c.State; pid = $owner
      proc = $procNames[$owner]; onZt = $onZt; ztNwid = $nwid
    }
  }
} catch { Note 'tcp' $_.Exception.Message }

$udp = @()
try {
  foreach ($u in @(Get-NetUDPEndpoint -EA Stop)) {
    $owner = [int]$u.OwningProcess
    $udp += [ordered]@{
      local = ($u.LocalAddress -split '%')[0]; lport = [int]$u.LocalPort
      pid = $owner; proc = $procNames[$owner]
    }
  }
} catch { Note 'udp' $_.Exception.Message }

# ------------------------------------------------------- Security event log
# 4625/4624 need elevation; say so plainly rather than implying "nothing found".
$failedLogons = @()
$netLogons = @()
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
try {
  # Field positions are fixed by the 4624/4625 event templates.
  $failXp = "*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= $lookbackMs]]]"
  foreach ($r in (Read-SecurityEvents $failXp)) {
    $x = $r.Properties
    $failedLogons += [ordered]@{
      time = $r.TimeCreated.ToString('o'); user = [string]$x[5].Value
      srcIp = [string]$x[19].Value; workstation = [string]$x[13].Value
      logonType = [string]$x[10].Value
    }
  }
  # Only network (3) and remote-desktop (10) sign-ins that name a source
  # address; everything else is this PC's own services.
  $okXp = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $lookbackMs]]" +
          " and EventData[(Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10')" +
          " and Data[@Name='IpAddress']!='-']]"
  foreach ($r in (Read-SecurityEvents $okXp)) {
    $x = $r.Properties
    $netLogons += [ordered]@{
      time = $r.TimeCreated.ToString('o'); user = [string]$x[5].Value
      srcIp = [string]$x[18].Value; workstation = [string]$x[11].Value
      logonType = [string]$x[8].Value
    }
  }
} catch {
  if ($elevated) { Note 'securityLog' $_.Exception.Message }
  else { Note 'securityLog' 'the Security event log needs an elevated collector' }
}

# ----------------------------------------------------------------- RDP log
$rdpEvents = @()
try {
  $map = @{ 21 = 'logon'; 22 = 'shell-start'; 23 = 'logoff'; 24 = 'disconnect'; 25 = 'reconnect' }
  foreach ($r in @(Get-WinEvent -FilterHashtable @{
        LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
        Id = 21, 22, 23, 24, 25; StartTime = $since
      } -MaxEvents 100 -EA Stop)) {
    $kind = [string]$r.Id
    if ($map.ContainsKey([int]$r.Id)) { $kind = $map[[int]$r.Id] }
    $rdpEvents += [ordered]@{
      time = $r.TimeCreated.ToString('o'); kind = $kind
      msg  = ($r.Message -replace '\s+', ' ').Trim()
    }
  }
} catch {
  if ($_.Exception.Message -notmatch 'No events were found') { Note 'rdpLog' $_.Exception.Message }
}

# -------------------------------------------------------------------- SMB
$smbSessions = @()
$smbOpenFiles = @()
$smbShares = @()
try {
  foreach ($s in @(Get-SmbSession -EA Stop)) {
    $ip = ([string]$s.ClientComputerName -split '%')[0]
    $smbSessions += [ordered]@{
      clientIp = $ip; clientUser = [string]$s.ClientUserName
      numOpens = [int]$s.NumOpens; secondsIdle = [int]$s.SecondsIdle
      sessionId = [string]$s.SessionId; onZt = [bool]($ztIps -contains $ip)
    }
  }
} catch {
  if ($elevated) { Note 'smbSessions' $_.Exception.Message }
  else { Note 'smbSessions' 'file-share sessions need an elevated collector' }
}

try {
  foreach ($f in @(Get-SmbOpenFile -EA Stop)) {
    $smbOpenFiles += [ordered]@{
      path = [string]$f.Path; clientUser = [string]$f.ClientUserName
      clientIp = ([string]$f.ClientComputerName -split '%')[0]
    }
  }
} catch {
  if ($elevated) { Note 'smbOpenFiles' $_.Exception.Message }
  else { Note 'smbOpenFiles' 'the open-file list needs an elevated collector' }
}

try {
  foreach ($sh in @(Get-SmbShare -EA Stop)) {
    $smbShares += [ordered]@{
      name = [string]$sh.Name; path = [string]$sh.Path
      type = [string]$sh.ShareType; special = [bool]$sh.Special
    }
  }
} catch {
  if ($elevated) { Note 'smbShares' $_.Exception.Message }
  else { Note 'smbShares' 'the share list needs an elevated collector' }
}

# --------------------------------------------------------- logon sessions
# quser.exe is NOT shipped on Windows 11 Home, so use CIM. Windows emits one
# row per token, so the same sign-in repeats; sessions_app.py dedupes.
$logonSessions = @()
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
    $logonSessions += [ordered]@{
      account = ('{0}\{1}' -f $l.Antecedent.Domain, $l.Antecedent.Name)
      typeNum = $t; type = $tname; startTime = $start; logonId = $lid
    }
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
# Get-NetFirewallProfile reports DefaultInboundAction = NotConfigured when no
# policy sets it; only netsh reports the *effective* policy truthfully.
$firewall = @()
try {
  $effective = @{}
  try {
    $cur = $null
    foreach ($line in (netsh advfirewall show allprofiles)) {
      if ($line -match '^(Domain|Private|Public)\s+Profile\s+Settings') { $cur = $matches[1] }
      elseif ($cur -and $line -match '^Firewall Policy\s+(.+)$') {
        $effective[$cur] = ($matches[1] -split ',')[0].Trim()
        $cur = $null
      }
    }
  } catch { Note 'netshFirewall' $_.Exception.Message }

  foreach ($p in @(Get-NetFirewallProfile -EA Stop)) {
    $name = [string]$p.Name
    $eff = $null
    if ($effective.ContainsKey($name)) { $eff = $effective[$name] }
    $firewall += [ordered]@{
      profile = $name; enabled = [bool]$p.Enabled
      inbound = [string]$p.DefaultInboundAction
      effectiveInbound = $eff
      outbound = [string]$p.DefaultOutboundAction
    }
  }
} catch { Note 'firewall' $_.Exception.Message }

# Enabled inbound Allow rules and the ports they open. Store/MSIX rules look
# wide open (Program=Any, LocalPort=Any) but are scoped to their app container
# by the rule's Owner SID - counting those marks every port as exposed.
$firewallAllowPorts = @()
$firewallWideAllows = @()
$firewallRulesScanned = $false
$skipRuleScan = $false
if ($IncludeFirewallRules) {
  try {
    $allInbound = @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -EA Stop)
    $rules = @($allInbound | Where-Object { -not $_.Owner })
    $filters = @{}
    $filtersAll = @{}
    try {
      foreach ($f in @(Get-NetFirewallPortFilter -All -EA Stop)) { $filters[[string]$f.InstanceID] = $f }
      $filtersAll = $filters
    } catch {
      # -All needs elevation. The per-rule pipe does work unelevated, but over
      # ~300 rules it costs 60-110s and would blow the collector timeout - and
      # unelevated the verdict stays "unconfirmed" regardless, which is what
      # the detector already reports. So skip it rather than stall the poll.
      Note 'firewallPortFilters' $(if ($elevated) { $_.Exception.Message }
                                   else { 'firewall rule detail needs an elevated collector' })
      if ($elevated) {
        foreach ($r in $rules) {
          try { $filters[[string]$r.InstanceID] = ($r | Get-NetFirewallPortFilter -EA Stop) } catch { }
        }
      } else {
        $skipRuleScan = $true
      }
    }
    foreach ($r in $rules) {
      $f = $filters[[string]$r.InstanceID]
      if (-not $f) { continue }
      $proto = [string]$f.Protocol
      if ($proto -ne 'TCP' -and $proto -ne 'Any') { continue }
      $profiles = @([string]$r.Profile -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
      if (-not $profiles) { $profiles = @('Any') }
      foreach ($spec in @([string]$f.LocalPort -split ',' | ForEach-Object { $_.Trim() })) {
        if (-not $spec -or $spec -eq 'Any') { continue }
        $ports = @()
        if ($spec -match '^(\d+)-(\d+)$') {
          $lo = [int]$matches[1]; $hi = [int]$matches[2]
          # A huge range is a catch-all, not a port worth enumerating.
          if (($hi - $lo) -le 64) { $ports = $lo..$hi }
        } elseif ($spec -match '^\d+$') {
          $ports = @([int]$spec)
        }
        $remoteForPort = @()
        try {
          $remoteForPort = @(($r | Get-NetFirewallAddressFilter -EA Stop).RemoteAddress |
            Where-Object { $_ })
        } catch { }
        foreach ($port in $ports) {
          $firewallAllowPorts += [ordered]@{
            port = [int]$port; profiles = AsArray $profiles; rule = [string]$r.DisplayName
            remoteAddresses = AsArray $remoteForPort
          }
        }
      }
    }
    # A rule that names neither a program nor a port permits unsolicited
    # inbound traffic outright. Those on Public (the ZeroTier profile) are the
    # only path in that does not require this PC to open the connection first.
    if ($skipRuleScan) {
      # The port filters could not be read, so every rule would look as if it
      # named no port. Reporting that would be a false statement about the
      # firewall; say the audit could not run instead.
      Note 'firewallWideAllows' 'auditing inbound allow rules needs an elevated collector'
    } else {
    try {
      # -All is one call; the per-rule pipe over ~300 rules takes minutes and
      # would blow run_collector's timeout, so skip the survey rather than
      # stall the whole poll. Elevated (the scheduled task) always gets -All.
      $appFilters = @{}
      foreach ($af in @(Get-NetFirewallApplicationFilter -All -EA Stop)) {
        $appFilters[[string]$af.InstanceID] = $af
      }
      # RemoteAddress scopes a rule to specific peers. A rule admitting one
      # host is not the same exposure as one admitting anybody, and ranking
      # them alike puts the harmless rule at the top of the list.
      $addrFilters = @{}
      try {
        foreach ($df in @(Get-NetFirewallAddressFilter -All -EA Stop)) {
          $addrFilters[[string]$df.InstanceID] = $df
        }
      } catch { Note 'firewallAddressFilters' $_.Exception.Message }
      foreach ($r in $allInbound) {
        $id2 = [string]$r.InstanceID
        $prog = [string]$appFilters[$id2].Program
        $pf = $filtersAll[$id2]
        if (-not $pf) { $pf = $filters[$id2] }
        $lport = [string]$pf.LocalPort
        if ($prog -and $prog -ne 'Any') { continue }
        if ($lport -and $lport -ne 'Any') { continue }
        $prof = [string]$r.Profile
        if ($prof -notmatch 'Public' -and $prof -ne 'Any') { continue }
        $remote = @()
        if ($addrFilters.ContainsKey($id2)) {
          $remote = @($addrFilters[$id2].RemoteAddress | Where-Object { $_ })
        }
        $firewallWideAllows += [ordered]@{
          rule = [string]$r.DisplayName; name = [string]$r.Name
          profiles = AsArray @($prof -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
          protocol = $(if ($pf.Protocol) { [string]$pf.Protocol } else { 'Any' })
          owner = [string]$r.Owner
          package = [string]$appFilters[$id2].Package
          remoteAddresses = AsArray $remote
        }
      }
    } catch {
      $firewallWideAllows = @()
      if ($elevated) { Note 'firewallWideAllows' $_.Exception.Message }
      else { Note 'firewallWideAllows' 'auditing inbound allow rules needs an elevated collector' }
    }
    }
    $firewallRulesScanned = -not $skipRuleScan
  } catch { Note 'firewallRules' $_.Exception.Message }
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
  tcp = AsArray $tcp
  udp = AsArray $udp
  failedLogons = AsArray $failedLogons
  netLogons = AsArray $netLogons
  rdpEvents = AsArray $rdpEvents
  smbSessions = AsArray $smbSessions
  smbOpenFiles = AsArray $smbOpenFiles
  smbShares = AsArray $smbShares
  userSessions = AsArray $userSessions
  logonSessions = AsArray $logonSessions
  firewall = AsArray $firewall
  firewallAllowPorts = AsArray $firewallAllowPorts
  firewallWideAllows = AsArray $firewallWideAllows
  firewallRulesScanned = $firewallRulesScanned
}

$payload | ConvertTo-Json -Depth 8 -Compress
