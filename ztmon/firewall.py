"""The Firewall card: the rules that let other machines in, and a switch.

ZeroTier Sentinel is not a firewall; Windows Firewall is. This module reads
Windows Firewall's enabled inbound Allow rules - the only things that let a
connection this PC did not ask for come in - and says for each one what it
lets in, from where, and on which kind of network. Any one of them can be
switched off from the dashboard, and switched back on again.

Nothing is ever deleted or created here, and nothing happens without a click.

Switching off is recorded in firewall-off.json in the state folder, which
only administrators can write once installed. Only a rule in that record can
be switched back on from the dashboard, and only while it is still exactly
the rule that was switched off (the same protocol, ports, program, profiles,
addresses and edge traversal). So the switch can never open something nobody
here closed.

Some rules are left alone:
  * Windows' own Core Networking rules (DHCP, IPv6 neighbour discovery and
    so on). Switching those off breaks the network itself.
  * Rules that come from Group Policy or device management. Windows puts
    those back, and they are the organisation's decision.
  * Rules a Windows feature (Internet Connection Sharing, Hyper-V) adds
    while it runs. They are not in the saved settings, and come back.
  * A rule whose name it shares with another rule, or whose name holds a
    character Windows reads as a wildcard: no switch could be sure of
    touching that one rule and no other.

Like block.py, every value reaches PowerShell through an environment
variable, never as script text - see core.run_powershell.
"""
from __future__ import annotations

import ipaddress
import json
import subprocess
import threading
import time
from pathlib import PureWindowsPath

from . import core
from .core import clean_text, run_powershell

# Windows' "Core Networking" group, named by its resource id so that a
# translated Windows is recognised as well.
CORE_NETWORKING = "@firewallapi.dll,-25000"

# How long one file may keep the program check waiting, and the whole check.
# It runs in the background: neither the list nor a switch waits for it.
PROGRAM_WAIT = 12
PROGRAMS_WAIT = 120

# Where each listing lives for this long before it is read again. Reading
# every rule takes a few seconds, so it is not done on every page refresh.
CACHE_SECONDS = 60.0
# "Read again now" is not honoured more often than this: each read starts
# PowerShell, and a page (or anything else) asking in a loop must not keep it busy.
FRESH_SECONDS = 5.0

# The record file names rules by their unique Name; the dashboard shows the
# display name. Neither may be unbounded.
NAME_LIMIT = 400
RECORD_LIMIT = 500

# Every inbound Allow rule that is on, plus the ones in the record (which are
# off). One call per kind of filter: piping ~300 rules through the filter
# cmdlets one by one takes minutes. Reading the filters needs elevation.
_LIST = r"""
$ErrorActionPreference = 'Stop'
$want = @{}
$names = ''
for ($i = 0; $null -ne ($part = [Environment]::GetEnvironmentVariable("ZTS_NAMES$i")); $i++) { $names += $part }
foreach ($n in ($names -split "`t")) { if ($n) { $want[$n] = $true } }
$rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Action Allow)
$ports = @{}; $apps = @{}; $addrs = @{}; $twice = @{}
function Read-Filters($rows, $into) {
  foreach ($f in $rows) {
    $k = [string]$f.InstanceID
    if ($into.ContainsKey($k)) { $twice[$k] = $true }
    $into[$k] = $f
  }
}
Read-Filters @(Get-NetFirewallPortFilter -All -PolicyStore ActiveStore) $ports
Read-Filters @(Get-NetFirewallApplicationFilter -All -PolicyStore ActiveStore) $apps
Read-Filters @(Get-NetFirewallAddressFilter -All -PolicyStore ActiveStore) $addrs
$out = New-Object System.Collections.ArrayList
foreach ($r in $rules) {
  $on = [string]$r.Enabled -eq 'True'
  $name = [string]$r.Name
  if (-not $on -and -not $want.ContainsKey($name)) { continue }
  $id = [string]$r.InstanceID
  $pf = $ports[$id]; $af = $apps[$id]; $ad = $addrs[$id]
  $program = ''
  if ($af -and [string]$af.Program -ne 'Any') {
    $program = [Environment]::ExpandEnvironmentVariables([string]$af.Program)
  }
  [void]$out.Add([ordered]@{
    name = $name
    displayName = [string]$r.DisplayName
    group = [string]$r.DisplayGroup
    groupId = [string]$r.Group
    enabled = $on
    profile = [string]$r.Profile
    source = [string]$r.PolicyStoreSourceType
    owned = ([bool]$r.Owner -or ($af -and [bool]$af.Package))
    known = ([bool]$pf -and [bool]$af -and -not $twice.ContainsKey($id))
    protocol = $(if ($pf) { [string]$pf.Protocol } else { '' })
    localPorts = @(if ($pf) { @($pf.LocalPort) | ForEach-Object { [string]$_ } })
    program = $program
    remote = @(if ($ad) { @($ad.RemoteAddress) | ForEach-Object { [string]$_ } })
    localAddress = @(if ($ad) { @($ad.LocalAddress) | ForEach-Object { [string]$_ } })
    edge = [string]$r.EdgeTraversalPolicy
  })
}
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
"""

# Is the program a rule trusts there, and could an ordinary (unelevated)
# program put another in its place? Asked in a PowerShell of its own, because
# a program can hold a file so that reading its permissions waits for as long
# as it likes: that must not stop the rules from being listed or switched.
# Each answer is printed as it is found, so that one file that never answers
# costs only itself.
#
# Only paths on this PC's own fixed drives are looked at, and links are not
# followed: asking about \\server\share would make this elevated process sign
# in to a server of the rule's choosing.
_PROGRAMS = r"""
$ErrorActionPreference = 'Stop'
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
# SYSTEM, the two service accounts and Administrators
$trusted = @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-32-544')
function Test-Ordinary([string]$sid) {
  # Anyone else can act without administrator rights: Everyone, Users, guests,
  # other accounts, and the account this runs as when it is not elevated.
  if ($trusted -contains $sid) { return $false }
  if ($sid -eq $me) { return $true }
  # not accounts anyone signs in with: Windows services (TrustedInstaller is
  # one), "creator owner" placeholders, app containers; and the built-in
  # Administrator and Domain Admins
  return $sid -notmatch '^S-1-5-80-|^S-1-3-|^S-1-15-|^S-1-5-21-[0-9-]+-(500|512)$'
}
function Test-Grants($path, [int]$mask, [bool]$isFolder) {
  if ($isFolder) { $item = New-Object IO.DirectoryInfo $path } else { $item = New-Object IO.FileInfo $path }
  $acl = $item.GetAccessControl('Access, Owner')
  # an owner can always rewrite the permissions
  if (Test-Ordinary $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return $true }
  # In the order Windows reads them: a Deny only counts against what comes
  # after it, and only for the same account (or for everyone).
  $denied = @{}
  foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
    $sid = $ace.IdentityReference.Value
    $rights = [int]$ace.FileSystemRights
    if ($rights -band 0x50000000) { $rights = $rights -bor 0x1F01FF }   # generic all, generic write
    if ($ace.AccessControlType -ne 'Allow') { $denied[$sid] = [int]$denied[$sid] -bor $rights; continue }
    if (-not (Test-Ordinary $sid)) { continue }
    $left = $rights -band (-bnot ([int]$denied[$sid] -bor [int]$denied['S-1-1-0']))
    if ($left -band $mask) { return $true }
  }
  return $false
}
$fixedDrives = @{}
$folders = @{}
# Where Windows keeps Store apps. Windows itself guards it, so closely that
# reading its permissions can be refused; the apps in it can still be read.
$storeApps = [Environment]::GetFolderPath('ProgramFiles') + '\WindowsApps'
function Get-FolderState([string]$folder) {
  # 'none' (not there), 'link', 'weak' (it, or a folder above it, could be
  # swapped for another), 'loose' (what is in it can be deleted) or 'ok'.
  # Asked from the drive's root downwards.
  if ($folders.ContainsKey($folder)) { return $folders[$folder] }
  $parent = [IO.Path]::GetDirectoryName($folder)
  $above = 'ok'
  if ($parent) { $above = Get-FolderState $parent }
  if ($above -eq 'none' -or $above -eq 'link') { $folders[$folder] = $above; return $above }
  $state = $(if ($above -eq 'ok') { 'ok' } else { 'weak' })
  $attributes = $null
  try { $attributes = [IO.File]::GetAttributes($folder) }
  catch [IO.FileNotFoundException] { $state = 'none' }
  catch [IO.DirectoryNotFoundException] { $state = 'none' }
  if ($null -ne $attributes) {
    if ($attributes -band [IO.FileAttributes]::ReparsePoint) { $state = 'link' }
    elseif (-not ($attributes -band [IO.FileAttributes]::Directory)) { $state = 'none' }
    elseif ($state -eq 'ok' -and $folder -ne $storeApps) {
      # change the permissions or take ownership; or rename it away, where
      # another can be made in its place; or delete what is inside
      if (Test-Grants $folder 0xC0000 $true) { $state = 'weak' }
      elseif ($parent -and (Test-Grants $folder 0x10000 $true) -and (Test-Grants $parent 4 $true)) { $state = 'weak' }
      elseif (Test-Grants $folder 0x40 $true) { $state = 'loose' }
    }
  }
  $folders[$folder] = $state
  return $state
}
function Get-ProgramState([string]$path) {
  if (-not $path -or $path -eq 'System') { return '' }
  if ($path -notmatch '^[A-Za-z]:\\' -or $path -match '[*?"<>|]') { return 'unknown' }
  # "C:\Windows \app.exe" is not in C:\Windows, but asking about the folder
  # "C:\Windows " answers for C:\Windows: Windows drops a last space or dot
  if ($path -match '[ .](\\|$)') { return 'unknown' }
  $root = $path.Substring(0, 3).ToUpperInvariant()
  if (-not $fixedDrives.ContainsKey($root)) {
    $fixedDrives[$root] = $false
    try { $fixedDrives[$root] = [string](New-Object IO.DriveInfo $root).DriveType -eq 'Fixed' } catch { }
  }
  if (-not $fixedDrives[$root]) { return 'unknown' }
  try {
    $path = [IO.Path]::GetFullPath($path)
    $folder = [IO.Path]::GetDirectoryName($path)
    if (-not $folder) { return 'unknown' }
    $around = Get-FolderState $folder
    if ($around -eq 'link') { return 'unknown' }
    $attributes = $null
    if ($around -ne 'none') {
      try { $attributes = [IO.File]::GetAttributes($path) }
      catch [IO.FileNotFoundException] { }
      catch [IO.DirectoryNotFoundException] { }
    }
    if ($null -ne $attributes) {
      if ($attributes -band [IO.FileAttributes]::ReparsePoint) { return 'unknown' }
      # WriteData, AppendData, Delete, ChangePermissions, TakeOwnership
      $isFolder = [bool]($attributes -band [IO.FileAttributes]::Directory)
      if ($around -ne 'ok' -or (Test-Grants $path 0xD0006 $isFolder)) { return 'replaceable' }
      # CreateFiles beside it: Windows loads most libraries (DLLs) a program
      # asks for from the program's own folder first
      if (Test-Grants $folder 2 $true) { return 'replaceable' }
      return 'ok'
    }
    # CreateFiles in the folder itself, or CreateDirectories further up
    $need = 2
    while ($around -eq 'none') {
      $need = 4
      $folder = [IO.Path]::GetDirectoryName($folder)
      if (-not $folder) { return 'unknown' }
      $around = Get-FolderState $folder
      if ($around -eq 'link') { return 'unknown' }
    }
    if ($around -eq 'weak' -or (Test-Grants $folder $need $true)) { return 'missing-plantable' }
    return 'missing'
  } catch { return 'unknown' }
}
$paths = ''
for ($i = 0; $null -ne ($part = [Environment]::GetEnvironmentVariable("ZTS_PATHS$i")); $i++) { $paths += $part }
$number = 0
foreach ($path in ($paths -split "`t")) {
  [Console]::Out.WriteLine("$number $(Get-ProgramState $path)")
  $number++
}
"""


# Switch one rule on or off. The rule is looked up in this PC's own settings
# (the persistent store) by its exact name: -Name takes wildcards, so a name
# with any wildcard character is refused rather than allowed to match more.
# Only an inbound Allow rule is ever touched.
_SWITCH = r"""
$ErrorActionPreference = 'Stop'
$name = [string]$env:ZTS_NAME
if (-not $name -or [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($name)) {
  throw 'not a single rule name'
}
$found = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue |
  Where-Object { [string]$_.Name -ceq $name })
if ($found.Count -ne 1) { throw "that rule is not in this PC's own firewall settings" }
$rule = $found[0]
if ([string]$rule.Direction -ne 'Inbound' -or [string]$rule.Action -ne 'Allow') {
  throw 'that is not an inbound Allow rule'
}
$want = $(if ($env:ZTS_ON -eq '1') { 'True' } else { 'False' })
if ([string]$rule.Enabled -ne $want) { $rule | Set-NetFirewallRule -Enabled $want }
'ok'
"""


class FirewallError(Exception):
    """A listing or a switch could not be done; the message is for people.

    `uncertain` is set when the command may still have done its work (it
    timed out), so nothing may be undone on the assumption that it did not.
    """

    def __init__(self, message: str, uncertain: bool = False):
        super().__init__(message)
        self.uncertain = uncertain


# Is the program a rule names there, and could an ordinary program replace it?
PROGRAM_STATES = frozenset({"ok", "replaceable", "missing", "missing-plantable", "unknown"})

# Characters PowerShell's -Name reads as a wildcard pattern.
WILDCARDS = frozenset("*?[]`")


def _fail(proc: subprocess.CompletedProcess, doing: str) -> str:
    err = (proc.stderr or proc.stdout or "").strip()
    low = err.lower()
    if "access is denied" in low or "requires elevation" in low or "0x80070005" in low:
        return (f"{doing} needs admin rights - launch the dashboard from the "
                "ZeroTier Sentinel desktop shortcut")
    for raw in err.splitlines():
        line = raw.strip()
        if line and not line.startswith(("At line:", "+", "CategoryInfo", "FullyQualifiedErrorId")):
            return clean_text(line, 300)
    return f"{doing} failed"


# ------------------------------------------------------------------ record
def _record_path():
    return core.DATA / "firewall-off.json"


_record_lock = threading.Lock()


def _good_name(value) -> bool:
    return (isinstance(value, str) and 0 < len(value) <= NAME_LIMIT
            and value.isprintable())


def load_record() -> list[dict]:
    """The rules switched off from the dashboard, with anything malformed dropped.

    A record that is there but cannot be opened (another program is holding
    it) is an error, not an empty record: the next save would wipe it.
    """
    for last in (False, False, True):
        try:
            data = json.loads(_record_path().read_text(encoding="utf-8"))
            break
        except (FileNotFoundError, ValueError):
            return []
        except OSError as exc:
            if last:
                raise FirewallError(
                    f"the list of switched-off rules could not be read: {exc}") from None
            time.sleep(0.2)
    rows = data.get("off") if isinstance(data, dict) else None
    out: list[dict] = []
    seen: set[str] = set()
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or not _good_name(row.get("name")):
            continue
        if row["name"] in seen or not isinstance(row.get("fingerprint"), str):
            continue
        seen.add(row["name"])
        out.append({"name": row["name"],
                    "displayName": clean_text(row.get("displayName") or row["name"], 120),
                    "when": clean_text(row.get("when") or "", 40),
                    "fingerprint": row["fingerprint"][:2000]})
    return out[:RECORD_LIMIT]


def _save_record(rows: list[dict]) -> None:
    text = json.dumps({
        "note": ("Firewall rules switched off from the ZeroTier Sentinel dashboard. "
                 "Switch them back on there, or in Windows Defender Firewall."),
        "off": rows[:RECORD_LIMIT],
    }, indent=2)
    try:
        core._atomic_write(_record_path(), text)
    except OSError as exc:
        raise FirewallError(f"could not save the list of switched-off rules: {exc}") from None


# ----------------------------------------------------------------- reading
def _strings(value) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [clean_text(v, 120) for v in value if isinstance(v, str) and v.strip()]


def _in_parts(name: str, values: list[str]) -> dict[str, str]:
    """A list for a script's environment: NAME0, NAME1, ... to be joined again.

    Values are separated by tabs. run_powershell drops every other control
    character, a line break included, and neither a rule name nor a path that
    gets this far can hold a tab. One variable holds at most 32,767 characters
    (counted in UTF-16, so a character may count twice).
    """
    text = "\t".join(values)
    size = 15_000
    return {f"{name}{n}": text[at:at + size]
            for n, at in enumerate(range(0, max(len(text), 1), size))}


def _program_states(paths: list[str]) -> dict[str, str]:
    """For each program a rule names: one of PROGRAM_STATES.

    Never fails: what could not be found out in time is "unknown". A file that
    keeps the check waiting is skipped, and asked about last from then on, so
    that a few of them cannot use up the time for the rest.
    """
    todo = [p for p in dict.fromkeys(paths) if p and p.isprintable()]
    todo.sort(key=lambda p: p in _stalled)
    states = dict.fromkeys(paths, "unknown")
    give_up = time.monotonic() + PROGRAMS_WAIT
    while todo and (left := give_up - time.monotonic()) > 1:
        stuck = False
        try:
            out = run_powershell(_PROGRAMS, _in_parts("ZTS_PATHS", todo),
                                 timeout=int(min(PROGRAM_WAIT, left))).stdout
        except subprocess.TimeoutExpired as exc:
            stuck, out = True, exc.stdout
        except OSError:
            break
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        answered = 0
        for line in (out or "").splitlines():
            number, _, state = line.strip().partition(" ")
            if number != str(answered) or answered >= len(todo):
                break
            states[todo[answered]] = state if state in PROGRAM_STATES else "unknown"
            _stalled.discard(todo[answered])
            answered += 1
        if not stuck:
            break
        _stalled.update(todo[answered:answered + 1])
        todo = todo[answered + 1:]      # the one after the last answer is the stuck one
    return states


# What the program check found last time, and the files that kept it waiting.
_programs: dict[str, str] = {}
_stalled: set[str] = set()
_looker: threading.Thread | None = None
_publish_lock = threading.Lock()


def _publish(rows: list[dict] | None = None, twins: frozenset[str] = frozenset()) -> None:
    """Put the rules on show, with what is known of their programs by now."""
    with _publish_lock:
        if rows is not None:
            _cache["raw"] = (rows, twins)
        rows, twins = _cache["raw"]
        rules = [describe({"programState": _programs.get(str(r.get("program") or ""), "unknown"), **r},
                          twins) for r in rows]
        rules.sort(key=lambda r: (not r["open"], not r["onPublic"], r["displayName"].lower()))
        _cache["rules"] = rules


def _look_at_programs(rows: list[dict]) -> None:
    """Start the program check for these rules, unless one is still running."""
    global _looker
    paths = [str(r["program"]) for r in rows if "programState" not in r and _names_program(r)]
    if not paths or (_looker and _looker.is_alive()):
        return

    def look() -> None:
        found = _program_states(paths)
        with _publish_lock:
            _programs.clear()
            _programs.update(found)
        _publish()

    _looker = threading.Thread(target=look, name="firewall-programs", daemon=True)
    _looker.start()


def _names_program(row: dict) -> bool:
    return str(row.get("program") or "").strip().lower() not in ("", "any", "system")


def _read_rules(names: list[str]) -> list[dict]:
    """What PowerShell says about the rules: raw rows, lightly checked."""
    try:
        proc = run_powershell(_LIST, _in_parts("ZTS_NAMES", names), timeout=90)
    except subprocess.TimeoutExpired:
        raise FirewallError("reading the firewall rules timed out") from None
    if proc.returncode != 0:
        raise FirewallError(_fail(proc, "reading the firewall rules"))
    try:
        data = json.loads((proc.stdout or "").strip() or "[]")
    except json.JSONDecodeError:
        raise FirewallError("the firewall rules could not be read") from None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise FirewallError("the firewall rules could not be read")
    return [d for d in data if isinstance(d, dict) and _good_name(d.get("name"))]


def fingerprint(row: dict) -> str:
    """What a rule lets in, and from where, in one comparable string."""
    def norm(key: str) -> list[str]:
        return sorted(v.lower() for v in _strings(row.get(key)))
    return json.dumps({
        "protocol": str(row.get("protocol") or "").lower(),
        "ports": norm("localPorts"),
        "program": str(row.get("program") or "").lower(),
        "profile": sorted(p.strip().lower() for p in str(row.get("profile") or "").split(",")
                          if p.strip()),
        "remote": norm("remote"),
        "local": norm("localAddress"),
        "edge": str(row.get("edge") or "").lower(),
    }, sort_keys=True)


def _profiles(row: dict) -> list[str]:
    profs = [clean_text(p, 16) for p in str(row.get("profile") or "").split(",") if p.strip()]
    return profs or ["Any"]


def _ports_text(row: dict) -> str:
    ports = _strings(row.get("localPorts"))
    proto = clean_text(row.get("protocol") or "", 16)
    if proto.lower() in ("", "any"):
        proto = "any protocol"
    if proto.upper().startswith("ICMP"):
        return proto      # no ports; Windows may still report one ("RPC")
    if not ports or "any" in (p.lower() for p in ports):
        return f"{proto}, any port"
    shown = ", ".join(ports[:6]) + (f" and {len(ports) - 6} more" if len(ports) > 6 else "")
    return f"{proto} {shown}"


def _address(value: str) -> str:
    """An address as people write it: Windows reports 10.0.0.0/255.0.0.0."""
    if "/" not in value:
        return value
    try:
        return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return value


def _remote_text(row: dict) -> tuple[bool, str]:
    remote = [_address(r) for r in _strings(row.get("remote"))]
    if not remote or "any" in (r.lower() for r in remote):
        return False, "anyone"
    shown = ", ".join(remote[:4]) + (f" and {len(remote) - 4} more" if len(remote) > 4 else "")
    return True, f"only {shown}"


def _why_fixed(row: dict, twins: frozenset[str] = frozenset()) -> str:
    """Why this rule is not switched from the dashboard, or ''.

    `twins` are the names more than one rule has (a local rule and a Group
    Policy one can share a name).
    """
    if row["name"] in twins:
        return "another rule has the same name, so this one is not switched from here"
    if WILDCARDS & set(row["name"]):
        return "its name has characters Windows reads as a wildcard, so it is not switched from here"
    if str(row.get("groupId") or "").strip().lower() == CORE_NETWORKING:
        return "Windows needs this rule for the network itself to work"
    source = str(row.get("source") or "")
    if source in ("GroupPolicy", "MDM"):
        return "set by your organisation (Group Policy or device management)"
    if source not in ("Local", ""):
        # Dynamic, Generated, Hardcoded: Internet Connection Sharing, Hyper-V
        # and the like add these while they run, and are not in the saved
        # settings at all.
        return "added by a Windows feature while it runs, and put back by it"
    return ""


def _program_state(row: dict) -> str:
    """What _PROGRAMS says about the program a rule names; "" when it names none."""
    if not _names_program(row):
        return ""
    state = row.get("programState")
    return state if isinstance(state, str) and state in PROGRAM_STATES else "unknown"


def describe(row: dict, twins: frozenset[str] = frozenset()) -> dict:
    """One rule as the dashboard shows it."""
    program = str(row.get("program") or "")
    ports = _strings(row.get("localPorts"))
    any_port = not ports or "any" in (p.lower() for p in ports)
    scoped, remote = _remote_text(row)
    profiles = _profiles(row)
    fixed = _why_fixed(row, twins)
    known = bool(row.get("known"))
    return {
        "name": row["name"],
        "displayName": clean_text(row.get("displayName") or row["name"], 120),
        "group": clean_text(row.get("group") or "", 80),
        "enabled": bool(row.get("enabled")),
        "profiles": profiles,
        "onPublic": any(p.lower() in ("public", "any") for p in profiles),
        # what its filters say, unless they could not be read: then no claim
        "lets": _ports_text(row) if known else "details could not be read",
        "program": (PureWindowsPath(program).name or program)[:80] if program else "",
        "programPath": clean_text(program, 260),
        "from": remote,
        "scoped": scoped,
        "owned": bool(row.get("owned")),
        # no program and no port: anything listening can take the traffic
        # (ping is answered by Windows itself; nothing listens for it)
        "open": (known and not program and any_port and not row.get("owned")
                 and not str(row.get("protocol") or "").upper().startswith("ICMP")),
        "known": known,
        # for the full check (fwcheck.py)
        "protocol": clean_text(row.get("protocol") or "", 16),
        "ports": ports,
        "remoteList": _strings(row.get("remote")),
        "edge": clean_text(row.get("edge") or "", 16),
        "programState": _program_state(row),
        "switchable": not fixed,
        "fixed": fixed,
    }


def _twins(raw: list[dict]) -> frozenset[str]:
    seen: set[str] = set()
    twice: set[str] = set()
    for r in raw:
        (twice if r["name"] in seen else seen).add(r["name"])
    return frozenset(twice)


_cache: dict = {"at": 0.0, "rules": [], "off": [], "error": None, "raw": ([], frozenset())}
_cache_lock = threading.Lock()


def _refresh() -> dict:
    try:
        record = load_record()
        raw = _read_rules([r["name"] for r in record])
    except FirewallError as exc:
        _cache.update(at=time.time(), error=str(exc))
        return _cache
    by_name = {r["name"]: r for r in raw}
    twins = _twins(raw)
    keep, off = [], []
    for entry in record:
        rule = by_name.get(entry["name"])
        if rule is None or rule.get("enabled"):
            continue      # gone, or switched on again elsewhere: nothing to undo
        keep.append(entry)
        same = fingerprint(rule) == entry["fingerprint"] and entry["name"] not in twins
        off.append({"name": entry["name"], "displayName": entry["displayName"],
                    "when": entry["when"], "canSwitchOn": same,
                    "note": "" if same else ("it has been changed since, so switch it on in "
                                             "Windows Defender Firewall if you still want it")})
    if len(keep) != len(record):
        with _record_lock:
            try:
                _save_record(keep)
            except FirewallError:
                pass      # tried again next time; the listing is still right
    on = [r for r in raw if r.get("enabled")]
    _publish(on, twins)
    _cache.update(at=time.time(), off=off, error=None)
    _look_at_programs(on)
    return _cache


def snapshot(force: bool = False) -> dict:
    """The rules that are on, the ones switched off here, and any error.

    A failed read keeps the last good lists and says why it is old. While a
    read or a switch is under way the last lists are returned at once: a
    read can take seconds, and pages must not queue up behind it.
    """
    if not _cache_lock.acquire(blocking=False):
        return _view(busy=True)
    try:
        age = time.time() - _cache["at"]
        if age > CACHE_SECONDS or (force and age > FRESH_SECONDS):
            _refresh()
        return _view()
    finally:
        _cache_lock.release()


def _view(busy: bool = False) -> dict:
    return {"rules": list(_cache["rules"]), "off": list(_cache["off"]),
            "error": _cache["error"], "readAt": _cache["at"] or None, "busy": busy,
            "checking": bool(_looker and _looker.is_alive())}


# --------------------------------------------------------------- switching
def _switch_rule(name: str, on: bool) -> None:
    try:
        proc = run_powershell(_SWITCH, {"ZTS_NAME": name, "ZTS_ON": "1" if on else "0"})
    except subprocess.TimeoutExpired:
        raise FirewallError("the firewall command timed out - read the rules again to see "
                            "whether it was switched", uncertain=True) from None
    if proc.returncode != 0 or "ok" not in (proc.stdout or ""):
        raise FirewallError(_fail(proc, "changing a firewall rule"))


def _current(name: str) -> tuple[dict | None, frozenset[str]]:
    """A fresh read of one rule (on, or in the record), and the shared names."""
    record = load_record()
    names = [r["name"] for r in record]
    if name not in names:
        names.append(name)
    raw = _read_rules(names)
    return next((row for row in raw if row["name"] == name), None), _twins(raw)


def switch_off(name) -> dict:
    """Switch an enabled inbound Allow rule off, and remember that it was."""
    if not _good_name(name):
        raise FirewallError("no rule named")
    with _cache_lock:
        row, twins = _current(name)
        if row is None:
            raise FirewallError("that rule is not there any more")
        if not row.get("enabled"):
            raise FirewallError("that rule is already off")
        fixed = _why_fixed(row, twins)
        if fixed:
            raise FirewallError(f"not switched off: {fixed}")
        with _record_lock:
            record = [r for r in load_record() if r["name"] != name]
            entry = {"name": name,
                     "displayName": clean_text(row.get("displayName") or name, 120),
                     "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                     "fingerprint": fingerprint(row)}
            # Written first: a rule must never be off without a record of it.
            _save_record([*record, entry])
            try:
                _switch_rule(name, False)
            except FirewallError as exc:
                # A timeout may have switched it after all: keep the record
                # then. The next read drops it if the rule is still on.
                if not exc.uncertain:
                    try:
                        _save_record(record)
                    except FirewallError:
                        pass  # dropped on the next read, which sees it still on
                _cache["at"] = 0.0
                raise
        _cache["at"] = 0.0
    return {"name": name, "displayName": entry["displayName"]}


def switch_on(name) -> dict:
    """Switch back on a rule that was switched off here, if it is unchanged."""
    if not _good_name(name):
        raise FirewallError("no rule named")
    with _cache_lock:
        entry = next((r for r in load_record() if r["name"] == name), None)
        if entry is None:
            raise FirewallError("only rules switched off from this dashboard can be "
                                "switched back on here")
        row, twins = _current(name)
        if row is None:
            raise FirewallError("that rule is not there any more")
        if name in twins:
            raise FirewallError("another rule has the same name, so this one is not "
                                "switched from here")
        if fingerprint(row) != entry["fingerprint"]:
            raise FirewallError("that rule has been changed since it was switched off, so "
                                "it is not switched on from here - use Windows Defender "
                                "Firewall if you still want it")
        if not row.get("enabled"):
            _switch_rule(name, True)
        with _record_lock:
            try:
                _save_record([r for r in load_record() if r["name"] != name])
            except FirewallError:
                pass      # the next read drops it, as the rule is on again
        _cache["at"] = 0.0
    return {"name": name, "displayName": entry["displayName"]}
