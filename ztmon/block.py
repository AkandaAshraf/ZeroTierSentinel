"""One-click IP blocking via Windows Firewall.

Detection alone can tell you a peer is reaching in but not stop it. This adds
a single explicit action - block one address - implemented as an inbound
Windows Firewall Block rule tagged with a known name prefix, so the dashboard
can list and undo exactly the rules it created and nothing else.

Deliberately inbound-only. The point is to stop a peer reaching this machine;
an outbound block would also sever sessions this PC legitimately initiated,
and the logs cannot tell the two apart after the fact.

Needs elevation (New-NetFirewallRule does). The scheduled task runs elevated,
so the dashboard launched from the desktop shortcut can do this; a bare
`python sentinel_app.py` cannot, and says so instead of failing silently.

Every value reaches PowerShell through an environment variable, never as
script text - see core.run_powershell.
"""
from __future__ import annotations

import ipaddress
import json
import subprocess

from .core import norm_ip, run_powershell

# Every rule this app creates carries this prefix, so listing and removal can
# never touch a rule the user (or Windows) made.
RULE_PREFIX = "ZTSentinel Block"

_LIST = r"""
$ErrorActionPreference='Stop'
$out = @()
try {
  foreach ($r in @(Get-NetFirewallRule -DisplayName ($env:ZTS_PREFIX + ' *') -EA Stop)) {
    $ips = @()
    try { $ips = @(($r | Get-NetFirewallAddressFilter -EA Stop).RemoteAddress) } catch { }
    $out += [ordered]@{
      ip = ($ips -join ', '); rule = $r.DisplayName
      enabled = [bool]($r.Enabled -eq 'True'); description = [string]$r.Description
    }
  }
} catch { }
ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
"""

_BLOCK = r"""
$ErrorActionPreference='Stop'
$name = $env:ZTS_RULE
if (Get-NetFirewallRule -DisplayName $name -EA SilentlyContinue) {
  Set-NetFirewallRule -DisplayName $name -Enabled True
} else {
  New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Block `
    -RemoteAddress $env:ZTS_IP -Profile Any -Enabled True `
    -Description $env:ZTS_NOTE | Out-Null
}
'ok'
"""

_UNBLOCK = r"""
$ErrorActionPreference='Stop'
$name = $env:ZTS_RULE
if (Get-NetFirewallRule -DisplayName $name -EA SilentlyContinue) {
  Remove-NetFirewallRule -DisplayName $name -Confirm:$false
}
'ok'
"""


class BlockError(Exception):
    """A block/unblock could not be carried out; the message is user-facing."""


def rule_name(ip: str) -> str:
    return f"{RULE_PREFIX} {ip}"


def validate(ip, protected: set[str] | None = None) -> str:
    """Normalise `ip` and refuse addresses that must never be blocked.

    Blocking one of this machine's own addresses, or loopback, would cut the
    PC off from its own services - including these dashboards. A peer can also
    never *be* our own address, so anything in `protected` is a mistake.
    """
    raw = ip.strip() if isinstance(ip, str) else ""
    if not raw:
        raise BlockError("no address given")
    try:
        addr = ipaddress.ip_address(raw.split("%")[0])
    except ValueError:
        raise BlockError(f"'{raw[:60]}' is not a valid IP address") from None
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped:
        addr = mapped
    if addr.is_loopback:
        raise BlockError(f"{addr} is loopback - blocking it would cut this PC off from itself")
    if addr.is_unspecified or addr.is_multicast:
        raise BlockError(f"{addr} is not a single host address")
    if protected and str(addr) in {norm_ip(p) for p in protected}:
        raise BlockError(f"{addr} is this PC's own address, not a remote party")
    return str(addr)


def _fail(proc: subprocess.CompletedProcess) -> str:
    err = (proc.stderr or proc.stdout or "").strip()
    if "Access is denied" in err or "requires elevation" in err.lower():
        return ("blocking needs admin rights - launch the dashboard from the "
                "ZeroTier Sentinel desktop shortcut")
    return err.splitlines()[0][:300] if err else "the firewall command failed"


def list_blocks() -> list[dict]:
    """The addresses currently blocked by rules this app created."""
    try:
        proc = run_powershell(_LIST, {"ZTS_PREFIX": RULE_PREFIX}, timeout=40)
    except subprocess.TimeoutExpired:
        raise BlockError("listing firewall rules timed out") from None
    out = (proc.stdout or "").strip()
    if not out:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    return [d for d in data if isinstance(d, dict) and d.get("ip")]


def _apply(script: str, values: dict[str, str]) -> None:
    try:
        proc = run_powershell(script, values)
    except subprocess.TimeoutExpired:
        raise BlockError("the firewall command timed out") from None
    if proc.returncode != 0 or "ok" not in (proc.stdout or ""):
        raise BlockError(_fail(proc))


def block(ip, reason: str = "", protected: set[str] | None = None) -> dict:
    """Add an inbound Block rule for `ip`. Idempotent."""
    ip = validate(ip, protected)
    name = rule_name(ip)
    note = reason if isinstance(reason, str) else ""
    note = " ".join(note.split())[:200] or "blocked from the ZeroTier Sentinel dashboard"
    _apply(_BLOCK, {"ZTS_RULE": name, "ZTS_IP": ip, "ZTS_NOTE": note})
    return {"ip": ip, "rule": name}


def unblock(ip) -> dict:
    """Remove the rule this app created for `ip`. Idempotent."""
    ip = validate(ip)
    name = rule_name(ip)
    _apply(_UNBLOCK, {"ZTS_RULE": name})
    return {"ip": ip, "rule": name}
