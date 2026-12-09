"""Other VPNs and overlay networks on this PC.

The sentinel watches ZeroTier. Any other VPN is a second way into and out of
the machine that it does not watch, so the dashboard should at least say it is
there. The collector reports raw facts (adapters, Windows VPN profiles,
running services); everything that decides "this is a VPN" lives here, where
it can be tested without Windows.

Adapter names, profile names and service display names are chosen by whoever
installed the software, so they are hostile text: they are cleaned and bounded
before they leave this module, and the product name always comes from the
fixed table below, never from the machine.
"""
from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass

from .core import VPN_ID, clean_text, norm_ip

MAX_ADAPTERS = 256
MAX_SERVICES = 4000
MAX_CONNECTIONS = 256
MAX_ROWS = 64
MAX_IPS = 8


@dataclass(frozen=True)
class Signature:
    """How one product shows up on a Windows machine."""

    id: str
    product: str
    # searched in an adapter's description and in its name
    adapter: str = ""
    # searched in a service's name and in its display name
    service: str = ""
    # one row per adapter instead of one per product: for software whose
    # tunnels are separate things the user sets up one by one
    per_adapter: bool = False

    def matches_adapter(self, description: str, name: str) -> bool:
        return bool(self.adapter) and any(
            re.search(self.adapter, text, re.I) for text in (description, name))

    def matches_service(self, name: str, display: str) -> bool:
        return bool(self.service) and any(
            re.search(self.service, text, re.I) for text in (name, display))


# Branded products come first: several of them ride on the generic WireGuard,
# Wintun or TAP drivers further down, and the brand is the better answer.
SIGNATURES: tuple[Signature, ...] = (
    Signature("tailscale", "Tailscale", r"\btailscale\b", r"\btailscale\b"),
    Signature("nordvpn", "NordVPN", r"nordlynx|nordvpn", r"nordvpn|nordlynx"),
    Signature("protonvpn", "Proton VPN", r"proton ?vpn", r"proton ?vpn"),
    Signature("mullvad", "Mullvad VPN", r"\bmullvad\b", r"\bmullvad"),
    Signature("expressvpn", "ExpressVPN", r"express ?vpn|\blightway\b", r"express ?vpn"),
    Signature("surfshark", "Surfshark", r"\bsurfshark", r"\bsurfshark"),
    Signature("pia", "Private Internet Access", r"private internet access|^wgpia\d*$",
              r"private ?internet ?access"),
    Signature("windscribe", "Windscribe", r"\bwindscribe", r"\bwindscribe"),
    Signature("cyberghost", "CyberGhost VPN", r"\bcyberghost", r"\bcyberghost|^cgvpn"),
    Signature("hideme", "hide.me VPN", r"\bhide\.me\b", r"\bhide\.me\b|^hmevpnsvc$"),
    Signature("warp", "Cloudflare WARP", r"cloudflare ?warp", r"cloudflare ?warp"),
    Signature("cisco", "Cisco AnyConnect / Secure Client",
              r"\banyconnect\b|cisco secure client",
              r"\banyconnect\b|cisco secure client|^(csc_)?vpnagent$"),
    Signature("globalprotect", "Palo Alto GlobalProtect", r"\bpangp\b|globalprotect",
              r"^pangps$|globalprotect"),
    Signature("forticlient", "FortiClient VPN",
              r"fortinet (ssl vpn )?virtual ethernet|\bforticlient\b|forti ?ssl",
              r"\bforticlient\b|^fa_scheduler$|forti ?ssl ?vpn"),
    Signature("pulse", "Pulse Secure / Ivanti Secure Access",
              r"pulse secure|juniper networks virtual|ivanti secure access",
              r"pulse ?secure|ivanti secure access|^juniperaccessservice$"),
    Signature("checkpoint", "Check Point VPN",
              r"check ?point virtual network adapter|check ?point.*vpn",
              r"^tracsrvwrapper$|check ?point.*vpn"),
    Signature("sonicwall", "SonicWall VPN",
              r"sonicwall (virtual nic|vpn)|netextender",
              r"sonicwall.*vpn|netextender|^swgvcsvc$"),
    Signature("openconnect", "OpenConnect", r"\bopenconnect\b", r"\bopenconnect\b"),
    Signature("softether", "SoftEther VPN", r"\bsoftether\b|^vpn client adapter - ",
              r"\bsoftether\b|^sevpn(client|server|bridge)$"),
    Signature("hamachi", "LogMeIn Hamachi", r"\bhamachi\b", r"\bhamachi"),
    Signature("netbird", "NetBird", r"\bnetbird\b|^wt0$", r"\bnetbird\b"),
    Signature("twingate", "Twingate", r"\btwingate\b", r"\btwingate\b"),
    # The generic drivers. OpenVPN leaves its adapters installed while idle, so
    # it is one row; a WireGuard or Wintun adapter exists only while its tunnel
    # is up, and each tunnel is its own way out.
    Signature("openvpn", "OpenVPN", r"\bopenvpn\b|\btap-windows adapter\b",
              r"\bopenvpn|^ovpn(agent|connect)"),
    Signature("wireguard", "WireGuard", r"\bwireguard\b",
              r"\bwireguard\b|^wireguard(manager|tunnel)", per_adapter=True),
    Signature("wintun", "Wintun tunnel", r"\bwintun\b", per_adapter=True),
)

# Not in the table above because they are matched differently: a Windows VPN
# comes from Get-VpnConnection (or a dial-up style adapter that is in use), and
# the last resort is an adapter in use that merely describes itself as a VPN.
WINDOWS = Signature("windows", "Windows built-in VPN",
                    r"^wan miniport \((ikev2|sstp|l2tp|pptp)\)|\bppp adapter\b", per_adapter=True)
UNKNOWN = Signature("unknown", "Unknown VPN adapter", r"vpn|\btunnel|\btap-\w", per_adapter=True)

_PRODUCTS = {sig.id: sig.product for sig in (*SIGNATURES, WINDOWS, UNKNOWN)}

# Virtual adapters that are not VPNs, however tunnel-like they sound. Only the
# last-resort keyword match consults this; no entry in the table matches them.
_NOT_A_VPN = re.compile(
    r"hyper-v|vmware|virtualbox|\bwsl\b|docker|teredo|isatap|6to4|ip-https|bluetooth|"
    r"wi-?fi direct|loopback|npcap|wan miniport|kernel debug", re.I)

_SOURCES = ("adapter", "service", "connection")


def product_name(product_id) -> str | None:
    """The table's own name for a product id, or None if it is not in the table."""
    return _PRODUCTS.get(product_id) if isinstance(product_id, str) else None


def _rows(snap: dict, key: str, limit: int) -> list[dict]:
    """A list of objects from the snapshot, whatever shape it arrived in."""
    found = snap.get(key)
    if isinstance(found, dict):
        found = [found] if found else []
    if not isinstance(found, list):
        return []
    return [row for row in found if isinstance(row, dict)][:limit]


def _text(value, limit: int = 256) -> str:
    """A field as bounded text; anything that is not text counts as empty."""
    return clean_text(value, limit) if isinstance(value, str) else ""


def _index(value) -> int | None:
    """An interface index, or None for anything that is not one."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _addresses(value) -> list[str]:
    """Usable addresses out of an `ips` field: real ones, not link-local."""
    items = value if isinstance(value, list) else [value]
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            continue
        try:
            addr = ipaddress.ip_address(norm_ip(item))
        except ValueError:
            continue
        if addr.is_link_local or addr.is_loopback or addr.is_unspecified:
            continue
        if str(addr) not in out:
            out.append(str(addr))
    return out


def instance_id(product_id: str, name: str) -> str:
    """A stable id for one named tunnel of a product.

    The readable part is for the person looking at the trusted list; the
    digest keeps two different names apart when their readable parts collide.
    """
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:32].strip("-")
    digest = hashlib.sha256(name.casefold().encode("utf-8")).hexdigest()[:8]
    return f"{product_id}:{slug}-{digest}" if slug else f"{product_id}:{digest}"


class _Row:
    def __init__(self, row_id: str, sig: Signature):
        self.id = row_id
        self.sig = sig
        self.names: list[str] = []
        self.ips: list[str] = []
        self.connected = False
        self.full_tunnel = False
        self.sources: set[str] = set()

    def name(self, value: str) -> None:
        if value and value not in self.names:
            self.names.append(value)

    def adapter(self, name: str, up: bool, ips: list[str], default_route: bool) -> None:
        self.sources.add("adapter")
        self.name(name)
        if up and ips:
            self.connected = True
            self.full_tunnel = self.full_tunnel or default_route
            self.ips.extend(ip for ip in ips if ip not in self.ips)

    def export(self) -> dict:
        shown = ", ".join(self.names[:3]) + ("…" if len(self.names) > 3 else "")
        return {
            "id": self.id,
            "product": self.sig.product,
            "productId": self.sig.id,
            "name": clean_text(shown, 96) or self.sig.product,
            "status": "connected" if self.connected else "idle",
            "ips": self.ips[:MAX_IPS],
            "fullTunnel": self.connected and self.full_tunnel,
            "sources": [s for s in _SOURCES if s in self.sources],
        }


def detect(snap: dict) -> list[dict]:
    """Every VPN or overlay network other than ZeroTier, one row each.

    Rows are merged across sources: an adapter and the service behind it are
    one VPN. `status` is "connected" when an adapter is up with an address or
    a Windows VPN profile is connected, and "idle" when the software is merely
    present.
    """
    if not isinstance(snap, dict):
        return []
    rows: dict[str, _Row] = {}

    def row(row_id: str, sig: Signature) -> _Row:
        if row_id not in rows:
            rows[row_id] = _Row(row_id, sig)
        return rows[row_id]

    # Windows VPN profiles, connected or merely saved.
    profiles: dict[str, _Row] = {}
    for conn in _rows(snap, "vpnConnections", MAX_CONNECTIONS):
        name = _text(conn.get("name"), 64)
        if not name:
            continue
        entry = row(instance_id(WINDOWS.id, name), WINDOWS)
        entry.sources.add("connection")
        entry.name(name)
        if _text(conn.get("status"), 32).lower() == "connected":
            entry.connected = True
        profiles[name.casefold()] = entry

    zt_indexes = {_index(i.get("ifIndex")) for i in _rows(snap, "ztInterfaces", MAX_ADAPTERS)}
    zt_indexes.discard(None)
    for adapter in _rows(snap, "netAdapters", MAX_ADAPTERS):
        description = _text(adapter.get("description"))
        name = _text(adapter.get("name"), 64)
        if "zerotier" in f"{description} {name}".lower() or _index(adapter.get("ifIndex")) in zt_indexes:
            continue    # the mesh being watched, not another VPN
        up = _text(adapter.get("status"), 32).lower() == "up"
        ips = _addresses(adapter.get("ips"))
        default_route = adapter.get("defaultRoute") is True
        sig = next((s for s in SIGNATURES if s.matches_adapter(description, name)), None)
        if sig is None and name.casefold() in profiles:
            # the interface Windows creates for a connected profile
            profiles[name.casefold()].adapter(name, up, ips, default_route)
            continue
        in_use = up and bool(ips)
        if sig is None and in_use and WINDOWS.matches_adapter(description, name):
            sig = WINDOWS
        if (sig is None and up and UNKNOWN.matches_adapter(description, "")
                and not _NOT_A_VPN.search(description)):
            sig = UNKNOWN
        if sig is None:
            continue
        label = name or description
        row_id = instance_id(sig.id, label) if sig.per_adapter else sig.id
        row(row_id, sig).adapter(label, up, ips, default_route)

    for service in _rows(snap, "runningServices", MAX_SERVICES):
        name = _text(service.get("name"), 128)
        display = _text(service.get("displayName"), 128)
        if "zerotier" in f"{name} {display}".lower():
            continue
        sig = next((s for s in SIGNATURES if s.matches_service(name, display)), None)
        if sig is None:
            continue
        # A service belongs to whatever rows its product already has; alone,
        # it is the product sitting idle.
        owners = [r for r in rows.values() if r.sig is sig] or [row(sig.id, sig)]
        for owner in owners:
            owner.sources.add("service")
            if "adapter" not in owner.sources:
                owner.name(display or name)

    out = [r.export() for r in rows.values()]
    out = [r for r in out if VPN_ID.fullmatch(r["id"])]
    out.sort(key=lambda r: (r["status"] != "connected", r["product"].lower(), r["name"].lower(), r["id"]))
    return out[:MAX_ROWS]


# Adapters that lead to software on this PC (a virtual machine, a container,
# the Linux subsystem), not to another machine on a network.
_VIRTUAL = re.compile(r"hyper-v|vethernet|vmware|virtualbox|\bwsl\b|docker|loopback|npcap", re.I)


def interface_classes(snap: dict) -> dict[str, dict]:
    """What kind of interface each of this PC's addresses sits on.

    Maps an address to `{"class": ..., "product": ...}` where the class is
    "zt" (a ZeroTier network), "vpn" (another VPN, named from the fixed table
    whether or not it is marked as expected), "virtual" (a virtual machine or
    container switch on this PC) or "lan" (everything else that is not
    loopback). An inbound connection is judged by the class of the local
    address it arrived on: that says which door was used.
    """
    out: dict[str, dict] = {}
    if not isinstance(snap, dict):
        return out

    def add(ips, cls: str, product: str | None) -> None:
        for raw in (ips if isinstance(ips, list) else [ips]):
            ip = norm_ip(raw) if isinstance(raw, str) else ""
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not addr.is_loopback and not addr.is_unspecified:
                out.setdefault(str(addr), {"class": cls, "product": product})

    zt_indexes = set()
    for iface in _rows(snap, "ztInterfaces", MAX_ADAPTERS):
        zt_indexes.add(_index(iface.get("ifIndex")))
        add(iface.get("ips"), "zt", "ZeroTier")
    zt_indexes.discard(None)
    profiles = {_text(conn.get("name"), 64).casefold()
                for conn in _rows(snap, "vpnConnections", MAX_CONNECTIONS)}
    profiles.discard("")
    for adapter in _rows(snap, "netAdapters", MAX_ADAPTERS):
        description = _text(adapter.get("description"))
        name = _text(adapter.get("name"), 64)
        if "zerotier" in f"{description} {name}".lower() or _index(adapter.get("ifIndex")) in zt_indexes:
            add(adapter.get("ips"), "zt", "ZeroTier")
            continue
        up = _text(adapter.get("status"), 32).lower() == "up"
        # the same decisions, in the same order, as detect() makes
        sig = next((s for s in SIGNATURES if s.matches_adapter(description, name)), None)
        if sig is None and (name.casefold() in profiles
                            or (up and WINDOWS.matches_adapter(description, name))):
            sig = WINDOWS
        if (sig is None and up and UNKNOWN.matches_adapter(description, "")
                and not _NOT_A_VPN.search(description)):
            sig = UNKNOWN
        if sig is not None:
            add(adapter.get("ips"), "vpn", sig.product)
        elif _VIRTUAL.search(f"{description} {name}"):
            add(adapter.get("ips"), "virtual", None)
        else:
            add(adapter.get("ips"), "lan", None)
    # An address the adapter list does not account for (an older collector, or
    # an adapter Windows hides) is still this PC's: treat it as the LAN.
    add(snap.get("localIps"), "lan", None)
    return out


def with_expected(rows: list[dict], allowlist: dict) -> list[dict]:
    """The rows from detect(), each saying whether it is marked as expected."""
    expected = set(allowlist.get("vpns") or [])
    return [dict(r, expected=r["id"] in expected) for r in rows]
