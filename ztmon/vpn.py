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

OpenVPN and WireGuard are looked at more closely, because their own
configuration is readable and answers the question that matters most: does
this PC wait for other machines to connect in? See openvpn_configs() and
wireguard_tunnels().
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
MAX_CONFIGS = 64
MAX_PEERS = 64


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
_BY_ID = {sig.id: sig for sig in SIGNATURES}
# The products in the table that are not a generic driver: a WireGuard tunnel
# named after one of them belongs to that product's row.
_BRANDED = tuple(sig for sig in SIGNATURES if sig.id not in ("openvpn", "wireguard", "wintun"))

# Virtual adapters that are not VPNs, however tunnel-like they sound. Only the
# last-resort keyword match consults this; no entry in the table matches them.
_NOT_A_VPN = re.compile(
    r"hyper-v|vmware|virtualbox|\bwsl\b|docker|teredo|isatap|6to4|ip-https|bluetooth|"
    r"wi-?fi direct|loopback|npcap|wan miniport|kernel debug", re.I)

_SOURCES = ("adapter", "service", "connection", "config")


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
        # "server" for a tunnel that waits for others to connect in, "unknown"
        # for an OpenVPN config that could not be checked
        self.role: str | None = None
        self.details: dict | None = None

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
            "role": self.role,
            "details": self.details,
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

    # Each WireGuard tunnel, up or not. Its adapter carries the tunnel's name,
    # so a tunnel that is up lands on the row its adapter made above.
    wireguard = _BY_ID["wireguard"]
    for tunnel in wireguard_tunnels(snap):
        sig = next((s for s in _BRANDED if s.matches_adapter("", tunnel["name"])), wireguard)
        entry = row(instance_id(sig.id, tunnel["name"]) if sig.per_adapter else sig.id, sig)
        entry.sources.add("service")
        entry.name(tunnel["name"])
        entry.connected = entry.connected or tunnel["running"]
        entry.details = dict(tunnel, kind="wireguard")

    # OpenVPN's config files. A server is a door of its own, so it gets a row
    # of its own that can be marked as expected on its own, and so does a
    # config that could not be checked, which may be one; the configs that
    # connect out are listed on the OpenVPN row.
    openvpn = _BY_ID["openvpn"]
    clients = []
    for config in openvpn_configs(snap):
        if config["role"] in ("server", "unknown"):
            entry = row(config["id"], openvpn)
            entry.sources.add("config")
            entry.name(config["name"])
            entry.connected = config["running"]
            entry.role = config["role"]
            kind = "openvpn-server" if config["role"] == "server" else "openvpn-unread"
            entry.details = dict(config, kind=kind)
        else:
            clients.append(config)
    if clients:
        entry = row(openvpn.id, openvpn)
        entry.sources.add("config")
        entry.details = {"kind": "openvpn", "configs": clients}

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
        owners = ([r for r in rows.values() if r.sig is sig and r.role is None]
                  or [row(sig.id, sig)])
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


# --------------------------------------------------------------- OpenVPN
_FOLDERS = {"auto", "system", "user", "connect"}
_LOOPBACK_NAMES = {"localhost"}
# A key both ends share, without which a packet gets no answer at all.
_GATES = {"tls-auth", "tls-crypt", "tls-crypt-v2", "secret"}
_WORD = re.compile(r'"([^"]*)"|(\S+)')
# Why a config's role could not be told, in the words the dashboard uses.
UNREAD_REASONS = ("unreadable", "too big", "includes", "elsewhere")


def _words(line: str) -> list[str]:
    """A command line split into its arguments."""
    return [m.group(1) if m.group(1) is not None else m.group(2) for m in _WORD.finditer(line)]


def _runs(config: str, file: str) -> bool:
    """Whether a process started with `--config <config>` runs this file.

    A path must end with the file's place in its folder. A bare name (OpenVPN
    GUI changes into the folder first) can only be matched by name.
    """
    file = file.casefold()
    if not config or not file:
        return False
    if "\\" in config:
        return config.endswith("\\" + file)
    return config == file.rsplit("\\", 1)[-1]


def _port(value) -> int | None:
    """A port number from text, or None."""
    if isinstance(value, str) and value.isdigit() and len(value) <= 5:
        number = int(value)
        return number if 0 < number < 65536 else None
    return None


def _is_loopback(host: str) -> bool:
    if host.lower() in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(norm_ip(host)).is_loopback
    except ValueError:
        return False


def _management(args: list[str] | None) -> dict | None:
    """OpenVPN's control port, from the arguments of `management`."""
    if not args:
        return None
    host = clean_text(args[0], 64)
    return {
        "address": host,
        "port": _port(args[1]) if len(args) > 1 else None,
        # a third argument names a password file, or "stdin" for one typed in
        "password": len(args) > 2,
        "network": not _is_loopback(host),
    }


def _processes(snap: dict) -> list[dict]:
    """Running openvpn.exe processes: which config each runs, and its own settings."""
    out = []
    for proc in _rows(snap, "openvpnProcesses", MAX_CONFIGS):
        pid = proc.get("pid")
        line = proc.get("commandLine")
        if not isinstance(pid, int) or isinstance(pid, bool) or not isinstance(line, str):
            continue
        words = _words(line)
        config = ""
        management = None
        for at, word in enumerate(words):
            if word == "--config" and at + 1 < len(words):
                config = words[at + 1].replace("/", "\\").casefold()
            elif word == "--management" and at + 1 < len(words):
                args = []
                for arg in words[at + 1: at + 4]:
                    if arg.startswith("--"):
                        break
                    args.append(arg)
                management = args
        out.append({"pid": pid, "config": config, "management": management,
                    "path": proc.get("path") if isinstance(proc.get("path"), str) else ""})
    return out


def _sockets(snap: dict, pid: int) -> list[str]:
    """Where a process waits for packets: its UDP sockets and TCP listeners."""
    out = []
    for key, proto in (("udp", "udp"), ("tcp", "tcp")):
        for sock in _rows(snap, key, 20000):
            if sock.get("pid") != pid or (proto == "tcp" and sock.get("state") != "Listen"):
                continue
            port = sock.get("lport")
            if isinstance(port, int) and not isinstance(port, bool):
                text = f"{clean_text(sock.get('local'), 48)}:{port}/{proto}"
                if text not in out:
                    out.append(text)
    return out[:8]


def _settings(lines) -> tuple[dict[str, list[str]], list[list[str]]] | None:
    """The settings the collector kept, by name, and the `remote` lines.

    Each line arrives as its words, in the order of each setting's last
    appearance; a later line for the same name replaces an earlier one, as
    in OpenVPN. None when the lines are not in that shape at all.
    """
    if not isinstance(lines, list):
        return None
    seen: dict[str, list[str]] = {}
    remotes: list[list[str]] = []
    for found in lines[:256]:
        # a one-word line, should JSON have unwrapped it
        line = [found] if isinstance(found, str) else found
        if not isinstance(line, list) or not line or not isinstance(line[0], str):
            continue
        head = line[0]
        args = [clean_text(w, 96) for w in line[1:8] if isinstance(w, str)]
        if head == "remote":
            remotes.append(args)
        else:
            seen.pop(head, None)
            seen[head] = args
    return seen, remotes


def _base(folder: str, name: str, file: str, running: dict | None, snap: dict) -> dict:
    """What every config row says, whatever could be read of it."""
    return {
        "id": instance_id("openvpn", f"{folder}/{file or name}"),
        "name": name,
        "folder": folder,
        "file": file,
        "role": "unknown",
        "reason": None,
        "readable": False,
        "proto": "udp",
        "port": 1194,
        "bind": None,
        "remotes": [],
        "running": running is not None,
        "program": running["path"] if running else "",
        "listening": _sockets(snap, running["pid"]) if running else [],
        "autostart": folder == "auto" and snap.get("openvpnAutoStart") is True,
        "management": (_management(running["management"])
                       if running and running["management"] else None),
        "clientAuth": None,
        "strangersAnswered": False,
        "clientToClient": False,
        "duplicateCn": False,
        "fullTunnel": False,
    }


def _config(row: dict, procs: list[dict], snap: dict) -> dict | None:
    """What one OpenVPN config file sets up, from the lines the collector kept."""
    folder = row.get("folder")
    name = _text(row.get("name"), 64)
    file = _text(row.get("file"), 160)
    if folder not in _FOLDERS or not name:
        return None
    running = next((p for p in procs if _runs(p["config"], file)), None)
    out = _base(folder, name, file, running, snap)
    parsed = None if row.get("unreadable") is True or row.get("tooBig") is True \
        else _settings(row.get("lines"))
    if parsed is None:
        out["reason"] = "too big" if row.get("tooBig") is True else "unreadable"
        return out
    seen, remotes = parsed
    blocks = row.get("blocks")
    blocks = {b for b in blocks if isinstance(b, str)} if isinstance(blocks, list) else set()
    out["readable"] = True

    def last(word: str) -> list[str]:
        return seen.get(word) or []

    is_server = (last("mode")[:1] == ["server"]
                 or bool({"server", "server-ipv6", "server-bridge"} & seen.keys()))
    if "config" in seen:
        # it reads another file too, which may change everything below
        out["reason"] = "includes"
        role = "unknown"
    elif is_server:
        role = "server"
    elif {"client", "tls-client", "pull"} & seen.keys() or remotes:
        role = "client"
    elif "dev" in seen or running:
        # point to point with nowhere to connect to: it waits for the other end
        role = "server"
    else:
        role = "client"     # no tunnel device: OpenVPN refuses to start it
    out["role"] = role
    out["proto"] = "tcp" if (last("proto") or ["udp"])[0].startswith("tcp") else "udp"
    for head, args in seen.items():
        # `port` sets both ends and `lport` this end: whichever comes last counts
        if head in ("port", "lport") and _port(args[0] if args else None):
            out["port"] = _port(args[0])
    out["bind"] = clean_text(last("local")[0], 64) if last("local") else None

    names = set(seen) | blocks
    if "secret" in names:
        client_auth = "shared key"
    elif not (is_server or {"tls-server", "tls-client"} & seen.keys()):
        client_auth = "none"        # no TLS and no key: nothing checks the other end
    elif ((last("verify-client-cert") or ["require"])[0] in ("none", "optional")
          or "client-cert-not-required" in seen):
        if "auth-user-pass-verify" in seen:
            client_auth = "password"
        elif "management-client-auth" in seen:
            client_auth = "control port"
        elif "plugin" in seen:
            client_auth = "plugin"
        else:
            client_auth = "none"
    else:
        client_auth = "certificate"

    out["management"] = out["management"] or _management(last("management"))
    shown_remotes = []
    for args in remotes[:4]:
        host = clean_text(args[0], 64) if args else ""
        if host:
            where = f"{host}:{_port(args[1]) or args[1][:5]}" if len(args) > 1 else host
            shown_remotes.append(clean_text(where, 80))
    out.update({
        "remotes": shown_remotes,
        "clientAuth": client_auth if role == "server" else None,
        "strangersAnswered": not (_GATES & names),
        "clientToClient": "client-to-client" in seen,
        "duplicateCn": "duplicate-cn" in seen,
        "fullTunnel": "redirect-gateway" in seen,
    })
    return out


def _elsewhere(proc: dict, snap: dict) -> dict:
    """A running OpenVPN whose config is in none of the folders that were read."""
    config = proc["config"]
    leaf = config.rsplit("\\", 1)[-1]
    name = clean_text(leaf.rsplit(".", 1)[0] if "." in leaf else leaf, 64) or "command line"
    out = _base("process", name, clean_text(leaf, 160), proc, snap)
    # the whole path tells two such configs apart, but only the file's name
    # shows in the id: the path can hold the account's name
    where = hashlib.sha256((config or proc["path"]).casefold().encode("utf-8")).hexdigest()[:6]
    out["id"] = instance_id("openvpn", f"process/{leaf or 'none'}/{where}")
    out["reason"] = "elsewhere"
    return out


def openvpn_configs(snap: dict) -> list[dict]:
    """Every OpenVPN config file the collector read, as what it sets up.

    `role` is "server" for a config that waits for others to connect in (a
    server, or a point-to-point tunnel with no remote to call), "client" for
    one that connects out, and "unknown" (with a `reason`) for one that could
    not be read in full, that pulls in another file, or that runs from a file
    outside the folders read. Config files are written by whoever can write
    the folder, so everything taken from them is cleaned and bounded, and an
    id is never taken from the file: it is made from its name.
    """
    if not isinstance(snap, dict):
        return []
    procs = _processes(snap)
    out = []
    ids = set()
    matched: set[int] = set()
    for row in _rows(snap, "openvpnConfigs", MAX_CONFIGS):
        config = _config(row, procs, snap)
        if config and config["id"] not in ids and VPN_ID.fullmatch(config["id"]):
            ids.add(config["id"])
            out.append(config)
            matched.update(p["pid"] for p in procs if _runs(p["config"], config["file"]))
    for proc in procs:
        if proc["pid"] in matched:
            continue
        config = _elsewhere(proc, snap)
        if config["id"] not in ids and VPN_ID.fullmatch(config["id"]) and len(out) < MAX_CONFIGS:
            ids.add(config["id"])
            out.append(config)
    return out


# ------------------------------------------------------------- WireGuard
_KEY = re.compile(r"[A-Za-z0-9+/]{42,43}=?")
_WG_FIELDS = ("listen-port", "endpoints", "allowed-ips", "latest-handshakes", "persistent-keepalive")


def _wg_lines(snap: dict, field: str) -> list[list[str]]:
    """One field of `wg show all`: each line as its tab-separated parts."""
    show = snap.get("wgShow")
    found = show.get(field) if isinstance(show, dict) else None
    if not isinstance(found, list):
        return []
    return [[part for part in line if isinstance(part, str)]
            for line in found[:512] if isinstance(line, list)]


def _networks(text: str) -> list[str]:
    out = []
    for part in text.split():
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError:
            continue
        if str(net) not in out:
            out.append(str(net))
    return out[:16]


def wireguard_tunnels(snap: dict) -> list[dict]:
    """Every WireGuard tunnel: whether it is up, whether it starts with
    Windows, the UDP port it listens on and the peers it accepts.

    WireGuard answers only peers whose public key is listed, so the peers are
    the whole list of machines that can come in through a tunnel. Keys are
    cut short: enough to tell peers apart, and they are not secrets anyway.
    """
    if not isinstance(snap, dict):
        return []
    tunnels: dict[str, dict] = {}

    def tunnel(name: str) -> dict:
        key = name.casefold()
        if key not in tunnels:
            tunnels[key] = {"id": instance_id("wireguard", name), "name": name, "running": False,
                            "autostart": False, "listenPort": None, "peers": [], "peerCount": 0}
        return tunnels[key]

    for row in _rows(snap, "wireguardTunnels", MAX_ADAPTERS):
        name = _text(row.get("name"), 64)
        if not name:
            continue
        entry = tunnel(name)
        entry["running"] = entry["running"] or _text(row.get("status"), 32).lower() == "running"
        entry["autostart"] = entry["autostart"] or _text(row.get("startType"), 32).lower() == "automatic"

    peers: dict[tuple[str, str], dict] = {}
    beyond: set[tuple[str, str]] = set()
    for parts in _wg_lines(snap, "listen-port"):
        name = clean_text(parts[0], 64) if parts else ""
        if name and len(parts) == 2:
            entry = tunnel(name)
            entry["running"] = True
            entry["listenPort"] = _port(parts[1].strip())
    for field in _WG_FIELDS[1:]:
        for parts in _wg_lines(snap, field):
            if len(parts) != 3:
                continue
            name, key, value = clean_text(parts[0], 64), parts[1].strip(), parts[2].strip()
            if not name or not _KEY.fullmatch(key):
                continue
            entry = tunnel(name)
            entry["running"] = True
            peer = peers.get((name.casefold(), key))
            if peer is None:
                if len(entry["peers"]) >= MAX_PEERS:
                    # counted, not listed
                    if (name.casefold(), key) not in beyond:
                        beyond.add((name.casefold(), key))
                        entry["peerCount"] += 1
                    continue
                peer = {"key": key[:8], "endpoint": None, "allowedIps": [], "anyAddress": False,
                        "lastHandshake": None, "keepalive": None}
                peers[(name.casefold(), key)] = peer
                entry["peers"].append(peer)
                entry["peerCount"] += 1
            if field == "endpoints" and value != "(none)":
                peer["endpoint"] = clean_text(value, 64)
            elif field == "allowed-ips":
                peer["allowedIps"] = _networks(value)
                peer["anyAddress"] = any(n in ("0.0.0.0/0", "::/0") for n in peer["allowedIps"])
            elif field == "latest-handshakes" and value.isdigit() and value != "0":
                peer["lastHandshake"] = int(value[:12])
            elif field == "persistent-keepalive" and value.isdigit():
                peer["keepalive"] = int(value[:6])
    out = sorted(tunnels.values(), key=lambda t: (not t["running"], t["name"].lower()))
    return [t for t in out if VPN_ID.fullmatch(t["id"])][:MAX_ROWS]
