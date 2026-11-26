"""Intrusion-detection rules over collector snapshots, plus Windows toasts."""
from __future__ import annotations

import ipaddress
import threading
import time
import unicodedata
from datetime import datetime, timezone

from .core import append_event, load_allowlist, norm_ip, run_powershell

SEVERITY_RANK = {"critical": 3, "warning": 2, "info": 1}

# Ports that mean "someone is reaching into this machine" if hit from ZeroTier.
SENSITIVE_PORTS = {
    3389: "RDP",
    445: "SMB / file sharing",
    139: "NetBIOS",
    5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)",
    22: "SSH",
    5900: "VNC",
    1433: "MSSQL",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}

LOGON_TYPE_NAMES = {
    "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service",
    "7": "Unlock", "8": "NetworkCleartext", "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)", "11": "CachedInteractive",
}


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat()


# The toast script is a constant. Title and body arrive through the environment
# and are XML-escaped inside PowerShell. They must never be formatted into the
# script: alert text carries account names taken straight from the Security
# log, which a remote peer chooses, and PowerShell expands `$(...)` inside a
# double-quoted here-string - so splicing them in would let anyone who can fail
# a sign-in run commands in this elevated process.
_TOAST_APP_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"
_TOAST_SCRIPT = r"""
$ErrorActionPreference='Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType=WindowsRuntime] | Out-Null
$title = [System.Security.SecurityElement]::Escape([string]$env:ZTS_TOAST_TITLE)
$body  = [System.Security.SecurityElement]::Escape([string]$env:ZTS_TOAST_BODY)
$doc = '<toast scenario="reminder"><visual><binding template="ToastGeneric"><text>' + $title +
       '</text><text>' + $body + '</text></binding></visual>' +
       '<audio src="ms-winsoundevent:Notification.Looping.Alarm2" loop="false"/></toast>'
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($doc)
$t = New-Object Windows.UI.Notifications.ToastNotification $xml
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:ZTS_TOAST_APP).Show($t)
"""


def clean_text(value, limit: int = 96) -> str:
    """Make a string from the outside world safe to show and store.

    Account, workstation and share names come from whoever is knocking. Strip
    control and bidirectional-override characters (which can make a log line
    read as something else) and cap the length so one event cannot bloat the
    log or the page.
    """
    text = "".join(ch for ch in str(value if value is not None else "")
                   if ch.isprintable() and unicodedata.category(ch) != "Cf")
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def toast(title: str, message: str) -> bool:
    """Fire a native Windows toast. Best-effort: never raises."""
    try:
        proc = run_powershell(_TOAST_SCRIPT, {
            "ZTS_TOAST_TITLE": clean_text(title, 120),
            "ZTS_TOAST_BODY": clean_text(message, 400),
            "ZTS_TOAST_APP": _TOAST_APP_ID,
        }, timeout=20)
        return proc.returncode == 0
    except Exception:
        return False


def _toast_async(title: str, message: str) -> None:
    threading.Thread(target=toast, args=(title, message), daemon=True).start()


def zt_networks(zt_ifaces: list[dict]) -> list[
        tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str | None]]:
    """The subnets our ZeroTier adapters sit on, with their network ids.

    Uses the prefix length Windows reports for each address. Guessing /24
    misses every peer on a /16 network, and applied to an IPv6 address it
    covers a sixteenth of the internet. Link-local ranges are skipped: every
    adapter has one and it says nothing about ZeroTier membership.
    """
    nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str | None]] = []
    for iface in zt_ifaces:
        cidrs = [str(c) for c in (iface.get("nets") or []) if c]
        if not cidrs:
            # an older collector reports addresses only; assume the common /24
            # for IPv4 and a single host for IPv6
            cidrs = [f"{ip}/24" if ":" not in str(ip) else f"{ip}/128"
                     for ip in (iface.get("ips") or []) if ip]
        for cidr in cidrs:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if net.is_link_local or net.is_loopback:
                continue
            nets.append((net, iface.get("nwid")))
    return nets


def _is_zt_subnet(ip: str, zt_ifaces: list[dict]) -> str | None:
    """The network id (or "zerotier") if `ip` is on one of our ZeroTier subnets."""
    try:
        addr = ipaddress.ip_address(norm_ip(ip))
    except ValueError:
        return None
    for net, nwid in zt_networks(zt_ifaces):
        if addr.version == net.version and addr in net:
            return nwid or "zerotier"
    return None


def _own_ips(zt_ifaces: list[dict]) -> set[str]:
    return {norm_ip(ip) for i in zt_ifaces for ip in (i.get("ips") or []) if ip}


def _local_ips(snap: dict) -> set[str]:
    """Every address this machine owns, ZeroTier and otherwise.

    Traffic whose remote end is one of these is the PC talking to itself. It
    reaches the SMB endpoint through the LAN address whenever something here
    enumerates the network, which is indistinguishable from a remote sign-in
    attempt unless we know the address is our own.
    """
    ips = {norm_ip(ip) for ip in (snap.get("localIps") or []) if ip}
    ips |= _own_ips(snap.get("ztInterfaces") or [])
    ips |= {"127.0.0.1", "::1"}
    return ips


def _exposed_profiles(local: str, zt_ifaces: list[dict]) -> set[str]:
    """Firewall profiles a listener bound to `local` is exposed through."""
    if local in ("0.0.0.0", "::"):
        return {i["profile"] for i in zt_ifaces if i.get("profile")}
    for i in zt_ifaces:
        if local in {norm_ip(ip) for ip in (i.get("ips") or [])} and i.get("profile"):
            return {i["profile"]}
    return set()


def remote_scope(rule: dict, snap: dict) -> tuple[bool, str]:
    """How narrowly a firewall rule limits who may connect.

    `RemoteAddress` is part of a rule's scope: one admitting a single host is
    not the exposure of one admitting anybody. Returns (is_restricted, phrase).
    A restriction only counts as narrowing if the permitted addresses are not
    reachable through ZeroTier - a rule scoped to the ZeroTier subnet itself
    restricts nothing that matters here.
    """
    addrs = [str(a).strip() for a in (rule.get("remoteAddresses") or []) if str(a).strip()]
    meaningful = [a for a in addrs if a.lower() not in ("any", "*", "")]
    if not meaningful:
        return False, "from any address"

    zt_nets = [net for net, _ in zt_networks(snap.get("ztInterfaces") or [])]
    shown = ", ".join(clean_text(a, 48) for a in meaningful[:3]) + (
        "…" if len(meaningful) > 3 else "")
    for a in meaningful:
        if _covers_zerotier(a, zt_nets):
            return False, f"from {shown}, which includes your ZeroTier subnet"
    return True, f"only from {shown}"


# Firewall address keywords that name a handful of infrastructure hosts. Every
# other keyword (LocalSubnet, Internet, Intranet, ...) can include a ZeroTier
# peer, so it is treated as no restriction at all.
_NARROW_KEYWORDS = {"dns", "dhcp", "wins", "defaultgateway"}


def _covers_zerotier(spec: str, zt_nets: list) -> bool:
    """Could a firewall RemoteAddress entry admit a peer on a ZeroTier subnet?

    An entry is a host, a CIDR block, a `low-high` range or a keyword. Anything
    this cannot parse counts as covering ZeroTier: when in doubt the rule is
    reported as open, never as safely scoped.
    """
    spec = spec.strip()
    if spec.lower() in _NARROW_KEYWORDS:
        return False
    try:
        if "-" in spec:
            lo, hi = (ipaddress.ip_address(p.strip()) for p in spec.split("-", 1))
            for net in zt_nets:
                if (net.version == lo.version and lo <= net.broadcast_address
                        and hi >= net.network_address):
                    return True
            return False
        if "/" in spec:
            base, _, mask = spec.partition("/")
            if "." in mask:  # dotted netmask form, e.g. 10.0.0.0/255.0.0.0
                mask = str(ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen)
            block = ipaddress.ip_network(f"{base}/{mask}", strict=False)
        else:
            block = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        return True
    return any(net.version == block.version and net.overlaps(block) for net in zt_nets)


def _allow_rule_entry(port: int, profile: str, snap: dict) -> dict | None:
    """The enabled inbound Allow rule opening `port` on `profile`, if any."""
    for r in snap.get("firewallAllowPorts") or []:
        try:
            if int(r.get("port", -1)) != int(port):
                continue
        except (TypeError, ValueError):
            continue
        profs = {str(x).strip().lower() for x in (r.get("profiles") or [])}
        if "any" in profs or profile.lower() in profs:
            return r
    return None


def _allow_rule_for(port: int, profile: str, snap: dict) -> str | None:
    """Name of an enabled inbound Allow rule opening `port` on `profile`."""
    hit = _allow_rule_entry(port, profile, snap)
    return (hit.get("rule") or "unnamed rule") if hit else None


def port_reachable(port: int, profiles: set[str], snap: dict) -> tuple[str, str]:
    """Would the firewall actually let a peer reach `port`?

    A socket bound to a ZeroTier address is not an exposure on its own — the
    firewall still decides. Returns one of "open", "blocked" or "unknown" with
    a human-readable reason. Anything we cannot verify stays "unknown" rather
    than being asserted either way.
    """
    fw = {p.get("profile"): p for p in (snap.get("firewall") or [])}
    if not fw or not profiles:
        return "unknown", "the firewall state could not be read"

    open_on = []
    for name in sorted(profiles):
        prof = fw.get(name)
        if prof is None:
            return "unknown", f"the {name} profile could not be read"
        if not prof.get("enabled"):
            open_on.append(f"{name}: firewall off")
            continue
        action = str(prof.get("effectiveInbound") or prof.get("inbound") or "").lower()
        if action.startswith("allow"):
            open_on.append(f"{name}: inbound allowed by default")
            continue
        if not action.startswith("block"):
            return "unknown", f"the {name} profile reports inbound policy '{action or 'unset'}'"
        hit = _allow_rule_entry(port, name, snap)
        if hit:
            restricted, who = remote_scope(hit, snap)
            label = f'{name}: allowed by "{hit.get("rule") or "unnamed rule"}"'
            open_on.append(f"{label} ({who})" if restricted else label)
    if open_on:
        return "open", "; ".join(open_on)

    where = "/".join(sorted(profiles))
    if not snap.get("firewallRulesScanned"):
        # every profile blocks by default, but without elevation we cannot rule
        # out a per-port exception - say so instead of guessing
        return "unknown", (f"the {where} profile blocks inbound by default, but rule-level "
                           f"exceptions need an elevated collector to verify")
    return "blocked", f"blocks inbound on the {where} profile"


def listening_ports(snap: dict) -> set[int]:
    """Ports this machine accepts connections on."""
    return {c.get("lport") for c in (snap.get("tcp") or []) if c.get("state") == "Listen"}


def direction(conn: dict, listening: set[int]) -> str:
    """Classify an established connection.

    A connection is inbound when its local port is one we listen on; outbound
    connections use an ephemeral local port chosen by Windows.
    """
    return "inbound" if conn.get("lport") in listening else "outbound"


class Detector:
    """Stateful rule engine. Emits deduplicated, severity-ranked events."""

    # A finding that has been gone this long is forgotten, so the same thing
    # happening again alerts again. Without this a peer who triggered one alert
    # could come back next week in silence. The delay stops a connection that
    # flickers between passes from re-alerting each time.
    REARM_AFTER = 600.0
    # Never raise more than this many toasts in one pass; a burst of findings
    # is one incident, and the dashboard lists them all.
    MAX_TOASTS_PER_PASS = 4

    def __init__(self, notify: bool = True):
        self.notify = notify
        # finding key -> when it was last present
        self.seen: dict[str, float] = {}
        self._toasts_this_pass = 0

    # -- helpers ----------------------------------------------------------
    def _emit(self, out: list[dict], *, key: str, severity: str, kind: str,
              title: str, detail: str, source: str | None = None,
              meta: dict | None = None) -> None:
        event: dict = {
            "key": key, "severity": severity, "kind": kind, "title": title,
            "detail": detail, "source": source, "meta": meta or {},
            "ts": _now(),
        }
        out.append(event)
        known = key in self.seen
        self.seen[key] = time.time()
        if known:
            return
        event["new"] = True
        try:
            append_event(event)
        except OSError:
            pass  # a full or locked disk must not stop the alert itself
        if (self.notify and severity in ("critical", "warning")
                and self._toasts_this_pass < self.MAX_TOASTS_PER_PASS):
            self._toasts_this_pass += 1
            prefix = "🚨" if severity == "critical" else "⚠️"
            _toast_async(f"{prefix} {title}", detail)

    def _forget_stale(self) -> None:
        cutoff = time.time() - self.REARM_AFTER
        for key in [k for k, last in self.seen.items() if last < cutoff]:
            del self.seen[key]

    # -- main -------------------------------------------------------------
    def analyse(self, snap: dict) -> list[dict]:
        out: list[dict] = []
        if not snap.get("ok"):
            return out
        self._toasts_this_pass = 0

        allow = load_allowlist()
        allow_ips = {norm_ip(ip) for ip in (allow.get("ips") or [])}
        allow_users = {u.lower() for u in (allow.get("users") or [])}

        ifaces = snap.get("ztInterfaces") or []
        zt_ips = _own_ips(ifaces)          # ZeroTier addresses only
        mine = _local_ips(snap)            # every address this host owns
        listening = listening_ports(snap)
        own_machine_account = (clean_text(snap.get("host") or "", 64).upper() + "$")

        # 1. Inbound connections landing on a ZeroTier IP -------------------
        # Only genuine *inbound* traffic counts: a connection whose local port
        # is one we listen on. An outbound SSH session picks an ephemeral local
        # port and must never be reported as someone reaching in.
        for c in snap.get("tcp") or []:
            if not c.get("onZt") or c.get("state") != "Established":
                continue
            if c.get("lport") not in listening:
                continue
            remote = norm_ip(c.get("remote"))
            if not remote or remote in mine or remote in allow_ips:
                continue
            lport = c.get("lport")
            svc = SENSITIVE_PORTS.get(lport)
            sev = "critical" if svc else "warning"
            label = svc or f"port {lport}"
            proc = clean_text(c.get("proc") or "?", 48)
            self._emit(
                out,
                key=f"conn:{remote}:{lport}",
                severity=sev,
                kind="zt-inbound",
                title=f"ZeroTier peer connected to {label}",
                detail=(f"{remote} is connected to your {label} "
                        f"on ZeroTier IP {c.get('local')} (process: {proc})"),
                source=remote,
                meta={"port": lport, "service": svc, "proc": proc,
                      "nwid": c.get("ztNwid"), "local": c.get("local")},
            )

        # 2. Failed logons -------------------------------------------------
        # Bucket by where the attempt actually came from. A failure whose source
        # is one of our own addresses never crossed the network: Windows talks
        # to its own SMB endpoint when something here enumerates the LAN, and
        # gets refused. Reporting that as an intruder is the mistake this guard
        # exists to prevent.
        by_source: dict[tuple[str, str], list[dict]] = {}
        for f in snap.get("failedLogons") or []:
            raw = norm_ip(f.get("srcIp"))
            ws = clean_text(f.get("workstation") or "", 48)
            if raw and raw != "-" and raw in mine:
                bucket = ("self", raw)
            elif raw in ("-", ""):
                # no network source at all: name the workstation if we have one,
                # otherwise it happened at the keyboard
                bucket = ("local", ws if ws and ws != "-" else "this PC")
            else:
                bucket = ("remote", clean_text(raw, 64))
            by_source.setdefault(bucket, []).append(f)

        for (origin, src), items in by_source.items():
            if src in allow_ips:
                continue
            users = sorted({clean_text(i.get("user") or "", 64) or "an unknown account"
                            for i in items})
            users = ["an unknown account" if u == "-" else u for u in users]
            who = f"{', '.join(users[:4])}{'…' if len(users) > 4 else ''}"
            latest = max(str(i.get("time") or "") for i in items)[:19].replace("T", " ")
            zt_nwid = _is_zt_subnet(src, ifaces) if origin == "remote" else None
            n = len(items)
            plural = "s" if n > 1 else ""

            if origin == "self":
                # our own address on both ends - never an intrusion signal
                sev = "info"
                title = f"{n} self-originated sign-in failure{plural} ({src})"
                detail = (f"{src} is this PC's own address, so this is Windows authenticating "
                          f"to one of its own services as {who} and being refused — no remote "
                          f"party is involved. Latest: {latest}")
                source = None
            elif origin == "local":
                at = "Someone at the keyboard" if src == "this PC" else f"Workstation {src}"
                # a mistyped password is not a brute force; hold the line higher
                sev = "warning" if n >= 5 else "info"
                title = f"{n} failed sign-in attempt{plural} " + (
                    "at the keyboard" if src == "this PC" else f"from {src}")
                detail = f"{at} failed to sign in as {who}. Latest: {latest}"
                source = None
            else:
                # brute-force heuristic: many failures, or any failure over ZeroTier
                if n >= 5 or zt_nwid:
                    sev = "critical"
                elif n >= 2:
                    sev = "warning"
                else:
                    sev = "info"
                where = f"over ZeroTier ({zt_nwid})" if zt_nwid else f"from {src}"
                title = f"{n} failed sign-in attempt{plural} {where}"
                detail = f"{src} failed to sign in as {who}. Latest: {latest}"
                source = src

            self._emit(
                out,
                key=f"fail:{origin}:{src}:{n // 5}",
                severity=sev,
                kind="failed-logon",
                title=title,
                detail=detail,
                source=source,
                meta={"count": n, "users": users[:20], "ztNwid": zt_nwid, "origin": origin,
                      "logonType": LOGON_TYPE_NAMES.get(str(items[0].get("logonType")),
                                                        clean_text(items[0].get("logonType"), 16))},
            )

        # 3. Successful remote logons (network / RDP) ----------------------
        for logon in snap.get("netLogons") or []:
            src = norm_ip(logon.get("srcIp"))
            user = clean_text(logon.get("user") or "", 64)
            if not src or src == "-" or src in mine:
                continue  # loopback or one of our own addresses: not remote
            if src in allow_ips or user.lower() in allow_users:
                continue
            # This PC's own machine account and the built-in identities are
            # noise. Any other name ending in "$" is reported: skipping every
            # such name would let an intruder hide behind an account called
            # "svc$".
            if user.upper() in ("SYSTEM", "ANONYMOUS LOGON", own_machine_account):
                continue
            src = clean_text(src, 64)
            zt_nwid = _is_zt_subnet(src, ifaces)
            ltype = clean_text(logon.get("logonType"), 8)
            is_rdp = ltype == "10"
            sev = "critical" if (is_rdp or zt_nwid) else "warning"
            when = str(logon.get("time") or "")[:19].replace("T", " ")
            self._emit(
                out,
                key=f"logon:{src}:{user}:{ltype}",
                severity=sev,
                kind="remote-logon",
                title=f"Remote sign-in SUCCEEDED as {user or 'an unknown account'}",
                detail=(f"{LOGON_TYPE_NAMES.get(ltype, ltype)} logon from {src}"
                        + (f" over ZeroTier ({zt_nwid})" if zt_nwid else "")
                        + f" at {when}"),
                source=src,
                meta={"user": user, "logonType": LOGON_TYPE_NAMES.get(ltype, ltype),
                      "ztNwid": zt_nwid},
            )

        # 4. SMB sessions (someone mounted your shares) --------------------
        for s in snap.get("smbSessions") or []:
            client = clean_text(norm_ip(s.get("clientIp")) or "?", 64)
            user = clean_text(s.get("clientUser") or "?", 64)
            if client in mine:
                continue  # this PC mounting its own share is not an intrusion
            if client in allow_ips or user.lower() in allow_users:
                continue
            zt_nwid = _is_zt_subnet(client, ifaces)
            try:
                opens = int(s.get("numOpens") or 0)
            except (TypeError, ValueError):
                opens = 0
            self._emit(
                out,
                key=f"smb:{client}:{user}",
                severity="critical" if (zt_nwid or s.get("onZt")) else "warning",
                kind="smb-session",
                title=f"File-share session open from {client}",
                detail=(f"{user} has an SMB session with {opens} open file(s)"
                        + (f" over ZeroTier ({zt_nwid})" if zt_nwid else "")),
                source=client if client != "?" else None,
                meta={"user": user, "numOpens": opens, "ztNwid": zt_nwid},
            )

        # 5. Exposure posture: sensitive ports listening on a ZT IP ---------
        # A listening socket is only an exposure if the firewall lets traffic in.
        # Windows blocks inbound by default, so reporting every bound port as
        # "any peer can reach it" cries wolf on a machine that is in fact closed.
        for c in snap.get("tcp") or []:
            if c.get("state") != "Listen":
                continue
            local = norm_ip(c.get("local"))
            lport = c.get("lport")
            svc = SENSITIVE_PORTS.get(lport)
            if not svc:
                continue
            if local not in zt_ips and local not in ("0.0.0.0", "::"):
                continue
            # A wildcard bind only reaches ZeroTier if a ZeroTier interface
            # exists. With none joined there is no perimeter to be exposed on,
            # and saying otherwise names an interface that is not there.
            if local in ("0.0.0.0", "::") and not ifaces:
                continue
            where = ("all interfaces (incl. ZeroTier)" if local in ("0.0.0.0", "::")
                     else f"ZeroTier IP {local}")
            profiles = _exposed_profiles(local, ifaces)
            status, why = port_reachable(lport, profiles, snap)
            if status == "open":
                title = f"{svc} is reachable over ZeroTier"
                detail = (f"{svc} (port {lport}) is listening on {where} and the firewall "
                          f"lets it through ({why}) — any peer on your networks can reach it.")
            elif status == "blocked":
                title = f"{svc} is listening, but the firewall blocks it"
                detail = (f"{svc} (port {lport}) is listening on {where}, but Windows Firewall "
                          f"{why}, so no ZeroTier peer can reach it.")
            else:
                title = f"{svc} is listening on a ZeroTier interface"
                detail = (f"{svc} (port {lport}) is listening on {where}. Reachability is "
                          f"unconfirmed: {why}.")
            self._emit(
                out,
                key=f"expose:{lport}:{local}:{status}",
                severity="warning" if status == "open" else "info",
                kind="exposure",
                title=title,
                detail=detail,
                source=local,
                meta={"port": lport, "service": svc, "proc": c.get("proc"),
                      "reachable": status, "firewall": why,
                      "profiles": sorted(profiles)},
            )

        # 6. Inbound allow rules that need no invitation --------------------
        # Everything above detects someone arriving. This detects the door being
        # unlocked: an enabled inbound Allow rule that restricts neither program
        # nor port lets a peer open a connection this PC never asked for. The
        # firewall is stateful, so replies to sessions *we* open never need such
        # a rule - which makes every one of them worth justifying.
        for r in snap.get("firewallWideAllows") or []:
            rule_profiles = [clean_text(p, 16) for p in (r.get("profiles") or [])]
            on_public = any(p.lower() in ("public", "any") for p in rule_profiles)
            if not on_public:
                continue
            owner = str(r.get("owner") or "").strip()
            name = clean_text(r.get("rule") or r.get("name") or "an unnamed rule", 80)
            proto = clean_text(r.get("protocol") or "Any", 16)
            # An Owner SID confines the rule to one app container or user; an
            # unowned rule with no program and no port confines nothing at all.
            restricted, who = remote_scope(r, snap)
            if restricted:
                # Scoped to specific peers: the rule cannot be used by anyone
                # else, so it does not belong above the genuinely open ones.
                sev, scope = "info", (
                    f"it accepts traffic {who}, so no other peer can use it")
            elif str(proto).upper().startswith("ICMP"):
                # Ping reveals that this host exists and nothing else. Ranking it
                # with rules that carry TCP/UDP payloads would nag permanently
                # over a rule ZeroTier creates for its own reachability checks.
                sev, scope = "info", (
                    f"it only permits {proto}, so a peer can ping this PC but "
                    "cannot open a session")
            elif owner:
                sev, scope = "info", (
                    "it is confined to one app's container, so only that app can "
                    "accept the traffic")
            else:
                sev, scope = "warning", (
                    "it names no program and no port, so anything listening can "
                    "accept the traffic")
            self._emit(
                out,
                key=f"fwrule:{name}:{'scoped' if restricted else ('owned' if owner else 'open')}",
                severity=sev,
                kind="inbound-rule",
                title=f'Inbound allowed without a request by "{name}"',
                detail=(f'The firewall rule "{name}" permits unsolicited inbound '
                        f'{proto} traffic on the {"/".join(rule_profiles)} profile, which '
                        f"covers your ZeroTier interface — {scope}. Connections you "
                        f"open are unaffected either way; run harden.ps1 to disable "
                        f"rules like this, and harden.ps1 -Undo to restore them."),
                source=None,
                meta={"rule": name, "name": r.get("name"), "profiles": rule_profiles,
                      "protocol": proto, "owner": owner or None,
                      "package": r.get("package") or None,
                      "remoteAddresses": r.get("remoteAddresses") or [],
                      "remoteScope": who,
                      "scoped": bool(owner) or restricted},
            )

        # 7. Firewall disabled --------------------------------------------
        for p in snap.get("firewall") or []:
            if not p.get("enabled"):
                self._emit(
                    out,
                    key=f"fw:{p.get('profile')}",
                    severity="warning",
                    kind="firewall",
                    title=f"Firewall OFF for {p.get('profile')} profile",
                    detail="Windows Firewall is disabled for this profile, removing a key barrier to network access.",
                    source=None,
                    meta=dict(p),
                )

        self._forget_stale()
        out.sort(key=lambda e: -SEVERITY_RANK.get(e["severity"], 0))
        return out
