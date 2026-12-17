"""Build the digest the optional AI advisor sees, with identities removed.

Two rules shape this file.

Privacy: nothing that identifies this PC, its networks or the people on them
leaves the machine. Addresses, account names, host names, ZeroTier network and
node ids and firewall rule names are swapped for stable labels (`zt-peer-1`,
`account-2`). The reply is translated back locally, so the dashboard still
shows real names.

Safety: account, workstation and share names are chosen by whoever is knocking
on the door. Handing them to a language model would let an attacker write
instructions into the prompt. Because every such string is replaced by a label
before the prompt is built, attacker-written text never reaches the model at
all. The digest is assembled field by field from numbers, fixed vocabularies
and labels - never by copying free text such as an alert's title or detail.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict

from . import vpn
from .core import norm_ip
from .threat import _is_zt_subnet, _local_ips

_KINDS = {"zt-inbound", "inbound", "failed-logon", "remote-logon", "smb-session",
          "exposure", "inbound-rule", "firewall", "other-vpn", "vpn-server", "vpn-config",
          "vpn-unread", "conn-flood", "log-limit", "audit-policy", "port-proxy", "sentinel-blind", "summary"}
# Every kind above is written out field by field in _finding. A kind that is
# not listed is sent as "other" with its severity and nothing else, so a new
# finding cannot leak a field by being forgotten here.
_VIA = {"zt", "vpn", "lan"}
_ORIGINS = {"self", "local", "program", "browser", "unrecorded", "remote", "aggregate"}
_VPN_STATUS = {"connected", "idle"}
_VPN_SOURCES = {"adapter", "service", "connection", "config"}
_CLIENT_AUTH = {"certificate", "password", "shared key", "control port", "plugin", "none"}
_UNREAD = set(vpn.UNREAD_REASONS)
_VPN_PROBLEMS = {"management-exposed", "no-client-auth"}
_SEVERITIES = {"critical", "warning", "info"}
_SAFE_TOKEN = re.compile(r"[A-Za-z0-9 ._()/-]{1,40}")
_PROC = re.compile(r"[A-Za-z0-9._-]{1,32}")


def _vocab(value, allowed: set[str], default: str = "other") -> str:
    return value if isinstance(value, str) and value in allowed else default


def _token(value, default: str = "unknown") -> str:
    """A short value from a fixed vocabulary (service or logon-type names)."""
    text = str(value) if value is not None else ""
    return text if _SAFE_TOKEN.fullmatch(text) else default


def _num(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class Redactor:
    """Swaps identifying strings for stable labels and can swap them back."""

    def __init__(self, snap_like: dict | None = None):
        self._forward: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, str] = {}
        self._counts: Counter = Counter()
        ctx = snap_like or {}
        self._mine = _local_ips(ctx)
        self._ifaces = ctx.get("ztInterfaces") or []

    def _label(self, family: str, original: str) -> str:
        key = (family, original)
        if key not in self._forward:
            self._counts[family] += 1
            label = f"{family}-{self._counts[family]}"
            self._forward[key] = label
            self._reverse[label] = original
        return self._forward[key]

    def address(self, value) -> str | None:
        raw = norm_ip(value)
        if not raw or raw == "-":
            return None
        if raw in self._mine:
            return "this-pc"
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return self._label("host", raw)   # a workstation name, not an address
        if addr.is_unspecified:
            return "all-interfaces"           # a wildcard bind, not a party
        if _is_zt_subnet(raw, self._ifaces):
            return self._label("zt-peer", raw)
        if addr.is_private or addr.is_link_local:
            return self._label("lan-host", raw)
        return self._label("internet-host", raw)

    def account(self, value) -> str | None:
        raw = str(value or "").strip()
        if not raw or raw in ("-", "?", "an unknown account"):
            return None
        return self._label("account", raw.lower())

    def network(self, value) -> str | None:
        raw = str(value or "").strip().lower()
        return self._label("network", raw) if raw else None

    def rule(self, value) -> str | None:
        raw = str(value or "").strip()
        return self._label("firewall-rule", raw) if raw else None

    def withhold(self, value) -> None:
        """Remember an address that must not be sent, without giving it a label.

        A VPN's own addresses are left out of the digest altogether. Noting
        them here makes `leaks` refuse to send if one turns up regardless.
        """
        raw = norm_ip(value) if isinstance(value, str) else ""
        if raw:
            self._forward.setdefault(("withheld", raw), "")

    def restore(self, text: str) -> str:
        """Put real names back into the model's reply, for local display only."""
        if not self._reverse:
            return text
        # Whole labels only: `zt-peer-1` must not be replaced inside
        # `zt-peer-12`, nor `host-1` inside `lan-host-1`, even when the model
        # mentions a label that was never issued.
        labels = sorted(self._reverse, key=len, reverse=True)
        pattern = re.compile(r"(?<![A-Za-z0-9-])(?:" + "|".join(re.escape(label) for label in labels)
                             + r")(?![0-9])")
        return pattern.sub(lambda m: self._reverse.get(m.group(0), m.group(0)), text)

    def leaks(self, text: str) -> list[str]:
        """Real addresses, host names or network ids still present in `text`.

        A last check before sending; there should never be any. Account and
        rule names are not tested here because an account can legitimately be
        called "info" or "public", which also appear as ordinary words in the
        digest - the tests cover those with unmistakable canary values.
        """
        low = text.lower()
        return sorted({orig for (family, orig) in self._forward
                       if family in ("zt-peer", "lan-host", "internet-host", "host", "network",
                                     "withheld")
                       and len(orig) >= 4 and orig.lower() in low})


def _finding(event: dict, red: Redactor) -> dict:
    found = event.get("meta")
    meta: dict = found if isinstance(found, dict) else {}
    kind = _vocab(event.get("kind"), _KINDS)
    row: dict = {"kind": kind, "severity": _vocab(event.get("severity"), _SEVERITIES, "info")}
    source = red.address(event.get("source"))
    if source:
        row["source"] = source
    if kind in ("zt-inbound", "inbound", "exposure"):
        row["port"] = _num(meta.get("port"))
        if meta.get("service"):
            row["service"] = _token(meta.get("service"))
        proc = str(meta.get("proc") or "")
        if _PROC.fullmatch(proc):
            row["process"] = proc
    if kind in ("zt-inbound", "inbound"):
        row["arrived_over"] = _vocab(meta.get("via"), _VIA, "zt" if kind == "zt-inbound" else "other")
        row["nothing_listening"] = meta.get("unlistened") is True
    if kind == "exposure":
        row["reachable"] = _vocab(meta.get("reachable"), {"open", "blocked", "unknown"}, "unknown")
    if kind == "failed-logon":
        row["count"] = _num(meta.get("count"))
        row["origin"] = _vocab(meta.get("origin"), _ORIGINS)
        if row["origin"] == "aggregate":
            row["distinct_sources"] = _num(meta.get("sources"))
        if row["origin"] == "unrecorded":
            # the names themselves are chosen by the caller: only how many
            row["workstation_names_claimed"] = _num(meta.get("workstations"))
        if row["origin"] == "browser":
            row["browsers"] = [p for p in (meta.get("process") or [])[:3]
                               if isinstance(p, str) and _PROC.fullmatch(p)]
        row["logon_type"] = _token(meta.get("logonType"))
        users = [red.account(u) for u in (meta.get("users") or [])[:6]]
        row["accounts_tried"] = [u for u in users if u]
        row["over_zerotier"] = bool(meta.get("ztNwid"))
    if kind in ("remote-logon", "smb-session"):
        account = red.account(meta.get("user"))
        if account:
            row["account"] = account
        row["over_zerotier"] = bool(meta.get("ztNwid"))
        if kind == "remote-logon":
            row["logon_type"] = _token(meta.get("logonType"))
            row["sign_ins"] = _num(meta.get("count"), 1)
            row["through_local_tunnel"] = meta.get("tunnel") is True
            row["account_is_trusted"] = meta.get("trustedAccount") is True
        else:
            row["open_files"] = _num(meta.get("numOpens"))
    if kind == "inbound-rule":
        row["rule"] = red.rule(meta.get("rule"))
        row["protocol"] = _token(meta.get("protocol"))
        row["scoped"] = bool(meta.get("scoped"))
        row["has_owner"] = bool(meta.get("owner"))
    if kind == "firewall":
        # the other product's name says what protects this PC: not sent
        row["problem"] = _vocab(meta.get("problem"), _FIREWALL_PROBLEMS)
        row["profile"] = _token(meta.get("profile"))
        if meta.get("problem") == "other-product":
            row["other_product_is"] = _vocab(
                meta.get("state"), {"on", "off", "snoozed", "expired"}, "unknown")
    if kind == "other-vpn":
        row.update(_vpn(meta, red))
    if kind in ("vpn-server", "vpn-config", "vpn-unread"):
        # the config's name is chosen by whoever wrote it: only the product and settings
        row["product"] = vpn.product_name(meta.get("productId")) or "unknown"
        row["running"] = meta.get("running") is True
        if kind == "vpn-unread":
            row["starts_with_windows"] = meta.get("autostart") is True
            row["why_not_checked"] = _vocab(meta.get("reason"), _UNREAD)
            row["ports_it_waits_on"] = _num(meta.get("listening"))
        elif kind == "vpn-server":
            row["starts_with_windows"] = meta.get("autostart") is True
            row["protocol"] = _vocab(meta.get("proto"), {"tcp", "udp"}, "unknown")
            row["port"] = _num(meta.get("port"))
            row["firewall"] = _vocab(meta.get("firewall"), {"open", "blocked", "unknown"}, "unknown")
            row["strangers_get_an_answer"] = meta.get("strangersAnswered") is True
            row["clients_checked_by"] = _vocab(meta.get("clientAuth"), _CLIENT_AUTH, "unknown")
            row["clients_reach_each_other"] = meta.get("clientToClient") is True
        else:
            row["problem"] = _vocab(meta.get("problem"), _VPN_PROBLEMS)
            row["port"] = _num(meta.get("port"))
    if kind == "conn-flood":
        # which addresses hold the connections stays here; only the sizes go
        row["connections"] = _num(meta.get("count"))
        row["remote_addresses"] = _num(meta.get("remotes"))
        row["most_from_one_address"] = _num(meta.get("topCount"))
    if kind == "log-limit":
        row["which"] = _vocab(meta.get("which"), {"failed", "succeeded"})
        row["events_read"] = _num(meta.get("cap"))
    if kind == "audit-policy":
        row["failed_sign_ins_logged"] = _flag(meta.get("failure"))
        row["successful_sign_ins_logged"] = _flag(meta.get("success"))
    if kind == "port-proxy":
        # ports only: the address forwarded to is not sent
        row["port"] = _num(meta.get("port"))
        row["forwards_to_port"] = _num(meta.get("targetPort"))
        row["forwards_to_this_pc"] = meta.get("targetIsThisPc") is True
        if meta.get("service"):
            row["service"] = _token(meta.get("service"))
    if kind == "sentinel-blind":
        row["state"] = _vocab(meta.get("state"), {"blind", "recovered"})
        row["failed_passes"] = _num(meta.get("failedPasses"))
    if kind == "summary":
        row["notes"] = _num(meta.get("count"))
    return row



def finding(event: dict, red: Redactor) -> dict:
    """One finding as the advisor may see it: the same fields as in the digest."""
    return _finding(event, red)

def _flag(value) -> bool | None:
    """True, False, or None for anything that is not one of those."""
    return value if isinstance(value, bool) else None


def _vpn(row: dict, red: Redactor) -> dict:
    """What may be said about another VPN: its product, state and nothing else.

    The product name is looked up in the fixed table in vpn.py by id, so the
    words sent are this program's own. The adapter or profile name is chosen
    by whoever set the VPN up and the addresses identify this PC, so neither
    is copied; the addresses are only counted.
    """
    ips = row.get("ips")
    addresses = [ip for ip in ips if isinstance(ip, str)] if isinstance(ips, list) else []
    for ip in addresses:
        red.withhold(ip)
    sources = row.get("sources")
    out = {
        "product": vpn.product_name(row.get("productId")) or "unknown",
        "status": _vocab(row.get("status"), _VPN_STATUS, "unknown"),
        "full_tunnel": row.get("fullTunnel") is True,
        "addresses": len(addresses),
        "seen_as": sorted(s for s in sources if isinstance(s, str) and s in _VPN_SOURCES)
                   if isinstance(sources, list) else [],
    }
    if row.get("role") == "server":
        out["waits_for_others_to_connect"] = True
    elif row.get("role") == "unknown":
        out["settings_could_not_be_checked"] = True
    out.update(_vpn_details(row.get("details"), red))
    return out


_FIREWALL_PROBLEMS = {"other-product", "service-stopped", "profile-off", "allows-by-default",
                      "adapter-off"}
_DNS_NAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}", re.I)
# Endings of file names that can appear in a prompt (a program's name), which
# a host name in a config could otherwise copy to make every prompt unsendable.
_FILE_ENDINGS = {"exe", "dll", "sys", "com", "bat", "cmd", "ps1", "py", "json", "txt", "log",
                 "ovpn", "conf", "msi", "scr"}


def _host(text) -> str:
    """The host part of `host:port`, `[v6]:port` or a bare host, if it names
    one: an address, or a dotted name. Anything else gives "".

    What is returned is noted as withheld, and a prompt that contains a
    withheld value is not sent. So nothing may come back that a prompt holds
    anyway: not 0.0.0.0, ::, or a loopback address, and not a bare word or a
    program's file name, which a config's author could choose (`remote info`)
    to switch the advisor off.
    """
    if not isinstance(text, str):
        return ""
    text = text.strip()
    if text.startswith("["):
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(norm_ip(text))
    except ValueError:
        text = text.rstrip(".")
        if not _DNS_NAME.fullmatch(text) or text.rsplit(".", 1)[-1].lower() in _FILE_ENDINGS:
            return ""
        return text
    return "" if addr.is_unspecified or addr.is_loopback else str(addr)


def _vpn_details(details, red: Redactor) -> dict:
    """A tunnel's own settings, as counts and fixed words.

    Peer keys, their addresses, the servers a config connects to and the
    names of configs and tunnels all identify someone, so none of them go.
    The addresses and server names are noted as withheld, so the last check
    before sending refuses a prompt that contains one after all.
    """
    if not isinstance(details, dict):
        return {}
    kind = details.get("kind")
    configs = details.get("configs") if kind == "openvpn" else [details]
    for config in configs if isinstance(configs, list) else []:
        if isinstance(config, dict):
            for remote in config.get("remotes") or []:
                red.withhold(_host(remote))
            red.withhold(_host(config.get("bind")))
            mgmt = config.get("management")
            if isinstance(mgmt, dict) and mgmt.get("network"):
                red.withhold(_host(mgmt.get("address")))
    if kind == "wireguard":
        peers = details.get("peers")
        peers = [p for p in peers if isinstance(p, dict)] if isinstance(peers, list) else []
        for peer in peers:
            red.withhold(_host(peer.get("endpoint")))
        return {"peers": _num(details.get("peerCount"), len(peers)),
                "peers_that_may_send_from_any_address": sum(p.get("anyAddress") is True for p in peers),
                "listen_port": _num(details.get("listenPort")),
                "starts_with_windows": details.get("autostart") is True}
    if kind == "openvpn":
        configs = details.get("configs")
        configs = [c for c in configs if isinstance(c, dict)] if isinstance(configs, list) else []
        return {"configs": len(configs),
                "configs_running": sum(c.get("running") is True for c in configs),
                "configs_starting_with_windows": sum(c.get("autostart") is True for c in configs)}
    if kind == "openvpn-unread":
        return {"why_not_checked": _vocab(details.get("reason"), _UNREAD),
                "starts_with_windows": details.get("autostart") is True,
                "ports_it_waits_on": len(details.get("listening") or [])
                if isinstance(details.get("listening"), list) else 0}
    if kind == "openvpn-server":
        mgmt = details.get("management")
        return {"protocol": _vocab(details.get("proto"), {"tcp", "udp"}, "unknown"),
                "port": _num(details.get("port")),
                "starts_with_windows": details.get("autostart") is True,
                "strangers_get_an_answer": details.get("strangersAnswered") is True,
                "clients_checked_by": _vocab(details.get("clientAuth"), _CLIENT_AUTH, "unknown"),
                "clients_reach_each_other": details.get("clientToClient") is True,
                "control_port_open_to_network": isinstance(mgmt, dict) and mgmt.get("network") is True}
    return {}


def _history(events: list[dict], red: Redactor, top: int = 25) -> list[dict]:
    """Past alerts rolled up by kind, severity and source, with time-of-day."""
    groups: dict[tuple, dict] = defaultdict(lambda: {"count": 0, "days": set(), "hours": Counter()})
    for event in events:
        if not isinstance(event, dict):
            continue
        ts = str(event.get("ts") or "")
        key = (_vocab(event.get("kind"), _KINDS),
               _vocab(event.get("severity"), _SEVERITIES, "info"),
               red.address(event.get("source")) or "none")
        group = groups[key]
        group["count"] += 1
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}.*", ts):
            group["days"].add(ts[:10])
            group["hours"][int(ts[11:13])] += 1
    rows = []
    for (kind, severity, source), group in groups.items():
        days = sorted(group["days"])
        rows.append({
            "kind": kind, "severity": severity, "source": source,
            "alerts": group["count"], "distinct_days": len(days),
            "first_day": days[0] if days else None, "last_day": days[-1] if days else None,
            "busiest_hours": [h for h, _ in group["hours"].most_common(3)],
        })
    rows.sort(key=lambda r: -r["alerts"])
    return rows[:top]


def build_digest(state: dict, history: list[dict]) -> tuple[dict, Redactor]:
    """The pseudonymised summary sent to the advisor, and the key to undo it."""
    found = state.get("zt")
    zt: dict = found if isinstance(found, dict) else {}
    networks = [n for n in (zt.get("networks") or []) if isinstance(n, dict)]
    # Rebuild just enough of a snapshot for "is this ours / is this ZeroTier".
    ctx = {
        "localIps": [ip for n in networks for ip in (n.get("ips") or [])],
        "ztInterfaces": [{"nwid": n.get("nwid"), "ips": n.get("ips") or [],
                          "nets": n.get("cidrs") or []} for n in networks],
    }
    red = Redactor(ctx)
    conns = [c for c in (state.get("ztConnections") or []) if isinstance(c, dict)]
    found = state.get("counts")
    counts: dict = found if isinstance(found, dict) else {}
    digest = {
        "threat_level": _vocab(state.get("threatLevel"),
                               {"critical", "warning", "info", "clear"}, "unknown"),
        "counts": {k: _num(counts.get(k)) for k in ("critical", "warning", "info")},
        "collector": {
            "elevated": bool(state.get("elevated")),
            "stale": bool(state.get("stale")),
            "blind": bool(state.get("blind")),
            "failed_passes_in_a_row": _num(state.get("failedPasses")),
            "failed_probes": sorted(_token(k) for k in (state.get("errors") or {}))[:12],
        },
        "zerotier": {
            "api_ok": bool(zt.get("ok")),
            "peers": _num(zt.get("peerCount")),
            "direct_peers": _num(zt.get("directPeers")),
            "networks": [{
                "network": red.network(n.get("nwid")),
                "status": _token(n.get("status")),
                "type": _token(n.get("type")),
                "routes_all_traffic": bool(n.get("allowDefault")),
                "allows_global_routes": bool(n.get("allowGlobal")),
                "bridged": bool(n.get("bridge")),
            } for n in networks[:16]],
        },
        "firewall_profiles": [{
            "profile": _token(p.get("profile")), "enabled": bool(p.get("enabled")),
            "inbound": _token(p.get("effectiveInbound") or p.get("inbound")),
        } for p in (state.get("firewall") or []) if isinstance(p, dict)][:6],
        "live_zerotier_connections": [{
            "peer": red.address(c.get("remote")),
            "direction": _vocab(c.get("direction"), {"inbound", "outbound"}),
            "port": _num(c.get("lport") if c.get("direction") == "inbound" else c.get("rport")),
            "process": c.get("proc") if _PROC.fullmatch(str(c.get("proc") or "")) else None,
        } for c in conns[:40]],
        "inbound_by_other_doors": [{
            "peer": red.address(c.get("remote")),
            "arrived_over": _vocab(c.get("via"), _VIA),
            "port": _num(c.get("lport")),
            "process": c.get("proc") if _PROC.fullmatch(str(c.get("proc") or "")) else None,
        } for c in (state.get("inboundElsewhere") or [])[:40] if isinstance(c, dict)],
        "current_findings": [_finding(e, red) for e in (state.get("events") or [])[:60]
                             if isinstance(e, dict)],
        "other_vpns": [dict(_vpn(v, red), marked_expected=v.get("expected") is True)
                       for v in (state.get("vpns") or [])[:32] if isinstance(v, dict)],
        "blocked_addresses": len(state.get("blocked") or []),
        "trusted_entries": sum(len((state.get("allowlist") or {}).get(k) or [])
                               for k in ("ips", "users")),
        "alert_history": _history(history, red),
    }
    return digest, red
