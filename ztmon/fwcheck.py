"""The full firewall check: is anything filtering, and where are the holes?

Everything here is a judgement on facts read elsewhere: the collector's
snapshot (who filters, the services, the profiles, what is listening) and the
Firewall card's list of rules (firewall.py). It runs nothing and changes
nothing.

Each item is one question with one answer:

  ok       checked, and fine
  note     worth knowing, nothing to do
  warn     worth changing
  bad      the firewall is not protecting this PC
  unknown  could not be checked - never reported as fine

What it cannot do is try the door from outside. A connection this PC makes to
itself never passes the inbound filter, so only another device can prove that
a port is closed. The check says what the settings mean, not what a probe saw.
Nor does it read Block rules, or the rules another firewall product applies.
"""
from __future__ import annotations

import ipaddress

from . import threat
from .core import clean_text, norm_ip

RANK = {"ok": 0, "note": 1, "unknown": 2, "warn": 3, "bad": 4}
PROFILES = ("Domain", "Private", "Public")
RULES_SHOWN = 500
LISTENERS_SHOWN = 100
_STATUSES = ("open", "unknown", "blocked")


def _item(key: str, state: str, title: str, detail: str, **extra) -> dict:
    return {"id": key, "state": state, "title": title, "detail": detail, **extra}


def _n(count: int, one: str) -> str:
    return f"{count} {one if count == 1 else one + 's'}"


# ------------------------------------------------------ is anything filtering
def _who(snap: dict) -> dict:
    owner = threat.firewall_owner(snap)
    if owner:
        name = owner["name"]
        if owner["state"] == "on":
            return _item("owner", "note", f"{name} filters the traffic, not Windows Firewall",
                         f"{name} has taken over the firewall and says it is on. Windows Firewall's "
                         "rules are not applied, so the rules below, Block and Switch off have no "
                         f"effect while that lasts. What {name} lets in can only be seen in {name}.")
        if owner["state"] == "unknown":
            return _item("owner", "unknown", f"{name} has taken over the firewall",
                         "Windows Firewall's rules are not applied, and Windows does not say whether "
                         f"{name} is filtering. Open it and check that its firewall is on.")
        return _item("owner", "bad", f"{name} has taken over the firewall, but is {owner['state']}",
                     "Windows Firewall's rules are not applied either, so nothing may be filtering. "
                     f"Switch {name}'s firewall on, or remove it so Windows Firewall takes over.")
    if snap.get("firewallOwnersRead") is not True:
        return _item("owner", "unknown", "Could not tell which firewall is in charge",
                     "Another product can take over from Windows Firewall, and Windows did not say "
                     "whether one has. The answers below assume Windows Firewall is in charge.")
    return _item("owner", "ok", "Windows Firewall is in charge",
                 "No other product has taken over the firewall.")


def _service(snap: dict, taken_over: bool) -> dict:
    down = threat.firewall_services_down(snap)
    if down and taken_over and "BFE" in down:
        return _item("service", "warn", "The Windows filtering service is stopped",
                     f"Not running: {', '.join(down)}. Other firewall products usually filter "
                     "through BFE as well, so nothing may be filtering.")
    if down:
        return _item("service", "note" if taken_over else "bad",
                     "The Windows Firewall service is stopped",
                     f"Not running: {', '.join(down)}. Without it Windows Firewall filters nothing.")
    services = snap.get("firewallServices")
    if not isinstance(services, dict) or not all(services.get(n) for n in ("mpssvc", "BFE")):
        return _item("service", "unknown", "Could not read the Windows Firewall service",
                     "Whether the service is running is not known.")
    return _item("service", "ok", "The Windows Firewall service is running", "")


def _profiles(snap: dict, taken_over: bool) -> dict:
    rows = {str(p.get("profile")): p for p in snap.get("firewall") or []}
    active = active_profiles(snap)
    missing = [name for name in PROFILES if name not in rows]
    off, allow, odd, gaps = [], [], [], []
    for name, p in rows.items():
        action = str(p.get("effectiveInbound") or p.get("inbound") or "").lower()
        if p.get("enabled") and threat.adapters_left_out(p):
            gaps.append(name)
        if not p.get("enabled"):
            off.append(name)
        elif threat.lets_all_in(p):
            allow.append(name)
        elif not action.startswith("block") and p.get("allowRules") is not False:
            odd.append(name)
    if off or allow or gaps:
        parts = []
        if off:
            parts.append(f"Off: {', '.join(sorted(off))}.")
        if allow:
            parts.append(f"Lets everything in unless a rule blocks it: {', '.join(sorted(allow))}.")
        in_use = sorted((set(off) | set(allow)) & active)
        if in_use:
            parts.append(f"In use right now: {', '.join(in_use)}.")
        for name in sorted(gaps):
            parts.append(f"Switched off on {name} networks for: "
                         f"{', '.join(threat.adapters_left_out(rows[name])[:6])}.")
        # one that is not in use at home is in use at the next cafe
        unguarded = (off or allow) and (in_use or not active)
        state = "note" if taken_over else ("bad" if unguarded else "warn")
        return _item("profiles", state, "Not every kind of network is protected", " ".join(parts))
    if missing or odd:
        return _item("profiles", "unknown", "Could not read every network profile",
                     f"Not known: {', '.join(sorted(missing + odd))}.")
    shut = sorted(n for n, p in rows.items() if p.get("allowRules") is False)
    extra = f" Blocking everything, even what rules allow: {', '.join(shut)}." if shut else ""
    used = f" In use right now: {', '.join(sorted(active))}." if active else ""
    return _item("profiles", "ok", "On, and blocking by default, on every kind of network",
                 f"Domain, Private and Public.{used}{extra}")


# ------------------------------------------------------------- what can get in
def active_profiles(snap: dict) -> set[str]:
    """The profiles of the networks this PC is on; empty when not known."""
    return {p for p in snap.get("firewallActiveProfiles") or [] if p in PROFILES}


def _in_use(snap: dict) -> set[str]:
    """The same, but all of them when not known: assume the worst."""
    return active_profiles(snap) or set(PROFILES)


# The collector's lists of rules that let something in (see threat.py).
_RULE_LISTS = ("firewallAllowPorts", "firewallAllowPrograms", "firewallAllowOther")


def _may_admit(rule: dict, port: int, listener: dict, where: set[str]) -> bool:
    """Could this rule of the card's list let a connection to `port` in?"""
    named = set(rule.get("profiles") or [])
    if rule.get("owned") or not ("Any" in named or named & where):
        return False
    if not rule.get("known"):
        return True
    if str(rule.get("protocol") or "").lower() not in ("tcp", "6", "any", ""):
        return False
    wanted, mine = threat._program(rule.get("programPath")), threat._program(listener.get("path"))
    if wanted and mine and wanted != mine:
        return False
    ports = rule.get("ports") or []
    return (_any_port(rule) or bool(_covers(ports, frozenset({port})))
            or any(p[:1].isalpha() for p in ports))        # a keyword: RPC and the like


def listeners(snap: dict, rules: list[dict] | None = None) -> list[dict]:
    """Every TCP port other machines could try, with the firewall's answer.

    The collector compares ports with the rules only now and then. `rules` is
    the card's newer list: a port is not called blocked when a rule in it,
    added or switched on since, may open it.

    `limited` is only said when everyone else is known to be kept out.
    """
    active = _in_use(snap)
    where = active - threat.blocking_all(snap)
    # the same PC without the rules that are limited to certain addresses
    open_to_all = {**snap, **{key: [r for r in snap.get(key) or [] if _unscoped(
        {"remoteList": r.get("remoteAddresses")}, snap)] for key in _RULE_LISTS}}
    found: dict[tuple, dict] = {}
    for c in snap.get("tcp") or []:
        port = c.get("lport")
        if c.get("state") != "Listen" or isinstance(port, bool) or not isinstance(port, int):
            continue
        local = norm_ip(c.get("local"))
        if not 0 < port <= 65535 or local.startswith("127.") or local == "::1":
            continue
        status, why = threat.port_reachable(port, active, snap, c)
        limited = False
        if status == "open" and threat.port_reachable(port, active, open_to_all, c)[0] != "open":
            # Windows Firewall's own answer: who is in charge is said elsewhere
            others, doubt = threat._windows_verdict(port, active, open_to_all, c, "tcp")
            limited = others == "blocked"
            if not limited:
                status, why = "unknown", f"certain addresses are let in, and others may be: {doubt}"
        if status == "blocked" or limited:
            newer = next((r for r in rules or [] if _may_admit(r, port, c, where)
                          and not (limited and r.get("known") and not _unscoped(r, snap))), None)
            if newer:
                status, limited = "unknown", False
                why = (f'the rule "{newer["displayName"]}" may let it in; the '
                       "ports have not been compared with it yet")
        proc = clean_text(c.get("proc") or "", 60)
        row = {"port": port, "service": threat.SENSITIVE_PORTS.get(port, ""), "proc": proc,
               "status": status, "limited": limited, "why": clean_text(why, 300),
               "sensitive": port in threat.CONTROL_PORTS}
        # one row per port and program; the least safe answer speaks for it
        old = found.get((port, proc))
        if old is None or _safety(row) < _safety(old):
            found[(port, proc)] = row
    return sorted(found.values(), key=lambda r: (
        _safety(r), not r["sensitive"], r["port"], r["proc"]))


def _safety(row: dict) -> int:
    """The least safe answer first. "Not certain" may mean open to anyone, so
    it comes before "open, only to certain addresses"."""
    return 2 if row["limited"] else {"open": 0, "unknown": 1, "blocked": 3}[row["status"]]


def _listening(snap: dict, rows: list[dict], owner: dict | None) -> dict:
    if not isinstance(snap.get("tcp"), list) or "tcp" in (snap.get("errors") or {}):
        return _item("listening", "unknown", "Could not read what is listening", "")
    # ports, not rows: two programs can share one; its least safe answer counts
    first: dict[int, dict] = {}
    for r in rows:
        first.setdefault(r["port"], r)
    by = {s: [r for r in first.values() if r["status"] == s] for s in _STATUSES}
    counts = (f"Of {_n(len(first), 'TCP port')} that programs listen on: {len(by['open'])} open, "
              f"{len(by['blocked'])} blocked, {len(by['unknown'])} not certain. "
              "UDP, and ports open to this PC only, are not counted.")
    filtering = not threat.firewall_services_down(snap) and all(
        p.get("enabled") for p in snap.get("firewall") or [] if p.get("profile") in _in_use(snap))
    if by["open"] and not owner and filtering:
        counts += " Block rules are not looked at, so one may still close a port called open."
    risky = [f"{r['service']} ({r['port']})" for r in by["open"] if r["service"] and not r["limited"]]
    names = ", ".join(risky[:6]) + (f" and {len(risky) - 6} more" if len(risky) > 6 else "")
    if owner and first:
        would = f"Windows Firewall would let other machines reach {names}. " if risky else ""
        return _item("listening", "unknown",
                     f"Which listening ports can be reached is up to {owner['name']}",
                     would + counts)
    if risky:
        return _item("listening", "warn", "A service worth guarding is open to other machines",
                     f"Other machines can reach {names}. {counts}")
    if by["unknown"]:
        return _item("listening", "unknown", "Not certain which listening ports can be reached",
                     counts)
    if by["open"] and all(r["limited"] for r in by["open"]):
        return _item("listening", "note",
                     f"{_n(len(by['open']), 'listening TCP port')} can be reached, only from "
                     "certain addresses", counts)
    if by["open"]:
        return _item("listening", "note",
                     f"{_n(len(by['open']), 'listening TCP port')} can be reached from other "
                     "machines", counts)
    return _item("listening", "ok", "No listening TCP port can be reached from other machines",
                 counts)


# ------------------------------------------------------------------- the rules
# Port keywords that always mean the same port. (Others, such as RPC, are
# chosen by Windows as it runs.)
_KEYWORD_PORTS = {"rpcepmap": 135}


def _covers(ports: list[str], wanted: frozenset[int]) -> set[int]:
    """Which of `wanted` a rule's ports name. "Any" names none: see `open`."""
    hit: set[int] = set()
    for spec in ports:
        lo, dash, hi = str(_KEYWORD_PORTS.get(spec.lower(), spec)).partition("-")
        try:
            low, high = int(lo), int(hi) if dash else int(lo)
        except ValueError:
            continue
        hit |= {p for p in wanted if low <= p <= high}
    return hit


def _live_profiles(snap: dict) -> set[str]:
    """Where a rule matters: Public, where strangers are, and the networks in
    use. Not where "block all incoming" overrules every rule."""
    return (_in_use(snap) | {"Public"}) - threat.blocking_all(snap)


def _matters(rule: dict, live: set[str]) -> bool:
    named = set(rule.get("profiles") or [])
    return bool(live) if rule.get("onPublic") and "Public" not in named else bool(live & named)


def _any_port(rule: dict) -> bool:
    ports = [p.lower() for p in rule.get("ports") or []]
    return ((not ports or "any" in ports)
            and not str(rule.get("protocol") or "").upper().startswith("ICMP"))


def _unscoped(rule: dict, snap: dict) -> bool:
    """Open to anyone, or to a whole network this PC is on."""
    remote = rule.get("remoteList") or []
    return (not threat.remote_scope({"remoteAddresses": remote}, snap)[0]
            or any(_own_network(spec, snap) for spec in remote))


def _own_network(spec: str, snap: dict) -> bool:
    """Is `spec` a block of addresses (not one host) that this PC is in?"""
    try:
        blocks = threat.address_blocks(str(spec))
    except ValueError:
        return False        # a keyword: remote_scope has judged it
    if sum(b.num_addresses for b in blocks) < 2:
        return False
    for own in snap.get("localIps") or []:
        try:
            address = ipaddress.ip_address(norm_ip(own))
        except ValueError:
            continue
        if not address.is_loopback and any(address in b for b in blocks if b.version == address.version):
            return True
    return False


# Said where no rule was found, so that "no rule" is not read as "nowhere".
_WHERE = ("Counted: rules for public networks and for the kinds of network in use now. Not counted: "
          "rules limited to certain addresses, to one Store app or to one account.")


def _rule_item(key: str, rules: list[dict], state: str, title: str, detail: str, fine: str,
               fine_detail: str = "") -> dict:
    if not rules:
        return _item(key, "ok", fine, fine_detail, rules=[])
    return _item(key, state, f"{_n(len(rules), 'rule')} {title}", detail,
                 rules=[r["name"] for r in rules[:RULES_SHOWN]])


def _rule_items(rules: list[dict], snap: dict, taken_over: bool) -> list[dict]:
    live = _live_profiles(snap)
    # a warning about a rule that is not applied is only a note
    warn = "note" if taken_over else "warn"
    anyone = [r for r in rules if r.get("known") and not r.get("owned")
              and _matters(r, live) and _unscoped(r, snap)]

    sensitive = [r for r in anyone
                 if str(r.get("protocol") or "").lower() in ("tcp", "6", "any", "")
                 and _covers(r.get("ports") or [], threat.CONTROL_PORTS)]
    wide = [r for r in anyone if r.get("open")]
    programs = [r for r in anyone if r.get("program") and _any_port(r)]
    plantable = [r for r in anyone if r.get("programState") in ("missing-plantable", "replaceable")]
    chosen = {r["name"] for r in plantable}
    missing = [r for r in rules if r.get("programState") in ("missing", "missing-plantable")
               and r["name"] not in chosen]
    edge = [r for r in anyone if str(r.get("edge") or "").lower() == "allow"]
    unsure = [r for r in rules if r.get("programState") == "unknown"]
    looked = " that was looked at" if unsure else ""
    unread = [r for r in rules if not r.get("known")]
    none = "No rule that could be read" if unread else "No rule"
    planted = any(r.get("programState") == "missing-plantable" for r in plantable)

    items = [
        _rule_item("sensitive", sensitive, warn, "for a sensitive port, open to anyone",
                   "Remote control, file sharing, administration or databases, open to everyone or "
                   "to every machine on the networks this PC is on. Switch off what you do not use "
                   "from another machine.",
                   f"{none} names a sensitive port and opens it to anyone", _WHERE),
        _rule_item("wide", wide, warn, "naming no program and no port",
                   "Whatever happens to be listening can be reached through such a rule.",
                   f"{none} open to anyone leaves out both the program and the port", _WHERE),
        _rule_item("programs", programs, "note", "letting a program accept on every port",
                   "The whole program is allowed, on any port it opens and from anyone. That is "
                   "normal for apps you share with; for remote control tools, keep only what you "
                   "use.",
                   f"{none} lets a program accept on every port from anyone", _WHERE),
        _rule_item("plantable", plantable, warn, "for a program that any app could replace",
                   "The program's file, its folder, or the place it is missing from can be written "
                   "without administrator rights. Whatever is put there is let in by the rule.",
                   f"{none} open to anyone trusts a program{looked} that any app could replace",
                   _WHERE),
        _rule_item("edge", edge, warn, "accepting traffic tunnelled past a router",
                   "Edge traversal is allowed, so connections can also come from the internet "
                   "through a tunnel (Teredo), not only from your own network.",
                   f"{none} open to anyone accepts traffic tunnelled past a router", _WHERE),
        _rule_item("missing", missing, "note", "for a program no longer on this PC",
                   "Left behind by something uninstalled or updated. They let nothing in today and "
                   "are safe to switch off.",
                   "No other rule is for a program that is gone" if planted
                   else f"{none} is for a program{looked} that is gone"),
    ]
    if unread:
        items.append(_rule_item("unread", unread, "unknown", "could not be read",
                                "What they let in is not known.", ""))
    if unsure:
        names = {r["name"] for r in anyone}
        matters = any(r["name"] in names for r in unsure)
        items.append(_rule_item(
            "unsure", unsure, "unknown" if matters and not taken_over else "note",
            "for a program that was not looked at",
            "It is on a network or removable drive, behind a link, or could not be opened in time. "
            "Whether it is there, and who could replace it, is not known.", ""))
    return items


# ----------------------------------------------------------- the whole answer
def not_in_force(snap: dict, switching_off: bool = False) -> str:
    """Why a change to Windows Firewall's rules does not do its job now, or ''.

    For the message after a Block or a switch: it must not promise what the
    firewall will not do. `switching_off` is for an Allow rule switched off,
    which closes nothing where everything is let in anyway.
    """
    unsure = ("Could not tell whether Windows Firewall is applying its rules, so this may have no "
              "effect.")
    if not snap.get("ok"):
        return unsure
    owner = threat.firewall_owner(snap)
    if owner:
        return (f"{owner['name']} is in charge of the firewall, so Windows Firewall's rules are "
                "not being applied. This has no effect until that changes.")
    if threat.firewall_services_down(snap):
        return ("The Windows Firewall service is not running, so its rules are not being applied. "
                "This has no effect until it runs again.")
    rows = [p for p in snap.get("firewall") or [] if p.get("profile") in _in_use(snap)]
    off = [str(p["profile"]) for p in rows if not p.get("enabled")]
    if off:
        return (f"Windows Firewall is off for {'/'.join(off)} networks, so this has no effect "
                "there until it is switched on.")
    gaps = [a for p in rows for a in threat.adapters_left_out(p)]
    if gaps:
        return (f"Windows Firewall is switched off for {', '.join(dict.fromkeys(gaps))}, so this "
                "has no effect on what arrives there.")
    allow = [str(p["profile"]) for p in rows if threat.lets_all_in(p)]
    if switching_off and allow:
        return (f"Windows Firewall lets everything in on {'/'.join(allow)} networks unless a rule "
                "blocks it, so switching a rule off has no effect there.")
    services = snap.get("firewallServices") or {}
    if (snap.get("stale") or snap.get("blind") or snap.get("firewallOwnersRead") is not True
            or not all(services.get(n) for n in ("mpssvc", "BFE"))
            or _in_use(snap) - {p.get("profile") for p in rows}):
        return unsure
    return ""


def _age(snap: dict) -> list[dict]:
    if not (snap.get("stale") or snap.get("blind")):
        return []
    reason = clean_text(str(snap.get("staleReason") or ""), 200)
    return [_item("age", "unknown", "These answers are old",
                  "The last attempt to read this PC failed, so what is shown is from before."
                  + (f" Reason: {reason}" if reason else ""))]


_HEADLINES = {
    "ok": "The firewall is on, and no holes were found",
    "note": "The firewall is on, and nothing needs changing",
    "unknown": "Part of the firewall could not be checked",
    "warn": "The firewall is on, but lets in more than it should",
    "bad": "The firewall is not protecting this PC",
}


def check(snap: dict, rules: list[dict], rules_error: str | None = None,
          rules_read: bool = True) -> dict:
    """The whole check: {"state", "headline", "inForce", "items", "listeners"}.

    `inForce` is False while another product does the filtering, so that the
    page does not promise what Windows Firewall will not do; None if unknown.
    """
    if not snap.get("ok"):
        return {"state": "unknown", "headline": "The firewall has not been checked yet",
                "inForce": None, "items": [], "listeners": [], "listenersTotal": 0}
    owner = threat.firewall_owner(snap)
    # whatever the other product's own state, Windows Firewall's settings and
    # rules are not applied; the "owner" item says how bad that is
    taken_over = owner is not None
    ports = listeners(snap, None if rules_error or not rules_read else rules)
    core_items = [_who(snap), _service(snap, taken_over), _profiles(snap, taken_over)]
    items = [*_age(snap), *core_items, _listening(snap, ports, owner)]
    if rules_error or not rules_read:
        items.append(_item("rules", "unknown", "The rules could not be checked",
                           rules_error or "They have not been read yet."))
    else:
        items += _rule_items(rules, snap, taken_over)
    state = max((i["state"] for i in items), key=lambda s: RANK[s])
    headline = _HEADLINES[state]
    if state == "warn" and any(i["state"] != "ok" for i in core_items):
        headline = "The firewall needs a look"      # not known to be on everywhere
    if owner and state != "bad":
        headline = (f"{owner['name']} is in charge of the firewall; "
                    "Windows Firewall's rules are not applied")
    in_force = False if owner else (True if snap.get("firewallOwnersRead") is True else None)
    return {"state": state, "headline": headline, "inForce": in_force, "items": items,
            "listeners": ports[:LISTENERS_SHOWN], "listenersTotal": len(ports)}
