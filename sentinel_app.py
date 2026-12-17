"""ZeroTier Sentinel - perimeter dashboard.

Watches the ZeroTier interfaces on this PC and raises an alert when another
node tries to reach in: inbound connections to sensitive services, failed and
successful remote sign-ins, SMB share mounts, and exposure posture.

Run:  .venv\\Scripts\\python.exe sentinel_app.py
"""
from __future__ import annotations

import argparse
import ipaddress
import secrets
import socket
import threading
import time
from datetime import datetime, timezone

from flask import Flask, jsonify, render_template, request

from ztmon import block as blocker
from ztmon import firewall, fwcheck, vpn, web
from ztmon.core import (
    VPN_ID,
    Poller,
    append_event,
    load_allowlist,
    norm_ip,
    read_events,
    save_allowlist,
    storage_error,
)
from ztmon.threat import (
    CONTROL_PORTS,
    Detector,
    _local_ips,
    classify_connection,
    clean_text,
    dynamic_port_start,
    listening_ports,
    toast,
    toast_problem,
)

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

detector = Detector(notify=True)
_latest_events: list[dict] = []

# The optional AI advisor runs as a separate, unelevated process and posts its
# note here. It is plain text, shown as text, and never acted on.
_advice: dict | None = None
ADVICE_MAX_CHARS = 4000

# Questions asked on the page ("Ask AI" on a finding, or "Review everything")
# wait here until the advisor checks in, asks its AI and posts the answer.
# This process never runs an AI tool, and the only thing it ever passes the
# advisor is the name of one of the advisor's own built-in setups.
ADVISOR_PRESETS = ("agy", "claude", "codex", "gemini", "ollama")
QUESTION_LIMIT = 12
ADVISOR_FRESH_SECONDS = 30        # checks in every few seconds while it runs
# Longer than any AI is given to answer: a question still "working" after this
# was dropped (the advisor stopped mid-answer) and may be asked again.
STUCK_SECONDS = 600
_questions: dict[str, dict] = {}  # id -> question, oldest first
_advisor_seen: dict = {}
_advisor_wanted: str | None = None
_ai_lock = threading.Lock()


# When the findings on the page were worked out, and the finding that says
# the watch has gone blind (present only while it is).
_findings_at: float | None = None
_health_event: dict | None = None


def _on_snapshot(snap: dict) -> None:
    global _latest_events, _findings_at
    if not snap.get("ok"):
        # A failed pass says nothing about the machine. Keep showing the last
        # findings (the page marks them stale) instead of an all-clear that
        # one slow or blocked collector run would otherwise produce.
        return
    _latest_events = detector.analyse(snap)
    _findings_at = time.time()
    problem = toast_problem()
    if problem and detector.notify:
        # an alert nobody is shown: say so where the owner will look next
        snap.setdefault("errors", {})["notifications"] = problem


def _on_health(change: str, info: dict) -> None:
    """The poller's word that the watch went blind, or can see again."""
    global _health_event
    event = detector.health(change, info)
    _health_event = event if change == "blind" else None


# A collector pass takes several seconds and the sentinel runs all day. A 20s
# gap keeps the duty cycle low enough not to eat laptop battery while still
# catching an intrusion within about half a minute.
# firewall_rules_every counts polls, so 90 x 20s audits the firewall rules
# about every 30 minutes. The audit enumerates every inbound rule and its
# filters, which can take a minute or more on a busy machine. Firewall rules
# change when you install software, not minute to minute.
poller = Poller(interval=20.0, lookback_minutes=1440, on_snapshot=_on_snapshot,
                firewall_rules_every=90, on_health=_on_health)


def _threat_level(events: list[dict]) -> tuple[str, str]:
    if any(e["severity"] == "critical" for e in events):
        return "critical", "Active intrusion indicators detected"
    if any(e["severity"] == "warning" for e in events):
        return "warning", "Suspicious activity worth reviewing"
    if any(e["severity"] == "info" for e in events):
        return "info", "Exposure notes - nothing hostile detected"
    return "clear", "No access attempts detected"


def _summarise_zt(snap: dict) -> dict:
    zt = snap.get("zt") or {}
    ifaces = {i.get("nwid"): i for i in (snap.get("ztInterfaces") or []) if i.get("nwid")}
    nets = []
    for n in zt.get("networks") or []:
        nwid = n.get("nwid")
        iface = ifaces.get(nwid, {})
        nets.append({
            "nwid": nwid,
            "name": n.get("name") or "(unnamed)",
            "status": n.get("status"),
            "type": n.get("type"),
            "ips": [str(a).split("/")[0] for a in (n.get("assignedAddresses") or [])],
            "cidrs": [str(a) for a in (n.get("assignedAddresses") or [])],
            "routes": n.get("routes") or [],
            "adapterStatus": iface.get("status"),
            "allowDefault": n.get("allowDefault"),
            "allowGlobal": n.get("allowGlobal"),
            "bridge": n.get("bridge"),
        })
    # If the API is unavailable fall back to adapter enumeration.
    if not nets:
        for i in snap.get("ztInterfaces") or []:
            nets.append({
                "nwid": i.get("nwid"), "name": "(ZeroTier API unavailable)",
                "status": None, "type": None, "ips": i.get("ips") or [],
                "routes": [], "adapterStatus": i.get("status"),
                "allowDefault": None, "allowGlobal": None, "bridge": None,
            })
    # A ZeroTier network id embeds its controller's node id as the first 10 hex
    # digits, so those "peers" are infrastructure rather than someone's machine.
    controllers = {(n.get("nwid") or "")[:10]: n.get("nwid") for n in nets if n.get("nwid")}
    peers = []
    for p in zt.get("peers") or []:
        if p.get("role") == "PLANET":
            continue
        row = dict(p)
        row["controllerFor"] = controllers.get(p.get("address"))
        peers.append(row)
    peers.sort(key=lambda p: (bool(p["controllerFor"]), not p.get("pathActive"),
                              str(p.get("address") or "")))
    return {
        "ok": bool(zt.get("ok")),
        "address": zt.get("address"),
        "online": zt.get("online"),
        "version": zt.get("version"),
        "networks": nets,
        "peers": peers,
        "peerCount": sum(1 for p in peers if not p["controllerFor"]),
        "directPeers": sum(1 for p in peers if p.get("pathActive") and not p["controllerFor"]),
    }


def _live_connections(snap: dict) -> list[dict]:
    """Every live connection with another machine, tagged with the door it
    used (`via`) and who opened it (`direction`)."""
    mine = _local_ips(snap)
    # a port whose listener was seen a moment ago still counts as listened on
    listening = listening_ports(snap) | set(detector._listened)
    classes = vpn.interface_classes(snap)
    dynamic_start = dynamic_port_start(snap)
    rows = []
    for c in snap.get("tcp") or []:
        # Only live sessions are connections. Windows also reports per-interface
        # NetBT sockets with a blank state and 0.0.0.0:0 as the "remote", and
        # half-closed FinWait/Bound rows; none of those is a peer.
        if c.get("state") != "Established" or norm_ip(c.get("remote")) in mine:
            continue
        rows.append(dict(c, **classify_connection(c, listening, classes, dynamic_start)))
    # inbound first: that is what the operator needs to see
    rows.sort(key=lambda c: (c["direction"] != "inbound", str(c.get("remote") or ""),
                             c.get("lport") or 0))
    return rows


def _zt_connections(snap: dict) -> list[dict]:
    """Live ZeroTier connections, tagged inbound vs outbound.

    Outbound sessions are shown for context but never treated as intrusions.
    """
    return [c for c in _live_connections(snap) if c["via"] == "zt"]


def _inbound_elsewhere(snap: dict) -> list[dict]:
    """Connections reaching in through a door other than ZeroTier.

    Over another VPN, all of them. From the local network, only those to
    remote-control and administration ports: the rest is neighbours being
    neighbours, and belongs on the sessions dashboard.
    """
    return [c for c in _live_connections(snap)
            if c["direction"] == "inbound"
            and (c["via"] == "vpn" or (c["via"] == "lan" and c.get("lport") in CONTROL_PORTS))]


# Enumerating firewall rules costs about a second, and /api/state is polled
# continuously, so serve a short-lived cache and refresh it after every change.
_blocks: list[dict] = []
_blocks_at = 0.0
_BLOCKS_TTL = 15.0
_blocks_lock = threading.Lock()


def _blocked_cache(force: bool = False) -> list[dict]:
    global _blocks, _blocks_at
    with _blocks_lock:
        if force or (time.time() - _blocks_at) > _BLOCKS_TTL:
            try:
                _blocks = blocker.list_blocks()
            except blocker.BlockError:
                pass  # keep the last known list rather than claiming nothing is blocked
            _blocks_at = time.time()
        return _blocks


def _protected_ips() -> set[str]:
    """Addresses the block action must refuse: every one this machine owns."""
    return _local_ips(poller.snapshot)


# Until the collector has answered once, the list above is empty and nothing
# would stop this PC's own address being blocked or trusted.
NOT_READY = ("still starting up: this PC's own addresses are not known yet, "
             "so nothing can be blocked or trusted by address - try again in a moment")


def _own_addresses_known() -> bool:
    """Has a good collector pass told us which addresses are this PC's?"""
    return bool(poller.snapshot.get("ok"))


def _json_body() -> dict:
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def _text(value, limit: int) -> str:
    """A request field as a bounded, printable string ('' if it is not text)."""
    return clean_text(value, limit) if isinstance(value, str) else ""


@app.route("/")
def index():
    return render_template("sentinel.html")


@app.route("/api/state")
def api_state():
    snap = poller.snapshot
    events = list(_latest_events)
    if _health_event and snap.get("blind"):
        events.insert(0, _health_event)     # nothing below it is current
    level, headline = _threat_level(events)
    allowlist = load_allowlist()
    errors = dict(snap.get("errors") or {})
    if storage_error():
        errors["storage"] = storage_error()
    return jsonify({
        "ok": bool(snap.get("ok")),
        "fatal": snap.get("fatal"),
        "stale": bool(snap.get("stale")),
        "staleReason": snap.get("staleReason"),
        "ts": snap.get("ts"),
        "host": snap.get("host"),
        "elevated": bool(snap.get("elevated")),
        "pollCount": snap.get("pollCount"),
        "pollDurationMs": snap.get("pollDurationMs"),
        "blind": bool(snap.get("blind")),
        "failedPasses": snap.get("failedPasses") or 0,
        "findingsAgeSeconds": (int(time.time() - _findings_at)
                               if _findings_at is not None else None),
        "errors": errors,
        "threatLevel": level,
        "headline": headline,
        "counts": {
            "critical": sum(1 for e in events if e["severity"] == "critical"),
            "warning": sum(1 for e in events if e["severity"] == "warning"),
            "info": sum(1 for e in events if e["severity"] == "info"),
        },
        "events": events,
        "zt": _summarise_zt(snap),
        "ztConnections": _zt_connections(snap),
        "inboundElsewhere": _inbound_elsewhere(snap),
        "sensitivePorts": sorted(CONTROL_PORTS),
        "failedLogonCount": len(snap.get("failedLogons") or []),
        "smbSessions": snap.get("smbSessions") or [],
        "smbShares": snap.get("smbShares") or [],
        "firewall": snap.get("firewall") or [],
        "vpns": vpn.with_expected(vpn.detect(snap), allowlist),
        "allowlist": allowlist,
        "blocked": _blocked_cache(),
        "advice": _advice,
        "advisor": _advisor_view(),
        "questions": _questions_view(),
    })


def _stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _advisor_view() -> dict:
    with _ai_lock:
        seen = dict(_advisor_seen)
        wanted = _advisor_wanted
    at = seen.get("at")
    return {
        "running": isinstance(at, float) and time.time() - at < ADVISOR_FRESH_SECONDS,
        "everSeen": isinstance(at, float),
        "enabled": seen.get("enabled") is True,
        "preset": seen.get("preset"),
        "provider": seen.get("provider"),
        "error": seen.get("error"),
        "wanted": wanted,
        "choices": list(ADVISOR_PRESETS),
    }


def _questions_view() -> list[dict]:
    fields = ("id", "key", "title", "state", "asked", "answered", "text", "provider", "error")
    with _ai_lock:
        return [{f: q.get(f) for f in fields} for q in _questions.values()]


def _plain(text: str, limit: int) -> str:
    """Untrusted multi-line text, kept as text: printable lines, bounded."""
    return "\n".join(clean_text(line, 400) for line in text.splitlines())[:limit]


@app.route("/api/events")
def api_events():
    try:
        limit = int(request.args.get("limit", 300))
    except (TypeError, ValueError):
        limit = 300
    # ?severity=critical,warning filters on the server, before the limit:
    # the newest alerts are returned however many notes were written since.
    wanted = {s for s in request.args.get("severity", "").split(",")
              if s in ("critical", "warning", "info")}
    return jsonify({"events": read_events(limit=max(1, min(limit, 2000)),
                                          severities=wanted or None)})


@app.route("/api/allowlist", methods=["POST"])
def api_allowlist():
    body = _json_body()
    action = body.get("action")
    bucket = body.get("bucket")
    value = _text(body.get("value"), 128)
    if bucket not in ("ips", "users", "vpns") or action not in ("add", "remove") or not value:
        return jsonify({"ok": False, "error": "bad request"}), 400
    if bucket == "vpns" and not VPN_ID.fullmatch(str(body.get("value"))):
        # Only ids of the shape vpn.detect() produces, exactly as sent: an id
        # is never repaired into shape. Names never go in here.
        return jsonify({"ok": False, "error": "that is not a VPN this dashboard listed"}), 400
    if bucket == "ips":
        try:
            ipaddress.ip_address(value.split("%")[0])
        except ValueError:
            return jsonify({"ok": False, "error": "that is not a valid IP address"}), 400
        value = norm_ip(value)
        if action == "add" and not _own_addresses_known():
            return jsonify({"ok": False, "error": NOT_READY}), 409
        if action == "add" and value in _protected_ips():
            return jsonify({"ok": False, "error":
                            f"{value} is this PC's own address; it never raises an alert"}), 400

    data = load_allowlist()
    items = data.setdefault(bucket, [])
    if action == "add" and value not in items:
        if len(items) >= 500:
            return jsonify({"ok": False, "error": "the allowlist is full"}), 400
        items.append(value)
    elif action == "remove" and value in items:
        items.remove(value)
    save_allowlist(data)
    # Allowlisting should take effect immediately, not after the entry ages out.
    detector.seen.clear()
    return jsonify({"ok": True, "allowlist": load_allowlist()})


@app.route("/api/blocks")
def api_blocks():
    return jsonify({"ok": True, "blocked": _blocked_cache(force=True)})


@app.route("/api/block", methods=["POST"])
def api_block():
    """Add or remove a Windows Firewall inbound block for one address.

    Only ever invoked by an explicit click in the dashboard - the sentinel
    never blocks on its own, so a false positive cannot cut off a peer you
    depend on.
    """
    body = _json_body()
    action = body.get("action")
    ip = body.get("ip")
    if action not in ("block", "unblock"):
        return jsonify({"ok": False, "error": "action must be 'block' or 'unblock'"}), 400
    try:
        if action == "block":
            blocker.validate(ip)          # a malformed address is refused as such
            if not _own_addresses_known():
                return jsonify({"ok": False, "error": NOT_READY}), 409
            res = blocker.block(ip, reason=_text(body.get("reason"), 200),
                                protected=_protected_ips())
        else:
            res = blocker.unblock(ip)
    except blocker.BlockError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    blocked = _blocked_cache(force=True)
    if action == "block":
        warning = fwcheck.not_in_force(poller.snapshot)
        if warning:
            toast("⚠️ Block added, but it may not be in force", f"{res['ip']}: {warning}")
            return jsonify({"ok": True, "action": action, "ip": res["ip"], "blocked": blocked,
                            "warning": warning})
        toast("🛡️ Address blocked", f"{res['ip']} can no longer reach this PC.")
    return jsonify({"ok": True, "action": action, "ip": res["ip"], "blocked": blocked})


def _rule_concerns(events: list[dict]) -> tuple[dict, dict]:
    """Which current findings point at which firewall rule.

    Returns ({rule Name: [titles]}, {display name: [titles]}). An
    "inbound allowed without a request" finding names the rule exactly; an
    exposure finding quotes the display name of the rule that lets it in.
    """
    by_name: dict[str, list[str]] = {}
    by_label: dict[str, list[str]] = {}
    for e in events:
        meta = e.get("meta") or {}
        if e.get("kind") == "inbound-rule" and isinstance(meta.get("name"), str):
            by_name.setdefault(meta["name"], []).append(e.get("title") or "")
        elif e.get("kind") == "exposure" and meta.get("reachable") == "open":
            why = str(meta.get("firewall") or "")
            for part in why.split('"')[1::2]:
                by_label.setdefault(part, []).append(e.get("title") or "")
    return by_name, by_label


def _firewall_view(force: bool = False) -> dict:
    view = firewall.snapshot(force=force)
    by_name, by_label = _rule_concerns(list(_latest_events))
    rules = []
    for rule in view["rules"]:
        found = by_name.get(rule["name"], []) + by_label.get(rule["displayName"], [])
        rules.append({**rule, "concerns": list(dict.fromkeys(t for t in found if t))[:3]})
    # the ones a finding points at first
    rules.sort(key=lambda r: not r["concerns"])
    check = fwcheck.check(poller.snapshot, view["rules"], view["error"], bool(view["readAt"]))
    return {"ok": view["error"] is None, "error": view["error"], "readAt": view["readAt"],
            "busy": view["busy"], "checking": view["checking"], "rules": rules, "off": view["off"], "check": check}


@app.route("/api/firewall", methods=["GET", "POST"])
def api_firewall():
    """Windows Firewall's inbound Allow rules, and switching one off or on.

    Reading is GET (?fresh=1 to read again now). POST {action: "off"|"on",
    name} switches one rule; only ever on a click on the page. "on" is only
    for a rule switched off here and unchanged since.
    """
    if request.method == "GET":
        return jsonify(_firewall_view(force=request.args.get("fresh") == "1"))
    body = _json_body()
    action = body.get("action")
    name = body.get("name")
    if action not in ("off", "on"):
        return jsonify({"ok": False, "error": "action must be 'off' or 'on'"}), 400
    if not isinstance(name, str) or not name:
        return jsonify({"ok": False, "error": "no rule named"}), 400
    try:
        res = (firewall.switch_off if action == "off" else firewall.switch_on)(name)
    except firewall.FirewallError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    poller.rescan_rules()       # so that the ports are compared with the rules as they are now
    warning = fwcheck.not_in_force(poller.snapshot, switching_off=action == "off")
    if action == "off":
        toast("🛡️ Firewall rule switched off",
              f'"{res["displayName"]}": {warning}' if warning
              else f'"{res["displayName"]}" no longer lets anything in.')
    view = _firewall_view(force=True)
    return jsonify({**view, "ok": True, "action": action, "name": res["name"],
                    "displayName": res["displayName"], "warning": warning})


@app.route("/api/advice", methods=["POST", "DELETE"])
def api_advice():
    """Store the AI advisor's latest note for display.

    The text is advisory only. Nothing in this program reads it back, and the
    page renders it as plain text.
    """
    global _advice
    if request.method == "DELETE":
        _advice = None
        return jsonify({"ok": True})
    body = _json_body()
    text = body.get("text")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"ok": False, "error": "text is required"}), 400
    _advice = {
        "text": _plain(text, ADVICE_MAX_CHARS),
        "provider": _text(body.get("provider"), 40) or "advisor",
        "ts": _stamp(),
    }
    return jsonify({"ok": True})


@app.route("/api/ask", methods=["POST"])
def api_ask():
    """Ask the AI about one finding on the page, or ("summary") about all of them.

    Only a finding that is on the page now can be asked about, and a question
    already waiting is not asked twice.
    """
    key = _json_body().get("key")
    if key == "summary":
        title = "Everything on this page"
    else:
        shown = list(_latest_events) + ([_health_event] if _health_event else [])
        event = next((e for e in shown if isinstance(key, str) and e.get("key") == key), None)
        if event is None:
            return jsonify({"ok": False, "error": "that finding is no longer on the page"}), 400
        title = clean_text(event.get("title"), 200)
    with _ai_lock:
        current = next((q for q in _questions.values() if q["key"] == key), None)
        stuck = (current is not None and current["state"] == "working"
                 and time.time() - current.get("since", 0.0) > STUCK_SECONDS)
        if current and current["state"] in ("waiting", "working") and not stuck:
            return jsonify({"ok": True, "question": dict(current)})
        if current:
            del _questions[current["id"]]           # asked again: a fresh answer
        qid = secrets.token_hex(8)
        question: dict = {"id": qid, "key": key, "title": title, "state": "waiting",
                    "asked": _stamp(), "answered": None, "text": None, "provider": None, "error": None}
        _questions[qid] = question
        while len(_questions) > QUESTION_LIMIT:
            del _questions[next(iter(_questions))]
    return jsonify({"ok": True, "question": dict(question)})


@app.route("/api/advisor/choose", methods=["POST"])
def api_advisor_choose():
    """Ask the advisor to switch to one of its built-in setups, by name."""
    global _advisor_wanted
    preset = _json_body().get("preset")
    if preset not in ADVISOR_PRESETS:
        return jsonify({"ok": False, "error": f"choose one of {', '.join(ADVISOR_PRESETS)}"}), 400
    with _ai_lock:
        _advisor_wanted = preset
    return jsonify({"ok": True, "advisor": _advisor_view()})


@app.route("/api/advisor/poll", methods=["POST"])
def api_advisor_poll():
    """The advisor checking in: its status in; waiting questions and any new choice out."""
    global _advisor_wanted
    body = _json_body()
    preset = body.get("preset") if body.get("preset") in (*ADVISOR_PRESETS, "custom") else None
    error = body.get("error")
    with _ai_lock:
        _advisor_seen.update({
            "at": time.time(), "enabled": body.get("enabled") is True, "preset": preset,
            "provider": _text(body.get("provider"), 40) or None,
            "error": _text(error, 300) or None,
        })
        if _advisor_wanted and preset == _advisor_wanted:
            _advisor_wanted = None                  # it has switched
        # a check-in from an advisor busy answering only says it is alive
        waiting = [] if body.get("busy") is True else [
            {"id": q["id"], "key": q["key"]} for q in _questions.values() if q["state"] == "waiting"]
        return jsonify({"ok": True, "wanted": _advisor_wanted, "questions": waiting})


@app.route("/api/advisor/answer", methods=["POST"])
def api_advisor_answer():
    """The advisor's progress on one question: working, answered or failed."""
    body = _json_body()
    state = body.get("state")
    if state not in ("working", "answered", "failed"):
        return jsonify({"ok": False, "error": "state must be working, answered or failed"}), 400
    text = body.get("text")
    if state == "answered" and not (isinstance(text, str) and text.strip()):
        return jsonify({"ok": False, "error": "text is required"}), 400
    with _ai_lock:
        qid = body.get("id")
        question = _questions.get(qid) if isinstance(qid, str) else None
        if question is None:
            return jsonify({"ok": False, "error": "no such question"}), 404
        question["state"] = state
        if state == "working":
            question["since"] = time.time()
        if state == "answered" and isinstance(text, str):
            question.update(text=_plain(text, ADVICE_MAX_CHARS), error=None, answered=_stamp(),
                            provider=_text(body.get("provider"), 40) or "advisor")
        elif state == "failed":
            question.update(error=_text(body.get("error"), 300) or "the AI did not answer",
                            answered=_stamp())
    return jsonify({"ok": True})


@app.route("/api/test-toast", methods=["POST"])
def api_test_toast():
    ok = toast("🔔 ZeroTier Sentinel", "Test alert - notifications are working.")
    return jsonify({"ok": ok})


@app.route("/api/acknowledge", methods=["POST"])
def api_acknowledge():
    """Clear dedup state so currently-shown alerts can re-fire if they persist."""
    detector.seen.clear()
    return jsonify({"ok": True})


def main() -> None:
    ap = argparse.ArgumentParser(description="ZeroTier Sentinel dashboard")
    ap.add_argument("--port", type=int, default=5055)
    ap.add_argument("--interval", type=float, default=20.0,
                    help="seconds between collector passes (default 20, minimum 5)")
    ap.add_argument("--no-notify", action="store_true", help="disable Windows toasts")
    args = ap.parse_args()

    detector.notify = not args.no_notify
    poller.interval = max(args.interval, 5.0)
    # Only a listener that proves it holds the access key is another copy.
    if web.already_serving(args.port) == web.OURS:
        print(f"ZeroTier Sentinel is already running on 127.0.0.1:{args.port} "
              "- not starting a second collector.")
        return

    key = web.protect(app, args.port)
    # Watching matters more than the page: the collector and the notifications
    # run whether or not the port can be had.
    poller.start()
    sock = _claim_port(args.port)
    if sock is None:
        return
    # For running by hand. The link signs one browser in, once, within a minute.
    print(f"ZeroTier Sentinel: {web.ticket_url(key, args.port)}", flush=True)
    # Loopback only, always. These endpoints run elevated; there is no option
    # to serve them to the network.
    web.serve(app, args.port, sock)


# How often to try again for a port that another program is holding.
PORT_RETRY_SECONDS = 30.0
PORT_STRIKES = 3


def _claim_port(port: int) -> socket.socket | None:
    """The listening socket, waiting for as long as another program has the port.

    Returns None if a second copy of this dashboard turns out to be serving
    it, in which case this one should stop.
    """
    failures = 0
    while True:
        try:
            return web.listen_socket(port)
        except OSError:
            failures += 1
        if web.already_serving(port) == web.OURS:
            print(f"ZeroTier Sentinel is already running on 127.0.0.1:{port} - stopping this copy.")
            return None
        # Two copies started together look like this for a moment, until the
        # one that got the port begins answering. Say something only once it
        # has clearly not turned into that.
        if failures == PORT_STRIKES:
            _report_port_taken(port)
        time.sleep(PORT_RETRY_SECONDS if failures >= PORT_STRIKES else 2.0)


def _report_port_taken(port: int) -> None:
    """Say, once, that the dashboard page cannot be served."""
    title = f"Another program is using port {port}"
    detail = (f"ZeroTier Sentinel cannot show its dashboard: another program is listening on "
              f"127.0.0.1:{port} and is not this app. Alerts still work. Close that program; "
              f"the dashboard will take the port back within {int(PORT_RETRY_SECONDS)} seconds.")
    print(f"ZeroTier Sentinel: {title}. {detail}", flush=True)
    try:
        append_event({"key": f"port-taken:{port}", "severity": "warning", "kind": "port-taken",
                      "title": title, "detail": detail, "source": None, "meta": {"port": port},
                      "ts": datetime.now(timezone.utc).astimezone().isoformat(), "new": True})
    except OSError:
        pass  # the notification below still says it
    if detector.notify:
        toast(f"⚠️ {title}", detail)


if __name__ == "__main__":
    main()
