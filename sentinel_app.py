"""ZeroTier Sentinel - perimeter dashboard.

Watches the ZeroTier interfaces on this PC and raises an alert when another
node tries to reach in: inbound connections to sensitive services, failed and
successful remote sign-ins, SMB share mounts, and exposure posture.

Run:  .venv\\Scripts\\python.exe sentinel_app.py
"""
from __future__ import annotations

import argparse
import ipaddress
import threading
import time

from flask import Flask, jsonify, render_template, request

from ztmon import block as blocker
from ztmon import web
from ztmon.core import Poller, load_allowlist, norm_ip, read_events, save_allowlist, storage_error
from ztmon.threat import Detector, _local_ips, clean_text, direction, listening_ports, toast

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

detector = Detector(notify=True)
_latest_events: list[dict] = []

# The optional AI advisor runs as a separate, unelevated process and posts its
# note here. It is plain text, shown as text, and never acted on.
_advice: dict | None = None
ADVICE_MAX_CHARS = 4000


def _on_snapshot(snap: dict) -> None:
    global _latest_events
    if not snap.get("ok"):
        # A failed pass says nothing about the machine. Keep showing the last
        # findings (the page marks them stale) instead of an all-clear that
        # one slow or blocked collector run would otherwise produce.
        return
    _latest_events = detector.analyse(snap)


# A collector pass takes several seconds and the sentinel runs all day. A 20s
# gap keeps the duty cycle low enough not to eat laptop battery while still
# catching an intrusion within about half a minute.
# firewall_rules_every counts polls, so 90 x 20s audits the firewall rules
# about every 30 minutes. The audit enumerates every inbound rule and its
# filters, which can take a minute or more on a busy machine. Firewall rules
# change when you install software, not minute to minute.
poller = Poller(interval=20.0, lookback_minutes=1440, on_snapshot=_on_snapshot,
                firewall_rules_every=90)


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


def _zt_connections(snap: dict) -> list[dict]:
    """Live ZeroTier connections, tagged inbound vs outbound.

    Outbound sessions are shown for context but never treated as intrusions.
    """
    mine = _local_ips(snap)
    listening = listening_ports(snap)
    rows = []
    for c in snap.get("tcp") or []:
        # Only live sessions are connections. Windows also reports per-interface
        # NetBT sockets with a blank state and 0.0.0.0:0 as the "remote", and
        # half-closed FinWait/Bound rows; none of those is a peer.
        if not c.get("onZt") or c.get("state") != "Established":
            continue
        if norm_ip(c.get("remote")) in mine:
            continue
        row = dict(c)
        row["direction"] = direction(c, listening)
        rows.append(row)
    # inbound first: that is what the operator needs to see
    rows.sort(key=lambda c: (c["direction"] != "inbound", str(c.get("remote") or ""),
                             c.get("lport") or 0))
    return rows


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
        "failedLogonCount": len(snap.get("failedLogons") or []),
        "smbSessions": snap.get("smbSessions") or [],
        "smbShares": snap.get("smbShares") or [],
        "firewall": snap.get("firewall") or [],
        "allowlist": allowlist,
        "blocked": _blocked_cache(),
        "advice": _advice,
    })


@app.route("/api/events")
def api_events():
    try:
        limit = int(request.args.get("limit", 300))
    except (TypeError, ValueError):
        limit = 300
    return jsonify({"events": read_events(limit=max(1, min(limit, 2000)))})


@app.route("/api/allowlist", methods=["POST"])
def api_allowlist():
    body = _json_body()
    action = body.get("action")
    bucket = body.get("bucket")
    value = _text(body.get("value"), 128)
    if bucket not in ("ips", "users") or action not in ("add", "remove") or not value:
        return jsonify({"ok": False, "error": "bad request"}), 400
    if bucket == "ips":
        try:
            ipaddress.ip_address(value.split("%")[0])
        except ValueError:
            return jsonify({"ok": False, "error": "that is not a valid IP address"}), 400
        value = norm_ip(value)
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
            res = blocker.block(ip, reason=_text(body.get("reason"), 200),
                                protected=_protected_ips())
        else:
            res = blocker.unblock(ip)
    except blocker.BlockError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    blocked = _blocked_cache(force=True)
    if action == "block":
        toast("🛡️ Address blocked", f"{res['ip']} can no longer reach this PC.")
    return jsonify({"ok": True, "action": action, "ip": res["ip"], "blocked": blocked})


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
    lines = [clean_text(line, 400) for line in text.splitlines()]
    _advice = {
        "text": "\n".join(lines)[:ADVICE_MAX_CHARS],
        "provider": _text(body.get("provider"), 40) or "advisor",
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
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
    if web.already_serving(args.port):
        print(f"ZeroTier Sentinel is already running on 127.0.0.1:{args.port} "
              "- not starting a second collector.")
        return

    key = web.protect(app, args.port)
    print(f"ZeroTier Sentinel: http://127.0.0.1:{args.port}/?k={key}")
    poller.start()
    # Loopback only, always. These endpoints run elevated; there is no option
    # to serve them to the network.
    web.serve(app, args.port)


if __name__ == "__main__":
    main()
