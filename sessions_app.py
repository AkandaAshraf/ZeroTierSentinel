"""Active Sessions Monitor - App 2.

An always-on view of every session on this PC: interactive/RDP logons, SMB
share sessions and the files they hold open, and every live network
connection grouped by scope (loopback / LAN / ZeroTier / internet).

Run:  .venv\\Scripts\\python.exe sessions_app.py
"""
from __future__ import annotations

import argparse
import ipaddress
from collections import defaultdict

from flask import Flask, jsonify, render_template

from ztmon import web
from ztmon.core import Poller, norm_ip
from ztmon.threat import SENSITIVE_PORTS, direction, listening_ports, zt_networks

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

# A collector pass takes several seconds, so a short interval means collecting
# back-to-back: two elevated PowerShell passes running permanently, slowing
# each other down. 20s matches the sentinel and leaves the machine idle in
# between; sign-ins and open shares do not need better. This dashboard never
# reads firewall state either, so it skips the rule audit the sentinel needs.
poller = Poller(interval=20.0, lookback_minutes=240, firewall_rules_every=0)


def _scope(ip: str, zt_nets: list, lan_nets: list) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.is_loopback:
        return "loopback"
    if addr.is_unspecified:
        return "any"
    for net in zt_nets:
        if addr in net:
            return "zerotier"
    for net in lan_nets:
        if addr in net:
            return "lan"
    if addr.is_private:
        return "lan"
    return "internet"


def _build_nets(snap: dict):
    ifaces = snap.get("ztInterfaces") or []
    zt_ips = {norm_ip(ip) for i in ifaces for ip in (i.get("ips") or []) if ip}
    zt_nets = [net for net, _ in zt_networks(ifaces)]
    return zt_ips, zt_nets, []


@app.route("/")
def index():
    return render_template("sessions.html")


@app.route("/api/sessions")
def api_sessions():
    snap = poller.snapshot
    zt_ips, zt_nets, lan_nets = _build_nets(snap)

    # --- network connections -------------------------------------------
    established, listening = [], []
    by_scope: dict[str, int] = defaultdict(int)
    by_proc: dict[str, dict] = {}
    listen_ports = listening_ports(snap)

    for c in snap.get("tcp") or []:
        state = c.get("state")
        remote, local = norm_ip(c.get("remote")), norm_ip(c.get("local"))
        row = {
            "local": local, "lport": c.get("lport"),
            "remote": remote, "rport": c.get("rport"),
            "state": state, "pid": c.get("pid"),
            "proc": c.get("proc") or "?",
            "onZt": bool(c.get("onZt")),
            "service": SENSITIVE_PORTS.get(c.get("lport")) or SENSITIVE_PORTS.get(c.get("rport")),
        }
        if state == "Listen":
            row["scope"] = _scope(local or "", zt_nets, lan_nets)
            row["exposed"] = local in ("0.0.0.0", "::") or local in zt_ips
            listening.append(row)
        elif state == "Established":
            scope = _scope(remote or "", zt_nets, lan_nets)
            row["scope"] = scope
            row["direction"] = direction(c, listen_ports)
            by_scope[scope] += 1
            established.append(row)
            p = by_proc.setdefault(row["proc"], {"proc": row["proc"], "pid": row["pid"],
                                                 "count": 0, "scopes": defaultdict(int)})
            p["count"] += 1
            p["scopes"][scope] += 1

    established.sort(key=lambda r: ({"zerotier": 0, "internet": 1, "lan": 2, "loopback": 3}
                                    .get(r["scope"], 4), str(r["proc"])))
    listening.sort(key=lambda r: (not r["exposed"], r["lport"] or 0))

    procs = sorted(
        ({"proc": p["proc"], "pid": p["pid"], "count": p["count"], "scopes": dict(p["scopes"])}
         for p in by_proc.values()),
        key=lambda p: -p["count"],
    )

    # --- logon sessions -------------------------------------------------
    # Windows reports one row per token, so the same sign-in appears repeatedly.
    logons, seen_logons = [], set()
    for s in snap.get("logonSessions") or []:
        key = (s.get("account"), s.get("typeNum"), s.get("startTime"))
        if key in seen_logons:
            continue
        seen_logons.add(key)
        logons.append(s)
    logons.sort(key=lambda s: (s.get("typeNum") != 2, s.get("startTime") or ""))

    quser = snap.get("userSessions") or []

    return jsonify({
        "ok": bool(snap.get("ok")),
        "fatal": snap.get("fatal"),
        "ts": snap.get("ts"),
        "host": snap.get("host"),
        "elevated": bool(snap.get("elevated")),
        "consoleUser": snap.get("consoleUser"),
        "currentUser": snap.get("currentUser"),
        "pollDurationMs": snap.get("pollDurationMs"),
        "errors": snap.get("errors") or {},
        "counts": {
            "established": len(established),
            "listening": len(listening),
            "logons": len(logons),
            "smb": len(snap.get("smbSessions") or []),
            "byScope": dict(by_scope),
        },
        "established": established,
        "listening": listening,
        "processes": procs[:40],
        "logonSessions": logons,
        "userSessions": quser,
        "smbSessions": snap.get("smbSessions") or [],
        "smbOpenFiles": snap.get("smbOpenFiles") or [],
        "smbShares": snap.get("smbShares") or [],
        "rdpEvents": (snap.get("rdpEvents") or [])[:25],
        "ztInterfaces": snap.get("ztInterfaces") or [],
    })


def main() -> None:
    ap = argparse.ArgumentParser(description="Active Sessions Monitor")
    ap.add_argument("--port", type=int, default=5056)
    ap.add_argument("--interval", type=float, default=20.0,
                    help="seconds between collector passes (default 20, minimum 5)")
    args = ap.parse_args()

    poller.interval = max(args.interval, 5.0)
    if web.already_serving(args.port):
        print(f"Active Sessions Monitor is already running on 127.0.0.1:{args.port} "
              "- not starting a second collector.")
        return

    key = web.protect(app, args.port)
    print(f"Active Sessions Monitor: http://127.0.0.1:{args.port}/?k={key}")
    poller.start()
    # Loopback only, always: this view exposes sign-in history.
    web.serve(app, args.port)


if __name__ == "__main__":
    main()
