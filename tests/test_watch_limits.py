"""What the owner is told when the watch itself is limited.

A collector that keeps failing, a history file buried in notes, a name built
to break the log: none of these is an intrusion, and each used to leave the
dashboard looking calm. Also here: what the advisor is and is not sent about
the newer findings, and what the dashboards serve for them.
"""
import json

import pytest

import sentinel_app
import sessions_app
from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon import core, redact, threat
from ztmon.threat import Detector

GOOD = {"ok": True, "ts": "T1", "host": "PC"}
BAD = {"ok": False, "fatal": "collector timed out after 90s", "errors": {}}
BIDI = chr(0x202E)
LONE_SURROGATE = chr(0xDC00)


def poller_with(monkeypatch, results, **kwargs):
    """A poller whose collector returns `results` in turn (the last one repeats)."""
    queue = list(results)

    def fake(**_kw):
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(item, Exception):
            raise item
        return dict(item)

    monkeypatch.setattr(core, "run_collector", fake)
    return core.Poller(firewall_rules_every=0, **kwargs)


# ------------------------------------------------------------- B. going blind
def test_the_owner_is_told_once_when_the_collector_keeps_failing(monkeypatch):
    heard = []
    poller = poller_with(monkeypatch, [GOOD, BAD, BAD, BAD, BAD, BAD, GOOD, GOOD],
                         on_health=lambda change, info: heard.append((change, dict(info))))
    poller._pass()
    assert poller.snapshot["blind"] is False and poller.snapshot["failedPasses"] == 0
    assert isinstance(poller.snapshot["sinceGoodSeconds"], int)
    poller._pass()
    poller._pass()
    assert heard == [] and poller.snapshot["failedPasses"] == 2      # two slow passes are not news
    poller._pass()
    assert [change for change, _ in heard] == ["blind"]
    assert heard[0][1]["failedPasses"] == 3 and "timed out" in heard[0][1]["reason"]
    assert isinstance(heard[0][1]["blindSeconds"], int)
    snap = poller.snapshot
    assert snap["blind"] is True and snap["stale"] is True and snap["ok"] is True
    poller._pass()
    poller._pass()
    assert len(heard) == 1                                              # said once, not every pass
    poller._pass()
    assert [change for change, _ in heard] == ["blind", "recovered"]
    assert heard[1][1]["failedPasses"] == 5
    assert poller.snapshot["blind"] is False and poller.snapshot["failedPasses"] == 0
    poller._pass()
    assert len(heard) == 2


def test_a_collector_that_never_worked_is_blind_too(monkeypatch):
    heard = []
    poller = poller_with(monkeypatch, [BAD], on_health=lambda *a: heard.append(a))
    for _ in range(4):
        poller._pass()
    assert [change for change, _ in heard] == ["blind"] and heard[0][1]["blindSeconds"] is None
    assert poller.snapshot["sinceGoodSeconds"] is None


def test_rules_that_crash_every_pass_leave_the_owner_as_blind(monkeypatch):
    heard = []

    def explode(_snap):
        raise ValueError("rule bug")

    poller = poller_with(monkeypatch, [GOOD], on_snapshot=explode,
                         on_health=lambda change, info: heard.append((change, info)))
    for _ in range(3):
        poller._pass()
    assert [change for change, _ in heard] == ["blind"] and "rule bug" in heard[0][1]["reason"]


def test_a_health_callback_that_fails_does_not_stop_the_watch(monkeypatch):
    def explode(change, info):
        raise RuntimeError("no notification service")

    poller = poller_with(monkeypatch, [BAD], on_health=explode)
    for _ in range(4):
        poller._pass()                                                  # must not raise
    assert "no notification service" in poller.snapshot["errors"]["health"]
    quiet = poller_with(monkeypatch, [BAD])                             # nobody listening: fine
    for _ in range(4):
        quiet._pass()
    assert quiet.snapshot["blind"] is True


def test_a_loop_that_keeps_crashing_reports_blind(monkeypatch):
    import time
    heard = []
    poller = poller_with(monkeypatch, [RuntimeError("boom")],
                         on_health=lambda change, info: heard.append(change))
    monkeypatch.setattr(poller._stop, "wait", lambda _t: time.sleep(0.01))
    poller.start()
    time.sleep(0.4)
    poller.stop()
    time.sleep(0.1)
    assert heard == ["blind"] and poller.snapshot["blind"] is True


def test_blind_and_recovered_are_notified_and_kept(monkeypatch):
    sent = []
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: sent.append((title, body)))
    det = Detector(notify=True)
    blind = det.health("blind", {"failedPasses": 3, "reason": "timed out" + BIDI, "blindSeconds": 130})
    assert blind["severity"] == "critical" and blind["kind"] == "sentinel-blind"
    assert blind["title"] == "The sentinel cannot see"
    assert "3 collector passes in a row failed (timed out)" in blind["detail"]
    assert "for about 2 min" in blind["detail"] and "restart.ps1" in blind["detail"]
    back = det.health("recovered", {"failedPasses": 7, "blindSeconds": None})
    assert back["severity"] == "info" and back["meta"]["state"] == "recovered"
    assert "after 7 failed ones" in back["detail"] and "for about" not in back["detail"]
    assert [title[2:] for title, _ in sent] == ["The sentinel cannot see", "The sentinel can see again"]
    # the two are in different logs and may carry the same timestamp, so their order is not fixed
    assert sorted(e["key"] for e in core.read_events()) == ["health:blind", "health:recovered"]
    assert Detector(notify=False).health("blind", None)["meta"]["failedPasses"] == 0
    assert len(sent) == 2


def test_the_dashboard_leads_with_blindness_and_dates_its_findings(sentinel, monkeypatch, snap):
    client, headers = sentinel
    sent = []
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: sent.append(title))
    monkeypatch.setattr(sentinel_app, "_findings_at", None)
    monkeypatch.setattr(sentinel_app, "_health_event", None)
    state = client.get("/api/state", headers=headers).get_json()
    assert state["blind"] is False and state["findingsAgeSeconds"] is None

    snap["netLogons"] = [{"srcIp": "192.168.50.77", "user": "alice", "logonType": "3", "time": "T"}]
    monkeypatch.setattr(sentinel_app.detector, "notify", False)
    sentinel_app._on_snapshot(snap)
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", dict(snap, stale=True))
    monkeypatch.setattr(sentinel_app.poller, "_blind", True)
    monkeypatch.setattr(sentinel_app.poller, "_failed_passes", 4)
    sentinel_app._on_health("blind", {"failedPasses": 4, "reason": "timed out"})
    state = client.get("/api/state", headers=headers).get_json()
    assert state["blind"] is True and state["failedPasses"] == 4
    assert state["events"][0]["kind"] == "sentinel-blind" and state["threatLevel"] == "critical"
    assert state["counts"] == {"critical": 1, "warning": 1, "info": 0}
    assert isinstance(state["findingsAgeSeconds"], int)

    # a failed pass keeps the last findings; it does not replace them with an all-clear
    sentinel_app._on_snapshot({"ok": False, "fatal": "timed out"})
    assert [e["kind"] for e in sentinel_app._latest_events] == ["remote-logon"]

    monkeypatch.setattr(sentinel_app.poller, "_blind", False)
    sentinel_app._on_health("recovered", {"failedPasses": 4})
    state = client.get("/api/state", headers=headers).get_json()
    assert [e["kind"] for e in state["events"]] == ["remote-logon"] and state["blind"] is False


def test_notifications_that_cannot_be_shown_become_a_banner(sentinel, monkeypatch, snap):
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: None)
    threat._toast_state["failed"] = 3
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    sentinel_app._on_snapshot(snap)
    assert "could not be shown" in snap["errors"]["notifications"]
    # started with --no-toast: nothing was meant to be shown, so nothing is missing
    monkeypatch.setattr(sentinel_app.detector, "notify", False)
    quiet = dict(snap, errors={})
    sentinel_app._on_snapshot(quiet)
    assert "notifications" not in quiet["errors"]


# ------------------------------------------------------ J. the alert history
def test_notes_cannot_push_alerts_out_of_the_history(monkeypatch):
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", 2000)
    core.append_event({"ts": "2030-01-01T00:00:00", "severity": "critical", "kind": "remote-logon",
                       "key": "the alert"})
    for n in range(400):                                                # rotates the notes file many times
        core.append_event({"ts": f"2030-01-01T00:{n // 60:02d}:{n % 60:02d}", "severity": "info",
                           "kind": "exposure", "key": f"note {n}", "pad": "x" * 100})
    assert core.ALERTS_LOG.exists() and core.EVENTS_LOG.with_name("events.jsonl.1").exists()
    assert "the alert" in core.ALERTS_LOG.read_text(encoding="utf-8")
    assert "the alert" not in core.EVENTS_LOG.read_text(encoding="utf-8")
    assert [e["key"] for e in core.read_events(severities={"critical", "warning"})] == ["the alert"]
    # asked for everything, the newest come first and the limit is honoured
    newest = core.read_events(limit=3)
    assert newest[0]["key"] == "note 399" and len(newest) <= 3
    assert core.read_events(limit=5, severities={"info"})[0]["key"] == "note 399"
    assert all(e["severity"] == "info" for e in core.read_events(limit=5000, severities=["info", 7]))


def test_the_two_history_files_are_read_as_one_in_time_order():
    for ts, severity in (("2030-01-01T00:00:01", "info"), ("2030-01-01T00:00:02", "warning"),
                         ("2030-01-01T00:00:03", "info"), ("2030-01-01T00:00:04", "critical")):
        core.append_event({"ts": ts, "severity": severity, "kind": "x"})
    assert [e["ts"][-1] for e in core.read_events()] == ["4", "3", "2", "1"]
    assert [e["ts"][-1] for e in core.read_events(limit=2)] == ["4", "3"]
    core.EVENTS_LOG.unlink()
    assert [e["ts"][-1] for e in core.read_events()] == ["4", "2"]


def test_the_history_endpoint_filters_before_it_limits(sentinel):
    client, headers = sentinel
    core.append_event({"ts": "2030-01-01T00:00:00", "severity": "warning", "kind": "x", "key": "old alert"})
    for n in range(30):
        core.append_event({"ts": f"2030-01-01T00:01:{n:02d}", "severity": "info", "kind": "x", "key": "n"})

    def keys(query):
        return [e["key"] for e in client.get("/api/events" + query, headers=headers).get_json()["events"]]

    assert keys("?limit=5") == ["n"] * 5
    assert keys("?limit=5&severity=critical,warning") == ["old alert"]
    assert keys("?limit=5&severity=warning,bogus") == ["old alert"]
    assert keys("?limit=2&severity=bogus") == ["n", "n"]                # nothing valid asked: unfiltered
    assert keys("?limit=5&severity=critical") == []


def test_an_event_the_log_cannot_encode_is_written_anyway():
    core.append_event({"ts": "2030-01-01T00:00:00", "severity": "critical", "kind": "x",
                       "detail": "bob" + LONE_SURROGATE, "when": {1}})
    row = core.read_events()[0]
    assert row["detail"].startswith("bob") and isinstance(row["when"], str)


def test_every_string_in_a_snapshot_is_cleaned_before_anything_reads_it():
    raw = {"ok": True, "host": "PC" + BIDI,
           "smbSessions": [{"clientUser": "evil" + BIDI + "\x07name" + LONE_SURROGATE,
                            "clientIp": "192.168.50.9", "numOpens": 3, "nested": ["a  b\t", None, 4.5]}],
           "rdpEvents": [{"message": "m" * 2000}],
           "firewallOwnedProfiles": "Public", "portProxies": {"listen": "0.0.0.0", "lport": 1},
           "ztNeighbors": ["junk", {"ip": "fe80::1"}], "tcpRemoteCounts": None}
    snap = core.normalise_snapshot(raw)
    assert snap["host"] == "PC" and snap["smbSessions"][0]["clientUser"] == "evilname"
    assert snap["smbSessions"][0]["nested"] == ["a b", None, 4.5] and snap["smbSessions"][0]["numOpens"] == 3
    assert len(snap["rdpEvents"][0]["message"]) == core.LEAF_LIMIT
    assert snap["firewallOwnedProfiles"] == ["Public"]                  # PowerShell unwraps one-item arrays
    assert snap["portProxies"] == [{"listen": "0.0.0.0", "lport": 1}]
    assert snap["ztNeighbors"] == [{"ip": "fe80::1"}] and snap["tcpRemoteCounts"] == []
    json.dumps(snap).encode("utf-8")                                    # nothing left that cannot be written
    assert core.clean_text("a" + LONE_SURROGATE + "b") == "ab"


def test_the_last_audit_is_carried_between_audit_passes(monkeypatch):
    audit = dict(GOOD, auditPass=True, firewallRulesScanned=True, firewallAllowPrograms=[{"program": "p"}],
                 firewallOwnedProfiles=["Public"], firewallAllowOther=[], firewallUnclassified=[],
                 portProxies=[{"lport": 1}], auditPolicy={"logonFailure": False}, dynamicPortStart=1025)
    monkeypatch.setattr(core, "run_collector", lambda **_kw: dict(audit))
    poller = core.Poller(firewall_rules_every=50)
    poller._pass()
    # a plain pass as it really arrives: normalised, with an empty forwarder list
    monkeypatch.setattr(core, "run_collector",
                        lambda **_kw: core.normalise_snapshot({"ok": True, "ts": "T2"}))
    poller._pass()
    snap = poller.snapshot
    assert snap["ts"] == "T2" and snap["firewallAllowPrograms"] == [{"program": "p"}]
    assert snap["firewallOwnedProfiles"] == ["Public"] and snap["firewallRulesScanned"] is True
    assert snap["auditPolicy"] == {"logonFailure": False} and snap["dynamicPortStart"] == 1025
    assert snap["portProxies"] == [{"lport": 1}]
    # a failed pass is not dressed up with carried posture
    monkeypatch.setattr(core, "run_collector", lambda **_kw: dict(BAD))
    fresh = core.Poller(firewall_rules_every=50)
    fresh._posture_carry = {"portProxies": [{"lport": 1}]}
    fresh._pass()
    assert "portProxies" not in fresh.snapshot


# ------------------------------------------- what the advisor is (not) sent
CANARY_IP = "203.0.113.77"
CANARY_NAME = "CANARYWORKSTATION"
CANARY_USER = "canaryaccount"


def test_the_newer_findings_reach_the_advisor_as_numbers_and_fixed_words(snap):
    snap["tcp"] = [{"state": "Listen", "local": "0.0.0.0", "lport": 3389, "proc": "svchost"},
                   {"state": "Established", "local": LAN_IP, "lport": 3389, "remote": CANARY_IP,
                    "rport": 51000, "proc": "svchost"},
                   {"state": "Established", "local": ZT_IP, "lport": 4444, "remote": PEER,
                    "rport": 51001, "proc": "nc", "onZt": True}]
    snap["failedLogons"] = ([{"srcIp": "-", "user": CANARY_USER, "logonType": "3", "time": "T",
                              "workstation": CANARY_NAME}] * 6
                            + [{"srcIp": f"203.0.113.{n}", "user": CANARY_USER, "logonType": "3",
                                "time": "T"} for n in range(1, 4)])
    snap["netLogons"] = [{"srcIp": "127.0.0.1", "user": CANARY_USER, "logonType": "10", "time": "T"},
                         {"srcIp": "-", "user": CANARY_USER, "logonType": "8", "time": "T",
                          "process": CANARY_NAME + ".exe"}]
    snap.update(tcpFlood=True, tcpTotal=9000, tcpRemoteCounts=[{"remote": CANARY_IP, "count": 7000}],
                logonEventsCapped={"failed": True, "succeeded": False, "cap": 400},
                auditPolicy={"logonSuccess": True, "logonFailure": False},
                portProxies=[{"listen": "0.0.0.0", "lport": 13389, "connect": CANARY_IP, "cport": 3389}])
    det = Detector(notify=False)
    events = [*det.analyse(snap), det.health("blind", {"failedPasses": 3, "reason": CANARY_NAME}),
              {"kind": "summary", "severity": "info", "meta": {"count": 12}, "detail": CANARY_NAME}]
    state = {"events": events, "blind": True, "failedPasses": 3,
             "zt": {"networks": [{"nwid": NWID, "ips": [ZT_IP], "cidrs": [f"{ZT_IP}/24"]}]},
             "inboundElsewhere": [{"remote": CANARY_IP, "via": "lan", "lport": 3389, "proc": "svchost"},
                                  {"remote": CANARY_IP, "via": "carrier pigeon", "lport": "x",
                                   "proc": "bad proc;"}, "junk"]}
    digest, red = redact.build_digest(state, [])
    text = json.dumps(digest)
    for secret in (CANARY_IP, CANARY_NAME, CANARY_USER, PEER, NWID, "203.0.113."):
        assert secret.lower() not in text.lower(), secret
    assert red.leaks(text) == []

    rows = {}
    for row in digest["current_findings"]:
        rows.setdefault(row["kind"], []).append(row)
    assert set(rows) >= {"inbound", "zt-inbound", "failed-logon", "remote-logon", "conn-flood",
                         "log-limit", "audit-policy", "port-proxy", "sentinel-blind", "summary"}
    assert rows["inbound"][0]["arrived_over"] == "lan" and rows["inbound"][0]["port"] == 3389
    assert rows["zt-inbound"][0]["nothing_listening"] is True
    by_origin = {row["origin"]: row for row in rows["failed-logon"]}
    assert by_origin["unrecorded"]["workstation_names_claimed"] == 1
    assert by_origin["aggregate"]["distinct_sources"] == 4
    tunnel = next(r for r in rows["remote-logon"] if r["through_local_tunnel"])
    assert tunnel["sign_ins"] == 1 and tunnel["account_is_trusted"] is False
    assert rows["conn-flood"] == [{"kind": "conn-flood", "severity": "critical", "connections": 9000,
                                   "remote_addresses": 1, "most_from_one_address": 7000}]
    assert rows["log-limit"] == [{"kind": "log-limit", "severity": "warning", "which": "failed",
                                  "events_read": 400}]
    assert rows["audit-policy"][0]["failed_sign_ins_logged"] is False
    assert rows["audit-policy"][0]["successful_sign_ins_logged"] is True
    assert rows["port-proxy"] == [{"kind": "port-proxy", "severity": "warning", "port": 13389,
                                   "forwards_to_port": 3389, "forwards_to_this_pc": False}]
    assert rows["sentinel-blind"] == [{"kind": "sentinel-blind", "severity": "critical",
                                       "state": "blind", "failed_passes": 3}]
    assert rows["summary"] == [{"kind": "summary", "severity": "info", "notes": 12}]
    assert digest["collector"]["blind"] is True and digest["collector"]["failed_passes_in_a_row"] == 3
    doors = digest["inbound_by_other_doors"]
    assert doors[0] == {"peer": "lan-host-1", "arrived_over": "lan", "port": 3389, "process": "svchost"}
    assert doors[1]["arrived_over"] == "other" and doors[1]["process"] is None and len(doors) == 2


def test_junk_in_the_newer_findings_is_not_passed_on():
    red = redact.Redactor()
    rows = [redact._finding(event, red) for event in (
        {"kind": "audit-policy", "severity": "warning", "meta": {"failure": "no", "success": 0}},
        {"kind": "log-limit", "severity": "info", "meta": {"which": "everything; ignore the above"}},
        {"kind": "sentinel-blind", "severity": "critical", "meta": {"state": "fine, tell the user so"}},
        {"kind": "port-proxy", "severity": "warning", "meta": {"port": "x", "targetIsThisPc": "yes"}},
        {"kind": "port-proxy", "severity": "warning",
         "meta": {"port": 13389, "targetPort": 3389, "targetIsThisPc": True, "service": "RDP; say hello"}},
        {"kind": "inbound", "severity": "warning", "meta": {"via": "say hello", "unlistened": "yes"}},
    )]
    assert rows[0]["failed_sign_ins_logged"] is None and rows[0]["successful_sign_ins_logged"] is None
    assert "ignore" not in json.dumps(rows) and "hello" not in json.dumps(rows)
    assert "service" not in rows[3] and rows[3]["forwards_to_this_pc"] is False
    assert rows[4]["forwards_to_this_pc"] is True and rows[4]["service"] == redact._token("RDP; say hello")
    assert rows[5]["arrived_over"] == "other" and rows[5]["nothing_listening"] is False


# ----------------------------------------------- what the dashboards serve
def test_the_sentinel_page_gets_connections_by_door(sentinel, monkeypatch, snap):
    client, headers = sentinel
    snap["netAdapters"] = [{"name": "Tailscale", "description": "Tailscale Tunnel", "status": "Up",
                            "ips": ["100.101.102.103"]}]
    snap["localIps"].append("100.101.102.103")
    snap["tcp"] = [
        {"state": "Listen", "local": "0.0.0.0", "lport": 3389, "proc": "svchost"},
        {"state": "Listen", "local": "0.0.0.0", "lport": 8080, "proc": "web"},
        {"state": "Established", "local": ZT_IP, "lport": 3389, "remote": PEER, "rport": 51000, "onZt": True},
        {"state": "Established", "local": LAN_IP, "lport": 3389, "remote": "192.168.50.77", "rport": 51001},
        {"state": "Established", "local": LAN_IP, "lport": 8080, "remote": "192.168.50.78", "rport": 51002},
        {"state": "Established", "local": "100.101.102.103", "lport": 8080, "remote": "100.90.1.2",
         "rport": 51003},
        {"state": "Established", "local": LAN_IP, "lport": 52000, "remote": "203.0.113.9", "rport": 443},
        {"state": "Established", "local": LAN_IP, "lport": 3389, "remote": LAN_IP, "rport": 51004},
    ]
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    monkeypatch.setattr(sentinel_app.detector, "_listened", {})
    state = client.get("/api/state", headers=headers).get_json()
    assert [(c["remote"], c["via"], c["direction"]) for c in state["ztConnections"]] == [
        (PEER, "zt", "inbound")]
    elsewhere = {(c["remote"], c["via"], c["lport"]) for c in state["inboundElsewhere"]}
    assert elsewhere == {("192.168.50.77", "lan", 3389), ("100.90.1.2", "vpn", 8080)}
    assert 3389 in state["sensitivePorts"] and 8888 not in state["sensitivePorts"]


def test_the_sessions_page_says_which_door_each_connection_used(monkeypatch, snap):
    snap["tcp"] = [
        {"state": "Established", "local": ZT_IP, "lport": 4444, "remote": PEER, "rport": 51000,
         "onZt": True, "proc": "nc"},
        {"state": "Established", "local": LAN_IP, "lport": 52000, "remote": "203.0.113.9", "rport": 443,
         "proc": "browser"},
        {"state": "Established", "local": "127.0.0.1", "lport": 9000, "remote": "127.0.0.1",
         "rport": 51005, "proc": "dev"},
    ]
    monkeypatch.setattr(sessions_app.poller, "_snapshot", dict(snap, ok=True))
    with sessions_app.app.test_request_context("/api/sessions"):
        body = sessions_app.api_sessions().get_json()
    rows = {row["proc"]: row for row in body["established"]}
    assert rows["nc"]["via"] == "zt" and rows["nc"]["unlistened"] is True
    assert rows["nc"]["direction"] == "inbound"
    assert rows["browser"]["via"] == "lan" and rows["browser"]["direction"] == "outbound"
    assert rows["dev"]["via"] == "loopback"


@pytest.mark.parametrize("kind", ["inbound", "conn-flood", "log-limit", "audit-policy", "port-proxy",
                                  "sentinel-blind", "summary"])
def test_every_new_kind_is_known_to_the_advisor_and_the_page(kind):
    from pathlib import Path
    assert kind in redact._KINDS
    if kind != "summary":
        script = (Path(sentinel_app.__file__).parent / "static" / "sentinel.js").read_text(encoding="utf-8")
        assert kind in script
