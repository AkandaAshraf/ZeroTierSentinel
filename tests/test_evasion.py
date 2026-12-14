"""Ways a hostile peer got past the rules, each kept as a test.

A review played the attacker against the detector and found sign-ins, guesses
and connections that raised nothing, or raised something nobody was told
about. Every test here reproduces one of those and fails on the old rules.
The other half of each fix is in the same place: what must stay quiet so the
fix does not become a false alarm.
"""
from datetime import datetime, timedelta

import pytest

from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon import core, threat
from ztmon.threat import Detector

WHEN = "2030-01-01T12:00:00"
BIDI = chr(0x202E)
LONE_SURROGATE = chr(0xD800)


def ago(minutes: float) -> str:
    return (datetime.now().astimezone() - timedelta(minutes=minutes)).isoformat()


def kinds(events, kind):
    return [e for e in events if e["kind"] == kind]


def has(events, severity, fragment):
    return [e for e in events
            if e["severity"] == severity and fragment.lower() in e["title"].lower()]


def failure(src="-", user="alice", ltype="3", **extra):
    return dict({"srcIp": src, "user": user, "logonType": ltype, "time": WHEN}, **extra)


def logon(src, user="alice", ltype="3", **extra):
    return dict({"srcIp": src, "user": user, "logonType": ltype, "time": WHEN}, **extra)


def listen(port, local=ZT_IP, **extra):
    return dict({"state": "Listen", "local": local, "lport": port, "proc": "svc"}, **extra)


def conn(local, lport, remote, rport=51000, **extra):
    return dict({"state": "Established", "local": local, "lport": lport, "remote": remote,
                 "rport": rport, "proc": "svc"}, **extra)


@pytest.fixture
def sent(monkeypatch):
    """Notifications the detector would have raised, as (title, body)."""
    out = []
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: out.append((title, body)))
    return out


# ============================================================ A. who gets told
def test_a_critical_finding_is_announced_even_behind_a_row_of_warnings(snap, sent):
    # Five peers on ordinary ports come first in rule order. The cap used to be
    # spent on them, and the successful sign-in in the same pass said nothing.
    snap["tcp"] = [listen(8080 + n) for n in range(5)] + [
        conn(ZT_IP, 8080 + n, f"10.10.10.{60 + n}", onZt=True) for n in range(5)]
    snap["netLogons"] = [logon(PEER)]
    events = Detector(notify=True).analyse(snap)
    assert len(has(events, "warning", "connected to port")) == 5
    titles = [title for title, _ in sent]
    assert "Remote sign-in SUCCEEDED as alice" in titles[0] and titles[0].startswith("\U0001f6a8")
    assert len(titles) == Detector.MAX_TOASTS_PER_PASS
    # the warnings share what is left: two by name, the rest counted
    assert [t for t in titles[1:3] if "connected to port" in t] == titles[1:3]
    assert "3 more warnings" in titles[3]
    assert "Open the dashboard" in sent[3][1]


def test_more_criticals_than_notifications_are_counted_not_dropped(snap, sent):
    snap["tcp"] = [listen(3389)] + [conn(ZT_IP, 3389, f"10.10.10.{n}", onZt=True)
                                    for n in range(1, 11)]
    snap["firewall"][0]["enabled"] = False                  # a warning that gets no slot
    Detector(notify=True).analyse(snap)
    titles = [title for title, _ in sent]
    assert len(titles) == 4 and all(t.startswith("\U0001f6a8") for t in titles)
    assert "7 more critical findings" in titles[3]
    assert sent[3][1].count("ZeroTier peer connected to RDP") == 5 and "…" in sent[3][1]


def test_notifications_that_cannot_be_shown_are_reported(monkeypatch):
    monkeypatch.setattr(threat, "toast", lambda title, body: False)
    assert threat.toast_problem() is None
    threat._toast_report("a", "b")
    assert "last 1 Windows notification could not be shown" in threat.toast_problem()
    threat._toast_report("a", "b")
    assert "last 2 Windows notifications" in threat.toast_problem()
    monkeypatch.setattr(threat, "toast", lambda title, body: True)
    threat._toast_report("a", "b")
    assert threat.toast_problem() is None                   # one that works clears it


# ====================================================== C. the second time
def test_a_second_sign_in_from_the_same_place_alerts_again(snap):
    # The old key was source+account+type and stayed in memory for as long as
    # the first event was inside the 24 hour window: the next sign-in was silent.
    det = Detector(notify=False)
    snap["netLogons"] = [logon(PEER, id=100, time=ago(60))]
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]      # same event: once
    snap["netLogons"].insert(0, logon(PEER, id=101, time=ago(40)))       # 20 minutes later
    again = kinds(det.analyse(snap), "remote-logon")[0]
    assert again.get("new") and again["meta"]["count"] == 2
    assert "(2 sign-ins; this is the latest)" in again["detail"]
    assert [e["key"] for e in core.read_events()] == [again["key"]] * 2  # both in the history


def test_a_burst_of_sign_ins_is_one_alert(snap):
    # mounting a share logs dozens of network sign-ins within a second
    det = Detector(notify=False)
    snap["netLogons"] = [logon(PEER, id=200 + n, time=ago(30)) for n in range(40)]
    events = kinds(det.analyse(snap), "remote-logon")
    assert len(events) == 1 and events[0]["meta"]["count"] == 40
    snap["netLogons"].insert(0, logon(PEER, id=300, time=ago(27)))       # 3 minutes on: same episode
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]
    snap["netLogons"].insert(0, logon(PEER, id=301, time=ago(22)))       # 5 more: still no quiet gap
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]
    snap["netLogons"].insert(0, logon(PEER, id=302, time=ago(2)))        # after 20 quiet minutes
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")


def test_sign_ins_without_record_ids_fall_back_to_their_times(snap):
    det = Detector(notify=False)
    snap["netLogons"] = [logon(PEER, time=ago(60))]
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")
    snap["netLogons"].insert(0, logon(PEER, time=ago(30)))
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")
    # an event that carries neither cannot be told from the last one
    snap["netLogons"] = [logon(PEER, time=None), logon(PEER, time="not a time", id="x", user="alice")]
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]
    snap["netLogons"].insert(0, logon(PEER, id=7, time=ago(1)))          # ids appear later: no comparison
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]


def test_slow_guessing_keeps_alerting(snap, monkeypatch):
    # One guess every quarter of an hour. The old key bucketed the count in
    # fives, so guesses two, three and four were silent, and six to nine.
    det = Detector(notify=False)
    clock = [1_000_000.0]
    monkeypatch.setattr(threat.time, "time", lambda: clock[0])
    news = []
    for n in range(1, 8):
        snap["failedLogons"] = [failure(PEER, id=500 + i, time=WHEN) for i in range(n)]
        news.append(bool(kinds(det.analyse(snap), "failed-logon")[0].get("new")))
        clock[0] += 900
    assert news == [True] * 7
    # inside ten minutes of the last alert, more guesses are the same burst
    snap["failedLogons"].append(failure(PEER, id=900))
    clock[0] -= 800
    assert "new" not in kinds(det.analyse(snap), "failed-logon")[0]


def test_a_finding_that_gets_worse_alerts_at_once(snap):
    det = Detector(notify=False)
    snap["failedLogons"] = [failure("192.168.50.77", id=1)]
    first = kinds(det.analyse(snap), "failed-logon")[0]
    assert first["severity"] == "info" and first.get("new")
    snap["failedLogons"].append(failure("192.168.50.77", id=2))
    second = kinds(det.analyse(snap), "failed-logon")[0]
    assert second["severity"] == "warning" and second.get("new")         # no waiting
    snap["failedLogons"].append(failure("192.168.50.77", id=3))
    assert "new" not in kinds(det.analyse(snap), "failed-logon")[0]      # same severity, same burst


def test_notes_do_not_repeat_in_the_history(snap, monkeypatch):
    # Windows probing itself is a note. It has nobody to tell twice.
    det = Detector(notify=False)
    clock = [2_000_000.0]
    monkeypatch.setattr(threat.time, "time", lambda: clock[0])
    for n in range(1, 4):
        snap["failedLogons"] = [failure(LAN_IP, id=n + i) for i in range(n)]
        det.analyse(snap)
        clock[0] += 500
    assert len([e for e in core.read_events() if e["kind"] == "failed-logon"]) == 1


def test_event_times_in_every_form_the_collector_writes():
    epoch = threat.event_epoch
    assert epoch("2026-01-02T03:04:05.1234567+00:00") == epoch("2026-01-02T03:04:05.123456Z")
    assert epoch("2026-01-02T03:04:05+01:00") == epoch("2026-01-02T02:04:05+00:00")
    assert isinstance(epoch("2026-01-02T03:04:05"), float)               # local time
    assert epoch(None) is None and epoch("") is None and epoch("yesterday") is None
    assert threat._record_id({"id": 7}) == 7 and threat._record_id({"id": "42"}) == 42
    assert threat._record_id({"id": True}) is None and threat._record_id({"id": "x"}) is None
    assert threat._record_id({}) is None


# ============================================== D. grading failed sign-ins
def test_network_failures_without_an_address_are_not_at_the_keyboard(snap, analyse):
    # Six network sign-ins, each claiming a different workstation name. They
    # used to be six separate notes, worded as if someone sat at the keyboard.
    snap["failedLogons"] = [failure(workstation=f"WS-{n}") for n in range(6)]
    events = kinds(analyse(snap), "failed-logon")
    assert len(events) == 1
    event = events[0]
    assert event["severity"] == "critical" and event["meta"]["origin"] == "unrecorded"
    assert event["title"] == "6 failed sign-in attempts, source not recorded by Windows"
    assert "keyboard" not in (event["title"] + event["detail"]).lower()
    assert "which the caller chooses" in event["detail"] and event["source"] is None
    assert event["meta"]["workstations"] == 6


def test_unrecorded_failures_are_graded_by_count_and_claimed_name(snap, analyse):
    snap["failedLogons"] = [failure(workstation="ELSEWHERE")]
    assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "warning"
    # claiming this PC's own name, or none, gets no benefit past four
    snap["failedLogons"] = [failure(workstation="testpc"), failure(workstation="-")]
    quiet = kinds(analyse(snap), "failed-logon")[0]
    assert quiet["severity"] == "info" and "TESTPC" not in quiet["detail"].upper().split("LATEST")[0][:0]
    snap["failedLogons"] = [failure(workstation="TESTPC")] * 5
    assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "warning"
    snap["failedLogons"] = [failure(workstation=None, user="-", logonType=None)]
    blank = kinds(analyse(snap), "failed-logon")[0]
    assert blank["meta"]["origin"] == "unrecorded" and "an unknown account" in blank["detail"]
    assert "workstation name" not in blank["detail"]


def test_failures_that_need_a_keyboard_or_come_from_a_program_stay_local(snap, analyse):
    snap["failedLogons"] = ([failure(ltype="2")] + [failure(ltype="7"), failure(ltype="11")]
                            + [failure(ltype="5", process="backup.exe")]
                            + [failure(ltype="3", localCaller=True, process="-")] * 5)
    events = {e["meta"]["origin"]: e for e in kinds(analyse(snap), "failed-logon")}
    assert set(events) == {"local", "program"}
    assert events["local"]["title"] == "3 failed sign-in attempts at the keyboard"
    assert events["local"]["severity"] == "info"
    assert events["program"]["title"] == "6 failed sign-in attempts by a program on this PC"
    assert events["program"]["severity"] == "warning" and "(backup.exe)" in events["program"]["detail"]
    assert not has(list(events.values()), "critical", "")
    snap["failedLogons"] = [failure(ltype="4")]
    one = kinds(analyse(snap), "failed-logon")[0]
    assert one["severity"] == "info" and "program on this PC failed" in one["detail"]


def browser_check(**extra):
    # what Edge or Chrome leaves behind when a new browser profile starts
    fields = {"user": "-", "ltype": "2", "localCaller": True, "process": "msedge.exe",
              "callerOutsideWindows": True, "logonProcess": "Advapi"}
    return failure(**{**fields, **extra})


def test_a_browser_checking_for_a_blank_password_is_a_note_not_a_person(snap, analyse):
    snap["failedLogons"] = [browser_check(id=n) for n in range(23)] + [
        browser_check(id=99, process="chrome.exe")]
    events = kinds(analyse(snap), "failed-logon")
    assert len(events) == 1
    event = events[0]
    assert event["meta"]["origin"] == "browser" and event["severity"] == "info"
    assert event["title"] == "24 blank-password checks by a web browser (chrome.exe, msedge.exe)"
    assert "keyboard" not in (event["title"] + event["detail"]).lower()
    assert "not an attempt to guess a password" in event["detail"]
    assert event["meta"]["process"] == ["chrome.exe", "msedge.exe"]
    snap["failedLogons"] = [browser_check()]
    assert kinds(analyse(snap), "failed-logon")[0]["title"] == \
        "1 blank-password check by a web browser (msedge.exe)"


def test_a_program_outside_windows_is_named_not_called_a_person(snap, analyse):
    # A named account is a real attempt at a password, whoever asks. Calling
    # itself msedge.exe does not make it a browser's harmless check.
    snap["failedLogons"] = ([browser_check(user="alice")] * 3
                            + [failure(ltype="2", process="guess.exe", callerOutsideWindows=True)] * 3)
    events = kinds(analyse(snap), "failed-logon")
    assert len(events) == 1
    event = events[0]
    assert event["meta"]["origin"] == "program" and event["severity"] == "warning"
    assert event["title"] == "6 failed sign-in attempts by a program on this PC"
    assert "(guess.exe, msedge.exe)" in event["detail"] and "alice" in event["detail"]


def test_the_sign_in_screen_is_still_the_keyboard(snap, analyse):
    # Windows' own sign-in screen and lock screen run from the Windows folder;
    # an older collector that did not say where the caller lives counts the same.
    snap["failedLogons"] = ([failure(user="-", ltype="2", process="svchost.exe",
                                     callerOutsideWindows=False, logonProcess="User32")] * 4
                            + [failure(ltype="7", process="winlogon.exe")]
                            + [failure(user="-", ltype="2", process="msedge.exe")])
    events = kinds(analyse(snap), "failed-logon")
    assert [e["meta"]["origin"] for e in events] == ["local"]
    assert events[0]["title"] == "6 failed sign-in attempts at the keyboard"
    assert events[0]["severity"] == "warning"


def test_one_guess_from_each_of_many_addresses_is_guessing(snap, analyse):
    # Address by address these are notes; an IPv6 host can use a new one each time.
    snap["failedLogons"] = [failure(f"2001:db8::{n}", user=f"user{n}") for n in range(1, 4)]
    events = kinds(analyse(snap), "failed-logon")
    many = [e for e in events if e["meta"]["origin"] == "aggregate"]
    assert len(many) == 1 and many[0]["severity"] == "critical"
    assert many[0]["title"] == ("Sign-in guessing from many sources: 3 failures from 3 sources "
                                "in the last hour")
    assert many[0]["meta"]["sources"] == 3 and many[0]["source"] is None
    assert "trying user1, user2, user3" in many[0]["detail"]
    assert [e["severity"] for e in events if e["meta"]["origin"] == "remote"] == ["info"] * 3


def test_many_guesses_split_over_two_sources_is_guessing(snap, analyse):
    snap["failedLogons"] = ([failure("192.168.50.77", user="-")] * 4
                            + [failure(workstation="TESTPC", user="-")] * 4
                            + [failure("192.168.50.78", user="-")] * 2)
    many = [e for e in kinds(analyse(snap), "failed-logon") if e["meta"]["origin"] == "aggregate"]
    assert many and many[0]["meta"]["count"] == 10 and "trying" not in many[0]["detail"]


def test_what_is_not_guessing_from_many_sources(snap, analyse):
    def aggregate():
        return [e for e in kinds(analyse(snap), "failed-logon") if e["meta"]["origin"] == "aggregate"]

    snap["failedLogons"] = [failure("192.168.50.77"), failure("192.168.50.78")]
    assert not aggregate()                                  # two neighbours, one typo each
    snap["failedLogons"] = [failure("192.168.50.77")] * 12
    assert not aggregate()                                  # one source: its own finding says it
    snap["failedLogons"] = [failure(f"192.168.50.{n}", time=ago(120)) for n in range(70, 76)]
    assert not aggregate()                                  # hours ago, not a campaign under way
    # this PC talking to itself and typos at the keyboard never count
    snap["failedLogons"] = ([failure(LAN_IP)] * 6 + [failure("127.0.0.1")] * 6
                            + [failure(ltype="2")] * 6 + [failure("192.168.50.77")])
    assert not aggregate()


def test_a_peer_behind_a_zerotier_managed_route_is_a_zerotier_peer(snap, analyse):
    snap["zt"] = {"networks": [{"nwid": NWID, "routes": ["10.10.10.0/24", "10.77.0.0/16",
                                                        {"target": "fd00:77::/64"}]}]}
    snap["failedLogons"] = [failure("10.77.3.4")]
    assert has(analyse(snap), "critical", f"over ZeroTier ({NWID})")
    snap["failedLogons"] = [failure("fd00:77::9")]
    assert has(analyse(snap), "critical", "over ZeroTier")
    snap["netLogons"] = [logon("10.77.3.4")]
    assert has(analyse(snap), "critical", "SUCCEEDED")
    snap["smbSessions"] = [{"clientIp": "10.77.3.4", "clientUser": "PC\\bob"}]
    assert has(analyse(snap), "critical", "File-share session")


def test_routes_that_must_not_make_a_source_a_zerotier_peer(snap, analyse):
    # A default route would make the whole internet ZeroTier; a route that
    # covers the home network would make every neighbour's typo critical.
    snap["zt"] = {"networks": [
        {"nwid": NWID, "routes": ["0.0.0.0/0", "::/0", "192.168.50.0/24", "garbage", None,
                                  "fe80::/64", "127.0.0.0/8"]},
        "not a network"]}
    snap["failedLogons"] = [failure("203.0.113.9")]
    assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "info"
    snap["failedLogons"] = [failure("192.168.50.77")]
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "info" and "ZeroTier" not in event["title"]
    assert threat.zt_routed({"zt": "down"}) == [] and threat.zt_routed({}) == []
    snap["localIps"].append("not an address")               # a junk row is skipped, not fatal
    assert threat.zt_routed(snap) == []


def test_a_link_local_source_seen_on_the_zerotier_adapter_is_a_zerotier_peer(snap, analyse):
    snap["ztNeighbors"] = [{"ip": "fe80::aaaa:bbbb", "nwid": NWID}, {"ip": "fe80::cccc"}, {"nwid": NWID}]
    snap["failedLogons"] = [failure("fe80::aaaa:bbbb%7")]
    assert has(analyse(snap), "critical", f"over ZeroTier ({NWID})")
    snap["failedLogons"] = [failure("fe80::cccc")]
    assert has(analyse(snap), "critical", "over ZeroTier (zerotier)")     # no network id known
    snap["failedLogons"] = [failure("fe80::dddd")]                         # some other neighbour
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "info" and "ZeroTier" not in event["title"]


def test_a_stream_of_failures_from_loopback_points_at_a_relay(snap, analyse):
    for loopback in ("127.0.0.1", "::1"):
        snap["failedLogons"] = [failure(loopback, time=ago(n)) for n in range(1, 26)]
        event = kinds(analyse(snap), "failed-logon")[0]
        assert event["severity"] == "warning" and event["meta"]["origin"] == "self"
        assert "tunnel or port forwarder" in event["detail"] and "25 sign-ins" in event["detail"]
    # a handful is Windows talking to itself; so is a day's worth spread thin
    snap["failedLogons"] = [failure("127.0.0.1", time=ago(n)) for n in range(1, 10)]
    assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "info"
    snap["failedLogons"] = [failure("127.0.0.1", time=ago(90 + n)) for n in range(40)]
    assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "info"
    # and this PC's own LAN address is the self-probe the rule was written for
    snap["failedLogons"] = [failure(LAN_IP, time=ago(n)) for n in range(1, 40)]
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "info" and "no remote party is involved" in event["detail"]


# ========================================== E. sign-ins that were dropped
def test_remote_desktop_from_this_pc_itself_is_a_tunnel(snap, analyse):
    for own in ("127.0.0.1", "::1", LAN_IP):
        snap["netLogons"] = [logon(own, ltype="10", user="alice")]
        event = kinds(analyse(snap), "remote-logon")[0]
        assert event["severity"] == "critical" and event["meta"]["tunnel"] is True
        assert event["title"] == "Remote Desktop sign-in through a local tunnel"
        assert own in event["detail"] and "reverse tunnel" in event["detail"]
        assert event["source"] is None                      # nothing to block: it is this PC
    snap["netLogons"] = [logon("127.0.0.1", ltype="3"), logon(LAN_IP, ltype="7")]
    assert not kinds(analyse(snap), "remote-logon")         # ordinary self sign-ins stay quiet


def test_this_pcs_machine_account_from_another_address_is_reported(snap, analyse):
    snap["netLogons"] = [logon(PEER, user="TESTPC$")]
    event = kinds(analyse(snap), "remote-logon")[0]
    assert event["severity"] == "critical"
    assert "own machine account, used from an address that is not this PC's" in event["detail"]


def test_a_cleartext_sign_in_is_reported_with_or_without_an_address(snap, analyse):
    # A password sign-in over SSH: type 8, and Windows often records no address.
    snap["netLogons"] = [logon("-", ltype="8", process="sshd.exe"),
                         logon("", ltype="8", user="bob", process=None)]
    events = kinds(analyse(snap), "remote-logon")
    assert [e["severity"] for e in events] == ["warning", "warning"]
    by_user = {e["meta"]["user"]: e for e in events}
    assert by_user["alice"]["title"] == "Cleartext sign-in SUCCEEDED as alice"
    assert "NetworkCleartext logon through sshd.exe on this PC" in by_user["alice"]["detail"]
    assert "through an unnamed program" in by_user["bob"]["detail"]
    snap["netLogons"] = [logon(PEER, ltype="8")]
    assert has(analyse(snap), "critical", "Remote sign-in SUCCEEDED")
    snap["netLogons"] = [logon("192.168.50.77", ltype="8")]
    event = kinds(analyse(snap), "remote-logon")[0]
    assert event["severity"] == "warning" and "NetworkCleartext logon from" in event["detail"]


def test_network_sign_ins_without_an_address(snap, analyse):
    snap["netLogons"] = [
        logon("-", user="TESTPC$", remoteCaller=True),          # this PC's own account
        logon("-", user="DWM-1", ltype="8"), logon("-", user="umfd-0", remoteCaller=True),
        logon("-", user="alice"),                                # asked for by a local program
        logon("-", user="alice", ltype="10"), logon("-", user="alice", ltype="7"),
    ]
    assert not kinds(analyse(snap), "remote-logon")
    snap["netLogons"] = [logon("-", user="bob", remoteCaller=True, workstation="ELSEWHERE")]
    event = kinds(analyse(snap), "remote-logon")[0]
    assert event["severity"] == "warning" and "ELSEWHERE" in event["detail"]
    assert event["title"] == "Network sign-in SUCCEEDED as bob, source not recorded by Windows"
    snap["netLogons"] = [logon("-", user="bob", remoteCaller=True, workstation="TESTPC"),
                         logon("-", user="bob", remoteCaller=True, workstation="-")]
    assert kinds(analyse(snap), "remote-logon")[0]["severity"] == "info"
    snap["netLogons"] = [logon("-", user="bob", remoteCaller=True)]
    assert "workstation name" not in kinds(analyse(snap), "remote-logon")[0]["detail"]


def test_an_unlock_from_another_address_is_reported(snap, analyse):
    snap["netLogons"] = [logon("192.168.50.77", ltype="7")]
    event = kinds(analyse(snap), "remote-logon")[0]
    assert event["severity"] == "warning" and "Unlock logon from 192.168.50.77" in event["detail"]


# ============================================== F. trust that hid too much
def test_trust_does_not_silence_a_burst_of_failures(snap, analyse):
    core.save_allowlist({"ips": [PEER], "users": []})
    snap["failedLogons"] = [failure(PEER, time=ago(n)) for n in range(1, 9)]
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "warning"                   # told, but not as an intruder
    assert event["title"] == f"8 failed sign-in attempts from trusted address {PEER}"
    assert "8 times in the last hour" in event["detail"]
    # five spread over a day are the typos trust is for
    snap["failedLogons"] = [failure(PEER, time=ago(200 * n)) for n in range(1, 7)]
    assert not kinds(analyse(snap), "failed-logon")


def test_trusted_addresses_still_count_towards_guessing_from_many_sources(snap, analyse):
    sources = ["192.168.50.71", "192.168.50.72", "192.168.50.73"]
    core.save_allowlist({"ips": sources, "users": []})
    snap["failedLogons"] = [failure(src) for src in sources]
    events = kinds(analyse(snap), "failed-logon")
    assert [e["meta"]["origin"] for e in events] == ["aggregate"] and events[0]["severity"] == "critical"


def test_a_workstation_name_that_looks_like_a_trusted_address_is_not_trusted(snap, analyse):
    # The caller picks the workstation name. Calling yourself by a trusted
    # address used to switch the rule off.
    core.save_allowlist({"ips": ["10.9.9.9"], "users": []})
    snap["failedLogons"] = [failure(workstation="10.9.9.9")] * 6
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "critical" and event["meta"]["count"] == 6


def test_a_trusted_account_is_trusted_from_where_it_has_been(snap):
    core.save_allowlist({"ips": [], "users": ["Alice"]})
    det = Detector(notify=False)
    snap["netLogons"] = [logon("192.168.50.9", id=1)]
    assert not kinds(det.analyse(snap), "remote-logon")     # the sign-in the owner was looking at
    snap["netLogons"].append(logon("203.0.113.66", id=2))   # the same password, from somewhere else
    events = kinds(det.analyse(snap), "remote-logon")
    assert len(events) == 1 and events[0].get("new")
    assert events[0]["title"] == "Trusted account alice signed in from a new address"
    assert events[0]["source"] == "203.0.113.66" and events[0]["meta"]["trustedAccount"] is True
    assert "remembered from now on" in events[0]["detail"]
    again = kinds(det.analyse(snap), "remote-logon")
    assert len(again) == 1 and "new" not in again[0]         # stays on the page, alerts once
    # after a restart the address is one the account has used before
    assert not kinds(Detector(notify=False).analyse(snap), "remote-logon")
    # and the trusted list itself is exactly what was saved
    assert core.load_allowlist()["users"] == ["Alice"] and core.load_allowlist()["ips"] == []
    assert set(core.load_allowlist()) == {"ips", "users", "vpns", "note"}


def test_a_new_address_stops_being_shown_after_a_while(snap):
    core.save_allowlist({"ips": [], "users": ["alice"]})
    det = Detector(notify=False)
    snap["netLogons"] = [logon("192.168.50.9")]
    det.analyse(snap)
    snap["netLogons"].append(logon("192.168.50.10"))
    assert kinds(det.analyse(snap), "remote-logon")
    det.NEW_SOURCE_SHOWN = -1.0
    det.analyse(snap)                                        # shown once more, then let go
    assert not kinds(det.analyse(snap), "remote-logon")


def test_trusting_an_account_does_not_cover_remote_desktop(snap, analyse):
    core.save_allowlist({"ips": [], "users": ["alice"]})
    snap["netLogons"] = [logon("192.168.50.9", ltype="10"), logon("192.168.50.9", ltype="3")]
    events = kinds(analyse(snap), "remote-logon")
    assert len(events) == 1 and events[0]["severity"] == "critical"
    assert events[0]["title"] == "Remote sign-in SUCCEEDED as alice"
    assert "does not cover Remote Desktop" in events[0]["detail"]
    snap["netLogons"] = [logon("127.0.0.1", ltype="10")]
    assert "does not cover Remote Desktop" in kinds(analyse(snap), "remote-logon")[0]["detail"]


def test_a_trusted_address_still_silences_its_own_sign_ins(snap, analyse):
    core.save_allowlist({"ips": ["192.168.50.9"], "users": []})
    snap["netLogons"] = [logon("192.168.50.9", ltype="10"), logon("192.168.50.9")]
    snap["tcp"] = [listen(3389, local=LAN_IP), conn(LAN_IP, 3389, "192.168.50.9")]
    assert not kinds(analyse(snap), "remote-logon") and not kinds(analyse(snap), "inbound")


def test_a_trusted_account_opening_a_share_from_a_new_address_is_reported(snap):
    core.save_allowlist({"ips": [], "users": ["PC\\bob"]})
    det = Detector(notify=False)
    snap["smbSessions"] = [{"clientIp": "192.168.50.9", "clientUser": "PC\\bob"}]
    assert not kinds(det.analyse(snap), "smb-session")
    snap["smbSessions"].append({"clientIp": "192.168.50.99", "clientUser": "pc\\BOB"})
    events = kinds(det.analyse(snap), "smb-session")
    assert len(events) == 1 and events[0]["source"] == "192.168.50.99"
    assert "this one is new" in events[0]["detail"]
    assert not kinds(Detector(notify=False).analyse(snap), "smb-session")


def test_addresses_are_forgotten_with_the_trust_and_the_file_is_tolerant(snap, analyse):
    path = core.DATA / "trusted_sources.json"
    core.save_allowlist({"ips": [], "users": ["alice", "bob"]})
    snap["netLogons"] = [logon("192.168.50.9"), logon("192.168.50.9", user="bob")]
    analyse(snap)
    assert set(threat.KnownSources().accounts) == {"alice", "bob"}
    core.save_allowlist({"ips": [], "users": ["alice"]})
    analyse(snap)
    assert set(threat.KnownSources().accounts) == {"alice"}  # bob would start afresh
    for junk in ("{broken", '["a list"]', '{"accounts": []}',
                 '{"accounts": {"alice": "not a list", "bob": [1, "192.168.50.9"]}}'):
        path.write_text(junk, encoding="utf-8")
        assert threat.KnownSources().accounts in ({}, {"bob": ["192.168.50.9"]})
    known = threat.KnownSources()
    for n in range(known.MAX_PER_ACCOUNT + 5):
        known.learn("alice", f"192.168.60.{n}")
    known.learn("alice", "192.168.60.5")                     # already there: no change
    assert len(known.accounts["alice"]) == known.MAX_PER_ACCOUNT


def test_an_unwritable_trusted_addresses_file_is_reported_not_fatal(snap, analyse, monkeypatch):
    core.save_allowlist({"ips": [], "users": ["alice"]})
    snap["netLogons"] = [logon("192.168.50.9")]
    monkeypatch.setattr(core, "_storage_problems", {})

    def refuse(path, text):
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(core, "_atomic_write", refuse)
    analyse(snap)                                            # must not raise
    assert "cannot write the trusted-addresses file" in core.storage_error()


# ===================================== G. "blocked" said about an open port
def fw_snap(snap, **keys):
    snap.update({"firewallAllowPorts": [], "firewallAllowPrograms": [], "firewallAllowOther": [],
                 "firewallUnclassified": [], "firewallOwnedProfiles": []})
    snap.update(keys)
    return snap


SSHD = "C:\\Program Files\\OpenSSH\\sshd.exe"
SVCHOST = "C:\\Windows\\System32\\svchost.exe"


def program_rule(program, **extra):
    return dict({"program": program, "profiles": ["Public"], "rule": "Allow access", "protocol": "TCP",
                 "remoteAddresses": ["Any"]}, **extra)


def test_a_rule_that_allows_the_listeners_program_means_open(snap):
    # What the "Allow access" prompt creates: a program, any port. It used to
    # produce no row at all, and the port read "blocked, no peer can reach it".
    fw_snap(snap, firewallAllowPrograms=[program_rule(SSHD.upper())])
    reach = threat.port_reachable
    verdict, why = reach(22, {"Public"}, snap, {"path": SSHD})
    assert verdict == "open" and why == 'Public: "Allow access" allows the program that owns the listener'
    scoped = fw_snap(snap, firewallAllowPrograms=[program_rule(SSHD, remoteAddresses=["192.168.50.9"])])
    assert reach(22, {"Public"}, scoped, {"path": SSHD})[1].endswith("(only from 192.168.50.9)")
    # another program's rule does not open this listener
    assert reach(22, {"Public"}, snap, {"path": "C:\\Tools\\other.exe"})[0] == "blocked"
    # a rule on another profile does not either
    assert reach(22, {"Public"}, fw_snap(snap, firewallAllowPrograms=[
        program_rule(SSHD, profiles=["Private"])]), {"path": SSHD})[0] == "blocked"


def test_never_blocked_when_the_listeners_program_is_unknown(snap):
    fw_snap(snap, firewallAllowPrograms=[program_rule(SSHD)])
    for listener in (None, {}, {"path": None}, {"path": ""}):
        verdict, why = threat.port_reachable(22, {"Public"}, snap, listener)
        assert verdict == "unknown", listener
        assert "could not be identified" in why and "blocks inbound by default, but" in why


def test_a_rule_for_one_service_inside_svchost_is_unconfirmed(snap):
    fw_snap(snap, firewallAllowPrograms=[program_rule(SVCHOST, service="TermService")])
    verdict, why = threat.port_reachable(3389, {"Public"}, snap, {"path": SVCHOST.lower()})
    assert verdict == "unknown" and "does not say which service owns the listener" in why
    # the same rule with no service named is the whole program
    fw_snap(snap, firewallAllowPrograms=[program_rule(SVCHOST, service="Any")])
    assert threat.port_reachable(3389, {"Public"}, snap, {"path": SVCHOST})[0] == "open"
    # the collector does not read the service at all: svchost is then never "open" by program
    fw_snap(snap, firewallAllowPrograms=[program_rule(SVCHOST)])
    assert threat.port_reachable(3389, {"Public"}, snap, {"path": SVCHOST})[0] == "unknown"


def test_rules_confined_to_one_app_open_nothing_for_an_ordinary_program(snap):
    # Store apps get rules that read "any program, any port". They are not wide open.
    fw_snap(snap, firewallOwnedProfiles=["Public"])
    reach = threat.port_reachable
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"
    for listener in (None, {"path": "C:\\Program Files\\WindowsApps\\Some.App_1.0\\app.exe"}):
        verdict, why = reach(22, {"Public"}, snap, listener)
        assert verdict == "unknown" and "open every port for single apps" in why
    fw_snap(snap, firewallOwnedProfiles=["Private"])
    assert reach(22, {"Public"}, snap)[0] == "blocked"


def test_wide_port_ranges_and_catch_all_rules_open_the_port(snap):
    fw_snap(snap, firewallAllowPorts=[{"lo": 1024, "hi": 65535, "profiles": ["Public"], "rule": "wide"}])
    assert threat.port_reachable(3389, {"Public"}, snap) == ("open", 'Public: allowed by "wide"')
    assert threat.port_reachable(445, {"Public"}, snap)[0] == "blocked"   # outside the range
    fw_snap(snap, firewallAllowPorts=[{"lo": 0, "hi": 65535, "profiles": ["Any"], "rule": None}])
    assert threat.port_reachable(445, {"Public"}, snap) == ("open", 'Public: allowed by "unnamed rule"')
    fw_snap(snap, firewallAllowPorts=[{"lo": "x", "hi": 9, "profiles": ["Public"]},
                                      {"lo": 5, "hi": None, "profiles": ["Public"]}])
    assert threat.port_reachable(7, {"Public"}, snap)[0] == "blocked"     # junk rows match nothing


def test_a_port_rule_for_one_program_follows_the_program(snap):
    rule = {"port": 22, "lo": 22, "hi": 22, "profiles": ["Public"], "rule": "OpenSSH", "program": SSHD}
    fw_snap(snap, firewallAllowPorts=[rule])
    reach = threat.port_reachable
    assert reach(22, {"Public"}, snap, {"path": SSHD}) == ("open", 'Public: allowed by "OpenSSH"')
    assert reach(22, {"Public"}, snap, {"path": "C:\\Tools\\nc.exe"})[0] == "blocked"
    verdict, why = reach(22, {"Public"}, snap)
    assert verdict == "unknown" and 'opens this port for one program' in why
    # confined to one Store app or user
    fw_snap(snap, firewallAllowPorts=[dict(rule, program="", owned=True)])
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"
    assert reach(22, {"Public"}, snap)[0] == "unknown"
    store_app = {"path": "C:\\Program Files\\WindowsApps\\Some.App_1.0\\app.exe"}
    verdict, why = reach(22, {"Public"}, snap, store_app)
    assert verdict == "unknown" and "opens this port for one app" in why


def test_keyword_ports_and_unread_rules_are_never_called_blocked(snap):
    reach = threat.port_reachable
    fw_snap(snap, firewallAllowOther=[{"keyword": "RPC", "program": SVCHOST, "profiles": ["Public"],
                                       "rule": "Remote admin (RPC)"}])
    verdict, why = reach(135, {"Public"}, snap, {"path": SVCHOST})
    assert verdict == "unknown" and 'opens ports chosen at run time (RPC)' in why
    assert reach(135, {"Public"}, snap)[0] == "unknown"                   # owner unknown: same
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"    # a different program's rule
    fw_snap(snap, firewallAllowOther=[{"keyword": None, "profiles": ["Domain"], "rule": "elsewhere"}])
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"    # another profile

    fw_snap(snap, firewallUnclassified=[{"rule": "odd rule", "profiles": ["Any"]}])
    verdict, why = reach(22, {"Public"}, snap, {"path": SSHD})
    assert verdict == "unknown" and 'the rule "odd rule" could not be read' in why
    fw_snap(snap, firewallUnclassified=[{"rule": "odd rule", "profiles": ["Private"]}])
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"


def test_many_reasons_for_doubt_are_shortened(snap):
    fw_snap(snap, firewallUnclassified=[{"rule": f"rule {n}", "profiles": ["Public"]} for n in range(6)]
            + [{"rule": "rule 0", "profiles": ["Public"]}])
    verdict, why = threat.port_reachable(22, {"Public"}, snap, {"path": SSHD})
    assert verdict == "unknown" and why.count("could not be read") == 3 and why.endswith("; …")


def test_exposure_uses_the_program_that_owns_the_listener(snap, analyse):
    fw_snap(snap, firewallAllowPrograms=[program_rule(SSHD)])
    snap["tcp"] = [listen(22, proc="sshd", path=SSHD)]
    event = kinds(analyse(snap), "exposure")[0]
    assert event["severity"] == "warning" and event["title"] == "SSH is reachable over ZeroTier"
    snap["tcp"] = [listen(22, proc="sshd")]                 # program not readable
    event = kinds(analyse(snap), "exposure")[0]
    assert event["severity"] == "info" and "unconfirmed" in event["detail"]
    assert "firewall blocks it" not in event["title"]


# ======================================== H. doors other than ZeroTier
TAILSCALE = {"name": "Tailscale", "description": "Tailscale Tunnel", "status": "Up", "ifIndex": 31,
             "ips": ["100.101.102.103", "fe80::99"], "defaultRoute": False}
ETHERNET = {"name": "Ethernet", "description": "Generic Gigabit Ethernet Adapter", "status": "Up",
            "ifIndex": 12, "ips": [LAN_IP, "2001:db8:1:2::20"], "defaultRoute": True}
ZT_ADAPTER = {"name": f"ZeroTier One [{NWID}]", "description": "ZeroTier Virtual Port",
              "status": "Up", "ifIndex": 77, "ips": [ZT_IP], "defaultRoute": False}


def test_remote_desktop_reached_over_the_local_network_is_reported(snap, analyse):
    # Rule 1 only looked at ZeroTier addresses: this raised nothing at all.
    snap["tcp"] = [listen(3389, local="0.0.0.0"), conn(LAN_IP, 3389, "192.168.50.77", proc="svchost")]
    event = kinds(analyse(snap), "inbound")[0]
    assert event["severity"] == "warning" and event["title"] == "LAN host connected to RDP"
    assert event["detail"] == (f"192.168.50.77 is connected to your RDP on address {LAN_IP} "
                               "(process: svchost)")
    assert event["source"] == "192.168.50.77" and event["meta"]["via"] == "lan"


def test_a_sensitive_port_reached_from_the_internet_is_critical(snap, analyse):
    snap["tcp"] = [listen(22, local="0.0.0.0"), conn(LAN_IP, 22, "203.0.113.9")]
    event = kinds(analyse(snap), "inbound")[0]
    assert event["severity"] == "critical" and event["title"] == "Internet host connected to SSH"


def test_ipv6_neighbours_are_neighbours_even_with_public_addresses(snap, analyse):
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER]
    snap["localIps"].append("2001:db8:1:2::20")
    snap["tcp"] = [listen(445, local="::"),
                   conn("2001:db8:1:2::20", 445, "2001:db8:1:2::77"),      # same /64
                   conn("2001:db8:1:2::20", 445, "2001:db8:9:9::1"),       # somewhere else
                   conn("2001:db8:1:2::20", 445, "fe80::5")]
    found = {e["source"]: e["severity"] for e in kinds(analyse(snap), "inbound")}
    assert found == {"2001:db8:1:2::77": "warning", "2001:db8:9:9::1": "critical", "fe80::5": "warning"}
    assert threat._beyond_lan("not an address", set()) is False
    assert threat._beyond_lan("2001:db8::1", {"junk", LAN_IP}) is True


def test_ordinary_ports_from_the_local_network_stay_out_of_the_findings(snap, analyse):
    snap["tcp"] = [listen(p, local="0.0.0.0") for p in (8080, 8888, 7680, 5357, 3389)] + [
        conn(LAN_IP, 8080, "192.168.50.77"),                # a web page somebody opened
        conn(LAN_IP, 8888, "192.168.50.77"),                # named, but still a dev server
        conn(LAN_IP, 7680, "192.168.50.78"),                # Delivery Optimization
        conn(LAN_IP, 5357, "192.168.50.79"),                # device discovery
        conn(LAN_IP, 52000, "192.168.50.80", rport=3389),   # outbound: this PC opened it
    ]
    assert not kinds(analyse(snap), "inbound") and not kinds(analyse(snap), "zt-inbound")


def test_windows_own_chatter_is_not_a_peer_reaching_in_over_zerotier(snap, analyse):
    snap["tcp"] = [listen(7680), conn(ZT_IP, 7680, PEER, onZt=True)]
    assert not kinds(analyse(snap), "zt-inbound")


def test_named_dev_ports_are_not_graded_like_remote_desktop(snap, analyse):
    snap["tcp"] = [listen(8888), listen(2375), conn(ZT_IP, 8888, PEER, onZt=True),
                   conn(ZT_IP, 2375, "10.10.10.56", onZt=True)]
    found = {e["meta"]["port"]: e for e in kinds(analyse(snap), "zt-inbound")}
    assert found[8888]["severity"] == "warning"
    assert found[8888]["title"] == "ZeroTier peer connected to Jupyter / dev server"
    assert found[2375]["severity"] == "critical"
    assert found[2375]["title"] == "ZeroTier peer connected to Docker API (unencrypted)"


def test_a_connection_arriving_over_another_vpn_is_reported(snap, analyse):
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER, TAILSCALE]
    snap["localIps"] += ["100.101.102.103"]
    snap["tcp"] = [listen(22, local="0.0.0.0"), listen(8080, local="0.0.0.0"),
                   conn("100.101.102.103", 22, "100.90.1.2", proc="sshd"),
                   conn("100.101.102.103", 8080, "100.90.1.3")]
    found = {e["meta"]["port"]: e for e in kinds(analyse(snap), "inbound")}
    assert found[22]["severity"] == "critical" and found[22]["title"] == "VPN peer connected to SSH"
    assert "on Tailscale address 100.101.102.103 (process: sshd)" in found[22]["detail"]
    assert found[8080]["severity"] == "warning" and found[8080]["meta"]["via"] == "vpn"


def test_marking_a_vpn_as_expected_does_not_silence_what_arrives_over_it(snap, analyse):
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER, TAILSCALE]
    snap["tcp"] = [listen(3389, local="0.0.0.0"), conn("100.101.102.103", 3389, "100.90.1.2")]
    core.save_allowlist({"ips": [], "users": [], "vpns": ["tailscale"]})
    events = analyse(snap)
    assert not kinds(events, "other-vpn")                   # the "there is a VPN" note is quiet
    assert has(events, "critical", "VPN peer connected to RDP")


def test_virtual_machine_switches_are_not_the_network(snap, analyse):
    # WSL or a container talking to a database on the host is the owner's own software.
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER,
                           {"name": "vEthernet (WSL)", "description": "Hyper-V Virtual Ethernet Adapter",
                            "status": "Up", "ifIndex": 40, "ips": ["172.20.0.1"]}]
    snap["tcp"] = [listen(5432, local="0.0.0.0"), conn("172.20.0.1", 5432, "172.20.5.9")]
    assert not kinds(analyse(snap), "inbound")


def test_a_connection_to_a_port_nothing_listens_on_is_a_bind_shell(snap, analyse):
    # A listener that accepts one connection and closes leaves an established
    # connection on a low local port with no listener: "outbound" by the old test.
    snap["tcp"] = [conn(ZT_IP, 4444, PEER, rport=51515, onZt=True, proc="nc")]
    event = kinds(analyse(snap), "zt-inbound")[0]
    assert event["severity"] == "warning" and event["meta"]["unlistened"] is True
    assert event["title"] == "ZeroTier peer connected to port 4444, which nothing listens on"
    assert "accepted this one and then stopped listening" in event["detail"]
    # over the local network that shape is too common to mean anything
    snap["tcp"] = [conn(LAN_IP, 4444, "192.168.50.77", rport=51515)]
    assert not kinds(analyse(snap), "inbound")


def test_what_is_not_a_bind_shell(snap, analyse):
    for row in (conn(ZT_IP, 52044, PEER, rport=22, onZt=True),        # an SSH session this PC opened
                conn(ZT_IP, 4444, PEER, rport=443, onZt=True),        # a low port to a low port
                conn(ZT_IP, 0, PEER, rport=51000, onZt=True),
                conn(ZT_IP, None, PEER, rport=51000, onZt=True)):
        snap["tcp"] = [row]
        assert not kinds(analyse(snap), "zt-inbound"), row
    # a PC told to hand out temporary ports from 1025 up
    snap["tcp"] = [conn(ZT_IP, 4444, PEER, rport=51515, onZt=True)]
    snap["dynamicPortStart"] = 1025
    assert not kinds(analyse(snap), "zt-inbound")
    for junk in (True, "49152", 80, 70000, None):
        assert threat.dynamic_port_start({"dynamicPortStart": junk}) == 49152


def test_a_service_that_restarts_is_not_a_bind_shell(snap):
    det = Detector(notify=False)
    row = conn(ZT_IP, 8080, PEER, rport=51515, onZt=True)
    snap["tcp"] = [listen(8080), row]
    assert kinds(det.analyse(snap), "zt-inbound")[0]["meta"]["unlistened"] is False
    snap["tcp"] = [row]                                     # listener gone for a pass
    event = kinds(det.analyse(snap), "zt-inbound")[0]
    assert event["meta"]["unlistened"] is False and event["title"] == "ZeroTier peer connected to port 8080"
    det.LISTEN_MEMORY_PASSES = 0                            # long gone: no longer vouched for
    det.analyse(snap)
    assert kinds(det.analyse(snap), "zt-inbound")[0]["meta"]["unlistened"] is True


def test_connections_are_classed_by_the_address_they_arrived_on(snap):
    from ztmon import vpn
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER, TAILSCALE,
                           {"name": "Office VPN", "description": "", "status": "Up", "ips": ["10.99.0.2"]},
                           {"name": "X", "description": "WAN Miniport (IKEv2)", "status": "Up",
                            "ips": ["10.98.0.2"]},
                           {"name": "Y", "description": "Some VPN Adapter", "status": "Up", "ips": "10.97.0.2"},
                           {"name": "Z", "description": "VMware Virtual Ethernet", "status": "Up",
                            "ips": ["192.168.200.1", 7, "junk", "127.0.0.5", "0.0.0.0"]}]
    snap["vpnConnections"] = [{"name": "Office VPN", "status": "Connected"}, {"name": ""}]
    snap["localIps"].append("192.168.60.60")                # an address no adapter accounts for
    classes = vpn.interface_classes(snap)
    assert classes[ZT_IP] == {"class": "zt", "product": "ZeroTier"}
    assert classes["100.101.102.103"] == {"class": "vpn", "product": "Tailscale"}
    assert classes["fe80::99"]["class"] == "vpn"            # link-local addresses are placed too
    assert classes["10.99.0.2"]["product"] == "Windows built-in VPN"
    assert classes["10.98.0.2"]["class"] == "vpn" and classes["10.97.0.2"]["product"] == "Unknown VPN adapter"
    assert classes["192.168.200.1"] == {"class": "virtual", "product": None}
    assert classes[LAN_IP]["class"] == "lan" and classes["192.168.60.60"]["class"] == "lan"
    assert "127.0.0.5" not in classes and "0.0.0.0" not in classes and "127.0.0.1" not in classes
    assert vpn.interface_classes("not a snapshot") == {}

    how = threat.classify_connection
    assert how(conn("198.51.100.1", 80, PEER), {80}, classes)["via"] == "other"
    assert how(conn("198.51.100.1", 80, PEER, onZt=True), {80}, classes)["via"] == "zt"
    assert how(conn(LAN_IP, 80, PEER), set(), classes) == {
        "via": "lan", "product": None, "direction": "outbound", "unlistened": False}


# ===================================================== I. the port table
def test_an_open_docker_api_is_an_exposure(snap, analyse):
    snap["tcp"] = [listen(2375, local="0.0.0.0", proc="dockerd")]
    snap["firewallAllowPorts"] = [{"port": 2375, "profiles": ["Public"], "rule": "Docker"}]
    event = kinds(analyse(snap), "exposure")[0]
    assert event["severity"] == "warning"
    assert event["title"] == "Docker API (unencrypted) is reachable over ZeroTier"


def test_the_port_table_names_remote_control_and_admin_services():
    ports = threat.SENSITIVE_PORTS
    for port in (135, 2179, 47001, 5901, 5910, 5800, 21, 23, 2375, 2376, 4000, 5938, 7070,
                 21115, 21119, 47984, 48010, 9200, 11211, 1521, 11434, 8888, 3389, 445, 22):
        assert ports.get(port), port
    assert ports[5905] == "VNC" and ports[21117] == "RustDesk"
    assert set(ports) > threat.LESSER_PORTS and not threat.LESSER_PORTS & threat.CONTROL_PORTS
    assert {3389, 22, 445, 2375, 135} <= threat.CONTROL_PORTS
    assert not threat.CHATTER_PORTS & set(ports)
    assert all(name.isascii() and len(name) < 40 for name in ports.values())


# ============================================= J. burying the alert history
def test_a_flood_of_notes_is_one_line_in_the_history(snap, analyse):
    # one failed sign-in from this PC's own address per account name: all notes
    snap["localIps"] += [f"192.168.70.{n}" for n in range(1, 41)]
    snap["failedLogons"] = [failure(f"192.168.70.{n}") for n in range(1, 41)]
    snap["netLogons"] = [logon(PEER)]
    events = analyse(snap)
    assert len(has(events, "info", "self-originated")) == 40             # all on the page
    history = core.read_events()
    assert [e["kind"] for e in history if e["severity"] == "info"] == ["summary"]
    summary = next(e for e in history if e["kind"] == "summary")
    assert summary["title"] == "40 new notes in one pass" and "40 failed-logon" in summary["detail"]
    assert summary["meta"] == {"count": 40, "kinds": {"failed-logon": 40}}
    assert [e["title"] for e in history if e["severity"] == "critical"] == [
        "Remote sign-in SUCCEEDED as alice"]


def test_a_few_notes_are_still_kept_one_by_one(snap, analyse):
    snap["localIps"] += ["192.168.70.1", "192.168.70.2"]
    snap["failedLogons"] = [failure("192.168.70.1"), failure("192.168.70.2")]
    analyse(snap)
    assert sorted(e["kind"] for e in core.read_events()) == ["failed-logon", "failed-logon"]


def test_a_name_that_cannot_be_written_does_not_stop_the_pass(snap, analyse):
    snap["failedLogons"] = [failure(PEER, user="bob" + LONE_SURROGATE + BIDI + "x")] * 2
    events = analyse(snap)                                   # the real append_event, unpatched
    event = kinds(events, "failed-logon")[0]
    assert event.get("new") and "bobx" in event["detail"]
    assert core.read_events()[0]["key"] == event["key"]


def test_a_history_that_fails_in_an_unexpected_way_does_not_stop_the_pass(snap, monkeypatch):
    seen = []

    def broken(event):
        seen.append(event["kind"])
        raise ValueError("not serialisable")

    monkeypatch.setattr(threat, "append_event", broken)
    snap["netLogons"] = [logon(PEER)]
    det = Detector(notify=False)
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")
    assert det.health("blind", {"failedPasses": 3})["kind"] == "sentinel-blind"
    assert seen == ["remote-logon", "sentinel-blind"]


# ============================================== B/K. what limits the view
def test_a_flood_of_connections_is_reported_with_who_holds_them(snap, analyse):
    snap.update(tcpFlood=True, tcpTotal=9000, tcpRemoteCounts=[
        {"remote": "203.0.113.50", "count": 6000}, {"remote": LAN_IP, "count": 2500},
        {"remote": "203.0.113.51", "count": 300}, {"remote": "", "count": 5},
        {"remote": "203.0.113.52", "count": "many"}, {"remote": "203.0.113.53", "count": True}])
    event = kinds(analyse(snap), "conn-flood")[0]
    assert event["severity"] == "critical"
    assert event["title"] == "Connection flood: 9000 TCP connections on this PC"
    assert "Most are with 203.0.113.50 (6000), 203.0.113.51 (300)" in event["detail"]
    assert LAN_IP not in event["detail"] and event["source"] is None
    assert event["meta"] == {"count": 9000, "remotes": 2, "topCount": 6000}


def test_many_connections_spread_thin_are_a_warning(snap, analyse):
    snap.update(tcpFlood=True, tcpTotal=6000,
                tcpRemoteCounts=[{"remote": f"203.0.113.{n}", "count": 40} for n in range(1, 21)])
    assert kinds(analyse(snap), "conn-flood")[0]["severity"] == "warning"
    snap.update(tcpFlood=True, tcpTotal="?", tcpRemoteCounts=[])
    event = kinds(analyse(snap), "conn-flood")[0]
    assert event["severity"] == "warning" and "Most are with" not in event["detail"]
    snap["tcpFlood"] = "yes"                                # only a real flag counts
    assert not kinds(analyse(snap), "conn-flood")


def test_a_sign_in_query_that_came_back_full_is_said_so(snap, analyse):
    snap["logonEventsCapped"] = {"failed": True, "succeeded": True, "cap": 400}
    found = {e["meta"]["which"]: e for e in kinds(analyse(snap), "log-limit")}
    assert found["failed"]["severity"] == "warning" and "at least 400 failed sign-ins" in found["failed"]["detail"]
    assert found["failed"]["title"] == "More failed sign-ins than could be read"
    assert found["succeeded"]["severity"] == "info"
    snap["logonEventsCapped"] = {"failed": False, "succeeded": False, "cap": 400}
    assert not kinds(analyse(snap), "log-limit")
    snap["logonEventsCapped"] = "yes"
    assert not kinds(analyse(snap), "log-limit")


def test_windows_not_recording_sign_ins_is_a_warning(snap, analyse):
    snap["auditPolicy"] = {"logonSuccess": True, "logonFailure": False}
    event = kinds(analyse(snap), "audit-policy")[0]
    assert event["severity"] == "warning" and event["title"] == "Windows is not recording failed sign-ins"
    assert "does not mean nobody tried" in event["detail"]
    snap["auditPolicy"] = {"logonSuccess": False, "logonFailure": False}
    assert kinds(analyse(snap), "audit-policy")[0]["title"] == (
        "Windows is not recording failed or successful sign-ins")
    for fine in ({"logonSuccess": True, "logonFailure": True},
                 {"logonSuccess": None, "logonFailure": None},   # a language the collector cannot read
                 None, "off"):
        snap["auditPolicy"] = fine
        assert not kinds(analyse(snap), "audit-policy")


def test_a_port_forwarder_is_reported(snap, analyse):
    snap["portProxies"] = [
        {"listen": "0.0.0.0", "lport": 13389, "connect": "127.0.0.1", "cport": 3389},
        {"listen": "*", "lport": 8022, "connect": "192.168.50.77", "cport": 22},
        {"listen": ZT_IP, "lport": 9000, "connect": None, "cport": 9000},
        {"listen": "127.0.0.1", "lport": 7000, "connect": "192.168.50.77", "cport": 80},
    ]
    found = {e["meta"]["port"]: e for e in kinds(analyse(snap), "port-proxy")}
    assert set(found) == {13389, 8022, 9000}                # the loopback one reaches nobody else
    assert found[13389]["severity"] == "warning"
    assert found[13389]["title"] == "Port forwarder on port 13389 leads to 127.0.0.1:3389"
    assert "(every address) to 127.0.0.1 port 3389, this PC's RDP" in found[13389]["detail"]
    assert found[13389]["meta"]["targetIsThisPc"] is True and found[13389]["meta"]["service"] == "RDP"
    assert found[8022]["meta"]["service"] is None and "this PC's" not in found[8022]["detail"]
    assert f"({ZT_IP}) to ? port 9000" in found[9000]["detail"]


def test_odd_rows_do_not_upset_the_rules(snap, analyse):
    # a listener row without a port, and unrecorded failures that are all old
    snap["tcp"] = [{"state": "Listen", "local": ZT_IP, "lport": None, "proc": "x"}]
    snap["failedLogons"] = [failure(workstation="ELSEWHERE", time=ago(300))] * 3
    events = analyse(snap)
    assert [e["meta"]["origin"] for e in kinds(events, "failed-logon")] == ["unrecorded"]


def test_only_a_browser_asking_the_way_browsers_do_gets_the_calm_note(snap, analyse):
    # named chrome.exe, but not asking through LogonUser as the browsers do
    snap["failedLogons"] = [browser_check(process="chrome.exe", logonProcess="User32")]
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["meta"]["origin"] == "program"
    assert "asked Windows to check a password" in event["detail"]
    assert "out of date" not in event["detail"]          # guessing is not played down
