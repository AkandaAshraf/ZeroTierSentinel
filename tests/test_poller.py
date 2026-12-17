"""Poller resilience around slow and failed collector passes.

The regression this guards took both dashboards down: an audit pass is slow,
and the poller used to retry it on every pass until it had succeeded once. A
single timeout meant the flag never got set, so every pass stayed an audit
pass, every one timed out, and the dashboard served nothing at all - a
permanent failure from one slow minute.
"""
import time

from ztmon import core

GOOD = {"ok": True, "ts": "T1", "host": "PC", "firewallAllowPorts": [{"port": 1}],
        "firewallWideAllows": [{"rule": "r"}], "firewallRulesScanned": True}


def run_poller(monkeypatch, fake, **kwargs):
    monkeypatch.setattr(core, "run_collector", fake)
    poller = core.Poller(firewall_rules_every=5, **kwargs)
    monkeypatch.setattr(poller._stop, "wait", lambda _t: time.sleep(0.01))
    poller.start()
    time.sleep(0.6)
    poller.stop()
    time.sleep(0.1)
    return poller


def test_failed_passes_keep_the_last_good_snapshot(monkeypatch):
    calls = []

    def fake(lookback_minutes=0, include_firewall_rules=False, **_kw):
        calls.append(include_firewall_rules)
        if len(calls) in (2, 3):
            return {"ok": False, "fatal": "collector timed out after 90s", "errors": {}}
        return dict(GOOD)

    poller = run_poller(monkeypatch, fake)
    snap = poller.snapshot
    assert len(calls) > 6
    assert sum(1 for c in calls if c) < len(calls) / 2, "audits must be spaced out"
    assert snap["ok"] is True
    assert snap["firewallWideAllows"] == [{"rule": "r"}], "audit result is carried forward"


def test_a_crashing_pass_does_not_kill_the_loop(monkeypatch):
    calls = []

    def fake(**_kw):
        calls.append(1)
        if len(calls) % 2:
            raise RuntimeError("boom")
        return dict(GOOD)

    poller = run_poller(monkeypatch, fake)
    assert len(calls) > 6, "the loop must survive an exception"
    assert poller.snapshot["ok"] is True


def test_a_crashing_detector_is_reported_not_fatal(monkeypatch):
    def explode(_snap):
        raise ValueError("detector bug")

    poller = run_poller(monkeypatch, lambda **_kw: dict(GOOD), on_snapshot=explode)
    assert "detector" in poller.snapshot["errors"]


def test_start_is_idempotent_and_stop_ends_the_thread(monkeypatch):
    monkeypatch.setattr(core, "run_collector", lambda **_kw: dict(GOOD))
    poller = core.Poller(firewall_rules_every=0)
    monkeypatch.setattr(poller._stop, "wait", lambda _t: time.sleep(0.01))
    assert poller.snapshot["ok"] is False and "starting" in poller.snapshot["fatal"]
    poller.start()
    first = poller._thread
    poller.start()                                           # a second start does nothing
    assert poller._thread is first
    time.sleep(0.2)
    poller.stop()
    first.join(timeout=2)
    assert not first.is_alive() and poller.snapshot["pollCount"] > 0


def test_firewall_audit_can_be_switched_off(monkeypatch):
    asked = []

    def fake(include_firewall_rules=False, **_kw):
        asked.append(include_firewall_rules)
        return {"ok": True}

    monkeypatch.setattr(core, "run_collector", fake)
    poller = core.Poller(firewall_rules_every=0)
    for _ in range(4):
        poller._pass()
    assert asked == [False] * 4 and "firewallRulesScanned" not in poller.snapshot


def test_first_snapshot_failure_is_served_as_is(monkeypatch):
    monkeypatch.setattr(core, "run_collector",
                        lambda **_kw: {"ok": False, "fatal": "no powershell", "errors": {}})
    poller = core.Poller(firewall_rules_every=0)
    poller._pass()
    snap = poller.snapshot
    assert snap["ok"] is False and snap["fatal"] == "no powershell" and not snap.get("stale")
    assert isinstance(snap["pollDurationMs"], int) and snap["pollCount"] == 1


def test_rules_are_read_again_on_the_next_pass_when_asked(monkeypatch):
    asked = []

    def collect(**kwargs):
        asked.append(kwargs["include_firewall_rules"])
        return {"ok": True, "errors": {}, "firewallRulesScanned": kwargs["include_firewall_rules"]}
    monkeypatch.setattr(core, "run_collector", collect)
    poller = core.Poller(firewall_rules_every=90)
    for _ in range(3):
        poller._pass()
    poller.rescan_rules()
    for _ in range(3):
        poller._pass()
    assert asked == [True, False, False, True, False, False]
