"""The Firewall card: reading the inbound Allow rules, and switching one.

Everything except the last test replaces the PowerShell half, so nothing
here touches the real firewall. The last one makes a rule of its own, and
runs only elevated (as it does in CI).
"""
import ctypes
import json
import subprocess
import threading
import time
import uuid

import pytest

from ztmon import core
from ztmon import firewall as fw


def rule(name="Demo-In", display="Demo rule", **extra):
    row = {"name": name, "displayName": display, "group": "", "groupId": "", "enabled": True,
           "profile": "Public", "source": "Local", "owned": False, "known": True,
           "protocol": "TCP", "localPorts": ["8080"], "program": "", "remote": ["Any"]}
    row.update(extra)
    return row


class Result:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


@pytest.fixture
def powershell(monkeypatch):
    class Bridge:
        def __init__(self):
            self.calls = []
            self.reply = Result("[]")

        def __call__(self, script, values=None, timeout=30):
            self.calls.append((script, values, timeout))
            if isinstance(self.reply, Exception):
                raise self.reply
            return self.reply

    bridge = Bridge()
    monkeypatch.setattr(fw, "run_powershell", bridge)
    return bridge


@pytest.fixture
def rules(monkeypatch):
    """A firewall in memory: the rules, and every switch made."""
    class Rules:
        def __init__(self):
            self.rows = {}
            self.switched = []
            self.fail = None
            self.reads = 0

        def add(self, row):
            self.rows[row["name"]] = row
            return row

        def read(self, names):
            self.reads += 1
            return [dict(r) for r in self.rows.values() if r["enabled"] or r["name"] in names]

        def switch(self, name, on):
            # the record must already say so before a rule goes off
            if not on:
                assert name in [r["name"] for r in fw.load_record()]
            if self.fail:
                raise fw.FirewallError(self.fail)
            self.switched.append((name, on))
            self.rows[name]["enabled"] = on

    r = Rules()
    monkeypatch.setattr(fw, "_read_rules", r.read)
    monkeypatch.setattr(fw, "_switch_rule", r.switch)
    return r


# ----------------------------------------------------------------- scripts
def test_the_scripts_take_their_values_from_the_environment_only():
    for script in (fw._LIST, fw._PROGRAMS, fw._SWITCH):
        assert "$env:ZTS_" in script or 'GetEnvironmentVariable("ZTS_' in script
        assert "Invoke-Expression" not in script and "iex " not in script.lower()
        # never makes, deletes or touches outbound rules
        for word in ("New-NetFirewallRule", "Remove-NetFirewallRule", "Outbound", "-Action Block"):
            assert word not in script
    assert "-Direction Inbound -Action Allow" in fw._LIST


def test_the_switch_touches_one_inbound_allow_rule_of_this_pcs_own():
    s = fw._SWITCH
    assert "ContainsWildcardCharacters($name)" in s     # -Name takes wildcards
    assert "-PolicyStore PersistentStore -Name $name" in s
    assert "-ceq $name" in s and "$found.Count -ne 1" in s
    assert "'Inbound'" in s and "'Allow'" in s
    assert s.index("'Allow'") < s.index("Set-NetFirewallRule")
    assert s.count("Set-NetFirewallRule") == 1


def test_listing_passes_the_recorded_names_and_reads_the_reply(powershell):
    powershell.reply = Result(json.dumps([rule(), rule("Two-In", "Two")]))
    rows = fw._read_rules(["Old-In", "Other-In"])
    assert [r["name"] for r in rows] == ["Demo-In", "Two-In"]
    script, values, _timeout = powershell.calls[0]
    assert script == fw._LIST and values == {"ZTS_NAMES0": "Old-In\tOther-In"}


@pytest.mark.parametrize("stdout,names", [
    ("", []),
    (json.dumps(rule()), ["Demo-In"]),                       # one rule comes back unwrapped
    (json.dumps([rule(), {"name": ""}, {"name": 5}, "x", rule("bad\nname")]), ["Demo-In"]),
])
def test_listing_keeps_only_well_formed_rules(powershell, stdout, names):
    powershell.reply = Result(stdout)
    assert [r["name"] for r in fw._read_rules([])] == names


@pytest.mark.parametrize("reply,message", [
    (Result("", "Access is denied.", 1), "needs admin rights"),
    (Result("", "At line:1 char:5\n+ junk\nSomething went wrong here", 1), "Something went wrong here"),
    (Result("not json"), "could not be read"),
    (Result('"a string"'), "could not be read"),
    (subprocess.TimeoutExpired("powershell", 1), "timed out"),
])
def test_listing_failures_say_what_went_wrong(powershell, reply, message):
    powershell.reply = reply
    with pytest.raises(fw.FirewallError, match=message):
        fw._read_rules([])


def test_the_switch_passes_the_name_and_direction_as_data(powershell):
    powershell.reply = Result("ok")
    fw._switch_rule('Odd "name"; Remove-Item C:\\', False)
    fw._switch_rule("Demo-In", True)
    assert [c[1] for c in powershell.calls] == [
        {"ZTS_NAME": 'Odd "name"; Remove-Item C:\\', "ZTS_ON": "0"},
        {"ZTS_NAME": "Demo-In", "ZTS_ON": "1"}]
    powershell.reply = Result("", "that is not an inbound Allow rule", 1)
    with pytest.raises(fw.FirewallError, match="not an inbound Allow rule"):
        fw._switch_rule("Demo-In", False)
    powershell.reply = subprocess.TimeoutExpired("powershell", 1)
    with pytest.raises(fw.FirewallError, match="timed out"):
        fw._switch_rule("Demo-In", False)


# --------------------------------------------------------------- describing
def test_a_rule_is_described_in_plain_terms():
    d = fw.describe(rule(program="C:\\Games\\Demo\\server.exe", localPorts=["27015", "27016"],
                         remote=["10.66.0.0/24"], profile="Private, Public"))
    assert d["lets"] == "TCP 27015, 27016"
    assert d["program"] == "server.exe" and d["programPath"] == "C:\\Games\\Demo\\server.exe"
    assert d["from"] == "only 10.66.0.0/24" and d["scoped"]
    assert d["profiles"] == ["Private", "Public"] and d["onPublic"]
    assert not d["open"] and d["switchable"] and d["fixed"] == ""


@pytest.mark.parametrize("remote,shown", [
    (["192.0.2.0/255.255.255.0"], "only 192.0.2.0/24"),        # how Windows reports a range
    (["10.66.0.0/24", "LocalSubnet"], "only 10.66.0.0/24, LocalSubnet"),
    (["192.0.2.7"], "only 192.0.2.7"),
    (["fe80::/ffff:ffff:ffff:ffff::"], "only fe80::/ffff:ffff:ffff:ffff::"),   # left as it is
    (["192.0.2.0/junk"], "only 192.0.2.0/junk"),
])
def test_where_a_rule_lets_traffic_in_from(remote, shown):
    assert fw.describe(rule(remote=remote))["from"] == shown


@pytest.mark.parametrize("extra,lets,is_open", [
    ({"protocol": "Any", "localPorts": ["Any"]}, "any protocol, any port", True),
    ({"protocol": "UDP", "localPorts": []}, "UDP, any port", True),
    ({"protocol": "ICMPv4", "localPorts": ["Any"]}, "ICMPv4", False),  # only ping
    ({"protocol": "ICMPv6", "localPorts": ["RPC"]}, "ICMPv6", False),   # as Windows reports it
    ({"localPorts": [str(p) for p in range(1, 10)]}, "TCP 1, 2, 3, 4, 5, 6 and 3 more", False),
    ({"localPorts": ["Any"], "owned": True}, "TCP, any port", False),   # one app's container
    ({"localPorts": ["Any"], "program": "C:\\x.exe"}, "TCP, any port", False),
])
def test_what_a_rule_lets_in(extra, lets, is_open):
    d = fw.describe(rule(**extra))
    assert d["lets"] == lets and d["open"] is is_open


@pytest.mark.parametrize("profile,shown,public", [
    ("", ["Any"], True), ("Any", ["Any"], True), ("Domain, Private", ["Domain", "Private"], False)])
def test_which_networks_a_rule_applies_on(profile, shown, public):
    d = fw.describe(rule(profile=profile))
    assert d["profiles"] == shown and d["onPublic"] is public


@pytest.mark.parametrize("extra,why", [
    ({"groupId": "@FirewallAPI.dll,-25000"}, "network itself"),
    ({"groupId": "@firewallapi.dll,-25000"}, "network itself"),
    ({"source": "GroupPolicy"}, "organisation"),
    ({"source": "MDM"}, "organisation"),
    ({"source": "Dynamic"}, "Windows feature"),
    ({"source": "Hardcoded"}, "Windows feature"),
])
def test_some_rules_are_left_alone(extra, why):
    d = fw.describe(rule(**extra))
    assert not d["switchable"] and why in d["fixed"]


def test_a_changed_rule_has_a_different_fingerprint():
    base = fw.fingerprint(rule())
    assert fw.fingerprint(rule(displayName="renamed", enabled=False)) == base
    for change in ({"localPorts": ["8081"]}, {"protocol": "UDP"}, {"program": "C:\\x.exe"},
                   {"profile": "Any"}):
        assert fw.fingerprint(rule(**change)) != base


# ------------------------------------------------------------------- record
def test_a_damaged_record_is_read_as_far_as_it_can_be():
    path = core.DATA / "firewall-off.json"
    path.write_text("not json", encoding="utf-8")
    assert fw.load_record() == []
    path.write_text(json.dumps({"off": [
        {"name": "A-In", "displayName": "A", "fingerprint": "{}"},
        {"name": "A-In", "displayName": "again", "fingerprint": "{}"},   # twice
        {"name": "bad\tname", "fingerprint": "{}"},
        {"name": "x" * 500, "fingerprint": "{}"},
        {"name": "No-Print"},                                            # no fingerprint
        "junk"]}), encoding="utf-8")
    assert [r["name"] for r in fw.load_record()] == ["A-In"]
    path.write_text(json.dumps(["not", "a", "record"]), encoding="utf-8")
    assert fw.load_record() == []


# ---------------------------------------------------------------- switching
def test_switching_off_records_first_then_switches(rules):
    rules.add(rule())
    res = fw.switch_off("Demo-In")
    assert res == {"name": "Demo-In", "displayName": "Demo rule"}
    assert rules.switched == [("Demo-In", False)]
    entry = fw.load_record()[0]
    assert entry["name"] == "Demo-In" and entry["fingerprint"] == fw.fingerprint(rule())
    view = fw.snapshot()
    assert view["rules"] == [] and view["off"][0]["canSwitchOn"]


def test_a_failed_switch_leaves_no_record(rules):
    rules.add(rule())
    rules.fail = "changing a firewall rule needs admin rights"
    with pytest.raises(fw.FirewallError, match="admin rights"):
        fw.switch_off("Demo-In")
    assert fw.load_record() == [] and rules.rows["Demo-In"]["enabled"]


def test_a_rule_is_not_switched_off_if_the_record_cannot_be_written(rules, monkeypatch):
    rules.add(rule())

    def broken(path, text):
        raise OSError("disk full")
    monkeypatch.setattr(core, "_atomic_write", broken)
    with pytest.raises(fw.FirewallError, match="could not save"):
        fw.switch_off("Demo-In")
    assert rules.switched == []


@pytest.mark.parametrize("name,setup,message", [
    ("", None, "no rule named"),
    (None, None, "no rule named"),
    ("bad\nname", None, "no rule named"),
    ("Missing-In", None, "not there any more"),
    ("Demo-In", {"enabled": False}, "already off"),
    ("Demo-In", {"groupId": "@FirewallAPI.dll,-25000"}, "network itself"),
    ("Demo-In", {"source": "GroupPolicy"}, "organisation"),
])
def test_what_is_not_switched_off(rules, name, setup, message):
    rules.add(rule(**(setup or {})))
    with pytest.raises(fw.FirewallError, match=message):
        fw.switch_off(name)
    assert rules.switched == []


def test_switching_back_on_only_what_was_switched_off_here(rules):
    rules.add(rule(enabled=False))
    with pytest.raises(fw.FirewallError, match="only rules switched off from this dashboard"):
        fw.switch_on("Demo-In")
    assert rules.switched == []


def test_switching_back_on(rules):
    rules.add(rule())
    fw.switch_off("Demo-In")
    fw.switch_on("Demo-In")
    assert rules.switched == [("Demo-In", False), ("Demo-In", True)]
    assert fw.load_record() == []
    assert [r["name"] for r in fw.snapshot()["rules"]] == ["Demo-In"]


def test_a_rule_changed_since_is_not_switched_back_on(rules):
    rules.add(rule())
    fw.switch_off("Demo-In")
    rules.rows["Demo-In"]["localPorts"] = ["1-65535"]
    with pytest.raises(fw.FirewallError, match="changed since"):
        fw.switch_on("Demo-In")
    assert rules.switched == [("Demo-In", False)]
    off = fw.snapshot(force=True)["off"]
    assert not off[0]["canSwitchOn"] and "Windows Defender Firewall" in off[0]["note"]


def test_a_rule_gone_or_back_on_drops_out_of_the_record(rules):
    rules.add(rule())
    rules.add(rule("Two-In", "Two"))
    fw.switch_off("Demo-In")
    fw.switch_off("Two-In")
    del rules.rows["Demo-In"]                       # deleted elsewhere
    rules.rows["Two-In"]["enabled"] = True          # switched on in Windows
    view = fw.snapshot(force=True)
    assert view["off"] == [] and fw.load_record() == []
    with pytest.raises(fw.FirewallError, match="only rules switched off"):
        fw.switch_on("Two-In")


# ---------------------------------------------------------------- the cache
def test_the_listing_is_cached_and_a_fresh_read_is_rate_limited(rules, monkeypatch):
    rules.add(rule())
    fw.snapshot()
    fw.snapshot()
    fw.snapshot(force=True)                 # just read: not again yet
    assert rules.reads == 1
    fw._cache["at"] = time.time() - fw.FRESH_SECONDS - 1
    fw.snapshot(force=True)
    assert rules.reads == 2
    fw._cache["at"] = time.time() - fw.CACHE_SECONDS - 1
    fw.snapshot()
    assert rules.reads == 3


def test_a_failed_read_keeps_the_last_list_and_says_why(rules, monkeypatch):
    rules.add(rule())
    assert len(fw.snapshot()["rules"]) == 1

    def broken(names):
        raise fw.FirewallError("reading the firewall rules needs admin rights")
    monkeypatch.setattr(fw, "_read_rules", broken)
    fw._cache["at"] = 0.0
    view = fw.snapshot()
    assert len(view["rules"]) == 1 and "admin rights" in view["error"]


def test_the_list_puts_open_and_public_rules_first(rules):
    rules.add(rule("C-In", "C narrow", program="C:\\c.exe"))
    rules.add(rule("B-In", "B private", profile="Private", localPorts=["Any"]))
    rules.add(rule("A-In", "A open", localPorts=["Any"]))
    rules.add(rule("D-In", "D off", enabled=False))
    assert [r["name"] for r in fw.snapshot()["rules"]] == ["A-In", "B-In", "C-In"]


# ----------------------------------------------------------- the endpoints
def test_the_card_names_the_findings_that_point_at_a_rule(sentinel, rules, monkeypatch):
    import sentinel_app
    client, headers = sentinel
    rules.add(rule("Plain-In", "Plain"))
    rules.add(rule("RemoteDesktop-UserMode-In-TCP", "Remote Desktop - User Mode (TCP-In)",
                   localPorts=["3389"]))
    rules.add(rule("{GUID}", "Demo Media Server", localPorts=["Any"], protocol="Any"))
    monkeypatch.setattr(sentinel_app, "_latest_events", [
        {"kind": "inbound-rule", "title": 'Inbound allowed without a request by "Demo Media Server"',
         "meta": {"name": "{GUID}", "rule": "Demo Media Server"}},
        {"kind": "exposure", "title": "Remote Desktop is reachable over ZeroTier",
         "meta": {"reachable": "open",
                  "firewall": 'Public: allowed by "Remote Desktop - User Mode (TCP-In)"'}},
        {"kind": "exposure", "title": "Plain is listening, but the firewall blocks it",
         "meta": {"reachable": "blocked", "firewall": 'blocked despite "Plain"'}},
    ])
    resp = client.get("/api/firewall", headers=headers)
    body = resp.get_json()
    assert resp.status_code == 200 and body["ok"] and body["error"] is None
    by = {r["name"]: r["concerns"] for r in body["rules"]}
    assert by == {"{GUID}": ['Inbound allowed without a request by "Demo Media Server"'],
                  "RemoteDesktop-UserMode-In-TCP": ["Remote Desktop is reachable over ZeroTier"],
                  "Plain-In": []}
    assert body["rules"][-1]["name"] == "Plain-In"          # the ones pointed at come first


def test_switching_from_the_page(sentinel, rules, monkeypatch):
    import sentinel_app
    client, headers = sentinel
    shown = []
    monkeypatch.setattr(sentinel_app, "toast", lambda title, message: shown.append(message) or True)
    rules.add(rule())
    resp = client.post("/api/firewall", headers=headers, json={"action": "off", "name": "Demo-In"})
    body = resp.get_json()
    assert resp.status_code == 200 and body["ok"] and body["action"] == "off"
    assert body["rules"] == [] and body["off"][0]["name"] == "Demo-In"
    # nothing has been read about this PC yet, so nothing is promised
    assert len(shown) == 1 and shown[0].startswith('"Demo rule": Could not tell')
    resp = client.post("/api/firewall", headers=headers, json={"action": "on", "name": "Demo-In"})
    assert resp.status_code == 200 and resp.get_json()["off"] == []
    assert rules.switched == [("Demo-In", False), ("Demo-In", True)]


@pytest.mark.parametrize("body,message", [
    ({}, "action must be"),
    ({"action": "delete", "name": "Demo-In"}, "action must be"),
    ({"action": "off"}, "no rule named"),
    ({"action": "off", "name": ["Demo-In"]}, "no rule named"),
    ({"action": "off", "name": "Missing-In"}, "not there any more"),
    ({"action": "on", "name": "Demo-In"}, "only rules switched off"),
])
def test_requests_the_page_never_sends_are_refused(sentinel, rules, body, message):
    client, headers = sentinel
    rules.add(rule())
    resp = client.post("/api/firewall", headers=headers, json=body)
    assert resp.status_code == 400 and message in resp.get_json()["error"]
    assert rules.switched == []


def test_the_firewall_card_needs_the_key_like_everything_else(sentinel, rules):
    client, headers = sentinel
    rules.add(rule())
    bare = {"Host": headers["Host"]}
    assert client.get("/api/firewall", headers=bare).status_code == 401
    assert client.post("/api/firewall", headers=bare,
                       json={"action": "off", "name": "Demo-In"}).status_code in (401, 403)
    assert rules.switched == []


# ----------------------------------------------------- the real firewall
def _admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


@pytest.mark.integration
@pytest.mark.skipif(not _admin(), reason="switching a real firewall rule needs an elevated run (CI is)")
def test_a_real_rule_is_read_switched_off_and_back_on():
    name = f"ZTSentinelTest-{uuid.uuid4().hex[:12]}"
    make = core.run_powershell(
        "New-NetFirewallRule -Name $env:ZTS_NAME -DisplayName $env:ZTS_NAME -Direction Inbound "
        "-Action Allow -Protocol TCP -LocalPort 65123 -Profile Public -RemoteAddress 192.0.2.0/24 "
        "-EdgeTraversalPolicy Allow "
        "-Enabled True | Out-Null; 'ok'", {"ZTS_NAME": name})
    assert "ok" in make.stdout, make.stderr
    try:
        mine = [r for r in fw.snapshot(force=True)["rules"] if r["name"] == name]
        assert len(mine) == 1, fw.snapshot()["error"]
        assert mine[0]["edge"] == "Allow"
        d = mine[0]
        assert d["lets"] == "TCP 65123" and d["profiles"] == ["Public"] and d["switchable"]
        assert d["from"] == "only 192.0.2.0/24" and not d["open"]

        fw.switch_off(name)
        state = core.run_powershell("[string](Get-NetFirewallRule -Name $env:ZTS_NAME).Enabled",
                                    {"ZTS_NAME": name})
        assert state.stdout.strip() == "False"
        fw._cache["at"] = 0.0
        view = fw.snapshot()
        assert name not in [r["name"] for r in view["rules"]]
        assert [o["name"] for o in view["off"]] == [name] and view["off"][0]["canSwitchOn"]

        fw.switch_on(name)
        state = core.run_powershell("[string](Get-NetFirewallRule -Name $env:ZTS_NAME).Enabled",
                                    {"ZTS_NAME": name})
        assert state.stdout.strip() == "True"
        assert fw.load_record() == []
        # Windows' own Core Networking rules are never switched off from here
        core_rule = [r for r in fw.snapshot(force=True)["rules"]
                     if not r["switchable"] and "network itself" in r["fixed"]]
        if core_rule:
            with pytest.raises(fw.FirewallError, match="network itself"):
                fw.switch_off(core_rule[0]["name"])
    finally:
        core.run_powershell("Remove-NetFirewallRule -Name $env:ZTS_NAME -ErrorAction SilentlyContinue",
                            {"ZTS_NAME": name})


# ------------------------------------------------- found in review, kept fixed
def test_a_timed_out_switch_keeps_its_record(rules, monkeypatch):
    # The command may have switched the rule before it timed out. Without the
    # record nothing could switch it back on.
    rules.add(rule())

    def slow(name, on):
        rules.rows[name]["enabled"] = on            # Windows did it ...
        raise fw.FirewallError("the firewall command timed out", uncertain=True)
    monkeypatch.setattr(fw, "_switch_rule", slow)
    with pytest.raises(fw.FirewallError, match="timed out"):
        fw.switch_off("Demo-In")
    assert [r["name"] for r in fw.load_record()] == ["Demo-In"]
    assert fw.snapshot()["off"][0]["canSwitchOn"]


def test_a_timed_out_switch_that_did_nothing_drops_its_record_on_the_next_read(rules, monkeypatch):
    rules.add(rule())

    def slow(name, on):
        raise fw.FirewallError("the firewall command timed out", uncertain=True)
    monkeypatch.setattr(fw, "_switch_rule", slow)
    with pytest.raises(fw.FirewallError):
        fw.switch_off("Demo-In")
    assert fw.snapshot()["off"] == [] and fw.load_record() == []


def test_a_rule_whose_details_could_not_be_read_is_not_called_open():
    d = fw.describe(rule(known=False, protocol="", localPorts=[]))
    assert d["lets"] == "details could not be read" and not d["open"] and not d["known"]


@pytest.mark.parametrize("name", ["App[1]-In", "Any*", "Why?", "Back`tick"])
def test_a_name_windows_reads_as_a_pattern_is_never_switched(rules, name):
    rules.add(rule(name))
    d = fw.snapshot()["rules"][0]
    assert not d["switchable"] and "wildcard" in d["fixed"]
    with pytest.raises(fw.FirewallError, match="wildcard"):
        fw.switch_off(name)
    assert rules.switched == []


def test_a_name_two_rules_share_is_never_switched(rules, monkeypatch):
    # a local rule and a Group Policy rule can both be called this
    twins = [rule(), rule(source="GroupPolicy")]
    monkeypatch.setattr(fw, "_read_rules", lambda names: [dict(r) for r in twins])
    shown = fw.snapshot()["rules"]
    assert len(shown) == 2 and all("same name" in r["fixed"] for r in shown)
    with pytest.raises(fw.FirewallError, match="same name"):
        fw.switch_off("Demo-In")
    assert fw.load_record() == []


def test_a_wider_scope_since_counts_as_changed(rules):
    rules.add(rule(remote=["LocalSubnet"], localAddress=["Any"], edge="Block"))
    fw.switch_off("Demo-In")
    for change in ({"remote": ["Any"]}, {"localAddress": ["10.66.0.2"]}, {"edge": "Allow"}):
        rules.rows["Demo-In"].update(change)
        with pytest.raises(fw.FirewallError, match="changed since"):
            fw.switch_on("Demo-In")
        rules.rows["Demo-In"].update(remote=["LocalSubnet"], localAddress=["Any"], edge="Block")
    fw.switch_on("Demo-In")
    assert rules.switched == [("Demo-In", False), ("Demo-In", True)]


def test_a_page_never_waits_behind_a_read(rules):
    rules.add(rule())
    fw.snapshot()
    assert fw._cache_lock.acquire(blocking=False)       # a read or a switch under way
    try:
        view = fw.snapshot(force=True)
    finally:
        fw._cache_lock.release()
    assert view["busy"] and len(view["rules"]) == 1 and rules.reads == 1


def test_powershell_output_is_read_as_utf8(powershell):
    # translated Windows rule names are not ASCII
    powershell.reply = Result(json.dumps([rule(display="Datei- und Druckerfreigabe (SMB eingehend) \u00fc")],
                                         ensure_ascii=False))
    assert fw.describe(fw._read_rules([])[0])["displayName"].endswith("\u00fc")


def test_switching_on_refuses_what_it_cannot_be_sure_of(rules, monkeypatch):
    with pytest.raises(fw.FirewallError, match="no rule named"):
        fw.switch_on("")
    rules.add(rule())
    fw.switch_off("Demo-In")
    del rules.rows["Demo-In"]
    with pytest.raises(fw.FirewallError, match="not there any more"):
        fw.switch_on("Demo-In")
    rules.add(rule(enabled=False))
    monkeypatch.setattr(fw, "_read_rules",
                        lambda names: [dict(r) for r in (rule(enabled=False), rule(source="GroupPolicy"))])
    with pytest.raises(fw.FirewallError, match="same name"):
        fw.switch_on("Demo-In")
    assert rules.switched == [("Demo-In", False)]


def test_a_rule_already_back_on_is_only_taken_off_the_record(rules):
    rules.add(rule())
    fw.switch_off("Demo-In")
    rules.rows["Demo-In"]["enabled"] = True        # switched on in Windows meanwhile
    fw.switch_on("Demo-In")
    assert rules.switched == [("Demo-In", False)] and fw.load_record() == []


def test_the_record_failing_to_save_never_blocks_a_switch_or_a_read(rules, monkeypatch):
    rules.add(rule())
    rules.add(rule("Two-In", "Two"))
    fw.switch_off("Demo-In")
    fw.switch_off("Two-In")
    rules.rows["Two-In"]["enabled"] = True

    def broken(path, text):
        raise OSError("read-only")
    monkeypatch.setattr(core, "_atomic_write", broken)
    fw._cache["at"] = 0.0
    assert [o["name"] for o in fw.snapshot()["off"]] == ["Demo-In"]   # still right
    fw.switch_on("Demo-In")                                           # still switched
    assert ("Demo-In", True) in rules.switched
    rules.fail = "changing a firewall rule failed"
    rules.add(rule("Three-In", "Three"))
    monkeypatch.undo()
    monkeypatch.setattr(fw, "_read_rules", rules.read)
    monkeypatch.setattr(fw, "_switch_rule", rules.switch)
    calls = []

    def first_ok(path, text):
        calls.append(text)
        if len(calls) > 1:
            raise OSError("read-only")
        return real_write(path, text)
    real_write = core._atomic_write
    monkeypatch.setattr(core, "_atomic_write", first_ok)
    with pytest.raises(fw.FirewallError, match="failed"):
        fw.switch_off("Three-In")
    # the rule is still on; the next read drops the stale entry
    monkeypatch.undo()
    monkeypatch.setattr(fw, "_read_rules", rules.read)
    fw._cache["at"] = 0.0
    assert "Three-In" not in [o["name"] for o in fw.snapshot()["off"]]


def test_a_failure_with_nothing_to_say_still_says_what_failed(powershell):
    powershell.reply = Result("", "", 1)
    with pytest.raises(fw.FirewallError, match="reading the firewall rules failed"):
        fw._read_rules([])
    powershell.reply = Result('{"name": "One-In", "localPorts": "443", "known": true}')
    assert fw.describe(fw._read_rules([])[0])["lets"] == "any protocol 443"


# --------------------------------------------- what really reaches PowerShell
def arrives(name, values):
    """What a script joins together again, after run_powershell's cleaning."""
    env = core.powershell_env(fw._in_parts(name, values))
    text, n = "", 0
    while f"{name}{n}" in env:
        assert len(env[f"{name}{n}"].encode("utf-16-le")) // 2 < 32_767
        text += env[f"{name}{n}"]
        n += 1
    return text.split("\t")


@pytest.mark.parametrize("names", [
    ["One-In"], ["One-In", "Two-In"], ["a b", "{0A}", "\u00fc\u65e5", "x;y&z"],
    [f"Rule {n} " + "x" * 380 for n in range(fw.RECORD_LIMIT)],     # far more than one variable holds
    ["\U0001f6e1" * 400] * 60,                                      # counted twice by Windows
])
def test_every_name_arrives_whole_and_apart(names):
    # 1.4.0 and 1.4.1 joined them with a line break, which run_powershell drops
    assert all(fw._good_name(n) for n in names)
    assert arrives("ZTS_NAMES", names) == names


def test_no_names_at_all_still_sets_the_variable():
    assert fw._in_parts("ZTS_NAMES", []) == {"ZTS_NAMES0": ""}


# -------------------------------------------- the programs rules trust
A, B, C = (f"C:\\Demo\\{n}.exe" for n in "abc")


@pytest.fixture
def program_check(monkeypatch, real_program_states):
    """Canned replies for the program check, one per PowerShell started."""
    class Check:
        replies: list = []
        asked: list = []

        def run(self, script, values=None, timeout=30):
            assert script == fw._PROGRAMS and 0 < timeout <= fw.PROGRAM_WAIT
            self.asked.append(values["ZTS_PATHS0"].split("\t"))
            reply = self.replies.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return Result(reply)

    c = Check()
    c.replies, c.asked = [], []
    monkeypatch.setattr(fw, "run_powershell", c.run)
    return c


def too_slow(output):
    return subprocess.TimeoutExpired("powershell", 12, output=output)


def test_each_program_gets_its_answer(program_check):
    program_check.replies = ["0 ok\n1 missing\n2 replaceable\n"]
    assert fw._program_states([A, B, A, C]) == {A: "ok", B: "missing", C: "replaceable"}
    assert program_check.asked == [[A, B, C]]


@pytest.mark.parametrize("output", ["0 ok\n", b"0 ok\r\n"])
def test_a_file_that_never_answers_costs_only_itself(program_check, output):
    program_check.replies = [too_slow(output), "0 missing\n"]
    assert fw._program_states([A, B, C]) == {A: "ok", B: "unknown", C: "missing"}
    assert program_check.asked == [[A, B, C], [C]]


def test_files_that_all_wait_do_not_wait_for_ever(program_check, monkeypatch):
    clock = iter(range(0, 10_000, 45))
    monkeypatch.setattr(fw.time, "monotonic", lambda: next(clock))
    program_check.replies = [too_slow(None) for _ in range(50)]
    paths = [f"C:\\Demo\\{n}.exe" for n in range(50)]
    assert fw._program_states(paths) == dict.fromkeys(paths, "unknown")
    assert len(program_check.asked) <= 3


@pytest.mark.parametrize("reply", ["", "junk", "0 fine\n", "1 ok\n", "x ok", OSError("no powershell")])
def test_a_reply_that_makes_no_sense_is_unknown(program_check, reply):
    program_check.replies = [reply]
    assert fw._program_states([A]) == {A: "unknown"}


def test_more_answers_than_questions_are_ignored(program_check):
    program_check.replies = ["0 ok\n1 ok\n"]
    assert fw._program_states([A]) == {A: "ok"}


def test_nothing_to_look_at_starts_nothing(program_check):
    assert fw._program_states([]) == {} and program_check.asked == []
    # a path that could not be passed on exactly is not passed on at all
    assert fw._program_states(["C:\\a\tb.exe"]) == {"C:\\a\tb.exe": "unknown"}
    assert program_check.asked == []


def test_the_listing_asks_about_programs_once_and_only_for_rules_that_are_on(monkeypatch):
    asked = []
    monkeypatch.setattr(fw, "_program_states", lambda paths: asked.append(paths) or {A: "missing"})
    rows = [rule("A-In", program=A), rule("B-In", program=B), rule("Off-In", program=C, enabled=False),
            rule("Sys-In", program="System"), rule("None-In", program="")]
    for row in rows:
        row.pop("programState", None)
    monkeypatch.setattr(fw, "_read_rules", lambda names: rows)
    monkeypatch.setitem(fw._cache, "at", 0.0)
    fw.snapshot()
    fw._looker.join(10)
    said = {r["name"]: r["programState"] for r in fw.snapshot()["rules"]}
    assert asked == [[A, B]]
    assert said == {"A-In": "missing", "B-In": "unknown", "Sys-In": "", "None-In": ""}


def test_switching_does_not_wait_for_the_program_check(monkeypatch):
    def never(paths):
        raise AssertionError("asked about programs")
    monkeypatch.setattr(fw, "_program_states", never)
    monkeypatch.setattr(fw, "_read_rules", lambda names: [rule(program=A)])
    switched = []
    monkeypatch.setattr(fw, "_switch_rule", lambda name, on: switched.append((name, on)))
    fw.switch_off("Demo-In")
    assert switched == [("Demo-In", False)]


@pytest.mark.parametrize("program,state,shown", [
    ("", "ok", ""), ("System", "missing", ""), ("Any", "ok", ""), (A, "ok", "ok"),
    (A, "weird", "unknown"), (A, None, "unknown"), (A, 4, "unknown")])
def test_a_program_state_is_never_guessed(program, state, shown):
    assert fw.describe(rule(program=program, programState=state))["programState"] == shown


def test_files_that_keep_it_waiting_are_asked_about_last_the_next_time(program_check):
    program_check.replies = [too_slow(""), "0 ok\n1 ok\n", "0 ok\n1 ok\n2 ok\n", "0 ok\n1 ok\n2 ok\n"]
    assert fw._program_states([A, B, C]) == {A: "unknown", B: "ok", C: "ok"}
    assert fw._program_states([A, B, C]) == dict.fromkeys([A, B, C], "ok")
    fw._program_states([A, B, C])
    # held: last the next time; let go again: back in its place
    assert program_check.asked == [[A, B, C], [B, C], [B, C, A], [A, B, C]]


def test_neither_the_list_nor_a_switch_waits_for_the_program_check(monkeypatch):
    held, entered = threading.Event(), threading.Event()

    def stuck(paths):
        entered.set()
        assert held.wait(30)
        return {A: "replaceable"}
    monkeypatch.setattr(fw, "_program_states", stuck)
    monkeypatch.setattr(fw, "_read_rules", lambda names: [rule(program=A)])
    monkeypatch.setattr(fw, "_switch_rule", lambda name, on: None)
    monkeypatch.setitem(fw._cache, "at", 0.0)
    try:
        view = fw.snapshot()
        assert entered.wait(10)
        assert view["checking"] and not view["busy"]
        assert [r["programState"] for r in view["rules"]] == ["unknown"]        # not "ok"
        fw.switch_off("Demo-In")
    finally:
        held.set()
    fw._looker.join(10)
    view = fw._view()
    assert not view["checking"] and [r["programState"] for r in view["rules"]] == ["replaceable"]


def test_variables_left_in_the_environment_do_not_join_our_values(monkeypatch):
    # an ordinary program can set variables for the account this runs as
    monkeypatch.setenv("ZTS_PATHS1", r"\\..\\..\\Windows\\System32\\kernel32.dll")
    monkeypatch.setenv("zts_names1", "junk")
    assert arrives("ZTS_PATHS", [A]) == [A] and arrives("ZTS_NAMES", ["One-In"]) == ["One-In"]
    assert not [n for n in core.powershell_env() if n.upper().startswith("ZTS_")]


@pytest.fixture
def two_off(rules):
    for name in ("A-In", "B-In", "C-In"):
        rules.add(rule(name))
    fw.switch_off("A-In")
    fw.switch_off("B-In")
    return rules


def test_two_rules_switched_off_are_both_remembered(two_off):
    fw._cache["at"] = 0.0
    assert [o["name"] for o in fw.snapshot()["off"]] == ["A-In", "B-In"]
    assert [r["name"] for r in fw.load_record()] == ["A-In", "B-In"]


def test_a_record_that_cannot_be_opened_is_not_an_empty_one(two_off, monkeypatch):
    def held(*a, **k):
        raise PermissionError("in use by another program")
    real = type(fw._record_path()).read_text
    monkeypatch.setattr(fw.time, "sleep", lambda s: None)
    monkeypatch.setattr(type(fw._record_path()), "read_text", held)
    with pytest.raises(fw.FirewallError, match="could not be read"):
        fw.switch_off("C-In")
    assert two_off.rows["C-In"]["enabled"]
    fw._cache["at"] = 0.0
    assert "could not be read" in fw.snapshot()["error"]
    monkeypatch.setattr(type(fw._record_path()), "read_text", real)
    assert [r["name"] for r in fw.load_record()] == ["A-In", "B-In"]


def test_a_record_held_for_a_moment_is_waited_for(two_off, monkeypatch):
    real, tries = type(fw._record_path()).read_text, []

    def briefly(self, *a, **k):
        tries.append(1)
        if len(tries) < 3:
            raise PermissionError("in use")
        return real(self, *a, **k)
    monkeypatch.setattr(fw.time, "sleep", lambda s: None)
    monkeypatch.setattr(type(fw._record_path()), "read_text", briefly)
    assert len(fw.load_record()) == 2
