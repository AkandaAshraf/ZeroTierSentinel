"""When another security product has taken over from Windows Firewall.

Windows Firewall then still says it is on and lists its rules, and applies
none of them. These tests cover what the rest of the program says and does
about that; the full check's own judgement (fwcheck.py) has its own tests.
Nothing here touches the real firewall. The product names are invented.
"""
import copy
import json

import pytest

import advisor
from conftest import LAN_IP, ZT_IP
from ztmon import redact
from ztmon.core import normalise_snapshot
from ztmon.threat import Detector, firewall_owner, firewall_services_down, port_reachable

NAME = "Example Security"
STATES = ("on", "off", "snoozed", "expired", "unknown")
PUBLIC = {"Public"}
RUNNING = {"mpssvc": "Running", "BFE": "Running"}
RDP_RULE = {"rule": "Example remote desktop", "name": "Example-RDP-In", "port": "3389",
            "protocol": "TCP", "profiles": ["Public"], "remoteAddresses": ["Any"],
            "program": "", "owned": False}


def owned_by(snap, state="on", name=NAME):
    snap["firewallOwners"] = [{"name": name, "state": state}]
    return snap


def listen(snap, port=3389, local="0.0.0.0"):
    snap["tcp"].append({"local": local, "lport": port, "remote": "0.0.0.0", "rport": 0,
                        "state": "Listen", "proc": "svchost"})
    return snap


def allow(snap, proto="tcp", **extra):
    key = "firewallUdpAllowPorts" if proto == "udp" else "firewallAllowPorts"
    snap[key] = [{**copy.deepcopy(RDP_RULE), "protocol": proto.upper(), **extra}]
    return snap


def firewall_findings(events):
    return {e["key"]: e for e in events if e["kind"] == "firewall"}


def exposure(events):
    found = [e for e in events if e["kind"] == "exposure"]
    assert len(found) == 1
    return found[0]


# ---------------------------------------------------------- who is in charge
@pytest.mark.parametrize("snapshot", [
    {}, {"firewallOwners": None}, {"firewallOwners": []}])
def test_nobody_else_is_in_charge(snapshot):
    assert firewall_owner(snapshot) is None


@pytest.mark.parametrize("given,state", [
    *((s, s) for s in STATES), ("ON", "on"), ("Snoozed", "snoozed"),
    ("", "unknown"), (None, "unknown"), ("running", "unknown"), (1, "unknown"), (["on"], "unknown")])
def test_the_products_state_is_one_of_five_words(given, state):
    assert firewall_owner({"firewallOwners": [{"name": NAME, "state": given}]}) == {
        "name": NAME, "state": state}


def test_a_row_without_a_state_or_a_name_still_counts():
    assert firewall_owner({"firewallOwners": [{}]}) == {"name": "another program", "state": "unknown"}


@pytest.mark.parametrize("states,speaks", [
    (["off", "on"], "on"), (["unknown", "on"], "on"), (["expired", "unknown"], "unknown"),
    (["on", "off"], "on"), (["snoozed", "off"], "snoozed")])
def test_with_several_products_one_that_is_on_speaks(states, speaks):
    rows = [{"name": f"Example {i}", "state": s} for i, s in enumerate(states)]
    owner = firewall_owner({"firewallOwners": rows})
    assert owner == {"name": f"Example {states.index(speaks)}", "state": speaks}


# built with chr() so that this file itself stays plain text
CONTROLS = chr(0) + chr(7) + chr(0x1B) + chr(0x202E) + chr(0x200B) + chr(0xD800)


@pytest.mark.parametrize("name,shown", [
    ('Example "Pro" Security', "Example 'Pro' Security"),
    ("Example" + CONTROLS + " Security", NAME),
    ("  Example \t Security  ", "Example Security"),
    ("", "another program"), (None, "another program"), ("   ", "another program"),
    (CONTROLS, "another program"),
])
def test_an_odd_product_name_is_made_safe(name, shown):
    assert firewall_owner({"firewallOwners": [{"name": name, "state": "on"}]})["name"] == shown


def test_a_very_long_product_name_is_cut():
    name = firewall_owner({"firewallOwners": [{"name": "E" * 5000, "state": "on"}]})["name"]
    assert len(name) == 60 and name.endswith("…")


@pytest.mark.parametrize("name", ['A "Public: allowed" B', "x" * 5000, CONTROLS + "Example", "", None])
@pytest.mark.parametrize("state", STATES)
def test_findings_about_an_odd_name_are_clean(analyse, snap, name, state):
    events = analyse(listen(owned_by(snap, state, name)))
    shown = firewall_owner(snap)["name"]
    assert shown in firewall_findings(events)[f"fw:owner:{state}"]["title"]
    for e in events:
        text = e["title"] + e["detail"] + json.dumps(e["meta"], ensure_ascii=False)
        assert not any(ch in text for ch in CONTROLS) and "x" * 61 not in text
    found = exposure(events)
    assert shown in found["detail"] and '"' not in found["meta"]["firewall"]


# ---------------------------------------------------------------- services
@pytest.mark.parametrize("services,down", [
    (RUNNING, []),
    ({"mpssvc": "running", "BFE": "RUNNING"}, []),
    ({"mpssvc": "Stopped", "BFE": "Running"}, ["mpssvc"]),
    ({"mpssvc": "Running", "BFE": "StopPending"}, ["BFE"]),
    ({"mpssvc": "Stopped", "BFE": "Stopped"}, ["mpssvc", "BFE"]),
    # not read is not the same as stopped
    ({}, []), (None, []), ([], []), ("Stopped", []),
    ({"mpssvc": None, "BFE": ""}, []), ({"BFE": "Stopped"}, ["BFE"]),
    ({"other": "Stopped"}, []),
])
def test_only_a_service_known_to_be_down_counts(services, down):
    assert firewall_services_down({"firewallServices": services}) == down


def test_services_never_read_are_not_called_down():
    assert firewall_services_down({}) == []


# ------------------------------------------------------------ can it be reached
@pytest.mark.parametrize("proto", ["tcp", "udp"])
def test_with_windows_firewall_in_charge_its_rules_decide(snap, proto):
    snap["firewallServices"] = RUNNING
    assert port_reachable(3389, PUBLIC, snap, None, proto) == (
        "blocked", "blocks inbound on the Public profile")
    status, why = port_reachable(3389, PUBLIC, allow(snap, proto), None, proto)
    assert status == "open" and '"Example remote desktop"' in why and "taken over" not in why


@pytest.mark.parametrize("proto", ["tcp", "udp"])
@pytest.mark.parametrize("state", STATES)
def test_with_another_product_in_charge_nothing_is_called_blocked(snap, proto, state):
    owned_by(snap, state)
    status, why = port_reachable(3389, PUBLIC, snap, None, proto)
    assert status == "unknown" and why.startswith(NAME)
    status, why = port_reachable(3389, PUBLIC, allow(snap, proto), None, proto)
    assert status == "open"                                     # the less safe answer stays
    assert '"Example remote desktop"' in why and f"{NAME} has taken over" in why


@pytest.mark.parametrize("proto", ["tcp", "udp"])
@pytest.mark.parametrize("services", [{"mpssvc": "Stopped", "BFE": "Running"},
                                      {"mpssvc": "Running", "BFE": "Stopped"}])
def test_with_the_service_stopped_every_port_is_open(snap, proto, services):
    snap["firewallServices"] = services
    assert port_reachable(3389, PUBLIC, snap, None, proto) == (
        "open", "the Windows Firewall service is not running")
    snap["firewallRulesScanned"] = False                        # would be "unknown" otherwise
    assert port_reachable(3389, PUBLIC, snap, None, proto)[0] == "open"
    status, why = port_reachable(3389, PUBLIC, allow(snap, proto), None, proto)
    assert status == "open" and '"Example remote desktop"' in why


def test_with_the_service_stopped_and_another_product_in_charge_it_is_not_certain(snap):
    snap["firewallServices"] = {"mpssvc": "Stopped", "BFE": "Running"}
    assert port_reachable(3389, PUBLIC, owned_by(snap))[0] == "unknown"


@pytest.mark.parametrize("proto", ["tcp", "udp"])
@pytest.mark.parametrize("scanned", [True, False])
def test_block_all_incoming_beats_every_rule(snap, proto, scanned):
    allow(snap, proto)
    snap["firewall"][0]["allowRules"] = False
    snap["firewallRulesScanned"] = scanned      # the rules do not matter, so not having read them does not
    assert port_reachable(3389, PUBLIC, snap, None, proto)[0] == "blocked"


@pytest.mark.parametrize("value", [True, None])
def test_only_a_definite_no_means_block_all_incoming(snap, value):
    snap["firewall"][0]["allowRules"] = value
    assert port_reachable(3389, PUBLIC, allow(snap))[0] == "open"
    snap["firewallRulesScanned"], snap["firewallAllowPorts"] = False, []
    assert port_reachable(3389, PUBLIC, snap)[0] == "unknown"


def test_block_all_incoming_on_one_profile_says_nothing_about_another(snap):
    snap["firewall"][0]["allowRules"] = False
    snap["firewall"].append({"profile": "Private", "enabled": True,
                             "effectiveInbound": "BlockInbound", "allowRules": True})
    both = {"Public", "Private"}
    assert port_reachable(3389, both, snap)[0] == "blocked"
    assert port_reachable(3389, both, allow(snap, profiles=["Public"]))[0] == "blocked"
    assert port_reachable(3389, both, allow(snap, profiles=["Private"]))[0] == "open"
    snap["firewallRulesScanned"], snap["firewallAllowPorts"] = False, []
    assert port_reachable(3389, both, snap)[0] == "unknown"


def test_block_all_incoming_does_not_help_a_profile_that_is_off(snap):
    snap["firewall"][0].update(allowRules=False, enabled=False)
    assert port_reachable(3389, PUBLIC, snap) == ("open", "Public: firewall off")


def test_a_protocol_the_check_does_not_cover_is_never_settled(snap):
    status, why = port_reachable(3389, PUBLIC, snap, None, "sctp")
    assert status == "unknown" and "does not cover sctp" in why
    snap["firewallServices"] = {"mpssvc": "Stopped"}
    assert port_reachable(3389, PUBLIC, snap, None, "sctp")[0] == "unknown"
    assert port_reachable(3389, PUBLIC, owned_by(snap), None, "sctp")[0] == "unknown"


# --------------------------------------------------------------- the findings
def test_a_healthy_firewall_gives_no_finding(analyse, snap):
    snap["firewallServices"] = RUNNING
    assert firewall_findings(analyse(snap)) == {}


@pytest.mark.parametrize("state,severity,title,detail", [
    ("on", "info", f"{NAME} is in charge of the firewall, not Windows Firewall",
     "its rules are not being applied"),
    ("unknown", "warning", f"{NAME} is in charge of the firewall, and whether it is on is not known",
     f"open {NAME} and check"),
    *((s, "warning", f"{NAME} has taken over the firewall, but is {s}",
       f"{NAME} reports that it is {s}. Nothing may be filtering") for s in ("off", "snoozed", "expired")),
])
def test_another_product_in_charge_is_reported(analyse, snap, state, severity, title, detail):
    found = firewall_findings(analyse(owned_by(snap, state)))
    assert list(found) == [f"fw:owner:{state}"]
    event = found[f"fw:owner:{state}"]
    assert event["severity"] == severity and event["title"] == title and detail in event["detail"]
    assert event["source"] is None
    assert event["meta"] == {"problem": "other-product", "product": NAME, "state": state}


PROBLEMS = {
    "service": ("fw:service", "service-stopped", "The Windows Firewall service is not running",
                lambda s: s.update(firewallServices={"mpssvc": "Stopped", "BFE": "Running"})),
    "off": ("fw:Public", "profile-off", "Firewall OFF for Public profile",
            lambda s: s["firewall"][0].update(enabled=False)),
    "allow": ("fw:allow:Public", "allows-by-default", "The firewall lets everything in on the Public profile",
              lambda s: s["firewall"][0].update(effectiveInbound="AllowInbound")),
}


@pytest.mark.parametrize("which", PROBLEMS)
@pytest.mark.parametrize("state,severity", [
    (None, "warning"), ("on", "info"), ("off", "warning"), ("snoozed", "warning"),
    ("expired", "warning"), ("unknown", "warning")])
def test_a_problem_is_a_warning_unless_a_product_that_is_on_covers(analyse, snap, which, state, severity):
    key, problem, title, spoil = PROBLEMS[which]
    spoil(snap)
    if state:
        owned_by(snap, state)
    found = firewall_findings(analyse(snap))
    if state == "on":
        key += ":covered"
    assert set(found) == {key} | ({f"fw:owner:{state}"} if state else set())
    assert found[key]["severity"] == severity and found[key]["title"] == title
    assert found[key]["meta"]["problem"] == problem


@pytest.mark.parametrize("services,words", [
    ({"mpssvc": "Stopped", "BFE": "Running"}, "the service mpssvc to filter connections, and it is stopped"),
    ({"mpssvc": "Stopped", "BFE": "Stopped"},
     "the services mpssvc and BFE to filter connections, and they are stopped")])
def test_the_stopped_services_are_named(analyse, snap, services, words):
    snap["firewallServices"] = services
    event = firewall_findings(analyse(snap))["fw:service"]
    assert words in event["detail"]
    assert event["meta"]["services"] == [n for n in services if services[n] == "Stopped"]


def test_the_policy_set_locally_is_used_when_the_effective_one_is_missing(analyse, snap):
    snap["firewall"] = [{"profile": "Private", "enabled": True, "inbound": "Allow"}]
    assert list(firewall_findings(analyse(snap))) == ["fw:allow:Private"]


def test_a_profile_that_is_off_is_not_also_said_to_allow_by_default(analyse, snap):
    snap["firewall"][0].update(enabled=False, effectiveInbound="AllowInbound")
    assert list(firewall_findings(analyse(snap))) == ["fw:Public"]


@pytest.mark.parametrize("local", ["0.0.0.0", ZT_IP])
@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("with_rule", [False, True])
def test_an_exposure_never_claims_the_firewall_blocks_it(analyse, snap, local, state, with_rule):
    if with_rule:
        allow(snap)
    event = exposure(analyse(listen(owned_by(snap, state), local=local)))
    assert event["meta"]["reachable"] == ("open" if with_rule else "unknown")
    text = (event["title"] + " " + event["detail"]).lower()
    assert "blocks it" not in text and "no zerotier peer can reach" not in text
    assert f"{NAME} has taken over the firewall" in event["detail"]


def test_an_exposure_is_still_called_blocked_when_windows_firewall_is_in_charge(analyse, snap):
    snap["firewallServices"] = RUNNING
    event = exposure(analyse(listen(snap)))
    assert event["meta"]["reachable"] == "blocked" and "the firewall blocks it" in event["title"]


def test_an_exposure_is_open_when_the_service_is_stopped(analyse, snap):
    snap["firewallServices"] = {"mpssvc": "Stopped"}
    event = exposure(analyse(listen(snap)))
    assert event["severity"] == "warning" and event["meta"]["reachable"] == "open"
    assert "service is not running" in event["detail"]


# ------------------------------------------------------- what the collector sent
NEW_LISTS = ("firewallOwners", "firewallActiveProfiles")


@pytest.mark.parametrize("value", ["missing", None, {}, []])
def test_absent_or_empty_values_become_empty(snap, value):
    for key in (*NEW_LISTS, "firewallServices"):
        snap.pop(key, None)
        if value != "missing":
            snap[key] = copy.deepcopy(value)
    data = normalise_snapshot(snap)
    assert data["firewallOwners"] == [] and data["firewallActiveProfiles"] == []
    assert data["firewallServices"] == {}
    assert firewall_owner(data) is None and firewall_services_down(data) == []


def test_one_row_that_arrives_unwrapped_is_a_list_of_one(snap):
    snap.update(firewallOwners={"name": NAME, "state": "on"}, firewallActiveProfiles="Public",
                firewallServices=dict(RUNNING))
    data = normalise_snapshot(snap)
    assert data["firewallOwners"] == [{"name": NAME, "state": "on"}]
    assert data["firewallActiveProfiles"] == ["Public"] and data["firewallServices"] == RUNNING


def test_junk_rows_are_dropped_and_the_rest_is_kept(analyse, snap):
    snap["firewallOwners"] = [None, "text", 5, ["x"], {"name": NAME + chr(0x202E), "state": "off"}]
    data = normalise_snapshot(snap)
    assert data["firewallOwners"] == [{"name": NAME, "state": "off"}]
    assert list(firewall_findings(analyse(data))) == ["fw:owner:off"]


@pytest.mark.parametrize("junk", ["Stopped", 5, True, ["Stopped"], [{"mpssvc": "Stopped"}]])
def test_services_that_are_not_an_object_are_not_read_as_stopped(snap, junk):
    snap["firewallServices"] = junk
    data = normalise_snapshot(snap)
    assert data["firewallServices"] == {} and firewall_services_down(data) == []


@pytest.mark.parametrize("junk", ["text", 5, True, ["text", None]])
def test_owners_that_are_not_rows_are_nobody(snap, junk):
    snap["firewallOwners"] = junk
    assert firewall_owner(normalise_snapshot(snap)) is None


# -------------------------------------------------------------- the dashboard
CARD_RULE = {"name": "Example-RDP-In", "displayName": "Example remote desktop", "group": "", "groupId": "",
             "enabled": True, "profile": "Public", "source": "Local", "owned": False, "known": True,
             "protocol": "TCP", "localPorts": ["3389"], "program": "", "remote": ["Any"]}


@pytest.fixture
def page(sentinel, snap, monkeypatch):
    """The dashboard over an in-memory firewall; `toasts` holds what it announced."""
    import sentinel_app

    class Page:
        client, headers = sentinel
        app = sentinel_app
        snapshot = snap
        toasts = []
        rule = dict(CARD_RULE)

        def get(self, path):
            return self.client.get(path, headers=self.headers).get_json()

        def post(self, path, **body):
            return self.client.post(path, headers=self.headers, json=body)

    p = Page()
    p.toasts = []

    def block(ip, reason="", protected=None):               # the real refusals, no firewall
        return {"ip": sentinel_app.blocker.validate(ip, protected), "rule": "r"}

    monkeypatch.setattr(sentinel_app.blocker, "block", block)
    monkeypatch.setattr(sentinel_app.blocker, "unblock", lambda ip: {"ip": ip, "rule": "r"})
    monkeypatch.setattr(sentinel_app.firewall, "_read_rules",
                        lambda names: [dict(p.rule)] if p.rule["enabled"] or p.rule["name"] in names else [])
    monkeypatch.setattr(sentinel_app.firewall, "_switch_rule", lambda name, on: p.rule.update(enabled=on))
    monkeypatch.setattr(sentinel_app, "toast", lambda title, message: p.toasts.append((title, message)) or True)
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    return p


def test_the_card_carries_the_check(page):
    body = page.get("/api/firewall")
    assert body["ok"] and [r["name"] for r in body["rules"]] == ["Example-RDP-In"]
    assert {"state", "headline", "inForce", "items", "listeners"} <= set(body["check"])
    owned_by(page.snapshot)
    check = page.get("/api/firewall")["check"]
    assert check["inForce"] is False and NAME in check["headline"]


def test_the_card_answers_before_the_first_snapshot(page):
    page.app.poller._snapshot = {"ok": False, "fatal": "starting up", "errors": {}}
    body = page.get("/api/firewall")
    assert body["ok"] and body["check"]["state"] == "unknown" and body["check"]["items"] == []


@pytest.mark.parametrize("state", STATES)
def test_a_switch_that_changes_nothing_yet_says_so(page, state):
    owned_by(page.snapshot, state)
    body = page.post("/api/firewall", action="off", name="Example-RDP-In").get_json()
    assert body["ok"] and body["off"][0]["name"] == "Example-RDP-In" and "check" in body
    assert NAME in body["warning"] and "no effect" in body["warning"]
    [(_, message)] = page.toasts
    assert body["warning"] in message and "no longer lets anything in" not in message
    body = page.post("/api/firewall", action="on", name="Example-RDP-In").get_json()
    assert body["ok"] and body["off"] == [] and NAME in body["warning"]
    assert len(page.toasts) == 1


@pytest.fixture
def in_charge(page):
    """Windows Firewall filters, and everything about it was read."""
    page.snapshot.update(firewallOwners=[], firewallOwnersRead=True, firewallServices=dict(RUNNING),
                         firewallActiveProfiles=["Public"])


def test_a_switch_is_announced_as_before_when_windows_firewall_is_in_charge(page, in_charge):
    body = page.post("/api/firewall", action="off", name="Example-RDP-In").get_json()
    assert body["ok"] and not body["warning"]
    assert [m for _, m in page.toasts] == ['"Example remote desktop" no longer lets anything in.']


@pytest.mark.parametrize("state", STATES)
def test_a_block_that_changes_nothing_yet_says_so(page, state):
    owned_by(page.snapshot, state)
    resp = page.post("/api/block", action="block", ip="203.0.113.5")
    body = resp.get_json()
    assert resp.status_code == 200 and body["ok"] and body["ip"] == "203.0.113.5" and body["blocked"] == []
    assert NAME in body["warning"] and "no effect" in body["warning"]
    [(title, message)] = page.toasts
    assert "may not be in force" in title and "203.0.113.5" in message and NAME in message
    assert "can no longer reach" not in message


def test_a_block_is_announced_as_before_when_windows_firewall_is_in_charge(page, in_charge):
    body = page.post("/api/block", action="block", ip="203.0.113.5").get_json()
    assert body["ok"] and not body.get("warning")
    [(title, message)] = page.toasts
    assert "Address blocked" in title and message == "203.0.113.5 can no longer reach this PC."


def test_unblocking_and_refusals_are_the_same_with_another_product_in_charge(page):
    owned_by(page.snapshot)
    assert page.post("/api/block", action="unblock", ip="203.0.113.5").status_code == 200
    assert page.post("/api/block", action="block", ip=LAN_IP).status_code == 400
    assert page.post("/api/firewall", action="off", name="No-Such-Rule").status_code == 400
    assert page.toasts == []


@pytest.mark.parametrize("name", [None, NAME, 'Example "Example remote desktop" Security'])
def test_a_finding_still_points_at_its_rule(page, analyse, monkeypatch, name):
    allow(listen(page.snapshot))
    if name:
        owned_by(page.snapshot, "on", name)
    events = analyse(page.snapshot)
    title = exposure(events)["title"]
    by_name, by_label = page.app._rule_concerns([e for e in events if e["kind"] == "exposure"])
    assert by_name == {} and by_label == {"Example remote desktop": [title]}
    monkeypatch.setattr(page.app, "_latest_events", events)
    assert page.get("/api/firewall")["rules"][0]["concerns"] == [title]


# ------------------------------------------------------ what the advisor may send
CANARY = "CANARY-PRODUCT Security"


def firewall_event(problem, **meta):
    return {"kind": "firewall", "severity": "warning", "source": None, "key": "k",
            "title": CANARY, "detail": CANARY, "meta": {"problem": problem, "product": CANARY, **meta}}


@pytest.mark.parametrize("event,sent", [
    *((firewall_event("other-product", state=s), {"problem": "other-product", "other_product_is": s})
      for s in STATES),
    (firewall_event("other-product", state=CANARY), {"problem": "other-product", "other_product_is": "unknown"}),
    (firewall_event("other-product"), {"problem": "other-product", "other_product_is": "unknown"}),
    (firewall_event("service-stopped", services=[CANARY]), {"problem": "service-stopped"}),
    (firewall_event("profile-off", profile="Public"), {"problem": "profile-off", "profile": "Public"}),
    (firewall_event("allows-by-default", profile="Domain"),
     {"problem": "allows-by-default", "profile": "Domain"}),
    (firewall_event("adapter-off", profile="Public", adapters=[CANARY]),
     {"problem": "adapter-off", "profile": "Public"}),
    (firewall_event(CANARY), {"problem": "other"}),
    (firewall_event(["other-product"]), {"problem": "other"}),
])
def test_a_firewall_finding_is_sent_without_the_products_name(event, sent):
    row = redact.finding(event, redact.Redactor())
    assert row == {"kind": "firewall", "severity": "warning", "profile": "unknown", **sent}


@pytest.mark.parametrize("kind", sorted(redact._KINDS))
def test_no_kind_of_finding_sends_its_text_or_the_firewall_reason(kind):
    event = {"kind": kind, "severity": "info", "source": None, "key": CANARY, "title": CANARY, "detail": CANARY,
             "meta": {"port": 3389, "reachable": "unknown", "firewall": f"{CANARY} has taken over the firewall",
                      "product": CANARY, "problem": CANARY, "state": CANARY}}
    digest, red = redact.build_digest({"events": [event]}, [event])
    assert "CANARY" not in json.dumps([digest, redact.finding(event, red)])


@pytest.mark.parametrize("state", STATES)
@pytest.mark.parametrize("with_rule", [False, True])
def test_the_products_name_never_leaves_this_pc(page, analyse, monkeypatch, state, with_rule):
    """From the collector's snapshot, through the dashboard's own answers and
    the alert history on disk, to every prompt the advisor can build."""
    snap = listen(owned_by(page.snapshot, state, CANARY))
    if with_rule:
        allow(snap)
    for _, _, _, spoil in (PROBLEMS["service"], PROBLEMS["allow"]):
        spoil(snap)
    events = analyse(snap)
    monkeypatch.setattr(page.app, "_latest_events", events)
    monkeypatch.setattr(advisor, "_api", lambda port, path, payload=None, method=None: page.get(path))
    # the name is there to be leaked: on the page, in an exposure's text, and in the history
    assert CANARY in exposure(page.get("/api/state")["events"])["detail"]
    assert CANARY in json.dumps(page.get("/api/events"))

    prompt, _, digest = advisor.build_prompt(5055)
    assert "CANARY" not in prompt
    sent = [f for f in digest["current_findings"] if f["kind"] == "firewall"]
    assert {f["problem"] for f in sent} == {"other-product", "service-stopped", "allows-by-default"}
    assert [f["other_product_is"] for f in sent if f["problem"] == "other-product"] == [state]

    asked = [e["key"] for e in events if e["kind"] in ("firewall", "exposure")]
    assert len(asked) == 4
    for key in asked:
        question, _ = advisor.build_question(5055, key)
        assert "CANARY" not in question
        finding = json.loads(question[len(advisor.QUESTION):])
        assert finding["about_this_kind"] == advisor.KIND_NOTES[finding["finding"]["kind"]]


# ---------------------------------------------- what the review of 1.5.0 found
@pytest.mark.parametrize("spoil,says", [
    (lambda s: s.update(firewallServices={"mpssvc": "Stopped", "BFE": "Running"}), "service is not running"),
    (lambda s: s["firewall"][0].update(enabled=False), "is off for Public"),
])
def test_block_and_switch_do_not_promise_what_windows_will_not_do(page, spoil, says):
    page.snapshot["firewallActiveProfiles"] = ["Public"]
    spoil(page.snapshot)
    assert says in page.post("/api/block", action="block", ip="203.0.113.5").get_json()["warning"]
    assert says in page.post("/api/firewall", action="off", name="Example-RDP-In").get_json()["warning"]
    assert not any("can no longer reach" in m or "no longer lets" in m for _, m in page.toasts)


def test_the_filter_engine_stopping_stays_a_warning_with_another_product_on(analyse, snap):
    snap["firewallServices"] = {"mpssvc": "Running", "BFE": "Stopped"}
    assert firewall_findings(analyse(owned_by(snap)))["fw:service"]["severity"] == "warning"


@pytest.mark.parametrize("state,severity", [("on", "info"), ("off", "warning"), ("unknown", "warning")])
def test_an_open_port_with_another_product_in_charge_is_not_called_reachable(analyse, snap, state, severity):
    event = exposure(analyse(listen(allow(owned_by(snap, state)))))
    assert event["title"] == "RDP may be reachable over ZeroTier" and event["severity"] == severity
    assert "any peer on your networks can reach it" not in event["detail"]


def test_a_port_open_only_in_windows_firewall_warns_again_once_that_counts(snap):
    detector = Detector(notify=False)
    listen(allow(owned_by(snap)))
    before = exposure(detector.analyse(copy.deepcopy(snap)))
    snap["firewallOwners"] = []
    after = exposure(detector.analyse(snap))
    assert (before["severity"], after["severity"]) == ("info", "warning")
    assert before["key"] != after["key"]


@pytest.mark.parametrize("state,severity,says", [
    (None, "warning", "harden.ps1"), ("on", "info", "not being applied now"), ("off", "info", "not being applied now")])
def test_a_wide_rule_that_is_not_applied_is_only_noted(analyse, snap, state, severity, says):
    snap["firewallWideAllows"] = [{"rule": "Example wide", "name": "Example-Wide", "protocol": "Any",
                                   "profiles": ["Public"], "remoteAddresses": ["Any"], "owner": ""}]
    if state:
        owned_by(snap, state)
    [event] = [e for e in analyse(snap) if e["kind"] == "inbound-rule"]
    assert event["severity"] == severity and says in event["detail"]


def test_block_all_incoming_is_not_called_letting_everything_in(analyse, snap):
    snap["firewall"][0].update(allowRules=False, effectiveInbound="AllowInbound")
    assert firewall_findings(analyse(snap)) == {}
    assert port_reachable(3389, PUBLIC, snap)[0] == "blocked"


@pytest.mark.parametrize("state,severity", [(None, "warning"), ("on", "info")])
def test_an_adapter_the_firewall_is_off_for_is_reported(analyse, snap, state, severity):
    snap["firewall"][0]["disabledInterfaces"] = "Example adapter"      # one name arrives unwrapped
    if state:
        owned_by(snap, state)
    data = normalise_snapshot(listen(snap))
    event = firewall_findings(analyse(data))["fw:adapter:Public:Example adapter" + (":covered" if state else "")]
    assert event["severity"] == severity and "Example adapter" in event["detail"]
    assert event["meta"]["problem"] == "adapter-off"
    assert exposure(analyse(data))["meta"]["reachable"] == "unknown"
    data["firewall"][0]["enabled"] = False                              # off altogether says enough
    assert not [k for k in firewall_findings(analyse(data)) if k.startswith("fw:adapter")]


def test_nothing_is_promised_when_it_is_not_known_who_filters(page, in_charge, analyse):
    page.snapshot["firewallOwnersRead"] = False
    assert "Could not tell" in page.post("/api/block", action="block", ip="203.0.113.5").get_json()["warning"]
    assert "Could not tell" in page.post("/api/firewall", action="off", name="Example-RDP-In").get_json()["warning"]
    assert not any("can no longer reach" in m or "no longer lets" in m for _, m in page.toasts)
    event = exposure(analyse(listen(page.snapshot)))
    assert event["meta"]["reachable"] == "unknown" and "no ZeroTier peer can reach it" not in event["detail"]


def test_a_rule_switched_back_on_is_not_followed_by_all_is_well(page, in_charge):
    """The ports were last compared with the rules while it was off."""
    listen(page.snapshot)
    page.post("/api/firewall", action="off", name="Example-RDP-In")
    assert page.get("/api/firewall")["check"]["listeners"][0]["status"] == "blocked"
    page.app.poller._fw_asked = False
    check = page.post("/api/firewall", action="on", name="Example-RDP-In").get_json()["check"]
    assert check["listeners"][0]["status"] == "unknown"
    assert {i["id"]: i["state"] for i in check["items"]}["listening"] == "unknown"
    assert page.app.poller._fw_asked is True           # and they are compared on the next pass


@pytest.mark.parametrize("which", PROBLEMS)
def test_a_problem_is_announced_afresh_when_the_other_product_is_gone(snap, which):
    key, _, _, spoil = PROBLEMS[which]
    spoil(snap)
    detector = Detector(notify=False)
    detector.analyse(copy.deepcopy(owned_by(snap)))
    snap["firewallOwners"] = []
    event = firewall_findings(detector.analyse(snap))[key]
    assert event["severity"] == "warning" and event.get("new") is True


def test_one_adapter_put_right_is_not_a_new_alert(snap):
    snap["firewall"][0]["disabledInterfaces"] = ["Adapter A", "Adapter B"]
    detector = Detector(notify=False)
    assert len(firewall_findings(detector.analyse(copy.deepcopy(snap)))) == 2
    snap["firewall"][0]["disabledInterfaces"] = ["Adapter A"]
    [event] = firewall_findings(detector.analyse(snap)).values()
    assert not event.get("new") and "Adapter A" in event["detail"]


def test_a_wide_rule_is_only_noted_where_everything_is_blocked(analyse, snap):
    snap["firewallWideAllows"] = [{"rule": "Example wide", "name": "Example-Wide", "protocol": "Any",
                                   "profiles": ["Any"], "remoteAddresses": ["Any"], "owner": ""}]
    [event] = [e for e in analyse(snap) if e["kind"] == "inbound-rule"]
    assert event["severity"] == "warning"
    snap["firewall"][0]["allowRules"] = False
    [event] = [e for e in analyse(snap) if e["kind"] == "inbound-rule"]
    assert event["severity"] == "info" and "block all incoming connections" in event["detail"]
