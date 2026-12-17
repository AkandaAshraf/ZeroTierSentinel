"""The full firewall check: judgements on facts that are already read.

Nothing here reads or changes a firewall. Snapshots are made up, and the rule
rows go through firewall.describe, so a change to what one module hands the
other shows up here.
"""
import pytest

from ztmon import firewall, fwcheck

SUITE = "Example Security"


@pytest.fixture
def healthy(snap):
    """A PC with nothing to report: Windows Firewall on, everything read."""
    snap["firewall"] = [profile(name) for name in fwcheck.PROFILES]
    snap.update(firewallOwners=[], firewallOwnersRead=True, firewallActiveProfiles=["Public"],
                firewallServices={"mpssvc": "Running", "BFE": "Running"}, errors={})
    return snap


def profile(name, **extra):
    return {"profile": name, "enabled": True, "inbound": "NotConfigured",
            "effectiveInbound": "BlockInbound", "allowRules": True, **extra}


def listener(port, proc="demo.exe", local="0.0.0.0", **extra):
    return {"state": "Listen", "lport": port, "local": local, "proc": proc,
            "path": f"C:\\Demo\\{proc}", **extra}


def allow(port, **extra):
    """A rule as the collector reports it, which is what listeners are matched with."""
    return {"port": port, "profiles": ["Any"], "rule": "Demo rule", **extra}


def rule(name="Demo-In", **extra):
    """A rule as the Firewall card lists it. Harmless unless told otherwise."""
    row = {"name": name, "displayName": name, "enabled": True, "profile": "Public",
           "source": "Local", "owned": False, "known": True, "protocol": "TCP",
           "localPorts": ["8080"], "program": "", "remote": ["Any"], "edge": "Block",
           "programState": ""}
    row.update(extra)
    return firewall.describe(row)


def owned_by(snap, state, name=SUITE):
    snap["firewallOwners"] = [{"name": name, "state": state}]
    return snap


def items(result):
    return {i["id"]: i for i in result["items"]}


def item(snap, key, rules=()):
    return items(fwcheck.check(snap, list(rules)))[key]


def flagged(snap, *rules):
    """Which rule items name a rule, and which rules they name."""
    found = fwcheck.check(snap, list(rules))["items"]
    return {i["id"]: i["rules"] for i in found if i.get("rules")}


# --------------------------------------------------------------- the whole check
def test_nothing_wrong_is_reported_as_fine(healthy):
    result = fwcheck.check(healthy, [rule()])
    assert result["state"] == "ok" and result["inForce"] is True
    assert result["headline"] == "The firewall is on, and no holes were found"
    assert {i["state"] for i in result["items"]} == {"ok"}
    assert [i["id"] for i in result["items"]] == [
        "owner", "service", "profiles", "listening",
        "sensitive", "wide", "programs", "plantable", "edge", "missing"]
    assert result["listeners"] == [] and result["listenersTotal"] == 0


@pytest.mark.parametrize("snapshot", [{}, {"ok": False, "fatal": "starting up"}])
def test_before_the_first_reading_nothing_is_claimed(snapshot):
    result = fwcheck.check(snapshot, [rule(localPorts=["3389"])])
    assert result == {"state": "unknown", "headline": "The firewall has not been checked yet",
                      "inForce": None, "items": [], "listeners": [], "listenersTotal": 0}


def test_a_snapshot_with_none_of_the_facts_is_never_fine():
    result = fwcheck.check({"ok": True}, [], rules_read=False)
    assert result["state"] == "unknown" and result["inForce"] is None
    assert {i["state"] for i in result["items"]} == {"unknown"}


def test_the_worst_answer_decides_the_state_and_headline(healthy):
    def outcome(rules):
        result = fwcheck.check(healthy, rules)
        return result["state"], result["headline"]

    gone = rule("Gone", program="C:\\Demo\\gone.exe", programState="missing")
    unread = rule("Unread", known=False)
    remote_desktop = rule("Remote", localPorts=["3389"])
    assert outcome([gone]) == ("note", "The firewall is on, and nothing needs changing")
    assert outcome([gone, unread]) == ("unknown", "Part of the firewall could not be checked")
    assert outcome([gone, unread, remote_desktop]) == (
        "warn", "The firewall is on, but lets in more than it should")
    healthy["firewallServices"]["BFE"] = "Stopped"
    assert outcome([gone, unread, remote_desktop]) == (
        "bad", "The firewall is not protecting this PC")


def test_every_state_has_a_rank_and_a_headline():
    assert set(fwcheck.RANK) == set(fwcheck._HEADLINES)
    assert sorted(fwcheck.RANK, key=fwcheck.RANK.get) == ["ok", "note", "unknown", "warn", "bad"]


@pytest.mark.parametrize("error,read,detail", [
    ("reading the firewall rules timed out", True, "reading the firewall rules timed out"),
    ("needs admin rights", False, "needs admin rights"),
    (None, False, "They have not been read yet."),
    ("", False, "They have not been read yet."),
])
def test_rules_that_were_not_read_are_not_judged(healthy, error, read, detail):
    # an old list may still be there after a failed read
    result = fwcheck.check(healthy, [rule(localPorts=["3389"])], error, read)
    found = items(result)
    assert found["rules"]["state"] == "unknown" and found["rules"]["detail"] == detail
    assert not {"sensitive", "wide", "plantable", "edge", "missing"} & set(found)
    assert result["state"] == "unknown"


# ------------------------------------------------------------------ who filters
@pytest.mark.parametrize("state,answer,says", [
    ("on", "note", "filters the traffic, not Windows Firewall"),
    ("ON", "note", "filters the traffic, not Windows Firewall"),
    ("off", "bad", "but is off"),
    ("snoozed", "bad", "but is snoozed"),
    ("expired", "bad", "but is expired"),
    ("unknown", "unknown", "has taken over the firewall"),
    ("something new", "unknown", "has taken over the firewall"),
    (None, "unknown", "has taken over the firewall"),
])
def test_another_product_in_charge(healthy, state, answer, says):
    result = fwcheck.check(owned_by(healthy, state), [])
    owner = items(result)["owner"]
    assert owner["state"] == answer
    assert owner["title"].startswith(SUITE) and says in owner["title"]
    assert result["inForce"] is False
    if answer == "bad":
        assert result["state"] == "bad"
        assert result["headline"] == "The firewall is not protecting this PC"
    else:
        assert result["state"] != "ok"
        assert result["headline"].startswith(f"{SUITE} is in charge of the firewall")


@pytest.mark.parametrize("states,speaks", [
    (["off", "on"], "on"), (["expired", "unknown"], "unknown"), (["off", "snoozed"], "off")])
def test_with_several_products_one_speaks_for_the_rest(healthy, states, speaks):
    healthy["firewallOwners"] = [{"name": f"Example {s}", "state": s} for s in states]
    assert item(healthy, "owner")["title"].startswith(f"Example {speaks} ")


@pytest.mark.parametrize("name", ["", None, "  "])
def test_a_product_without_a_name_still_counts(healthy, name):
    result = fwcheck.check(owned_by(healthy, "on", name), [])
    assert result["headline"].startswith("another program is in charge")


@pytest.mark.parametrize("read", [False, None, "yes"])
def test_not_knowing_who_is_in_charge_is_not_fine(healthy, read):
    healthy["firewallOwnersRead"] = read
    result = fwcheck.check(healthy, [])
    assert items(result)["owner"]["state"] == "unknown"
    assert result["state"] == "unknown" and result["inForce"] is None


def test_a_product_that_was_found_counts_even_if_the_list_broke_off(healthy):
    owned_by(healthy, "on")["firewallOwnersRead"] = False
    result = fwcheck.check(healthy, [])
    assert items(result)["owner"]["state"] == "note" and result["inForce"] is False


# ----------------------------------------------------------------- the services
@pytest.mark.parametrize("services,named", [
    ({"mpssvc": "Stopped", "BFE": "Running"}, "Not running: mpssvc."),
    ({"mpssvc": "Running", "BFE": "Stopped"}, "Not running: BFE."),
    ({"mpssvc": "Stopped", "BFE": "Paused"}, "Not running: mpssvc, BFE."),
    ({"mpssvc": "Stopped"}, "Not running: mpssvc."),        # the other one unread
])
def test_a_stopped_service_means_nothing_is_filtered(healthy, services, named):
    healthy["firewallServices"] = services
    service = item(healthy, "service")
    assert service["state"] == "bad" and named in service["detail"]


@pytest.mark.parametrize("services", [
    None, {}, [], "Running", 4, {"mpssvc": "Running"}, {"BFE": "Running"},
    {"mpssvc": "Running", "BFE": ""}, {"mpssvc": None, "BFE": "Running"}])
def test_a_service_that_was_not_read_is_unknown(healthy, services):
    healthy["firewallServices"] = services
    result = fwcheck.check(healthy, [])
    assert items(result)["service"]["state"] == "unknown" and result["state"] == "unknown"


def test_the_service_state_is_read_in_any_case(healthy):
    healthy["firewallServices"] = {"mpssvc": "running", "BFE": "RUNNING"}
    assert item(healthy, "service")["state"] == "ok"


# ----------------------------------------------------------------- the profiles
def test_profiles_that_are_on_say_which_is_in_use(healthy):
    healthy["firewallActiveProfiles"] = ["Public", "Private"]
    profiles = item(healthy, "profiles")
    assert profiles["state"] == "ok"
    assert profiles["detail"] == "Domain, Private and Public. In use right now: Private, Public."


def test_profiles_are_fine_without_knowing_which_is_in_use(healthy):
    healthy["firewallActiveProfiles"] = []
    profiles = item(healthy, "profiles")
    assert profiles["state"] == "ok" and "In use" not in profiles["detail"]


@pytest.mark.parametrize("change,says", [
    ({"enabled": False}, "Off: Private."),
    ({"enabled": None}, "Off: Private."),
    ({"effectiveInbound": "AllowInbound"},
     "Lets everything in unless a rule blocks it: Private."),
    ({"effectiveInbound": "", "inbound": "Allow"},
     "Lets everything in unless a rule blocks it: Private."),
])
@pytest.mark.parametrize("active,state", [
    (["Private"], "bad"),       # on that network now
    (["Public"], "warn"),       # not now, but at the next place
    ([], "bad"),                # not known: assume the worst
])
def test_a_profile_that_lets_everything_in(healthy, change, says, active, state):
    healthy["firewall"][1].update(change)
    healthy["firewallActiveProfiles"] = active
    profiles = item(healthy, "profiles")
    assert profiles["state"] == state and says in profiles["detail"]
    assert ("In use right now: Private." in profiles["detail"]) is (active == ["Private"])


def test_off_and_allowing_profiles_are_told_apart(healthy):
    healthy["firewall"] = [profile("Public", enabled=False), profile("Domain", enabled=False),
                           profile("Private", effectiveInbound="Allow")]
    assert item(healthy, "profiles")["detail"] == (
        "Off: Domain, Public. Lets everything in unless a rule blocks it: Private. "
        "In use right now: Public.")


@pytest.mark.parametrize("rows,names", [
    ([], "Domain, Private, Public"),
    (None, "Domain, Private, Public"),
    ([profile("Public")], "Domain, Private"),
    ([profile("Domain"), profile("Private"), profile("Public", effectiveInbound=None)], "Public"),
    ([profile("Domain"), profile("Public", inbound=None, effectiveInbound="")],
     "Private, Public"),            # one missing, one without an answer
])
def test_a_profile_that_was_not_read_is_unknown(healthy, rows, names):
    healthy["firewall"] = rows
    result = fwcheck.check(healthy, [])
    profiles = items(result)["profiles"]
    assert profiles["state"] == "unknown" and profiles["detail"] == f"Not known: {names}."
    assert result["state"] == "unknown"


def test_block_all_incoming_is_mentioned(healthy):
    healthy["firewall"][2]["allowRules"] = False
    healthy["firewall"][0]["allowRules"] = False
    profiles = item(healthy, "profiles")
    assert profiles["state"] == "ok"
    assert "Blocking everything, even what rules allow: Domain, Public." in profiles["detail"]


def test_block_all_incoming_closes_a_port_a_rule_opens(healthy):
    healthy.update(tcp=[listener(3389)], firewallAllowPorts=[allow(3389)])
    assert fwcheck.listeners(healthy)[0]["status"] == "open"
    healthy["firewall"][2]["allowRules"] = False        # Public, the one in use
    assert fwcheck.listeners(healthy)[0]["status"] == "blocked"


@pytest.mark.parametrize("value,expected", [
    (None, set()), ([], set()), (["Public"], {"Public"}),
    (["Private", "Private", "Domain"], {"Private", "Domain"}),
    (["public", "Any", "", None, 4], set()),
])
def test_only_real_profile_names_count_as_in_use(value, expected):
    assert fwcheck.active_profiles({"firewallActiveProfiles": value}) == expected


# ---------------------------------------------------------------- the listeners
@pytest.mark.parametrize("local", [
    "127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1", "0:0:0:0:0:0:0:1", " 127.0.0.1 "])
def test_a_loopback_listener_is_left_out(healthy, local):
    healthy["tcp"] = [listener(3389, local=local)]
    assert fwcheck.listeners(healthy) == []


@pytest.mark.parametrize("local", [
    "0.0.0.0", "::", "192.0.2.4", "2001:db8::4", "fe80::4%12", "::ffff:192.0.2.4", "", None])
def test_a_listener_others_could_try_is_included(healthy, local):
    healthy["tcp"] = [listener(3389, local=local)]
    [row] = fwcheck.listeners(healthy)
    assert row["port"] == 3389 and row["service"] == "RDP" and row["sensitive"] is True
    assert row["status"] == "blocked"


@pytest.mark.parametrize("port", [True, False, 0, -1, 65536, None, "3389", 3389.0, [3389]])
def test_a_port_that_is_not_a_port_is_left_out(healthy, port):
    healthy["tcp"] = [listener(port)]
    assert fwcheck.listeners(healthy) == []


@pytest.mark.parametrize("port", [1, 65535])
def test_the_first_and_last_port_count(healthy, port):
    healthy["tcp"] = [listener(port)]
    assert [r["port"] for r in fwcheck.listeners(healthy)] == [port]


@pytest.mark.parametrize("state", ["Established", "TimeWait", "", None])
def test_only_listening_sockets_count(healthy, state):
    healthy["tcp"] = [listener(3389, state=state)]
    assert fwcheck.listeners(healthy) == []


def test_one_row_per_port_and_program(healthy):
    healthy["tcp"] = [listener(8080), listener(8080, local="::"), listener(8080, "other.exe")]
    assert [(r["port"], r["proc"]) for r in fwcheck.listeners(healthy)] == [
        (8080, "demo.exe"), (8080, "other.exe")]


@pytest.mark.parametrize("turned", [False, True])
def test_the_least_safe_answer_speaks_for_a_program(healthy, turned):
    # two copies of one program: a rule lets in only the second
    rows = [listener(8080), listener(8080, path="C:\\Other\\demo.exe")]
    healthy["tcp"] = rows[::-1] if turned else rows
    healthy["firewallAllowPorts"] = [allow(8080, program="C:\\Other\\demo.exe")]
    [row] = fwcheck.listeners(healthy)
    assert row["status"] == "open" and "Demo rule" in row["why"]


def test_listeners_are_sorted_least_safe_first(healthy):
    healthy["tcp"] = [listener(8080), listener(445), listener(50001), listener(3389),
                      listener(9000, "b.exe"), listener(9000, "a.exe"),
                      listener(50002, path=None)]
    healthy["firewallAllowPorts"] = [allow(50001), allow(3389),
                                     allow(50002, program="C:\\Demo\\x.exe")]
    assert [(r["status"], r["port"], r["proc"]) for r in fwcheck.listeners(healthy)] == [
        ("open", 3389, "demo.exe"), ("open", 50001, "demo.exe"),
        ("unknown", 50002, "demo.exe"),
        ("blocked", 445, "demo.exe"), ("blocked", 8080, "demo.exe"),
        ("blocked", 9000, "a.exe"), ("blocked", 9000, "b.exe")]


def test_a_lesser_port_is_named_but_not_sensitive(healthy):
    healthy.update(tcp=[listener(8888)], firewallAllowPorts=[allow(8888)])
    [row] = fwcheck.listeners(healthy)
    assert row["service"] == "Jupyter / dev server" and row["sensitive"] is False
    # the findings warn about it, so the check does not say that all is well
    assert item(healthy, "listening")["state"] == "warn"


def test_names_from_outside_are_cleaned_and_cut(healthy):
    healthy["tcp"] = [listener(8080, "a\u202eb " + "x" * 200), listener(8081, None)]
    healthy["firewallAllowPorts"] = [allow(8080, rule="y" * 900)]
    first, second = fwcheck.listeners(healthy)
    assert first["proc"].startswith("ab x") and len(first["proc"]) == 60
    assert len(first["why"]) == 300
    assert second["proc"] == ""


def test_listeners_are_judged_on_the_networks_in_use(healthy):
    healthy.update(tcp=[listener(8080)], firewallAllowPorts=[allow(8080, profiles=["Private"])])
    assert fwcheck.listeners(healthy)[0]["status"] == "blocked"     # on a Public network
    healthy["firewallActiveProfiles"] = []                          # not known: all of them
    assert fwcheck.listeners(healthy)[0]["status"] == "open"


def test_only_the_first_hundred_listeners_are_sent_and_all_are_counted(healthy):
    healthy["tcp"] = [listener(p) for p in range(50000, 50130)]
    healthy["firewallAllowPorts"] = [allow(50129)]
    result = fwcheck.check(healthy, [])
    assert len(result["listeners"]) == fwcheck.LISTENERS_SHOWN == 100
    assert result["listenersTotal"] == 130
    assert result["listeners"][0]["port"] == 50129          # the open one is not cut off
    assert "Of 130 TCP ports" in items(result)["listening"]["detail"]


@pytest.mark.parametrize("change", [
    {"tcp": None}, {"tcp": [], "errors": {"tcp": "Access is denied."}},
    {"tcp": [listener(8080)], "errors": {"tcp": "broke off"}}])
def test_a_list_of_ports_that_was_not_read_is_unknown(healthy, change):
    healthy.update(change)
    result = fwcheck.check(healthy, [])
    assert items(result)["listening"]["state"] == "unknown" and result["state"] == "unknown"


@pytest.mark.parametrize("errors", [{"udp": "broke off"}, {}, None])
def test_errors_elsewhere_do_not_spoil_the_port_list(healthy, errors):
    healthy["errors"] = errors
    assert item(healthy, "listening")["state"] == "ok"


def test_an_open_sensitive_port_is_a_warning(healthy):
    healthy.update(tcp=[listener(3389), listener(8080), listener(9000)],
                   firewallAllowPorts=[allow(3389), allow(8080)])
    result = fwcheck.check(healthy, [])
    listening = items(result)["listening"]
    assert listening["state"] == "warn" and result["state"] == "warn"
    assert listening["detail"] == ("Other machines can reach RDP (3389). Of 3 TCP ports that programs "
                                   "listen on: 2 open, 1 blocked, 0 not certain. UDP, and ports "
                                   "open to this PC only, are not counted. Block rules are not "
                                   "looked at, so one may still close a port called open.")


def test_a_sensitive_port_held_by_two_programs_is_named_once(healthy):
    healthy.update(tcp=[listener(22, "a.exe"), listener(22, "b.exe")],
                   firewallAllowPorts=[allow(22)])
    assert item(healthy, "listening")["detail"].count("SSH (22)") == 1


def test_a_port_that_is_not_certain_outranks_an_ordinary_open_one(healthy):
    healthy.update(tcp=[listener(8080), listener(8081, path=None)],
                   firewallAllowPorts=[allow(8080), allow(8081, program="C:\\Demo\\x.exe")])
    listening = item(healthy, "listening")
    assert listening["state"] == "unknown"
    assert "1 open, 0 blocked, 1 not certain" in listening["detail"]


@pytest.mark.parametrize("ports,title", [
    ([8080], "1 listening TCP port can be reached from other machines"),
    ([8080, 8081], "2 listening TCP ports can be reached from other machines")])
def test_ordinary_open_ports_are_only_noted(healthy, ports, title):
    healthy.update(tcp=[listener(p) for p in ports], firewallAllowPorts=[allow(p) for p in ports])
    listening = item(healthy, "listening")
    assert listening["state"] == "note" and listening["title"] == title


def test_without_the_rules_a_port_is_not_called_blocked(healthy):
    healthy.update(tcp=[listener(8080)], firewallRulesScanned=False)
    assert item(healthy, "listening")["state"] == "unknown"


def test_with_the_service_stopped_every_port_is_open(healthy):
    healthy["tcp"] = [listener(8080)]
    healthy["firewallServices"]["mpssvc"] = "Stopped"
    assert fwcheck.listeners(healthy)[0]["status"] == "open"


# -------------------------------------------------------------------- the rules
@pytest.mark.parametrize("ports,hit", [
    (["3389"], {3389}), (["22", "445"], {22, 445}), (["8080"], set()), ([], set()),
    (["440-450"], {445}), (["445-445"], {445}), (["446-500"], set()), (["400-445"], {445}),
    (["1-65535"], {22, 445, 3389}),
    (["450-440"], set()),                                       # the wrong way round
    (["Any"], set()), (["RPC"], set()), (["Teredo", "22"], {22}),
    (["445-"], set()), (["-445"], set()), (["-"], set()), ([""], set()), (["1-2-3"], set()),
    (["0x1BD"], set()), (["445.0"], set()),
])
def test_which_ports_a_rule_names(ports, hit):
    assert fwcheck._covers(ports, frozenset({22, 445, 3389})) == hit


@pytest.mark.parametrize("ports", [["3389"], ["8080", "445"], ["3000-4000"]])
def test_a_rule_that_opens_a_sensitive_port_to_anyone(healthy, ports):
    found = item(healthy, "sensitive", [rule(localPorts=ports)])
    assert found["state"] == "warn" and found["rules"] == ["Demo-In"]
    assert found["title"] == "1 rule for a sensitive port, open to anyone"


@pytest.mark.parametrize("protocol,counts", [
    ("TCP", True), ("tcp", True), ("6", True), ("Any", True), ("", True), (None, True),
    ("UDP", False), ("17", False), ("ICMPv4", False)])
def test_sensitive_ports_are_tcp_ports(healthy, protocol, counts):
    found = flagged(healthy, rule(localPorts=["3389"], protocol=protocol))
    assert ("sensitive" in found) is counts


@pytest.mark.parametrize("remote,counts", [
    (["Any"], True), ([], True), (["*"], True),
    (["LocalSubnet"], True),                # a ZeroTier peer can be on a local subnet too
    (["10.10.10.0/24"], True),              # the ZeroTier subnet itself
    (["10.10.10.0/255.255.255.0"], True),
    (["192.0.2.7", "10.10.10.55"], True),   # one of them is a peer
    (["10.10.10.1-10.10.10.99"], True),
    (["not an address"], True),             # not understood: never called safe
    (["192.0.2.7"], False), (["192.0.2.0/24"], False), (["192.0.2.1-192.0.2.9"], False),
    (["2001:db8::/32"], False), (["DNS"], False),
])
def test_a_rule_limited_to_some_addresses_is_not_open_to_anyone(healthy, remote, counts):
    found = flagged(healthy, rule(localPorts=["3389"], remote=remote))
    assert found == ({"sensitive": ["Demo-In"]} if counts else {})


@pytest.mark.parametrize("profiles,active,counts", [
    ("Public", ["Private"], True),                  # strangers are there
    ("Any", ["Private"], True), ("", ["Private"], True),
    ("Private", ["Private"], True), ("Domain, Private", ["Private"], True),
    ("Domain", ["Private"], False), ("Private", ["Public"], False),
])
def test_a_rule_counts_on_public_and_on_a_network_in_use(healthy, profiles, active, counts):
    healthy["firewallActiveProfiles"] = active
    found = flagged(healthy, rule(localPorts=["3389"], profile=profiles))
    assert ("sensitive" in found) is counts


def test_a_rule_for_one_store_app_is_left_out(healthy):
    assert flagged(healthy, rule(localPorts=["3389"], owned=True, edge="Allow",
                                 program="C:\\Demo\\a.exe", programState="replaceable")) == {}


def test_a_rule_with_no_program_and_no_port(healthy):
    found = flagged(healthy, rule("All", localPorts=["Any"], protocol="Any"),
                    rule("None", localPorts=[]),
                    rule("Ping", localPorts=["Any"], protocol="ICMPv4"),
                    rule("Program", localPorts=["Any"], program="C:\\Demo\\a.exe",
                         programState="ok"),
                    rule("Scoped", localPorts=["Any"], remote=["192.0.2.7"]))
    assert found == {"wide": ["All", "None"], "programs": ["Program"]}


@pytest.mark.parametrize("state,key", [
    ("ok", None), ("replaceable", "plantable"), ("missing-plantable", "plantable"),
    ("missing", "missing"), ("unknown", "unsure")])
def test_the_program_a_rule_trusts(healthy, state, key):
    found = flagged(healthy, rule(program="C:\\Demo\\a.exe", programState=state))
    # one rule is never counted twice
    assert found == ({key: ["Demo-In"]} if key else {})


def test_the_weight_of_each_program_answer(healthy):
    def weight(key, program_state):
        return item(healthy, key, [rule(program="C:\\Demo\\a.exe",
                                        programState=program_state)])["state"]
    assert weight("plantable", "replaceable") == "warn"
    assert weight("plantable", "missing-plantable") == "warn"
    assert weight("missing", "missing") == "note"
    assert weight("unsure", "unknown") != "ok"


@pytest.mark.parametrize("extra", [{"remote": ["192.0.2.7"]}, {"profile": "Domain"}])
def test_a_missing_program_behind_a_narrow_rule_is_only_left_over(healthy, extra):
    found = flagged(healthy, rule(program="C:\\Demo\\a.exe", programState="missing-plantable",
                                  **extra))
    assert found == {"missing": ["Demo-In"]}


def test_missing_and_replaceable_programs_are_counted_apart(healthy):
    found = flagged(healthy, *(rule(s, program=f"C:\\Demo\\{s}.exe", programState=s)
                               for s in ("missing", "missing-plantable", "replaceable", "ok")))
    assert found == {"plantable": ["missing-plantable", "replaceable"], "missing": ["missing"]}


@pytest.mark.parametrize("edge,counts", [
    ("Allow", True), ("allow", True), ("Block", False), ("DeferToUser", False),
    ("DeferToApp", False), ("", False), (None, False)])
def test_edge_traversal(healthy, edge, counts):
    found = item(healthy, "edge", [rule(edge=edge)])
    assert found["rules"] == (["Demo-In"] if counts else [])
    assert found["state"] == ("warn" if counts else "ok")


def test_a_rule_that_could_not_be_read_is_unknown(healthy):
    result = fwcheck.check(healthy, [rule(known=False, localPorts=["3389"], edge="Allow")])
    unread = items(result)["unread"]
    assert unread["state"] == "unknown" and unread["title"] == "1 rule could not be read"
    assert result["state"] == "unknown"


def test_one_rule_can_have_several_faults(healthy):
    found = flagged(healthy, rule(localPorts=["3389"], edge="Allow", program="C:\\Demo\\a.exe",
                                  programState="replaceable"))
    assert set(found) == {"sensitive", "plantable", "edge"}


def test_only_the_first_five_hundred_names_are_sent_and_all_are_counted(healthy):
    many = [rule(f"Demo-{n}", localPorts=["3389"]) for n in range(501)]
    found = item(healthy, "sensitive", many)
    assert found["title"].startswith("501 rules ")
    assert found["rules"] == [f"Demo-{n}" for n in range(500)]
    assert fwcheck.RULES_SHOWN == 500


# ------------------------------------------------------ with another product on
def test_nothing_is_called_blocked_while_another_product_filters(healthy):
    healthy.update(tcp=[listener(8080), listener(3389)], firewallAllowPorts=[allow(8080)])
    before = {r["port"]: r["status"] for r in fwcheck.listeners(healthy)}
    assert before == {8080: "open", 3389: "blocked"}
    result = fwcheck.check(owned_by(healthy, "on"), [])
    assert {r["port"]: r["status"] for r in result["listeners"]} == {8080: "open", 3389: "unknown"}
    assert all(SUITE in r["why"] for r in result["listeners"])
    assert "0 blocked" in items(result)["listening"]["detail"]


def test_what_windows_firewall_would_let_in_is_worded_as_such(healthy):
    healthy.update(tcp=[listener(3389)], firewallAllowPorts=[allow(3389)])
    detail = item(owned_by(healthy, "on"), "listening")["detail"]
    assert detail.startswith("Windows Firewall would let other machines reach RDP (3389).")


def test_rule_warnings_become_notes_while_another_product_filters(healthy):
    rules = [rule("Remote", localPorts=["3389"]), rule("Wide", localPorts=["Any"]),
             rule("Edge", edge="Allow"),
             rule("Plant", program="C:\\Demo\\a.exe", programState="replaceable")]
    keys = ("sensitive", "wide", "plantable", "edge")
    found = items(fwcheck.check(healthy, rules))
    assert {found[k]["state"] for k in keys} == {"warn"}
    result = fwcheck.check(owned_by(healthy, "on"), rules)
    found = items(result)
    assert {found[k]["state"] for k in keys} == {"note"} and result["state"] == "note"
    assert all(found[k]["rules"] for k in keys)         # still listed


@pytest.mark.parametrize("change", [
    {"firewallServices": {"mpssvc": "Stopped", "BFE": "Running"}},
    {"firewall": [profile(name, enabled=False) for name in fwcheck.PROFILES]}])
def test_windows_firewall_being_off_is_only_noted_while_another_product_filters(healthy, change):
    healthy.update(change)
    assert fwcheck.check(healthy, [])["state"] == "bad"
    result = fwcheck.check(owned_by(healthy, "on"), [])
    assert result["state"] == "note"
    assert result["headline"].startswith(f"{SUITE} is in charge")


# ------------------------------------------------ never fine without a reason
@pytest.mark.parametrize("age", [{"stale": True, "staleReason": "timed out"}, {"blind": True}])
def test_old_answers_are_called_old(healthy, age):
    healthy.update(age)
    result = fwcheck.check(healthy, [rule()])
    assert items(result)["age"]["state"] == "unknown" and result["state"] == "unknown"
    assert ("timed out" in items(result)["age"]["detail"]) is ("staleReason" in age)


def test_a_private_rule_counts_when_the_network_in_use_is_not_known(healthy):
    healthy["firewallActiveProfiles"] = []
    assert flagged(healthy, rule(localPorts=["3389"], profile="Private")) == {"sensitive": ["Demo-In"]}


@pytest.mark.parametrize("remote", [
    ["0.0.0.0/0"], ["::/0"], ["0.0.0.0/0.0.0.0"], ["0.0.0.0-255.255.255.255"],
    ["0.0.0.0/1", "128.0.0.0/1"], ["1.0.0.0-223.255.255.255"], ["2000::/3"],
    ["0.0.0.0-127.255.255.255", "128.0.0.0-255.255.255.255"], ["1.0.0.0-126.255.255.255"],
    ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]])
@pytest.mark.parametrize("joined", [True, False])
def test_the_whole_internet_is_anyone_even_without_zerotier(healthy, remote, joined):
    if not joined:
        healthy["ztInterfaces"] = []
    assert flagged(healthy, rule(localPorts=["3389"], remote=remote)) == {"sensitive": ["Demo-In"]}


@pytest.mark.parametrize("word", ["RPCEPMap", "rpcepmap"])
def test_a_port_keyword_that_means_a_sensitive_port(healthy, word):
    assert flagged(healthy, rule(localPorts=[word])) == {"sensitive": ["Demo-In"]}


def test_a_program_let_in_on_every_port_is_noted(healthy):
    found = item(healthy, "programs", [
        rule("Tool", program="C:\\Demo\\remote.exe", programState="ok", localPorts=["Any"], protocol="Any"),
        rule("Scoped", program="C:\\Demo\\b.exe", programState="ok", localPorts=[], remote=["192.0.2.7"]),
        rule("One port", program="C:\\Demo\\c.exe", programState="ok"),
        rule("Ping", program="C:\\Demo\\d.exe", programState="ok", localPorts=[], protocol="ICMPv6")])
    assert found["state"] == "note" and found["rules"] == ["Tool"]


@pytest.mark.parametrize("state", ["unknown", "weird", ""])
def test_a_program_nobody_could_look_at_is_not_fine(healthy, state):
    result = fwcheck.check(healthy, [rule(program="C:\\Demo\\a.exe", programState=state)])
    found = items(result)
    assert found["unsure"]["state"] == "unknown" and result["state"] == "unknown"
    assert "that was looked at" in found["missing"]["title"]
    assert "that was looked at" in found["plantable"]["title"]


def test_a_program_not_looked_at_behind_a_narrow_rule_is_only_noted(healthy):
    narrow = rule(program="C:\\Demo\\a.exe", programState="unknown", remote=["192.0.2.7"])
    assert item(healthy, "unsure", [narrow])["state"] == "note"


# --------------------------------------------------------- "block all incoming"
def test_block_all_incoming_wins_over_allowing_by_default(healthy):
    healthy["tcp"] = [listener(3389)]
    for p in healthy["firewall"]:
        p.update(allowRules=False, effectiveInbound="AllowInbound")
    result = fwcheck.check(healthy, [])
    assert result["state"] == "ok" and result["listeners"][0]["status"] == "blocked"


def test_rules_do_not_matter_where_everything_is_blocked(healthy):
    rules = [rule("Any", localPorts=["3389"], profile="Any"), rule("Public", localPorts=["3389"])]
    healthy["firewall"][2]["allowRules"] = False            # Public only
    healthy["firewallActiveProfiles"] = ["Private"]
    assert flagged(healthy, *rules) == {"sensitive": ["Any"]}
    healthy["firewall"][1]["allowRules"] = False            # and Private
    assert flagged(healthy, *rules) == {}


def test_a_profile_that_is_off_is_not_blocking_everything(healthy):
    healthy["firewall"][2].update(allowRules=False, enabled=False)
    assert flagged(healthy, rule(localPorts=["3389"])) == {"sensitive": ["Demo-In"]}


# ------------------------------------------------- off for one network adapter
def test_an_adapter_left_out_is_a_warning_and_nothing_is_called_blocked(healthy):
    healthy["tcp"] = [listener(8080)]
    healthy["firewall"][2]["disabledInterfaces"] = ['Example "VPN" adapter']
    result = fwcheck.check(healthy, [])
    profiles = items(result)["profiles"]
    assert profiles["state"] == "warn" and result["state"] == "warn"
    assert "Switched off on Public networks for: Example 'VPN' adapter." in profiles["detail"]
    assert result["listeners"][0]["status"] == "unknown"
    assert result["headline"] == "The firewall needs a look"
    # also where everything else is blocked
    healthy["firewall"][2]["allowRules"] = False
    assert fwcheck.listeners(healthy)[0]["status"] == "unknown"


@pytest.mark.parametrize("value", [None, [], ["", " "]])
def test_no_adapter_left_out(healthy, value):
    healthy["firewall"][2]["disabledInterfaces"] = value
    assert item(healthy, "profiles")["state"] == "ok"


# ------------------------------------------------------- counting and wording
def test_two_programs_on_one_port_are_one_port(healthy):
    healthy.update(tcp=[listener(8080), listener(8080, "other.exe")],
                   firewallAllowPorts=[allow(8080, program="C:\\Demo\\other.exe")])
    result = fwcheck.check(healthy, [])
    assert "Of 1 TCP port that programs listen on: 1 open, 0 blocked" in items(result)["listening"]["detail"]
    assert result["listenersTotal"] == 2


def test_sensitive_ports_beyond_the_sixth_are_counted(healthy):
    ports = [21, 22, 23, 135, 139, 445, 3389, 5900]
    healthy.update(tcp=[listener(p) for p in ports], firewallAllowPorts=[allow(p) for p in ports])
    assert " and 2 more. Of 8 TCP ports" in item(healthy, "listening")["detail"]


def test_the_headline_does_not_say_on_when_that_is_not_known(healthy):
    healthy["firewallServices"] = {}
    result = fwcheck.check(healthy, [rule(localPorts=["3389"])])
    assert result["state"] == "warn" and "is on" not in result["headline"]


# ------------------------------------------------------ with another product
@pytest.mark.parametrize("state", ["on", "off", "snoozed", "expired", "unknown"])
def test_rules_that_are_not_applied_are_only_noted(healthy, state):
    healthy["firewallServices"]["mpssvc"] = "Stopped"
    found = items(fwcheck.check(owned_by(healthy, state), [rule(localPorts=["3389"])]))
    assert found["sensitive"]["state"] == "note" and found["service"]["state"] == "note"


@pytest.mark.parametrize("state", ["on", "unknown"])
def test_the_filter_engine_stopping_is_not_played_down(healthy, state):
    healthy["firewallServices"]["BFE"] = "Stopped"
    result = fwcheck.check(owned_by(healthy, state), [])
    assert items(result)["service"]["state"] == "warn" and result["state"] == "warn"


def test_open_ports_are_up_to_the_other_product(healthy):
    healthy.update(tcp=[listener(3389)], firewallAllowPorts=[allow(3389)])
    found = item(owned_by(healthy, "on"), "listening")
    assert found["state"] == "unknown" and SUITE in found["title"]


# ------------------------------------------- does a change do anything now
def test_a_change_is_in_force_on_a_healthy_pc(healthy):
    assert fwcheck.not_in_force(healthy) == "" == fwcheck.not_in_force(healthy, switching_off=True)


@pytest.mark.parametrize("active,says", [(["Public"], True), (["Private"], False), ([], True)])
def test_a_change_means_nothing_where_the_firewall_is_off(healthy, active, says):
    healthy["firewall"][2]["enabled"] = False
    healthy["firewallActiveProfiles"] = active
    assert ("off for Public networks" in fwcheck.not_in_force(healthy)) is says


def test_a_change_means_nothing_without_the_service_or_on_an_adapter_left_out(healthy):
    healthy["firewall"][2]["disabledInterfaces"] = ["Example adapter"]
    assert "switched off for Example adapter" in fwcheck.not_in_force(healthy)
    healthy["firewallServices"]["BFE"] = "Stopped"
    assert "service is not running" in fwcheck.not_in_force(healthy)
    assert SUITE in fwcheck.not_in_force(owned_by(healthy, "on"))


def test_switching_off_closes_nothing_where_everything_is_let_in(healthy):
    healthy["firewall"][2]["effectiveInbound"] = "AllowInbound"
    assert "lets everything in" in fwcheck.not_in_force(healthy, switching_off=True)
    assert fwcheck.not_in_force(healthy) == ""              # a Block still works there


# ------------------------------------------------------- what review two found
@pytest.mark.parametrize("spoil", [
    lambda s: s.update(ok=False), lambda s: s.update(stale=True), lambda s: s.update(blind=True),
    lambda s: s.update(firewallOwnersRead=False), lambda s: s.pop("firewallOwnersRead"),
    lambda s: s.update(firewallServices={}), lambda s: s["firewallServices"].pop("BFE"),
    lambda s: s.update(firewall=[]), lambda s: s["firewall"].pop(2),
    lambda s: (s.update(firewallActiveProfiles=[]), s["firewall"].pop(0)),
])
def test_a_change_is_not_promised_to_work_when_that_is_not_known(healthy, spoil):
    spoil(healthy)
    assert "Could not tell" in fwcheck.not_in_force(healthy)
    assert "Could not tell" in fwcheck.not_in_force(healthy, switching_off=True)


def test_no_port_is_called_blocked_when_it_is_not_known_who_filters(healthy):
    healthy.update(tcp=[listener(3389)], firewallOwnersRead=False)
    found = item(healthy, "listening")
    assert found["state"] == "unknown" and "0 blocked" in found["detail"]


@pytest.mark.parametrize("remote,counts", [
    (["192.168.50.0/255.255.255.0"], True), (["192.168.0.0/16"], True),
    (["192.168.50.1-192.168.50.99"], True),
    (["192.168.50.7"], False), (["192.168.50.20"], False), (["192.168.51.0/24"], False),
    (["127.0.0.0/8"], False)])
def test_a_rule_for_the_whole_local_network_counts(healthy, remote, counts):
    found = flagged(healthy, rule(localPorts=["3389"], remote=remote))
    assert ("sensitive" in found) is counts


def test_a_port_limited_to_one_address_is_not_called_open_to_all(healthy):
    healthy.update(tcp=[listener(3389)], firewallAllowPorts=[allow(3389, remoteAddresses=["192.168.50.7"])])
    result = fwcheck.check(healthy, [rule(localPorts=["3389"], remote=["192.168.50.7"])])
    found = items(result)
    assert result["listeners"][0]["limited"] is True and result["listeners"][0]["status"] == "open"
    assert found["listening"]["state"] == "note" and "only from certain addresses" in found["listening"]["title"]
    # a second rule without that limit decides
    healthy["firewallAllowPorts"].append(allow(3389))
    assert item(healthy, "listening")["state"] == "warn"


def test_open_to_all_is_listed_before_limited(healthy):
    healthy.update(tcp=[listener(22), listener(3389)],
                   firewallAllowPorts=[allow(22, remoteAddresses=["192.168.50.7"]), allow(3389)])
    assert [(r["port"], r["limited"]) for r in fwcheck.listeners(healthy)] == [(3389, False), (22, True)]


ONE_HOST = ["192.168.50.7"]


@pytest.mark.parametrize("spoil,says", [
    (lambda s: s["firewall"][2].update(disabledInterfaces=["Example adapter"]), "Example adapter"),
    (lambda s: s.update(firewallUnclassified=[{"rule": "Odd", "profiles": ["Any"]}]), "could not be read"),
    (lambda s: s.update(firewallAllowOther=[
        {"rule": "Wide", "profiles": ["Any"], "program": "", "keyword": "RPC"}]), "chosen at run time"),
    (lambda s: s.update(tcp=[listener(3389, proc="svchost.exe")], firewallAllowPrograms=[
        {"rule": "Wide", "profiles": ["Any"], "program": "C:\\Demo\\svchost.exe"}]), "one Windows service"),
])
def test_limited_is_not_said_when_others_may_get_in(healthy, spoil, says):
    healthy.update(tcp=[listener(3389)], firewallAllowPorts=[allow(3389, remoteAddresses=ONE_HOST)])
    assert fwcheck.listeners(healthy)[0]["limited"] is True
    spoil(healthy)
    row = fwcheck.listeners(healthy)[0]
    assert row["limited"] is False
    assert row["status"] == "unknown" and "others may be" in row["why"] and says in row["why"]
    found = item(healthy, "listening")
    assert found["state"] == "unknown" and "only from" not in found["title"]


@pytest.mark.parametrize("extra,limited", [
    ({}, False), ({"localPorts": ["Any"], "program": "C:\\Demo\\demo.exe"}, False), ({"known": False}, False),
    ({"remote": ["192.168.50.0/24"]}, False),
    ({"remote": ONE_HOST}, True), ({"localPorts": ["3390"]}, True), ({"profile": "Private"}, True)])
def test_a_newer_rule_for_anyone_ends_limited(healthy, extra, limited):
    healthy.update(tcp=[listener(3389)], firewallAllowPorts=[allow(3389, remoteAddresses=ONE_HOST)])
    result = fwcheck.check(healthy, [rule(**{"localPorts": ["3389"], **extra})])
    row = result["listeners"][0]
    assert (row["limited"], row["status"]) == ((True, "open") if limited else (False, "unknown"))
    assert ("only from" in items(result)["listening"]["title"]) is limited


def test_limited_with_the_service_stopped_or_another_product(healthy):
    healthy.update(tcp=[listener(3389)], firewallAllowPorts=[allow(3389, remoteAddresses=ONE_HOST)])
    assert fwcheck.listeners(owned_by(healthy, "on"))[0]["limited"] is True
    healthy.update(firewallOwners=[])
    healthy["firewallServices"]["BFE"] = "Stopped"
    row = fwcheck.listeners(healthy)[0]
    assert (row["status"], row["limited"]) == ("open", False)


def test_not_certain_is_not_hidden_behind_limited():
    rows = [{"status": s, "limited": lim} for s, lim in
            (("blocked", False), ("open", True), ("unknown", False), ("open", False))]
    assert [(r["status"], r["limited"]) for r in sorted(rows, key=fwcheck._safety)] == [
        ("open", False), ("unknown", False), ("open", True), ("blocked", False)]


@pytest.mark.parametrize("extra,status", [
    ({}, "unknown"),
    ({"localPorts": ["Any"]}, "unknown"), ({"localPorts": ["RPC"]}, "unknown"), ({"known": False}, "unknown"),
    ({"program": "C:\\Demo\\demo.exe"}, "unknown"), ({"remote": ["192.168.50.7"]}, "unknown"),
    ({"profile": "Any"}, "unknown"), ({"protocol": "Any", "localPorts": []}, "unknown"),
    ({"localPorts": ["3390"]}, "blocked"), ({"protocol": "UDP"}, "blocked"), ({"owned": True}, "blocked"),
    ({"program": "C:\\Demo\\other.exe"}, "blocked"), ({"profile": "Private"}, "blocked"),
])
def test_a_rule_newer_than_the_port_list_is_not_overlooked(healthy, extra, status):
    """The collector reads the rules every half hour; the card's list is fresh."""
    healthy["tcp"] = [listener(3389)]
    result = fwcheck.check(healthy, [rule(**{"localPorts": ["3389"], **extra})])
    assert result["listeners"][0]["status"] == status
    assert (items(result)["listening"]["state"] == "ok") is (status == "blocked")
    # a list that failed to load says nothing about it
    assert fwcheck.check(healthy, [rule(localPorts=["3389"])], "failed")["listeners"][0]["status"] == "blocked"


def test_a_newer_rule_does_not_matter_where_everything_is_blocked(healthy):
    healthy["tcp"] = [listener(3389)]
    healthy["firewall"][2]["allowRules"] = False
    assert fwcheck.check(healthy, [rule(localPorts=["3389"])])["listeners"][0]["status"] == "blocked"


def test_a_program_that_is_gone_is_not_also_said_to_be_there(healthy):
    found = item(healthy, "missing", [rule(program="C:\\Demo\\gone.exe", programState="missing-plantable")])
    assert found["state"] == "ok" and found["title"] == "No other rule is for a program that is gone"


def test_fine_titles_claim_no_more_than_was_counted(healthy):
    narrow = rule("Narrow", localPorts=["Any"], protocol="Any", remote=["192.0.2.7"])
    store = rule("Store", localPorts=["Any"], owned=True, edge="Allow")
    found = items(fwcheck.check(healthy, [narrow, store]))
    for key in ("sensitive", "wide", "programs", "plantable", "edge"):
        assert found[key]["state"] == "ok" and "Not counted: rules limited to certain" in found[key]["detail"]
    assert "Every rule" not in found["wide"]["title"]
    found = items(fwcheck.check(healthy, [rule(known=False)]))
    for key in ("sensitive", "wide", "programs", "plantable", "edge", "missing"):
        assert found[key]["title"].startswith("No rule that could be read")


@pytest.mark.parametrize("spoil", [
    lambda s: s["firewallServices"].update(mpssvc="Stopped"), lambda s: s["firewall"][2].update(enabled=False)])
def test_block_rules_are_not_mentioned_where_none_is_applied(healthy, spoil):
    healthy["tcp"] = [listener(8080)]
    spoil(healthy)
    detail = item(healthy, "listening")["detail"]
    assert "1 open" in detail and "Block rules" not in detail
