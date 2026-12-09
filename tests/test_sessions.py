"""The Active Sessions dashboard: scoping, grouping and its start-up path."""
import pytest

import sessions_app
from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon import web

KEY = "s" * 43
PORT = 5956


@pytest.fixture(scope="module")
def api():
    web.protect(sessions_app.app, PORT, key=KEY)
    sessions_app.app.config["TESTING"] = True
    client = sessions_app.app.test_client()
    headers = {"Host": f"127.0.0.1:{PORT}", web.HEADER: KEY}

    def get(path="/api/sessions"):
        return client.get(path, headers=headers)
    return get


def serve(monkeypatch, snap):
    snap = dict(snap, ok=True)
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)


def test_scope_names_where_an_address_lives(snap):
    _, zt_nets, lan_nets = sessions_app._build_nets(snap)
    scope = sessions_app._scope
    assert scope("127.0.0.1", zt_nets, lan_nets) == "loopback"
    assert scope("::1", zt_nets, lan_nets) == "loopback"
    assert scope("0.0.0.0", zt_nets, lan_nets) == "any"
    assert scope(PEER, zt_nets, lan_nets) == "zerotier"
    assert scope("192.168.50.9", zt_nets, lan_nets) == "lan"
    assert scope("8.8.8.8", zt_nets, lan_nets) == "internet"
    assert scope("not-an-address", zt_nets, lan_nets) == "unknown"
    assert scope("", zt_nets, lan_nets) == "unknown"


def test_scope_uses_given_lan_networks_before_the_private_range_guess():
    import ipaddress
    lan = [ipaddress.ip_network("203.0.113.0/24")]
    assert sessions_app._scope("203.0.113.9", [], lan) == "lan"


def test_build_nets_uses_the_real_prefix_length(snap):
    snap["ztInterfaces"][0]["nets"] = [f"{ZT_IP}/16"]
    zt_ips, zt_nets, _ = sessions_app._build_nets(snap)
    assert zt_ips == {ZT_IP}
    assert sessions_app._scope("10.10.99.7", zt_nets, []) == "zerotier"


def test_page_is_served(api):
    resp = api("/")
    assert resp.status_code == 200 and b"<html" in resp.data.lower()


def test_connections_are_split_grouped_and_ordered(api, monkeypatch, snap):
    snap["tcp"] = [
        {"local": "0.0.0.0", "lport": 3389, "remote": "0.0.0.0", "rport": 0,
         "state": "Listen", "pid": 4, "proc": "svchost"},
        {"local": "127.0.0.1", "lport": 9000, "remote": "0.0.0.0", "rport": 0,
         "state": "Listen", "pid": 9, "proc": "dev"},
        {"local": ZT_IP, "lport": 3389, "remote": PEER, "rport": 50000,
         "state": "Established", "pid": 4, "proc": "svchost", "onZt": True},
        {"local": LAN_IP, "lport": 51000, "remote": "8.8.8.8", "rport": 443,
         "state": "Established", "pid": 7, "proc": "browser"},
        {"local": LAN_IP, "lport": 51001, "remote": "8.8.4.4", "rport": 443,
         "state": "Established", "pid": 7, "proc": "browser"},
        {"local": LAN_IP, "lport": 51002, "remote": "192.168.50.9", "rport": 22,
         "state": "Established", "pid": 8, "proc": None},
        {"local": ZT_IP, "lport": 139, "remote": "0.0.0.0", "rport": 0, "state": "", "pid": 4},
    ]
    serve(monkeypatch, snap)
    data = api().get_json()

    assert data["ok"] is True and data["host"] == "TESTPC"
    assert data["counts"]["established"] == 4 and data["counts"]["listening"] == 2
    assert data["counts"]["byScope"] == {"zerotier": 1, "internet": 2, "lan": 1}

    # ZeroTier first, then internet, then LAN
    assert [r["scope"] for r in data["established"]] == ["zerotier", "internet", "internet", "lan"]
    inbound = data["established"][0]
    assert inbound["direction"] == "inbound" and inbound["service"] == "RDP" and inbound["onZt"]
    assert data["established"][1]["direction"] == "outbound"
    assert data["established"][3]["proc"] == "?" and data["established"][3]["service"] == "SSH"

    # the wildcard listener is exposed, the loopback one is not; exposed sorts first
    assert [(r["lport"], r["exposed"]) for r in data["listening"]] == [(3389, True), (9000, False)]
    assert data["listening"][0]["scope"] == "any" and data["listening"][1]["scope"] == "loopback"

    # busiest process first, with its scopes counted
    assert data["processes"][0] == {"proc": "browser", "pid": 7, "count": 2, "scopes": {"internet": 2}}
    # a bound-but-idle socket (blank state) is neither a listener nor a connection
    assert all(r["lport"] != 139 for r in data["established"] + data["listening"])


def test_a_listener_on_a_zerotier_address_is_exposed(api, monkeypatch, snap):
    snap["tcp"] = [{"local": f"::ffff:{ZT_IP}", "lport": 445, "state": "Listen", "pid": 4}]
    serve(monkeypatch, snap)
    row = api().get_json()["listening"][0]
    assert row["exposed"] is True and row["local"] == ZT_IP and row["scope"] == "zerotier"


def test_repeated_logon_rows_are_collapsed_and_console_comes_first(api, monkeypatch, snap):
    one = {"account": "PC\\alice", "typeNum": 3, "startTime": "2026-01-02T10:00:00"}
    snap["logonSessions"] = [
        one, dict(one), dict(one),
        {"account": "PC\\alice", "typeNum": 2, "startTime": "2026-01-02T09:00:00"},
        {"account": "PC\\bob", "typeNum": 10, "startTime": None},
    ]
    serve(monkeypatch, snap)
    data = api().get_json()
    assert data["counts"]["logons"] == 3
    assert [s["typeNum"] for s in data["logonSessions"]] == [2, 10, 3]


def test_shares_and_history_pass_through_and_history_is_bounded(api, monkeypatch, snap):
    snap["smbSessions"] = [{"clientIp": PEER, "clientUser": "PC\\bob", "numOpens": 2}]
    snap["smbOpenFiles"] = [{"path": "C:\\share\\a.txt"}]
    snap["smbShares"] = [{"name": "share"}]
    snap["userSessions"] = [{"user": "alice"}]
    snap["rdpEvents"] = [{"kind": "logon", "n": n} for n in range(40)]
    snap["consoleUser"], snap["currentUser"], snap["elevated"] = "PC\\alice", "PC\\alice", True
    serve(monkeypatch, snap)
    data = api().get_json()
    assert data["counts"]["smb"] == 1 and data["smbOpenFiles"] and data["smbShares"]
    assert data["userSessions"] == [{"user": "alice"}]
    assert len(data["rdpEvents"]) == 25
    assert data["elevated"] is True and data["consoleUser"] == "PC\\alice"
    assert data["ztInterfaces"][0]["nwid"] == NWID


def test_a_failed_collector_is_reported_not_hidden(api, monkeypatch):
    monkeypatch.setattr(sessions_app.poller, "_snapshot",
                        {"ok": False, "fatal": "collector timed out after 90s", "errors": {}})
    data = api().get_json()
    assert data["ok"] is False and "timed out" in data["fatal"]
    assert data["established"] == [] and data["counts"]["established"] == 0


def test_start_refuses_to_run_a_second_copy(monkeypatch, capsys):
    started = []
    monkeypatch.setattr("sys.argv", ["sessions_app.py", "--port", "5956"])
    monkeypatch.setattr(web, "already_serving", lambda port: web.OURS)
    monkeypatch.setattr(sessions_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append("serve"))
    assert sessions_app.main() == 0
    assert started == [] and "already running" in capsys.readouterr().out


def test_start_serves_on_loopback_with_a_sane_interval(monkeypatch, capsys):
    started = []
    monkeypatch.setattr("sys.argv", ["sessions_app.py", "--port", "5957", "--interval", "0.1"])
    monkeypatch.setattr(web, "already_serving", lambda port: web.FREE)
    monkeypatch.setattr(web, "protect", lambda app, port: "the-key-" + "k" * 40)
    monkeypatch.setattr(web, "listen_socket", lambda port: f"socket-for-{port}")
    monkeypatch.setattr(sessions_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append(("serve", port, sock)))
    assert sessions_app.main() == 0
    assert started == ["poller", ("serve", 5957, "socket-for-5957")]
    assert sessions_app.poller.interval == 5.0            # never faster than every 5 s
    # the address printed for running by hand carries a ticket, never the key
    out = capsys.readouterr().out
    assert "http://127.0.0.1:5957/?t=" in out and "the-key" not in out and "?k=" not in out


@pytest.mark.parametrize("probe", [web.STRANGER, web.FREE])
def test_start_reports_a_stranger_on_the_port_and_fails(monkeypatch, capsys, probe):
    """Something else holds the port (whether or not it answers at all). That
    is not "already running": say so, start nothing, and exit with an error."""
    started = []

    def taken(port):
        raise OSError(10048, "address already in use")

    monkeypatch.setattr("sys.argv", ["sessions_app.py", "--port", "5957"])
    monkeypatch.setattr(web, "already_serving", lambda port: probe)
    monkeypatch.setattr(web, "listen_socket", taken)
    monkeypatch.setattr(sessions_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append("serve"))
    assert sessions_app.main() == 1
    out = capsys.readouterr()
    assert started == [] and "another program is using 127.0.0.1:5957" in out.err
    assert "already running" not in out.out + out.err and "/?t=" not in out.out + out.err
