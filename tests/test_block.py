"""Guards on the one-click block action.

The dangerous failure here is not a missed block - it is blocking something
that locks this PC out of its own services, or out of a host it depends on.
"""
import pytest

from ztmon.block import RULE_PREFIX, BlockError, rule_name, validate

MINE = {"192.168.50.20", "10.10.10.201", "127.0.0.1", "::1"}


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "10.10.10.201", "192.168.50.20",
                                "::ffff:192.168.50.20", "::ffff:127.0.0.1",
                                "0.0.0.0", "::", "224.0.0.1", "ff02::1"])
def test_never_blocks_this_pc_or_non_hosts(ip):
    with pytest.raises(BlockError):
        validate(ip, MINE)


@pytest.mark.parametrize("ip", ["", "   ", "not-an-ip", "10.10.10.300", "10.10.10.0/24",
                                None, 12, "10.10.10.5 10.10.10.6"])
def test_refuses_malformed_input(ip):
    with pytest.raises(BlockError):
        validate(ip)


@pytest.mark.parametrize("given,expected", [
    ("10.10.10.55", "10.10.10.55"),
    (" 192.168.50.77 ", "192.168.50.77"),
    ("fe80::1234:5678:9abc:def0%77", "fe80::1234:5678:9abc:def0"),   # zone id stripped
    ("::ffff:203.0.113.9", "203.0.113.9"),                            # mapped form unified
])
def test_accepts_and_normalises_remote_addresses(given, expected):
    assert validate(given, MINE) == expected


def test_rule_names_carry_the_prefix():
    # listing and removal match on the prefix, so they can never touch a rule
    # the user or Windows created
    name = rule_name("10.10.10.55")
    assert name.startswith(RULE_PREFIX + " ") and name.endswith("10.10.10.55")


# --------------------------------------------- talking to Windows Firewall
# None of these run a real firewall command: the PowerShell bridge is replaced.
class Result:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


@pytest.fixture
def powershell(monkeypatch):
    import subprocess

    from ztmon import block

    class Bridge:
        calls: list = []
        reply = Result("ok")

        def __call__(self, script, values=None, timeout=30):
            self.calls.append((script, values, timeout))
            if isinstance(self.reply, Exception):
                raise self.reply
            return self.reply

    bridge = Bridge()
    bridge.calls = []
    bridge.timeout = subprocess.TimeoutExpired("powershell", 1)
    monkeypatch.setattr(block, "run_powershell", bridge)
    return bridge


def test_block_passes_every_value_as_data_never_as_script(powershell):
    from ztmon import block
    hostile = '$(Remove-Item C:/ -Recurse); "quoted"\n\tand   spaced'
    result = block.block("::ffff:203.0.113.9", reason=hostile, protected=MINE)
    script, values, _ = powershell.calls[0]
    assert result == {"ip": "203.0.113.9", "rule": f"{RULE_PREFIX} 203.0.113.9"}
    assert script is block._BLOCK and "203.0.113.9" not in script and "Remove-Item C:" not in script
    assert values == {"ZTS_RULE": f"{RULE_PREFIX} 203.0.113.9", "ZTS_IP": "203.0.113.9",
                      "ZTS_NOTE": '$(Remove-Item C:/ -Recurse); "quoted" and spaced'}


def test_block_note_has_a_default_and_a_length_limit(powershell):
    from ztmon import block
    block.block("203.0.113.9", reason=None)
    assert "dashboard" in powershell.calls[0][1]["ZTS_NOTE"]
    block.block("203.0.113.9", reason="x" * 900)
    assert len(powershell.calls[1][1]["ZTS_NOTE"]) == 200


def test_unblock_names_only_this_apps_rule(powershell):
    from ztmon import block
    assert block.unblock(" 203.0.113.9 ") == {"ip": "203.0.113.9", "rule": f"{RULE_PREFIX} 203.0.113.9"}
    script, values, _ = powershell.calls[0]
    assert script is block._UNBLOCK and values == {"ZTS_RULE": f"{RULE_PREFIX} 203.0.113.9"}


def test_block_refuses_before_touching_the_firewall(powershell):
    from ztmon import block
    with pytest.raises(BlockError):
        block.block("10.10.10.201", protected=MINE)
    with pytest.raises(BlockError):
        block.unblock("127.0.0.1")
    assert powershell.calls == []


@pytest.mark.parametrize("reply,expected", [
    (Result(stderr="New-NetFirewallRule : Access is denied.\nmore", returncode=1), "needs admin rights"),
    (Result(stderr="The requested operation requires elevation.", returncode=1), "needs admin rights"),
    (Result(stderr="Some other failure\nsecond line", returncode=1), "Some other failure"),
    (Result(stdout="", returncode=0), "the firewall command failed"),
    (Result(stdout="unexpected", returncode=0), "unexpected"),
])
def test_firewall_failures_become_readable_messages(powershell, reply, expected):
    from ztmon import block
    powershell.reply = reply
    with pytest.raises(BlockError) as err:
        block.block("203.0.113.9")
    assert expected in str(err.value) and "\n" not in str(err.value)


def test_timeouts_are_reported(powershell):
    from ztmon import block
    powershell.reply = powershell.timeout
    with pytest.raises(BlockError, match="timed out"):
        block.block("203.0.113.9")
    with pytest.raises(BlockError, match="timed out"):
        block.list_blocks()


@pytest.mark.parametrize("stdout,expected", [
    ("", []),
    ("not json", []),
    ('"a string"', []),
    ('{"ip": "203.0.113.9", "rule": "r"}', [{"ip": "203.0.113.9", "rule": "r"}]),     # one rule arrives bare
    ('[{"ip": "203.0.113.9"}, {"rule": "no address"}, 7]', [{"ip": "203.0.113.9"}]),
])
def test_listing_tolerates_whatever_powershell_prints(powershell, stdout, expected):
    from ztmon import block
    powershell.reply = Result(stdout)
    assert block.list_blocks() == expected
    assert powershell.calls[0][1] == {"ZTS_PREFIX": RULE_PREFIX}


def test_firewall_scripts_only_touch_prefixed_inbound_rules():
    from ztmon import block
    assert "$env:ZTS_PREFIX" in block._LIST and "$env:ZTS_RULE" in block._UNBLOCK
    assert "-Direction Inbound" in block._BLOCK and "-Action Block" in block._BLOCK
    assert "Remove-NetFirewallRule -DisplayName $name" in block._UNBLOCK
    for script in (block._LIST, block._BLOCK, block._UNBLOCK):
        # constants that read their inputs from the environment and never
        # build a command out of text
        assert "$env:ZTS_" in script
        assert "Invoke-Expression" not in script and "iex " not in script.lower()
        assert "Outbound" not in script
