"""State files and collector-output handling."""
import json

from ztmon import core


def test_norm_ip_unifies_the_forms_windows_logs():
    assert core.norm_ip("::ffff:10.10.10.5") == "10.10.10.5"
    assert core.norm_ip(" fe80::1%12 ") == "fe80::1"
    assert core.norm_ip("010.010.010.005") == "010.010.010.005"   # not an address: unchanged
    assert core.norm_ip(None) == "" and core.norm_ip("-") == "-"


def test_event_log_round_trip_newest_first():
    for i in range(30):
        core.append_event({"key": f"k{i}", "n": i})
    events = core.read_events(limit=5)
    assert [e["n"] for e in events] == [29, 28, 27, 26, 25]


def test_event_log_survives_garbage_lines():
    core.append_event({"n": 1})
    with core.EVENTS_LOG.open("a", encoding="utf-8") as fh:
        fh.write("not json\n[1,2]\n\n")
    core.append_event({"n": 2})
    assert [e["n"] for e in core.read_events()] == [2, 1]


def test_event_log_is_capped(monkeypatch):
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", 2000)
    for i in range(200):
        core.append_event({"n": i, "pad": "x" * 50})
    assert core.EVENTS_LOG.stat().st_size < 4000
    assert core.EVENTS_LOG.with_name(core.EVENTS_LOG.name + ".1").exists()
    assert core.read_events(limit=1)[0]["n"] == 199


def test_allowlist_drops_anything_malformed():
    core.ALLOWLIST.write_text(json.dumps(
        {"ips": ["::ffff:10.10.10.5", 7, None, "  "], "users": "alice", "nodes": ["x"]}),
        encoding="utf-8")
    assert core.load_allowlist()["ips"] == ["10.10.10.5"]
    assert core.load_allowlist()["users"] == []
    core.ALLOWLIST.write_text("{broken", encoding="utf-8")
    assert core.load_allowlist()["ips"] == []


def test_unusable_state_files_are_reported_not_hidden(tmp_path, monkeypatch):
    import pytest
    # A folder where a file should be: opening it fails the way a
    # permissions problem does.
    blocked = tmp_path / "events.jsonl"
    blocked.mkdir()
    monkeypatch.setattr(core, "EVENTS_LOG", blocked)
    monkeypatch.setattr(core, "_storage_problems", {})
    assert core.storage_error() is None
    with pytest.raises(OSError):
        core.append_event({"n": 1})
    assert core.read_events() == []
    problem = core.storage_error()
    assert "cannot write the alert history" in problem and "cannot read the alert history" in problem

    # Once the file is usable again the warning clears by itself.
    monkeypatch.setattr(core, "EVENTS_LOG", tmp_path / "ok.jsonl")
    assert core.read_events() == []            # no file yet is normal, not a fault
    core.append_event({"n": 2})
    assert core.read_events()[0]["n"] == 2
    assert core.storage_error() is None


def test_unreadable_trusted_list_is_reported(tmp_path, monkeypatch):
    blocked = tmp_path / "allowlist.json"
    blocked.mkdir()
    monkeypatch.setattr(core, "ALLOWLIST", blocked)
    monkeypatch.setattr(core, "_storage_problems", {})
    assert core.load_allowlist()["ips"] == []
    assert "cannot read the trusted list" in core.storage_error()
    monkeypatch.setattr(core, "ALLOWLIST", tmp_path / "missing.json")
    core.load_allowlist()
    assert core.storage_error() is None


def test_snapshot_normalisation_handles_powershell_quirks():
    snap = core.normalise_snapshot({
        "ok": True,
        "tcp": {},                                   # empty array arrives as {}
        "failedLogons": {"srcIp": "10.10.10.5"},     # one-element array arrives bare
        "ztInterfaces": {"nwid": "1234567890abcdef", "ips": "10.10.10.201",
                         "nets": "10.10.10.201/24"},
        "zt": {"networks": {"assignedAddresses": "10.10.10.201/24"}, "peers": {}},
        "errors": [],
    })
    assert snap["tcp"] == []
    assert snap["failedLogons"] == [{"srcIp": "10.10.10.5"}]
    assert snap["ztInterfaces"][0]["ips"] == ["10.10.10.201"]
    assert snap["zt"]["networks"][0]["assignedAddresses"] == ["10.10.10.201/24"]
    assert snap["zt"]["peers"] == [] and snap["errors"] == {}


# ------------------------------------------------------------ where state lives
def test_state_folder_follows_the_install_location(monkeypatch, tmp_path):
    monkeypatch.delenv("ZTSENTINEL_DATA", raising=False)
    program_files = tmp_path / "Program Files"
    installed = program_files / "ZeroTierSentinel"
    installed.mkdir(parents=True)
    # what Windows itself says its folders are; the 64-bit one is not there for a 32-bit Python
    folders = {"ProgramFiles": tmp_path / "elsewhere", "ProgramFilesX86": program_files,
               "ProgramFilesX64": None, "ProgramData": tmp_path / "ProgramData"}
    monkeypatch.setattr(core, "_known_folder", folders.get)

    # a checkout keeps state beside the code
    monkeypatch.setattr(core, "ROOT", tmp_path / "checkout")
    assert core._default_data_dir() == tmp_path / "checkout" / "data"
    # ... unless told otherwise, which is how the tests get a throwaway folder
    monkeypatch.setenv("ZTSENTINEL_DATA", str(tmp_path / "custom"))
    assert core._default_data_dir() == tmp_path / "custom"
    monkeypatch.delenv("ZTSENTINEL_DATA")

    # an installed copy keeps it in ProgramData, whichever Program Files it is under
    monkeypatch.setattr(core, "ROOT", installed.resolve())
    assert core._default_data_dir() == tmp_path / "ProgramData" / "ZeroTierSentinel"
    folders["ProgramData"] = None                     # Windows would not say: the usual place
    assert str(core._default_data_dir()) == str(core.Path(r"C:\ProgramData") / "ZeroTierSentinel")
    folders["ProgramData"] = tmp_path / "ProgramData"

    # and nothing in the environment moves it: the installed dashboards run with
    # administrator rights, and any program running as the user can set these
    monkeypatch.setenv("ZTSENTINEL_DATA", str(tmp_path / "planted"))
    for name in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "ProgramData"):
        monkeypatch.setenv(name, str(tmp_path / "planted"))
    assert core._default_data_dir() == tmp_path / "ProgramData" / "ZeroTierSentinel"


def test_a_checkout_cannot_pass_for_an_installed_copy_through_the_environment(monkeypatch, tmp_path):
    # the other way round: pointing %ProgramFiles% at a checkout changes nothing either
    monkeypatch.delenv("ZTSENTINEL_DATA", raising=False)
    checkout = tmp_path / "checkout"
    for name in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        monkeypatch.setenv(name, str(tmp_path))
    monkeypatch.setattr(core, "ROOT", checkout)
    assert core._default_data_dir() == checkout / "data"


# ------------------------------------------------------- the PowerShell bridge
class _Proc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


def test_powershell_gets_values_through_the_environment_only(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"], seen["kwargs"] = cmd, kwargs
        return _Proc("ok")

    monkeypatch.setattr(core.subprocess, "run", fake_run)
    hostile = '$(calc); `whoami`\x00\x07 "x"\ttab'
    core.run_powershell("'constant script'", {"ZTS_VALUE": hostile, "ZTS_NUM": 7}, timeout=5)
    # the script is untouched; in front of it go two constants
    assert seen["cmd"][-2:] == ["-Command",
                                core.PS_MODULE_PATH + "; " + core.UTF8_OUTPUT + "; 'constant script'"]
    assert seen["kwargs"]["encoding"] == "utf-8" and seen["kwargs"]["errors"] == "replace"
    assert core.PS_MODULE_PATH.startswith("$env:PSModulePath = ") and "$env:" not in core.PS_MODULE_PATH[5:]
    assert hostile not in " ".join(seen["cmd"])
    assert seen["kwargs"]["env"]["ZTS_VALUE"] == '$(calc); `whoami` "x"\ttab'   # NUL and BEL dropped
    assert seen["kwargs"]["env"]["ZTS_NUM"] == "7" and seen["kwargs"]["timeout"] == 5
    assert "shell" not in seen["kwargs"] and "-NonInteractive" in seen["cmd"]


def test_collector_command_line_is_built_from_numbers_only(monkeypatch):
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"], seen["timeout"] = cmd, kwargs["timeout"]
        return _Proc('{"ok": true, "tcp": {}}')

    monkeypatch.setattr(core.subprocess, "run", fake_run)
    snap = core.run_collector(lookback_minutes=30, max_events=50)
    assert snap["ok"] is True and snap["tcp"] == []                      # normalised
    assert seen["cmd"][seen["cmd"].index("-File") + 1] == str(core.COLLECT_PS1)
    assert seen["cmd"][-4:] == ["-LogonLookbackMinutes", "30", "-MaxEvents", "50"]
    assert seen["timeout"] == 90
    core.run_collector(include_firewall_rules=True)
    assert seen["cmd"][-1] == "-IncludeFirewallRules" and seen["timeout"] == 240   # the audit gets longer
    core.run_collector(timeout=7)
    assert seen["timeout"] == 7


def test_every_way_the_collector_can_fail_is_reported(monkeypatch):
    import subprocess

    def collector(result):
        def fake_run(cmd, **kwargs):
            if isinstance(result, Exception):
                raise result
            return result
        monkeypatch.setattr(core.subprocess, "run", fake_run)
        return core.run_collector()

    cases = [
        (subprocess.TimeoutExpired("powershell", 90), "timed out after 90s"),
        (FileNotFoundError("no powershell here"), "could not start the collector"),
        (_Proc(stdout="   ", stderr="Access is denied"), "Access is denied"),
        (_Proc(stdout=""), "collector produced no output"),
        (_Proc(stdout="Warning: not json"), "bad JSON from collector"),
        (_Proc(stdout="[1, 2]"), "something other than an object"),
    ]
    for result, expected in cases:
        snap = collector(result)
        assert snap["ok"] is False and expected in snap["fatal"] and snap["errors"] == {}


def test_snapshot_normalisation_drops_rows_that_are_not_objects():
    snap = core.normalise_snapshot({
        "tcp": [{"lport": 1}, "junk", 7, None],
        "zt": "not an object",
        "firewallWideAllows": {"rule": "r", "profiles": "Public", "remoteAddresses": {}},
        "localIps": "10.10.10.201",
        "errors": "nope",
    })
    assert snap["tcp"] == [{"lport": 1}]
    assert snap["zt"] == {"networks": [], "peers": []}
    assert snap["firewallWideAllows"] == [{"rule": "r", "profiles": ["Public"], "remoteAddresses": []}]
    assert snap["localIps"] == ["10.10.10.201"] and snap["errors"] == {}


def test_saving_the_trusted_list_keeps_only_known_fields():
    core.save_allowlist({"ips": ["10.10.10.5", 7], "users": None, "nodes": ["x"], "note": "mine"})
    saved = json.loads(core.ALLOWLIST.read_text(encoding="utf-8"))
    assert saved["ips"] == ["10.10.10.5"] and saved["users"] == [] and "nodes" not in saved
    assert not core.ALLOWLIST.with_name(core.ALLOWLIST.name + ".tmp").exists()   # written in one step


def test_event_read_limit_is_clamped_and_a_cut_first_line_is_skipped(monkeypatch):
    for i in range(40):
        core.append_event({"n": i, "pad": "x" * 3000})       # lines longer than the 2 KB estimate
    assert len(core.read_events(limit=0)) == 1               # at least one
    rows = core.read_events(limit=10)
    assert rows and rows[0]["n"] == 39 and all(isinstance(r["n"], int) for r in rows)
    assert len(core.read_events(limit=10 ** 9)) == 40        # huge limits are capped, not crashed
