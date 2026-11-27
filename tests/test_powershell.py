"""The PowerShell side: every script parses, the installer's permission code
does what it claims on a real folder, and the real collector returns the shape
the Python side expects. Windows only; none of this needs administrator rights.
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

from ztmon import core

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell only")

ROOT = Path(__file__).resolve().parent.parent
HELPERS = Path(__file__).resolve().parent / "ps"
SCRIPTS = sorted(p for p in list(ROOT.glob("*.ps1")) + list((ROOT / "ztmon").glob("*.ps1"))
                 + list(HELPERS.glob("*.ps1")))


def powershell(*args, timeout=120, env=None):
    proc = subprocess.run(
        [core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", *args],
        capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace", env=env)
    assert proc.returncode == 0, f"PowerShell failed:\n{proc.stdout}\n{proc.stderr}"
    return proc.stdout.strip()


def run_helper(name, *args, timeout=120):
    return json.loads(powershell("-File", str(HELPERS / name), *args, timeout=timeout))


# ------------------------------------------------------------------ syntax
def test_there_are_scripts_to_check():
    names = {p.name for p in SCRIPTS}
    assert {"setup.ps1", "launch.ps1", "restart.ps1", "harden.ps1", "collect.ps1"} <= names


def test_every_script_parses_without_errors():
    listing = ";".join(str(p) for p in SCRIPTS)
    script = (
        "$out = @{}; foreach ($f in $env:ZTS_FILES -split ';') { $e = $null; "
        "$null = [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$null, [ref]$e); "
        "$out[(Split-Path $f -Leaf)] = @($e | ForEach-Object { $_.Message }) }; "
        "$out | ConvertTo-Json -Compress -Depth 3")
    env = dict(os.environ, ZTS_FILES=listing)
    proc = subprocess.run([core.POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, text=True, timeout=120, env=env)
    problems = {name: errs for name, errs in json.loads(proc.stdout).items() if errs}
    assert problems == {}


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: p.name)
def test_scripts_are_plain_ascii_with_no_stray_characters(path):
    # Windows PowerShell 5.1 reads a script without a byte-order mark in the
    # system code page, so a single non-ASCII character can change its meaning.
    raw = path.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert [b for b in raw if b > 127] == []
    assert [b for b in raw if b < 32 and b not in (9, 10, 13)] == []


@pytest.mark.parametrize("name", ["setup.ps1", "restart.ps1", "harden.ps1"])
def test_scripts_that_need_admin_rights_ask_for_them_themselves(name):
    text = (ROOT / name).read_text(encoding="ascii")
    assert "-Verb RunAs" in text and "WindowsBuiltInRole]::Administrator" in text


def test_no_script_builds_commands_from_text():
    for path in SCRIPTS:
        text = path.read_text(encoding="ascii").lower()
        assert "invoke-expression" not in text and "| iex" not in text, path.name
        assert "downloadstring" not in text and "invoke-webrequest" not in text, path.name


def test_collector_is_read_only():
    text = (ROOT / "ztmon" / "collect.ps1").read_text(encoding="ascii")
    changing = ("Set-", "New-", "Remove-", "Enable-", "Disable-", "Stop-", "Start-", "Restart-",
                "Add-", "Clear-", "Out-File", "Set-Content", "Invoke-Expression")
    used = sorted({verb for verb in changing for line in text.splitlines()
                   if not line.lstrip().startswith("#") and verb in line
                   and "New-Object" not in line and "Start-Sleep" not in line})
    assert used == [], f"the collector must only read; found {used}"


# ------------------------------------------------- the installer's own code
@pytest.mark.integration
def test_state_folder_permissions_lock_out_other_programs_but_keep_files_readable(tmp_path):
    r = run_helper("state_dir_acl.ps1", "-Repo", str(ROOT), "-Work", str(tmp_path))

    # the ordinary folder it starts as can be changed by any program; the
    # system folders cannot
    assert r["writableBefore"] is True
    assert r["windowsFolder"] is False and r["programFiles"] is False and r["missingFolder"] is False

    # every file stays readable, including one whose permissions were broken
    assert r["unreadableAfterFirstRun"] == 0
    assert r["brokenFileCount"] == 1, "the test could not reproduce the broken state it guards against"
    assert r["unreadableAfterRepair"] == 0 and r["unreadableAfterThirdRun"] == 0

    # afterwards: SYSTEM, Administrators and the installing account only,
    # nothing inherited, and that account can read but not write. The entry
    # that let everyone in beforehand is gone, and so is a foreign owner.
    assert "S-1-1-0" in r["sidsBefore"], "the test could not put a foreign entry on the folder"
    if r["elevated"]:
        assert r["ownerBefore"] == r["mySid"] and r["ownerAfter"] == "S-1-5-32-544"
    assert r["foreignOwner"] == {"ownFolder": False, "missingFolder": False, "windowsFolder": True}
    assert r["inheritanceOff"] is True and r["fileInherits"] is True
    assert sorted(r["sids"]) == sorted({"S-1-5-18", "S-1-5-32-544", r["mySid"]})
    assert r["myRights"] == ["ReadAndExecute, Synchronize"]
    assert r["writableAfter"] is False
    assert r["canWrite"] is r["elevated"]            # only an administrator can still write
    assert r["cleanedUp"] is True


def test_launcher_and_restart_agree_with_python_about_the_state_folder():
    r = run_helper("data_dir_rule.ps1", "-Repo", str(ROOT))
    for script in ("launch.ps1", "restart.ps1"):
        answers = r[script]
        assert answers["installed"] == r["programData"]
        assert answers["installedOtherCase"] == r["programData"]
        assert answers["checkout"] == "C:\\Somewhere\\Else\\ZeroTierSentinel\\data"
        assert answers["override"] == "C:\\Custom\\State"
    assert r["launch.ps1"] == r["restart.ps1"]
    assert Path(r["programData"]) == Path(os.environ["ProgramData"]) / "ZeroTierSentinel"


def test_function_loader_rejects_unknown_names():
    proc = subprocess.run(
        [core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
         str(HELPERS / "Import-Functions.ps1"), "-ScriptPath", str(ROOT / "setup.ps1"),
         "-Names", "No-SuchFunction"], capture_output=True, text=True, timeout=60)
    assert proc.returncode != 0 and "not found in setup.ps1" in (proc.stdout + proc.stderr)


# ------------------------------- started from PowerShell 7 or a build server
OWNER_OF_WINDOWS = "(Get-Acl -LiteralPath $env:SystemRoot).Owner"       # Get-Acl lives in a built-in module


def env_with_module_path(path):
    # Python spells the variable's name in capitals on Windows. Replace it;
    # adding a second spelling leaves it to chance which one the child sees.
    return dict(core.powershell_env(), PSModulePath=path)


@pytest.fixture
def module_path_from_powershell_7(tmp_path):
    """A module path as PowerShell 7 hands it to the programs it starts: first
    a folder whose copy of a built-in module Windows PowerShell cannot load."""
    module = tmp_path / "PowerShell" / "Modules" / "Microsoft.PowerShell.Security"
    module.mkdir(parents=True)
    (module / "Microsoft.PowerShell.Security.psd1").write_text(
        "@{ ModuleVersion = '7.0.0.0'; GUID = 'a94c8c7e-9810-47c0-b8af-65089c13a35a'; "
        "RootModule = 'Not.For.This.Edition.dll'; CmdletsToExport = @('Get-Acl') }", encoding="ascii")
    path = f"{module.parent};{os.environ.get('PSModulePath', '')}"
    proc = subprocess.run([core.POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", OWNER_OF_WINDOWS],
                          capture_output=True, text=True, timeout=120, env=env_with_module_path(path))
    assert proc.returncode != 0 and "could not be loaded" in " ".join(proc.stderr.split()), \
        "the test could not reproduce the broken state it guards against"
    return path


def test_program_starts_powershell_with_its_own_module_path(module_path_from_powershell_7, monkeypatch):
    monkeypatch.setenv("PSModulePath", module_path_from_powershell_7)
    proc = core.run_powershell(OWNER_OF_WINDOWS)
    assert proc.returncode == 0 and proc.stdout.strip(), proc.stderr


def test_installer_drops_module_folders_it_cannot_load_from(module_path_from_powershell_7):
    r = json.loads(powershell("-File", str(HELPERS / "module_path.ps1"), "-Repo", str(ROOT),
                              env=env_with_module_path(module_path_from_powershell_7)))
    foreign = module_path_from_powershell_7.split(";")[0]
    assert foreign in r["before"] and foreign not in r["after"]
    kept = [p for p in r["before"] if "\\windowspowershell\\" in p.lower()]
    assert kept and all(p in r["after"] for p in kept)                  # its own folders stay
    assert r["owner"], "Get-Acl still does not work after the repair"


# ------------------------------------------------------- the real collector
EXPECTED_KEYS = {
    "ok", "ts", "host", "elevated", "errors", "localIps", "ztInterfaces", "zt", "tcp", "udp",
    "failedLogons", "netLogons", "rdpEvents", "smbSessions", "smbOpenFiles", "smbShares",
    "userSessions", "logonSessions", "firewall", "firewallAllowPorts", "firewallWideAllows",
    "firewallRulesScanned", "consoleUser", "currentUser",
}


@pytest.fixture(scope="module")
def snapshot():
    return core.run_collector(lookback_minutes=60, max_events=50)


@pytest.mark.integration
def test_collector_returns_one_json_object_with_every_field(snapshot):
    assert snapshot.get("ok") is True, snapshot.get("fatal")
    assert set(snapshot) >= EXPECTED_KEYS, f"missing: {sorted(EXPECTED_KEYS - set(snapshot))}"
    assert isinstance(snapshot["errors"], dict) and isinstance(snapshot["elevated"], bool)
    for key in ("tcp", "udp", "failedLogons", "netLogons", "smbSessions", "logonSessions",
                "firewall", "localIps", "ztInterfaces"):
        assert isinstance(snapshot[key], list), key
    assert "127.0.0.1" in snapshot["localIps"] or snapshot["localIps"]


@pytest.mark.integration
def test_collector_reports_this_machine_truthfully(snapshot):
    import ctypes
    import socket
    assert snapshot["host"].lower() == socket.gethostname().lower()
    assert snapshot["elevated"] is bool(ctypes.windll.shell32.IsUserAnAdmin())
    assert os.environ["USERNAME"].lower() in str(snapshot["currentUser"]).lower()
    # every connection row has the fields the rules read
    for row in snapshot["tcp"][:200]:
        assert {"local", "lport", "remote", "rport", "state", "pid", "onZt"} <= set(row)
        assert isinstance(row["lport"], int) and isinstance(row["onZt"], bool)
    assert any(row["state"] == "Listen" for row in snapshot["tcp"])
    # the three firewall profiles, each with an effective inbound policy
    assert {p["profile"] for p in snapshot["firewall"]} == {"Domain", "Private", "Public"}
    assert all(isinstance(p["enabled"], bool) and p.get("effectiveInbound") for p in snapshot["firewall"])


@pytest.mark.integration
def test_collector_says_what_it_could_not_see(snapshot):
    if snapshot["elevated"]:
        assert "securityLog" not in snapshot["errors"]
    else:
        # without administrator rights the Security log is unreadable; that
        # must be stated, not presented as "no sign-in failures"
        assert "needs an elevated collector" in snapshot["errors"]["securityLog"]
        assert snapshot["failedLogons"] == [] and snapshot["netLogons"] == []


@pytest.mark.integration
def test_firewall_audit_reports_nothing_rather_than_something_false():
    """Without administrator rights the port filters cannot be read. Every
    rule then looks as if it named no port, so the audit must report that it
    could not run instead of listing rules as wide open."""
    audited = core.run_collector(lookback_minutes=5, max_events=5, include_firewall_rules=True)
    assert audited.get("ok") is True, audited.get("fatal")
    if audited["elevated"]:
        assert audited["firewallRulesScanned"] is True
        for rule in audited["firewallWideAllows"]:
            assert {"rule", "profiles", "protocol", "owner", "remoteAddresses"} <= set(rule)
    else:
        assert audited["firewallRulesScanned"] is False
        assert audited["firewallWideAllows"] == [] and audited["firewallAllowPorts"] == []
        assert "needs an elevated collector" in audited["errors"]["firewallWideAllows"]


@pytest.mark.integration
def test_real_snapshot_runs_through_every_rule_without_error(snapshot):
    from ztmon.threat import Detector
    events = Detector(notify=False).analyse(snapshot)
    assert isinstance(events, list)
    for event in events:
        assert event["severity"] in ("critical", "warning", "info")
        assert event["kind"] and event["title"] and event["detail"]
    json.dumps(events)                                   # everything is serialisable
