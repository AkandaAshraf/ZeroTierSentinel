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
@pytest.fixture(scope="module")
def acl(tmp_path_factory):
    """What the installer's permission functions did to a set of throwaway
    folders (tests/ps/state_dir_acl.ps1). One run; each test reads its part."""
    r = run_helper("state_dir_acl.ps1", "-Repo", str(ROOT), "-Work", str(tmp_path_factory.mktemp("acl")),
                   timeout=300)
    assert r["cleanedUp"] is True
    return r


def names(value):
    return [value] if isinstance(value, str) else list(value or [])     # PowerShell prints a one-item list bare


def locked_down_for(r, sids):
    return sorted(sids) == sorted({"S-1-5-18", "S-1-5-32-544", r["mySid"]})


@pytest.mark.integration
def test_a_folder_counts_as_writable_unless_only_administrators_can_change_it(acl):
    # the system folders cannot be changed by ordinary programs; a folder
    # everyone may modify can, and so can one whose permissions cannot be read
    assert acl["windowsFolder"] is False and acl["programFiles"] is False
    assert acl["writableBefore"] is True and acl["missingFolder"] is True

    # Permissions that name only SYSTEM and Administrators are worth nothing on
    # a folder an ordinary account owns: an owner can always grant itself more.
    assert acl["ownerSid"] == acl["mySid"] and sorted(acl["sidsOnOwned"]) == ["S-1-5-18", "S-1-5-32-544"]
    assert acl["ownedByOrdinaryAccount"] is True
    assert acl["sameFolderTrustedOwner"] is False       # the owner was the only thing wrong with it


@pytest.mark.integration
def test_every_folder_above_must_be_safe_from_being_swapped(acl):
    # a locked folder inside one that anyone may rename is not safe to run from
    assert acl["leafAlone"] is False and acl["parentSwappable"] is True
    assert acl["leafUnderOpenParent"] is False
    # C:\ lets anyone add a folder but not replace one: that is not a way in,
    # or nothing on the disk would pass
    assert acl["addOnlyWritable"] is True and acl["addOnlySwappable"] is False
    assert acl["adminOnly"] == {"system32": True, "programFiles": True, "plain": False, "missing": False}


@pytest.mark.integration
def test_first_install_makes_an_empty_state_folder_only_administrators_can_write(acl):
    fresh = acl["fresh"]
    assert fresh["movedAside"] is False and fresh["locked"] is True and fresh["entries"] == 0
    # SYSTEM, Administrators and the installing account only, nothing
    # inherited, and that account can read (the shortcut reads the key) but not write
    assert locked_down_for(acl, fresh["sids"]) and fresh["inheritanceOff"] is True
    assert fresh["myRights"] == ["ReadAndExecute, Synchronize"]
    assert fresh["canWrite"] is acl["elevated"]             # only an administrator can still write
    if acl["elevated"]:
        assert fresh["owner"] == "S-1-5-32-544" and fresh["writable"] is False


@pytest.mark.integration
def test_an_update_keeps_the_key_history_and_trusted_list_and_every_file_readable(acl):
    update = acl["update"]
    assert update["movedAside"] is False and update["locked"] is True
    assert update["brokenFileCount"] == 1, "the test could not reproduce the broken state it guards against"
    assert update["unreadableAfterRepair"] == 0 and update["unreadableAfterSecondRun"] == 0
    assert names(update["names"]) == ["allowlist.json", "api.key", "events.jsonl", "harden-log.json",
                                      "link (link)", "sub\\nested.txt"]
    assert update["key"] == "key-A"
    assert update["fileInherits"] is True and locked_down_for(acl, update["fileSids"])
    assert locked_down_for(acl, update["sids"]) and update["canWrite"] is acl["elevated"]


@pytest.mark.integration
def test_a_link_inside_the_state_folder_is_never_followed(acl):
    # "icacls /T" and "takeown /R" would have re-permissioned what it points to
    assert acl["update"]["linkNoted"] is True and acl["update"]["linkTargetUntouched"] is True
    assert acl["planted"]["linkTargetUntouched"] is True
    assert acl["removeTree"] == {"gone": True, "linkTargetUntouched": True}


@pytest.mark.integration
def test_only_a_folder_that_is_already_locked_down_is_trusted(acl):
    assert acl["lockedDir"] == {
        "lockedFolder": True,
        "linkToIt": False,                  # never through a link, whatever it points to
        "othersCanRead": True,              # reading is not what this guards
        "othersCanWrite": False,
        "inheritsPermissions": False,
        "missing": False,
        "beforeOwnerChange": True,
        "ordinaryOwner": False,             # the same permissions, owned by an ordinary account
    }


@pytest.mark.integration
def test_a_state_folder_someone_else_made_first_is_set_aside_with_its_key(acl):
    planted = acl["planted"]
    assert planted["lockedBefore"] is False and "S-1-1-0" in planted["sidsBefore"]
    assert planted["ownerBefore"] == acl["mySid"]
    assert planted["movedAside"] is True and ".set-aside-" in planted["asideName"]
    # everything that was planted is in the folder that was moved, not the new one
    assert {"api.key", "allowlist.json", "harden-log.json", "events.jsonl"} <= set(names(planted["asideNames"]))
    assert planted["entriesAtFirst"] == 0
    assert planted["locked"] is True and locked_down_for(acl, planted["sids"])
    if acl["elevated"]:
        assert planted["owner"] == "S-1-5-32-544"
    # Only the alert history is carried over, as data, and never over a file
    # that is there. The key, the trusted list and the undo log are not.
    assert planted["carried"] == [True, False, False]
    assert names(planted["names"]) == ["events.jsonl"] and planted["history"] == "old history"


@pytest.mark.integration
def test_a_folder_that_reappears_while_setup_runs_is_refused(acl):
    assert acl["raced"]["refused"] is True and "could not be created as a new, empty" in acl["raced"]["message"]
    assert acl["raced"]["protectRefuses"] is True


def test_launcher_and_restart_agree_with_python_about_the_state_folder():
    r = run_helper("data_dir_rule.ps1", "-Repo", str(ROOT))
    for script in ("launch.ps1", "restart.ps1"):
        answers = r[script]
        assert answers["installed"] == r["programData"]
        assert answers["installedOtherCase"] == r["programData"]
        assert answers["installedTrailingSlash"] == r["programData"]
        assert answers["checkout"] == "C:\\Somewhere\\Else\\ZeroTierSentinel\\data"
        assert answers["lookalike"].endswith("Other\\ZeroTierSentinel\\data")   # not under Program Files at all
        assert answers["override"] == "C:\\Custom\\State"                       # a checkout may be pointed elsewhere
        # an installed copy may not: its key must come from the locked-down folder
        assert answers["overrideInstalled"] == r["programData"]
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


ELEVATED_SCRIPTS = [ROOT / "setup.ps1", ROOT / "harden.ps1", ROOT / "ztmon" / "collect.ps1"]


@pytest.mark.parametrize("script", ELEVATED_SCRIPTS, ids=lambda p: p.name)
def test_elevated_scripts_drop_module_folders_they_cannot_load_from(script, module_path_from_powershell_7):
    r = json.loads(powershell("-File", str(HELPERS / "module_path.ps1"), "-Script", str(script),
                              env=env_with_module_path(module_path_from_powershell_7)))
    foreign = module_path_from_powershell_7.split(";")[0]
    assert foreign in r["before"] and foreign not in r["after"]
    # what is left is the all-users folder and Windows PowerShell's own, and nothing else
    assert [p.lower() for p in r["after"]] == [
        (r["programFiles"] + "\\WindowsPowerShell\\Modules").lower(),
        (r["system"] + "\\WindowsPowerShell\\v1.0\\Modules").lower()]
    assert r["owner"], "Get-Acl still does not work after the repair"


# ------------------------------------------------------- the real collector
EXPECTED_KEYS = {
    "ok", "ts", "host", "elevated", "errors", "localIps", "ztInterfaces", "zt", "tcp", "udp",
    "failedLogons", "netLogons", "rdpEvents", "smbSessions", "smbOpenFiles", "smbShares",
    "userSessions", "logonSessions", "firewall", "firewallAllowPorts", "firewallWideAllows",
    "firewallRulesScanned", "consoleUser", "currentUser",
    "netAdapters", "vpnConnections", "runningServices",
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
                "firewall", "localIps", "ztInterfaces", "netAdapters", "vpnConnections",
                "runningServices"):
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


# ------------------------------------------- what the VPN detection is given
# None of these may assume a VPN is, or is not, installed on the machine.
@pytest.mark.integration
def test_collector_lists_every_adapter_with_its_addresses_and_routing(snapshot):
    import ipaddress
    assert "netAdapters" not in snapshot["errors"] and "netRoutes" not in snapshot["errors"]
    adapters = snapshot["netAdapters"]
    assert adapters, "a machine that can run this has at least one network adapter"
    for row in adapters:
        assert set(row) == {"name", "description", "status", "ifIndex", "ips", "defaultRoute"}, row
        assert isinstance(row["name"], str) and row["name"]
        assert isinstance(row["description"], str) and isinstance(row["status"], str) and row["status"]
        assert isinstance(row["ifIndex"], int) and not isinstance(row["ifIndex"], bool)
        assert isinstance(row["defaultRoute"], bool)
        assert isinstance(row["ips"], list)                  # a list even for one address or none
        for ip in row["ips"]:
            assert isinstance(ip, str) and "%" not in ip
            assert not ipaddress.ip_address(ip).is_loopback  # the loopback interface is left out
            assert ip in snapshot["localIps"]
    # Names are unique. Interface numbers usually are too, but an Azure VM with
    # accelerated networking was seen listing two adapters under one number.
    assert len({row["name"] for row in adapters}) == len(adapters)
    assert any(row["status"] == "Up" for row in adapters)
    # every ZeroTier interface is also in the full list, under the same index
    assert {i["ifIndex"] for i in snapshot["ztInterfaces"]} <= {row["ifIndex"] for row in adapters}


@pytest.mark.integration
def test_collector_lists_windows_vpn_profiles_or_says_why_not(snapshot):
    profiles = snapshot["vpnConnections"]
    assert isinstance(profiles, list)
    for row in profiles:
        assert set(row) == {"name", "server", "status", "tunnelType", "allUsers"}, sorted(row)
        assert isinstance(row["allUsers"], bool)
        assert all(isinstance(row[k], str) for k in ("name", "server", "status", "tunnelType"))
        assert row["name"] and row["status"]
    if "vpnConnections" in snapshot["errors"]:
        # a server edition without the VPN client: stated, and nothing else is lost
        assert isinstance(snapshot["errors"]["vpnConnections"], str) and snapshot["errors"]["vpnConnections"]
        assert snapshot["netAdapters"] and snapshot["runningServices"]


@pytest.mark.integration
def test_collector_lists_running_services(snapshot):
    assert "runningServices" not in snapshot["errors"]
    services = snapshot["runningServices"]
    assert len(services) > 10
    for row in services:
        assert set(row) == {"name", "displayName"}, row
        assert isinstance(row["name"], str) and row["name"] and isinstance(row["displayName"], str)
    names = {row["name"].lower() for row in services}
    assert len(names) == len(services)
    assert "rpcss" in names and "eventlog" in names           # these two run on every Windows machine


@pytest.mark.integration
def test_real_snapshot_runs_through_vpn_detection(snapshot):
    from ztmon import vpn
    rows = vpn.detect(snapshot)
    assert isinstance(rows, list) and len(rows) <= vpn.MAX_ROWS
    for row in rows:
        assert set(row) == {"id", "product", "productId", "name", "status", "ips", "fullTunnel", "sources",
                            "role", "details"}
        assert core.VPN_ID.fullmatch(row["id"]) and row["product"] == vpn.product_name(row["productId"])
        assert row["status"] in ("connected", "idle") and isinstance(row["fullTunnel"], bool)
        assert row["sources"] and set(row["sources"]) <= {"adapter", "service", "connection"}
        assert (row["status"] == "connected") or not row["ips"]
        assert "zerotier" not in (row["product"] + row["name"]).lower()
    assert len({row["id"] for row in rows}) == len(rows)
    json.dumps(rows)
    # the mesh being watched is never one of them
    zt_addresses = {ip for i in snapshot["ztInterfaces"] for ip in i["ips"]}
    assert not zt_addresses & {ip for row in rows for ip in row["ips"]}


def test_a_caller_outside_the_windows_folder_is_told_apart():
    # Windows' own sign-in screen runs from the Windows folder; a browser
    # checking for a blank password runs from Program Files.
    loader = str(HELPERS / "Import-Functions.ps1").replace("'", "''")
    script = str(ROOT / "ztmon" / "collect.ps1").replace("'", "''")
    out = powershell("-Command", (
        f". (& '{loader}' -ScriptPath '{script}' -Names 'Test-OutsideWindows'); "
        "$windowsDir = 'C:\\Windows'; "
        "@('C:\\Windows\\System32\\svchost.exe', 'c:\\windows\\system32\\winlogon.exe', "
        "'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', "
        "'C:\\WindowsApps\\x.exe', '-', '') | ForEach-Object { [string](Test-OutsideWindows $_) }"))
    assert out.split() == ["False", "False", "True", "True", "False", "False"]
