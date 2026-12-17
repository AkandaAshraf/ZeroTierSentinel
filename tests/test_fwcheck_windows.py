"""The PowerShell half of the full firewall check, on real Windows PowerShell.

Who could replace the program a rule trusts is asked of real files with real
permissions, all under tmp_path. Which product is in charge is asked of a
faked Security Center, because no test machine can be relied on to have (or
not have) another firewall. Only the last test touches the firewall: it makes
a rule of its own, and runs only elevated (as it does in CI).

CI is elevated and a developer's PC usually is not, so no test relies on who
Windows makes the owner of a new file: the permissions are set explicitly.
"""
import copy
import csv
import ctypes
import json
import os
import shutil
import string
import subprocess
import uuid
from pathlib import Path

import pytest

from ztmon import core, fwcheck
from ztmon import firewall as fw

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell only")]

COLLECTOR = (Path(__file__).resolve().parent.parent / "ztmon" / "collect.ps1").read_text(encoding="ascii")
WINDOWS = os.environ.get("SystemRoot", r"C:\Windows")
SYSTEM32 = WINDOWS + r"\System32"

EVERYONE, SIGNED_IN, INTERACTIVE = "*S-1-1-0", "*S-1-5-11", "*S-1-5-4"
USERS, GUESTS, SYSTEM = "*S-1-5-32-545", "*S-1-5-32-546", "*S-1-5-18"
INSTALLER = "*S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"     # TrustedInstaller


def _admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def between(text: str, start: str, end: str) -> str:
    """The lines from the one starting with `start` up to the one starting with `end`."""
    assert text.count("\n" + start) == 1, start
    body = text[text.index("\n" + start) + 1:]
    assert "\n" + end in body, end
    return body[:body.index("\n" + end) + 1]


def run(script: str, values: dict[str, str], timeout: int = 60):
    proc = core.run_powershell(script, values, timeout=timeout)
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout)


# ------------------------------------------- could another program take its place
_STRANGERS = r"""
if ($env:ZTS_STRANGERS) {
  $trusted += $me; $me = ''
  # who can write to the temp folder differs from PC to PC: judge only what is in `mine`
  $folders[[IO.Path]::GetFullPath($env:ZTS_STRANGERS)] = 'ok'
}
"""
_ASK = _STRANGERS + r"""
$answers = New-Object System.Collections.ArrayList
for ($i = 0; $i -lt [int]$env:ZTS_COUNT; $i++) {
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $said = @(Get-ProgramState ([Environment]::GetEnvironmentVariable("ZTS_PATH$i")))
  [void]$answers.Add([ordered]@{ said = $said; ms = $clock.ElapsedMilliseconds })
}
ConvertTo-Json -InputObject @($answers) -Depth 4 -Compress
"""


def ask(paths, strangers=False) -> list[dict]:
    """Get-ProgramState for each path.

    With `strangers` the account running the tests does not count as an
    ordinary one. It owns everything it makes, and an owner can always change
    the permissions, so otherwise no file here could ever be a safe one.
    """
    values = {f"ZTS_PATH{i}": str(p) for i, p in enumerate(paths)}
    values |= {"ZTS_COUNT": str(len(paths)), "ZTS_STRANGERS": ""}
    if strangers:
        values["ZTS_STRANGERS"] = str(next(p for p in Path(paths[0]).parents if p.name == "mine").parent)
    script = "$ErrorActionPreference = 'Stop'\n" + between(fw._PROGRAMS, "$me = ", "$paths = ''") + _ASK
    answers = run(script, values)
    assert len(answers) == len(paths)
    assert all(len(a["said"]) == 1 for a in answers), answers      # one word, nothing else
    return answers


def states(paths, strangers=False) -> list[str]:
    return [a["said"][0] for a in ask(paths, strangers)]


def icacls(path, *args) -> None:
    proc = subprocess.run([SYSTEM32 + r"\icacls.exe", str(path), *args], capture_output=True)
    assert proc.returncode == 0, (args, proc.stdout, proc.stderr)


@pytest.fixture(scope="module")
def me() -> str:
    out = subprocess.run([SYSTEM32 + r"\whoami.exe", "/user", "/fo", "csv", "/nh"],
                         capture_output=True, text=True, check=True).stdout
    return "*" + next(csv.reader([out.strip()]))[1]


@pytest.fixture
def mine(tmp_path, me):
    """A folder that this account, and no other ordinary one, can write to."""
    folder = tmp_path / "mine"
    folder.mkdir()
    icacls(folder, "/inheritance:r", "/grant:r", f"{me}:(OI)(CI)F", f"{SYSTEM}:(OI)(CI)F")
    yield folder
    icacls(folder, "/reset", "/T", "/C", "/Q")


def program(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"MZ")
    return path


def unused_drive() -> str:
    used = ctypes.windll.kernel32.GetLogicalDrives()
    free = [c for i, c in enumerate(string.ascii_uppercase) if not used >> i & 1]
    if not free:
        pytest.skip("every drive letter is in use")
    return free[-1]


def test_files_only_administrators_can_write_are_ok_or_just_missing():
    assert states([SYSTEM32 + r"\kernel32.dll",
                   SYSTEM32.upper() + r"\KERNEL32.DLL",
                   SYSTEM32 + r"\zts-not-there.exe",
                   SYSTEM32 + r"\zts-not-there\deeper\still\app.exe"]) == ["ok", "ok", "missing", "missing"]


def test_files_in_a_folder_the_user_can_write_to(mine):
    there = program(mine / "app.exe")
    assert states([there, mine / "gone.exe", mine / "a" / "b" / "c" / "gone.exe", there]) == [
        "replaceable", "missing-plantable", "missing-plantable", "replaceable"]


@pytest.mark.parametrize("name", [
    "with space.exe", "br[ack]et.exe", "[a-z].exe", "it's.exe", "\u2019quote\u2019.exe", "back`tick.exe",
    "$env.exe", "$(1+1).exe", "a;b&c.exe", "\u00fcml\u00e4ut-\u65e5\u672c.exe", "no-extension", "..dots..exe",
])
def test_odd_names_are_read_literally(mine, name):
    there = program(mine / "there" / name)
    (mine / "gone").mkdir()
    # the folder name is odd as well
    assert states([there, mine / "gone" / name, mine / name / name]) == [
        "replaceable", "missing-plantable", "missing-plantable"]


def test_no_program_and_the_system_itself_have_no_state():
    assert states(["", "System", "system"]) == ["", "", ""]


def test_paths_not_on_a_drive_of_this_pc_are_never_looked_at():
    # 192.0.2.0/24 is for documentation: nothing answers there, and an attempt
    # to connect would take many seconds to give up.
    paths = [r"\\192.0.2.1\share\app.exe", r"\\192.0.2.1@80\share\app.exe", "//192.0.2.1/share/app.exe",
             r"\\?\UNC\192.0.2.1\share\app.exe", "\\\\?\\" + SYSTEM32 + r"\kernel32.dll",
             "\\\\.\\" + SYSTEM32 + r"\kernel32.dll", r"\??\C:\app.exe",
             SYSTEM32.replace("\\", "/") + "/kernel32.dll",
             "app.exe", r".\app.exe", r"..\app.exe", r"\Windows\app.exe", "C:app.exe", "C:", "Any",
             r"%ZTS_NOT_SET%\app.exe", " " + SYSTEM32 + r"\kernel32.dll",
             unused_drive() + r":\app.exe", unused_drive().lower() + r":\a\b\app.exe"]
    answers = ask(paths)
    assert {p: a["said"][0] for p, a in zip(paths, answers)} == dict.fromkeys(paths, "unknown")
    assert max(a["ms"] for a in answers) < 5000, answers


def test_names_windows_does_not_allow_are_unknown():
    paths = [SYSTEM32 + "\\" + name for name in
             ("*.dll", "kernel32.dl?", 'a"b.exe', "a<b.exe", "a>b.exe", "a|b.exe", "kernel32.dll:stream")]
    assert dict(zip(paths, states(paths))) == dict.fromkeys(paths, "unknown")


def test_a_folder_where_the_program_should_be(mine):
    (mine / "app.exe").mkdir()
    # nothing to run there, but whoever may write there can change that
    assert states([mine / "app.exe", SYSTEM32]) == ["replaceable", "ok"]


def test_a_file_where_the_folder_should_be(mine):
    program(mine / "app")
    assert states([mine / "app" / "app.exe", SYSTEM32 + r"\kernel32.dll\app.exe"]) == [
        "missing-plantable", "missing"]


def test_a_very_long_path_is_never_called_ok(mine):
    # Whether PowerShell can open such a path depends on the Windows version.
    parts = ["d" * 60] * 6
    deep = mine.joinpath(*parts)
    plain = "\\\\?\\" + str(mine / parts[0])
    os.makedirs("\\\\?\\" + str(deep))
    try:
        Path("\\\\?\\" + str(deep / "app.exe")).write_bytes(b"MZ")
        there, gone = states([deep / "app.exe", deep / "gone.exe"])
    finally:
        shutil.rmtree(plain)
    assert there in ("replaceable", "unknown")
    assert gone in ("missing-plantable", "unknown")


# Permissions for other ordinary accounts, as icacls writes them. WD: write
# data / create files, AD: append / create folders, DC: delete what is inside.
FILE_CASES = {
    "nobody": ([], "ok"),
    "read": (["/grant", f"{USERS}:(RX)"], "ok"),
    "attributes": (["/grant", f"{USERS}:(WA,WEA)"], "ok"),
    "modify": (["/grant", f"{USERS}:(M)"], "replaceable"),
    "everyone-write": (["/grant", f"{EVERYONE}:(WD)"], "replaceable"),
    "append": (["/grant", f"{USERS}:(AD)"], "replaceable"),
    "delete": (["/grant", f"{SIGNED_IN}:(D)"], "replaceable"),
    "permissions": (["/grant", f"{INTERACTIVE}:(WDAC)"], "replaceable"),
    "take-ownership": (["/grant", f"{USERS}:(WO)"], "replaceable"),
    "guests": (["/grant", f"{GUESTS}:(M)"], "replaceable"),
    "a-service": (["/grant", f"{INSTALLER}:(F)"], "ok"),
    "generic-write": (["/grant", f"{USERS}:(GW)"], "replaceable"),
    # a Deny for one group does not hold back another
    "denied-to-others": (["/grant", f"{USERS}:(M)", "/deny", f"{GUESTS}:(WD,AD,D)"], "replaceable"),
    "denied-to-all": (["/grant", f"{USERS}:(M)", "/deny", f"{EVERYONE}:(WD,AD,D)"], "ok"),
    "denied": (["/grant", f"{USERS}:(M)", "/deny", f"{USERS}:(WD,AD,D)"], "ok"),
    "denied-in-part": (["/grant", f"{USERS}:(M)", "/deny", f"{USERS}:(WD)"], "replaceable"),
}


def test_who_may_change_the_file_itself(mine):
    paths = []
    for name, (args, _state) in FILE_CASES.items():
        paths.append(program(mine / f"{name}.exe"))
        if args:
            icacls(paths[-1], *args)
    assert dict(zip(FILE_CASES, states(paths, strangers=True))) == {
        name: state for name, (_args, state) in FILE_CASES.items()}


# Permissions on the folder: the answer for a file in it, for one missing from
# it, and for one missing from a folder that is missing too.
FOLDER_CASES = {
    "nobody": ([], "ok", "missing", "missing"),
    "read": (["/grant", f"{USERS}:(RX)"], "ok", "missing", "missing"),
    "delete-inside": (["/grant", f"{USERS}:(DC)"], "replaceable", "missing", "missing"),
    # a library (DLL) put beside a program is loaded by it
    "create-files": (["/grant", f"{USERS}:(WD)"], "replaceable", "missing-plantable", "missing"),
    "create-folders": (["/grant", f"{USERS}:(AD)"], "ok", "missing", "missing-plantable"),
    "only-for-subfolders": (["/grant", f"{USERS}:(CI)(IO)(M)"], "ok", "missing", "missing"),
    "passed-down": (["/grant", f"{USERS}:(OI)(CI)(M)"], "replaceable", "missing-plantable", "missing-plantable"),
    "denied": (["/grant", f"{USERS}:(M)", "/deny", f"{USERS}:(WD,AD)"], "ok", "missing", "missing"),
}


def test_who_may_change_the_folder_around_it(mine):
    paths = []
    for name, (args, *_states) in FOLDER_CASES.items():
        folder = mine / name
        paths += [program(folder / "app.exe"), folder / "gone.exe", folder / "sub" / "gone.exe"]
        if args:
            icacls(folder, *args)
    said = iter(states(paths, strangers=True))
    assert {name: tuple(next(said) for _ in range(3)) for name in FOLDER_CASES} == {
        name: tuple(expected) for name, (_args, *expected) in FOLDER_CASES.items()}


def test_the_owner_can_always_replace_it(mine, me):
    # a Deny does not hold an owner back: they may rewrite the permissions
    there = program(mine / "app.exe")
    icacls(there, "/setowner", me)
    icacls(there, "/deny", f"{EVERYONE}:(WD,AD)")
    assert states([there]) == ["replaceable"]
    assert states([there], strangers=True) == ["ok"]


def test_which_accounts_count_as_ordinary():
    sids = {"S-1-1-0": True, "S-1-5-11": True, "S-1-5-4": True, "S-1-5-32-545": True, "S-1-5-32-546": True,
            "S-1-5-21-1-2-3-1001": True, "S-1-5-21-1-2-3-5001": True, "S-1-5-21-1-2-3-513": True,
            "S-1-5-7": True, "S-1-12-1-1-2-3-4": True,                  # anonymous; a Microsoft Entra account
            "S-1-5-18": False, "S-1-5-19": False, "S-1-5-20": False, "S-1-5-32-544": False,
            "S-1-5-21-1-2-3-500": False, "S-1-5-21-1-2-3-512": False,   # built-in Administrator, Domain Admins
            INSTALLER[1:]: False, "S-1-3-0": False, "S-1-3-4": False, "S-1-15-2-1": False}
    script = ("$ErrorActionPreference = 'Stop'\n" + between(fw._PROGRAMS, "$me = ", "function Test-Grants(")
              + "ConvertTo-Json -Compress -InputObject @(foreach ($s in $env:ZTS_SIDS -split ' ') "
                "{ [bool](Test-Ordinary $s) }; [bool](Test-Ordinary $me))")
    *said, mine_too = run(script, {"ZTS_SIDS": " ".join(sids)})
    assert dict(zip(sids, said)) == sids
    assert mine_too is True


def test_an_inherited_deny_does_not_undo_a_direct_allow(mine):
    direct, passed_down = program(mine / "direct.exe"), program(mine / "passed.exe")
    icacls(mine, "/deny", f"{USERS}:(OI)(CI)(WD,AD)")
    icacls(direct, "/grant", f"{USERS}:(M)")
    assert states([direct, passed_down], strangers=True) == ["replaceable", "ok"]


def test_a_folder_further_up_that_others_can_change(mine):
    # the file and its own folder are closed; the one above them is not
    paths = []
    for name, rights in (("closed", "RX"), ("permissions", "WDAC"), ("delete-inside", "DC")):
        paths.append(program(mine / name / "bin" / "app.exe"))
        icacls(mine / name, "/grant", f"{USERS}:({rights})")
    # one that can be renamed away matters only if another can be made there
    fixed, movable = program(mine / "fixed" / "app.exe"), program(mine / "open" / "movable" / "app.exe")
    icacls(mine / "fixed", "/grant", f"{USERS}:(D)")
    icacls(mine / "open", "/grant", f"{USERS}:(AD)")
    icacls(mine / "open" / "movable", "/grant", f"{USERS}:(D)")
    assert states([*paths, fixed, movable], strangers=True) == [
        "ok", "replaceable", "replaceable", "ok", "replaceable"]


def test_a_link_is_not_followed(mine):
    # a junction needs no rights to make, and could lead to another PC
    real = program(mine / "real" / "app.exe")
    link = mine / "link"
    made = subprocess.run([SYSTEM32 + r"\cmd.exe", "/c", "mklink", "/J", str(link), str(real.parent)],
                          capture_output=True)
    assert made.returncode == 0, made.stderr
    try:
        assert states([link / "app.exe", link / "gone.exe", link / "a" / "gone.exe", real]) == [
            "unknown", "unknown", "unknown", "replaceable"]
    finally:
        os.rmdir(link)


def test_the_folder_for_store_apps_is_not_asked_about():
    # reading its permissions is refused to an ordinary account
    store = os.environ.get("ProgramW6432", r"C:\Program Files") + r"\WindowsApps"
    if not os.path.isdir(store):
        pytest.skip("no Store apps on this PC")
    assert states([store + r"\zts-not-there\app.exe"]) != ["missing-plantable"]
    script = ("$ErrorActionPreference = 'Stop'\n" + between(fw._PROGRAMS, "$me = ", "$paths = ''")
              + "ConvertTo-Json @(Get-FolderState $storeApps) -Compress")
    assert run(script, {}) == ["ok"]


@pytest.mark.parametrize("path", [
    r"C:\Windows \System32\zz.exe", r"C:\Windows.\System32\kernel32.dll", r"C:\Windows\System32 \kernel32.dll",
    r"C:\Windows\System32\kernel32.dll ", r"C:\Windows\System32\kernel32.dll.",
    r"C:\Windows\System32\..\System32\kernel32.dll"])
def test_a_folder_that_only_looks_like_another_is_not_mistaken_for_it(path):
    # "C:\\Windows " can be made by anyone, and Windows answers for C:\\Windows
    assert states([path]) == ["unknown"]


def test_a_drive_is_not_a_program():
    assert states([WINDOWS[:3]]) == ["unknown"]


def hold(path: Path):
    """Hold a file the way that makes others wait for it to be let go."""
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateFileW.restype = ctypes.c_void_p
    api.CreateFileW.argtypes = [ctypes.c_wchar_p, *[ctypes.c_uint32] * 2, ctypes.c_void_p,
                                *[ctypes.c_uint32] * 2, ctypes.c_void_p]
    api.CreateEventW.restype = ctypes.c_void_p
    api.DeviceIoControl.argtypes = [ctypes.c_void_p, ctypes.c_uint32, *[ctypes.c_void_p, ctypes.c_uint32] * 2,
                                    ctypes.c_void_p, ctypes.c_void_p]
    api.CloseHandle.argtypes = [ctypes.c_void_p]

    class Overlapped(ctypes.Structure):
        _fields_ = [("internal", ctypes.c_void_p), ("high", ctypes.c_void_p),
                    ("offset", ctypes.c_uint64), ("event", ctypes.c_void_p)]

    # read and write, shared with everyone, overlapped
    handle = api.CreateFileW(str(path), 0xC0000000, 7, None, 3, 0x40000000, None)
    assert handle not in (None, ctypes.c_void_p(-1).value), ctypes.get_last_error()
    waiting = Overlapped(event=api.CreateEventW(None, 1, 0, None))
    done = api.DeviceIoControl(handle, 0x00090008, None, 0, None, 0, None, ctypes.byref(waiting))  # batch oplock
    if done or ctypes.get_last_error() != 997:      # ERROR_IO_PENDING: it is held
        api.CloseHandle(handle)
        pytest.skip("this drive does not let a file be held like that")
    return lambda: (api.CloseHandle(handle), waiting)


def test_a_file_held_by_another_program_costs_only_itself(mine, monkeypatch):
    first, held, last = (str(program(mine / f"{n}.exe")) for n in ("first", "held", "last"))
    # as in ask(strangers=True): otherwise the folder alone settles the answer
    assert fw._PROGRAMS.count("\n$paths = ''") == 1
    above = str(mine.parent).replace("'", "''")
    monkeypatch.setattr(fw, "_PROGRAMS", fw._PROGRAMS.replace(
        "\n$paths = ''", f"\n$env:ZTS_STRANGERS = '{above}'" + _STRANGERS + "$paths = ''"))
    monkeypatch.setattr(fw, "PROGRAM_WAIT", 10)
    assert fw._program_states([first, held, last]) == {first: "ok", held: "ok", last: "ok"}
    release = hold(Path(held))
    try:
        said = fw._program_states([first, held, last])
    finally:
        release()
    assert said == {first: "ok", held: "unknown", last: "ok"}


def test_recorded_names_arrive_whole_in_powershell():
    names = ["One-In", "Two-In", "{0A-b}", "\u00fcml\u00e4ut \u65e5\u672c",
             *(f"Long {n} " + "x" * 380 for n in range(120))]
    script = ("$ErrorActionPreference = 'Stop'\n" + between(fw._LIST, "$want = ", "$rules = ")
              + "ConvertTo-Json -InputObject @($want.Keys) -Compress")
    assert sorted(run(script, fw._in_parts("ZTS_NAMES", names))) == sorted(names)


# ------------------------------------------------------------ the real collector
OWNER_STATES = {"on", "off", "snoozed", "expired", "unknown"}


@pytest.fixture(scope="module")
def snapshot():
    snap = core.run_collector(lookback_minutes=5, max_events=5)
    assert snap.get("ok"), snap.get("fatal")
    return snap


def test_the_collector_says_who_is_in_charge(snapshot):
    assert isinstance(snapshot["firewallOwnersRead"], bool)
    # either it was read, or the reason it was not is there
    assert snapshot["firewallOwnersRead"] is ("firewallOwners" not in snapshot["errors"])
    assert isinstance(snapshot["firewallOwners"], list)
    for owner in snapshot["firewallOwners"]:
        assert set(owner) == {"name", "state"}
        assert isinstance(owner["name"], str) and owner["state"] in OWNER_STATES


def test_the_collector_reads_the_services_and_profiles(snapshot):
    services = snapshot["firewallServices"]
    assert set(services) <= {"mpssvc", "BFE"}
    assert all(isinstance(s, str) and s for s in services.values())
    assert len(services) == 2 or "firewallServices" in snapshot["errors"]
    active = snapshot["firewallActiveProfiles"]
    assert set(active) <= set(fwcheck.PROFILES) and len(active) == len(set(active))
    assert snapshot["firewall"] or "firewall" in snapshot["errors"]
    assert all(isinstance(p["allowRules"], bool) for p in snapshot["firewall"])
    for p in snapshot["firewall"]:
        assert isinstance(p["disabledInterfaces"], list) and "NotConfigured" not in p["disabledInterfaces"]


def test_the_check_takes_a_real_snapshot(snapshot):
    result = fwcheck.check(snapshot, [])
    assert result["state"] in fwcheck.RANK and result["headline"]
    if snapshot["firewallOwners"]:
        assert result["inForce"] is False
    else:
        assert result["inForce"] is (True if snapshot["firewallOwnersRead"] else None)


# ---------------------------------------------- another product, and who says so
# Functions are found before cmdlets, so these stand in for the real ones.
_FAKES = r"""
$ErrorActionPreference = 'Stop'
$errors = [ordered]@{}
$world = ConvertFrom-Json $env:ZTS_WORLD
$global:asked = 0
function New-Object {
  [CmdletBinding()] param([Parameter(Position = 0)][string]$TypeName, [string]$ComObject)
  if (-not $ComObject) { return ,(Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName) }
  if ($world.broken -contains $ComObject) { throw 'Class not registered' }
  if ($ComObject -eq 'HNetCfg.FwPolicy2') { return [pscustomobject]@{ CurrentProfileTypes = $world.bits } }
  if ($ComObject -ne 'HNetCfg.FwProducts') { throw "unexpected: $ComObject" }
  $all = @(foreach ($p in $world.products) { $p })
  # a COM collection may arrive whole, or as one product after another
  if ($world.whole) { return ,$all }
  return $all
}
function Get-CimInstance {
  [CmdletBinding()] param([string]$Namespace, [string]$ClassName)
  $global:asked++
  if ($Namespace -ne 'root/SecurityCenter2' -or $ClassName -ne 'FirewallProduct') { throw "unexpected: $ClassName" }
  if ($null -eq $world.center) { throw 'Invalid namespace' }
  return $world.center
}
function Get-Service {
  [CmdletBinding()] param([string]$Name)
  if (-not $world.services.$Name) { throw "Cannot find any service with service name '$Name'." }
  return [pscustomobject]@{ Status = $world.services.$Name }
}
"""

_REPORT = r"""
ConvertTo-Json -Depth 4 -Compress -InputObject ([ordered]@{
  ok = $true
  asked = $global:asked
  errors = $errors
  firewallOwners = AsArray $firewallOwners
  firewallOwnersRead = [bool]$firewallOwnersRead
  firewallServices = $firewallServices
  firewallActiveProfiles = AsArray $firewallActiveProfiles
})
"""

SUITE = {"DisplayName": "Example Security", "RuleCategories": [0, 1, 2, 3]}
OTHER = {"DisplayName": "Example Shield", "RuleCategories": [2]}


def said(name, state):
    return {"displayName": name, "productState": state}


def collect(products=(), center=(), whole=True, broken=(), bits=4, services=None) -> dict:
    """The ownership block of collect.ps1, on a PC with these products."""
    world = {"products": list(products), "center": None if center is None else list(center),
             "whole": whole, "broken": list(broken), "bits": bits,
             "services": {"mpssvc": "Running", "BFE": "Running"} if services is None else services}
    script = (_FAKES + between(COLLECTOR, "function Note(", "$elevated = ")
              + between(COLLECTOR, "$firewallOwners = NewList", "# Enabled inbound Allow rules") + _REPORT)
    return core.normalise_snapshot(run(script, {"ZTS_WORLD": json.dumps(world)}))


@pytest.mark.parametrize("products", [
    [],
    [{"DisplayName": "Example Security", "RuleCategories": [0, 1, 3]}],
    [{"DisplayName": "Example Security", "RuleCategories": []}],
], ids=["none", "other-jobs", "no-jobs"])
@pytest.mark.parametrize("whole", [True, False])
def test_no_product_took_over_the_rules(products, whole):
    snap = collect(products, [said("Example Security", 0x41000)], whole)
    assert snap["firewallOwners"] == [] and snap["firewallOwnersRead"] is True
    assert snap["errors"] == {} and snap["asked"] == 0       # no need to ask Security Center
    assert fwcheck.check(snap, [])["inForce"] is True


@pytest.mark.parametrize("state, word, verdict", [
    (0x41000, "on", "note"), (0x40000, "off", "bad"), (0x42000, "snoozed", "bad"),
    (0x43000, "expired", "bad"), (0x44000, "unknown", "unknown"), (0x4F000, "unknown", "unknown"),
    # only bits 12-15 count: the rest say what kind of product, and if it is up to date
    (0x61010, "on", "note"), (0x60FFF, "off", "bad"),
])
def test_a_product_in_charge_and_what_it_says(state, word, verdict):
    snap = collect([SUITE], [said("Example Security", state)])
    assert snap["firewallOwners"] == [{"name": "Example Security", "state": word}]
    assert snap["firewallOwnersRead"] is True and snap["errors"] == {}
    result = fwcheck.check(snap, [])
    assert result["inForce"] is False
    assert {i["id"]: i["state"] for i in result["items"]}["owner"] == verdict


@pytest.mark.parametrize("whole", [True, False])
def test_two_products_each_get_their_own_state(whole):
    center = [said("Example Shield", 0x40000), said("Not A Firewall Here", 0x43000),
              said("Example Security", 0x41000)]
    snap = collect([SUITE, {"DisplayName": "Example Helper", "RuleCategories": [1]}, OTHER], center, whole)
    assert snap["firewallOwners"] == [{"name": "Example Security", "state": "on"},
                                      {"name": "Example Shield", "state": "off"}]


@pytest.mark.parametrize("center, note", [(None, True), ([], False), ([said("Example Shield", 0x41000)], False)],
                         ids=["no-security-center", "empty", "another-name"])
def test_a_product_security_center_says_nothing_about(center, note):
    snap = collect([SUITE], center)
    assert snap["firewallOwners"] == [{"name": "Example Security", "state": "unknown"}]
    assert snap["firewallOwnersRead"] is True
    assert ("firewallOwnerState" in snap["errors"]) is note


def test_a_product_that_does_not_say_what_it_took_over():
    # PowerShell gives $null, and no error, for a property that fails
    silent = {"DisplayName": "Example Security", "RuleCategories": None}
    snap = collect([silent])
    assert snap["firewallOwners"] == [] and snap["firewallOwnersRead"] is False
    assert "firewallOwners" in snap["errors"]
    assert fwcheck.check(snap, [])["inForce"] is None
    # one that does say so still counts
    assert collect([silent, OTHER])["firewallOwners"] == [{"name": "Example Shield", "state": "unknown"}]


@pytest.mark.parametrize("center,word", [
    ([said("Example Security", None)], "unknown"),
    # they disagree, and which one is old is not said
    ([said("Example Security", 0x41000), said("Example Security", 0x40000)], "unknown"),
    ([said("Example Security", 0x40000), said("Example Security", 0x41000)], "unknown"),
    ([said("Example Security", 0x41000), said("Example Security", 0x41010)], "on"),
    ([said("Example Security", 0x40000), said("Example Security", None)], "off"),
])
def test_security_center_rows_that_are_empty_or_left_behind(center, word):
    assert collect([SUITE], center)["firewallOwners"] == [{"name": "Example Security", "state": word}]


def test_the_list_of_products_cannot_be_read():
    snap = collect([SUITE], broken=["HNetCfg.FwProducts"])
    assert snap["firewallOwners"] == [] and snap["firewallOwnersRead"] is False
    assert "not registered" in snap["errors"]["firewallOwners"]
    # and the probes after it still ran
    assert snap["firewallServices"] == {"mpssvc": "Running", "BFE": "Running"}
    assert snap["firewallActiveProfiles"] == ["Public"]
    assert fwcheck.check(snap, [])["inForce"] is None


@pytest.mark.parametrize("bits, names", [
    (0, []), (1, ["Domain"]), (2, ["Private"]), (4, ["Public"]), (6, ["Private", "Public"]),
    (7, ["Domain", "Private", "Public"]), (0x7FFFFFFF, ["Domain", "Private", "Public"]),
])
def test_the_profiles_in_use(bits, names):
    assert collect(bits=bits)["firewallActiveProfiles"] == names


def test_the_services_and_profiles_fail_on_their_own():
    snap = collect(broken=["HNetCfg.FwPolicy2"], services={"BFE": "Stopped"})
    assert snap["firewallServices"] == {"BFE": "Stopped"}
    assert set(snap["errors"]) == {"firewallServices", "firewallActiveProfiles"}
    assert snap["firewallActiveProfiles"] == [] and snap["firewallOwnersRead"] is True


# ------------------------------------------------------------ the real firewall
@pytest.mark.skipif(not _admin(), reason="making a real firewall rule needs an elevated run (CI is)")
def test_a_real_rule_for_a_program_anyone_could_plant(mine, snapshot):
    name = f"ZTSentinelTest-{uuid.uuid4().hex[:12]}"
    target = mine / "gone" / "app.exe"
    values = {"ZTS_NAME": name, "ZTS_PROGRAM": str(target)}
    snap = copy.deepcopy(snapshot)
    snap.update(firewallActiveProfiles=["Public"], firewallOwners=[], firewallOwnersRead=True)
    try:
        make = core.run_powershell(
            "$ErrorActionPreference = 'Stop'; New-NetFirewallRule -Name $env:ZTS_NAME "
            "-DisplayName $env:ZTS_NAME -Direction Inbound -Action Allow -Protocol TCP -LocalPort 65124 "
            "-Profile Public -Program $env:ZTS_PROGRAM -Enabled True | Out-Null; 'ok'", values, timeout=60)
        assert "ok" in make.stdout, make.stderr

        fw.snapshot(force=True)
        fw._looker.join(130)
        view = fw.snapshot()
        assert view["error"] is None
        mine_row = [r for r in view["rules"] if r["name"] == name]
        assert [r["programState"] for r in mine_row] == ["missing-plantable"]
        items = {i["id"]: i for i in fwcheck.check(snap, view["rules"])["items"]}
        assert name in items["plantable"]["rules"] and items["plantable"]["state"] == "warn"
        assert name not in items["missing"]["rules"]       # said once, not twice

        program(target)
        assert [r["program"].lower() for r in fw._read_rules([]) if r["name"] == name] == [str(target).lower()]
        assert fw._program_states([str(target)]) == {str(target): "replaceable"}
    finally:
        core.run_powershell("Remove-NetFirewallRule -Name $env:ZTS_NAME -ErrorAction SilentlyContinue",
                            values, timeout=60)


# ---------------------------------------------------------- each profile's own row
_PROFILE_FAKES = r"""
$ErrorActionPreference = 'Stop'
$errors = [ordered]@{}
$world = ConvertFrom-Json $env:ZTS_WORLD
function netsh { }
function Get-NetFirewallProfile {
  [CmdletBinding()] param([string]$PolicyStore)
  return $world.profiles
}
"""


@pytest.mark.parametrize("given,allow,left_out", [
    ({"AllowInboundRules": "False", "DisabledInterfaceAliases": None}, False, []),
    ({"AllowInboundRules": "NotConfigured", "DisabledInterfaceAliases": ["NotConfigured"]}, True, []),
    ({"AllowInboundRules": "True", "DisabledInterfaceAliases": ["Example adapter"]}, True, ["Example adapter"]),
    ({"AllowInboundRules": "True", "DisabledInterfaceAliases": ["One", "Two"]}, True, ["One", "Two"]),
])
def test_block_all_incoming_and_adapters_left_out_are_collected(given, allow, left_out):
    row = {"Name": "Public", "Enabled": "True", "DefaultInboundAction": "Block",
           "DefaultOutboundAction": "Allow", **given}
    script = (_PROFILE_FAKES + between(COLLECTOR, "function Note(", "$elevated = ")
              + between(COLLECTOR, "$firewall = NewList", "# Who filters the traffic.")
              + "ConvertTo-Json -Depth 4 -Compress -InputObject "
                "([ordered]@{ ok = $true; errors = $errors; firewall = AsArray $firewall })")
    snap = core.normalise_snapshot(run(script, {"ZTS_WORLD": json.dumps({"profiles": [row]})}))
    assert snap["errors"] == {}
    [got] = snap["firewall"]
    assert got["enabled"] is True and got["effectiveInbound"] == "BlockInbound"
    assert got["allowRules"] is allow and got["disabledInterfaces"] == left_out


@pytest.mark.parametrize("products,broken,says", [
    ([SUITE], False, "Example Security has taken over the firewall"),
    ([{"DisplayName": "Example Helper", "RuleCategories": [1]}], False, None),
    ([], False, None),
    ([{"DisplayName": "Example Security", "RuleCategories": None}], False, "could not tell whether another"),
    ([], True, "could not tell whether another"),
])
def test_harden_says_who_is_in_charge_or_that_it_cannot_tell(products, broken, says):
    text = (Path(__file__).resolve().parent.parent / "harden.ps1").read_text(encoding="ascii")
    script = (_FAKES + between(text, "function Show-OtherFirewall {", "function Show-Posture {")
              + "$said = @(Show-OtherFirewall 6>&1 | ForEach-Object { [string]$_ }) -join ' '\n"
                "ConvertTo-Json -Compress -InputObject @($said)")
    world = {"products": products, "whole": True, "broken": ["HNetCfg.FwProducts"] if broken else []}
    [said_so] = run(script, {"ZTS_WORLD": json.dumps(world)})
    assert (says in said_so) if says else said_so.strip() == ""
