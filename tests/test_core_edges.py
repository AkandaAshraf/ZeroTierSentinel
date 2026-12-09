"""Remaining edges of the state files."""
import json
import os

from ztmon import core


def test_a_checkout_outside_program_files_keeps_state_beside_the_code(monkeypatch, tmp_path):
    monkeypatch.delenv("ZTSENTINEL_DATA", raising=False)
    folders = {"ProgramFiles": tmp_path / "Program Files", "ProgramFilesX64": tmp_path / "Program Files"}
    monkeypatch.setattr(core, "_known_folder", folders.get)
    monkeypatch.setattr(core, "ROOT", tmp_path / "Projects" / "ZeroTierSentinel")
    assert core._default_data_dir() == tmp_path / "Projects" / "ZeroTierSentinel" / "data"


def test_history_is_still_written_when_the_old_log_cannot_be_rotated(monkeypatch):
    core.append_event({"n": 1, "pad": "x" * 200})
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", 10)

    def locked(src, dst):
        raise PermissionError("the old log is open in another program")

    monkeypatch.setattr(core.os, "replace", locked)
    core.append_event({"n": 2})                       # must not raise
    assert [e["n"] for e in core.read_events()] == [2, 1]
    assert core.storage_error() is None


def test_reading_the_tail_of_a_large_history_skips_the_cut_first_line():
    line = json.dumps({"n": 0, "pad": "x" * 1000}) + "\n"
    with core.EVENTS_LOG.open("w", encoding="utf-8") as fh:
        for n in range(400):                          # about 400 KB, more than one read window
            fh.write(line.replace('"n": 0', f'"n": {n}'))
    assert os.path.getsize(core.EVENTS_LOG) > 256 * 1024
    rows = core.read_events(limit=5)
    assert [r["n"] for r in rows] == [399, 398, 397, 396, 395]
    assert all(len(r["pad"]) == 1000 for r in rows)   # every row is whole


def test_trusted_list_that_is_valid_json_but_not_an_object_is_ignored():
    core.ALLOWLIST.write_text('["10.10.10.5"]', encoding="utf-8")
    assert core.load_allowlist()["ips"] == [] and core.storage_error() is None


def test_powershell_children_do_not_inherit_a_module_path(monkeypatch):
    # PowerShell 7 hands down module folders that Windows PowerShell cannot load from
    monkeypatch.setenv("PSModulePath", "/somewhere/PowerShell/7/Modules")
    # ... and PowerShell is a .NET program: these make the runtime load a DLL of the caller's choosing
    for name in ("COR_ENABLE_PROFILING", "COR_PROFILER_PATH", "COMPlus_Version", "DOTNET_STARTUP_HOOKS",
                 "CORECLR_PROFILER"):
        monkeypatch.setenv(name, "planted")
    env = core.powershell_env({"ZTS_VALUE": "a\x00b\tc\x1b"})
    assert [name for name in env if name.upper() == "PSMODULEPATH"] == []
    assert [name for name in env if name.upper().startswith(("COR_", "CORECLR_", "COMPLUS_", "DOTNET_"))] == []
    assert env["ZTS_VALUE"] == "ab\tc"                    # control characters dropped, tab kept
    assert env.get("PATH") == os.environ.get("PATH")      # everything else is passed on
