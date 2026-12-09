"""The release package: what goes in it, and that building it is repeatable."""
import hashlib
import importlib.util
import re
import zipfile
from pathlib import Path

import pytest

import ztmon

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def builder():
    spec = importlib.util.spec_from_file_location("build_release", ROOT / "tools" / "build_release.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def quoted(text: str) -> list[str]:
    return re.findall(r"'([^']+)'", text)


def test_package_lists_match_what_setup_installs(builder):
    setup = (ROOT / "setup.ps1").read_text(encoding="utf-8")
    dirs = re.search(r"foreach \(\$dir in ([^)]+)\)", setup)
    files = re.search(r"foreach \(\$file in ('sentinel_app\.py'[^)]+)\)", setup)
    assert dirs and files, "the copy step in setup.ps1 changed shape; update this test"
    assert tuple(quoted(dirs.group(1))) == builder.PROGRAM_DIRS
    assert tuple(quoted(files.group(1))) == builder.PROGRAM_FILES


def test_version_is_the_programs_version(builder):
    assert builder.version() == ztmon.__version__


def test_package_holds_the_program_and_nothing_private(builder, tmp_path):
    target, digest = builder.build(tmp_path)
    top = f"ZeroTierSentinel-{ztmon.__version__}"
    assert target.name == f"{top}.zip"
    with zipfile.ZipFile(target) as archive:
        assert archive.testzip() is None
        names = archive.namelist()
        installer = archive.read(f"{top}/Install.cmd").decode("ascii")
        packed_setup = archive.read(f"{top}/setup.ps1")
    assert all(name.startswith(top + "/") for name in names)
    inside = {name[len(top) + 1:] for name in names}
    assert {"Install.cmd", "setup.ps1", "sentinel_app.py", "sessions_app.py", "requirements.txt",
            "LICENSE", "ztmon/collect.ps1", "ztmon/core.py", "static/sentinel.js",
            "templates/sentinel.html"} <= inside
    # Only the program: no tests, no tooling, no state, no caches, no git data.
    for name in inside:
        first = name.split("/")[0]
        assert first in {*builder.PROGRAM_DIRS, *builder.PROGRAM_FILES, *builder.PACKAGE_ONLY}, name
        assert "__pycache__" not in name and not name.endswith((".pyc", ".key", ".jsonl", ".json"))
    # What is packed is byte for byte what is in the source tree.
    assert packed_setup == (ROOT / "setup.ps1").read_bytes()
    assert "setup.ps1" in installer and "-NoProfile" in installer
    # The .sha256 file names the zip and matches it.
    recorded = (tmp_path / f"{top}.zip.sha256").read_text(encoding="ascii")
    assert recorded == f"{digest}  {top}.zip\n"
    assert hashlib.sha256(target.read_bytes()).hexdigest() == digest


def test_building_twice_gives_the_same_bytes(builder, tmp_path):
    first, digest_one = builder.build(tmp_path / "one")
    second, digest_two = builder.build(tmp_path / "two")
    assert digest_one == digest_two and first.read_bytes() == second.read_bytes()


def test_a_missing_program_file_stops_the_build(builder, tmp_path):
    (tmp_path / "ztmon").mkdir()
    with pytest.raises(SystemExit, match="missing from the source tree"):
        builder.package_files(tmp_path)


def test_installer_starts_windows_powershell_by_full_path():
    text = (ROOT / "Install.cmd").read_text(encoding="ascii")
    # A bare "powershell" would run whatever is first on PATH.
    assert r"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" in text
    assert '-File "%~dp0setup.ps1" %*' in text
    assert not re.search(r"(?im)^\s*powershell(\.exe)?\s", text)
