"""Build the release package: one zip that a user downloads, unpacks and
installs from by double-clicking Install.cmd.

    python tools/build_release.py            # writes dist/ZeroTierSentinel-<version>.zip
    python tools/build_release.py --out DIR

The zip holds exactly what setup.ps1 installs, plus Install.cmd. Nothing is
compiled or downloaded, so what you run is the source you can read in the
repository. Order and timestamps are fixed, so building twice with the same
Python gives the same bytes. (Different Python builds can compress slightly
differently; compare the unpacked files, not the zip, across machines.)
"""
from __future__ import annotations

import argparse
import hashlib
import re
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Keep in step with the "copy the program" part of setup.ps1; a test compares
# the two lists.
PROGRAM_DIRS = ("ztmon", "static", "templates")
PROGRAM_FILES = ("sentinel_app.py", "sessions_app.py", "advisor.py", "launch.ps1",
                 "restart.ps1", "harden.ps1", "setup.ps1", "requirements.txt",
                 "README.md", "SECURITY.md", "LICENSE")
PACKAGE_ONLY = ("Install.cmd",)

SKIP_DIRS = {"__pycache__"}
SKIP_SUFFIXES = {".pyc", ".pyo"}
# Zip entries carry a timestamp; a fixed one keeps the output reproducible.
FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def version() -> str:
    text = (ROOT / "ztmon" / "__init__.py").read_text(encoding="utf-8")
    found = re.search(r'^__version__ = "(\d+\.\d+\.\d+)"$', text, re.MULTILINE)
    if not found:
        raise SystemExit("ztmon/__init__.py has no __version__ of the form 1.2.3")
    return found.group(1)


def package_files(root: Path = ROOT) -> list[Path]:
    """Every file that goes in the package, relative to the root, sorted."""
    files = [Path(name) for name in (*PROGRAM_FILES, *PACKAGE_ONLY)]
    for folder in PROGRAM_DIRS:
        for path in (root / folder).rglob("*"):
            relative = path.relative_to(root)
            if path.is_file() and not SKIP_DIRS.intersection(relative.parts) \
                    and path.suffix not in SKIP_SUFFIXES:
                files.append(relative)
    missing = [str(f) for f in files if not (root / f).is_file()]
    if missing:
        raise SystemExit(f"missing from the source tree: {', '.join(missing)}")
    return sorted(files, key=lambda f: f.as_posix())


def build(out_dir: Path, root: Path = ROOT) -> tuple[Path, str]:
    """Write the zip and its .sha256 file; return (zip path, hex digest)."""
    name = f"ZeroTierSentinel-{version()}"
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"{name}.zip"
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for relative in package_files(root):
            info = zipfile.ZipInfo(f"{name}/{relative.as_posix()}", FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            info.create_system = 3   # the same on every platform that builds it
            archive.writestr(info, (root / relative).read_bytes(), compresslevel=9)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (out_dir / f"{name}.zip.sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii",
                                               newline="\n")
    return target, digest


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the ZeroTier Sentinel release zip")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    args = parser.parse_args()
    target, digest = build(args.out)
    print(f"{target}\nSHA-256 {digest}")


if __name__ == "__main__":
    main()
