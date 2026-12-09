"""Rewrite requirements.txt so every pinned package carries the SHA-256 of
each wheel published for that version.

    python tools/pin_hashes.py            # rewrites requirements.txt in place

setup.ps1 installs with --require-hashes, so pip refuses any file whose
content differs from what was published when this was run, whatever index or
cache it came from. Run this after changing a version, and review the diff.
Only wheels are listed; setup never builds from source.
"""
from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN = re.compile(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.!+-]+)\s*\\?$")


def wheel_hashes(name: str, version: str) -> list[str]:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    with urllib.request.urlopen(url, timeout=60) as response:
        files = json.load(response)["urls"]
    hashes = sorted({f["digests"]["sha256"] for f in files if f["packagetype"] == "bdist_wheel"})
    if not hashes:
        raise SystemExit(f"{name}=={version} has no wheels on PyPI; setup could not install it")
    return hashes


def rewrite(text: str, lookup=wheel_hashes) -> str:
    out: list[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith("--hash="):
            continue    # replaced below
        pin = PIN.match(line.strip())
        if not pin:
            out.append(line)
            continue
        name, version = pin.groups()
        hashes = lookup(name, version)
        out.append(f"{name}=={version} \\")
        out.extend(f"    --hash=sha256:{digest}" + (" \\" if i < len(hashes) - 1 else "")
                   for i, digest in enumerate(hashes))
    return "\n".join(out) + "\n"


def main() -> None:
    try:    # use the Windows certificate store when pip's copy of truststore is there
        from pip._vendor import truststore
        truststore.inject_into_ssl()
    except Exception as exc:
        print(f"note: using Python's own certificates ({exc})", file=sys.stderr)
    target = ROOT / "requirements.txt"
    target.write_text(rewrite(target.read_text(encoding="utf-8")), encoding="utf-8", newline="\n")
    print(f"rewrote {target}")


if __name__ == "__main__":
    main()
