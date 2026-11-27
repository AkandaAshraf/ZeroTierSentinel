"""Shared plumbing: paths, PowerShell bridge, background poller, event log."""
from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _default_data_dir() -> Path:
    """Where state lives.

    An installed copy sits under Program Files, which only administrators can
    write, so its state goes to ProgramData (setup.ps1 locks that folder down).
    A checkout run in place keeps state beside the code. ZTSENTINEL_DATA
    overrides both.
    """
    env = os.environ.get("ZTSENTINEL_DATA")
    if env:
        return Path(env)
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        base = os.environ.get(var)
        if not base:
            continue
        try:
            ROOT.relative_to(Path(base).resolve())
        except ValueError:
            continue
        return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "ZeroTierSentinel"
    return ROOT / "data"


DATA = _default_data_dir()
DATA.mkdir(parents=True, exist_ok=True)

COLLECT_PS1 = ROOT / "ztmon" / "collect.ps1"
EVENTS_LOG = DATA / "events.jsonl"
ALLOWLIST = DATA / "allowlist.json"

# The event log is append-only; cap it so months of uptime cannot fill the disk.
EVENTS_MAX_BYTES = 5 * 1024 * 1024

POWERSHELL = str(Path(os.environ.get("SystemRoot", r"C:\Windows"))
                 / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")

# Windows: don't flash a console window for each poll. (The flag does not
# exist elsewhere, and passing it there is an error.)
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

_events_lock = threading.Lock()
_allowlist_lock = threading.Lock()


def run_powershell(script: str, values: dict[str, str] | None = None,
                   timeout: int = 30) -> subprocess.CompletedProcess:
    """Run a constant PowerShell script, handing it data through the environment.

    Nothing that originates outside this program - an address, a user name from
    the Security log, a rule description - is ever spliced into script text.
    The script reads `$env:NAME` instead, so no value can change what runs.
    """
    return subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", script],
        capture_output=True, text=True, timeout=timeout, env=powershell_env(values),
        creationflags=_NO_WINDOW, check=False,
    )


def powershell_env(values: dict[str, str] | None = None) -> dict[str, str]:
    """The environment for a Windows PowerShell child process.

    PSModulePath is left out, so Windows PowerShell works out its own. A
    program started from PowerShell 7 (a terminal, a build server) inherits
    PowerShell 7's module folders, and Windows PowerShell then finds its own
    built-in modules there first and cannot load them: Get-Acl and the like
    fail with "the module could not be loaded".
    """
    env = {name: value for name, value in os.environ.items() if name.upper() != "PSMODULEPATH"}
    for name, value in (values or {}).items():
        # Environment values cannot hold NUL; other control characters only
        # garble what is shown, so drop them too.
        env[name] = "".join(ch for ch in str(value) if ch >= " " or ch == "\t")
    return env


def norm_ip(value) -> str:
    """Canonical text form of an address, or the stripped input if it is not one.

    Windows logs the same peer as `10.0.0.5`, `::ffff:10.0.0.5` or with a zone
    suffix depending on the code path. Comparing raw strings lets a peer slip
    past the allowlist, the block guard and the "is this our own address" test.
    """
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        addr = ipaddress.ip_address(raw.split("%")[0])
    except ValueError:
        return raw
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped or addr)


def run_collector(lookback_minutes: int = 1440, max_events: int = 400,
                  timeout: int | None = None, include_firewall_rules: bool = False) -> dict:
    """Invoke collect.ps1 and parse its JSON payload.

    A plain pass takes around 8s. A pass that audits firewall rules enumerates
    every inbound rule and its filters, which can take a minute or more, so it
    gets a much larger budget - a timeout here means no snapshot at all.
    """
    if timeout is None:
        timeout = 240 if include_firewall_rules else 90
    cmd = [
        POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
        "-File", str(COLLECT_PS1),
        "-LogonLookbackMinutes", str(int(lookback_minutes)),
        "-MaxEvents", str(int(max_events)),
    ]
    if include_firewall_rules:
        cmd.append("-IncludeFirewallRules")
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=powershell_env(),
            encoding="utf-8", errors="replace", creationflags=_NO_WINDOW, check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "fatal": f"collector timed out after {timeout}s", "errors": {}}
    except OSError as exc:
        return {"ok": False, "fatal": f"could not start the collector: {exc}", "errors": {}}

    out = (proc.stdout or "").strip()
    if not out:
        err = (proc.stderr or "").strip()[:600] or "collector produced no output"
        return {"ok": False, "fatal": err, "errors": {}}
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        return {"ok": False, "fatal": f"bad JSON from collector: {exc}", "errors": {}}
    if not isinstance(data, dict):
        return {"ok": False, "fatal": "collector returned something other than an object",
                "errors": {}}
    return normalise_snapshot(data)


def normalise_snapshot(data: dict) -> dict:
    """Coerce PowerShell's JSON quirks into the shapes the rules expect."""
    for key in ("ztInterfaces", "tcp", "udp", "failedLogons", "netLogons",
                "rdpEvents", "smbSessions", "smbOpenFiles", "smbShares",
                "userSessions", "logonSessions", "firewall", "localIps",
                "firewallAllowPorts", "firewallWideAllows"):
        data[key] = _as_list(data.get(key))
    for key in ("ztInterfaces", "tcp", "udp", "failedLogons", "netLogons",
                "rdpEvents", "smbSessions", "smbOpenFiles", "smbShares",
                "userSessions", "logonSessions", "firewall",
                "firewallAllowPorts", "firewallWideAllows"):
        # every row must be an object; anything else would crash a rule
        data[key] = [row for row in data[key] if isinstance(row, dict)]
    if not isinstance(data.get("errors"), dict):
        data["errors"] = {}
    found = data.get("zt")
    zt: dict = found if isinstance(found, dict) else {}
    for key in ("networks", "peers"):
        zt[key] = [row for row in _as_list(zt.get(key)) if isinstance(row, dict)]
    # Nested lists need the same treatment: a one-element array arrives as a
    # bare string, and iterating that yields characters, not addresses.
    for net in zt["networks"]:
        for key in ("assignedAddresses", "routes"):
            net[key] = _as_list(net.get(key))
    for iface in data["ztInterfaces"]:
        iface["ips"] = _as_list(iface.get("ips"))
        iface["nets"] = _as_list(iface.get("nets"))
    for key in ("firewallAllowPorts", "firewallWideAllows"):
        for rule in data[key]:
            rule["profiles"] = _as_list(rule.get("profiles"))
            rule["remoteAddresses"] = _as_list(rule.get("remoteAddresses"))
    data["zt"] = zt
    return data


def _as_list(val):
    """Normalise PowerShell's JSON quirks into a plain list.

    PowerShell serialises an empty array as `{}` and a single-element array as
    a bare object, so both need coercing or callers see a phantom blank record.
    """
    if val is None:
        return []
    if isinstance(val, list):
        return val
    if isinstance(val, dict):
        return [] if not val else [val]
    return [val]


class Poller:
    """Runs the collector on a background thread; serves the newest snapshot."""

    def __init__(self, interval: float = 6.0, lookback_minutes: int = 1440,
                 on_snapshot=None, firewall_rules_every: int = 15):
        self.interval = interval
        self.lookback_minutes = lookback_minutes
        self.on_snapshot = on_snapshot
        # Auditing every firewall rule is by far the slowest part of a pass.
        # Rules change rarely, so scan on the first pass and periodically
        # after, and carry the last result forward in between. 0 disables it
        # for callers that never look at firewall state.
        self.firewall_rules_every = firewall_rules_every
        self._fw_rules: list[dict] = []
        self._fw_wide: list[dict] = []
        self._fw_rules_seen = False
        self._fw_last_try = -1
        self._lock = threading.Lock()
        self._snapshot: dict = {"ok": False, "fatal": "starting up…", "errors": {}}
        self._poll_count = 0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="ztmon-poller", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._pass()
            except Exception as exc:  # nothing may kill the watch loop
                with self._lock:
                    broken = dict(self._snapshot)
                    broken["stale"] = True
                    broken["staleReason"] = f"internal error: {exc!r}"
                    self._snapshot = broken
                    self._poll_count += 1
            self._stop.wait(max(float(self.interval), 1.0))

    def _pass(self) -> None:
        started = time.time()
        # An audit pass costs far more than a plain one. Retrying it on *every*
        # pass until it first succeeds is a trap: if it times out (a loaded
        # machine, or an unelevated run that cannot read rule detail), the flag
        # never gets set, so every pass stays an audit pass and the dashboard
        # never gets a usable snapshot again. Space the retries out exactly
        # like the periodic rescan.
        scan_fw = False
        if self.firewall_rules_every > 0:
            due = self._poll_count % self.firewall_rules_every == 0
            if self._fw_rules_seen:
                scan_fw = due
            else:
                first = self._fw_last_try < 0
                scan_fw = first or due
            if scan_fw:
                self._fw_last_try = self._poll_count
        snap = run_collector(lookback_minutes=self.lookback_minutes,
                             include_firewall_rules=scan_fw)
        if snap.get("firewallRulesScanned"):
            self._fw_rules = snap.get("firewallAllowPorts") or []
            self._fw_wide = snap.get("firewallWideAllows") or []
            self._fw_rules_seen = True
        elif self._fw_rules_seen:
            # Carry the last scan forward, or the findings that depend on it
            # would flap between "closed" and "unknown" every other poll.
            snap["firewallAllowPorts"] = self._fw_rules
            snap["firewallWideAllows"] = self._fw_wide
            snap["firewallRulesScanned"] = True
        snap["pollDurationMs"] = int((time.time() - started) * 1000)
        if self.on_snapshot:
            try:
                self.on_snapshot(snap)
            except Exception as exc:  # a detector bug must not kill the poller
                snap.setdefault("errors", {})["detector"] = repr(exc)
        with self._lock:
            if not snap.get("ok") and self._snapshot.get("ok"):
                # Keep serving the last good reading rather than blanking the
                # dashboard, but say plainly that it is stale.
                stale = dict(self._snapshot)
                stale["stale"] = True
                stale["staleReason"] = snap.get("fatal") or "the last pass failed"
                stale["pollDurationMs"] = snap.get("pollDurationMs")
                self._snapshot = stale
            else:
                self._snapshot = snap
            self._poll_count += 1

    @property
    def snapshot(self) -> dict:
        with self._lock:
            snap = dict(self._snapshot)
            snap["pollCount"] = self._poll_count
            return snap


# ------------------------------------------------------------------ allowlist
_ALLOW_DEFAULT = {"ips": [], "users": [],
                  "note": "Trusted IP addresses and accounts. Entries here raise no alert."}


# A state file that cannot be read or written must not stop the watch, but it
# must not pass unnoticed either: the dashboard shows these as a banner.
_storage_problems: dict[str, str] = {}


def _storage(what: str, exc: OSError | None) -> None:
    if exc is None:
        _storage_problems.pop(what, None)
    else:
        _storage_problems[what] = f"{what}: {exc.strerror or exc.__class__.__name__}"


def storage_error() -> str | None:
    """Why the alert history or trusted list is unusable right now, if it is."""
    if not _storage_problems:
        return None
    return "; ".join(sorted(_storage_problems.values())) + " - run setup.ps1 again to repair"


def _atomic_write(path: Path, text: str) -> None:
    """Replace `path` in one step so a crash never leaves half a file."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def load_allowlist() -> dict:
    """The allowlist, with anything malformed dropped.

    A corrupt or hand-edited file must not silence alerts by accident or crash
    the detector, so only plain strings survive.
    """
    data: dict = {}
    try:
        loaded = json.loads(ALLOWLIST.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            data = loaded
        _storage("cannot read the trusted list", None)
    except FileNotFoundError:
        _storage("cannot read the trusted list", None)   # nothing trusted yet
    except OSError as exc:
        _storage("cannot read the trusted list", exc)
    except ValueError:
        pass
    out = dict(_ALLOW_DEFAULT)
    for key in ("ips", "users"):
        items = data.get(key)
        out[key] = [s.strip() for s in items if isinstance(s, str) and s.strip()] \
            if isinstance(items, list) else []
    out["ips"] = [norm_ip(ip) for ip in out["ips"]]
    return out


def save_allowlist(data: dict) -> None:
    clean = dict(_ALLOW_DEFAULT)
    for key in ("ips", "users"):
        clean[key] = [s for s in (data.get(key) or []) if isinstance(s, str)]
    with _allowlist_lock:
        _atomic_write(ALLOWLIST, json.dumps(clean, indent=2))


# ------------------------------------------------------------------ event log
def append_event(event: dict) -> None:
    line = json.dumps(event, ensure_ascii=False) + "\n"
    with _events_lock:
        try:
            if EVENTS_LOG.exists() and EVENTS_LOG.stat().st_size > EVENTS_MAX_BYTES:
                # keep one previous generation; older history is dropped
                os.replace(EVENTS_LOG, EVENTS_LOG.with_name(EVENTS_LOG.name + ".1"))
        except OSError:
            pass
        try:
            with EVENTS_LOG.open("a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError as exc:
            _storage("cannot write the alert history", exc)
            raise
        _storage("cannot write the alert history", None)


def read_events(limit: int = 500) -> list[dict]:
    """The newest `limit` events, newest first, read from the tail of the log."""
    limit = max(1, min(int(limit), 5000))
    try:
        with _events_lock, EVENTS_LOG.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            # An event line is usually under 1 KB. Read generously from the
            # tail so a few long lines cannot leave the result short or empty.
            want = min(size, max(limit * 4096, 256 * 1024))
            fh.seek(size - want)
            chunk = fh.read().decode("utf-8", errors="replace")
        _storage("cannot read the alert history", None)
    except FileNotFoundError:
        _storage("cannot read the alert history", None)   # no alerts yet
        return []
    except OSError as exc:
        _storage("cannot read the alert history", exc)
        return []
    lines = chunk.splitlines()
    if want < size and lines:
        lines = lines[1:]  # the first line of a partial read is cut short
    out = []
    for raw_line in lines[-limit:]:
        line = raw_line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            out.append(row)
    out.reverse()  # newest first
    return out
