"""Shared plumbing: paths, PowerShell bridge, background poller, event log."""
from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
import unicodedata
import uuid
from heapq import merge
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The dashboards run elevated, in an environment an ordinary program running as
# the same user can set (HKCU\Environment). Where Windows keeps its own folders
# is therefore asked of Windows, never read from %SystemRoot%, %ProgramFiles%
# or %ProgramData%.
_KNOWN_FOLDERS = {
    "ProgramFiles": "905e63b6-c1bf-494e-b29c-65b732d3d21a",
    "ProgramFilesX86": "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e",
    "ProgramFilesX64": "6d809377-6af0-444b-8957-a3773f02200e",
    "ProgramData": "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97",
}


def _known_folder(name: str) -> Path | None:
    """A Windows known folder (SHGetKnownFolderPath), or None where there is none."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None     # not Windows: the portable tests still import this module
    folder_id = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID(_KNOWN_FOLDERS[name]).bytes_le)
    found = ctypes.c_void_p()
    get_path = windll.shell32.SHGetKnownFolderPath
    get_path.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
                         ctypes.POINTER(ctypes.c_void_p)]
    get_path.restype = ctypes.c_long
    free = windll.ole32.CoTaskMemFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = None
    try:
        if get_path(ctypes.byref(folder_id), 0, None, ctypes.byref(found)) != 0 or not found.value:
            return None     # for example ProgramFilesX64 asked from a 32-bit Python
        return Path(ctypes.wstring_at(found.value))
    finally:
        free(found)


def _system_directory() -> Path | None:
    """Windows' own System32 folder (GetSystemDirectoryW), or None where there is none."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None     # not Windows
    buf = ctypes.create_unicode_buffer(32768)
    get_dir = windll.kernel32.GetSystemDirectoryW
    get_dir.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    get_dir.restype = ctypes.c_uint
    size = get_dir(buf, len(buf))
    return Path(buf.value) if 0 < size < len(buf) else None


def _installed() -> bool:
    """True if this copy runs from under the real Program Files folder."""
    for name in ("ProgramFiles", "ProgramFilesX86", "ProgramFilesX64"):
        base = _known_folder(name)
        if base is None:
            continue
        try:
            ROOT.relative_to(base.resolve())
        except ValueError:
            continue
        return True
    return False


def _default_data_dir() -> Path:
    """Where state lives.

    An installed copy sits under Program Files, which only administrators can
    write, so its state goes to ProgramData (setup.ps1 locks that folder down).
    Nothing in the environment can move it: the installed dashboards run with
    administrator rights, and their environment is not theirs alone.

    A checkout run in place keeps state beside the code, unless
    ZTSENTINEL_DATA names another folder (the tests do that).
    """
    if _installed():
        return (_known_folder("ProgramData") or Path(r"C:\ProgramData")) / "ZeroTierSentinel"
    env = os.environ.get("ZTSENTINEL_DATA")
    if env:
        return Path(env)
    return ROOT / "data"


DATA = _default_data_dir()
DATA.mkdir(parents=True, exist_ok=True)

COLLECT_PS1 = ROOT / "ztmon" / "collect.ps1"
EVENTS_LOG = DATA / "events.jsonl"
# Critical and warning findings get a file and a size cap of their own. Notes
# are cheap for a peer to cause in bulk; kept in the same file, a flood of
# them rotated the real alerts out of the history within the hour.
ALERTS_LOG = DATA / "alerts.jsonl"
ALLOWLIST = DATA / "allowlist.json"

# Both logs are append-only; cap each so months of uptime cannot fill the disk.
EVENTS_MAX_BYTES = 5 * 1024 * 1024

POWERSHELL = str((_system_directory() or Path(r"C:\Windows\System32"))
                 / "WindowsPowerShell" / "v1.0" / "powershell.exe")

# Windows PowerShell looks for modules in the user's Documents folder first,
# and loads one by name the first time a command of that name is used. Run
# elevated, a "NetSecurity" module planted there would stand in for the real
# Get-NetFirewallRule. Setting the variable in the child's environment does
# not help (PowerShell puts the Documents folder back while starting), so
# every script sets it itself, as its first statement: the all-users folder
# and PowerShell's own, both writable only by administrators. This also keeps
# out the folders PowerShell 7 hands down, which Windows PowerShell cannot
# load its built-in modules from. collect.ps1 starts with the same line.
PS_MODULE_PATH = ("$env:PSModulePath = [Environment]::GetFolderPath('ProgramFiles') + "
                  "'\\WindowsPowerShell\\Modules;' + $PSHOME + '\\Modules'")

# Rule, account and share names are not always ASCII. Without this Windows
# PowerShell writes a piped stdout in the console's old code page, which reads
# back as mojibake (or not at all). collect.ps1 does the same.
UTF8_OUTPUT = ("try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } "
               "catch { }")

# Variables that make the .NET runtime inside PowerShell load code of the
# caller's choosing (a profiler DLL, another runtime, start-up hooks).
_DOTNET_HOOKS = ("COR_", "CORECLR_", "COMPLUS_", "DOTNET_")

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
    The only things put in front of it are constants: PS_MODULE_PATH, and
    UTF8_OUTPUT so that what it prints is read back as UTF-8.
    """
    return subprocess.run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", PS_MODULE_PATH + "; " + UTF8_OUTPUT + "; " + script],
        capture_output=True, text=True, timeout=timeout, env=powershell_env(values),
        encoding="utf-8", errors="replace", creationflags=_NO_WINDOW, check=False,
    )


def powershell_env(values: dict[str, str] | None = None) -> dict[str, str]:
    """The environment for a Windows PowerShell child process.

    PSModulePath is left out: a program started from PowerShell 7 (a
    terminal, a build server) inherits PowerShell 7's module folders, and
    Windows PowerShell then finds its own built-in modules there first and
    cannot load them. What it works out for itself is still not safe to load
    from, which is why every script begins with PS_MODULE_PATH.

    The variables that tell the .NET runtime to load a profiler or start-up
    hook are left out too; PowerShell is a .NET program. So are any that look
    like the values our scripts read (ZTS_...): an ordinary program can set
    variables for this account, and must not be able to add to our data.
    """
    env = {name: value for name, value in os.environ.items()
           if name.upper() != "PSMODULEPATH" and not name.upper().startswith((*_DOTNET_HOOKS, "ZTS_"))}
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


def clean_text(value, limit: int = 96) -> str:
    """Make a string from the outside world safe to show and store.

    Account, workstation and share names come from whoever is knocking. Strip
    control and bidirectional-override characters (which can make a log line
    read as something else) and lone surrogates (which cannot be written to a
    file), and cap the length so one event cannot bloat the log or the page.
    """
    text = "".join(ch for ch in str(value if value is not None else "")
                   if ch.isprintable() and unicodedata.category(ch) not in ("Cf", "Cs"))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


# Longer than any address, account or rule name; a file path or a Remote
# Desktop log message can run to a few hundred characters.
LEAF_LIMIT = 512


def clean_leaves(value, limit: int = LEAF_LIMIT):
    """Every string inside a snapshot, cleaned in place of the original.

    The rules clean what they quote, but the dashboards also pass whole rows
    (file-share sessions, sign-in sessions, Remote Desktop history) straight
    to the page. Cleaning once, here, means no row reaches anything unclean.
    """
    if isinstance(value, str):
        return clean_text(value, limit)
    if isinstance(value, list):
        return [clean_leaves(item, limit) for item in value]
    if isinstance(value, dict):
        return {key: clean_leaves(item, limit) for key, item in value.items()}
    return value


_ROW_LISTS = ("ztInterfaces", "tcp", "udp", "failedLogons", "netLogons",
              "rdpEvents", "smbSessions", "smbOpenFiles", "smbShares",
              "userSessions", "logonSessions", "firewall", "firewallOwners",
              "firewallAllowPorts", "firewallWideAllows", "firewallAllowPrograms",
              "firewallAllowOther", "firewallUnclassified",
              "netAdapters", "vpnConnections", "runningServices",
              "ztNeighbors", "tcpRemoteCounts", "portProxies",
              "firewallUdpAllowPorts", "firewallUdpAllowPrograms", "firewallUdpAllowOther",
              "openvpnConfigs", "openvpnProcesses", "wireguardTunnels")
_FIREWALL_RULE_LISTS = ("firewallAllowPorts", "firewallWideAllows", "firewallAllowPrograms",
                        "firewallAllowOther", "firewallUnclassified",
                        "firewallUdpAllowPorts", "firewallUdpAllowPrograms", "firewallUdpAllowOther")


def normalise_snapshot(data: dict) -> dict:
    """Coerce PowerShell's JSON quirks into the shapes the rules expect."""
    data = clean_leaves(data)
    for key in (*_ROW_LISTS, "localIps", "firewallOwnedProfiles", "firewallUdpOwnedProfiles",
                "firewallActiveProfiles"):
        data[key] = _as_list(data.get(key))
    for key in _ROW_LISTS:
        # every row must be an object; anything else would crash a rule
        data[key] = [row for row in data[key] if isinstance(row, dict)]
    for key in ("errors", "firewallServices"):
        if not isinstance(data.get(key), dict):
            data[key] = {}
    found = data.get("zt")
    zt: dict = found if isinstance(found, dict) else {}
    for key in ("networks", "peers"):
        zt[key] = [row for row in _as_list(zt.get(key)) if isinstance(row, dict)]
    # Nested lists need the same treatment: a one-element array arrives as a
    # bare string, and iterating that yields characters, not addresses.
    for net in zt["networks"]:
        for key in ("assignedAddresses", "routes"):
            net[key] = _as_list(net.get(key))
    for profile in data["firewall"]:
        profile["disabledInterfaces"] = _as_list(profile.get("disabledInterfaces"))
    for iface in data["ztInterfaces"]:
        iface["ips"] = _as_list(iface.get("ips"))
        iface["nets"] = _as_list(iface.get("nets"))
    for adapter in data["netAdapters"]:
        adapter["ips"] = _as_list(adapter.get("ips"))
    for key in _FIREWALL_RULE_LISTS:
        for rule in data[key]:
            rule["profiles"] = _as_list(rule.get("profiles"))
            rule["remoteAddresses"] = _as_list(rule.get("remoteAddresses"))
    for config in data["openvpnConfigs"]:
        config["lines"] = _as_list(config.get("lines"))
        config["blocks"] = _as_list(config.get("blocks"))
    show = data.get("wgShow")
    data["wgShow"] = ({field: _as_list(lines) for field, lines in show.items()}
                      if isinstance(show, dict) else {})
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

    # This many failed passes in a row and the watch is blind, not just late:
    # one slow pass is ordinary, three is a minute or more without a reading.
    BLIND_AFTER = 3
    # What an audit pass collects and the plain passes in between reuse. The
    # first group is only valid once the rules were really read.
    _RULE_KEYS = ("firewallAllowPorts", "firewallWideAllows", "firewallAllowPrograms",
                  "firewallAllowOther", "firewallUnclassified", "firewallOwnedProfiles",
                  "firewallUdpAllowPorts", "firewallUdpAllowPrograms", "firewallUdpAllowOther",
                  "firewallUdpOwnedProfiles", "firewallRulesTotal")
    _POSTURE_KEYS = ("portProxies", "auditPolicy", "dynamicPortStart")

    def __init__(self, interval: float = 6.0, lookback_minutes: int = 1440,
                 on_snapshot=None, firewall_rules_every: int = 15, on_health=None):
        self.interval = interval
        self.lookback_minutes = lookback_minutes
        self.on_snapshot = on_snapshot
        # Called as on_health("blind" | "recovered", info) once per change, so
        # the owner hears that the watch stopped seeing and that it is back.
        self.on_health = on_health
        # Auditing every firewall rule is by far the slowest part of a pass.
        # Rules change rarely, so scan on the first pass and periodically
        # after, and carry the last result forward in between. 0 disables it
        # for callers that never look at firewall state.
        self.firewall_rules_every = firewall_rules_every
        self._fw_carry: dict = {}
        self._posture_carry: dict = {}
        self._fw_rules_seen = False
        self._fw_last_try = -1
        self._fw_asked = False
        self._lock = threading.Lock()
        self._snapshot: dict = {"ok": False, "fatal": "starting up…", "errors": {}}
        self._poll_count = 0
        self._failed_passes = 0
        self._blind = False
        self._last_good: float | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="ztmon-poller", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def rescan_rules(self) -> None:
        """Read the firewall rules again on the next pass: one was just switched."""
        self._fw_asked = True

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self._pass()
            except Exception as exc:  # nothing may kill the watch loop
                reason = f"internal error: {exc!r}"
                with self._lock:
                    broken = dict(self._snapshot)
                    broken["stale"] = True
                    broken["staleReason"] = reason
                    self._snapshot = broken
                    self._poll_count += 1
                self._health(False, reason)
            self._stop.wait(max(float(self.interval), 1.0))

    def _health(self, good: bool, reason: str = "") -> None:
        """Track failed passes in a row; report once on going blind and on recovery."""
        change: tuple[str, dict] | None = None
        with self._lock:
            now = time.time()
            if good:
                was_blind, failed = self._blind, self._failed_passes
                since = self._last_good
                self._failed_passes, self._blind, self._last_good = 0, False, now
                if was_blind:
                    change = ("recovered", {"failedPasses": failed,
                                            "blindSeconds": int(now - since) if since else None})
            else:
                self._failed_passes += 1
                if self._failed_passes >= self.BLIND_AFTER and not self._blind:
                    self._blind = True
                    since = self._last_good
                    change = ("blind", {"failedPasses": self._failed_passes, "reason": reason,
                                        "blindSeconds": int(now - since) if since else None})
        if change and self.on_health:
            try:
                self.on_health(*change)
            except Exception as exc:  # telling the owner must not stop the watch
                with self._lock:
                    self._snapshot.setdefault("errors", {})["health"] = repr(exc)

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
            due = self._fw_asked or self._poll_count % self.firewall_rules_every == 0
            self._fw_asked = False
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
            self._fw_carry = {key: snap[key] for key in self._RULE_KEYS if key in snap}
            self._fw_rules_seen = True
        elif self._fw_rules_seen:
            # Carry the last scan forward, or the findings that depend on it
            # would flap between "closed" and "unknown" every other poll.
            snap.update(self._fw_carry)
            snap["firewallRulesScanned"] = True
        if snap.get("auditPass"):
            self._posture_carry = {key: snap[key] for key in self._POSTURE_KEYS if key in snap}
        elif snap.get("ok"):
            # a plain pass does not read these (normalising gives it an empty
            # port-forwarder list): the last audit's answer stands until the next
            snap.update(self._posture_carry)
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
        # A pass whose rules crashed read the machine and then judged nothing,
        # which leaves the owner exactly as blind as a pass that never ran.
        problem = snap.get("fatal") if not snap.get("ok") else (
            (snap.get("errors") or {}).get("detector"))
        self._health(not problem and bool(snap.get("ok")),
                     str(problem or "the last pass failed"))

    @property
    def snapshot(self) -> dict:
        with self._lock:
            snap = dict(self._snapshot)
            snap["pollCount"] = self._poll_count
            snap["failedPasses"] = self._failed_passes
            snap["blind"] = self._blind
            snap["sinceGoodSeconds"] = (int(time.time() - self._last_good)
                                        if self._last_good is not None else None)
            return snap


# ------------------------------------------------------------------ allowlist
_ALLOW_DEFAULT = {"ips": [], "users": [], "vpns": [],
                  "note": "Trusted IP addresses and accounts, and VPNs marked as expected. "
                          "Entries here raise no alert."}
_ALLOW_BUCKETS = ("ips", "users", "vpns")

# How an expected VPN is named: a product id from the table in ztmon/vpn.py,
# optionally followed by a label derived from an adapter or profile name. The
# shape is checked wherever an id enters, so nothing else can be stored.
VPN_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}(?::[a-z0-9][a-z0-9-]{0,47})?")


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
    for key in _ALLOW_BUCKETS:
        items = data.get(key)
        out[key] = [s.strip() for s in items if isinstance(s, str) and s.strip()] \
            if isinstance(items, list) else []
    out["ips"] = [norm_ip(ip) for ip in out["ips"]]
    out["vpns"] = [v for v in out["vpns"] if VPN_ID.fullmatch(v)]
    return out


def save_allowlist(data: dict) -> None:
    clean = dict(_ALLOW_DEFAULT)
    for key in _ALLOW_BUCKETS:
        clean[key] = [s for s in (data.get(key) or []) if isinstance(s, str)]
    clean["vpns"] = [v for v in clean["vpns"] if VPN_ID.fullmatch(v)]
    with _allowlist_lock:
        _atomic_write(ALLOWLIST, json.dumps(clean, indent=2))


# ------------------------------------------------------------------ event log
_ALERT_SEVERITIES = ("critical", "warning")


def _log_for(event: dict) -> Path:
    return ALERTS_LOG if event.get("severity") in _ALERT_SEVERITIES else EVENTS_LOG


def append_event(event: dict) -> None:
    """Append one line to the history: alerts to their own file, notes to the other.

    Raises OSError if the file cannot be written; nothing else. A name with a
    character that cannot be encoded is written with that character replaced,
    never refused.
    """
    path = _log_for(event)
    line = json.dumps(event, ensure_ascii=False, default=str) + "\n"
    with _events_lock:
        try:
            if path.exists() and path.stat().st_size > EVENTS_MAX_BYTES:
                # keep one previous generation; older history is dropped
                os.replace(path, path.with_name(path.name + ".1"))
        except OSError:
            pass
        try:
            with path.open("a", encoding="utf-8", errors="replace") as fh:
                fh.write(line)
        except OSError as exc:
            _storage("cannot write the alert history", exc)
            raise
        _storage("cannot write the alert history", None)


def _tail(path: Path, limit: int) -> list[dict]:
    """The newest `limit` rows of one log, newest first. Raises OSError."""
    with _events_lock, path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        # An event line is usually under 1 KB. Read generously from the
        # tail so a few long lines cannot leave the result short or empty.
        want = min(size, max(limit * 4096, 256 * 1024))
        fh.seek(size - want)
        chunk = fh.read().decode("utf-8", errors="replace")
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


def read_events(limit: int = 500, severities=None) -> list[dict]:
    """The newest `limit` events, newest first, from the tails of both logs.

    `severities` keeps only those severities, and is applied before the
    limit: asking for the 300 newest alerts returns 300 alerts however many
    notes were written since.
    """
    limit = max(1, min(int(limit), 5000))
    wanted = {s for s in (severities or ()) if isinstance(s, str)}
    found: list[list[dict]] = []
    problem: OSError | None = None
    for path in (ALERTS_LOG, EVENTS_LOG):
        if wanted and path == ALERTS_LOG and not wanted & set(_ALERT_SEVERITIES):
            continue    # alerts only live in this file; nothing asked for is in it
        try:
            rows = _tail(path, limit)
        except FileNotFoundError:
            continue    # nothing written yet
        except OSError as exc:
            problem = exc
            continue
        if wanted:
            rows = [row for row in rows if row.get("severity") in wanted]
        if rows:
            found.append(rows)
    _storage("cannot read the alert history", problem)
    if len(found) == 2:
        # Both are newest first; interleave them by time. Timestamps are
        # written by this program in one format, so they sort as text.
        return list(merge(*found, key=lambda row: str(row.get("ts") or ""), reverse=True))[:limit]
    return found[0] if found else []
