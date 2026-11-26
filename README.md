# ZeroTier Sentinel

[![tests](https://github.com/AkandaAshraf/ZeroTierSentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/AkandaAshraf/ZeroTierSentinel/actions/workflows/tests.yml)

A small Windows tool that tells you when another machine on your ZeroTier
network reaches into your PC.

ZeroTier puts every member of a network on one flat LAN. That is the point of
it, and it also means every other member can try your file shares, Remote
Desktop and anything else your PC is listening on. ZeroTier Sentinel watches
for exactly that and raises a Windows notification when it happens.

It runs entirely on your PC. Nothing is sent anywhere unless you turn on the
optional AI advisor, and even then identities are stripped first.

| Dashboard | Port | What it answers |
|---|---|---|
| **ZeroTier Sentinel** | 5055 | Is anyone on my mesh trying to reach into this machine? |
| **Active Sessions** | 5056 | Who is signed in, what is connected, what is listening? |

Windows 10 and 11 only. This is an independent project and is not affiliated
with ZeroTier, Inc.

> **Written largely by AI, and nobody takes responsibility for it.** Most of
> this code was written by AI coding agents, directed and tested by the
> maintainer. It runs with administrator rights. It is tested, and the
> [threat model](SECURITY.md) is written down, but there is no warranty of any
> kind. Read the code before you trust it. Non-commercial use is free under
> [The Robot Shrug License](LICENSE); commercial use needs permission first.

---

## What it detects

- **critical** — a peer connected to a sensitive service (Remote Desktop, file
  sharing, WinRM, SSH, VNC, databases); a successful remote or Remote Desktop
  sign-in; a burst of failed sign-ins from a remote source; any failed sign-in
  arriving over ZeroTier; a file-share session opened by a ZeroTier peer
- **warning** — a peer connected to any other port; a couple of failed
  sign-ins from elsewhere on the network; a sensitive port the firewall
  really does let through; a firewall rule that admits unsolicited traffic
  from anyone; the firewall switched off for a profile
- **info** — a sensitive port that is listening but firewall-blocked; sign-in
  failures that came from this PC itself

New critical and warning findings raise a Windows notification. Each finding
that names a remote address gets a **Trust** button (stop alerting about it)
and a **Block** button (add an inbound Windows Firewall block for it).

---

## Install

You need:

- Windows 10 or 11, and an administrator account
- [Python 3.10 or newer](https://www.python.org/downloads/) — tick **"Install
  for all users"** in the installer (see [Security](#security) for why)
- ZeroTier One, joined to at least one network

Download or clone this repository, then right-click `setup.ps1` and choose
**Run with PowerShell** — or from a PowerShell window:

```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1
```

Windows asks for administrator permission once. Setup then:

1. copies the program to `C:\Program Files\ZeroTierSentinel`
2. builds a private Python environment there and installs the pinned
   dependencies (this needs internet the first time)
3. creates `C:\ProgramData\ZeroTierSentinel` for alert history, readable only
   by administrators and your account
4. registers two scheduled tasks and puts two shortcuts on your desktop

The sentinel starts at sign-in and keeps watching in the background. Open a
dashboard from its desktop shortcut. After installing you can delete the
folder you downloaded.

To update, download the new version and run `setup.ps1` again.

```powershell
.\setup.ps1 -Uninstall          # remove the program, keep alert history
.\setup.ps1 -Uninstall -Purge   # remove everything, including firewall blocks it added
```

### Why it needs administrator rights

Windows only shows the important signals to an elevated program:

| Signal | Needs admin | Used for |
|---|---|---|
| Security log (events 4624 / 4625) | yes | successful and failed sign-ins |
| `Get-SmbSession` | yes | who has your file shares open |
| Firewall rule details | yes | whether a listening port is really reachable |
| Adding a firewall block | yes | the Block button |
| ZeroTier local API | no | networks and peers |
| `Get-NetTCPConnection` | no | live connections |

The scheduled task carries the privilege, so you are **not** asked for
permission every time you open a dashboard. Run without it, both dashboards
still work and say plainly which parts are blind.

### Antivirus

`ztmon/collect.ps1` reads the Security log, firewall rules and file-share
sessions on a timer from a background process. Behaviour-based antivirus can
mistake that for malware and quarantine the file; the dashboard then shows
"bad JSON from collector". Such a report is a guess from behaviour (the name
usually says "heuristic", "behaviour" or "IDP"), not a match against known
malware. The script only reads — it has no download, write or execute step,
and you can check that yourself in a few minutes. If your antivirus flags it, choose to
allow it rather than quarantine it, or add an exception for
`C:\Program Files\ZeroTierSentinel`; if the file is already gone, run
`setup.ps1` again.

---

## How detection works

`ztmon/collect.ps1` takes one snapshot of the machine per pass (about every 20
seconds); `ztmon/threat.py` applies rules to it. Every probe is guarded, so
one permission failure never blanks the rest.

Three distinctions do most of the work. Each exists because without it the
tool raised false alarms about the very PC it was watching.

**Inbound vs outbound.** A connection counts as inbound only when its *local*
port is one this PC listens on. An SSH session you opened gets a temporary
local port and is never reported as an intrusion.

**Ours vs someone else's.** The collector reports every address this PC owns,
and any event whose source is one of them is filed as self-originated. Windows
reaches its own file-sharing endpoint through the LAN address whenever
something enumerates the network, and a refused attempt lands in the Security
log looking exactly like a remote sign-in failure. It is the PC talking to
itself.

**Listening vs reachable.** A listening port is not an exposure — the firewall
decides. Each listener is checked against the effective inbound policy of its
network profile and any enabled inbound Allow rule for that port. Two traps:

- `Get-NetFirewallProfile` reports `NotConfigured` when no policy sets the
  default action, which reads as "unknown" but means block. `netsh` reports
  the effective policy, so the collector asks it instead.
- A Store app's firewall rule has `Program = Any` and `LocalPort = Any` and
  looks as if it opens the whole machine. It is confined to that app by its
  `Owner`; reading it as unscoped marks every port as exposed.

Reachability is reported as **open**, **blocked**, or **unconfirmed** when the
rule scan could not run. Unconfirmed says so rather than guessing.

Addresses are compared in one canonical form, so `10.0.0.5` and
`::ffff:10.0.0.5` are the same peer. Whether a source is "on my ZeroTier
network" is decided from the real subnet size Windows reports for the
adapter, not an assumed /24.

A finding alerts once while it stays present. When it has been gone for ten
minutes it is forgotten, so the same thing happening again alerts again.
**Re-arm alerts** clears that memory at once. Findings are appended to
`events.jsonl` in the state folder, which is capped at about 10 MB.

### Blocking an address

**Block** adds an inbound Windows Firewall rule named `ZTSentinel Block <ip>`
on all profiles. The **Blocked** card lists every rule the app created, with
an ✕ to remove it.

Blocking is always an explicit click — the sentinel never adds a rule by
itself, so a false alarm can never cut off a peer you depend on. It refuses
loopback, multicast and any address this PC owns. Rules are inbound only: an
outbound block would also cut sessions you opened yourself.

### Closing the door: `harden.ps1`

Windows Firewall blocks inbound traffic by default and lets replies to your
own connections back in. The only other way in is an enabled inbound *Allow*
rule — and a rule that names neither a program nor a port lets anything
listening accept unsolicited traffic.

The sentinel reports those rules where they apply to the **Public** profile
(where ZeroTier adapters sit), graded by how narrowly each is scoped:

- limited by `RemoteAddress` to hosts outside your ZeroTier subnet — `info`
- ICMP only (a peer can ping you, nothing more) — `info`
- confined to one app — `info`
- open to any address — `warning`

`harden.ps1` acts on them:

```powershell
.\harden.ps1 -List        # show what would change, touch nothing
.\harden.ps1              # disable them
.\harden.ps1 -Undo        # re-enable exactly what was disabled
.\harden.ps1 -IncludePing # also close ICMP rules
```

Nothing is deleted. Rules are disabled and their names logged so `-Undo` can
restore that exact set. Port-specific and program-specific rules are never
touched, and outbound is untouched entirely.

---

## Optional: AI advisor

`advisor.py` asks a language model for a second opinion on the findings: what
to look at first, and whether the alert history shows a pattern (the same
source returning, activity at odd hours, an escalation). Its note appears in
an **AI advisory** card on the dashboard.

It is **off by default** and strictly advisory:

- **It cannot change anything.** It reads findings and posts back text. It
  has no way to block, trust or run anything, and the dashboard shows its
  reply as plain text.
- **Identities are removed before anything is sent.** Addresses, account
  names, host names, network ids and firewall rule names are replaced with
  labels such as `zt-peer-1` and `account-2`. The reply is translated back on
  your PC. What does leave: counts, ports, service names, severity, dates and
  hours of alerts, firewall profile state, and the names of local processes
  that own a connection.
- **Text chosen by an attacker never reaches the model.** Account and
  workstation names in the Security log are picked by whoever is knocking. As
  they are replaced by labels, nobody can write instructions into the prompt
  by failing a sign-in with a crafted name.
- **It runs without administrator rights**, as a separate process, so the
  model's command-line tool is never elevated.

Check what would be sent before you send anything:

```powershell
cd "C:\Program Files\ZeroTierSentinel"
.venv\Scripts\python.exe advisor.py --preview    # prints the exact prompt, sends nothing
```

Choose a provider, then try one review:

```powershell
.venv\Scripts\python.exe advisor.py --init agy   # or: claude, gemini, ollama
.venv\Scripts\python.exe advisor.py --once
```

| Provider | What it runs | Data goes to |
|---|---|---|
| `agy` | Google Antigravity CLI: `agy --sandbox --mode plan -p "<prompt>"` | Google |
| `claude` | Claude Code CLI: `claude -p --tools ""` (prompt on standard input) | Anthropic |
| `gemini` | Gemini CLI: `gemini -p "<prompt>"` | Google |
| `ollama` | a model on your own PC at `127.0.0.1:11434` | nowhere |

`agy`, `claude` and `gemini` are coding agents, not plain chat programs: on
their own they can read and write files and run commands under your account.
The advisor only wants text back, so it starts them in an empty temporary
folder, and the `agy` and `claude` presets also switch their tools off (plan
mode and the sandbox for `agy`, no tools for `claude`). The `gemini` preset
has no such switch set; check that tool's own settings before using it. These
tools keep their own local history of what they were asked.

The tool you choose must already be installed and signed in (`agy` is also
found in the folder its installer uses, even when that is not on your PATH,
and has been tested with version 1.5). `--init` writes
`%APPDATA%\ZeroTierSentinel\advisor.json`; edit `command` there to use any
other tool that takes a prompt as an argument (`{prompt}`) or on standard
input. To keep it reviewing in the background, re-run setup with
`.\setup.ps1 -Advisor`. It asks the model only when the findings change, and
at most once per `interval_minutes` (default 30).

---

## Security

The dashboards run elevated and can change firewall rules, so the design
assumes they will be attacked. The full threat model is in
[SECURITY.md](SECURITY.md). In short:

- **Loopback only.** Both dashboards listen on `127.0.0.1`. There is no
  option to serve them to the network.
- **Access key.** Every request must carry a key that only your Windows
  account and administrators can read. The desktop shortcut hands it to the
  browser once. Other accounts on the PC, and web pages you visit, cannot
  read or drive the dashboards.
- **Installed where it cannot be tampered with.** The program runs from
  Program Files, which ordinary programs cannot modify, so nothing running as
  you can rewrite it to borrow its administrator rights. This is why Python
  should be installed for all users: a per-user Python lives in your profile,
  where any program can modify it. Setup warns you if that is the case.
- **Outside text is never executed.** Account names and other strings from
  logs are passed to PowerShell as data and shown in the page as text.

What it does not protect against: software already running under your own
account can read the access key, as it can read anything else of yours.

Please report security problems privately — see [SECURITY.md](SECURITY.md).

---

## Known limits

- **Polling.** The collector runs about every 20 seconds. A connection that
  opens and closes between two passes is not seen as a live connection,
  though a sign-in it made still shows up from the Security log.
- **TCP only.** UDP listeners are collected but not analysed.
- **It sees arrivals, not actions.** It reports a peer reaching a service; it
  does not inspect what the peer did once connected.
- **ZeroTier focus.** Inbound connections are reported when they arrive on a
  ZeroTier address. Sign-in failures and file-share sessions are reported
  from any source.
- **Windows Home.** `quser.exe` is not shipped on Home editions, so session
  names and idle times are unavailable; sign-ins come from
  `Win32_LogonSession`.
- **Firewall verdicts.** "Blocked" means default policy plus port-specific
  rules. Third-party firewalls are not read.
- **Tested on few machines.** The rules were tuned on a small number of PCs.
  If it raises a false alarm on yours, please open an issue with the finding's
  title and kind.

---

## Development

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe sentinel_app.py               # prints a URL with the access key
.venv\Scripts\python.exe sessions_app.py
```

Run from a checkout, state goes in `data/` beside the code (ignored by git).
Without elevation the dashboards run with reduced visibility, and say so.

### Tests

```powershell
.venv\Scripts\python.exe -m pytest                          # everything, about two minutes
.venv\Scripts\python.exe -m pytest -m "not integration"     # the fast ones, about 20 seconds
.venv\Scripts\python.exe -m pytest --cov                    # with a coverage report
.venv\Scripts\python.exe -m ruff check .                    # lint
.venv\Scripts\python.exe -m mypy                            # type check
```

There are three layers, described in [tests/README.md](tests/README.md):

- **Unit tests** for every rule, the access checks, the redaction and both
  dashboards' APIs. Statement and branch coverage is above 99%, and the run
  fails below 97%.
- **PowerShell tests** that parse every script, run the installer's
  permission code against a real folder, and check the real collector's
  output.
- **End-to-end tests** that start both dashboards as real processes, talk to
  them over HTTP, and render the pages in a headless browser, including an
  attack test that stores markup and script through the API and checks that
  none of it runs.

No test needs administrator rights, adds a firewall rule, raises a
notification or contacts a language model.

### Tested on

| Where | Python | What ran |
|---|---|---|
| Windows 11 Home, not elevated | 3.12, 3.14 | everything |
| Windows 11 Home, as administrator | 3.14 | everything |
| Linux (Debian containers) | 3.10, 3.11, 3.13 | the portable tests; Windows-only tests skip |

Windows PowerShell 5.1 runs the scripts; the page tests used Microsoft Edge.
The workflow in `.github/workflows/tests.yml` runs the suite on Windows Server
2022 and 2025 with Python 3.10 to 3.14 on every push. Windows 10, and Windows
11 Pro and Enterprise, have not been tried yet; reports are welcome.

```
sentinel_app.py     perimeter dashboard: threat rules, trust list, blocking
sessions_app.py     sessions dashboard: sign-ins, connections, shares
advisor.py          optional AI advisor (separate, unelevated process)
ztmon/collect.ps1   one-pass collector, emits a single JSON object
ztmon/core.py       paths, PowerShell bridge, background poller, event log
ztmon/threat.py     detection rules and Windows notifications
ztmon/block.py      firewall block / unblock
ztmon/web.py        access control and security headers for the local API
ztmon/redact.py     what the AI advisor is allowed to see
setup.ps1           install / update / uninstall
launch.ps1          starts a dashboard and opens it in its own browser window
restart.ps1         stop and restart both dashboards, with a health check
harden.ps1          disable unscoped inbound firewall rules (reversible)
tests/              unit, PowerShell and end-to-end tests (see tests/README.md)
ruff.toml, mypy.ini, .coveragerc, pytest.ini    lint, type-check and test settings
```

The dashboard window uses Brave, Chrome, Chromium or Edge (first one found)
with a separate profile in `%LOCALAPPDATA%\ZeroTierSentinel\browser`.

## Contributing

Bug reports, false-alarm reports and fixes are welcome; open an issue or a
pull request. Changes written with AI help are fine. By sending a change you
agree to section 6 of the [license](LICENSE), which lets the maintainer
include it and license it onward. Report security problems privately, as
described in [SECURITY.md](SECURITY.md).

## License

[The Robot Shrug License 1.0](LICENSE). The source is public, but this is not
an open-source license in the formal sense, because commercial use is
restricted. In short:

- The code was written largely by AI agents. Nobody takes responsibility for
  what it does: not the maintainer, not contributors, not the AI agents or the
  companies behind them.
- If you accept that, you may use, read, change and share it for
  non-commercial purposes, free of charge, under the same license.
- Commercial use, including use in or for a business, needs written
  permission first. Open an issue to ask. Trying it for up to 30 days to
  decide is allowed.
- Anything the license does not clearly allow needs permission.

The license text is the authority; this summary is not. The libraries this
project depends on (Flask, waitress and their requirements) keep their own
licenses.
