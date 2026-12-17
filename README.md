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

![The sentinel dashboard showing invented demo data: three critical findings, each with Trust and Block buttons](docs/dashboard.png)

*The sentinel dashboard, showing invented data from the demo server (`tests/demo.py`).*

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

- **critical** — a ZeroTier or other-VPN peer, or an internet address,
  connected to a remote-control or administration service (Remote Desktop,
  file sharing, WinRM, SSH, VNC, remote-desktop tools, Docker API, databases);
  a successful remote or Remote Desktop sign-in, including one arriving
  through a tunnel on this PC itself; a burst of failed sign-ins from one
  source, or guessing spread over many sources; any failed sign-in over
  ZeroTier; a file-share session opened by a ZeroTier peer; a flood of
  connections held by one address; the sentinel itself being unable to see
  for three passes in a row; an OpenVPN server running on this PC that checks
  nobody, or whose control port is open to the network
- **warning** — a ZeroTier or VPN peer connected to any other port, or to a
  port nothing listens on; a LAN host connected to a remote-control service;
  a few failed sign-ins from elsewhere, or a burst from a trusted address; a
  trusted account signing in from an address it has not used before; a
  cleartext sign-in; a sensitive port the firewall really lets through; a
  rule that admits unsolicited traffic from anyone; the firewall off for a
  profile or for one network adapter, letting everything in by default, or
  its service stopped; another security product that has taken over the
  firewall but does not say it is on; another VPN connected; an OpenVPN server running on this PC or
  set to start with Windows; a port forwarder; Windows not recording
  sign-ins; more sign-in failures than could be read
- **info** — a sensitive port that is listening but firewall-blocked or
  unconfirmed; another security product in charge of the firewall; another VPN installed but not connected; an OpenVPN server
  that is set up but not running; sign-in failures from
  this PC itself, at the keyboard, or by a local program; a web browser
  checking whether your Windows password is blank (Edge and Chrome do this
  when a browser profile is first used, and Windows logs it as a failed
  sign-in with no account name)

New critical and warning findings raise a Windows notification. Each finding
that names a remote address gets a **Trust** button (stop alerting about it)
and a **Block** button (add an inbound Windows Firewall block for it).

---

## Install

You need:

- Windows 10 or 11, and an administrator account
- [Python 3.10 or newer](https://www.python.org/downloads/), installed for
  all users: tick **"Install for all users"** in its installer (under
  *Customize installation*), so that it lives under `C:\Program Files`. Setup
  will not use a Python that ordinary programs can modify (see
  [Security](#security))
- ZeroTier One, joined to at least one network

Download `ZeroTierSentinel-<version>.zip` from the
[latest release](https://github.com/AkandaAshraf/ZeroTierSentinel/releases/latest),
unpack all of it, and double-click **`Install.cmd`**. The zip holds the same
source files you see in this repository, nothing compiled. Each release lists
the zip's SHA-256, and you can check that GitHub built it from this source:

```powershell
Get-FileHash ZeroTierSentinel-<version>.zip -Algorithm SHA256
gh attestation verify ZeroTierSentinel-<version>.zip --repo AkandaAshraf/ZeroTierSentinel
```

Or clone the repository and run setup from a PowerShell window:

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

To update, download the new version and run `Install.cmd` (or `setup.ps1`)
again.

Setup stops if the only Python it finds is a per-user one (under your
profile), because the dashboards run with administrator rights and would load
it. Install Python for all users and run setup again. If you cannot, this
accepts the risk and installs anyway, with a warning:

```powershell
.\setup.ps1 -AllowUserPython
```

If `C:\ProgramData\ZeroTierSentinel` already exists and is not locked down
(something other than setup created it), setup moves it aside to
`ZeroTierSentinel.set-aside-<date>` and starts with a new folder. The alert
history is carried over; the access key and the trusted list are not.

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
| Switching a firewall rule off or on | yes | the Firewall card |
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

**Which door.** Each connection is classed by the local address it arrived
on: ZeroTier, another VPN, a virtual-machine switch, or the local network.
Over ZeroTier or a VPN every inbound connection is reported; from the local
network only remote-control ports are; virtual switches are the owner's own
software and are skipped.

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

Rules can open a port by number or range, by program, or by a keyword Windows
resolves at run time. Reachability is **open**, **blocked**, or
**unconfirmed**; "blocked" is said only when the rules were read and none of
them could apply to the program that owns the listener. Unconfirmed says so
rather than guessing.

Addresses are compared in one canonical form, so `10.0.0.5` and
`::ffff:10.0.0.5` are the same peer. Whether a source is "on my ZeroTier
network" is decided from the real subnet size Windows reports for the
adapter, not an assumed /24.

A finding alerts once while it stays present, and is forgotten ten minutes
after it goes. Sign-ins are tracked by event record: a new sign-in after ten
quiet minutes, or more failed attempts ten minutes after the last alert,
alerts again. **Re-arm alerts** clears that memory at once. When several
findings are new in one pass, critical ones are notified first and are never
dropped in favour of lesser ones. Alerts are appended to `alerts.jsonl` and
notes to `events.jsonl` in the state folder (about 10 MB each), so a flood of
notes cannot push alerts out. Addresses a trusted account has signed in from
are kept in `trusted_sources.json`.

**Trust has limits.** A trusted address still warns if it produces a burst of
failed sign-ins, and a trusted account is quiet only from addresses it has
used before; trust never covers a Remote Desktop sign-in.

If the collector fails three passes in a row the sentinel says so with a
notification ("The sentinel cannot see"), and again when it recovers, instead
of quietly showing old findings.

### Other VPNs

ZeroTier is not the only door. Any other VPN or overlay network on the PC is
listed in the **VPNs on this PC** card: the product, the adapter or profile
name, whether it is connected, its addresses, and whether it is a full tunnel
(it holds the default route, so all traffic goes through it). It recognises
WireGuard, OpenVPN, Tailscale, NordVPN, Proton VPN, Mullvad, ExpressVPN,
Surfshark, Private Internet Access, Windscribe, CyberGhost, hide.me,
Cloudflare WARP, Cisco AnyConnect / Secure Client, GlobalProtect, FortiClient,
Pulse Secure / Ivanti, Check Point, SonicWall, OpenConnect, SoftEther, Hamachi,
NetBird, Twingate and Windows' own VPN profiles, plus any adapter in use that
describes itself as a VPN or tunnel.

A connected VPN raises a warning; one that is only installed raises a note.
Click **Not expected** on a row to mark it as expected; it then raises nothing
until you click again. Marking a VPN as expected does not silence inbound
connections that arrive over it: those are reported like ZeroTier ones.
Detection is by adapter, service and profile names, so a VPN that runs
entirely inside a browser or an app, or has been renamed to look like
something else, is not seen. Most product signatures come from documentation,
not from test installs; please report misses.

### OpenVPN and WireGuard, looked at closely

For these two the sentinel also reads their own configuration, because it
answers the question that matters for incoming connections: does this PC
wait for other machines to connect in through a tunnel?

**OpenVPN.** It reads the `.ovpn` files (and the other extension the
installer was set to use, if any) in OpenVPN's `config` and `config-auto`
folders, your own `OpenVPN\config` folder and OpenVPN Connect's profiles.
Only a fixed list of settings is read from each file; anything between tags
(`<key>`, `<cert>`, `<tls-crypt>` and so on) never leaves the collector, so
private keys are never read into the program, and links inside those
folders are not followed. Files are read the way OpenVPN itself reads them
(its quoting and comments, its tags, its 255-byte lines, a setting given
twice), so a config cannot read as a client here and as a server to
OpenVPN. For each file the card shows whether it connects out (and to
where) or waits for clients, whether it is running, and whether it starts
when Windows starts (`config-auto` with the OpenVPN service set to
Automatic: it runs before anyone signs in).

A config that cannot be checked is never taken for a client: one that could
not be opened, is over 256 KB, or pulls in another file with `config` gets
a row of its own and a finding that says why, and so does a running OpenVPN
whose config is in none of those folders, with the ports it is waiting on.
It is a warning while it runs or if it starts with Windows, a note
otherwise, and marking it as expected silences it.

A config that waits for others to connect in (a server, or a point-to-point
tunnel with no address to call) gets its own row and its own finding: a
warning while it runs or if it starts with Windows, a note otherwise. The
finding says which port it waits on, whether Windows Firewall lets that
port in (UDP rules are now read as well as TCP), whether strangers get an
answer (they do not when a `tls-crypt` or `tls-auth` key is set), how
clients are checked, and whether clients can reach each other. Marking the
server as expected silences that finding. Two settings are reported
whatever you mark, critical while the tunnel runs and a warning otherwise:

- the **management interface** on an address other than loopback: whoever
  reaches it controls the tunnel;
- a **server that checks nobody**: no client certificate, no password check
  and no shared key. A server whose clients a plugin or the program on its
  control port checks is not counted as one, but its finding says that the
  sentinel cannot tell what that check does.

**WireGuard.** Every tunnel is listed, up or not, with whether it starts
with Windows. For a tunnel that is up, the card shows the UDP port it
listens on and its peers: a shortened key, the address each was last seen
at, which addresses it may send from, and when it last connected. WireGuard
answers only peers whose key is listed, so those peers are the complete list
of machines that can come in through it; a peer allowed to send from any
address (as a VPN server is) can pass on traffic from anywhere. Reading the
peers needs the elevated collector and runs only the `wg.exe` in Program
Files, asking for one field at a time, never for the private keys.

What is not covered: OpenVPN Connect's imported profiles are listed only when
they are stored as `.ovpn` files; whether an OpenVPN Connect profile is
running is not known (its adapter still shows as connected); and OpenVPN or
WireGuard set up by another program under its own name (a commercial VPN
app) is shown under that product, without these details.

### Blocking an address

**Block** adds an inbound Windows Firewall rule named `ZTSentinel Block <ip>`
on all profiles. The **Blocked** card lists every rule the app created, with
an ✕ to remove it. If Windows Firewall is not filtering (another product has
taken over, or it is off), the dashboard says that the block has no effect.

Blocking is always an explicit click — the sentinel never adds a rule by
itself, so a false alarm can never cut off a peer you depend on. It refuses
loopback, multicast and any address this PC owns. Rules are inbound only: an
outbound block would also cut sessions you opened yourself.

### Closing the door: `harden.ps1`

While Windows Firewall is in charge, it blocks inbound traffic by default and
lets replies to your own connections back in. The only other way in is an enabled inbound *Allow*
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

### The Firewall card

ZeroTier Sentinel is not a firewall: Windows Firewall is, unless another
security product has taken over from it. The **Firewall** card at the bottom of the dashboard shows Windows
Firewall's enabled inbound *Allow* rules, the only things that let in a
connection this PC did not ask for. For each one it shows what it lets in
(protocol and ports), for which program, from where, and on which kind of
network. Rules a finding points at come first, with that finding next to
them.

By default the card shows the rules worth a look: those a finding points
at, and those that apply on public networks (where ZeroTier is) without
naming a program and that can be switched from the card. Tick **show every rule** for all of them, or search by
name, program or port.

**Switch off** takes two clicks: the first one asks, and a second click within
a few seconds does it. The rule is switched off, not deleted, and appears
under **Switched off here** with a **switch on** button. The
*Inbound allowed without a request* findings have a **Switch off this rule…**
button that brings that rule up in the card, ready for its second click.

#### The full check

At the top of the card, one line per question says whether the firewall is
doing its job, and **Show rules** lists the rules behind an answer:

| Question | What is looked at |
|---|---|
| Who is filtering? | An antivirus suite can take over the firewall. Windows Firewall then still says it is on and lists its rules, but applies none of them; Block and Switch off have no effect. |
| Is it running? | The two Windows services it needs. |
| Is it on everywhere? | All three kinds of network, the default for incoming connections, and network adapters it is switched off for. |
| What can be reached? | Every TCP port a program listens on for other machines: open, limited to certain addresses, blocked or not certain, with the reason. |
| Which rules let in too much? | Sensitive ports open to anyone or to the whole local network; rules with no program and no port; programs allowed on every port; programs any app could replace or add files beside; traffic tunnelled past a router. |
| What is left over? | Rules for programs that are no longer there. |

What could not be read is shown as *not known*, never as fine. What the check
cannot do:

- **Try the door from outside.** A connection from this PC to itself does not
  pass the firewall, so only another device can prove that a port is closed.
  From a second PC: `Test-NetConnection <address> -Port <port>`.
- **See another product's rules.** Where one has taken over, what it lets in
  can only be seen in that product.
- **UDP ports and Block rules** are not looked at. A Block rule can close a
  port the check calls open, never the other way round.

#### Rules that are not switched from here

Some rules are shown but cannot be switched from the card:

- Windows' own **Core Networking** rules (DHCP, IPv6 neighbour discovery and
  so on), because the network itself needs them.
- Rules set by **Group Policy or device management**. Windows puts those
  back, and they are your organisation's decision.
- Rules that a **Windows feature** adds while it runs (Internet Connection
  Sharing, Hyper-V). They are not in the saved settings, and come back.
- A rule that shares its name with another rule, or whose name holds a
  character Windows reads as a wildcard, because no switch could be sure of
  touching that one rule only.

What was switched off is recorded in `firewall-off.json` in the state folder,
which only administrators can change. **Switch on** works only for a rule in
that record, and only while the rule still lets in exactly what it did when
it was switched off: the same protocol, ports, program, networks and
addresses. If it has been changed since, the card says so and leaves it to
you in Windows Defender Firewall. Uninstalling never switches a rule on; it
leaves them off and lists them, so switch back on what you want first.

Like Block, this only ever happens on a click. The sentinel never switches a
rule by itself, and never touches outbound rules.

---

## Optional: AI advisor

`advisor.py` asks a language model for a second opinion on the findings: what
to look at first, and whether the alert history shows a pattern (the same
source returning, activity at odd hours, an escalation). Its note appears in
the **AI second opinion** card near the top of the dashboard.

On the dashboard you can also:

- press **Ask AI** on any finding. The AI gets that finding, a fixed
  description of what that kind of finding means, and everything else the
  sentinel sees as context (the other findings, the alert history, what is
  exposed). It answers in four parts: what it means, how worried to be, what
  to check and what to do. The answer appears under the finding;
- press **Review everything now** for a fresh overall review;
- choose which AI answers (agy, Claude Code, Codex, Gemini CLI or Ollama) and
  press **Use this AI**. The card shows whether the AI helper is running,
  which AI it uses, and what went wrong if it cannot answer (for example, a
  tool that is not installed).

It is **off by default** and strictly advisory:

- **It cannot change anything.** It reads findings and posts back text. It
  has no way to block, trust or run anything, and the dashboard shows its
  reply as plain text.
- **Identities are removed before anything is sent.** Addresses, account
  names, host names, network ids and firewall rule names are replaced with
  labels such as `zt-peer-1` and `account-2`. The reply is translated back on
  your PC. What does leave: counts, ports, service names, severity, dates and
  hours of alerts, firewall profile state (and whether its service is
  stopped, it is off for an adapter, or another product has taken over and
  says it is on, never which adapter or product), and the names of local
  processes that own a connection.
- **Text chosen by an attacker never reaches the model.** Account and
  workstation names in the Security log are picked by whoever is knocking. As
  they are replaced by labels, nobody can write instructions into the prompt
  by failing a sign-in with a crafted name.
- **It runs without administrator rights**, as a separate process, so the
  model's command-line tool is never elevated. The dashboard never runs a
  model: it keeps the questions asked on the page, and the AI helper checks in
  every few seconds to answer them. Choosing an AI on the page passes the
  helper only the name of one of its built-in setups below, never a command.

Check what would be sent before you send anything:

```powershell
cd "C:\Program Files\ZeroTierSentinel"
.venv\Scripts\python.exe advisor.py --preview    # prints the exact prompt, sends nothing
```

Choose a provider, then try one review:

```powershell
.venv\Scripts\python.exe advisor.py --init agy   # or: claude, codex, gemini, ollama
.venv\Scripts\python.exe advisor.py --once
```

| Provider | What it runs | Data goes to |
|---|---|---|
| `agy` | Google Antigravity CLI: `agy --sandbox --mode plan -p "<prompt>"` | Google |
| `claude` | Claude Code CLI: `claude -p --tools ""` (prompt on standard input) | Anthropic |
| `codex` | OpenAI Codex CLI: `codex exec --sandbox read-only --skip-git-repo-check -` (prompt on standard input) | OpenAI |
| `gemini` | Gemini CLI: `gemini -p "<prompt>"` | Google |
| `ollama` | a model on your own PC at `127.0.0.1:11434` | nowhere |

`agy`, `claude`, `codex` and `gemini` are coding agents, not plain chat
programs: on their own they can read and write files and run commands under
your account. The advisor only wants text back, so it starts them in an empty
temporary folder, and the `agy`, `claude` and `codex` presets also limit their
tools (plan mode and the sandbox for `agy`, no tools for `claude`, the
read-only sandbox for `codex`). The `gemini` preset has no such switch set;
check that tool's own settings before using it. These tools keep their own
local history of what they were asked. The `codex` preset follows OpenAI's
documentation and has not been tried against a real install.

The tool you choose must already be installed and signed in (`agy` is also
found in the folder its installer uses, even when that is not on your PATH,
and has been tested with version 1.5). `--init` writes
`%APPDATA%\ZeroTierSentinel\advisor.json`; edit `command` there to use any
other tool that takes a prompt as an argument (`{prompt}`) or on standard
input. To keep it running in the background, re-run setup with
`.\setup.ps1 -Advisor`; after that you can choose or change the AI from the
dashboard. On its own it asks the model only when the findings change, and
at most once per `interval_minutes` (default 30); questions you ask on the
page are answered straight away.

---

## Security

The dashboards run elevated and can change firewall rules, so the design
assumes they will be attacked. The full threat model is in
[SECURITY.md](SECURITY.md). In short:

- **Loopback only.** Both dashboards listen on `127.0.0.1`. There is no
  option to serve them to the network.
- **Access key.** Every request must be signed in with a key that only your
  Windows account and administrators can read. The key itself is never sent
  to the browser: the desktop shortcut first makes whatever is listening on
  the port prove it holds the key, then opens the browser with a one-time
  ticket. Other accounts on the PC, and web pages you visit, cannot read or
  drive the dashboards, and a program squatting on the port is told nothing.
- **Installed where it cannot be tampered with.** The program runs from
  Program Files, which ordinary programs cannot modify, so nothing running as
  you can rewrite it to borrow its administrator rights. For the same reason
  setup only uses a Python that is installed for all users, starts it so that
  it ignores your environment variables, and makes PowerShell load modules
  only from Windows' own folders.
- **Dependencies are checked.** Setup installs only files whose SHA-256
  matches the list in `requirements.txt`, from PyPI only.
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
- **TCP only.** UDP listeners are collected but not analysed. UDP traffic and
  connections shorter than one pass would need the Windows Firewall log,
  which is not read.
- **It sees arrivals, not actions.** It reports a peer reaching a service; it
  does not inspect what the peer did once connected.
- **Exposure checks are ZeroTier-scoped.** Listening-port exposure is assessed
  for ZeroTier-facing listeners only; live connections and sign-ins are
  reported from every door.
- **Sign-ins without an address.** Windows sometimes records no source; those
  are reported as "source not recorded", and the workstation name shown is
  whatever the caller claimed.
- **Audit policy.** If Windows is not auditing sign-ins there is nothing to
  read; this is detected only on English-language Windows.
- **Only while you are signed in.** The sentinel starts when you sign in. A
  PC that is on but signed out is not watched, and on the next start only the
  last 24 hours of sign-ins are read back.
- **Remote-control tools that connect outward** (TeamViewer, AnyDesk, Chrome
  Remote Desktop, Quick Assist and similar) bring a session in over a
  connection your PC opened. Those sessions are not detected.
- **Windows Home.** `quser.exe` is not shipped on Home editions, so session
  names and idle times are unavailable; sign-ins come from
  `Win32_LogonSession`.
- **Firewall verdicts.** Rules for one service inside svchost and keyword
  ports are reported as unconfirmed. Another product that has taken over the
  firewall is noticed and named, but its rules cannot be read. Rule
  detail needs an elevated collector.
- **Checked by its authors, not independently.** The security review that
  shaped this version was done by AI agents attacking the code; several of
  the defences that only matter with two Windows accounts, or with
  administrator rights, were tested on CI machines and by reasoning, not on a
  range of real PCs.
- **Tested on few machines.** The rules were tuned on a small number of PCs.
  If it raises a false alarm on yours, please open an issue with the finding's
  title and kind.

---

## Development

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe sentinel_app.py               # prints a one-time sign-in link (valid for a minute)
.venv\Scripts\python.exe sessions_app.py
```

Run from a checkout, state goes in `data/` beside the code (ignored by git).
Without elevation the dashboards run with reduced visibility, and say so.

To see both dashboards with invented data, run
`.venv\Scripts\python.exe tests\demo.py`. It reads nothing from the PC and
changes nothing on it; the Block and Trust buttons work against a list kept in
memory.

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

No test needs administrator rights, raises a notification or contacts a
language model. Run as administrator, two more tests each make one firewall
rule of their own (named `ZTSentinelTest-...`) and remove it again.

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

### Project layout

```
sentinel_app.py     perimeter dashboard: threat rules, trust list, blocking
sessions_app.py     sessions dashboard: sign-ins, connections, shares
advisor.py          optional AI advisor (separate, unelevated process)
ztmon/collect.ps1   one-pass collector, emits a single JSON object
ztmon/core.py       paths, PowerShell bridge, background poller, event log
ztmon/threat.py     detection rules and Windows notifications
ztmon/block.py      firewall block / unblock
ztmon/firewall.py   the Firewall card: inbound Allow rules, switching one off or on
ztmon/fwcheck.py    the Firewall card's full check: who filters, what is open, risky rules
ztmon/web.py        access control and security headers for the local API
ztmon/redact.py     what the AI advisor is allowed to see
setup.ps1           install / update / uninstall
Install.cmd         double-click starter for setup.ps1 (in the release zip)
tools/              build the release zip; refresh the dependency hashes
launch.ps1          starts a dashboard and opens it in its own browser window
restart.ps1         stop and restart both dashboards, with a health check
harden.ps1          disable unscoped inbound firewall rules (reversible)
tests/              unit, PowerShell and end-to-end tests (see tests/README.md)
tests/demo.py       demo server: both dashboards with invented data (not installed)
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
