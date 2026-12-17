# Security

ZeroTier Sentinel runs with administrator rights and can add firewall rules.
This document says what it defends against, how, and what it does not.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use **Report a
vulnerability** under the repository's *Security* tab (GitHub private
vulnerability reporting). If that button is not there, open an issue that says
only that you have a security report, with no details, and wait to be
contacted. Include the version, what you did, and what happened. You will get a reply as soon as the maintainer can manage; this is a
volunteer project with no guaranteed response time.

## What runs, and with what rights

| Part | Rights | Why |
|---|---|---|
| `sentinel_app.py`, `sessions_app.py` | administrator (scheduled task, "highest privileges") | read the Security log, file-share sessions and firewall rules; add block rules |
| `ztmon/collect.ps1` | administrator (started by the above) | the read-only collector |
| `advisor.py` (optional) | ordinary user | talks to a language model; deliberately not elevated |
| `launch.ps1`, the browser window | ordinary user | opens the dashboard |

The dashboards listen on `127.0.0.1` only. There is no setting to change that.

## Threats considered

### 1. A remote peer on your ZeroTier network or LAN

*Can do:* connect to your ports and fail sign-ins using any account name,
workstation name or share client name they like. Those strings end up in the
Windows Security log and from there in this program.

*Defence:* such strings are treated as hostile data everywhere.

- They are never placed into PowerShell script text. Values reach PowerShell
  through environment variables and the scripts themselves are constants
  (`ztmon/core.py: run_powershell`). An account name such as
  `$(Start-Process calc)` is displayed, not run.
- In the page they are HTML-escaped, and a Content-Security-Policy forbids
  inline script, so a missed escape would still not execute.
- Control and bidirectional-override characters are stripped and lengths
  capped before display or logging.
- They are never sent to the AI advisor (see below).
- Adapter names, VPN profile names and service display names are chosen by
  whoever installed the software and are treated the same way. The product
  name shown for another VPN comes from a fixed table in `ztmon/vpn.py`, and
  the "expected" list stores only ids of a fixed shape, checked when an id is
  submitted, when the file is read and when it is written. "Expected" is
  matched by name, so software running as you that renames or recreates a
  tunnel under an expected name will not alert; that is within "software
  already running under your own account" below.
- OpenVPN config files are read by the elevated collector from folders an
  ordinary account can write (`%USERPROFILE%\OpenVPN\config`, OpenVPN
  Connect's profiles). So a planted file or link cannot turn that into a way
  to read something only administrators may: links are not followed, files
  over 256 KB are not read, at most 64 files are read, and only a fixed list
  of setting names leaves the collector; anything between tags (keys and
  certificates) is skipped whole. Each file and every folder above it is
  checked again for a link right before it is opened, since a folder can be
  swapped for one after it was listed. A file is opened so that a program
  writing to it does not stop the read; a program that locks it outright
  only makes it "could not be checked", which is itself a finding. Software
  running as you could still hold a config file in a way that makes the
  collector wait on it (an opportunistic lock); the pass then times out and
  the sentinel's "not watching" alert fires, which is loud, not silent.
  WireGuard is asked only through the
  `wg.exe` in Program Files, one field at a time (`wg show all <field>`), so
  its private keys are never printed, and each call is stopped after five
  seconds.

*Also considered:* evading detection. Addresses are compared in canonical
form (IPv4-mapped IPv6 and zone suffixes are normalised), ZeroTier membership
is decided from the adapter's real prefix length, account names ending in `$`
are not blanket-ignored, and a firewall rule's `RemoteAddress` scope is only
treated as narrowing if it cannot include a ZeroTier subnet (anything
unparseable counts as open).

### 2. A web page open in your browser

*Can do:* make your browser send requests to `127.0.0.1` (cross-site request
forgery), or point a DNS name it controls at `127.0.0.1` so its requests look
same-origin (DNS rebinding).

*Defence* (`ztmon/web.py`):

- requests whose `Host` header is not `127.0.0.1:<port>` or
  `localhost:<port>` are refused, which defeats DNS rebinding;
- requests marked cross-site by the browser, or whose `Origin`/`Referer` is
  not exactly the dashboard's own origin, are refused;
- every request must be signed in, which a web page cannot arrange: it has
  neither the access key nor a session;
- the browser's session cookie is `HttpOnly` and `SameSite=Strict`, and holds
  a random value, not the key; responses carry `X-Frame-Options: DENY` and a
  strict Content-Security-Policy.

The dashboard can switch Windows Firewall rules off and on (the Firewall
card), so these checks guard that as well. A switch is only ever made by a
request from the signed-in page; nothing switches a rule by itself.

The card's full check looks at the programs that firewall rules name, with
administrator rights. Any program can create a file that a rule names, so the
check only reads permissions, only on this PC's own fixed drives, follows no
links (a path could otherwise lead this elevated process to sign in to
another PC), and runs in the background with a time limit. A program that
holds a file open to stall it gets "not known" for that file, never "fine",
and delays neither the list nor a switch; files that stalled it are asked
about last the next time.

### 3. Another Windows account on the same PC

*Can do:* connect to `127.0.0.1:5055`, since loopback is shared by all local
users. It can also listen on a dashboard's port itself, before the dashboard
starts or while the on-demand sessions dashboard is not running, and wait to
be handed whatever the shortcut sends.

*Defence:* the access key is stored in `C:\ProgramData\ZeroTierSentinel`,
which only SYSTEM and Administrators can write and only they and the
installing account can read. Any account can create a folder in
`C:\ProgramData`, so setup trusts one that is already there only if it is
already locked down: owned by SYSTEM or Administrators, inheriting no
permissions, and granting nobody else any kind of write. Only an administrator
can have made a folder like that, or put anything in it. Anything else, whoever
made it, including a program running as you, is moved aside whole
(`ZeroTierSentinel.set-aside-<date>`), and a new folder is created together
with its permissions and checked to be empty. An access key, trusted list or
firewall undo log found in a folder that was not locked down is never used;
only the alert history is copied across, as data to display. A link placed
inside the folder is never followed.
Without the key the dashboards return 401 for every page and API call.

The key is never sent to a listener that has not proved it holds the same
key, and never placed in an address or a cookie (`ztmon/web.py`):

- `GET /hello?n=<nonce>` answers HMAC-SHA256(key, "zts-hello|<port>|<nonce>").
  The shortcut, `restart.ps1`, the advisor and the dashboards' own
  "already running" check ask this first. If the answer is wrong they stop
  and say that another program is using the port; that program has been sent
  a random number and nothing else. The port is part of the hash, so one
  dashboard's answer cannot be passed off as the other's.
- the browser is opened with a one-time ticket,
  `/?t=<ms>.<nonce>.<HMAC-SHA256(key, "zts-ticket|<port>|<ms>|<nonce>")>`. It
  works once, for one minute, on one port, and not on a dashboard that
  started after it was made. A ticket left in a browser's history is spent.
- the dashboard answers a ticket with a session cookie holding a random value
  made when the process started. Restarting the dashboard ends every session.
- the dashboards bind their port exclusively (`SO_EXCLUSIVEADDRUSE`), so a
  second program cannot join the listening address and take it over.
- if another program holds the sentinel's port, the sentinel goes on
  watching and notifying, says once that the page cannot be shown, and takes
  the port when it is free. The sessions dashboard reports it and exits.
- idle connections are closed after about 15 seconds and up to 400 are
  accepted, so a local program cannot freeze the page by holding a hundred
  sockets open.

*Residual risk:* the session cookie, like any cookie, is sent to every port on
`127.0.0.1`. `SameSite=Strict` keeps it out of requests started by other
sites, but if you type another loopback address into the dashboard's own
browser window, the program on that port receives a value that works until
the dashboard restarts. Scripts send the key itself in a header straight
after the challenge; a program that took over the port in that instant would
receive it. A local program can still slow the page by opening connections
continuously. These defences were tested with one Windows account playing both
sides, not with two real accounts.

### 4. An ordinary program running as you, wanting administrator rights

*Can do:* modify any file your account can write, and set environment
variables and per-user settings for the programs you start. If the elevated
dashboards loaded anything from such a place, the program could run as
administrator without a prompt.

*Defence:*

- **The program.** Setup installs to `C:\Program Files\ZeroTierSentinel` and
  refuses to register the elevated tasks if that folder, or any folder above
  it, could be changed or swapped by anyone but administrators.
- **Python.** Setup only uses a Python installed for all users, found through
  the machine-wide registry and Program Files, never the `py` launcher or
  whatever `python` is on your PATH. Before it is run at all, its folder and
  every folder above it must be owned by Windows or Administrators and
  writable by nobody else. The tasks start it with `-E -s`, so `PYTHONPATH`,
  the other `PYTHON*` variables, per-user registry module paths and your
  per-user site-packages folder are ignored.
- **PowerShell.** Windows PowerShell looks for modules in your Documents
  folder first. Every script that runs elevated (the collector, setup, harden,
  restart, and every script the dashboards run) begins by setting the module
  path to the two folders only administrators can write, so a module planted
  under your profile is never loaded. PowerShell is started from the system
  folder Windows reports, not from `%SystemRoot%`, and the variables that make
  the .NET runtime load a profiler are not passed on.
- **State.** An installed copy keeps its state in `C:\ProgramData\ZeroTierSentinel`
  whatever `ZTSENTINEL_DATA`, `%ProgramData%` or `%ProgramFiles%` say; those
  folders are asked of Windows. See threat 3 for how that folder is trusted.
- **The firewall undo log.** `harden.ps1` keeps it in the same locked-down
  folder, creates that folder before it changes anything, and `-Undo` refuses
  a log in a folder that is not locked down. Even then `-Undo` does not take
  the log's word: a rule is switched back on only if it is still an inbound
  Allow rule that is off, names no program and no port, and applies on the
  Public profile, which is exactly what `harden.ps1` switches off.
- **The Firewall card's record.** Rules switched off from the dashboard are
  listed in `firewall-off.json` in that folder, written before the rule is
  switched. The card switches a rule back on only if it is in that record and
  still lets in exactly what it did (same protocol, ports, program,
  profiles, local and remote addresses, and edge traversal), so a record that
  named some other rule could not be used to open it. A rule whose name holds
  a wildcard character, or is shared with another rule, is never switched;
  each switch touches exactly one inbound Allow rule in this PC's own
  settings. Uninstalling never switches a rule on: it lists the recorded
  rules and leaves them off.

*Residual risk:* `setup.ps1 -AllowUserPython` lifts the Python check for
people who cannot install Python for all users. A per-user Python lives in
your profile, any program can modify it, and the elevated tasks load it. Setup
prints a warning and continues. The files you run setup from are trusted as
you downloaded them: check the release's checksum before installing.

### 5. The AI advisor and its provider

*Risks:* leaking details of your network to a third party; an attacker
steering the model by planting text in a log (prompt injection); the model's
output being trusted.

*Defence* (`ztmon/redact.py`, `advisor.py`):

- off by default; nothing is sent until you configure a provider;
- the prompt is built field by field from numbers, fixed vocabularies and
  labels. Addresses, account names, host names, network ids, node ids and
  firewall rule names are replaced with labels, and free-text fields (alert
  titles and details) are never copied in. Attacker-chosen text therefore
  does not reach the model at all;
- a final check refuses to send if a real address or network id is still
  present; `advisor.py --preview` shows the exact prompt;
- the reply is stored as bounded plain text and rendered as text. Nothing in
  the program acts on it;
- the advisor process is unelevated, and the provider's tool is started
  directly with an argument list, never through a shell;
- the dashboard never runs a model. "Ask AI" and "Review everything now" only
  queue a question (at most 12 are kept, and one already waiting is not asked
  twice); the advisor checks in, answers, and posts plain text back. A
  question about one finding sends that finding the same way as the digest,
  field by field, with a fixed description of its kind written in
  `advisor.py`; the finding's own key, which can hold an address, is never
  sent;
- choosing an AI on the dashboard sends the advisor a name, which it accepts
  only if it is one of its own built-in setups (`agy`, `claude`, `codex`,
  `gemini`, `ollama`). The command line always comes from the advisor's own
  table, so the dashboard, or anything holding the access key, cannot make it
  run a program of its choosing;
- the command-line tools it can call (`agy`, `claude`, `codex`, `gemini`) are
  agents that can write files and run commands as you. They are started in an
  empty temporary folder that is deleted afterwards, and the `agy`, `claude`
  and `codex` presets limit their tools (`--sandbox --mode plan`,
  `--tools ""`, `--sandbox read-only`). In testing, `agy` without plan mode
  did create a file when asked to, even with `--sandbox`; with plan mode it
  proposed the change and waited.

*Residual risk:* those switches belong to the tools, not to this project, and
a tool update could change what they mean. Anything that holds the access key
can queue questions, and each answer uses your account with that AI's
provider; the queue is short and the advisor answers one at a time. What keeps this safe either way is
that the prompt is built here from numbers and labels, so nothing an attacker
controls can ask the agent to do anything. The `gemini` preset sets no such
switch. The tools also keep their own local history of prompts and replies.

*What does leave your PC when enabled:* counts, ports, service names,
severities, dates and hours of past alerts, firewall profile state, whether
the firewall's service is stopped, whether it is off for a network adapter
(never which), whether another product has taken over the firewall and says it
is on (never its name), names
of local processes that own a connection, and the product names of other VPNs
with whether each is connected (never their names, servers or addresses).
For OpenVPN and WireGuard: counts and settings only (how many peers or
configs, the port and protocol a server waits on, whether it starts with
Windows, how clients are checked, why a config could not be checked), never
tunnel or config names, peer keys, endpoints or server names; addresses and
dotted server names are also on the list the last check before sending
looks for. A bare word or a program's file name given as a server is not
put on that list, so a config cannot name its server "info" to make every
prompt look like a leak and switch the advisor off.

## Not defended against

- **Software already running under your own account.** It can read the access
  key and call the API, as it can read your other files. It could add or
  remove this app's own block rules, edit the trusted list, or read sign-in
  history. It cannot use the API to run commands.
- **An administrator or anything already elevated.** They own the machine.
- **Tampering with the Windows logs** this tool reads.
- **Attacks that leave no trace in what is collected** — see *Known limits* in
  the README (polling interval, TCP only, no inspection of session content).

## Supply chain

Runtime dependencies are Flask, waitress and Flask's own requirements.
`requirements.txt` pins each to an exact version and lists the SHA-256 of
every wheel published for it (`tools/pin_hashes.py` regenerates the list).
Setup installs with `--require-hashes --only-binary :all:` from
`https://pypi.org/simple` only, so it installs exactly the files that were
tested or nothing at all, and never runs a package's build script. Because
this happens with administrator rights, pip is run with `--isolated`,
`--no-cache-dir` and an empty configuration file: no `pip.ini` (one of the
places pip looks, `C:\ProgramData\pip`, can be created by any account), no
`PIP_*` variable and no download cache can redirect it, and it unpacks through
a temporary folder inside the install folder, not yours. CI installs the
runtime the same way; the development tools (pytest, ruff, mypy) are pinned by
version only. The front end loads no third-party script, font or stylesheet.
The collector uses only cmdlets that ship with Windows, loaded only from
Windows' own module folders.

Releases are built by GitHub Actions from the tagged commit
(`.github/workflows/release.yml`). The job that publishes installs nothing
from the network and runs one standard-library script; the zip holds source
files only. Each release carries the zip's SHA-256 and a signed build
provenance statement (`gh attestation verify`). The actions the workflows use
are pinned to exact commits.
