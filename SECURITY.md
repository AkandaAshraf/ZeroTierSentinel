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
- every request must carry the access key, which a web page cannot obtain;
- the key cookie is `HttpOnly` and `SameSite=Strict`; responses carry
  `X-Frame-Options: DENY` and a strict Content-Security-Policy.

### 3. Another Windows account on the same PC

*Can do:* connect to `127.0.0.1:5055`, since loopback is shared by all local
users.

*Defence:* the access key is stored in `C:\ProgramData\ZeroTierSentinel`,
which setup restricts to SYSTEM, Administrators and the installing account.
Setup replaces the folder's permissions outright and makes Administrators its
owner, so nothing that was on it beforehand survives. Any account can create a
folder in `C:\ProgramData`; if this one already exists and belongs to another
account, setup moves it aside and starts with an empty one, so a key that
account planted is never used.
Without the key the dashboards return 401 for every page and API call.

### 4. An ordinary program running as you, wanting administrator rights

*Can do:* modify any file your account can write. If the elevated dashboards
ran from such a place, the program could rewrite them and run as
administrator without a prompt.

*Defence:* setup installs to `C:\Program Files\ZeroTierSentinel`, writable
only by administrators, and refuses to register the elevated tasks if that
folder is writable by anyone else. The undo log for `harden.ps1` is kept in
the administrator-only state folder, and `-Undo` only re-enables rules that
are inbound Allow rules currently switched off.

*Residual risk:* the Python interpreter itself. If Python is installed per-user
(under your profile), an ordinary program can modify it, and the elevated task
loads it. Setup detects this, warns, and asks before continuing. Install
Python for all users to close it.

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
- the command-line tools it can call (`agy`, `claude`, `gemini`) are agents
  that can write files and run commands as you. They are started in an empty
  temporary folder that is deleted afterwards, and the `agy` and `claude`
  presets switch their tools off (`--sandbox --mode plan`, `--tools ""`). In
  testing, `agy` without plan mode did create a file when asked to, even with
  `--sandbox`; with plan mode it proposed the change and waited.

*Residual risk:* those switches belong to the tools, not to this project, and
a tool update could change what they mean. What keeps this safe either way is
that the prompt is built here from numbers and labels, so nothing an attacker
controls can ask the agent to do anything. The `gemini` preset sets no such
switch. The tools also keep their own local history of prompts and replies.

*What does leave your PC when enabled:* counts, ports, service names,
severities, dates and hours of past alerts, firewall profile state, and names
of local processes that own a connection.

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

Runtime dependencies are Flask, waitress and Flask's own requirements, pinned
to exact versions in `requirements.txt`. The front end loads no third-party
script, font or stylesheet. The collector uses only cmdlets that ship with
Windows.
