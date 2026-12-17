# Tests

```powershell
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest                          # everything, about two minutes
.venv\Scripts\python.exe -m pytest -m "not integration"     # the fast ones, about 20 seconds
.venv\Scripts\python.exe -m pytest --cov                    # with a coverage report
.venv\Scripts\python.exe -m ruff check .                    # lint
.venv\Scripts\python.exe -m mypy                            # type check
```

No test needs administrator rights. Every test uses a throwaway state folder,
so nothing here reads or writes a real alert history, trusted list or access
key. No test raises a notification or contacts a language model. Run as
administrator, two more tests each make one firewall rule of their own (named
`ZTSentinelTest-...`) and remove it again.

## What is tested, and how

| File | Kind | What it covers |
|---|---|---|
| `test_rules.py`, `test_threat_edges.py` | unit | every detection rule, what must *not* be reported, firewall verdicts, notification limits |
| `test_evasion.py` | unit | each way a hostile peer got past the rules in review, and what must stay quiet |
| `test_watch_limits.py` | unit | blind and recovery notices, the split alert history, advisor redaction of the newer findings |
| `test_collector_keys.py`, `ps/logon_queries.ps1` | unit + Windows | the newer collector keys; the sign-in queries are accepted by the event log service |
| `test_vpn.py` | unit | which adapters, services and Windows profiles count as another VPN and which must not; merging, findings, the expected list, and that names and addresses never reach the advisor |
| `test_tunnels.py`, `ps/ovpn_configs.ps1` | unit + Windows | OpenVPN configs (server or client, how clients are checked, the control port, which config is running) and WireGuard tunnels and peers; UDP firewall verdicts; the server, config and could-not-check findings; the collector's reader reads files the way OpenVPN does (quoted and commented tags, 255-byte lines, `setenv opt`, a byte order mark, a setting given twice) and keeps keys, links and oversized files out; nothing identifying reaches the advisor, and no config can switch the advisor off |
| `test_install_hardening.py` | unit + Windows | planted Python and PowerShell code is not loaded by anything that runs elevated; which Python and which state folder setup will trust |
| `test_release.py` | unit | the release zip holds exactly what setup installs, and builds the same way twice |
| `ci_install.ps1` | CI only, as administrator | a real install, start, update and uninstall on a throwaway machine, with planted environment traps |
| `test_injection.py` | unit + real PowerShell | text from logs is never executed, with a canary that would be written if it were |
| `test_block.py` | unit | which addresses can never be blocked; the firewall layer, with PowerShell replaced |
| `test_firewall.py` | unit, integration | the Firewall card: how rules are described, which are never switched, the record written before a rule goes off, switching back on only what was switched off here and is unchanged, the endpoints; one elevated test switches a rule of its own off and on in the real firewall |
| `test_fwcheck.py` | unit | the full check: every answer it can give, that nothing unread or out of date is called fine, and whether a Block or switch is in force |
| `test_firewall_owner.py` | unit | another product in charge of the firewall: reachability, findings, the dashboard's warnings, and that the product's name never reaches the advisor |
| `test_fwcheck_windows.py` | Windows | who could replace a rule's program, on real files with real permissions, links and a file held to stall the check; the collector's answer for made-up products; one elevated test with a rule of its own |
| `test_core.py`, `test_core_edges.py`, `test_poller.py` | unit | state files, the PowerShell bridge, every way the collector can fail, the background loop |
| `test_web.py`, `test_web_plumbing.py` | unit | the access key, host and origin checks, security headers |
| `test_web_signin.py` | unit | signing in without sending the key: the `/hello` proof, one-time tickets (wrong port, expired, replayed, altered), the session cookie |
| `test_web_server.py` | unit, real sockets | the real server on a socket nothing else can share; idle connections; a stand-in program on the port (`stand_in.py`) that is asked to prove itself and is sent nothing |
| `test_handshake_scripts.py` | Windows | `launch.ps1` and `restart.ps1` run their own check against the stand-in: a right answer is accepted, a wrong one refused, and the key never sent |
| `test_sentinel_app.py`, `test_sessions.py` | unit | both dashboards' APIs and start-up paths |
| `test_redact.py`, `test_redact_edges.py` | unit | nothing identifying reaches the AI advisor, including planted canary values |
| `test_advisor.py` | unit + real child process | advisor configuration, providers (including Codex), the check-in loop: questions about one finding with the rest as context, reviews, switching to a built-in setup by name only, errors reported to the page |
| `test_ai_questions.py` | unit | the dashboard side of "Ask AI": only findings on the page, no question asked twice, a bounded list, plain bounded answers, only built-in setups can be chosen, other sites and callers without the key refused |
| `test_demo.py` | unit | the demo server (`demo.py`): its invented data raises the findings it is meant to show, uses only reserved addresses, and its stand-ins keep the dashboards away from the machine |
| `test_powershell.py` | Windows | every script parses; the installer's permission code on a real folder; the real collector's output |
| `test_integration.py` | Windows, end to end | both dashboards started as real processes, reached over real HTTP, rendered in a real browser |

The tests marked `integration` start real processes: the dashboards on spare
ports, the collector, and a headless Edge, Chrome or Brave. They are skipped
automatically on anything that is not Windows, and the browser tests are
skipped if no such browser is installed.

`tests/ps/` holds small PowerShell helpers. `Import-Functions.ps1` lifts named
functions out of `setup.ps1`, `launch.ps1` and `restart.ps1` so they can be
tested without running the installer.

## Things worth knowing

- **Antivirus.** The collector reads the Security log and firewall rules from a
  hidden PowerShell process, which some behaviour-based antivirus products
  hold up or block when it runs from a folder they do not know. If the
  integration tests sit at "starting up" and time out, add an exception for
  your checkout folder.
- **Run as administrator or not.** Both work. Without administrator rights the
  collector cannot read the Security log or firewall rule details, and the
  tests check that it says so instead of reporting "nothing found". Run the
  suite from an elevated prompt as well to exercise the other half. The
  browser tests pass `--do-not-de-elevate`, because a browser started by an
  administrator otherwise hands over to an unelevated copy and prints nothing.
- **PowerShell 7.** The program runs its scripts with Windows PowerShell 5.1.
  A terminal or build server running PowerShell 7 hands down module folders
  that 5.1 cannot load from, which makes built-in commands such as `Get-Acl`
  fail. The program and the installer both drop those folders, and
  `test_powershell.py` recreates the situation to prove it.
- **Other platforms.** The program is Windows-only, but the rules, redaction
  and access checks are plain Python, and the suite runs on Linux with the
  Windows-only tests skipped.
- **Coverage.** `pytest --cov` fails below 97% (statement and branch); it is
  currently above 99%.
