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
key. No test adds a firewall rule, raises a notification or contacts a
language model.

## What is tested, and how

| File | Kind | What it covers |
|---|---|---|
| `test_rules.py`, `test_threat_edges.py` | unit | every detection rule, what must *not* be reported, firewall verdicts, notification limits |
| `test_injection.py` | unit + real PowerShell | text from logs is never executed, with a canary that would be written if it were |
| `test_block.py` | unit | which addresses can never be blocked; the firewall layer, with PowerShell replaced |
| `test_core.py`, `test_core_edges.py`, `test_poller.py` | unit | state files, the PowerShell bridge, every way the collector can fail, the background loop |
| `test_web.py`, `test_web_plumbing.py` | unit | the access key, host and origin checks, security headers |
| `test_sentinel_app.py`, `test_sessions.py` | unit | both dashboards' APIs and start-up paths |
| `test_redact.py`, `test_redact_edges.py` | unit | nothing identifying reaches the AI advisor, including planted canary values |
| `test_advisor.py` | unit + real child process | advisor configuration, providers, the background loop |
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
