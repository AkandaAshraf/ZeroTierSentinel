# Contributing

Bug reports, false-alarm reports and fixes are welcome. Open an issue or a
pull request.

## Setting up

You need Windows 10 or 11 and Python 3.10 or newer. From a checkout:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

Nothing here needs administrator rights, and you do not need to run
`setup.ps1` to work on the code.

## Checking a change

```powershell
.venv\Scripts\python.exe -m pytest                          # everything, about two minutes
.venv\Scripts\python.exe -m pytest -m "not integration"     # the fast ones, about 20 seconds
.venv\Scripts\python.exe -m pytest --cov                    # with a coverage report
.venv\Scripts\python.exe -m ruff check .                    # lint
.venv\Scripts\python.exe -m mypy                            # type check
```

All of these run on every push. The coverage run fails below 97%, so a change
to the program needs tests with it. [tests/README.md](tests/README.md) says
what each test file covers and what to know before running them.

## Seeing the dashboards without real data

```powershell
.venv\Scripts\python.exe tests\demo.py
```

This serves both dashboards with invented data and prints their addresses. It
reads nothing from your PC and changes nothing on it: the Block and Trust
buttons work, but against a list kept in memory and a temporary folder. Use it
to try a change to the pages, and for screenshots.

## Reporting a false alarm

The rules were tuned on a small number of PCs, so false alarms on other setups
are expected and worth reporting. A useful report has:

- the finding's **title** and **kind** (the kind is the small label on the
  finding, such as `failed-logon` or `exposure`)
- your Windows edition and version (for example Windows 11 Pro 24H2)
- whether the dashboard was started from its shortcut (elevated) or by hand
- what was really happening on the PC at the time, as far as you know

Do not paste real addresses, account names, host names or ZeroTier network
ids. Replace them with stand-ins such as `10.0.0.5`, `PEER-A` or `user1`, and
say which are ZeroTier addresses and which are this PC's own.

## Security problems

Do not open a public issue for a security problem. Report it privately, as
described in [SECURITY.md](SECURITY.md).

## AI-assisted changes

Changes written with the help of AI tools are fine; most of this project was
written that way. You are still the one sending the change, so read it and run
the checks above first.

## License

This project is under [The Robot Shrug License 1.0](LICENSE). Contributions
are covered by its section 6. By sending a change for inclusion you confirm
that you have the right to send it, and you give the copyright holder a
permanent, worldwide, free, irrevocable right to use, change, share and
license it under that license or any other terms. Section 6 also says that
contributions written with the help of AI agents are welcome and fall under
section 2 of the license like everything else. The license text is the
authority; read it before you contribute.
