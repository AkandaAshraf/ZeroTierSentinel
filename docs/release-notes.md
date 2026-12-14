## Install

Download `ZeroTierSentinel-1.3.0.zip` below, unpack all of it and double-click
`Install.cmd`. You need Windows 10 or 11 and Python 3.10 or newer installed
**for all users**. To update from an earlier version, do the same; your alert
history, your "expected" VPNs and your AI settings are kept. The zip holds the
source files from this repository, nothing compiled.

Check the download before installing:

```powershell
Get-FileHash ZeroTierSentinel-1.3.0.zip -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify ZeroTierSentinel-1.3.0.zip --repo AkandaAshraf/ZeroTierSentinel
```

## New: ask the AI about any finding

- **Ask AI** on every finding. The AI gets that finding, a fixed description
  of what that kind of finding means, and everything else the sentinel sees
  as context: the other findings, the alert history and what is exposed. It
  answers under the finding in four parts: what it means, how worried to be,
  what to check, and what to do.
- **Review everything now** asks for a fresh overall review whenever you want
  one.
- **Choose the AI on the dashboard**: agy, Claude Code, Codex (new), Gemini
  CLI or Ollama on your own PC. The AI card now always shows, near the top,
  whether the AI helper is running, which AI it uses, and why it cannot
  answer if it cannot (for example, a tool that is not installed). Before,
  the card stayed hidden until the first review arrived, and errors were not
  shown anywhere.

The AI still sees no names or addresses, and the dashboard still never runs a
model itself: the separate, unelevated AI helper picks up the questions and
answers them. Choosing an AI on the page can only pick one of the helper's
built-in setups, never a command. To use any of this, the AI helper must be
installed (`setup.ps1 -Advisor`).

## Fixed: web browsers mistaken for someone at the keyboard

Edge, Chrome and other browsers built on Chromium ask Windows whether your
password is blank the first time a browser profile is used. Windows logs each
check as a failed sign-in with no account name, and the sentinel reported them
as "failed sign-in attempts at the keyboard", a warning from five upward.
They are now a note, "blank-password checks by a web browser", because no
account is named and nothing is guessed. Any other program outside the
Windows folder that fails a keyboard-type sign-in is now named as a program on
this PC instead of being blamed on a person. Failures at the real sign-in and
lock screens are reported as before.

The test suite also stopped causing these: its browser checks used a new
profile each time and left about ten failed sign-ins behind on every run.

## Known limits

The Codex setup follows OpenAI's documentation and has not been tried against
a real Codex install; Claude Code was tried end to end. Connections
shorter than about 20 seconds, and UDP traffic in general, are not seen.
Remote-control tools that connect outward (TeamViewer, AnyDesk and similar)
are not detected. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could
not verify.
