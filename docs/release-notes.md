## Install

Download `ZeroTierSentinel-1.1.0.zip` below, unpack all of it and double-click
`Install.cmd`. You need Windows 10 or 11 and Python 3.10 or newer installed
**for all users**. To update from 1.0.0, do the same; your alert history is
kept. The zip holds the source files from this repository, nothing compiled.

Check the download before installing:

```powershell
Get-FileHash ZeroTierSentinel-1.1.0.zip -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify ZeroTierSentinel-1.1.0.zip --repo AkandaAshraf/ZeroTierSentinel
```

## New

- **Other VPNs.** A "VPNs on this PC" card lists WireGuard, OpenVPN, Tailscale,
  commercial VPN clients, corporate VPN clients and Windows' own VPN profiles,
  with a warning when one is connected and an "expected" switch per VPN.
- **More doors watched.** Inbound connections are now reported when they
  arrive over another VPN or, for remote-control services, from the local
  network, not only over ZeroTier.
- **Release package** with `Install.cmd`, a checksum and build provenance.
- **Demo mode** for developers: `tests/demo.py` shows both dashboards with
  invented data.

## Security fixes

This release follows an adversarial review of 1.0.0. Everyone on 1.0.0 should
update.

- The access key could be captured by any local program that listened on the
  dashboard's port first. The launcher, restart script and advisor now make
  the listener prove it holds the key before sending anything; the browser
  gets a one-time ticket and a random session cookie, never the key.
- A program running as you could get code run as administrator through
  environment variables (`PYTHONPATH`), a PowerShell module planted in your
  Documents folder, a per-user Python, or pip configuration. The elevated
  tasks, the collector and setup no longer read any of those.
- Dependencies are installed by SHA-256 hash from PyPI only.
- A state folder created before installation by anyone but an administrator
  is set aside instead of trusted; `harden.ps1 -Undo` re-checks every rule
  instead of trusting its log.
- The dashboards bind their port exclusively and survive a flood of idle
  connections.

## Detection fixes

- A listening port is no longer reported as "blocked" when a program-scoped,
  wide-range or policy rule could let traffic through.
- Critical findings are notified first; four lesser findings in the same pass
  can no longer use up the notifications.
- A repeat sign-in from the same address and account alerts again, and slow
  password guessing no longer goes quiet after the first alert.
- Guessing spread over many source addresses, sign-in failures with no
  recorded address, Remote Desktop through a local tunnel, and cleartext
  sign-ins are now reported.
- A trusted address or account no longer silences a burst of failures, a
  Remote Desktop sign-in, or a sign-in from an address that account has not
  used before.
- If the collector fails three times in a row, the sentinel says it cannot
  see, instead of showing old findings.
- Alerts and notes are stored separately, so a flood of notes cannot push
  alerts out of the history.

## Changed behaviour to know about

- Setup refuses a per-user Python unless you pass `-AllowUserPython`.
- After a dashboard restarts, an open page shows "Signed out"; reopen it from
  the desktop shortcut.
- The trusted list and the access key are not carried over from a state
  folder that was not locked down (this does not affect a normal update).

## Known limits

UDP and connections shorter than about 20 seconds are not seen. Remote-control
tools that connect outward (TeamViewer, AnyDesk and similar) are not detected.
The PC is watched only while you are signed in. Most VPN signatures come from
documentation, not test installs. See "Known limits" in the README, and
SECURITY.md for what the review could and could not verify.
