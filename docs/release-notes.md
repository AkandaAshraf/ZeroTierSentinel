## Install

Download `ZeroTierSentinel-1.5.0.zip` below, unpack all of it and double-click
`Install.cmd`. You need Windows 10 or 11 and Python 3.10 or newer installed
**for all users**. To update from an earlier version, do the same; your alert
history, your "expected" VPNs, your AI settings and any rules you switched
off are kept. The zip holds the source files from this repository, nothing
compiled.

Check the download before installing:

```powershell
Get-FileHash ZeroTierSentinel-1.5.0.zip -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify ZeroTierSentinel-1.5.0.zip --repo AkandaAshraf/ZeroTierSentinel
```

## New in 1.5: a full firewall check

The Firewall card now starts with a check of the whole firewall, one line per
question, and **Show rules** lists the rules behind an answer.

- **Who is really filtering.** An antivirus suite can take over the firewall.
  Windows Firewall then still says it is on, but applies none of its rules.
  The dashboard now notices, names the product, and no longer says that a
  port is blocked, or that Block or Switch off did something, when that is
  not so.
- **Is it on everywhere:** the Windows services it needs, all three kinds of
  network, and adapters it is switched off for.
- **What can be reached:** every TCP port a program listens on, with the reason.
- **Which rules let in too much:** sensitive ports open to anyone, rules with
  no program and no port, programs allowed on every port, programs any app
  could replace, and traffic tunnelled past a router. Also rules left behind
  by programs that are gone.

What could not be read is shown as *not known*, never as fine.

**Fixed:** with two or more rules switched off from the card, 1.4.0 and 1.4.1
could lose the list of them, so that they could no longer be switched back on
from the card. If that happened to you, the rules are still there, switched
off, in Windows Defender Firewall with Advanced Security.

## 1.4.1

Fixes to the Firewall card, from trying it on a real PC: rules a Windows
feature adds (dozens of copies of the same Internet Connection Sharing rule)
no longer fill the default view, since they cannot be switched from the card
anyway; and ping rules show just their protocol instead of a port Windows
reports for them ("ICMPv6 RPC"). Firewall address ranges are shown in their
short form (192.0.2.0/24).

## New in 1.4: the Firewall card

ZeroTier Sentinel is not a firewall, and does not try to be: Windows Firewall
is, and it stays in charge. What is new is a **Firewall** card at the bottom
of the dashboard that shows Windows Firewall's enabled inbound Allow rules,
the only things that let in a connection this PC did not ask for. For each
rule it says what it lets in, for which program, from where, and on which
kind of network. Rules a finding points at come first, next to that finding.

- **Switch off** any of them with two clicks (the first one asks). The rule is
  switched off, not deleted, and listed under **Switched off here** with a
  **switch on** button.
- The *Inbound allowed without a request* findings have a **Switch off this
  rule…** button that brings the rule up in the card, ready to confirm.
- By default the card shows the rules worth a look; **show every rule** and
  the search box find the rest.
- Some rules are shown but never switched from here: Windows' own Core
  Networking rules (the network needs them), rules set by Group Policy or
  device management, and rules a Windows feature adds while it runs.
- Only a rule switched off from the card can be switched back on from it,
  and only while it is unchanged. The record is kept in the state folder only
  administrators can write.
- Uninstalling never switches a rule on: it leaves them off and lists them.

Nothing is ever switched without a click, and outbound rules are never
touched.

## Known limits

The firewall check reads settings. It cannot try a port from outside: only
another device can prove that one is closed. It does not see the rules of
another firewall product, UDP ports, or Block rules.

Switching a rule was tried on a test rule on the build machines and in the
demo; the card reads this PC's own rules with administrator rights only, so
it is empty when a dashboard runs without them. The Codex AI setup has still
not been tried against a real Codex install. Connections
shorter than about 20 seconds, and UDP traffic in general, are not seen.
Remote-control tools that connect outward (TeamViewer, AnyDesk and similar)
are not detected. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could
not verify.
