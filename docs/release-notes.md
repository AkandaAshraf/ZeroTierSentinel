## Install

Download `ZeroTierSentinel-1.2.0.zip` below, unpack all of it and double-click
`Install.cmd`. You need Windows 10 or 11 and Python 3.10 or newer installed
**for all users**. To update from 1.1.0 or 1.0.0, do the same; your alert
history and your "expected" VPNs are kept. The zip holds the source files from
this repository, nothing compiled.

Check the download before installing:

```powershell
Get-FileHash ZeroTierSentinel-1.2.0.zip -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify ZeroTierSentinel-1.2.0.zip --repo AkandaAshraf/ZeroTierSentinel
```

## New: OpenVPN and WireGuard, looked at closely

1.1.0 could tell that OpenVPN or WireGuard was there. 1.2.0 reads their own
settings to answer the question that matters for incoming connections: does
this PC wait for other machines to connect in through a tunnel?

- **OpenVPN.** The sentinel reads the config files in OpenVPN's folders, your
  own OpenVPN folder and OpenVPN Connect's profiles. For each one the "VPNs on
  this PC" card shows whether it connects out (and to where) or waits for
  clients, whether it is running, and whether it starts when Windows starts.
  Private keys and certificates are never read: anything between tags is
  skipped, and only a fixed list of settings leaves the collector.
- **An OpenVPN server** gets a row and a finding of its own: which port it
  waits on, whether Windows Firewall lets that port in, whether strangers get
  an answer, how clients are checked, and whether clients can reach each
  other. It is a warning while it runs or if it starts with Windows. Mark it
  as expected to silence it.
- **Two settings are reported whatever you mark**, critical while the tunnel
  runs: OpenVPN's control port open to the network, and a server that checks
  nobody.
- **A config that cannot be checked** (unreadable, oversized, or pulling in
  another file) and a running OpenVPN whose config is outside OpenVPN's
  folders are reported as such, with the ports they wait on. They are never
  taken for a harmless client.
- **WireGuard.** Every tunnel is listed, up or not, with whether it starts with
  Windows. For a running tunnel the card shows its port and its peers: a
  shortened key, where each was last seen, which addresses it may send from,
  and when it last connected. Only the `wg.exe` in Program Files is asked,
  one field at a time, never for private keys.
- **UDP firewall rules** are now read alongside TCP ones, so the sentinel can
  say whether a VPN's UDP port is open.

## Security

The OpenVPN reader went through an adversarial review before release. It now
reads files exactly the way OpenVPN does (its quoting, comments, tags, 255-byte
lines, `setenv opt`, a byte order mark, a setting given twice), so a config
cannot read as a client to the sentinel and as a server to OpenVPN. Each file
and the folders above it are checked for links right before the file is
opened. The AI advisor receives counts and fixed words only, never tunnel or
config names, peer keys, endpoints or server names, and a config can no longer
switch the advisor off by naming its server after a common word.

## Known limits

The OpenVPN and WireGuard reading was tested against crafted config files and
sample `wg` output, not yet against a real WireGuard install. Connections
shorter than about 20 seconds, and UDP traffic in general, are not seen.
Remote-control tools that connect outward (TeamViewer, AnyDesk and similar)
are not detected. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could
not verify.
