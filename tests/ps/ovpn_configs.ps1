<#
  Runs the collector's own OpenVPN config reader (Read-OvpnFolder and what it
  calls, lifted out of ztmon/collect.ps1) over folders made here, and prints
  what it kept as JSON. The config files carry private-key canaries between
  tags, a link to a folder outside, nesting deeper than OpenVPN GUI looks, a
  file too big to read and more files than the reader takes, and the corners
  where OpenVPN's own reading differs from a naive one: tags it opens and
  closes that look like something else, lines longer than its buffer, a byte
  order mark, settings wrapped in "setenv opt", and files another program has
  open.
#>
param(
    [Parameter(Mandatory)][string]$Repo,
    [Parameter(Mandatory)][string]$Work
)
$ErrorActionPreference = 'Stop'
. (& (Join-Path $PSScriptRoot 'Import-Functions.ps1') -ScriptPath (Join-Path $Repo 'ztmon\collect.ps1') `
    -Names 'NewList', 'AsArray', 'Note', 'Split-OvpnLine', 'Read-OvpnText', 'Read-OvpnFile',
           'Test-NoLinkBetween', 'Read-OvpnFolder')
$errors = [ordered]@{}

function Write-Config($path, [string[]]$lines) {
    New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null
    [IO.File]::WriteAllText($path, ($lines -join "`r`n"))
}

$cfg = Join-Path $Work 'config'
Write-Config (Join-Path $cfg 'office.ovpn') @(
    '# remote commented.example 1',
    'client', "dev`ttun", 'proto udp', "remote`tvpn.example.net   1194", 'nobind',
    'redirect-gateway def1',
    'auth-user-pass C:\secret\CANARY-PASSWORD-FILE.txt',
    'plugin auth.dll "token=CANARY-PLUGIN-SECRET"',
    '<ca>', '-----BEGIN CERTIFICATE-----', 'remote CANARY-INSIDE-CA 1', '-----END CERTIFICATE-----', '</ca>',
    '<key>', '-----BEGIN PRIVATE KEY-----', 'CANARY-PRIVATE-KEY-MATERIAL', '-----END PRIVATE KEY-----', '</key>',
    '<tls-crypt>', 'CANARY-TLS-CRYPT-KEY', '</tls-crypt>',
    ('remote ' + ('x' * 300)),
    '--port 1195',
    'management 127.0.0.1 7505 # only this PC',
    'config C:\elsewhere\CANARY-INCLUDED-PATH.ovpn')
Write-Config (Join-Path $cfg 'server.ovpn') @(
    'mode server', 'tls-server', 'port 1194', 'management 0.0.0.0 7505', 'verify-client-cert none',
    'client-to-client', 'duplicate-cn', 'auth-user-pass-verify CANARY-SCRIPT.cmd via-file',
    '<connection>', 'remote inside-connection.example 443 tcp', 'port 9999', '</connection>',
    '<dh>', 'CANARY-DH', '</dh>')
Write-Config (Join-Path $cfg 'unterminated.ovpn') @('client', '<key>', 'CANARY-NEVER-CLOSED', 'remote after-key.example 1')
Write-Config (Join-Path $cfg 'notes.txt') @('remote CANARY-NOT-A-CONFIG 1')
Write-Config (Join-Path $cfg 'sub\nested.ovpn') @('client', 'remote nested.example 1194')
Write-Config (Join-Path $cfg 'sub\two\deeper.ovpn') @('client', 'remote deeper.example 1194')
Write-Config (Join-Path $cfg 'sub\two\three\too-deep.ovpn') @('client', 'remote CANARY-TOO-DEEP 1194')
[IO.File]::WriteAllText((Join-Path $cfg 'big.ovpn'), ('remote CANARY-TOO-BIG 1' + "`r`n") * 12000)
$outside = Join-Path $Work 'outside'
Write-Config (Join-Path $outside 'linked.ovpn') @('client', 'remote CANARY-THROUGH-LINK 1194')
New-Item -ItemType Junction -Path (Join-Path $cfg 'link') -Target $outside | Out-Null

# Tags OpenVPN opens however they are written: quoted, with a comment after
# them, or with the -- any setting may carry.
Write-Config (Join-Path $cfg 'tags.ovpn') @(
    'client', '"<key>"', 'CANARY-QUOTED-TAG', '</key>',
    "'<cert>' # a comment", 'CANARY-COMMENTED-TAG', '</cert>',
    '--<tls-auth>', 'CANARY-DASHED-TAG', '</tls-auth>',
    # a close tag in another case does not close the block, so this is key
    '<ca>', 'CANARY-CA', '</CA>', 'mode server', '</ca>',
    'remote after-tags.example 1')
# OpenVPN reads 255 bytes at a time: a long line is several lines to it.
Write-Config (Join-Path $cfg 'long-lines.ovpn') @(
    'client', 'remote long.example 1',
    '<key>', (('A' * 255) + '</key>'), 'tls-server',
    (('#' + ('x' * 254)) + 'mode server'))
Write-Config (Join-Path $cfg 'setenv.ovpn') @(
    'client', 'remote setenv.example 1', 'setenv opt mode server', 'setenv opt nonsense-option 1',
    'setenv PATH C:\CANARY-SETENV')
# More kept lines than any limit, and the setting that matters last.
Write-Config (Join-Path $cfg 'padded.ovpn') (@('client') + @(1..300 | ForEach-Object { "port $_" }) +
    @('lport 1194', 'remote padded.example 1') + @(1..300 | ForEach-Object { 'nobind' }) + @('mode server'))
# A byte order mark at the start of the first line.
[IO.File]::WriteAllText((Join-Path $cfg 'bom.ovpn'), "mode server`r`ntls-server", (New-Object Text.UTF8Encoding $true))
Write-Config (Join-Path $cfg 'held.ovpn') @('mode server', 'port 443')
Write-Config (Join-Path $cfg 'locked.ovpn') @('mode server', 'port 444')

$rows = NewList
# One program has a config open for writing, as an editor would; another
# holds one so that nobody else may open it at all.
$held = [IO.File]::Open((Join-Path $cfg 'held.ovpn'), 'Open', 'ReadWrite', 'Read')
$locked = [IO.File]::Open((Join-Path $cfg 'locked.ovpn'), 'Open', 'ReadWrite', 'None')
try {
    Read-OvpnFolder $cfg 'user' $rows
} finally { $held.Dispose(); $locked.Dispose() }
Read-OvpnFolder (Join-Path $Work 'missing') 'system' $rows

# The extension the installer was told to use instead, read only when asked.
$ext = Join-Path $Work 'ext'
Write-Config (Join-Path $ext 'other.conf') @('mode server')
Write-Config (Join-Path $ext 'plain.ovpn') @('client')
$extRows = NewList
Read-OvpnFolder $ext 'system' $extRows @('.ovpn', '.conf')
$plainRows = NewList
Read-OvpnFolder $ext 'system' $plainRows

$lockedNote = $errors['openvpnConfigs']
$errors.Clear()

$many = Join-Path $Work 'many'
foreach ($n in 1..70) { Write-Config (Join-Path $many ('c{0:D2}.ovpn' -f $n)) @('client') }
$capped = NewList
Read-OvpnFolder $many 'auto' $capped

[ordered]@{
    rows = AsArray $rows; capped = $capped.Count; errors = $errors; lockedNote = $lockedNote
    withExtension = @($extRows | ForEach-Object { $_.file }); withoutExtension = @($plainRows | ForEach-Object { $_.file })
    split = [ordered]@{
        plain = Split-OvpnLine 'remote  vpn.example.net 1194 udp'
        quoted = Split-OvpnLine 'remote "a b\"c" ''d\e'' f\ g'
        comment = Split-OvpnLine 'management 127.0.0.1 7505 ;pw.txt'
        hashInWord = Split-OvpnLine 'remote a#b 1'
        unclosed = Split-OvpnLine 'remote "unclosed 1'
        empty = Split-OvpnLine '   '
    }
} | ConvertTo-Json -Depth 8 -Compress
