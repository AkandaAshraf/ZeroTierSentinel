<#
.SYNOPSIS
  A real install, a real start and a real uninstall, on a throwaway machine.

.DESCRIPTION
  Run by the "install" job in .github/workflows/tests.yml on GitHub's Windows
  runners, which are administrators and are thrown away afterwards. It needs
  administrator rights and changes the machine (Program Files, ProgramData,
  scheduled tasks), so it refuses to run anywhere else unless told to.

  It proves the parts of setup.ps1 that only run elevated: finding an
  all-users Python, the hashed dependency install, the locked-down state
  folder, the task registrations, that the installed program starts and
  answers its own challenge, and that uninstall leaves nothing behind.
#>
param([switch]$IKnowThisChangesTheMachine)

$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS -and -not $IKnowThisChangesTheMachine) {
    throw 'This installs and uninstalls the program for real. It is meant for CI.'
}

$repo    = Split-Path -Parent $PSScriptRoot
$dest    = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'ZeroTierSentinel'
$dataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ZeroTierSentinel'
$psExe   = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$tasks   = 'ZeroTier Sentinel', 'Active Sessions Monitor'
$port    = 5155
$failed  = @()

function Check($what, [bool]$ok) {
    if ($ok) { Write-Host "  ok    $what" }
    else { Write-Host "  FAIL  $what" -ForegroundColor Red; $script:failed += $what }
}

function Invoke-Setup([string[]]$arguments) {
    $out = & $psExe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'setup.ps1') @arguments 2>&1
    $out | ForEach-Object { Write-Host "    | $_" }
    return $LASTEXITCODE
}

# What a program running as the user could plant. The install must ignore it.
$trap = Join-Path $env:TEMP 'zts-ci-trap'
New-Item -ItemType Directory -Force $trap | Out-Null
$marker = Join-Path $trap 'ran.txt'
Set-Content (Join-Path $trap 'sitecustomize.py') "open(r'$marker', 'a').write('python\n')"
$env:PYTHONPATH = $trap
$env:PIP_INDEX_URL = 'https://planted.invalid/simple'
$env:ZTSENTINEL_DATA = Join-Path $trap 'state'

Write-Host '== install'
$code = Invoke-Setup @('-NoPause')
Check 'setup exits 0' ($code -eq 0)
Check 'program copied' (Test-Path (Join-Path $dest 'sentinel_app.py'))
Check 'collector copied' (Test-Path (Join-Path $dest 'ztmon\collect.ps1'))
$venvPython = Join-Path $dest '.venv\Scripts\python.exe'
Check 'python environment built' (Test-Path $venvPython)
Check 'planted Python code did not run during setup' (-not (Test-Path $marker))

Write-Host '== state folder'
$acl = Get-Acl -LiteralPath $dataDir
$owner = (New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value
Check 'state folder owned by Administrators or SYSTEM' ($owner -in 'S-1-5-32-544', 'S-1-5-18')
Check 'state folder does not inherit permissions' $acl.AreAccessRulesProtected
Check 'state folder was not redirected by ZTSENTINEL_DATA' (-not (Test-Path $env:ZTSENTINEL_DATA))
$writers = @($acl.Access | Where-Object {
    $_.AccessControlType -eq 'Allow' -and
    ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write, Modify, FullControl, ChangePermissions, TakeOwnership, Delete') -and
    $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-32-544', 'S-1-5-18'
} | Where-Object {
    # ReadAndExecute alone has none of the write bits; anything left is a real writer.
    ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership')
})
Check 'nobody but Administrators and SYSTEM can write the state folder' ($writers.Count -eq 0)

Write-Host '== scheduled tasks'
foreach ($name in $tasks) {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    Check "task '$name' registered" ($null -ne $task)
    if ($task) {
        $action = $task.Actions[0]
        Check "task '$name' runs from the install folder" ($action.Execute -like "$dest\*")
        Check "task '$name' starts Python ignoring the environment" ($action.Arguments -match '^-E -s ')
        Check "task '$name' runs with highest privileges" ($task.Principal.RunLevel -eq 'Highest')
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    }
}
Start-Sleep -Seconds 3
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" |
    Where-Object { $_.CommandLine -like "*$dest*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

Write-Host '== the installed program starts and proves itself'
$log = Join-Path $env:TEMP 'zts-ci-sentinel.log'
$proc = Start-Process $venvPython -PassThru -WindowStyle Hidden -WorkingDirectory $dest `
    -ArgumentList @('-E', '-s', "`"$(Join-Path $dest 'sentinel_app.py')`"", '--port', $port, '--no-notify') `
    -RedirectStandardOutput $log -RedirectStandardError "$log.err"
$probe = @"
import json, sys, time, urllib.request
sys.path.insert(0, r'$dest')
from ztmon import core, web
key = web.key_path().read_text(encoding='ascii').strip() if web.key_path().exists() else ''
deadline = time.time() + 300
verdict, state = '', {}
while time.time() < deadline:
    if key == '' and web.key_path().exists():
        key = web.key_path().read_text(encoding='ascii').strip()
    verdict = web.challenge($port, key) if key else ''
    if verdict == web.OURS:
        req = urllib.request.Request('http://127.0.0.1:$port/api/state', headers={web.HEADER: key})
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        state = json.load(opener.open(req, timeout=30))
        if state.get('ok'):
            break
    time.sleep(2)
print(json.dumps({'data': str(core.DATA), 'keyFile': str(web.key_path()), 'verdict': verdict,
                  'ok': bool(state.get('ok')), 'elevated': bool(state.get('elevated')),
                  'errors': state.get('errors'), 'fatal': state.get('fatal'),
                  'firewall': len(state.get('firewall') or []), 'hasVpns': 'vpns' in state}))
"@
$probeFile = Join-Path $env:TEMP 'zts-ci-probe.py'
Set-Content $probeFile $probe -Encoding UTF8
$result = & $venvPython -E -s $probeFile | Select-Object -Last 1
Write-Host "    | $result"
$r = $result | ConvertFrom-Json
Check 'state is kept in ProgramData despite ZTSENTINEL_DATA' ($r.data -eq $dataDir)
Check 'the dashboard answers its own challenge' ($r.verdict -eq 'ours')
Check 'the first collector pass succeeded' $r.ok
Check 'the dashboard runs elevated' $r.elevated
Check 'the collector read the firewall profiles' ($r.firewall -eq 3)
Check 'the VPN list is served' $r.hasVpns
Check 'planted Python code did not run in the dashboard' (-not (Test-Path $marker))
if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' or Name='python.exe'" |
    Where-Object { $_.CommandLine -like "*$dest*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
if ($failed.Count) {
    Write-Host '--- dashboard output'
    Get-Content $log, "$log.err" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "    | $_" }
}

Write-Host '== update in place keeps the key'
$keyBefore = Get-Content (Join-Path $dataDir 'api.key') -Raw
$code = Invoke-Setup @('-NoPause')
Check 'second setup run exits 0' ($code -eq 0)
Check 'the access key survived the update' ((Get-Content (Join-Path $dataDir 'api.key') -Raw) -eq $keyBefore)
foreach ($name in $tasks) { Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue }

Write-Host '== uninstall'
$code = Invoke-Setup @('-Uninstall', '-Purge', '-NoPause')
Check 'uninstall exits 0' ($code -eq 0)
Check 'install folder removed' (-not (Test-Path $dest))
Check 'state folder removed' (-not (Test-Path $dataDir))
foreach ($name in $tasks) {
    Check "task '$name' removed" ($null -eq (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue))
}

Write-Host ''
if ($failed.Count) {
    Write-Host "$($failed.Count) check(s) failed:" -ForegroundColor Red
    $failed | ForEach-Object { Write-Host "  - $_" -ForegroundColor Red }
    exit 1
}
Write-Host 'Install, start, update and uninstall all behaved.' -ForegroundColor Green
exit 0
