# Huitzilopochtli agent installer (Windows). Run once by boxbuilder's
# install_init("windows") after the agent files are placed and ACL-sealed.
# Registers the HuitzilopochtliAgent task as SYSTEM (RunLevel HIGHEST; startup +
# every 5 minutes, the honor cadence pairing with the POSIX systemd timer) ->
# huitz-agent-task.ps1, runs it once so a report exists, and installs the shim.
# If both registration paths fail the script exits non-zero: the install fails loudly.

param([switch]$Ranked)

$ErrorActionPreference = 'Stop'

$dir = 'C:\ProgramData\huitzilopochtli'
$taskScript = Join-Path $dir 'huitz-agent-task.ps1'
$taskName = 'HuitzilopochtliAgent'

$wrapper = 'powershell.exe'
$arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$taskScript`""

$action = New-ScheduledTaskAction -Execute $wrapper -Argument $arguments -WorkingDirectory $dir
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
# IgnoreNew is deliberate: ranked mode is a long-lived check-in loop, so this
# task instance stays "Running" (last result 0x41301) for the whole run and a
# fresh trigger must not stack a second loop on the same identity. The agent's
# own run lock is the second half of that guard.
#
# The three-day execution limit is stated rather than inherited so nobody
# reads it as a cap on a competition: it is a watchdog. A wedged loop is
# stopped, and the next 5-minute trigger starts a clean one -- safe because the
# seq counter and report live on disk, not in the process.
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Days 3)

$startup = New-ScheduledTaskTrigger -AtStartup
try {
    $recurring = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 5) `
        -RepetitionDuration ([TimeSpan]::FromDays(3650))
    Register-ScheduledTask -TaskName $taskName -Action $action `
        -Trigger @($startup, $recurring) -Principal $principal `
        -Settings $settings -Force | Out-Null
} catch {
    # Older builds reject long repetition durations -- fall back to schtasks,
    # which cannot express two triggers but covers the 5-minute cadence.
    schtasks.exe /Create /F /TN $taskName /SC MINUTE /MO 5 /RU SYSTEM /RL HIGHEST `
        /TR "`"$wrapper`" $arguments" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "schtasks /Create failed with exit code $LASTEXITCODE"
    }
    schtasks.exe /Change /TN $taskName /ST 00:00 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "schtasks /Change failed with exit code $LASTEXITCODE"
    }
}

if (-not (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) {
    throw "scheduled task '$taskName' was not registered"
}

# Honor mode runs once synchronously at install time so an initial report and
# notification baseline exist immediately. Ranked mode runs a long-lived
# check-in loop (and competition boxes carry no enrollment_token until joined),
# so a synchronous invocation here would either fail or hang the installer.
if (-not $Ranked) {
    & $wrapper -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $taskScript
    if ($LASTEXITCODE -ne 0) {
        throw "first huitz run failed with exit code $LASTEXITCODE"
    }
}

Write-Output "huitzilopochtli agent task registered ($taskName)"

# The joiner is the click-instead for players on ranked Windows boxes (there is
# no `huitz` command or PATH shim on Windows -- see packaging/README.md). A
# double-click runs under the player's *filtered* token (the instance that
# raises the UAC prompt), and the install dir is sealed with no traversal for
# Users — so the launcher is copied to the Public mirror, sealed admin-write /
# user-read-and-execute.
if ($Ranked) {
    $launcherSrc = Join-Path $dir 'huitz-join-win.pyw'
    if (-not (Test-Path -LiteralPath $launcherSrc)) {
        throw "ranked Windows box is missing $launcherSrc"
    }
    $mirror = Join-Path $env:PUBLIC 'Documents\huitzilopochtli'
    New-Item -ItemType Directory -Force -Path $mirror | Out-Null
    # Same rule as the report mirror: the Public tree is user-writable, so
    # never let a planted junction send this Administrator-run copy elsewhere.
    $mirrorItem = Get-Item -LiteralPath $mirror -Force
    if ($mirrorItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "refusing to write the join launcher through a reparse point: $mirror"
    }
    $launcher = Join-Path $mirror 'huitz-join-win.pyw'
    if (Test-Path -LiteralPath $launcher) {
        $launcherItem = Get-Item -LiteralPath $launcher -Force
        if ($launcherItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "refusing to overwrite a reparse-point join launcher: $launcher"
        }
    }
    Copy-Item -Force $launcherSrc $launcher
    icacls "$launcher" /inheritance:r '/grant:r' 'SYSTEM:(F)' 'Administrators:(F)' '*S-1-5-32-545:RX' | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "failed to seal the join launcher ($LASTEXITCODE): $launcher"
    }

    # Resolve the interpreter the same way huitz-agent-task.ps1 resolves
    # python, then look beside it for pythonw (windowless). A Microsoft Store
    # App Execution Alias stub matches Test-Path and then opens the Store, so
    # WindowsApps paths are excluded on purpose.
    $py = $null
    foreach ($cand in @((Get-Command python -ErrorAction SilentlyContinue).Source,
                        'C:\Python312\python.exe', 'C:\Program Files\Python312\python.exe',
                        'C:\Program\python.exe', 'C:\Program1\python.exe')) {
        if ($cand -and ($cand -notmatch 'WindowsApps') -and (Test-Path -LiteralPath $cand)) {
            $py = $cand; break
        }
    }
    if (-not $py) { throw 'python.exe not found; the join launcher needs it' }
    $pyw = $null
    foreach ($cand in @((Join-Path (Split-Path $py -Parent) 'pythonw.exe'),
                        (Get-Command pythonw -ErrorAction SilentlyContinue).Source)) {
        if ($cand -and ($cand -notmatch 'WindowsApps') -and (Test-Path -LiteralPath $cand)) {
            $pyw = $cand; break
        }
    }
    if (-not $pyw) {
        $pyw = $py
        Write-Output 'WARNING: pythonw.exe not found; the join icon will open a console window too'
    }
    # Prove the click can reach both halves of the join before the template is
    # sealed -- the zipapp import is the join logic, tkinter is the prompt. A
    # missing tkinter means the launcher degrades to a message box that hands
    # the player the terminal command, so this warns rather than fails.
    & $py -c "import sys; sys.path.insert(0, r'$dir\agent.pyz'); import agent.join, tkinter"
    if ($LASTEXITCODE -ne 0) {
        Write-Output ('WARNING: the join preflight failed (import agent.join + ' +
                      'tkinter) -- the desktop joiner may not open on this box')
    }

    $desktop = Join-Path $env:PUBLIC 'Desktop'
    New-Item -ItemType Directory -Force -Path $desktop | Out-Null
    $lnk = Join-Path $desktop 'Join Competition Box.lnk'
    $made = $false
    try {
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($lnk)
        $link.TargetPath = $pyw
        $link.Arguments = '"' + $launcher + '"'
        $link.WorkingDirectory = $dir
        $link.Description = 'Join this box to your competition slot (enter your one-time code).'
        $link.Save()
        # Read-and-execute for players, write for admins: a Desktop item that
        # launches an elevation prompt is not something a player should be able
        # to rewire.
        icacls "$lnk" /inheritance:r '/grant:r' 'SYSTEM:(F)' 'Administrators:(F)' '*S-1-5-32-545:RX' | Out-Null
        $made = $true
    } catch {
        Write-Output "WARNING: could not create the Desktop shortcut ($_)"
    }
    if (-not $made) {
        # WScript.Shell COM missing (WSH trimmed down) -- a double-clickable
        # .pyw works as long as the file association survived.
        $fallback = Join-Path $desktop 'Join Competition Box.pyw'
        Copy-Item -Force $launcher $fallback
        icacls "$fallback" /inheritance:r '/grant:r' 'SYSTEM:(F)' 'Administrators:(F)' '*S-1-5-32-545:RX' | Out-Null
        Write-Output "installed the join launcher as a .pyw instead: $fallback"
    }
    Write-Output "join launcher installed: $launcher (Desktop: Join Competition Box)"
}

exit 0
