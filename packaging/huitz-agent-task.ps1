# Huitzilopochtli agent task action (Windows), §17. Run each 5-minute cycle by
# the HuitzilopochtliAgent task: grade once, mirror the report into Public
# Documents — the Windows analog of the service's ExecStart + sync-report.sh.
# The agent's own output is appended to agent.log in the install dir (capped at
# 2 MB, one rotation) because a SYSTEM task discards its console.

$ErrorActionPreference = 'Continue'
$dir = 'C:\ProgramData\huitzilopochtli'
$config = Join-Path $dir 'agent_config.json'

# Resolve python robustly: PATH first, then known install roots — scoring
# must survive whatever PATH a box ships with. C:\Python312 is canonical;
# the C:\Program* entries are fallbacks for boxes sealed before the move.
$pyExe = $null
foreach ($cand in @((Get-Command python -ErrorAction SilentlyContinue).Source,
                    'C:\Python312\python.exe', 'C:\Program Files\Python312\python.exe',
                    'C:\Program\python.exe', 'C:\Program1\python.exe')) {
    if ($cand -and ($cand -notmatch 'WindowsApps') -and (Test-Path -LiteralPath $cand)) {
        $pyExe = $cand; break
    }
}
if ($pyExe) {
    $exe = $pyExe
    $exeArgs = @((Join-Path $dir 'agent.pyz'), $config)
} else {
    $exe = 'py'
    $exeArgs = @('-3', (Join-Path $dir 'agent.pyz'), $config)
}

# A SYSTEM task's console output goes nowhere, and in ranked mode this script
# never gets past the agent call (the check-in loop is long-lived) -- so the
# post-run mirror below is the honor path only. Append the agent's output to a
# capped log instead: it is the only record of what a stalled box was doing.
$log = Join-Path $dir 'agent.log'
$logOk = $false
try {
    if ((Test-Path -LiteralPath $log) -and
        (Get-Item -LiteralPath $log).Length -gt 2MB) {
        Move-Item -Force -LiteralPath $log -Destination "$log.1"
    }
    "[$(Get-Date -Format o)] agent start" |
        Out-File -Append -Encoding utf8 -LiteralPath $log
    $logOk = $true
} catch {
    # An unwritable log must never cost us the run itself.
}

if ($logOk) {
    & $exe @exeArgs *>> $log
} else {
    & $exe @exeArgs
}

$report = Join-Path $dir 'report.html'
$mirror = Join-Path $env:PUBLIC 'Documents\huitzilopochtli'
if (Test-Path $report) {
    New-Item -ItemType Directory -Force -Path $mirror | Out-Null
    # The Public tree can be user-writable; never let a planted junction/
    # symlink redirect this SYSTEM copy onto a protected file.
    $mirrorItem = Get-Item -LiteralPath $mirror -Force
    if ($mirrorItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "refusing to write report mirror through a reparse point: $mirror"
    }
    $dest = Join-Path $mirror 'report.html'
    if (Test-Path -LiteralPath $dest) {
        $destItem = Get-Item -LiteralPath $dest -Force
        if ($destItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "refusing to overwrite a reparse-point report mirror: $dest"
        }
    }
    Copy-Item -Force $report $dest
}
# Mirror report.json too — it's what the `huitz` CLI renders from, so the
# CLI must see the same grade the report shortcut does.
$snapshot = Join-Path $dir 'report.json'
if (Test-Path $snapshot) {
    $dest = Join-Path $mirror 'report.json'
    if (Test-Path -LiteralPath $dest) {
        $destItem = Get-Item -LiteralPath $dest -Force
        if ($destItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "refusing to overwrite a reparse-point report mirror: $dest"
        }
    }
    Copy-Item -Force $snapshot $dest
}
# Legacy pre-Documents copies; only these two files are ever removed — the
# Desktop otherwise belongs to the box.
Remove-Item -Force -ErrorAction Ignore `
    (Join-Path $env:PUBLIC 'Desktop\report.html'),
    (Join-Path $env:PUBLIC 'Desktop\report.json')
# The forensics file is written by this SYSTEM agent but edited by the
# UAC-filtered desktop user, and os.chmod can't express NTFS ACLs — re-grant
# BUILTIN\Users modify every cycle. Harmless when absent.
$forensics = Join-Path $env:PUBLIC 'Desktop\Forensics-Questions.txt'
if (Test-Path $forensics) {
    icacls $forensics /grant '*S-1-5-32-545:M' | Out-Null
}
exit 0
