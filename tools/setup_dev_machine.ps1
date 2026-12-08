# VulnHunter RAG - prepare a Windows 10/11 PC as a second development and test machine.
#
# Installs (with winget) Git, GitHub CLI, Python 3.12, uv, Ollama and Docker Desktop (WSL 2), installs Claude Code,
# logs in to GitHub, clones the repository (and the private notes repository next to it, if you have access),
# pulls the Ollama models of TUTORIAL.md, checks that the 9B model runs on the GPU and pre-pulls the Docker images
# of the Windows + Docker Desktop test (tools/windows_docker_e2e.py).
#
# Run it in Windows PowerShell opened with "Run as administrator":
#   Invoke-WebRequest -UseBasicParsing https://raw.githubusercontent.com/hawk-droid/zeroday-rag/main/tools/setup_dev_machine.ps1 -OutFile $HOME\setup_dev_machine.ps1
#   powershell -ExecutionPolicy Bypass -File $HOME\setup_dev_machine.ps1
# It is safe to run again: every step checks first and skips what is done. When it asks for a restart (WSL and
# Docker Desktop need one), restart the PC and run the second line again.
# -CheckOnly reports what is there and what would be done, and changes nothing (no administrator rights needed).
#
# Keep this file ASCII-only: Windows PowerShell 5.1 reads scripts without a BOM in the ANSI code page.

[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$SkipModels,
    [switch]$SkipImages,
    [string]$Machine = 'desktop',
    [string]$GitName = 'T',
    [string]$Repo = 'hawk-droid/zeroday-rag',
    [string]$NotesRepo = 'hawk-droid/zeroday-rag-notes'
)

# Native tools (git, winget, docker) write progress to stderr; their exit codes are checked instead.
$ErrorActionPreference = 'Continue'
$script:needReboot = $false
$script:manual = New-Object System.Collections.ArrayList
$RepoDir = Join-Path $HOME 'zeroday-rag'
$NotesDir = Join-Path $HOME 'zeroday-rag-notes'
$Models = @('qwen3.5:9b', 'nomic-embed-text', 'qwen3.5:4b-q4_K_M')
$Images = @('ghcr.io/open-webui/open-webui:main', 'python:3.12-slim')
$OllamaUrl = 'http://127.0.0.1:11434'

function Write-Step([string]$m) { Write-Host ''; Write-Host "==> $m" -ForegroundColor Cyan }
function Write-Ok([string]$m) { Write-Host "    [ok]   $m" -ForegroundColor Green }
function Write-Todo([string]$m) { Write-Host "    [todo] $m" -ForegroundColor Yellow }
function Write-Bad([string]$m) { Write-Host "    [!!]   $m" -ForegroundColor Red }
function Add-Manual([string]$m) { [void]$script:manual.Add($m); Write-Todo $m }
function Update-SessionPath {
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' +
                [Environment]::GetEnvironmentVariable('Path', 'User')
}
function Test-Command([string]$name) { return [bool](Get-Command $name -ErrorAction SilentlyContinue) }
function Test-WingetPackage([string]$id) {
    $null = & winget list -e --id $id --accept-source-agreements --disable-interactivity 2>$null
    return ($LASTEXITCODE -eq 0)
}
function Test-Ollama {
    try { Invoke-RestMethod -Uri "$OllamaUrl/api/version" -TimeoutSec 3 | Out-Null; return $true } catch { return $false }
}
function Test-Docker {
    if (-not (Test-Command docker)) { return $false }
    & docker info *> $null
    return ($LASTEXITCODE -eq 0)
}
function Start-AsUser([string]$path) {
    # start a program through Explorer, i.e. with the normal (not elevated) rights of the user
    Start-Process explorer.exe -ArgumentList ('"' + $path + '"')
}
function Write-Utf8File([string]$path, [string]$text) {
    $dir = Split-Path $path -Parent
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false))
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $CheckOnly -and -not $isAdmin) {
    Write-Bad "Open PowerShell with 'Run as administrator' and run this script again."
    exit 1
}
if (-not $CheckOnly) {
    try { Start-Transcript -Path (Join-Path $HOME 'setup_dev_machine.log') -Append | Out-Null } catch { }
    $self = $MyInvocation.MyCommand.Path
    $saved = Join-Path $HOME 'setup_dev_machine.ps1'
    if ($self -and ($self -ne $saved)) { Copy-Item $self $saved -Force }
}
if ($CheckOnly) { Write-Host 'CHECK ONLY: nothing is installed or changed.' -ForegroundColor Yellow }

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'This PC'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$ramGB = [math]::Round($cs.TotalPhysicalMemory / 1GB)
$freeGB = [math]::Round((Get-PSDrive C).Free / 1GB)
Write-Host ("    {0} (build {1}); {2}; {3} GB RAM; {4} GB free on C:" -f $os.Caption, $os.BuildNumber, $cpu.Name.Trim(), $ramGB, $freeGB)
if ($freeGB -lt 40) { Write-Bad 'less than 40 GB free on C: (models about 10 GB, Docker images and WSL about 15 GB)' }
if ([bool]$cpu.VirtualizationFirmwareEnabled -or [bool]$cs.HypervisorPresent) {
    Write-Ok 'virtualization is enabled (Docker Desktop needs it)'
} else {
    Add-Manual 'Virtualization is OFF: enable Intel VT-x / AMD SVM in the BIOS/UEFI, then run this script again (Docker Desktop needs it).'
}
$smi = Join-Path $env:WINDIR 'System32\nvidia-smi.exe'
if (Test-Path $smi) {
    $gpu = & $smi --query-gpu=name,driver_version,memory.total --format=csv,noheader 2>$null
    Write-Ok "NVIDIA GPU: $gpu"
} else {
    $vc = (Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }) -join ', '
    Add-Manual "No NVIDIA driver found (graphics: $vc). Install it with Windows Update (Settings > Windows Update > Advanced options > Optional updates) or the NVIDIA App from nvidia.com; without it Ollama runs on the CPU."
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'winget (Windows package manager)'
if (-not (Test-Command winget) -and -not $CheckOnly) {
    # On a fresh Windows the App Installer can be present but not registered yet.
    try { Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe -ErrorAction Stop } catch { }
    Update-SessionPath
}
if (Test-Command winget) {
    Write-Ok ('winget ' + (& winget --version))
} else {
    Write-Bad 'winget is not available yet: open Microsoft Store > Library > Get updates (App Installer), wait a few minutes, then run this script again.'
    if (-not $CheckOnly) { exit 1 }
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'Programs (winget)'
$packages = @(
    @{ Id = 'Git.Git'; Name = 'Git for Windows' },
    @{ Id = 'GitHub.cli'; Name = 'GitHub CLI (gh)' },
    @{ Id = 'Python.Python.3.12'; Name = 'Python 3.12' },
    @{ Id = 'astral-sh.uv'; Name = 'uv' },
    @{ Id = 'Ollama.Ollama'; Name = 'Ollama' },
    @{ Id = 'Docker.DockerDesktop'; Name = 'Docker Desktop' }
)
foreach ($p in $packages) {
    if ((Test-Command winget) -and (Test-WingetPackage $p.Id)) { Write-Ok "$($p.Name) is installed"; continue }
    if ($CheckOnly) { Write-Todo "would install $($p.Name) ($($p.Id))"; continue }
    Write-Host "    installing $($p.Name) ..."
    $wargs = @('install', '-e', '--id', $p.Id, '--accept-source-agreements', '--accept-package-agreements', '--disable-interactivity')
    if ($p.Id -eq 'Docker.DockerDesktop') {
        # accept the Docker license now (otherwise Docker Desktop asks on its first start) and use the WSL 2 backend
        & winget @wargs --override 'install --quiet --accept-license --backend=wsl-2'
        if ($LASTEXITCODE -ne 0 -and -not (Test-WingetPackage $p.Id)) { & winget @wargs --silent }
    } else {
        & winget @wargs --silent
    }
    if (Test-WingetPackage $p.Id) {
        Write-Ok "$($p.Name) installed"
        if ($p.Id -eq 'Docker.DockerDesktop') {
            $script:needReboot = $true
            $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
            & net.exe localgroup docker-users "$me" /add *> $null   # already a member: harmless error
        }
    } else {
        Write-Bad "installing $($p.Name) failed (winget exit code $LASTEXITCODE): run this script again or install it by hand"
    }
}
Update-SessionPath

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'WSL 2 (Docker Desktop runs on it)'
# Docker Desktop needs the Windows feature "Virtual Machine Platform" and the WSL package ("wsl --version" works).
# The feature "Windows Subsystem for Linux" is for WSL 1 only and "wsl --install" no longer turns it on, so it is
# not checked here: requiring it made this step run "wsl --install" and ask for a restart on every run.
$env:WSL_UTF8 = '1'   # wsl.exe writes UTF-16 otherwise
$wslMark = Join-Path $HOME 'setup_dev_machine.wsl-restart'   # written when this step asks for a restart
function Get-VmpState {
    if (-not $isAdmin) { return 'unknown' }   # the feature query needs administrator rights
    try { return [string](Get-WindowsOptionalFeature -Online -FeatureName VirtualMachinePlatform -ErrorAction Stop).State }
    catch { return 'unknown' }
}
function Get-WslVersion {
    # first line of "wsl --version" ("WSL version: 2.x.y.z"), or $null when the WSL package is not installed
    if (-not (Test-Command wsl.exe)) { return $null }
    $out = & wsl.exe --version 2>$null
    if ($LASTEXITCODE -ne 0) { return $null }
    $lines = @($out | ForEach-Object { ([string]$_ -replace "`0", '').Trim() } | Where-Object { $_ })
    if ($lines.Count -gt 0) { return $lines[0] }
    return 'WSL'
}
function Request-WslRestart([string]$why) {
    # Ask only once: if the PC has restarted since the last request and WSL is still not ready, another restart
    # will not help, so it becomes a manual step instead of a loop.
    if ((Test-Path $wslMark) -and ($os.LastBootUpTime -gt (Get-Item $wslMark).LastWriteTime)) {
        Add-Manual ("WSL is still not ready after a restart ($why). Run  wsl --install --no-distribution  and  " +
                    "wsl --status  in this window and show their output to Claude.")
        return
    }
    Set-Content -Path $wslMark -Value $why -Encoding Ascii
    $script:needReboot = $true
    Write-Todo "$why - restart the PC"
}
$script:wslReady = $false
$vmp = Get-VmpState
$wslVer = Get-WslVersion
if ($vmp -like '*Pending') {
    if ($CheckOnly) { Write-Todo "Virtual Machine Platform is $vmp (a restart is needed)" }
    else { Request-WslRestart "Virtual Machine Platform is $vmp" }
} elseif ($wslVer -and ($vmp -notlike 'Disabled*')) {
    $script:wslReady = $true
    Write-Ok "WSL is installed ($wslVer)"
    if (-not $CheckOnly) {
        if (Test-Path $wslMark) { Remove-Item $wslMark -Force -ErrorAction SilentlyContinue }
        Write-Host '    wsl --update ...'
        & wsl.exe --update *> $null
    }
} elseif ($CheckOnly) {
    Write-Todo "WSL package: $(if ($wslVer) { 'installed' } else { 'missing' }); Virtual Machine Platform: $vmp; would run: wsl --install --no-distribution"
} else {
    Write-Host '    wsl --install --no-distribution ...'
    & wsl.exe --install --no-distribution
    $vmp = Get-VmpState
    $wslVer = Get-WslVersion
    if ($wslVer -and ($vmp -eq 'Enabled' -or $vmp -eq 'unknown')) {
        $script:wslReady = $true
        Write-Ok "WSL installed ($wslVer), no restart needed"
    } else {
        Request-WslRestart "WSL installed (package: $(if ($wslVer) { 'ok' } else { 'not yet' }); Virtual Machine Platform: $vmp)"
    }
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'GitHub login and the repositories'
$noreply = $null
if (-not ((Test-Command git) -and (Test-Command gh))) {
    Write-Bad 'git or gh is missing (see above); run this script again'
} else {
    & gh auth status *> $null
    if ($LASTEXITCODE -ne 0 -and -not $CheckOnly) {
        Write-Host '    Log in to GitHub: press Enter, a browser opens; log in as the repository owner and enter the code shown here.'
        & gh auth login --hostname github.com --git-protocol https --web --scopes workflow   # workflow: may push .github/workflows
    }
    & gh auth status *> $null
    if ($LASTEXITCODE -ne 0) {
        if ($CheckOnly) { Write-Todo 'would run: gh auth login (browser)' } else { Add-Manual 'GitHub login did not finish: run this script again' }
    } else {
        Write-Ok 'logged in to GitHub'
        if (-not $CheckOnly) { & gh auth setup-git *> $null }
        $user = ((& gh api user) -join "`n") | ConvertFrom-Json
        # Commits use the GitHub noreply address so that no personal e-mail address appears in the public history.
        $noreply = "$($user.id)+$($user.login)@users.noreply.github.com"
        $globalMail = & git config --global user.email
        if (-not $globalMail -or $globalMail -like '*@users.noreply.github.com') {
            if ($CheckOnly) { Write-Todo 'would set the global git identity to the GitHub noreply address' }
            else {
                & git config --global user.email $noreply
                & git config --global user.name $GitName
                Write-Ok "git identity: $GitName + the GitHub noreply address (global)"
            }
        } else {
            Write-Todo 'the global git e-mail is another address: the two repositories get the noreply address locally'
        }
        foreach ($r in @(@{ Name = $Repo; Dir = $RepoDir }, @{ Name = $NotesRepo; Dir = $NotesDir })) {
            if (Test-Path (Join-Path $r.Dir '.git')) {
                if ($CheckOnly) { Write-Ok "$($r.Dir) exists" } else { & git -C $r.Dir pull --ff-only --quiet; Write-Ok "$($r.Dir) updated" }
            } else {
                & gh repo view $r.Name --json name *> $null
                if ($LASTEXITCODE -ne 0) { Write-Todo "$($r.Name) is not reachable with this GitHub login (skipped)"; continue }
                if ($CheckOnly) { Write-Todo "would clone $($r.Name) to $($r.Dir)"; continue }
                & gh repo clone $r.Name $r.Dir
                if ($LASTEXITCODE -eq 0) { Write-Ok "cloned $($r.Name) to $($r.Dir)" } else { Write-Bad "cloning $($r.Name) failed" }
            }
            if (-not $CheckOnly -and (Test-Path (Join-Path $r.Dir '.git'))) {
                & git -C $r.Dir config user.email $noreply
                & git -C $r.Dir config user.name $GitName
                # cloned as administrator: let git trust the folder from normal (not elevated) windows too
                $safe = $r.Dir -replace '\\', '/'
                if (@(& git config --global --get-all safe.directory) -notcontains $safe) {
                    & git config --global --add safe.directory $safe
                }
            }
        }
    }
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'Claude Code project files (shared notes + automatic git pull at session start)'
if (-not (Test-Path (Join-Path $RepoDir '.git'))) {
    Write-Todo 'repository not cloned yet'
} elseif (-not (Test-Path (Join-Path $NotesDir 'CLAUDE.md'))) {
    Write-Todo 'notes repository not available: CLAUDE.md not linked'
} else {
    $stub = Join-Path $RepoDir 'CLAUDE.md'
    $settings = Join-Path $RepoDir '.claude\settings.local.json'
    if (Test-Path $stub) { Write-Ok 'CLAUDE.md exists (kept)' }
    elseif ($CheckOnly) { Write-Todo 'would write CLAUDE.md (imports the shared notes)' }
    else {
        $text = @(
            "# This machine: $($Machine.ToUpper())",
            '',
            'The project memory is shared between the machines through the private repository',
            '../zeroday-rag-notes (cloned next to this repository). Read the files below; write the status of THIS',
            "machine only to ../zeroday-rag-notes/status-$Machine.md. After every change in ../zeroday-rag-notes,",
            'right away: commit there, then `git -C ../zeroday-rag-notes pull --rebase`, then push.',
            '',
            '@../zeroday-rag-notes/CLAUDE.md',
            '@../zeroday-rag-notes/status-laptop.md',
            '@../zeroday-rag-notes/status-desktop.md',
            ''
        ) -join "`n"
        Write-Utf8File $stub $text
        Write-Ok 'CLAUDE.md written (imports the shared notes)'
    }
    if (Test-Path $settings) { Write-Ok '.claude\settings.local.json exists (kept)' }
    elseif ($CheckOnly) { Write-Todo 'would write .claude\settings.local.json (git pull of both repositories at session start)' }
    else {
        $hook = 'cd "$CLAUDE_PROJECT_DIR" && for d in . ../zeroday-rag-notes; do printf "%s: " "$d"; git -C "$d" pull --ff-only 2>&1 | tail -n 1; done; exit 0'
        $json = [ordered]@{ hooks = [ordered]@{ SessionStart = @(@{ hooks = @([ordered]@{ type = 'command'; shell = 'bash'; command = $hook; timeout = 60 }) }) } }
        Write-Utf8File $settings ($json | ConvertTo-Json -Depth 8)
        Write-Ok '.claude\settings.local.json written'
    }
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'Python environment of the repository (uv)'
if ((Test-Command uv) -and (Test-Path (Join-Path $RepoDir 'pyproject.toml'))) {
    if ($CheckOnly) { Write-Ok 'uv found' } else {
        Push-Location $RepoDir; & uv sync --quiet; Pop-Location
        if ($LASTEXITCODE -eq 0) { Write-Ok 'uv sync done' } else { Write-Bad 'uv sync failed' }
    }
} else { Write-Todo 'uv or the repository is missing' }

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'Ollama and the models of TUTORIAL.md'
if (-not (Test-Ollama) -and -not $CheckOnly) {
    $app = Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama app.exe'
    if (Test-Path $app) { Start-AsUser $app }
    for ($i = 0; $i -lt 30 -and -not (Test-Ollama); $i++) { Start-Sleep -Seconds 2 }
}
if (-not (Test-Ollama)) {
    Add-Manual 'Ollama is not running: start "Ollama" from the Start menu, then run this script again'
} else {
    Write-Ok ('Ollama ' + (Invoke-RestMethod "$OllamaUrl/api/version").version)
    $have = @((Invoke-RestMethod "$OllamaUrl/api/tags").models | ForEach-Object { $_.name })
    foreach ($m in $Models) {
        $name = $m; if ($m -notmatch ':') { $name = "${m}:latest" }
        if ($have -contains $name) { Write-Ok "$m is there"; continue }
        if ($CheckOnly -or $SkipModels) { Write-Todo "would pull $m"; continue }
        Write-Host "    ollama pull $m ..."
        & ollama pull $m
        if ($LASTEXITCODE -eq 0) { Write-Ok "$m pulled" } else { Write-Bad "pulling $m failed: run this script again" }
    }
    $have = @((Invoke-RestMethod "$OllamaUrl/api/tags").models | ForEach-Object { $_.name })
    if (-not $CheckOnly -and ($have -contains 'qwen3.5:9b')) {
        # Load the 9B model with the context length of the preset and see how much of it is on the GPU.
        $body = @{ model = 'qwen3.5:9b'; prompt = 'Reply with the word OK.'; stream = $false; think = $false;
                   keep_alive = '1m'; options = @{ num_ctx = 12288; num_predict = 8 } } | ConvertTo-Json
        try {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $null = Invoke-RestMethod -Method Post -Uri "$OllamaUrl/api/generate" -Body $body -ContentType 'application/json' -TimeoutSec 900
            $sec = [int]$sw.Elapsed.TotalSeconds
            $ps = (Invoke-RestMethod "$OllamaUrl/api/ps").models | Where-Object { $_.name -eq 'qwen3.5:9b' } | Select-Object -First 1
            $pct = 0; if ($ps -and $ps.size -gt 0) { $pct = [math]::Round(100 * $ps.size_vram / $ps.size) }
            if ($pct -ge 100) { Write-Ok "qwen3.5:9b answered in $sec s (load included), 100% on the GPU" }
            else { Write-Todo "qwen3.5:9b answered in $sec s but only $pct% of it is on the GPU (driver missing or GPU memory too small)" }
            $unload = @{ model = 'qwen3.5:9b'; keep_alive = 0 } | ConvertTo-Json
            $null = Invoke-RestMethod -Method Post -Uri "$OllamaUrl/api/generate" -Body $unload -ContentType 'application/json'
        } catch { Write-Bad "test answer of qwen3.5:9b failed: $($_.Exception.Message)" }
    }
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'Docker Desktop'
# Docker Desktop installs either for all users (Program Files) or, in newer versions, per user (LocalAppData)
$dd = @((Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\Docker Desktop.exe')) |
      Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $dd) { $dd = Join-Path $env:ProgramFiles 'Docker\Docker\Docker Desktop.exe' }
if ($script:needReboot) {
    Write-Todo 'Docker Desktop starts after the restart'
} elseif (-not $script:wslReady) {
    Write-Todo 'Docker Desktop needs WSL 2 (see the WSL step above)'
} elseif (-not (Test-Path $dd)) {
    Write-Todo 'Docker Desktop is not installed (see above)'
} else {
    if (-not (Test-Docker) -and -not $CheckOnly) {
        Write-Host '    starting Docker Desktop (first start: accept the terms; signing in is optional, "Skip" is fine) ...'
        Start-AsUser $dd
        for ($i = 0; $i -lt 60 -and -not (Test-Docker); $i++) { Start-Sleep -Seconds 5 }
    }
    if (Test-Docker) {
        Write-Ok ('Docker engine ' + (& docker version --format '{{.Server.Version}}'))
        foreach ($img in $Images) {
            & docker image inspect $img *> $null
            if ($LASTEXITCODE -eq 0) { Write-Ok "image $img is there"; continue }
            if ($CheckOnly -or $SkipImages) { Write-Todo "would pull image $img"; continue }
            & docker pull $img
            if ($LASTEXITCODE -eq 0) { Write-Ok "image $img pulled" } else { Write-Bad "docker pull $img failed" }
        }
    } elseif ($CheckOnly) {
        Write-Todo 'Docker Desktop is not running'
    } else {
        Add-Manual 'Docker Desktop did not start: open it from the Start menu, wait for "Engine running", then run this script again'
    }
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'Claude Code'
$claudeBin = Join-Path $HOME '.local\bin'
$claudeExe = Join-Path $claudeBin 'claude.exe'
function Test-UserPathHas([string]$dir) {
    $want = $dir.TrimEnd('\')
    foreach ($p in ([string][Environment]::GetEnvironmentVariable('Path', 'User')) -split ';') {
        if ($p.Trim().TrimEnd('\') -ieq $want) { return $true }
    }
    return $false
}
function Add-ClaudeBinToUserPath {
    # The official installer puts claude.exe in %USERPROFILE%\.local\bin but does not always add that folder to the
    # user PATH; without it "claude" is not found in a new window.
    if (Test-UserPathHas $claudeBin) { return }
    if ($CheckOnly) { Write-Todo "would add $claudeBin to the user PATH"; return }
    $old = [string][Environment]::GetEnvironmentVariable('Path', 'User')
    $new = if ($old.Trim()) { $old.TrimEnd(';') + ';' + $claudeBin } else { $claudeBin }
    [Environment]::SetEnvironmentVariable('Path', $new, 'User')
    Update-SessionPath
    Write-Ok "$claudeBin added to the user PATH (new windows see it)"
}
function Get-ClaudeVersion {
    # "claude --version" output when Claude Code really runs, else $null (a file that is there is not enough)
    $cands = @()
    if (Test-Path $claudeExe) { $cands += $claudeExe }
    $cmd = Get-Command claude -ErrorAction SilentlyContinue
    if ($cmd) { $cands += $cmd.Source }
    foreach ($c in $cands) {
        try {
            $out = & $c --version 2>$null
            if ($LASTEXITCODE -eq 0 -and "$out".Trim()) { return ("$out".Trim() -split "`n")[0].Trim() }
        } catch { }
    }
    return $null
}
$claudeVer = Get-ClaudeVersion
if (-not $claudeVer -and -not $CheckOnly) {
    try { Invoke-RestMethod -Uri 'https://claude.ai/install.ps1' -UseBasicParsing | Invoke-Expression } catch { Write-Bad "official installer: $($_.Exception.Message)" }
    Update-SessionPath
    $claudeVer = Get-ClaudeVersion
    if (-not $claudeVer) {
        & winget install -e --id Anthropic.ClaudeCode --accept-source-agreements --accept-package-agreements --silent --disable-interactivity
        Update-SessionPath
        $claudeVer = Get-ClaudeVersion
    }
}
if (Test-Path $claudeExe) { Add-ClaudeBinToUserPath }
if ($claudeVer) {
    Write-Ok "Claude Code runs ($claudeVer)"
    if (-not (Test-Command claude)) { Write-Todo 'claude is not on PATH in this window yet: open a new PowerShell window' }
} elseif ($CheckOnly) {
    if (Test-Path $claudeExe) { Write-Todo "$claudeExe is there but does not run; would reinstall Claude Code" }
    else { Write-Todo 'would install Claude Code (official installer, winget as fallback)' }
} else {
    Add-Manual 'Claude Code could not be installed or does not run (claude --version failed): see https://docs.claude.com/en/docs/claude-code/setup'
}

# ---------------------------------------------------------------------------------------------------------------
Write-Step 'Summary'
foreach ($m in $script:manual) { Write-Todo $m }
if ($CheckOnly) {
    Write-Host '    (check only)'
} elseif ($script:needReboot) {
    Write-Host ''
    Write-Host '    RESTART the PC now. Then open PowerShell with "Run as administrator" and run again:' -ForegroundColor Yellow
    Write-Host "      powershell -ExecutionPolicy Bypass -File $HOME\setup_dev_machine.ps1" -ForegroundColor Yellow
} elseif ($script:manual.Count -eq 0) {
    Write-Host ''
    Write-Host '    This PC is ready. Next (in a normal PowerShell window, not as administrator):' -ForegroundColor Green
    Write-Host "      cd $RepoDir"
    Write-Host '      claude                                              # log in once; accept the question about the imported notes'
    Write-Host '      uv run python tools\windows_docker_e2e.py --fresh  # the instructor-style test (Docker Desktop, offline part)'
}
if (-not $CheckOnly) { try { Stop-Transcript | Out-Null } catch { } }
