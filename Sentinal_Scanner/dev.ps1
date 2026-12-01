$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$backendDir = Join-Path $projectRoot "backend"
$frontendDir = Join-Path $projectRoot "frontend"

function Read-EnvFile([string]$Path) {
    $settings = @{}
    if (Test-Path $Path) {
        foreach ($line in Get-Content $Path) {
            if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$') {
                $settings[$Matches[1]] = $Matches[2].Trim().Trim('"').Trim("'")
            }
        }
    }
    return $settings
}

$rootEnv = Read-EnvFile (Join-Path $projectRoot ".env")
$backendEnv = Read-EnvFile (Join-Path $backendDir ".env")
$apiPort = if ($env:PORT) {
    $env:PORT
} elseif ($rootEnv.ContainsKey("PORT")) {
    $rootEnv["PORT"]
} elseif ($backendEnv.ContainsKey("PORT")) {
    $backendEnv["PORT"]
} elseif ($env:SECPROBE_API_PORT) {
    $env:SECPROBE_API_PORT
} elseif ($rootEnv.ContainsKey("SECPROBE_API_PORT")) {
    $rootEnv["SECPROBE_API_PORT"]
} elseif ($env:SCANNER_PORT) {
    $env:SCANNER_PORT
} elseif ($backendEnv.ContainsKey("SCANNER_PORT")) {
    $backendEnv["SCANNER_PORT"]
} else {
    "5001"
}
$apiPort = [int]$apiPort

$python = if ($env:SECPROBE_PYTHON) {
    $env:SECPROBE_PYTHON
} elseif (Test-Path (Join-Path $projectRoot ".venv312\Scripts\python.exe")) {
    Join-Path $projectRoot ".venv312\Scripts\python.exe"
} elseif (Test-Path (Join-Path $projectRoot ".venv\Scripts\python.exe")) {
    Join-Path $projectRoot ".venv\Scripts\python.exe"
} else {
    $pythonPath = $null
    foreach ($version in @("3.12", "3.13", "3.11", "3.10", "3.9", "3.14")) {
        try {
            $candidate = & py "-$version" -c "import sys; print(sys.executable)" 2>$null
            if ($LASTEXITCODE -eq 0 -and $candidate) {
                $pythonPath = ($candidate | Select-Object -Last 1).Trim()
                break
            }
        } catch {
            continue
        }
    }
    if (-not $pythonPath) {
        throw "A supported Python version was not found. Create .venv312 with 'py -3.12 -m venv .venv312' or set SECPROBE_PYTHON."
    }
    $pythonPath
}

function Test-SecProbeHealth([int]$Port) {
    try {
        $health = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 2
        return $health.status -eq "healthy"
    } catch {
        return $false
    }
}

if (-not (Test-SecProbeHealth $apiPort)) {
    $backendProcess = Start-Process `
        -FilePath $python `
        -ArgumentList "api_server.py" `
        -WorkingDirectory $backendDir `
        -PassThru

    $backendReady = $false
    for ($attempt = 0; $attempt -lt 120; $attempt++) {
        Start-Sleep -Milliseconds 500
        if (Test-SecProbeHealth $apiPort) {
            $backendReady = $true
            break
        }
        if ($backendProcess.HasExited) {
            throw "Backend exited during startup (exit code $($backendProcess.ExitCode)). Check its console output."
        }
    }
    if (-not $backendReady) {
        throw "Backend did not become healthy at http://127.0.0.1:$apiPort/health. Check the backend console."
    }
}

$frontendUrl = "http://127.0.0.1:8443/"
try {
    $null = Invoke-WebRequest -Uri $frontendUrl -TimeoutSec 2 -UseBasicParsing
} catch {
    $frontendProcess = Start-Process `
        -FilePath $env:ComSpec `
        -ArgumentList @("/k", "npm run dev -- --host 127.0.0.1") `
        -WorkingDirectory $frontendDir `
        -PassThru

    $frontendReady = $false
    for ($attempt = 0; $attempt -lt 120; $attempt++) {
        Start-Sleep -Milliseconds 500
        try {
            $null = Invoke-WebRequest -Uri $frontendUrl -TimeoutSec 2 -UseBasicParsing
            $frontendReady = $true
            break
        } catch {
            if ($frontendProcess.HasExited) {
                throw "Frontend exited during startup (exit code $($frontendProcess.ExitCode)). Check its console output."
            }
        }
    }
    if (-not $frontendReady) {
        throw "Frontend did not become available at $frontendUrl. Check the frontend console."
    }
}

Write-Output "SecProbe A API healthy: http://127.0.0.1:$apiPort/health"
Write-Output "SecProbe A frontend ready: $frontendUrl"
