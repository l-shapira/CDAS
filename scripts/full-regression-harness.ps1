param(
  [string]$RepoRoot = "E:\code-review\cdas",
  [string]$TempRoot = "E:\temp\cdas-regression",
  [switch]$SkipCleanup
)

$ErrorActionPreference = "Continue"
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$reportPath = Join-Path $RepoRoot "regression-report-$stamp.md"
$logPath = Join-Path $RepoRoot "regression-report-$stamp.log"

New-Item -ItemType Directory -Force -Path $TempRoot | Out-Null
$env:CDAS_TEMP_DIR = $TempRoot
$env:CDAS_CACHE_ROOT = Join-Path $TempRoot "cache"
New-Item -ItemType Directory -Force -Path $env:CDAS_CACHE_ROOT | Out-Null

function Write-Log([string]$msg) {
  $line = "[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $msg
  Add-Content -Path $logPath -Value $line -Encoding UTF8
  Write-Output $line
}

function Ensure-DockerReady {
  Write-Log "Checking Docker daemon..."
  docker info *> $null
  if ($LASTEXITCODE -eq 0) {
    Write-Log "Docker daemon is already ready."
    return $true
  }
  $dockerExe = "C:\Program Files\Docker\Docker\Docker Desktop.exe"
  if (Test-Path $dockerExe) {
    Write-Log "Starting Docker Desktop..."
    Start-Process $dockerExe | Out-Null
  }
  for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Seconds 3
    docker info *> $null
    if ($LASTEXITCODE -eq 0) {
      Write-Log "Docker daemon became ready after $(($i + 1) * 3)s."
      return $true
    }
  }
  Write-Log "ERROR: Docker daemon did not become ready within 180s."
  return $false
}

$results = [System.Collections.Generic.List[object]]::new()

function Invoke-Stage([string]$Name, [scriptblock]$Action, [hashtable]$EnvOverrides = @{}) {
  $sw = [System.Diagnostics.Stopwatch]::StartNew()
  Write-Log "=== START: $Name ==="
  $saved = @{}
  foreach ($k in $EnvOverrides.Keys) {
    $saved[$k] = [Environment]::GetEnvironmentVariable($k, "Process")
    [Environment]::SetEnvironmentVariable($k, $EnvOverrides[$k], "Process")
  }
  $exitCode = 0
  try {
    & $Action 2>&1 | Tee-Object -FilePath $logPath -Append | Out-Null
    $exitCode = if ($null -eq $LASTEXITCODE) { 0 } else { $LASTEXITCODE }
  } catch {
    Write-Log "EXCEPTION in ${Name}: $($_.Exception.Message)"
    $exitCode = 1
  } finally {
    foreach ($k in $saved.Keys) {
      [Environment]::SetEnvironmentVariable($k, $saved[$k], "Process")
    }
  }
  $sw.Stop()
  $status = if ($exitCode -eq 0) { "PASS" } else { "FAIL ($exitCode)" }
  Write-Log "=== END: $Name -> $status ($([math]::Round($sw.Elapsed.TotalSeconds, 1))s) ==="
  $results.Add([pscustomobject]@{
    Stage = $Name
    Status = $status
    ExitCode = $exitCode
    DurationSec = [math]::Round($sw.Elapsed.TotalSeconds, 1)
  })
}

Push-Location $RepoRoot
try {
  Write-Log "CDAS Full Regression Harness started at $RepoRoot"
  $dockerOk = Ensure-DockerReady

  Invoke-Stage "1. Typecheck & Build" { npm run typecheck }
  Invoke-Stage "2. DEDE Contract Tests" { npm run test:dede-contract }
  Invoke-Stage "3. Full Non-Integration Vitest Suite" { npx vitest run }

  if ($dockerOk) {
    Invoke-Stage "4a. Docker: Five-Ecosystem Linux + Windows" {
      npx vitest run packages/mcp/test/dede-five-ecosystem-docker.test.ts
    } @{ CDAS_INTEGRATION = "1" }

    Invoke-Stage "4b. Docker: Two-Axis Matrix (6 scenarios)" {
      npx vitest run packages/mcp/test/dede-two-axis-matrix-docker.test.ts
    } @{ CDAS_INTEGRATION = "1" }

    Invoke-Stage "4c. Docker: Python Wheel Matrix" {
      npx vitest run packages/mcp/test/dede-python-wheel-docker.test.ts
    } @{ CDAS_INTEGRATION = "1" }

    Invoke-Stage "4d. Docker: Configured CMake Matrix" {
      npx vitest run packages/mcp/test/dede-configured-cmake-docker.test.ts
    } @{ CDAS_INTEGRATION = "1" }

    $realRepos = @("E:\claude\litex", "E:\atscheck")
    if (Test-Path "E:\temp\cdas-language-samples") {
      Get-ChildItem "E:\temp\cdas-language-samples" -Directory | ForEach-Object {
        $realRepos += $_.FullName
      }
    }
    foreach ($repo in $realRepos) {
      if (Test-Path $repo) {
        $label = "5. Real Repo: $repo"
        Invoke-Stage $label {
          npx vitest run packages/mcp/test/dede-real-repo-docker.test.ts
        } @{ CDAS_INTEGRATION = "1"; CDAS_INTEGRATION_REPO_ROOT = $repo }
      } else {
        Write-Log "Skipping missing repo path: $repo"
      }
    }
  } else {
    $results.Add([pscustomobject]@{
      Stage = "4-5. Docker & Real-Repo Stages"
      Status = "FAIL (Docker unavailable)"
      ExitCode = 1
      DurationSec = 0
    })
  }
} finally {
  Pop-Location
  if (-not $SkipCleanup) {
    Write-Log "Cleaning up temporary directories and Docker build cache..."
    Remove-Item $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item "E:\temp\vitest" -Recurse -Force -ErrorAction SilentlyContinue
    docker container prune -f *> $null
    docker builder prune -f *> $null
  }
}

$passed = ($results | Where-Object { $_.ExitCode -eq 0 }).Count
$failed = ($results | Where-Object { $_.ExitCode -ne 0 }).Count

$md = [System.Collections.Generic.List[string]]::new()
$md.Add("# CDAS Full Regression Report ($stamp)")
$md.Add("")
$md.Add("- **Passed Stages:** $passed")
$md.Add("- **Failed Stages:** $failed")
$md.Add("- **Full Log:** [$logPath]($logPath)")
$md.Add("")
$md.Add("| Stage | Status | Duration (s) |")
$md.Add("|---|---|---|")
foreach ($r in $results) {
  $md.Add("| $($r.Stage) | $($r.Status) | $($r.DurationSec) |")
}
$md | Set-Content -Path $reportPath -Encoding UTF8

Write-Log "Regression report written to $reportPath (Passed: $passed, Failed: $failed)"
if ($failed -gt 0) { exit 1 } else { exit 0 }
