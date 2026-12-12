param(
  [string]$Config,
  [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
  [string[]]$NpmArgs
)
$ErrorActionPreference = 'Stop'

# npm and Node read their caches before package scripts run. Resolve the user's config here, before starting either.
$configPath = $Config
$explicitConfig = -not [string]::IsNullOrWhiteSpace($configPath) -or -not [string]::IsNullOrWhiteSpace($env:CDAS_CONFIG)
if ([string]::IsNullOrWhiteSpace($configPath)) { $configPath = $env:CDAS_CONFIG }
$isPerUserConfig = $false
if ([string]::IsNullOrWhiteSpace($configPath)) {
  $configPath = Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'CDAS\config.json'
  $isPerUserConfig = $true
}
if (-not [IO.Path]::IsPathRooted($configPath)) { throw "CDAS config path must be absolute: $configPath" }
if ($explicitConfig -and -not (Test-Path -LiteralPath $configPath -PathType Leaf)) { throw "Explicit CDAS config does not exist: $configPath" }

$loaded = $null
if (Test-Path -LiteralPath $configPath -PathType Leaf) {
  $loaded = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
  if ($loaded.schema -notin @('cdas.config.v1', 'das.config.v1') -or -not $loaded.memory_dir -or -not [IO.Path]::IsPathRooted([string]$loaded.memory_dir)) {
    throw "CDAS config is invalid: expected schema cdas.config.v1 and an absolute memory_dir in $configPath"
  }
  if ($loaded.temp_dir -and -not [IO.Path]::IsPathRooted([string]$loaded.temp_dir)) { throw "CDAS config temp_dir must be absolute: $($loaded.temp_dir)" }
}
$tempRoot = if ($loaded -and $loaded.temp_dir) { [string]$loaded.temp_dir } else { $env:CDAS_TEMP_DIR }
if ([string]::IsNullOrWhiteSpace($tempRoot)) {
  $tempRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'CDAS\temp'
}
if (-not [IO.Path]::IsPathRooted($tempRoot)) { throw "CDAS temp directory must be absolute: $tempRoot" }
$tempRoot = [IO.Path]::GetFullPath($tempRoot)
New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null
$cacheRoot = if ($loaded -and ($loaded.cache_root -or $loaded.cache_dir)) {
  $configuredCache = if ($loaded.cache_root) { [string]$loaded.cache_root } else { [string]$loaded.cache_dir }
  if ([IO.Path]::IsPathRooted($configuredCache)) { [IO.Path]::GetFullPath($configuredCache) } else { [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $configPath) $configuredCache)) }
} elseif (-not [string]::IsNullOrWhiteSpace($env:CDAS_CACHE_ROOT)) { [IO.Path]::GetFullPath($env:CDAS_CACHE_ROOT) } else { Join-Path $tempRoot 'cache' }
$nodeCache = Join-Path $tempRoot 'node-compile-cache'
$npmCache = Join-Path $tempRoot 'npm-cache'
foreach ($path in @($cacheRoot, $nodeCache, $npmCache)) { New-Item -ItemType Directory -Force -Path $path | Out-Null }

if ((Test-Path -LiteralPath $configPath -PathType Leaf) -or $explicitConfig) { $env:CDAS_CONFIG = [IO.Path]::GetFullPath($configPath) }
$env:CDAS_TEMP_DIR = $tempRoot
$env:CDAS_CACHE_ROOT = $cacheRoot
$env:TEMP = $tempRoot
$env:TMP = $tempRoot
$env:TMPDIR = $tempRoot
$env:NODE_COMPILE_CACHE = $nodeCache
$env:npm_config_cache = $npmCache
$env:NUGET_PACKAGES = Join-Path $cacheRoot 'nuget\packages'
$env:DOTNET_CLI_HOME = Join-Path $cacheRoot 'dotnet-cli'
New-Item -ItemType Directory -Force -Path $env:NUGET_PACKAGES, $env:DOTNET_CLI_HOME | Out-Null

# Native tools use stderr for progress and warnings too. Their exit code decides success.
$ErrorActionPreference = 'Continue'
& npm @NpmArgs
$npmExitCode = $LASTEXITCODE
exit $npmExitCode
