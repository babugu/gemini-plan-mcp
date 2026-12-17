param(
  [Parameter(Mandatory = $false)]
  [string]$Root = "",
  [string]$PublicUrl = "",
  [int]$Port = 0,
  [string]$SshHost = "",
  [switch]$NoTunnel,
  [string]$FocusFile = ""
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$localCfgPath = Join-Path $scriptDir "daemon.local.json"

$localCfg = $null
if (Test-Path $localCfgPath) {
  $localCfg = Get-Content -Encoding UTF8 -Raw $localCfgPath | ConvertFrom-Json
}

if ([string]::IsNullOrWhiteSpace($Root) -and $env:GPM_ROOT) {
  $Root = $env:GPM_ROOT.Trim()
}

if ([string]::IsNullOrWhiteSpace($PublicUrl)) {
  if ($env:GPM_PUBLIC_URL -and $env:GPM_PUBLIC_URL.Trim()) {
    $PublicUrl = $env:GPM_PUBLIC_URL.Trim()
  } elseif ($localCfg -and $localCfg.PSObject.Properties["publicUrl"] -and -not [string]::IsNullOrWhiteSpace([string]$localCfg.publicUrl)) {
    $PublicUrl = ([string]$localCfg.publicUrl).Trim()
  }
}
$PublicUrl = $PublicUrl.TrimEnd("/")

if ($Port -le 0) {
  if ($env:GPM_PORT -and $env:GPM_PORT.Trim()) {
    $Port = [int]$env:GPM_PORT.Trim()
  } elseif ($localCfg -and $localCfg.PSObject.Properties["port"] -and [int]$localCfg.port -gt 0) {
    $Port = [int]$localCfg.port
  } else {
    $Port = 3847
  }
}

if ([string]::IsNullOrWhiteSpace($SshHost)) {
  if ($null -ne $env:GPM_SSH_HOST) {
    $SshHost = $env:GPM_SSH_HOST.Trim()
  } elseif ($localCfg -and $localCfg.PSObject.Properties["sshHost"] -and -not [string]::IsNullOrWhiteSpace([string]$localCfg.sshHost)) {
    $SshHost = ([string]$localCfg.sshHost).Trim()
  }
}

$effectiveNoTunnel = $NoTunnel.IsPresent
if (-not $effectiveNoTunnel) {
  if ($env:GPM_NO_TUNNEL -and $env:GPM_NO_TUNNEL.Trim() -match '^(1|true|yes)$') {
    $effectiveNoTunnel = $true
  } elseif ($localCfg -and $localCfg.PSObject.Properties["noTunnel"] -and [bool]$localCfg.noTunnel) {
    $effectiveNoTunnel = $true
  }
}

if ([string]::IsNullOrWhiteSpace($Root)) {
  throw "Missing -Root <abs-path>. Pass -Root 'C:\Projects\my-app' or set `$env:GPM_ROOT."
}
if ([string]::IsNullOrWhiteSpace($PublicUrl)) {
  throw "Missing -PublicUrl <https://...>. Pass -PublicUrl 'https://plan.example.com', set `$env:GPM_PUBLIC_URL, or create daemon.local.json from daemon.example.json."
}

function Start-SshTunnel {
  return Start-Process -FilePath "ssh.exe" -ArgumentList @(
    "-N",
    "-o", "ExitOnForwardFailure=yes",
    "-o", "ServerAliveInterval=30",
    "-o", "ServerAliveCountMax=3",
    "-R", "127.0.0.1:${Port}:127.0.0.1:${Port}",
    $SshHost
  ) -PassThru -NoNewWindow
}

$tunnel = $null
if (-not $effectiveNoTunnel -and -not [string]::IsNullOrWhiteSpace($SshHost)) {
  Write-Host "[gemini-plan-mcp] Starting SSH reverse tunnel -> $SshHost (127.0.0.1:$Port -> 127.0.0.1:$Port)..." -ForegroundColor Cyan
  $tunnel = Start-SshTunnel
  Start-Sleep -Milliseconds 800
  if ($tunnel.HasExited) {
    throw "SSH reverse tunnel exited prematurely (code $($tunnel.ExitCode))."
  }
  Write-Host "[gemini-plan-mcp] Tunnel active (PID $($tunnel.Id)). Launching MCP server..." -ForegroundColor Green
} else {
  Write-Host "[gemini-plan-mcp] Built-in SSH tunnel skipped (expecting external tunnel such as Cloudflare Tunnel). Launching MCP server..." -ForegroundColor Cyan
}

$nodeArgs = @((Join-Path $scriptDir "src\index.ts"), "--root", $Root, "--public-url", $PublicUrl, "--port", "$Port", "--trust-proxy")
if ($FocusFile.Trim()) {
  $nodeArgs += @("--focus-file", $FocusFile.Trim())
}

$mcp = Start-Process -FilePath "node.exe" -ArgumentList $nodeArgs -PassThru -NoNewWindow

try {
  while (-not $mcp.HasExited) {
    Start-Sleep -Seconds 2
    if ($tunnel -and $tunnel.HasExited -and -not $mcp.HasExited) {
      Write-Host "[gemini-plan-mcp] SSH tunnel dropped (code $($tunnel.ExitCode)); reconnecting in 3s..." -ForegroundColor Yellow
      Start-Sleep -Seconds 3
      $tunnel = Start-SshTunnel
      Start-Sleep -Milliseconds 800
      if (-not $tunnel.HasExited) {
        Write-Host "[gemini-plan-mcp] SSH tunnel reconnected (PID $($tunnel.Id))." -ForegroundColor Green
      }
    }
  }
} finally {
  if ($mcp -and -not $mcp.HasExited) {
    Stop-Process -Id $mcp.Id -Force -ErrorAction SilentlyContinue
  }
  if ($tunnel -and -not $tunnel.HasExited) {
    Write-Host "`n[gemini-plan-mcp] Closing SSH reverse tunnel (PID $($tunnel.Id))..." -ForegroundColor Yellow
    Stop-Process -Id $tunnel.Id -Force -ErrorAction SilentlyContinue
  }
}
