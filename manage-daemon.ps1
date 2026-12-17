param(
  [Parameter(Position = 0)]
  [ValidateSet("install", "start", "stop", "restart", "status", "unlock-auth", "uninstall")]
  [string]$Action = "status",
  [int]$Port = 0,
  [string]$PublicUrl = "",
  [string]$SshHost = "",
  [switch]$NoTunnel,
  [switch]$Direct
)

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$daemonEntry = Join-Path $scriptDir "src\daemon.ts"
$localCfgPath = Join-Path $scriptDir "daemon.local.json"
$stateDir = Join-Path $env:LOCALAPPDATA "gemini-plan-mcp"
$pidFile = Join-Path $stateDir "daemon.pid"
$taskName = "GeminiPlanMCP"
$nodeBin = (Get-Command node.exe).Source
$psExe = (Get-Command powershell.exe).Source

$localCfg = $null
if (Test-Path $localCfgPath) {
  $localCfg = Get-Content -Encoding UTF8 -Raw $localCfgPath | ConvertFrom-Json
}

if ($Port -le 0) {
  if ($env:GPM_PORT -and $env:GPM_PORT.Trim()) {
    $Port = [int]$env:GPM_PORT.Trim()
  } elseif ($localCfg -and $localCfg.PSObject.Properties["port"] -and [int]$localCfg.port -gt 0) {
    $Port = [int]$localCfg.port
  } else {
    $Port = 3847
  }
}

if ([string]::IsNullOrWhiteSpace($PublicUrl)) {
  if ($env:GPM_PUBLIC_URL -and $env:GPM_PUBLIC_URL.Trim()) {
    $PublicUrl = $env:GPM_PUBLIC_URL.Trim()
  } elseif ($localCfg -and $localCfg.PSObject.Properties["publicUrl"] -and -not [string]::IsNullOrWhiteSpace([string]$localCfg.publicUrl)) {
    $PublicUrl = ([string]$localCfg.publicUrl).Trim()
  }
}
$PublicUrl = $PublicUrl.TrimEnd("/")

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

function Assert-PublicUrl {
  if ([string]::IsNullOrWhiteSpace($PublicUrl)) {
    throw "Missing PublicUrl. Pass -PublicUrl 'https://plan.example.com', set `$env:GPM_PUBLIC_URL, or create daemon.local.json from daemon.example.json."
  }
}

function Build-DaemonNodeArgs {
  param([switch]$UnlockAuth)
  $list = @("`"$daemonEntry`"", "--port", "$Port", "--public-url", "`"$PublicUrl`"")
  if (-not [string]::IsNullOrWhiteSpace($SshHost)) {
    $list += @("--ssh-host", "`"$SshHost`"")
  }
  if ($effectiveNoTunnel) {
    $list += "--no-tunnel"
  }
  if ($UnlockAuth) {
    $list += "--unlock-auth"
  }
  return $list
}

function Test-TaskInstalled {
  & schtasks.exe /Query /TN $taskName 2>$null | Out-Null
  return ($LASTEXITCODE -eq 0)
}

function Get-DaemonPid {
  if (-not (Test-Path $pidFile)) { return $null }
  $raw = (Get-Content -Encoding UTF8 $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
  if (-not $raw) { return $null }
  $parsed = 0
  if (-not [int]::TryParse($raw.Trim(), [ref]$parsed)) { return $null }
  $proc = Get-Process -Id $parsed -ErrorAction SilentlyContinue
  if ($proc -and $proc.ProcessName -eq "node") { return $parsed }
  return $null
}

function Stop-DaemonTree {
  if (Test-TaskInstalled) {
    & schtasks.exe /End /TN $taskName 2>$null | Out-Null
  }
  $dpid = Get-DaemonPid
  if ($dpid) {
    $children = Get-CimInstance Win32_Process -Filter "ParentProcessId = $dpid" -ErrorAction SilentlyContinue
    foreach ($c in $children) {
      Stop-Process -Id $c.ProcessId -Force -ErrorAction SilentlyContinue
    }
    Stop-Process -Id $dpid -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 400
    Write-Host "[manage-daemon] Stopped daemon PID $dpid and child tunnel." -ForegroundColor Yellow
  } else {
    Write-Host "[manage-daemon] Daemon is not running." -ForegroundColor Gray
  }
  Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
}

function Start-DaemonDirect {
  Assert-PublicUrl
  $dpid = Get-DaemonPid
  if ($dpid) {
    Write-Host "[manage-daemon] Daemon already running (PID $dpid)." -ForegroundColor Green
    return
  }
  $argsList = Build-DaemonNodeArgs
  $p = Start-Process -FilePath $nodeBin -ArgumentList $argsList -WorkingDirectory $scriptDir -WindowStyle Hidden -PassThru
  if ($Direct) {
    # When invoked by Task Scheduler, keep powershell alive with the daemon or wait for startup
    Start-Sleep -Seconds 2
    $livePid = Get-DaemonPid
    if ($livePid) {
      Wait-Process -Id $livePid -ErrorAction SilentlyContinue
    }
    return
  }
  Start-Sleep -Seconds 2
  $livePid = Get-DaemonPid
  if ($livePid) {
    Write-Host "[manage-daemon] Daemon started in background (PID $livePid)." -ForegroundColor Green
  } else {
    Write-Host "[manage-daemon] Warning: Daemon PID not found after start (spawned $($p.Id)). Check .logs\daemon.log." -ForegroundColor Red
  }
}

function Start-DaemonDetached {
  Assert-PublicUrl
  $dpid = Get-DaemonPid
  if ($dpid) {
    Write-Host "[manage-daemon] Daemon already running (PID $dpid)." -ForegroundColor Green
    return
  }
  if (-not $Direct -and (Test-TaskInstalled)) {
    & schtasks.exe /Run /TN $taskName | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to trigger scheduled task $taskName" }
    for ($i = 0; $i -lt 10; $i++) {
      Start-Sleep -Milliseconds 500
      $livePid = Get-DaemonPid
      if ($livePid) {
        Write-Host "[manage-daemon] Daemon started via Task Scheduler (PID $livePid, fully detached)." -ForegroundColor Green
        return
      }
    }
    Write-Host "[manage-daemon] Warning: Task triggered but daemon PID not ready yet. Check .logs\daemon.log." -ForegroundColor Yellow
    return
  }
  Start-DaemonDirect
}

function Register-DaemonTask {
  Assert-PublicUrl
  $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $escapedScript = [System.Security.SecurityElement]::Escape($PSCommandPath)
  $escapedUrl = [System.Security.SecurityElement]::Escape($PublicUrl)
  $escapedDir = [System.Security.SecurityElement]::Escape($scriptDir)
  $escapedPs = [System.Security.SecurityElement]::Escape($psExe)
  $taskArgs = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$escapedScript`" start -Direct -Port $Port -PublicUrl `"$escapedUrl`""
  if (-not [string]::IsNullOrWhiteSpace($SshHost)) {
    $escapedSsh = [System.Security.SecurityElement]::Escape($SshHost)
    $taskArgs += " -SshHost `"$escapedSsh`""
  }
  if ($effectiveNoTunnel) {
    $taskArgs += " -NoTunnel"
  }

  $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Gemini Web Planning MCP Daemon (127.0.0.1:$Port)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>$currentUser</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>$currentUser</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>5</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$escapedPs</Command>
      <Arguments>$taskArgs</Arguments>
      <WorkingDirectory>$escapedDir</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"@

  $tmpXml = Join-Path $env:TEMP "gemini-plan-mcp-task-$PID.xml"
  try {
    [System.IO.File]::WriteAllText($tmpXml, $xml, [System.Text.Encoding]::Unicode)
    & schtasks.exe /Create /TN $taskName /XML $tmpXml /F | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to register scheduled task $taskName via XML" }
  } finally {
    Remove-Item $tmpXml -Force -ErrorAction SilentlyContinue
  }
}

switch ($Action) {
  "install" {
    Assert-PublicUrl
    Stop-DaemonTree
    Register-DaemonTask
    Write-Host "[manage-daemon] Registered Windows logon task '$taskName' (PT0S unlimited runtime + auto-restart)." -ForegroundColor Cyan
    Start-DaemonDetached
  }
  "start" {
    Start-DaemonDetached
  }
  "stop" {
    Stop-DaemonTree
  }
  "restart" {
    Assert-PublicUrl
    Stop-DaemonTree
    Start-DaemonDetached
  }
  "uninstall" {
    Stop-DaemonTree
    & schtasks.exe /Delete /TN $taskName /F 2>$null | Out-Null
    Write-Host "[manage-daemon] Uninstalled task '$taskName' and stopped daemon." -ForegroundColor Yellow
  }
  "unlock-auth" {
    Assert-PublicUrl
    Stop-DaemonTree
    Write-Host "[manage-daemon] Starting foreground unlocked-auth session (Ctrl+C to exit, then run 'start' to re-lock)..." -ForegroundColor Cyan
    $unlockArgs = @($daemonEntry, "--port", "$Port", "--public-url", $PublicUrl, "--unlock-auth")
    if (-not [string]::IsNullOrWhiteSpace($SshHost)) {
      $unlockArgs += @("--ssh-host", $SshHost)
    }
    if ($effectiveNoTunnel) {
      $unlockArgs += "--no-tunnel"
    }
    & $nodeBin @unlockArgs
  }
  "status" {
    $dpid = Get-DaemonPid
    $tunnel = if ($dpid) { Get-CimInstance Win32_Process -Filter "ParentProcessId = $dpid AND Name = 'ssh.exe'" -ErrorAction SilentlyContinue } else { $null }
    $taskOk = Test-TaskInstalled
    $localHealth = & curl.exe -s --noproxy "*" --max-time 3 "http://127.0.0.1:$Port/healthz" 2>$null
    $pubHealth = if ($PublicUrl) { & curl.exe -s --max-time 6 "$PublicUrl/healthz" 2>$null } else { "" }
    $authCode = if ($PublicUrl) { & curl.exe -s -o NUL -w "%{http_code}" --max-time 6 "$PublicUrl/oauth/authorize" 2>$null } else { "N/A" }

    Write-Host "=== GeminiPlanMCP Status ===" -ForegroundColor Cyan
    Write-Host "  Scheduled Task : $(if ($taskOk) { 'INSTALLED' } else { 'NOT INSTALLED' })"
    Write-Host "  Daemon PID     : $(if ($dpid) { $dpid } else { 'STOPPED' })"
    Write-Host "  SSH Tunnel PID : $(if ($tunnel) { $tunnel.ProcessId } elseif ($effectiveNoTunnel -or -not $SshHost) { 'DISABLED (external tunnel)' } else { 'STOPPED' })"
    Write-Host "  Local /healthz : $(if ($localHealth -match '"ok":true') { 'OK' } else { 'DOWN' })"
    Write-Host "  Public /healthz: $(if (-not $PublicUrl) { 'NOT CONFIGURED' } elseif ($pubHealth -match '"ok":true') { 'OK' } else { 'DOWN' })"
    Write-Host "  OAuth Authorize: HTTP $authCode (403 = locked/safe)"
  }
}
