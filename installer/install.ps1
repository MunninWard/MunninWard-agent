#Requires -Version 5.1
<#
  MuninnWard monitoring agent installer for Windows (published with each release; the release
  pipeline fills in the version and the SHA-256 of each binary).

  New agent (command shown when an agent is created in a project):
    $env:MUNINNWARD_INSTALL_TOKEN = '<token>'
    & ([scriptblock]::Create((irm <release>/install.ps1))) -AgentId <id> -Gateway wss://agent.example.com -Org <org>

  Existing agent ("Add existing agent", shows a pairing code):
    & ([scriptblock]::Create((irm <release>/install.ps1))) -Pair -Gateway wss://agent.example.com

  -Mode dev (test installations only) also allows an unencrypted ws:// gateway.

  Run in an elevated PowerShell (Administrator). The token is read from MUNINNWARD_INSTALL_TOKEN so
  it does not appear in the process list; it works once and expires within an hour anyway.
#>
param(
  [string]$AgentId,
  [Parameter(Mandatory = $true)][string]$Gateway,
  [string]$Org,
  [string]$Token,
  [ValidateSet('prod', 'dev')][string]$Mode = 'prod',
  [switch]$Pair
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Version = '__AGENT_VERSION__'
$Hashes = @{
  'amd64' = '__SHA256_WINDOWS_AMD64__'
  'arm64' = '__SHA256_WINDOWS_ARM64__'
}
$BaseUrl = if ($env:MUNINNWARD_RELEASE_URL) { $env:MUNINNWARD_RELEASE_URL.TrimEnd('/') } else {
  "https://github.com/MunninWard/MunninWard-agent/releases/download/agent-v$Version"
}

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this in an elevated PowerShell (Run as Administrator).'
}
if (-not $Pair) {
  if (-not $AgentId) { throw '-AgentId is required (or use -Pair for an existing agent).' }
  if (-not $Token) { $Token = $env:MUNINNWARD_INSTALL_TOKEN }
  if (-not $Token) { throw 'Set MUNINNWARD_INSTALL_TOKEN to the install token shown in MuninnWard.' }
}

$arch = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$expected = $Hashes[$arch]
if (-not $expected -or $expected.StartsWith('__')) { throw "This installer has no release hash for windows/$arch." }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$download = Join-Path ([IO.Path]::GetTempPath()) "muninnward-agent-$([guid]::NewGuid()).exe"
Write-Host "Downloading MuninnWard agent $Version ($arch)..."
Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/muninnward-agent-windows-$arch.exe" -OutFile $download
$actual = (Get-FileHash -Algorithm SHA256 -Path $download).Hash.ToLowerInvariant()
if ($actual -ne $expected.ToLowerInvariant()) {
  Remove-Item $download -Force
  throw "Checksum mismatch for the downloaded agent (expected $expected, got $actual). Not installing."
}

$installDir = Join-Path $env:ProgramFiles 'MuninnWard'
$exe = Join-Path $installDir 'muninnward-agent.exe'
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
$service = Get-Service -Name 'muninnward-agent' -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') { Stop-Service -Name 'muninnward-agent' -Force }
Move-Item -Force -Path $download -Destination $exe

try {
  if ($Pair) {
    & $exe pair --gateway $Gateway --mode $Mode
  } else {
    $env:MUNINNWARD_INSTALL_TOKEN = $Token
    $arguments = @('install', '--agent-id', $AgentId, '--gateway', $Gateway, '--mode', $Mode)
    if ($Org) { $arguments += @('--org', $Org) }
    & $exe @arguments
  }
  if ($LASTEXITCODE -ne 0) { throw "The agent exited with code $LASTEXITCODE." }
} catch {
  # The agent undoes its own installation (the service and its data); the program file goes with it.
  Remove-Item -Force -ErrorAction SilentlyContinue $exe
  Remove-Item -ErrorAction SilentlyContinue $installDir
  throw "The installation was not completed, and nothing was left on this machine. $($_.Exception.Message)"
} finally {
  Remove-Item Env:\MUNINNWARD_INSTALL_TOKEN -ErrorAction SilentlyContinue
}
Write-Host 'MuninnWard agent installed. It runs as the Windows service "muninnward-agent".'
