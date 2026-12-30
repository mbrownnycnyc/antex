# Bash twin: start-antex-lab.sh (same directory).
<#
.SYNOPSIS
  Start a local ANTEX lab (role all: control + console, edge, engine, decoys, demo origin), sign the
  lab policy with two different users, and optionally drive simulated traffic through it.
.DESCRIPTION
  Runs Node from the project venv (.venv, Node via nodeenv). Lab accounts are created from the
  passwords given here; they are lab-only. The console is served on http://127.0.0.1:8950.
  Stop the lab with Ctrl+C in its window, or Stop-Process on the PID it prints.
#>
[CmdletBinding()]
param(
  [string]$DataDir = (Join-Path $PSScriptRoot '..\data\lab'),
  [string]$EdgeListen = '127.0.0.1:8088',
  [string]$AdminPassword = 'lab-admin-pass-01',
  [string]$OperatorPassword = 'lab-dana-pass-01',
  [string]$ApproverPassword = 'lab-lee-pass-001',
  [switch]$Fresh,
  [switch]$Simulate,
  [switch]$Mock,     # sets ANTEX_FEATURES=mock: shows "Explore with demo data" on the login card
  [string]$ControlListen = '127.0.0.1:8950',
  [string]$PolicyFile = (Join-Path $PSScriptRoot '..\config\antex.local.yaml'),
  [string]$McpUrl = 'http://127.0.0.1:8931/mcp'
)
$ErrorActionPreference = 'Stop'
$repoRoot = Resolve-Path (Join-Path $PSScriptRoot '..')
$nodeExe = Join-Path $repoRoot '.venv\Scripts\node.exe'
if (-not (Test-Path $nodeExe)) { throw "venv Node not found at $nodeExe. Create it: python -m venv .venv; .venv\Scripts\python -m pip install nodeenv; .venv\Scripts\python -m nodeenv --python-virtualenv --node=26.4.0 --prebuilt" }
if ($Fresh -and (Test-Path $DataDir)) { Remove-Item -Recurse -Force $DataDir }
New-Item -ItemType Directory -Force $DataDir | Out-Null
$DataDir = (Resolve-Path $DataDir).Path
if (-not (Test-Path (Join-Path $repoRoot 'web\dist\index.html'))) { Write-Warning 'Console not built: run npm run build from the venv first (the API still works).' }

$labEnv = @{
  ANTEX_DATA_DIR = $DataDir; ANTEX_TRUST_XFF = '127.0.0.1'; ANTEX_LISTEN_SHOP = $EdgeListen
  ANTEX_BOOTSTRAP_USERS = "admin:admin:$AdminPassword,dana:operator:$OperatorPassword,lee:approver:$ApproverPassword"
  ANTEX_CONTROL_LISTEN = $ControlListen; ANTEX_CONTROL_URL = "http://$ControlListen"
}
foreach ($k in $labEnv.Keys) { Set-Item "env:$k" $labEnv[$k] }
if ($Mock) { $env:ANTEX_FEATURES = 'mock' } else { Remove-Item env:ANTEX_FEATURES -ErrorAction SilentlyContinue }
$logFile = Join-Path $DataDir 'lab.log'
$proc = Start-Process -FilePath $nodeExe -ArgumentList 'platform/src/main.ts', 'all' -WorkingDirectory $repoRoot -RedirectStandardOutput $logFile -RedirectStandardError "$logFile.err" -PassThru -WindowStyle Hidden
Write-Host "ANTEX lab PID $($proc.Id), log $logFile"

$base = "http://$ControlListen"
$ready = $false
for ($i = 0; $i -lt 40 -and -not $ready; $i++) { Start-Sleep -Milliseconds 250; try { Invoke-RestMethod "$base/api/health" | Out-Null; $ready = $true } catch { } }
if (-not $ready) { throw "control plane did not start; see $logFile" }

function Get-AntexSession([string]$userName, [string]$secretText) {
  $webSess = $null
  Invoke-RestMethod -Uri "$base/api/auth/login" -Method Post -ContentType 'application/json' -Body (@{ username = $userName; password = $secretText } | ConvertTo-Json) -SessionVariable webSess | Out-Null
  return $webSess
}
$operatorSess = Get-AntexSession 'dana' $OperatorPassword
$approverSess = Get-AntexSession 'lee' $ApproverPassword
$policyView = Invoke-RestMethod "$base/api/policy" -WebSession $approverSess
if (-not $policyView.active) {
  $policyText = Get-Content $PolicyFile -Raw
  $draftInfo = Invoke-RestMethod "$base/api/policy/drafts" -Method Post -ContentType 'application/json' -Body (@{ text = $policyText } | ConvertTo-Json) -WebSession $operatorSess
  if ($draftInfo.errors.Count) { throw "policy invalid: $($draftInfo.errors -join '; ')" }
  $signInfo = Invoke-RestMethod "$base/api/policy/drafts/$($draftInfo.hash)/sign" -Method Post -ContentType 'application/json' -Body '{}' -WebSession $approverSess
  Write-Host "policy $($draftInfo.hash.Substring(0,12)) drafted by $($signInfo.drafter), signed by $($signInfo.approver)"
}
for ($i = 0; $i -lt 40; $i++) { if (Select-String -Path $logFile -Pattern 'edge\[shop\]' -Quiet) { break }; Start-Sleep -Milliseconds 250 }

if ($Simulate) {
  & $nodeExe (Join-Path $repoRoot 'platform\src\demo\simulate.ts') "http://$EdgeListen" $McpUrl
}
Write-Host "Console: $base  (admin / dana operator / lee approver)"
Write-Host "Edge:    http://$EdgeListen  ->  demo origin http://127.0.0.1:8081"
