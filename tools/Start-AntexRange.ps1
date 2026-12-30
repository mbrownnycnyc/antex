# Bash twin: start-antex-range.sh (same directory).
<#
.SYNOPSIS
  Phase 0 range: vulnerable training apps, ANTEX in front of them (split roles) and scripted clients, all in
  containers on one internal network (no internet access, no published ports).
.DESCRIPTION
  up    start the range and sign its policy
  run   measure edge overhead, benign corpus, scripted attacks and decoys (observe, then deceive), write the
        result to data/range/<time>.json, remove the range
  down  remove the range's own containers, network and volume
  Needs podman or docker, and Node 23.6 or later (.venv, else PATH).
.EXAMPLE
  .\tools\Start-AntexRange.ps1 run -Build
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory, Position = 0)][ValidateSet('up', 'run', 'down')][string]$Command,
  [ValidateSet('podman', 'docker')][string]$Engine,
  [string]$Image,
  [switch]$Build,
  [string[]]$Apps,
  [string]$Out,
  [string]$Prefix,
  [string]$Subnet,
  [switch]$Keep
)
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$nodeExe = Join-Path $repoRoot ($IsWindows ? '.venv/Scripts/node.exe' : '.venv/bin/node')
if (-not (Test-Path $nodeExe)) {
  $found = Get-Command node -ErrorAction SilentlyContinue
  if (-not $found) { throw "node not found: neither $nodeExe nor PATH" }
  $nodeExe = $found.Source
}
$argList = @((Join-Path $repoRoot 'tools/range/range.ts'), $Command)
if ($Engine) { $argList += @('--engine', $Engine) }
if ($Image) { $argList += @('--image', $Image) }
if ($Build) { $argList += '--build' }
if ($Apps) { $argList += @('--apps', ($Apps -join ',')) }
if ($Out) { $argList += @('--out', $Out) }
if ($Prefix) { $argList += @('--prefix', $Prefix) }
if ($Subnet) { $argList += @('--subnet', $Subnet) }
if ($Keep) { $argList += '--keep' }
& $nodeExe @argList
exit $LASTEXITCODE
