# Bash twin: test-shared-ui.sh (same directory).
<#
.SYNOPSIS
  Check that the Obsidian Command shared UI (web/src/shared/*) is identical in ANTEX and ARTREKHA,
  and that both consoles define the same design tokens. Exit 1 on any drift.
.EXAMPLE
  .\tools\Test-SharedUi.ps1
  .\tools\Test-SharedUi.ps1 -Sync    # copy ANTEX's shared files over ARTREKHA's, then check
#>
[CmdletBinding()]
param([switch]$Sync)
$ErrorActionPreference = 'Stop'
$antexShared = Join-Path $PSScriptRoot '..\web\src\shared'
$artrekhaRoot = Join-Path $PSScriptRoot '..\..\ARTREKHA'
$artrekhaShared = Join-Path $artrekhaRoot 'web\src\shared'
if (-not (Test-Path $artrekhaShared)) { throw "ARTREKHA shared UI folder not found: $artrekhaShared" }
if ($Sync) { Copy-Item (Join-Path $antexShared '*') $artrekhaShared -Force }

$problems = @()
foreach ($sharedFile in Get-ChildItem $antexShared -File) {
  $otherFile = Join-Path $artrekhaShared $sharedFile.Name
  if (-not (Test-Path $otherFile)) { $problems += "missing in ARTREKHA: $($sharedFile.Name)"; continue }
  if ((Get-FileHash $sharedFile.FullName).Hash -ne (Get-FileHash $otherFile).Hash) { $problems += "differs: $($sharedFile.Name)" }
}

# Both consoles must define every token the shared layer uses.
$sharedCss = Get-Content (Join-Path $antexShared 'shared.css') -Raw
$usedTokens = [regex]::Matches($sharedCss, 'var\((--[a-z0-9-]+)\)') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
$tokenSources = @{
  ANTEX    = Get-Content (Join-Path $PSScriptRoot '..\web\src\styles.css') -Raw
  ARTREKHA = Get-Content (Join-Path $artrekhaRoot 'web\src\styles.css') -Raw
}
foreach ($consoleName in $tokenSources.Keys) {
  foreach ($tokenName in $usedTokens) {
    if ($tokenSources[$consoleName] -notmatch [regex]::Escape("$tokenName`:")) { $problems += "$consoleName does not define $tokenName" }
  }
}

if ($problems.Count) { $problems | ForEach-Object { Write-Host "DRIFT: $_" }; exit 1 }
Write-Host "Shared UI identical in ANTEX and ARTREKHA; $($usedTokens.Count) tokens defined in both."
