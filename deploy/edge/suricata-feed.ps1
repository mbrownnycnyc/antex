# suricata-feed.ps1 -- Tail Suricata's eve.json and POST network-layer signals to ANTEX.
# Requires: Suricata writing eve.json with tls/flow/alert event types.
#
# Usage: $env:ANTEX_URL = 'https://antex:9443'
#        $env:ANTEX_TOKEN = '<ingest-token>'
#        .\suricata-feed.ps1 [-EvePath C:\ProgramData\Suricata\log\eve.json]

[CmdletBinding()]
param(
    [string]$EvePath = 'C:\ProgramData\Suricata\log\eve.json',
    [int]$BatchSize = 50,
    [int]$FlushIntervalSeconds = 5
)
$ErrorActionPreference = 'Stop'

$antexUrl = $env:ANTEX_URL
$antexToken = $env:ANTEX_TOKEN
if (-not $antexUrl) { throw 'Set ANTEX_URL to the control plane address' }
if (-not $antexToken) { throw 'Set ANTEX_TOKEN to the machine ingest token' }

$endpoint = "$antexUrl/api/edge/network-signals"
$authHeader = @{ Authorization = "Bearer $antexToken"; 'Content-Type' = 'application/json' }

# GREASE cipher suite values (decimal) that browsers include but Go does not
$greaseValues = [System.Collections.Generic.HashSet[string]]::new(
    [string[]]@('2570','6682','10794','14906','19018','23130','27242','31354','35466','39578','43690','47802','51914','56026','60138','64250')
)
$sliverJarmPrefixes = @('3fd3fd', '21d21d', '29d29d')
$sliverJarmSuffixes = @('4c1b01')

$signalBatch = [System.Collections.Generic.List[object]]::new()

function Send-Batch {
    if ($signalBatch.Count -eq 0) { return }
    $payload = @{ signals = @($signalBatch) } | ConvertTo-Json -Depth 4 -Compress
    try { Invoke-RestMethod -Uri $endpoint -Method Post -Headers $authHeader -Body $payload | Out-Null }
    catch { Write-Warning "POST failed: $_" }
    $signalBatch.Clear()
}

function Add-Signal ([string]$Client, [string]$Layer, [string]$Signal, [string]$Detail) {
    $signalBatch.Add(@{ client = $Client; layer = $Layer; signal = $Signal; detail = $Detail })
    if ($signalBatch.Count -ge $BatchSize) { Send-Batch }
}

function Test-GoJa3 ([string]$Ja3String) {
    if (-not $Ja3String) { return $false }
    $parts = $Ja3String -split ','
    if ($parts.Count -lt 2) { return $false }
    $cipherList = $parts[1] -split '-'
    foreach ($cipher in $cipherList) { if ($greaseValues.Contains($cipher)) { return $false } }
    return $cipherList.Count -gt 0
}

Write-Host "antex-suricata-feed: tailing $EvePath -> $endpoint"

$lastPos = if (Test-Path $EvePath) { (Get-Item $EvePath).Length } else { 0 }
$lastFlush = [DateTimeOffset]::UtcNow

while ($true) {
    if (-not (Test-Path $EvePath)) { Start-Sleep -Seconds 2; continue }
    $currentLen = (Get-Item $EvePath).Length
    if ($currentLen -lt $lastPos) { $lastPos = 0 }

    if ($currentLen -gt $lastPos) {
        $stream = [System.IO.FileStream]::new($EvePath, 'Open', 'Read', 'ReadWrite')
        try {
            $stream.Seek($lastPos, 'Begin') | Out-Null
            $reader = [System.IO.StreamReader]::new($stream)
            while ($null -ne ($rawLine = $reader.ReadLine())) {
                try { $evt = $rawLine | ConvertFrom-Json } catch { continue }
                $srcIp = $evt.src_ip
                if (-not $srcIp) { continue }

                switch ($evt.event_type) {
                    'tls' {
                        $ja3Str = $evt.tls.ja3.string
                        $ja3Hash = $evt.tls.ja3.hash
                        $ja4 = $evt.tls.ja4
                        $subject = $evt.tls.subject
                        $jarm = $evt.tls.jarm

                        if (Test-GoJa3 $ja3Str) {
                            $ja4Suffix = if ($ja4) { " ja4=$ja4" } else { '' }
                            Add-Signal $srcIp 'tls' 'go_tls_fingerprint' "JA3 no GREASE: $ja3Hash$ja4Suffix"
                        }
                        if ($subject -match 'CN=localhost') {
                            Add-Signal $srcIp 'tls' 'sliver_mtls_cert' "CN=localhost self-signed cert"
                        }
                        if ($jarm) {
                            $jarmMatched = $false
                            foreach ($pfx in $sliverJarmPrefixes) {
                                if ($jarm.StartsWith($pfx)) {
                                    Add-Signal $srcIp 'tls' 'sliver_jarm' "JARM prefix $pfx"
                                    $jarmMatched = $true
                                    break
                                }
                            }
                            if (-not $jarmMatched) {
                                foreach ($sfx in $sliverJarmSuffixes) {
                                    if ($jarm.EndsWith($sfx)) {
                                        Add-Signal $srcIp 'tls' 'sliver_jarm' "JARM suffix $sfx"
                                        break
                                    }
                                }
                            }
                        }
                    }
                    'dns' {
                        $rrname = [string]($evt.dns.rrname ?? '')
                        $rrtype = [string]($evt.dns.rrtype ?? '')
                        if ($rrname -match '\.oast\.(pro|live|site|online|fun|me)$') {
                            Add-Signal $srcIp 'dns' 'interactsh_resolution' "DNS OOB: $rrname"
                        }
                        if ($rrtype -eq 'TXT' -and $rrname) {
                            $leftLabel = ($rrname -split '\.')[0]
                            if ($leftLabel.Length -ge 32 -and $leftLabel -match '^[A-Za-z0-9+/=_-]+$') {
                                Add-Signal $srcIp 'dns' 'dns_c2_txt' "TXT C2 query: $rrname"
                            }
                        }
                    }
                    'smb' {
                        $smbCmd = $evt.smb.command
                        $dialect = $evt.smb.dialect
                        if ($dialect -match 'impacket|python') {
                            Add-Signal $srcIp 'smb' 'python_smb_dialect' "SMB dialect: $dialect"
                        }
                        if ($smbCmd -eq 'SessionSetup' -or $smbCmd -match 'TreeConnect.*ADMIN') {
                            Add-Signal $srcIp 'smb' 'psexec_service' "SMB $smbCmd"
                        }
                    }
                    'krb5' {
                        $errCode = [int]($evt.krb5.error_code ?? 0)
                        $cname = [string]($evt.krb5.cname ?? '')
                        if ($errCode -eq 6 -or $errCode -eq 24) {
                            Add-Signal $srcIp 'krb5' 'krb5_enum_burst' "KRB5 error=$errCode cname=$cname"
                        }
                    }
                    'flow' {
                        $destPort = $evt.dest_port
                        $duration = [double]($evt.flow.age ?? 0)
                        $bytesTo = [long]($evt.flow.bytes_toserver ?? 0)
                        $bytesFrom = [long]($evt.flow.bytes_toclient ?? 0)

                        if ($destPort -eq 7000 -or $destPort -eq 7500) {
                            Add-Signal $srcIp 'tcp' 'frp_default_ports' "port $destPort"
                        }
                        if ($destPort -eq 11601) {
                            Add-Signal $srcIp 'tcp' 'ligolo_default_port' "port $destPort"
                        }
                        if (($destPort -eq 5985 -or $destPort -eq 5986) -and $bytesTo -gt 512) {
                            Add-Signal $srcIp 'tcp' 'winrm_auth_burst' "WinRM flow port=$destPort to=$bytesTo"
                        }
                        if ($duration -gt 300 -and $bytesTo -gt 1024 -and $bytesFrom -gt 1024) {
                            Add-Signal $srcIp 'tcp' 'bidirectional_stream' "duration=${duration}s to=$bytesTo from=$bytesFrom port=$destPort"
                        }
                    }
                }
            }
            $lastPos = $stream.Position
        }
        finally { $stream.Close() }
    }

    $elapsed = ([DateTimeOffset]::UtcNow - $lastFlush).TotalSeconds
    if ($elapsed -ge $FlushIntervalSeconds) {
        Send-Batch
        $lastFlush = [DateTimeOffset]::UtcNow
    }
    Start-Sleep -Milliseconds 500
}
