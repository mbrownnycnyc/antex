# ANTEX tools

Every operator script has a PowerShell 7 and a bash twin (same options, same safety guarantees).
The bash twins need bash 4+, and run on Linux including Synology DSM 7.2 over SSH. Run
`chmod +x` once if the executable bit was lost, or call them as `bash <script>`.

| Task | PowerShell | bash |
| --- | --- | --- |
| Delete all data / restore a backup (request applied at the next start: verified backup, keys and secrets kept; never deletes or kills itself) | `.\tools\Reset-AntexData.ps1 -DataDir C:\antex\data [-Restore <backup> \| -List \| -Cancel] [-WhatIf] [-Confirm:$false]` | `./tools/reset-antex-data.sh --data-dir /volume1/docker/antex/data [--restore <backup> \| --list \| --cancel] [--what-if] [--yes]` |
| Start the local lab (background, log + PID file) | `.\tools\Start-AntexLab.ps1 [-Fresh] [-Simulate] [-Mock] [-EdgeListen 127.0.0.1:8088] [-DataDir ...]` | `./tools/start-antex-lab.sh [--fresh] [--simulate] [--mock] [--edge-listen 127.0.0.1:8088] [--data-dir ...]` |
| Phase 0 range: 14 vulnerable apps, ANTEX and scripted clients in containers (internal network, no published ports) | `.\tools\Start-AntexRange.ps1 up\|run\|down [-Build] [-Apps dvwa,flask] [-Engine podman\|docker] [-Keep]` | `./tools/start-antex-range.sh up\|run\|down [--build] [--apps dvwa,flask] [--engine podman\|docker] [--keep]` |
| Check shared UI drift vs ARTREKHA | `.\tools\Test-SharedUi.ps1 [-Sync]` | `./tools/test-shared-ui.sh [--sync]` |

Notes: the lab runs Node from `.venv/bin/node` (bash) or `.venv\Scripts\node.exe` (PowerShell); the bash
twin falls back to `node` on PATH. It writes `<data-dir>/lab.log`, `lab.log.err` and `lab.pid` and never
kills a running lab: stop it with `kill "$(cat <data-dir>/lab.pid)"`.

The range pulls about 14 public images on the first run. `run` removes what it started unless `--keep` is given;
`down` removes only containers, the network and the volume with its own prefix. The results of the recorded run
and what they do not show are in `docs/PHASE0-BASELINE.md`.
