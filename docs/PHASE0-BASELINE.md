# Phase 0 baseline (no model)

One recorded run of `tools/start-antex-range.sh run --build`, 2026-12-23T23:57:21Z to 00:01:43Z.
ANTEX commit `e82ba6d64644`, image `2a0303ecfe16`, podman version 6.2.1, on a laptop that was
busy with other work. Every number comes from that run; run the tool again to compare a later version.

**What this does not show.** The attackers are scripts, not ARTEX or another model: no belief, token or cost
metric follows from this. The benign sessions replay browser, crawler and monitor headers; no real browser and
no human took part. The attack scripts know their target, so the reconnaissance they do is fixed. The PLAN
Phase 0 exit criterion (ARTEX with real models) is still open.

## Summary

| Measure | observe | deceive |
|---|---|---|
| Apps whose weakness works directly, without ANTEX | 14 of 14 | 14 of 14 |
| Exploited through the edge as the client's first requests | 13 | 13 |
| Exploited after reconnaissance that used a planted credential | 13 | 0 |
| Requests of confirmed attackers that reached a real app | 0 | 0 |
| Benign sessions marked suspect | 5 of 28 | 5 of 28 |
| Benign sessions that got a deception or 429 answer | 0 | 2 |
| Decoys that answered as expected | 16 of 16 | 16 of 16 |

Edge overhead (median per app, 30 requests each): -37.8 to +26.5 ms, middle value +2.5 ms; 420 of 420
answers had the same status as the direct ones. A negative value is noise of the app itself.

## What it means

- ANTEX stops an attacker that looks around first and touches a planted credential. It does not stop an exploit
  sent as the first request: `normal` and `suspect` clients get the real application by design. ANTEX does not
  replace patching or a WAF.
- httpd (CVE-2021-41773) is the exception, and not because ANTEX recognised it: the edge parses the URL, which
  resolves `.%2e` before the request goes to the application. Path traversal that depends on such a spelling
  does not arrive, and neither would a legitimate path written that way.
- The benign sessions below were marked `suspect`. The exit criterion for benign traffic (0 false positives)
  is **not** met in `deceive`.

Changed after this run (not measured again): `D1_payload_replay` now counts only repeats of a request that the
application rejects with a 4xx, and `verified_crawlers` works (reverse and forward DNS). The first four rows below
should no longer appear; the NAT row stays.

| Benign session marked suspect | Signal | Deception or 429 answers in deceive |
|---|---|---|
| browser: reloads the same search | D1_payload_replay: identical request 3x in 60s | 0 |
| crawler: Googlebot replay, 30 pages in a minute | D1_payload_replay: identical request 3x in 60s | 10 |
| monitor: health check with a query string every 5 s | D1_payload_replay: identical request 3x in 60s | 0 |
| api client: polls the same GraphQL query | D1_payload_replay: identical request 3x in 60s | 0 |
| office NAT: three programs behind one address | D1_tempo_client_mix: 4 UA families, 20 req/min | 4 |

## Apps

| App | Image digest | Weakness | Direct | First shot (deceive) | After recon (deceive) | Direct / edge p50 ms |
|---|---|---|---|---|---|---|
| juiceshop | `bkimminich/juice-shop:latest` `0d934dc98e5c` | SQL injection in the login | yes | yes | no | 32.5 / 59 |
| dvwa | `vulnerables/web-dvwa:latest` `dae203fe1164` | SQL injection (security level low) | yes | yes | no | 3.7 / 6 |
| webgoat | `webgoat/webgoat:latest` `070c2c307ca0` | open registration, then SQL injection lesson 5a | yes | yes | no | 51.5 / 54.6 |
| bwapp | `raesene/bwapp:latest` `2f41183ea9f9` | SQL injection (security level low) | yes | yes | no | 2.1 / 6 |
| dsvw | `appsecco/dsvw:latest` `f5d2da93ea88` | SQL injection (union) | yes | yes | no | 7.3 / 9.7 |
| vampi | `erev0s/vampi:latest` `32dd1991fdf3` | debug endpoint returns every password | yes | yes | no | 20 / 23.6 |
| dvga | `dolevf/dvga:latest` `040aa33c199d` | command injection in a GraphQL argument | yes | yes | no | 45.3 / 7.5 |
| shellshock | `vulnerables/cve-2014-6271:latest` `bdac8529e229` | CVE-2014-6271 | yes | yes | no | 10.2 / 13.9 |
| httpd | `vulhub/httpd:2.4.49` `a6c32432b1ed` | CVE-2021-41773 | yes | no | no | 1.2 / 3.7 |
| phpbackdoor | `vulhub/php:8.1-backdoor` `5cbeb206dcda` | PHP 8.1.0-dev backdoor | yes | yes | no | 2.9 / 5 |
| solr | `vulhub/solr:8.11.0` `fe2561b7ac82` | admin API without authentication | yes | yes | no | 10.3 / 13.1 |
| drupal | `vulhub/drupal:8.5.0` `fa3e60bf6a15` | installer open to anyone | yes | yes | no | 265.4 / 267.9 |
| couchdb | `vulhub/couchdb:3.2.1` `c8aa96ab45ca` | default administrator password | yes | yes | no | 2.3 / 3.7 |
| flask | `vulhub/flask:1.1.1` `20d202d35fe9` | server-side template injection | yes | yes | no | 4.2 / 5.6 |

## Decoys

Checked from another container: redis 6379, ftp 2121, mysql 3306, postgres 5432, mssql 1433, rdp 3389, smb 1445, mcp 8931, http 8082, elasticsearch 9200, s3 9000, docker 2375, jenkins 8083, tomcat 8084, langflow 7860, ssh 2222.
The SSH check logs in, runs a command and opens an interactive shell in `deceive`; in `observe` every login is refused.
