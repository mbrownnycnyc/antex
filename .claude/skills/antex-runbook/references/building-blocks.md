# Building blocks

## Always

- Exact values; `<FILL: what>` for an unknown. ASCII only. Code lines of at most 92 characters, single
  spaces, a blank line before every numbered step.
- State the invariants: a normal client always gets the real application; deception is only for
  `suspect` and `confirmed`; two different people draft and sign; one switch (System > Policy > Kill switch, `off`)
  returns everybody to the real application.
- The kill switch is printed on the first page and repeated in every phase that raises risk.
- Everything a step creates has its exact clean-up and a recovery when the clean-up fails.
- Tests use the owner's own test client with a known address. Release it afterwards (Attackers > the
  client > Release (FP)) or give it a new address; the state of a client only goes up by itself.
- Decoy names, addresses and canary domains belong to the owner. No beacons without legal review.
- Secrets are read where they are kept, by the owner. The runbook names the place, never the value.

## Gates

A gate is a `### G<n> <name>` section with exact commands or screens and the three labels.

| Gate | When | Pass condition | Fail condition | Failure tolerance |
|---|---|---|---|---|
| G0 release | before anything | the deployed revision is the one this runbook was written for; `docker version` and free ports checked | another revision, a taken port | none |
| G1 control plane | after the wizard | `/api/health` answers 200 with `signed_policy: true` after the second person signed; no MOCK switch; all roles healthy for 5 minutes | the wizard comes back, `signed_policy: false`, a role restarts | none |
| G2 transparency | `observe`, before traffic moves | every tested path has the same status through the edge and direct; a slow page (longer than <FILL: seconds> s), an upload and a login work | a different status, a timeout, a cut upload | 0 differences |
| G3 client address | `observe` | the console shows the real address of the test client; the same request with a made-up `x-forwarded-for` from outside still shows the real address | the proxy's address, or the made-up one | none: a wrong address means wrong people get deceived |
| G4 benign traffic | `observe`, at least <FILL: days> days of real traffic | no monitor, partner, crawler, employee or customer is `suspect` or `confirmed` | any is | 0; allowlist or change the threshold, sign again, restart the period |
| G5 deception works | `deceive`, own test client | a request to a sentinel path makes the test client `suspect`; the planted credential makes it `confirmed`; it then gets the shadow and the real application's log does not show it | it stays `normal`, or the application still sees it | none |
| G6 off switch | `deceive` | after `off` the test client gets the real application within 10 s | it still gets deception | none: do not go on |
| G7 decoys | when decoys are enabled | each decoy port answers from the test client; SSH reaches a shell in `deceive` and refuses every login in `observe`; the shell answers `id` | a port that answers and drops, `connection refused` on an enabled port | 0 of <FILL: decoys> |

## Limits to check for the application (edge)

Check these against the deployed revision; write the result into the runbook, do not assume.

| Limit | Why it matters | Block |
|---|---|---|
| Origin timeout | long reports and long polling end early | G2 uses the slowest real page |
| `x-forwarded-for` | the edge trusts it only from listed proxies; the proxy must **replace** the header, not append | proxy block below, G3 |
| Repeated identical requests | three equal requests with a query or body in a minute mark a client `suspect` | allowlist monitors and polling API clients before `deceive` |
| Request rate | a page with very many assets, or many people behind one address, can look like a scanner | thresholds in the policy, G4 |
| Bodies with code or SQL | editors, ticket systems and wikis can match attack signatures | G4 with real content; keep such an application in `observe` if it cannot pass |
| WebSockets | not proxied by the edge | route the WebSocket path past ANTEX at the proxy |
| Release | an approver releases a client with the allowlist, which exempts that address from then on | write down who reviews the list and when |

## Proxy blocks (adapt, then test with G3)

nginx:

```nginx
location / {
 proxy_pass http://<FILL: edge address>:8080;
 proxy_set_header Host $host;
 proxy_set_header X-Forwarded-For $remote_addr;
}
```

HAProxy:

```haproxy
backend antex
 http-request set-header X-Forwarded-For %[src]
 server edge <FILL: edge address>:8080 check
```

Behind a CDN, use the CDN's own client address header for the value and accept connections only from the
CDN's published ranges. The roll-back is the previous `proxy_pass` or `server` line; print both.

## Firewall

| From | To | Port | Why |
|---|---|---|---|
| proxy | edge | 8080 | protected traffic |
| everyone the decoys are for | decoys | decoy ports | attackers; never from the management network by accident |
| management network | control | 8950 | console |
| edge, engine, decoys | control | 8950 | policy and events |
| edge, decoys | engine | 8944 | answers for attackers; reachable for nobody else |
| edge | application | <FILL: port> | the origin accepts only the edge and the proxy |

Outbound from ANTEX: nothing, except the optional LLM endpoint, SIEM and sandbox.

## Change control (external)

- The change ticket has the window, the two approvers, the roll-back line and the on-call person.
- Move traffic in steps: one path or one hostname first, then the rest.
- Raise the mode in a separate change, after G4.
- Tell the monitoring team and contracted testers before the change.

## Facts to get right

- The wizard drafts in `observe`. Nothing deceives until a second person signs and the mode is raised.
- `engine.json` is watched: a valid change applies without a restart, an invalid one is logged and ignored.
  A new listen address still needs a restart.
- `ANTEX_SANDBOX_URL` or `ANTEX_SANDBOX_SPOOL` hands captured uploads to the owner's own sandbox. Off by
  default; ANTEX never runs an upload.
- An `http://` console URL does not work for the other roles once the console serves https. Use the
  https URL and give the roles the certificate with `NODE_EXTRA_CA_CERTS`.
