# ANTEX external deployment - <FILL: engagement>

<div class="meta" markdown="1">
**What this does:** puts ANTEX between <FILL: CDN, proxy or firewall> and <FILL: internet-facing
application>, first in `observe`, and raises the mode in a separate change.
**Before this:** RUNBOOK_INTERNAL passed for the same revision.
**You need:** <FILL: access>, change ticket <FILL: ticket>, on call <FILL: person>, and two people: <FILL: drafter> and <FILL: signer>.
**Console:** `<FILL: console URL>`. **Kill switch:** System > Policy > Kill switch > `off`.
</div>

A normal client always gets the real application. Only clients that behave like an attacker are deceived.

## At a glance

| Phase | What happens | Who | Gate |
|---|---|---|---|
| 0 | Change control and release | operator, change manager | G0 |
| 1 | Deploy and first-run wizard | <FILL: drafter>, <FILL: signer> | G1 |
| 2 | Traffic through the edge in observe | operator | G2, G3 |
| 3 | Benign traffic period | operator | G4 |
| 4 | Deceive, with your test client | <FILL: signer> | G5, G6 |
| 5 | Decoys | operator | G7 |

## Architecture

![Topology](diagrams/d01-topology.png)

## Values you will type

| Where | Field | Value | Why |
|---|---|---|---|
| Wizard | Engagement | <FILL: name> | name in every event |
| Wizard | Owned domains | <FILL: domains> | decoy names stay inside them |
| Wizard | Upstream | <FILL: application URL> | the real application |
| Wizard | Listen | <FILL: listen address> | where the proxy sends traffic |
| Wizard | Trusted proxies | <FILL: proxy address as ANTEX sees it> | real client addresses |
| Wizard | Decoys | <FILL: kinds and ports> | believable for this host |

## Phase 0 - Change control and release {.newpage}

1. Record in the ticket: window <FILL: window>, approvers, roll-back line, on-call person.

2. Tell the monitoring team, partners and contracted testers: <FILL: names and addresses>. Their addresses
go on the allowlist in Phase 1.

### G0 Release and ports

1. <FILL: commands that show the deployed revision, the container engine and free ports>

**Pass condition:** <FILL: revision>, and none of the ports is in use.

**Fail condition:** another revision, or a port in use.

**Failure tolerance:** none; do not continue.

## Phase 1 - Deploy and run the wizard {.newpage}

1. <FILL: deploy command or the deployment MR>

2. Read the setup token on the host: <FILL: command>

3. Open the console and answer the wizard with the values above. It creates two people.

4. <FILL: signer> signs in, opens System > Policy, reads the draft and signs it.

### G1 Control plane

1. Open `<FILL: console URL>/api/health`.

**Pass condition:** `"signed_policy":true` and `"mode":"observe"`; all roles stay healthy for 5 minutes.

**Fail condition:** the wizard comes back, `false`, or a role restarts.

**Failure tolerance:** none. Undo: <FILL: stop command>.

## Phase 2 - Traffic through the edge {.newpage}

1. Restrict the application so that only the edge and the current proxy reach it: <FILL: rule>

2. Move one path or hostname first: <FILL: proxy change, with the old line for the roll-back>

3. After G2 and G3 pass for it, move the rest: <FILL: proxy change>

### G2 The application is unchanged

1. <FILL: list of paths, the slowest page, an upload and a login, direct and through the edge>

**Pass condition:** the same status and content for every row.

**Fail condition:** any difference or timeout.

**Failure tolerance:** 0 differences. Roll back the proxy line.

### G3 The real client address

1. From outside, at <FILL: test client address>, open the application, then send
`curl -H 'x-forwarded-for: 192.0.2.99' <FILL: application URL>`.

2. Open Attackers in the console and show all clients.

**Pass condition:** <FILL: test client address> is listed; `192.0.2.99` is not.

**Fail condition:** the proxy's address or `192.0.2.99` is listed.

**Failure tolerance:** none; fix the proxy header before you go on.

## Phase 3 - Benign traffic {.newpage}

1. Leave ANTEX in `observe` for <FILL: days> days.

### G4 Nobody benign is suspect

1. Open Attackers, filter `suspect` and `confirmed`, and explain every entry.

**Pass condition:** every entry is an attacker or your own test.

**Fail condition:** a monitor, partner, crawler, employee or customer is listed.

**Failure tolerance:** 0. Change the allowlist or threshold, sign again, start the period again.

## Phase 4 - Deceive {.newpage}

This is a change of its own: ticket <FILL: ticket>.

1. <FILL: signer> raises the mode: System > Policy > Kill switch > `deceive`.

### G5 The test client is deceived

1. From <FILL: test client address>: <FILL: sentinel path request, then the planted credential>

**Pass condition:** the client becomes `suspect`, then `confirmed`; the application's own log shows none of
its later requests.

**Fail condition:** it stays `normal`, or the application still sees it.

**Failure tolerance:** none. Set the mode to `observe`.

### G6 The off switch

1. Set the mode to `off` and repeat the last request.

**Pass condition:** the real application answers within 10 seconds.

**Fail condition:** a decoy answer.

**Failure tolerance:** none. Take ANTEX out of the path with the proxy roll-back line.

2. Raise the mode again and release the test client: Attackers > <FILL: test client address> > Release (FP).

## Phase 5 - Decoys {.newpage}

### G7 Every decoy answers

1. From <FILL: test client address>: <FILL: one check per decoy>

**Pass condition:** every enabled decoy answers as listed.

**Fail condition:** a port answers and drops, or refuses.

**Failure tolerance:** 0 of <FILL: number>. Pause the node: Surfaces > Decoys > Pause.

## Phase 6 - Operate {.newpage}

| When | What | Who |
|---|---|---|
| daily | explain new `suspect` and `confirmed` clients | <FILL: person> |
| weekly | review the allowlist and released clients | <FILL: person> |
| monthly | test the off switch (G6), restore a backup in the lab | <FILL: person> |
| every release | G2, G3 and G7 again | <FILL: person> |

## Stop and roll back {.newpage}

1. Set the mode to `off`.

2. Restore the proxy line: <FILL: old line>

3. <FILL: stop command>. Keep the data directory: it holds the accounts, the signed policies and the events.
