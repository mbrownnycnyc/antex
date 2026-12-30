"""Build the as-built ANTEX architecture diagrams (HTML + inline SVG).

Run:  python -I build_diagrams.py     (from this folder; writes the .html files next to it)

Regenerates antex-architecture.html, antex-c4-container.html and antex-c4-component.html from the code as
built (platform/src/main.ts roles, control/server.ts machine routes, edge/edge.ts, deploy/synology).
The other diagrams in this folder (context, client states, flag trail, learning loop, Engage coverage)
were drawn at the planning stage and still hold; see README.md.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I does not add the script folder

from diagramkit import Diagram, build_all  # noqa: E402


def architecture():
    d = Diagram("antex-architecture", "ANTEX: how requests, events and policy flow between control, edge, engine and decoys",
                "One image runs four roles. Clients reach the edge, which proxies normal and suspect clients to the real application and sends confirmed attackers to the engine. The edge, engine and decoys post events to the control plane; the edge pulls signed policy from it every two seconds.",
                "Architecture - ANTEX (as built)", 1160, 560)
    d.vy = 40
    d.zone(216, 56, 736, 256, "ONE IMAGE, FOUR ROLES")
    d.node(40, 232, 112, 64, "Client", "any requester", "EXT", "ext")
    d.node(232, 72, 704, 64, "antex-control", "hub, signed policy, console, API", "CTRL", "sec", "profiles, canaries, respond hooks, learner")
    d.node(232, 232, 160, 64, "antex-edge", "classify, route", "EDGE", "focal", "breadcrumbs, 429 shaping")
    d.node(504, 232, 160, 64, "antex-engine", "shadow data plane", "ENGINE", "sec", "tarpit, drip, shell")
    d.node(776, 232, 160, 64, "antex-decoys", "redis ftp ssh mcp", "DECOY", "node", "banner + canary hits")
    d.node(232, 392, 160, 64, "Real application", "normal + suspect", "ORIGIN", "ext")
    d.node(504, 392, 160, 64, "/data volume", "secrets, keys, state", "VOL", "node", "control rw, others ro")
    d.node(776, 392, 160, 64, "Attacker", "hits decoy ports", "EXT", "ext")
    d.node(1000, 72, 112, 64, "Operators", "console, approver", "EXT", "ext")
    d.node(1000, 232, 112, 64, "SIEM + hooks", "ECS export", "EXT", "ext", "IdP / WAF calls")
    d.arrow([(152, 264), (232, 264)], "REQUESTS")
    d.arrow([(392, 264), (504, 264)], "CONFIRMED", kind="accent")
    d.arrow([(312, 296), (312, 392)], "NORMAL + SUSPECT")
    d.arrow([(584, 296), (584, 392)], "READS CONFIG", dashed=True)
    d.arrow([(288, 232), (288, 136)], "EVENTS", side="after")
    d.arrow([(344, 136), (344, 232)], "POLICY SYNC")
    d.arrow([(584, 232), (584, 136)], "EVENTS", side="after")
    d.arrow([(856, 232), (856, 136)], "EVENTS, CANARY HITS", side="after")
    d.arrow([(856, 392), (856, 296)], "DECOY PORTS")
    d.arrow([(1000, 104), (936, 104)], "CONSOLE")
    d.arrow([(936, 120), (968, 120), (968, 264), (1000, 264)], "ECS, HOOKS", seg=1)
    d.legend(520, [("focal", "classification point"), ("accent-line", "confirmed attacker path"), ("sec", "authority or isolated shadow"), ("node", "role or volume"), ("ext", "outside ANTEX")])
    return d


def container():
    d = Diagram("antex-c4-container", "C4 level 2 - ANTEX containers, as deployed on a Synology NAS",
                "The Container Manager project runs four services from one image: control (console and API on 8950, data read-write), edge (8080, published as 8088), engine (8944, internal) and decoys. Edge, engine and decoys mount the data volume read-only, call control over HTTP with the shared ingest token, and start only after control is healthy.",
                "C4 level 2 - ANTEX (as deployed)", 1160, 560)
    d.vy = 40
    d.zone(216, 56, 736, 256, "CONTAINER MANAGER PROJECT ANTEX")
    d.node(40, 232, 112, 64, "Client", "HTTP :8088", "EXT", "ext")
    d.node(232, 72, 704, 64, "control service", "console, API, accounts, hub; published :8950", "CTRL", "sec", "/data read-write; machine routes need the ingest token")
    d.node(232, 232, 160, 64, "edge service", ":8080 -> :8088", "EDGE", "focal", "/data read-only")
    d.node(504, 232, 160, 64, "engine service", ":8944 internal only", "ENGINE", "sec", "/data read-only")
    d.node(776, 232, 160, 64, "decoys service", ":6379 :2121 :2222 :8931", "DECOY", "node", "/data read-only")
    d.node(232, 392, 160, 64, "Data volume", "/volume1/docker/antex", "NAS", "node", "keys, policy, events")
    d.node(504, 392, 160, 64, "Protected app", "the upstream URL", "EXT", "ext", "on the LAN")
    d.node(776, 392, 160, 64, "Attacker", "decoy ports", "EXT", "ext")
    d.node(1000, 72, 112, 64, "Operator", "browser :8950", "EXT", "ext")
    d.node(1000, 232, 112, 64, "SIEM + hooks", "ECS export", "EXT", "ext", "IdP / WAF calls")
    d.arrow([(152, 264), (232, 264)], "HTTP")
    d.arrow([(392, 264), (504, 264)], "SHADOW", kind="accent")
    d.arrow([(312, 296), (312, 392)], "READ-ONLY MOUNT", dashed=True)
    d.arrow([(392, 280), (448, 280), (448, 424), (504, 424)], "UPSTREAM", seg=1)
    d.arrow([(288, 232), (288, 136)], "INGEST", side="after")
    d.arrow([(344, 136), (344, 232)], "SYNC (GET)")
    d.arrow([(584, 232), (584, 136)], "INGEST", side="before")
    d.arrow([(856, 232), (856, 136)], "INGEST, CANARY", side="after")
    d.arrow([(856, 392), (856, 296)], "DECOY PORTS")
    d.arrow([(1000, 104), (936, 104)], "HTTP")
    d.arrow([(936, 120), (968, 120), (968, 264), (1000, 264)], "ECS, HOOKS", seg=1)
    d.legend(520, [("focal", "classification point"), ("sec", "control or shadow"), ("node", "service or volume"), ("ext", "outside ANTEX"), ("dashed", "read-only config")])
    return d


def component():
    d = Diagram("antex-c4-component", "C4 level 3 - antex-edge components, as built",
                "Inside the edge process: the listener hands each request to the classifier, which holds the one-way client state. Normal clients are proxied to the real application (fail-open). Confirmed clients get the narrative and sponge, or the engine. Policy is verified on every sync before it is used, and state changes leave as events.",
                "C4 level 3 - antex-edge (as built)", 1072, 520)
    d.vy = 56
    d.zone(200, 72, 648, 240, "ANTEX-EDGE PROCESS (ONE PER PROTECTED APP)")
    d.node(40, 88, 112, 64, "Client", "any requester", "EXT", "ext")
    d.node(216, 88, 152, 64, "Listener", "HTTP, trusted XFF", "HTTP", "node", "no TLS or JA4")
    d.node(440, 88, 152, 64, "Classifier", "D1-D4, one-way", "STATE", "focal", "allowlist, variant")
    d.node(664, 88, 152, 64, "Router", "proxy, fail-open", "ROUTE", "node", "breadcrumbs, 429")
    d.node(888, 88, 120, 64, "Real app", "origin", "EXT", "ext")
    d.node(216, 232, 152, 64, "Policy sync", "verify Ed25519", "POLICY", "node", "hash must match")
    d.node(440, 232, 152, 64, "Event emitter", "ECS events", "OBS", "node", "state changes")
    d.node(664, 232, 152, 64, "Narrative", "flag trail, sponge", "SHADOW", "node", "confirmed only")
    d.node(216, 376, 152, 64, "antex-control", "policy, events", "CTRL", "sec")
    d.node(664, 376, 152, 64, "antex-engine", "shadow data plane", "ENGINE", "sec")
    d.arrow([(152, 120), (216, 120)], "HTTP")
    d.arrow([(368, 120), (440, 120)], "REQUEST")
    d.arrow([(592, 120), (664, 120)], "NORMAL")
    d.arrow([(816, 120), (888, 120)], "ORIGIN")
    d.arrow([(292, 232), (292, 184), (480, 184), (480, 152)], "SIGNED POLICY", kind="accent", seg=1)
    d.arrow([(580, 152), (580, 200), (740, 200), (740, 232)], "CONFIRMED", kind="accent", seg=1, side="after")
    d.arrow([(516, 152), (516, 232)], "STATE")
    d.arrow([(740, 296), (740, 376)], "SHADOW REQUEST")
    d.arrow([(292, 376), (292, 296)], "SYNC EVERY 2 S")
    d.arrow([(516, 296), (516, 408), (368, 408)], "EVENTS", seg=1)
    d.legend(480, [("focal", "decides the client state"), ("accent-line", "confirmed attacker path"), ("sec", "other container"), ("node", "component"), ("ext", "outside ANTEX")])
    return d


ALL = (architecture, container, component)

if __name__ == "__main__":
    raise SystemExit(1 if build_all(ALL) else 0)
