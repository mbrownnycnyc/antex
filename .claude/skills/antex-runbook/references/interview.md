# Interview

Discover first (`discovery.md`) and skip what is answered. At most four `AskUserQuestion` rounds:

1. **Goal and place.** Internal lab, internet-facing application, or both? Which applications does ANTEX
   stand in front of, or is it decoy-only? Where does it run (host, container engine)?
2. **Traffic path.** What is in front today (firewall, reverse proxy, CDN), who terminates TLS, and which
   address does that proxy have as ANTEX sees it (it becomes the only trusted `x-forwarded-for` source)?
   Does the application use WebSockets, long polling, uploads larger than 16 MiB, or bodies that contain
   code or SQL on purpose?
3. **Clients that must never be deceived.** Monitors, partners, API clients, crawlers, office NAT
   addresses, contracted testers. Which of them send the same request again and again?
4. **Decoys and people.** Which services would be believable on this host, on which ports? Who drafts
   the policy and who, a different person, signs it? Who may raise the mode, and who is on call?

Then one message with the values that are still missing: owned domains, listen addresses, ports, retention,
SIEM target, the optional LLM endpoint for decoys, the optional malware sandbox.

Never ask for a secret value. Ask where it is kept (Vault path, env file), and write that place down.
Never offer a third party's domain or address as a decoy name.
