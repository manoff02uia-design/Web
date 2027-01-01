# OSI L3–L7 deployment hardening guide

This directory contains defensive deployment guidance. It does not automatically modify the host firewall.

## Architecture

A web middleware only sees traffic that has reached the host and been accepted by the HTTP server. It cannot recover bandwidth saturated upstream. Use this order:

1. Provider/CDN DDoS scrubbing and upstream anti-spoofing.
2. Network edge ACL and firewall for L3/L4.
3. Kernel TCP/UDP protections and connection tracking limits.
4. Reverse proxy limits and TLS policy for L4–L7.
5. Application request policy (Antiddos.py) and human/session verification (Check human.py).

## L3 — Network

Configure at the provider or edge firewall:
- Ingress anti-spoofing (BCP 38), source validation, and bogon filtering where appropriate.
- Allow only required destination addresses, protocols, and service ports.
- Drop invalid/malformed traffic and fragments the application does not need, using a policy tested for deployed protocols.
- Monitor packet rate, bit rate, fragment rate, ICMP rate, and drops by interface.
- Keep management access restricted; do not expose database, cache, metrics, or admin ports publicly.

Do not block all ICMP: essential ICMP/ICMPv6 messages support diagnostics and Path MTU Discovery. Apply protocol-aware limits instead.

## L4 — Transport

- Enable provider SYN-flood protection / SYN proxy where available.
- Set per-service connection limits and sensible TCP handshake, idle, and keepalive timeouts at the load balancer/reverse proxy.
- Restrict UDP to ports actually used by the service. DNS, QUIC, VPN, game, SIP, and MQTT need protocol-specific policies.
- Monitor conntrack utilization, SYN backlog, listen drops/overflows, socket states, retransmits, and interface drops.
- Avoid automatic long-term bans based only on socket counts; NAT/shared networks can make legitimate users share one address.

The Python monitor reads host telemetry. It is not a raw-packet inspection engine and cannot fully identify TCP flag floods, fragments, GRE/IPsec, or reflection traffic.

## L5 — Session

- Use cryptographically random session IDs; store sessions server-side where practical.
- Rotate session identifiers after authentication or privilege changes.
- Enforce idle and absolute expiry, revoke on logout, and protect state-changing requests with CSRF controls.
- Bind sessions to IP cautiously: mobile networks and carrier NAT can change addresses. User-Agent binding is a signal, not identity.
- Keep session stores bounded and shared across workers in multi-instance deployments.
- Apply per-account and per-session quotas in addition to per-IP limits.

Check human.py provides challenge/session verification primitives; it does not replace application login authorization, CSRF protection, or a shared production session store.

## L6 — Presentation and TLS

TLS negotiation and cryptographic record processing should be handled by a maintained TLS terminator (CDN, load balancer, or reverse proxy), not reimplemented in application middleware.

- Permit TLS 1.2 and TLS 1.3 only unless a documented compatibility requirement says otherwise.
- Use a maintained, modern cipher configuration from the OS/distribution.
- Renew certificates automatically and monitor expiry.
- Disable obsolete protocol versions and weak cipher suites.
- Set handshake/connection timeouts and connection limits at the TLS terminator.
- Enable HSTS only after confirming HTTPS works for all intended hostnames and subdomains.
- Keep private keys outside the repository with restrictive filesystem permissions.

## L7 — Application

Use Antiddos.py for request-size, header, URL, body-deadline, global/IP/path rate limits, basic WAF checks, and host telemetry. Use Check human.py as an additional challenge layer, not as the sole authorization system.

At the proxy, start with nginx-guard.conf, then tune based on normal peak traffic. Add application-specific quotas for expensive endpoints, database operations, GraphQL query depth/complexity, WebSocket message size/rate, SSE concurrency, and gRPC streams.

## Rollout and validation

1. Back up current proxy and firewall configuration.
2. Apply changes in staging first; keep an existing administrative session open.
3. Start in monitor/log mode where supported, then enable enforcement gradually.
4. Test normal login, uploads, API calls, WebSocket/SSE/gRPC if used, IPv4 and IPv6, and mobile/NAT clients.
5. Monitor false positives, latency, 4xx/5xx rates, conntrack pressure, and edge drops.
6. Keep a rollback path. Do not paste example rules blindly into a production firewall.

## Coverage statement

No single host-side program can guarantee complete L3–L7 DDoS protection. The practical goal is layered mitigation: upstream scrubbing for volumetric traffic, edge/kernel controls for packets and connections, TLS termination for L6, and application controls for L5/L7.
