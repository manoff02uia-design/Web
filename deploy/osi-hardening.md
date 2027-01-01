# OSI L3–L7 defensive hardening guide

This guide describes defensive configuration areas. It is not a packet-filter
implementation and does not guarantee protection against every attack.

## L3 — Network

- Use a provider/CDN with upstream DDoS scrubbing for volumetric traffic.
- Ask the network provider to apply anti-spoofing and edge ACL controls.
- Expose only required public services.
- Monitor interface utilization, packet drops and provider alerts.
- Do not block all ICMP indiscriminately; essential network diagnostics and
  Path MTU Discovery may depend on ICMP/ICMPv6.

## L4 — Transport

- Enable supported SYN protection and connection tracking safeguards.
- Apply conservative connection and new-connection limits at the edge.
- Restrict UDP to services and source ranges that are actually required.
- Keep kernel, firewall and network equipment updated.
- Monitor connection states, listen queue drops and conntrack capacity.
- Large floods require upstream filtering; application middleware cannot
  recover bandwidth already saturated before traffic reaches the host.

## L5 — Session

- Use short-lived sessions appropriate to the application.
- Rotate session identifiers after authentication or privilege changes.
- Enforce server-side expiration and revoke sessions on logout.
- Keep session storage bounded and use a shared store for multi-node systems.
- Avoid treating IP address or browser fingerprint as sole proof of identity.

## L6 — Presentation and TLS

- Terminate TLS at a maintained reverse proxy or managed edge.
- Use currently supported TLS versions and modern cipher configuration.
- Renew certificates and protect private keys.
- Apply handshake/connection limits at the TLS terminator.
- Avoid logging cookies, authorization headers or secrets.

## L7 — Application

- Set request, header, URL and body-size limits.
- Apply endpoint-specific rate limits and concurrency limits.
- Use strict input validation and parameterized database queries.
- Limit GraphQL depth/complexity and WebSocket message size where applicable.
- Set read, write and idle timeouts for slow clients.
- Use CAPTCHA or proof-of-work as supplemental signals, not as the only
  decision for identifying a human.
- Log decisions and monitor false positives before enabling aggressive blocks.

## Rollout checklist

1. Record the current configuration and prepare rollback.
2. Deploy to staging and test normal user journeys.
3. Start with monitoring/audit mode where available.
4. Tune thresholds using real traffic and false-positive reports.
5. Apply changes gradually and keep an administrator recovery path.
6. Re-test after changing CDN, proxy, application or firewall settings.

## Scope

These controls complement, but do not replace, upstream DDoS mitigation.
DNS, SIP, MQTT, VPN, game UDP and other non-HTTP services need protection
at their own gateways or service endpoints.
