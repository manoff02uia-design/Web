# Edge protection checklist (Cloudflare example)

1. Proxy the site's DNS records through the provider; do not publish the origin address in public DNS.
2. Keep the origin firewall restricted to the provider's current published IP ranges for the required ports. Keep a separate private/admin access path.
3. Enable the provider's managed network-layer and HTTP DDoS protections with their recommended defaults.
4. Start WAF and rate-limit rules in logging mode where possible, review legitimate traffic, then enforce.
5. Apply route-specific limits to login, registration, password reset, search, and expensive API endpoints. Do not apply browser challenges indiscriminately to machine APIs.
6. Use a managed challenge for suspicious browser traffic and Turnstile for sensitive form submissions. Validate Turnstile tokens server-side.
7. Allow verified search crawlers only when the provider positively identifies them; do not rely on User-Agent text.
8. Cache static assets and safe public GET responses. Never cache authenticated or personalized responses as public content.
9. Monitor origin CPU, memory, connection counts, 4xx/5xx rates, cache ratio, challenge rates, and false positives.
10. Keep an incident runbook with provider support contacts and a rollback path for rules that block real users.

Official references:
- https://developers.cloudflare.com/ddos-protection/best-practices/proactive-defense/
- https://developers.cloudflare.com/waf/rate-limiting-rules/best-practices/
- https://developers.cloudflare.com/turnstile/tutorials/integrating-turnstile-waf-and-bot-management/

No application-level code can guarantee a specific requests-per-second capacity. Volumetric capacity depends on the upstream network, provider plan, origin exposure, caching, and application workload.
