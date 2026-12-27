# KING CHEATS — Multi-layer Web Protection

This repository contains application-level controls and deployment examples. It does **not** replace upstream DDoS mitigation.

## Components

- `Antiddos.py`: ASGI/L7 and Linux L4 monitoring/ban integration.
- `Check human.py`: browser verification flow (Proof-of-Work + fallback challenge).
- `node/web-guard.ts`: Express middleware with bounded per-client and global token buckets.
- `node/turnstile.ts`: server-side Cloudflare Turnstile verification helper.
- `go/webguard.go`: Go `net/http` middleware with bounded in-memory buckets.
- `go/turnstile.go`: Go server-side Turnstile validation.
- `deploy/nginx-security.conf`: conservative reverse-proxy security defaults.
- `deploy/cloudflare-rules.md`: recommended edge configuration checklist.

## Important limitations

1. The Python, Node, and Go in-memory rate limiters are **per process**. Multiple workers/servers need a shared limiter (for example Redis) or edge rate limiting.
2. Application middleware cannot absorb volumetric traffic that saturates the origin link. Put a reputable CDN/WAF/DDoS service in front, proxy DNS through it, and restrict origin ingress to that provider's published IP ranges.
3. Do not trust `X-Forwarded-For` or `CF-Connecting-IP` unless the direct peer is a configured trusted proxy. Never accept arbitrary client-supplied forwarding headers.
4. Human verification must be validated on the server. A client-side widget or browser fingerprint alone is not proof of humanity.
5. Do not permanently ban solely because a browser score is low; mobile privacy settings, accessibility tools, and unusual browsers can produce false positives.
6. Set HTTPS and `COOKIE_SECURE=true` in production. Use a long random `SECRET_KEY` from a secret manager/environment, never commit it.
7. Tune limits from observed normal traffic and monitor false positives before enforcing strict blocks.

## Python setup

```bash
python -m pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export COOKIE_SECURE=true
```

Keep the origin behind the edge proxy. Configure `L4_TRUSTED_PROXIES` with only the actual proxy CIDRs and set `L4_TRUST_XFF=true` only after confirming the proxy chain.

## Node / Express

Install Express and its type definitions in your application. Mount `createWebGuard()` before application routes and set the JSON parser limit:

```ts
app.use(express.json({ limit: "1mb" }));
app.use(createWebGuard());
```

Configure Express `trust proxy` only for your exact proxy topology. Do not use `app.set("trust proxy", true)` on an origin that is directly reachable.

## Go

Wrap your application handler:

```go
guard := webguard.New()
http.ListenAndServe(":8080", guard.Middleware(mux))
```

The built-in client IP extraction uses the TCP peer address and deliberately does not trust forwarded headers.

## Turnstile

Render the Turnstile widget in the relevant form using its public site key. Send the returned token to your backend and call `verifyTurnstile` / `VerifyTurnstile` with the secret stored server-side. Check the expected hostname and action in your production integration, and reject missing/expired tokens.

## Edge checklist

See [deploy/cloudflare-rules.md](deploy/cloudflare-rules.md). Prefer managed DDoS rules, WAF, rate limiting and managed challenges at the edge. Avoid challenging every request: protect sensitive paths and suspected automation while preserving APIs and verified crawlers.

## No traffic-generation tests

This project intentionally includes no flooder, stress attack, or bypass tooling. Validate controls with unit tests and low-volume tests against systems you own.
