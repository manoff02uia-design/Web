import asyncio
import ipaddress
import logging
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

log = logging.getLogger("ddos_guard")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)


@dataclass
class DefenseConfig:
    rate_capacity: int = 80
    rate_refill: float = 1.5
    global_capacity: int = 20000
    global_refill: float = 4000.0
    max_ip_concurrent: int = 40
    max_global_concurrent: int = 4000
    ban_threshold: int = 12
    ban_window_ns: int = 60_000_000_000
    ban_duration_ns: int = 3_600_000_000_000
    max_body: int = 2 * 1024 * 1024
    max_url: int = 4096
    max_headers: int = 16384
    max_single_header: int = 8192
    slow_timeout: float = 10.0
    waf_enabled: bool = True
    trust_xff: bool = False
    trusted_ips: frozenset = field(default_factory=lambda: frozenset({"127.0.0.1", "::1"}))
    allowed_methods: frozenset = field(
        default_factory=lambda: frozenset({"GET", "POST", "HEAD", "OPTIONS"})
    )
    honeypot_paths: tuple = (
        "/wp-admin", "/wp-login.php", "/phpmyadmin", "/xmlrpc.php",
        "/.env", "/.git/config", "/admin.php", "/config.php", "/shell.php",
    )

    def __post_init__(self):
        if self.rate_capacity < 1 or self.rate_refill <= 0:
            raise ValueError("rate invalid")
        if self.global_capacity < 1 or self.global_refill <= 0:
            raise ValueError("global rate invalid")
        if not (1 <= self.max_ip_concurrent <= self.max_global_concurrent):
            raise ValueError("concurrency invalid")
        if self.ban_threshold < 2:
            raise ValueError("ban_threshold >= 2")
        if self.ban_window_ns < 1_000_000_000:
            raise ValueError("ban_window >= 1s")
        if self.ban_duration_ns < self.ban_window_ns:
            raise ValueError("ban_duration >= ban_window")
        if self.max_body < 1024:
            raise ValueError("max_body >= 1KB")
        if self.max_url < 256:
            raise ValueError("max_url >= 256")
        if self.max_headers < self.max_single_header:
            raise ValueError("max_headers >= max_single_header")
        if self.slow_timeout <= 0:
            raise ValueError("slow_timeout > 0")


def _normalize_ip(ip: str) -> Optional[str]:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return str(addr)


def _find_header(scope: dict, name: bytes) -> Optional[str]:
    for k, v in scope.get("headers") or ():
        if k.lower() == name:
            return v.decode("latin-1", errors="ignore")
    return None


def _extract_ip(scope: dict, trust_xff: bool) -> str:
    if trust_xff:
        xff = _find_header(scope, b"x-forwarded-for")
        if xff:
            ip = _normalize_ip(xff.split(",", 1)[0].strip())
            if ip:
                return ip
        cf = _find_header(scope, b"cf-connecting-ip")
        if cf:
            ip = _normalize_ip(cf)
            if ip:
                return ip
        real = _find_header(scope, b"x-real-ip")
        if real:
            ip = _normalize_ip(real)
            if ip:
                return ip
    c = scope.get("client")
    if c and c[0]:
        ip = _normalize_ip(c[0])
        if ip:
            return ip
    return "0.0.0.0"


class TokenBucket:
    __slots__ = ("cap", "refill", "buckets")

    def __init__(self, cap: float, refill: float):
        self.cap = float(cap)
        self.refill = float(refill)
        self.buckets: dict[str, list] = {}

    def consume(self, key: str, cost: float = 1.0) -> bool:
        now = time.monotonic_ns()
        b = self.buckets.get(key)
        if b is None:
            self.buckets[key] = [self.cap - cost, now]
            return self.cap >= cost
        tokens, last = b
        dt = (now - last) / 1_000_000_000.0
        if dt > 0:
            tokens = min(self.cap, tokens + dt * self.refill)
            b[1] = now
        if tokens >= cost:
            b[0] = tokens - cost
            return True
        b[0] = tokens
        return False

    def gc(self, stale_ns: int = 300_000_000_000):
        now = time.monotonic_ns()
        for k in list(self.buckets):
            if now - self.buckets[k][1] > stale_ns:
                self.buckets.pop(k, None)


class AutoBanner:
    __slots__ = ("threshold", "window_ns", "duration_ns", "events", "bans")

    def __init__(self, threshold: int, window_ns: int, duration_ns: int):
        self.threshold = threshold
        self.window_ns = window_ns
        self.duration_ns = duration_ns
        self.events: dict[str, deque] = {}
        self.bans: dict[str, int] = {}

    def is_banned(self, ip: str) -> bool:
        now = time.monotonic_ns()
        until = self.bans.get(ip)
        if until is None:
            return False
        if until <= now:
            self.bans.pop(ip, None)
            return False
        return True

    def hit(self, ip: str) -> bool:
        now = time.monotonic_ns()
        q = self.events.get(ip)
        if q is None:
            q = deque()
            self.events[ip] = q
        while q and now - q[0] > self.window_ns:
            q.popleft()
        q.append(now)
        if len(q) >= self.threshold:
            self.bans[ip] = now + self.duration_ns
            q.clear()
            return True
        return False

    def ban(self, ip: str, duration_ns: Optional[int] = None):
        self.bans[ip] = time.monotonic_ns() + (duration_ns or self.duration_ns)

    def gc(self):
        now = time.monotonic_ns()
        for ip in list(self.bans):
            if self.bans[ip] <= now:
                self.bans.pop(ip, None)
        for ip in list(self.events):
            q = self.events[ip]
            while q and now - q[0] > self.window_ns:
                q.popleft()
            if not q:
                self.events.pop(ip, None)


FAST_TRIGGER_STR = ("'", '"', "<", ">", "..", ";", "$", "`",
                    "%2e", "%25", "union", "script", "javascript")
BAD_UA = ("sqlmap", "nikto", "nmap", "masscan", "acunetix", "nessus",
          "openvas", "w3af", "dirbuster", "gobuster", "hydra", "zgrab")

WAF_COMPILED = (
    ("sqli", re.compile(
        r"(?i)\bunion\b\s+(?:all\s+)?\bselect\b|"
        r"\bor\b\s+\d+\s*=\s*\d+|"
        r"'\s*or\s*'1'\s*=\s*'1|"
        r"\bdrop\b\s+\btable\b|"
        r"\bsleep\s*\(\s*\d+|"
        r"\bbenchmark\s*\(|"
        r";\s*--"
    )),
    ("xss", re.compile(
        r"(?i)<\s*script\b|javascript\s*:|<\s*iframe\b|\bon\w+\s*=\s*['\"]"
    )),
    ("traversal", re.compile(r"(?i)\.\./|\.\.\\|%2e%2e|%252e%252e")),
    ("cmdi", re.compile(
        r"(?i);\s*(?:cat|ls|id|whoami|wget|curl|nc|bash)\b|"
        r"\$\([^)]{1,200}\)|`[^`]{1,200}`"
    )),
    ("ssrf", re.compile(r"(?i)\bfile://|\bgopher://|\bdict://|169\.254\.169\.254")),
)

WAF_INPUT_CAP = 8192


def waf_scan(path: str, query: str, ua: str, body_head: str) -> Optional[str]:
    if not ua or len(ua) > 512:
        return "bad-ua"
    ual = ua.lower()
    for b in BAD_UA:
        if b in ual:
            return "scanner-ua"
    combined = (path + " " + query)[:WAF_INPUT_CAP]
    if any(t in combined for t in FAST_TRIGGER_STR):
        for cat, rx in WAF_COMPILED:
            if rx.search(combined):
                return cat
    if body_head:
        bh = body_head[:WAF_INPUT_CAP]
        if any(t in bh for t in FAST_TRIGGER_STR):
            for cat, rx in WAF_COMPILED:
                if rx.search(bh):
                    return "body-" + cat
    return None


class AntiDDoSMiddleware:
    def __init__(self, app, config: Optional[DefenseConfig] = None):
        self.app = app
        self.cfg = config or DefenseConfig()
        self.ip_rate = TokenBucket(self.cfg.rate_capacity, self.cfg.rate_refill)
        self.global_rate = TokenBucket(self.cfg.global_capacity, self.cfg.global_refill)
        self.banner = AutoBanner(
            self.cfg.ban_threshold, self.cfg.ban_window_ns, self.cfg.ban_duration_ns
        )
        self.global_sem = asyncio.Semaphore(self.cfg.max_global_concurrent)
        self.ip_sems: dict[str, asyncio.Semaphore] = {}
        self._last_gc_ns = time.monotonic_ns()
        self.stats = {"total": 0, "blocked": 0, "waf": 0,
                      "ratelimit": 0, "banned": 0, "too_many_conn": 0}

    def _gc(self):
        now = time.monotonic_ns()
        if now - self._last_gc_ns < 120_000_000_000:
            return
        self._last_gc_ns = now
        self.ip_rate.gc()
        self.global_rate.gc()
        self.banner.gc()
        for ip in list(self.ip_sems):
            sem = self.ip_sems[ip]
            if sem._value >= self.cfg.max_ip_concurrent:
                self.ip_sems.pop(ip, None)

    async def _deny(self, send, status: int, reason: str, extra=None):
        try:
            body = f'{{"error":"{reason}","status":{status}}}'.encode()
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"x-content-type-options", b"nosniff"),
                (b"x-guard-reason", reason.encode("ascii", errors="ignore")),
            ]
            if extra:
                for k, v in extra.items():
                    headers.append((k.lower().encode("ascii"), str(v).encode("latin-1")))
            await send({"type": "http.response.start", "status": status,
                        "headers": headers})
            await send({"type": "http.response.body", "body": body})
        except Exception as e:
            log.warning("_deny send failed: %s", e)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        self._gc()
        self.stats["total"] += 1

        path = scope.get("path", "/")
        method = scope.get("method", "GET")

        if path == "/__guard/health":
            body = b'{"ok":true,"guard":"python"}'
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})
            return

        ip = _extract_ip(scope, self.cfg.trust_xff)
        trusted = ip in self.cfg.trusted_ips

        if method not in self.cfg.allowed_methods:
            if not trusted:
                self.banner.hit(ip)
            self.stats["blocked"] += 1
            await self._deny(send, 405, "method-not-allowed")
            return

        if not trusted and self.banner.is_banned(ip):
            self.stats["blocked"] += 1
            self.stats["banned"] += 1
            await self._deny(send, 451, "banned")
            return

        raw_path = scope.get("raw_path") or path.encode("latin-1", errors="ignore")
        qs_bytes = scope.get("query_string") or b""
        if len(raw_path) + len(qs_bytes) > self.cfg.max_url:
            if not trusted:
                self.banner.hit(ip)
            self.stats["blocked"] += 1
            await self._deny(send, 414, "url-too-long")
            return

        headers_info = {}
        header_total = 0
        oversized_header = False
        for k, v in scope.get("headers") or ():
            header_total += len(k) + len(v) + 2
            if len(v) > self.cfg.max_single_header:
                oversized_header = True
                break
            lk = k.lower()
            if lk == b"user-agent" and b"ua" not in headers_info:
                headers_info[b"ua"] = v.decode("latin-1", errors="ignore")
            elif lk == b"content-type" and b"ct" not in headers_info:
                headers_info[b"ct"] = v.decode("latin-1", errors="ignore")
            elif lk == b"content-length" and b"cl" not in headers_info:
                headers_info[b"cl"] = v.decode("latin-1", errors="ignore")
            elif lk == b"accept" and b"accept" not in headers_info:
                headers_info[b"accept"] = v.decode("latin-1", errors="ignore")

        if oversized_header or header_total > self.cfg.max_headers:
            if not trusted:
                self.banner.hit(ip)
            self.stats["blocked"] += 1
            await self._deny(send, 431, "header-too-large")
            return

        if any(path.startswith(p) for p in self.cfg.honeypot_paths):
            if not trusted:
                self.banner.ban(ip)
            self.stats["blocked"] += 1
            self.stats["waf"] += 1
            log.warning("🍯 honeypot ip=%s path=%s", ip, path)
            await self._deny(send, 403, "honeypot")
            return

        cl_s = headers_info.get(b"cl", "")
        if cl_s and cl_s.isascii() and cl_s.isdigit():
            if int(cl_s) > self.cfg.max_body:
                if not trusted:
                    self.banner.hit(ip)
                self.stats["blocked"] += 1
                await self._deny(send, 413, "body-too-large")
                return

        query = qs_bytes.decode("latin-1", errors="ignore")
        if self.cfg.waf_enabled and not trusted:
            hit = waf_scan(path, query, headers_info.get(b"ua", ""), "")
            if hit:
                self.banner.hit(ip)
                self.stats["blocked"] += 1
                self.stats["waf"] += 1
                log.warning("🚫 waf=%s ip=%s path=%s", hit, ip, path)
                await self._deny(send, 403, f"waf-{hit}")
                return

        if not trusted:
            if not self.global_rate.consume("__global__"):
                self.stats["blocked"] += 1
                self.stats["ratelimit"] += 1
                await self._deny(send, 429, "global-rate-limit", {"Retry-After": "2"})
                return
            if not self.ip_rate.consume(ip):
                self.banner.hit(ip)
                self.stats["blocked"] += 1
                self.stats["ratelimit"] += 1
                await self._deny(send, 429, "rate-limit", {"Retry-After": "5"})
                return

        ip_sem = self.ip_sems.get(ip)
        if ip_sem is None:
            ip_sem = asyncio.Semaphore(self.cfg.max_ip_concurrent)
            self.ip_sems[ip] = ip_sem

        if self.global_sem.locked() or ip_sem.locked():
            self.stats["blocked"] += 1
            self.stats["too_many_conn"] += 1
            await self._deny(send, 503, "too-many-connections")
            return

        async with self.global_sem:
            async with ip_sem:
                try:
                    await self._handle_inner(scope, receive, send,
                                             path, query, headers_info,
                                             trusted, ip)
                except Exception as e:
                    log.exception("inner handler error: %s", e)
                    await self._deny(send, 500, "internal-error")

    async def _handle_inner(self, scope, receive, send, path, query,
                            headers_info, trusted, ip):
        method = scope.get("method", "GET")
        if method in ("POST", "PUT", "PATCH") and not trusted:
            chunks = []
            total = 0
            try:
                async def timed_receive():
                    return await asyncio.wait_for(receive(), timeout=self.cfg.slow_timeout)
                while True:
                    msg = await timed_receive()
                    if msg["type"] == "http.request":
                        b = msg.get("body", b"")
                        total += len(b)
                        if total > self.cfg.max_body:
                            raise ValueError("body-too-large")
                        if b:
                            chunks.append(b)
                        if not msg.get("more_body", False):
                            break
                    elif msg["type"] == "http.disconnect":
                        return
                raw_body = b"".join(chunks)
                if self.cfg.waf_enabled:
                    ct = headers_info.get(b"ct", "")
                    if not ct or any(x in ct for x in ("json", "text", "form", "xml")):
                        hit = waf_scan(
                            path, query, headers_info.get(b"ua", ""),
                            raw_body[:WAF_INPUT_CAP].decode("utf-8", errors="ignore"),
                        )
                        if hit:
                            self.banner.hit(ip)
                            self.stats["blocked"] += 1
                            self.stats["waf"] += 1
                            log.warning("🚫 waf-body=%s ip=%s path=%s", hit, ip, path)
                            await self._deny(send, 403, f"waf-{hit}")
                            return
                sent_flag = False

                async def replay():
                    nonlocal sent_flag
                    if not sent_flag:
                        sent_flag = True
                        return {"type": "http.request",
                                "body": raw_body, "more_body": False}
                    return await receive()

                await self.app(scope, replay, send)
            except ValueError:
                if not trusted:
                    self.banner.hit(ip)
                self.stats["blocked"] += 1
                await self._deny(send, 413, "body-too-large")
            except asyncio.TimeoutError:
                if not trusted:
                    self.banner.hit(ip)
                self.stats["blocked"] += 1
                await self._deny(send, 408, "request-timeout")
        else:
            await self.app(scope, receive, send)


if __name__ == "__main__":
    import uvicorn

    async def app(scope, receive, send):
        if scope["type"] == "http":
            body = b'{"ok":true,"guard":"python"}'
            await send({
                "type": "http.response.start", "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            })
            await send({"type": "http.response.body", "body": body})

    cfg = DefenseConfig(
        trust_xff=os.getenv("TRUST_XFF", "false").lower() == "true",
        waf_enabled=os.getenv("WAF_ENABLED", "true").lower() == "true",
        rate_capacity=int(os.getenv("RATE_CAPACITY", "80")),
        rate_refill=float(os.getenv("RATE_REFILL", "1.5")),
        global_capacity=int(os.getenv("GLOBAL_CAPACITY", "20000")),
        global_refill=float(os.getenv("GLOBAL_REFILL", "4000")),
        max_ip_concurrent=int(os.getenv("MAX_IP_CONCURRENT", "40")),
        max_global_concurrent=int(os.getenv("MAX_GLOBAL_CONCURRENT", "4000")),
        ban_threshold=int(os.getenv("BAN_THRESHOLD", "12")),
        ban_window_ns=int(os.getenv("BAN_WINDOW", "60")) * 1_000_000_000,
        ban_duration_ns=int(os.getenv("BAN_DURATION", "3600")) * 1_000_000_000,
        max_body=int(os.getenv("MAX_BODY", str(2 * 1024 * 1024))),
        max_url=int(os.getenv("MAX_URL", "4096")),
        max_headers=int(os.getenv("MAX_HEADERS", "16384")),
        slow_timeout=float(os.getenv("SLOW_TIMEOUT", "10.0")),
    )

    guarded = AntiDDoSMiddleware(app, cfg)
    uvicorn.run(
        guarded,
        host=os.getenv("GUARD_HOST", "0.0.0.0"),
        port=int(os.getenv("GUARD_PORT", "8080")),
        log_level="warning",
    )
