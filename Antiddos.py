import asyncio
import base64
import bisect
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.request
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import unquote

log = logging.getLogger("guard.antiddos")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
SENSITIVE_PATHS = (
    "/.env", "/.git", "/.svn", "/.hg", "/wp-admin", "/wp-login.php",
    "/xmlrpc.php", "/phpmyadmin", "/pma", "/adminer", "/actuator",
    "/server-status", "/config.php", "/backup.zip", "/backup.sql",
    "/.DS_Store", "/.htaccess", "/vendor/", "/cgi-bin/",
)
BAD_UA_TOKENS = (
    "sqlmap", "nikto", "masscan", "zgrab", "nuclei", "dirbuster",
    "gobuster", "ffuf", "wpscan", "nmap", "curl/", "python-requests/",
    "go-http-client/", "scrapy", "libwww-perl", "wget/", "httpx",
    "acunetix", "nessus", "openvas", "mj12bot", "ahrefsbot",
)
ALLOWED_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

WAF_PATTERNS = re.compile(
    r"(?:"
    r"\.\./|\.\.\\|%2e%2e"
    r"|(?:\bunion\b.+\bselect\b|\bselect\b.+\bfrom\b.+\binformation_schema\b|\bor\b\s+1\s*=\s*1|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\()"
    r"|(?:<\s*script\b|javascript:|onerror\s*=|onload\s*=)"
    r"|(?:\$\{\s*jndi:|/etc/passwd|/proc/self/environ|cmd\.exe|/bin/sh)"
    r"|(?:\{\{.+\}\}|\{%\s*.+%\})"
    r"|(?:169\.254\.169\.254|file://|gopher://|dict://)"
    r"|(?:;\s*(?:cat|id|whoami|curl|wget|bash|sh|nc|python3?)\b)"
    r")",
    re.IGNORECASE,
)

SECURITY_HEADERS = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
)

def _read_secret(path: str) -> Optional[str]:
    try:
        s = Path(path).read_text(encoding="utf-8").strip()
        if len(s) < 32:
            return None
        try:
            st = os.stat(path)
            if st.st_mode & 0o077:
                log.warning("Secret file %s has loose permissions %o", path, st.st_mode)
        except OSError:
            pass
        return s
    except Exception:
        return None

def _load_or_create_secret() -> str:
    env = os.getenv("SECRET_KEY", "").strip()
    if env:
        if len(env) < 32 or "changeme" in env.lower() or "change_me" in env.lower():
            raise RuntimeError("Invalid SECRET_KEY")
        return env
    path = os.getenv("SECRET_FILE", ".bot_shield_secret")
    s = _read_secret(path)
    if s:
        return s
    try:
        import fcntl
        lock_fd = os.open(path + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            s = _read_secret(path)
            if s:
                return s
            new_secret = secrets.token_urlsafe(48)
            tmp = f"{path}.tmp.{secrets.token_hex(4)}"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(new_secret)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, path)
            return new_secret
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
                os.close(lock_fd)
            except OSError:
                pass
    except Exception:
        pass
    new_secret = secrets.token_urlsafe(48)
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, new_secret.encode("utf-8"))
        finally:
            os.close(fd)
        return new_secret
    except FileExistsError:
        for _ in range(5):
            time.sleep(0.1)
            s = _read_secret(path)
            if s:
                return s
        raise RuntimeError("Secret file exists but unreadable")

def _normalize_ip(ip: str) -> Optional[str]:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip.strip().strip("[]"))
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return str(addr)

def parse_ip_or_cidr(s: str) -> Optional[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    s = s.strip()
    if not s or s.startswith("#"):
        return None
    try:
        if "/" in s:
            return ipaddress.ip_network(s, strict=False)
        addr = ipaddress.ip_address(s)
        bits = 32 if addr.version == 4 else 128
        return ipaddress.ip_network(f"{s}/{bits}", strict=False)
    except ValueError:
        return None

def _parse_networks(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return tuple(n for n in (parse_ip_or_cidr(x) for x in raw.split(",")) if n)

def _ip_in_networks(ip: str, nets) -> bool:
    if not nets:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)

def _same_subnet(ip1: str, ip2: str) -> bool:
    try:
        a1, a2 = ipaddress.ip_address(ip1), ipaddress.ip_address(ip2)
        if a1.version != a2.version:
            return False
        prefix = 24 if a1.version == 4 else 64
        return ipaddress.ip_network(f"{a1}/{prefix}", strict=False) == ipaddress.ip_network(f"{a2}/{prefix}", strict=False)
    except ValueError:
        return False

def _hex_to_ip(hexstr: str, is_v6: bool) -> Optional[str]:
    try:
        if not is_v6:
            if len(hexstr) != 8:
                return None
            return str(ipaddress.IPv4Address(bytes.fromhex(hexstr)[::-1]))
        if len(hexstr) != 32:
            return None
        raw = b"".join(bytes.fromhex(hexstr[i:i + 8])[::-1] for i in range(0, 32, 8))
        addr = ipaddress.IPv6Address(raw)
        return str(addr.ipv4_mapped) if addr.ipv4_mapped else str(addr)
    except Exception:
        return None

def _find_header(scope: dict, name: bytes) -> Optional[str]:
    for k, v in scope.get("headers") or ():
        if k.lower() == name:
            return v.decode("latin-1", errors="ignore")
    return None

def _header_get(scope: dict, name: str, default: str = "") -> str:
    v = _find_header(scope, name.lower().encode("ascii"))
    return v if v is not None else default

def _extract_ip(scope: dict, trust_xff: bool, trusted_proxies=()) -> str:
    peer_ip = "0.0.0.0"
    c = scope.get("client")
    if c and c[0]:
        norm = _normalize_ip(c[0])
        if norm:
            peer_ip = norm
    if trust_xff and trusted_proxies and _ip_in_networks(peer_ip, trusted_proxies):
        xff = _find_header(scope, b"x-forwarded-for")
        if xff:
            chain = [p for p in (_normalize_ip(x) for x in xff.split(",")) if p]
            for ip in reversed(chain):
                if not _ip_in_networks(ip, trusted_proxies):
                    return ip
            if chain:
                return chain[0]
        for hdr in (b"cf-connecting-ip", b"x-real-ip"):
            norm = _normalize_ip(_find_header(scope, hdr) or "")
            if norm:
                return norm
    return peer_ip

def _run_cmd(args: list[str], timeout: float = 5.0) -> tuple[int, str, str]:
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout, text=True)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"
    except FileNotFoundError:
        return -2, "", "not-found"
    except Exception as e:
        return -3, "", str(e)

async def _read_body_limited(receive, max_bytes: int, timeout: float) -> tuple[bytes, Optional[str]]:
    # One deadline for the complete body prevents slow clients resetting the timer.
    chunks = []
    total = 0
    deadline = time.monotonic() + max(0.1, float(timeout))
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return b"", "timeout"
        try:
            msg = await asyncio.wait_for(receive(), timeout=remaining)
        except asyncio.TimeoutError:
            return b"", "timeout"
        if msg.get("type") == "http.disconnect":
            return b"", "disconnect"
        body = msg.get("body", b"")
        if body:
            total += len(body)
            if total > max_bytes:
                return b"", "too-large"
            chunks.append(body)
        if not msg.get("more_body", False):
            break
    return b"".join(chunks), None

def _normalize_path(path: str) -> str:
    p = unquote(unquote(unquote(path)))
    return p.lower()

@dataclass
class L4Config:
    enabled: bool = True
    monitor_interval: float = 2.0
    trust_xff: bool = False
    trusted_proxies: tuple = ()

    max_syn_recv_per_ip: int = 20
    max_established_per_ip: int = 200
    max_time_wait_per_ip: int = 500
    max_close_wait_per_ip: int = 100
    max_fin_wait_per_ip: int = 150
    max_udp_per_ip: int = 300
    max_total_syn_recv: int = 2000
    max_total_established: int = 10000
    max_listen_overflow_delta: int = 100
    max_softnet_drop_delta: int = 500
    max_unique_ports_per_ip: int = 40
    port_scan_window: float = 15.0
    conntrack_warn_ratio: float = 0.85

    http_rate_limit_rps: float = 40.0
    http_rate_burst: int = 80
    http_rate_window: float = 10.0

    ban_threshold: int = 3
    ban_window: int = 60
    ban_duration: int = 3600
    ban_max_entries: int = 20000
    ban_save_debounce: float = 2.0
    escalate_multiplier: float = 1.5
    max_ban_duration: int = 86400

    kernel_ban_enabled: bool = True
    ipset_name: str = "guard_l4"

    trusted_ips: frozenset = field(default_factory=lambda: frozenset({"127.0.0.1", "::1"}))
    trusted_cidrs: tuple = ()
    ban_file: str = ".l4_bans.json"
    audit_log_file: str = ".l4_audit.jsonl"

    cidr_blocklist_file: str = ""
    geo_block_file: str = ""
    tor_block_file: str = ""
    blocklist_reload_interval: float = 15.0

    listen_host: str = "127.0.0.1"
    listen_port: int = 8090

@dataclass
class L7Config:
    enabled: bool = True
    max_body_bytes: int = 2 * 1024 * 1024
    max_headers_count: int = 64
    max_header_value_bytes: int = 8192
    max_url_bytes: int = 2048
    max_query_bytes: int = 1024
    max_query_params: int = 40
    body_read_timeout: float = 8.0

    max_inflight_per_ip: int = 25
    query_bust_window: float = 10.0
    max_unique_queries_per_ip: int = 35
    same_path_rps: float = 15.0
    same_path_burst: int = 30

    under_attack_rps: float = 300.0
    under_attack_window: float = 5.0
    under_attack_cooldown: float = 60.0

    probe_window: float = 30.0
    max_probe_hits: int = 5
    auth_fail_window: float = 60.0
    max_auth_fails: int = 8
    sensitive_rps: float = 5.0
    sensitive_burst: int = 10
    sensitive_prefixes: tuple[str, ...] = ("/login", "/auth", "/api/login", "/api/token")

    block_bad_ua: bool = True
    block_empty_ua: bool = False
    waf_enabled: bool = True
    require_host_header: bool = True
    allowed_hosts: frozenset = field(default_factory=frozenset)
    allow_methods: frozenset = field(default_factory=lambda: frozenset(ALLOWED_METHODS))

class AuditLogger:
    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()

    def write(self, event: str, ip: str, detail: str = "", extra: Optional[dict] = None):
        if not self.path:
            return
        rec = {"ts": int(time.time()), "event": event, "ip": ip, "detail": detail}
        if extra:
            rec.update(extra)
        line = json.dumps(rec, separators=(",", ":")) + "\n"
        with self._lock:
            try:
                p = Path(self.path)
                p.parent.mkdir(parents=True, exist_ok=True)
                with open(p, "a", encoding="utf-8") as f:
                    f.write(line)
            except Exception:
                pass

class MetricsCounter:
    def __init__(self):
        self._lock = threading.Lock()
        self.counters: dict[str, int] = defaultdict(int)

    def inc(self, name: str, delta: int = 1):
        with self._lock:
            self.counters[name] += delta

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self.counters)

    def to_prometheus(self, extra: Optional[dict] = None) -> str:
        lines = []
        with self._lock:
            for k, v in sorted(self.counters.items()):
                lines.append(f"guard_{k} {v}")
        if extra:
            for k, v in sorted(extra.items()):
                if isinstance(v, (int, float)):
                    lines.append(f"guard_l4_{k} {v}")
        return "\n".join(lines) + "\n"

class TokenBucket:
    def __init__(self, cap: float, refill: float, max_keys: int = 100000):
        self.cap = float(cap)
        self.refill = float(refill)
        self.max_keys = max_keys
        self.buckets: dict[str, list] = {}
        self.lock = threading.Lock()

    def consume(self, key: str, cost: float = 1.0) -> bool:
        # Keep attacker-controlled source keys from growing state without bound.
        if not isinstance(key, str) or not key or not (0 < cost <= self.cap):
            return False
        now = time.monotonic_ns()
        with self.lock:
            b = self.buckets.get(key)
            if b is None:
                if len(self.buckets) >= self.max_keys:
                    self._gc_locked(now, stale_ns=120_000_000_000)
                if len(self.buckets) >= self.max_keys:
                    return False
                self.buckets[key] = [self.cap - cost, now]
                return True
            tokens, last = b
            dt = max(0.0, (now - last) / 1_000_000_000.0)
            tokens = min(self.cap, tokens + dt * self.refill)
            b[1] = now
            if tokens >= cost:
                b[0] = tokens - cost
                return True
            b[0] = tokens
            return False

    def _gc_locked(self, now: int, stale_ns: int):
        for k in [k for k, v in self.buckets.items() if now - v[1] > stale_ns]:
            self.buckets.pop(k, None)

    def gc(self, stale_ns: int = 300_000_000_000):
        now = time.monotonic_ns()
        with self.lock:
            self._gc_locked(now, stale_ns)

class SlidingRateLimiter:
    def __init__(self, rps: float, burst: int, window: float = 10.0):
        self.bucket = TokenBucket(cap=burst, refill=rps)
        self.window = max(1.0, window)
        self.rps = max(0.1, rps)

    def allow(self, key: str) -> tuple[bool, int]:
        if self.bucket.consume(key, 1.0):
            return True, 0
        return False, max(1, int(1.0 / self.rps) + 1)

    def gc(self):
        self.bucket.gc()

class PortScanTracker:
    def __init__(self, window: float = 15.0, max_ports: int = 40):
        self.window = window
        self.max_ports = max_ports
        self._lock = threading.Lock()
        self._seen: dict[str, dict[int, float]] = defaultdict(dict)

    def observe(self, ip: str, remote_port: int) -> bool:
        now = time.monotonic()
        cutoff = now - self.window
        with self._lock:
            ports = self._seen[ip]
            for p in [k for k, ts in ports.items() if ts < cutoff]:
                del ports[p]
            ports[remote_port] = now
            if len(ports) > self.max_ports:
                ports.clear()
                return True
        return False

    def gc(self):
        cutoff = time.monotonic() - self.window
        with self._lock:
            for ip in list(self._seen):
                ports = self._seen[ip]
                for p in [k for k, ts in ports.items() if ts < cutoff]:
                    del ports[p]
                if not ports:
                    del self._seen[ip]

class CIDRBlocklist:
    def __init__(self, path: str, reload_interval: float = 15.0):
        self.path = path
        self.reload_interval = max(1.0, reload_interval)
        self._v4_starts: list[int] = []
        self._v4_ends: list[int] = []
        self._v6_starts: list[int] = []
        self._v6_ends: list[int] = []
        self._count: int = 0
        self.mtime: float = 0.0
        self._last_check: float = 0.0
        self._lock = threading.RLock()
        self._load(force=True)

    @staticmethod
    def _build_intervals(nets):
        if not nets:
            return [], []
        collapsed = list(ipaddress.collapse_addresses(nets))
        starts = [int(n.network_address) for n in collapsed]
        ends = [int(n.broadcast_address) for n in collapsed]
        return starts, ends

    def _load(self, force: bool = False):
        if not self.path:
            return
        now = time.monotonic()
        if not force and (now - self._last_check) < self.reload_interval:
            return
        self._last_check = now
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return
        if st.st_mtime == self.mtime:
            return
        v4, v6 = [], []
        try:
            with open(self.path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    net = parse_ip_or_cidr(line)
                    if not net:
                        continue
                    (v4 if isinstance(net, ipaddress.IPv4Network) else v6).append(net)
        except Exception as e:
            log.warning("blocklist read failed %s: %s", self.path, e)
            return
        v4s, v4e = self._build_intervals(v4)
        v6s, v6e = self._build_intervals(v6)
        with self._lock:
            self._v4_starts, self._v4_ends = v4s, v4e
            self._v6_starts, self._v6_ends = v6s, v6e
            self._count = len(v4s) + len(v6s)
            self.mtime = st.st_mtime

    def contains(self, ip: str) -> bool:
        if not self.path:
            return False
        self._load()
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        val = int(addr)
        with self._lock:
            starts = self._v4_starts if addr.version == 4 else self._v6_starts
            ends = self._v4_ends if addr.version == 4 else self._v6_ends
            if not starts:
                return False
            idx = bisect.bisect_right(starts, val) - 1
            return idx >= 0 and val <= ends[idx]

    def size(self) -> int:
        with self._lock:
            return self._count

def download_blocklist(url: str, path: str, timeout: float = 15.0) -> bool:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[str] = None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "guard/4.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tf:
            tmp_path = tf.name
            tf.write(data)
        os.replace(tmp_path, target)
        return True
    except Exception as e:
        log.warning("download failed %s: %s", url, e)
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return False

class KernelBan:
    def __init__(self, cfg: L4Config):
        self.cfg = cfg
        self.available = False
        self.backend: Optional[str] = None
        self._detect()

    def _detect(self):
        if not self.cfg.kernel_ban_enabled or os.geteuid() != 0:
            return
        if shutil.which("ipset") and shutil.which("iptables"):
            self.backend, self.available = "ipset", True
        elif shutil.which("nft"):
            self.backend, self.available = "nft", True

    @property
    def set_v4(self) -> str:
        return self.cfg.ipset_name

    @property
    def set_v6(self) -> str:
        return f"{self.cfg.ipset_name}_v6"

    def setup(self) -> bool:
        if not self.available:
            return False
        if self.backend == "ipset":
            rc, _, _ = _run_cmd(["ipset", "create", self.set_v4, "hash:ip", "family", "inet", "timeout", str(self.cfg.ban_duration), "-exist"])
            if rc != 0:
                self.available = False
                return False
            if _run_cmd(["iptables", "-C", "INPUT", "-m", "set", "--match-set", self.set_v4, "src", "-j", "DROP"])[0] != 0:
                _run_cmd(["iptables", "-I", "INPUT", "-m", "set", "--match-set", self.set_v4, "src", "-j", "DROP"])
            if shutil.which("ip6tables") and _run_cmd(["ipset", "create", self.set_v6, "hash:ip", "family", "inet6", "timeout", str(self.cfg.ban_duration), "-exist"])[0] == 0:
                if _run_cmd(["ip6tables", "-C", "INPUT", "-m", "set", "--match-set", self.set_v6, "src", "-j", "DROP"])[0] != 0:
                    _run_cmd(["ip6tables", "-I", "INPUT", "-m", "set", "--match-set", self.set_v6, "src", "-j", "DROP"])
            return True
        if self.backend == "nft":
            for args in (
                ["nft", "add", "table", "inet", "guard_l4"],
                ["nft", "add", "set", "inet", "guard_l4", self.set_v4, "{ type ipv4_addr; flags timeout; }"],
                ["nft", "add", "set", "inet", "guard_l4", self.set_v6, "{ type ipv6_addr; flags timeout; }"],
                ["nft", "add", "chain", "inet", "guard_l4", "input", "{ type filter hook input priority -100; policy accept; }"],
            ):
                rc, _, err = _run_cmd(args)
                if rc != 0 and "exists" not in err.lower():
                    self.available = False
                    return False
            _, out, _ = _run_cmd(["nft", "list", "chain", "inet", "guard_l4", "input"])
            if self.set_v4 not in out:
                _run_cmd(["nft", "add", "rule", "inet", "guard_l4", "input", "ip", "saddr", f"@{self.set_v4}", "drop"])
            if self.set_v6 not in out:
                _run_cmd(["nft", "add", "rule", "inet", "guard_l4", "input", "ip6", "saddr", f"@{self.set_v6}", "drop"])
            return True
        return False

    def ban(self, ip: str, duration: Optional[int] = None) -> bool:
        if not self.available:
            return False
        norm = _normalize_ip(ip)
        if not norm:
            return False
        addr = ipaddress.ip_address(norm)
        dur = duration or self.cfg.ban_duration
        target = self.set_v4 if addr.version == 4 else self.set_v6
        if self.backend == "ipset":
            return _run_cmd(["ipset", "add", target, str(addr), "timeout", str(dur), "-exist"])[0] == 0
        if self.backend == "nft":
            return _run_cmd(["nft", "add", "element", "inet", "guard_l4", target, f"{{ {addr} timeout {dur}s; }}"])[0] == 0
        return False

    def unban(self, ip: str) -> bool:
        if not self.available:
            return False
        norm = _normalize_ip(ip)
        if not norm:
            return False
        addr = ipaddress.ip_address(norm)
        target = self.set_v4 if addr.version == 4 else self.set_v6
        if self.backend == "ipset":
            return _run_cmd(["ipset", "del", target, str(addr), "-exist"])[0] == 0
        if self.backend == "nft":
            return _run_cmd(["nft", "delete", "element", "inet", "guard_l4", target, f"{{ {addr} }}"])[0] == 0
        return False

class L4BanStore:
    def __init__(self, cfg: L4Config, kernel: Optional[KernelBan] = None, audit: Optional[AuditLogger] = None, metrics: Optional[MetricsCounter] = None):
        self.cfg = cfg
        self.kernel = kernel
        self.audit = audit
        self.metrics = metrics
        self.lock = threading.RLock()
        self.bans: dict[str, float] = {}
        self.repeat_count: dict[str, int] = defaultdict(int)
        self.events: dict[str, deque] = defaultdict(deque)
        self._dirty = False
        self._last_save = 0.0
        self._load()

    def is_trusted(self, ip: str) -> bool:
        return ip in self.cfg.trusted_ips or _ip_in_networks(ip, self.cfg.trusted_cidrs)

    def _load(self):
        if not self.cfg.ban_file:
            return
        try:
            p = Path(self.cfg.ban_file)
            if not p.exists():
                return
            data = json.loads(p.read_text(encoding="utf-8"))
            now = time.time()
            with self.lock:
                self.bans = {k: float(v) for k, v in data.get("bans", {}).items() if float(v) > now}
                self.repeat_count = defaultdict(int, {k: int(v) for k, v in data.get("repeats", {}).items()})
        except Exception as e:
            log.warning("ban file load failed: %s", e)

    def _write_atomic(self, snapshot: dict, repeats: dict):
        target = Path(self.cfg.ban_file)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=target.parent, delete=False) as tf:
                tmp_path = tf.name
                json.dump({"bans": snapshot, "repeats": repeats}, tf)
            os.replace(tmp_path, target)
        except Exception as e:
            log.warning("ban file save failed: %s", e)
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def flush(self):
        if not self.cfg.ban_file:
            return
        with self.lock:
            if not self._dirty:
                return
            snapshot = dict(self.bans)
            repeats = dict(self.repeat_count)
            self._dirty = False
            self._last_save = time.monotonic()
        self._write_atomic(snapshot, repeats)

    def _mark_dirty(self, force: bool = False):
        if not self.cfg.ban_file:
            return
        now = time.monotonic()
        with self.lock:
            self._dirty = True
            if not force and (now - self._last_save) < self.cfg.ban_save_debounce:
                return
        self.flush()

    def is_banned(self, ip: str) -> bool:
        now = time.time()
        with self.lock:
            exp = self.bans.get(ip)
            if exp is None:
                return False
            if exp < now:
                self.bans.pop(ip, None)
                return False
            return True

    def ban(self, ip: str, duration: Optional[int] = None, reason: str = "") -> bool:
        norm = _normalize_ip(ip)
        if not norm or self.is_trusted(norm):
            return False
        with self.lock:
            if len(self.bans) >= self.cfg.ban_max_entries:
                now = time.time()
                for k in [k for k, v in self.bans.items() if v < now][:200]:
                    self.bans.pop(k, None)
            self.repeat_count[norm] += 1
            base_dur = duration or self.cfg.ban_duration
            scaled = int(base_dur * (self.cfg.escalate_multiplier ** max(0, self.repeat_count[norm] - 1)))
            dur = min(self.cfg.max_ban_duration, max(60, scaled))
            self.bans[norm] = time.time() + dur
        self._mark_dirty()
        if self.kernel and self.kernel.available:
            self.kernel.ban(norm, dur)
        if self.metrics:
            self.metrics.inc("bans_total")
        if self.audit:
            self.audit.write("ban", norm, reason, {"duration": dur, "repeat": self.repeat_count[norm]})
        log.warning("ban ip=%s dur=%ds repeat=%d reason=%s", norm, dur, self.repeat_count[norm], reason)
        return True

    def unban(self, ip: str) -> bool:
        norm = _normalize_ip(ip) or ip
        with self.lock:
            existed = self.bans.pop(norm, None) is not None
            self.repeat_count.pop(norm, None)
        if existed:
            self._mark_dirty(force=True)
        if self.kernel and self.kernel.available:
            self.kernel.unban(norm)
        if self.audit:
            self.audit.write("unban", norm)
        return existed

    def record(self, ip: str, reason: str = "") -> bool:
        if self.is_trusted(ip):
            return False
        now = time.time()
        with self.lock:
            q = self.events[ip]
            while q and q[0] < now - self.cfg.ban_window:
                q.popleft()
            q.append(now)
            if len(q) >= self.cfg.ban_threshold:
                self.events.pop(ip, None)
                return self.ban(ip, reason=reason)
        return False

    def get_ttl(self, ip: str) -> int:
        norm = _normalize_ip(ip) or ip
        with self.lock:
            exp = self.bans.get(norm)
            if exp is None:
                return 0
            return max(0, int(round(exp - time.time())))

    def list_bans(self) -> dict:
        now = time.time()
        with self.lock:
            return {k: {"ttl": int(v - now), "repeats": self.repeat_count.get(k, 1)} for k, v in self.bans.items() if v > now}

    def gc(self):
        now = time.time()
        with self.lock:
            for k in [k for k, v in self.bans.items() if v < now]:
                self.bans.pop(k, None)
                self._dirty = True
            for k in list(self.events):
                q = self.events[k]
                while q and q[0] < now - self.cfg.ban_window:
                    q.popleft()
                if not q:
                    self.events.pop(k, None)
        self.flush()

def _read_udp_counts(ban_store: L4BanStore) -> tuple[int, dict[str, int]]:
    per_ip: dict[str, int] = defaultdict(int)
    total = 0
    for path, v6 in (("/proc/net/udp", False), ("/proc/net/udp6", True)):
        try:
            with open(path, "r") as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    ip = _hex_to_ip(parts[2].split(":")[0], v6)
                    if not ip or ip in ("0.0.0.0", "::") or ban_store.is_trusted(ip):
                        continue
                    per_ip[ip] += 1
                    total += 1
        except FileNotFoundError:
            continue
    return total, per_ip

def _read_icmp_in_msgs() -> int:
    try:
        lines = Path("/proc/net/snmp").read_text().splitlines()
        for i in range(0, len(lines) - 1, 2):
            hdr, vals = lines[i].split(), lines[i + 1].split()
            if hdr and hdr[0] == "Icmp:" and "InMsgs" in hdr:
                return int(vals[hdr.index("InMsgs")])
    except Exception:
        pass
    return 0

def _read_conntrack_ratio() -> tuple[int, int, float]:
    try:
        cur = int(Path("/proc/sys/net/netfilter/nf_conntrack_count").read_text().strip())
        mx = int(Path("/proc/sys/net/netfilter/nf_conntrack_max").read_text().strip())
        return cur, mx, (cur / mx if mx > 0 else 0.0)
    except Exception:
        return 0, 0, 0.0

class L4Monitor:
    def __init__(self, cfg: L4Config, ban_store: L4BanStore, blocklists: Optional[list[CIDRBlocklist]] = None, gc_callbacks: Optional[list[Callable[[], None]]] = None):
        self.cfg = cfg
        self.ban_store = ban_store
        self.blocklists = blocklists or []
        self.gc_callbacks = gc_callbacks or []
        self.scan_tracker = PortScanTracker(cfg.port_scan_window, cfg.max_unique_ports_per_ip)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None
        self._last_ovf = self._last_drops = self._last_snet = 0
        self._last_icmp = _read_icmp_in_msgs()
        self._gc_tick = 0
        self.stats = {
            "syn_recv_total": 0, "established_total": 0, "time_wait_total": 0,
            "close_wait_total": 0, "fin_wait_total": 0, "listen_overflows": 0,
            "listen_drops": 0, "softnet_dropped": 0, "udp_sockets_total": 0,
            "icmp_in_delta": 0, "conntrack_count": 0, "conntrack_max": 0,
            "port_scans_detected": 0, "slowloris_detected": 0, "scans": 0,
            "reputation_hits": 0, "last_scan_ts": 0, "top_ips": [],
        }

    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True, name="l4-monitor")
        self._thread.start()

    def stop_monitor(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        self.ban_store.flush()

    def _run(self):
        while not self._stop.wait(self.cfg.monitor_interval):
            try:
                self._scan()
            except Exception as e:
                log.exception("L4 scan error: %s", e)

    def _scan(self):
        counts = defaultdict(lambda: {"syn_recv": 0, "established": 0, "time_wait": 0, "close_wait": 0, "fin_wait": 0})
        scan_hits = 0
        for path, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
            try:
                with open(path, "r") as f:
                    next(f, None)
                    for line in f:
                        parts = line.split()
                        if len(parts) < 4:
                            continue
                        rem_ip_hex, _, rem_port_hex = parts[2].partition(":")
                        ip = _hex_to_ip(rem_ip_hex, v6)
                        st = parts[3]
                        if not ip or ip in ("0.0.0.0", "::") or self.ban_store.is_trusted(ip):
                            continue
                        try:
                            rport = int(rem_port_hex, 16)
                        except ValueError:
                            rport = 0
                        if rport and self.scan_tracker.observe(ip, rport):
                            scan_hits += 1
                            self.ban_store.record(ip, "port-scan")
                        c = counts[ip]
                        if st == "01": c["established"] += 1
                        elif st == "03": c["syn_recv"] += 1
                        elif st == "06": c["time_wait"] += 1
                        elif st == "08": c["close_wait"] += 1
                        elif st in ("04", "05"): c["fin_wait"] += 1
            except FileNotFoundError:
                continue

        ovf = drops = snet = 0
        try:
            lines = Path("/proc/net/netstat").read_text().splitlines()
            for i in range(0, len(lines) - 1, 2):
                h, v = lines[i].split(), lines[i + 1].split()
                if len(h) == len(v) and h and h[0] == "TcpExt:":
                    for k, val in zip(h[1:], v[1:]):
                        if k == "ListenOverflows": ovf = int(val)
                        elif k == "ListenDrops": drops = int(val)
        except Exception:
            pass
        try:
            for line in Path("/proc/net/softnet_stat").read_text().splitlines():
                p = line.split()
                if len(p) >= 3:
                    snet += int(p[2], 16)
        except Exception:
            pass

        udp_total, udp_per_ip = _read_udp_counts(self.ban_store)
        icmp_now = _read_icmp_in_msgs()
        ct_cur, ct_max, ct_ratio = _read_conntrack_ratio()

        d_ovf = max(0, ovf - self._last_ovf)
        d_drops = max(0, drops - self._last_drops)
        d_snet = max(0, snet - self._last_snet)
        d_icmp = max(0, icmp_now - self._last_icmp)
        self._last_ovf, self._last_drops, self._last_snet, self._last_icmp = ovf, drops, snet, icmp_now

        total_syn = sum(c["syn_recv"] for c in counts.values())
        total_est = sum(c["established"] for c in counts.values())
        total_tw = sum(c["time_wait"] for c in counts.values())
        total_cw = sum(c["close_wait"] for c in counts.values())
        total_fw = sum(c["fin_wait"] for c in counts.values())

        if total_syn > self.cfg.max_total_syn_recv:
            log.warning("GLOBAL SYN FLOOD: %d", total_syn)
        if total_est > self.cfg.max_total_established:
            log.warning("GLOBAL CONN SURGE: %d", total_est)
        if d_ovf > self.cfg.max_listen_overflow_delta:
            log.warning("ListenOverflows +%d", d_ovf)
        if d_drops > 0:
            log.warning("ListenDrops +%d", d_drops)
        if d_snet > self.cfg.max_softnet_drop_delta:
            log.warning("softnet drops +%d", d_snet)
        if ct_max > 0 and ct_ratio >= self.cfg.conntrack_warn_ratio:
            log.warning("CONNTRACK %.1f%% (%d/%d)", ct_ratio * 100, ct_cur, ct_max)

        slow_hits = rep_hits = 0
        for ip, c in counts.items():
            if any(bl.contains(ip) for bl in self.blocklists) and not self.ban_store.is_banned(ip):
                self.ban_store.ban(ip, reason="reputation")
                rep_hits += 1
                continue
            if c["close_wait"] > self.cfg.max_close_wait_per_ip:
                slow_hits += 1
                self.ban_store.record(ip, "close-wait")
            if c["fin_wait"] > self.cfg.max_fin_wait_per_ip:
                slow_hits += 1
                self.ban_store.record(ip, "fin-wait-flood")
            if c["syn_recv"] > self.cfg.max_syn_recv_per_ip:
                self.ban_store.record(ip, "syn-flood")
            elif c["established"] > self.cfg.max_established_per_ip:
                self.ban_store.record(ip, "conn-flood")
            elif c["time_wait"] > self.cfg.max_time_wait_per_ip:
                self.ban_store.record(ip, "time-wait-flood")

        for ip, cnt in udp_per_ip.items():
            if cnt > self.cfg.max_udp_per_ip:
                self.ban_store.record(ip, "udp-flood")

        top = sorted(counts.items(), key=lambda kv: kv[1]["syn_recv"] * 10 + kv[1]["established"], reverse=True)[:20]
        with self._lock:
            self.stats.update({
                "syn_recv_total": total_syn, "established_total": total_est,
                "time_wait_total": total_tw, "close_wait_total": total_cw,
                "fin_wait_total": total_fw, "listen_overflows": ovf,
                "listen_drops": drops, "softnet_dropped": snet,
                "udp_sockets_total": udp_total, "icmp_in_delta": d_icmp,
                "conntrack_count": ct_cur, "conntrack_max": ct_max,
                "port_scans_detected": self.stats["port_scans_detected"] + scan_hits,
                "slowloris_detected": self.stats["slowloris_detected"] + slow_hits,
                "reputation_hits": self.stats["reputation_hits"] + rep_hits,
                "scans": self.stats["scans"] + 1, "last_scan_ts": int(time.time()),
                "top_ips": [{"ip": ip, **c} for ip, c in top],
            })
        self.ban_store.gc()
        self._gc_tick += 1
        if self._gc_tick % 15 == 0:
            self.scan_tracker.gc()
            for cb in self.gc_callbacks:
                try:
                    cb()
                except Exception:
                    pass

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self.stats)

class L7Guard:
    def __init__(self, cfg: L7Config, ban_store: L4BanStore, metrics: Optional[MetricsCounter] = None):
        self.cfg = cfg
        self.ban_store = ban_store
        self.metrics = metrics
        self.sensitive_limiter = SlidingRateLimiter(cfg.sensitive_rps, cfg.sensitive_burst, cfg.probe_window)
        self.path_limiter = SlidingRateLimiter(cfg.same_path_rps, cfg.same_path_burst, cfg.query_bust_window)
        self._lock = threading.Lock()
        self._probes: dict[str, deque] = defaultdict(deque)
        self._auth_fails: dict[str, deque] = defaultdict(deque)
        self._queries: dict[str, dict[str, float]] = defaultdict(dict)
        self._inflight: dict[str, int] = defaultdict(int)
        self._global_ts: deque[float] = deque()
        self._under_attack_until: float = 0.0

    def _trim(self, store: dict[str, deque], ip: str, window: float) -> deque:
        now = time.monotonic()
        q = store[ip]
        while q and (now - q[0]) > window:
            q.popleft()
        return q

    def is_under_attack(self) -> bool:
        return time.monotonic() < self._under_attack_until

    def record_global_req(self) -> bool:
        now = time.monotonic()
        win = self.cfg.under_attack_window
        with self._lock:
            self._global_ts.append(now)
            cutoff = now - win
            while self._global_ts and self._global_ts[0] < cutoff:
                self._global_ts.popleft()
            rps = len(self._global_ts) / max(1.0, win)
            if rps >= self.cfg.under_attack_rps:
                was = now < self._under_attack_until
                self._under_attack_until = now + self.cfg.under_attack_cooldown
                if not was:
                    log.warning("UNDER_ATTACK triggered rps=%.1f", rps)
                    if self.metrics:
                        self.metrics.inc("l7_under_attack_events")
                return True
            return now < self._under_attack_until

    def acquire_inflight(self, ip: str) -> bool:
        with self._lock:
            cur = self._inflight[ip]
            if cur >= self.cfg.max_inflight_per_ip:
                if self.metrics:
                    self.metrics.inc("l7_inflight_reject")
                return False
            self._inflight[ip] = cur + 1
            return True

    def release_inflight(self, ip: str):
        with self._lock:
            cur = self._inflight.get(ip, 0)
            if cur <= 1:
                self._inflight.pop(ip, None)
            else:
                self._inflight[ip] = cur - 1

    def check_request(self, ip: str, method: str, path: str, query: str, headers: list[tuple[bytes, bytes]]) -> Optional[tuple[int, str, Optional[int]]]:
        if not self.cfg.enabled:
            return None
        if method.upper() not in self.cfg.allow_methods:
            return 405, "method-not-allowed", None
        if len(path) + len(query) > self.cfg.max_url_bytes:
            return 414, "uri-too-long", None
        if len(query) > self.cfg.max_query_bytes:
            return 414, "query-too-long", None
        if query and query.count("&") + 1 > self.cfg.max_query_params:
            return 400, "too-many-params", None
        if len(headers) > self.cfg.max_headers_count:
            return 431, "too-many-headers", None

        ua = ""
        has_host = False
        has_te = False
        cl_values = []
        for k, v in headers:
            if len(v) > self.cfg.max_header_value_bytes:
                return 431, "header-too-large", None
            lk = k.lower()
            if lk == b"user-agent":
                ua = v.decode("latin-1", errors="ignore").lower()
            elif lk == b"host":
                hv = v.decode("latin-1", errors="ignore").strip().lower()
                has_host = bool(hv)
                host_only = hv.split(":", 1)[0] if hv and not hv.startswith("[") else hv
                if self.cfg.allowed_hosts and host_only not in self.cfg.allowed_hosts:
                    if self.metrics:
                        self.metrics.inc("l7_bad_host")
                    return 400, "invalid-host", None
            elif lk == b"transfer-encoding":
                has_te = True
            elif lk == b"content-length":
                cl_values.append(v.decode("ascii", errors="ignore").strip())

        if self.cfg.require_host_header and not has_host:
            return 400, "missing-host", None
        if has_te and cl_values:
            if self.metrics: self.metrics.inc("l7_smuggling")
            self.ban_store.record(ip, "http-smuggling")
            return 400, "smuggling-blocked", None
        if len(set(cl_values)) > 1:
            if self.metrics: self.metrics.inc("l7_smuggling")
            return 400, "dup-content-length", None
        if cl_values:
            try:
                clen = int(cl_values[0])
            except ValueError:
                return 400, "bad-content-length", None
            if clen < 0:
                return 400, "bad-content-length", None
            if clen > self.cfg.max_body_bytes:
                return 413, "payload-too-large", None

        if self.cfg.block_empty_ua and not ua.strip():
            return 403, "empty-ua", None
        if self.cfg.block_bad_ua and any(t in ua for t in BAD_UA_TOKENS):
            self._record_probe(ip, "bad-ua")
            if self.metrics: self.metrics.inc("l7_bad_ua")
            return 403, "l7-bot-ua", None

        norm_path = _normalize_path(path)
        norm_query = _normalize_path(query) if query else ""

        if "\x00" in norm_path or "\x00" in norm_query:
            self._record_probe(ip, "null-byte")
            return 400, "null-byte", None

        if any(norm_path == p or norm_path.startswith(p if p.endswith("/") else p + "/") for p in SENSITIVE_PATHS):
            if self.metrics: self.metrics.inc("l7_probes")
            if self._record_probe(ip, "sensitive-path") >= self.cfg.max_probe_hits:
                self.ban_store.ban(ip, reason="l7-scanner")
                self.ban_store.flush()
            return 404, "not-found", None

        if self.cfg.waf_enabled and (WAF_PATTERNS.search(norm_path) or (norm_query and WAF_PATTERNS.search(norm_query))):
            if self.metrics: self.metrics.inc("l7_waf")
            if self._record_probe(ip, "waf-hit") >= self.cfg.max_probe_hits:
                self.ban_store.ban(ip, reason="l7-waf-attack")
                self.ban_store.flush()
            return 403, "waf-blocked", None

        if any(norm_path.startswith(p) for p in self.cfg.sensitive_prefixes):
            ok, retry = self.sensitive_limiter.allow(ip)
            if not ok:
                if self.metrics: self.metrics.inc("l7_auth_rate_limited")
                return 429, "auth-rate-limited", retry

        ok_p, retry_p = self.path_limiter.allow(f"{ip}:{norm_path}")
        if not ok_p:
            self.ban_store.record(ip, "path-flood")
            if self.metrics: self.metrics.inc("l7_path_flood")
            return 429, "path-rate-limited", retry_p

        if norm_query:
            now = time.monotonic()
            cutoff = now - self.cfg.query_bust_window
            qh = hashlib.blake2b(norm_query.encode("utf-8", errors="ignore"), digest_size=6).hexdigest()
            with self._lock:
                seen = self._queries[ip]
                for k in [k for k, ts in seen.items() if ts < cutoff]:
                    del seen[k]
                seen[qh] = now
                if len(seen) > self.cfg.max_unique_queries_per_ip:
                    seen.clear()
                    if self.metrics: self.metrics.inc("l7_query_flood")
                    self.ban_store.record(ip, "query-cache-bust")
                    return 429, "query-flood", 10
        return None

    def record_auth_fail(self, ip: str):
        with self._lock:
            q = self._trim(self._auth_fails, ip, self.cfg.auth_fail_window)
            q.append(time.monotonic())
            if len(q) >= self.cfg.max_auth_fails:
                q.clear()
                self.ban_store.ban(ip, reason="admin-bruteforce")
                self.ban_store.flush()

    def _record_probe(self, ip: str, reason: str) -> int:
        with self._lock:
            q = self._trim(self._probes, ip, self.cfg.probe_window)
            q.append(time.monotonic())
            cnt = len(q)
        if self.ban_store.record(ip, reason):
            self.ban_store.flush()
        return cnt

    def gc(self):
        self.sensitive_limiter.gc()
        self.path_limiter.gc()
        now = time.monotonic()
        with self._lock:
            cutoff_q = now - self.cfg.query_bust_window
            for ip in list(self._queries):
                seen = self._queries[ip]
                for k in [k for k, ts in seen.items() if ts < cutoff_q]:
                    del seen[k]
                if not seen:
                    del self._queries[ip]
            for store, win in ((self._probes, self.cfg.probe_window), (self._auth_fails, self.cfg.auth_fail_window)):
                for ip in list(store):
                    q = store[ip]
                    while q and (now - q[0]) > win:
                        q.popleft()
                    if not q:
                        del store[ip]

class _BodyTooLarge(Exception):
    pass

class L4GuardMiddleware:
    def __init__(self, app, cfg: L4Config, l7_cfg: L7Config, ban_store: L4BanStore, blocklists: list[CIDRBlocklist], l7: L7Guard, metrics: MetricsCounter, audit: AuditLogger):
        self.app, self.cfg, self.l7_cfg, self.ban_store, self.blocklists, self.l7, self.metrics, self.audit = app, cfg, l7_cfg, ban_store, blocklists, l7, metrics, audit
        self.limiter = SlidingRateLimiter(cfg.http_rate_limit_rps, cfg.http_rate_burst, cfg.http_rate_window)

    def gc(self):
        self.limiter.gc()

    async def _deny(self, send, status: int, reason: str, retry_after: Optional[int] = None):
        self.metrics.inc(f"deny_{status}")
        payload = {"error": reason, "status": status}
        if retry_after is not None: payload["retry_after"] = retry_after
        body = json.dumps(payload).encode("utf-8")
        hdrs = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii")), (b"x-guard", reason.encode("ascii", errors="ignore")), *SECURITY_HEADERS]
        if retry_after is not None: hdrs.append((b"retry-after", str(retry_after).encode("ascii")))
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "/")
        method = scope.get("method", "GET")
        query = (scope.get("query_string") or b"").decode("latin-1", errors="ignore")
        if path.startswith("/__l4/"):
            await self.app(scope, receive, send)
            return

        ip = _extract_ip(scope, self.cfg.trust_xff, self.cfg.trusted_proxies)
        self.metrics.inc("requests_total")
        self.l7.record_global_req()

        trusted = self.ban_store.is_trusted(ip)
        if not trusted:
            if self.ban_store.is_banned(ip):
                await self._deny(send, 451, "l4-banned")
                return
            if any(bl.contains(ip) for bl in self.blocklists):
                self.audit.write("reputation-block", ip, path)
                await self._deny(send, 403, "l4-reputation")
                return
            ok, retry = self.limiter.allow(ip)
            if not ok:
                self.ban_store.record(ip, "http-rate-limit")
                await self._deny(send, 429, "rate-limited", retry)
                return
            blocked = self.l7.check_request(ip, method, path, query, list(scope.get("headers") or ()))
            if blocked:
                await self._deny(send, blocked[0], blocked[1], blocked[2])
                return
            if not self.l7.acquire_inflight(ip):
                await self._deny(send, 429, "too-many-concurrent", 5)
                return

        read_bytes = 0

        async def guarded_receive():
            nonlocal read_bytes
            msg = await asyncio.wait_for(receive(), timeout=self.l7_cfg.body_read_timeout)
            if msg.get("type") == "http.request":
                chunk = msg.get("body", b"")
                read_bytes += len(chunk)
                if read_bytes > self.l7_cfg.max_body_bytes:
                    raise _BodyTooLarge()
            return msg

        try:
            await self.app(scope, guarded_receive, send)
        except _BodyTooLarge:
            if not trusted:
                self.ban_store.record(ip, "body-flood")
            await self._deny(send, 413, "payload-too-large")
        except asyncio.TimeoutError:
            if not trusted:
                self.ban_store.record(ip, "slowloris-timeout")
            await self._deny(send, 408, "request-timeout")
        finally:
            if not trusted:
                self.l7.release_inflight(ip)

def _admin_ok(request) -> bool:
    user = os.getenv("L4_ADMIN_USER", "").strip()
    pw = os.getenv("L4_ADMIN_PASSWORD", "").strip()
    if not user or not pw:
        return False
    auth = request.headers.get("authorization", "")
    if not auth.lower().startswith("basic "):
        return False
    try:
        u, p = base64.b64decode(auth[6:], validate=True).decode("utf-8").split(":", 1)
        return hmac.compare_digest(u, user) and hmac.compare_digest(p, pw)
    except Exception:
        return False

def create_antiddos_app(inner_app, l4_cfg: L4Config, l7_cfg: L7Config):
    from fastapi import FastAPI, Request
    from fastapi.responses import JSONResponse, PlainTextResponse

    metrics = MetricsCounter()
    audit = AuditLogger(l4_cfg.audit_log_file)
    kernel = KernelBan(l4_cfg)
    if kernel.available:
        kernel.setup()
    ban_store = L4BanStore(l4_cfg, kernel=kernel, audit=audit, metrics=metrics)
    blocklists = [CIDRBlocklist(p, l4_cfg.blocklist_reload_interval) for p in (l4_cfg.cidr_blocklist_file, l4_cfg.geo_block_file, l4_cfg.tor_block_file) if p]
    l7 = L7Guard(l7_cfg, ban_store, metrics=metrics)

    app = FastAPI(title="guard Anti-DDoS", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/app", inner_app)

    l4_mw = L4GuardMiddleware(app, l4_cfg, l7_cfg, ban_store, blocklists, l7, metrics, audit)
    monitor = L4Monitor(l4_cfg, ban_store, blocklists, gc_callbacks=[l7.gc, l4_mw.gc])

    def _auth_guard(request: Request) -> Optional[JSONResponse]:
        if _admin_ok(request):
            return None
        ip = _extract_ip(request.scope, l4_cfg.trust_xff, l4_cfg.trusted_proxies)
        l7.record_auth_fail(ip)
        return JSONResponse({"error": "unauthorized"}, status_code=401)

    @app.get("/__l4/health")
    async def health():
        return {"ok": True, "under_attack": l7.is_under_attack(), "kernel_ban": kernel.available, "backend": kernel.backend, "blocklists": [b.size() for b in blocklists]}

    @app.get("/__l4/stats")
    async def stats(request: Request):
        err = _auth_guard(request)
        if err: return err
        return {**monitor.snapshot(), "under_attack": l7.is_under_attack(), "counters": metrics.snapshot(), "bans": ban_store.list_bans()}

    @app.get("/__l4/metrics")
    async def prom_metrics(request: Request):
        err = _auth_guard(request)
        if err: return err
        return PlainTextResponse(metrics.to_prometheus({**monitor.snapshot(), "under_attack": int(l7.is_under_attack())}))

    @app.post("/__l4/ban")
    async def ban(request: Request):
        err = _auth_guard(request)
        if err: return err
        body = await request.json()
        ip = _normalize_ip(str(body.get("ip", "")))
        if not ip: return JSONResponse({"error": "invalid ip"}, status_code=400)
        dur = max(60, int(body.get("duration", l4_cfg.ban_duration)))
        ban_store.ban(ip, dur, reason=str(body.get("reason", "admin")))
        ban_store.flush()
        return {"ok": True, "ip": ip, "expires_in": ban_store.get_ttl(ip)}

    @app.post("/__l4/unban")
    async def unban(request: Request):
        err = _auth_guard(request)
        if err: return err
        body = await request.json()
        ip = str(body.get("ip", "")).strip()
        ban_store.unban(ip)
        return {"ok": True, "ip": ip}

    return l4_mw, monitor

def _cfg_from_env() -> tuple[L4Config, L7Config]:
    proxies = _parse_networks(os.getenv("L4_TRUSTED_PROXIES", ""))
    trusted_cidrs = _parse_networks(os.getenv("L4_TRUSTED_CIDRS", ""))
    trust_xff = os.getenv("L4_TRUST_XFF", "false").lower() == "true"
    l4 = L4Config(
        trust_xff=trust_xff,
        trusted_proxies=proxies,
        trusted_cidrs=trusted_cidrs,
        ban_duration=int(os.getenv("L4_BAN_DURATION", "3600")),
        ipset_name=os.getenv("L4_IPSET_NAME", "guard_l4"),
        ban_file=os.getenv("L4_BAN_FILE", ".l4_bans.json"),
        audit_log_file=os.getenv("L4_AUDIT_LOG", ".l4_audit.jsonl"),
        cidr_blocklist_file=os.getenv("L4_CIDR_BLOCKLIST", ""),
        geo_block_file=os.getenv("L4_GEO_BLOCK", ""),
        tor_block_file=os.getenv("L4_TOR_BLOCK", ""),
        listen_host=os.getenv("L4_LISTEN_HOST", "127.0.0.1"),
        listen_port=int(os.getenv("L4_LISTEN_PORT", "8090")),
    )
    l7 = L7Config(
        enabled=os.getenv("L7_ENABLED", "true").lower() == "true",
        waf_enabled=os.getenv("L7_WAF_ENABLED", "true").lower() == "true",
        block_empty_ua=os.getenv("L7_BLOCK_EMPTY_UA", "false").lower() == "true",
        under_attack_rps=float(os.getenv("L7_UNDER_ATTACK_RPS", "300")),
        max_inflight_per_ip=int(os.getenv("L7_MAX_INFLIGHT", "25")),
        allowed_hosts=frozenset(h.strip().lower() for h in os.getenv("L7_ALLOWED_HOSTS", "").split(",") if h.strip()),
    )
    return l4, l7

if __name__ == "__main__":
    import sys, uvicorn
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    l4, l7 = _cfg_from_env()
    if cmd == "harden":
        if os.geteuid() != 0:
            raise SystemExit("harden requires root")
        ok = fail = 0
        for k, v in {
            "net.ipv4.tcp_syncookies": "1",
            "net.core.somaxconn": "4096",
            "net.ipv4.tcp_max_syn_backlog": "4096",
            "net.ipv4.conf.all.rp_filter": "1",
            "net.netfilter.nf_conntrack_tcp_timeout_time_wait": "30",
        }.items():
            try:
                Path("/proc/sys/" + k.replace(".", "/")).write_text(v)
                ok += 1
            except Exception:
                fail += 1
        print(f"sysctl ok={ok} fail={fail}")
    elif cmd == "update-tor":
        print(download_blocklist("https://check.torproject.org/torbulkexitlist", l4.tor_block_file or "blocklists/tor_exits.cidr"))
    elif cmd == "update-spamhaus":
        out = []
        for u in ("https://www.spamhaus.org/drop/drop.txt", "https://www.spamhaus.org/drop/edrop.txt"):
            with tempfile.NamedTemporaryFile(delete=False) as tf:
                tmp = tf.name
            if download_blocklist(u, tmp):
                try:
                    out.extend(x.split(";")[0].strip() for x in Path(tmp).read_text(errors="ignore").splitlines() if x.split(";")[0].strip())
                finally:
                    try: os.unlink(tmp)
                    except OSError: pass
        p = Path(l4.cidr_blocklist_file or "blocklists/reputation.cidr")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("\n".join(out), encoding="utf-8")
        print(f"saved {len(out)} entries to {p}")
    else:
        if l4.listen_host not in LOOPBACK_HOSTS and not (os.getenv("L4_ADMIN_USER") and os.getenv("L4_ADMIN_PASSWORD")):
            raise SystemExit("Refusing non-loopback serve without L4_ADMIN_USER/L4_ADMIN_PASSWORD")
        from fastapi import FastAPI
        inner = FastAPI()
        @inner.get("/")
        async def root():
            return {"ok": True, "msg": "antiddos-ready"}
        app, monitor = create_antiddos_app(inner, l4, l7)
        monitor.start()
        try:
            uvicorn.run(app, host=l4.listen_host, port=l4.listen_port, log_level="warning")
        finally:
            monitor.stop_monitor()
