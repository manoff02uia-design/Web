import asyncio
import base64
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote

log = logging.getLogger("shield")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

CAPTCHA_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
SECURITY_HEADERS = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
)

OnBanCallback = Callable[[str, int, str], None]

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

@dataclass
class VerifyConfig:
    secret_key: str = field(default_factory=_load_or_create_secret)
    cookie_name: str = "hs_v"
    cookie_ttl: int = 3600
    cookie_secure: bool = True
    session_ttl: int = 180
    pow_difficulty: int = 3
    under_attack_pow_boost: int = 1
    min_solve_ms: int = 150
    auto_pass_score: int = 55
    min_pass_score: int = 20
    max_sessions: int = 200000
    max_json_bytes: int = 16384
    enforce: bool = True
    trust_xff: bool = False
    trusted_proxies: tuple = ()
    skip_prefixes: tuple = ("/__bot", "/__l4", "/static", "/healthz", "/favicon.ico")
    exempt_paths: tuple = ("/", "/privacy", "/terms")
    challenge_rate_capacity: int = 10
    challenge_rate_refill: float = 0.2
    submit_rate_capacity: int = 10
    submit_rate_refill: float = 0.2
    max_captcha_attempts: int = 3
    cookie_ip_mode: str = "subnet"
    pow_timeout_ms: int = 60000
    ban_duration: int = 900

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

class SessionStore:
    def __init__(self, ttl: int, max_n: int):
        self.ttl, self.max_n = ttl, max_n
        self.data: dict[str, dict] = {}
        self.lock = asyncio.Lock()

    async def create(self, ip: str, ua_hash: str, difficulty: int) -> tuple[str, dict]:
        sid = secrets.token_urlsafe(16)
        now = time.time()
        s = {
            "ip": ip, "ua_hash": ua_hash, "nonce": secrets.token_urlsafe(16),
            "difficulty": difficulty, "created_ms": int(now * 1000),
            "exp": int(now) + self.ttl, "stage": "pow",
            "puzzle_hash": None, "answer_upper": False, "attempts": 0, "score": 0,
        }
        async with self.lock:
            if len(self.data) >= self.max_n:
                it = int(now)
                for k in [k for k, v in self.data.items() if v["exp"] < it]:
                    self.data.pop(k, None)
            if len(self.data) >= self.max_n:
                raise RuntimeError("verification session capacity reached")
            self.data[sid] = s
        return sid, dict(s)

    async def get(self, sid: str) -> Optional[dict]:
        async with self.lock:
            s = self.data.get(sid)
            if not s or s["exp"] < int(time.time()):
                self.data.pop(sid, None)
                return None
            return dict(s)

    async def update(self, sid: str, **kw):
        async with self.lock:
            if sid in self.data:
                self.data[sid].update(kw)

    async def consume(self, sid: str):
        async with self.lock:
            self.data.pop(sid, None)

def score_telemetry(t: dict, fp: dict, scope: Optional[dict] = None) -> tuple[int, str]:
    score, flags = 0, []
    pointer = int(t.get("mouse_events", 0) or 0) + int(t.get("touch_events", 0) or 0)
    keys = int(t.get("key_events", 0) or 0)
    scrolls = int(t.get("scroll_events", 0) or 0)
    focus = int(t.get("focus_changes", 0) or 0)
    elapsed = int(t.get("elapsed_ms", 0) or 0)
    if t.get("honeypot_value"):
        return 0, "honeypot"
    if pointer >= 1: score += 12
    if pointer >= 20: score += 14
    if float(t.get("entropy", 0) or 0) >= 0.30: score += 12
    if keys >= 3: score += 10
    if scrolls >= 1 or focus >= 1: score += 6
    if elapsed >= 600: score += 10
    if fp.get("canvas_hash"): score += 10
    if fp.get("webgl_hash"): score += 10
    if fp.get("timezone") and fp.get("languages"): score += 8
    if scope:
        if _header_get(scope, "accept-language"): score += 4
        else: score -= 10; flags.append("no-accept-lang")
        sec_ua = _header_get(scope, "sec-ch-ua").lower()
        if "headless" in sec_ua: score -= 50; flags.append("headless-ch")
    if fp.get("webdriver"): score -= 50; flags.append("webdriver")
    if "headless" in str(fp.get("platform", "")).lower(): score -= 50; flags.append("headless")
    if elapsed < 300: score -= 25; flags.append("too-fast")
    if pointer == 0 and keys == 0 and scrolls == 0 and focus == 0: score -= 20; flags.append("zero-interaction")
    cats = sum([pointer >= 3, keys >= 3, bool(fp.get("canvas_hash") and fp.get("webgl_hash")), elapsed >= 600, scrolls >= 1])
    if cats < 2:
        score = min(score, 25)
        flags.append(f"few-categories:{cats}")
    return max(0, min(100, score)), ",".join(flags) or "ok"

def make_puzzle() -> tuple[dict, str]:
    try:
        from PIL import Image, ImageDraw, ImageFont, ImageFilter
        text = "".join(secrets.choice(CAPTCHA_ALPHABET) for _ in range(6))
        W, H = 220, 80
        img = Image.new("RGB", (W, H), (250, 250, 250))
        draw = ImageDraw.Draw(img)
        for _ in range(500):
            c = 150 + secrets.randbelow(71)
            draw.point((secrets.randbelow(W), secrets.randbelow(H)), fill=(c, c, c))
        for _ in range(5):
            x0, y0 = secrets.randbelow(W), secrets.randbelow(H)
            x1, y1 = secrets.randbelow(W), secrets.randbelow(H)
            col = 120 + secrets.randbelow(90)
            draw.line((x0, y0, x1, y1), fill=(col, col, col), width=1)
        font = ImageFont.load_default()
        for p in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"):
            if os.path.exists(p):
                try:
                    font = ImageFont.truetype(p, 38)
                    break
                except Exception:
                    pass
        for i, ch in enumerate(text):
            dy = secrets.randbelow(11) - 5
            ch_img = Image.new("RGBA", (42, 54), (0, 0, 0, 0))
            cd = ImageDraw.Draw(ch_img)
            cd.text((4, 2), ch, font=font, fill=(20 + secrets.randbelow(85), 20 + secrets.randbelow(85), 20 + secrets.randbelow(85), 255))
            ang = secrets.randbelow(29) - 14
            rot = ch_img.rotate(ang, expand=True)
            img.paste(rot, (12 + i * 31, 12 + dy), rot)
        img = img.filter(ImageFilter.GaussianBlur(radius=0.5))
        buf = io.BytesIO()
        img.save(buf, format="PNG", optimize=True)
        return {"type": "image", "image_b64": base64.b64encode(buf.getvalue()).decode()}, text
    except Exception:
        a, b = 11 + secrets.randbelow(39), 11 + secrets.randbelow(39)
        op = ("+", "-", "*")[secrets.randbelow(3)]
        ans = a + b if op == "+" else (a - b if op == "-" else a * b)
        return {"type": "math", "expr": f"{a} {op} {b}"}, str(ans)

CHALLENGE_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Checking your browser…</title>
<style>
*{box-sizing:border-box}body{font-family:system-ui,sans-serif;background:#040914;color:#eaf2ff;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1rem}
.card{background:#0b1a33;border:1px solid #13284a;border-radius:16px;padding:2rem;max-width:460px;width:100%}
h1{font-size:1.15rem;margin:0 0 .4rem;color:#36d1ff}p{color:#8ea6c7;font-size:.88rem;line-height:1.5}
.bar{height:6px;background:#13284a;border-radius:3px;overflow:hidden;margin:1rem 0}.bar>div{height:100%;width:10%;background:linear-gradient(90deg,#36d1ff,#1b8cff);transition:width .3s}
input{width:100%;padding:.7rem;border-radius:8px;border:1px solid #13284a;background:#040914;color:#eaf2ff}
button{width:100%;margin-top:.8rem;padding:.8rem;border-radius:10px;border:0;background:#36d1ff;color:#02101f;font-weight:800;cursor:pointer}
.ok{color:#22e584}.err{color:#ef4444}
</style></head><body>
<div class="card">
  <h1>Verifying your browser</h1><p id="status">Initializing…</p>
  <div class="bar"><div id="prog"></div></div><div id="msg"></div>
  <div id="cap"><div id="puzzle-area"></div><input id="cap-answer" autocomplete="off"><button id="cap-btn">Submit</button></div>
</div>
<div style="position:absolute;left:-9999px" aria-hidden="true"><input id="honeypot" tabindex="-1" autocomplete="off"></div>
<script>(function(){
var p=new URLSearchParams(location.search),NEXT=p.get("next")||"/";
if(NEXT.charAt(0)!=="/"||NEXT.charAt(1)==="/")NEXT="/";
var S={sid:null,needCaptcha:false},T={m:0,t:0,k:0,s:0,f:0,start:Date.now(),pts:[],ang:[]};
function addPt(x,y){if(T.pts.length<300)T.pts.push([x,y]);if(T.pts.length>=2){var a=T.pts[T.pts.length-2],b=T.pts[T.pts.length-1];T.ang.push(Math.atan2(b[1]-a[1],b[0]-a[0]));}}
document.addEventListener("mousemove",function(e){T.m++;addPt(e.clientX,e.clientY);},{passive:true});
document.addEventListener("touchmove",function(e){T.t++;var x=e.touches[0];if(x)addPt(x.clientX,x.clientY);},{passive:true});
document.addEventListener("keydown",function(){T.k++;});
window.addEventListener("scroll",function(){T.s++;},{passive:true});
window.addEventListener("focus",function(){T.f++;});
function h32(s){var h=2166136261;for(var i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619);}return(h>>>0).toString(16);}
var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
function rotr(x,n){return(x>>>n)|(x<<(32-n));}
function sha256(msg){var b=[];for(var i=0;i<msg.length;i++)b.push(msg.charCodeAt(i)&255);var l=b.length*8;b.push(0x80);while(b.length%64!==56)b.push(0);b.push(0,0,0,0,(l>>>24)&255,(l>>>16)&255,(l>>>8)&255,l&255);var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];for(var o=0;o<b.length;o+=64){var w=new Array(64);for(var i=0;i<16;i++)w[i]=(b[o+i*4]<<24)|(b[o+i*4+1]<<16)|(b[o+i*4+2]<<8)|b[o+i*4+3];for(var i=16;i<64;i++){var s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>>3),s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)|0;}var a=H[0],c=H[1],d=H[2],e=H[3],f=H[4],g=H[5],h=H[6],j=H[7];for(var i=0;i<64;i++){var S1=rotr(f,6)^rotr(f,11)^rotr(f,25),ch=(f&g)^((~f)&h),t1=(j+S1+ch+K[i]+w[i])|0,S0=rotr(a,2)^rotr(a,13)^rotr(a,22),maj=(a&c)^(a&d)^(c&d),t2=(S0+maj)|0;j=h;h=g;g=f;f=(e+t1)|0;e=d;d=c;c=a;a=(t1+t2)|0;}H[0]=(H[0]+a)|0;H[1]=(H[1]+c)|0;H[2]=(H[2]+d)|0;H[3]=(H[3]+e)|0;H[4]=(H[4]+f)|0;H[5]=(H[5]+g)|0;H[6]=(H[6]+h)|0;H[7]=(H[7]+j)|0;}var out="";for(var i=0;i<8;i++)out+=("00000000"+((H[i]>>>0).toString(16))).slice(-8);return out;}
function solvePow(nonce,diff){return new Promise(function(res,rej){var tgt="0".repeat(diff),n=0,t0=Date.now();function step(){if(Date.now()-t0>60000){rej(new Error("timeout"));return;}for(var e=n+3000;n<e;n++){if(sha256(nonce+":"+n).indexOf(tgt)===0){res(n);return;}}setTimeout(step,0);}step();});}
var capEl=document.getElementById("cap"),capBtn=document.getElementById("cap-btn"),capIn=document.getElementById("cap-answer"),msgEl=document.getElementById("msg"),prEl=document.getElementById("prog");
async function subCap(){if(!S.needCaptcha||!capIn.value.trim())return;capBtn.disabled=true;var r=await fetch("/__bot/captcha",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({sid:S.sid,answer:capIn.value.trim()})});var d=await r.json();if(d.ok){msgEl.className="ok";msgEl.textContent="Verified";setTimeout(function(){location.href=NEXT;},200);}else{msgEl.className="err";msgEl.textContent=d.error||"Wrong";capBtn.disabled=false;}}
capBtn.addEventListener("click",subCap);capIn.addEventListener("keypress",function(e){if(e.key==="Enter")subCap();});
document.addEventListener("DOMContentLoaded",async function(){
  prEl.style.width="20%";var d=await(await fetch("/__bot/challenge?format=json")).json();S.sid=d.sid;
  prEl.style.width="50%";var ans=await solvePow(d.pow.nonce,d.pow.difficulty);
  var bk={},uq=0;for(var i=0;i<T.ang.length;i++){var b=Math.floor(T.ang[i]*8);if(!bk[b]){bk[b]=1;uq++;}}
  var fp={timezone:Intl.DateTimeFormat().resolvedOptions().timeZone||"",languages:navigator.language||"",platform:navigator.platform||"",webdriver:!!navigator.webdriver};
  try{var cv=document.createElement("canvas"),cx=cv.getContext("2d");cx.fillText("HS",2,10);fp.canvas_hash=h32(cv.toDataURL());}catch(e){}
  try{var gl=document.createElement("canvas").getContext("webgl");if(gl)fp.webgl_hash=h32(String(gl.getParameter(gl.VENDOR)));}catch(e){}
  var out=await(await fetch("/__bot/submit",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({sid:S.sid,pow_answer:ans,honeypot_value:document.getElementById("honeypot").value,telemetry:{mouse_events:T.m,touch_events:T.t,key_events:T.k,scroll_events:T.s,focus_changes:T.f,elapsed_ms:Date.now()-T.start,entropy:Math.min(1,uq/24),honeypot_value:document.getElementById("honeypot").value},fingerprint:fp})})).json();
  prEl.style.width="100%";
  if(out.ok&&out.verified){msgEl.className="ok";msgEl.textContent="Verified";setTimeout(function(){location.href=NEXT;},200);}
  else if(out.need_captcha){S.needCaptcha=true;var area=document.getElementById("puzzle-area");area.innerHTML="";if(out.puzzle.type==="image"){var im=document.createElement("img");im.src="data:image/png;base64,"+out.puzzle.image_b64;area.appendChild(im);}else{var c=document.createElement("canvas");c.width=260;c.height=70;var x=c.getContext("2d");x.fillStyle="#fff";x.fillRect(0,0,260,70);x.fillStyle="#000";x.font="bold 28px sans-serif";x.fillText(out.puzzle.expr+" = ?",25,42);area.appendChild(c);}capEl.style.display="block";capIn.focus();}
  else{msgEl.className="err";msgEl.textContent=out.error||"Blocked";}
});
})();</script></body></html>"""

class BotShieldMiddleware:
    def __init__(self, app, cfg: Optional[VerifyConfig] = None, on_ban: Optional[OnBanCallback] = None, metrics: Optional[MetricsCounter] = None, under_attack_fn: Optional[Callable[[], bool]] = None):
        self.app, self.cfg, self.on_ban, self.metrics = app, cfg or VerifyConfig(), on_ban, metrics
        self.under_attack_fn = under_attack_fn
        self.sessions = SessionStore(self.cfg.session_ttl, self.cfg.max_sessions)
        self.ch_rate = TokenBucket(self.cfg.challenge_rate_capacity, self.cfg.challenge_rate_refill)
        self.sub_rate = TokenBucket(self.cfg.submit_rate_capacity, self.cfg.submit_rate_refill)

    def _ua_hash(self, ua: str) -> str:
        return hashlib.sha256(ua.encode("latin-1", errors="ignore")).hexdigest()[:16]

    def _sign(self, payload: str) -> str:
        return hmac.new(self.cfg.secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()

    def _make_cookie(self, ip: str, ua: str) -> tuple[str, str]:
        payload = f"v4|{ip}|{self._ua_hash(ua)}|{int(time.time()) + self.cfg.cookie_ttl}|{secrets.token_hex(6)}"
        tok = base64.urlsafe_b64encode(f"{payload}|{self._sign(payload)}".encode()).decode()
        sec = "; Secure" if self.cfg.cookie_secure else ""
        return ("Set-Cookie", f"{self.cfg.cookie_name}={tok}; Max-Age={self.cfg.cookie_ttl}; HttpOnly; SameSite=Lax; Path=/{sec}")

    def _check_cookie(self, tok: Optional[str], ip: str, ua: str) -> bool:
        if not tok or len(tok) > 512 or not tok.isascii():
            return False
        try:
            raw = base64.urlsafe_b64decode(tok.encode("ascii")).decode("utf-8")
            payload, sig = raw.rsplit("|", 1)
            if not hmac.compare_digest(sig, self._sign(payload)):
                return False
            parts = payload.split("|")
            if len(parts) != 5:
                return False
            ver, cip, cua, exp, _ = parts
            if ver != "v4" or int(exp) < int(time.time()):
                return False
            if cua != self._ua_hash(ua):
                return False
            if self.cfg.cookie_ip_mode == "exact":
                return cip == ip
            if self.cfg.cookie_ip_mode == "subnet":
                return _same_subnet(cip, ip)
            return True
        except Exception:
            return False

    def gc_sessions(self):
        now = int(time.time())
        for k in [k for k, v in list(self.sessions.data.items()) if v['exp'] < now]:
            self.sessions.data.pop(k, None)

    def gc(self):
        self.ch_rate.gc()
        self.sub_rate.gc()
        self.gc_sessions()

    async def _json(self, send, status: int, obj: dict, extra=None):
        body = json.dumps(obj, separators=(",", ":")).encode()
        hdrs = [(b"content-type", b"application/json; charset=utf-8"), (b"content-length", str(len(body)).encode()), (b"cache-control", b"no-store"), *SECURITY_HEADERS]
        if extra:
            for k, v in extra:
                hdrs.append((k.lower().encode(), v.encode()))
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": body})

    async def _read_json(self, receive) -> Optional[dict]:
        raw, err = await _read_body_limited(receive, self.cfg.max_json_bytes, timeout=8.0)
        if err or not raw:
            return None
        try:
            obj = json.loads(raw.decode("utf-8", errors="ignore"))
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path, method = scope.get("path", "/"), scope.get("method", "GET")
        ip = _extract_ip(scope, self.cfg.trust_xff, self.cfg.trusted_proxies)
        ua = _header_get(scope, "user-agent")
        ua_h = self._ua_hash(ua)
        under_attack = bool(self.under_attack_fn and self.under_attack_fn())

        if method == "GET" and path == "/__bot/health":
            await self._json(send, 200, {"ok": True, "under_attack": under_attack})
            return
        if method == "GET" and path == "/__bot/challenge":
            if not self.ch_rate.consume(ip):
                await self._json(send, 429, {"ok": False, "error": "rate-limit"}, [("Retry-After", "30")])
                return
            qs = (scope.get("query_string") or b"").decode("latin-1")
            if "text/html" in _header_get(scope, "accept") and "format=json" not in qs.split("&"):
                body = CHALLENGE_HTML.encode("utf-8")
                await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/html; charset=utf-8"), (b"content-length", str(len(body)).encode()), (b"cache-control", b"no-store"), *SECURITY_HEADERS]})
                await send({"type": "http.response.body", "body": body})
                return
            diff = self.cfg.pow_difficulty + (self.cfg.under_attack_pow_boost if under_attack else 0)
            try:
                sid, s = await self.sessions.create(ip, ua_h, min(6, diff))
            except RuntimeError:
                await self._json(send, 503, {"ok": False, "error": "challenge-capacity"}, [("Retry-After", "10")])
                return
            await self._json(send, 200, {"sid": sid, "pow": {"nonce": s["nonce"], "difficulty": s["difficulty"]}, "expires_in": self.cfg.session_ttl})
            return
        if method == "POST" and path == "/__bot/submit":
            if not self.sub_rate.consume(ip):
                await self._json(send, 429, {"ok": False, "error": "rate-limit"}, [("Retry-After", "30")])
                return
            data = await self._read_json(receive)
            if not data:
                await self._json(send, 400, {"ok": False, "error": "bad-json"})
                return
            sid = str(data.get("sid") or "")
            s = await self.sessions.get(sid)
            if not s or s["ip"] != ip or s["ua_hash"] != ua_h:
                await self._json(send, 400, {"ok": False, "error": "invalid-session"})
                return
            if data.get("honeypot_value"):
                await self.sessions.consume(sid)
                if self.metrics: self.metrics.inc("bot_honeypot")
                if self.on_ban: self.on_ban(ip, self.cfg.ban_duration, "bot-honeypot")
                await self._json(send, 403, {"ok": False, "blocked": True, "error": "honeypot"})
                return
            try:
                ans = int(data.get("pow_answer"))
                if ans < 0:
                    raise ValueError
            except Exception:
                await self.sessions.consume(sid)
                await self._json(send, 400, {"ok": False, "error": "bad-pow"})
                return
            if not hashlib.sha256(f"{s['nonce']}:{ans}".encode()).hexdigest().startswith("0" * s["difficulty"]):
                await self.sessions.consume(sid)
                await self._json(send, 400, {"ok": False, "error": "bad-pow"})
                return
            solve_ms = int(time.time() * 1000) - s["created_ms"]
            score, flags = score_telemetry(data.get("telemetry") or {}, data.get("fingerprint") or {}, scope)
            if solve_ms < self.cfg.min_solve_ms:
                score = max(0, score - 25)
                flags = f"{flags},pow-instant" if flags != "ok" else "pow-instant"
            pass_threshold = self.cfg.auto_pass_score + (15 if under_attack else 0)
            if score >= pass_threshold and not under_attack:
                await self.sessions.consume(sid)
                if self.metrics: self.metrics.inc("bot_pass_auto")
                await self._json(send, 200, {"ok": True, "verified": True, "score": score, "flags": flags}, [self._make_cookie(ip, ua)])
                return
            if score < self.cfg.min_pass_score:
                await self.sessions.consume(sid)
                if self.metrics: self.metrics.inc("bot_low_score")
                if self.on_ban: self.on_ban(ip, self.cfg.ban_duration, f"bot-low-score:{flags}")
                await self._json(send, 403, {"ok": False, "blocked": True, "error": "low-score", "score": score, "flags": flags})
                return
            puzzle, answer = make_puzzle()
            ans_str = answer.upper() if puzzle["type"] == "image" else answer
            ph = hmac.new(self.cfg.secret_key.encode(), ans_str.encode(), hashlib.sha256).hexdigest()
            await self.sessions.update(sid, stage="captcha", puzzle_hash=ph, answer_upper=(puzzle["type"] == "image"), attempts=0, score=score)
            await self._json(send, 200, {"ok": False, "need_captcha": True, "sid": sid, "puzzle": puzzle, "score": score, "flags": flags})
            return
        if method == "POST" and path == "/__bot/captcha":
            if not self.sub_rate.consume(ip):
                await self._json(send, 429, {"ok": False, "error": "rate-limit"}, [("Retry-After", "30")])
                return
            data = await self._read_json(receive)
            if not data:
                await self._json(send, 400, {"ok": False, "error": "bad-json"})
                return
            sid = str(data.get("sid") or "")
            s = await self.sessions.get(sid)
            if not s or s["ip"] != ip or s["ua_hash"] != ua_h or s.get("stage") != "captcha" or not s.get("puzzle_hash"):
                await self._json(send, 400, {"ok": False, "error": "invalid-session"})
                return
            if s["attempts"] >= self.cfg.max_captcha_attempts:
                await self.sessions.consume(sid)
                if self.metrics: self.metrics.inc("bot_captcha_bruteforce")
                if self.on_ban: self.on_ban(ip, self.cfg.ban_duration, "bot-captcha-bruteforce")
                await self._json(send, 403, {"ok": False, "blocked": True, "error": "too-many-attempts"})
                return
            ans = str(data.get("answer") or "").strip()
            if s.get("answer_upper"): ans = ans.upper()
            got = hmac.new(self.cfg.secret_key.encode(), ans.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(got, s["puzzle_hash"]):
                await self.sessions.update(sid, attempts=s["attempts"] + 1)
                await self._json(send, 400, {"ok": False, "error": "wrong-answer", "remaining": self.cfg.max_captcha_attempts - (s["attempts"] + 1)})
                return
            await self.sessions.consume(sid)
            if self.metrics: self.metrics.inc("bot_pass_captcha")
            await self._json(send, 200, {"ok": True, "verified": True, "score": s.get("score", -1)}, [self._make_cookie(ip, ua)])
            return

        if not self.cfg.enforce or any(path.startswith(p) for p in self.cfg.skip_prefixes):
            await self.app(scope, receive, send)
            return
        if not under_attack and path in self.cfg.exempt_paths:
            await self.app(scope, receive, send)
            return

        cookie_hdr = _header_get(scope, "cookie")
        tok = None
        for part in cookie_hdr.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == self.cfg.cookie_name:
                    tok = v.strip()
                    break
        if self._check_cookie(tok, ip, ua):
            await self.app(scope, receive, send)
            return
        if "text/html" in _header_get(scope, "accept"):
            qs = (scope.get("query_string") or b"").decode("latin-1")
            loc = "/__bot/challenge?next=" + quote(path + ("?" + qs if qs else ""), safe="")
            await send({"type": "http.response.start", "status": 302, "headers": [(b"location", loc.encode("latin-1")), (b"content-length", b"0"), *SECURITY_HEADERS]})
            await send({"type": "http.response.body", "body": b""})
            return
        await self._json(send, 403, {"ok": False, "error": "verification-required", "challenge_url": "/__bot/challenge"})

def create_shield_app(inner_app, v_cfg: Optional[VerifyConfig] = None, on_ban: Optional[OnBanCallback] = None):
    from fastapi import FastAPI
    metrics = MetricsCounter()
    cfg = v_cfg or VerifyConfig()
    app = FastAPI(title="guard Human Shield", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/app", inner_app)
    mw = BotShieldMiddleware(app, cfg, on_ban=on_ban, metrics=metrics)
    return mw, metrics

def _cfg_from_env() -> VerifyConfig:
    proxies = _parse_networks(os.getenv("L4_TRUSTED_PROXIES", ""))
    trust_xff = os.getenv("L4_TRUST_XFF", "false").lower() == "true"
    return VerifyConfig(
        enforce=os.getenv("ENFORCE", "true").lower() == "true",
        trust_xff=trust_xff,
        trusted_proxies=proxies,
        cookie_secure=os.getenv("COOKIE_SECURE", "true").lower() == "true",
        pow_difficulty=int(os.getenv("POW_DIFFICULTY", "3")),
        auto_pass_score=int(os.getenv("AUTO_PASS_SCORE", "55")),
        min_pass_score=int(os.getenv("MIN_PASS_SCORE", "20")),
        cookie_ip_mode=os.getenv("COOKIE_IP_MODE", "subnet"),
    )

if __name__ == "__main__":
    import uvicorn
    from fastapi import FastAPI
    cfg = _cfg_from_env()
    inner = FastAPI()
    @inner.get("/")
    async def root():
        return {"ok": True, "msg": "human-verified"}
    app, _ = create_shield_app(inner, cfg)
    uvicorn.run(
        app,
        host=os.getenv("SHIELD_LISTEN_HOST", "127.0.0.1"),
        port=int(os.getenv("SHIELD_LISTEN_PORT", "8091")),
        log_level="warning",
    )
