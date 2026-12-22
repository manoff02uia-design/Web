# py_bot_shield.py
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import io
import json
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote

log = logging.getLogger("bot_shield")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)


def _read_secret(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            s = f.read().strip()
        if len(s) < 32:
            return None
        try:
            st = os.stat(path)
            if st.st_mode & 0o077:
                log.warning("Secret file %s has loose permissions %o", path, st.st_mode)
        except Exception:
            pass
        return s
    except FileNotFoundError:
        return None
    except Exception:
        return None


def _load_or_create_secret() -> str:
    env = os.getenv("SECRET_KEY", "").strip()
    if env:
        if len(env) < 32:
            raise RuntimeError("SECRET_KEY must be >= 32 chars")
        if "CHANGE_ME" in env.upper() or "changeme" in env.lower():
            raise RuntimeError("SECRET_KEY contains placeholder")
        return env
    path = os.getenv("SECRET_FILE", ".bot_shield_secret")
    s = _read_secret(path)
    if s:
        return s
    try:
        import fcntl
        lfd = os.open(path + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX)
            s = _read_secret(path)
            if s:
                return s
            new_secret = secrets.token_urlsafe(48)
            tmp = path + ".tmp." + secrets.token_hex(4)
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(new_secret)
            try:
                os.chmod(tmp, 0o600)
            except Exception:
                pass
            os.replace(tmp, path)
            return new_secret
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(lfd)
            except Exception:
                pass
    except ImportError:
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
    except Exception:
        return new_secret


@dataclass
class VerifyConfig:
    secret_key: str = field(default_factory=_load_or_create_secret)
    cookie_name: str = "ng_v"
    cookie_ttl: int = 3600
    session_ttl: int = 180
    pow_difficulty: int = 3
    auto_pass_score: int = 55
    min_pass_score: int = 20
    max_sessions: int = 200000
    enforce: bool = True
    trust_xff: bool = True
    skip_prefixes: tuple = ("/__bot", "/static", "/healthz", "/favicon.ico")
    exempt_paths: tuple = ("/", "/privacy", "/terms")
    challenge_rate_capacity: int = 10
    challenge_rate_refill: float = 0.2
    submit_rate_capacity: int = 10
    submit_rate_refill: float = 0.2
    max_captcha_attempts: int = 3
    cookie_ip_mode: str = "subnet"
    pow_timeout_ms: int = 60000

    def __post_init__(self):
        if len(self.secret_key) < 32:
            raise ValueError("secret_key must be >= 32 chars")
        if not (1 <= self.pow_difficulty <= 5):
            raise ValueError("pow_difficulty must be 1..5")
        if not (0 <= self.min_pass_score <= self.auto_pass_score <= 100):
            raise ValueError("scores invalid")
        if not (60 <= self.cookie_ttl <= 30 * 86400):
            raise ValueError("cookie_ttl invalid")
        if not (30 <= self.session_ttl <= 3600):
            raise ValueError("session_ttl invalid")
        if self.challenge_rate_capacity < 1 or self.submit_rate_capacity < 1:
            raise ValueError("rate capacities must be >= 1")
        if self.challenge_rate_refill <= 0 or self.submit_rate_refill <= 0:
            raise ValueError("rate refills must be > 0")
        if self.max_sessions < 100:
            raise ValueError("max_sessions must be >= 100")
        if not (1 <= self.max_captcha_attempts <= 10):
            raise ValueError("max_captcha_attempts must be 1..10")
        if self.cookie_ip_mode not in ("exact", "subnet", "off"):
            raise ValueError("cookie_ip_mode invalid")
        if self.pow_timeout_ms < 1000:
            raise ValueError("pow_timeout_ms must be >= 1000")


def _now_ns() -> int:
    return time.monotonic_ns()


def _now_sec() -> int:
    return int(time.time())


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


def _header_get(scope: dict, name: str, default: str = "") -> str:
    v = _find_header(scope, name.lower().encode("ascii"))
    return v if v is not None else default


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


def _ip_match(mode: str, cookie_ip: str, req_ip: str) -> bool:
    if mode == "off":
        return True
    if cookie_ip == req_ip:
        return True
    if mode == "exact":
        return False
    if ":" in cookie_ip and ":" in req_ip:
        return ":".join(cookie_ip.split(":")[:4]) == ":".join(req_ip.split(":")[:4])
    if "." in cookie_ip and "." in req_ip:
        return ".".join(cookie_ip.split(".")[:3]) == ".".join(req_ip.split(".")[:3])
    return False


def _sign(secret: str, payload: str) -> str:
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def _pack(secret: str, payload: str) -> str:
    return base64.urlsafe_b64encode(
        f"{payload}|{_sign(secret, payload)}".encode()
    ).decode()


def _unpack(secret: str, token: str, max_len: int = 512) -> Optional[str]:
    if not token or len(token) > max_len:
        return None
    try:
        token.encode("ascii")
    except UnicodeEncodeError:
        return None
    for c in token:
        if not (c.isalnum() or c in "-_="):
            return None
    try:
        raw_bytes = base64.urlsafe_b64decode(token.encode("ascii"))
    except Exception:
        return None
    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if raw.count("|") < 1:
        return None
    payload, sig = raw.rsplit("|", 1)
    if len(sig) != 64:
        return None
    try:
        int(sig, 16)
    except ValueError:
        return None
    if not hmac.compare_digest(sig, _sign(secret, payload)):
        return None
    return payload


def _ua_hash(ua: str) -> str:
    return hashlib.sha256(ua.encode("latin-1", errors="ignore")).hexdigest()[:16]


def _captcha_hmac(secret: str, answer: str) -> str:
    return hmac.new(secret.encode(), answer.encode(), hashlib.sha256).hexdigest()


def _pow_ok(nonce: str, answer: int, difficulty: int) -> bool:
    h = hashlib.sha256(f"{nonce}:{answer}".encode()).hexdigest()
    return h.startswith("0" * difficulty)


def _get_cookie_single(scope: dict, name: str) -> Optional[str]:
    hdr = _header_get(scope, "cookie")
    if not hdr:
        return None
    found = None
    for part in hdr.split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip() == name:
            if found is not None:
                return None
            found = v.strip()
    if found is None:
        return None
    if len(found) > 512 or not found.isascii():
        return None
    for c in found:
        if not (c.isalnum() or c in "-_="):
            return None
    return found


class TokenBucket:
    __slots__ = ("cap", "refill", "buckets")

    def __init__(self, cap: float, refill: float):
        self.cap = float(cap)
        self.refill = float(refill)
        self.buckets: dict[str, list] = {}

    def consume(self, key: str, cost: float = 1.0) -> bool:
        now = _now_ns()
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

    def gc(self, stale_ns: int = 600_000_000_000):
        now = _now_ns()
        for k in list(self.buckets):
            if now - self.buckets[k][1] > stale_ns:
                self.buckets.pop(k, None)


class SessionStore:
    __slots__ = ("ttl", "max_n", "data", "lock")

    def __init__(self, ttl: int, max_n: int):
        self.ttl = ttl
        self.max_n = max_n
        self.data: dict[str, dict] = {}
        self.lock = asyncio.Lock()

    async def create(self, ip: str, difficulty: int) -> tuple[str, dict]:
        sid = secrets.token_urlsafe(16)
        s = {
            "ip": ip,
            "nonce": secrets.token_urlsafe(16),
            "difficulty": difficulty,
            "exp": _now_sec() + self.ttl,
            "used": False,
            "stage": "pow",
            "puzzle_hash": None,
            "answer_upper": False,
            "attempts": 0,
            "score": 0,
        }
        async with self.lock:
            if len(self.data) >= self.max_n:
                self._gc_locked()
            self.data[sid] = s
        return sid, dict(s)

    async def get(self, sid: str) -> Optional[dict]:
        async with self.lock:
            s = self.data.get(sid)
            if not s:
                return None
            if s["exp"] < _now_sec() or s["used"]:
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

    def _gc_locked(self):
        now = _now_sec()
        for k in list(self.data):
            s = self.data[k]
            if s["exp"] < now or s["used"]:
                self.data.pop(k, None)


def _signal_categories(t: dict, fp: dict) -> int:
    cats = 0
    pointer = int(t.get("mouse_events", 0) or 0) + int(t.get("touch_events", 0) or 0)
    if pointer >= 3:
        cats += 1
    if int(t.get("key_events", 0) or 0) >= 3:
        cats += 1
    if fp.get("canvas_hash") and fp.get("webgl_hash"):
        cats += 1
    if int(t.get("elapsed_ms", 0) or 0) >= 600:
        cats += 1
    if int(t.get("scroll_events", 0) or 0) >= 1:
        cats += 1
    return cats


def score_telemetry(t: dict, fp: dict) -> tuple[int, str]:
    score = 0
    flags = []

    pointer = int(t.get("mouse_events", 0) or 0) + int(t.get("touch_events", 0) or 0)
    entropy = float(t.get("entropy", 0) or 0)
    path_len = float(t.get("path_length", 0) or 0)
    vel_var = float(t.get("velocity_variance", 0) or 0)
    curvature = float(t.get("curvature", 0) or 0)
    jitter = float(t.get("jitter", 0) or 0)
    keys = int(t.get("key_events", 0) or 0)
    scrolls = int(t.get("scroll_events", 0) or 0)
    focus = int(t.get("focus_changes", 0) or 0)
    elapsed = int(t.get("elapsed_ms", 0) or 0)

    if pointer >= 1: score += 4
    if pointer >= 5: score += 8
    if pointer >= 20: score += 10
    if pointer >= 60: score += 6
    if entropy >= 0.30: score += 8
    if entropy >= 0.50: score += 6
    if path_len >= 100: score += 4
    if path_len >= 400: score += 4
    if vel_var >= 0.15: score += 6
    if curvature >= 0.05: score += 4
    if jitter >= 0.03: score += 4

    if keys >= 1: score += 4
    if keys >= 3: score += 4
    if keys >= 6: score += 6
    if keys >= 10: score += 4
    if pointer == 0 and keys >= 3: score += 10
    if pointer == 0 and keys >= 6: score += 6
    if scrolls >= 1: score += 4
    if focus >= 1: score += 4

    if elapsed >= 600: score += 6
    if elapsed >= 1500: score += 4
    if elapsed >= 4000: score += 2

    if fp.get("canvas_hash"): score += 8
    if fp.get("webgl_hash"): score += 8
    if fp.get("screen"): score += 4
    if fp.get("timezone"): score += 4
    if fp.get("languages"): score += 4
    if fp.get("platform") and int(fp.get("hardwareConcurrency", 0) or 0) > 0:
        score += 4

    if fp.get("webdriver"):
        score -= 50
        flags.append("webdriver")
    if "headless" in str(fp.get("platform", "")).lower():
        score -= 50
        flags.append("headless")
    outer = fp.get("outer")
    if outer == [0, 0] or fp.get("outer_zero"):
        score -= 20
        flags.append("zero-outer")
    if not fp.get("canvas_hash") and not fp.get("webgl_hash"):
        score -= 15
        flags.append("no-graphics-fp")
    if elapsed < 300:
        score -= 25
        flags.append("too-fast")
    if pointer == 0 and keys == 0 and scrolls == 0 and focus == 0:
        score -= 20
        flags.append("zero-interaction")

    if t.get("honeypot_value"):
        return 0, "honeypot"

    cats = _signal_categories(t, fp)
    if cats < 2:
        score = min(score, 25)
        flags.append(f"few-categories:{cats}")

    return max(0, min(100, score)), ",".join(flags) or "ok"


CAPTCHA_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def _pillow_ok() -> bool:
    try:
        import PIL  # noqa
        from PIL import Image, ImageDraw, ImageFont, ImageFilter  # noqa
        return True
    except Exception:
        return False


def _srange(n: int) -> int:
    return secrets.randbelow(n)


def _make_image_captcha() -> tuple[dict, str]:
    from PIL import Image, ImageDraw, ImageFont, ImageFilter

    text = "".join(secrets.choice(CAPTCHA_ALPHABET) for _ in range(6))
    W, H = 220, 80
    img = Image.new("RGB", (W, H), (250, 250, 250))
    draw = ImageDraw.Draw(img)

    for _ in range(600):
        x, y = _srange(W), _srange(H)
        c = 150 + _srange(71)
        draw.point((x, y), fill=(c, c, c))
    for _ in range(8):
        x1, y1 = _srange(W), _srange(H)
        x2, y2 = _srange(W), _srange(H)
        c = 120 + _srange(81)
        draw.line([(x1, y1), (x2, y2)], fill=(c, c, c), width=2)

    font = None
    for path in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    ):
        if os.path.exists(path):
            try:
                font = ImageFont.truetype(path, 40)
                break
            except Exception:
                continue
    if font is None:
        font = ImageFont.load_default()

    for i, ch in enumerate(text):
        ch_img = Image.new("RGBA", (60, 70), (0, 0, 0, 0))
        cd = ImageDraw.Draw(ch_img)
        cd.text(
            (8, 8), ch, font=font,
            fill=(20 + _srange(101), 20 + _srange(101), 20 + _srange(101), 255),
        )
        angle = -30 + _srange(61)
        ch_img = ch_img.rotate(angle, expand=1,
                               fillcolor=(0, 0, 0, 0), resample=Image.BICUBIC)
        img.paste(
            ch_img,
            (15 + i * 30 + (-4 + _srange(9)), 10 + (-6 + _srange(13))),
            ch_img,
        )

    img = img.filter(ImageFilter.GaussianBlur(radius=0.5))
    buf = io.BytesIO()
    img.save(buf, format="PNG", optimize=True)
    return (
        {"type": "image", "image_b64": base64.b64encode(buf.getvalue()).decode()},
        text,
    )


def _make_math_captcha() -> tuple[dict, str]:
    a = 11 + _srange(39)
    b = 11 + _srange(39)
    op = ("+", "-", "*")[_srange(3)]
    ans = a + b if op == "+" else (a - b if op == "-" else a * b)
    return {"type": "math", "expr": f"{a} {op} {b}"}, str(ans)


def make_puzzle() -> tuple[dict, str]:
    if _pillow_ok():
        try:
            return _make_image_captcha()
        except Exception as e:
            log.warning("Image CAPTCHA failed: %s; fallback math", e)
    return _make_math_captcha()


CHALLENGE_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Checking your browser…</title>
<style>
  *{box-sizing:border-box}
  body{font-family:system-ui,-apple-system,sans-serif;background:#040914;color:#eaf2ff;
       margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:1rem}
  .card{background:#0b1a33;border:1px solid #13284a;border-radius:16px;padding:2rem;
        max-width:480px;width:100%;box-shadow:0 20px 60px rgba(0,0,0,.5)}
  h1{font-size:1.2rem;margin:0 0 .4rem;color:#36d1ff}
  p{color:#8ea6c7;font-size:.88rem;margin:.4rem 0 1rem;line-height:1.5}
  .bar{height:6px;background:#13284a;border-radius:3px;overflow:hidden;margin:1rem 0}
  .bar>div{height:100%;width:10%;background:linear-gradient(90deg,#36d1ff,#1b8cff);
           border-radius:3px;transition:width .3s}
  .status{font-size:.85rem;color:#8ea6c7;min-height:1.2em}
  .msg{font-size:.88rem;font-weight:600;margin-top:.8rem;min-height:1.2em}
  #cap{display:none;margin-top:1rem;padding-top:1rem;border-top:1px solid #13284a}
  #cap img,#cap canvas{display:block;margin:.5rem 0;border-radius:8px;
                       border:1px solid #13284a;max-width:100%;background:#fff}
  input{width:100%;padding:.7rem;border-radius:8px;border:1px solid #13284a;
        background:#040914;color:#eaf2ff;font-size:1rem}
  input:focus{outline:none;border-color:#36d1ff}
  button{width:100%;margin-top:.8rem;padding:.8rem;border-radius:10px;border:0;
         background:linear-gradient(135deg,#36d1ff,#1b8cff);color:#02101f;
         font-weight:800;cursor:pointer;font-size:.95rem}
  button:disabled{opacity:.4;cursor:not-allowed}
  .ok{color:#22e584}
  .err{color:#ef4444}
</style>
</head>
<body>
<div class="card">
  <h1>🛡️ Verifying your browser</h1>
  <p>Automatically checking your browser. A CAPTCHA appears only if needed.</p>
  <div class="bar"><div id="prog"></div></div>
  <div id="status" class="status">Initializing…</div>
  <div id="msg" class="msg"></div>
  <div id="cap">
    <div style="font-size:.8rem;color:#8ea6c7;text-transform:uppercase;
         letter-spacing:.06em;font-weight:700;margin-bottom:.4rem">
      Additional check required
    </div>
    <div id="puzzle-area"></div>
    <input id="cap-answer" placeholder="Your answer" autocomplete="off"
           autocapitalize="characters" spellcheck="false">
    <button id="cap-btn">Submit</button>
  </div>
</div>
<div style="position:absolute;left:-9999px;top:-9999px" aria-hidden="true">
  <input id="honeypot" tabindex="-1" autocomplete="off">
</div>
<script>
(function(){
  var params = new URLSearchParams(location.search);
  var NEXT = params.get("next") || "/";
  if (NEXT.charAt(0) !== "/") NEXT = "/";
  var POW_TIMEOUT_MS = 60000;

  var S = {sid: null, needCaptcha: false};
  var T = {
    mouse_events: 0, touch_events: 0, key_events: 0,
    scroll_events: 0, focus_changes: 0,
    started_ms: Date.now(), points: [], velocities: [], angles: []
  };

  function addPoint(x, y){
    var now = performance.now();
    if (T.points.length < 300) T.points.push([x, y, now]);
    if (T.points.length >= 2){
      var p1 = T.points[T.points.length - 2];
      var p2 = T.points[T.points.length - 1];
      var dx = p2[0] - p1[0], dy = p2[1] - p1[1];
      var dt = Math.max(1, p2[2] - p1[2]);
      T.velocities.push(Math.sqrt(dx*dx + dy*dy) / dt);
      T.angles.push(Math.atan2(dy, dx));
    }
  }

  document.addEventListener("mousemove", function(e){
    T.mouse_events++; addPoint(e.clientX, e.clientY);
  }, {passive:true});
  document.addEventListener("touchstart", function(e){
    T.touch_events++; var t=e.touches[0]; if(t) addPoint(t.clientX, t.clientY);
  }, {passive:true});
  document.addEventListener("touchmove", function(e){
    T.touch_events++; var t=e.touches[0]; if(t) addPoint(t.clientX, t.clientY);
  }, {passive:true});
  document.addEventListener("keydown", function(){ T.key_events++; });
  window.addEventListener("scroll", function(){ T.scroll_events++; }, {passive:true});
  document.addEventListener("visibilitychange", function(){ T.focus_changes++; });
  window.addEventListener("focus", function(){ T.focus_changes++; });
  window.addEventListener("blur", function(){ T.focus_changes++; });

  function computeBehavior(){
    var pts=T.points, pathLen=0;
    for (var i=1;i<pts.length;i++){
      var dx=pts[i][0]-pts[i-1][0], dy=pts[i][1]-pts[i-1][1];
      pathLen += Math.sqrt(dx*dx + dy*dy);
    }
    var buckets={}, uniq=0;
    for (var i=0;i<T.angles.length;i++){
      var b=Math.floor(T.angles[i]*8);
      if(!buckets[b]){ buckets[b]=1; uniq++; }
    }
    var entropy=Math.min(1, uniq/24);
    var velVar=0;
    if (T.velocities.length>=3){
      var sum=0; for(var i=0;i<T.velocities.length;i++) sum+=T.velocities[i];
      var mean=sum/T.velocities.length;
      var vs=0; for(var i=0;i<T.velocities.length;i++){
        var d=T.velocities[i]-mean; vs+=d*d;
      }
      velVar=Math.sqrt(vs/T.velocities.length)/(mean+0.001);
    }
    var direct=0;
    if (pts.length>=2){
      var dx=pts[pts.length-1][0]-pts[0][0];
      var dy=pts[pts.length-1][1]-pts[0][1];
      direct=Math.sqrt(dx*dx+dy*dy);
    }
    var curvature = direct>5 ? Math.min(1, pathLen/direct - 1) : 0;
    var tiny=0;
    for(var i=0;i<T.velocities.length;i++) if(T.velocities[i]<0.05) tiny++;
    var jitter = T.velocities.length ? tiny/T.velocities.length : 0;

    return {
      mouse_events: T.mouse_events, touch_events: T.touch_events,
      key_events: T.key_events, scroll_events: T.scroll_events,
      focus_changes: T.focus_changes, elapsed_ms: Date.now()-T.started_ms,
      path_length: pathLen, entropy: entropy, velocity_variance: velVar,
      curvature: curvature, jitter: jitter,
      is_touch: ("ontouchstart" in window) || (navigator.maxTouchPoints > 0),
      honeypot_value: document.getElementById("honeypot").value || ""
    };
  }

  function hashString(s){
    var h=2166136261;
    for(var i=0;i<s.length;i++){
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h>>>0).toString(16);
  }

  function fingerprint(){
    var fp = {
      screen: [screen.width, screen.height, screen.colorDepth],
      outer: [window.outerWidth, window.outerHeight],
      timezone: (Intl.DateTimeFormat().resolvedOptions().timeZone) || "",
      languages: navigator.languages ? navigator.languages.join(",") : (navigator.language||""),
      platform: navigator.platform || "",
      hardwareConcurrency: navigator.hardwareConcurrency || 0,
      webdriver: !!navigator.webdriver,
      touch: ("ontouchstart" in window) || (navigator.maxTouchPoints > 0)
    };
    try {
      var c=document.createElement("canvas"); c.width=220; c.height=40;
      var ctx=c.getContext("2d"); ctx.textBaseline="top"; ctx.font="15px Arial";
      ctx.fillStyle="#f60"; ctx.fillRect(0,0,100,20);
      ctx.fillStyle="#069"; ctx.fillText("NEXGUARD-fp-2026",2,15);
      ctx.strokeStyle="rgba(102,204,0,0.7)"; ctx.beginPath();
      ctx.arc(60,20,15,0,Math.PI*2); ctx.stroke();
      fp.canvas_hash=hashString(c.toDataURL());
    } catch(e) { fp.canvas_hash = ""; }
    try {
      var gl=document.createElement("canvas").getContext("webgl") ||
             document.createElement("canvas").getContext("experimental-webgl");
      if(gl){
        var ext=gl.getExtension("WEBGL_debug_renderer_info");
        var vendor=ext?gl.getParameter(ext.UNMASKED_VENDOR_WEBGL):gl.getParameter(gl.VENDOR);
        var renderer=ext?gl.getParameter(ext.UNMASKED_RENDERER_WEBGL):gl.getParameter(gl.RENDERER);
        fp.webgl_hash=hashString(String(vendor)+"|"+String(renderer));
      }
    } catch(e) { fp.webgl_hash = ""; }
    return fp;
  }

  var K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
         0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
         0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
         0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
         0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
         0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
         0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
         0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  function rotr(x,n){ return (x>>>n)|(x<<(32-n)); }
  function sha256hex(msg){
    var bytes=[];
    for(var i=0;i<msg.length;i++){
      var c=msg.charCodeAt(i);
      if(c<128) bytes.push(c);
      else if(c<2048) bytes.push(192|(c>>6), 128|(c&63));
      else bytes.push(224|(c>>12), 128|((c>>6)&63), 128|(c&63));
    }
    var bitLen=bytes.length*8;
    bytes.push(0x80);
    while(bytes.length%64!==56) bytes.push(0);
    bytes.push(0,0,0,0,(bitLen>>>24)&255,(bitLen>>>16)&255,(bitLen>>>8)&255,bitLen&255);
    var H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    for(var off=0; off<bytes.length; off+=64){
      var w=new Array(64);
      for(var i=0;i<16;i++)
        w[i]=(bytes[off+i*4]<<24)|(bytes[off+i*4+1]<<16)|(bytes[off+i*4+2]<<8)|bytes[off+i*4+3];
      for(var i=16;i<64;i++){
        var s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>>3);
        var s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>>10);
        w[i]=(w[i-16]+s0+w[i-7]+s1)|0;
      }
      var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
      for(var i=0;i<64;i++){
        var S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
        var ch=(e&f)^((~e)&g);
        var t1=(h+S1+ch+K[i]+w[i])|0;
        var S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
        var maj=(a&b)^(a&c)^(b&c);
        var t2=(S0+maj)|0;
        h=g; g=f; f=e; e=(d+t1)|0;
        d=c; c=b; b=a; a=(t1+t2)|0;
      }
      H[0]=(H[0]+a)|0; H[1]=(H[1]+b)|0; H[2]=(H[2]+c)|0; H[3]=(H[3]+d)|0;
      H[4]=(H[4]+e)|0; H[5]=(H[5]+f)|0; H[6]=(H[6]+g)|0; H[7]=(H[7]+h)|0;
    }
    var hex="";
    for(var i=0;i<8;i++) hex+=("00000000"+((H[i]>>>0).toString(16))).slice(-8);
    return hex;
  }

  function solvePowCancellable(nonce, difficulty, signal, onProgress){
    return new Promise(function(resolve, reject){
      var target="0".repeat(difficulty);
      var ans=0;
      var t0=performance.now();
      var lastProgress=t0;
      function step(){
        if (signal && signal.aborted) { reject(new Error("aborted")); return; }
        var end=ans+3000;
        for(;ans<end;ans++){
          if (signal && signal.aborted) { reject(new Error("aborted")); return; }
          var h=sha256hex(nonce+":"+ans);
          if(h.indexOf(target)===0){ resolve(ans); return; }
        }
        var now=performance.now();
        if (now - lastProgress > 400 && onProgress){
          onProgress(ans, now - t0);
          lastProgress = now;
        }
        setTimeout(step, 0);
      }
      step();
    });
  }

  function renderPuzzle(p){
    var area=document.getElementById("puzzle-area"); area.innerHTML="";
    var input=document.getElementById("cap-answer");
    if(p.type==="image"){
      var img=document.createElement("img");
      img.src="data:image/png;base64,"+p.image_b64;
      img.alt="captcha";
      area.appendChild(img);
      input.placeholder="Type the 6 characters shown";
    } else if(p.type==="math"){
      var c=document.createElement("canvas"); c.width=300; c.height=80;
      var ctx=c.getContext("2d");
      ctx.fillStyle="#f8fafc"; ctx.fillRect(0,0,300,80);
      for(var i=0;i<120;i++){
        ctx.fillStyle="rgba(100,100,100,"+(Math.random()*0.3)+")";
        ctx.fillRect(Math.random()*300, Math.random()*80, 2, 2);
      }
      ctx.fillStyle="#0f172a"; ctx.font="bold 32px system-ui";
      ctx.textBaseline="middle";
      ctx.fillText(p.expr+" = ?", 40+Math.random()*20, 40);
      area.appendChild(c);
      input.placeholder="Result";
    }
  }

  var statusEl=document.getElementById("status");
  var progEl=document.getElementById("prog");
  var msgEl=document.getElementById("msg");
  var capEl=document.getElementById("cap");
  var capBtn=document.getElementById("cap-btn");
  var capInput=document.getElementById("cap-answer");

  function sleep(ms){ return new Promise(function(r){ setTimeout(r, ms); }); }

  async function submitCaptcha(){
    if(!S.needCaptcha) return;
    var ans=capInput.value.trim();
    if(!ans) return;
    capBtn.disabled=true;
    msgEl.className="msg"; msgEl.textContent="Checking answer…";
    try{
      var res=await fetch("/__bot/captcha", {
        method:"POST",
        headers:{"Content-Type":"application/json"},
        body: JSON.stringify({sid: S.sid, answer: ans})
      });
      var d=await res.json();
      if(d.ok){
        msgEl.className="msg ok";
        msgEl.textContent="✓ Verified — redirecting…";
        setTimeout(function(){ location.href = NEXT; }, 250);
        return;
      }
      if(d.blocked){
        msgEl.className="msg err";
        msgEl.textContent="✗ Blocked: " + (d.error || "access denied");
        capBtn.disabled=true; capEl.style.display="none";
        return;
      }
      msgEl.className="msg err";
      msgEl.textContent="✗ " + (d.error || "Wrong answer") +
        (d.remaining !== undefined ? " — " + d.remaining + " attempts left" : "");
      capBtn.disabled=false; capInput.value="";
    } catch(e){
      msgEl.className="msg err"; msgEl.textContent="✗ " + e.message;
      capBtn.disabled=false;
    }
  }

  async function run(){
    statusEl.textContent="Preparing…"; progEl.style.width="15%";
    var r=await fetch("/__bot/challenge?format=json");
    var d=await r.json();
    S.sid=d.sid;

    statusEl.textContent="Solving proof-of-work…"; progEl.style.width="35%";
    var controller = new AbortController();
    var timeoutId = setTimeout(function(){ controller.abort(); }, POW_TIMEOUT_MS);
    var answer;
    try {
      answer = await solvePowCancellable(
        d.pow.nonce, d.pow.difficulty, controller.signal,
        function(tries, dt){
          statusEl.textContent =
            "Solving PoW… " + tries + " tries, " + (dt/1000).toFixed(1) + "s";
        }
      );
    } catch(e) {
      clearTimeout(timeoutId);
      statusEl.textContent = "Proof-of-work timed out.";
      msgEl.className = "msg err";
      msgEl.textContent =
        "✗ Device too slow for this challenge (" + (POW_TIMEOUT_MS/1000) +
        "s). Please refresh manually or try a faster device.";
      return;
    }
    clearTimeout(timeoutId);

    statusEl.textContent="Analyzing browser…"; progEl.style.width="70%";
    await sleep(700);

    var behavior = computeBehavior();
    var fp = fingerprint();

    var payload = {
      sid: S.sid, pow_answer: answer,
      honeypot_value: document.getElementById("honeypot").value,
      telemetry: behavior, fingerprint: fp
    };
    progEl.style.width="90%";
    var res=await fetch("/__bot/submit", {
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body: JSON.stringify(payload)
    });
    var out=await res.json();

    if (out.ok && out.verified){
      progEl.style.width="100%";
      statusEl.textContent="Verified.";
      msgEl.className="msg ok"; msgEl.textContent="✓ Trusted — redirecting…";
      setTimeout(function(){ location.href = NEXT; }, 250);
      return;
    }
    if (out.blocked){
      progEl.style.width="100%"; progEl.style.background="#ef4444";
      statusEl.textContent="Access denied.";
      msgEl.className="msg err";
      msgEl.textContent = "✗ Blocked: " + (out.error || "insufficient signals") +
        (out.score !== undefined ? " (score=" + out.score + ")" : "") +
        (out.flags ? " [" + out.flags + "]" : "");
      return;
    }
    if (out.need_captcha){
      S.needCaptcha = true;
      statusEl.textContent="Additional check required.";
      progEl.style.width="95%";
      msgEl.className="msg"; msgEl.textContent="";
      renderPuzzle(out.puzzle);
      capEl.style.display="block";
      capInput.focus();
      capBtn.addEventListener("click", submitCaptcha);
      capInput.addEventListener("keypress", function(e){
        if(e.key==="Enter") submitCaptcha();
      });
      return;
    }
    msgEl.className="msg err";
    msgEl.textContent = "✗ " + (out.error || "Verification failed") +
      (out.score !== undefined ? " (score=" + out.score + ")" : "");
    statusEl.textContent="Retrying…";
    await sleep(1500);
    location.reload();
  }

  document.addEventListener("DOMContentLoaded", run);
})();
</script>
</body>
</html>
"""


class BotShieldMiddleware:
    def __init__(self, app, config: Optional[VerifyConfig] = None):
        self.app = app
        self.cfg = config or VerifyConfig()
        self.sessions = SessionStore(self.cfg.session_ttl, self.cfg.max_sessions)
        self.challenge_rate = TokenBucket(
            self.cfg.challenge_rate_capacity, self.cfg.challenge_rate_refill
        )
        self.submit_rate = TokenBucket(
            self.cfg.submit_rate_capacity, self.cfg.submit_rate_refill
        )
        self._last_gc_ns = _now_ns()

    def _make_cookie(self, ip: str, ua_h: str) -> str:
        exp = _now_sec() + self.cfg.cookie_ttl
        return _pack(self.cfg.secret_key, f"v3|{ip}|{ua_h}|{exp}")

    def _check_cookie(self, token: Optional[str], req_ip: str, ua_h: str) -> bool:
        if not token:
            return False
        payload = _unpack(self.cfg.secret_key, token)
        if not payload:
            return False
        parts = payload.split("|")
        if len(parts) != 4 or parts[0] != "v3":
            return False
        _, cookie_ip, cookie_ua, exp_s = parts
        if not _ip_match(self.cfg.cookie_ip_mode, cookie_ip, req_ip):
            return False
        if cookie_ua != ua_h:
            return False
        try:
            return int(exp_s) >= _now_sec()
        except ValueError:
            return False

    async def _json(self, send, status: int, obj: dict, extra_headers=None):
        body = json.dumps(obj, separators=(",", ":")).encode()
        headers = [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"content-length", str(len(body)).encode()),
            (b"x-bot-shield", b"python"),
            (b"cache-control", b"no-store"),
        ]
        if extra_headers:
            for k, v in extra_headers:
                headers.append((k.lower().encode(), v.encode()))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def _html(self, send, status: int, html: str):
        body = html.encode("utf-8")
        await send({
            "type": "http.response.start", "status": status,
            "headers": [
                (b"content-type", b"text/html; charset=utf-8"),
                (b"content-length", str(len(body)).encode()),
                (b"x-bot-shield", b"python"),
                (b"cache-control", b"no-store"),
            ],
        })
        await send({"type": "http.response.body", "body": body})

    async def _read_body(self, receive, max_bytes: int) -> bytes:
        chunks = []
        total = 0
        while True:
            msg = await asyncio.wait_for(receive(), timeout=8.0)
            if msg["type"] == "http.request":
                b = msg.get("body", b"")
                total += len(b)
                if total > max_bytes:
                    raise ValueError("body-too-large")
                if b:
                    chunks.append(b)
                if not msg.get("more_body", False):
                    break
            elif msg["type"] == "http.disconnect":
                break
        return b"".join(chunks)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if _now_ns() - self._last_gc_ns > 120_000_000_000:
            self._last_gc_ns = _now_ns()
            self.challenge_rate.gc()
            self.submit_rate.gc()

        path = scope.get("path", "/")
        method = scope.get("method", "GET")
        ip = _extract_ip(scope, self.cfg.trust_xff)

        if method == "GET" and path == "/__bot/health":
            await self._json(send, 200, {"ok": True, "shield": "bot_shield_v3"})
            return

        if method == "GET" and path == "/__bot/challenge":
            if not self.challenge_rate.consume(f"ch:{ip}"):
                await self._json(send, 429, {"ok": False, "error": "rate-limit"},
                                 extra_headers=[("Retry-After", "30")])
                return
            await self._handle_challenge(scope, send, ip)
            return

        if method == "POST" and path == "/__bot/submit":
            if not self.submit_rate.consume(f"sub:{ip}"):
                await self._json(send, 429, {"ok": False, "error": "rate-limit"},
                                 extra_headers=[("Retry-After", "30")])
                return
            await self._handle_submit(scope, receive, send, ip)
            return

        if method == "POST" and path == "/__bot/captcha":
            if not self.submit_rate.consume(f"sub:{ip}"):
                await self._json(send, 429, {"ok": False, "error": "rate-limit"},
                                 extra_headers=[("Retry-After", "30")])
                return
            await self._handle_captcha(scope, receive, send, ip)
            return

        if method == "GET" and path == "/__bot/verify":
            await self._handle_verify(scope, send, ip)
            return

        if (not self.cfg.enforce
                or any(path.startswith(p) for p in self.cfg.skip_prefixes)
                or path in self.cfg.exempt_paths):
            await self.app(scope, receive, send)
            return

        ua = _header_get(scope, "user-agent")
        token = _get_cookie_single(scope, self.cfg.cookie_name)
        if self._check_cookie(token, ip, _ua_hash(ua)):
            await self.app(scope, receive, send)
            return

        accept = _header_get(scope, "accept")
        if "text/html" in accept:
            nxt = path
            qs = (scope.get("query_string") or b"").decode("latin-1")
            if qs:
                nxt += "?" + qs
            loc = "/__bot/challenge?next=" + quote(nxt, safe="")
            await send({
                "type": "http.response.start", "status": 302,
                "headers": [
                    (b"location", loc.encode("latin-1")),
                    (b"content-length", b"0"),
                ],
            })
            await send({"type": "http.response.body", "body": b""})
            return

        await self._json(send, 403, {
            "ok": False, "error": "verification-required",
            "challenge_url": "/__bot/challenge",
        })

    async def _handle_challenge(self, scope, send, ip: str):
        accept = _header_get(scope, "accept")
        qs = (scope.get("query_string") or b"").decode("latin-1")
        fmt_json = False
        for kv in qs.split("&"):
            if kv == "format=json":
                fmt_json = True
                break
        if "text/html" in accept and not fmt_json:
            await self._html(send, 200, CHALLENGE_HTML)
            return
        sid, s = await self.sessions.create(ip, self.cfg.pow_difficulty)
        await self._json(send, 200, {
            "sid": sid,
            "pow": {"nonce": s["nonce"], "difficulty": s["difficulty"]},
            "expires_in": self.cfg.session_ttl,
        })

    async def _handle_submit(self, scope, receive, send, ip: str):
        try:
            body = await self._read_body(receive, 2 * 1024 * 1024)
        except ValueError:
            await self._json(send, 413, {"ok": False, "error": "body-too-large"})
            return
        except asyncio.TimeoutError:
            await self._json(send, 408, {"ok": False, "error": "timeout"})
            return

        try:
            data = json.loads(body.decode("utf-8", errors="ignore") or "{}")
        except Exception:
            await self._json(send, 400, {"ok": False, "error": "bad-json"})
            return

        if not isinstance(data, dict):
            await self._json(send, 400, {"ok": False, "error": "bad-json"})
            return

        sid = str(data.get("sid") or "")
        s = await self.sessions.get(sid)
        if not s or s["ip"] != ip:
            await self._json(send, 400, {"ok": False, "error": "invalid-session"})
            return

        if data.get("honeypot_value"):
            await self.sessions.consume(sid)
            log.warning("🍯 honeypot ip=%s", ip)
            await self._json(send, 403, {"ok": False, "blocked": True, "error": "honeypot"})
            return

        try:
            pow_ans = int(data.get("pow_answer"))
        except (TypeError, ValueError):
            await self.sessions.consume(sid)
            await self._json(send, 400, {"ok": False, "error": "bad-pow"})
            return

        if not _pow_ok(s["nonce"], pow_ans, s["difficulty"]):
            await self.sessions.consume(sid)
            await self._json(send, 400, {"ok": False, "error": "bad-pow"})
            return

        telemetry = data.get("telemetry") or {}
        fp = data.get("fingerprint") or {}
        if not isinstance(telemetry, dict):
            telemetry = {}
        if not isinstance(fp, dict):
            fp = {}

        score, flags = score_telemetry(telemetry, fp)
        await self.sessions.update(sid, score=score)
        log.info("verify ip=%s score=%d flags=%s", ip, score, flags)

        if score >= self.cfg.auto_pass_score:
            await self.sessions.consume(sid)
            ua = _header_get(scope, "user-agent")
            cookie = self._make_cookie(ip, _ua_hash(ua))
            await self._json(
                send, 200,
                {"ok": True, "verified": True, "score": score, "flags": flags},
                extra_headers=[(
                    "Set-Cookie",
                    f"{self.cfg.cookie_name}={cookie}; Max-Age={self.cfg.cookie_ttl}; "
                    f"HttpOnly; SameSite=Lax; Path=/",
                )],
            )
            return

        if score < self.cfg.min_pass_score:
            await self.sessions.consume(sid)
            await self._json(send, 403, {
                "ok": False, "blocked": True, "error": "low-score",
                "score": score, "flags": flags,
            })
            return

        puzzle, answer = make_puzzle()
        ans = answer.upper() if puzzle["type"] == "image" else answer
        ans_hash = _captcha_hmac(self.cfg.secret_key, ans)
        await self.sessions.update(
            sid, stage="captcha", puzzle_hash=ans_hash,
            answer_upper=(puzzle["type"] == "image"), attempts=0,
        )
        await self._json(send, 200, {
            "ok": False, "need_captcha": True, "sid": sid,
            "puzzle": puzzle, "score": score, "flags": flags,
        })

    async def _handle_captcha(self, scope, receive, send, ip: str):
        try:
            body = await self._read_body(receive, 64 * 1024)
        except ValueError:
            await self._json(send, 413, {"ok": False, "error": "body-too-large"})
            return
        except asyncio.TimeoutError:
            await self._json(send, 408, {"ok": False, "error": "timeout"})
            return

        try:
            data = json.loads(body.decode("utf-8", errors="ignore") or "{}")
        except Exception:
            await self._json(send, 400, {"ok": False, "error": "bad-json"})
            return

        if not isinstance(data, dict):
            await self._json(send, 400, {"ok": False, "error": "bad-json"})
            return

        sid = str(data.get("sid") or "")
        s = await self.sessions.get(sid)
        if not s or s["ip"] != ip:
            await self._json(send, 400, {"ok": False, "error": "invalid-session"})
            return
        if s.get("stage") != "captcha" or not s.get("puzzle_hash"):
            await self._json(send, 400, {"ok": False, "error": "no-captcha-pending"})
            return
        if s["attempts"] >= self.cfg.max_captcha_attempts:
            await self.sessions.consume(sid)
            await self._json(send, 403, {
                "ok": False, "blocked": True, "error": "too-many-attempts",
            })
            return

        answer = str(data.get("answer") or "").strip()
        if s.get("answer_upper"):
            answer = answer.upper()
        got = _captcha_hmac(self.cfg.secret_key, answer)
        if not hmac.compare_digest(got, s["puzzle_hash"]):
            await self.sessions.update(sid, attempts=s["attempts"] + 1)
            remaining = self.cfg.max_captcha_attempts - (s["attempts"] + 1)
            await self._json(send, 400, {
                "ok": False, "error": "wrong-answer", "remaining": remaining,
            })
            return

        await self.sessions.consume(sid)
        ua = _header_get(scope, "user-agent")
        cookie = self._make_cookie(ip, _ua_hash(ua))
        await self._json(
            send, 200,
            {"ok": True, "verified": True, "score": s.get("score", -1)},
            extra_headers=[(
                "Set-Cookie",
                f"{self.cfg.cookie_name}={cookie}; Max-Age={self.cfg.cookie_ttl}; "
                f"HttpOnly; SameSite=Lax; Path=/",
            )],
        )

    async def _handle_verify(self, scope, send, ip: str):
        ua = _header_get(scope, "user-agent")
        token = _get_cookie_single(scope, self.cfg.cookie_name)
        if self._check_cookie(token, ip, _ua_hash(ua)):
            await self._json(send, 200, {"ok": True, "verified": True})
        else:
            await self._json(send, 403, {"ok": False, "error": "verification-required"})


if __name__ == "__main__":
    import uvicorn

    async def app(scope, receive, send):
        if scope["type"] == "http":
            ip = _extract_ip(scope, True)
            body = json.dumps({
                "ok": True, "ip": ip, "verified": True,
                "msg": "Silent verification passed",
            }).encode()
            await send({
                "type": "http.response.start", "status": 200,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            })
            await send({"type": "http.response.body", "body": body})

    cfg = VerifyConfig(
        enforce=os.getenv("ENFORCE", "true").lower() == "true",
        auto_pass_score=int(os.getenv("AUTO_PASS_SCORE", "55")),
        min_pass_score=int(os.getenv("MIN_PASS_SCORE", "20")),
        pow_difficulty=int(os.getenv("POW_DIFFICULTY", "3")),
        cookie_ip_mode=os.getenv("COOKIE_IP_MODE", "subnet"),
    )

    shielded = BotShieldMiddleware(app, cfg)
    uvicorn.run(
        shielded,
        host=os.getenv("BOT_HOST", "0.0.0.0"),
        port=int(os.getenv("BOT_PORT", "8081")),
        log_level="warning",
    )
