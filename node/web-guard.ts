import type { Request, Response, NextFunction, RequestHandler } from "express";
import { isIP } from "node:net";

type Bucket = { tokens: number; updatedAt: number };
export type GuardOptions = {
  /** Set only when Express trust proxy is configured for your exact proxy hops. */
  key?: (req: Request) => string;
  ratePerSecond?: number;
  burst?: number;
  globalRatePerSecond?: number;
  globalBurst?: number;
  maxTrackedClients?: number;
  maxPathLength?: number;
  blockedPathPrefixes?: string[];
};

class TokenBuckets {
  private buckets = new Map<string, Bucket>();
  private global: Bucket;
  private calls = 0;
  constructor(
    private readonly rate: number,
    private readonly burst: number,
    private readonly maxKeys: number,
    private readonly globalRate: number,
    private readonly globalBurst: number
  ) {
    const now = Date.now();
    this.global = { tokens: globalBurst, updatedAt: now };
  }
  private take(bucket: Bucket, rate: number, burst: number, now: number): boolean {
    const elapsed = Math.max(0, (now - bucket.updatedAt) / 1000);
    bucket.tokens = Math.min(burst, bucket.tokens + elapsed * rate);
    bucket.updatedAt = now;
    if (bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
  }
  allow(key: string): boolean {
    const now = Date.now();
    if (!this.take(this.global, this.globalRate, this.globalBurst, now)) return false;
    let bucket = this.buckets.get(key);
    if (!bucket) {
      if (this.buckets.size >= this.maxKeys) {
        for (const [k, value] of this.buckets) {
          if (now - value.updatedAt > 120_000) this.buckets.delete(k);
        }
      }
      if (this.buckets.size >= this.maxKeys) return false;
      bucket = { tokens: this.burst, updatedAt: now };
      this.buckets.set(key, bucket);
    }
    const allowed = this.take(bucket, this.rate, this.burst, now);
    this.calls++;
    if ((this.calls & 1023) === 0) {
      for (const [k, value] of this.buckets) {
        if (now - value.updatedAt > 300_000) this.buckets.delete(k);
      }
    }
    return allowed;
  }
}

const defaultBlocked = ["/.git", "/.env", "/wp-admin", "/wp-login.php", "/phpmyadmin", "/.svn"];

export function createWebGuard(options: GuardOptions = {}): RequestHandler {
  const limiter = new TokenBuckets(
    options.ratePerSecond ?? 8,
    options.burst ?? 24,
    options.maxTrackedClients ?? 50_000,
    options.globalRatePerSecond ?? 500,
    options.globalBurst ?? 1_000
  );
  const maxPath = options.maxPathLength ?? 2_048;
  const blocked = options.blockedPathPrefixes ?? defaultBlocked;
  const keyFn = options.key ?? ((req: Request) => {
    const ip = req.ip || req.socket.remoteAddress || "unknown";
    return isIP(ip) ? ip : "unknown";
  });

  return (req: Request, res: Response, next: NextFunction) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    const path = req.path || "/";
    if (path.length > maxPath || blocked.some(prefix => path.toLowerCase().startsWith(prefix))) {
      res.status(404).json({ error: "not_found" });
      return;
    }
    if (!limiter.allow(keyFn(req))) {
      res.setHeader("Retry-After", "2");
      res.status(429).json({ error: "rate_limited" });
      return;
    }
    next();
  };
}

/** Mount before routes; also configure express.json({ limit: "1mb" }). */
