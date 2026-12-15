const MAX_TRACKED_BUCKETS = 10_000;

function pruneBuckets(map, now, windowMs) {
  if (map.size < MAX_TRACKED_BUCKETS) return;
  for (const [k, rec] of map.entries()) {
    if (now - rec.firstAt >= windowMs && (!rec.lockedUntil || now >= rec.lockedUntil)) {
      map.delete(k);
    }
  }
  // If still full under a flood, evict oldest entries to prevent OOM DoS
  if (map.size >= MAX_TRACKED_BUCKETS) {
    const excess = map.size - Math.floor(MAX_TRACKED_BUCKETS * 0.8);
    let removed = 0;
    for (const k of map.keys()) {
      map.delete(k);
      removed += 1;
      if (removed >= excess) break;
    }
  }
}

function normalizedEmailKey(body) {
  if (typeof body?.email === "string") return body.email.trim().toLowerCase().slice(0, 254);
  if (typeof body?.sandboxEmail === "string") {
    return body.sandboxEmail.trim().toLowerCase().slice(0, 254);
  }
  return "";
}

/**
 * Dual-bucket auth rate limiter protecting against BOTH:
 *  1. Targeted brute force against a single account from one IP (per IP + normalized email).
 *  2. Password spraying / credential stuffing across many accounts from one IP (per IP global cap).
 * Enforces bounded memory eviction to prevent memory-exhaustion DoS and returns RFC Retry-After.
 */
export function createLoginRateLimiter({
  windowMs = 15 * 60 * 1000,
  maxAttempts = 10,
  maxIpAttempts = Math.max(maxAttempts * 3, 25),
} = {}) {
  const accountBuckets = new Map();
  const ipBuckets = new Map();

  function touch(map, key, limit, now) {
    pruneBuckets(map, now, windowMs);
    const rec = map.get(key);
    if (rec && now - rec.firstAt < windowMs) {
      if (rec.count >= limit) {
        const retryAfterSec = Math.max(1, Math.ceil((rec.firstAt + windowMs - now) / 1000));
        return { blocked: true, retryAfterSec };
      }
      rec.count += 1;
      return { blocked: false, remaining: limit - rec.count };
    }
    map.set(key, { count: 1, firstAt: now });
    return { blocked: false, remaining: limit - 1 };
  }

  return (req, res, next) => {
    const now = Date.now();
    const ip = String(req.ip || req.socket?.remoteAddress || "local");
    const email = normalizedEmailKey(req.body);

    const ipCheck = touch(ipBuckets, ip, maxIpAttempts, now);
    if (ipCheck.blocked) {
      res.setHeader("Retry-After", String(ipCheck.retryAfterSec));
      return res.status(429).json({
        error: "Too many authentication requests from this network. Please wait before trying again.",
      });
    }

    const pairKey = `${ip}:${email}`;
    const pairCheck = touch(accountBuckets, pairKey, maxAttempts, now);
    if (pairCheck.blocked) {
      res.setHeader("Retry-After", String(pairCheck.retryAfterSec));
      return res.status(429).json({
        error: "Too many login attempts. Please wait before trying again.",
      });
    }

    next();
  };
}

/**
 * Per-account progressive lockout tracker (defends against distributed botnet/rotating-IP
 * brute force targeting one officer's email across multiple source IPs).
 */
export function createAccountLockoutTracker({
  maxFailures = 5,
  lockoutMs = 15 * 60 * 1000,
} = {}) {
  const failures = new Map();

  return {
    check(email) {
      const key = String(email || "").trim().toLowerCase();
      const rec = failures.get(key);
      if (!rec) return { locked: false, retryAfterSec: 0 };
      const now = Date.now();
      if (rec.lockedUntil && now < rec.lockedUntil) {
        return {
          locked: true,
          retryAfterSec: Math.max(1, Math.ceil((rec.lockedUntil - now) / 1000)),
        };
      }
      if (rec.lockedUntil && now >= rec.lockedUntil) {
        failures.delete(key);
      }
      return { locked: false, retryAfterSec: 0 };
    },

    recordFailure(email) {
      const now = Date.now();
      pruneBuckets(failures, now, lockoutMs);
      const key = String(email || "").trim().toLowerCase();
      const rec = failures.get(key) || { count: 0, firstAt: now, lockedUntil: null };
      if (now - rec.firstAt > lockoutMs) {
        rec.count = 0;
        rec.firstAt = now;
        rec.lockedUntil = null;
      }
      rec.count += 1;
      if (rec.count >= maxFailures) {
        rec.lockedUntil = now + lockoutMs;
      }
      failures.set(key, rec);
      return {
        count: rec.count,
        locked: Boolean(rec.lockedUntil && now < rec.lockedUntil),
      };
    },

    clear(email) {
      failures.delete(String(email || "").trim().toLowerCase());
    },
  };
}

const POISON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function containsPrototypePollution(value, depth = 0) {
  if (!value || typeof value !== "object" || depth > 12) return false;
  if (Array.isArray(value)) {
    return value.some((item) => containsPrototypePollution(item, depth + 1));
  }
  for (const key of Object.keys(value)) {
    if (POISON_KEYS.has(key)) return true;
    if (containsPrototypePollution(value[key], depth + 1)) return true;
  }
  return false;
}

/**
 * Rejects JSON payloads containing __proto__, constructor, or prototype keys
 * to prevent JavaScript prototype pollution attacks.
 */
export function rejectPrototypePollution(req, res, next) {
  if (req.body && containsPrototypePollution(req.body)) {
    return res.status(400).json({ error: "Invalid request payload structure" });
  }
  next();
}

/**
 * Prevents browsers and intermediate proxies from caching tokens or auth payloads.
 */
export function noCacheAuthHeaders(req, res, next) {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Expires", "0");
  next();
}

export function securityHeaders(req, res, next) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self' https://accounts.google.com/gsi/client",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://accounts.google.com/gsi/style",
      "font-src 'self' https://fonts.gstatic.com data:",
      "img-src 'self' data: blob:",
      "connect-src 'self' https://accounts.google.com",
      "frame-src https://accounts.google.com",
      "frame-ancestors 'none'",
      "object-src 'none'",
      "base-uri 'self'",
      "form-action 'self'",
    ].join("; ")
  );
  if (req.secure || req.headers["x-forwarded-proto"] === "https") {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
  next();
}
