// Built-in in-memory brute-force rate limiter for login attempts (VAPT hardening).
export function createLoginRateLimiter({ windowMs = 15 * 60 * 1000, maxAttempts = 10 } = {}) {
  const attempts = new Map();

  return (req, res, next) => {
    const key = `${req.ip || "local"}:${String(req.body?.email || "").toLowerCase()}`;
    const now = Date.now();
    const record = attempts.get(key);

    if (record && now - record.firstAt < windowMs) {
      if (record.count >= maxAttempts) {
        return res.status(429).json({
          error: "Too many login attempts. Please wait before trying again.",
        });
      }
      record.count += 1;
    } else {
      attempts.set(key, { count: 1, firstAt: now });
    }
    next();
  };
}

export function securityHeaders(req, res, next) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  next();
}
