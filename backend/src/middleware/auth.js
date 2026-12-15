import jwt from "jsonwebtoken";
import { isUuid } from "../validation.js";

export const ROLES = ["ADMIN", "INVESTIGATOR", "ANALYST", "AUDITOR"];
const MAX_BEARER_TOKEN_LENGTH = 2048;

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/**
 * Bounded in-memory JWT revocation store keyed by `jti` with automatic expiry pruning.
 * Ensures logged-out or revoked tokens cannot be replayed before their `exp` timestamp.
 */
export function createTokenRevocationStore({ maxEntries = 20_000 } = {}) {
  const revoked = new Map(); // jti -> expiresAtMs

  function prune(now) {
    for (const [jti, expMs] of revoked.entries()) {
      if (expMs <= now) revoked.delete(jti);
    }
    if (revoked.size >= maxEntries) {
      const excess = revoked.size - Math.floor(maxEntries * 0.8);
      let n = 0;
      for (const jti of revoked.keys()) {
        revoked.delete(jti);
        n += 1;
        if (n >= excess) break;
      }
    }
  }

  return {
    revoke(jti, expSeconds = null) {
      if (!jti) return;
      const now = Date.now();
      prune(now);
      const expMs = expSeconds ? Number(expSeconds) * 1000 : now + 24 * 60 * 60 * 1000;
      revoked.set(String(jti), expMs);
    },

    isRevoked(jti) {
      if (!jti) return false;
      const expMs = revoked.get(String(jti));
      if (!expMs) return false;
      if (Date.now() >= expMs) {
        revoked.delete(String(jti));
        return false;
      }
      return true;
    },
  };
}

/**
 * Checks the "Authorization: Bearer <token>" header.
 * Enforces strict HS256 verification, strict header parsing, UUID subject format,
 * JWT revocation check, and live database role/status reload on every request.
 */
export function authenticate({ userRepo, jwtSecret, revocationStore = null }) {
  return async (req, res, next) => {
    const header = req.headers.authorization;
    if (typeof header !== "string") {
      return next(new HttpError(401, "Login required"));
    }

    const parts = header.trim().split(" ");
    if (parts.length !== 2 || parts[0] !== "Bearer" || !parts[1]) {
      return next(new HttpError(401, "Login required"));
    }

    const token = parts[1];
    if (token.length > MAX_BEARER_TOKEN_LENGTH) {
      return next(new HttpError(401, "Invalid or expired token"));
    }

    let payload;
    try {
      payload = jwt.verify(token, jwtSecret, { algorithms: ["HS256"] });
    } catch {
      return next(new HttpError(401, "Invalid or expired token"));
    }

    if (!payload || typeof payload !== "object" || !isUuid(payload.sub)) {
      return next(new HttpError(401, "Invalid or expired token"));
    }

    if (payload.jti && revocationStore?.isRevoked(payload.jti)) {
      return next(new HttpError(401, "Session has been revoked. Please sign in again."));
    }

    const user = await userRepo.findById(payload.sub);
    if (!user || !user.isActive) {
      return next(new HttpError(401, "Account not found or disabled"));
    }

    req.user = user;
    req.authToken = { jti: payload.jti ?? null, exp: payload.exp ?? null };
    next();
  };
}

/** Only let users with one of the given roles through. */
export function requireRole(...allowed) {
  return (req, res, next) => {
    if (!req.user) return next(new HttpError(401, "Login required"));
    if (!allowed.includes(req.user.role)) {
      return next(new HttpError(403, "Access denied for your role"));
    }
    next();
  };
}
