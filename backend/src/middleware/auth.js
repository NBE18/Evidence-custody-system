import jwt from "jsonwebtoken";

export const ROLES = ["ADMIN", "INVESTIGATOR", "ANALYST", "AUDITOR"];

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/**
 * Checks the "Authorization: Bearer <token>" header.
 * The user is re-loaded from the database on every request, so a
 * deactivated account or changed role takes effect immediately.
 */
export function authenticate({ userRepo, jwtSecret }) {
  return async (req, res, next) => {
    const header = req.headers.authorization || "";
    const [scheme, token] = header.split(" ");
    if (scheme !== "Bearer" || !token) {
      return next(new HttpError(401, "Login required"));
    }

    let payload;
    try {
      payload = jwt.verify(token, jwtSecret, { algorithms: ["HS256"] });
    } catch {
      return next(new HttpError(401, "Invalid or expired token"));
    }

    const user = await userRepo.findById(payload.sub);
    if (!user || !user.isActive) {
      return next(new HttpError(401, "Account not found or disabled"));
    }

    req.user = user;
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
