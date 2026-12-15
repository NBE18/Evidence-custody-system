import { HttpError } from "./middleware/auth.js";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// Disallow NUL bytes and unsafe ASCII control chars (allow \t, \n, \r in text)
const UNSAFE_CONTROL_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/;

export function isUuid(value) {
  return typeof value === "string" && UUID_RE.test(value);
}

export function requireString(body, field, { min = 1, max = 500 } = {}) {
  const value = body?.[field];
  if (typeof value !== "string" || value.trim().length < min) {
    throw new HttpError(400, `${field} is required`);
  }
  if (UNSAFE_CONTROL_RE.test(value)) {
    throw new HttpError(400, `${field} contains invalid control characters`);
  }
  if (value.length > max) {
    throw new HttpError(400, `${field} is too long (max ${max})`);
  }
  return value.trim();
}

export function optionalString(body, field, { max = 2000 } = {}) {
  const value = body?.[field];
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") throw new HttpError(400, `${field} must be text`);
  if (UNSAFE_CONTROL_RE.test(value)) {
    throw new HttpError(400, `${field} contains invalid control characters`);
  }
  if (value.length > max) throw new HttpError(400, `${field} is too long (max ${max})`);
  return value.trim();
}

export function requireEmail(body, field = "email") {
  const value = requireString(body, field, { max: 254 }).toLowerCase();
  if (!EMAIL_RE.test(value)) throw new HttpError(400, `${field} is not a valid email`);
  return value;
}

/**
 * Validates a raw password WITHOUT trimming whitespace, rejects null bytes,
 * and caps at 72 UTF-8 bytes so bcrypt never silently truncates password suffixes.
 */
export function requirePassword(
  body,
  field = "password",
  { min = 1, maxBytes = 72, enforceComplexity = false } = {}
) {
  const value = body?.[field];
  if (typeof value !== "string" || value.length < min) {
    throw new HttpError(
      400,
      min > 1
        ? `${field} must be at least ${min} characters`
        : `${field} is required`
    );
  }
  if (value.includes("\0") || UNSAFE_CONTROL_RE.test(value)) {
    throw new HttpError(400, `${field} contains invalid control characters`);
  }
  if (Buffer.byteLength(value, "utf8") > maxBytes) {
    throw new HttpError(
      400,
      `${field} exceeds maximum supported length (${maxBytes} bytes)`
    );
  }
  if (enforceComplexity) {
    const hasUpper = /[A-Z]/.test(value);
    const hasLower = /[a-z]/.test(value);
    const hasDigit = /\d/.test(value);
    if (!hasUpper || !hasLower || !hasDigit) {
      throw new HttpError(
        400,
        `${field} must include at least one uppercase letter, one lowercase letter, and one digit`
      );
    }
  }
  return value;
}

export function requireOneOf(body, field, allowed) {
  const value = body?.[field];
  if (!allowed.includes(value)) {
    throw new HttpError(400, `${field} must be one of: ${allowed.join(", ")}`);
  }
  return value;
}
