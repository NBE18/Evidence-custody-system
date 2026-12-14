import { HttpError } from "./middleware/auth.js";

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function isUuid(value) {
  return typeof value === "string" && UUID_RE.test(value);
}

export function requireString(body, field, { min = 1, max = 500 } = {}) {
  const value = body?.[field];
  if (typeof value !== "string" || value.trim().length < min) {
    throw new HttpError(400, `${field} is required`);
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
  if (value.length > max) throw new HttpError(400, `${field} is too long (max ${max})`);
  return value.trim();
}

export function requireEmail(body, field = "email") {
  const value = requireString(body, field, { max: 254 }).toLowerCase();
  if (!EMAIL_RE.test(value)) throw new HttpError(400, `${field} is not a valid email`);
  return value;
}

export function requireOneOf(body, field, allowed) {
  const value = body?.[field];
  if (!allowed.includes(value)) {
    throw new HttpError(400, `${field} must be one of: ${allowed.join(", ")}`);
  }
  return value;
}
