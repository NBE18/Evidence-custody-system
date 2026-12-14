import crypto from "crypto";

// The first entry of every chain points to this value.
export const GENESIS_HASH = "0".repeat(64);

/**
 * Turn an entry into one exact string. Field order is fixed, so the
 * same entry always gives the same string (and the same hash).
 */
export function canonicalize(prevHash, entry) {
  return JSON.stringify([
    prevHash,
    String(entry.evidenceId),
    String(entry.userId),
    String(entry.action),
    String(entry.details),
    Number(entry.timestampMs),
  ]);
}

/**
 * HMAC-SHA256 of the entry. Without the secret key, nobody can produce
 * a valid hash, even if they have full access to the database.
 */
export function computeEntryHash(prevHash, entry, key) {
  if (!key) throw new Error("HMAC key is required");
  return crypto
    .createHmac("sha256", key)
    .update(canonicalize(prevHash, entry))
    .digest("hex");
}

/**
 * Build the next log entry, linked to the previous one.
 * details can be an object; it is stored as a JSON string.
 */
export function createEntry(prevHash, fields, key) {
  const entry = {
    evidenceId: fields.evidenceId,
    userId: fields.userId,
    action: fields.action,
    details:
      typeof fields.details === "string"
        ? fields.details
        : JSON.stringify(fields.details ?? {}),
    timestampMs: fields.timestampMs ?? Date.now(),
  };
  return {
    ...entry,
    prevHash,
    entryHash: computeEntryHash(prevHash, entry, key),
  };
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

/**
 * Walk the chain from the first entry to the last.
 * For each entry check:
 *   1. its prevHash equals the previous entry's entryHash (catches deleted/reordered rows)
 *   2. recomputing its hash gives the stored entryHash (catches edited rows)
 * Optionally compare the last hash with an anchored value
 * (catches a full rewrite or rows cut off the end).
 *
 * rows must be ordered by id, using the field names returned by createEntry.
 */
export function verifyChain(rows, key, anchor = null) {
  let prev = GENESIS_HASH;

  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const position = i + 1;

    if (!safeEqual(r.prevHash, prev)) {
      return {
        valid: false,
        checked: position,
        brokenAt: r.id ?? position,
        reason: "LINK_BROKEN", // a row before this one was deleted, inserted or reordered
      };
    }

    if (!safeEqual(computeEntryHash(prev, r, key), r.entryHash)) {
      return {
        valid: false,
        checked: position,
        brokenAt: r.id ?? position,
        reason: "ENTRY_MODIFIED", // this row's content was changed
      };
    }

    prev = r.entryHash;
  }

  if (anchor && !safeEqual(anchor, prev)) {
    return {
      valid: false,
      checked: rows.length,
      brokenAt: null,
      reason: "ANCHOR_MISMATCH", // chain rewritten or rows removed from the end
    };
  }

  return { valid: true, checked: rows.length, lastHash: prev };
}
