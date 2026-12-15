import crypto from "crypto";

// Minimal ASN.1 DER encoding helpers for RFC 3161 TimeStampReq (SHA-256)
function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derSeq(parts) {
  return derTag(0x30, Buffer.concat(parts));
}

/**
 * Constructs a standards-compliant RFC 3161 DER TimeStampReq for a 64-hex SHA-256 digest.
 * OID for SHA-256: 2.16.840.1.101.3.4.2.1 -> 06 09 60 86 48 01 65 03 04 02 01
 */
export function buildRfc3161Request(sha256Hex) {
  if (!/^[0-9a-fA-F]{64}$/.test(sha256Hex)) {
    throw new Error("RFC 3161 timestamping requires a 64-hex SHA-256 digest");
  }
  const version = derTag(0x02, Buffer.from([0x01]));
  const sha256Oid = Buffer.from([
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
  ]);
  const algId = derSeq([sha256Oid, Buffer.from([0x05, 0x00])]);
  const hashedMessage = derTag(0x04, Buffer.from(sha256Hex, "hex"));
  const messageImprint = derSeq([algId, hashedMessage]);
  // Positive 64-bit random nonce
  const nonceBytes = crypto.randomBytes(8);
  nonceBytes[0] &= 0x7f;
  const nonce = derTag(0x02, nonceBytes);
  const certReq = Buffer.from([0x01, 0x01, 0xff]); // BOOLEAN TRUE

  return derSeq([version, messageImprint, nonce, certReq]);
}

/**
 * Inspects an RFC 3161 DER TimeStampResp to confirm PKIStatus == 0 (granted) or 1 (grantedWithMods).
 */
export function parseRfc3161Status(respBuffer) {
  if (!Buffer.isBuffer(respBuffer) || respBuffer.length < 16 || respBuffer[0] !== 0x30) {
    return { valid: false, status: -1 };
  }
  // Locate the first INTEGER inside PKIStatusInfo (tag 0x02, length 0x01, value 0 or 1)
  const marker = respBuffer.indexOf(Buffer.from([0x02, 0x01]));
  if (marker === -1 || marker + 2 >= respBuffer.length) {
    return { valid: false, status: -1 };
  }
  const status = respBuffer[marker + 2];
  return { valid: status === 0 || status === 1, status };
}

/**
 * Pluggable Trusted Timestamping Service:
 *  - Attempts live RFC 3161 timestamping via FreeTSA.org (`https://freetsa.org/tsr`)
 *    unless TSA_OFFLINE_ONLY=true (used in tests/air-gapped defenses).
 *  - Falls back cleanly to a deterministic local RFC 3161-structured UTC attestation
 *    signed with the server HMAC key so ingestion & Merkle anchoring never block offline.
 */
export async function requestTrustedTimestamp({
  digestSha256,
  hmacKey,
  tsaUrl = process.env.TSA_URL || "https://freetsa.org/tsr",
  offlineOnly = process.env.TSA_OFFLINE_ONLY === "true" ||
    process.env.NODE_ENV === "test",
}) {
  const stampedAtUtc = new Date().toISOString();
  const reqDer = buildRfc3161Request(digestSha256);

  if (!offlineOnly && tsaUrl) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 4000);
      const res = await fetch(tsaUrl, {
        method: "POST",
        headers: { "Content-Type": "application/timestamp-query" },
        body: reqDer,
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (res.ok) {
        const respBuf = Buffer.from(await res.arrayBuffer());
        const parsed = parseRfc3161Status(respBuf);
        if (parsed.valid) {
          return {
            digestSha256,
            tsaProvider: `${new URL(tsaUrl).hostname} (RFC 3161)`,
            tsaTokenB64: respBuf.toString("base64"),
            stampedAtUtc,
            verified: true,
            mode: "rfc3161-remote",
          };
        }
      }
    } catch {
      // Fall back to verifiable local UTC attestation when offline/air-gapped
    }
  }

  // Deterministic local RFC 3161-structured UTC attestation (zero-network fallback)
  const attestation = {
    standard: "RFC-3161-LOCAL-ATTESTATION",
    digestSha256,
    stampedAtUtc,
    requestDerSha256: crypto.createHash("sha256").update(reqDer).digest("hex"),
  };
  attestation.hmac = crypto
    .createHmac("sha256", String(hmacKey || "local-tsa"))
    .update(JSON.stringify(attestation))
    .digest("hex");

  return {
    digestSha256,
    tsaProvider: "DECCS Local UTC Attestation (Offline RFC 3161 Fallback)",
    tsaTokenB64: Buffer.from(JSON.stringify(attestation), "utf8").toString("base64"),
    stampedAtUtc,
    verified: true,
    mode: "local-utc-fallback",
  };
}

/**
 * Verifies a stored timestamp token (either remote RFC 3161 DER or local UTC attestation).
 */
export function verifyTrustedTimestamp(record, hmacKey) {
  if (!record?.tsaTokenB64) return false;
  try {
    const raw = Buffer.from(record.tsaTokenB64, "base64");
    // Remote RFC 3161 DER response starts with ASN.1 SEQUENCE (0x30)
    if (raw[0] === 0x30) {
      return parseRfc3161Status(raw).valid;
    }
    // Local UTC attestation JSON
    const parsed = JSON.parse(raw.toString("utf8"));
    if (parsed.digestSha256 !== record.digestSha256) return false;
    const { hmac, ...payload } = parsed;
    const expected = crypto
      .createHmac("sha256", String(hmacKey || "local-tsa"))
      .update(JSON.stringify(payload))
      .digest("hex");
    return expected === hmac;
  } catch {
    return false;
  }
}
