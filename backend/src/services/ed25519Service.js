import crypto from "crypto";

/**
 * Derives a dedicated 32-byte key-wrapping key (KEK) from the server master key
 * using HKDF-SHA256 so user Ed25519 private keys are encrypted at rest separately
 * from evidence file ciphertexts.
 */
function deriveKeyWrappingKey(masterKey) {
  return Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(String(masterKey), "utf8"),
      Buffer.from("deccs-ed25519-kek-salt-v1", "utf8"),
      Buffer.from("user-private-key-wrapping", "utf8"),
      32
    )
  );
}

export function fingerprintPublicKey(publicKeyPem) {
  return crypto
    .createHash("sha256")
    .update(String(publicKeyPem).trim())
    .digest("hex");
}

function wrapPrivateKey(privateKeyPem, masterKey) {
  const kek = deriveKeyWrappingKey(masterKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", kek, iv);
  const encrypted = Buffer.concat([
    cipher.update(privateKeyPem, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("hex")}:${tag.toString("hex")}:${encrypted.toString("hex")}`;
}

function unwrapPrivateKey(wrapped, masterKey) {
  const [ivHex, tagHex, dataHex] = String(wrapped || "").split(":");
  if (!ivHex || !tagHex || !dataHex) {
    throw new Error("Invalid wrapped Ed25519 private key format");
  }
  const kek = deriveKeyWrappingKey(masterKey);
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    kek,
    Buffer.from(ivHex, "hex")
  );
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(dataHex, "hex")),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

/**
 * Generates an Ed25519 asymmetric key pair for an officer.
 * Public key is stored as SPKI PEM; private key is AES-256-GCM wrapped.
 */
export function generateOfficerKeyPair(masterKey) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  return {
    publicKeyPem: publicKey,
    privateKeyEnc: wrapPrivateKey(privateKey, masterKey),
    keyFingerprint: fingerprintPublicKey(publicKey),
  };
}

/**
 * Signs an arbitrary payload string (e.g. custody entry_hash or handover digest)
 * using the officer's wrapped Ed25519 private key. Returns Base64 signature.
 */
export function signWithOfficerKey(payload, wrappedPrivateKey, masterKey) {
  const privateKeyPem = unwrapPrivateKey(wrappedPrivateKey, masterKey);
  const sig = crypto.sign(
    null,
    Buffer.from(String(payload), "utf8"),
    privateKeyPem
  );
  return sig.toString("base64");
}

/**
 * Verifies a Base64 Ed25519 signature against the officer's SPKI PEM public key.
 */
export function verifyOfficerSignature(payload, signatureB64, publicKeyPem) {
  if (!signatureB64 || !publicKeyPem) return false;
  try {
    return crypto.verify(
      null,
      Buffer.from(String(payload), "utf8"),
      publicKeyPem,
      Buffer.from(signatureB64, "base64")
    );
  } catch {
    return false;
  }
}

/**
 * Computes the canonical SHA-256 digest of a dual-party handover payload
 * so both releasing and receiving officers sign the exact same terms.
 */
export function buildHandoverDigest({
  evidenceId,
  fromUserId,
  toUserId,
  handoverCode,
  reason,
  proposedStatus,
}) {
  return crypto
    .createHash("sha256")
    .update(
      JSON.stringify([
        evidenceId,
        fromUserId,
        toUserId,
        handoverCode,
        reason,
        proposedStatus,
      ])
    )
    .digest("hex");
}

/**
 * Canonical SHA-256 digest for Enterprise-to-Law-Enforcement Judicial Escalation,
 * signed by both the Enterprise Custodian (`ACQUIRER`) and General Counsel (`REVIEWER`).
 */
export function buildEscalationDigest({
  evidenceId,
  caseId,
  fromOrgId,
  targetOrgId,
  enterpriseFreezeHash,
  requisitionRef,
  summaryNotes,
}) {
  return crypto
    .createHash("sha256")
    .update(
      JSON.stringify([
        "JUDICIAL_ESCALATION_V1",
        evidenceId,
        caseId,
        fromOrgId,
        targetOrgId,
        enterpriseFreezeHash,
        requisitionRef,
        summaryNotes,
      ])
    )
    .digest("hex");
}

/**
 * Ensures the officer has an Ed25519 key pair and signs `payload`.
 * Returns { signature, publicKeyFp, publicKeyPem } or null if signing is unavailable.
 */
export async function signAsOfficer(userRepo, userId, payload, masterKey) {
  if (!userRepo?.ensureOfficerKeyPair || !userId || !masterKey) return null;
  const creds = await userRepo.ensureOfficerKeyPair(userId, masterKey);
  if (!creds?.privateKeyEnc) return null;
  const signature = signWithOfficerKey(payload, creds.privateKeyEnc, masterKey);
  return {
    signature,
    publicKeyFp: creds.keyFingerprint,
    publicKeyPem: creds.publicKeyPem,
  };
}
