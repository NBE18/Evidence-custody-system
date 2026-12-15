import crypto from "crypto";
import fs from "fs";
import path from "path";

function resolveKeyBuffer(hexOrSecret) {
  if (typeof hexOrSecret === "string" && /^[0-9a-fA-F]{64}$/.test(hexOrSecret)) {
    return Buffer.from(hexOrSecret, "hex");
  }
  return crypto.createHash("sha256").update(String(hexOrSecret)).digest();
}

/**
 * Streams an incoming file/stream into AES-256-GCM encrypted storage while
 * simultaneously computing SHA-256 + MD5 of the original bytes AND SHA-256
 * of the ciphertext on disk in a single streaming pass (constant O(1) memory).
 */
export function sealEvidenceStream(inputStream, destFilePath, encryptionKey) {
  return new Promise((resolve, reject) => {
    fs.mkdirSync(path.dirname(destFilePath), { recursive: true });

    const key = resolveKeyBuffer(encryptionKey);
    const iv = crypto.randomBytes(12); // NIST-recommended 96-bit IV for AES-GCM
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);

    const plainSha256 = crypto.createHash("sha256");
    const plainMd5 = crypto.createHash("md5");
    const encSha256 = crypto.createHash("sha256");

    let sizeBytes = 0;
    const out = fs.createWriteStream(destFilePath, { flags: "wx" });

    const fail = (err) => {
      out.destroy();
      fs.rmSync(destFilePath, { force: true });
      reject(err);
    };

    inputStream.on("data", (chunk) => {
      sizeBytes += chunk.length;
      plainSha256.update(chunk);
      plainMd5.update(chunk);
      const encryptedChunk = cipher.update(chunk);
      if (encryptedChunk.length > 0) {
        encSha256.update(encryptedChunk);
        out.write(encryptedChunk);
      }
    });

    inputStream.on("error", fail);
    out.on("error", fail);

    inputStream.on("end", () => {
      try {
        const finalChunk = cipher.final();
        if (finalChunk.length > 0) {
          encSha256.update(finalChunk);
          out.write(finalChunk);
        }
        const tag = cipher.getAuthTag();
        out.end(() => {
          // Enforce OS-level read-only permissions (0444) on sealed immutable vault files
          try {
            fs.chmodSync(destFilePath, 0o444);
          } catch {
            // Best-effort on filesystems without POSIX mode bits
          }
          resolve({
            sizeBytes,
            sha256: plainSha256.digest("hex"),
            md5: plainMd5.digest("hex"),
            encryptedSha256: encSha256.digest("hex"),
            encryptionIv: iv.toString("hex"),
            encryptionTag: tag.toString("hex"),
          });
        });
      } catch (err) {
        fail(err);
      }
    });
  });
}

/**
 * Verifies an encrypted evidence file on disk WITHOUT ever writing decrypted
 * bytes to disk:
 *   1. Checks the file exists.
 *   2. Recomputes SHA-256 of the ciphertext on disk.
 *   3. Verifies AES-256-GCM authenticated decryption using stored IV + Auth Tag.
 *   4. Recomputes SHA-256 of the decrypted original bytes and compares with expectedSha256.
 */
export function verifySealedEvidence(
  filePath,
  { expectedSha256, expectedEncryptedSha256, encryptionIv, encryptionTag },
  encryptionKey
) {
  return new Promise((resolve) => {
    if (!fs.existsSync(filePath)) {
      return resolve({
        intact: false,
        status: "MISSING_FILE",
        expectedSha256,
        actualSha256: null,
        expectedEncryptedSha256,
        actualEncryptedSha256: null,
      });
    }

    const key = resolveKeyBuffer(encryptionKey);
    let decipher;
    try {
      decipher = crypto.createDecipheriv(
        "aes-256-gcm",
        key,
        Buffer.from(encryptionIv, "hex")
      );
      decipher.setAuthTag(Buffer.from(encryptionTag, "hex"));
    } catch {
      return resolve({
        intact: false,
        status: "TAMPERED",
        reason: "INVALID_ENCRYPTION_METADATA",
        expectedSha256,
        actualSha256: null,
      });
    }

    const encSha256 = crypto.createHash("sha256");
    const plainSha256 = crypto.createHash("sha256");

    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => {
      encSha256.update(chunk);
      try {
        const plain = decipher.update(chunk);
        if (plain.length > 0) plainSha256.update(plain);
      } catch {
        // GCM auth failure surfaces on final()
      }
    });

    stream.on("error", () =>
      resolve({
        intact: false,
        status: "READ_ERROR",
        expectedSha256,
        actualSha256: null,
      })
    );

    stream.on("end", () => {
      const actualEncryptedSha256 = encSha256.digest("hex");
      try {
        const rest = decipher.final();
        if (rest.length > 0) plainSha256.update(rest);
        const actualSha256 = plainSha256.digest("hex");
        const plainMatches = actualSha256 === expectedSha256;
        const encMatches =
          !expectedEncryptedSha256 || actualEncryptedSha256 === expectedEncryptedSha256;

        const intact = plainMatches && encMatches;
        resolve({
          intact,
          status: intact ? "INTACT" : "TAMPERED",
          reason: intact
            ? null
            : !encMatches
            ? "CIPHERTEXT_HASH_MISMATCH"
            : "PLAINTEXT_HASH_MISMATCH",
          expectedSha256,
          actualSha256,
          expectedEncryptedSha256,
          actualEncryptedSha256,
        });
      } catch {
        resolve({
          intact: false,
          status: "TAMPERED",
          reason: "GCM_AUTH_TAG_FAILED",
          expectedSha256,
          actualSha256: null,
          expectedEncryptedSha256,
          actualEncryptedSha256,
        });
      }
    });
  });
}

/**
 * Creates a live decrypted read stream for authorized evidence export/download.
 */
export function openDecryptedStream(
  filePath,
  { encryptionIv, encryptionTag },
  encryptionKey
) {
  const key = resolveKeyBuffer(encryptionKey);
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(encryptionIv, "hex")
  );
  decipher.setAuthTag(Buffer.from(encryptionTag, "hex"));
  const source = fs.createReadStream(filePath);
  source.on("error", (err) => decipher.destroy(err));
  return source.pipe(decipher);
}

/**
 * Temporarily unlocks a read-only vault file for controlled maintenance or red-team lab ops.
 */
export function unlockVaultFileWritable(filePath) {
  if (fs.existsSync(filePath)) {
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {
      // ignore on unsupported filesystems
    }
  }
}

/**
 * Re-applies read-only immutability (0444) to a sealed vault file.
 */
export function lockVaultFileReadOnly(filePath) {
  if (fs.existsSync(filePath)) {
    try {
      fs.chmodSync(filePath, 0o444);
    } catch {
      // ignore on unsupported filesystems
    }
  }
}

/**
 * Law No. 2024/017 Secure Disposal (Crypto-Shredding):
 * Unlocks the read-only encrypted vault file, overwrites all bytes with zeros
 * followed by cryptographically random bytes (flushed via fsync), then unlinks it.
 */
export function securelyDisposeVaultFile(filePath) {
  if (!fs.existsSync(filePath)) {
    return { shredded: false, bytesOverwritten: 0 };
  }
  unlockVaultFileWritable(filePath);
  const stat = fs.statSync(filePath);
  const size = stat.size;
  if (size > 0) {
    const fd = fs.openSync(filePath, "r+");
    try {
      const chunkSize = Math.min(size, 64 * 1024);
      const zeros = Buffer.alloc(chunkSize, 0);
      let pos = 0;
      while (pos < size) {
        const len = Math.min(chunkSize, size - pos);
        fs.writeSync(fd, zeros, 0, len, pos);
        pos += len;
      }
      fs.fsyncSync(fd);

      pos = 0;
      while (pos < size) {
        const len = Math.min(chunkSize, size - pos);
        const noise = crypto.randomBytes(len);
        fs.writeSync(fd, noise, 0, len, pos);
        pos += len;
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }
  fs.unlinkSync(filePath);
  return { shredded: true, bytesOverwritten: size };
}

/**
 * Creates an isolated read-only (0444) replica of a sealed vault ciphertext file
 * for CISA Recover resilience without ever storing unencrypted plaintext.
 */
export function createVaultReplica(primaryFilePath, replicaFilePath) {
  fs.mkdirSync(path.dirname(replicaFilePath), { recursive: true });
  if (fs.existsSync(replicaFilePath)) {
    unlockVaultFileWritable(replicaFilePath);
  }
  fs.copyFileSync(primaryFilePath, replicaFilePath);
  lockVaultFileReadOnly(replicaFilePath);
}

/**
 * CISA Recover — Cryptographically Verified Replica Restoration:
 * Verifies that the isolated replica decrypts cleanly under AES-256-GCM AND matches
 * the exhibit's immutable Genesis SHA-256 before restoring the primary vault file
 * and re-locking permissions to 0444.
 */
export async function restorePrimaryFromVerifiedReplica(
  replicaFilePath,
  primaryFilePath,
  { expectedSha256, expectedEncryptedSha256, encryptionIv, encryptionTag },
  encryptionKey
) {
  const check = await verifySealedEvidence(
    replicaFilePath,
    { expectedSha256, expectedEncryptedSha256, encryptionIv, encryptionTag },
    encryptionKey
  );
  if (!check.intact) {
    return {
      restored: false,
      reason: `Replica failed cryptographic verification (${check.status}${
        check.reason ? `: ${check.reason}` : ""
      })`,
      replicaVerification: check,
    };
  }

  fs.mkdirSync(path.dirname(primaryFilePath), { recursive: true });
  if (fs.existsSync(primaryFilePath)) {
    unlockVaultFileWritable(primaryFilePath);
  }
  fs.copyFileSync(replicaFilePath, primaryFilePath);
  lockVaultFileReadOnly(primaryFilePath);

  const postCheck = await verifySealedEvidence(
    primaryFilePath,
    { expectedSha256, expectedEncryptedSha256, encryptionIv, encryptionTag },
    encryptionKey
  );

  return {
    restored: postCheck.intact,
    reason: postCheck.intact ? null : "Post-copy primary verification failed",
    replicaVerification: check,
    primaryVerification: postCheck,
  };
}
