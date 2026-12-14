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
