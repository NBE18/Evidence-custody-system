import crypto from "crypto";
import fs from "fs";

/**
 * SHA-256 of a file, read in chunks so multi-GB disk images
 * never have to fit in memory.
 */
export function hashFile(path, algorithm = "sha256") {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash(algorithm);
    fs.createReadStream(path)
      .on("data", (chunk) => hash.update(chunk))
      .on("end", () => resolve(hash.digest("hex")))
      .on("error", reject);
  });
}

/**
 * SHA-256 and MD5 in a single pass over the file.
 */
export function hashFileBoth(path) {
  return new Promise((resolve, reject) => {
    const sha256 = crypto.createHash("sha256");
    const md5 = crypto.createHash("md5");
    let size = 0;
    fs.createReadStream(path)
      .on("data", (chunk) => {
        sha256.update(chunk);
        md5.update(chunk);
        size += chunk.length;
      })
      .on("end", () =>
        resolve({ sha256: sha256.digest("hex"), md5: md5.digest("hex"), size })
      )
      .on("error", reject);
  });
}

/**
 * Re-hash the file and compare with the hash saved at intake.
 */
export async function verifyFile(path, expectedSha256) {
  const actual = await hashFile(path);
  return {
    status: actual === expectedSha256 ? "INTACT" : "TAMPERED",
    expected: expectedSha256,
    actual,
  };
}
