import path from "path";
import { verifySealedEvidence } from "./encryptedStorage.js";
import { verifyChain } from "./hashChain.js";

/**
 * Full multi-layer forensic verification of an evidence item:
 *  - Layer 1 (Disk Vault): checks encrypted file existence, ciphertext SHA-256,
 *    AES-256-GCM authentication tag, and decrypted plaintext SHA-256.
 *  - Layer 2 (Custody Hash Chain): walks every custody_log row from GENESIS_HASH,
 *    verifies prev_hash links, recomputes HMAC-SHA256 entry_hash, checks against
 *    the latest chain_anchors record, AND checks that Row #1's sealed intake
 *    SHA-256 still matches the evidence record's sha256 column (defeating an
 *    attacker who edits both the file and evidence.sha256 in PostgreSQL).
 */
export async function verifyEvidenceIntegrity({
  evidence,
  logs,
  latestAnchor,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
}) {
  const fullPath = path.resolve(storageDir, evidence.storagePath);

  const fileCheck = await verifySealedEvidence(
    fullPath,
    {
      expectedSha256: evidence.sha256,
      expectedEncryptedSha256: evidence.encryptedSha256,
      encryptionIv: evidence.encryptionIv,
      encryptionTag: evidence.encryptionTag,
    },
    fileEncryptionKey
  );

  const chainCheck =
    logs.length === 0
      ? {
          valid: false,
          checked: 0,
          brokenAt: null,
          reason: "EMPTY_CHAIN",
        }
      : verifyChain(logs, chainHmacKey, latestAnchor?.entryHash ?? null);

  // Cross-check evidence.sha256 against the genesis COLLECTED log entry
  let genesisHashMatch = true;
  if (logs.length > 0) {
    try {
      const genesisDetails = JSON.parse(logs[0].details);
      if (genesisDetails.sha256 && genesisDetails.sha256 !== evidence.sha256) {
        genesisHashMatch = false;
      }
    } catch {
      genesisHashMatch = false;
    }
  }

  const overallValid = fileCheck.intact && chainCheck.valid && genesisHashMatch;

  const issues = [];
  if (!fileCheck.intact) {
    issues.push(`FILE_${fileCheck.status}${fileCheck.reason ? ` (${fileCheck.reason})` : ""}`);
  }
  if (!chainCheck.valid) {
    issues.push(
      `CHAIN_${chainCheck.reason}${
        chainCheck.brokenAt ? ` at log #${chainCheck.brokenAt}` : ""
      }`
    );
  }
  if (!genesisHashMatch) {
    issues.push("EVIDENCE_RECORD_SHA256_ALTERED_VS_GENESIS_LOG");
  }

  return {
    evidenceId: evidence.id,
    verifiedAt: Date.now(),
    overallValid,
    status: overallValid ? "INTACT" : "TAMPERED",
    summary: overallValid ? "All cryptographic layers verified intact" : issues.join("; "),
    layers: {
      file: fileCheck,
      chain: {
        ...chainCheck,
        totalEntries: logs.length,
        anchorHash: latestAnchor?.entryHash ?? null,
        genesisHashMatch,
      },
    },
  };
}
