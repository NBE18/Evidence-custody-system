import fs from "fs";
import path from "path";
import { verifySealedEvidence } from "./encryptedStorage.js";
import { verifyChain } from "./hashChain.js";
import { verifyOfficerSignature } from "./ed25519Service.js";

/**
 * Full multi-layer forensic verification of an evidence item:
 *  - Layer 1 (Disk Vault): checks encrypted file existence, ciphertext SHA-256,
 *    AES-256-GCM authentication tag, and decrypted plaintext SHA-256
 *    (or confirms lawful crypto-shredding if DISPOSED under Law No. 2024/017).
 *  - Layer 2 (Custody Hash Chain): walks every custody_log row from GENESIS_HASH,
 *    verifies prev_hash links, recomputes HMAC-SHA-256 entry_hash, and checks against
 *    the latest chain_anchors record.
 *  - Layer 3 (Genesis Cross-Check): verifies evidence.sha256 still matches Row #1.
 *  - Layer 4 (Ed25519 Non-Repudiation): verifies every signed custody_log entry
 *    against the signing officer's stored Ed25519 public key.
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

  let fileCheck;
  if (evidence.status === "DISPOSED" && evidence.disposedAt) {
    const residualExists = fs.existsSync(fullPath);
    fileCheck = residualExists
      ? {
          intact: false,
          status: "DISPOSED_RESIDUAL_FILE",
          reason: "RESIDUAL_FILE_AFTER_DISPOSAL",
          expectedSha256: evidence.sha256,
          actualSha256: null,
        }
      : {
          intact: true,
          status: "LAWFULLY_DISPOSED",
          reason: null,
          expectedSha256: evidence.sha256,
          actualSha256: null,
          disposedAt: evidence.disposedAt,
          disposalAuthority: evidence.disposalAuthority ?? null,
        };
  } else {
    fileCheck = await verifySealedEvidence(
      fullPath,
      {
        expectedSha256: evidence.sha256,
        expectedEncryptedSha256: evidence.encryptedSha256,
        encryptionIv: evidence.encryptionIv,
        encryptionTag: evidence.encryptionTag,
      },
      fileEncryptionKey
    );
  }

  const chainCheck =
    logs.length === 0
      ? {
          valid: false,
          checked: 0,
          brokenAt: null,
          reason: "EMPTY_CHAIN",
        }
      : verifyChain(logs, chainHmacKey, latestAnchor?.entryHash ?? null);

  // Layer 3: Cross-check evidence.sha256 against the genesis COLLECTED log entry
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

  // Layer 4: Ed25519 digital signature verification for non-repudiation
  let signedEntries = 0;
  let unsignedEntries = 0;
  const invalidSignatureIds = [];
  for (const row of logs) {
    if (row.actorSignature) {
      signedEntries += 1;
      const ok = verifyOfficerSignature(
        row.entryHash,
        row.actorSignature,
        row.actorPublicKeyPem
      );
      if (!ok) invalidSignatureIds.push(row.id);
    } else {
      unsignedEntries += 1;
    }
  }
  const signaturesCheck = {
    valid: invalidSignatureIds.length === 0,
    signedEntries,
    unsignedEntries,
    invalidEntries: invalidSignatureIds,
  };

  const isDeclaredCompromised = Boolean(evidence.compromisedAt);

  const overallValid =
    !isDeclaredCompromised &&
    fileCheck.intact &&
    chainCheck.valid &&
    genesisHashMatch &&
    signaturesCheck.valid;

  const issues = [];
  const humanIssues = [];
  const errorCodes = [];

  if (isDeclaredCompromised) {
    issues.push("ERR_DECLARED_COMPROMISED");
    errorCodes.push("ERR_DECLARED_COMPROMISED");
    humanIssues.push(
      `Declared unrecoverable / judicially quarantined${
        evidence.compromisedReason ? ` (${evidence.compromisedReason})` : ""
      }`
    );
  }

  if (!fileCheck.intact) {
    if (fileCheck.status === "MISSING_FILE") {
      issues.push("ERR_FILE_MISSING");
      errorCodes.push("ERR_FILE_MISSING");
      humanIssues.push("Vault file missing");
    } else if (fileCheck.status === "DISPOSED_RESIDUAL_FILE") {
      issues.push("ERR_DISPOSED_FILE_RESIDUAL");
      errorCodes.push("ERR_DISPOSED_FILE_RESIDUAL");
      humanIssues.push("Residual encrypted file detected after lawful disposal");
    } else if (fileCheck.status === "READ_ERROR") {
      issues.push("ERR_FILE_UNREADABLE");
      errorCodes.push("ERR_FILE_UNREADABLE");
      humanIssues.push("Vault file unreadable");
    } else if (fileCheck.reason === "GCM_AUTH_TAG_FAILED") {
      issues.push("ERR_GCM_AUTH_FAILED");
      errorCodes.push("ERR_GCM_AUTH_FAILED");
      humanIssues.push("Encrypted vault tampered (GCM auth failed)");
    } else if (fileCheck.reason === "CIPHERTEXT_HASH_MISMATCH") {
      issues.push("ERR_CIPHERTEXT_MISMATCH");
      errorCodes.push("ERR_CIPHERTEXT_MISMATCH");
      humanIssues.push("Encrypted vault hash mismatch");
    } else {
      issues.push(`ERR_FILE_TAMPERED${fileCheck.reason ? ` (${fileCheck.reason})` : ""}`);
      errorCodes.push("ERR_FILE_TAMPERED");
      humanIssues.push("Vault file integrity mismatch");
    }
  }

  if (!chainCheck.valid) {
    const loc = chainCheck.brokenAt ? ` at entry #${chainCheck.brokenAt}` : "";
    issues.push(`CHAIN_${chainCheck.reason}${loc}`);
    errorCodes.push(`ERR_CHAIN_${chainCheck.reason}`);
    if (chainCheck.reason === "ENTRY_MODIFIED") {
      humanIssues.push(`Custody log modified${loc}`);
    } else if (chainCheck.reason === "LINK_BROKEN") {
      humanIssues.push(`Custody chain link broken${loc}`);
    } else if (chainCheck.reason === "ANCHOR_MISMATCH") {
      humanIssues.push("Chain anchor mismatch");
    } else {
      humanIssues.push(`Custody chain invalid${loc}`);
    }
  }

  if (!genesisHashMatch) {
    issues.push("EVIDENCE_RECORD_SHA256_ALTERED_VS_GENESIS_LOG");
    errorCodes.push("ERR_GENESIS_HASH_MISMATCH");
    humanIssues.push("Stored SHA-256 differs from genesis record");
  }

  if (!signaturesCheck.valid) {
    const list = invalidSignatureIds.map((id) => `#${id}`).join(", ");
    issues.push(`ERR_SIGNATURE_INVALID (${list})`);
    errorCodes.push("ERR_SIGNATURE_INVALID");
    humanIssues.push(`Ed25519 signature invalid at entry ${list}`);
  }

  const isDisposedIntact = overallValid && fileCheck.status === "LAWFULLY_DISPOSED";

  return {
    evidenceId: evidence.id,
    verifiedAt: Date.now(),
    overallValid,
    status: overallValid ? (isDisposedIntact ? "DISPOSED" : "INTACT") : "TAMPERED",
    summary: overallValid
      ? isDisposedIntact
        ? "Lawfully disposed (Law No. 2024/017) — cryptographic audit chain verified intact"
        : "All cryptographic layers verified intact"
      : issues.join("; "),
    humanSummary: overallValid
      ? isDisposedIntact
        ? "Lawfully disposed — audit trail intact"
        : "All cryptographic layers verified intact"
      : humanIssues.join("; "),
    errorCodes,
    layers: {
      file: fileCheck,
      chain: {
        ...chainCheck,
        totalEntries: logs.length,
        anchorHash: latestAnchor?.entryHash ?? null,
        genesisHashMatch,
      },
      signatures: signaturesCheck,
    },
  };
}
