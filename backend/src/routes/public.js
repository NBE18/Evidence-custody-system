import { Router } from "express";
import { HttpError } from "../middleware/auth.js";
import { verifyEvidenceIntegrity } from "../services/integrityService.js";
import { buildMerkleTree } from "../services/merkleTree.js";

/**
 * Public Zero-Login Courtroom Verification Endpoints.
 * Allows a judge, magistrate, or defense counsel to verify whether a file's
 * client-computed SHA-256 hash matches a sealed exhibit and whether its
 * entire chain of custody remains cryptographically unbroken — without
 * exposing confidential case descriptions or raw evidence bytes.
 */
export function publicRoutes({
  evidenceRepo,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
}) {
  const router = Router();

  // GET /api/public/merkle-root -> global cryptographic Merkle root of all sealed exhibits
  router.get("/merkle-root", async (req, res) => {
    const all = await evidenceRepo.list();
    const sorted = [...all].sort((a, b) => a.id.localeCompare(b.id));
    const leaves = [];

    for (const ev of sorted) {
      const { latestAnchor } = await evidenceRepo.getChainAndAnchor(ev.id);
      leaves.push(`${ev.id}:${ev.sha256}:${latestAnchor?.entryHash || "0".repeat(64)}`);
    }

    const tree = buildMerkleTree(leaves);
    res.json({
      computedAt: Date.now(),
      exhibitCount: sorted.length,
      merkleRoot: tree.root,
    });
  });

  // POST /api/public/verify  { evidenceId?, sha256? }
  router.post("/verify", async (req, res) => {
    const rawId = typeof req.body?.evidenceId === "string" ? req.body.evidenceId.trim() : "";
    const rawSha = typeof req.body?.sha256 === "string" ? req.body.sha256.trim().toLowerCase() : "";

    if (!rawId && !rawSha) {
      throw new HttpError(400, "Provide an Evidence ID, a SHA-256 hash, or both");
    }

    const all = await evidenceRepo.list();
    let target = null;

    if (rawId) {
      target = all.find((e) => e.id.toUpperCase() === rawId.toUpperCase()) || null;
    } else if (rawSha) {
      target = all.find((e) => e.sha256.toLowerCase() === rawSha) || null;
    }

    if (!target) {
      return res.json({
        found: false,
        verdict: "NOT_REGISTERED",
        message: rawSha
          ? "No sealed forensic exhibit in this vault matches the provided SHA-256 fingerprint."
          : `Evidence ID "${rawId}" was not found in this vault.`,
      });
    }

    const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(target.id);
    const integrity = await verifyEvidenceIntegrity({
      evidence: target,
      logs,
      latestAnchor,
      storageDir,
      fileEncryptionKey,
      chainHmacKey,
    });

    const submittedHashMatches = rawSha
      ? target.sha256.toLowerCase() === rawSha
      : null;

    // Build global Merkle inclusion proof for this exhibit
    const sorted = [...all].sort((a, b) => a.id.localeCompare(b.id));
    const leaves = [];
    for (const ev of sorted) {
      const { latestAnchor: anch } = await evidenceRepo.getChainAndAnchor(ev.id);
      leaves.push(`${ev.id}:${ev.sha256}:${anch?.entryHash || "0".repeat(64)}`);
    }
    const tree = buildMerkleTree(leaves);
    const leafIdx = sorted.findIndex((e) => e.id === target.id);
    const merkleProof = tree.getProof(leafIdx);

    let verdict = "VERIFIED_AUTHENTIC";
    if (!integrity.overallValid) {
      verdict = "VAULT_TAMPERED";
    } else if (submittedHashMatches === false) {
      verdict = "FILE_HASH_MISMATCH";
    }

    res.json({
      found: true,
      verdict,
      submittedHashMatches,
      exhibit: {
        id: target.id,
        organizationName: target.organizationName ?? null,
        sectorMode: target.sectorMode || "JUDICIAL_LAW_ENFORCEMENT",
        sectorSubtype: target.sectorSubtype || "POLICE_GENDARMERIE",
        judicialEscalated: Boolean(target.escalatedToOrgId),
        enterpriseFrozenAt: target.enterpriseFrozenAt ?? null,
        caseNumber: target.caseNumber,
        caseCitedArticles: target.caseCitedArticles || [],
        originalFilename: target.originalFilename,
        sizeBytes: target.sizeBytes,
        sha256: target.sha256,
        md5: target.md5,
        collectedByName: target.collectedByName,
        collectedAt: target.collectedAt,
        collectionPlace: target.collectionPlace,
        currentHolderName: target.currentHolderName,
        status: target.status,
      },
      chainSummary: {
        totalBlocks: logs.length,
        latestAnchorHash: latestAnchor?.entryHash || null,
        overallValid: integrity.overallValid,
        summary: integrity.summary,
        layers: integrity.layers,
      },
      verifiedImageForensics: logs
        .filter((l) => l.action === "IMAGE_FORENSICS_EXECUTED")
        .map((l) => {
          let parsed = {};
          try {
            parsed = JSON.parse(l.details);
          } catch {
            // ignore
          }
          return {
            custodyLogId: l.id,
            timestampMs: l.timestampMs,
            toolName: parsed.toolName,
            toolVersion: parsed.toolVersion,
            outputSha256: parsed.outputSha256,
            parameters: parsed.parameters,
          };
        }),
      merkle: {
        globalRoot: tree.root,
        leafIndex: leafIdx,
        exhibitCount: sorted.length,
        proof: merkleProof,
      },
    });
  });

  return router;
}
