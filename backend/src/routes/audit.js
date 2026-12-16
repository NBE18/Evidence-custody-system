import { Router } from "express";
import { requireRole } from "../middleware/auth.js";
import { verifyEvidenceIntegrity } from "../services/integrityService.js";
import { buildMerkleTree } from "../services/merkleTree.js";
import { requestTrustedTimestamp } from "../services/tsaService.js";

export function auditRoutes({
  evidenceRepo,
  caseRepo,
  tsaRepo = null,
  accessAuditRepo = null,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
  authenticate,
}) {
  const router = Router();
  router.use(authenticate);

  async function computeGlobalMerkleRoot(evidenceList) {
    const sorted = [...evidenceList].sort((a, b) => a.id.localeCompare(b.id));
    const leaves = [];
    for (const item of sorted) {
      const { latestAnchor } = await evidenceRepo.getChainAndAnchor(item.id);
      leaves.push(`${item.id}:${item.sha256}:${latestAnchor?.entryHash || "0".repeat(64)}`);
    }
    return buildMerkleTree(leaves);
  }

  // GET /api/audit/overview -> scans every evidence item in caller's workspace (or escalated to it)
  router.get("/overview", async (req, res) => {
    const orgId = req.user.organizationId;
    const [cases, evidenceList, latestMerkleTimestamp] = await Promise.all([
      caseRepo.list({ organizationId: orgId }),
      evidenceRepo.list({ organizationId: orgId }),
      tsaRepo ? tsaRepo.latestMerkleTimestamp() : Promise.resolve(null),
    ]);

    let totalLogEntries = 0;
    const results = [];

    for (const item of evidenceList) {
      const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(item.id);
      totalLogEntries += logs.length;

      const check = await verifyEvidenceIntegrity({
        evidence: item,
        logs,
        latestAnchor,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
      });

      results.push({
        evidenceId: item.id,
        caseId: item.caseId,
        caseNumber: item.caseNumber,
        originalFilename: item.originalFilename,
        currentHolderName: item.currentHolderName,
        status: item.status,
        integrityStatus: check.status,
        overallValid: check.overallValid,
        summary: check.summary,
        humanSummary: check.humanSummary,
        errorCodes: check.errorCodes,
        verifiedAt: check.verifiedAt,
        collectedAt: item.collectedAt,
        totalEntries: logs.length,
        signedEntries: check.layers.signatures?.signedEntries ?? 0,
        signaturesValid: check.layers.signatures?.valid ?? true,
        brokenAt: check.layers.chain.brokenAt ?? null,
        fileReason: check.layers.file.reason ?? null,
        chainReason: check.layers.chain.reason ?? null,
      });
    }

    const merkleTree = await computeGlobalMerkleRoot(evidenceList);
    const tamperedItems = results.filter((r) => !r.overallValid);

    res.json({
      auditedAt: Date.now(),
      merkleRoot: merkleTree.root,
      latestMerkleTimestamp,
      totals: {
        cases: cases.length,
        openCases: cases.filter((c) => c.status === "OPEN").length,
        evidenceItems: evidenceList.length,
        intactItems: results.length - tamperedItems.length,
        tamperedItems: tamperedItems.length,
        custodyLogEntries: totalLogEntries,
      },
      systemHealthy: tamperedItems.length === 0,
      items: results,
    });
  });

  // POST /api/audit/timestamp-merkle -> Anchors current global Merkle Root via RFC 3161 TSA
  router.post(
    "/timestamp-merkle",
    requireRole("ADMIN", "INVESTIGATOR", "AUDITOR"),
    async (req, res) => {
      const evidenceList = await evidenceRepo.list({
        organizationId: req.user.organizationId,
      });
      const merkleTree = await computeGlobalMerkleRoot(evidenceList);
      const stamped = await requestTrustedTimestamp({
        digestSha256: merkleTree.root,
        hmacKey: chainHmacKey,
      });

      const saved = tsaRepo
        ? await tsaRepo.record({
            targetType: "MERKLE_ROOT",
            targetId: "GLOBAL_VAULT",
            digestSha256: stamped.digestSha256,
            tsaProvider: stamped.tsaProvider,
            tsaTokenB64: stamped.tsaTokenB64,
            stampedAtUtc: stamped.stampedAtUtc,
            verified: stamped.verified,
          })
        : stamped;

      res.status(201).json({
        merkleRoot: merkleTree.root,
        exhibitCount: evidenceList.length,
        timestamp: saved,
      });
    }
  );

  // GET /api/audit/access-logs?evidenceId=...&limit=100 (Law No. 2024/017 read/access audit trail)
  router.get(
    "/access-logs",
    requireRole("ADMIN", "AUDITOR"),
    async (req, res) => {
      const evidenceId = req.query.evidenceId ? String(req.query.evidenceId) : null;
      const limit = req.query.limit ? Number(req.query.limit) : 100;
      const logs = accessAuditRepo
        ? await accessAuditRepo.list({
            evidenceId,
            organizationId: req.user.organizationId,
            limit,
          })
        : [];
      res.json({ logs });
    }
  );

  return router;
}
