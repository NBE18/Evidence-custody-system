import { Router } from "express";
import { verifyEvidenceIntegrity } from "../services/integrityService.js";
import { buildMerkleTree } from "../services/merkleTree.js";

export function auditRoutes({
  evidenceRepo,
  caseRepo,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
  authenticate,
}) {
  const router = Router();
  router.use(authenticate);

  // GET /api/audit/overview -> scans every evidence item's disk vault + hash chain + anchor
  router.get("/overview", async (req, res) => {
    const [cases, evidenceList] = await Promise.all([
      caseRepo.list(),
      evidenceRepo.list(),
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
        brokenAt: check.layers.chain.brokenAt ?? null,
        fileReason: check.layers.file.reason ?? null,
        chainReason: check.layers.chain.reason ?? null,
      });
    }

    const sortedForMerkle = [...evidenceList].sort((a, b) => a.id.localeCompare(b.id));
    const merkleLeaves = [];
    for (const item of sortedForMerkle) {
      const { latestAnchor } = await evidenceRepo.getChainAndAnchor(item.id);
      merkleLeaves.push(`${item.id}:${item.sha256}:${latestAnchor?.entryHash || "0".repeat(64)}`);
    }
    const merkleTree = buildMerkleTree(merkleLeaves);

    const tamperedItems = results.filter((r) => !r.overallValid);

    res.json({
      auditedAt: Date.now(),
      merkleRoot: merkleTree.root,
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

  return router;
}
