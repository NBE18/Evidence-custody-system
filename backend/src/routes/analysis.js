import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import { optionalString, requireString } from "../validation.js";
import {
  listToolsWithAvailability,
  runForensicAnalysis,
} from "../services/logAnalysisRunner.js";

export function analysisRoutes({
  evidenceRepo,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
  authenticate,
}) {
  const router = Router();
  router.use(authenticate);

  // GET /api/analysis/tools -> catalog of supported open-source forensic log tools
  router.get("/tools", async (req, res) => {
    const tools = await listToolsWithAvailability();
    res.json({ tools });
  });

  // POST /api/analysis/run  { evidenceId, toolId }
  router.post(
    "/run",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidenceId = requireString(req.body, "evidenceId", { max: 40 });
      const toolId = requireString(req.body, "toolId", { max: 40 });

      const evidence = await evidenceRepo.findById(evidenceId);
      if (!evidence) throw new HttpError(404, "Exhibit not found");

      const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
      const outcome = await runForensicAnalysis({
        evidence,
        logs,
        latestAnchor,
        toolId,
        user: req.user,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
        evidenceRepo,
      });

      res.json(outcome);
    }
  );

  // POST /api/analysis/seal  { evidenceId, toolName, outputSha256, findingsCount, notes? }
  // Allows explicitly sealing an investigator's reviewed findings summary into custody_log.
  router.post(
    "/seal",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidenceId = requireString(req.body, "evidenceId", { max: 40 });
      const toolName = requireString(req.body, "toolName", { max: 120 });
      const outputSha256 = requireString(req.body, "outputSha256", { min: 64, max: 64 });
      const notes = optionalString(req.body, "notes", { max: 1000 });
      const findingsCount = Number(req.body?.findingsCount ?? 0);

      const evidence = await evidenceRepo.findById(evidenceId);
      if (!evidence) throw new HttpError(404, "Exhibit not found");

      const updated = await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "ANALYZED",
        details: {
          reportSealed: true,
          tool: toolName,
          reportSha256: outputSha256,
          findingsCount,
          findings: notes || `Sealed ${toolName} forensic report (${findingsCount} findings)`,
        },
        hmacKey: chainHmacKey,
      });

      res.json({
        sealed: true,
        custodyEntry: updated.logEntry,
      });
    }
  );

  return router;
}
