import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import { optionalString, requireString } from "../validation.js";
import { verifyEvidenceIntegrity } from "../services/integrityService.js";
import {
  listImageForensicsTools,
  runBinaryTrailerInspection,
  runErrorLevelAnalysis,
  runExifToolAnalysis,
} from "../services/imageForensicsService.js";

export function forensicsRoutes({
  evidenceRepo,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
  authenticate,
}) {
  const router = Router();
  router.use(authenticate);

  async function loadContext(evidenceId) {
    const evidence = await evidenceRepo.findById(evidenceId);
    if (!evidence) throw new HttpError(404, "Exhibit not found");
    const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
    return {
      evidence,
      logs,
      latestAnchor,
      storageDir,
      fileEncryptionKey,
      chainHmacKey,
    };
  }

  // GET /api/forensics/tools
  router.get("/tools", async (req, res) => {
    res.json({ tools: await listImageForensicsTools() });
  });

  // POST /api/forensics/exiftool  { evidenceId }
  router.post(
    "/exiftool",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidenceId = requireString(req.body, "evidenceId", { max: 40 });
      const ctx = await loadContext(evidenceId);
      const result = await runExifToolAnalysis(ctx);
      res.json(result);
    }
  );

  // POST /api/forensics/ela  { evidenceId, quality?, scale?, colorMode? }
  router.post(
    "/ela",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidenceId = requireString(req.body, "evidenceId", { max: 40 });
      const ctx = await loadContext(evidenceId);
      const result = await runErrorLevelAnalysis(ctx, {
        quality: req.body?.quality,
        scale: req.body?.scale,
        colorMode: req.body?.colorMode,
      });
      res.json(result);
    }
  );

  // POST /api/forensics/trailer-check  { evidenceId }
  router.post(
    "/trailer-check",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidenceId = requireString(req.body, "evidenceId", { max: 40 });
      const ctx = await loadContext(evidenceId);
      const result = await runBinaryTrailerInspection(ctx);
      res.json(result);
    }
  );

  // POST /api/forensics/seal  -> seals IMAGE_FORENSICS_EXECUTED into immutable PostgreSQL custody_log
  router.post(
    "/seal",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidenceId = requireString(req.body, "evidenceId", { max: 40 });
      const toolId = requireString(req.body, "toolId", { max: 40 });
      const toolName = requireString(req.body, "toolName", { max: 120 });
      const toolVersion = optionalString(req.body, "toolVersion", { max: 60 }) || "1.0";
      const outputSha256 = requireString(req.body, "outputSha256", { min: 64, max: 64 });
      const summaryNotes = optionalString(req.body, "summaryNotes", { max: 1000 }) || "";
      const parameters =
        req.body?.parameters && typeof req.body.parameters === "object"
          ? req.body.parameters
          : {};

      const ctx = await loadContext(evidenceId);
      const integrity = await verifyEvidenceIntegrity(ctx);
      if (!integrity.overallValid) {
        throw new HttpError(
          409,
          `Cannot seal forensic report onto a tampered exhibit (${integrity.humanSummary}).`
        );
      }

      const updated = await evidenceRepo.appendLog({
        evidenceId: ctx.evidence.id,
        userId: req.user.id,
        action: "IMAGE_FORENSICS_EXECUTED",
        details: {
          toolId,
          toolName,
          toolVersion,
          parameters,
          outputSha256,
          investigatorId: req.user.id,
          investigatorName: req.user.fullName,
          summaryNotes,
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
