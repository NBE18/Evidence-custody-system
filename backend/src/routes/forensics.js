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
import { signAsOfficer } from "../services/ed25519Service.js";
import { assertOfficerAccredited } from "../services/securityOpsService.js";

export function forensicsRoutes({
  evidenceRepo,
  userRepo = null,
  accessAuditRepo = null,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
  authenticate,
}) {
  const router = Router();
  router.use(authenticate);
  const signFn = (uid, hash) =>
    signAsOfficer(userRepo, uid, hash, fileEncryptionKey);

  async function logScan(req, evidenceId, tool) {
    if (!accessAuditRepo) return;
    try {
      await accessAuditRepo.logAccess({
        organizationId: req.user.organizationId,
        evidenceId,
        userId: req.user.id,
        userRole: req.user.role,
        action: "IMAGE_FORENSICS_SCAN",
        ipAddress: req.ip || req.socket?.remoteAddress || null,
        userAgent: String(req.headers?.["user-agent"] || "").slice(0, 240) || null,
        reason: `Executed ${tool} image forensics inspection`,
      });
    } catch {
      // ignore
    }
  }

  async function loadContext(evidenceId, user = null) {
    if (user) assertOfficerAccredited(user);
    const evidence = await evidenceRepo.findById(evidenceId, {
      organizationId: user?.organizationId ?? null,
    });
    if (!evidence) throw new HttpError(404, "Exhibit not found");
    if (evidence.status === "DISPOSED") {
      throw new HttpError(410, "Cannot inspect a lawfully disposed exhibit");
    }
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
      const ctx = await loadContext(evidenceId, req.user);
      const result = await runExifToolAnalysis(ctx);
      await logScan(req, evidenceId, "ExifTool");
      res.json(result);
    }
  );

  // POST /api/forensics/ela  { evidenceId, quality?, scale?, colorMode? }
  router.post(
    "/ela",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidenceId = requireString(req.body, "evidenceId", { max: 40 });
      const ctx = await loadContext(evidenceId, req.user);
      const result = await runErrorLevelAnalysis(ctx, {
        quality: req.body?.quality,
        scale: req.body?.scale,
        colorMode: req.body?.colorMode,
      });
      await logScan(req, evidenceId, "ELA");
      res.json(result);
    }
  );

  // POST /api/forensics/trailer-check  { evidenceId }
  router.post(
    "/trailer-check",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidenceId = requireString(req.body, "evidenceId", { max: 40 });
      const ctx = await loadContext(evidenceId, req.user);
      const result = await runBinaryTrailerInspection(ctx);
      await logScan(req, evidenceId, "BinaryTrailer");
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

      const ctx = await loadContext(evidenceId, req.user);
      if (
        ctx.evidence.enterpriseFrozenAt &&
        ctx.evidence.organizationId === req.user.organizationId
      ) {
        throw new HttpError(
          409,
          "Enterprise custody timeline is frozen following formal Judicial Escalation"
        );
      }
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
        signFn,
      });

      res.json({
        sealed: true,
        custodyEntry: updated.logEntry,
      });
    }
  );

  return router;
}
