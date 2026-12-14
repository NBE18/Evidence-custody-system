import fs from "fs";
import path from "path";
import { Router } from "express";
import multer from "multer";
import { HttpError, requireRole } from "../middleware/auth.js";
import {
  isUuid,
  optionalString,
  requireOneOf,
  requireString,
} from "../validation.js";
import {
  openDecryptedStream,
  sealEvidenceStream,
} from "../services/encryptedStorage.js";
import { verifyEvidenceIntegrity } from "../services/integrityService.js";
import { buildMerkleTree } from "../services/merkleTree.js";
import {
  buildCustodyReportPdf,
  generateEvidenceQr,
} from "../services/reportService.js";

const EVIDENCE_STATUSES = ["IN_CUSTODY", "IN_ANALYSIS", "RELEASED", "DISPOSED"];

export function evidenceRoutes({
  evidenceRepo,
  caseRepo,
  userRepo,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
  authenticate,
}) {
  const router = Router();
  router.use(authenticate);

  const incomingDir = path.join(storageDir, ".incoming");
  fs.mkdirSync(incomingDir, { recursive: true });

  const upload = multer({
    dest: incomingDir,
    limits: { fileSize: 5 * 1024 * 1024 * 1024 }, // up to 5 GB disk images via disk streaming
  });

  // GET /api/evidence?caseId=...&status=...
  router.get("/", async (req, res) => {
    const { caseId, status } = req.query;
    if (caseId !== undefined && !isUuid(caseId)) {
      throw new HttpError(400, "caseId must be a valid UUID");
    }
    if (status !== undefined && !EVIDENCE_STATUSES.includes(status)) {
      throw new HttpError(
        400,
        `status must be one of: ${EVIDENCE_STATUSES.join(", ")}`
      );
    }
    const items = await evidenceRepo.list({ caseId, status });
    res.json({ evidence: items });
  });

  // POST /api/evidence  (multipart/form-data: file + metadata)
  router.post(
    "/",
    requireRole("ADMIN", "INVESTIGATOR"),
    upload.single("file"),
    async (req, res) => {
      const tempPath = req.file?.path;
      try {
        if (!req.file) {
          throw new HttpError(400, "Evidence file is required (field name: file)");
        }

        const caseId = requireString(req.body, "caseId", { max: 60 });
        if (!isUuid(caseId)) throw new HttpError(400, "caseId must be a valid UUID");

        const targetCase = await caseRepo.findById(caseId);
        if (!targetCase) throw new HttpError(404, "Case not found");
        if (targetCase.status !== "OPEN") {
          throw new HttpError(400, "Cannot attach evidence to a closed or archived case");
        }

        const description = requireString(req.body, "description", { min: 3, max: 1000 });
        const collectionPlace = requireString(req.body, "collectionPlace", { min: 2, max: 300 });
        const collectionMethod = requireString(req.body, "collectionMethod", { min: 2, max: 300 });
        const deviceInfo = optionalString(req.body, "deviceInfo", { max: 500 });
        const acquisitionNotes = optionalString(req.body, "acquisitionNotes", { max: 1000 });

        const evidenceId = await evidenceRepo.nextId();
        const relativePath = `${evidenceId}.enc`;
        const encryptedDest = path.resolve(storageDir, relativePath);

        const sealed = await sealEvidenceStream(
          fs.createReadStream(tempPath),
          encryptedDest,
          fileEncryptionKey
        );

        let created;
        try {
          created = await evidenceRepo.createWithInitialLog({
            evidence: {
              id: evidenceId,
              caseId,
              description,
              originalFilename: path.basename(req.file.originalname || "evidence.bin"),
              mimeType: req.file.mimetype || "application/octet-stream",
              sizeBytes: sealed.sizeBytes,
              sha256: sealed.sha256,
              md5: sealed.md5,
              encryptedSha256: sealed.encryptedSha256,
              encryptionIv: sealed.encryptionIv,
              encryptionTag: sealed.encryptionTag,
              storagePath: relativePath,
              deviceInfo,
              acquisitionNotes,
              collectedBy: req.user.id,
              collectedAt: Date.now(),
              collectionPlace,
              collectionMethod,
            },
            hmacKey: chainHmacKey,
          });
        } catch (dbErr) {
          fs.rmSync(encryptedDest, { force: true });
          throw dbErr;
        }

        const { latestAnchor } = await evidenceRepo.getChainAndAnchor(evidenceId);
        const qr = await generateEvidenceQr(created, latestAnchor?.entryHash ?? null);

        res.status(201).json({
          evidence: created,
          qrDataUrl: qr.dataUrl,
          anchorHash: latestAnchor?.entryHash ?? null,
        });
      } finally {
        if (tempPath) fs.rmSync(tempPath, { force: true });
      }
    }
  );

  // GET /api/evidence/:id  -> full details + custody chain + QR code
  router.get("/:id", async (req, res) => {
    const evidence = await evidenceRepo.findById(req.params.id);
    if (!evidence) throw new HttpError(404, "Evidence not found");

    const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
    const qr = await generateEvidenceQr(evidence, latestAnchor?.entryHash ?? null);

    res.json({
      evidence,
      custodyLog: logs,
      latestAnchor,
      qrDataUrl: qr.dataUrl,
    });
  });

  // POST /api/evidence/:id/transfer  { toUserId, reason, newStatus? }
  router.post(
    "/:id/transfer",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");

      if (req.user.role !== "ADMIN" && evidence.currentHolder !== req.user.id) {
        throw new HttpError(
          403,
          "Only the current custodian (or an Admin) can transfer this evidence"
        );
      }

      const toUserId = requireString(req.body, "toUserId", { max: 60 });
      if (!isUuid(toUserId)) throw new HttpError(400, "toUserId must be a valid UUID");
      if (toUserId === evidence.currentHolder) {
        throw new HttpError(400, "Evidence is already held by that user");
      }

      const recipient = await userRepo.findById(toUserId);
      if (!recipient || !recipient.isActive) {
        throw new HttpError(404, "Recipient user not found or inactive");
      }
      if (recipient.role === "AUDITOR") {
        throw new HttpError(400, "Auditors are read-only and cannot hold physical/digital custody");
      }

      const reason = requireString(req.body, "reason", { min: 3, max: 500 });
      const newStatus =
        req.body?.newStatus !== undefined
          ? requireOneOf(req.body, "newStatus", EVIDENCE_STATUSES)
          : recipient.role === "ANALYST"
          ? "IN_ANALYSIS"
          : "IN_CUSTODY";

      const updated = await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "TRANSFERRED",
        details: {
          fromUserId: evidence.currentHolder,
          fromUserName: evidence.currentHolderName,
          toUserId: recipient.id,
          toUserName: recipient.fullName,
          toUserRole: recipient.role,
          reason,
          newStatus,
        },
        newHolderId: recipient.id,
        newStatus,
        hmacKey: chainHmacKey,
      });

      res.json(updated);
    }
  );

  // POST /api/evidence/:id/analyze  { tool, findings, newStatus? }
  router.post(
    "/:id/analyze",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");

      if (req.user.role !== "ADMIN" && evidence.currentHolder !== req.user.id) {
        throw new HttpError(403, "Only the current custodian can log forensic analysis");
      }

      const tool = requireString(req.body, "tool", { min: 2, max: 200 });
      const findings = requireString(req.body, "findings", { min: 3, max: 2000 });
      const newStatus =
        req.body?.newStatus !== undefined
          ? requireOneOf(req.body, "newStatus", EVIDENCE_STATUSES)
          : "IN_ANALYSIS";

      const updated = await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "ANALYZED",
        details: { tool, findings, status: newStatus },
        newStatus,
        hmacKey: chainHmacKey,
      });

      res.json(updated);
    }
  );

  // POST /api/evidence/:id/verify  -> checks both encrypted disk file AND hash chain
  // Optional { recordInLog: true } records a VERIFIED audit entry if chain is currently valid.
  router.post("/:id/verify", async (req, res) => {
    const evidence = await evidenceRepo.findById(req.params.id);
    if (!evidence) throw new HttpError(404, "Evidence not found");

    const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
    const verification = await verifyEvidenceIntegrity({
      evidence,
      logs,
      latestAnchor,
      storageDir,
      fileEncryptionKey,
      chainHmacKey,
    });

    // Only append a VERIFIED entry if requested AND the chain itself isn't broken
    // (never append onto a broken chain, so forensic evidence of the break stays untouched).
    if (req.body?.recordInLog === true && verification.layers.chain.valid) {
      await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "VERIFIED",
        details: {
          result: verification.status,
          summary: verification.summary,
          fileStatus: verification.layers.file.status,
        },
        hmacKey: chainHmacKey,
      });
    }

    res.json({ verification });
  });

  // GET /api/evidence/:id/download  -> verifies integrity first, logs EXPORTED, streams decrypted original file
  router.get(
    "/:id/download",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");

      const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
      const verification = await verifyEvidenceIntegrity({
        evidence,
        logs,
        latestAnchor,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
      });

      if (!verification.overallValid) {
        throw new HttpError(
          409,
          `Integrity check failed (${verification.summary}). Export blocked to preserve forensic quarantine.`
        );
      }

      await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "EXPORTED",
        details: { format: "ORIGINAL_FILE", filename: evidence.originalFilename },
        hmacKey: chainHmacKey,
      });

      const fullPath = path.resolve(storageDir, evidence.storagePath);
      const safeName = evidence.originalFilename.replace(/[^a-zA-Z0-9._-]/g, "_");
      res.setHeader("Content-Type", evidence.mimeType || "application/octet-stream");
      res.setHeader("Content-Disposition", `attachment; filename="${safeName}"`);
      res.setHeader("X-Evidence-SHA256", evidence.sha256);

      const decrypted = openDecryptedStream(
        fullPath,
        {
          encryptionIv: evidence.encryptionIv,
          encryptionTag: evidence.encryptionTag,
        },
        fileEncryptionKey
      );
      decrypted.on("error", (err) => {
        if (!res.headersSent) res.status(500).json({ error: err.message });
        else res.destroy(err);
      });
      decrypted.pipe(res);
    }
  );

  // GET /api/evidence/:id/report.pdf  -> official court-grade Chain-of-Custody PDF certificate
  router.get("/:id/report.pdf", async (req, res) => {
    const evidence = await evidenceRepo.findById(req.params.id);
    if (!evidence) throw new HttpError(404, "Evidence not found");

    let { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
    const verification = await verifyEvidenceIntegrity({
      evidence,
      logs,
      latestAnchor,
      storageDir,
      fileEncryptionKey,
      chainHmacKey,
    });

    // Log PDF report export when chain is healthy and user is not a read-only Auditor
    if (req.user.role !== "AUDITOR" && verification.layers.chain.valid) {
      await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "EXPORTED",
        details: { format: "CHAIN_OF_CUSTODY_PDF", integrityStatus: verification.status },
        hmacKey: chainHmacKey,
      });
      ({ logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id));
    }

    const pdfBuffer = await buildCustodyReportPdf({
      evidence,
      logs,
      latestAnchor,
      verification,
      generatedBy: req.user,
    });

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="ChainOfCustody_${evidence.id}.pdf"`
    );
    res.send(pdfBuffer);
  });

  // GET /api/evidence/:id/proof-bundle.json -> portable cryptographic court proof + Merkle inclusion proof
  router.get("/:id/proof-bundle.json", async (req, res) => {
    const evidence = await evidenceRepo.findById(req.params.id);
    if (!evidence) throw new HttpError(404, "Evidence not found");

    const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
    const verification = await verifyEvidenceIntegrity({
      evidence,
      logs,
      latestAnchor,
      storageDir,
      fileEncryptionKey,
      chainHmacKey,
    });

    const all = await evidenceRepo.list();
    const sorted = [...all].sort((a, b) => a.id.localeCompare(b.id));
    const leaves = [];
    for (const ev of sorted) {
      const { latestAnchor: anch } = await evidenceRepo.getChainAndAnchor(ev.id);
      leaves.push(`${ev.id}:${ev.sha256}:${anch?.entryHash || "0".repeat(64)}`);
    }
    const tree = buildMerkleTree(leaves);
    const leafIndex = sorted.findIndex((e) => e.id === evidence.id);

    const bundle = {
      schemaVersion: "DECCS-PROOF-1.0",
      standard: "ISO/IEC 27037 & Cameroon Law No. 2010/012",
      exportedAt: Date.now(),
      exportedBy: { id: req.user.id, fullName: req.user.fullName, role: req.user.role },
      evidence: {
        id: evidence.id,
        caseNumber: evidence.caseNumber,
        caseTitle: evidence.caseTitle,
        originalFilename: evidence.originalFilename,
        sizeBytes: evidence.sizeBytes,
        sha256: evidence.sha256,
        md5: evidence.md5,
        encryptedSha256: evidence.encryptedSha256,
        collectedByName: evidence.collectedByName,
        collectedAt: evidence.collectedAt,
        collectionPlace: evidence.collectionPlace,
        collectionMethod: evidence.collectionMethod,
        deviceInfo: evidence.deviceInfo,
        currentHolderName: evidence.currentHolderName,
        status: evidence.status,
      },
      integrityVerification: verification,
      merkleProof: {
        globalMerkleRoot: tree.root,
        exhibitCount: sorted.length,
        leafIndex,
        leafPreimage: leaves[leafIndex],
        proofPath: tree.getProof(leafIndex),
      },
      latestAnchor,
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
            entryHash: l.entryHash,
            ...parsed,
          };
        }),
      custodyChain: logs,
    };

    res.setHeader("Content-Type", "application/json");
    res.setHeader(
      "Content-Disposition",
      `attachment; filename="ForensicProof_${evidence.id}.deccs.json"`
    );
    res.send(JSON.stringify(bundle, null, 2));
  });

  return router;
}
