import crypto from "crypto";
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
  createVaultReplica,
  openDecryptedStream,
  restorePrimaryFromVerifiedReplica,
  sealEvidenceStream,
  securelyDisposeVaultFile,
} from "../services/encryptedStorage.js";
import { verifyEvidenceIntegrity } from "../services/integrityService.js";
import { buildMerkleTree } from "../services/merkleTree.js";
import {
  buildCustodyReportPdf,
  generateEvidenceQr,
} from "../services/reportService.js";
import { signAsOfficer } from "../services/ed25519Service.js";
import { requestTrustedTimestamp } from "../services/tsaService.js";
import {
  buildBilingualCourtReportPdf,
  buildCourtPackageManifest,
  streamCourtPackageZip,
} from "../services/courtPackageService.js";
import {
  assertOfficerAccredited,
  CAMEROON_EXTERNAL_ENTITIES,
  evaluateStatutoryReportability,
} from "../services/securityOpsService.js";

const EVIDENCE_STATUSES = ["IN_CUSTODY", "IN_ANALYSIS", "RELEASED", "DISPOSED"];

export function evidenceRoutes({
  evidenceRepo,
  caseRepo,
  userRepo,
  handoverRepo = null,
  tsaRepo = null,
  accessAuditRepo = null,
  securityOpsRepo = null,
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

  const signFn = (uid, hash) =>
    signAsOfficer(userRepo, uid, hash, fileEncryptionKey);

  async function recordAccess(req, evidenceId, action, reason = null) {
    if (!accessAuditRepo) return;
    try {
      await accessAuditRepo.logAccess({
        evidenceId,
        userId: req.user?.id ?? null,
        userRole: req.user?.role ?? "UNKNOWN",
        action,
        ipAddress: req.ip || req.socket?.remoteAddress || null,
        userAgent: String(req.headers?.["user-agent"] || "").slice(0, 240) || null,
        reason,
      });
    } catch {
      // Never break core forensic flow if non-critical metadata logging fails
    }
  }

  async function computeMerkleProofFor(evidenceId) {
    const all = await evidenceRepo.list();
    const sorted = [...all].sort((a, b) => a.id.localeCompare(b.id));
    const leaves = [];
    for (const ev of sorted) {
      const { latestAnchor: anch } = await evidenceRepo.getChainAndAnchor(ev.id);
      leaves.push(`${ev.id}:${ev.sha256}:${anch?.entryHash || "0".repeat(64)}`);
    }
    const tree = buildMerkleTree(leaves);
    const leafIndex = sorted.findIndex((e) => e.id === evidenceId);
    return {
      globalMerkleRoot: tree.root,
      exhibitCount: sorted.length,
      leafIndex,
      leafPreimage: leaves[leafIndex],
      proofPath: leafIndex >= 0 ? tree.getProof(leafIndex) : [],
    };
  }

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
        assertOfficerAccredited(req.user);
        const deviceInfo = optionalString(req.body, "deviceInfo", { max: 500 });
        const acquisitionNotes = optionalString(req.body, "acquisitionNotes", { max: 1000 });
        const sealNumber = optionalString(req.body, "sealNumber", { max: 120 });

        let retentionUntil = null;
        if (req.body?.retentionUntil) {
          const parsed = Number(req.body.retentionUntil) || Date.parse(req.body.retentionUntil);
          if (!Number.isNaN(parsed) && parsed > 0) retentionUntil = parsed;
        }

        const evidenceId = await evidenceRepo.nextId();
        const relativePath = `${evidenceId}.enc`;
        const encryptedDest = path.resolve(storageDir, relativePath);
        const replicaRelativePath = `.replicas/${evidenceId}.replica.enc`;
        const replicaDest = path.resolve(storageDir, replicaRelativePath);

        const sealed = await sealEvidenceStream(
          fs.createReadStream(tempPath),
          encryptedDest,
          fileEncryptionKey
        );
        createVaultReplica(encryptedDest, replicaDest);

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
              retentionUntil,
              sealNumber,
              replicaPath: replicaRelativePath,
            },
            hmacKey: chainHmacKey,
            signFn,
          });
        } catch (dbErr) {
          try {
            fs.chmodSync(encryptedDest, 0o600);
            fs.chmodSync(replicaDest, 0o600);
          } catch {
            // ignore
          }
          fs.rmSync(encryptedDest, { force: true });
          fs.rmSync(replicaDest, { force: true });
          throw dbErr;
        }

        const { latestAnchor } = await evidenceRepo.getChainAndAnchor(evidenceId);
        const qr = await generateEvidenceQr(created, latestAnchor?.entryHash ?? null);

        let trustedTimestamp = null;
        if (tsaRepo) {
          const stamped = await requestTrustedTimestamp({
            digestSha256: created.sha256,
            hmacKey: chainHmacKey,
          });
          trustedTimestamp = await tsaRepo.record({
            targetType: "EVIDENCE_INGESTION",
            targetId: created.id,
            digestSha256: stamped.digestSha256,
            tsaProvider: stamped.tsaProvider,
            tsaTokenB64: stamped.tsaTokenB64,
            stampedAtUtc: stamped.stampedAtUtc,
            verified: stamped.verified,
          });
        }

        await recordAccess(req, created.id, "INGEST", "Initial vault ingestion and SHA-256 sealing");

        res.status(201).json({
          evidence: created,
          qrDataUrl: qr.dataUrl,
          anchorHash: latestAnchor?.entryHash ?? null,
          trustedTimestamp,
        });
      } finally {
        if (tempPath) fs.rmSync(tempPath, { force: true });
      }
    }
  );

  // GET /api/evidence/:id  -> full details + custody chain + QR code + RFC 3161 timestamps
  router.get("/:id", async (req, res) => {
    const evidence = await evidenceRepo.findById(req.params.id);
    if (!evidence) throw new HttpError(404, "Evidence not found");

    const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
    const qr = await generateEvidenceQr(evidence, latestAnchor?.entryHash ?? null);
    const trustedTimestamps = tsaRepo ? await tsaRepo.listForEvidence(evidence.id) : [];

    await recordAccess(req, evidence.id, "INSPECT", "Viewed exhibit dossier and custody ledger");

    res.json({
      evidence,
      custodyLog: logs,
      latestAnchor,
      trustedTimestamps,
      qrDataUrl: qr.dataUrl,
    });
  });

  // POST /api/evidence/:id/transfer  { toUserId, reason, newStatus? }
  router.post(
    "/:id/transfer",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      assertOfficerAccredited(req.user);
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");
      if (evidence.status === "DISPOSED") {
        throw new HttpError(410, "Cannot transfer a lawfully disposed exhibit");
      }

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
      assertOfficerAccredited(recipient);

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
        signFn,
      });

      res.json(updated);
    }
  );

  // POST /api/evidence/:id/analyze  { tool, findings, newStatus? }
  router.post(
    "/:id/analyze",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      assertOfficerAccredited(req.user);
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");
      if (evidence.status === "DISPOSED") {
        throw new HttpError(410, "Cannot log analysis on a lawfully disposed exhibit");
      }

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
        signFn,
      });

      res.json(updated);
    }
  );

  // POST /api/evidence/:id/verify  -> checks disk vault, hash chain, genesis, and Ed25519 signatures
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

    await recordAccess(
      req,
      evidence.id,
      "VERIFY",
      `Integrity verification result: ${verification.status}`
    );

    if (req.body?.recordInLog === true && verification.layers.chain.valid) {
      await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "VERIFIED",
        details: {
          result: verification.status,
          summary: verification.summary,
          fileStatus: verification.layers.file.status,
          signaturesValid: verification.layers.signatures.valid,
        },
        hmacKey: chainHmacKey,
        signFn,
      });
    }

    res.json({ verification });
  });

  // GET /api/evidence/:id/download  -> verifies integrity first, logs EXPORTED + access audit, streams decrypted file
  router.get(
    "/:id/download",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      assertOfficerAccredited(req.user);
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");

      if (evidence.status === "DISPOSED") {
        throw new HttpError(
          410,
          "Exhibit was lawfully disposed under Law No. 2024/017; encrypted file has been crypto-shredded."
        );
      }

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
        signFn,
      });

      await recordAccess(req, evidence.id, "DOWNLOAD", `Decrypted raw exhibit downloaded (${evidence.originalFilename})`);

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

    if (req.user.role !== "AUDITOR" && verification.layers.chain.valid) {
      await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "EXPORTED",
        details: { format: "CHAIN_OF_CUSTODY_PDF", integrityStatus: verification.status },
        hmacKey: chainHmacKey,
        signFn,
      });
      ({ logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id));
    }

    await recordAccess(req, evidence.id, "EXPORT_PDF", "Generated official Chain-of-Custody PDF certificate");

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

  // GET /api/evidence/:id/court-package.zip -> Standardized Bilingual Court Export Package (.zip)
  // Contains: raw decrypted exhibit + manifest.json (hashes, chain, Ed25519 keys/sigs, RFC 3161 TSA)
  //           + Bilingual Court Report PDF (EN Common Law Affidavit + FR Civil Law Procès-Verbal)
  router.get("/:id/court-package.zip", async (req, res) => {
    const evidence = await evidenceRepo.findById(req.params.id);
    if (!evidence) throw new HttpError(404, "Evidence not found");

    if (evidence.status === "DISPOSED") {
      throw new HttpError(
        410,
        "Exhibit was lawfully disposed under Law No. 2024/017; raw file is no longer available for packaging."
      );
    }

    let { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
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
        `Integrity check failed (${verification.summary}). Court package export blocked to preserve quarantine.`
      );
    }

    if (req.user.role !== "AUDITOR" && verification.layers.chain.valid) {
      await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "EXPORTED",
        details: {
          format: "BILINGUAL_COURT_PACKAGE_ZIP",
          standards: ["CPC-2005", "LAW-2010/012", "LAW-2024/017", "ISO/IEC-27037"],
        },
        hmacKey: chainHmacKey,
        signFn,
      });
      ({ logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id));
    }

    await recordAccess(
      req,
      evidence.id,
      "EXPORT_COURT_PACKAGE",
      "Exported Bilingual Court Package (.zip: Exhibit + manifest.json + EN/FR Report PDF)"
    );

    const [merkleProof, tsaRecords, allHandovers] = await Promise.all([
      computeMerkleProofFor(evidence.id),
      tsaRepo ? tsaRepo.listForEvidence(evidence.id) : Promise.resolve([]),
      handoverRepo ? handoverRepo.list({}) : Promise.resolve([]),
    ]);
    const exhibitHandovers = allHandovers.filter((h) => h.evidenceId === evidence.id);

    const officerPublicKeys = {};
    const actorIds = new Set(logs.map((l) => l.userId));
    for (const h of exhibitHandovers) {
      actorIds.add(h.fromUserId);
      actorIds.add(h.toUserId);
    }
    for (const uid of actorIds) {
      const u = await userRepo.findById(uid);
      if (u) {
        officerPublicKeys[u.id] = {
          fullName: u.fullName,
          role: u.role,
          keyFingerprint: u.keyFingerprint ?? null,
          publicKeyPem: u.publicKeyPem ?? null,
        };
      }
    }

    const manifest = buildCourtPackageManifest({
      evidence,
      logs,
      latestAnchor,
      verification,
      tsaRecords,
      merkleProof,
      handovers: exhibitHandovers,
      officerPublicKeys,
      generatedBy: req.user,
    });

    const bilingualPdfBuffer = await buildBilingualCourtReportPdf({
      evidence,
      logs,
      latestAnchor,
      verification,
      tsaRecords,
      merkleProof,
      handovers: exhibitHandovers,
      generatedBy: req.user,
    });

    const fullPath = path.resolve(storageDir, evidence.storagePath);
    const decryptedStream = openDecryptedStream(
      fullPath,
      {
        encryptionIv: evidence.encryptionIv,
        encryptionTag: evidence.encryptionTag,
      },
      fileEncryptionKey
    );

    await streamCourtPackageZip({
      res,
      evidence,
      decryptedStream,
      manifest,
      bilingualPdfBuffer,
    });
  });

  // POST /api/evidence/:id/dispose  (ADMIN ONLY — Law No. 2024/017 Retention & Secure Disposal)
  router.post(
    "/:id/dispose",
    requireRole("ADMIN"),
    async (req, res) => {
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");
      if (evidence.status === "DISPOSED") {
        throw new HttpError(409, "Exhibit has already been securely disposed");
      }

      const authority = requireString(req.body, "authority", { min: 3, max: 300 });
      const reason = requireString(req.body, "reason", { min: 5, max: 1000 });

      const fullPath = path.resolve(storageDir, evidence.storagePath);
      const shredded = securelyDisposeVaultFile(fullPath);
      if (evidence.replicaPath) {
        const replicaFullPath = path.resolve(storageDir, evidence.replicaPath);
        securelyDisposeVaultFile(replicaFullPath);
      }

      const disposed = await evidenceRepo.markDisposed({
        evidenceId: evidence.id,
        disposedBy: req.user.id,
        disposalAuthority: authority,
        reason,
        shreddedBytes: shredded.bytesOverwritten,
        hmacKey: chainHmacKey,
        signFn,
      });

      let trustedTimestamp = null;
      if (tsaRepo && disposed?.logEntry?.entryHash) {
        const stamped = await requestTrustedTimestamp({
          digestSha256: disposed.logEntry.entryHash,
          hmacKey: chainHmacKey,
        });
        trustedTimestamp = await tsaRepo.record({
          targetType: "DISPOSAL",
          targetId: evidence.id,
          digestSha256: stamped.digestSha256,
          tsaProvider: stamped.tsaProvider,
          tsaTokenB64: stamped.tsaTokenB64,
          stampedAtUtc: stamped.stampedAtUtc,
          verified: stamped.verified,
        });
      }

      await recordAccess(
        req,
        evidence.id,
        "DISPOSE",
        `Law No. 2024/017 Secure Disposal (${authority}): ${reason}`
      );

      res.json({
        disposed: true,
        shredded,
        trustedTimestamp,
        ...disposed,
      });
    }
  );

  // POST /api/evidence/:id/recover-replica (ADMIN ONLY — CISA Recover from verified isolated replica)
  router.post(
    "/:id/recover-replica",
    requireRole("ADMIN"),
    async (req, res) => {
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");
      if (evidence.status === "DISPOSED") {
        throw new HttpError(410, "Cannot recover a lawfully disposed exhibit");
      }
      if (evidence.compromisedAt) {
        throw new HttpError(
          409,
          "Exhibit was formally declared unrecoverable / judicially quarantined"
        );
      }
      if (!evidence.replicaPath) {
        throw new HttpError(404, "No isolated recovery replica is registered for this exhibit");
      }

      const reason =
        optionalString(req.body, "reason", { max: 500 }) ||
        "Primary disk storage bit-rot / media corruption restored from verified read-only replica";

      const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
      const preCheck = await verifyEvidenceIntegrity({
        evidence,
        logs,
        latestAnchor,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
      });

      // Under Cameroon Law No. 2010/012 §52, NEVER recover if the PostgreSQL hash chain or Ed25519 signatures were tampered!
      if (
        !preCheck.layers.chain.valid ||
        !preCheck.layers.chain.genesisHashMatch ||
        !preCheck.layers.signatures.valid
      ) {
        throw new HttpError(
          409,
          `Replica recovery refused: custody ledger or signature chain is compromised (${preCheck.humanSummary}). Declare exhibit unrecoverable instead.`
        );
      }

      const primaryFull = path.resolve(storageDir, evidence.storagePath);
      const replicaFull = path.resolve(storageDir, evidence.replicaPath);
      const outcome = await restorePrimaryFromVerifiedReplica(
        replicaFull,
        primaryFull,
        {
          expectedSha256: evidence.sha256,
          expectedEncryptedSha256: evidence.encryptedSha256,
          encryptionIv: evidence.encryptionIv,
          encryptionTag: evidence.encryptionTag,
        },
        fileEncryptionKey
      );

      if (!outcome.restored) {
        throw new HttpError(
          409,
          `Replica recovery failed: ${outcome.reason}. Consider declaring exhibit unrecoverable under CISA Recover.`
        );
      }

      const updated = await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "RECOVERED",
        details: {
          recoveryMethod: "VERIFIED_ISOLATED_REPLICA",
          verifiedGenesisSha256: evidence.sha256,
          verifiedCiphertextSha256: evidence.encryptedSha256,
          reason,
          legalBasis: "Law No. 2010/012 §52 (Provable Bit-for-Bit Restoration)",
        },
        hmacKey: chainHmacKey,
        signFn,
      });

      await recordAccess(
        req,
        evidence.id,
        "RECOVER_REPLICA",
        `Restored primary vault file from hash-verified isolated replica (${reason})`
      );

      res.json({
        recovered: true,
        verification: outcome.primaryVerification,
        ...updated,
      });
    }
  );

  // POST /api/evidence/:id/external-release (CISA Recover/Protect — Turnover to Validated Cameroon Entity)
  router.post(
    "/:id/external-release",
    requireRole("ADMIN", "INVESTIGATOR"),
    async (req, res) => {
      assertOfficerAccredited(req.user);
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");
      if (evidence.status === "DISPOSED") {
        throw new HttpError(410, "Cannot release a lawfully disposed exhibit");
      }
      if (evidence.compromisedAt) {
        throw new HttpError(409, "Cannot release an unrecoverable quarantined exhibit");
      }
      if (evidence.externalHolder) {
        throw new HttpError(
          409,
          `Exhibit is already released externally to ${evidence.externalHolder}`
        );
      }

      const entityId = requireString(req.body, "entityId", { max: 60 });
      const entity = CAMEROON_EXTERNAL_ENTITIES.find(
        (e) => e.id === entityId && e.custodyTurnoverEligible
      );
      if (!entity) {
        throw new HttpError(
          400,
          "External recipient must be a validated Cameroon judicial/forensic entity"
        );
      }

      const judicialReference = requireString(req.body, "judicialReference", {
        min: 3,
        max: 240,
      });
      const purpose = requireString(req.body, "purpose", { min: 4, max: 500 });

      const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
      const check = await verifyEvidenceIntegrity({
        evidence,
        logs,
        latestAnchor,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
      });
      if (!check.overallValid) {
        throw new HttpError(
          409,
          `Pre-release integrity check failed (${check.humanSummary}). External turnover blocked.`
        );
      }

      const updated = await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "RELEASED_EXTERNAL",
        details: {
          entityId: entity.id,
          entityName: entity.name,
          legalBasis: entity.legalBasis,
          judicialReference,
          purpose,
          preReleaseSha256: evidence.sha256,
        },
        newStatus: "RELEASED",
        externalHolder: `${entity.id} — ${entity.name}`,
        hmacKey: chainHmacKey,
        signFn,
      });

      await recordAccess(
        req,
        evidence.id,
        "EXTERNAL_RELEASE",
        `Released to validated entity ${entity.id} (${judicialReference})`
      );

      res.json({ releasedExternal: true, entity, ...updated });
    }
  );

  // POST /api/evidence/:id/reintegrate (CISA Recover — Acceptance Testing & Hash Verification Gate on Return)
  router.post(
    "/:id/reintegrate",
    requireRole("ADMIN", "INVESTIGATOR"),
    upload.single("file"),
    async (req, res) => {
      const tempPath = req.file?.path;
      try {
        assertOfficerAccredited(req.user);
        const evidence = await evidenceRepo.findById(req.params.id);
        if (!evidence) throw new HttpError(404, "Evidence not found");
        if (!evidence.externalHolder) {
          throw new HttpError(
            400,
            "Exhibit is not currently checked out to an external entity"
          );
        }

        let returnedSha256 = "";
        if (tempPath) {
          const hash = crypto.createHash("sha256");
          const buf = fs.readFileSync(tempPath);
          hash.update(buf);
          returnedSha256 = hash.digest("hex");
        } else if (typeof req.body?.returnedSha256 === "string") {
          returnedSha256 = req.body.returnedSha256.trim().toLowerCase();
        }

        if (!/^[0-9a-f]{64}$/.test(returnedSha256)) {
          throw new HttpError(
            400,
            "Provide either the returned exhibit file or its 64-character SHA-256 digest for acceptance verification"
          );
        }

        const acceptanceNotes =
          optionalString(req.body, "acceptanceNotes", { max: 800 }) ||
          "Returned exhibit passed bit-for-bit SHA-256 acceptance verification";

        if (returnedSha256 !== evidence.sha256.toLowerCase()) {
          if (securityOpsRepo) {
            await securityOpsRepo.upsertAlert({
              fingerprint: `EXT_MISMATCH:${evidence.id}:${returnedSha256.slice(0, 16)}`,
              category: "EXTERNAL_REINTEGRATION_FAILURE",
              severity: "CRITICAL",
              evidenceId: evidence.id,
              userId: req.user.id,
              title: `External reintegration hash mismatch on Exhibit ${evidence.id}`,
              details: `Exhibit returned from ${evidence.externalHolder} presented SHA-256 ${returnedSha256}, which does NOT match sealed Genesis SHA-256 ${evidence.sha256}. Reintegration blocked.`,
              legalBasis: "Cameroon Law No. 2010/012 §52 & 2005 Criminal Procedure Code",
            });
          }
          await recordAccess(
            req,
            evidence.id,
            "EXTERNAL_REINTEGRATION_BLOCKED",
            `Hash mismatch on return from ${evidence.externalHolder}`
          );
          throw new HttpError(
            409,
            "Reintegration rejected: returned exhibit SHA-256 does NOT match sealed Genesis SHA-256. Critical security alert raised."
          );
        }

        const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
        const check = await verifyEvidenceIntegrity({
          evidence,
          logs,
          latestAnchor,
          storageDir,
          fileEncryptionKey,
          chainHmacKey,
        });
        if (!check.overallValid) {
          throw new HttpError(
            409,
            `Vault integrity check failed during reintegration (${check.humanSummary})`
          );
        }

        const previousExternal = evidence.externalHolder;
        const updated = await evidenceRepo.appendLog({
          evidenceId: evidence.id,
          userId: req.user.id,
          action: "REINTEGRATED",
          details: {
            returnedFrom: previousExternal,
            verifiedSha256: returnedSha256,
            acceptanceTestPassed: true,
            acceptanceNotes,
          },
          newStatus: "IN_CUSTODY",
          externalHolder: null,
          hmacKey: chainHmacKey,
          signFn,
        });

        await recordAccess(
          req,
          evidence.id,
          "EXTERNAL_REINTEGRATE",
          `Reintegrated exhibit from ${previousExternal} after SHA-256 acceptance test`
        );

        res.json({ reintegrated: true, ...updated });
      } finally {
        if (tempPath) fs.rmSync(tempPath, { force: true });
      }
    }
  );

  // POST /api/evidence/:id/decommission (ADMIN ONLY — CISA Recover: formal declaration of unrecoverable chain loss)
  router.post(
    "/:id/decommission",
    requireRole("ADMIN"),
    async (req, res) => {
      const evidence = await evidenceRepo.findById(req.params.id);
      if (!evidence) throw new HttpError(404, "Evidence not found");
      if (evidence.status === "DISPOSED") {
        throw new HttpError(409, "Exhibit is already disposed");
      }
      if (evidence.compromisedAt) {
        throw new HttpError(409, "Exhibit is already declared unrecoverable");
      }

      const reason = requireString(req.body, "reason", { min: 5, max: 1000 });
      const result = await evidenceRepo.markCompromised({
        evidenceId: evidence.id,
        userId: req.user.id,
        reason,
        hmacKey: chainHmacKey,
        signFn,
      });

      let incident = null;
      if (securityOpsRepo) {
        const rep = evaluateStatutoryReportability({
          category: "COMPROMISED_EXHIBIT",
          severity: "CRITICAL",
          evidenceId: evidence.id,
        });
        incident = await securityOpsRepo.createIncident({
          evidenceId: evidence.id,
          category: "COMPROMISED_EXHIBIT",
          severity: "CRITICAL",
          title: `Exhibit ${evidence.id} declared unrecoverable / judicially quarantined`,
          description: reason,
          reportable: rep.reportable,
          reportingBodies: rep.reportingBodies,
          assignedTo: req.user.id,
          openedBy: req.user.id,
        });
      }

      await recordAccess(
        req,
        evidence.id,
        "DECLARE_UNRECOVERABLE",
        `Declared unrecoverable / quarantined under 2005 CPC & Law 2010/012: ${reason}`
      );

      res.json({
        decommissioned: true,
        incident,
        ...result,
      });
    }
  );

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

    const [merkleProof, tsaRecords] = await Promise.all([
      computeMerkleProofFor(evidence.id),
      tsaRepo ? tsaRepo.listForEvidence(evidence.id) : Promise.resolve([]),
    ]);

    await recordAccess(req, evidence.id, "EXPORT_PROOF_BUNDLE", "Exported portable .deccs.json proof bundle");

    const bundle = {
      schemaVersion: "DECCS-PROOF-1.0",
      standard: "ISO/IEC 27037, Cameroon Law No. 2010/012 & Law No. 2024/017",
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
      merkleProof,
      trustedTimestamps: tsaRecords,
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
