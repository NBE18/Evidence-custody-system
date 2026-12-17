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
import {
  buildEscalationDigest,
  signAsOfficer,
  verifyOfficerSignature,
} from "../services/ed25519Service.js";
import { requestTrustedTimestamp } from "../services/tsaService.js";
import {
  buildBilingualCourtReportPdf,
  buildCourtPackageManifest,
  buildEnterprisePreservationPdf,
  streamCourtPackageZip,
} from "../services/courtPackageService.js";
import {
  assertOfficerAccredited,
  CAMEROON_EXTERNAL_ENTITIES,
  evaluateStatutoryReportability,
} from "../services/securityOpsService.js";
import { DEFAULT_JUDICIAL_ORG_ID } from "../services/sectorRoleService.js";

const EVIDENCE_STATUSES = ["IN_CUSTODY", "IN_ANALYSIS", "RELEASED", "DISPOSED"];

export function evidenceRoutes({
  evidenceRepo,
  caseRepo,
  userRepo,
  organizationRepo = null,
  handoverRepo = null,
  escalationRepo = null,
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
    limits: { fileSize: 5 * 1024 * 1024 * 1024 },
  });

  const signFn = (uid, hash) =>
    signAsOfficer(userRepo, uid, hash, fileEncryptionKey);

  async function findVisibleEvidence(req, id) {
    const evidence = await evidenceRepo.findById(id, {
      organizationId: req.user.organizationId,
    });
    if (!evidence) throw new HttpError(404, "Evidence not found");
    return evidence;
  }

  function assertNotEnterpriseFrozen(evidence, user) {
    if (
      evidence.enterpriseFrozenAt &&
      evidence.organizationId === user.organizationId
    ) {
      throw new HttpError(
        409,
        "Enterprise custody timeline is frozen following formal Judicial Escalation"
      );
    }
  }

  async function recordAccess(req, evidenceId, action, reason = null) {
    if (!accessAuditRepo) return;
    try {
      await accessAuditRepo.logAccess({
        organizationId: req.user?.organizationId || DEFAULT_JUDICIAL_ORG_ID,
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

  async function computeMerkleProofFor(evidenceId, organizationId = null) {
    const all = await evidenceRepo.list({ organizationId });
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

  async function collectOfficerPublicKeys(logs, handovers = [], escalation = null) {
    const officerPublicKeys = {};
    const actorIds = new Set(logs.map((l) => l.userId));
    for (const h of handovers) {
      actorIds.add(h.fromUserId);
      actorIds.add(h.toUserId);
    }
    if (escalation?.custodianUserId) actorIds.add(escalation.custodianUserId);
    if (escalation?.counselUserId) actorIds.add(escalation.counselUserId);
    for (const uid of actorIds) {
      const u = await userRepo.findById(uid);
      if (u) {
        officerPublicKeys[u.id] = {
          fullName: u.fullName,
          role: u.role,
          canonicalRole: u.canonicalRole ?? null,
          organizationName: u.organizationName ?? null,
          keyFingerprint: u.keyFingerprint ?? null,
          publicKeyPem: u.publicKeyPem ?? null,
          x509Serial: u.x509Serial ?? null,
          x509ExpiresAt: u.x509ExpiresAt ?? null,
          x509RevokedAt: u.x509RevokedAt ?? null,
          x509CertPem: u.x509CertPem ?? null,
        };
      }
    }
    return officerPublicKeys;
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
    const items = await evidenceRepo.list({
      caseId,
      status,
      organizationId: req.user.organizationId,
    });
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

        const targetCase = await caseRepo.findById(caseId, {
          organizationId: req.user.organizationId,
        });
        if (!targetCase) throw new HttpError(404, "Case not found");
        if (targetCase.status !== "OPEN") {
          throw new HttpError(400, "Cannot attach evidence to a closed or archived case");
        }
        if (
          targetCase.enterpriseFrozenAt &&
          targetCase.organizationId === req.user.organizationId
        ) {
          throw new HttpError(
            409,
            "Enterprise case timeline is frozen following formal Judicial Escalation"
          );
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
          const parsed =
            Number(req.body.retentionUntil) || Date.parse(req.body.retentionUntil);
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
              organizationId: req.user.organizationId,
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

        await recordAccess(
          req,
          created.id,
          "INGEST",
          "Initial vault ingestion and SHA-256 sealing"
        );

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

  // GET /api/evidence/:id -> full details + custody chain + QR + RFC 3161 + Judicial Escalation state
  router.get("/:id", async (req, res) => {
    const evidence = await findVisibleEvidence(req, req.params.id);

    const [{ logs, latestAnchor }, trustedTimestamps, judicialEscalation] =
      await Promise.all([
        evidenceRepo.getChainAndAnchor(evidence.id),
        tsaRepo ? tsaRepo.listForEvidence(evidence.id) : Promise.resolve([]),
        escalationRepo
          ? escalationRepo.findLatestForEvidence(evidence.id)
          : Promise.resolve(null),
      ]);
    const qr = await generateEvidenceQr(evidence, latestAnchor?.entryHash ?? null);

    await recordAccess(req, evidence.id, "INSPECT", "Viewed exhibit dossier and custody ledger");

    res.json({
      evidence,
      custodyLog: logs,
      latestAnchor,
      trustedTimestamps,
      judicialEscalation,
      qrDataUrl: qr.dataUrl,
    });
  });

  // POST /api/evidence/:id/transfer  { toUserId, reason, newStatus? }
  router.post(
    "/:id/transfer",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      assertOfficerAccredited(req.user);
      const evidence = await findVisibleEvidence(req, req.params.id);
      if (evidence.status === "DISPOSED") {
        throw new HttpError(410, "Cannot transfer a lawfully disposed exhibit");
      }
      assertNotEnterpriseFrozen(evidence, req.user);

      const isReceivingEscalatedOrg =
        evidence.escalatedToOrgId &&
        evidence.escalatedToOrgId === req.user.organizationId;

      if (
        req.user.role !== "ADMIN" &&
        !isReceivingEscalatedOrg &&
        evidence.currentHolder !== req.user.id
      ) {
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
      if (
        !recipient ||
        !recipient.isActive ||
        recipient.organizationId !== req.user.organizationId
      ) {
        throw new HttpError(404, "Recipient user not found or inactive");
      }
      if (recipient.role === "AUDITOR") {
        throw new HttpError(
          400,
          "Auditors / Legal Reviewers are read-only and cannot hold physical/digital custody"
        );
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
      const evidence = await findVisibleEvidence(req, req.params.id);
      if (evidence.status === "DISPOSED") {
        throw new HttpError(410, "Cannot log analysis on a lawfully disposed exhibit");
      }
      assertNotEnterpriseFrozen(evidence, req.user);

      const isReceivingEscalatedOrg =
        evidence.escalatedToOrgId &&
        evidence.escalatedToOrgId === req.user.organizationId;

      if (
        req.user.role !== "ADMIN" &&
        !isReceivingEscalatedOrg &&
        evidence.currentHolder !== req.user.id
      ) {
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

  // POST /api/evidence/:id/verify
  router.post("/:id/verify", async (req, res) => {
    const evidence = await findVisibleEvidence(req, req.params.id);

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

    const frozenForCaller =
      evidence.enterpriseFrozenAt &&
      evidence.organizationId === req.user.organizationId;

    if (
      req.body?.recordInLog === true &&
      verification.layers.chain.valid &&
      !frozenForCaller
    ) {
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

  // GET /api/evidence/:id/download
  router.get(
    "/:id/download",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      assertOfficerAccredited(req.user);
      const evidence = await findVisibleEvidence(req, req.params.id);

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

      const frozenForCaller =
        evidence.enterpriseFrozenAt &&
        evidence.organizationId === req.user.organizationId;

      if (!frozenForCaller) {
        await evidenceRepo.appendLog({
          evidenceId: evidence.id,
          userId: req.user.id,
          action: "EXPORTED",
          details: { format: "ORIGINAL_FILE", filename: evidence.originalFilename },
          hmacKey: chainHmacKey,
          signFn,
        });
      }

      await recordAccess(
        req,
        evidence.id,
        "DOWNLOAD",
        `Decrypted raw exhibit downloaded (${evidence.originalFilename})`
      );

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

  // GET /api/evidence/:id/report.pdf
  router.get("/:id/report.pdf", async (req, res) => {
    const evidence = await findVisibleEvidence(req, req.params.id);

    let { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
    const verification = await verifyEvidenceIntegrity({
      evidence,
      logs,
      latestAnchor,
      storageDir,
      fileEncryptionKey,
      chainHmacKey,
    });

    const frozenForCaller =
      evidence.enterpriseFrozenAt &&
      evidence.organizationId === req.user.organizationId;

    if (
      req.user.role !== "AUDITOR" &&
      verification.layers.chain.valid &&
      !frozenForCaller
    ) {
      await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "EXPORTED",
        details: {
          format: "CHAIN_OF_CUSTODY_PDF",
          integrityStatus: verification.status,
        },
        hmacKey: chainHmacKey,
        signFn,
      });
      ({ logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id));
    }

    await recordAccess(
      req,
      evidence.id,
      "EXPORT_PDF",
      "Generated official Chain-of-Custody PDF certificate"
    );

    const isEnterprise = req.user.sectorMode === "ENTERPRISE_PRIVATE";
    const judicialEscalation = escalationRepo
      ? await escalationRepo.findLatestForEvidence(evidence.id)
      : null;

    const pdfBuffer = isEnterprise
      ? await buildEnterprisePreservationPdf({
          evidence,
          logs,
          latestAnchor,
          verification,
          judicialEscalation,
          includeEscalationAnnex: Boolean(judicialEscalation),
          generatedBy: req.user,
        })
      : await buildCustodyReportPdf({
          evidence,
          logs,
          latestAnchor,
          verification,
          generatedBy: req.user,
        });

    const filename = isEnterprise
      ? `CorporatePreservation_${evidence.id}.pdf`
      : `ChainOfCustody_${evidence.id}.pdf`;

    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
    res.send(pdfBuffer);
  });

  // GET /api/evidence/:id/court-package.zip?mode=auto|judicial|enterprise&includeEscalationAnnex=true|false
  router.get("/:id/court-package.zip", async (req, res) => {
    const evidence = await findVisibleEvidence(req, req.params.id);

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
        `Integrity check failed (${verification.summary}). Export blocked to preserve quarantine.`
      );
    }

    // Strictly enforce sector boundary: export template is locked to the caller's organization sector_mode
    const useEnterpriseTemplate = req.user.sectorMode === "ENTERPRISE_PRIVATE";
    const includeEscalationAnnex =
      req.query.includeEscalationAnnex === "true" ||
      req.query.includeEscalationAnnex === "1";

    const frozenForCaller =
      evidence.enterpriseFrozenAt &&
      evidence.organizationId === req.user.organizationId;

    if (
      req.user.role !== "AUDITOR" &&
      verification.layers.chain.valid &&
      !frozenForCaller
    ) {
      await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "EXPORTED",
        details: {
          format: useEnterpriseTemplate
            ? "CORPORATE_EVIDENTIARY_PACKAGE_ZIP"
            : "BILINGUAL_COURT_PACKAGE_ZIP",
          includeEscalationAnnex,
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
      useEnterpriseTemplate
        ? "Exported Corporate Evidentiary & Digital Preservation Package (.zip)"
        : "Exported Bilingual Court Package (.zip: Exhibit + manifest.json + EN/FR Report PDF)"
    );

    const [merkleProof, tsaRecords, allHandovers, judicialEscalation] =
      await Promise.all([
        computeMerkleProofFor(evidence.id, req.user.organizationId),
        tsaRepo ? tsaRepo.listForEvidence(evidence.id) : Promise.resolve([]),
        handoverRepo
          ? handoverRepo.list({ organizationId: req.user.organizationId })
          : Promise.resolve([]),
        escalationRepo
          ? escalationRepo.findLatestForEvidence(evidence.id)
          : Promise.resolve(null),
      ]);
    const exhibitHandovers = allHandovers.filter((h) => h.evidenceId === evidence.id);
    const officerPublicKeys = await collectOfficerPublicKeys(
      logs,
      exhibitHandovers,
      judicialEscalation
    );

    const packageProfile = useEnterpriseTemplate
      ? "ENTERPRISE_EVIDENTIARY_PACKAGE"
      : "JUDICIAL_COURT_PACKAGE";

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
      packageProfile,
      judicialEscalation,
    });

    const bilingualPdfBuffer = useEnterpriseTemplate
      ? await buildEnterprisePreservationPdf({
          evidence,
          logs,
          latestAnchor,
          verification,
          tsaRecords,
          merkleProof,
          judicialEscalation,
          includeEscalationAnnex,
          generatedBy: req.user,
        })
      : await buildBilingualCourtReportPdf({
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
      zipFilename: useEnterpriseTemplate
        ? `CorporatePackage_${evidence.id}.zip`
        : `CourtPackage_${evidence.id}.zip`,
      pdfEntryName: useEnterpriseTemplate
        ? `Corporate_Preservation_Certificate_${evidence.id}.pdf`
        : `Bilingual_Court_Report_${evidence.id}.pdf`,
    });
  });

  // ---------------------------------------------------------------------------
  // ENTERPRISE-TO-LAW-ENFORCEMENT ESCALATION BRIDGE (Cameroon 2005 CPC & Law 2010/012)
  // ---------------------------------------------------------------------------

  // GET /api/evidence/:id/escalation
  router.get("/:id/escalation", async (req, res) => {
    const evidence = await findVisibleEvidence(req, req.params.id);
    const escalation = escalationRepo
      ? await escalationRepo.findLatestForEvidence(evidence.id)
      : null;
    res.json({ escalation });
  });

  // POST /api/evidence/:id/escalate-judicial
  // Step 1: Enterprise Custodian (`ACQUIRER`/`INVESTIGATOR` or `ADMIN`) initiates referral
  //         and signs the canonical escalation digest with Ed25519.
  router.post(
    "/:id/escalate-judicial",
    requireRole("ADMIN", "INVESTIGATOR"),
    async (req, res) => {
      if (!escalationRepo) {
        throw new HttpError(503, "Judicial escalation repository unavailable");
      }
      assertOfficerAccredited(req.user);
      const evidence = await findVisibleEvidence(req, req.params.id);
      if (evidence.organizationId !== req.user.organizationId) {
        throw new HttpError(403, "Only the originating organization can initiate escalation");
      }
      if (evidence.status === "DISPOSED" || evidence.compromisedAt) {
        throw new HttpError(409, "Disposed or unrecoverable exhibits cannot be escalated");
      }
      if (evidence.enterpriseFrozenAt) {
        throw new HttpError(409, "Exhibit has already been escalated and frozen");
      }

      const existing = await escalationRepo.findLatestForEvidence(evidence.id);
      if (existing && existing.status === "PENDING_COUNSEL_SIGNOFF") {
        throw new HttpError(
          409,
          "A pending Judicial Escalation already awaits General Counsel countersignature"
        );
      }

      const targetOrgId = req.body?.targetOrgId
        ? String(req.body.targetOrgId)
        : DEFAULT_JUDICIAL_ORG_ID;
      if (!isUuid(targetOrgId)) {
        throw new HttpError(400, "targetOrgId must be a valid organization UUID");
      }
      if (targetOrgId === evidence.organizationId) {
        throw new HttpError(
          400,
          "Target organization must be a distinct Law Enforcement / Judicial body"
        );
      }
      if (organizationRepo) {
        const targetOrg = await organizationRepo.findById(targetOrgId);
        if (!targetOrg || targetOrg.sectorMode !== "JUDICIAL_LAW_ENFORCEMENT") {
          throw new HttpError(
            400,
            "Target organization must operate in JUDICIAL_LAW_ENFORCEMENT mode"
          );
        }
      }

      const requisitionRef = requireString(req.body, "requisitionRef", {
        min: 3,
        max: 240,
      });
      const summaryNotes = requireString(req.body, "summaryNotes", {
        min: 5,
        max: 1500,
      });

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
          `Escalation blocked: exhibit failed pre-referral integrity check (${verification.humanSummary})`
        );
      }

      const freezeLogId = latestAnchor?.lastLogId || logs[logs.length - 1]?.id || 1;
      const freezeHash = latestAnchor?.entryHash || logs[logs.length - 1]?.entryHash;

      const digest = buildEscalationDigest({
        evidenceId: evidence.id,
        caseId: evidence.caseId,
        fromOrgId: evidence.organizationId,
        targetOrgId,
        enterpriseFreezeHash: freezeHash,
        requisitionRef,
        summaryNotes,
      });
      const custodianSigned = await signAsOfficer(
        userRepo,
        req.user.id,
        digest,
        fileEncryptionKey
      );

      const pending = await escalationRepo.createPending({
        evidenceId: evidence.id,
        caseId: evidence.caseId,
        fromOrgId: evidence.organizationId,
        targetOrgId,
        requisitionRef,
        summaryNotes,
        enterpriseFreezeLogId: freezeLogId,
        enterpriseFreezeHash: freezeHash,
        custodianUserId: req.user.id,
        custodianSignature: custodianSigned?.signature ?? null,
      });

      await recordAccess(
        req,
        evidence.id,
        "JUDICIAL_ESCALATION_INITIATED",
        `Initiated escalation to Law Enforcement (${requisitionRef})`
      );

      res.status(201).json({ escalation: pending });
    }
  );

  // POST /api/evidence/:id/escalate-judicial/countersign
  // Step 2: General Counsel / Legal Reviewer (`REVIEWER`/`AUDITOR` or `ADMIN`) verifies
  //         Custodian signature + live integrity, countersigns with Ed25519, locks the
  //         pre-escalation Enterprise custody timeline, and grants Law Enforcement access.
  router.post(
    "/:id/escalate-judicial/countersign",
    requireRole("ADMIN", "AUDITOR"),
    async (req, res) => {
      if (!escalationRepo) {
        throw new HttpError(503, "Judicial escalation repository unavailable");
      }
      const evidence = await findVisibleEvidence(req, req.params.id);
      if (evidence.organizationId !== req.user.organizationId) {
        throw new HttpError(
          403,
          "Only General Counsel / Admin of the originating organization can countersign escalation"
        );
      }

      const pending = await escalationRepo.findLatestForEvidence(evidence.id);
      if (!pending || pending.status !== "PENDING_COUNSEL_SIGNOFF") {
        throw new HttpError(
          400,
          "No pending Judicial Escalation awaiting General Counsel countersignature"
        );
      }

      const digest = buildEscalationDigest({
        evidenceId: pending.evidenceId,
        caseId: pending.caseId,
        fromOrgId: pending.fromOrgId,
        targetOrgId: pending.targetOrgId,
        enterpriseFreezeHash: pending.enterpriseFreezeHash,
        requisitionRef: pending.requisitionRef,
        summaryNotes: pending.summaryNotes,
      });

      if (pending.custodianSignature) {
        const custOk = verifyOfficerSignature(
          digest,
          pending.custodianSignature,
          pending.custodianPublicKeyPem
        );
        if (!custOk) {
          throw new HttpError(
            409,
            "Escalation blocked: Enterprise Custodian Ed25519 signature failed verification"
          );
        }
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
          `Escalation blocked: exhibit failed integrity check (${verification.humanSummary})`
        );
      }
      if ((latestAnchor?.entryHash || logs[logs.length - 1]?.entryHash) !== pending.enterpriseFreezeHash) {
        throw new HttpError(
          409,
          "Custody chain changed after Custodian initiation; re-initiate escalation on current anchor"
        );
      }

      const counselSigned = await signAsOfficer(
        userRepo,
        req.user.id,
        digest,
        fileEncryptionKey
      );

      const finalized = await evidenceRepo.finalizeJudicialEscalation({
        evidenceId: evidence.id,
        caseId: evidence.caseId,
        targetOrgId: pending.targetOrgId,
        userId: req.user.id,
        details: {
          mode: "ENTERPRISE_TO_LAW_ENFORCEMENT_HANDOVER",
          escalationDigest: digest,
          fromOrgId: pending.fromOrgId,
          fromOrgName: pending.fromOrgName || evidence.organizationName,
          targetOrgId: pending.targetOrgId,
          targetOrgName: pending.targetOrgName,
          requisitionRef: pending.requisitionRef,
          summaryNotes: pending.summaryNotes,
          enterpriseFreezeLogId: pending.enterpriseFreezeLogId,
          enterpriseFreezeHash: pending.enterpriseFreezeHash,
          custodianUserId: pending.custodianUserId,
          custodianName: pending.custodianName,
          custodianSignature: pending.custodianSignature,
          counselUserId: req.user.id,
          counselName: req.user.fullName,
          counselSignature: counselSigned?.signature ?? null,
          legalStandards: [
            "ISO/IEC 27037 Pre-Seizure Continuity",
            "Cameroon Law No. 2010/012 §§52-59",
            "Cameroon 2005 Criminal Procedure Code",
          ],
        },
        hmacKey: chainHmacKey,
        signFn,
      });

      const escalation = await escalationRepo.markEscalated(pending.id, {
        counselUserId: req.user.id,
        counselSignature: counselSigned?.signature ?? null,
      });

      await recordAccess(
        req,
        evidence.id,
        "JUDICIAL_ESCALATION_FINALIZED",
        `General Counsel countersigned escalation to ${
          escalation.targetOrgName || escalation.targetOrgId
        } (${escalation.requisitionRef}); enterprise timeline frozen`
      );

      res.json({
        escalated: true,
        escalation,
        ...finalized,
      });
    }
  );

  // GET /api/evidence/:id/law-enforcement-dossier.zip
  // Generates the Law Enforcement Handover & Transfer Dossier (.zip: raw exhibit + manifest.json
  // + bilingual EN/FR Pre-Seizure Preservation Dossier PDF).
  router.get("/:id/law-enforcement-dossier.zip", async (req, res) => {
    const evidence = await findVisibleEvidence(req, req.params.id);
    if (evidence.status === "DISPOSED") {
      throw new HttpError(410, "Exhibit was lawfully disposed under Law No. 2024/017");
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
        `Integrity check failed (${verification.summary}). Handover dossier export blocked.`
      );
    }

    const [merkleProof, tsaRecords, allHandovers, judicialEscalation] =
      await Promise.all([
        computeMerkleProofFor(evidence.id, evidence.organizationId),
        tsaRepo ? tsaRepo.listForEvidence(evidence.id) : Promise.resolve([]),
        handoverRepo
          ? handoverRepo.list({ organizationId: evidence.organizationId })
          : Promise.resolve([]),
        escalationRepo
          ? escalationRepo.findLatestForEvidence(evidence.id)
          : Promise.resolve(null),
      ]);
    const exhibitHandovers = allHandovers.filter((h) => h.evidenceId === evidence.id);
    const officerPublicKeys = await collectOfficerPublicKeys(
      logs,
      exhibitHandovers,
      judicialEscalation
    );

    await recordAccess(
      req,
      evidence.id,
      "EXPORT_LAW_ENFORCEMENT_DOSSIER",
      "Exported Law Enforcement Handover & Pre-Seizure ISO/IEC 27037 Preservation Dossier (.zip)"
    );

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
      packageProfile: "LAW_ENFORCEMENT_HANDOVER_DOSSIER",
      judicialEscalation,
    });

    const pdfBuffer = await buildEnterprisePreservationPdf({
      evidence,
      logs,
      latestAnchor,
      verification,
      tsaRecords,
      merkleProof,
      judicialEscalation,
      includeEscalationAnnex: true,
      isLawEnforcementHandover: true,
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
      bilingualPdfBuffer: pdfBuffer,
      zipFilename: `LawEnforcementHandover_${evidence.id}.zip`,
      pdfEntryName: `Law_Enforcement_Handover_Dossier_${evidence.id}.pdf`,
    });
  });

  // ---------------------------------------------------------------------------
  // DISPOSAL & RECOVERY
  // ---------------------------------------------------------------------------

  // POST /api/evidence/:id/dispose (ADMIN ONLY — Law No. 2024/017 Retention & Secure Disposal)
  router.post(
    "/:id/dispose",
    requireRole("ADMIN"),
    async (req, res) => {
      const evidence = await findVisibleEvidence(req, req.params.id);
      if (evidence.status === "DISPOSED") {
        throw new HttpError(409, "Exhibit has already been securely disposed");
      }
      assertNotEnterpriseFrozen(evidence, req.user);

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

  // POST /api/evidence/:id/recover-replica (ADMIN ONLY)
  router.post(
    "/:id/recover-replica",
    requireRole("ADMIN"),
    async (req, res) => {
      const evidence = await findVisibleEvidence(req, req.params.id);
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
        throw new HttpError(
          404,
          "No isolated recovery replica is registered for this exhibit"
        );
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

  // POST /api/evidence/:id/external-release
  router.post(
    "/:id/external-release",
    requireRole("ADMIN", "INVESTIGATOR"),
    async (req, res) => {
      assertOfficerAccredited(req.user);
      const evidence = await findVisibleEvidence(req, req.params.id);
      if (evidence.status === "DISPOSED") {
        throw new HttpError(410, "Cannot release a lawfully disposed exhibit");
      }
      if (evidence.compromisedAt) {
        throw new HttpError(409, "Cannot release an unrecoverable quarantined exhibit");
      }
      assertNotEnterpriseFrozen(evidence, req.user);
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

  // POST /api/evidence/:id/reintegrate
  router.post(
    "/:id/reintegrate",
    requireRole("ADMIN", "INVESTIGATOR"),
    upload.single("file"),
    async (req, res) => {
      const tempPath = req.file?.path;
      try {
        assertOfficerAccredited(req.user);
        const evidence = await findVisibleEvidence(req, req.params.id);
        assertNotEnterpriseFrozen(evidence, req.user);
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
              organizationId: req.user.organizationId,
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

  // POST /api/evidence/:id/decommission
  router.post(
    "/:id/decommission",
    requireRole("ADMIN"),
    async (req, res) => {
      const evidence = await findVisibleEvidence(req, req.params.id);
      if (evidence.status === "DISPOSED") {
        throw new HttpError(409, "Exhibit is already disposed");
      }
      if (evidence.compromisedAt) {
        throw new HttpError(409, "Exhibit is already declared unrecoverable");
      }
      assertNotEnterpriseFrozen(evidence, req.user);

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
          sectorMode: req.user.sectorMode,
          sectorSubtype: req.user.sectorSubtype,
          caseScope: evidence.caseScope,
        });
        incident = await securityOpsRepo.createIncident({
          organizationId: req.user.organizationId,
          evidenceId: evidence.id,
          category: "COMPROMISED_EXHIBIT",
          severity: "CRITICAL",
          title: `Exhibit ${evidence.id} declared unrecoverable / quarantined`,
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
        `Declared unrecoverable / quarantined: ${reason}`
      );

      res.json({
        decommissioned: true,
        incident,
        ...result,
      });
    }
  );

  // GET /api/evidence/:id/proof-bundle.json
  router.get("/:id/proof-bundle.json", async (req, res) => {
    const evidence = await findVisibleEvidence(req, req.params.id);

    const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
    const verification = await verifyEvidenceIntegrity({
      evidence,
      logs,
      latestAnchor,
      storageDir,
      fileEncryptionKey,
      chainHmacKey,
    });

    const [merkleProof, tsaRecords, judicialEscalation] = await Promise.all([
      computeMerkleProofFor(evidence.id, req.user.organizationId),
      tsaRepo ? tsaRepo.listForEvidence(evidence.id) : Promise.resolve([]),
      escalationRepo
        ? escalationRepo.findLatestForEvidence(evidence.id)
        : Promise.resolve(null),
    ]);

    await recordAccess(
      req,
      evidence.id,
      "EXPORT_PROOF_BUNDLE",
      "Exported portable .deccs.json proof bundle"
    );

    const bundle = {
      schemaVersion: "DECCS-PROOF-1.0",
      sectorMode: evidence.sectorMode || "JUDICIAL_LAW_ENFORCEMENT",
      organizationName: evidence.organizationName ?? null,
      standard: "ISO/IEC 27037, Cameroon Law No. 2010/012 & Law No. 2024/017",
      exportedAt: Date.now(),
      exportedBy: {
        id: req.user.id,
        fullName: req.user.fullName,
        role: req.user.role,
        canonicalRole: req.user.canonicalRole ?? null,
      },
      evidence: {
        id: evidence.id,
        caseNumber: evidence.caseNumber,
        caseTitle: evidence.caseTitle,
        caseScope: evidence.caseScope,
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
      judicialEscalation,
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
