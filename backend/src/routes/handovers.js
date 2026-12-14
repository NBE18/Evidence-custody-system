import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import { isUuid, requireOneOf, requireString } from "../validation.js";
import { verifyEvidenceIntegrity } from "../services/integrityService.js";

const EVIDENCE_STATUSES = ["IN_CUSTODY", "IN_ANALYSIS", "RELEASED", "DISPOSED"];

/**
 * Dual-Party Countersigned Custody Handover Routes (ISO/IEC 27037).
 * Step 1: Current custodian initiates a pending handover with a challenge code.
 * Step 2: Receiving officer verifies vault cryptographic integrity and countersigns
 *         receipt, atomically writing a dual-signed TRANSFERRED block into custody_log.
 */
export function handoverRoutes({
  handoverRepo,
  evidenceRepo,
  userRepo,
  storageDir,
  fileEncryptionKey,
  chainHmacKey,
  authenticate,
}) {
  const router = Router();
  router.use(authenticate);

  // GET /api/handovers?status=PENDING
  router.get("/", async (req, res) => {
    const status = req.query.status || null;
    if (status && !["PENDING", "ACCEPTED", "REJECTED", "CANCELLED"].includes(status)) {
      throw new HttpError(400, "Invalid handover status filter");
    }
    const userId =
      req.user.role === "ADMIN" || req.user.role === "AUDITOR" ? null : req.user.id;
    const handovers = await handoverRepo.list({ userId, status });
    res.json({ handovers });
  });

  // POST /api/handovers  { evidenceId, toUserId, reason, newStatus? }
  router.post(
    "/",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      const evidenceId = requireString(req.body, "evidenceId", { max: 40 });
      const evidence = await evidenceRepo.findById(evidenceId);
      if (!evidence) throw new HttpError(404, "Evidence not found");

      if (req.user.role !== "ADMIN" && evidence.currentHolder !== req.user.id) {
        throw new HttpError(
          403,
          "Only the current custodian (or Admin) can initiate a handover"
        );
      }

      if (await handoverRepo.hasPendingForEvidence(evidence.id)) {
        throw new HttpError(
          409,
          "A pending dual-party handover already exists for this exhibit"
        );
      }

      const toUserId = requireString(req.body, "toUserId", { max: 60 });
      if (!isUuid(toUserId)) throw new HttpError(400, "toUserId must be a valid UUID");
      if (toUserId === evidence.currentHolder) {
        throw new HttpError(400, "Recipient already holds custody of this exhibit");
      }

      const recipient = await userRepo.findById(toUserId);
      if (!recipient || !recipient.isActive) {
        throw new HttpError(404, "Recipient officer not found or inactive");
      }
      if (recipient.role === "AUDITOR") {
        throw new HttpError(400, "Auditors are read-only and cannot hold evidence custody");
      }

      const reason = requireString(req.body, "reason", { min: 3, max: 500 });
      const proposedStatus =
        req.body?.newStatus !== undefined
          ? requireOneOf(req.body, "newStatus", EVIDENCE_STATUSES)
          : recipient.role === "ANALYST"
          ? "IN_ANALYSIS"
          : "IN_CUSTODY";

      const handover = await handoverRepo.create({
        evidenceId: evidence.id,
        fromUserId: req.user.id,
        toUserId: recipient.id,
        reason,
        proposedStatus,
      });

      res.status(201).json({ handover });
    }
  );

  // POST /api/handovers/:id/accept  -> recipient verifies integrity & countersigns
  router.post(
    "/:id/accept",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      if (!isUuid(req.params.id)) throw new HttpError(404, "Handover not found");
      const handover = await handoverRepo.findById(req.params.id);
      if (!handover) throw new HttpError(404, "Handover not found");
      if (handover.status !== "PENDING") {
        throw new HttpError(400, `Handover is already ${handover.status}`);
      }
      if (req.user.role !== "ADMIN" && handover.toUserId !== req.user.id) {
        throw new HttpError(
          403,
          "Only the designated recipient officer can countersign this handover"
        );
      }

      const evidence = await evidenceRepo.findById(handover.evidenceId);
      const { logs, latestAnchor } = await evidenceRepo.getChainAndAnchor(evidence.id);
      const integrity = await verifyEvidenceIntegrity({
        evidence,
        logs,
        latestAnchor,
        storageDir,
        fileEncryptionKey,
        chainHmacKey,
      });

      // Refuse custody transfer if vault or chain was compromised prior to countersignature!
      if (!integrity.overallValid) {
        throw new HttpError(
          409,
          `Handover blocked by Pre-Transfer Integrity Gate: ${integrity.summary}`
        );
      }

      const updated = await evidenceRepo.appendLog({
        evidenceId: evidence.id,
        userId: req.user.id,
        action: "TRANSFERRED",
        details: {
          mode: "DUAL_PARTY_COUNTERSIGNED",
          handoverCode: handover.handoverCode,
          releasedById: handover.fromUserId,
          releasedByName: handover.fromUserName,
          acceptedById: handover.toUserId,
          acceptedByName: handover.toUserName,
          reason: handover.reason,
          newStatus: handover.proposedStatus,
          integrityVerifiedAtHandover: true,
        },
        newHolderId: handover.toUserId,
        newStatus: handover.proposedStatus,
        hmacKey: chainHmacKey,
      });

      const resolved = await handoverRepo.resolve(handover.id, "ACCEPTED");
      res.json({ handover: resolved, ...updated });
    }
  );

  // POST /api/handovers/:id/reject  { reason }
  router.post(
    "/:id/reject",
    requireRole("ADMIN", "INVESTIGATOR", "ANALYST"),
    async (req, res) => {
      if (!isUuid(req.params.id)) throw new HttpError(404, "Handover not found");
      const handover = await handoverRepo.findById(req.params.id);
      if (!handover) throw new HttpError(404, "Handover not found");
      if (handover.status !== "PENDING") {
        throw new HttpError(400, `Handover is already ${handover.status}`);
      }
      if (
        req.user.role !== "ADMIN" &&
        handover.toUserId !== req.user.id &&
        handover.fromUserId !== req.user.id
      ) {
        throw new HttpError(403, "Not authorized to cancel or reject this handover");
      }

      const isCancel = handover.fromUserId === req.user.id && handover.toUserId !== req.user.id;
      const rejectionReason =
        typeof req.body?.reason === "string" && req.body.reason.trim()
          ? req.body.reason.trim()
          : isCancel
          ? "Cancelled by releasing custodian"
          : "Rejected by receiving officer";

      const resolved = await handoverRepo.resolve(
        handover.id,
        isCancel ? "CANCELLED" : "REJECTED",
        rejectionReason
      );
      res.json({ handover: resolved });
    }
  );

  return router;
}
