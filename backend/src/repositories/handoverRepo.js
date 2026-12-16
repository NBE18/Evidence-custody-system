import crypto from "crypto";
import { DEFAULT_JUDICIAL_ORG_ID } from "../services/sectorRoleService.js";

const HANDOVER_FIELDS = `
  h.id, h.organization_id, h.evidence_id, e.original_filename, e.case_id, c.case_number,
  h.from_user_id, fu.full_name AS from_user_name, fu.role AS from_user_role,
  fu.public_key_pem AS from_user_public_key_pem, fu.key_fingerprint AS from_user_key_fp,
  h.to_user_id, tu.full_name AS to_user_name, tu.role AS to_user_role,
  tu.public_key_pem AS to_user_public_key_pem, tu.key_fingerprint AS to_user_key_fp,
  h.handover_code, h.reason, h.proposed_status, h.status,
  h.rejection_reason, h.releaser_signature, h.recipient_signature,
  h.created_at, h.resolved_at
`;

function toHandover(row) {
  if (!row) return null;
  return {
    id: row.id,
    organizationId: row.organization_id || DEFAULT_JUDICIAL_ORG_ID,
    evidenceId: row.evidence_id,
    originalFilename: row.original_filename,
    caseId: row.case_id,
    caseNumber: row.case_number,
    fromUserId: row.from_user_id,
    fromUserName: row.from_user_name,
    fromUserRole: row.from_user_role,
    fromUserPublicKeyPem: row.from_user_public_key_pem ?? null,
    fromUserKeyFp: row.from_user_key_fp ?? null,
    toUserId: row.to_user_id,
    toUserName: row.to_user_name,
    toUserRole: row.to_user_role,
    toUserPublicKeyPem: row.to_user_public_key_pem ?? null,
    toUserKeyFp: row.to_user_key_fp ?? null,
    handoverCode: row.handover_code,
    reason: row.reason,
    proposedStatus: row.proposed_status,
    status: row.status,
    rejectionReason: row.rejection_reason,
    releaserSignature: row.releaser_signature ?? null,
    recipientSignature: row.recipient_signature ?? null,
    createdAt: Number(row.created_at),
    resolvedAt: row.resolved_at ? Number(row.resolved_at) : null,
  };
}

export function createHandoverRepo(pool) {
  return {
    async create({
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      evidenceId,
      fromUserId,
      toUserId,
      reason,
      proposedStatus,
      handoverCode = null,
      releaserSignature = null,
    }) {
      const code =
        handoverCode || `HND-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
      const { rows } = await pool.query(
        `INSERT INTO custody_handovers (
           organization_id, evidence_id, from_user_id, to_user_id, handover_code,
           reason, proposed_status, status, releaser_signature, created_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,'PENDING',$8,$9)
         RETURNING id`,
        [
          organizationId || DEFAULT_JUDICIAL_ORG_ID,
          evidenceId,
          fromUserId,
          toUserId,
          code,
          reason,
          proposedStatus,
          releaserSignature,
          Date.now(),
        ]
      );
      return this.findById(rows[0].id);
    },

    async findById(id, { organizationId = null } = {}) {
      const { rows } = await pool.query(
        `SELECT ${HANDOVER_FIELDS}
           FROM custody_handovers h
           JOIN evidence e ON e.id = h.evidence_id
           JOIN cases c ON c.id = e.case_id
           JOIN users fu ON fu.id = h.from_user_id
           JOIN users tu ON tu.id = h.to_user_id
          WHERE h.id = $1
            AND ($2::uuid IS NULL OR h.organization_id = $2 OR e.escalated_to_org_id = $2)`,
        [id, organizationId]
      );
      return toHandover(rows[0]);
    },

    async list({ userId = null, status = null, organizationId = null } = {}) {
      const { rows } = await pool.query(
        `SELECT ${HANDOVER_FIELDS}
           FROM custody_handovers h
           JOIN evidence e ON e.id = h.evidence_id
           JOIN cases c ON c.id = e.case_id
           JOIN users fu ON fu.id = h.from_user_id
           JOIN users tu ON tu.id = h.to_user_id
          WHERE ($1::uuid IS NULL OR h.from_user_id = $1 OR h.to_user_id = $1)
            AND ($2::handover_status IS NULL OR h.status = $2)
            AND ($3::uuid IS NULL OR h.organization_id = $3 OR e.escalated_to_org_id = $3)
          ORDER BY h.created_at DESC`,
        [userId, status, organizationId]
      );
      return rows.map(toHandover);
    },

    async hasPendingForEvidence(evidenceId) {
      const { rows } = await pool.query(
        `SELECT id FROM custody_handovers
          WHERE evidence_id = $1 AND status = 'PENDING' LIMIT 1`,
        [evidenceId]
      );
      return rows.length > 0;
    },

    async resolve(id, status, rejectionReason = null, recipientSignature = null) {
      await pool.query(
        `UPDATE custody_handovers
            SET status = $2,
                rejection_reason = $3,
                recipient_signature = COALESCE($4, recipient_signature),
                resolved_at = $5
          WHERE id = $1`,
        [id, status, rejectionReason, recipientSignature, Date.now()]
      );
      return this.findById(id);
    },
  };
}
