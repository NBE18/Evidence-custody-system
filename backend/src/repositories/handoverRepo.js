import crypto from "crypto";

const HANDOVER_FIELDS = `
  h.id, h.evidence_id, e.original_filename, e.case_id, c.case_number,
  h.from_user_id, fu.full_name AS from_user_name, fu.role AS from_user_role,
  h.to_user_id, tu.full_name AS to_user_name, tu.role AS to_user_role,
  h.handover_code, h.reason, h.proposed_status, h.status,
  h.rejection_reason, h.created_at, h.resolved_at
`;

function toHandover(row) {
  if (!row) return null;
  return {
    id: row.id,
    evidenceId: row.evidence_id,
    originalFilename: row.original_filename,
    caseId: row.case_id,
    caseNumber: row.case_number,
    fromUserId: row.from_user_id,
    fromUserName: row.from_user_name,
    fromUserRole: row.from_user_role,
    toUserId: row.to_user_id,
    toUserName: row.to_user_name,
    toUserRole: row.to_user_role,
    handoverCode: row.handover_code,
    reason: row.reason,
    proposedStatus: row.proposed_status,
    status: row.status,
    rejectionReason: row.rejection_reason,
    createdAt: Number(row.created_at),
    resolvedAt: row.resolved_at ? Number(row.resolved_at) : null,
  };
}

export function createHandoverRepo(pool) {
  return {
    async create({ evidenceId, fromUserId, toUserId, reason, proposedStatus }) {
      const code = `HND-${crypto.randomBytes(3).toString("hex").toUpperCase()}`;
      const { rows } = await pool.query(
        `INSERT INTO custody_handovers (
           evidence_id, from_user_id, to_user_id, handover_code,
           reason, proposed_status, status, created_at
         ) VALUES ($1,$2,$3,$4,$5,$6,'PENDING',$7)
         RETURNING id`,
        [evidenceId, fromUserId, toUserId, code, reason, proposedStatus, Date.now()]
      );
      return this.findById(rows[0].id);
    },

    async findById(id) {
      const { rows } = await pool.query(
        `SELECT ${HANDOVER_FIELDS}
           FROM custody_handovers h
           JOIN evidence e ON e.id = h.evidence_id
           JOIN cases c ON c.id = e.case_id
           JOIN users fu ON fu.id = h.from_user_id
           JOIN users tu ON tu.id = h.to_user_id
          WHERE h.id = $1`,
        [id]
      );
      return toHandover(rows[0]);
    },

    async list({ userId = null, status = null } = {}) {
      const { rows } = await pool.query(
        `SELECT ${HANDOVER_FIELDS}
           FROM custody_handovers h
           JOIN evidence e ON e.id = h.evidence_id
           JOIN cases c ON c.id = e.case_id
           JOIN users fu ON fu.id = h.from_user_id
           JOIN users tu ON tu.id = h.to_user_id
          WHERE ($1::uuid IS NULL OR h.from_user_id = $1 OR h.to_user_id = $1)
            AND ($2::handover_status IS NULL OR h.status = $2)
          ORDER BY h.created_at DESC`,
        [userId, status]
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

    async resolve(id, status, rejectionReason = null) {
      await pool.query(
        `UPDATE custody_handovers
            SET status = $2,
                rejection_reason = $3,
                resolved_at = $4
          WHERE id = $1`,
        [id, status, rejectionReason, Date.now()]
      );
      return this.findById(id);
    },
  };
}
