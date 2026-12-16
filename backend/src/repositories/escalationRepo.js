function toEscalation(row) {
  if (!row) return null;
  return {
    id: row.id,
    evidenceId: row.evidence_id,
    caseId: row.case_id,
    fromOrgId: row.from_org_id,
    fromOrgName: row.from_org_name ?? null,
    targetOrgId: row.target_org_id,
    targetOrgName: row.target_org_name ?? null,
    requisitionRef: row.requisition_ref,
    summaryNotes: row.summary_notes,
    enterpriseFreezeLogId: Number(row.enterprise_freeze_log_id),
    enterpriseFreezeHash: row.enterprise_freeze_hash,
    custodianUserId: row.custodian_user_id,
    custodianName: row.custodian_name ?? null,
    custodianPublicKeyPem: row.custodian_public_key_pem ?? null,
    custodianKeyFp: row.custodian_key_fp ?? null,
    custodianSignature: row.custodian_signature ?? null,
    counselUserId: row.counsel_user_id ?? null,
    counselName: row.counsel_name ?? null,
    counselPublicKeyPem: row.counsel_public_key_pem ?? null,
    counselKeyFp: row.counsel_key_fp ?? null,
    counselSignature: row.counsel_signature ?? null,
    status: row.status,
    createdAt: Number(row.created_at),
    escalatedAt: row.escalated_at ? Number(row.escalated_at) : null,
  };
}

const SELECT_ESCALATION = `
  je.*,
  fo.name AS from_org_name,
  to_org.name AS target_org_name,
  cu.full_name AS custodian_name,
  cu.public_key_pem AS custodian_public_key_pem,
  cu.key_fingerprint AS custodian_key_fp,
  lu.full_name AS counsel_name,
  lu.public_key_pem AS counsel_public_key_pem,
  lu.key_fingerprint AS counsel_key_fp
`;

export function createEscalationRepo(pool) {
  return {
    async createPending({
      evidenceId,
      caseId,
      fromOrgId,
      targetOrgId,
      requisitionRef,
      summaryNotes,
      enterpriseFreezeLogId,
      enterpriseFreezeHash,
      custodianUserId,
      custodianSignature = null,
    }) {
      const { rows } = await pool.query(
        `INSERT INTO judicial_escalations (
           evidence_id, case_id, from_org_id, target_org_id,
           requisition_ref, summary_notes, enterprise_freeze_log_id, enterprise_freeze_hash,
           custodian_user_id, custodian_signature, status, created_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'PENDING_COUNSEL_SIGNOFF',$11)
         RETURNING id`,
        [
          evidenceId,
          caseId,
          fromOrgId,
          targetOrgId,
          requisitionRef,
          summaryNotes,
          enterpriseFreezeLogId,
          enterpriseFreezeHash,
          custodianUserId,
          custodianSignature,
          Date.now(),
        ]
      );
      return this.findById(rows[0].id);
    },

    async findById(id) {
      const { rows } = await pool.query(
        `SELECT ${SELECT_ESCALATION}
           FROM judicial_escalations je
           LEFT JOIN organizations fo ON fo.id = je.from_org_id
           LEFT JOIN organizations to_org ON to_org.id = je.target_org_id
           LEFT JOIN users cu ON cu.id = je.custodian_user_id
           LEFT JOIN users lu ON lu.id = je.counsel_user_id
          WHERE je.id = $1`,
        [id]
      );
      return toEscalation(rows[0]);
    },

    async findLatestForEvidence(evidenceId) {
      const { rows } = await pool.query(
        `SELECT ${SELECT_ESCALATION}
           FROM judicial_escalations je
           LEFT JOIN organizations fo ON fo.id = je.from_org_id
           LEFT JOIN organizations to_org ON to_org.id = je.target_org_id
           LEFT JOIN users cu ON cu.id = je.custodian_user_id
           LEFT JOIN users lu ON lu.id = je.counsel_user_id
          WHERE je.evidence_id = $1
          ORDER BY je.created_at DESC LIMIT 1`,
        [evidenceId]
      );
      return toEscalation(rows[0]);
    },

    async markEscalated(id, { counselUserId, counselSignature }) {
      await pool.query(
        `UPDATE judicial_escalations
            SET counsel_user_id = $2,
                counsel_signature = $3,
                status = 'ESCALATED',
                escalated_at = $4
          WHERE id = $1`,
        [id, counselUserId, counselSignature, Date.now()]
      );
      return this.findById(id);
    },
  };
}
