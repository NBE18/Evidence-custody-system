function toAuditRow(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    evidenceId: row.evidence_id ?? null,
    userId: row.user_id ?? null,
    userName: row.user_name ?? null,
    userRole: row.user_role,
    action: row.action,
    ipAddress: row.ip_address ?? null,
    userAgent: row.user_agent ?? null,
    reason: row.reason ?? null,
    timestampMs: Number(row.timestamp_ms),
  };
}

/**
 * Law No. 2024/017 (Cameroon Personal Data Protection) append-only access audit log.
 * Records every read, inspect, verification, download, court export, and forensic scan.
 */
export function createAccessAuditRepo(pool) {
  return {
    async logAccess({
      evidenceId = null,
      userId = null,
      userRole = "UNKNOWN",
      action,
      ipAddress = null,
      userAgent = null,
      reason = null,
      timestampMs = Date.now(),
    }) {
      const { rows } = await pool.query(
        `INSERT INTO access_audit_log (
           evidence_id, user_id, user_role, action,
           ip_address, user_agent, reason, timestamp_ms
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         RETURNING *`,
        [
          evidenceId,
          userId,
          userRole,
          action,
          ipAddress,
          userAgent,
          reason,
          timestampMs,
        ]
      );
      return toAuditRow(rows[0]);
    },

    async list({ evidenceId = null, limit = 100 } = {}) {
      const capped = Math.min(Math.max(Number(limit) || 100, 1), 500);
      const { rows } = await pool.query(
        `SELECT a.*, u.full_name AS user_name
           FROM access_audit_log a
           LEFT JOIN users u ON u.id = a.user_id
          WHERE ($1::text IS NULL OR a.evidence_id = $1)
          ORDER BY a.timestamp_ms DESC, a.id DESC
          LIMIT $2`,
        [evidenceId, capped]
      );
      return rows.map(toAuditRow);
    },
  };
}
