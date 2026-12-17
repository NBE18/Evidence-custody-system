import { DEFAULT_JUDICIAL_ORG_ID } from "../services/sectorRoleService.js";

function toRevocation(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    organizationId: row.organization_id || DEFAULT_JUDICIAL_ORG_ID,
    serialNumber: row.serial_number,
    userId: row.user_id ?? null,
    userName: row.user_name ?? null,
    userEmail: row.user_email ?? null,
    revokedBy: row.revoked_by ?? null,
    revokedByName: row.revoked_by_name ?? null,
    reason: row.reason,
    revokedAt: Number(row.revoked_at),
  };
}

export function createPkiRepo(db) {
  return {
    async listRevocations({ organizationId = null } = {}) {
      const { rows } = await db.query(
        `SELECT r.*, u.full_name AS user_name, u.email AS user_email,
                rb.full_name AS revoked_by_name
           FROM pki_revocations r
           LEFT JOIN users u ON u.id = r.user_id
           LEFT JOIN users rb ON rb.id = r.revoked_by
          WHERE ($1::uuid IS NULL OR r.organization_id = $1)
          ORDER BY r.revoked_at DESC, r.id DESC`,
        [organizationId]
      );
      return rows.map(toRevocation);
    },

    async listAllRevokedSerials() {
      const { rows } = await db.query(
        `SELECT serial_number FROM pki_revocations`
      );
      return new Set(rows.map((r) => String(r.serial_number).toUpperCase()));
    },

    async recordRevocation({
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      serialNumber,
      userId = null,
      revokedBy = null,
      reason,
      revokedAt = Date.now(),
    }) {
      const { rows } = await db.query(
        `INSERT INTO pki_revocations
           (organization_id, serial_number, user_id, revoked_by, reason, revoked_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (serial_number) DO NOTHING
         RETURNING id`,
        [
          organizationId || DEFAULT_JUDICIAL_ORG_ID,
          String(serialNumber).toUpperCase(),
          userId,
          revokedBy,
          reason,
          revokedAt,
        ]
      );
      const list = await this.listRevocations({ organizationId });
      return (
        list.find(
          (r) =>
            r.serialNumber.toUpperCase() === String(serialNumber).toUpperCase()
        ) || (rows[0] ? { id: Number(rows[0].id), serialNumber } : null)
      );
    },
  };
}
