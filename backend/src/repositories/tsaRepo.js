function toTsaRecord(row) {
  if (!row) return null;
  return {
    id: Number(row.id),
    targetType: row.target_type,
    targetId: row.target_id,
    digestSha256: row.digest_sha256,
    tsaProvider: row.tsa_provider,
    tsaTokenB64: row.tsa_token_b64,
    stampedAtUtc: row.stamped_at_utc,
    verified: Boolean(row.verified),
    createdAt: Number(row.created_at),
  };
}

export function createTsaRepo(pool) {
  return {
    async record({
      targetType,
      targetId,
      digestSha256,
      tsaProvider,
      tsaTokenB64,
      stampedAtUtc,
      verified = true,
    }) {
      const { rows } = await pool.query(
        `INSERT INTO trusted_timestamps (
           target_type, target_id, digest_sha256, tsa_provider,
           tsa_token_b64, stamped_at_utc, verified, created_at
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
         RETURNING *`,
        [
          targetType,
          targetId,
          digestSha256,
          tsaProvider,
          tsaTokenB64,
          stampedAtUtc,
          verified,
          Date.now(),
        ]
      );
      return toTsaRecord(rows[0]);
    },

    async listForTarget(targetType, targetId) {
      const { rows } = await pool.query(
        `SELECT * FROM trusted_timestamps
          WHERE target_type = $1 AND target_id = $2
          ORDER BY id DESC`,
        [targetType, targetId]
      );
      return rows.map(toTsaRecord);
    },

    async listForEvidence(evidenceId) {
      const { rows } = await pool.query(
        `SELECT * FROM trusted_timestamps
          WHERE target_id = $1
          ORDER BY id DESC`,
        [evidenceId]
      );
      return rows.map(toTsaRecord);
    },

    async latestMerkleTimestamp() {
      const { rows } = await pool.query(
        `SELECT * FROM trusted_timestamps
          WHERE target_type = 'MERKLE_ROOT'
          ORDER BY id DESC LIMIT 1`
      );
      return toTsaRecord(rows[0]);
    },
  };
}
