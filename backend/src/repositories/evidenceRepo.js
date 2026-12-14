import { GENESIS_HASH, createEntry } from "../services/hashChain.js";

const EVIDENCE_FIELDS = `
  e.id, e.case_id, c.case_number, c.title AS case_title, c.cited_articles AS case_cited_articles,
  e.description, e.original_filename, e.mime_type, e.size_bytes,
  e.sha256, e.md5, e.encrypted_sha256, e.encryption_iv, e.encryption_tag,
  e.storage_path, e.device_info, e.acquisition_notes,
  e.collected_by, cb.full_name AS collected_by_name,
  e.collected_at, e.collection_place, e.collection_method,
  e.current_holder, ch.full_name AS current_holder_name, ch.role AS current_holder_role,
  e.status
`;

function toEvidence(row) {
  if (!row) return null;
  let caseCitedArticles = [];
  if (Array.isArray(row.case_cited_articles)) {
    caseCitedArticles = row.case_cited_articles;
  } else if (typeof row.case_cited_articles === "string") {
    try {
      caseCitedArticles = JSON.parse(row.case_cited_articles);
    } catch {
      caseCitedArticles = [];
    }
  }
  return {
    id: row.id,
    caseId: row.case_id,
    caseNumber: row.case_number,
    caseTitle: row.case_title,
    caseCitedArticles,
    description: row.description,
    originalFilename: row.original_filename,
    mimeType: row.mime_type,
    sizeBytes: Number(row.size_bytes),
    sha256: row.sha256,
    md5: row.md5,
    encryptedSha256: row.encrypted_sha256,
    encryptionIv: row.encryption_iv,
    encryptionTag: row.encryption_tag,
    storagePath: row.storage_path,
    deviceInfo: row.device_info,
    acquisitionNotes: row.acquisition_notes,
    collectedBy: row.collected_by,
    collectedByName: row.collected_by_name,
    collectedAt: Number(row.collected_at),
    collectionPlace: row.collection_place,
    collectionMethod: row.collection_method,
    currentHolder: row.current_holder,
    currentHolderName: row.current_holder_name,
    currentHolderRole: row.current_holder_role,
    status: row.status,
  };
}

function toLogRow(row) {
  return {
    id: Number(row.id),
    evidenceId: row.evidence_id,
    userId: row.user_id,
    userName: row.user_name,
    userRole: row.user_role,
    action: row.action,
    details: row.details,
    timestampMs: Number(row.timestamp_ms),
    prevHash: row.prev_hash,
    entryHash: row.entry_hash,
  };
}

export function createEvidenceRepo(pool) {
  return {
    async nextId() {
      const { rows } = await pool.query(
        `SELECT 'EV-' || EXTRACT(YEAR FROM now())::int || '-' ||
                LPAD(nextval('evidence_number_seq')::text, 4, '0') AS id`
      );
      return rows[0].id;
    },

    async findById(id, client = pool) {
      const { rows } = await client.query(
        `SELECT ${EVIDENCE_FIELDS}
           FROM evidence e
           JOIN cases c ON c.id = e.case_id
           JOIN users cb ON cb.id = e.collected_by
           JOIN users ch ON ch.id = e.current_holder
          WHERE e.id = $1`,
        [id]
      );
      return toEvidence(rows[0]);
    },

    async list({ caseId, status } = {}) {
      const { rows } = await pool.query(
        `SELECT ${EVIDENCE_FIELDS}
           FROM evidence e
           JOIN cases c ON c.id = e.case_id
           JOIN users cb ON cb.id = e.collected_by
           JOIN users ch ON ch.id = e.current_holder
          WHERE ($1::uuid IS NULL OR e.case_id = $1)
            AND ($2::evidence_status IS NULL OR e.status = $2)
          ORDER BY e.collected_at DESC, e.id DESC`,
        [caseId ?? null, status ?? null]
      );
      return rows.map(toEvidence);
    },

    async createWithInitialLog({ evidence, hmacKey }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");

        await client.query(
          `INSERT INTO evidence (
             id, case_id, description, original_filename, mime_type, size_bytes,
             sha256, md5, encrypted_sha256, encryption_iv, encryption_tag,
             storage_path, device_info, acquisition_notes,
             collected_by, collected_at, collection_place, collection_method,
             current_holder, status
           ) VALUES (
             $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,'IN_CUSTODY'
           )`,
          [
            evidence.id,
            evidence.caseId,
            evidence.description,
            evidence.originalFilename,
            evidence.mimeType,
            evidence.sizeBytes,
            evidence.sha256,
            evidence.md5,
            evidence.encryptedSha256,
            evidence.encryptionIv,
            evidence.encryptionTag,
            evidence.storagePath,
            evidence.deviceInfo ?? null,
            evidence.acquisitionNotes ?? null,
            evidence.collectedBy,
            evidence.collectedAt,
            evidence.collectionPlace,
            evidence.collectionMethod,
            evidence.collectedBy,
          ]
        );

        // Lock the original SHA-256 and intake context inside the genesis chain entry
        const entry = createEntry(
          GENESIS_HASH,
          {
            evidenceId: evidence.id,
            userId: evidence.collectedBy,
            action: "COLLECTED",
            details: {
              sha256: evidence.sha256,
              md5: evidence.md5,
              encryptedSha256: evidence.encryptedSha256,
              sizeBytes: evidence.sizeBytes,
              originalFilename: evidence.originalFilename,
              collectionPlace: evidence.collectionPlace,
              collectionMethod: evidence.collectionMethod,
              deviceInfo: evidence.deviceInfo ?? null,
            },
            timestampMs: evidence.collectedAt,
          },
          hmacKey
        );

        const logRes = await client.query(
          `INSERT INTO custody_log (
             evidence_id, user_id, action, details, timestamp_ms, prev_hash, entry_hash
           ) VALUES ($1,$2,$3,$4,$5,$6,$7)
           RETURNING id`,
          [
            entry.evidenceId,
            entry.userId,
            entry.action,
            entry.details,
            entry.timestampMs,
            entry.prevHash,
            entry.entryHash,
          ]
        );

        await client.query(
          `INSERT INTO chain_anchors (evidence_id, last_log_id, entry_hash, anchored_at)
           VALUES ($1, $2, $3, $4)`,
          [evidence.id, logRes.rows[0].id, entry.entryHash, entry.timestampMs]
        );

        const created = await this.findById(evidence.id, client);
        await client.query("COMMIT");
        return created;
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      } finally {
        client.release();
      }
    },

    async appendLog({
      evidenceId,
      userId,
      action,
      details,
      newHolderId = null,
      newStatus = null,
      timestampMs = Date.now(),
      hmacKey,
    }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");

        // Serialize concurrent chain appends for this evidence item
        const lock = await client.query(
          `SELECT id FROM evidence WHERE id = $1 FOR UPDATE`,
          [evidenceId]
        );
        if (lock.rowCount === 0) {
          await client.query("ROLLBACK");
          return null;
        }

        const prevRes = await client.query(
          `SELECT entry_hash FROM custody_log
            WHERE evidence_id = $1
            ORDER BY id DESC LIMIT 1`,
          [evidenceId]
        );
        const prevHash = prevRes.rows[0]?.entry_hash ?? GENESIS_HASH;

        const entry = createEntry(
          prevHash,
          { evidenceId, userId, action, details, timestampMs },
          hmacKey
        );

        const logRes = await client.query(
          `INSERT INTO custody_log (
             evidence_id, user_id, action, details, timestamp_ms, prev_hash, entry_hash
           ) VALUES ($1,$2,$3,$4,$5,$6,$7)
           RETURNING id`,
          [
            entry.evidenceId,
            entry.userId,
            entry.action,
            entry.details,
            entry.timestampMs,
            entry.prevHash,
            entry.entryHash,
          ]
        );

        if (newHolderId || newStatus) {
          await client.query(
            `UPDATE evidence
                SET current_holder = COALESCE($2, current_holder),
                    status = COALESCE($3, status)
              WHERE id = $1`,
            [evidenceId, newHolderId, newStatus]
          );
        }

        await client.query(
          `INSERT INTO chain_anchors (evidence_id, last_log_id, entry_hash, anchored_at)
           VALUES ($1, $2, $3, $4)`,
          [evidenceId, logRes.rows[0].id, entry.entryHash, entry.timestampMs]
        );

        const updatedEvidence = await this.findById(evidenceId, client);
        await client.query("COMMIT");
        return {
          evidence: updatedEvidence,
          logEntry: { id: Number(logRes.rows[0].id), ...entry },
        };
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      } finally {
        client.release();
      }
    },

    async getChainAndAnchor(evidenceId) {
      const [logsRes, anchorRes] = await Promise.all([
        pool.query(
          `SELECT l.*, u.full_name AS user_name, u.role AS user_role
             FROM custody_log l
             JOIN users u ON u.id = l.user_id
            WHERE l.evidence_id = $1
            ORDER BY l.id ASC`,
          [evidenceId]
        ),
        pool.query(
          `SELECT id, evidence_id, last_log_id, entry_hash, anchored_at
             FROM chain_anchors
            WHERE evidence_id = $1
            ORDER BY id DESC LIMIT 1`,
          [evidenceId]
        ),
      ]);

      return {
        logs: logsRes.rows.map(toLogRow),
        latestAnchor: anchorRes.rows[0]
          ? {
              id: Number(anchorRes.rows[0].id),
              lastLogId: Number(anchorRes.rows[0].last_log_id),
              entryHash: anchorRes.rows[0].entry_hash,
              anchoredAt: Number(anchorRes.rows[0].anchored_at),
            }
          : null,
      };
    },
  };
}
