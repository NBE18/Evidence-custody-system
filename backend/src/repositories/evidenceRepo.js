import { GENESIS_HASH, createEntry } from "../services/hashChain.js";
import {
  DEFAULT_JUDICIAL_ORG_ID,
  toCanonicalRole,
} from "../services/sectorRoleService.js";

const EVIDENCE_FIELDS = `
  e.id, e.organization_id, org.name AS organization_name, org.sector_mode, org.sector_subtype,
  e.case_id, c.case_number, c.title AS case_title, c.case_scope, c.cited_articles AS case_cited_articles,
  e.description, e.original_filename, e.mime_type, e.size_bytes,
  e.sha256, e.md5, e.encrypted_sha256, e.encryption_iv, e.encryption_tag,
  e.storage_path, e.device_info, e.acquisition_notes,
  e.collected_by, cb.full_name AS collected_by_name,
  e.collected_at, e.collection_place, e.collection_method,
  e.current_holder, ch.full_name AS current_holder_name, ch.role AS current_holder_role,
  e.status,
  e.retention_until, e.disposed_at, e.disposed_by, dbu.full_name AS disposed_by_name,
  e.disposal_authority,
  e.seal_number, e.replica_path, e.external_holder,
  e.compromised_at, e.compromised_reason,
  e.escalated_to_org_id, eorg.name AS escalated_to_org_name, e.enterprise_frozen_at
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
    organizationId: row.organization_id || DEFAULT_JUDICIAL_ORG_ID,
    organizationName: row.organization_name ?? null,
    sectorMode: row.sector_mode || "JUDICIAL_LAW_ENFORCEMENT",
    sectorSubtype: row.sector_subtype || "POLICE_GENDARMERIE",
    caseId: row.case_id,
    caseNumber: row.case_number,
    caseTitle: row.case_title,
    caseScope: row.case_scope || "CRIMINAL_JUDICIAL",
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
    currentHolderCanonicalRole: toCanonicalRole(row.current_holder_role),
    status: row.status,
    retentionUntil: row.retention_until ? Number(row.retention_until) : null,
    disposedAt: row.disposed_at ? Number(row.disposed_at) : null,
    disposedBy: row.disposed_by ?? null,
    disposedByName: row.disposed_by_name ?? null,
    disposalAuthority: row.disposal_authority ?? null,
    sealNumber: row.seal_number ?? null,
    replicaPath: row.replica_path ?? null,
    externalHolder: row.external_holder ?? null,
    compromisedAt: row.compromised_at ? Number(row.compromised_at) : null,
    compromisedReason: row.compromised_reason ?? null,
    escalatedToOrgId: row.escalated_to_org_id ?? null,
    escalatedToOrgName: row.escalated_to_org_name ?? null,
    enterpriseFrozenAt: row.enterprise_frozen_at
      ? Number(row.enterprise_frozen_at)
      : null,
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
    actorSignature: row.actor_signature ?? null,
    actorPublicKeyFp: row.actor_public_key_fp ?? null,
    actorPublicKeyPem: row.actor_public_key_pem ?? null,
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

    async findById(id, clientOrOpts = pool, maybeOpts = {}) {
      const isClient =
        clientOrOpts && typeof clientOrOpts.query === "function";
      const client = isClient ? clientOrOpts : pool;
      const opts = isClient ? maybeOpts : clientOrOpts || {};
      const organizationId = opts.organizationId ?? null;
      const { rows } = await client.query(
        `SELECT ${EVIDENCE_FIELDS}
           FROM evidence e
           JOIN cases c ON c.id = e.case_id
           JOIN users cb ON cb.id = e.collected_by
           JOIN users ch ON ch.id = e.current_holder
           LEFT JOIN users dbu ON dbu.id = e.disposed_by
           LEFT JOIN organizations org ON org.id = e.organization_id
           LEFT JOIN organizations eorg ON eorg.id = e.escalated_to_org_id
          WHERE e.id = $1
            AND ($2::uuid IS NULL OR e.organization_id = $2 OR e.escalated_to_org_id = $2)`,
        [id, organizationId]
      );
      return toEvidence(rows[0]);
    },

    async list({ caseId, status, organizationId = null } = {}) {
      const { rows } = await pool.query(
        `SELECT ${EVIDENCE_FIELDS}
           FROM evidence e
           JOIN cases c ON c.id = e.case_id
           JOIN users cb ON cb.id = e.collected_by
           JOIN users ch ON ch.id = e.current_holder
           LEFT JOIN users dbu ON dbu.id = e.disposed_by
           LEFT JOIN organizations org ON org.id = e.organization_id
           LEFT JOIN organizations eorg ON eorg.id = e.escalated_to_org_id
          WHERE ($1::uuid IS NULL OR e.case_id = $1)
            AND ($2::evidence_status IS NULL OR e.status = $2)
            AND ($3::uuid IS NULL OR e.organization_id = $3 OR e.escalated_to_org_id = $3)
          ORDER BY e.collected_at DESC, e.id DESC`,
        [caseId ?? null, status ?? null, organizationId]
      );
      return rows.map(toEvidence);
    },

    async createWithInitialLog({ evidence, hmacKey, signFn = null }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const orgId = evidence.organizationId || DEFAULT_JUDICIAL_ORG_ID;

        await client.query(
          `INSERT INTO evidence (
             id, organization_id, case_id, description, original_filename, mime_type, size_bytes,
             sha256, md5, encrypted_sha256, encryption_iv, encryption_tag,
             storage_path, device_info, acquisition_notes,
             collected_by, collected_at, collection_place, collection_method,
             current_holder, status, retention_until, seal_number, replica_path
           ) VALUES (
             $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,'IN_CUSTODY',$21,$22,$23
           )`,
          [
            evidence.id,
            orgId,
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
            evidence.retentionUntil ?? null,
            evidence.sealNumber ?? null,
            evidence.replicaPath ?? null,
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
              ...(evidence.sealNumber ? { sealNumber: evidence.sealNumber } : {}),
            },
            timestampMs: evidence.collectedAt,
          },
          hmacKey
        );

        const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;

        const logRes = await client.query(
          `INSERT INTO custody_log (
             evidence_id, user_id, action, details, timestamp_ms, prev_hash, entry_hash,
             actor_signature, actor_public_key_fp
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
           RETURNING id`,
          [
            entry.evidenceId,
            entry.userId,
            entry.action,
            entry.details,
            entry.timestampMs,
            entry.prevHash,
            entry.entryHash,
            signed?.signature ?? null,
            signed?.publicKeyFp ?? null,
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
      externalHolder = undefined,
      timestampMs = Date.now(),
      hmacKey,
      signFn = null,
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

        const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;

        const logRes = await client.query(
          `INSERT INTO custody_log (
             evidence_id, user_id, action, details, timestamp_ms, prev_hash, entry_hash,
             actor_signature, actor_public_key_fp
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
           RETURNING id`,
          [
            entry.evidenceId,
            entry.userId,
            entry.action,
            entry.details,
            entry.timestampMs,
            entry.prevHash,
            entry.entryHash,
            signed?.signature ?? null,
            signed?.publicKeyFp ?? null,
          ]
        );

        if (newHolderId || newStatus || externalHolder !== undefined) {
          const updateExt = externalHolder !== undefined;
          await client.query(
            `UPDATE evidence
                SET current_holder = COALESCE($2, current_holder),
                    status = COALESCE($3, status),
                    external_holder = CASE WHEN $4::boolean THEN $5 ELSE external_holder END
              WHERE id = $1`,
            [
              evidenceId,
              newHolderId,
              newStatus,
              updateExt,
              updateExt ? externalHolder : null,
            ]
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
          logEntry: {
            id: Number(logRes.rows[0].id),
            ...entry,
            actorSignature: signed?.signature ?? null,
            actorPublicKeyFp: signed?.publicKeyFp ?? null,
          },
        };
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      } finally {
        client.release();
      }
    },

    async markDisposed({
      evidenceId,
      disposedBy,
      disposalAuthority,
      reason,
      shreddedBytes = 0,
      hmacKey,
      signFn = null,
    }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const lock = await client.query(
          `SELECT id, status FROM evidence WHERE id = $1 FOR UPDATE`,
          [evidenceId]
        );
        if (lock.rowCount === 0) {
          await client.query("ROLLBACK");
          return null;
        }

        const now = Date.now();
        const prevRes = await client.query(
          `SELECT entry_hash FROM custody_log
            WHERE evidence_id = $1
            ORDER BY id DESC LIMIT 1`,
          [evidenceId]
        );
        const prevHash = prevRes.rows[0]?.entry_hash ?? GENESIS_HASH;

        const entry = createEntry(
          prevHash,
          {
            evidenceId,
            userId: disposedBy,
            action: "DISPOSED",
            details: {
              legalBasis: "Law No. 2024/017 (Personal Data Protection — Cameroon)",
              disposalAuthority,
              reason,
              cryptoShredded: true,
              bytesOverwritten: shreddedBytes,
              piiAnonymized: true,
            },
            timestampMs: now,
          },
          hmacKey
        );

        const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;

        const logRes = await client.query(
          `INSERT INTO custody_log (
             evidence_id, user_id, action, details, timestamp_ms, prev_hash, entry_hash,
             actor_signature, actor_public_key_fp
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
           RETURNING id`,
          [
            entry.evidenceId,
            entry.userId,
            entry.action,
            entry.details,
            entry.timestampMs,
            entry.prevHash,
            entry.entryHash,
            signed?.signature ?? null,
            signed?.publicKeyFp ?? null,
          ]
        );

        await client.query(
          `UPDATE evidence
              SET status = 'DISPOSED',
                  disposed_at = $2,
                  disposed_by = $3,
                  disposal_authority = $4,
                  encryption_iv = $5,
                  encryption_tag = $6,
                  original_filename = $7,
                  replica_path = NULL,
                  external_holder = NULL,
                  device_info = '[REDACTED — LAW NO. 2024/017]',
                  acquisition_notes = '[REDACTED — LAW NO. 2024/017]'
            WHERE id = $1`,
          [
            evidenceId,
            now,
            disposedBy,
            disposalAuthority,
            "0".repeat(24),
            "0".repeat(32),
            `REDACTED_DISPOSED_${evidenceId}`,
          ]
        );

        await client.query(
          `INSERT INTO chain_anchors (evidence_id, last_log_id, entry_hash, anchored_at)
           VALUES ($1, $2, $3, $4)`,
          [evidenceId, logRes.rows[0].id, entry.entryHash, entry.timestampMs]
        );

        const updatedEvidence = await this.findById(evidenceId, client);
        await client.query("COMMIT");
        return {
          evidence: updatedEvidence,
          logEntry: {
            id: Number(logRes.rows[0].id),
            ...entry,
            actorSignature: signed?.signature ?? null,
            actorPublicKeyFp: signed?.publicKeyFp ?? null,
          },
        };
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      } finally {
        client.release();
      }
    },

    async markCompromised({
      evidenceId,
      userId,
      reason,
      hmacKey,
      signFn = null,
    }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const lock = await client.query(
          `SELECT id FROM evidence WHERE id = $1 FOR UPDATE`,
          [evidenceId]
        );
        if (lock.rowCount === 0) {
          await client.query("ROLLBACK");
          return null;
        }
        const now = Date.now();
        await client.query(
          `UPDATE evidence
              SET compromised_at = $2,
                  compromised_reason = $3
            WHERE id = $1`,
          [evidenceId, now, reason]
        );

        const prevRes = await client.query(
          `SELECT entry_hash FROM custody_log
            WHERE evidence_id = $1
            ORDER BY id DESC LIMIT 1`,
          [evidenceId]
        );
        // Only append STATUS_CHANGED onto custody_log if chain is non-empty; otherwise return updated evidence
        let logEntry = null;
        if (prevRes.rows[0]?.entry_hash) {
          const entry = createEntry(
            prevRes.rows[0].entry_hash,
            {
              evidenceId,
              userId,
              action: "STATUS_CHANGED",
              details: {
                quarantineDeclaration: "UNRECOVERABLE_CHAIN_LOSS",
                legalBasis:
                  "Cameroon 2005 Criminal Procedure Code & Law No. 2010/012 §§52-59",
                reason,
                courtAdmissible: false,
              },
              timestampMs: now,
            },
            hmacKey
          );
          const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;
          const logRes = await client.query(
            `INSERT INTO custody_log (
               evidence_id, user_id, action, details, timestamp_ms, prev_hash, entry_hash,
               actor_signature, actor_public_key_fp
             ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
             RETURNING id`,
            [
              entry.evidenceId,
              entry.userId,
              entry.action,
              entry.details,
              entry.timestampMs,
              entry.prevHash,
              entry.entryHash,
              signed?.signature ?? null,
              signed?.publicKeyFp ?? null,
            ]
          );
          await client.query(
            `INSERT INTO chain_anchors (evidence_id, last_log_id, entry_hash, anchored_at)
             VALUES ($1, $2, $3, $4)`,
            [evidenceId, logRes.rows[0].id, entry.entryHash, entry.timestampMs]
          );
          logEntry = {
            id: Number(logRes.rows[0].id),
            ...entry,
            actorSignature: signed?.signature ?? null,
            actorPublicKeyFp: signed?.publicKeyFp ?? null,
          };
        }

        const updatedEvidence = await this.findById(evidenceId, client);
        await client.query("COMMIT");
        return { evidence: updatedEvidence, logEntry };
      } catch (err) {
        await client.query("ROLLBACK");
        throw err;
      } finally {
        client.release();
      }
    },

    async finalizeJudicialEscalation({
      evidenceId,
      caseId,
      targetOrgId,
      userId,
      details,
      hmacKey,
      signFn = null,
    }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const lock = await client.query(
          `SELECT id FROM evidence WHERE id = $1 FOR UPDATE`,
          [evidenceId]
        );
        if (lock.rowCount === 0) {
          await client.query("ROLLBACK");
          return null;
        }
        const now = Date.now();
        const prevRes = await client.query(
          `SELECT entry_hash FROM custody_log
            WHERE evidence_id = $1
            ORDER BY id DESC LIMIT 1`,
          [evidenceId]
        );
        const prevHash = prevRes.rows[0]?.entry_hash ?? GENESIS_HASH;
        const entry = createEntry(
          prevHash,
          {
            evidenceId,
            userId,
            action: "JUDICIAL_ESCALATION",
            details,
            timestampMs: now,
          },
          hmacKey
        );
        const signed = signFn ? await signFn(entry.userId, entry.entryHash) : null;
        const logRes = await client.query(
          `INSERT INTO custody_log (
             evidence_id, user_id, action, details, timestamp_ms, prev_hash, entry_hash,
             actor_signature, actor_public_key_fp
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
           RETURNING id`,
          [
            entry.evidenceId,
            entry.userId,
            entry.action,
            entry.details,
            entry.timestampMs,
            entry.prevHash,
            entry.entryHash,
            signed?.signature ?? null,
            signed?.publicKeyFp ?? null,
          ]
        );
        await client.query(
          `INSERT INTO chain_anchors (evidence_id, last_log_id, entry_hash, anchored_at)
           VALUES ($1, $2, $3, $4)`,
          [evidenceId, logRes.rows[0].id, entry.entryHash, entry.timestampMs]
        );
        await client.query(
          `UPDATE evidence
              SET escalated_to_org_id = $2,
                  enterprise_frozen_at = $3,
                  status = 'RELEASED'
            WHERE id = $1`,
          [evidenceId, targetOrgId, now]
        );
        await client.query(
          `UPDATE cases
              SET escalated_to_org_id = $2,
                  enterprise_frozen_at = COALESCE(enterprise_frozen_at, $3)
            WHERE id = $1`,
          [caseId, targetOrgId, now]
        );

        const updatedEvidence = await this.findById(evidenceId, client);
        await client.query("COMMIT");
        return {
          evidence: updatedEvidence,
          logEntry: {
            id: Number(logRes.rows[0].id),
            ...entry,
            actorSignature: signed?.signature ?? null,
            actorPublicKeyFp: signed?.publicKeyFp ?? null,
          },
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
          `SELECT l.*, u.full_name AS user_name, u.role AS user_role,
                  u.public_key_pem AS actor_public_key_pem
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
