import { generateOfficerKeyPair } from "../services/ed25519Service.js";
import {
  DEFAULT_JUDICIAL_ORG_ID,
  enrichUserSectorFields,
  normalizeToDbRole,
} from "../services/sectorRoleService.js";

const USER_SELECT = `
  u.id, u.organization_id, u.full_name, u.email, u.role, u.is_active,
  u.public_key_pem, u.key_fingerprint,
  u.accreditation_ref, u.accreditation_expires_at,
  u.x509_cert_pem, u.x509_serial, u.x509_issued_at, u.x509_expires_at,
  u.x509_revoked_at, u.x509_revocation_reason,
  u.created_at,
  o.name AS organization_name, o.slug AS organization_slug,
  o.sector_mode, o.sector_subtype
`;

function toUser(row) {
  if (!row) return null;
  return enrichUserSectorFields({
    id: row.id,
    organizationId: row.organization_id || DEFAULT_JUDICIAL_ORG_ID,
    organizationName: row.organization_name ?? null,
    organizationSlug: row.organization_slug ?? null,
    sectorMode: row.sector_mode || "JUDICIAL_LAW_ENFORCEMENT",
    sectorSubtype: row.sector_subtype || "POLICE_GENDARMERIE",
    fullName: row.full_name,
    email: row.email,
    role: row.role,
    isActive: row.is_active,
    publicKeyPem: row.public_key_pem ?? null,
    keyFingerprint: row.key_fingerprint ?? null,
    accreditationRef: row.accreditation_ref ?? null,
    accreditationExpiresAt: row.accreditation_expires_at
      ? Number(row.accreditation_expires_at)
      : null,
    x509CertPem: row.x509_cert_pem ?? null,
    x509Serial: row.x509_serial ?? null,
    x509IssuedAt: row.x509_issued_at ? Number(row.x509_issued_at) : null,
    x509ExpiresAt: row.x509_expires_at ? Number(row.x509_expires_at) : null,
    x509RevokedAt: row.x509_revoked_at ? Number(row.x509_revoked_at) : null,
    x509RevocationReason: row.x509_revocation_reason ?? null,
    createdAt: row.created_at,
    ...(row.password_hash ? { passwordHash: row.password_hash } : {}),
  });
}

export function createUserRepo(db, { masterKey = null } = {}) {
  return {
    async findByEmailWithPassword(email) {
      const { rows } = await db.query(
        `SELECT ${USER_SELECT}, u.password_hash
           FROM users u
           LEFT JOIN organizations o ON o.id = u.organization_id
          WHERE u.email = $1`,
        [email.toLowerCase()]
      );
      return toUser(rows[0]);
    },

    async findById(id) {
      const { rows } = await db.query(
        `SELECT ${USER_SELECT}
           FROM users u
           LEFT JOIN organizations o ON o.id = u.organization_id
          WHERE u.id = $1`,
        [id]
      );
      return toUser(rows[0]);
    },

    async list({ organizationId = null } = {}) {
      const { rows } = await db.query(
        `SELECT ${USER_SELECT}
           FROM users u
           LEFT JOIN organizations o ON o.id = u.organization_id
          WHERE ($1::uuid IS NULL OR u.organization_id = $1)
          ORDER BY u.created_at`,
        [organizationId]
      );
      return rows.map(toUser);
    },

    async create({
      fullName,
      email,
      passwordHash,
      role,
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
      accreditationRef = null,
      accreditationExpiresAt = null,
    }) {
      const keyPair = masterKey ? generateOfficerKeyPair(masterKey) : null;
      const { rows } = await db.query(
        `INSERT INTO users (
           organization_id, full_name, email, password_hash, role,
           public_key_pem, private_key_enc, key_fingerprint,
           accreditation_ref, accreditation_expires_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         RETURNING id`,
        [
          organizationId || DEFAULT_JUDICIAL_ORG_ID,
          fullName,
          email.toLowerCase(),
          passwordHash,
          normalizeToDbRole(role) || role,
          keyPair?.publicKeyPem ?? null,
          keyPair?.privateKeyEnc ?? null,
          keyPair?.keyFingerprint ?? null,
          accreditationRef,
          accreditationExpiresAt,
        ]
      );
      return this.findById(rows[0].id);
    },

    async update(
      id,
      { role, isActive, accreditationRef, accreditationExpiresAt } = {}
    ) {
      const hasAccRef = accreditationRef !== undefined;
      const hasAccExp = accreditationExpiresAt !== undefined;
      const { rows } = await db.query(
        `UPDATE users
            SET role = COALESCE($2, role),
                is_active = COALESCE($3, is_active),
                accreditation_ref = CASE WHEN $4::boolean THEN $5 ELSE accreditation_ref END,
                accreditation_expires_at = CASE WHEN $6::boolean THEN $7 ELSE accreditation_expires_at END
          WHERE id = $1
          RETURNING id`,
        [
          id,
          role !== undefined ? (normalizeToDbRole(role) || role) : null,
          isActive ?? null,
          hasAccRef,
          hasAccRef ? accreditationRef : null,
          hasAccExp,
          hasAccExp ? accreditationExpiresAt : null,
        ]
      );
      if (!rows[0]) return null;
      return this.findById(rows[0].id);
    },

    async ensureOfficerKeyPair(id, keyOverride = null) {
      const secret = keyOverride || masterKey;
      const { rows } = await db.query(
        `SELECT public_key_pem, private_key_enc, key_fingerprint
           FROM users WHERE id = $1`,
        [id]
      );
      if (!rows[0]) return null;
      if (
        rows[0].public_key_pem &&
        rows[0].private_key_enc &&
        rows[0].key_fingerprint
      ) {
        return {
          publicKeyPem: rows[0].public_key_pem,
          privateKeyEnc: rows[0].private_key_enc,
          keyFingerprint: rows[0].key_fingerprint,
        };
      }
      if (!secret) return null;
      const generated = generateOfficerKeyPair(secret);
      await db.query(
        `UPDATE users
            SET public_key_pem = $2,
                private_key_enc = $3,
                key_fingerprint = $4
          WHERE id = $1`,
        [id, generated.publicKeyPem, generated.privateKeyEnc, generated.keyFingerprint]
      );
      return generated;
    },

    async setCertificate(id, { certPem, serialNumber, issuedAt, expiresAt }) {
      const { rows } = await db.query(
        `UPDATE users
            SET x509_cert_pem = $2,
                x509_serial = $3,
                x509_issued_at = $4,
                x509_expires_at = $5,
                x509_revoked_at = NULL,
                x509_revocation_reason = NULL
          WHERE id = $1
          RETURNING id`,
        [id, certPem, String(serialNumber).toUpperCase(), issuedAt, expiresAt]
      );
      if (!rows[0]) return null;
      return this.findById(rows[0].id);
    },

    async markCertificateRevoked(id, { revokedAt = Date.now(), reason }) {
      const { rows } = await db.query(
        `UPDATE users
            SET x509_revoked_at = $2,
                x509_revocation_reason = $3
          WHERE id = $1
          RETURNING id`,
        [id, revokedAt, reason]
      );
      if (!rows[0]) return null;
      return this.findById(rows[0].id);
    },
  };
}
