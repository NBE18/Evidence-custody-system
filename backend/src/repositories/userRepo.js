import { generateOfficerKeyPair } from "../services/ed25519Service.js";

const PUBLIC_FIELDS =
  "id, full_name, email, role, is_active, public_key_pem, key_fingerprint, accreditation_ref, accreditation_expires_at, created_at";

function toUser(row) {
  if (!row) return null;
  return {
    id: row.id,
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
    createdAt: row.created_at,
    ...(row.password_hash ? { passwordHash: row.password_hash } : {}),
  };
}

export function createUserRepo(db, { masterKey = null } = {}) {
  return {
    async findByEmailWithPassword(email) {
      const { rows } = await db.query(
        `SELECT ${PUBLIC_FIELDS}, password_hash FROM users WHERE email = $1`,
        [email.toLowerCase()]
      );
      return toUser(rows[0]);
    },

    async findById(id) {
      const { rows } = await db.query(
        `SELECT ${PUBLIC_FIELDS} FROM users WHERE id = $1`,
        [id]
      );
      return toUser(rows[0]);
    },

    async list() {
      const { rows } = await db.query(
        `SELECT ${PUBLIC_FIELDS} FROM users ORDER BY created_at`
      );
      return rows.map(toUser);
    },

    async create({
      fullName,
      email,
      passwordHash,
      role,
      accreditationRef = null,
      accreditationExpiresAt = null,
    }) {
      const keyPair = masterKey ? generateOfficerKeyPair(masterKey) : null;
      const { rows } = await db.query(
        `INSERT INTO users (
           full_name, email, password_hash, role,
           public_key_pem, private_key_enc, key_fingerprint,
           accreditation_ref, accreditation_expires_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         RETURNING ${PUBLIC_FIELDS}`,
        [
          fullName,
          email.toLowerCase(),
          passwordHash,
          role,
          keyPair?.publicKeyPem ?? null,
          keyPair?.privateKeyEnc ?? null,
          keyPair?.keyFingerprint ?? null,
          accreditationRef,
          accreditationExpiresAt,
        ]
      );
      return toUser(rows[0]);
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
          RETURNING ${PUBLIC_FIELDS}`,
        [
          id,
          role ?? null,
          isActive ?? null,
          hasAccRef,
          hasAccRef ? accreditationRef : null,
          hasAccExp,
          hasAccExp ? accreditationExpiresAt : null,
        ]
      );
      return toUser(rows[0]);
    },

    async ensureOfficerKeyPair(id, keyOverride = null) {
      const secret = keyOverride || masterKey;
      const { rows } = await db.query(
        `SELECT public_key_pem, private_key_enc, key_fingerprint
           FROM users WHERE id = $1`,
        [id]
      );
      if (!rows[0]) return null;
      if (rows[0].public_key_pem && rows[0].private_key_enc && rows[0].key_fingerprint) {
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
  };
}
