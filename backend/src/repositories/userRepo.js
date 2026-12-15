import { generateOfficerKeyPair } from "../services/ed25519Service.js";

const PUBLIC_FIELDS =
  "id, full_name, email, role, is_active, public_key_pem, key_fingerprint, created_at";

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

    async create({ fullName, email, passwordHash, role }) {
      const keyPair = masterKey ? generateOfficerKeyPair(masterKey) : null;
      const { rows } = await db.query(
        `INSERT INTO users (
           full_name, email, password_hash, role,
           public_key_pem, private_key_enc, key_fingerprint
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING ${PUBLIC_FIELDS}`,
        [
          fullName,
          email.toLowerCase(),
          passwordHash,
          role,
          keyPair?.publicKeyPem ?? null,
          keyPair?.privateKeyEnc ?? null,
          keyPair?.keyFingerprint ?? null,
        ]
      );
      return toUser(rows[0]);
    },

    async update(id, { role, isActive }) {
      const { rows } = await db.query(
        `UPDATE users
            SET role = COALESCE($2, role),
                is_active = COALESCE($3, is_active)
          WHERE id = $1
          RETURNING ${PUBLIC_FIELDS}`,
        [id, role ?? null, isActive ?? null]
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
