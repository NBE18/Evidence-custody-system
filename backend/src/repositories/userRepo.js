const PUBLIC_FIELDS = "id, full_name, email, role, is_active, created_at";

function toUser(row) {
  if (!row) return null;
  return {
    id: row.id,
    fullName: row.full_name,
    email: row.email,
    role: row.role,
    isActive: row.is_active,
    createdAt: row.created_at,
    ...(row.password_hash ? { passwordHash: row.password_hash } : {}),
  };
}

export function createUserRepo(db) {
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
      const { rows } = await db.query(
        `INSERT INTO users (full_name, email, password_hash, role)
         VALUES ($1, $2, $3, $4)
         RETURNING ${PUBLIC_FIELDS}`,
        [fullName, email.toLowerCase(), passwordHash, role]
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
  };
}
