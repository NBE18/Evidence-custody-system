const FIELDS = `c.id, c.case_number, c.title, c.description, c.status,
                c.created_by, u.full_name AS created_by_name, c.created_at`;

function toCase(row) {
  if (!row) return null;
  return {
    id: row.id,
    caseNumber: row.case_number,
    title: row.title,
    description: row.description,
    status: row.status,
    createdBy: row.created_by,
    createdByName: row.created_by_name,
    createdAt: row.created_at,
  };
}

export function createCaseRepo(db) {
  return {
    async create({ title, description, createdBy }) {
      // Case number like CASE-2026-0001, from a database sequence (no duplicates).
      const { rows } = await db.query(
        `WITH inserted AS (
           INSERT INTO cases (case_number, title, description, created_by)
           VALUES (
             'CASE-' || EXTRACT(YEAR FROM now())::int || '-' ||
               LPAD(nextval('case_number_seq')::text, 4, '0'),
             $1, $2, $3
           )
           RETURNING *
         )
         SELECT ${FIELDS.replaceAll("c.", "i.")}
           FROM inserted i JOIN users u ON u.id = i.created_by`,
        [title, description ?? null, createdBy]
      );
      return toCase(rows[0]);
    },

    async list({ status } = {}) {
      const { rows } = await db.query(
        `SELECT ${FIELDS} FROM cases c JOIN users u ON u.id = c.created_by
          WHERE ($1::case_status IS NULL OR c.status = $1)
          ORDER BY c.created_at DESC`,
        [status ?? null]
      );
      return rows.map(toCase);
    },

    async findById(id) {
      const { rows } = await db.query(
        `SELECT ${FIELDS} FROM cases c JOIN users u ON u.id = c.created_by
          WHERE c.id = $1`,
        [id]
      );
      return toCase(rows[0]);
    },

    async updateStatus(id, status) {
      await db.query(`UPDATE cases SET status = $2 WHERE id = $1`, [id, status]);
      return this.findById(id);
    },
  };
}
