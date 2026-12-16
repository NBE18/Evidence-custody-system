import { DEFAULT_JUDICIAL_ORG_ID } from "../services/sectorRoleService.js";

const FIELDS = `
  c.id, c.organization_id, o.name AS organization_name, o.sector_mode, o.sector_subtype,
  c.case_number, c.title, c.description, c.case_scope, c.cited_articles, c.status,
  c.escalated_to_org_id, eo.name AS escalated_to_org_name, c.enterprise_frozen_at,
  c.created_by, u.full_name AS created_by_name, c.created_at
`;

function toCase(row) {
  if (!row) return null;
  let citedArticles = [];
  if (Array.isArray(row.cited_articles)) {
    citedArticles = row.cited_articles;
  } else if (typeof row.cited_articles === "string") {
    try {
      citedArticles = JSON.parse(row.cited_articles);
    } catch {
      citedArticles = [];
    }
  }
  return {
    id: row.id,
    organizationId: row.organization_id || DEFAULT_JUDICIAL_ORG_ID,
    organizationName: row.organization_name ?? null,
    sectorMode: row.sector_mode || "JUDICIAL_LAW_ENFORCEMENT",
    sectorSubtype: row.sector_subtype || "POLICE_GENDARMERIE",
    caseNumber: row.case_number,
    title: row.title,
    description: row.description,
    caseScope: row.case_scope || "CRIMINAL_JUDICIAL",
    citedArticles,
    status: row.status,
    escalatedToOrgId: row.escalated_to_org_id ?? null,
    escalatedToOrgName: row.escalated_to_org_name ?? null,
    enterpriseFrozenAt: row.enterprise_frozen_at
      ? Number(row.enterprise_frozen_at)
      : null,
    createdBy: row.created_by,
    createdByName: row.created_by_name,
    createdAt: row.created_at,
  };
}

export function createCaseRepo(db) {
  return {
    async create({
      title,
      description,
      caseScope = "CRIMINAL_JUDICIAL",
      citedArticles = [],
      createdBy,
      organizationId = DEFAULT_JUDICIAL_ORG_ID,
    }) {
      const serializedCitations = JSON.stringify(
        Array.isArray(citedArticles) ? citedArticles : []
      );
      const { rows } = await db.query(
        `INSERT INTO cases (
           organization_id, case_number, title, description, case_scope, cited_articles, created_by
         )
         VALUES (
           $1,
           'CASE-' || EXTRACT(YEAR FROM now())::int || '-' ||
             LPAD(nextval('case_number_seq')::text, 4, '0'),
           $2, $3, $4, $5::jsonb, $6
         )
         RETURNING id`,
        [
          organizationId || DEFAULT_JUDICIAL_ORG_ID,
          title,
          description ?? null,
          caseScope || "CRIMINAL_JUDICIAL",
          serializedCitations,
          createdBy,
        ]
      );
      return this.findById(rows[0].id);
    },

    async list({ status, organizationId = null } = {}) {
      const { rows } = await db.query(
        `SELECT ${FIELDS}
           FROM cases c
           JOIN users u ON u.id = c.created_by
           LEFT JOIN organizations o ON o.id = c.organization_id
           LEFT JOIN organizations eo ON eo.id = c.escalated_to_org_id
          WHERE ($1::case_status IS NULL OR c.status = $1)
            AND ($2::uuid IS NULL OR c.organization_id = $2 OR c.escalated_to_org_id = $2)
          ORDER BY c.created_at DESC`,
        [status ?? null, organizationId]
      );
      return rows.map(toCase);
    },

    async findById(id, { organizationId = null } = {}) {
      const { rows } = await db.query(
        `SELECT ${FIELDS}
           FROM cases c
           JOIN users u ON u.id = c.created_by
           LEFT JOIN organizations o ON o.id = c.organization_id
           LEFT JOIN organizations eo ON eo.id = c.escalated_to_org_id
          WHERE c.id = $1
            AND ($2::uuid IS NULL OR c.organization_id = $2 OR c.escalated_to_org_id = $2)`,
        [id, organizationId]
      );
      return toCase(rows[0]);
    },

    async updateStatus(id, status, { organizationId = null } = {}) {
      const found = await this.findById(id, { organizationId });
      if (!found) return null;
      await db.query(`UPDATE cases SET status = $2 WHERE id = $1`, [id, status]);
      return this.findById(id);
    },
  };
}
