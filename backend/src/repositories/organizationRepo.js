import {
  DEFAULT_ENTERPRISE_ORG_ID,
  DEFAULT_JUDICIAL_ORG_ID,
} from "../services/sectorRoleService.js";

function toOrg(row) {
  if (!row) return null;
  return {
    id: row.id,
    slug: row.slug,
    name: row.name,
    sectorMode: row.sector_mode,
    sectorSubtype: row.sector_subtype,
    regNumber: row.reg_number ?? null,
    createdAt: row.created_at,
  };
}

export const SEEDED_ORGANIZATIONS = [
  {
    id: DEFAULT_JUDICIAL_ORG_ID,
    slug: "cameroon-judicial-cyber",
    name: "Cameroon Judicial Cybercrime Division (DGSN / PJ)",
    sectorMode: "JUDICIAL_LAW_ENFORCEMENT",
    sectorSubtype: "POLICE_GENDARMERIE",
    regNumber: "MINJUSTICE-DGSN-CM-001",
  },
  {
    id: DEFAULT_ENTERPRISE_ORG_ID,
    slug: "cameroon-fintech-bank-soc",
    name: "Union FinTech & Commercial Bank Cameroon — DFIR SOC",
    sectorMode: "ENTERPRISE_PRIVATE",
    sectorSubtype: "BANKING_FINTECH",
    regNumber: "COBAC-RCCM-CM-DLA-2026-B41",
  },
];

export function createOrganizationRepo(db) {
  return {
    async list({ sectorMode = null } = {}) {
      const { rows } = await db.query(
        `SELECT * FROM organizations
          WHERE ($1::sector_mode IS NULL OR sector_mode = $1)
          ORDER BY sector_mode ASC, name ASC`,
        [sectorMode]
      );
      return rows.map(toOrg);
    },

    async findById(id) {
      const { rows } = await db.query(
        `SELECT * FROM organizations WHERE id = $1`,
        [id]
      );
      return toOrg(rows[0]);
    },

    async findBySlug(slug) {
      const { rows } = await db.query(
        `SELECT * FROM organizations WHERE slug = $1`,
        [String(slug || "").toLowerCase()]
      );
      return toOrg(rows[0]);
    },

    async create({ slug, name, sectorMode, sectorSubtype, regNumber = null }) {
      const { rows } = await db.query(
        `INSERT INTO organizations (slug, name, sector_mode, sector_subtype, reg_number)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING *`,
        [slug.toLowerCase(), name, sectorMode, sectorSubtype, regNumber]
      );
      return toOrg(rows[0]);
    },
  };
}
