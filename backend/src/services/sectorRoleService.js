export const DEFAULT_JUDICIAL_ORG_ID = "00000000-0000-4000-8000-000000000001";
export const DEFAULT_ENTERPRISE_ORG_ID = "00000000-0000-4000-8000-000000000002";

export const SECTOR_MODES = ["JUDICIAL_LAW_ENFORCEMENT", "ENTERPRISE_PRIVATE"];

export const SECTOR_SUBTYPES = [
  "POLICE_GENDARMERIE",
  "JUDICIARY_MAGISTRACY",
  "ANTIC_CIRT",
  "BANKING_FINTECH",
  "TELECOM_ISP",
  "CORPORATE_SOC",
  "LAW_FIRM",
];

export const CASE_SCOPES = [
  "CRIMINAL_JUDICIAL",
  "DATA_BREACH",
  "FINANCIAL_MOMO_FRAUD",
  "INTERNAL_CIVIL_HR",
  "REGULATORY_REQUISITION",
];

const CANONICAL_TO_DB_ROLE = {
  ADMIN: "ADMIN",
  ACQUIRER: "INVESTIGATOR",
  INVESTIGATOR: "INVESTIGATOR",
  ANALYST: "ANALYST",
  REVIEWER: "AUDITOR",
  AUDITOR: "AUDITOR",
};

const DB_TO_CANONICAL_ROLE = {
  ADMIN: "ADMIN",
  INVESTIGATOR: "ACQUIRER",
  ANALYST: "ANALYST",
  AUDITOR: "REVIEWER",
};

const ROLE_LABELS = {
  JUDICIAL_LAW_ENFORCEMENT: {
    ADMIN: {
      en: "Commissaire / Vault Admin",
      fr: "Commissaire / Administrateur Coffre",
    },
    ACQUIRER: {
      en: "Seizing Officer (OPJ)",
      fr: "Officier de Police Judiciaire (OPJ)",
    },
    ANALYST: {
      en: "Forensic Analyst",
      fr: "Expert Judiciaire / Analyste",
    },
    REVIEWER: {
      en: "Procureur / Examining Magistrate",
      fr: "Procureur / Juge d'Instruction",
    },
  },
  ENTERPRISE_PRIVATE: {
    ADMIN: {
      en: "CISO / Workspace Admin",
      fr: "RSSI / Administrateur Espace",
    },
    ACQUIRER: {
      en: "Incident Responder / IT Custodian",
      fr: "Responsable d'Incident / Dépositaire IT",
    },
    ANALYST: {
      en: "DFIR Analyst / Internal Auditor",
      fr: "Analyste DFIR / Auditeur Interne",
    },
    REVIEWER: {
      en: "General Counsel / Compliance Officer",
      fr: "Directeur Juridique / Conformité",
    },
  },
};

/**
 * Normalizes either canonical role names (`ACQUIRER`, `REVIEWER`, `ANALYST`, `ADMIN`)
 * or legacy DB role names (`INVESTIGATOR`, `AUDITOR`, `ANALYST`, `ADMIN`) to the DB enum.
 */
export function normalizeToDbRole(inputRole) {
  if (typeof inputRole !== "string") return null;
  return CANONICAL_TO_DB_ROLE[inputRole.trim().toUpperCase()] || null;
}

export function toCanonicalRole(dbRole) {
  return DB_TO_CANONICAL_ROLE[dbRole] || dbRole;
}

export function getRoleLabels(dbOrCanonicalRole, sectorMode = "JUDICIAL_LAW_ENFORCEMENT") {
  const canonical = toCanonicalRole(CANONICAL_TO_DB_ROLE[dbOrCanonicalRole] || dbOrCanonicalRole);
  const modeKey =
    sectorMode === "ENTERPRISE_PRIVATE"
      ? "ENTERPRISE_PRIVATE"
      : "JUDICIAL_LAW_ENFORCEMENT";
  return (
    ROLE_LABELS[modeKey]?.[canonical] || {
      en: String(dbOrCanonicalRole),
      fr: String(dbOrCanonicalRole),
    }
  );
}

export function enrichUserSectorFields(rowOrUser) {
  if (!rowOrUser) return null;
  const sectorMode = rowOrUser.sectorMode || "JUDICIAL_LAW_ENFORCEMENT";
  const canonicalRole = toCanonicalRole(rowOrUser.role);
  return {
    ...rowOrUser,
    organizationId: rowOrUser.organizationId || DEFAULT_JUDICIAL_ORG_ID,
    sectorMode,
    sectorSubtype: rowOrUser.sectorSubtype || "POLICE_GENDARMERIE",
    organizationName:
      rowOrUser.organizationName ||
      "Cameroon Judicial Cybercrime Division (DGSN / PJ)",
    canonicalRole,
    roleLabels: getRoleLabels(rowOrUser.role, sectorMode),
  };
}
