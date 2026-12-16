// Seeds multi-sector Cameroon workspaces:
//  1) Judicial / Law Enforcement Cybercrime Unit (DGSN / PJ)
//  2) Private Sector Enterprise (Union FinTech & Commercial Bank Cameroon — DFIR SOC)
import fs from "fs";
import path from "path";
import { Readable } from "stream";
import { loadConfig } from "../src/config.js";
import { createPool } from "../src/db/pool.js";
import { createUserRepo } from "../src/repositories/userRepo.js";
import { createCaseRepo } from "../src/repositories/caseRepo.js";
import { createEvidenceRepo } from "../src/repositories/evidenceRepo.js";
import { hashPassword } from "../src/services/passwords.js";
import {
  createVaultReplica,
  sealEvidenceStream,
} from "../src/services/encryptedStorage.js";
import { signAsOfficer } from "../src/services/ed25519Service.js";
import {
  DEFAULT_ENTERPRISE_ORG_ID,
  DEFAULT_JUDICIAL_ORG_ID,
} from "../src/services/sectorRoleService.js";

const config = loadConfig();
const pool = await createPool(config.databaseUrl);

const JUDICIAL_ACCOUNTS = [
  {
    fullName: "Commissaire Admin",
    email: "admin@cyber.cm",
    role: "ADMIN",
    organizationId: DEFAULT_JUDICIAL_ORG_ID,
    accreditationRef: "OPJ-DGSN-2026-001",
  },
  {
    fullName: "Inspector Njume Brian",
    email: "investigator@cyber.cm",
    role: "INVESTIGATOR",
    organizationId: DEFAULT_JUDICIAL_ORG_ID,
    accreditationRef: "OPJ-DGSN-2026-014",
  },
  {
    fullName: "Forensic Analyst Ndifor",
    email: "analyst@cyber.cm",
    role: "ANALYST",
    organizationId: DEFAULT_JUDICIAL_ORG_ID,
    accreditationRef: "EXPERT-CA-2026-022",
  },
  {
    fullName: "Procureur / Magistrate Mbah",
    email: "auditor@cyber.cm",
    role: "AUDITOR",
    organizationId: DEFAULT_JUDICIAL_ORG_ID,
  },
];

const ENTERPRISE_ACCOUNTS = [
  {
    fullName: "CISO / RSSI Tchoua",
    email: "ciso@unionbank.cm",
    role: "ADMIN",
    organizationId: DEFAULT_ENTERPRISE_ORG_ID,
    accreditationRef: "ISO27037-SOC-LEAD-01",
  },
  {
    fullName: "SOC Responder Epie",
    email: "responder@unionbank.cm",
    role: "INVESTIGATOR",
    organizationId: DEFAULT_ENTERPRISE_ORG_ID,
    accreditationRef: "DFIR-CUSTODIAN-2026-08",
  },
  {
    fullName: "DFIR Analyst Nkeng",
    email: "dfir@unionbank.cm",
    role: "ANALYST",
    organizationId: DEFAULT_ENTERPRISE_ORG_ID,
    accreditationRef: "DFIR-AUDITOR-2026-19",
  },
  {
    fullName: "General Counsel Ngono",
    email: "counsel@unionbank.cm",
    role: "AUDITOR",
    organizationId: DEFAULT_ENTERPRISE_ORG_ID,
  },
];

const DEMO_PASSWORD = "CyberDefense2026!";

try {
  const userRepo = createUserRepo(pool, { masterKey: config.fileEncryptionKey });
  const caseRepo = createCaseRepo(pool);
  const evidenceRepo = createEvidenceRepo(pool);
  const passwordHash = await hashPassword(DEMO_PASSWORD);
  const signFn = (uid, hash) =>
    signAsOfficer(userRepo, uid, hash, config.fileEncryptionKey);
  const oneYearFromNow = Date.now() + 365 * 24 * 3600_000;

  const judicialByRole = {};
  for (const acct of JUDICIAL_ACCOUNTS) {
    let existing = await userRepo.findByEmailWithPassword(acct.email);
    if (!existing) {
      existing = await userRepo.create({
        ...acct,
        passwordHash,
        accreditationExpiresAt: acct.accreditationRef ? oneYearFromNow : null,
      });
      console.log(`Created Judicial ${acct.role}: ${acct.email}`);
    }
    judicialByRole[acct.role] = existing;
  }

  const enterpriseByRole = {};
  for (const acct of ENTERPRISE_ACCOUNTS) {
    let existing = await userRepo.findByEmailWithPassword(acct.email);
    if (!existing) {
      existing = await userRepo.create({
        ...acct,
        passwordHash,
        accreditationExpiresAt: acct.accreditationRef ? oneYearFromNow : null,
      });
      console.log(`Created Enterprise ${acct.role}: ${acct.email}`);
    }
    enterpriseByRole[acct.role] = existing;
  }

  fs.mkdirSync(config.storageDir, { recursive: true });

  // Seed Judicial Law Enforcement Case if none exists for Judicial org
  const judCases = await caseRepo.list({ organizationId: DEFAULT_JUDICIAL_ORG_ID });
  if (judCases.length === 0) {
    const demoCase = await caseRepo.create({
      organizationId: DEFAULT_JUDICIAL_ORG_ID,
      title: "Mobile Money SIM-Swap & Phishing Ring — Douala / Buea",
      description:
        "Joint judicial cybercrime investigation under Law No. 2010/012 involving unauthorized SIM swaps and mobile wallet drains.",
      caseScope: "CRIMINAL_JUDICIAL",
      createdBy: judicialByRole.INVESTIGATOR.id,
    });

    const evId = await evidenceRepo.nextId();
    const relPath = `${evId}.enc`;
    const destPath = path.resolve(config.storageDir, relPath);
    const repRel = `.replicas/${evId}.replica.enc`;
    const repPath = path.resolve(config.storageDir, repRel);
    const sampleData = Buffer.from(
      "SQLITE3_FORENSIC_EXTRACTION::IMEI=354891029384712::SUSPECT_TRANSFERS=142::MOMO_TX_REF=CM-9928172\n"
    );

    const sealed = await sealEvidenceStream(
      Readable.from(sampleData),
      destPath,
      config.fileEncryptionKey
    );
    createVaultReplica(destPath, repPath);

    await evidenceRepo.createWithInitialLog({
      evidence: {
        id: evId,
        organizationId: DEFAULT_JUDICIAL_ORG_ID,
        caseId: demoCase.id,
        description: "Seized Samsung Galaxy A54 logical dump (WhatsApp + SMS + SIM logs)",
        originalFilename: "galaxy_a54_ufed_dump.bin",
        mimeType: "application/octet-stream",
        sizeBytes: sealed.sizeBytes,
        sha256: sealed.sha256,
        md5: sealed.md5,
        encryptedSha256: sealed.encryptedSha256,
        encryptionIv: sealed.encryptionIv,
        encryptionTag: sealed.encryptionTag,
        storagePath: relPath,
        replicaPath: repRel,
        sealNumber: "SCELLE-CM-2026-DLA1",
        deviceInfo: "Samsung SM-A546B | IMEI: 354891029384712",
        acquisitionNotes: "Acquired on Faraday bag isolation with hardware write-blocker",
        collectedBy: judicialByRole.INVESTIGATOR.id,
        collectedAt: Date.now() - 3600_000,
        collectionPlace: "Akwa Cyber Unit, Douala",
        collectionMethod: "ISO/IEC 27037 Logical Forensics Extraction",
      },
      hmacKey: config.chainHmacKey,
      signFn,
    });
    console.log(`Seeded Judicial case ${demoCase.caseNumber} (${evId})`);
  }

  // Seed Private Enterprise (FinTech / Commercial Bank SOC) Case if none exists
  const entCases = await caseRepo.list({ organizationId: DEFAULT_ENTERPRISE_ORG_ID });
  if (entCases.length === 0) {
    const bankCase = await caseRepo.create({
      organizationId: DEFAULT_ENTERPRISE_ORG_ID,
      title: "Core Banking API & Mobile Wallet Settlement Anomaly — Internal DFIR",
      description:
        "Corporate SOC incident investigation into unauthorized ISO-8583 settlement API calls and Mobile Money float discrepancies prior to COBAC/ANIF & judicial referral.",
      caseScope: "FINANCIAL_MOMO_FRAUD",
      createdBy: enterpriseByRole.INVESTIGATOR.id,
    });

    const evId = await evidenceRepo.nextId();
    const relPath = `${evId}.enc`;
    const destPath = path.resolve(config.storageDir, relPath);
    const repRel = `.replicas/${evId}.replica.enc`;
    const repPath = path.resolve(config.storageDir, repRel);
    const logData = Buffer.from(
      "2026-12-15T02:14:09Z [CRITICAL] CORE_SETTLEMENT_API src=197.159.22.104 MOMO_TX_REF=UBC-884120 amount_fcfa=14500000 status=UNAUTHORIZED_TOKEN\n"
    );

    const sealed = await sealEvidenceStream(
      Readable.from(logData),
      destPath,
      config.fileEncryptionKey
    );
    createVaultReplica(destPath, repPath);

    await evidenceRepo.createWithInitialLog({
      evidence: {
        id: evId,
        organizationId: DEFAULT_ENTERPRISE_ORG_ID,
        caseId: bankCase.id,
        description: "Production core banking settlement gateway syslog & API audit trail",
        originalFilename: "core_settlement_gateway.log",
        mimeType: "text/plain",
        sizeBytes: sealed.sizeBytes,
        sha256: sealed.sha256,
        md5: sealed.md5,
        encryptedSha256: sealed.encryptedSha256,
        encryptionIv: sealed.encryptionIv,
        encryptionTag: sealed.encryptionTag,
        storagePath: relPath,
        replicaPath: repRel,
        sealNumber: "SOC-SEAL-2026-UBC01",
        deviceInfo: "HSM-Backed Core Gateway Node prod-dla-gw02",
        acquisitionNotes: "Read-only SIEM snapshot preserved under ISO/IEC 27037",
        collectedBy: enterpriseByRole.INVESTIGATOR.id,
        collectedAt: Date.now() - 1800_000,
        collectionPlace: "Bonanjo SOC Datacenter, Douala",
        collectionMethod: "Cryptographically Signed Log Export",
      },
      hmacKey: config.chainHmacKey,
      signFn,
    });
    console.log(`Seeded Enterprise case ${bankCase.caseNumber} (${evId})`);
  }

  console.log(`\nMulti-sector demo accounts ready (password for all: ${DEMO_PASSWORD})`);
} finally {
  await pool.end();
}
