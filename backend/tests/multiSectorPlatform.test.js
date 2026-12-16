import test from "node:test";
import assert from "node:assert/strict";
import fs from "fs";
import os from "os";
import path from "path";
import bcrypt from "bcryptjs";
import request from "supertest";
import { createApp } from "../src/app.js";
import { createEmbeddedPostgres } from "../src/db/pool.js";
import { createOrganizationRepo } from "../src/repositories/organizationRepo.js";
import { createEscalationRepo } from "../src/repositories/escalationRepo.js";
import { createUserRepo } from "../src/repositories/userRepo.js";
import { createCaseRepo } from "../src/repositories/caseRepo.js";
import { createEvidenceRepo } from "../src/repositories/evidenceRepo.js";
import { createHandoverRepo } from "../src/repositories/handoverRepo.js";
import { createTsaRepo } from "../src/repositories/tsaRepo.js";
import { createAccessAuditRepo } from "../src/repositories/accessAuditRepo.js";
import { createSecurityOpsRepo } from "../src/repositories/securityOpsRepo.js";
import {
  DEFAULT_ENTERPRISE_ORG_ID,
  DEFAULT_JUDICIAL_ORG_ID,
} from "../src/services/sectorRoleService.js";

const JWT_SECRET = "multi-sector-cameroon-platform-jwt-secret-2026";
const FILE_KEY = "d".repeat(64);
const HMAC_KEY = "multi-sector-cameroon-platform-hmac-secret-2026";

let pool;
let app;
let storageDir;
let userRepo;
let organizationRepo;
let telecomOrg;

const tokens = {};
const users = {};

function unlockAllFiles(dir) {
  if (!dir || !fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) unlockAllFiles(full);
    else {
      try {
        fs.chmodSync(full, 0o600);
      } catch {
        // ignore
      }
    }
  }
}

function collectBinary(res, cb) {
  const chunks = [];
  res.on("data", (c) => chunks.push(c));
  res.on("end", () => cb(null, Buffer.concat(chunks)));
}

test.before(async () => {
  process.env.TSA_OFFLINE_ONLY = "true";
  storageDir = fs.mkdtempSync(path.join(os.tmpdir(), "deccs-multisector-"));
  pool = await createEmbeddedPostgres();

  organizationRepo = createOrganizationRepo(pool);
  const escalationRepo = createEscalationRepo(pool);
  userRepo = createUserRepo(pool, { masterKey: FILE_KEY });
  const caseRepo = createCaseRepo(pool);
  const evidenceRepo = createEvidenceRepo(pool);
  const handoverRepo = createHandoverRepo(pool);
  const tsaRepo = createTsaRepo(pool);
  const accessAuditRepo = createAccessAuditRepo(pool);
  const securityOpsRepo = createSecurityOpsRepo(pool);

  app = createApp({
    organizationRepo,
    escalationRepo,
    userRepo,
    caseRepo,
    evidenceRepo,
    handoverRepo,
    tsaRepo,
    accessAuditRepo,
    securityOpsRepo,
    adminPool: pool,
    storageDir,
    fileEncryptionKey: FILE_KEY,
    chainHmacKey: HMAC_KEY,
    jwtSecret: JWT_SECRET,
  });

  const pwHash = await bcrypt.hash("MultiSector2026!", 10);

  // 1. Judicial Law Enforcement Cyber Unit officers
  for (const [key, role, name] of [
    ["JUD_ADMIN", "ADMIN", "Commissaire Judicial Admin"],
    ["JUD_OPJ", "ACQUIRER", "Inspector Njume OPJ"],
    ["JUD_MAGISTRATE", "REVIEWER", "Procureur Mbah"],
  ]) {
    const email = `${key.toLowerCase()}@judicial.cm`;
    users[key] = await userRepo.create({
      organizationId: DEFAULT_JUDICIAL_ORG_ID,
      fullName: name,
      email,
      passwordHash: pwHash,
      role,
    });
    const login = await request(app)
      .post("/api/auth/login")
      .send({ email, password: "MultiSector2026!" });
    assert.equal(login.status, 200);
    tokens[key] = login.body.token;
    users[key] = login.body.user;
  }

  // 2. Enterprise Bank / FinTech SOC custodians & General Counsel
  for (const [key, role, name] of [
    ["BANK_CISO", "ADMIN", "CISO UnionBank FinTech"],
    ["BANK_CUSTODIAN", "ACQUIRER", "SOC Lead Etonde"],
    ["BANK_DFIR", "ANALYST", "DFIR Analyst Tchoumi"],
    ["BANK_COUNSEL", "REVIEWER", "Me. Fokou General Counsel"],
  ]) {
    const email = `${key.toLowerCase()}@unionbank.cm`;
    users[key] = await userRepo.create({
      organizationId: DEFAULT_ENTERPRISE_ORG_ID,
      fullName: name,
      email,
      passwordHash: pwHash,
      role,
    });
    const login = await request(app)
      .post("/api/auth/login")
      .send({ email, password: "MultiSector2026!" });
    assert.equal(login.status, 200);
    tokens[key] = login.body.token;
    users[key] = login.body.user;
  }

  // 3. Create a separate Telecom / ISP Enterprise Tenant via Admin API to test cross-enterprise isolation
  const orgCreate = await request(app)
    .post("/api/organizations")
    .set("Authorization", `Bearer ${tokens.JUD_ADMIN}`)
    .send({
      slug: "camtel-soc-cm",
      name: "Cameroon Telecom ISP Security Operations",
      sectorMode: "ENTERPRISE_PRIVATE",
      sectorSubtype: "TELECOM_ISP",
    });
  assert.equal(orgCreate.status, 201);
  telecomOrg = orgCreate.body.organization;

  await userRepo.create({
    organizationId: telecomOrg.id,
    fullName: "Telecom SOC Custodian",
    email: "soc@camtel-test.cm",
    passwordHash: pwHash,
    role: "ACQUIRER",
  });
  const telLogin = await request(app)
    .post("/api/auth/login")
    .send({ email: "soc@camtel-test.cm", password: "MultiSector2026!" });
  assert.equal(telLogin.status, 200);
  tokens.TEL_CUSTODIAN = telLogin.body.token;
  users.TEL_CUSTODIAN = telLogin.body.user;
});

test.after(async () => {
  if (pool) await pool.end();
  unlockAllFiles(storageDir);
  if (storageDir && fs.existsSync(storageDir)) {
    fs.rmSync(storageDir, { recursive: true, force: true });
  }
});

const as = (key) => ({ Authorization: `Bearer ${tokens[key]}` });

test("1. Multi-Tenant Organizations & Context-Aware Bilingual Role Mapping (EN/FR)", async () => {
  const orgsRes = await request(app).get("/api/organizations");
  assert.equal(orgsRes.status, 200);
  assert.ok(orgsRes.body.organizations.length >= 3);

  // Verify Judicial OPJ vs Enterprise Custodian & General Counsel EN/FR role labels
  assert.equal(users.JUD_OPJ.sectorMode, "JUDICIAL_LAW_ENFORCEMENT");
  assert.equal(users.JUD_OPJ.canonicalRole, "ACQUIRER");
  assert.equal(users.JUD_OPJ.roleLabels.en, "Seizing Officer (OPJ)");
  assert.equal(
    users.JUD_OPJ.roleLabels.fr,
    "Officier de Police Judiciaire (OPJ)"
  );

  assert.equal(users.BANK_CUSTODIAN.sectorMode, "ENTERPRISE_PRIVATE");
  assert.equal(users.BANK_CUSTODIAN.sectorSubtype, "BANKING_FINTECH");
  assert.equal(users.BANK_CUSTODIAN.canonicalRole, "ACQUIRER");
  assert.equal(
    users.BANK_CUSTODIAN.roleLabels.en,
    "Incident Responder / IT Custodian"
  );
  assert.equal(
    users.BANK_CUSTODIAN.roleLabels.fr,
    "Responsable d'Incident / Dépositaire IT"
  );

  assert.equal(users.BANK_COUNSEL.canonicalRole, "REVIEWER");
  assert.equal(
    users.BANK_COUNSEL.roleLabels.en,
    "General Counsel / Compliance Officer"
  );
  assert.equal(
    users.BANK_COUNSEL.roleLabels.fr,
    "Directeur Juridique / Conformité"
  );
});

test("2. Strict Multi-Tenant Isolation Across Cases, Exhibits, Handovers & User Directories", async () => {
  // Bank SOC creates an internal investigation case & seals an exhibit
  const bankCase = await request(app)
    .post("/api/cases")
    .set(as("BANK_CUSTODIAN"))
    .send({
      title: "Core Banking API Credential Stuffing Investigation",
      caseScope: "FINANCIAL_MOMO_FRAUD",
      description: "Internal SOC preservation of suspicious ISO-8583 settlement logs.",
    });
  assert.equal(bankCase.status, 201);
  assert.equal(bankCase.body.case.caseScope, "FINANCIAL_MOMO_FRAUD");

  const bankIntake = await request(app)
    .post("/api/evidence")
    .set(as("BANK_CUSTODIAN"))
    .field("caseId", bankCase.body.case.id)
    .field("description", "Encrypted MoMo API settlement gateway journal")
    .field("collectionPlace", "UnionBank Data Center, Douala")
    .field("collectionMethod", "ISO/IEC 27037 Read-Only Log Export")
    .field("sealNumber", "SEAL-ENT-2026-UB01")
    .attach("file", Buffer.from("momo-tx-99182,amount=4500000,XAF,flagged\n"), "momo_settlement.log");
  assert.equal(bankIntake.status, 201);
  const bankEv = bankIntake.body.evidence;

  // Telecom SOC & Judicial Police MUST NOT see Bank's un-escalated case or exhibit
  const telCases = await request(app).get("/api/cases").set(as("TEL_CUSTODIAN"));
  assert.equal(telCases.body.cases.length, 0);

  const judCases = await request(app).get("/api/cases").set(as("JUD_OPJ"));
  assert.ok(!judCases.body.cases.some((c) => c.id === bankCase.body.case.id));

  const telPeekEv = await request(app)
    .get(`/api/evidence/${bankEv.id}`)
    .set(as("TEL_CUSTODIAN"));
  assert.equal(telPeekEv.status, 404);

  const judPeekEv = await request(app)
    .get(`/api/evidence/${bankEv.id}`)
    .set(as("JUD_OPJ"));
  assert.equal(judPeekEv.status, 404);

  // Admin user lists are strictly tenant-scoped
  const bankUsers = await request(app).get("/api/users").set(as("BANK_CISO"));
  assert.equal(bankUsers.status, 200);
  assert.ok(
    bankUsers.body.users.every((u) => u.organizationId === DEFAULT_ENTERPRISE_ORG_ID),
    "Bank CISO must only see users belonging to UnionBank workspace"
  );
});

test("3. Sector-Specific Statutory & Regulatory Alert Engine (COBAC/ANIF, Law 2024/017, ART & Internal Legal Hold)", async () => {
  // A) Enterprise BANKING_FINTECH Financial Fraud -> COBAC / ANIF + Risk Committee
  const finInc = await request(app)
    .post("/api/security/incidents")
    .set(as("BANK_CUSTODIAN"))
    .send({
      title: "Unauthorized Mobile Money Settlement Reversal Batch",
      severity: "HIGH",
      category: "FINANCIAL_MOMO_FRAUD",
      caseScope: "FINANCIAL_MOMO_FRAUD",
      description: "Detected anomalous settlement API batch impacting customer wallets.",
    });
  assert.equal(finInc.status, 201);
  assert.equal(finInc.body.incident.reportable, true);
  assert.ok(
    finInc.body.incident.reportingBodies.some((b) => b.includes("COBAC / ANIF")),
    "Banking fraud incident must flag COBAC / ANIF regulatory readiness"
  );

  // B) Enterprise Personal Data Breach -> Law No. 2024/017 Data Protection Authority + ANTIC CIRT
  const piiInc = await request(app)
    .post("/api/security/incidents")
    .set(as("BANK_CUSTODIAN"))
    .send({
      title: "Unauthorized Customer KYC Export Attempt",
      severity: "CRITICAL",
      category: "PERSONAL_DATA_BREACH",
      caseScope: "DATA_BREACH",
      description: "Anomalous query against encrypted KYC archive quarantined by SOC.",
    });
  assert.equal(piiInc.status, 201);
  assert.equal(piiInc.body.incident.reportable, true);
  assert.ok(
    piiInc.body.incident.reportingBodies.some((b) => b.includes("Law No. 2024/017"))
  );
  assert.ok(
    piiInc.body.incident.reportingBodies.some((b) => b.includes("ANTIC National CIRT"))
  );

  // C) Enterprise Internal Civil / HR / Contract Dispute -> Internal General Counsel Legal Hold ONLY
  const hrInc = await request(app)
    .post("/api/security/incidents")
    .set(as("BANK_CUSTODIAN"))
    .send({
      title: "Internal Vendor SLA Dispute Log Preservation",
      severity: "MEDIUM",
      category: "INTERNAL_CIVIL_HR",
      caseScope: "INTERNAL_CIVIL_HR",
      description: "Preserving email and proxy logs under civil litigation hold.",
    });
  assert.equal(hrInc.status, 201);
  assert.equal(
    hrInc.body.incident.reportable,
    false,
    "Internal civil/HR dispute must NOT trigger premature external criminal alerts"
  );
  assert.ok(
    hrInc.body.incident.reportingBodies.some((b) =>
      b.includes("Internal General Counsel Legal Hold")
    )
  );

  // D) Telecom / ISP Enterprise -> ART (Law No. 2010/013) + ANTIC
  const telInc = await request(app)
    .post("/api/security/incidents")
    .set(as("TEL_CUSTODIAN"))
    .send({
      title: "SS7 Signalling Trunk Anomaly",
      severity: "HIGH",
      category: "CHAIN_OR_VAULT_BREACH",
      description: "Captured SS7 pcap for regulatory preservation.",
    });
  assert.equal(telInc.status, 201);
  assert.ok(
    telInc.body.incident.reportingBodies.some((b) => b.includes("ART"))
  );

  // E) Judicial Mode -> Procureur de la République (2005 CPC) + ANTIC
  const judInc = await request(app)
    .post("/api/security/incidents")
    .set(as("JUD_OPJ"))
    .send({
      title: "Physical Seal Tampering Attempt on Seized Disk",
      severity: "CRITICAL",
      category: "CHAIN_OR_VAULT_BREACH",
      description: "Detected discrepancy on physical scellé envelope during vault audit.",
    });
  assert.equal(judInc.status, 201);
  assert.equal(judInc.body.incident.reportable, true);
  assert.ok(
    judInc.body.incident.reportingBodies.some((b) =>
      b.includes("Procureur de la République")
    )
  );

  // Confirm Telecom SOC cannot see Bank SOC's incidents
  const telList = await request(app)
    .get("/api/security/incidents")
    .set(as("TEL_CUSTODIAN"));
  assert.equal(telList.body.incidents.length, 1);
});

test("4. Enterprise-to-Law-Enforcement Escalation Bridge & Dual-Mode Bilingual Exports (.zip)", async () => {
  // 1) Create an Enterprise fraud case & exhibit, plus a Judicial case & exhibit
  const entCase = await request(app)
    .post("/api/cases")
    .set(as("BANK_CUSTODIAN"))
    .send({
      title: "SIM-Swap Mobile Money Syndicate Referral",
      caseScope: "FINANCIAL_MOMO_FRAUD",
      description: "Pre-seizure forensic capture of fraudulent wallet cash-out session.",
    });
  const entEvRes = await request(app)
    .post("/api/evidence")
    .set(as("BANK_CUSTODIAN"))
    .field("caseId", entCase.body.case.id)
    .field("description", "Signed JSON audit dump of SIM-swap wallet drain")
    .field("collectionPlace", "UnionBank SOC, Akwa Douala")
    .field("collectionMethod", "ISO/IEC 27037 Cryptographic Log Seal")
    .attach(
      "file",
      Buffer.from(JSON.stringify({ txId: "MOMO-2026-88412", amountXaf: 9200000 })),
      "sim_swap_capture.json"
    );
  assert.equal(entEvRes.status, 201);
  const entEv = entEvRes.body.evidence;

  // 2) Export Corporate Evidentiary & Compliance Package (.zip) BEFORE escalation
  const corpZip = await request(app)
    .get(`/api/evidence/${entEv.id}/court-package.zip?includeEscalationAnnex=true`)
    .set(as("BANK_COUNSEL"))
    .buffer(true)
    .parse(collectBinary);
  assert.equal(corpZip.status, 200);
  assert.match(
    corpZip.headers["content-disposition"],
    new RegExp(`CorporatePackage_${entEv.id}\\.zip`)
  );
  assert.equal(corpZip.body[0], 0x50);
  assert.equal(corpZip.body[1], 0x4b);
  assert.equal(corpZip.body[2], 0x03);
  assert.equal(corpZip.body[3], 0x04);
  const corpAscii = corpZip.body.toString("latin1");
  assert.ok(corpAscii.includes("manifest.json"));
  assert.ok(
    corpAscii.includes(`Corporate_Preservation_Certificate_${entEv.id}.pdf`),
    "Enterprise export must include Bilingual Digital Preservation Certificate PDF"
  );
  assert.ok(corpAscii.includes("exhibit/sim_swap_capture.json"));

  // 3) Step 1 of Judicial Escalation: Enterprise Custodian initiates & signs with Ed25519
  const escInit = await request(app)
    .post(`/api/evidence/${entEv.id}/escalate-judicial`)
    .set(as("BANK_CUSTODIAN"))
    .send({
      targetOrgId: DEFAULT_JUDICIAL_ORG_ID,
      requisitionRef: "Plainte Parquet TGI Douala #2026/884-CYBER",
      summaryNotes:
        "Corporate DFIR chain preserved under ISO/IEC 27037 and Law No. 2010/012 from initial SOC capture; referred for criminal prosecution.",
    });
  assert.equal(escInit.status, 201);
  assert.equal(escInit.body.escalation.status, "PENDING_COUNSEL_SIGNOFF");
  assert.ok(
    escInit.body.escalation.custodianSignature,
    "Enterprise Custodian Ed25519 signature must be recorded"
  );

  // Receiving Judicial Police STILL cannot see exhibit before General Counsel countersigns
  const prematureJud = await request(app)
    .get(`/api/evidence/${entEv.id}`)
    .set(as("JUD_OPJ"));
  assert.equal(prematureJud.status, 404);

  // 4) Step 2 of Judicial Escalation: General Counsel (`REVIEWER`) countersigns with Ed25519
  const escFinal = await request(app)
    .post(`/api/evidence/${entEv.id}/escalate-judicial/countersign`)
    .set(as("BANK_COUNSEL"));
  assert.equal(escFinal.status, 200);
  assert.equal(escFinal.body.escalated, true);
  assert.equal(escFinal.body.escalation.status, "ESCALATED");
  assert.ok(
    escFinal.body.escalation.counselSignature,
    "General Counsel Ed25519 signature must be recorded"
  );
  assert.equal(escFinal.body.logEntry.action, "JUDICIAL_ESCALATION");
  assert.ok(escFinal.body.evidence.enterpriseFrozenAt);

  // 5) Enterprise pre-escalation custody timeline is now LOCKED against corporate mutations
  const postFreezeMutate = await request(app)
    .post(`/api/evidence/${entEv.id}/analyze`)
    .set(as("BANK_CUSTODIAN"))
    .send({ tool: "Manual Post-Freeze Edit", findings: "Should be blocked" });
  assert.equal(postFreezeMutate.status, 409);

  // 6) Receiving Law Enforcement Cyber Unit (`JUD_OPJ`) can now inspect, verify (all 4 layers pass!),
  //    and download the Law Enforcement Handover & Transfer Dossier (.zip)
  const judInspect = await request(app)
    .get(`/api/evidence/${entEv.id}`)
    .set(as("JUD_OPJ"));
  assert.equal(judInspect.status, 200);

  const judVerify = await request(app)
    .post(`/api/evidence/${entEv.id}/verify`)
    .set(as("JUD_OPJ"))
    .send({ recordInLog: false });
  assert.equal(judVerify.status, 200);
  assert.equal(judVerify.body.verification.overallValid, true);
  assert.equal(judVerify.body.verification.layers.signatures.valid, true);

  const leDossier = await request(app)
    .get(`/api/evidence/${entEv.id}/law-enforcement-dossier.zip`)
    .set(as("JUD_OPJ"))
    .buffer(true)
    .parse(collectBinary);
  assert.equal(leDossier.status, 200);
  assert.match(
    leDossier.headers["content-disposition"],
    new RegExp(`LawEnforcementHandover_${entEv.id}\\.zip`)
  );
  assert.equal(leDossier.body[0], 0x50);
  assert.equal(leDossier.body[1], 0x4b);
  const leAscii = leDossier.body.toString("latin1");
  assert.ok(leAscii.includes(`Law_Enforcement_Handover_Dossier_${entEv.id}.pdf`));
  assert.ok(leAscii.includes("manifest.json"));
  assert.ok(leAscii.includes("exhibit/sim_swap_capture.json"));

  // Uninvolved Telecom SOC STILL cannot access the escalated exhibit (404)
  const telAfterEsc = await request(app)
    .get(`/api/evidence/${entEv.id}`)
    .set(as("TEL_CUSTODIAN"));
  assert.equal(telAfterEsc.status, 404);

  // 7) Verify Judicial Mode still generates the standard Court Package (.zip) with Bilingual Court Report
  const judCase = await request(app)
    .post("/api/cases")
    .set(as("JUD_OPJ"))
    .send({
      title: "Judicial Cyber Intrusion Seizure",
      description: "Judicial seizure under 2005 CPC & Law No. 2010/012.",
    });
  const judEvRes = await request(app)
    .post("/api/evidence")
    .set(as("JUD_OPJ"))
    .field("caseId", judCase.body.case.id)
    .field("description", "Seized server auth.log")
    .field("collectionPlace", "Yaounde Bastos")
    .field("collectionMethod", "Hardware write-blocker")
    .attach("file", Buffer.from("sshd[412]: Failed password for root\n"), "auth.log");
  const judEv = judEvRes.body.evidence;

  const judZip = await request(app)
    .get(`/api/evidence/${judEv.id}/court-package.zip`)
    .set(as("JUD_MAGISTRATE"))
    .buffer(true)
    .parse(collectBinary);
  assert.equal(judZip.status, 200);
  assert.match(
    judZip.headers["content-disposition"],
    new RegExp(`CourtPackage_${judEv.id}\\.zip`)
  );
  assert.equal(judZip.body[0], 0x50);
  assert.equal(judZip.body[1], 0x4b);
  const judAscii = judZip.body.toString("latin1");
  assert.ok(judAscii.includes(`Bilingual_Court_Report_${judEv.id}.pdf`));
  assert.ok(judAscii.includes("manifest.json"));
  assert.ok(judAscii.includes("exhibit/auth.log"));
});
