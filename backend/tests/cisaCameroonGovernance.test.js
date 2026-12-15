import test from "node:test";
import assert from "node:assert/strict";
import fs from "fs";
import os from "os";
import path from "path";
import bcrypt from "bcryptjs";
import request from "supertest";
import { createApp } from "../src/app.js";
import { createEmbeddedPostgres } from "../src/db/pool.js";
import { createUserRepo } from "../src/repositories/userRepo.js";
import { createCaseRepo } from "../src/repositories/caseRepo.js";
import { createEvidenceRepo } from "../src/repositories/evidenceRepo.js";
import { createHandoverRepo } from "../src/repositories/handoverRepo.js";
import { createTsaRepo } from "../src/repositories/tsaRepo.js";
import { createAccessAuditRepo } from "../src/repositories/accessAuditRepo.js";
import { createSecurityOpsRepo } from "../src/repositories/securityOpsRepo.js";

const JWT_SECRET = "cisa-cameroon-governance-jwt-secret-2026";
const FILE_KEY = "c".repeat(64);
const HMAC_KEY = "cisa-cameroon-governance-hmac-secret-2026";

let pool;
let app;
let storageDir;
let userRepo;
let evidenceRepo;
let tokens = {};
let users = {};
let openCase;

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

test.before(async () => {
  process.env.TSA_OFFLINE_ONLY = "true";
  storageDir = fs.mkdtempSync(path.join(os.tmpdir(), "deccs-cisa-cm-"));
  pool = await createEmbeddedPostgres();

  userRepo = createUserRepo(pool, { masterKey: FILE_KEY });
  const caseRepo = createCaseRepo(pool);
  evidenceRepo = createEvidenceRepo(pool);
  const handoverRepo = createHandoverRepo(pool);
  const tsaRepo = createTsaRepo(pool);
  const accessAuditRepo = createAccessAuditRepo(pool);
  const securityOpsRepo = createSecurityOpsRepo(pool);

  app = createApp({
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

  const pwHash = await bcrypt.hash("Governance2026!", 10);
  for (const role of ["ADMIN", "INVESTIGATOR", "ANALYST", "AUDITOR"]) {
    const email = `${role.toLowerCase()}@gov.cm`;
    const u = await userRepo.create({
      fullName: `Officer ${role}`,
      email,
      passwordHash: pwHash,
      role,
      accreditationRef: `OPJ-CM-2026-${role}`,
      accreditationExpiresAt: Date.now() + 90 * 24 * 3600_000,
    });
    users[role] = u;
    const login = await request(app)
      .post("/api/auth/login")
      .send({ email, password: "Governance2026!" });
    tokens[role] = login.body.token;
  }

  const cRes = await request(app)
    .post("/api/cases")
    .set("Authorization", `Bearer ${tokens.INVESTIGATOR}`)
    .send({
      title: "Critical Banking Switch Intrusion — Yaounde",
      description: "Investigation under Law No. 2010/012, 2005 CPC & Law No. 2024/017",
    });
  openCase = cRes.body.case;
});

test.after(async () => {
  if (pool) await pool.end();
  if (storageDir) {
    unlockAllFiles(storageDir);
    fs.rmSync(storageDir, { recursive: true, force: true });
  }
});

const as = (role) => ({ Authorization: `Bearer ${tokens[role]}` });

test("Identify: intake binds physical scellé serial, provisions read-only replica, and exposes Cameroon legal alignment matrix (excluding U.S. EO 14028)", async () => {
  const entRes = await request(app).get("/api/security/entities").set(as("AUDITOR"));
  assert.equal(entRes.status, 200);
  assert.ok(entRes.body.entities.some((e) => e.id === "ANTIC-CIRT"));
  assert.ok(entRes.body.entities.some((e) => e.id === "GREFFE-TGI"));
  const excludedRow = entRes.body.legalAlignmentMatrix.find((r) => r.included === false);
  assert.ok(excludedRow, "Matrix must explicitly document U.S.-specific exclusions under Cameroon law");
  assert.match(excludedRow.recommendation, /Executive Order 14028/);

  const intake = await request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Core switch firewall syslog export")
    .field("collectionPlace", "Yaounde Banking Datacenter")
    .field("collectionMethod", "ISO/IEC 27037 Write-Blocked Capture")
    .field("sealNumber", "SCELLE-CM-2026-0091")
    .attach("file", Buffer.from("2026-12-15T08:00:00Z ALERT SSH_BRUTEFORCE src=198.51.100.42\n"), "switch.log");

  assert.equal(intake.status, 201);
  assert.equal(intake.body.evidence.sealNumber, "SCELLE-CM-2026-0091");
  assert.ok(intake.body.evidence.replicaPath);

  const replicaFull = path.join(storageDir, intake.body.evidence.replicaPath);
  assert.equal(fs.existsSync(replicaFull), true, "Isolated recovery replica must exist on disk");
  assert.equal(fs.statSync(replicaFull).mode & 0o222, 0, "Replica file must be locked read-only (0444)");
});

test("Protect: expired officer OPJ/forensic accreditation blocks forensic scans and custody acceptance until renewed by Admin", async () => {
  const intake = await request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Analyst accreditation gate test exhibit")
    .field("collectionPlace", "Douala")
    .field("collectionMethod", "Logical export")
    .field("sealNumber", "SCELLE-CM-2026-0092")
    .attach("file", Buffer.from("EVENT_LOG_SAMPLE=1\n"), "sample.log");
  const ev = intake.body.evidence;

  // Expire Analyst's forensic accreditation
  const expiredRes = await request(app)
    .patch(`/api/users/${users.ANALYST.id}`)
    .set(as("ADMIN"))
    .send({
      accreditationRef: "OPJ-EXP-2024",
      accreditationExpiresAt: Date.now() - 86_400_000,
    });
  assert.equal(expiredRes.status, 200);

  // Transferring to an officer with expired accreditation is blocked (403)
  const blockedTransfer = await request(app)
    .post(`/api/evidence/${ev.id}/transfer`)
    .set(as("INVESTIGATOR"))
    .send({ toUserId: users.ANALYST.id, reason: "Attempt transfer to expired analyst" });
  assert.equal(blockedTransfer.status, 403);
  assert.match(blockedTransfer.body.error, /accreditation/i);

  // Executing Forensic Lab scan with expired accreditation is blocked (403)
  const blockedLab = await request(app)
    .post("/api/analysis/run")
    .set(as("ANALYST"))
    .send({ evidenceId: ev.id, toolId: "yara" });
  assert.equal(blockedLab.status, 403);

  // Admin renews Analyst accreditation -> transfer & analysis succeed again
  await request(app)
    .patch(`/api/users/${users.ANALYST.id}`)
    .set(as("ADMIN"))
    .send({
      accreditationRef: "OPJ-RENEWED-2026",
      accreditationExpiresAt: Date.now() + 365 * 86_400_000,
    });

  const okTransfer = await request(app)
    .post(`/api/evidence/${ev.id}/transfer`)
    .set(as("INVESTIGATOR"))
    .send({ toUserId: users.ANALYST.id, reason: "Transfer to renewed accredited analyst" });
  assert.equal(okTransfer.status, 200);
});

test("Detect, Respond & Recover: detects primary disk corruption, escalates to ANTIC/Procureur reportable incident, restores from verified replica, and enforces append-only incident_events", async () => {
  const rawText = "CRITICAL_EVIDENCE_BYTES::AUTHENTIC_GENESIS_CONTENT";
  const intake = await request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Primary storage corruption & replica recovery test")
    .field("collectionPlace", "Yaounde")
    .field("collectionMethod", "Forensic disk capture")
    .field("sealNumber", "SCELLE-CM-2026-0093")
    .attach("file", Buffer.from(rawText), "ledger_dump.bin");
  const ev = intake.body.evidence;

  // Simulate primary disk bit-rot / media corruption while replica & custody chain remain intact
  const primaryPath = path.join(storageDir, ev.storagePath);
  fs.chmodSync(primaryPath, 0o600);
  const corrupted = fs.readFileSync(primaryPath);
  corrupted[0] ^= 0xff;
  fs.writeFileSync(primaryPath, corrupted);

  // Detect: continuous monitoring sweep raises CRITICAL CHAIN_OR_VAULT_BREACH alert
  const sweep = await request(app).post("/api/security/sweep").set(as("AUDITOR"));
  assert.equal(sweep.status, 200);
  const breachAlert = sweep.body.alerts.find(
    (a) => a.evidenceId === ev.id && a.severity === "CRITICAL"
  );
  assert.ok(breachAlert, "Monitoring sweep must raise CRITICAL alert for corrupted primary exhibit");

  // Respond: escalate alert to formal incident -> verify statutory Cameroon reporting bodies
  const esc = await request(app)
    .post(`/api/security/alerts/${breachAlert.id}/escalate`)
    .set(as("ADMIN"))
    .send({ notes: "Initiating verified replica recovery SOP" });
  assert.equal(esc.status, 201);
  const incident = esc.body.incident;
  assert.match(incident.incidentCode, /^INC-\d{4}-\d{4}$/);
  assert.equal(incident.reportable, true);
  assert.ok(incident.reportingBodies.some((b) => /Procureur/i.test(b)));
  assert.ok(incident.reportingBodies.some((b) => /ANTIC/i.test(b)));

  // Verify PostgreSQL append-only trigger blocks tampering on incident_events
  await assert.rejects(
    pool.query("DELETE FROM incident_events WHERE incident_id = $1", [incident.id]),
    /incident_events is append-only/
  );

  // Recover: Admin restores primary vault file from isolated read-only replica
  const rec = await request(app)
    .post(`/api/evidence/${ev.id}/recover-replica`)
    .set(as("ADMIN"))
    .send({ reason: "Primary disk sector corruption restored from verified replica" });
  assert.equal(rec.status, 200);
  assert.equal(rec.body.recovered, true);
  assert.equal(rec.body.logEntry.action, "RECOVERED");
  assert.ok(rec.body.logEntry.actorSignature);

  // Exhibit now passes full 4-layer verification & decrypts original bytes accurately!
  const verifyAfter = await request(app).post(`/api/evidence/${ev.id}/verify`).set(as("AUDITOR"));
  assert.equal(verifyAfter.body.verification.overallValid, true);

  // Resolve incident in SOP register
  const resolved = await request(app)
    .patch(`/api/security/incidents/${incident.id}`)
    .set(as("ADMIN"))
    .send({
      status: "RESOLVED",
      resolutionType: "RECOVERED_FROM_REPLICA",
      resolutionNotes: "Primary file restored bit-for-bit against Genesis SHA-256",
    });
  assert.equal(resolved.status, 200);
  assert.equal(resolved.body.incident.status, "RESOLVED");
  assert.ok(resolved.body.incident.events.length >= 2);
});

test("Recover — External Validated Entity Turnover, Reintegration SHA-256 Acceptance Gate, Unrecoverable Decommission & Process Compliance Audit", async () => {
  const rawPayload = "ANTIC_EXTERNAL_LAB_EXAMINATION_EXHIBIT";
  const intake = await request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Mobile baseband image sent to ANTIC forensic lab")
    .field("collectionPlace", "Buea")
    .field("collectionMethod", "JTAG extraction")
    .field("sealNumber", "SCELLE-CM-2026-0094")
    .attach("file", Buffer.from(rawPayload), "baseband.img");
  const ev = intake.body.evidence;

  // Reject unvalidated / foreign external entity
  const badEntity = await request(app)
    .post(`/api/evidence/${ev.id}/external-release`)
    .set(as("INVESTIGATOR"))
    .send({
      entityId: "FOREIGN-UNVALIDATED-ORG",
      judicialReference: "Req #12",
      purpose: "External exam",
    });
  assert.equal(badEntity.status, 400);

  // Release to validated Cameroon authority (ANTIC-CIRT)
  const rel = await request(app)
    .post(`/api/evidence/${ev.id}/external-release`)
    .set(as("INVESTIGATOR"))
    .send({
      entityId: "ANTIC-CIRT",
      judicialReference: "Commission Rogatoire #2026-44-TGI",
      purpose: "Hardware baseband signature verification",
    });
  assert.equal(rel.status, 200);
  assert.equal(rel.body.evidence.status, "RELEASED");
  assert.match(rel.body.evidence.externalHolder, /ANTIC-CIRT/);

  // Reintegration with a tampered file MUST fail acceptance gate (409) and raise CRITICAL alert!
  const badReturn = await request(app)
    .post(`/api/evidence/${ev.id}/reintegrate`)
    .set(as("INVESTIGATOR"))
    .attach("file", Buffer.from("TAMPERED_DURING_EXTERNAL_TRANSIT"), "baseband.img");
  assert.equal(badReturn.status, 409);

  const alertsAfterMismatch = await request(app).get("/api/security/alerts").set(as("AUDITOR"));
  assert.ok(
    alertsAfterMismatch.body.alerts.some(
      (a) => a.category === "EXTERNAL_REINTEGRATION_FAILURE" && a.evidenceId === ev.id
    )
  );

  // Reintegration with the authentic bit-for-bit file succeeds and restores IN_CUSTODY
  const goodReturn = await request(app)
    .post(`/api/evidence/${ev.id}/reintegrate`)
    .set(as("INVESTIGATOR"))
    .field("acceptanceNotes", "Scellé unbroken; SHA-256 verified bit-for-bit")
    .attach("file", Buffer.from(rawPayload), "baseband.img");
  assert.equal(goodReturn.status, 200);
  assert.equal(goodReturn.body.evidence.status, "IN_CUSTODY");
  assert.equal(goodReturn.body.evidence.externalHolder, null);

  // Unrecoverable declaration permanently quarantines exhibit from court package export (409)
  const decom = await request(app)
    .post(`/api/evidence/${ev.id}/decommission`)
    .set(as("ADMIN"))
    .send({ reason: "Chain break during third-party transport; declared inadmissible under 2005 CPC" });
  assert.equal(decom.status, 200);
  assert.ok(decom.body.evidence.compromisedAt);
  assert.ok(decom.body.incident?.incidentCode);

  const blockedPkg = await request(app)
    .get(`/api/evidence/${ev.id}/court-package.zip`)
    .set(as("AUDITOR"));
  assert.equal(blockedPkg.status, 409);

  // Audit Your Processes: compliance report returns 6-control scorecard
  const comp = await request(app).get("/api/security/compliance-report").set(as("AUDITOR"));
  assert.equal(comp.status, 200);
  assert.equal(comp.body.totalControls, 6);
  assert.equal(typeof comp.body.readinessScore, "number");
});
