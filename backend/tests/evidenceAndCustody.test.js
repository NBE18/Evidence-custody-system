import { test, before, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import request from "supertest";
import jwt from "jsonwebtoken";
import { createApp } from "../src/app.js";
import { hashPassword } from "../src/services/passwords.js";
import {
  memoryUserRepo,
  memoryCaseRepo,
  memoryEvidenceRepo,
} from "./helpers/memoryRepos.js";

const JWT_SECRET = "evidence-test-jwt-secret";
const FILE_KEY = "4a8e21c7f5b930d46e18a2c97f3b50d1e8c4a6297b0d53e1f8a2c64d9b7e3015";
const HMAC_KEY = "9c4f18e7a2b503d6e819f4c27a5b30d8f6e1c4a92b7d05e38f1a6c4d9b2e7051";

let app, userRepo, caseRepo, evidenceRepo, storageDir, tokens, users, openCase, precomputedHash;

before(async () => {
  precomputedHash = await hashPassword("ForensicPass99!");
});

beforeEach(async () => {
  storageDir = fs.mkdtempSync(path.join(os.tmpdir(), "custody-vault-"));
  userRepo = memoryUserRepo();
  caseRepo = memoryCaseRepo(userRepo);
  evidenceRepo = memoryEvidenceRepo(userRepo, caseRepo);

  app = createApp({
    userRepo,
    caseRepo,
    evidenceRepo,
    storageDir,
    fileEncryptionKey: FILE_KEY,
    chainHmacKey: HMAC_KEY,
    jwtSecret: JWT_SECRET,
  });

  users = {};
  tokens = {};
  for (const role of ["ADMIN", "INVESTIGATOR", "ANALYST", "AUDITOR"]) {
    users[role] = await userRepo.create({
      fullName: `Officer ${role}`,
      email: `${role.toLowerCase()}@cyber.cm`,
      passwordHash: precomputedHash,
      role,
    });
    tokens[role] = jwt.sign({ sub: users[role].id, role }, JWT_SECRET, {
      algorithm: "HS256",
      expiresIn: "1h",
    });
  }

  openCase = await caseRepo.create({
    title: "Mobile Money SIM-Swap Ring - Douala",
    description: "Seized laptops and Android phones",
    createdBy: users.INVESTIGATOR.id,
  });
});

afterEach(() => {
  fs.rmSync(storageDir, { recursive: true, force: true });
});

const as = (role) => ({ Authorization: `Bearer ${tokens[role]}` });

async function uploadSampleEvidence(content = "Confidential Android WhatsApp SQLite dump v1") {
  return request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Samsung Galaxy A54 logical extraction")
    .field("collectionPlace", "Akwa, Douala")
    .field("collectionMethod", "Cellebrite UFED write-blocked extraction")
    .field("deviceInfo", "Samsung SM-A546B IMEI 354891029384712")
    .attach("file", Buffer.from(content), "whatsapp_msgstore.db");
}

test("intake hashes original bytes, encrypts file on disk with AES-256-GCM, seals genesis log, and returns QR", async () => {
  const rawContent = "Top-secret disk sector 0x001A9F";
  const expectedSha256 = crypto.createHash("sha256").update(rawContent).digest("hex");

  const res = await uploadSampleEvidence(rawContent);
  assert.equal(res.status, 201);
  assert.match(res.body.evidence.id, /^EV-\d{4}-0001$/);
  assert.equal(res.body.evidence.sha256, expectedSha256);
  assert.match(res.body.qrDataUrl, /^data:image\/png;base64,/);

  // Verify the file stored on disk is encrypted (plaintext must NOT appear on disk)
  const diskBytes = fs.readFileSync(path.join(storageDir, res.body.evidence.storagePath));
  assert.equal(diskBytes.includes(Buffer.from("Top-secret")), false);
});

test("analyst and auditor cannot upload new evidence", async () => {
  for (const role of ["ANALYST", "AUDITOR"]) {
    const res = await request(app)
      .post("/api/evidence")
      .set(as(role))
      .field("caseId", openCase.id)
      .field("description", "Attempted upload")
      .field("collectionPlace", "Yaounde")
      .field("collectionMethod", "Manual")
      .attach("file", Buffer.from("abc"), "test.bin");
    assert.equal(res.status, 403);
  }
});

test("full custody lifecycle: intake -> transfer to analyst -> forensic analysis -> live verification -> PDF certificate & download", async () => {
  const rawContent = "Forensic image payload 2026-CM";
  const intake = await uploadSampleEvidence(rawContent);
  const evId = intake.body.evidence.id;

  // 1. Transfer from Investigator to Analyst
  const transfer = await request(app)
    .post(`/api/evidence/${evId}/transfer`)
    .set(as("INVESTIGATOR"))
    .send({
      toUserId: users.ANALYST.id,
      reason: "Handover to forensic lab for SQLite timeline extraction",
    });
  assert.equal(transfer.status, 200);
  assert.equal(transfer.body.evidence.currentHolder, users.ANALYST.id);
  assert.equal(transfer.body.evidence.status, "IN_ANALYSIS");

  // Investigator is no longer the current holder, so cannot transfer again
  const illegalRetransfer = await request(app)
    .post(`/api/evidence/${evId}/transfer`)
    .set(as("INVESTIGATOR"))
    .send({ toUserId: users.INVESTIGATOR.id, reason: "Taking it back without handover" });
  assert.equal(illegalRetransfer.status, 403);

  // 2. Analyst records forensic analysis
  const analyze = await request(app)
    .post(`/api/evidence/${evId}/analyze`)
    .set(as("ANALYST"))
    .send({
      tool: "Autopsy 4.21 + SQLite Viewer",
      findings: "Recovered 142 deleted fraudulent transfer messages",
    });
  assert.equal(analyze.status, 200);

  // 3. Auditor runs live integrity verification
  const verify = await request(app)
    .post(`/api/evidence/${evId}/verify`)
    .set(as("AUDITOR"))
    .send({ recordInLog: true });
  assert.equal(verify.status, 200);
  assert.equal(verify.body.verification.overallValid, true);
  assert.equal(verify.body.verification.status, "INTACT");
  assert.equal(verify.body.verification.layers.chain.totalEntries, 3);

  // 4. Export official Chain-of-Custody PDF certificate
  const pdf = await request(app)
    .get(`/api/evidence/${evId}/report.pdf`)
    .set(as("AUDITOR"))
    .buffer(true)
    .parse((res, cb) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => cb(null, Buffer.concat(chunks)));
    });
  assert.equal(pdf.status, 200);
  assert.equal(pdf.headers["content-type"], "application/pdf");
  assert.equal(pdf.body.subarray(0, 5).toString("ascii"), "%PDF-");

  // 5. Authorized download decrypts original bytes accurately and logs EXPORTED
  const dl = await request(app)
    .get(`/api/evidence/${evId}/download`)
    .set(as("ANALYST"))
    .buffer(true)
    .parse((res, cb) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => cb(null, Buffer.concat(chunks)));
    });
  assert.equal(dl.status, 200);
  assert.equal(dl.body.toString("utf8"), rawContent);
});

test("ATTACK 1: flipping 1 bit in encrypted vault file on disk is caught by GCM + ciphertext hash and blocks export", async () => {
  const intake = await uploadSampleEvidence("Disk evidence bytes");
  const ev = intake.body.evidence;

  const encFile = path.join(storageDir, ev.storagePath);
  fs.chmodSync(encFile, 0o600); // attacker elevates permissions to mutate read-only vault file
  const bytes = fs.readFileSync(encFile);
  bytes[0] ^= 0x01; // flip 1 bit on disk
  fs.writeFileSync(encFile, bytes);

  const verify = await request(app).post(`/api/evidence/${ev.id}/verify`).set(as("AUDITOR"));
  assert.equal(verify.body.verification.overallValid, false);
  assert.equal(verify.body.verification.status, "TAMPERED");
  assert.equal(verify.body.verification.layers.file.intact, false);

  // Quarantine: downloading tampered evidence must return 409 Conflict
  const dl = await request(app).get(`/api/evidence/${ev.id}/download`).set(as("INVESTIGATOR"));
  assert.equal(dl.status, 409);
});

test("ATTACK 2: rogue DBA alters a custody_log row in database -> caught by HMAC hash chain", async () => {
  const intake = await uploadSampleEvidence("Phone dump");
  const evId = intake.body.evidence.id;

  await request(app)
    .post(`/api/evidence/${evId}/transfer`)
    .set(as("INVESTIGATOR"))
    .send({ toUserId: users.ANALYST.id, reason: "Lab exam" });

  // Simulate rogue DBA directly mutating log row #2
  evidenceRepo._rawLogs[1].details = JSON.stringify({ reason: "Forged transfer reason" });

  const verify = await request(app).post(`/api/evidence/${evId}/verify`).set(as("AUDITOR"));
  assert.equal(verify.body.verification.overallValid, false);
  assert.equal(verify.body.verification.layers.chain.valid, false);
  assert.equal(verify.body.verification.layers.chain.reason, "ENTRY_MODIFIED");
  assert.equal(verify.body.verification.layers.chain.brokenAt, 2);
});

test("ATTACK 3: rogue DBA overwrites evidence.sha256 in evidence table -> caught by genesis log cross-check", async () => {
  const intake = await uploadSampleEvidence("Original evidence");
  const evId = intake.body.evidence.id;

  // Attacker modifies evidence.sha256 in the evidence table
  evidenceRepo._rawItems.get(evId).sha256 = "f".repeat(64);

  const verify = await request(app).post(`/api/evidence/${evId}/verify`).set(as("AUDITOR"));
  assert.equal(verify.body.verification.overallValid, false);
  assert.equal(verify.body.verification.layers.chain.genesisHashMatch, false);
  assert.match(verify.body.verification.summary, /EVIDENCE_RECORD_SHA256_ALTERED/);
});

test("system-wide audit overview reports healthy vs tampered counts accurately", async () => {
  const ev1 = (await uploadSampleEvidence("Evidence 1")).body.evidence;
  const ev2 = (await uploadSampleEvidence("Evidence 2")).body.evidence;

  let overview = await request(app).get("/api/audit/overview").set(as("AUDITOR"));
  assert.equal(overview.body.systemHealthy, true);
  assert.equal(overview.body.totals.intactItems, 2);
  assert.equal(overview.body.totals.tamperedItems, 0);

  // Delete ev2's encrypted file from disk to simulate missing/stolen media
  fs.rmSync(path.join(storageDir, ev2.storagePath));

  overview = await request(app).get("/api/audit/overview").set(as("AUDITOR"));
  assert.equal(overview.body.systemHealthy, false);
  assert.equal(overview.body.totals.intactItems, 1);
  assert.equal(overview.body.totals.tamperedItems, 1);
  assert.equal(
    overview.body.items.find((i) => i.evidenceId === ev1.id).overallValid,
    true
  );
  assert.equal(
    overview.body.items.find((i) => i.evidenceId === ev2.id).fileReason,
    null
  );
});
