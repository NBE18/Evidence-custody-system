import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import crypto from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import request from "supertest";
import { createEmbeddedPostgres, createPool } from "../src/db/pool.js";
import { createUserRepo } from "../src/repositories/userRepo.js";
import { createCaseRepo } from "../src/repositories/caseRepo.js";
import { createEvidenceRepo } from "../src/repositories/evidenceRepo.js";
import { createApp } from "../src/app.js";
import { hashPassword } from "../src/services/passwords.js";

const APP_DB_URL =
  process.env.TEST_DATABASE_URL ||
  "postgres://custody_app:change_me_app_password@localhost:5432/custody";
const ADMIN_DB_URL =
  process.env.TEST_ADMIN_DATABASE_URL ||
  "postgres://custody_admin:change_me_admin_password@localhost:5432/custody";

let appPool, adminPool, storageDir, usingEmbedded = false;

before(async () => {
  storageDir = fs.mkdtempSync(path.join(os.tmpdir(), "pg-custody-vault-"));
  try {
    const extApp = await createPool(APP_DB_URL);
    const extAdmin = await createPool(ADMIN_DB_URL);
    await extApp.query("SELECT 1");
    appPool = extApp;
    adminPool = extAdmin;
  } catch {
    // Boot real embedded PostgreSQL 16 with database/schema.sql
    usingEmbedded = true;
    appPool = await createEmbeddedPostgres();
    adminPool = appPool;
  }
});

after(async () => {
  fs.rmSync(storageDir, { recursive: true, force: true });
  await appPool?.end().catch(() => {});
  if (!usingEmbedded) await adminPool?.end().catch(() => {});
});

test("PostgreSQL 16 live end-to-end: schema.sql, auth, case sequence, encrypted intake, chained transfer, verification, RBAC privileges, and append-only trigger", async () => {
  const suffix = crypto.randomBytes(4).toString("hex");
  const userRepo = createUserRepo(appPool);
  const caseRepo = createCaseRepo(appPool);
  const evidenceRepo = createEvidenceRepo(appPool);

  const app = createApp({
    userRepo,
    caseRepo,
    evidenceRepo,
    storageDir,
    fileEncryptionKey: "4a8e21c7f5b930d46e18a2c97f3b50d1e8c4a6297b0d53e1f8a2c64d9b7e3015",
    chainHmacKey: "9c4f18e7a2b503d6e819f4c27a5b30d8f6e1c4a92b7d05e38f1a6c4d9b7e7051",
    jwtSecret: "pg-test-jwt-secret",
  });

  const password = "StrongPassword99!";
  const passwordHash = await hashPassword(password);

  const investigator = await userRepo.create({
    fullName: "Inspector Epie",
    email: `epie.${suffix}@police.cm`,
    passwordHash,
    role: "INVESTIGATOR",
  });
  const analyst = await userRepo.create({
    fullName: "Analyst Ndifor",
    email: `ndifor.${suffix}@police.cm`,
    passwordHash,
    role: "ANALYST",
  });

  // 1. Live login against PostgreSQL 16
  const loginRes = await request(app)
    .post("/api/auth/login")
    .send({ email: investigator.email, password });
  assert.equal(loginRes.status, 200);
  const token = loginRes.body.token;

  // 2. Live case creation using PostgreSQL sequence
  const caseRes = await request(app)
    .post("/api/cases")
    .set("Authorization", `Bearer ${token}`)
    .send({
      title: "SIM Swap Investigation - Buea",
      description: "Digital forensics intake test",
    });
  assert.equal(caseRes.status, 201);
  assert.match(caseRes.body.case.caseNumber, /^CASE-\d{4}-\d{4,}$/);

  // 3. Live multipart evidence upload -> AES-256-GCM storage + transactional genesis log + anchor
  const intakeRes = await request(app)
    .post("/api/evidence")
    .set("Authorization", `Bearer ${token}`)
    .field("caseId", caseRes.body.case.id)
    .field("description", "Seized USB flash image")
    .field("collectionPlace", "Buea Cyber Unit")
    .field("collectionMethod", "Hardware write-blocked dd acquisition")
    .attach("file", Buffer.from("Live PostgreSQL forensic payload 2026"), "usb_image.dd");
  assert.equal(intakeRes.status, 201);
  const evidenceId = intakeRes.body.evidence.id;
  assert.match(evidenceId, /^EV-\d{4}-\d{4,}$/);

  // 4. Live transactional custody transfer with row-level FOR UPDATE lock
  const transferRes = await request(app)
    .post(`/api/evidence/${evidenceId}/transfer`)
    .set("Authorization", `Bearer ${token}`)
    .send({
      toUserId: analyst.id,
      reason: "Forensic carving in Buea lab",
    });
  assert.equal(transferRes.status, 200);
  assert.equal(transferRes.body.evidence.currentHolder, analyst.id);

  // 5. Live multi-layer integrity check against PostgreSQL 16 + disk ciphertext
  const verifyRes = await request(app)
    .post(`/api/evidence/${evidenceId}/verify`)
    .set("Authorization", `Bearer ${token}`);
  assert.equal(verifyRes.status, 200);
  assert.equal(verifyRes.body.verification.overallValid, true);
  assert.equal(verifyRes.body.verification.layers.chain.totalEntries, 2);

  // 6. Database privilege enforcement: custody_app CANNOT update or delete custody_log
  const logId = transferRes.body.logEntry.id;
  if (usingEmbedded) await appPool.query("SET ROLE custody_app");
  try {
    await assert.rejects(
      () => appPool.query("UPDATE custody_log SET details = '{}' WHERE id = $1", [logId]),
      /permission denied|append-only/i
    );
    await assert.rejects(
      () => appPool.query("DELETE FROM custody_log WHERE id = $1", [logId]),
      /permission denied|append-only/i
    );
  } finally {
    if (usingEmbedded) await appPool.query("RESET ROLE");
  }

  // 7. Database trigger enforcement: even table owner / superuser is blocked by custody_log_no_update!
  await assert.rejects(
    () => adminPool.query("UPDATE custody_log SET details = '{}' WHERE id = $1", [logId]),
    /append-only/i
  );
  await assert.rejects(
    () => adminPool.query("DELETE FROM custody_log WHERE id = $1", [logId]),
    /append-only/i
  );

  // 8. Simulate insider DBA bypassing trigger -> verify endpoint immediately catches the broken HMAC chain!
  await adminPool.query("ALTER TABLE custody_log DISABLE TRIGGER custody_log_no_update");
  await adminPool.query("UPDATE custody_log SET details = $2 WHERE id = $1", [
    logId,
    JSON.stringify({ tamperedByInsiderDBA: true }),
  ]);
  await adminPool.query("ALTER TABLE custody_log ENABLE TRIGGER custody_log_no_update");

  const afterTamper = await request(app)
    .post(`/api/evidence/${evidenceId}/verify`)
    .set("Authorization", `Bearer ${token}`);
  assert.equal(afterTamper.body.verification.overallValid, false);
  assert.equal(afterTamper.body.verification.status, "TAMPERED");
  assert.equal(afterTamper.body.verification.layers.chain.reason, "ENTRY_MODIFIED");
  assert.equal(afterTamper.body.verification.layers.chain.brokenAt, logId);
});
