import { test, before, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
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

const JWT_SECRET = "analysis-test-jwt";
const FILE_KEY = "4a8e21c7f5b930d46e18a2c97f3b50d1e8c4a6297b0d53e1f8a2c64d9b7e3015";
const HMAC_KEY = "9c4f18e7a2b503d6e819f4c27a5b30d8f6e1c4a92b7d05e38f1a6c4d9b2e7051";

let app, userRepo, caseRepo, evidenceRepo, storageDir, tokens, users, openCase, preHash;

before(async () => {
  preHash = await hashPassword("ForensicPass99!");
});

beforeEach(async () => {
  storageDir = fs.mkdtempSync(path.join(os.tmpdir(), "deccs-lab-test-"));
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
      passwordHash: preHash,
      role,
    });
    tokens[role] = jwt.sign({ sub: users[role].id, role }, JWT_SECRET, {
      algorithm: "HS256",
      expiresIn: "1h",
    });
  }

  openCase = await caseRepo.create({
    title: "Forensic Log Hunting Case",
    description: "EVTX and mobile artifact extraction",
    createdBy: users.INVESTIGATOR.id,
  });
});

afterEach(() => {
  fs.rmSync(storageDir, { recursive: true, force: true });
});

const as = (role) => ({ Authorization: `Bearer ${tokens[role]}` });

async function sealLogExhibit(filename, content) {
  const res = await request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Seized server security log")
    .field("collectionPlace", "Douala SOC")
    .field("collectionMethod", "Write-blocked acquisition")
    .attach("file", Buffer.from(content), filename);
  return res.body.evidence;
}

test("GET /api/analysis/tools returns all 5 supported forensic log analysis engines", async () => {
  const res = await request(app).get("/api/analysis/tools").set(as("ANALYST"));
  assert.equal(res.status, 200);
  const ids = res.body.tools.map((t) => t.id);
  assert.deepEqual(ids, ["chainsaw", "zircolite", "plaso", "tshark", "yara"]);
});

test("isolated log analysis verifies vault, extracts IOCs, deletes temp file, and appends ANALYSIS_EXECUTED to custody chain", async () => {
  const logPayload = [
    '{"timestamp":"2026-12-14T08:10:00Z","event":"4625","rule":"Failed Password Brute Force","src_ip":"197.159.22.41"}',
    "2026-12-14T08:12:04Z WARN unauthorized powershell execution from 197.159.22.41",
    "MOMO_TX_REF=CM-9928172 IMEI=354891029384712 SUSPECT_TRANSFERS=142",
  ].join("\n");

  const ev = await sealLogExhibit("security_audit.jsonl", logPayload);

  const run = await request(app)
    .post("/api/analysis/run")
    .set(as("ANALYST"))
    .send({ evidenceId: ev.id, toolId: "zircolite" });

  assert.equal(run.status, 200);
  assert.equal(run.body.tempDirCleaned, true);
  assert.match(run.body.report.outputSha256, /^[0-9a-f]{64}$/);
  assert.ok(run.body.report.summary.totalEvents >= 3);
  assert.ok(run.body.report.summary.criticalHighAlerts >= 2);
  assert.ok(run.body.report.summary.uniqueIocs >= 2);
  assert.equal(run.body.custodyEntry.action, "ANALYSIS_EXECUTED");

  // Confirm entire chain remains cryptographically valid after ANALYSIS_EXECUTED append
  const verify = await request(app)
    .post(`/api/evidence/${ev.id}/verify`)
    .set(as("AUDITOR"));
  assert.equal(verify.body.verification.overallValid, true);
  assert.equal(verify.body.verification.layers.chain.totalEntries, 2);

  // Explicitly seal reviewed report to custody ledger
  const seal = await request(app)
    .post("/api/analysis/seal")
    .set(as("ANALYST"))
    .send({
      evidenceId: ev.id,
      toolName: run.body.report.tool.name,
      outputSha256: run.body.report.outputSha256,
      findingsCount: run.body.report.findings.length,
      notes: "Confirmed brute-force source IP 197.159.22.41",
    });
  assert.equal(seal.status, 200);
  assert.equal(seal.body.sealed, true);
});

test("quarantined/tampered exhibit is blocked from log analysis (HTTP 409) and read-only Auditor gets 403", async () => {
  const ev = await sealLogExhibit("events.evtx", "EVTX sample data");

  // Read-only Auditor cannot execute forensic analysis
  const forbidden = await request(app)
    .post("/api/analysis/run")
    .set(as("AUDITOR"))
    .send({ evidenceId: ev.id, toolId: "chainsaw" });
  assert.equal(forbidden.status, 403);

  // Tamper 1 bit on disk -> pre-execution integrity gate blocks analysis with 409
  const encFile = path.join(storageDir, ev.storagePath);
  fs.chmodSync(encFile, 0o600);
  const bytes = fs.readFileSync(encFile);
  bytes[0] ^= 0x01;
  fs.writeFileSync(encFile, bytes);

  const blocked = await request(app)
    .post("/api/analysis/run")
    .set(as("ANALYST"))
    .send({ evidenceId: ev.id, toolId: "chainsaw" });
  assert.equal(blocked.status, 409);
  assert.match(blocked.body.error, /quarantined/i);
});
