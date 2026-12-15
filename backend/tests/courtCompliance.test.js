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
import {
  generateOfficerKeyPair,
  signWithOfficerKey,
  verifyOfficerSignature,
} from "../src/services/ed25519Service.js";
import {
  buildRfc3161Request,
  requestTrustedTimestamp,
  verifyTrustedTimestamp,
} from "../src/services/tsaService.js";

const JWT_SECRET = "court-compliance-jwt-secret-key-0123456789";
const FILE_KEY = "b".repeat(64);
const HMAC_KEY = "court-compliance-hmac-secret-key-0123456789";

let pool;
let app;
let storageDir;
let tokens = {};
let users = {};
let openCase;

test.before(async () => {
  process.env.TSA_OFFLINE_ONLY = "true";
  storageDir = fs.mkdtempSync(path.join(os.tmpdir(), "deccs-court-pg-"));
  pool = await createEmbeddedPostgres();

  const userRepo = createUserRepo(pool, { masterKey: FILE_KEY });
  const caseRepo = createCaseRepo(pool);
  const evidenceRepo = createEvidenceRepo(pool);
  const handoverRepo = createHandoverRepo(pool);
  const tsaRepo = createTsaRepo(pool);
  const accessAuditRepo = createAccessAuditRepo(pool);

  app = createApp({
    userRepo,
    caseRepo,
    evidenceRepo,
    handoverRepo,
    tsaRepo,
    accessAuditRepo,
    adminPool: pool,
    storageDir,
    fileEncryptionKey: FILE_KEY,
    chainHmacKey: HMAC_KEY,
    jwtSecret: JWT_SECRET,
  });

  const pwHash = await bcrypt.hash("SecurePass2026!", 10);
  for (const role of ["ADMIN", "INVESTIGATOR", "ANALYST", "AUDITOR"]) {
    const email = `${role.toLowerCase()}@court.cm`;
    const u = await userRepo.create({
      fullName: `Officer ${role}`,
      email,
      passwordHash: pwHash,
      role,
    });
    users[role] = u;
    const login = await request(app)
      .post("/api/auth/login")
      .send({ email, password: "SecurePass2026!" });
    tokens[role] = login.body.token;
  }

  const cRes = await request(app)
    .post("/api/cases")
    .set("Authorization", `Bearer ${tokens.INVESTIGATOR}`)
    .send({
      title: "Mobile Money Phishing & Personal Data Leak Investigation",
      description: "Case under Law No. 2010/012 and Law No. 2024/017",
    });
  openCase = cRes.body.case;
});

test.after(async () => {
  if (pool) await pool.end();
  if (storageDir) {
    // Ensure any read-only .enc files can be cleaned up cleanly on Windows
    for (const f of fs.readdirSync(storageDir)) {
      const p = path.join(storageDir, f);
      try {
        if (fs.statSync(p).isFile()) fs.chmodSync(p, 0o600);
      } catch {
        // ignore
      }
    }
    fs.rmSync(storageDir, { recursive: true, force: true });
  }
});

const as = (role) => ({ Authorization: `Bearer ${tokens[role]}` });

test("Ed25519 unit: generates wrapped key pair, signs payload, verifies valid signature, and rejects tampering", () => {
  const kp = generateOfficerKeyPair(FILE_KEY);
  assert.match(kp.publicKeyPem, /BEGIN PUBLIC KEY/);
  assert.equal(kp.keyFingerprint.length, 64);

  const sig = signWithOfficerKey("entry-hash-12345", kp.privateKeyEnc, FILE_KEY);
  assert.equal(verifyOfficerSignature("entry-hash-12345", sig, kp.publicKeyPem), true);
  assert.equal(verifyOfficerSignature("entry-hash-tampered", sig, kp.publicKeyPem), false);
});

test("RFC 3161 TSA unit: builds valid ASN.1 DER TimeStampReq and produces verifiable UTC attestation", async () => {
  const digest = "a".repeat(64);
  const der = buildRfc3161Request(digest);
  assert.equal(der[0], 0x30); // ASN.1 SEQUENCE
  assert.ok(der.length > 45);

  const token = await requestTrustedTimestamp({
    digestSha256: digest,
    hmacKey: HMAC_KEY,
    offlineOnly: true,
  });
  assert.equal(token.verified, true);
  assert.equal(verifyTrustedTimestamp(token, HMAC_KEY), true);
  assert.equal(verifyTrustedTimestamp(token, "wrong-hmac-key"), false);
});

test("Immutable ingestion enforces read-only vault file, Ed25519 genesis signature, RFC 3161 timestamp, and Layer 4 forgery detection", async () => {
  const res = await request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Seized KYC database extract containing subscriber records")
    .field("collectionPlace", "Yaounde Cybercrime Division")
    .field("collectionMethod", "Forensic hash-verified export")
    .attach("file", Buffer.from("subscriber,msisdn\nJean,+237670000001\n"), "kyc_extract.csv");

  assert.equal(res.status, 201);
  const ev = res.body.evidence;
  assert.ok(res.body.trustedTimestamp, "Ingestion must record an RFC 3161 trusted timestamp");
  assert.equal(res.body.trustedTimestamp.targetType, "EVIDENCE_INGESTION");
  assert.equal(res.body.trustedTimestamp.digestSha256, ev.sha256);

  // Confirm vault file on disk is marked read-only (no write bit)
  const encPath = path.join(storageDir, ev.storagePath);
  const mode = fs.statSync(encPath).mode;
  assert.equal(mode & 0o222, 0, "Sealed vault file must be read-only on disk");

  // Confirm genesis custody_log entry is Ed25519-signed and passes Layer 4 verification
  const dossier = await request(app).get(`/api/evidence/${ev.id}`).set(as("AUDITOR"));
  assert.equal(dossier.status, 200);
  assert.ok(dossier.body.custodyLog[0].actorSignature, "Genesis entry must carry Ed25519 signature");
  assert.equal(dossier.body.custodyLog[0].actorPublicKeyFp, users.INVESTIGATOR.keyFingerprint);
  assert.ok(dossier.body.trustedTimestamps.length >= 1);

  const verifyOk = await request(app).post(`/api/evidence/${ev.id}/verify`).set(as("AUDITOR"));
  assert.equal(verifyOk.body.verification.overallValid, true);
  assert.equal(verifyOk.body.verification.layers.signatures.valid, true);
  assert.equal(verifyOk.body.verification.layers.signatures.signedEntries, 1);

  // Simulate forged Ed25519 signature directly in PostgreSQL -> Layer 4 must catch it!
  await pool.query("ALTER TABLE custody_log DISABLE TRIGGER custody_log_no_update");
  const origSig = dossier.body.custodyLog[0].actorSignature;
  try {
    await pool.query("UPDATE custody_log SET actor_signature = $2 WHERE id = $1", [
      dossier.body.custodyLog[0].id,
      Buffer.from("forged-ed25519-signature-bytes").toString("base64"),
    ]);
    const verifyForged = await request(app).post(`/api/evidence/${ev.id}/verify`).set(as("AUDITOR"));
    assert.equal(verifyForged.body.verification.overallValid, false);
    assert.equal(verifyForged.body.verification.layers.signatures.valid, false);
    assert.ok(verifyForged.body.verification.errorCodes.includes("ERR_SIGNATURE_INVALID"));
  } finally {
    await pool.query("UPDATE custody_log SET actor_signature = $2 WHERE id = $1", [
      dossier.body.custodyLog[0].id,
      origSig,
    ]);
    await pool.query("ALTER TABLE custody_log ENABLE TRIGGER custody_log_no_update");
  }
});

test("Dual-party Ed25519 countersigned handover + Bilingual Court Export Package (.zip) + Merkle RFC 3161 timestamp", async () => {
  const payload = "Official bank audit log excerpt — Exhibit B";
  const intake = await request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Bank core transaction audit excerpt")
    .field("collectionPlace", "Douala Financial Crime Unit")
    .field("collectionMethod", "Write-blocked forensic export")
    .attach("file", Buffer.from(payload), "bank_audit.log");
  const ev = intake.body.evidence;

  // Dual-party handover: Investigator signs release, Analyst verifies & countersigns receipt
  const init = await request(app)
    .post("/api/handovers")
    .set(as("INVESTIGATOR"))
    .send({
      evidenceId: ev.id,
      toUserId: users.ANALYST.id,
      reason: "Handover to Forensic Lab for log correlation",
    });
  assert.equal(init.status, 201);
  assert.ok(init.body.handover.releaserSignature, "Releasing officer must sign handover with Ed25519");

  const accept = await request(app)
    .post(`/api/handovers/${init.body.handover.id}/accept`)
    .set(as("ANALYST"));
  assert.equal(accept.status, 200);
  assert.ok(accept.body.handover.recipientSignature, "Receiving analyst must countersign with Ed25519");
  assert.ok(accept.body.logEntry.actorSignature, "TRANSFERRED custody block must be Ed25519-signed");

  // Anchor global Merkle root via RFC 3161 TSA
  const tsaRes = await request(app)
    .post("/api/audit/timestamp-merkle")
    .set(as("ADMIN"));
  assert.equal(tsaRes.status, 201);
  assert.equal(tsaRes.body.timestamp.targetType, "MERKLE_ROOT");
  assert.equal(tsaRes.body.timestamp.digestSha256, tsaRes.body.merkleRoot);

  // Download Standardized Bilingual Court Export Package (.zip)
  const zipRes = await request(app)
    .get(`/api/evidence/${ev.id}/court-package.zip`)
    .set(as("AUDITOR"))
    .buffer(true)
    .parse((res, cb) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => cb(null, Buffer.concat(chunks)));
    });
  assert.equal(zipRes.status, 200);
  assert.match(zipRes.headers["content-type"], /application\/zip/);
  assert.equal(zipRes.headers["x-evidence-sha256"], ev.sha256);
  // ZIP local file header magic bytes: PK\x03\x04
  assert.equal(zipRes.body[0], 0x50);
  assert.equal(zipRes.body[1], 0x4b);
  assert.equal(zipRes.body[2], 0x03);
  assert.equal(zipRes.body[3], 0x04);
  const zipAscii = zipRes.body.toString("latin1");
  assert.ok(zipAscii.includes("manifest.json"), "ZIP must contain manifest.json");
  assert.ok(zipAscii.includes(`Bilingual_Court_Report_${ev.id}.pdf`), "ZIP must contain Bilingual Court Report PDF");
  assert.ok(zipAscii.includes("exhibit/bank_audit.log"), "ZIP must contain raw exhibit file");
});

test("Law No. 2024/017: access_audit_log records read/verify/export events, enforces PostgreSQL append-only triggers, and supports Admin crypto-shredding disposal", async () => {
  const intake = await request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Sensitive suspect personal records subject to retention limit")
    .field("collectionPlace", "Yaounde")
    .field("collectionMethod", "Encrypted logical dump")
    .attach("file", Buffer.from("CONFIDENTIAL PERSONAL DATA RECORD 123456"), "personal_data.txt");
  const ev = intake.body.evidence;

  // Trigger read & verification events
  await request(app).get(`/api/evidence/${ev.id}`).set(as("AUDITOR"));
  await request(app).post(`/api/evidence/${ev.id}/verify`).set(as("AUDITOR"));

  // Check Law No. 2024/017 access audit log endpoint (ADMIN / AUDITOR only; INVESTIGATOR gets 403)
  const forbiddenLogs = await request(app)
    .get(`/api/audit/access-logs?evidenceId=${ev.id}`)
    .set(as("INVESTIGATOR"));
  assert.equal(forbiddenLogs.status, 403);

  const auditLogs = await request(app)
    .get(`/api/audit/access-logs?evidenceId=${ev.id}`)
    .set(as("AUDITOR"));
  assert.equal(auditLogs.status, 200);
  const actions = auditLogs.body.logs.map((l) => l.action);
  assert.ok(actions.includes("INGEST"));
  assert.ok(actions.includes("INSPECT"));
  assert.ok(actions.includes("VERIFY"));

  // Confirm PostgreSQL append-only trigger blocks UPDATE and DELETE on access_audit_log & trusted_timestamps
  await assert.rejects(
    pool.query("DELETE FROM access_audit_log WHERE evidence_id = $1", [ev.id]),
    /access_audit_log is append-only/
  );
  await assert.rejects(
    pool.query("UPDATE trusted_timestamps SET verified = FALSE WHERE target_id = $1", [ev.id]),
    /trusted_timestamps is append-only/
  );

  // Non-Admin cannot execute secure disposal (403)
  const deniedDispose = await request(app)
    .post(`/api/evidence/${ev.id}/dispose`)
    .set(as("INVESTIGATOR"))
    .send({ authority: "Court Order #2026-88", reason: "Retention period expired" });
  assert.equal(deniedDispose.status, 403);

  // Admin executes Law No. 2024/017 crypto-shredding disposal
  const encPath = path.join(storageDir, ev.storagePath);
  assert.equal(fs.existsSync(encPath), true);

  const disposed = await request(app)
    .post(`/api/evidence/${ev.id}/dispose`)
    .set(as("ADMIN"))
    .send({
      authority: "Tribunal de Grande Instance Yaounde — Order #2026-88",
      reason: "Lawful retention period expired under Cameroon Law No. 2024/017",
    });
  assert.equal(disposed.status, 200);
  assert.equal(disposed.body.disposed, true);
  assert.equal(disposed.body.shredded.shredded, true);
  assert.equal(fs.existsSync(encPath), false, "Encrypted vault file must be crypto-shredded & deleted");
  assert.equal(disposed.body.evidence.status, "DISPOSED");
  assert.match(disposed.body.evidence.originalFilename, /^REDACTED_DISPOSED_/);
  assert.equal(disposed.body.logEntry.action, "DISPOSED");
  assert.ok(disposed.body.logEntry.actorSignature, "DISPOSED entry must be Ed25519-signed");

  // Downloading a disposed exhibit must return HTTP 410 Gone
  const dlGone = await request(app).get(`/api/evidence/${ev.id}/download`).set(as("ADMIN"));
  assert.equal(dlGone.status, 410);

  // Verification of a lawfully disposed exhibit confirms chain & Ed25519 disposal proof remain intact!
  const verifyDisposed = await request(app).post(`/api/evidence/${ev.id}/verify`).set(as("AUDITOR"));
  assert.equal(verifyDisposed.body.verification.overallValid, true);
  assert.equal(verifyDisposed.body.verification.status, "DISPOSED");
  assert.equal(verifyDisposed.body.verification.layers.file.status, "LAWFULLY_DISPOSED");
  assert.equal(verifyDisposed.body.verification.layers.chain.valid, true);
  assert.equal(verifyDisposed.body.verification.layers.signatures.valid, true);
});
