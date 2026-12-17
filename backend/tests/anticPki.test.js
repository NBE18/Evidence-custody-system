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
import { createPkiRepo } from "../src/repositories/pkiRepo.js";
import { createPkiService } from "../src/services/pkiService.js";

const JWT_SECRET = "antic-pki-cameroon-jwt-secret-2026";
const FILE_KEY = "e".repeat(64);
const HMAC_KEY = "antic-pki-cameroon-hmac-secret-2026";

let pool;
let app;
let storageDir;
let adminToken;
let opjToken;
let opjUser;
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
  storageDir = fs.mkdtempSync(path.join(os.tmpdir(), "deccs-antic-pki-"));
  pool = await createEmbeddedPostgres();

  const userRepo = createUserRepo(pool, { masterKey: FILE_KEY });
  const caseRepo = createCaseRepo(pool);
  const evidenceRepo = createEvidenceRepo(pool);
  const pkiRepo = createPkiRepo(pool);
  const pkiService = createPkiService({ storageDir });

  app = createApp({
    userRepo,
    caseRepo,
    evidenceRepo,
    pkiRepo,
    pkiService,
    adminPool: pool,
    storageDir,
    fileEncryptionKey: FILE_KEY,
    chainHmacKey: HMAC_KEY,
    jwtSecret: JWT_SECRET,
  });

  const pwHash = await bcrypt.hash("AnticPki2026!", 10);
  await userRepo.create({
    fullName: "Commissaire PKI Admin",
    email: "pki-admin@cyber.cm",
    passwordHash: pwHash,
    role: "ADMIN",
  });
  opjUser = await userRepo.create({
    fullName: "Inspector PKI OPJ",
    email: "pki-opj@cyber.cm",
    passwordHash: pwHash,
    role: "INVESTIGATOR",
  });

  const l1 = await request(app)
    .post("/api/auth/login")
    .send({ email: "pki-admin@cyber.cm", password: "AnticPki2026!" });
  adminToken = l1.body.token;

  const l2 = await request(app)
    .post("/api/auth/login")
    .send({ email: "pki-opj@cyber.cm", password: "AnticPki2026!" });
  opjToken = l2.body.token;

  const cRes = await request(app)
    .post("/api/cases")
    .set("Authorization", `Bearer ${opjToken}`)
    .send({
      title: "ANTIC PKI Signed Exhibit Test Case",
      description: "Verifies X.509 v3 certificate issuance, CRL revocation, and re-issuance.",
    });
  openCase = cRes.body.case;
});

test.after(async () => {
  if (pool) await pool.end();
  unlockAllFiles(storageDir);
  if (storageDir && fs.existsSync(storageDir)) {
    fs.rmSync(storageDir, { recursive: true, force: true });
  }
});

test("ANTIC PKI: issues X.509 v3 cert, verifies CA chain, revokes on append-only CRL, blocks signing, and restores on re-issue", async () => {
  // 1) Inspect CA Trust Hierarchy & download PEM bundle
  const statusRes = await request(app)
    .get("/api/pki/status")
    .set("Authorization", `Bearer ${adminToken}`);
  assert.equal(statusRes.status, 200);
  assert.equal(statusRes.body.mode, "SANDBOX_ANTIC_COMPATIBLE_CA");
  assert.ok(statusRes.body.rootCa.subject.includes("ANTIC National Root CA"));

  const bundleRes = await request(app).get("/api/pki/ca-bundle.pem");
  assert.equal(bundleRes.status, 200);
  assert.ok(bundleRes.text.includes("-----BEGIN CERTIFICATE-----"));

  // 2) Admin issues an ANTIC-compatible X.509 v3 certificate for the OPJ
  const issueRes = await request(app)
    .post(`/api/pki/issue/${opjUser.id}`)
    .set("Authorization", `Bearer ${adminToken}`)
    .send({ validityDays: 365 });
  assert.equal(issueRes.status, 201);
  const certPem = issueRes.body.certificate.certPem;
  const serial = issueRes.body.certificate.serialNumber;
  assert.ok(certPem.includes("-----BEGIN CERTIFICATE-----"));

  // 3) Verify valid X.509 certificate against Root -> Issuing CA chain & CRL
  const verifyValid = await request(app)
    .post("/api/pki/verify-cert")
    .set("Authorization", `Bearer ${opjToken}`)
    .send({ certPem });
  assert.equal(verifyValid.status, 200);
  assert.equal(verifyValid.body.verification.valid, true);
  assert.equal(verifyValid.body.verification.chainVerified, true);
  assert.equal(verifyValid.body.verification.revoked, false);

  // 4) Verify untrusted certificate from a rogue CA is REJECTED
  const roguePki = createPkiService();
  const rogueCert = roguePki.issueOfficerCertificate({
    fullName: "Rogue Forger",
    email: "forger@evil.cm",
    role: "ADMIN",
    publicKeyPem: issueRes.body.user.publicKeyPem,
  });
  const verifyRogue = await request(app)
    .post("/api/pki/verify-cert")
    .set("Authorization", `Bearer ${opjToken}`)
    .send({ certPem: rogueCert.certPem });
  assert.equal(verifyRogue.status, 200);
  assert.equal(verifyRogue.body.verification.valid, false);
  assert.equal(verifyRogue.body.verification.chainVerified, false);

  // 5) Admin revokes the OPJ's X.509 certificate -> published to append-only CRL
  const revokeRes = await request(app)
    .post(`/api/pki/revoke/${opjUser.id}`)
    .set("Authorization", `Bearer ${adminToken}`)
    .send({ reason: "KEY_COMPROMISE" });
  assert.equal(revokeRes.status, 200);
  assert.equal(revokeRes.body.revocation.serialNumber, serial);

  // Verify CRL lists the revoked serial and is signed by the Issuing CA
  const crlRes = await request(app)
    .get("/api/pki/crl")
    .set("Authorization", `Bearer ${opjToken}`);
  assert.equal(crlRes.status, 200);
  assert.equal(crlRes.body.crl.revokedCount, 1);
  assert.ok(crlRes.body.crl.caSignatureEd25519);

  // Re-verifying the revoked certificate MUST fail with revoked=true
  const verifyRevoked = await request(app)
    .post("/api/pki/verify-cert")
    .set("Authorization", `Bearer ${opjToken}`)
    .send({ certPem });
  assert.equal(verifyRevoked.body.verification.valid, false);
  assert.equal(verifyRevoked.body.verification.revoked, true);

  // Revoked OPJ is IMMEDIATELY blocked (HTTP 403) from ingesting new evidence
  const blockedIntake = await request(app)
    .post("/api/evidence")
    .set("Authorization", `Bearer ${opjToken}`)
    .field("caseId", openCase.id)
    .field("description", "Attempted intake with revoked X.509 cert")
    .field("collectionPlace", "Yaounde")
    .field("collectionMethod", "Write-blocked")
    .attach("file", Buffer.from("blocked-evidence"), "blocked.log");
  assert.equal(blockedIntake.status, 403);
  assert.match(blockedIntake.body.error, /REVOKED/i);

  // Append-only PostgreSQL trigger blocks deleting from pki_revocations
  await assert.rejects(
    () => pool.query("DELETE FROM pki_revocations WHERE serial_number = $1", [serial]),
    /append-only/i
  );

  // 6) Admin re-issues a fresh X.509 certificate -> OPJ can ingest evidence again
  const reissueRes = await request(app)
    .post(`/api/pki/issue/${opjUser.id}`)
    .set("Authorization", `Bearer ${adminToken}`)
    .send({ validityDays: 365 });
  assert.equal(reissueRes.status, 201);
  assert.notEqual(reissueRes.body.certificate.serialNumber, serial);

  const okIntake = await request(app)
    .post("/api/evidence")
    .set("Authorization", `Bearer ${opjToken}`)
    .field("caseId", openCase.id)
    .field("description", "Valid intake after X.509 re-issuance")
    .field("collectionPlace", "Yaounde")
    .field("collectionMethod", "Write-blocked")
    .attach("file", Buffer.from("valid-evidence"), "valid.log");
  assert.equal(okIntake.status, 201);
});
