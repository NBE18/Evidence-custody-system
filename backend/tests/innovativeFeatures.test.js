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
import { buildMerkleTree, verifyMerkleProof } from "../src/services/merkleTree.js";
import {
  memoryUserRepo,
  memoryCaseRepo,
  memoryEvidenceRepo,
  memoryHandoverRepo,
} from "./helpers/memoryRepos.js";

const JWT_SECRET = "innovative-test-jwt";
const FILE_KEY = "4a8e21c7f5b930d46e18a2c97f3b50d1e8c4a6297b0d53e1f8a2c64d9b7e3015";
const HMAC_KEY = "9c4f18e7a2b503d6e819f4c27a5b30d8f6e1c4a92b7d05e38f1a6c4d9b2e7051";

let app, userRepo, caseRepo, evidenceRepo, handoverRepo, storageDir, tokens, users, openCase, preHash;

before(async () => {
  preHash = await hashPassword("ForensicPass99!");
});

beforeEach(async () => {
  storageDir = fs.mkdtempSync(path.join(os.tmpdir(), "deccs-innov-"));
  userRepo = memoryUserRepo();
  caseRepo = memoryCaseRepo(userRepo);
  evidenceRepo = memoryEvidenceRepo(userRepo, caseRepo);
  handoverRepo = memoryHandoverRepo(userRepo, evidenceRepo);

  app = createApp({
    userRepo,
    caseRepo,
    evidenceRepo,
    handoverRepo,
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
    title: "Cross-Border Crypto Fraud - Yaounde",
    description: "Multi-exhibit forensic case",
    createdBy: users.INVESTIGATOR.id,
  });
});

afterEach(() => {
  fs.rmSync(storageDir, { recursive: true, force: true });
});

const as = (role) => ({ Authorization: `Bearer ${tokens[role]}` });

async function sealSample(content = "Exhibit payload alpha") {
  return request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Seized smartphone image")
    .field("collectionPlace", "Yaounde Cyber Lab")
    .field("collectionMethod", "Write-blocked physical extraction")
    .attach("file", Buffer.from(content), "phone_dump.bin");
}

test("Merkle tree builds deterministic root and validates inclusion proofs (rejects forged leaf)", () => {
  const leaves = ["EV-1:aaa:111", "EV-2:bbb:222", "EV-3:ccc:333", "EV-4:ddd:444", "EV-5:eee:555"];
  const tree = buildMerkleTree(leaves);
  assert.match(tree.root, /^[0-9a-f]{64}$/);
  for (let i = 0; i < leaves.length; i++) {
    const proof = tree.getProof(i);
    assert.equal(verifyMerkleProof(leaves[i], proof, tree.root), true);
    assert.equal(verifyMerkleProof("EV-FAKE:zzz:999", proof, tree.root), false);
  }
});

test("Public Courtroom Verifier validates exhibit by SHA-256 without login and catches altered file hash", async () => {
  const raw = "Courtroom audio recording 2026";
  const sha = crypto.createHash("sha256").update(raw).digest("hex");
  const sealed = (await sealSample(raw)).body.evidence;

  // Judge verifies with NO Authorization header
  const ok = await request(app)
    .post("/api/public/verify")
    .send({ evidenceId: sealed.id, sha256: sha });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.found, true);
  assert.equal(ok.body.verdict, "VERIFIED_AUTHENTIC");
  assert.equal(ok.body.submittedHashMatches, true);
  assert.match(ok.body.merkle.globalRoot, /^[0-9a-f]{64}$/);

  // Defense attorney submits altered copy's SHA-256 -> FILE_HASH_MISMATCH
  const bad = await request(app)
    .post("/api/public/verify")
    .send({ evidenceId: sealed.id, sha256: "f".repeat(64) });
  assert.equal(bad.body.verdict, "FILE_HASH_MISMATCH");
  assert.equal(bad.body.submittedHashMatches, false);
});

test("Portable Forensic Proof Bundle (.deccs.json) includes verified Merkle inclusion proof", async () => {
  const ev1 = (await sealSample("Item 1")).body.evidence;
  await sealSample("Item 2");

  const res = await request(app)
    .get(`/api/evidence/${ev1.id}/proof-bundle.json`)
    .set(as("AUDITOR"));
  assert.equal(res.status, 200);
  const bundle = JSON.parse(res.text);
  assert.equal(bundle.schemaVersion, "DECCS-PROOF-1.0");
  assert.equal(bundle.integrityVerification.overallValid, true);
  assert.equal(
    verifyMerkleProof(
      bundle.merkleProof.leafPreimage,
      bundle.merkleProof.proofPath,
      bundle.merkleProof.globalMerkleRoot
    ),
    true
  );
});

test("Dual-party custody handover requires recipient countersignature and blocks handover if tampered", async () => {
  const ev = (await sealSample("Sensitive banking logs")).body.evidence;

  // Step 1: Investigator initiates handover to Analyst
  const init = await request(app)
    .post("/api/handovers")
    .set(as("INVESTIGATOR"))
    .send({
      evidenceId: ev.id,
      toUserId: users.ANALYST.id,
      reason: "Dual-signed transfer to digital forensics lab",
    });
  assert.equal(init.status, 201);
  assert.equal(init.body.handover.status, "PENDING");
  assert.match(init.body.handover.handoverCode, /^HND-[0-9A-F]{6}$/);

  // Investigator cannot accept their own handover
  const selfAccept = await request(app)
    .post(`/api/handovers/${init.body.handover.id}/accept`)
    .set(as("INVESTIGATOR"));
  assert.equal(selfAccept.status, 403);

  // Tamper file on disk before recipient signs -> Pre-Transfer Integrity Gate blocks handover (409)!
  await request(app)
    .post(`/api/simulation/attack/${ev.id}`)
    .set(as("ADMIN"))
    .send({ type: "disk_bitflip" });

  const blocked = await request(app)
    .post(`/api/handovers/${init.body.handover.id}/accept`)
    .set(as("ANALYST"));
  assert.equal(blocked.status, 409);

  // Restore clean file -> Analyst countersigns successfully!
  await request(app)
    .post(`/api/simulation/restore/${ev.id}`)
    .set(as("ADMIN"));

  const accepted = await request(app)
    .post(`/api/handovers/${init.body.handover.id}/accept`)
    .set(as("ANALYST"));
  assert.equal(accepted.status, 200);
  assert.equal(accepted.body.handover.status, "ACCEPTED");
  assert.equal(accepted.body.evidence.currentHolder, users.ANALYST.id);
  assert.match(accepted.body.logEntry.details, /DUAL_PARTY_COUNTERSIGNED/);
});
