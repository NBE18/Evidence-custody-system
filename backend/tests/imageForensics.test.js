import { test, before, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import fs from "fs";
import os from "os";
import path from "path";
import sharp from "sharp";
import request from "supertest";
import jwt from "jsonwebtoken";
import { createApp } from "../src/app.js";
import { hashPassword } from "../src/services/passwords.js";
import {
  memoryUserRepo,
  memoryCaseRepo,
  memoryEvidenceRepo,
} from "./helpers/memoryRepos.js";

const JWT_SECRET = "img-forensics-test-jwt";
const FILE_KEY = "4a8e21c7f5b930d46e18a2c97f3b50d1e8c4a6297b0d53e1f8a2c64d9b7e3015";
const HMAC_KEY = "9c4f18e7a2b503d6e819f4c27a5b30d8f6e1c4a92b7d05e38f1a6c4d9b2e7051";

let app, userRepo, caseRepo, evidenceRepo, storageDir, tokens, users, openCase, preHash;

before(async () => {
  preHash = await hashPassword("ForensicPass99!");
});

beforeEach(async () => {
  storageDir = fs.mkdtempSync(path.join(os.tmpdir(), "deccs-img-test-"));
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
    title: "Forged Receipt Image Investigation",
    description: "Image forensics validation",
    createdBy: users.INVESTIGATOR.id,
  });
});

afterEach(() => {
  fs.rmSync(storageDir, { recursive: true, force: true });
});

const as = (role) => ({ Authorization: `Bearer ${tokens[role]}` });

async function makeSampleJpeg({ width = 720, height = 540 } = {}) {
  return sharp({
    create: {
      width,
      height,
      channels: 3,
      background: { r: 210, g: 195, b: 170 },
    },
  })
    .jpeg({ quality: 88 })
    .toBuffer();
}

async function sealExhibit(filename, buffer) {
  const res = await request(app)
    .post("/api/evidence")
    .set(as("INVESTIGATOR"))
    .field("caseId", openCase.id)
    .field("description", "Seized photo exhibit")
    .field("collectionPlace", "Yaounde Forensics Unit")
    .field("collectionMethod", "ISO/IEC 27037 mobile extraction")
    .attach("file", buffer, filename);
  return res.body.evidence;
}

test("ExifTool worker extracts grouped metadata, detects Photoshop XMP signature & stripped EXIF, and cleans temp dir", async () => {
  const jpeg = await makeSampleJpeg();
  // Inject XMP Photoshop CreatorTool packet right before EOI (or inside buffer) to test editor detection
  const xmpSnippet = Buffer.from(
    '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF><rdf:Description xmp:CreatorTool="Adobe Photoshop 25.0"/></rdf:RDF></x:xmpmeta>'
  );
  // Insert APP1 XMP segment right after SOI (FF D8)
  const app1Len = Buffer.alloc(2);
  app1Len.writeUInt16BE(xmpSnippet.length + 2);
  const editedJpeg = Buffer.concat([
    jpeg.subarray(0, 2),
    Buffer.from([0xff, 0xe1]),
    app1Len,
    xmpSnippet,
    jpeg.subarray(2),
  ]);

  const ev = await sealExhibit("suspect_receipt.jpg", editedJpeg);
  const res = await request(app)
    .post("/api/forensics/exiftool")
    .set(as("ANALYST"))
    .send({ evidenceId: ev.id });

  assert.equal(res.status, 200);
  assert.equal(res.body.tempDirCleaned, true);
  assert.match(res.body.report.outputSha256, /^[0-9a-f]{64}$/);
  assert.ok(res.body.report.groups["File Structure"].length >= 4);
  const anomalyCodes = res.body.report.anomalies.map((a) => a.code);
  assert.ok(anomalyCodes.includes("ANOMALY_EDITING_SOFTWARE"));
  assert.ok(anomalyCodes.includes("ANOMALY_STRIPPED_EXIF"));
});

test("ELA worker generates amplified heatmap PNG + metrics, flags lossless PNG advisory, and seals IMAGE_FORENSICS_EXECUTED to custody + proof bundle", async () => {
  const jpeg = await makeSampleJpeg({ width: 160, height: 120 });
  const evJpg = await sealExhibit("evidence_photo.jpg", jpeg);

  const elaRes = await request(app)
    .post("/api/forensics/ela")
    .set(as("ANALYST"))
    .send({ evidenceId: evJpg.id, quality: 92, scale: 18, colorMode: "false-color" });

  assert.equal(elaRes.status, 200);
  assert.equal(elaRes.body.tempDirCleaned, true);
  assert.equal(elaRes.body.report.isLosslessFormat, false);
  assert.match(elaRes.body.report.elaHeatmapDataUrl, /^data:image\/png;base64,/);
  assert.match(elaRes.body.report.originalPreviewDataUrl, /^data:image\/png;base64,/);
  assert.equal(typeof elaRes.body.report.metrics.mean_error_level, "number");
  assert.equal(typeof elaRes.body.report.metrics.std_deviation, "number");
  assert.match(elaRes.body.report.outputSha256, /^[0-9a-f]{64}$/);

  // Seal ELA analysis into immutable custody ledger
  const seal = await request(app)
    .post("/api/forensics/seal")
    .set(as("ANALYST"))
    .send({
      evidenceId: evJpg.id,
      toolId: "ela",
      toolName: elaRes.body.report.tool.name,
      toolVersion: elaRes.body.report.tool.version,
      parameters: elaRes.body.report.tool.parameters,
      outputSha256: elaRes.body.report.outputSha256,
      summaryNotes: "ELA completed at quality 92, scale 18x",
    });
  assert.equal(seal.status, 200);
  assert.equal(seal.body.custodyEntry.action, "IMAGE_FORENSICS_EXECUTED");

  // Confirm Courtroom Verifier & Proof Bundle expose verifiedImageForensics
  const pub = await request(app)
    .post("/api/public/verify")
    .send({ evidenceId: evJpg.id });
  assert.equal(pub.body.verifiedImageForensics.length, 1);
  assert.equal(
    pub.body.verifiedImageForensics[0].outputSha256,
    elaRes.body.report.outputSha256
  );

  // Lossless PNG triggers forensic losslessNotice
  const pngBuf = await sharp({
    create: { width: 80, height: 60, channels: 3, background: { r: 40, g: 80, b: 120 } },
  })
    .png()
    .toBuffer();
  const evPng = await sealExhibit("screenshot.png", pngBuf);
  const pngEla = await request(app)
    .post("/api/forensics/ela")
    .set(as("ANALYST"))
    .send({ evidenceId: evPng.id });
  assert.equal(pngEla.status, 200);
  assert.equal(pngEla.body.report.isLosslessFormat, true);
  assert.match(pngEla.body.report.losslessNotice, /lossless/i);
});

test("Binary/Trailer inspector catches appended ZIP payload after JPEG EOI (FF D9) and blocks tampered exhibits with 409", async () => {
  const cleanJpeg = await makeSampleJpeg({ width: 64, height: 64 });
  const hiddenZip = Buffer.concat([
    Buffer.from([0x50, 0x4b, 0x03, 0x04]),
    Buffer.from("SECRET_HIDDEN_LEDGER_DATA"),
  ]);
  const stegoJpeg = Buffer.concat([cleanJpeg, hiddenZip]);

  const ev = await sealExhibit("stego_photo.jpg", stegoJpeg);
  const res = await request(app)
    .post("/api/forensics/trailer-check")
    .set(as("ANALYST"))
    .send({ evidenceId: ev.id });

  assert.equal(res.status, 200);
  assert.equal(res.body.tempDirCleaned, true);
  assert.equal(res.body.report.verdict, "ANOMALY_DETECTED");
  assert.equal(res.body.report.inspection.extensionMatchesMagic, true);
  assert.equal(res.body.report.inspection.trailingBytesCount, hiddenZip.length);
  assert.ok(
    res.body.report.inspection.detectedEmbeddedSignatures.some((s) => /ZIP/i.test(s))
  );
  assert.ok(res.body.report.inspection.hexPreview.startsWith("50 4B 03 04"));

  // Tamper file on disk -> quarantine blocks image forensics (409)
  const encPath = path.join(storageDir, ev.storagePath);
  fs.chmodSync(encPath, 0o600);
  const diskBytes = fs.readFileSync(encPath);
  diskBytes[0] ^= 0xff;
  fs.writeFileSync(encPath, diskBytes);

  const blocked = await request(app)
    .post("/api/forensics/trailer-check")
    .set(as("ANALYST"))
    .send({ evidenceId: ev.id });
  assert.equal(blocked.status, 409);
  assert.match(blocked.body.error, /quarantined/i);
});
