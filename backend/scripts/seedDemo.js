// Seeds realistic Cameroon cybercrime investigation users, cases, and evidence for demo/defense.
import fs from "fs";
import path from "path";
import { Readable } from "stream";
import { loadConfig } from "../src/config.js";
import { createPool } from "../src/db/pool.js";
import { createUserRepo } from "../src/repositories/userRepo.js";
import { createCaseRepo } from "../src/repositories/caseRepo.js";
import { createEvidenceRepo } from "../src/repositories/evidenceRepo.js";
import { hashPassword } from "../src/services/passwords.js";
import { sealEvidenceStream } from "../src/services/encryptedStorage.js";

const config = loadConfig();
const pool = await createPool(config.databaseUrl);

const DEMO_ACCOUNTS = [
  { fullName: "Commissaire Admin", email: "admin@cyber.cm", role: "ADMIN" },
  { fullName: "Inspector Njume Brian", email: "investigator@cyber.cm", role: "INVESTIGATOR" },
  { fullName: "Forensic Analyst Ndifor", email: "analyst@cyber.cm", role: "ANALYST" },
  { fullName: "Judicial Auditor Mbah", email: "auditor@cyber.cm", role: "AUDITOR" },
];
const DEMO_PASSWORD = "CyberDefense2026!";

try {
  const userRepo = createUserRepo(pool);
  const caseRepo = createCaseRepo(pool);
  const evidenceRepo = createEvidenceRepo(pool);
  const passwordHash = await hashPassword(DEMO_PASSWORD);

  const byRole = {};
  for (const acct of DEMO_ACCOUNTS) {
    let existing = await userRepo.findByEmailWithPassword(acct.email);
    if (!existing) {
      existing = await userRepo.create({ ...acct, passwordHash });
      console.log(`Created ${acct.role}: ${acct.email}`);
    } else {
      console.log(`Exists  ${acct.role}: ${acct.email}`);
    }
    byRole[acct.role] = existing;
  }

  const existingCases = await caseRepo.list();
  if (existingCases.length === 0) {
    const demoCase = await caseRepo.create({
      title: "Mobile Money SIM-Swap & Phishing Ring — Douala / Buea",
      description:
        "Joint cybercrime investigation under Law No. 2010/012 involving unauthorized SIM swaps and mobile wallet drains.",
      createdBy: byRole.INVESTIGATOR.id,
    });

    fs.mkdirSync(config.storageDir, { recursive: true });
    const evId = await evidenceRepo.nextId();
    const relPath = `${evId}.enc`;
    const destPath = path.resolve(config.storageDir, relPath);
    const sampleData = Buffer.from(
      "SQLITE3_FORENSIC_EXTRACTION::IMEI=354891029384712::SUSPECT_TRANSFERS=142::MOMO_TX_REF=CM-9928172\n"
    );

    const sealed = await sealEvidenceStream(
      Readable.from(sampleData),
      destPath,
      config.fileEncryptionKey
    );

    await evidenceRepo.createWithInitialLog({
      evidence: {
        id: evId,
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
        deviceInfo: "Samsung SM-A546B | IMEI: 354891029384712",
        acquisitionNotes: "Acquired on Faraday bag isolation with hardware write-blocker",
        collectedBy: byRole.INVESTIGATOR.id,
        collectedAt: Date.now() - 3600_000,
        collectionPlace: "Akwa Cyber Unit, Douala",
        collectionMethod: "ISO/IEC 27037 Logical Forensics Extraction",
      },
      hmacKey: config.chainHmacKey,
    });

    await evidenceRepo.appendLog({
      evidenceId: evId,
      userId: byRole.INVESTIGATOR.id,
      action: "TRANSFERRED",
      details: {
        fromUserId: byRole.INVESTIGATOR.id,
        fromUserName: byRole.INVESTIGATOR.fullName,
        toUserId: byRole.ANALYST.id,
        toUserName: byRole.ANALYST.fullName,
        toUserRole: "ANALYST",
        reason: "Handover to Digital Forensics Lab for deleted SMS & MoMo artifact recovery",
        newStatus: "IN_ANALYSIS",
      },
      newHolderId: byRole.ANALYST.id,
      newStatus: "IN_ANALYSIS",
      timestampMs: Date.now() - 1800_000,
      hmacKey: config.chainHmacKey,
    });

    await evidenceRepo.appendLog({
      evidenceId: evId,
      userId: byRole.ANALYST.id,
      action: "ANALYZED",
      details: {
        tool: "Autopsy 4.21 & Cellebrite Physical Analyzer",
        findings: "Recovered 142 SIM-swap OTP interception records matching victim timeline",
        status: "IN_ANALYSIS",
      },
      newStatus: "IN_ANALYSIS",
      timestampMs: Date.now() - 600_000,
      hmacKey: config.chainHmacKey,
    });

    const evId2 = await evidenceRepo.nextId();
    const relPath2 = `${evId2}.enc`;
    const destPath2 = path.resolve(config.storageDir, relPath2);
    const sampleData2 = Buffer.from(
      "WHATSAPP_CRYPT14_ARCHIVE::ACCOUNT=+237677001924::EXTRACTED_UTC=2026-12-14::CHAT_RECORDS=418\n"
    );
    const sealed2 = await sealEvidenceStream(
      Readable.from(sampleData2),
      destPath2,
      config.fileEncryptionKey
    );

    await evidenceRepo.createWithInitialLog({
      evidence: {
        id: evId2,
        caseId: demoCase.id,
        description: "Encrypted WhatsApp message store backup extracted from suspect SD card",
        originalFilename: "whatsapp_db_backup.crypt14",
        mimeType: "application/octet-stream",
        sizeBytes: sealed2.sizeBytes,
        sha256: sealed2.sha256,
        md5: sealed2.md5,
        encryptedSha256: sealed2.encryptedSha256,
        encryptionIv: sealed2.encryptionIv,
        encryptionTag: sealed2.encryptionTag,
        storagePath: relPath2,
        deviceInfo: "SanDisk Ultra 64GB microSD | S/N SD-2026-CM841",
        acquisitionNotes: "Write-blocked forensic card reader; verified SHA-256 on intake",
        collectedBy: byRole.INVESTIGATOR.id,
        collectedAt: Date.now() - 900_000,
        collectionPlace: "Molyko Cyber Unit, Buea",
        collectionMethod: "ISO/IEC 27037 Bitstream Image Extraction",
      },
      hmacKey: config.chainHmacKey,
    });

    console.log(`Seeded case ${demoCase.caseNumber} and exhibits ${evId}, ${evId2}`);
  }

  console.log(`\nDemo accounts ready (password for all: ${DEMO_PASSWORD})`);
} finally {
  await pool.end();
}
