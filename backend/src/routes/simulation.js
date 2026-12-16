import fs from "fs";
import path from "path";
import { Router } from "express";
import { HttpError, requireRole } from "../middleware/auth.js";
import {
  lockVaultFileReadOnly,
  unlockVaultFileWritable,
} from "../services/encryptedStorage.js";

/**
 * Interactive Defense Red-Team Attack Lab (ADMIN / INVESTIGATOR only).
 * Allows live demonstration of cryptographic tamper detection and
 * clean one-click snapshot restoration directly from the dashboard.
 */
export function simulationRoutes({
  evidenceRepo,
  storageDir,
  adminPool,
  authenticate,
}) {
  const router = Router();
  router.use(authenticate, requireRole("ADMIN", "INVESTIGATOR"));

  const backupDir = path.resolve(storageDir, ".sim-backups");
  fs.mkdirSync(backupDir, { recursive: true });

  function statePaths(evidenceId) {
    return {
      fileBak: path.join(backupDir, `${evidenceId}.enc.bak`),
      logBak: path.join(backupDir, `${evidenceId}.log.json`),
      hashBak: path.join(backupDir, `${evidenceId}.hash.json`),
    };
  }

  // GET /api/simulation/status/:id -> checks which simulated attacks are currently active
  router.get("/status/:id", async (req, res) => {
    const id = req.params.id;
    const p = statePaths(id);
    res.json({
      evidenceId: id,
      activeAttacks: {
        diskBitFlip: fs.existsSync(p.fileBak),
        insiderLogEdit: fs.existsSync(p.logBak),
        stealthHashOverwrite: fs.existsSync(p.hashBak),
      },
    });
  });

  // POST /api/simulation/attack/:id  { type: "disk_bitflip" | "db_log_edit" | "db_hash_swap" }
  router.post("/attack/:id", async (req, res) => {
    const evidence = await evidenceRepo.findById(req.params.id, {
      organizationId: req.user.organizationId,
    });
    if (!evidence) throw new HttpError(404, "Evidence not found");

    const type = req.body?.type;
    const p = statePaths(evidence.id);
    const encPath = path.resolve(storageDir, evidence.storagePath);

    if (type === "disk_bitflip") {
      if (!fs.existsSync(encPath)) throw new HttpError(404, "Vault file missing");
      if (!fs.existsSync(p.fileBak)) fs.copyFileSync(encPath, p.fileBak);
      unlockVaultFileWritable(encPath);
      const buf = fs.readFileSync(encPath);
      buf[0] ^= 0x01; // Flip exactly 1 single bit in ciphertext
      fs.writeFileSync(encPath, buf);
      return res.json({
        simulated: true,
        type,
        message: `Flipped 1 single bit in encrypted vault file ${evidence.storagePath}. Layer 1 AES-256-GCM & SHA-256 will now flag TAMPERED and quarantine raw export.`,
      });
    }

    if (type === "db_log_edit") {
      if (!adminPool) {
        throw new HttpError(400, "Database simulation requires an active PostgreSQL pool");
      }
      const { logs } = await evidenceRepo.getChainAndAnchor(evidence.id);
      if (logs.length === 0) throw new HttpError(400, "No custody log entries to target");
      const targetLog = logs[logs.length - 1];

      if (!fs.existsSync(p.logBak)) {
        fs.writeFileSync(
          p.logBak,
          JSON.stringify({ id: targetLog.id, details: targetLog.details }),
          "utf8"
        );
      }

      await adminPool.query(
        "ALTER TABLE custody_log DISABLE TRIGGER custody_log_no_update"
      );
      try {
        await adminPool.query(
          "UPDATE custody_log SET details = $2 WHERE id = $1",
          [
            targetLog.id,
            JSON.stringify({
              forgedByInsiderDBA: true,
              alteredNote: "Suspect evidence record secretly altered in PostgreSQL",
            }),
          ]
        );
      } finally {
        await adminPool.query(
          "ALTER TABLE custody_log ENABLE TRIGGER custody_log_no_update"
        );
      }

      return res.json({
        simulated: true,
        type,
        targetLogId: targetLog.id,
        message: `Insider DBA bypassed append-only trigger and forged custody_log row #${targetLog.id}. Layer 2 HMAC-SHA256 hash chain will now pinpoint the exact broken block.`,
      });
    }

    if (type === "db_hash_swap") {
      if (!adminPool) {
        throw new HttpError(400, "Database simulation requires an active PostgreSQL pool");
      }
      if (!fs.existsSync(p.hashBak)) {
        fs.writeFileSync(
          p.hashBak,
          JSON.stringify({ sha256: evidence.sha256 }),
          "utf8"
        );
      }
      const forgedSha = "deadbeef".repeat(8);
      await adminPool.query("UPDATE evidence SET sha256 = $2 WHERE id = $1", [
        evidence.id,
        forgedSha,
      ]);

      return res.json({
        simulated: true,
        type,
        message: `Rogue insider overwrote evidence.sha256 in the evidence table with forged hash (${forgedSha.slice(0, 16)}...). Layer 3 Genesis Block #1 cross-check will expose the mismatch.`,
      });
    }

    throw new HttpError(
      400,
      "type must be one of: disk_bitflip, db_log_edit, db_hash_swap"
    );
  });

  // POST /api/simulation/restore/:id -> cleanly restores all backups for this exhibit
  router.post("/restore/:id", async (req, res) => {
    const evidence = await evidenceRepo.findById(req.params.id, {
      organizationId: req.user.organizationId,
    });
    if (!evidence) throw new HttpError(404, "Evidence not found");

    const p = statePaths(evidence.id);
    const encPath = path.resolve(storageDir, evidence.storagePath);
    const restored = [];

    if (fs.existsSync(p.fileBak)) {
      unlockVaultFileWritable(encPath);
      fs.copyFileSync(p.fileBak, encPath);
      lockVaultFileReadOnly(encPath);
      fs.rmSync(p.fileBak, { force: true });
      restored.push("disk_bitflip");
    }

    if (fs.existsSync(p.logBak) && adminPool) {
      const saved = JSON.parse(fs.readFileSync(p.logBak, "utf8"));
      await adminPool.query(
        "ALTER TABLE custody_log DISABLE TRIGGER custody_log_no_update"
      );
      try {
        await adminPool.query(
          "UPDATE custody_log SET details = $2 WHERE id = $1",
          [saved.id, saved.details]
        );
      } finally {
        await adminPool.query(
          "ALTER TABLE custody_log ENABLE TRIGGER custody_log_no_update"
        );
      }
      fs.rmSync(p.logBak, { force: true });
      restored.push("db_log_edit");
    }

    if (fs.existsSync(p.hashBak) && adminPool) {
      const saved = JSON.parse(fs.readFileSync(p.hashBak, "utf8"));
      await adminPool.query("UPDATE evidence SET sha256 = $2 WHERE id = $1", [
        evidence.id,
        saved.sha256,
      ]);
      fs.rmSync(p.hashBak, { force: true });
      restored.push("db_hash_swap");
    }

    res.json({
      restored: true,
      clearedAttacks: restored,
      message:
        restored.length > 0
          ? `Restored clean forensic snapshot (${restored.join(", ")}). Vault integrity should now verify 100% INTACT.`
          : "No active simulated attacks found for this exhibit.",
    });
  });

  return router;
}
