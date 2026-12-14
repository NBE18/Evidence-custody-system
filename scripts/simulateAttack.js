/**
 * Live Defense Tamper-Simulation Utility (and Clean Restore)
 *
 * Usage (run from backend/ directory):
 *   node ../scripts/simulateAttack.js file    EV-2026-0001   # Flip 1 byte in encrypted evidence file on disk
 *   node ../scripts/simulateAttack.js db-log  EV-2026-0001   # Bypass DB trigger as superuser & edit a log row
 *   node ../scripts/simulateAttack.js restore EV-2026-0001   # Restore clean backup after live defense demo
 */
import fs from "fs";
import path from "path";
import { loadConfig } from "../backend/src/config.js";
import { createPool } from "../backend/src/db/pool.js";

const [mode, evidenceId] = process.argv.slice(2);
if (!["file", "db-log", "restore"].includes(mode) || !evidenceId) {
  console.error(
    "Usage: node ../scripts/simulateAttack.js <file|db-log|restore> <EVIDENCE_ID>"
  );
  process.exit(1);
}

const config = loadConfig();
const adminDbUrl =
  process.env.ADMIN_DATABASE_URL ||
  "postgres://custody_admin:change_me_admin_password@localhost:5432/custody";
const adminPool = await createPool(
  config.databaseUrl.startsWith("pglite://") ? config.databaseUrl : adminDbUrl
);
const backupDir = path.resolve(config.storageDir, ".demo-backups");
fs.mkdirSync(backupDir, { recursive: true });

try {
  const { rows } = await adminPool.query(
    "SELECT id, storage_path FROM evidence WHERE id = $1",
    [evidenceId]
  );
  if (rows.length === 0) {
    console.error(`Evidence ${evidenceId} not found`);
    process.exit(1);
  }

  const encFilePath = path.resolve(config.storageDir, rows[0].storage_path);
  const fileBackupPath = path.join(backupDir, `${evidenceId}.enc.bak`);
  const logBackupPath = path.join(backupDir, `${evidenceId}.log.json`);

  if (mode === "file") {
    if (!fs.existsSync(fileBackupPath)) {
      fs.copyFileSync(encFilePath, fileBackupPath);
    }
    const buf = fs.readFileSync(encFilePath);
    buf[0] ^= 0xff;
    fs.writeFileSync(encFilePath, buf);
    console.log(
      `[ATTACK SIMULATED] Altered 1 byte of ${rows[0].storage_path} on disk. Run Integrity Verification in UI now!`
    );
  } else if (mode === "db-log") {
    const logRes = await adminPool.query(
      "SELECT id, details FROM custody_log WHERE evidence_id = $1 ORDER BY id DESC LIMIT 1",
      [evidenceId]
    );
    const targetLog = logRes.rows[0];
    if (!fs.existsSync(logBackupPath)) {
      fs.writeFileSync(logBackupPath, JSON.stringify(targetLog), "utf8");
    }

    // Insider DBA bypasses trigger to secretly alter custody history
    await adminPool.query("ALTER TABLE custody_log DISABLE TRIGGER custody_log_no_update");
    await adminPool.query(
      "UPDATE custody_log SET details = $2 WHERE id = $1",
      [targetLog.id, JSON.stringify({ forgedByInsiderDBA: true, note: "Altered custody record" })]
    );
    await adminPool.query("ALTER TABLE custody_log ENABLE TRIGGER custody_log_no_update");
    console.log(
      `[ATTACK SIMULATED] Insider DBA modified custody_log row #${targetLog.id}. Run Integrity Verification in UI now!`
    );
  } else if (mode === "restore") {
    if (fs.existsSync(fileBackupPath)) {
      fs.copyFileSync(fileBackupPath, encFilePath);
      fs.rmSync(fileBackupPath);
      console.log(`[RESTORED] Encrypted vault file restored for ${evidenceId}`);
    }
    if (fs.existsSync(logBackupPath)) {
      const saved = JSON.parse(fs.readFileSync(logBackupPath, "utf8"));
      await adminPool.query("ALTER TABLE custody_log DISABLE TRIGGER custody_log_no_update");
      await adminPool.query(
        "UPDATE custody_log SET details = $2 WHERE id = $1",
        [saved.id, saved.details]
      );
      await adminPool.query("ALTER TABLE custody_log ENABLE TRIGGER custody_log_no_update");
      fs.rmSync(logBackupPath);
      console.log(`[RESTORED] Database custody_log row #${saved.id} restored for ${evidenceId}`);
    }
  }
} finally {
  await adminPool.end();
}
