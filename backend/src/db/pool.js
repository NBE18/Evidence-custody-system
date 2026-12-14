import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import pg from "pg";
import { PGlite } from "@electric-sql/pglite";

// Return BIGINT columns (e.g. timestamps in ms) as JS numbers, not strings.
pg.types.setTypeParser(20, (value) => Number(value));

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_PATH = path.resolve(__dirname, "../../../database/schema.sql");

function normalizePgliteResult(res) {
  const rows = res.rows ?? [];
  return {
    rows,
    rowCount: rows.length > 0 ? rows.length : res.affectedRows ?? 0,
  };
}

/**
 * Wraps an embedded PGlite (real PostgreSQL 16 compiled to WASM) instance
 * with a pg.Pool-compatible interface (.query, .connect, .end) and applies
 * database/schema.sql automatically on first boot.
 */
export async function createEmbeddedPostgres(dataDir = undefined) {
  if (dataDir) fs.mkdirSync(dataDir, { recursive: true });
  const db = new PGlite(dataDir);
  await db.waitReady;

  const check = await db.query(
    "SELECT to_regclass('public.custody_log') AS exists"
  );
  if (!check.rows[0]?.exists) {
    const rawSchema = fs.readFileSync(SCHEMA_PATH, "utf8");
    // Strip pgcrypto extension line if unavailable in WASM build; gen_random_uuid() is built into PG 13+
    const adaptedSchema = rawSchema.replace(
      /CREATE EXTENSION IF NOT EXISTS pgcrypto;/gi,
      "-- gen_random_uuid() is built into PostgreSQL 16"
    );
    await db.exec(adaptedSchema);
  }

  // Serialize pooled transactions via a simple promise mutex so BEGIN/COMMIT
  // on a single embedded connection never interleave.
  let mutex = Promise.resolve();

  const poolAdapter = {
    async query(text, params = []) {
      return normalizePgliteResult(await db.query(text, params));
    },
    async connect() {
      let releaseLock;
      const prev = mutex;
      mutex = new Promise((resolve) => {
        releaseLock = resolve;
      });
      await prev;

      let released = false;
      return {
        async query(text, params = []) {
          return normalizePgliteResult(await db.query(text, params));
        },
        release() {
          if (!released) {
            released = true;
            releaseLock();
          }
        },
      };
    },
    async end() {
      await db.close();
    },
  };

  return poolAdapter;
}

export async function createPool(databaseUrl) {
  if (databaseUrl.startsWith("pglite://")) {
    const target = databaseUrl.slice("pglite://".length);
    const dataDir =
      target === "memory" || target === ":memory:"
        ? undefined
        : path.resolve(process.cwd(), target);
    return createEmbeddedPostgres(dataDir);
  }
  return new pg.Pool({ connectionString: databaseUrl });
}
