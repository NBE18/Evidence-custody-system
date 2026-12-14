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
  } else {
    // Auto-migrate existing local vaults to include dual-party handovers table
    const handoverCheck = await db.query(
      "SELECT to_regclass('public.custody_handovers') AS exists"
    );
    if (!handoverCheck.rows[0]?.exists) {
      await db.exec(`
        DO $$ BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'handover_status') THEN
            CREATE TYPE handover_status AS ENUM ('PENDING', 'ACCEPTED', 'REJECTED', 'CANCELLED');
          END IF;
        END $$;
        CREATE TABLE custody_handovers (
          id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
          evidence_id       TEXT            NOT NULL REFERENCES evidence(id),
          from_user_id      UUID            NOT NULL REFERENCES users(id),
          to_user_id        UUID            NOT NULL REFERENCES users(id),
          handover_code     TEXT            NOT NULL,
          reason            TEXT            NOT NULL,
          proposed_status   evidence_status NOT NULL,
          status            handover_status NOT NULL DEFAULT 'PENDING',
          rejection_reason  TEXT,
          created_at        BIGINT          NOT NULL,
          resolved_at       BIGINT
        );
        CREATE INDEX IF NOT EXISTS idx_handovers_recipient ON custody_handovers (to_user_id, status);
        GRANT SELECT, INSERT, UPDATE ON custody_handovers TO custody_app;
      `);
    }

    // Ensure ANALYSIS_EXECUTED exists in custody_action enum for existing local vaults
    await db.exec(`
      DO $$ BEGIN
        IF NOT EXISTS (
          SELECT 1 FROM pg_enum e
          JOIN pg_type t ON t.oid = e.enumtypid
          WHERE t.typname = 'custody_action' AND e.enumlabel = 'ANALYSIS_EXECUTED'
        ) THEN
          ALTER TYPE custody_action ADD VALUE 'ANALYSIS_EXECUTED';
        END IF;
        IF NOT EXISTS (
          SELECT 1 FROM pg_enum e
          JOIN pg_type t ON t.oid = e.enumtypid
          WHERE t.typname = 'custody_action' AND e.enumlabel = 'IMAGE_FORENSICS_EXECUTED'
        ) THEN
          ALTER TYPE custody_action ADD VALUE 'IMAGE_FORENSICS_EXECUTED';
        END IF;
      END $$;
      ALTER TABLE cases ADD COLUMN IF NOT EXISTS cited_articles JSONB NOT NULL DEFAULT '[]'::jsonb;
    `);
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
