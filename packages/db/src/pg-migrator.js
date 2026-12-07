import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_MIGRATIONS_DIR = path.resolve(__dirname, '../migrations');

const PG_MIGRATION_ADVISORY_LOCK_ID = 72819401;

export function calculateMigrationChecksum(sqlContent) {
  return crypto.createHash('sha256').update(sqlContent.replace(/\r\n/g, '\n'), 'utf8').digest('hex');
}

/**
 * Loads sorted `.sql` migration files from packages/db/migrations (or custom dir).
 * Expected filename prefix: `NNNN_description.sql`.
 */
export async function loadSqlMigrations(migrationsDir = DEFAULT_MIGRATIONS_DIR) {
  const entries = await fs.readdir(migrationsDir, { withFileTypes: true });
  const files = entries
    .filter((e) => e.isFile() && /^\d+_.+\.sql$/i.test(e.name))
    .map((e) => e.name)
    .sort((a, b) => a.localeCompare(b));

  const migrations = [];
  for (const filename of files) {
    const version = filename.split('_')[0];
    const name = filename.replace(/^\d+_/, '').replace(/\.sql$/i, '');
    const fullPath = path.join(migrationsDir, filename);
    const sql = await fs.readFile(fullPath, 'utf8');
    migrations.push({
      version,
      name,
      filename,
      checksum: calculateMigrationChecksum(sql),
      sql
    });
  }
  return migrations;
}

/**
 * Applies versioned PostgreSQL migrations under a session-level PostgreSQL advisory lock
 * so concurrent containers/serverless cold starts never race DDL execution.
 * Detects modified already-applied migrations via SHA-256 checksum verification.
 */
export async function runPgMigrations(pgDb, options = {}) {
  const migrationsDir = options.migrationsDir || DEFAULT_MIGRATIONS_DIR;
  const migrations = await loadSqlMigrations(migrationsDir);
  if (migrations.length === 0) {
    return { applied: [], skipped: [] };
  }

  const hasAdmission =
    typeof pgDb._acquireSlot === 'function' && typeof pgDb._connectClientWithDeadline === 'function';
  if (hasAdmission) {
    await pgDb._acquireSlot();
  }

  let client;
  let clientGuard = null;
  let destroyClient = false;
  try {
    client = hasAdmission ? await pgDb._connectClientWithDeadline() : await pgDb.pool.connect();
    clientGuard = typeof pgDb._attachLeasedClientGuard === 'function' ? pgDb._attachLeasedClientGuard(client) : null;
  } catch (err) {
    if (hasAdmission && typeof pgDb._releaseSlot === 'function') {
      pgDb._releaseSlot();
    }
    throw err;
  }

  const applied = [];
  const skipped = [];

  try {
    await client.query('SELECT pg_advisory_lock($1)', [PG_MIGRATION_ADVISORY_LOCK_ID]);

    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        version TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        checksum TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    const existingRows = await client.query('SELECT version, name, checksum FROM schema_migrations');
    const existingByVersion = new Map(existingRows.rows.map((r) => [r.version, r]));

    for (const mig of migrations) {
      const recorded = existingByVersion.get(mig.version);
      if (recorded) {
        if (recorded.checksum !== mig.checksum) {
          throw new Error(
            `Checksum mismatch on migration ${mig.filename} (recorded ${recorded.checksum}, disk ${mig.checksum}). Create a new migration version instead of editing applied migrations.`
          );
        }
        skipped.push(mig.filename);
        continue;
      }

      if (options.dryRun) {
        applied.push(`${mig.filename} (dry-run)`);
        continue;
      }

      await client.query('BEGIN');
      try {
        await client.query(mig.sql);
        await client.query(
          `INSERT INTO schema_migrations (version, name, checksum)
           VALUES ($1, $2, $3)
           ON CONFLICT (version) DO NOTHING`,
          [mig.version, mig.name, mig.checksum]
        );
        await client.query('COMMIT');
        applied.push(mig.filename);
      } catch (err) {
        try {
          await client.query('ROLLBACK');
        } catch {
          destroyClient = true;
        }
        throw err;
      }
    }

    return { applied, skipped };
  } finally {
    const hadAsyncError = clientGuard?.hasErrored?.() || false;
    clientGuard?.detach?.();
    if (!destroyClient && !hadAsyncError) {
      try {
        await client.query('SELECT pg_advisory_unlock($1)', [PG_MIGRATION_ADVISORY_LOCK_ID]);
      } catch {
        destroyClient = true;
      }
    }
    try {
      client.release(destroyClient || hadAsyncError);
    } catch {
      try {
        client.release();
      } catch {}
    }
    if (hasAdmission && typeof pgDb._releaseSlot === 'function') {
      pgDb._releaseSlot();
    }
  }
}

export async function getPgMigrationStatus(pgDb, migrationsDir = DEFAULT_MIGRATIONS_DIR) {
  const migrations = await loadSqlMigrations(migrationsDir);
  const existsRes = await pgDb.queryOne(`SELECT to_regclass('schema_migrations') AS table_name`);
  if (!existsRes?.table_name) {
    return migrations.map((m) => ({
      version: m.version,
      filename: m.filename,
      applied: false,
      checksumMatches: null
    }));
  }

  const rows = await pgDb.queryAll('SELECT version, checksum, applied_at FROM schema_migrations');
  const map = new Map(rows.map((r) => [r.version, r]));
  return migrations.map((m) => {
    const rec = map.get(m.version);
    return {
      version: m.version,
      filename: m.filename,
      applied: Boolean(rec),
      checksumMatches: rec ? rec.checksum === m.checksum : null,
      appliedAt: rec?.applied_at || null
    };
  });
}
