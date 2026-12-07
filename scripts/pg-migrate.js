import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { PgDatabase } from '../packages/db/src/pg-database.js';
import { runPgMigrations, getPgMigrationStatus } from '../packages/db/src/pg-migrator.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');

if (typeof process.loadEnvFile === 'function') {
  try {
    const rootEnv = path.resolve(rootDir, '.env');
    if (fs.existsSync(rootEnv)) {
      process.loadEnvFile(rootEnv);
    }
  } catch {}
}

function sanitizeLogError(msg) {
  return String(msg || 'Unknown error').replace(/(postgres(?:ql)?|rediss?):\/\/[^@\s]+@/gi, '$1://[REDACTED]@');
}

const args = new Set(process.argv.slice(2));
const statusOnly = args.has('--status');
const dryRun = args.has('--dry-run');

async function main() {
  const migrationDsn =
    process.env.MIGRATE_DATABASE_URL ||
    process.env.DIRECT_DATABASE_URL ||
    process.env.DATABASE_URL ||
    process.env.POSTGRES_URL ||
    undefined;
  const db = new PgDatabase(migrationDsn ? { connectionString: migrationDsn } : {});
  try {
    if (statusOnly) {
      const status = await getPgMigrationStatus(db);
      console.log(JSON.stringify({ status }, null, 2));
      return;
    }

    const result = await runPgMigrations(db, { dryRun });
    console.log(JSON.stringify({ ok: true, dryRun, ...result }, null, 2));
  } finally {
    await db.close();
  }
}

main().catch((err) => {
  console.error('[pg-migrate] Failed:', sanitizeLogError(err?.message));
  process.exit(1);
});
