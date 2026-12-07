/**
 * Non-destructive legacy SQLite -> PostgreSQL Phase 1 inventory/export utility.
 * Reads an existing SQLite database file (read-only) and produces a JSON snapshot
 * mapped to Phase 1 PostgreSQL entities without modifying or discarding legacy records.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { Database } from '../packages/db/src/database.js';

const sourcePath = process.argv[2] || process.env.LEGACY_SQLITE_PATH || './data/youpi_pg.sqlite';
const outPath = process.argv[3] || '';

async function main() {
  const resolved = path.resolve(sourcePath);
  const exists = await fs.access(resolved).then(() => true).catch(() => false);
  if (!exists) {
    console.log(JSON.stringify({
      ok: true,
      sourcePath: resolved,
      found: false,
      message: 'No legacy SQLite file present at target path; nothing discarded.'
    }, null, 2));
    return;
  }

  const db = new Database({ dbPath: resolved, allowLegacyInProduction: true });
  try {
    const safeQueryAll = (sql) => {
      try {
        return db.queryAll(sql);
      } catch {
        return [];
      }
    };

    const snapshot = {
      exportedAt: new Date().toISOString(),
      sourcePath: resolved,
      tables: {
        merchants: safeQueryAll('SELECT id, name, webhook_url, fee_mode, created_at FROM merchants'),
        receivingAccounts: safeQueryAll('SELECT id, merchant_id, label, vpa, payee_name, is_active FROM receiving_accounts'),
        paymentSessions: safeQueryAll('SELECT id, merchant_id, order_id, amount_paise, currency, status, expires_at, created_at FROM payment_sessions'),
        transactionObservations: safeQueryAll('SELECT id, merchant_id, receiving_account_id, source, amount_paise, attribution_status, observed_at FROM transaction_observations'),
        webhookEvents: safeQueryAll('SELECT id, merchant_id, payment_session_id, event_type, status, attempts, created_at FROM webhook_events'),
        auditLogs: safeQueryAll('SELECT id, actor_type, action, entity_type, entity_id, created_at FROM audit_logs')
      }
    };

    if (outPath) {
      await fs.writeFile(path.resolve(outPath), JSON.stringify(snapshot, null, 2), 'utf8');
    }

    console.log(JSON.stringify({
      ok: true,
      sourcePath: resolved,
      counts: Object.fromEntries(Object.entries(snapshot.tables).map(([k, v]) => [k, v.length])),
      outputFile: outPath ? path.resolve(outPath) : null
    }, null, 2));
  } finally {
    db.close();
  }
}

main().catch((err) => {
  console.error('[export-sqlite-legacy] Failed:', err.message);
  process.exit(1);
});
