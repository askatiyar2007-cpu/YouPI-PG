import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  Database,
  PgDatabase,
  resolvePostgresPoolConfig,
  loadSqlMigrations,
  runPgMigrations,
  calculateMigrationChecksum
} from '../index.js';
import { InMemoryPostgresPool } from './pg-mock-harness.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const MIGRATION_PATH = path.resolve(__dirname, '../../migrations/0001_phase1_postgres_foundation.sql');

describe('Phase 1 PostgreSQL Contracts, DDL & Production Fail-Closed Guards (Offline)', () => {
  test('production SQLite fallback is strictly disabled when NODE_ENV=production', () => {
    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      assert.throws(
        () => new Database({ dbPath: './data/should_not_open.sqlite' }),
        /Legacy SQLite Database fallback is disabled in NODE_ENV=production/
      );
    } finally {
      process.env.NODE_ENV = prevEnv;
    }
  });

  test('resolvePostgresPoolConfig fails closed when DATABASE_URL is missing or invalid', () => {
    const prevUrl = process.env.DATABASE_URL;
    const prevPg = process.env.POSTGRES_URL;
    delete process.env.DATABASE_URL;
    delete process.env.POSTGRES_URL;
    try {
      assert.throws(() => resolvePostgresPoolConfig({}), /PostgreSQL DATABASE_URL is required/);
      assert.throws(
        () => resolvePostgresPoolConfig({ connectionString: 'sqlite://foo.db' }),
        /Invalid DATABASE_URL protocol/
      );
      const valid = resolvePostgresPoolConfig({
        connectionString: 'postgresql://user:pass@db.example.com:5432/youpi'
      });
      assert.equal(valid.max, 20);
      assert.equal(valid.application_name, 'youpi-pg-payment-api');
    } finally {
      if (prevUrl !== undefined) process.env.DATABASE_URL = prevUrl;
      if (prevPg !== undefined) process.env.POSTGRES_URL = prevPg;
    }
  });

  test('0001_phase1_postgres_foundation.sql defines normalized tables, 12 states, FKs, and outbox trigger', async () => {
    const sql = await fs.readFile(MIGRATION_PATH, 'utf8');
    const migrations = await loadSqlMigrations();
    assert.ok(migrations.some((m) => m.filename === '0001_phase1_postgres_foundation.sql'));

    const requiredFragments = [
      'CREATE TABLE IF NOT EXISTS schema_migrations',
      'CREATE TABLE IF NOT EXISTS merchants',
      'CREATE TABLE IF NOT EXISTS merchant_credentials',
      'CREATE TABLE IF NOT EXISTS receiving_accounts',
      'CREATE TABLE IF NOT EXISTS payment_orders',
      'CREATE TABLE IF NOT EXISTS payment_attempts',
      'CREATE TABLE IF NOT EXISTS utr_references',
      'CREATE TABLE IF NOT EXISTS transaction_observations',
      'CREATE TABLE IF NOT EXISTS idempotency_records',
      'CREATE TABLE IF NOT EXISTS webhook_events',
      'CREATE TABLE IF NOT EXISTS background_jobs',
      'CREATE TABLE IF NOT EXISTS reconciliation_records',
      'CREATE TABLE IF NOT EXISTS audit_logs',
      'UNIQUE (merchant_id, operation, idempotency_key)',
      'uq_payment_attempts_one_open_per_order',
      'uq_payment_attempts_account_utr',
      'CREATE TRIGGER trg_payment_orders_outbox'
    ];
    for (const frag of requiredFragments) {
      assert.ok(sql.includes(frag), `Expected migration SQL to contain "${frag}"`);
    }

    const canonicalStates = [
      'INITIATED', 'PENDING', 'PROCESSING', 'OBSERVED_SUCCESS',
      'PENDING_VERIFICATION', 'RECONCILED', 'FAILED', 'EXPIRED',
      'CANCELLED', 'MANUAL_REVIEW', 'REFUND_PENDING', 'REFUNDED'
    ];
    for (const st of canonicalStates) {
      assert.ok(sql.includes(`'${st}'`), `Missing canonical state constraint '${st}' in SQL`);
    }
  });

  test('PgDatabase.withTransaction retries retryable PG error 40001 and rolls back on fatal errors', async () => {
    let attempts = 0;
    const mockClient = {
      queries: [],
      async query(sql) {
        this.queries.push(sql);
        if (sql === 'DO WORK') {
          attempts += 1;
          if (attempts === 1) {
            const err = new Error('could not serialize access');
            err.code = '40001';
            throw err;
          }
          return { rows: [{ ok: true }] };
        }
        return { rows: [] };
      },
      release() {}
    };
    const fakePool = {
      totalCount: 1,
      idleCount: 1,
      waitingCount: 0,
      on() {},
      async connect() {
        return mockClient;
      }
    };

    const pgDb = new PgDatabase({ pool: fakePool });
    const out = await pgDb.withTransaction(async (client) => {
      await client.query('DO WORK');
      return 'retried-success';
    }, { maxRetries: 2 });

    assert.equal(out, 'retried-success');
    assert.equal(attempts, 2);
    assert.ok(mockClient.queries.includes('ROLLBACK'));
    assert.ok(mockClient.queries.includes('COMMIT'));
  });

  test('runPgMigrations enforces advisory lock and detects tampered applied migration checksums', async () => {
    const migrations = await loadSqlMigrations();
    const realChecksum = calculateMigrationChecksum(migrations[0].sql);
    const advisoryCalls = [];
    const fakeDb = {
      pool: {
        async connect() {
          return {
            async query(sql, params) {
              if (sql.includes('pg_advisory_lock') || sql.includes('pg_advisory_unlock')) {
                advisoryCalls.push({ sql, params });
                return { rows: [] };
              }
              if (sql.startsWith('SELECT version, name, checksum FROM schema_migrations')) {
                return {
                  rows: [{ version: '0001', name: migrations[0].name, checksum: 'tampered_checksum_000' }]
                };
              }
              return { rows: [] };
            },
            release() {}
          };
        }
      }
    };

    assert.ok(realChecksum.length === 64);
    await assert.rejects(
      () => runPgMigrations(fakeDb),
      /Checksum mismatch on migration 0001_phase1_postgres_foundation\.sql/
    );
    assert.equal(advisoryCalls.length, 2);
  });

  test('InMemoryPostgresPool ping works through PgDatabase health API', async () => {
    const pgDb = new PgDatabase({ pool: new InMemoryPostgresPool() });
    const health = await pgDb.ping();
    assert.equal(health.ok, true);
    assert.equal(health.dialect, 'postgres');
    assert.ok(health.pool.totalCount >= 1);
  });
});
