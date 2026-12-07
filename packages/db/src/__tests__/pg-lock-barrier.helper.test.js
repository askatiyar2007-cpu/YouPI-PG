import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { loadSqlMigrations } from '../index.js';
import { createDeferredBarrier, waitForPgRowLockWait } from './pg-lock-barrier.helper.js';

describe('Phase 2.1 Live PG Test Helper & Migration Discovery Contracts (Offline)', () => {
  test('loadSqlMigrations discovers all current repository SQL migration files dynamically', async () => {
    const migrations = await loadSqlMigrations();
    const filenames = migrations.map((m) => m.filename);
    assert.ok(filenames.length >= 3, `Expected at least 3 migrations, found ${filenames.length}`);
    assert.equal(new Set(filenames).size, filenames.length, 'Migration filenames must be unique');
    assert.ok(filenames.includes('0001_phase1_postgres_foundation.sql'));
    assert.ok(filenames.includes('0002_bank_statement_reconciliation.sql'));
    assert.ok(filenames.includes('0003_phase1_7_safety_and_integrity.sql'));
  });

  test('createDeferredBarrier resolves cleanly when signaled and fails closed on bounded timeout', async () => {
    const fast = createDeferredBarrier(1000, 'fast signal');
    fast.resolve('pid-42');
    assert.equal(await fast.promise, 'pid-42');
    fast.cleanup();

    const slow = createDeferredBarrier(35, 'unfulfilled lock');
    await assert.rejects(slow.promise, /Timed out after 35ms waiting for unfulfilled lock/);
    slow.cleanup();
  });

  test('waitForPgRowLockWait observes PostgreSQL pg_blocking_pids Lock state and rejects on timeout', async () => {
    let calls = 0;
    const executedQueries = [];
    const mockObserverDb = {
      async queryOne(sql, params) {
        executedQueries.push({ sql, params });
        calls += 1;
        if (calls < 3) return null;
        return {
          blocked_pid: 902,
          blocking_pid: 901,
          wait_event_type: 'Lock',
          wait_event: 'transactionid',
          state: 'active',
          query: 'SELECT po.*, ra.vpa FROM payment_orders po FOR UPDATE OF po'
        };
      }
    };

    const obs = await waitForPgRowLockWait(mockObserverDb, {
      blockingPid: 901,
      blockedAppName: 'youpi_race_tx_b',
      relationName: 'payment_orders',
      timeoutMs: 1000,
      pollIntervalMs: 1
    });
    assert.equal(calls, 3);
    assert.equal(obs.blockedPid, 902);
    assert.equal(obs.blockingPid, 901);
    assert.equal(obs.waitEventType, 'Lock');
    assert.match(obs.query, /payment_orders[\s\S]*FOR UPDATE/i);
    assert.match(executedQueries[0].sql, /pg_blocking_pids\(blocked\.pid\)/i);
    assert.match(executedQueries[0].sql, /pg_locks/i);

    const neverLockedDb = { async queryOne() { return null; } };
    await assert.rejects(
      waitForPgRowLockWait(neverLockedDb, {
        blockingPid: 101,
        blockedAppName: 'never_blocked',
        timeoutMs: 40,
        pollIntervalMs: 5
      }),
      /Timed out after 40ms waiting for PostgreSQL session "never_blocked" to block on Lock owned by PID 101/
    );
  });
});
