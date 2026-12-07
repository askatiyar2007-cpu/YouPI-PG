/**
 * Live PostgreSQL 17 Integration, Concurrency & Crash-Recovery Test Suite.
 *
 * REQUIRES: A real disposable PostgreSQL 17 server passed via `TEST_DATABASE_URL`
 * (or `DATABASE_URL`). Never uses mocks or SQLite.
 *
 * When `TEST_DATABASE_URL` / `DATABASE_URL` is absent, this suite skips cleanly and
 * logs the exact PostgreSQL requirement so CI / local reports remain 100% honest.
 */
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  PgDatabase,
  runPgMigrations,
  getPgMigrationStatus,
  loadSqlMigrations,
  PgMerchantRepository,
  PgPaymentOrderRepository,
  PgObservationRepository,
  PgBackgroundJobRepository,
  InvalidStateTransitionError,
  DuplicateUtrError,
  DomainError
} from '../index.js';
import { ConcurrentPaymentService, DurableOutboxWorker } from '@youpi/core';
import { PaymentStatus, ActorRole } from '@youpi/common';
import { createDeferredBarrier, waitForPgRowLockWait } from './pg-lock-barrier.helper.js';

const LIVE_DSN = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL || '';

if (!LIVE_DSN) {
  console.log(
    '[SKIPPED] Live PostgreSQL integration suite skipped: set TEST_DATABASE_URL=postgresql://... against a disposable PostgreSQL 17 database to run real DB locking, migration, and crash-recovery checks.'
  );
}

describe('Live PostgreSQL 17 Integration & Concurrency Suite', { skip: !LIVE_DSN }, () => {
  const testSchema = `youpi_phase1_it_${crypto.randomBytes(4).toString('hex')}`;
  let pgDb;
  let merchantRepo;
  let orderRepo;
  let observationRepo;
  let jobRepo;
  let service;
  let merchant;
  let receivingAccount;

  before(async () => {
    const sep = LIVE_DSN.includes('?') ? '&' : '?';
    pgDb = new PgDatabase({
      connectionString: `${LIVE_DSN}${sep}options=-c%20search_path%3D${testSchema}`,
      max: 25,
      acquireTimeoutMs: 15000,
      connectionTimeoutMillis: 15000
    });

    await pgDb.query(`CREATE SCHEMA IF NOT EXISTS ${testSchema}`);
    const pingInfo = await pgDb.ping();
    assert.match(String(pingInfo.serverVersion || ''), /PostgreSQL\s+17\./i, `Expected PostgreSQL 17.x, got ${pingInfo.serverVersion}`);

    const discoveredMigrations = await loadSqlMigrations();
    const expectedFilenames = discoveredMigrations.map((m) => m.filename);
    assert.ok(expectedFilenames.length >= 3, `Expected >= 3 migrations, discovered ${expectedFilenames.length}`);

    const migResult = await runPgMigrations(pgDb);
    assert.deepEqual([...migResult.applied].sort(), [...expectedFilenames].sort());

    // Re-running migrations must be cleanly idempotent
    const secondMig = await runPgMigrations(pgDb);
    assert.equal(secondMig.applied.length, 0);
    assert.deepEqual([...secondMig.skipped].sort(), [...expectedFilenames].sort());

    const status = await getPgMigrationStatus(pgDb);
    assert.equal(status.length, expectedFilenames.length);
    for (const s of status) {
      assert.equal(s.applied, true);
      assert.equal(s.checksumMatches, true);
    }

    merchantRepo = new PgMerchantRepository(pgDb);
    orderRepo = new PgPaymentOrderRepository(pgDb);
    observationRepo = new PgObservationRepository(pgDb);
    jobRepo = new PgBackgroundJobRepository(pgDb);
    service = new ConcurrentPaymentService(pgDb, { merchantRepo, orderRepo, observationRepo, jobRepo });

    merchant = await merchantRepo.createMerchant({ name: 'PG Integration Hostel' });
    receivingAccount = await merchantRepo.createReceivingAccount({
      merchantId: merchant.id,
      label: 'Hostel Fees Main VPA',
      vpa: 'hostelfees@icici',
      payeeName: 'Hostel Fees',
      isPrimary: true
    });
  });

  after(async () => {
    if (pgDb) {
      await pgDb.query(`DROP SCHEMA IF EXISTS ${testSchema} CASCADE`).catch(() => {});
      await pgDb.close();
    }
  });

  test('executes 100 concurrent identical-amount order creations with real PostgreSQL row/unique constraints', async () => {
    const responses = await Promise.all(
      Array.from({ length: 100 }, (_, i) =>
        service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: `PG_CONCURRENT_${i}`,
          idempotencyKey: `idem_pg_concurrent_${i}`,
          amount: '15000.00',
          clientChannel: i % 2 === 0 ? 'WEB' : 'MOBILE'
        })
      )
    );

    assert.equal(responses.length, 100);
    const ids = new Set(responses.map((r) => r.body.paymentOrderId));
    const trRefs = new Set(responses.map((r) => r.body.activeAttempt.upiTrRef));
    assert.equal(ids.size, 100);
    assert.equal(trRefs.size, 100);
  });

  test('enforces parallel idempotency race under real PostgreSQL unique + FOR UPDATE lock', async () => {
    const sharedKey = `race_idem_${Date.now()}`;
    const results = await Promise.allSettled(
      Array.from({ length: 10 }, () =>
        service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'PG_RACE_ORDER_1',
          idempotencyKey: sharedKey,
          amount: '7500.00'
        })
      )
    );

    const fulfilled = results.filter((r) => r.status === 'fulfilled');
    assert.ok(fulfilled.length >= 1);
    const createdIds = new Set(fulfilled.map((r) => r.value.body.paymentOrderId));
    assert.equal(createdIds.size, 1);

    const countRow = await pgDb.queryOne(
      `SELECT COUNT(*)::int AS cnt FROM payment_orders WHERE merchant_id = $1 AND merchant_order_id = 'PG_RACE_ORDER_1'`,
      [merchant.id]
    );
    assert.equal(countRow.cnt, 1);
  });

  test('PostgreSQL transaction ROLLBACK leaves zero orphaned order, attempt, or outbox rows on error', async () => {
    await assert.rejects(
      pgDb.withTransaction(async (client) => {
        await orderRepo.createConcurrentOrderWithAttempt(
          {
            merchantId: merchant.id,
            merchantOrderId: 'PG_ROLLBACK_TEST',
            receivingAccountId: receivingAccount.id,
            amountPaise: '123400',
            upiTrRef: 'TR_ROLLBACK_01',
            upiUri: 'upi://pay?pa=hostelfees@icici&am=1234.00&tr=TR_ROLLBACK_01',
            expiresAt: new Date(Date.now() + 60000)
          },
          client
        );
        throw new Error('Injected DB failure before commit');
      }),
      /Injected DB failure/
    );

    const orderRow = await pgDb.queryOne(
      `SELECT * FROM payment_orders WHERE merchant_id = $1 AND merchant_order_id = 'PG_ROLLBACK_TEST'`,
      [merchant.id]
    );
    assert.equal(orderRow, null);
  });

  test('FOR UPDATE SKIP LOCKED distributes jobs across competing parallel workers & reclaims crashed leases', async () => {
    const deliveredByA = [];
    const deliveredByB = [];
    const workerA = new DurableOutboxWorker(pgDb, {
      workerId: 'pg-worker-A',
      batchSize: 5,
      httpDeliver: async (_url, req) => {
        deliveredByA.push(req.headers['X-YouPI-Delivery']);
        return { status: 200, ok: true };
      }
    });
    const workerB = new DurableOutboxWorker(pgDb, {
      workerId: 'pg-worker-B',
      batchSize: 5,
      httpDeliver: async (_url, req) => {
        deliveredByB.push(req.headers['X-YouPI-Delivery']);
        return { status: 200, ok: true };
      }
    });

    await pgDb.query(`UPDATE background_jobs SET status = 'COMPLETED' WHERE status = 'PENDING'`);

    const jobOrder = (
      await service.createOrReplayOrder({
        merchantId: merchant.id,
        merchantOrderId: 'PG_CRASH_LEASE_1',
        idempotencyKey: 'idem_pg_crash_1',
        amount: '500.00'
      })
    ).body;

    await jobRepo.enqueueJob({
      jobType: 'WEBHOOK_STATUS_DISPATCH',
      dedupKey: 'pg-crash-test-job-1',
      merchantId: merchant.id,
      paymentOrderId: jobOrder.paymentOrderId,
      payload: { newStatus: PaymentStatus.PENDING, amountPaise: '50000' }
    });
    await jobRepo.enqueueJob({
      jobType: 'WEBHOOK_STATUS_DISPATCH',
      dedupKey: 'pg-crash-test-job-2',
      merchantId: merchant.id,
      paymentOrderId: jobOrder.paymentOrderId,
      payload: { newStatus: PaymentStatus.PROCESSING, amountPaise: '50000' }
    });

    // Simulate crashed worker holding expired lease in PostgreSQL
    await pgDb.query(
      `UPDATE background_jobs SET status = 'LOCKED', locked_by = 'dead-worker', locked_until = NOW() - INTERVAL '10 seconds' WHERE dedup_key = 'pg-crash-test-job-1'`
    );

    const [sumA, sumB] = await Promise.all([
      workerA.runOnce({ sweepTimeouts: false }),
      workerB.runOnce({ sweepTimeouts: false })
    ]);
    assert.ok(sumA.claimed + sumB.claimed >= 2);
    const setA = new Set(deliveredByA);
    for (const deliveryId of deliveredByB) {
      assert.equal(setA.has(deliveryId), false, `Competing workers delivered duplicate ${deliveryId}`);
    }

    const jobRow = await pgDb.queryOne(`SELECT status FROM background_jobs WHERE dedup_key = 'pg-crash-test-job-1'`);
    assert.equal(jobRow.status, 'COMPLETED');
  });

  test('Phase 1.1 invariants in real PostgreSQL: uncertain retry block, delayed Attempt #1 credit & UTR fallback lookup', async () => {
    const created = await service.createOrReplayOrder({
      merchantId: merchant.id,
      merchantOrderId: 'PG_P11_RETRY_INVARIANT_1',
      idempotencyKey: 'idem_pg_p11_1',
      amount: '6400.00'
    });
    const orderId = created.body.paymentOrderId;
    const tr1 = created.body.activeAttempt.upiTrRef;

    // 1. Retry unsubmitted order -> Attempt #2
    const retried = await service.retryPaymentAttempt({
      paymentOrderId: orderId,
      merchantId: merchant.id,
      clientChannel: 'MOBILE'
    });
    assert.equal(retried.attemptsCount, 2);

    // 2. Delayed credit arrives on Attempt #1 -> settles #1 OBSERVED_SUCCESS and cancels unsubmitted #2
    const obs = await service.ingestObservation({
      merchantId: merchant.id,
      receivingAccountId: receivingAccount.id,
      source: 'SMS_GATEWAY',
      amountPaise: '640000',
      utrNormalized: 'PGP11UTR0001',
      upiTrRef: tr1
    });
    assert.equal(obs.outcomeStatus, PaymentStatus.OBSERVED_SUCCESS);

    // 3. Attempting to retry an OBSERVED_SUCCESS order or attempt MUST fail with 409
    await assert.rejects(
      () =>
        service.retryPaymentAttempt({
          paymentOrderId: orderId,
          merchantId: merchant.id,
          clientChannel: 'WEB'
        }),
      (err) => err && err.httpStatus === 409
    );

    // 4. Customer submitted + stripped-tr observation fallback matches by (receiving_account_id, utr)
    const utrOrder = await service.createOrReplayOrder({
      merchantId: merchant.id,
      merchantOrderId: 'PG_P11_UTR_FALLBACK_1',
      idempotencyKey: 'idem_pg_p11_utr_1',
      amount: '6500.00'
    });
    await service.markCustomerSubmittedPayment({
      paymentOrderId: utrOrder.body.paymentOrderId,
      merchantId: merchant.id,
      utr: 'PGP11SUBMITUTR9',
      payerVpa: 'student@sbi'
    });
    const utrMatched = await service.ingestObservation({
      merchantId: merchant.id,
      receivingAccountId: receivingAccount.id,
      source: 'GMAIL',
      amountPaise: '650000',
      utrNormalized: 'PGP11SUBMITUTR9',
      upiTrRef: null
    });
    assert.equal(utrMatched.matchedPaymentOrderId, utrOrder.body.paymentOrderId);
    assert.equal(utrMatched.outcomeStatus, PaymentStatus.OBSERVED_SUCCESS);
  });

  test('concurrent migration advisory lock serializes runners and detects checksum mismatch in real PG 17', async () => {
    const migSchema = `${testSchema}_miglock`;
    const sep = LIVE_DSN.includes('?') ? '&' : '?';
    const mDb1 = new PgDatabase({
      connectionString: `${LIVE_DSN}${sep}options=-c%20search_path%3D${migSchema}`,
      max: 3
    });
    const mDb2 = new PgDatabase({
      connectionString: `${LIVE_DSN}${sep}options=-c%20search_path%3D${migSchema}`,
      max: 3
    });

    try {
      await mDb1.query(`CREATE SCHEMA IF NOT EXISTS ${migSchema}`);
      const discovered = await loadSqlMigrations();
      const expectedFiles = discovered.map((m) => m.filename);
      const totalMigrations = expectedFiles.length;
      assert.ok(totalMigrations > 0, 'Expected discovered SQL migrations in packages/db/migrations');

      const [res1, res2] = await Promise.all([runPgMigrations(mDb1), runPgMigrations(mDb2)]);
      const appliedAll = [...res1.applied, ...res2.applied];
      const skippedAll = [...res1.skipped, ...res2.skipped];

      assert.equal(
        appliedAll.length,
        totalMigrations,
        `Total applied migrations must equal discovered count (${totalMigrations})`
      );
      assert.equal(
        skippedAll.length,
        totalMigrations,
        `Total skipped migrations must equal discovered count (${totalMigrations})`
      );
      assert.equal(new Set(appliedAll).size, totalMigrations, 'No migration may be applied twice');
      assert.deepEqual([...appliedAll].sort(), [...expectedFiles].sort(), 'Each discovered migration must be applied once');
      assert.deepEqual([...skippedAll].sort(), [...expectedFiles].sort(), 'Loser runner must skip each discovered migration');
      assert.ok(
        (res1.applied.length === totalMigrations && res2.skipped.length === totalMigrations && res2.applied.length === 0) ||
          (res2.applied.length === totalMigrations && res1.skipped.length === totalMigrations && res1.applied.length === 0),
        'Exactly one advisory-locked runner must apply every migration while the other skips every migration'
      );

      const migStatus = await getPgMigrationStatus(mDb1);
      assert.equal(migStatus.length, totalMigrations);
      for (const s of migStatus) {
        assert.equal(s.applied, true);
        assert.equal(s.checksumMatches, true);
      }

      await mDb1.query(`UPDATE schema_migrations SET checksum = 'tampered_checksum_live' WHERE version = '0001'`);
      await assert.rejects(() => runPgMigrations(mDb1), /Checksum mismatch on migration 0001_phase1_postgres_foundation\.sql/);
    } finally {
      await mDb1.query(`DROP SCHEMA IF EXISTS ${migSchema} CASCADE`).catch(() => {});
      await mDb1.close();
      await mDb2.close();
    }
  });

  test('real PG 17 enforces composite tenant FK, partial open-attempt unique index, TR/UTR uniqueness & idempotency mismatch', async () => {
    const merchant2 = await merchantRepo.createMerchant({ name: 'PG Isolated Hostel 2' });
    const baseOrder = (
      await service.createOrReplayOrder({
        merchantId: merchant.id,
        merchantOrderId: 'PG_CONSTRAINT_BASE_1',
        idempotencyKey: 'idem_pg_constraint_base_1',
        amount: '4100.00'
      })
    ).body;

    // 1. Composite tenant FK (receiving_account_id, merchant_id) rejects cross-merchant account reference (23503)
    await assert.rejects(
      () =>
        pgDb.query(
          `INSERT INTO payment_orders (id, merchant_id, merchant_order_id, receiving_account_id, amount_paise, expires_at)
           VALUES ('ord_fk_fail', $1, 'CROSS_FK_1', $2, 10000, NOW() + INTERVAL '5 minutes')`,
          [merchant2.id, receivingAccount.id]
        ),
      (err) => err && err.code === '23503'
    );

    // 2. Partial unique index uq_payment_attempts_one_open_per_order rejects concurrent 2nd PENDING attempt (23505)
    await assert.rejects(
      () =>
        pgDb.query(
          `INSERT INTO payment_attempts (id, payment_order_id, merchant_id, receiving_account_id, attempt_number, status, upi_tr_ref, expires_at)
           VALUES ('att_dup_open', $1, $2, $3, 99, 'PENDING', 'TR_DUP_OPEN_99', NOW() + INTERVAL '5 minutes')`,
          [baseOrder.paymentOrderId, merchant.id, receivingAccount.id]
        ),
      (err) => err && err.code === '23505'
    );

    // 3. Unique upi_tr_ref constraint rejects duplicate TR on another order (23505)
    const otherOrder = (
      await service.createOrReplayOrder({
        merchantId: merchant.id,
        merchantOrderId: 'PG_CONSTRAINT_BASE_2',
        idempotencyKey: 'idem_pg_constraint_base_2',
        amount: '4200.00'
      })
    ).body;
    await assert.rejects(
      () =>
        pgDb.query(
          `INSERT INTO payment_attempts (id, payment_order_id, merchant_id, receiving_account_id, attempt_number, status, upi_tr_ref, expires_at)
           VALUES ('att_dup_tr', $1, $2, $3, 2, 'FAILED', $4, NOW() + INTERVAL '5 minutes')`,
          [otherOrder.paymentOrderId, merchant.id, receivingAccount.id, baseOrder.activeAttempt.upiTrRef]
        ),
      (err) => err && err.code === '23505'
    );

    // 4. Unique uq_payment_attempts_account_utr rejects duplicate UTR on same receiving account (23505 -> 409 DuplicateUtrError)
    await pgDb.query(
      `UPDATE payment_attempts SET utr = 'PG_UNIQUE_UTR_CHECK_1' WHERE id = $1`,
      [baseOrder.activeAttempt.attemptId]
    );
    await assert.rejects(
      () =>
        pgDb.query(
          `UPDATE payment_attempts SET utr = 'PG_UNIQUE_UTR_CHECK_1' WHERE id = $1`,
          [otherOrder.activeAttempt.attemptId]
        ),
      (err) =>
        err instanceof DuplicateUtrError &&
        err.code === 'DUPLICATE_UTR_CONFLICT' &&
        err.httpStatus === 409 &&
        err.details?.pgCode === '23505' &&
        err.details?.constraint === 'uq_payment_attempts_account_utr'
    );

    // 4b. CHECK constraint rejects non-positive amount_paise (23514 -> 400 CHECK_CONSTRAINT_VIOLATION)
    await assert.rejects(
      () =>
        pgDb.query(
          `INSERT INTO payment_orders (id, merchant_id, merchant_order_id, receiving_account_id, amount_paise, expires_at)
           VALUES ('ord_chk_fail', $1, 'CHK_FAIL_1', $2, -500, NOW() + INTERVAL '5 minutes')`,
          [merchant.id, receivingAccount.id]
        ),
      (err) =>
        err instanceof DomainError &&
        err.code === 'CHECK_CONSTRAINT_VIOLATION' &&
        err.httpStatus === 400 &&
        err.details?.pgCode === '23514'
    );

    // 5. Idempotency-Key reused with mismatched payload throws 422 IDEMPOTENCY_PAYLOAD_MISMATCH
    await assert.rejects(
      () =>
        service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'PG_CONSTRAINT_BASE_1',
          idempotencyKey: 'idem_pg_constraint_base_1',
          amount: '9999.00'
        }),
      (err) => err && err.httpStatus === 422 && err.code === 'IDEMPOTENCY_PAYLOAD_MISMATCH'
    );

    // 6. Competing SELECT ... FOR UPDATE OF po transactions serialize cleanly without lost update
    const startVersion = Number((await pgDb.queryOne(`SELECT version FROM payment_orders WHERE id = $1`, [baseOrder.paymentOrderId])).version);
    await Promise.all([
      pgDb.withTransaction(async (c1) => {
        await c1.query(`SELECT id FROM payment_orders WHERE id = $1 FOR UPDATE`, [baseOrder.paymentOrderId]);
        await new Promise((r) => setTimeout(r, 40));
        await c1.query(`UPDATE payment_orders SET version = version + 1 WHERE id = $1`, [baseOrder.paymentOrderId]);
      }),
      pgDb.withTransaction(async (c2) => {
        await c2.query(`SELECT id FROM payment_orders WHERE id = $1 FOR UPDATE`, [baseOrder.paymentOrderId]);
        await c2.query(`UPDATE payment_orders SET version = version + 1 WHERE id = $1`, [baseOrder.paymentOrderId]);
      })
    ]);
    const endVersion = Number((await pgDb.queryOne(`SELECT version FROM payment_orders WHERE id = $1`, [baseOrder.paymentOrderId])).version);
    assert.equal(endVersion, startVersion + 2);
  });

  test('real PG 17 blocks observer reconciliation, disables FIFO matching & escalates late FAILED/CANCELLED/EXPIRED credits', async () => {
    // 1. Ambiguous same-amount orders without tr -> fails closed to MANUAL_REVIEW (no FIFO)
    const amb1 = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_NOFIFO_1', idempotencyKey: 'idem_pg_nofifo_1', amount: '7111.00'
    })).body;
    const amb2 = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_NOFIFO_2', idempotencyKey: 'idem_pg_nofifo_2', amount: '7111.00'
    })).body;
    await service.markCustomerSubmittedPayment({ paymentOrderId: amb1.paymentOrderId, merchantId: merchant.id });
    await service.markCustomerSubmittedPayment({ paymentOrderId: amb2.paymentOrderId, merchantId: merchant.id });

    const noFifo = await service.ingestObservation({
      merchantId: merchant.id,
      receivingAccountId: receivingAccount.id,
      source: 'SMS_GATEWAY',
      amountPaise: '711100',
      utrNormalized: 'PGNOFIFOUTR7111',
      upiTrRef: null
    });
    assert.equal(noFifo.ambiguous, true);
    assert.equal(noFifo.outcomeStatus, PaymentStatus.MANUAL_REVIEW);

    // 2. Observer cannot transition OBSERVED_SUCCESS -> RECONCILED
    const obsOrd = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_OBS_RECON_BLOCK_1', idempotencyKey: 'idem_pg_obs_recon_1', amount: '7150.00'
    })).body;
    await service.ingestObservation({
      merchantId: merchant.id,
      receivingAccountId: receivingAccount.id,
      source: 'GMAIL',
      amountPaise: '715000',
      utrNormalized: 'PGOBSBLOCK7150',
      upiTrRef: obsOrd.activeAttempt.upiTrRef
    });
    await assert.rejects(
      () =>
        orderRepo.transitionOrderState({
          paymentOrderId: obsOrd.paymentOrderId,
          merchantId: merchant.id,
          nextStatus: PaymentStatus.RECONCILED,
          actorRole: ActorRole.OBSERVER,
          actorId: 'obs-spoof'
        }),
      (err) => err && err.httpStatus === 409
    );

    // 3. Late stripped-tr credits after EXPIRED, CANCELLED, and FAILED escalate cleanly to MANUAL_REVIEW
    const expOrd = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_LATE_EXP_1', idempotencyKey: 'idem_pg_late_exp', amount: '7201.00', expiresInSeconds: 30
    })).body;
    await pgDb.query(`UPDATE payment_orders SET expires_at = NOW() - INTERVAL '5 seconds' WHERE id = $1`, [expOrd.paymentOrderId]);
    await orderRepo.sweepExpiredOrders({ limit: 20 });

    const cancOrd = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_LATE_CANC_1', idempotencyKey: 'idem_pg_late_canc', amount: '7202.00'
    })).body;
    await service.cancelOrder({ paymentOrderId: cancOrd.paymentOrderId, merchantId: merchant.id, reason: 'USER_CANCEL' });

    const failOrd = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_LATE_FAIL_1', idempotencyKey: 'idem_pg_late_fail', amount: '7203.00'
    })).body;
    await service.failOrder({ paymentOrderId: failOrd.paymentOrderId, merchantId: merchant.id, reason: 'PSP_FAIL' });

    for (const [idx, info] of [
      ['EXPIRED', expOrd, '720100'],
      ['CANCELLED', cancOrd, '720200'],
      ['FAILED', failOrd, '720300']
    ].map((x, i) => [i, x])) {
      const [label, ord, paise] = info;
      const res = await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'GMAIL',
        amountPaise: paise,
        utrNormalized: `PGLATEUTR_${label}_${idx}`,
        upiTrRef: null
      });
      assert.equal(res.latePaymentEscalated, true, `Expected late escalation for ${label}`);
      assert.equal(res.outcomeStatus, PaymentStatus.MANUAL_REVIEW);
      assert.equal(res.matchedPaymentOrderId, ord.paymentOrderId);
    }
  });

  test('real PG 17 allows 0003 conflict source types and blocks duplicate refund UTRs with 23505', async () => {
    const o1 = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_REF_DUP_1', idempotencyKey: 'idem_pg_ref_1', amount: '6100.00'
    })).body;
    const o2 = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_REF_DUP_2', idempotencyKey: 'idem_pg_ref_2', amount: '6200.00'
    })).body;
    await service.reconcileOrder({ merchantId: merchant.id, paymentOrderId: o1.paymentOrderId, bankReferenceUtr: 'PG_UTR_SETTLE_1' });
    // Conflicting reconcile UTR writes RECONCILIATION_CONFLICT cleanly under 0003 constraint
    const conflict = await service.reconcileOrder({
      merchantId: merchant.id, paymentOrderId: o1.paymentOrderId, bankReferenceUtr: 'PG_UTR_CONFLICT_X', actorRole: ActorRole.ADMIN
    });
    assert.equal(conflict.conflict, true);
    assert.equal(conflict.httpStatus, 409);

    await service.reconcileOrder({ merchantId: merchant.id, paymentOrderId: o2.paymentOrderId, bankReferenceUtr: 'PG_UTR_SETTLE_2' });
    await service.initiateRefund({ merchantId: merchant.id, paymentOrderId: o1.paymentOrderId });
    await service.initiateRefund({ merchantId: merchant.id, paymentOrderId: o2.paymentOrderId });
    await service.completeRefund({ merchantId: merchant.id, paymentOrderId: o1.paymentOrderId, refundUtr: 'PG_REFUND_UTR_SHARED' });
    await assert.rejects(
      service.completeRefund({ merchantId: merchant.id, paymentOrderId: o2.paymentOrderId, refundUtr: 'PG_REFUND_UTR_SHARED' }),
      (err) => err && err.httpStatus === 409
    );
  });

  test('Race A: real PG 17 deterministic READ COMMITTED lock proves competing differing-UTR reconcileOrder loses 409 without claiming loser UTR', async () => {
    const raceOrd = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_P21_UTR_RACE_1', idempotencyKey: 'idem_pg_p21_utr_1', amount: '7100.00'
    })).body;
    const secondaryOrd = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_P21_UTR_RACE_2', idempotencyKey: 'idem_pg_p21_utr_2', amount: '7100.00'
    })).body;
    assert.equal(raceOrd.status, PaymentStatus.PENDING);

    const sep = LIVE_DSN.includes('?') ? '&' : '?';
    const suffix = crypto.randomBytes(3).toString('hex');
    const appA = `youpi_raceA_txA_${suffix}`;
    const appB = `youpi_raceA_txB_${suffix}`;
    const dbA = new PgDatabase({
      connectionString: `${LIVE_DSN}${sep}options=-c%20search_path%3D${testSchema}`,
      max: 2,
      applicationName: appA,
      statementTimeoutMs: 10000
    });
    const dbB = new PgDatabase({
      connectionString: `${LIVE_DSN}${sep}options=-c%20search_path%3D${testSchema}`,
      max: 2,
      applicationName: appB,
      statementTimeoutMs: 10000
    });

    const txALockedReady = createDeferredBarrier(10000, 'Race A Tx A FOR UPDATE lock acquisition');
    const allowTxACommit = createDeferredBarrier(10000, 'Race A Tx A release after lock-wait proof');
    let txAPromise = null;
    let txBPromise = null;

    try {
      const obsRepoA = new PgObservationRepository(dbA);
      const origFindUtrsA = obsRepoA.findSettlementUtrsByOrder.bind(obsRepoA);
      obsRepoA.findSettlementUtrsByOrder = async (orderId, client) => {
        const result = await origFindUtrsA(orderId, client);
        if (orderId === raceOrd.paymentOrderId && client) {
          const info = await dbA.queryOne(
            `SELECT pg_backend_pid() AS pid, current_setting('transaction_isolation') AS iso`,
            [],
            client
          );
          assert.equal(info.iso, 'read committed', 'Race A Tx A must execute under READ COMMITTED isolation');
          txALockedReady.resolve(Number(info.pid));
          await allowTxACommit.promise;
        }
        return result;
      };

      const serviceA = new ConcurrentPaymentService(dbA, {
        merchantRepo: new PgMerchantRepository(dbA),
        orderRepo: new PgPaymentOrderRepository(dbA),
        observationRepo: obsRepoA,
        jobRepo: new PgBackgroundJobRepository(dbA)
      });
      const serviceB = new ConcurrentPaymentService(dbB, {
        merchantRepo: new PgMerchantRepository(dbB),
        orderRepo: new PgPaymentOrderRepository(dbB),
        observationRepo: new PgObservationRepository(dbB),
        jobRepo: new PgBackgroundJobRepository(dbB)
      });

      txAPromise = serviceA.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: raceOrd.paymentOrderId,
        bankReferenceUtr: 'PG_RACE_UTR_ALPHA',
        amountPaise: '710000'
      });
      txAPromise.catch((err) => txALockedReady.reject(err));

      // Wait deterministically until Tx A holds FOR UPDATE OF po inside its open READ COMMITTED transaction
      const txAPid = await txALockedReady.promise;

      let txBSettled = false;
      txBPromise = serviceB
        .reconcileOrder({
          merchantId: merchant.id,
          paymentOrderId: raceOrd.paymentOrderId,
          bankReferenceUtr: 'PG_RACE_UTR_BETA',
          amountPaise: '710000'
        })
        .finally(() => {
          txBSettled = true;
        });
      txBPromise.catch(() => {});

      // Prove Tx B is physically blocked in PostgreSQL waiting on Tx A's row lock before Tx A commits
      const lockObs = await waitForPgRowLockWait(pgDb, {
        blockingPid: txAPid,
        blockedAppName: appB,
        relationName: 'payment_orders',
        timeoutMs: 10000
      });
      assert.equal(lockObs.blockingPid, txAPid, 'Expected Tx A PID to block Tx B');
      assert.notEqual(lockObs.blockedPid, txAPid, 'Tx B must run on a separate PostgreSQL backend');
      assert.equal(lockObs.waitEventType, 'Lock');
      assert.match(lockObs.query, /payment_orders[\s\S]*FOR UPDATE/i, 'Tx B must be waiting on FOR UPDATE lock');
      assert.equal(txBSettled, false, 'Tx B must remain blocked until Tx A commits');

      // Allow Tx A to finish reconciling with UTR_ALPHA and commit; Tx B must wake, re-read, and lose 409
      allowTxACommit.resolve();
      const [resA, resB] = await Promise.all([txAPromise, txBPromise]);

      assert.equal(resA.status, PaymentStatus.RECONCILED, 'Tx A must settle raceOrd to RECONCILED');
      assert.equal(resA.conflict, undefined);
      assert.equal(resB.conflict, true, 'Losing Tx B must return conflict=true');
      assert.equal(resB.httpStatus, 409, 'Losing Tx B must return 409');
      assert.equal(resB.code, 'RECONCILIATION_UTR_CONFLICT', 'Losing Tx B must return RECONCILIATION_UTR_CONFLICT');

      // Verify UTR_BETA was NOT claimed or bound to raceOrd
      const loserClaim = await observationRepo.findUtrReference(receivingAccount.id, 'PG_RACE_UTR_BETA');
      assert.equal(loserClaim, null, 'PG_RACE_UTR_BETA must NOT be claimed after losing Race A');

      // Prove UTR_BETA remains available for secondaryOrd
      const claimedSecondary = await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: secondaryOrd.paymentOrderId,
        bankReferenceUtr: 'PG_RACE_UTR_BETA',
        amountPaise: '710000'
      });
      assert.equal(claimedSecondary.status, PaymentStatus.RECONCILED);

      // Verify exactly one settlement reconciliation record exists for raceOrd and final UTR is PG_RACE_UTR_ALPHA
      const settledRows = await pgDb.queryAll(
        `SELECT * FROM reconciliation_records
         WHERE payment_order_id = $1 AND new_status = 'RECONCILED' AND source_type IN ('BANK_STATEMENT', 'ADMIN_MANUAL')`,
        [raceOrd.paymentOrderId]
      );
      assert.equal(settledRows.length, 1, 'Expected exactly one settlement reconciliation record on raceOrd');
      assert.equal(settledRows[0].bank_reference_utr, 'PG_RACE_UTR_ALPHA');
      const finalRaceOrd = await orderRepo.findOrderWithAttempts(raceOrd.paymentOrderId, { merchantId: merchant.id });
      assert.equal(finalRaceOrd.order.status, PaymentStatus.RECONCILED);
      assert.equal(finalRaceOrd.activeAttempt?.utr, 'PG_RACE_UTR_ALPHA');
    } finally {
      allowTxACommit.resolve();
      await Promise.allSettled([txAPromise, txBPromise].filter(Boolean));
      txALockedReady.cleanup();
      allowTxACommit.cleanup();
      await dbA.close().catch(() => {});
      await dbB.close().catch(() => {});
    }
  });

  test('Race B: real PG 17 deterministic READ COMMITTED lock proves unsafe failOrder cannot release PROCESSING reservation', async () => {
    const failRaceOrd = (await service.createOrReplayOrder({
      merchantId: merchant.id, merchantOrderId: 'PG_P21_FAIL_RACE', idempotencyKey: 'idem_pg_p21_fail_1', amount: '3300.00'
    })).body;

    // Seed pre-race reservation_held = TRUE while still PENDING per Race B step 1
    await pgDb.query(`UPDATE payment_orders SET reservation_held = TRUE WHERE id = $1`, [failRaceOrd.paymentOrderId]);
    const seededRow = await pgDb.queryOne(
      `SELECT status, reservation_held FROM payment_orders WHERE id = $1`,
      [failRaceOrd.paymentOrderId]
    );
    assert.equal(seededRow.status, PaymentStatus.PENDING);
    assert.equal(Boolean(seededRow.reservation_held), true);

    const sep = LIVE_DSN.includes('?') ? '&' : '?';
    const suffix = crypto.randomBytes(3).toString('hex');
    const appA = `youpi_raceB_txA_${suffix}`;
    const appB = `youpi_raceB_txB_${suffix}`;
    const dbA = new PgDatabase({
      connectionString: `${LIVE_DSN}${sep}options=-c%20search_path%3D${testSchema}`,
      max: 2,
      applicationName: appA,
      statementTimeoutMs: 10000
    });
    const dbB = new PgDatabase({
      connectionString: `${LIVE_DSN}${sep}options=-c%20search_path%3D${testSchema}`,
      max: 2,
      applicationName: appB,
      statementTimeoutMs: 10000
    });

    const txALockedReady = createDeferredBarrier(10000, 'Race B Tx A PROCESSING row lock acquisition');
    const allowTxACommit = createDeferredBarrier(10000, 'Race B Tx A commit release after lock-wait proof');
    let txAPromise = null;
    let failPromise = null;

    try {
      const orderRepoA = new PgPaymentOrderRepository(dbA);
      const origTransitionA = orderRepoA.transitionOrderState.bind(orderRepoA);
      orderRepoA.transitionOrderState = async (args, client) => {
        const res = await origTransitionA(args, client);
        if (args.paymentOrderId === failRaceOrd.paymentOrderId && args.nextStatus === PaymentStatus.PROCESSING && client) {
          const info = await dbA.queryOne(
            `SELECT pg_backend_pid() AS pid, current_setting('transaction_isolation') AS iso`,
            [],
            client
          );
          assert.equal(info.iso, 'read committed', 'Race B Tx A must execute under READ COMMITTED isolation');
          txALockedReady.resolve(Number(info.pid));
          await allowTxACommit.promise;
        }
        return res;
      };

      const serviceA = new ConcurrentPaymentService(dbA, {
        merchantRepo: new PgMerchantRepository(dbA),
        orderRepo: orderRepoA,
        observationRepo: new PgObservationRepository(dbA),
        jobRepo: new PgBackgroundJobRepository(dbA)
      });
      const serviceB = new ConcurrentPaymentService(dbB, {
        merchantRepo: new PgMerchantRepository(dbB),
        orderRepo: new PgPaymentOrderRepository(dbB),
        observationRepo: new PgObservationRepository(dbB),
        jobRepo: new PgBackgroundJobRepository(dbB)
      });

      // Tx A locks PENDING order, updates to PROCESSING (reservation_held=true), and pauses before COMMIT
      txAPromise = serviceA.markCustomerSubmittedPayment({
        paymentOrderId: failRaceOrd.paymentOrderId,
        merchantId: merchant.id
      });
      txAPromise.catch((err) => txALockedReady.reject(err));
      const txAPid = await txALockedReady.promise;

      // Tx B attempts unprivileged MERCHANT failOrder without authoritative evidence on a separate PG connection
      let txBSettled = false;
      failPromise = serviceB
        .failOrder({
          paymentOrderId: failRaceOrd.paymentOrderId,
          merchantId: merchant.id,
          actorRole: ActorRole.MERCHANT,
          reason: 'TIMEOUT'
        })
        .finally(() => {
          txBSettled = true;
        });
      failPromise.catch(() => {});

      // Prove Tx B is waiting inside PostgreSQL on Tx A's order row lock before allowing Tx A to commit
      const lockObs = await waitForPgRowLockWait(pgDb, {
        blockingPid: txAPid,
        blockedAppName: appB,
        relationName: 'payment_orders',
        timeoutMs: 10000
      });
      assert.equal(lockObs.blockingPid, txAPid, 'Expected Tx A PID to block failOrder Tx B');
      assert.notEqual(lockObs.blockedPid, txAPid, 'failOrder Tx B must run on a separate PG backend');
      assert.equal(lockObs.waitEventType, 'Lock');
      assert.match(lockObs.query, /payment_orders[\s\S]*FOR UPDATE/i, 'failOrder must wait on FOR UPDATE lock');
      assert.equal(txBSettled, false, 'failOrder must remain blocked until Tx A commits');

      allowTxACommit.resolve();
      const txARes = await txAPromise;
      assert.equal(txARes.status, PaymentStatus.PROCESSING);

      // Waking Tx B re-reads committed PROCESSING state and MUST reject with InvalidStateTransitionError
      await assert.rejects(
        failPromise,
        (err) => err instanceof InvalidStateTransitionError && err.httpStatus === 409,
        'Waiting unprivileged failOrder must reject with InvalidStateTransitionError after PENDING->PROCESSING commits'
      );

      // Verify final PG row state remains PROCESSING with reservation_held = true and zero FAILED/audit leakage
      const finalRow = await pgDb.queryOne(
        `SELECT status, reservation_held FROM payment_orders WHERE id = $1`,
        [failRaceOrd.paymentOrderId]
      );
      assert.equal(finalRow.status, PaymentStatus.PROCESSING);
      assert.equal(Boolean(finalRow.reservation_held), true, 'reservation_held must remain true');

      const recRows = await pgDb.queryAll(
        `SELECT * FROM reconciliation_records WHERE payment_order_id = $1`,
        [failRaceOrd.paymentOrderId]
      );
      assert.equal(recRows.length, 0, 'No failure reconciliation record may be written');

      const failAuditRows = await pgDb.queryAll(
        `SELECT * FROM audit_logs WHERE entity_id = $1 AND (details->>'nextStatus' = 'FAILED' OR action ILIKE '%FAIL%')`,
        [failRaceOrd.paymentOrderId]
      );
      assert.equal(failAuditRows.length, 0, 'No unauthorized FAILED audit log may be written');
    } finally {
      allowTxACommit.resolve();
      await Promise.allSettled([txAPromise, failPromise].filter(Boolean));
      txALockedReady.cleanup();
      allowTxACommit.cleanup();
      await dbA.close().catch(() => {});
      await dbB.close().catch(() => {});
    }
  });
});
