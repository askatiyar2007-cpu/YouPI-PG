import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import '../../../../scripts/test-support.js';
import {
  PaymentStatus,
  ActorRole,
  RECONCILIATION_SOURCE_TYPES,
  authorizeOrderTransition,
  validateOutboundWebhookUrl,
  isPrivateNetworkAddress
} from '@youpi/common';
import {
  PgDatabase,
  PgMerchantRepository,
  PgPaymentOrderRepository,
  PgObservationRepository,
  loadSqlMigrations,
  calculateMigrationChecksum,
  DomainError,
  DuplicateUtrError,
  InvalidStateTransitionError,
  classifyPostgresError
} from '@youpi/db';
import {
  ConcurrentPaymentService,
  DurableOutboxWorker,
  PgStatementReconciliationService,
  defaultWebhookHttpDeliver,
  parseStatementCsv,
  escapeCsvCell,
  formatStatementExportCsv,
  SsrfBlockedError
} from '@youpi/core';
import { InMemoryPostgresPool } from '../../../db/src/__tests__/pg-mock-harness.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function setupHarness() {
  const memPool = new InMemoryPostgresPool();
  const pgDb = new PgDatabase({ pool: memPool });
  const merchantRepo = new PgMerchantRepository(pgDb);
  const orderRepo = new PgPaymentOrderRepository(pgDb);
  const observationRepo = new PgObservationRepository(pgDb);
  const service = new ConcurrentPaymentService(pgDb, { merchantRepo, orderRepo, observationRepo });
  const statementService = new PgStatementReconciliationService(pgDb, {
    merchantRepo,
    orderRepo,
    observationRepo
  });

  const merchant = await merchantRepo.createMerchant({
    name: 'Phase 1.7 Hostel Merchant',
    webhookUrl: 'https://staykosh.example/webhooks/p17',
    webhookSecret: 'whsec_phase17_remediation_secret'
  });
  const account = await merchantRepo.createReceivingAccount({
    merchantId: merchant.id,
    label: 'Primary Hostel VPA',
    vpa: 'p17hostel@icici',
    payeeName: 'Hostel 17',
    isPrimary: true
  });

  return { memPool, pgDb, merchantRepo, orderRepo, observationRepo, service, statementService, merchant, account };
}

function hdfcCsv(dataRows) {
  return [
    'HDFC Bank Limited',
    'Date,Narration,Chq./Ref.No.,Value Dt,Withdrawal Amt.,Deposit Amt.,Closing Balance',
    ...dataRows
  ].join('\n');
}

describe('Phase 1.7 Core & Database Safety Remediation (C-01 through C-05)', () => {
  test('C-01: Additive migration 0003 permits all 6 source_types, rejects invalid ones, and rolls back safely', async () => {
    const migrations = await loadSqlMigrations();
    const filenames = migrations.map((m) => m.filename);
    assert.ok(filenames.includes('0001_phase1_postgres_foundation.sql'));
    assert.ok(filenames.includes('0002_bank_statement_reconciliation.sql'));
    assert.ok(filenames.includes('0003_phase1_7_safety_and_integrity.sql'));

    const mig0003 = migrations.find((m) => m.filename === '0003_phase1_7_safety_and_integrity.sql');
    const mig0004 = migrations.find((m) => m.filename === '0004_observers_and_providers_v2.sql');
    assert.ok(mig0004, 'Migration 0004 must exist');
    assert.ok(calculateMigrationChecksum(mig0003.sql).length === 64);
    assert.ok(calculateMigrationChecksum(mig0004.sql).length === 64);
    const phase17SourceTypes = [
      'BANK_STATEMENT',
      'ADMIN_MANUAL',
      'LATE_PAYMENT_ESCALATION',
      'REFUND_SETTLEMENT',
      'AMBIGUOUS_OBSERVATION_HOLD',
      'RECONCILIATION_CONFLICT'
    ];
    for (const srcType of phase17SourceTypes) {
      assert.ok(mig0003.sql.includes(`'${srcType}'`), `Migration 0003 must allow ${srcType}`);
    }
    for (const srcType of RECONCILIATION_SOURCE_TYPES) {
      assert.ok(mig0004.sql.includes(`'${srcType}'`), `Migration 0004 must allow ${srcType}`);
    }

    const { memPool, pgDb, observationRepo, service, merchant, account } = await setupHarness();
    try {
      const ord = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'C01_HOLD_ORDER',
          idempotencyKey: 'idem_c01_hold_1',
          amount: '5500.00'
        })
      ).body;

      // 1. AMBIGUOUS_OBSERVATION_HOLD & RECONCILIATION_CONFLICT persist cleanly under tightened harness CHECK rules
      await service.markCustomerSubmittedPayment({
        paymentOrderId: ord.paymentOrderId,
        merchantId: merchant.id,
        utr: 'C01_CUST_UTR_5500'
      });
      const holdObs = await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'GMAIL',
        amountPaise: '550000',
        utrNormalized: 'C01_OBS_DIFF_5500',
        upiTrRef: null
      });
      assert.equal(holdObs.ambiguous, true);
      assert.equal(holdObs.outcomeStatus, PaymentStatus.MANUAL_REVIEW);
      assert.ok(
        [...memPool.state.reconciliation_records.values()].some(
          (r) => r.source_type === 'AMBIGUOUS_OBSERVATION_HOLD'
        )
      );

      const confRes = await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ord.paymentOrderId,
        bankReferenceUtr: 'C01_CONFLICT_999',
        actorRole: ActorRole.RECONCILER
      });
      assert.equal(confRes.conflict, true);
      assert.ok(
        [...memPool.state.reconciliation_records.values()].some(
          (r) => r.source_type === 'RECONCILIATION_CONFLICT'
        )
      );

      // 2. Application repository rejects unknown sourceType BEFORE SQL
      await assert.rejects(
        observationRepo.recordReconciliation({
          merchantId: merchant.id,
          receivingAccountId: account.id,
          paymentOrderId: ord.paymentOrderId,
          sourceType: 'BOGUS_SOURCE_TYPE',
          previousStatus: PaymentStatus.MANUAL_REVIEW,
          newStatus: PaymentStatus.MANUAL_REVIEW,
          actorRole: ActorRole.ADMIN,
          actorId: 'admin'
        }),
        (err) => err instanceof DomainError && err.code === 'INVALID_RECONCILIATION_SOURCE_TYPE'
      );

      // 3. Raw SQL insert with invalid source_type hits 23514 in emulator and PgDatabase classifies it to 400 CHECK_CONSTRAINT_VIOLATION
      const badInsertSql = `INSERT INTO reconciliation_records (
             id, merchant_id, receiving_account_id, payment_order_id, payment_attempt_id,
             source_type, bank_reference_utr, previous_status, new_status, actor_role, actor_id, notes, evidence
           ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::jsonb)`;
      const badInsertParams = ['rec_bad_1', merchant.id, account.id, ord.paymentOrderId, null, 'BAD_CHECK_VAL', null, 'MANUAL_REVIEW', 'MANUAL_REVIEW', 'ADMIN', 'admin', 'n', '{}'];
      await assert.rejects(
        memPool.query(badInsertSql, badInsertParams),
        (err) => err.code === '23514' && err.constraint === 'reconciliation_records_source_type_check'
      );
      await assert.rejects(
        pgDb.query(badInsertSql, badInsertParams),
        (err) => err instanceof DomainError && err.code === 'CHECK_CONSTRAINT_VIOLATION' && err.httpStatus === 400
      );

      // 4. Failed recordReconciliation during stripped-tr hold rolls back transition atomically so reservationHeld stays true!
      const ordRollback = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'C01_ROLLBACK_HOLD',
          idempotencyKey: 'idem_c01_rb_1',
          amount: '6400.00'
        })
      ).body;
      await service.markCustomerSubmittedPayment({
        paymentOrderId: ordRollback.paymentOrderId,
        merchantId: merchant.id
      });
      const origRecordRec = observationRepo.recordReconciliation.bind(observationRepo);
      observationRepo.recordReconciliation = async () => {
        const err = new Error('Simulated 23514 failure on reconciliation_records');
        err.code = '23514';
        throw err;
      };
      await assert.rejects(
        service.ingestObservation({
          merchantId: merchant.id,
          receivingAccountId: account.id,
          source: 'SMS_GATEWAY',
          amountPaise: '640000',
          utrNormalized: 'C01_ROLLBACK_UTR',
          upiTrRef: null
        }),
        (err) => err instanceof DomainError && err.code === 'CHECK_CONSTRAINT_VIOLATION'
      );
      observationRepo.recordReconciliation = origRecordRec;

      const viewAfterRb = await service.getOrderStatus({
        paymentOrderId: ordRollback.paymentOrderId,
        merchantId: merchant.id
      });
      assert.equal(viewAfterRb.status, PaymentStatus.PROCESSING);
      assert.equal(viewAfterRb.reservationHeld, true);
    } finally {
      await pgDb.close();
    }
  });

  test('C-02: MANUAL_REVIEW blocks MERCHANT/CUSTOMER fail & cancel, enforces audited overrides, and keeps reservation under contention', async () => {
    const { memPool, pgDb, orderRepo, service, merchant, account } = await setupHarness();
    try {
      const ord = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'C02_MANUAL_LOCK_1',
          idempotencyKey: 'idem_c02_lock_1',
          amount: '8200.00'
        })
      ).body;
      await service.markCustomerSubmittedPayment({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id });
      await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'GMAIL',
        amountPaise: '820000',
        utrNormalized: 'C02_AMB_UTR_8200',
        upiTrRef: null
      });
      assert.equal((await service.getOrderStatus({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id })).status, PaymentStatus.MANUAL_REVIEW);

      // 1-3. MERCHANT and CUSTOMER cannot cancel or fail MANUAL_REVIEW
      await assert.rejects(
        service.cancelOrder({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id, actorRole: ActorRole.MERCHANT, reason: 'BUYER_LEFT' }),
        (err) => err instanceof InvalidStateTransitionError
      );
      await assert.rejects(
        service.failOrder({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id, actorRole: ActorRole.MERCHANT, reason: 'TIMEOUT' }),
        (err) => err instanceof InvalidStateTransitionError
      );
      await assert.rejects(
        service.cancelOrder({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id, actorRole: ActorRole.CUSTOMER }),
        (err) => err instanceof InvalidStateTransitionError
      );

      // 4. Retry after ambiguous observation blocked
      await assert.rejects(
        service.retryPaymentAttempt({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id }),
        (err) => err instanceof InvalidStateTransitionError
      );

      // 5. ADMIN cancel/fail on MANUAL_REVIEW WITHOUT override flag or notes rejected!
      await assert.rejects(
        service.cancelOrder({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id, actorRole: ActorRole.ADMIN, reason: 'admin cancel' }),
        (err) => err instanceof InvalidStateTransitionError
      );
      await assert.rejects(
        service.failOrder({
          paymentOrderId: ord.paymentOrderId,
          merchantId: merchant.id,
          actorRole: ActorRole.ADMIN,
          manualOverride: true,
          notes: 'no'
        }),
        (err) => err instanceof DomainError && err.code === 'MISSING_OVERRIDE_NOTES'
      );

      // Verify reservation still held
      const stillManual = await service.getOrderStatus({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id });
      assert.equal(stillManual.status, PaymentStatus.MANUAL_REVIEW);
      assert.equal(stillManual.reservationHeld, true);

      // 6. Late reconciliation succeeds cleanly after blocked cancellation
      // Also test concurrent cancel + reconcile race on identical MANUAL_REVIEW order
      const [cancRace, recRace] = await Promise.allSettled([
        service.cancelOrder({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id, actorRole: ActorRole.MERCHANT }),
        service.reconcileOrder({
          merchantId: merchant.id,
          paymentOrderId: ord.paymentOrderId,
          bankReferenceUtr: 'C02_AMB_UTR_8200',
          amountPaise: '820000'
        })
      ]);
      assert.equal(cancRace.status, 'rejected');
      assert.equal(recRace.status, 'fulfilled');
      assert.equal(recRace.value.status, PaymentStatus.RECONCILED);

      // 7. Reconciled order cannot transition back to PENDING, CANCELLED, or FAILED
      for (const badNext of [PaymentStatus.PENDING, PaymentStatus.CANCELLED, PaymentStatus.FAILED]) {
        assert.equal(
          authorizeOrderTransition(PaymentStatus.RECONCILED, badNext, { actorRole: ActorRole.ADMIN, manualOverride: true }).allowed,
          false
        );
      }

      // 8. ADMIN resolution WITH explicit evidence + audit notes works & persists ADMIN_MANUAL record
      const ord2 = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'C02_ADMIN_EVIDENCE_2',
          idempotencyKey: 'idem_c02_ev_2',
          amount: '4100.00'
        })
      ).body;
      await service.markCustomerSubmittedPayment({ paymentOrderId: ord2.paymentOrderId, merchantId: merchant.id });
      await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'SMS_GATEWAY',
        amountPaise: '410000',
        utrNormalized: 'C02_AMB_4100',
        upiTrRef: null
      });
      const adminFailed = await service.failOrder({
        paymentOrderId: ord2.paymentOrderId,
        merchantId: merchant.id,
        actorRole: ActorRole.ADMIN,
        hasAuthoritativeFailure: true,
        notes: 'Bank NPCI switch reversal confirmation #REV-9821',
        evidence: { switchRef: 'REV-9821' }
      });
      assert.equal(adminFailed.status, PaymentStatus.FAILED);
      assert.equal(adminFailed.reservationHeld, false);
      assert.ok(
        [...memPool.state.reconciliation_records.values()].some(
          (r) => r.payment_order_id === ord2.paymentOrderId && r.source_type === 'ADMIN_MANUAL' && r.new_status === 'FAILED'
        )
      );

      // 9. orderRepo.transitionOrderState forwards hasAuthoritativeFailure on PROCESSING
      const ord3 = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'C02_PROC_AUTH_FAIL',
          idempotencyKey: 'idem_c02_proc_3',
          amount: '2900.00'
        })
      ).body;
      await service.markCustomerSubmittedPayment({ paymentOrderId: ord3.paymentOrderId, merchantId: merchant.id });
      const repoFail = await pgDb.withTransaction((client) =>
        orderRepo.transitionOrderState(
          {
            paymentOrderId: ord3.paymentOrderId,
            merchantId: merchant.id,
            nextStatus: PaymentStatus.FAILED,
            actorRole: ActorRole.MERCHANT,
            actorId: merchant.id,
            hasAuthoritativeFailure: true,
            reason: 'NPCI_U16_TIMEOUT_REVERSAL'
          },
          client
        )
      );
      assert.equal(repoFail.order.status, PaymentStatus.FAILED);
    } finally {
      await pgDb.close();
    }
  });

  test('C-03: Statement CSV atomic single-transaction batch, strict validation (all 12 scenarios) & formula escaping', async () => {
    const todayIst = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata' }).format(new Date());

    // Formula-injection CSV export protection (single-quote prefix + RFC4180 quote doubling)
    assert.equal(escapeCsvCell('=CMD("calc")'), `"'=CMD(""calc"")"`);
    assert.equal(escapeCsvCell('  +1+1'), "'  +1+1");
    assert.equal(escapeCsvCell('-100'), "'-100");
    assert.equal(escapeCsvCell('@SUM(A1)'), "'@SUM(A1)");
    assert.equal(escapeCsvCell('\t=2+2'), "'\t=2+2");
    const exported = formatStatementExportCsv(['Order', 'Note'], [['ORD1', '=HYPERLINK("http://evil")']]);
    assert.ok(exported.includes("'=HYPERLINK("));

    const { memPool, pgDb, merchantRepo, service, statementService, merchant, account } = await setupHarness();
    try {
      // Seed 10 concurrent orders + OBSERVED_SUCCESS with distinct 12-digit UTRs
      const utrs10 = [];
      const orderIds10 = [];
      for (let i = 0; i < 10; i++) {
        const utr = `60153780590${i}`;
        utrs10.push(utr);
        const o = (
          await service.createOrReplayOrder({
            merchantId: merchant.id,
            merchantOrderId: `C03_BATCH_10_${i}`,
            idempotencyKey: `idem_c03_b10_${i}`,
            amount: '1500.00'
          })
        ).body;
        orderIds10.push(o.paymentOrderId);
        await service.ingestObservation({
          merchantId: merchant.id,
          receivingAccountId: account.id,
          source: 'GMAIL',
          amountPaise: '150000',
          utrNormalized: utr,
          upiTrRef: o.activeAttempt.upiTrRef
        });
      }
      const rows10 = utrs10.map((utr) => `${todayIst},UPI-STU-${utr},${utr},${todayIst},,1500.00,50000.00`);

      // Scenarios 2, 3, 4: Malformed row at position 1, middle, and final row -> rejected atomically, zero rows written
      for (const badCsv of [
        hdfcCsv([`BAD_DATE,UPI-1,${utrs10[0]},BAD_DATE,,1500.00,100.00`, rows10[1], rows10[2]]),
        hdfcCsv([rows10[0], `${todayIst},UPI-BAD-AMT,${utrs10[1]},${todayIst},,abc,100.00`, rows10[2]]),
        hdfcCsv([rows10[0], rows10[1], `${todayIst},MISSING-COL`])
      ]) {
        await assert.rejects(
          statementService.importCsv({ merchantId: merchant.id, receivingAccountId: account.id, csvText: badCsv }),
          (err) => err instanceof DomainError && err.code === 'MALFORMED_CSV_ROWS'
        );
        assert.equal(memPool.state.bank_statement_imports.size, 0);
        assert.equal(memPool.state.bank_statement_lines.size, 0);
        assert.equal(
          (await service.getOrderStatus({ paymentOrderId: orderIds10[0], merchantId: merchant.id })).status,
          PaymentStatus.OBSERVED_SUCCESS
        );
      }

      // Invalid calendar date (Feb 30), non-INR currency, NUL byte encoding, unexpected semicolon delimiter, empty, oversized
      assert.equal(parseStatementCsv(hdfcCsv([`2026-02-30,UPI,601537805900,2026-02-30,,10.00,10.00`])).malformedRows[0].reason, 'INVALID_DATE');
      assert.equal(
        parseStatementCsv(
          ['Date,Narration,Ref,Currency,Deposit Amt.', `${todayIst},UPI,601537805900,USD,10.00`].join('\n')
        ).malformedRows[0].reason,
        'UNSUPPORTED_CURRENCY'
      );
      assert.equal(parseStatementCsv('Date,Narration,Deposit\n2026-01-01,x\u0000y,10').error, 'MALFORMED_CSV_ENCODING');
      assert.equal(parseStatementCsv('Date;Narration;Deposit Amt.\n2026-01-01;test;10.00').error, 'UNSUPPORTED_DELIMITER');
      await assert.rejects(
        statementService.importCsv({ merchantId: merchant.id, receivingAccountId: account.id, csvText: '   ' }),
        (err) => err.code === 'EMPTY_CSV'
      );
      await assert.rejects(
        statementService.importCsv({
          merchantId: merchant.id,
          receivingAccountId: account.id,
          csvText: hdfcCsv(Array.from({ length: 2005 }, (_, i) => `${todayIst},UPI,${600000000000 + i},${todayIst},,10.00,10.00`))
        }),
        (err) => err.code === 'STATEMENT_TOO_LARGE'
      );

      // Scenario 7: Duplicate UTR in the same CSV file -> rejected cleanly, zero rows persisted
      await assert.rejects(
        statementService.importCsv({
          merchantId: merchant.id,
          receivingAccountId: account.id,
          csvText: hdfcCsv([rows10[0], rows10[0]])
        }),
        (err) => err instanceof DuplicateUtrError
      );
      assert.equal(memPool.state.bank_statement_imports.size, 0);

      // Scenario 5: Database failure halfway through -> full rollback of earlier rows in same batch!
      const origExec = memPool._execute.bind(memPool);
      let stmtInserts = 0;
      memPool._execute = async (sql, params, txState) => {
        if (String(sql).trim().startsWith('INSERT INTO bank_statement_lines')) {
          stmtInserts += 1;
          if (stmtInserts === 5) throw new Error('Simulated PostgreSQL failure halfway through import');
        }
        return origExec(sql, params, txState);
      };
      await assert.rejects(
        statementService.importCsv({
          merchantId: merchant.id,
          receivingAccountId: account.id,
          csvText: hdfcCsv(rows10)
        }),
        /Simulated PostgreSQL failure/
      );
      memPool._execute = origExec;
      assert.equal(memPool.state.bank_statement_imports.size, 0, 'Import record must roll back');
      assert.equal(memPool.state.bank_statement_lines.size, 0, 'Partial statement lines must roll back');
      for (const id of orderIds10) {
        assert.equal((await service.getOrderStatus({ paymentOrderId: id, merchantId: merchant.id })).status, PaymentStatus.OBSERVED_SUCCESS);
      }

      // Scenario 1 & 9: Concurrent submission of valid 10-row CSV -> 1 fresh import + 1 idempotent replay, all 10 RECONCILED once
      const valid10Csv = hdfcCsv(rows10);
      const [c1, c2] = await Promise.all([
        statementService.importCsv({ merchantId: merchant.id, receivingAccountId: account.id, csvText: valid10Csv }),
        statementService.importCsv({ merchantId: merchant.id, receivingAccountId: account.id, csvText: valid10Csv })
      ]);
      const fresh = c1.idempotentReplay ? c2 : c1;
      const replay = c1.idempotentReplay ? c1 : c2;
      assert.equal(fresh.idempotentReplay, false);
      assert.equal(fresh.reconciled, 10);
      assert.equal(fresh.acceptedRows, 10);
      assert.equal(fresh.rejectedRows, 0);
      assert.equal(replay.idempotentReplay, true);
      assert.equal(replay.reconciled, 0);
      assert.equal(replay.duplicates, 10);
      assert.equal(memPool.state.bank_statement_imports.size, 1);

      // Scenario 6: Explicit sequential duplicate source-file hash -> safe replay
      const seqReplay = await statementService.importCsv({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        csvText: valid10Csv
      });
      assert.equal(seqReplay.idempotentReplay, true);
      assert.equal(seqReplay.duplicates, 10);

      // Scenario 8: UTR already present in another (different-hash) CSV import -> 409 DuplicateUtrError & whole second batch rolled back
      const differentCsvWithReuse = hdfcCsv([
        `${todayIst},UPI-FRESH-CREDIT,709988776655,${todayIst},,500.00,50000.00`,
        `${todayIst},UPI-OVERLAPPING-UTR,${utrs10[0]},${todayIst},,1500.00,51500.00`
      ]);
      await assert.rejects(
        statementService.importCsv({ merchantId: merchant.id, receivingAccountId: account.id, csvText: differentCsvWithReuse }),
        (err) => err instanceof DuplicateUtrError
      );
      assert.equal(memPool.state.bank_statement_imports.size, 1);

      // Scenario 10: Cross-merchant receivingAccountId mismatch -> 403
      const merchB = await merchantRepo.createMerchant({ name: 'Other Hostel B' });
      await assert.rejects(
        statementService.importCsv({
          merchantId: merchB.id,
          receivingAccountId: account.id,
          csvText: valid10Csv
        }),
        (err) => err instanceof DomainError && err.httpStatus === 403 && err.code === 'RECEIVING_ACCOUNT_TENANT_MISMATCH'
      );

      // Scenario 11: Credit & debit mixed statement counts reported cleanly
      const mixOrd = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'C03_MIX_CREDIT',
          idempotencyKey: 'idem_c03_mix_1',
          amount: '950.00'
        })
      ).body;
      await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'GMAIL',
        amountPaise: '95000',
        utrNormalized: '619988776601',
        upiTrRef: mixOrd.activeAttempt.upiTrRef
      });
      const mixCsv = hdfcCsv([
        `${todayIst},UPI-CR,619988776601,${todayIst},,950.00,50950.00`,
        `${todayIst},NEFT-OUTWARD,619988776602,${todayIst},250.00,,50700.00`
      ]);
      const mixRes = await statementService.importCsv({ merchantId: merchant.id, receivingAccountId: account.id, csvText: mixCsv });
      assert.equal(mixRes.reconciled, 1);
      assert.equal(mixRes.ignored, 1);
      assert.equal(mixRes.totalRows, 2);
      assert.equal(mixRes.acceptedRows, 2);
      assert.equal(mixRes.rejectedRows, 0);
    } finally {
      await pgDb.close();
    }
  });

  test('C-04: Reconciliation settlement idempotency & unique refund UTR enforcement (concurrent + 23505)', async () => {
    const { memPool, pgDb, service, merchant, account } = await setupHarness();
    try {
      const ordA = (
        await service.createOrReplayOrder({
          merchantId: merchant.id, merchantOrderId: 'C04_ORD_A', idempotencyKey: 'idem_c04_a', amount: '5300.00'
        })
      ).body;
      const ordB = (
        await service.createOrReplayOrder({
          merchantId: merchant.id, merchantOrderId: 'C04_ORD_B', idempotencyKey: 'idem_c04_b', amount: '5400.00'
        })
      ).body;

      // Concurrent duplicate reconcileOrder -> idempotent, exactly 1 settlement row in reconciliation_records
      const [rec1, rec2] = await Promise.all([
        service.reconcileOrder({ merchantId: merchant.id, paymentOrderId: ordA.paymentOrderId, bankReferenceUtr: 'C04_UTR_5300_A' }),
        service.reconcileOrder({ merchantId: merchant.id, paymentOrderId: ordA.paymentOrderId, bankReferenceUtr: 'C04_UTR_5300_A' })
      ]);
      assert.equal(rec1.status, PaymentStatus.RECONCILED);
      assert.equal(rec2.status, PaymentStatus.RECONCILED);
      const settlementRows = [...memPool.state.reconciliation_records.values()].filter(
        (r) => r.payment_order_id === ordA.paymentOrderId && r.new_status === PaymentStatus.RECONCILED
      );
      assert.equal(settlementRows.length, 1);

      // Repeat reconciliation with conflicting UTR -> 409 conflict without altering RECONCILED order
      const recConflict = await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ordA.paymentOrderId,
        bankReferenceUtr: 'C04_UTR_OTHER_999',
        actorRole: ActorRole.ADMIN
      });
      assert.equal(recConflict.conflict, true);
      assert.equal(recConflict.httpStatus, 409);
      assert.equal((await service.getOrderStatus({ paymentOrderId: ordA.paymentOrderId, merchantId: merchant.id })).status, PaymentStatus.RECONCILED);

      // Reconcile ordB + initiate refunds on both
      await service.reconcileOrder({ merchantId: merchant.id, paymentOrderId: ordB.paymentOrderId, bankReferenceUtr: 'C04_UTR_5400_B' });
      await service.initiateRefund({ merchantId: merchant.id, paymentOrderId: ordA.paymentOrderId });
      await service.initiateRefund({ merchantId: merchant.id, paymentOrderId: ordB.paymentOrderId });

      // Unauthorized manual refund override denied
      await assert.rejects(
        service.completeRefund({
          merchantId: merchant.id,
          paymentOrderId: ordA.paymentOrderId,
          actorRole: ActorRole.RECONCILER,
          manualOverride: true,
          notes: 'Tried non-admin override'
        }),
        (err) => err instanceof InvalidStateTransitionError
      );
      await assert.rejects(
        service.completeRefund({
          merchantId: merchant.id,
          paymentOrderId: ordA.paymentOrderId,
          actorRole: ActorRole.MERCHANT,
          refundUtr: 'C04_REF_OK_1'
        }),
        (err) => err instanceof InvalidStateTransitionError
      );

      // Concurrent duplicate refundUtr across ordA and ordB -> strictly 1 succeeds, 1 rejects with 409 DuplicateUtrError!
      const [refA, refB] = await Promise.allSettled([
        service.completeRefund({ merchantId: merchant.id, paymentOrderId: ordA.paymentOrderId, refundUtr: 'C04_SHARED_REFUND_UTR' }),
        service.completeRefund({ merchantId: merchant.id, paymentOrderId: ordB.paymentOrderId, refundUtr: 'c04_shared_refund_utr' })
      ]);
      const fulfilledCount = [refA, refB].filter((r) => r.status === 'fulfilled').length;
      const rejected = [refA, refB].find((r) => r.status === 'rejected');
      assert.equal(fulfilledCount, 1);
      assert.ok(rejected && rejected.reason instanceof DuplicateUtrError && rejected.reason.httpStatus === 409);

      // Unique refundUtr succeeds cleanly on the remaining order
      const failedOrderId = refA.status === 'rejected' ? ordA.paymentOrderId : ordB.paymentOrderId;
      const secondOk = await service.completeRefund({
        merchantId: merchant.id,
        paymentOrderId: failedOrderId,
        refundUtr: 'C04_DISTINCT_REFUND_UTR_2'
      });
      assert.equal(secondOk.status, PaymentStatus.REFUNDED);

      // SQLSTATE 23505 classifier maps new refund/statement indexes accurately
      const mappedRef = classifyPostgresError({
        code: '23505',
        constraint: 'uq_reconciliation_refund_account_utr',
        message: 'duplicate key value violates unique constraint'
      });
      assert.ok(mappedRef instanceof DuplicateUtrError);
      assert.equal(mappedRef.details.scope, 'REFUND_UTR');
    } finally {
      await pgDb.close();
    }
  });

  test('C-05: SSRF blocking, pinned single-DNS connection, redirect blocking, response size/time limits & instant DEAD_LETTER', async () => {
    const prevPrivate = process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS;
    delete process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS;
    try {
      // 1. Address & scheme blocking matrix (IPv4 private/loopback/metadata/multicast/unspecified, IPv6 private/link-local/multicast/v4-mapped, internal names, bad schemes)
      for (const blockedUrl of [
        'http://127.0.0.1/hook',
        'https://10.0.0.5/hook',
        'https://172.16.4.1/hook',
        'https://192.168.1.10/hook',
        'http://169.254.169.254/latest/meta-data',
        'http://100.64.0.1/hook',
        'http://224.0.0.1/hook',
        'http://0.0.0.0/hook',
        'http://[::1]/hook',
        'http://[::]/hook',
        'http://[::ffff:127.0.0.1]/hook',
        'http://[::ffff:7f00:1]/hook',
        'https://[fc00::1]/hook',
        'https://[fe80::1%eth0]/hook',
        'https://[ff02::1]/hook',
        'https://billing.internal/hook',
        'https://service.local/hook',
        'ftp://public.example/hook',
        'file:///etc/passwd',
        'https://user:pass@public.example/hook'
      ]) {
        assert.equal(validateOutboundWebhookUrl(blockedUrl).valid, false, `Expected blocked: ${blockedUrl}`);
      }
      assert.equal(isPrivateNetworkAddress('93.184.216.34'), false);

      // 2. Mixed public+private DNS answer fails closed
      const { memPool, pgDb, merchantRepo, service } = await setupHarness();
      try {
        const publicMerchant = await merchantRepo.createMerchant({
          name: 'Public Hook Merch',
          webhookUrl: 'https://hooks.staykosh.example/p17',
          webhookSecret: 'whsec_c05_public_hook_secret'
        });
        await merchantRepo.createReceivingAccount({
          merchantId: publicMerchant.id,
          label: 'Public Hook VPA',
          vpa: 'c05hook@icici',
          payeeName: 'Public Hook Hostel',
          isPrimary: true
        });
        const ord = (
          await service.createOrReplayOrder({
            merchantId: publicMerchant.id,
            merchantOrderId: 'C05_SSRF_JOB',
            idempotencyKey: 'idem_c05_1',
            amount: '1000.00'
          })
        ).body;

        const mixedWorker = new DurableOutboxWorker(pgDb, {
          merchantRepo,
          dnsLookup: async () => [
            { address: '93.184.216.34', family: 4 },
            { address: '127.0.0.1', family: 4 }
          ]
        });
        // SSRF blocked job must go directly to DEAD_LETTER in 1 run (maxAttempts = 8 NOT consumed!)
        const summary = await mixedWorker.runOnce({ sweepTimeouts: false });
        assert.equal(summary.failed, 1);
        assert.equal(summary.deadLettered, 1);
        const jobs = [...memPool.state.background_jobs.values()].filter((j) => j.payment_order_id === ord.paymentOrderId);
        assert.equal(jobs[0].status, 'DEAD_LETTER');
        assert.equal(jobs[0].attempts, 1, 'SSRF blocked job must dead-letter immediately without retry exhaustion');
      } finally {
        await pgDb.close();
      }

      // 3. Local controlled HTTP server tests for DNS-rebinding pinning, redirects, slow timeouts, oversized responses, and valid delivery
      let requestMode = 'ok';
      const receivedRequests = [];
      const testServer = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          receivedRequests.push({ url: req.url, headers: req.headers });
          if (requestMode === 'redirect-loopback') {
            res.writeHead(302, { Location: 'http://127.0.0.1/secret-admin' });
            res.end();
          } else if (requestMode === 'redirect-metadata') {
            res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
            res.end();
          } else if (requestMode === 'redirect-ipv6-private') {
            res.writeHead(302, { Location: 'http://[::1]/admin' });
            res.end();
          } else if (requestMode === 'redirect-cross-host') {
            res.writeHead(301, { Location: 'https://attacker.example/steal' });
            res.end();
          } else if (requestMode === 'oversized') {
            res.writeHead(200, { 'Content-Type': 'text/plain' });
            // Write 256 KB (> 64 KB cap)
            res.write('A'.repeat(128 * 1024));
            setTimeout(() => {
              if (!res.destroyed) res.end('B'.repeat(128 * 1024));
            }, 10);
          } else if (requestMode === 'slow') {
            setTimeout(() => {
              if (!res.destroyed) {
                res.writeHead(200);
                res.end('too late');
              }
            }, 400);
          } else {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end('{"ok":true}');
          }
        });
      });
      await new Promise((r) => testServer.listen(0, '127.0.0.1', r));
      const { port } = testServer.address();

      // DNS pinning + TLS option verification:
      try {
        // 3a. Prove single DNS resolution + pinned IP usage even if 2nd lookup mutates (DNS rebinding simulation!)
        let dnsCalls = 0;
        const observedTargets = [];
        const mockTransport = {
          request(opts, onRes) {
            opts.lookup(opts.hostname, {}, (err, addr, fam) => {
              observedTargets.push({
                err,
                addr,
                fam,
                servername: opts.servername,
                rejectUnauthorized: opts.rejectUnauthorized
              });
            });
            const reqEmitter = new EventEmitter();
            reqEmitter.write = () => true;
            reqEmitter.destroy = () => {};
            reqEmitter.end = () => {
              process.nextTick(() => {
                const fakeRes = new PassThrough();
                fakeRes.statusCode = 200;
                fakeRes.headers = {};
                onRes(fakeRes);
                fakeRes.end('{"pinned":true}');
              });
            };
            return reqEmitter;
          }
        };
        const pinResult = await defaultWebhookHttpDeliver('https://rebind.staykosh.example/webhook', {
          body: '{"hello":"world"}',
          dnsLookup: async () => {
            dnsCalls += 1;
            if (dnsCalls === 1) return [{ address: '93.184.216.34', family: 4 }];
            return [{ address: '127.0.0.1', family: 4 }]; // Rebound 2nd lookup must NEVER be called or connected!
          },
          transport: mockTransport
        });
        assert.equal(pinResult.ok, true);
        assert.equal(dnsCalls, 1, 'DNS lookup must execute exactly ONCE');
        assert.equal(observedTargets[0].addr, '93.184.216.34');
        assert.equal(observedTargets[0].servername, 'rebind.staykosh.example');
        assert.equal(observedTargets[0].rejectUnauthorized, true);

        // 3b. Real loopback HTTP tests with private opt-in specifically for controlled TLS-error/redirect/size/slow fixtures
        process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS = 'true';

        // TLS enforcement against non-TLS / invalid TLS endpoint must fail closed
        await assert.rejects(
          defaultWebhookHttpDeliver(`https://127.0.0.1:${port}/hook`, { body: '{}', timeoutMs: 1000 }),
          (err) => err instanceof Error
        );

        for (const mode of ['redirect-loopback', 'redirect-metadata', 'redirect-ipv6-private', 'redirect-cross-host']) {
          requestMode = mode;
          await assert.rejects(
            defaultWebhookHttpDeliver(`http://127.0.0.1:${port}/hook`, { body: '{}', timeoutMs: 1000 }),
            (err) => err instanceof SsrfBlockedError && /SSRF_BLOCKED_/.test(err.message)
          );
        }

        requestMode = 'oversized';
        await assert.rejects(
          defaultWebhookHttpDeliver(`http://127.0.0.1:${port}/hook`, {
            body: '{}',
            timeoutMs: 1000,
            maxResponseBytes: 1024
          }),
          /WEBHOOK_RESPONSE_TOO_LARGE/
        );

        requestMode = 'slow';
        await assert.rejects(
          defaultWebhookHttpDeliver(`http://127.0.0.1:${port}/hook`, { body: '{}', timeoutMs: 80 }),
          /WEBHOOK_REQUEST_TIMEOUT/
        );

        requestMode = 'ok';
        const okRes = await defaultWebhookHttpDeliver(`http://127.0.0.1:${port}/hook`, {
          body: '{"ok":1}',
          timeoutMs: 1000
        });
        assert.equal(okRes.status, 200);
        assert.equal(okRes.ok, true);
      } finally {
        testServer.closeAllConnections?.();
        await new Promise((r) => testServer.close(() => r()));
      }
    } finally {
      if (prevPrivate === undefined) delete process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS;
      else process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS = prevPrivate;
    }
  });
});
