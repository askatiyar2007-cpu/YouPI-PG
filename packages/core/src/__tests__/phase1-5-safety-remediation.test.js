import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import '../../../../scripts/test-support.js';
import {
  PaymentStatus,
  ActorRole,
  authorizeOrderTransition,
  sanitizeClientPaymentView,
  DistributedRateLimiter,
  InMemoryRateLimitStore,
  RedisRestRateLimitStore,
  createRateLimiterFromEnv,
  clearSecretCacheForTests,
  issueOrderStatusToken,
  verifyOrderStatusToken
} from '@youpi/common';
import {
  PgDatabase,
  PgMerchantRepository,
  loadSqlMigrations,
  runPgMigrations,
  DuplicateUtrError,
  InvalidStateTransitionError,
  DomainError,
  classifyPostgresError
} from '@youpi/db';
import {
  ConcurrentPaymentService,
  DurableOutboxWorker,
  PgStatementReconciliationService
} from '@youpi/core';
import { InMemoryPostgresPool } from '../../../db/src/__tests__/pg-mock-harness.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

async function setupHarness() {
  const memPool = new InMemoryPostgresPool();
  const pgDb = new PgDatabase({ pool: memPool });
  const merchantRepo = new PgMerchantRepository(pgDb);
  const service = new ConcurrentPaymentService(pgDb, { merchantRepo });
  const statementService = new PgStatementReconciliationService(pgDb, { merchantRepo });

  const merchant = await merchantRepo.createMerchant({
    name: 'Hostel Safety Gate',
    webhookUrl: 'https://staykosh.example/webhooks/payments',
    webhookSecret: 'whsec_phase15_safety_secret'
  });
  const account = await merchantRepo.createReceivingAccount({
    merchantId: merchant.id,
    label: 'Primary Hostel UPI',
    vpa: 'hostelgate@icici',
    payeeName: 'Hostel Gate',
    isPrimary: true
  });

  return { memPool, pgDb, merchantRepo, service, statementService, merchant, account };
}

describe('Phase 1.5 Payment Safety & Security Remediation (Core / DB)', () => {
  test('F-01 Scenarios A-E: stripped-tr never settles OBSERVED_SUCCESS; concurrent intact tr isolates accurately', async () => {
    const { memPool, pgDb, service, merchant, account } = await setupHarness();
    try {
      // Scenario B: Sole PENDING order for Student B + stripped-tr bank credit belonging to Student A -> MUST NOT settle!
      const soleOrderB = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'SCEN_B_SOLE_PENDING',
          idempotencyKey: 'idem_scen_b_1',
          amount: '15000.00',
          customer: { studentId: 'stu_B' }
        })
      ).body;

      const strippedSoleRes = await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'GMAIL',
        amountPaise: '1500000',
        utrNormalized: 'UTR_SCENB_15000',
        upiTrRef: null
      });
      assert.equal(strippedSoleRes.ambiguous, true);
      assert.equal(strippedSoleRes.outcomeStatus, PaymentStatus.MANUAL_REVIEW);
      assert.equal(strippedSoleRes.matchedPaymentOrderId, null);
      assert.equal(strippedSoleRes.observation.attributionStatus, 'AMBIGUOUS');
      assert.equal(strippedSoleRes.observation.ambiguityReason, 'STRIPPED_TR_UNVERIFIED_REQUIRES_RECONCILIATION');

      const orderBAfter = await service.getOrderStatus({
        paymentOrderId: soleOrderB.paymentOrderId,
        merchantId: merchant.id
      });
      assert.equal(orderBAfter.status, PaymentStatus.PENDING, 'Single PENDING order must NOT be credited on amount-only guess');
      assert.equal(memPool.state.utr_references.size, 0, 'Unverified stripped-tr credit must not lock utr_references');

      // Scenario A: 10 simultaneous students paying identical amount Rs 14,500 + stripped tr -> all fail closed!
      const tenOrders = [];
      for (let i = 1; i <= 10; i++) {
        const res = await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: `SCEN_A_STU_${i}`,
          idempotencyKey: `idem_scen_a_${i}`,
          amount: '14500.00',
          customer: { studentId: `stu_a_${i}` }
        });
        tenOrders.push(res.body);
      }
      // Mark student 1 and student 2 as clicked "I have paid" (PROCESSING)
      await service.markCustomerSubmittedPayment({ paymentOrderId: tenOrders[0].paymentOrderId, merchantId: merchant.id });
      await service.markCustomerSubmittedPayment({ paymentOrderId: tenOrders[1].paymentOrderId, merchantId: merchant.id });

      const tenStripped = await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'SMS_GATEWAY',
        amountPaise: '1450000',
        utrNormalized: 'UTR_SCENA_14500',
        upiTrRef: null
      });
      assert.equal(tenStripped.ambiguous, true);
      assert.equal(tenStripped.matchedPaymentOrderId, null);
      assert.equal(tenStripped.candidateOrderIds.length, 10);
      assert.ok(memPool.state.audit_logs.some((l) => l.action === 'STRIPPED_TR_ROUTED_FOR_RECONCILIATION'));

      for (let i = 0; i < 10; i++) {
        const view = await service.getOrderStatus({ paymentOrderId: tenOrders[i].paymentOrderId, merchantId: merchant.id });
        assert.notEqual(view.status, PaymentStatus.OBSERVED_SUCCESS);
        if (i < 2) {
          assert.equal(view.status, PaymentStatus.MANUAL_REVIEW);
          assert.equal(view.reservationHeld, true);
        } else {
          assert.equal(view.status, PaymentStatus.PENDING);
        }
      }

      // Scenario D: 10 simultaneous students paying Rs 13,200 with intact tr -> ONLY exact order settles!
      const intactOrders = [];
      for (let i = 1; i <= 10; i++) {
        const res = await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: `SCEN_D_STU_${i}`,
          idempotencyKey: `idem_scen_d_${i}`,
          amount: '13200.00',
          customer: { studentId: `stu_d_${i}` }
        });
        intactOrders.push(res.body);
      }
      const winner = intactOrders[6];
      const intactObs = await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'GMAIL',
        amountPaise: '1320000',
        utrNormalized: 'UTR_SCEND_EXACT_7',
        upiTrRef: winner.activeAttempt.upiTrRef
      });
      assert.equal(intactObs.outcomeStatus, PaymentStatus.OBSERVED_SUCCESS);
      assert.equal(intactObs.matchedPaymentOrderId, winner.paymentOrderId);
      for (let i = 0; i < 10; i++) {
        const v = await service.getOrderStatus({ paymentOrderId: intactOrders[i].paymentOrderId, merchantId: merchant.id });
        assert.equal(v.status, i === 6 ? PaymentStatus.OBSERVED_SUCCESS : PaymentStatus.PENDING);
      }

      // Scenario C: Order already OBSERVED_SUCCESS + new PENDING order same amount + stripped tr credit -> MUST NOT settle new PENDING order!
      const newSibling = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'SCEN_C_NEW_PENDING',
          idempotencyKey: 'idem_scen_c_1',
          amount: '13200.00',
          customer: { studentId: 'stu_c_new' }
        })
      ).body;
      const scenCObs = await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'SMS_GATEWAY',
        amountPaise: '1320000',
        utrNormalized: 'UTR_SCENC_DUP_CREDIT',
        upiTrRef: null
      });
      assert.equal(scenCObs.ambiguous, true);
      assert.equal(scenCObs.matchedPaymentOrderId, null);
      const siblingAfter = await service.getOrderStatus({ paymentOrderId: newSibling.paymentOrderId, merchantId: merchant.id });
      assert.equal(siblingAfter.status, PaymentStatus.PENDING);

      // Scenario E: Malicious student pre-submits payer UTR on Order Y before EXACT_TR_REF observation arrives for Order X -> fail closed MANUAL_REVIEW!
      const victimX = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'SCEN_E_VICTIM_X',
          idempotencyKey: 'idem_scen_e_x',
          amount: '11100.00'
        })
      ).body;
      const attackerY = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'SCEN_E_ATTACKER_Y',
          idempotencyKey: 'idem_scen_e_y',
          amount: '11100.00'
        })
      ).body;
      await service.markCustomerSubmittedPayment({
        paymentOrderId: attackerY.paymentOrderId,
        merchantId: merchant.id,
        utr: 'UTR_STOLEN_SCEN_E'
      });
      const scenEObs = await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'GMAIL',
        amountPaise: '1110000',
        utrNormalized: 'UTR_STOLEN_SCEN_E',
        upiTrRef: victimX.activeAttempt.upiTrRef
      });
      assert.equal(scenEObs.ambiguous, true);
      assert.equal(scenEObs.observation.ambiguityReason, 'CROSS_ORDER_UTR_CONFLICT');
      assert.equal(scenEObs.outcomeStatus, PaymentStatus.MANUAL_REVIEW);
      const xAfter = await service.getOrderStatus({ paymentOrderId: victimX.paymentOrderId, merchantId: merchant.id });
      const yAfter = await service.getOrderStatus({ paymentOrderId: attackerY.paymentOrderId, merchantId: merchant.id });
      assert.equal(xAfter.status, PaymentStatus.MANUAL_REVIEW);
      assert.equal(yAfter.status, PaymentStatus.MANUAL_REVIEW);
    } finally {
      await pgDb.close();
    }
  });

  test('F-02 & F-07: Reconciliation/Refund require valid UTRs, preserve conflicting UTRs in MANUAL_REVIEW, and block duplicate customer UTRs', async () => {
    const { pgDb, service, merchant, account } = await setupHarness();
    try {
      const ord1 = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'F02_ORD_1',
          idempotencyKey: 'idem_f02_1',
          amount: '5200.00'
        })
      ).body;
      const ord2 = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'F02_ORD_2',
          idempotencyKey: 'idem_f02_2',
          amount: '5200.00'
        })
      ).body;

      await service.markCustomerSubmittedPayment({
        paymentOrderId: ord1.paymentOrderId,
        merchantId: merchant.id,
        utr: 'UTR_CUST_FIRST_5200'
      });

      // F-07: Duplicate customer UTR on second order rejects 409 DuplicateUtrError
      await assert.rejects(
        service.markCustomerSubmittedPayment({
          paymentOrderId: ord2.paymentOrderId,
          merchantId: merchant.id,
          utr: 'utr_cust_first_5200'
        }),
        (err) => err instanceof DuplicateUtrError && err.httpStatus === 409
      );

      // F-07 SQLSTATE 23505 classifier maps constraint violation cleanly to DuplicateUtrError (409)
      const classified = classifyPostgresError({
        code: '23505',
        constraint: 'uq_payment_attempts_account_utr',
        message: 'duplicate key value violates unique constraint'
      });
      assert.ok(classified instanceof DuplicateUtrError);
      assert.equal(classified.httpStatus, 409);

      // F-02: Missing merchantId / missing bankReferenceUtr rejected cleanly
      await assert.rejects(
        service.reconcileOrder({
          merchantId: '',
          paymentOrderId: ord1.paymentOrderId,
          bankReferenceUtr: 'UTR_CUST_FIRST_5200'
        }),
        (err) => err instanceof DomainError && err.code === 'INVALID_REQUEST'
      );
      await assert.rejects(
        service.reconcileOrder({
          merchantId: merchant.id,
          paymentOrderId: ord1.paymentOrderId,
          bankReferenceUtr: null
        }),
        (err) => err instanceof DomainError && err.code === 'MISSING_BANK_REFERENCE_UTR'
      );

      // F-02: Reconciling with a conflicting UTR NEVER overwrites existing attempt.utr -> moves to MANUAL_REVIEW!
      const conflictRes = await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ord1.paymentOrderId,
        bankReferenceUtr: 'UTR_DIFFERENT_BANK_999',
        actorRole: ActorRole.RECONCILER
      });
      assert.equal(conflictRes.conflict, true);
      assert.equal(conflictRes.httpStatus, 409);
      assert.equal(conflictRes.order.status, PaymentStatus.MANUAL_REVIEW);
      assert.equal(conflictRes.order.activeAttempt.utr, 'UTR_CUST_FIRST_5200', 'Existing UTR must NOT be overwritten');

      // Matching UTR reconciles MANUAL_REVIEW -> RECONCILED
      const recOk = await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ord1.paymentOrderId,
        bankReferenceUtr: 'UTR_CUST_FIRST_5200',
        amountPaise: '520000'
      });
      assert.equal(recOk.status, PaymentStatus.RECONCILED);

      // Refund initiation & completion require refundUtr
      await service.initiateRefund({ merchantId: merchant.id, paymentOrderId: ord1.paymentOrderId });
      await assert.rejects(
        service.completeRefund({ merchantId: merchant.id, paymentOrderId: ord1.paymentOrderId, refundUtr: '' }),
        (err) => err instanceof DomainError && err.code === 'MISSING_REFUND_UTR'
      );
      const refunded = await service.completeRefund({
        merchantId: merchant.id,
        paymentOrderId: ord1.paymentOrderId,
        refundUtr: 'REF_BANK_UTR_5200'
      });
      assert.equal(refunded.status, PaymentStatus.REFUNDED);

      // ADMIN_MANUAL manualOverride with notes works for documented exceptions
      const ord3 = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'F02_ORD_MANUAL',
          idempotencyKey: 'idem_f02_3',
          amount: '2100.00'
        })
      ).body;
      await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'GMAIL',
        amountPaise: '210000',
        upiTrRef: ord3.activeAttempt.upiTrRef
      });
      await assert.rejects(
        service.reconcileOrder({
          merchantId: merchant.id,
          paymentOrderId: ord3.paymentOrderId,
          sourceType: 'ADMIN_MANUAL',
          actorRole: ActorRole.ADMIN,
          manualOverride: true,
          notes: 'ok'
        }),
        (err) => err.code === 'MISSING_OVERRIDE_NOTES'
      );
      const manualDone = await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ord3.paymentOrderId,
        sourceType: 'ADMIN_MANUAL',
        actorRole: ActorRole.ADMIN,
        manualOverride: true,
        notes: 'Verified via bank RM email confirmation #4412',
        evidence: { bankTicketId: 'RM-4412', verifiedBy: 'ops@staykosh.test' }
      });
      assert.equal(manualDone.status, PaymentStatus.RECONCILED);
      assert.equal(manualDone.metadata.verificationLevel, 'ADMIN_MANUAL_OVERRIDE');
    } finally {
      await pgDb.close();
    }
  });

  test('F-04: Non-admin/non-reconciler cannot fail PROCESSING or PENDING_VERIFICATION orders; canRetry blocks submitted attempts', async () => {
    const authMerchFailProc = authorizeOrderTransition(PaymentStatus.PROCESSING, PaymentStatus.FAILED, {
      actorRole: ActorRole.MERCHANT
    });
    assert.equal(authMerchFailProc.allowed, false);
    const authCustFailPendVer = authorizeOrderTransition(PaymentStatus.PENDING_VERIFICATION, PaymentStatus.FAILED, {
      actorRole: ActorRole.CUSTOMER
    });
    assert.equal(authCustFailPendVer.allowed, false);
    const authAdminFailProc = authorizeOrderTransition(PaymentStatus.PROCESSING, PaymentStatus.FAILED, {
      actorRole: ActorRole.ADMIN
    });
    assert.equal(authAdminFailProc.allowed, true);
    const authAuthoritative = authorizeOrderTransition(PaymentStatus.PROCESSING, PaymentStatus.FAILED, {
      actorRole: ActorRole.MERCHANT,
      hasAuthoritativeFailure: true
    });
    assert.equal(authAuthoritative.allowed, true);

    const viewWithSubmittedAttempt = sanitizeClientPaymentView({
      id: 'ord_retry_check',
      merchantId: 'm1',
      merchantOrderId: 'RETRY_CHK_1',
      status: PaymentStatus.FAILED,
      amount: '100.00',
      amountPaise: '10000',
      attempts: [
        { id: 'att_1', attemptNumber: 1, status: PaymentStatus.FAILED, submittedByCustomerAt: new Date().toISOString() }
      ]
    });
    assert.equal(viewWithSubmittedAttempt.canRetry, false);

    const { pgDb, service, merchant } = await setupHarness();
    try {
      const ord = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'F04_FAIL_BLOCK',
          idempotencyKey: 'idem_f04_1',
          amount: '1200.00'
        })
      ).body;
      await service.markCustomerSubmittedPayment({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id });
      await assert.rejects(
        service.failOrder({
          paymentOrderId: ord.paymentOrderId,
          merchantId: merchant.id,
          actorRole: ActorRole.MERCHANT
        }),
        (err) => err instanceof InvalidStateTransitionError && err.httpStatus === 409
      );
      const stillHeld = await service.getOrderStatus({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id });
      assert.equal(stillHeld.status, PaymentStatus.PROCESSING);
      assert.equal(stillHeld.reservationHeld, true);
    } finally {
      await pgDb.close();
    }
  });

  test('F-03 & F-05: Production rate-limit enforcement, GET policy, and bounded fail-open emergency cap', async () => {
    const prevEnv = process.env.NODE_ENV;
    const prevAllowSingle = process.env.YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT;
    const prevUrl = process.env.RATE_LIMIT_REDIS_REST_URL;
    const prevTok = process.env.RATE_LIMIT_REDIS_REST_TOKEN;
    const prevUpUrl = process.env.UPSTASH_REDIS_REST_URL;
    const prevUpTok = process.env.UPSTASH_REDIS_REST_TOKEN;
    try {
      delete process.env.RATE_LIMIT_REDIS_REST_URL;
      delete process.env.RATE_LIMIT_REDIS_REST_TOKEN;
      delete process.env.UPSTASH_REDIS_REST_URL;
      delete process.env.UPSTASH_REDIS_REST_TOKEN;
      delete process.env.YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT;
      process.env.NODE_ENV = 'production';

      assert.throws(
        () => createRateLimiterFromEnv({}),
        (err) => err.code === 'DISTRIBUTED_RATE_LIMIT_REQUIRED'
      );

      process.env.YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT = 'true';
      const singleOpted = createRateLimiterFromEnv({});
      assert.equal(singleOpted.isDistributed, false);

      // Fail-open Redis outage must apply bounded emergency cap rather than infinite pass-through
      const downRedis = new RedisRestRateLimitStore({
        restUrl: 'https://redis.mock.internal',
        restToken: 'tok',
        fetchImpl: async () => {
          throw new Error('ECONNREFUSED');
        }
      });
      const boundedLimiter = new DistributedRateLimiter({
        store: downRedis,
        v2OrderRateLimitMax: 4,
        degradedMaxRequests: 2,
        getReadRateLimitMax: 2
      });
      const req = { method: 'POST', socket: { remoteAddress: '10.1.1.5' }, headers: {} };
      assert.equal((await boundedLimiter.checkRequest(req, '/api/v2/payments/orders')).allowed, true);
      assert.equal((await boundedLimiter.checkRequest(req, '/api/v2/payments/orders')).allowed, true);
      const thirdBlocked = await boundedLimiter.checkRequest(req, '/api/v2/payments/orders');
      assert.equal(thirdBlocked.allowed, false);
      assert.equal(thirdBlocked.emergencyLimitExceeded, true);

      // GET polling limits & /health* bypass
      const getLimiter = new DistributedRateLimiter({ store: new InMemoryRateLimitStore(), getReadRateLimitMax: 2 });
      const getReq = { method: 'GET', socket: { remoteAddress: '10.1.1.9' }, headers: {} };
      for (let i = 0; i < 5; i++) {
        assert.equal((await getLimiter.checkRequest(getReq, '/api/v2/health/ready')).bypassed, true);
      }
      assert.equal((await getLimiter.checkRequest(getReq, '/api/v2/payments/orders/ord_1/status')).allowed, true);
      assert.equal((await getLimiter.checkRequest(getReq, '/api/v2/payments/orders/ord_1/status')).allowed, true);
      assert.equal((await getLimiter.checkRequest(getReq, '/api/v2/payments/orders/ord_1/status')).allowed, false);
    } finally {
      process.env.NODE_ENV = prevEnv;
      if (prevAllowSingle === undefined) delete process.env.YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT;
      else process.env.YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT = prevAllowSingle;
      if (prevUrl === undefined) delete process.env.RATE_LIMIT_REDIS_REST_URL;
      else process.env.RATE_LIMIT_REDIS_REST_URL = prevUrl;
      if (prevTok === undefined) delete process.env.RATE_LIMIT_REDIS_REST_TOKEN;
      else process.env.RATE_LIMIT_REDIS_REST_TOKEN = prevTok;
      if (prevUpUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
      else process.env.UPSTASH_REDIS_REST_URL = prevUpUrl;
      if (prevUpTok === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
      else process.env.UPSTASH_REDIS_REST_TOKEN = prevUpTok;
      clearSecretCacheForTests();
    }
  });

  test('F-06 & F-08: Webhook SSRF validation + DNS rebinding guard and order status capability tokens', async () => {
    const prevPrivateWh = process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS;
    delete process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS;
    const { pgDb, merchantRepo, service, merchant } = await setupHarness();
    try {
      await assert.rejects(
        merchantRepo.createMerchant({
          name: 'SSRF Bad Target',
          webhookUrl: 'http://169.254.169.254/latest/meta-data'
        }),
        (err) => err instanceof DomainError && err.code === 'INVALID_WEBHOOK_URL'
      );

      // Simulate merchant URL with public-looking domain resolving to 127.0.0.1 (DNS rebinding)
      const rebindMerch = await merchantRepo.createMerchant({
        name: 'DNS Rebind Target',
        webhookUrl: 'https://rebind.evil.example/webhook',
        webhookSecret: 'whsec_rebind_test'
      });
      await pgDb.pool.query('SELECT NOW() AS server_time');
      const worker = new DurableOutboxWorker(pgDb, {
        merchantRepo,
        dnsLookup: async () => [{ address: '127.0.0.1', family: 4 }],
        httpDeliver: async () => {
          throw new Error('httpDeliver must NEVER run after DNS resolved to loopback');
        }
      });
      await worker.jobRepo.enqueueJob({
        jobType: 'WEBHOOK_STATUS_DISPATCH',
        dedupKey: 'ssrf:test:1',
        merchantId: rebindMerch.id,
        paymentOrderId: null,
        maxAttempts: 1,
        payload: { merchantId: rebindMerch.id, newStatus: 'OBSERVED_SUCCESS' }
      });
      const summary = await worker.runOnce({ sweepTimeouts: false });
      assert.equal(summary.failed, 1);
      assert.equal(summary.deadLettered, 1);

      // F-08 token signing/verification
      const tok = issueOrderStatusToken({
        paymentOrderId: 'ord_abc',
        merchantId: merchant.id,
        studentId: 'stu_101',
        ttlSeconds: 300
      });
      assert.equal(verifyOrderStatusToken(tok, 'ord_abc', { expectedStudentId: 'stu_101' }).valid, true);
      assert.equal(verifyOrderStatusToken(tok, 'ord_other').reason, 'STATUS_TOKEN_ORDER_MISMATCH');
      assert.equal(verifyOrderStatusToken(tok, 'ord_abc', { expectedStudentId: 'stu_999' }).reason, 'STATUS_TOKEN_STUDENT_MISMATCH');
      assert.equal(verifyOrderStatusToken(tok, 'ord_abc', { nowMs: Date.now() + 999_000 }).reason, 'STATUS_TOKEN_EXPIRED');
    } finally {
      if (prevPrivateWh === undefined) delete process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS;
      else process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS = prevPrivateWh;
      await pgDb.close();
    }
  });

  test('F-09, F-10, F-11: V2 CSV statement reconciliation, Render secret hygiene & hardened migrator', async () => {
    const { pgDb, service, statementService, merchant, account } = await setupHarness();
    try {
      // 1. Check 0002 migration SQL loads & validates
      const migrations = await loadSqlMigrations();
      assert.ok(migrations.some((m) => m.filename === '0002_bank_statement_reconciliation.sql'));

      // 2. OBSERVED_SUCCESS order reconciles cleanly on exact UTR + paise + IST window; duplicate CSV skips; debit ignored
      const ordOk = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'CSV_ORD_1',
          idempotencyKey: 'idem_csv_1',
          amount: '7500.00'
        })
      ).body;
      await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'GMAIL',
        amountPaise: '750000',
        utrNormalized: '401537805904',
        upiTrRef: ordOk.activeAttempt.upiTrRef
      });

      // Open concurrent order with NO UTR match for Rs 8000 -> statement without 12-digit ref must CONFLICT, NEVER amount-guess!
      const ordNoRef = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'CSV_ORD_NO_REF',
          idempotencyKey: 'idem_csv_2',
          amount: '8000.00'
        })
      ).body;

      const todayIst = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata' }).format(new Date());
      const csvText = [
        'Date,Narration,Chq./Ref.No.,Value Dt,Withdrawal Amt.,Deposit Amt.',
        `${todayIst},UPI-PAYER-stu@ok-HDFC-401537805904-HOSTEL,401537805904,${todayIst},,7500.00`,
        `${todayIst},UPI-OUTWARD-REFUND,991122334455,${todayIst},500.00,`,
        `${todayIst},NEFT-UNREFERENCED-CREDIT,,${todayIst},,8000.00`
      ].join('\n');

      const res1 = await statementService.importCsv({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        csvText
      });
      assert.equal(res1.reconciled, 1);
      assert.equal(res1.ignored, 1);
      assert.equal(res1.conflicts, 1);
      assert.equal((await service.getOrderStatus({ paymentOrderId: ordOk.paymentOrderId, merchantId: merchant.id })).status, PaymentStatus.RECONCILED);
      assert.equal((await service.getOrderStatus({ paymentOrderId: ordNoRef.paymentOrderId, merchantId: merchant.id })).status, PaymentStatus.PENDING);

      // Re-import deduplicates reconciled line
      const res2 = await statementService.importCsv({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        csvText
      });
      assert.equal(res2.duplicates, 1);
      assert.equal(res2.reconciled, 0);

      // 3. F-10 render.yaml hygiene
      const renderYaml = await fs.readFile(path.resolve(__dirname, '../../../../render.yaml'), 'utf8');
      assert.match(renderYaml, /key:\s*ENCRYPTION_MASTER_KEY\r?\n\s*sync:\s*false/);
      assert.ok(!/key:\s*ENCRYPTION_MASTER_KEY\r?\n\s*generateValue:\s*true/.test(renderYaml));
      for (const requiredVar of ['ADMIN_API_TOKEN', 'OBSERVER_API_TOKEN', 'RATE_LIMIT_REDIS_REST_URL', 'RATE_LIMIT_REDIS_REST_TOKEN']) {
        assert.ok(renderYaml.includes(requiredVar), `render.yaml missing ${requiredVar}`);
      }

      // 4. F-11 migrator uses release(true) when ROLLBACK throws on broken connection
      const releaseArgs = [];
      const brokenMigDb = new PgDatabase({
        pool: {
          totalCount: 1,
          idleCount: 1,
          waitingCount: 0,
          on() {},
          async end() {},
          async connect() {
            return {
              async query(sql) {
                const s = String(sql).toUpperCase();
                if (s.includes('PG_ADVISORY_LOCK')) return { rows: [] };
                if (s.includes('CREATE TABLE')) return { rows: [] };
                if (s.includes('SELECT VERSION, NAME, CHECKSUM')) return { rows: [] };
                if (s === 'BEGIN') return { rows: [] };
                if (s === 'ROLLBACK' || s.includes('PG_ADVISORY_UNLOCK')) throw new Error('socket closed');
                throw new Error('DDL syntax error');
              },
              release(destroy) {
                releaseArgs.push(Boolean(destroy));
              }
            };
          }
        }
      });
      await assert.rejects(runPgMigrations(brokenMigDb), /DDL syntax error/);
      assert.deepEqual(releaseArgs, [true]);
      await brokenMigDb.close();
    } finally {
      await pgDb.close();
    }
  });
});
