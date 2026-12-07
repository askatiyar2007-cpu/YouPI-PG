/**
 * Phase 1 End-to-End HTTP Scenario & Security Regression Suite for `createPgPaymentApp`.
 *
 * Uses `InMemoryPostgresPool` when `TEST_DATABASE_URL` / `DATABASE_URL` is absent so every
 * HTTP route, header check, state invariant, and error contract runs cleanly offline.
 * When `TEST_DATABASE_URL` / `DATABASE_URL` is set, exercises the exact same HTTP tests against live PostgreSQL.
 */
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import crypto from 'node:crypto';
import { getAdminToken, getObserverToken, verifyHmac, verifyWebhookSignatureV2 } from '@youpi/common';
import { PgDatabase, runPgMigrations } from '@youpi/db';
import { InMemoryPostgresPool } from '../../../../packages/db/src/__tests__/pg-mock-harness.js';
import { startPgServer } from '../pg-app.js';
import { createPaymentApp } from '../index.js';

const LIVE_DSN = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL || '';

function httpJson(baseUrl, pathname, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(pathname, baseUrl);
    const req = http.request(
      url,
      {
        method,
        agent: false,
        headers: {
          'Content-Type': 'application/json',
          Connection: 'close',
          ...headers
        }
      },
      (res) => {
        let raw = '';
        res.on('data', (chunk) => { raw += chunk; });
        res.on('end', () => {
          let parsed = raw;
          try { parsed = JSON.parse(raw); } catch {}
          resolve({ status: res.statusCode, headers: res.headers, body: parsed });
        });
      }
    );
    req.on('error', reject);
    if (body !== null) {
      req.write(typeof body === 'string' ? body : JSON.stringify(body));
    }
    req.end();
  });
}

describe(`Phase 1 V2 PostgreSQL Payment API Suite (${LIVE_DSN ? 'LIVE POSTGRES' : 'InMemoryPostgresEmulator Offline Harness'})`, () => {
  let pgDb;
  let testSchema = '';
  let serverInstance;
  let baseUrl;
  let merchant;
  let merchantKey;
  let merchantB;
  let merchantBKey;
  let receivingAccount;
  let receivingAccountB;
  const webhookDeliveries = [];
  let failNextWebhook = false;

  before(async () => {
    if (LIVE_DSN) {
      testSchema = `youpi_api_it_${crypto.randomBytes(4).toString('hex')}`;
      const sep = LIVE_DSN.includes('?') ? '&' : '?';
      pgDb = new PgDatabase({
        connectionString: `${LIVE_DSN}${sep}options=-c%20search_path%3D${testSchema}`,
        max: 25
      });
      await pgDb.query(`CREATE SCHEMA IF NOT EXISTS ${testSchema}`);
      await runPgMigrations(pgDb);
    } else {
      pgDb = new PgDatabase({ pool: new InMemoryPostgresPool() });
    }

    serverInstance = await startPgServer(0, {
      pgDb,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true },
      workerOptions: {
        httpDeliver: async (url, req) => {
          if (failNextWebhook) {
            failNextWebhook = false;
            return { status: 500, ok: false };
          }
          webhookDeliveries.push({ url, headers: req.headers, body: JSON.parse(req.body), rawBody: req.body });
          return { status: 200, ok: true };
        }
      }
    });
    baseUrl = `http://127.0.0.1:${serverInstance.port}`;

    const { merchantRepo } = serverInstance.app.repos;
    merchant = await merchantRepo.createMerchant({
      name: 'StayKosh Hostel PG Alpha',
      webhookUrl: 'https://staykosh.example/api/webhooks/youpi',
      webhookSecret: 'whsec_test_only_never_api_key',
      defaultExpirySeconds: 300
    });
    const issuedA = await merchantRepo.issueApiCredential(merchant.id, { environment: 'LIVE' });
    merchantKey = issuedA.apiKey;
    receivingAccount = await merchantRepo.createReceivingAccount({
      merchantId: merchant.id,
      label: 'Primary Hostel VPA',
      vpa: 'hostelalpha@icici',
      payeeName: 'Hostel Alpha',
      isPrimary: true
    });

    merchantB = await merchantRepo.createMerchant({ name: 'Other Hostel Merchant B' });
    const issuedB = await merchantRepo.issueApiCredential(merchantB.id, { environment: 'LIVE' });
    merchantBKey = issuedB.apiKey;
    receivingAccountB = await merchantRepo.createReceivingAccount({
      merchantId: merchantB.id,
      label: 'Merchant B VPA',
      vpa: 'hostelb@icici',
      payeeName: 'Hostel B',
      isPrimary: true
    });
  });

  after(async () => {
    if (serverInstance) await serverInstance.close();
    if (pgDb) {
      if (LIVE_DSN && testSchema) {
        await pgDb.query(`DROP SCHEMA IF EXISTS ${testSchema} CASCADE`).catch(() => {});
      }
      await pgDb.close();
    }
  });

  test('1. Health endpoint reports PostgreSQL status without leaking secrets', async () => {
    const res = await httpJson(baseUrl, '/api/v2/health');
    assert.equal(res.status, 200);
    assert.equal(res.body.status, 'ok');
    assert.equal(res.body.database.ok, true);
    assert.equal(res.body.database.dialect, 'postgres');
    assert.equal(JSON.stringify(res.body).includes('whsec_'), false);
  });

  test('2. Scenario 1: 100 simultaneous students create identical ₹15,000 orders concurrently with unique tr refs', async () => {
    const batch = await Promise.all(
      Array.from({ length: 100 }, (_, idx) =>
        httpJson(baseUrl, '/api/v2/payments/orders', {
          method: 'POST',
          headers: {
            'X-Merchant-Key': merchantKey,
            'Idempotency-Key': `idem_batch_${idx}`,
            'X-Client-Channel': idx % 2 === 0 ? 'WEB' : 'MOBILE'
          },
          body: {
            merchantOrderId: `HOSTEL_CONC_${idx}`,
            amount: '15000.00',
            customer: { studentId: `stu_${idx}`, hostelId: 'hostel_101' }
          }
        })
      )
    );

    for (const r of batch) {
      assert.equal(r.status, 201);
      assert.equal(r.body.status, 'PENDING');
      assert.equal(r.body.settlementState, 'NOT_RECONCILED');
      assert.equal(r.body.reservationHeld, false);
      assert.ok(r.body.activeAttempt.upiUri.includes(`tr=${r.body.activeAttempt.upiTrRef}`));
    }

    const orderIds = new Set(batch.map((r) => r.body.paymentOrderId));
    const trRefs = new Set(batch.map((r) => r.body.activeAttempt.upiTrRef));
    assert.equal(orderIds.size, 100);
    assert.equal(trRefs.size, 100);
  });

  test('3. Scenario 2: Idempotency replay returns same order; conflicting payload with same key fails 422', async () => {
    const payload = {
      merchantOrderId: 'HOSTEL_IDEM_TEST_1',
      amount: '8500.00',
      clientChannel: 'MOBILE'
    };
    const first = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_key_unique_alpha' },
      body: payload
    });
    assert.equal(first.status, 201);
    assert.equal(first.body.idempotentReplay, false);

    const replay = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_key_unique_alpha' },
      body: payload
    });
    assert.equal(replay.status, 201);
    assert.equal(replay.body.paymentOrderId, first.body.paymentOrderId);
    assert.equal(replay.body.idempotentReplay, true);

    const mismatch = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_key_unique_alpha' },
      body: { ...payload, amount: '9900.00' }
    });
    assert.equal(mismatch.status, 422);
    assert.equal(mismatch.body.code, 'IDEMPOTENCY_PAYLOAD_MISMATCH');
  });

  test('4. Scenario 3: Retry creates NEW payment_attempts row without overwriting Attempt #1', async () => {
    const created = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_retry_1' },
      body: { merchantOrderId: 'HOSTEL_RETRY_1', amount: '4200.00' }
    });
    const orderId = created.body.paymentOrderId;
    const firstTr = created.body.activeAttempt.upiTrRef;

    // Customer retries on Mobile -> Attempt #2
    const retried = await httpJson(baseUrl, `/api/v2/payments/orders/${orderId}/retry`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'X-Client-Channel': 'MOBILE' },
      body: {}
    });
    assert.equal(retried.status, 201);
    assert.equal(retried.body.attemptsCount, 2);
    assert.equal(retried.body.activeAttempt.attemptNumber, 2);
    assert.notEqual(retried.body.activeAttempt.upiTrRef, firstTr);
    assert.equal(retried.body.attemptHistory.length, 2);
    assert.equal(retried.body.attemptHistory[0].status, 'FAILED');
    assert.equal(retried.body.attemptHistory[0].upiTrRef, firstTr);
    assert.equal(retried.body.attemptHistory[1].status, 'PENDING');
  });

  test('5. Scenario 4: PROCESSING timer timeout enters PENDING_VERIFICATION with reservationHeld=true, while unpaid PENDING expires', async () => {
    const unpaid = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_exp_unpaid' },
      body: { merchantOrderId: 'HOSTEL_EXP_UNPAID', amount: '1100.00', expiresInSeconds: 30 }
    });
    const procOrder = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_exp_proc' },
      body: { merchantOrderId: 'HOSTEL_EXP_PROC', amount: '1150.00', expiresInSeconds: 30 }
    });

    const submitted = await httpJson(
      baseUrl,
      `/api/v2/payments/orders/${procOrder.body.paymentOrderId}/customer-submitted`,
      {
        method: 'POST',
        headers: { 'X-Merchant-Key': merchantKey },
        body: { payerVpa: 'student@okaxis' }
      }
    );
    assert.equal(submitted.status, 200);
    assert.equal(submitted.body.status, 'PROCESSING');
    assert.equal(submitted.body.reservationHeld, true);

    // Cancel must be rejected while PROCESSING
    const cancelProc = await httpJson(baseUrl, `/api/v2/payments/orders/${procOrder.body.paymentOrderId}/cancel`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: {}
    });
    assert.equal(cancelProc.status, 409);

    // Backdate expires_at in DB to force expiry sweep
    await pgDb.withTransaction(async () => {
      if (LIVE_DSN) {
        await pgDb.query(`UPDATE payment_orders SET expires_at = NOW() - INTERVAL '5 seconds' WHERE id = ANY($1::text[])`, [
          [unpaid.body.paymentOrderId, procOrder.body.paymentOrderId]
        ]);
      } else {
        for (const id of [unpaid.body.paymentOrderId, procOrder.body.paymentOrderId]) {
          pgDb.pool.state.payment_orders.get(id).expires_at = new Date(Date.now() - 5000);
        }
      }
    });

    const drainRes = await httpJson(baseUrl, '/api/v2/jobs/drain', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getAdminToken()}` }
    });
    assert.equal(drainRes.status, 200);
    assert.ok(drainRes.body.sweptExpiredCount >= 2);

    const unpaidStatus = await httpJson(baseUrl, `/api/v2/payments/orders/${unpaid.body.paymentOrderId}/status`, {
      headers: { 'X-Merchant-Key': merchantKey }
    });
    assert.equal(unpaidStatus.body.status, 'EXPIRED');
    assert.equal(unpaidStatus.body.reservationHeld, false);

    const procStatus = await httpJson(baseUrl, `/api/v2/payments/orders/${procOrder.body.paymentOrderId}/status`, {
      headers: { 'X-Merchant-Key': merchantKey }
    });
    assert.equal(procStatus.body.status, 'PENDING_VERIFICATION');
    assert.equal(procStatus.body.reservationHeld, true);
  });

  test('6. Scenario 5: Matching hierarchy (exact tr -> ambiguous collision hold -> duplicate UTR block -> observer cannot reconcile)', async () => {
    const orderA = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_match_A' },
      body: { merchantOrderId: 'MATCH_A', amount: '5555.00' }
    });
    const orderB = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_match_B' },
      body: { merchantOrderId: 'MATCH_B', amount: '5555.00' }
    });
    const orderC = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_match_C' },
      body: { merchantOrderId: 'MATCH_C', amount: '7777.00' }
    });
    const orderD = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_match_D' },
      body: { merchantOrderId: 'MATCH_D', amount: '7777.00' }
    });

    // Mark C & D PROCESSING, then send observation WITHOUT tr -> ambiguous concurrent identical amounts => MANUAL_REVIEW!
    await httpJson(baseUrl, `/api/v2/payments/orders/${orderC.body.paymentOrderId}/customer-submitted`, {
      method: 'POST', headers: { 'X-Merchant-Key': merchantKey }, body: {}
    });
    await httpJson(baseUrl, `/api/v2/payments/orders/${orderD.body.paymentOrderId}/customer-submitted`, {
      method: 'POST', headers: { 'X-Merchant-Key': merchantKey }, body: {}
    });

    const ambObs = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'SMS_GATEWAY',
        amountPaise: '777700',
        utr: 'UTR_AMBIG_7777'
      }
    });
    assert.equal(ambObs.status, 200);
    assert.equal(ambObs.body.ambiguous, true);
    assert.equal(ambObs.body.outcomeStatus, 'MANUAL_REVIEW');

    // Exact tr attribution cleanly resolves order A despite simultaneous order B with identical ₹5,555 amount!
    const exactObs = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'GMAIL',
        amountPaise: '555500',
        utr: 'UTR_EXACT_5555_A',
        upiTrRef: orderA.body.activeAttempt.upiTrRef
      }
    });
    assert.equal(exactObs.status, 200);
    assert.equal(exactObs.body.outcomeStatus, 'OBSERVED_SUCCESS');
    assert.equal(exactObs.body.matchedPaymentOrderId, orderA.body.paymentOrderId);

    // Same UTR reused on Order B must be rejected cleanly with 409 DUPLICATE_UTR_CONFLICT!
    const dupUtrObs = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'SMS_GATEWAY',
        externalEventId: 'sms-dup-utr-2',
        amountPaise: '555500',
        utr: 'UTR_EXACT_5555_A',
        upiTrRef: orderB.body.activeAttempt.upiTrRef
      }
    });
    assert.equal(dupUtrObs.status, 409);
    assert.equal(dupUtrObs.body.code, 'DUPLICATE_UTR_CONFLICT');

    // Observer token CANNOT call reconcile -> 403 OBSERVER_FORBIDDEN_TO_RECONCILE
    const obsReconcile = await httpJson(
      baseUrl,
      `/api/v2/payments/orders/${orderA.body.paymentOrderId}/reconcile`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${getObserverToken()}` },
        body: { merchantId: merchant.id, utr: 'UTR_EXACT_5555_A' }
      }
    );
    assert.equal(obsReconcile.status, 403);
    assert.equal(obsReconcile.body.code, 'OBSERVER_FORBIDDEN_TO_RECONCILE');

    // Admin/Reconciler marks RECONCILED + Refund workflow completes
    const reconciled = await httpJson(
      baseUrl,
      `/api/v2/payments/orders/${orderA.body.paymentOrderId}/reconcile`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merchant.id, utr: 'UTR_EXACT_5555_A', amountPaise: '555500' }
      }
    );
    assert.equal(reconciled.status, 200);
    assert.equal(reconciled.body.status, 'RECONCILED');
    assert.equal(reconciled.body.settlementState, 'RECONCILED');
    assert.equal(reconciled.body.reservationHeld, false);

    const refStart = await httpJson(baseUrl, `/api/v2/payments/orders/${orderA.body.paymentOrderId}/refund`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${getAdminToken()}` },
      body: { merchantId: merchant.id }
    });
    assert.equal(refStart.body.status, 'REFUND_PENDING');

    const refEnd = await httpJson(baseUrl, `/api/v2/payments/orders/${orderA.body.paymentOrderId}/refund-complete`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${getAdminToken()}` },
      body: { merchantId: merchant.id, refundUtr: 'REF_UTR_999' }
    });
    assert.equal(refEnd.body.status, 'REFUNDED');
    assert.equal(refEnd.body.settlementState, 'REFUNDED');
  });

  test('7. Scenario 6 & 7: Durable outbox delivers HMAC webhooks with lease recovery + closes X-Device-Id bypass & webhook-secret key confusion', async () => {
    webhookDeliveries.length = 0;

    // 7a. Outbox worker drains pending HMAC-V2 webhooks cleanly & retries failed ones
    failNextWebhook = true;
    await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_wh_1' },
      body: { merchantOrderId: 'WH_ORDER_1', amount: '333.00' }
    });

    const drain1 = await httpJson(baseUrl, '/api/v2/jobs/drain', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getAdminToken()}` }
    });
    assert.equal(drain1.status, 200);

    // Simulate a worker crash holding an expired lease on a pending job before second drain
    if (LIVE_DSN) {
      await pgDb.query(`UPDATE background_jobs SET run_at = NOW() WHERE status = 'PENDING'`);
      await pgDb.query(`UPDATE background_jobs SET status = 'LOCKED', locked_by = 'crashed-worker', locked_until = NOW() - INTERVAL '10 seconds' WHERE id IN (SELECT id FROM background_jobs WHERE status = 'PENDING' LIMIT 1)`);
    } else {
      let crashedOne = false;
      for (const j of pgDb.pool.state.background_jobs.values()) {
        if (j.status === 'PENDING') {
          j.run_at = new Date();
          if (!crashedOne) {
            j.status = 'LOCKED';
            j.locked_by = 'crashed-worker';
            j.locked_until = new Date(Date.now() - 10_000);
            crashedOne = true;
          }
        }
      }
    }

    await httpJson(baseUrl, '/api/v2/jobs/drain', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getAdminToken()}` }
    });

    assert.ok(webhookDeliveries.length >= 1);
    const sample = webhookDeliveries[webhookDeliveries.length - 1];
    const sigHeader = sample.headers['x-youpi-signature'] || sample.headers['X-YouPI-Signature'];
    const deliveryHeader = sample.headers['x-youpi-delivery'] || sample.headers['X-YouPI-Delivery'];
    assert.ok(sigHeader, 'Expected X-YouPI-Signature header on webhook delivery');
    const parts = Object.fromEntries(sigHeader.split(',').map((p) => p.split('=')));
    assert.equal(verifyHmac(`${parts.t}.${sample.rawBody}`, 'whsec_test_only_never_api_key', parts.v2), true);
    assert.ok(deliveryHeader, 'Expected X-YouPI-Delivery header on webhook delivery');

    // 7b. Webhook secret MUST NOT work as API key
    const whAsKeyRes = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': 'whsec_test_only_never_api_key', 'Idempotency-Key': 'idem_bad_auth' },
      body: { merchantOrderId: 'BAD_AUTH_1', amount: '100.00' }
    });
    assert.equal(whAsKeyRes.status, 401);

    // 7c. Cross-tenant merchant mismatch rejected 403
    const crossTenant = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: {
        'X-Merchant-Key': merchantBKey,
        'X-Merchant-Id': merchant.id,
        'Idempotency-Key': 'idem_cross_tenant'
      },
      body: { merchantOrderId: 'CROSS_TENANT_1', amount: '100.00' }
    });
    assert.equal(crossTenant.status, 403);
    assert.equal(crossTenant.body.code, 'MERCHANT_TENANT_MISMATCH');

    // 7d. Observer endpoint rejects bare X-Device-Id without bearer credential
    const obsSpoof = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { 'X-Device-Id': 'spoofed-device-id' },
      body: { merchantId: merchant.id, receivingAccountId: receivingAccount.id, amountPaise: '10000' }
    });
    assert.equal(obsSpoof.status, 401);

    // 7e. Legacy V1 authGuard closes X-Device-Id bypass on /api/v1/admin/gmail/credentials!
    const { Database } = await import('@youpi/db');
    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'test';
    const memDb = new Database({ inMemory: true });
    const legacyApp = createPaymentApp(memDb);
    const srv = await new Promise((resolve) => {
      const s = legacyApp.rawServer.listen(0, '127.0.0.1', () => resolve({ s, port: s.address().port }));
    });
    try {
      const gmailBypass = await httpJson(`http://127.0.0.1:${srv.port}`, '/api/v1/admin/gmail/credentials', {
        headers: { 'X-Device-Id': 'unauthenticated-device-123' }
      });
      assert.equal(gmailBypass.status, 401);

      const pollerSpoof = await httpJson(`http://127.0.0.1:${srv.port}`, '/api/v1/pollers/events', {
        method: 'POST',
        headers: { 'X-Device-Id': 'unauthenticated-device-123' },
        body: { events: [] }
      });
      assert.equal(pollerSpoof.status, 401);
    } finally {
      legacyApp.destroy();
      srv.s.closeAllConnections?.();
      await new Promise((r) => srv.s.close(r));
      memDb.close();
      process.env.NODE_ENV = prevEnv;
    }
  });

  test('8. Phase 1.1 Retry Hardening: FAILED & CANCELLED allow retry cleanly; uncertain/submitted states block retry with 409', async () => {
    // 8a. Verified FAILED -> Retry creates Attempt #2 preserving Attempt #1
    const failOrder = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_fail_retry' },
      body: { merchantOrderId: 'P11_FAIL_RETRY_1', amount: '2100.00' }
    });
    assert.equal(failOrder.status, 201);
    const failed = await httpJson(baseUrl, `/api/v2/payments/orders/${failOrder.body.paymentOrderId}/fail`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: { reason: 'PSP_INTENT_ABORTED' }
    });
    assert.equal(failed.status, 200);
    assert.equal(failed.body.status, 'FAILED');
    assert.equal(failed.body.canRetry, true);
    assert.equal(failed.body.reservationHeld, false);

    const retryAfterFail = await httpJson(baseUrl, `/api/v2/payments/orders/${failOrder.body.paymentOrderId}/retry`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'X-Client-Channel': 'MOBILE' },
      body: { expiresInSeconds: 240 }
    });
    assert.equal(retryAfterFail.status, 201);
    assert.equal(retryAfterFail.body.status, 'PENDING');
    assert.equal(retryAfterFail.body.attemptsCount, 2);
    assert.equal(retryAfterFail.body.attemptHistory[0].status, 'FAILED');

    // 8b. Verified CANCELLED -> Retry allowed cleanly
    const cancelOrder = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_cancel_retry' },
      body: { merchantOrderId: 'P11_CANCEL_RETRY_1', amount: '2200.00' }
    });
    const cancelled = await httpJson(baseUrl, `/api/v2/payments/orders/${cancelOrder.body.paymentOrderId}/cancel`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: { reason: 'USER_SWITCHED_UPI_APP' }
    });
    assert.equal(cancelled.status, 200);
    assert.equal(cancelled.body.status, 'CANCELLED');
    assert.equal(cancelled.body.canRetry, true);

    const retryAfterCancel = await httpJson(baseUrl, `/api/v2/payments/orders/${cancelOrder.body.paymentOrderId}/retry`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: {}
    });
    assert.equal(retryAfterCancel.status, 201);
    assert.equal(retryAfterCancel.body.status, 'PENDING');
    assert.equal(retryAfterCancel.body.attemptsCount, 2);

    // 8c. Submitting payment enters PROCESSING (uncertain hold) -> Retry MUST be blocked (409)!
    await httpJson(baseUrl, `/api/v2/payments/orders/${cancelOrder.body.paymentOrderId}/customer-submitted`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: { payerVpa: 'student@ybl' }
    });
    const retryWhileProcessing = await httpJson(
      baseUrl,
      `/api/v2/payments/orders/${cancelOrder.body.paymentOrderId}/retry`,
      { method: 'POST', headers: { 'X-Merchant-Key': merchantKey }, body: {} }
    );
    assert.equal(retryWhileProcessing.status, 409);

    // 8d. OBSERVED_SUCCESS also blocks retry cleanly (409)
    await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'SMS_GATEWAY',
        amountPaise: '220000',
        utr: 'UTR_BLOCK_RETRY_2200',
        upiTrRef: retryAfterCancel.body.activeAttempt.upiTrRef
      }
    });
    const retryWhileObserved = await httpJson(
      baseUrl,
      `/api/v2/payments/orders/${cancelOrder.body.paymentOrderId}/retry`,
      { method: 'POST', headers: { 'X-Merchant-Key': merchantKey }, body: {} }
    );
    assert.equal(retryWhileObserved.status, 409);
  });

  test('9. Phase 1.1 Delayed & Double Credits: Attempt #1 delayed credit settles safely & cancels idle Attempt #2; conflict escalates to MANUAL_REVIEW', async () => {
    // 9a. Delayed credit on superseded Attempt #1 while Attempt #2 is idle PENDING
    const delayedOrder = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_delayed_1' },
      body: { merchantOrderId: 'P11_DELAYED_ATT1', amount: '3100.00' }
    });
    const tr1 = delayedOrder.body.activeAttempt.upiTrRef;
    const retried = await httpJson(baseUrl, `/api/v2/payments/orders/${delayedOrder.body.paymentOrderId}/retry`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: {}
    });
    assert.equal(retried.status, 201);
    const tr2 = retried.body.activeAttempt.upiTrRef;

    const delayedObs = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'GMAIL',
        amountPaise: '310000',
        utr: 'UTR_DELAYED_ATT1_3100',
        upiTrRef: tr1
      }
    });
    assert.equal(delayedObs.status, 200);
    assert.equal(delayedObs.body.outcomeStatus, 'OBSERVED_SUCCESS');

    const statusAfterDelayed = await httpJson(
      baseUrl,
      `/api/v2/payments/orders/${delayedOrder.body.paymentOrderId}/status`,
      { headers: { 'X-Merchant-Key': merchantKey } }
    );
    assert.equal(statusAfterDelayed.body.status, 'OBSERVED_SUCCESS');
    assert.equal(statusAfterDelayed.body.activeAttempt.upiTrRef, tr1);
    assert.equal(statusAfterDelayed.body.attemptHistory[0].status, 'OBSERVED_SUCCESS');
    assert.equal(statusAfterDelayed.body.attemptHistory[1].status, 'CANCELLED');
    assert.equal(statusAfterDelayed.body.attemptHistory[1].failureReason, 'SUPERSEDED_BY_EARLIER_ATTEMPT_CREDIT');

    // 9b. Second distinct credit on Attempt #2 after Attempt #1 credited -> double-payment MANUAL_REVIEW!
    const doubleCredit = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'SMS_GATEWAY',
        amountPaise: '310000',
        utr: 'UTR_DOUBLE_ATT2_3100',
        upiTrRef: tr2
      }
    });
    assert.equal(doubleCredit.status, 200);
    assert.equal(doubleCredit.body.ambiguous, true);
    assert.equal(doubleCredit.body.outcomeStatus, 'MANUAL_REVIEW');

    // 9c. Delayed credit on Attempt #1 while Attempt #2 is already submitted PROCESSING -> MANUAL_REVIEW!
    const raceRetryOrder = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_delayed_proc' },
      body: { merchantOrderId: 'P11_DELAYED_PROC_1', amount: '3200.00' }
    });
    const raceTr1 = raceRetryOrder.body.activeAttempt.upiTrRef;
    await httpJson(baseUrl, `/api/v2/payments/orders/${raceRetryOrder.body.paymentOrderId}/retry`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: {}
    });
    await httpJson(baseUrl, `/api/v2/payments/orders/${raceRetryOrder.body.paymentOrderId}/customer-submitted`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: { payerVpa: 'student@okicici' }
    });

    const raceObs = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'GMAIL',
        amountPaise: '320000',
        utr: 'UTR_RACE_PROC_3200',
        upiTrRef: raceTr1
      }
    });
    assert.equal(raceObs.status, 200);
    assert.equal(raceObs.body.ambiguous, true);
    assert.equal(raceObs.body.outcomeStatus, 'MANUAL_REVIEW');
  });

  test('10. Phase 1.1 Late Credits, Stripped-tr UTR Matching & Account/Tenant Boundaries', async () => {
    // 10a. Late stripped-tr credit on FAILED order escalates to MANUAL_REVIEW + writes reconciliation_records
    const lateFailed = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_late_fail' },
      body: { merchantOrderId: 'P11_LATE_FAIL_1', amount: '8801.00' }
    });
    await httpJson(baseUrl, `/api/v2/payments/orders/${lateFailed.body.paymentOrderId}/fail`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: { reason: 'GATEWAY_TIMEOUT' }
    });
    const lateObs = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'SMS_GATEWAY',
        amountPaise: '880100',
        utr: 'UTR_LATE_FAILED_8801',
        upiTrRef: null
      }
    });
    assert.equal(lateObs.status, 200);
    assert.equal(lateObs.body.latePaymentEscalated, true);
    assert.equal(lateObs.body.outcomeStatus, 'MANUAL_REVIEW');
    assert.equal(lateObs.body.matchedPaymentOrderId, lateFailed.body.paymentOrderId);

    const lateReconcileRows = LIVE_DSN
      ? await pgDb.queryAll(`SELECT * FROM reconciliation_records WHERE payment_order_id = $1`, [lateFailed.body.paymentOrderId])
      : [...pgDb.pool.state.reconciliation_records.values()].filter(
          (r) => r.payment_order_id === lateFailed.body.paymentOrderId
        );
    assert.ok(lateReconcileRows.some((r) => r.source_type === 'LATE_PAYMENT_ESCALATION'));

    // 10b. Two ambiguous CANCELLED/EXPIRED orders with identical amount + stripped tr -> AMBIGUOUS_LATE_CREDITS_MULTIPLE_ORDERS
    const ambLate1 = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_amb_late_1' },
      body: { merchantOrderId: 'P11_AMB_LATE_1', amount: '8803.00' }
    });
    const ambLate2 = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_amb_late_2' },
      body: { merchantOrderId: 'P11_AMB_LATE_2', amount: '8803.00' }
    });
    await httpJson(baseUrl, `/api/v2/payments/orders/${ambLate1.body.paymentOrderId}/cancel`, {
      method: 'POST', headers: { 'X-Merchant-Key': merchantKey }, body: {}
    });
    await httpJson(baseUrl, `/api/v2/payments/orders/${ambLate2.body.paymentOrderId}/cancel`, {
      method: 'POST', headers: { 'X-Merchant-Key': merchantKey }, body: {}
    });
    const ambLateObs = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'GMAIL',
        amountPaise: '880300',
        utr: 'UTR_AMB_LATE_8803'
      }
    });
    assert.equal(ambLateObs.status, 200);
    assert.equal(ambLateObs.body.ambiguous, true);
    assert.equal(ambLateObs.body.outcomeStatus, 'MANUAL_REVIEW');
    assert.match(ambLateObs.body.observation.ambiguityReason || '', /^AMBIGUOUS_LATE_CREDITS_MULTIPLE_ORDERS/);

    // 10c. Priority 1B: stripped-tr observation matches submitted attempt via (receiving_account_id, utr)
    const utrRecoverOrder = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_utr_fallback' },
      body: { merchantOrderId: 'P11_UTR_FALLBACK_1', amount: '8805.00' }
    });
    await httpJson(baseUrl, `/api/v2/payments/orders/${utrRecoverOrder.body.paymentOrderId}/customer-submitted`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey },
      body: { utr: 'UTR_STRIPPED_TR_8805', payerVpa: 'student@sbi' }
    });
    const utrMatch = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccount.id,
        source: 'SMS_GATEWAY',
        amountPaise: '880500',
        utr: 'utr_stripped_tr_8805'
      }
    });
    assert.equal(utrMatch.status, 200);
    assert.equal(utrMatch.body.outcomeStatus, 'OBSERVED_SUCCESS');
    assert.equal(utrMatch.body.matchedPaymentOrderId, utrRecoverOrder.body.paymentOrderId);

    // 10d. Cross-tenant receivingAccountId rejected 403 RECEIVING_ACCOUNT_TENANT_MISMATCH
    const crossAccountTenant = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: receivingAccountB.id,
        source: 'SMS_GATEWAY',
        amountPaise: '50000',
        utr: 'UTR_CROSS_TENANT_RA'
      }
    });
    assert.equal(crossAccountTenant.status, 403);
    assert.equal(crossAccountTenant.body.code, 'RECEIVING_ACCOUNT_TENANT_MISMATCH');

    // 10e. Cross-account tr within same merchant fails closed to MANUAL_REVIEW (CROSS_ACCOUNT_TR_MISMATCH)
    const secondaryAccountA = await serverInstance.app.repos.merchantRepo.createReceivingAccount({
      merchantId: merchant.id,
      label: 'Secondary Hostel VPA',
      vpa: 'hostelalpha2@icici',
      payeeName: 'Hostel Alpha Wing B',
      isPrimary: false
    });
    const orderOnPrimary = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_cross_acc_tr' },
      body: { merchantOrderId: 'P11_CROSS_ACC_TR', amount: '8809.00' }
    });
    const crossAccTrObs = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchant.id,
        receivingAccountId: secondaryAccountA.id,
        source: 'GMAIL',
        amountPaise: '880900',
        utr: 'UTR_CROSS_ACC_TR',
        upiTrRef: orderOnPrimary.body.activeAttempt.upiTrRef
      }
    });
    assert.equal(crossAccTrObs.status, 200);
    assert.equal(crossAccTrObs.body.ambiguous, true);
    assert.equal(crossAccTrObs.body.outcomeStatus, 'MANUAL_REVIEW');
    assert.equal(crossAccTrObs.body.observation.ambiguityReason, 'CROSS_ACCOUNT_TR_MISMATCH');
  });

  test('11. Phase 1.1 Client-Neutral Mobile/Web Recovery, Redaction & Webhook V2 Replay Verification', async () => {
    webhookDeliveries.length = 0;

    // 11a. Lost create-response recovery by merchantOrderId + secret metadata stripping
    const mobileOrder = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: {
        'X-Merchant-Key': merchantKey,
        'Idempotency-Key': 'idem_p11_mobile_recovery',
        'X-Client-Channel': 'MOBILE'
      },
      body: {
        merchantOrderId: 'STAYKOSH/FEE#2026-01',
        amount: '9100.00',
        metadata: {
          bookingRef: 'BK-2026-01',
          webhookSecret: 'SHOULD_STRIP_FROM_CLIENT_VIEW',
          apiKey: 'SHOULD_STRIP_API_KEY'
        }
      }
    });
    assert.equal(mobileOrder.status, 201);
    assert.equal(mobileOrder.body.clientChannel, 'MOBILE');
    assert.equal(mobileOrder.body.metadata.bookingRef, 'BK-2026-01');
    assert.equal(mobileOrder.body.metadata.webhookSecret, undefined);
    assert.equal(mobileOrder.body.metadata.apiKey, undefined);

    const recovered = await httpJson(
      baseUrl,
      `/api/v2/payments/orders/by-merchant-order/${encodeURIComponent('STAYKOSH/FEE#2026-01')}/status`,
      { headers: { 'X-Merchant-Key': merchantKey } }
    );
    assert.equal(recovered.status, 200);
    assert.equal(recovered.body.paymentOrderId, mobileOrder.body.paymentOrderId);
    assert.equal(recovered.body.activeAttempt.upiTrRef, mobileOrder.body.activeAttempt.upiTrRef);
    assert.equal(recovered.body.metadata.webhookSecret, undefined);

    // 11b. Unauthenticated status probe is rejected (401); order-scoped X-Status-Token returns redacted minimal view
    const unauthStatus = await httpJson(baseUrl, `/api/v2/payments/orders/${mobileOrder.body.paymentOrderId}/status`);
    assert.equal(unauthStatus.status, 401);
    assert.equal(unauthStatus.body.code, 'STATUS_AUTH_REQUIRED');

    assert.ok(mobileOrder.body.statusToken && mobileOrder.body.statusToken.startsWith('sttok_'));
    const publicView = await httpJson(baseUrl, `/api/v2/payments/orders/${mobileOrder.body.paymentOrderId}/status`, {
      headers: { 'X-Status-Token': mobileOrder.body.statusToken }
    });
    assert.equal(publicView.status, 200);
    assert.equal(publicView.body.paymentOrderId, mobileOrder.body.paymentOrderId);
    assert.equal(publicView.body.activeAttempt, undefined);
    assert.equal(publicView.body.metadata, undefined);
    assert.equal(publicView.body.statusToken, undefined);

    // 11c. Verify delivered V2 webhook via verifyWebhookSignatureV2 + reject duplicate delivery replay
    await httpJson(baseUrl, '/api/v2/jobs/drain', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getAdminToken()}` }
    });
    assert.ok(webhookDeliveries.length >= 1);
    const wh = webhookDeliveries[webhookDeliveries.length - 1];
    const sigHdr = wh.headers['x-youpi-signature'] || wh.headers['X-YouPI-Signature'];
    const tsHdr = wh.headers['x-youpi-timestamp'] || wh.headers['X-YouPI-Timestamp'];
    const delivHdr = wh.headers['x-youpi-delivery'] || wh.headers['X-YouPI-Delivery'];
    const seen = new Set();

    const firstVerify = verifyWebhookSignatureV2({
      rawBody: wh.rawBody,
      signatureHeader: sigHdr,
      timestampHeader: tsHdr,
      deliveryId: delivHdr,
      secret: 'whsec_test_only_never_api_key',
      nowSeconds: Number(tsHdr) + 5,
      seenDeliveryIds: seen
    });
    assert.equal(firstVerify.valid, true);

    const replayVerify = verifyWebhookSignatureV2({
      rawBody: wh.rawBody,
      signatureHeader: sigHdr,
      timestampHeader: tsHdr,
      deliveryId: delivHdr,
      secret: 'whsec_test_only_never_api_key',
      nowSeconds: Number(tsHdr) + 10,
      seenDeliveryIds: seen
    });
    assert.equal(replayVerify.valid, false);
    assert.equal(replayVerify.reason, 'DUPLICATE_DELIVERY_REPLAY');
  });

  test('12. Phase 1.1 Competing Workers: Two concurrent outbox workers claim disjoint jobs with zero duplicate deliveries', async () => {
    const { DurableOutboxWorker } = await import('@youpi/core');

    // Drain any prior pending jobs first
    await httpJson(baseUrl, '/api/v2/jobs/drain', {
      method: 'POST',
      headers: { Authorization: `Bearer ${getAdminToken()}` }
    });

    await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_worker_race_1' },
      body: { merchantOrderId: 'P11_WORKER_RACE_1', amount: '9201.00' }
    });
    await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantKey, 'Idempotency-Key': 'idem_p11_worker_race_2' },
      body: { merchantOrderId: 'P11_WORKER_RACE_2', amount: '9202.00' }
    });

    const deliveredA = [];
    const deliveredB = [];
    const workerA = new DurableOutboxWorker(pgDb, {
      workerId: 'concurrent-worker-A',
      batchSize: 1,
      httpDeliver: async (_url, req) => {
        deliveredA.push(req.headers['X-YouPI-Delivery']);
        return { status: 200, ok: true };
      }
    });
    const workerB = new DurableOutboxWorker(pgDb, {
      workerId: 'concurrent-worker-B',
      batchSize: 1,
      httpDeliver: async (_url, req) => {
        deliveredB.push(req.headers['X-YouPI-Delivery']);
        return { status: 200, ok: true };
      }
    });

    const [resA, resB] = await Promise.all([
      workerA.runOnce({ sweepTimeouts: false }),
      workerB.runOnce({ sweepTimeouts: false })
    ]);
    assert.equal(resA.claimed + resB.claimed, 2);
    assert.equal(deliveredA.length, 1);
    assert.equal(deliveredB.length, 1);
    assert.notEqual(deliveredA[0], deliveredB[0]);
  });
});
