import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import '../../../../scripts/test-support.js';
import { getAdminToken, getObserverToken, RedisRestRateLimitStore } from '@youpi/common';
import { PgDatabase } from '@youpi/db';
import { startPgServer } from '../pg-app.js';
import { InMemoryPostgresPool } from '../../../../packages/db/src/__tests__/pg-mock-harness.js';

function httpJson(baseUrl, pathName, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(pathName, baseUrl);
    const payload = body === null ? null : typeof body === 'string' ? body : JSON.stringify(body);
    const req = http.request(
      url,
      {
        method,
        headers: {
          ...(payload ? { 'Content-Type': 'application/json' } : {}),
          ...headers
        }
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {}
          resolve({ status: res.statusCode, headers: res.headers, body: json, raw });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe('Phase 1.5 HTTP API Security, Auth, Rate-Limit & CSV Reconciliation Suite', () => {
  let pgDb;
  let serverInst;
  let baseUrl;
  let merchantA;
  let merchantAKey;
  let merchantB;
  let merchantBKey;
  let accountA;
  const redisCounts = new Map();

  before(async () => {
    pgDb = new PgDatabase({ pool: new InMemoryPostgresPool() });
    const sharedRedisFetch = async (_url, init) => {
      const args = JSON.parse(init.body);
      const key = args[3];
      const next = (redisCounts.get(key) || 0) + 1;
      redisCounts.set(key, next);
      return {
        ok: true,
        status: 200,
        async json() {
          return { result: [next, 60000] };
        }
      };
    };

    serverInst = await startPgServer(0, {
      pgDb,
      startWorkerLoop: false,
      serverOptions: {
        rateLimitStore: new RedisRestRateLimitStore({
          restUrl: 'https://redis.mock.internal',
          restToken: 'mock_tok',
          fetchImpl: sharedRedisFetch
        }),
        trustProxy: true,
        v2OrderRateLimitMax: 5,
        getReadRateLimitMax: 3
      }
    });
    baseUrl = `http://127.0.0.1:${serverInst.port}`;

    const { merchantRepo } = serverInst.app.repos;
    merchantA = await merchantRepo.createMerchant({
      name: 'Alpha Hostel',
      webhookUrl: 'https://staykosh.example/hooks/a'
    });
    merchantAKey = (await merchantRepo.issueApiCredential(merchantA.id)).apiKey;
    accountA = await merchantRepo.createReceivingAccount({
      merchantId: merchantA.id,
      label: 'Alpha Primary',
      vpa: 'alpha@icici',
      payeeName: 'Alpha',
      isPrimary: true
    });

    merchantB = await merchantRepo.createMerchant({ name: 'Beta Hostel' });
    merchantBKey = (await merchantRepo.issueApiCredential(merchantB.id)).apiKey;
    await merchantRepo.createReceivingAccount({
      merchantId: merchantB.id,
      label: 'Beta Primary',
      vpa: 'beta@icici',
      payeeName: 'Beta',
      isPrimary: true
    });
  });

  after(async () => {
    await serverInst?.close();
    await pgDb?.close();
  });

  test('F-03: Forged X-Merchant-Id or rotating fake keys cannot exhaust victim quota or bypass pre-auth IP limits; GET polling rate-limited', async () => {
    // Attacker on IP 198.51.100.1 sends 5 unauthorized POSTs pretending X-Merchant-Id: merchantA -> 401 x5 then 429!
    for (let i = 1; i <= 5; i++) {
      const spoof = await httpJson(baseUrl, '/api/v2/payments/orders', {
        method: 'POST',
        headers: {
          'X-Forwarded-For': '198.51.100.1',
          'X-Merchant-Id': merchantA.id,
          'X-Merchant-Key': `yp_fake_${i}.wrongsecret`
        },
        body: { merchantOrderId: `SPOOF_${i}`, amount: '100.00' }
      });
      assert.equal(spoof.status, 401);
    }
    const blockedSpoofer = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: {
        'X-Forwarded-For': '198.51.100.1',
        'X-Merchant-Id': merchantA.id,
        'X-Merchant-Key': 'yp_fake_6.wrongsecret'
      },
      body: { merchantOrderId: 'SPOOF_4', amount: '100.00' }
    });
    assert.equal(blockedSpoofer.status, 429);

    // Real Merchant A from its legitimate server IP 203.0.113.10 retains full unused quota!
    const createdA = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: {
        'X-Forwarded-For': '203.0.113.10',
        'X-Merchant-Key': merchantAKey,
        'Idempotency-Key': 'idem_legit_a_1'
      },
      body: {
        merchantOrderId: 'LEGIT_A_1',
        amount: '5500.00',
        customer: { studentId: 'stu_alpha_1' }
      }
    });
    assert.equal(createdA.status, 201);
    assert.ok(createdA.body.statusToken?.startsWith('sttok_'));

    // GET /status polling enforces student binding on student-bound token AND enforces getReadRateLimitMax=3
    const tok = createdA.body.statusToken;
    const missingStuRes = await httpJson(baseUrl, `/api/v2/payments/orders/${createdA.body.paymentOrderId}/status`, {
      headers: { 'X-Forwarded-For': '198.51.100.51', 'X-Status-Token': tok }
    });
    assert.equal(missingStuRes.status, 403);
    assert.equal(missingStuRes.body.code, 'STATUS_TOKEN_STUDENT_ID_REQUIRED');

    for (let i = 1; i <= 3; i++) {
      const poll = await httpJson(baseUrl, `/api/v2/payments/orders/${createdA.body.paymentOrderId}/status`, {
        headers: {
          'X-Forwarded-For': '198.51.100.50',
          'X-Status-Token': tok,
          'X-Student-Id': 'stu_alpha_1'
        }
      });
      assert.equal(poll.status, 200);
    }
    const blockedGet = await httpJson(baseUrl, `/api/v2/payments/orders/${createdA.body.paymentOrderId}/status`, {
      headers: {
        'X-Forwarded-For': '198.51.100.50',
        'X-Status-Token': tok,
        'X-Student-Id': 'stu_alpha_1'
      }
    });
    assert.equal(blockedGet.status, 429);

    // Health endpoint never rate-limited from same IP
    const healthRes = await httpJson(baseUrl, '/api/v2/health/ready', {
      headers: { 'X-Forwarded-For': '198.51.100.50' }
    });
    assert.equal(healthRes.status, 200);
  });

  test('F-08, F-04, F-02, F-01, F-09 over HTTP: capability tokens, fail/reconcile guards, stripped-tr, and CSV import route', async () => {
    redisCounts.clear();
    serverInst.app.rateLimiter = serverInst.app.server.rateLimiter;
    // Create two concurrent identical-amount orders from Merchant A on distinct IPs
    const ord1 = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.11', 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_http_1' },
      body: { merchantOrderId: 'HTTP_CONC_1', amount: '9600.00', customer: { studentId: 'stu_http_1' } }
    });
    const ord2 = await httpJson(baseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.12', 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_http_2' },
      body: { merchantOrderId: 'HTTP_CONC_2', amount: '9600.00', customer: { studentId: 'stu_http_2' } }
    });
    assert.equal(ord1.status, 201);
    assert.equal(ord2.status, 201);

    // F-08: Unauthenticated / wrong-order / wrong-student / tampered status probes denied!
    assert.equal((await httpJson(baseUrl, `/api/v2/payments/orders/${ord1.body.paymentOrderId}/status`)).status, 401);
    const wrongOrdTok = await httpJson(baseUrl, `/api/v2/payments/orders/${ord2.body.paymentOrderId}/status`, {
      headers: { 'X-Forwarded-For': '203.0.113.99', 'X-Status-Token': ord1.body.statusToken }
    });
    assert.equal(wrongOrdTok.status, 403);
    assert.equal(wrongOrdTok.body.code, 'STATUS_TOKEN_ORDER_MISMATCH');

    const wrongStuTok = await httpJson(baseUrl, `/api/v2/payments/orders/${ord1.body.paymentOrderId}/status`, {
      headers: {
        'X-Forwarded-For': '203.0.113.99',
        'X-Status-Token': ord1.body.statusToken,
        'X-Student-Id': 'stu_attacker'
      }
    });
    assert.equal(wrongStuTok.status, 403);
    assert.equal(wrongStuTok.body.code, 'STATUS_TOKEN_STUDENT_MISMATCH');

    // F-04: Student marks paid -> MERCHANT cannot call /fail on PROCESSING (409)
    const custSub = await httpJson(baseUrl, `/api/v2/payments/orders/${ord1.body.paymentOrderId}/customer-submitted`, {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.13', 'X-Merchant-Key': merchantAKey },
      body: { utr: '501122334455', payerVpa: 'stu1@sbi' }
    });
    assert.equal(custSub.status, 200);
    assert.equal(custSub.body.status, 'PROCESSING');

    const merchFailAttempt = await httpJson(baseUrl, `/api/v2/payments/orders/${ord1.body.paymentOrderId}/fail`, {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.14', 'X-Merchant-Key': merchantAKey },
      body: { reason: 'CLIENT_TIMEOUT' }
    });
    assert.equal(merchFailAttempt.status, 409);
    assert.equal(merchFailAttempt.body.code, 'INVALID_STATE_TRANSITION');

    // F-01: Stripped-tr observation with no matching UTR leaves concurrent identical orders non-OBSERVED_SUCCESS
    const stripped = await httpJson(baseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.15', Authorization: `Bearer ${getObserverToken()}` },
      body: {
        merchantId: merchantA.id,
        receivingAccountId: accountA.id,
        source: 'GMAIL',
        amountPaise: '960000',
        utr: '599999999999',
        upiTrRef: null
      }
    });
    assert.equal(stripped.status, 200);
    assert.equal(stripped.body.ambiguous, true);
    assert.equal(stripped.body.matchedPaymentOrderId, null);

    // F-02: /reconcile with missing UTR -> 400; conflicting UTR -> 409 RECONCILIATION_UTR_CONFLICT
    const noUtrReconcile = await httpJson(baseUrl, `/api/v2/payments/orders/${ord1.body.paymentOrderId}/reconcile`, {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.16', Authorization: `Bearer ${getAdminToken()}` },
      body: { merchantId: merchantA.id }
    });
    assert.equal(noUtrReconcile.status, 400);
    assert.equal(noUtrReconcile.body.code, 'MISSING_BANK_REFERENCE_UTR');

    const conflictReconcile = await httpJson(baseUrl, `/api/v2/payments/orders/${ord1.body.paymentOrderId}/reconcile`, {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.16', Authorization: `Bearer ${getAdminToken()}` },
      body: { merchantId: merchantA.id, utr: '999988887777' }
    });
    assert.equal(conflictReconcile.status, 409);
    assert.equal(conflictReconcile.body.code, 'RECONCILIATION_UTR_CONFLICT');

    // F-09: Admin statement CSV import route rejects observer (403) and reconciles ord1 via exact UTR 501122334455
    const obsCsv = await httpJson(baseUrl, '/api/v2/admin/statements/import', {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.17', Authorization: `Bearer ${getObserverToken()}` },
      body: { merchantId: merchantA.id, receivingAccountId: accountA.id, csvText: 'Date,Narration,Deposit Amt.\n' }
    });
    assert.equal(obsCsv.status, 403);

    const todayIst = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata' }).format(new Date());
    const csvImport = await httpJson(baseUrl, '/api/v2/admin/statements/import', {
      method: 'POST',
      headers: { 'X-Forwarded-For': '203.0.113.17', Authorization: `Bearer ${getAdminToken()}` },
      body: {
        merchantId: merchantA.id,
        receivingAccountId: accountA.id,
        csvText: `Date,Narration,Chq./Ref.No.,Value Dt,Withdrawal Amt.,Deposit Amt.\n${todayIst},UPI-STU1-stu1@sbi-SBIN-501122334455-FEE,501122334455,${todayIst},,9600.00`
      }
    });
    assert.equal(csvImport.status, 200);
    assert.equal(csvImport.body.reconciled, 1);

    const ord1Final = await httpJson(baseUrl, `/api/v2/payments/orders/${ord1.body.paymentOrderId}/status`, {
      headers: { 'X-Forwarded-For': '203.0.113.18', 'X-Merchant-Key': merchantAKey }
    });
    assert.equal(ord1Final.status, 200);
    assert.equal(ord1Final.body.status, 'RECONCILED');
    assert.equal(ord1Final.body.settlementState, 'RECONCILED');
  });
});
