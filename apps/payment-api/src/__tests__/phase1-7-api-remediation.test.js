import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import '../../../../scripts/test-support.js';
import {
  ActorRole,
  PaymentStatus,
  getAdminToken,
  getObserverToken,
  issueOrderStatusToken,
  verifyOrderStatusToken,
  redactStatusToken,
  clearSecretCacheForTests,
  validateProductionSecrets,
  createRateLimiterFromEnv,
  RedisRestRateLimitStore
} from '@youpi/common';
import { PgDatabase } from '@youpi/db';
import { startPgServer, createPgPaymentApp } from '../pg-app.js';
import { InMemoryPostgresPool } from '../../../../packages/db/src/__tests__/pg-mock-harness.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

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

describe('Phase 1.7 HTTP API Ownership, Status Tokens, Secret Config & Render Parity (C-02, C-06, C-07)', () => {
  test('C-06: Student-bound statusToken requires X-Student-Id, preserves binding across retry replay, and redacts leaks', async () => {
    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });
    const serverInst = await startPgServer(0, {
      pgDb,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true }
    });
    const baseUrl = `http://127.0.0.1:${serverInst.port}`;

    try {
      const { merchantRepo } = serverInst.app.repos;
      const merchA = await merchantRepo.createMerchant({ name: 'Campus Alpha' });
      const merchAKey = (await merchantRepo.issueApiCredential(merchA.id)).apiKey;
      await merchantRepo.createReceivingAccount({
        merchantId: merchA.id, label: 'Alpha VPA', vpa: 'alpha@icici', payeeName: 'Alpha', isPrimary: true
      });
      const merchB = await merchantRepo.createMerchant({ name: 'Campus Beta' });

      // 1. Create student-bound order -> statusToken in CreateOrderResponseV2
      const created = await httpJson(baseUrl, '/api/v2/payments/orders', {
        method: 'POST',
        headers: { 'X-Merchant-Key': merchAKey, 'Idempotency-Key': 'idem_c06_stu_1', 'X-Client-Channel': 'MOBILE' },
        body: {
          merchantOrderId: 'C06_STU_ORD_1',
          amount: '4400.00',
          customer: { studentId: 'stu_real_42' }
        }
      });
      assert.equal(created.status, 201);
      const tok = created.body.statusToken;
      assert.ok(tok && tok.startsWith('sttok_'));
      assert.ok(redactStatusToken(tok).startsWith('sttok_***'));
      assert.ok(!redactStatusToken(tok).includes(tok.slice(10, 25)));

      // 2. Correct student + token -> 200 redacted view (no statusToken, UTRs, metadata)
      const okView = await httpJson(baseUrl, `/api/v2/payments/orders/${created.body.paymentOrderId}/status`, {
        headers: { 'X-Status-Token': tok, 'X-Student-Id': 'stu_real_42' }
      });
      assert.equal(okView.status, 200);
      assert.equal(okView.body.paymentOrderId, created.body.paymentOrderId);
      assert.equal(okView.body.statusToken, undefined);

      // 3. Missing / empty / whitespace / wrong X-Student-Id -> 403!
      for (const badHeaders of [
        { 'X-Status-Token': tok },
        { 'X-Status-Token': tok, 'X-Student-Id': '' },
        { 'X-Status-Token': tok, 'X-Student-Id': '   ' },
        { 'X-Status-Token': tok, 'X-Student-Id': 'stu_attacker_99' }
      ]) {
        const res = await httpJson(baseUrl, `/api/v2/payments/orders/${created.body.paymentOrderId}/status`, {
          headers: badHeaders
        });
        assert.equal(res.status, 403);
        assert.ok(['STATUS_TOKEN_STUDENT_ID_REQUIRED', 'STATUS_TOKEN_STUDENT_MISMATCH'].includes(res.body.code));
      }

      // 4. URL query ?statusToken=... rejected (400) so tokens never leak into access logs/referrers
      const urlTokRes = await httpJson(
        baseUrl,
        `/api/v2/payments/orders/${created.body.paymentOrderId}/status?statusToken=${encodeURIComponent(tok)}`
      );
      assert.equal(urlTokRes.status, 400);
      assert.equal(urlTokRes.body.code, 'STATUS_TOKEN_IN_URL_FORBIDDEN');

      // 5. Wrong merchant token, expired token, modified token, invalid signature
      const wrongMerchTok = issueOrderStatusToken({
        paymentOrderId: created.body.paymentOrderId,
        merchantId: merchB.id,
        studentId: 'stu_real_42'
      });
      const wrongMerchRes = await httpJson(baseUrl, `/api/v2/payments/orders/${created.body.paymentOrderId}/status`, {
        headers: { 'X-Status-Token': wrongMerchTok, 'X-Student-Id': 'stu_real_42' }
      });
      assert.equal(wrongMerchRes.status, 403);

      const expiredCheck = verifyOrderStatusToken(tok, created.body.paymentOrderId, {
        expectedStudentId: 'stu_real_42',
        nowMs: Date.now() + 2 * 86400_000
      });
      assert.equal(expiredCheck.reason, 'STATUS_TOKEN_EXPIRED');

      const parts = tok.split('.');
      const tampered = `${parts[0]}.${parts[1].slice(0, -1)}${parts[1].endsWith('a') ? 'b' : 'a'}`;
      assert.equal(
        verifyOrderStatusToken(tampered, created.body.paymentOrderId, { expectedStudentId: 'stu_real_42' }).reason,
        'INVALID_STATUS_TOKEN'
      );

      // 6. Retry + Idempotent Retry REPLAY BOTH preserve studentId binding!
      const retry1 = await httpJson(baseUrl, `/api/v2/payments/orders/${created.body.paymentOrderId}/retry`, {
        method: 'POST',
        headers: { 'X-Merchant-Key': merchAKey, 'Idempotency-Key': 'idem_c06_retry_1' },
        body: { clientChannel: 'WEB' }
      });
      assert.equal(retry1.status, 201);
      assert.ok(retry1.body.statusToken);

      const retryReplay = await httpJson(baseUrl, `/api/v2/payments/orders/${created.body.paymentOrderId}/retry`, {
        method: 'POST',
        headers: { 'X-Merchant-Key': merchAKey, 'Idempotency-Key': 'idem_c06_retry_1' },
        body: { clientChannel: 'WEB' }
      });
      assert.equal(retryReplay.status, 201);
      assert.equal(retryReplay.body.idempotentReplay, true);
      assert.ok(retryReplay.body.statusToken);

      // Replayed token MUST still enforce studentId binding!
      const replayMissingStu = await httpJson(baseUrl, `/api/v2/payments/orders/${created.body.paymentOrderId}/status`, {
        headers: { 'X-Status-Token': retryReplay.body.statusToken }
      });
      assert.equal(replayMissingStu.status, 403);
      assert.equal(replayMissingStu.body.code, 'STATUS_TOKEN_STUDENT_ID_REQUIRED');

      const replayRightStu = await httpJson(baseUrl, `/api/v2/payments/orders/${created.body.paymentOrderId}/status`, {
        headers: { 'X-Status-Token': retryReplay.body.statusToken, 'X-Student-Id': 'stu_real_42' }
      });
      assert.equal(replayRightStu.status, 200);
    } finally {
      await serverInst.close();
      await pgDb.close();
    }
  });

  test('C-07: Production secrets, distinct Admin/Observer tokens, Render entrypoint & Redis single-instance enforcement', async () => {
    const keys = [
      'NODE_ENV',
      'ENCRYPTION_MASTER_KEY',
      'JWT_SECRET',
      'ADMIN_API_TOKEN',
      'OBSERVER_API_TOKEN',
      'RATE_LIMIT_REDIS_REST_URL',
      'RATE_LIMIT_REDIS_REST_TOKEN',
      'UPSTASH_REDIS_REST_URL',
      'UPSTASH_REDIS_REST_TOKEN',
      'YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT'
    ];
    const prev = Object.fromEntries(keys.map((k) => [k, process.env[k]]));

    try {
      const validHex = '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0';
      const validJwt = 'prod_jwt_secret_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d';
      const validAdmin = 'prod_admin_token_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d';
      const validObserver = 'prod_observer_token_1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d';

      const baseEnv = {
        ENCRYPTION_MASTER_KEY: validHex,
        JWT_SECRET: validJwt,
        ADMIN_API_TOKEN: validAdmin,
        OBSERVER_API_TOKEN: validObserver
      };

      // Missing / malformed ENCRYPTION_MASTER_KEY
      assert.throws(() => validateProductionSecrets({ env: { ...baseEnv, ENCRYPTION_MASTER_KEY: '' } }), /ENCRYPTION_MASTER_KEY/);
      assert.throws(() => validateProductionSecrets({ env: { ...baseEnv, ENCRYPTION_MASTER_KEY: 'not_hex_key' } }), /ENCRYPTION_MASTER_KEY/);

      // Missing / weak JWT_SECRET
      assert.throws(() => validateProductionSecrets({ env: { ...baseEnv, JWT_SECRET: '' } }), /JWT_SECRET/);
      assert.throws(() => validateProductionSecrets({ env: { ...baseEnv, JWT_SECRET: 'changeme' } }), /JWT_SECRET/);

      // Distinct Admin and Observer secrets enforced!
      assert.throws(
        () => validateProductionSecrets({ env: { ...baseEnv, OBSERVER_API_TOKEN: validAdmin } }),
        /ADMIN_API_TOKEN and OBSERVER_API_TOKEN must be distinct/
      );

      assert.equal(validateProductionSecrets({ env: baseEnv }).valid, true);

      // Boot tests with InMemoryPostgresPool
      process.env.NODE_ENV = 'production';
      process.env.ENCRYPTION_MASTER_KEY = validHex;
      process.env.JWT_SECRET = validJwt;
      process.env.ADMIN_API_TOKEN = validAdmin;
      process.env.OBSERVER_API_TOKEN = validObserver;
      delete process.env.RATE_LIMIT_REDIS_REST_URL;
      delete process.env.RATE_LIMIT_REDIS_REST_TOKEN;
      delete process.env.UPSTASH_REDIS_REST_URL;
      delete process.env.UPSTASH_REDIS_REST_TOKEN;
      delete process.env.YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT;
      clearSecretCacheForTests();

      const pgDb = new PgDatabase({ pool: new InMemoryPostgresPool() });
      // Production without Redis -> rejected!
      assert.throws(() => createPgPaymentApp({ pgDb, startWorkerLoop: false }), (e) => e.code === 'DISTRIBUTED_RATE_LIMIT_REQUIRED');

      // Explicit single-instance mode -> boots cleanly!
      process.env.YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT = 'true';
      const singleApp = createPgPaymentApp({ pgDb, startWorkerLoop: false });
      assert.equal(singleApp.rateLimiter.isDistributed, false);
      await singleApp.destroy();

      // Distributed Redis configured -> boots cleanly!
      delete process.env.YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT;
      const distApp = createPgPaymentApp({
        pgDb,
        startWorkerLoop: false,
        serverOptions: {
          rateLimitStore: new RedisRestRateLimitStore({
            restUrl: 'https://redis.example.internal',
            restToken: 'tok_redis_1234',
            fetchImpl: async () => ({ ok: true, status: 200, async json() { return { result: [1, 60000] }; } })
          })
        }
      });
      assert.equal(distApp.rateLimiter.isDistributed, true);
      await distApp.destroy();
      await pgDb.close();

      // render.yaml + package.json entrypoint check: must NOT run start-render-demo.js!
      const renderYaml = await fs.readFile(path.resolve(__dirname, '../../../../render.yaml'), 'utf8');
      const pkgJson = JSON.parse(await fs.readFile(path.resolve(__dirname, '../../../../package.json'), 'utf8'));
      assert.match(renderYaml, /startCommand:\s*(?:npm run db:migrate\s*&&\s*)?npm run start:prod:api/);
      assert.ok(!renderYaml.includes('start-render-demo.js'), 'render.yaml must not boot demo stub');
      assert.equal(pkgJson.scripts['start:prod:api'], 'node apps/payment-api/src/index.js --prod-api');
      assert.match(renderYaml, /key:\s*JWT_SECRET\r?\n\s*sync:\s*false/);
      assert.match(renderYaml, /key:\s*ENCRYPTION_MASTER_KEY\r?\n\s*sync:\s*false/);
      assert.ok(!/key:\s*JWT_SECRET\r?\n\s*generateValue:\s*true/.test(renderYaml));
    } finally {
      for (const k of keys) {
        if (prev[k] === undefined) delete process.env[k];
        else process.env[k] = prev[k];
      }
      clearSecretCacheForTests();
    }
  });

  test('C-01, C-02, C-03, C-04 over HTTP: MANUAL_REVIEW lock, audited admin fail, atomic CSV route & sourceType checks', async () => {
    const pgDb = new PgDatabase({ pool: new InMemoryPostgresPool() });
    const serverInst = await startPgServer(0, {
      pgDb,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true }
    });
    const baseUrl = `http://127.0.0.1:${serverInst.port}`;

    try {
      const { merchantRepo } = serverInst.app.repos;
      const merch = await merchantRepo.createMerchant({ name: 'API Flow Hostel' });
      const key = (await merchantRepo.issueApiCredential(merch.id)).apiKey;
      const ra = await merchantRepo.createReceivingAccount({
        merchantId: merch.id, label: 'API VPA', vpa: 'apiflow@icici', payeeName: 'API Hostel', isPrimary: true
      });

      const ord = (await httpJson(baseUrl, '/api/v2/payments/orders', {
        method: 'POST',
        headers: { 'X-Merchant-Key': key, 'Idempotency-Key': 'idem_http_p17_1' },
        body: { merchantOrderId: 'HTTP_P17_1', amount: '7100.00' }
      })).body;

      await httpJson(baseUrl, `/api/v2/payments/orders/${ord.paymentOrderId}/customer-submitted`, {
        method: 'POST', headers: { 'X-Merchant-Key': key }, body: {}
      });
      // Stripped-tr observation -> MANUAL_REVIEW (C-01 sourceType AMBIGUOUS_OBSERVATION_HOLD passes CHECK!)
      const obsRes = await httpJson(baseUrl, '/api/v2/observers/events', {
        method: 'POST',
        headers: { Authorization: `Bearer ${getObserverToken()}` },
        body: {
          merchantId: merch.id,
          receivingAccountId: ra.id,
          source: 'GMAIL',
          amountPaise: '710000',
          utr: '710099887766'
        }
      });
      assert.equal(obsRes.status, 200);
      assert.equal(obsRes.body.outcomeStatus, PaymentStatus.MANUAL_REVIEW);

      // C-02: Merchant /cancel and /fail on MANUAL_REVIEW -> 409!
      const mCancel = await httpJson(baseUrl, `/api/v2/payments/orders/${ord.paymentOrderId}/cancel`, {
        method: 'POST', headers: { 'X-Merchant-Key': key }, body: { reason: 'MERCHANT_ABORT' }
      });
      assert.equal(mCancel.status, 409);

      const mFail = await httpJson(baseUrl, `/api/v2/payments/orders/${ord.paymentOrderId}/fail`, {
        method: 'POST', headers: { 'X-Merchant-Key': key }, body: { reason: 'MERCHANT_FAIL' }
      });
      assert.equal(mFail.status, 409);

      // Admin /fail on MANUAL_REVIEW without evidence/notes -> rejected (409/400)
      const aFailNoEv = await httpJson(baseUrl, `/api/v2/payments/orders/${ord.paymentOrderId}/fail`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id }
      });
      assert.ok([400, 409].includes(aFailNoEv.status));

      // Admin /reconcile with invalid sourceType rejected 400
      const badSrcType = await httpJson(baseUrl, `/api/v2/payments/orders/${ord.paymentOrderId}/reconcile`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, utr: '710099887766', sourceType: 'AMBIGUOUS_OBSERVATION_HOLD' }
      });
      assert.equal(badSrcType.status, 400);
      assert.equal(badSrcType.body.code, 'INVALID_RECONCILIATION_SOURCE_TYPE');

      // Malformed CSV import returns 400 and persists nothing
      const badCsvRes = await httpJson(baseUrl, '/api/v2/admin/statements/import', {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: {
          merchantId: merch.id,
          receivingAccountId: ra.id,
          csvText: 'Date,Narration,Deposit Amt.\nBAD_DATE,UPI-123456789012,7100.00'
        }
      });
      assert.equal(badCsvRes.status, 400);
      assert.equal(badCsvRes.body.code, 'MALFORMED_CSV_ROWS');
    } finally {
      await serverInst.close();
      await pgDb.close();
    }
  });
});
