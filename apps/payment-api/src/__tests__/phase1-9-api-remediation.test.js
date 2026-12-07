import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import '../../../../scripts/test-support.js';
import {
  ActorRole,
  PaymentStatus,
  getAdminToken,
  clearSecretCacheForTests
} from '@youpi/common';
import { PgDatabase } from '@youpi/db';
import { startPgServer } from '../pg-app.js';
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

describe('Phase 1.9 HTTP API Concurrency Guards, Contracts, Key Rotation & Fail-Closed Production Boot', () => {
  test('HTTP contracts, query token rejection, evidence validation, 409 reconcile conflict, CSV BOM/duplicate rules & key rotation', async () => {
    const pgDb = new PgDatabase({ pool: new InMemoryPostgresPool() });
    const serverInst = await startPgServer(0, {
      pgDb,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true }
    });
    const baseUrl = `http://127.0.0.1:${serverInst.port}`;

    const envKeys = ['STATUS_TOKEN_KEY', 'STATUS_TOKEN_KEY_PREVIOUS'];
    const prevEnv = Object.fromEntries(envKeys.map((k) => [k, process.env[k]]));

    try {
      const key1 = 'http_rot_status_key_1_0123456789abcdef0123456789';
      const key2 = 'http_rot_status_key_2_fedcba9876543210fedcba9876';
      process.env.STATUS_TOKEN_KEY = key1;
      delete process.env.STATUS_TOKEN_KEY_PREVIOUS;
      clearSecretCacheForTests();

      const { merchantRepo } = serverInst.app.repos;
      const merch = await merchantRepo.createMerchant({ name: 'API P1.9 Hostel' });
      const key = (await merchantRepo.issueApiCredential(merch.id)).apiKey;
      const acct = await merchantRepo.createReceivingAccount({
        merchantId: merch.id,
        label: 'Main VPA',
        vpa: 'p19api@icici',
        payeeName: 'P1.9 Hostel',
        isPrimary: true
      });

      // 1. POST /orders includes ISO createdAt matching CreateOrderResponseV2
      const ordRes = await httpJson(baseUrl, '/api/v2/payments/orders', {
        method: 'POST',
        headers: { 'X-Merchant-Key': key, 'Idempotency-Key': 'idem_p19_api_1' },
        body: { merchantOrderId: 'P19_API_1', amount: '5400.00', customer: { studentId: 'stu_p19_api' } }
      });
      assert.equal(ordRes.status, 201);
      assert.equal(typeof ordRes.body.createdAt, 'string');
      assert.ok(!Number.isNaN(Date.parse(ordRes.body.createdAt)));
      const ordId = ordRes.body.paymentOrderId;
      const tokOldKey = ordRes.body.statusToken;

      // 2. ?status_token= rejected cleanly with 400 STATUS_TOKEN_IN_URL_FORBIDDEN
      const queryLeakRes = await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/status?status_token=${tokOldKey}`);
      assert.equal(queryLeakRes.status, 400);
      assert.equal(queryLeakRes.body.code, 'STATUS_TOKEN_IN_URL_FORBIDDEN');

      // 3. Key rotation over HTTP: move key1 -> STATUS_TOKEN_KEY_PREVIOUS and key2 -> STATUS_TOKEN_KEY
      process.env.STATUS_TOKEN_KEY = key2;
      process.env.STATUS_TOKEN_KEY_PREVIOUS = key1;
      clearSecretCacheForTests();

      const statusDuringRot = await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/status`, {
        headers: { 'X-Status-Token': tokOldKey, 'X-Student-Id': 'stu_p19_api' }
      });
      assert.equal(statusDuringRot.status, 200);

      // Retire old key -> old token now returns 401
      delete process.env.STATUS_TOKEN_KEY_PREVIOUS;
      clearSecretCacheForTests();
      const statusAfterRetire = await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/status`, {
        headers: { 'X-Status-Token': tokOldKey, 'X-Student-Id': 'stu_p19_api' }
      });
      assert.equal(statusAfterRetire.status, 401);

      // 4. Customer submits -> PROCESSING; ADMIN /fail with forged boolean & empty evidence rejected 400
      await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/customer-submitted`, {
        method: 'POST',
        headers: { 'X-Merchant-Key': key }
      });
      const weakFail = await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/fail`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, hasAuthoritativeFailure: true, manualOverride: true, notes: 'Too generic', evidence: {} }
      });
      assert.equal(weakFail.status, 400);
      assert.equal(weakFail.body.code, 'MISSING_OVERRIDE_NOTES');

      const emptyEvFail = await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/fail`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, hasAuthoritativeFailure: true, manualOverride: true, notes: 'NPCI reversal ticket #551', evidence: {} }
      });
      assert.equal(emptyEvFail.status, 400);
      assert.equal(emptyEvFail.body.code, 'MISSING_AUTHORITATIVE_EVIDENCE');

      // 5. Reconcile winning UTR -> 200, then conflicting UTR -> 409 RECONCILIATION_UTR_CONFLICT
      const rec1 = await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/reconcile`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, bankReferenceUtr: 'API19UTR0001', amountPaise: '540000' }
      });
      assert.equal(rec1.status, 200);
      assert.equal(rec1.body.status, PaymentStatus.RECONCILED);

      const recConflict = await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/reconcile`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, bankReferenceUtr: 'API19UTR9999', amountPaise: '540000' }
      });
      assert.equal(recConflict.status, 409);
      assert.equal(recConflict.body.code, 'RECONCILIATION_UTR_CONFLICT');

      // 6. Refund complete manualOverride requires evidence over HTTP
      await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/refund`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, reason: 'Duplicate room booking' }
      });
      const weakRefund = await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/refund-complete`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, manualOverride: true, notes: 'Bank Ops Ticket #R-19', evidence: {} }
      });
      assert.equal(weakRefund.status, 400);
      assert.equal(weakRefund.body.code, 'MISSING_AUTHORITATIVE_EVIDENCE');

      const goodRefund = await httpJson(baseUrl, `/api/v2/payments/orders/${ordId}/refund-complete`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, manualOverride: true, notes: 'Bank Ops RTGS Reversal #R-19', evidence: { rtgsRef: 'R-19' } }
      });
      assert.equal(goodRefund.status, 200);
      assert.equal(goodRefund.body.status, PaymentStatus.REFUNDED);

      // 7. CSV import route rejects BOM with 400 and imports duplicate identical fee rows cleanly
      const todayIst = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata' }).format(new Date()).split('-').reverse().join('/');
      const header = 'HDFC Bank Limited\nAccount Number: 111\nDate,Narration,Chq./Ref.No.,Value Dt,Withdrawal Amt.,Deposit Amt.,Closing Balance\n';
      const bomUpload = await httpJson(baseUrl, '/api/v2/admin/statements/import', {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, receivingAccountId: acct.id, csvText: `\uFEFF${header}${todayIst},FEE,0,${todayIst},10.00,,100.00` }
      });
      assert.equal(bomUpload.status, 400);
      assert.equal(bomUpload.body.code, 'MALFORMED_CSV_ENCODING');

      const dupFeeCsv = `${header}${todayIst},MONTHLY SMS FEE,0,${todayIst},15.00,,985.00\n${todayIst},MONTHLY SMS FEE,0,${todayIst},15.00,,970.00`;
      const dupUpload = await httpJson(baseUrl, '/api/v2/admin/statements/import', {
        method: 'POST',
        headers: { Authorization: `Bearer ${getAdminToken()}` },
        body: { merchantId: merch.id, receivingAccountId: acct.id, csvText: dupFeeCsv }
      });
      assert.equal(dupUpload.status, 200);
      assert.equal(dupUpload.body.totalRows, 2);
      assert.equal(dupUpload.body.ignored, 2);
    } finally {
      for (const k of envKeys) {
        if (prevEnv[k] === undefined) delete process.env[k];
        else process.env[k] = prevEnv[k];
      }
      clearSecretCacheForTests();
      await serverInst.close();
      await pgDb.close();
    }
  });

  test('E: start:prod:api (--prod-api) and VERCEL entrypoint fail closed without SQLite fallback even when NODE_ENV & DATABASE_URL are omitted', () => {
    const apiIndexPath = path.resolve(__dirname, '../index.js');
    const res = spawnSync(process.execPath, [apiIndexPath, '--prod-api'], {
      env: {
        PATH: process.env.PATH,
        ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
        YOUPI_ALLOW_DEV_LEGACY_SQLITE: 'true'
      },
      encoding: 'utf8',
      timeout: 15000
    });
    assert.notEqual(res.status, 0, '--prod-api without PostgreSQL must fail closed, never fall back to SQLite');
    assert.ok(!/Listening|Control|SQLite Ready/i.test(`${res.stdout}\n${res.stderr}`), res.stderr);

    const vercelEntryPath = path.resolve(__dirname, '../../vercel-entrypoint.js');
    const vercelRes = spawnSync(process.execPath, [vercelEntryPath], {
      env: {
        PATH: process.env.PATH,
        ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
        VERCEL: '1',
        YOUPI_ALLOW_DEV_LEGACY_SQLITE: 'true'
      },
      encoding: 'utf8',
      timeout: 15000
    });
    assert.notEqual(vercelRes.status, 0, 'Vercel entrypoint without DATABASE_URL must fail closed, never fall back to SQLite');
  });
});
