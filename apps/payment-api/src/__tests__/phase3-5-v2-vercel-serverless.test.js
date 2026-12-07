import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import {
  getEncryptionMasterKey,
  verifyWebhookSignatureV2,
  createRateLimiterFromEnv,
  PaymentStatus
} from '@youpi/common';
import {
  PgDatabase,
  PgBackgroundJobRepository,
  PgMerchantRepository,
  PgPaymentOrderRepository,
  PgObservationRepository
} from '@youpi/db';
import { InMemoryPostgresPool } from '../../../../packages/db/src/__tests__/pg-mock-harness.js';
import {
  AndroidObserverService,
  ConcurrentPaymentService,
  DurableOutboxWorker,
  calendarDateInIndia
} from '@youpi/core';
import { createPgPaymentApp } from '../pg-app.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../../..');

async function startHttpApp(appOptions) {
  const app = createPgPaymentApp(appOptions);
  const srv = app.rawServer;
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  return {
    app,
    baseUrl: `http://127.0.0.1:${port}`,
    async close() {
      if (typeof srv.closeAllConnections === 'function') srv.closeAllConnections();
      await new Promise((cb) => srv.close(cb));
      await app.destroy();
    }
  };
}

describe('Phase 3.5 V2 — Vercel Serverless Entrypoint, Pool, Crons, RawBody HMAC & Observer UTR Continuity', () => {
  const TEST_ADMIN_TOKEN = `adm_${crypto.randomBytes(24).toString('hex')}`;
  const TEST_OBSERVER_TOKEN = `obs_${crypto.randomBytes(24).toString('hex')}`;
  const TEST_CRON_SECRET = `cron_${crypto.randomBytes(24).toString('hex')}`;
  const TEST_MASTER_KEY = getEncryptionMasterKey();

  function applyTestEnv(extra = {}) {
    process.env.ADMIN_API_TOKEN = TEST_ADMIN_TOKEN;
    process.env.OBSERVER_API_TOKEN = TEST_OBSERVER_TOKEN;
    process.env.CRON_SECRET = TEST_CRON_SECRET;
    process.env.ENCRYPTION_MASTER_KEY = TEST_MASTER_KEY;
    process.env.JWT_SECRET = `jwt_${crypto.randomBytes(24).toString('hex')}`;
    process.env.GOOGLE_OAUTH_CLIENT_ID = 'google_client_stage2_test';
    process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'google_secret_stage2_test';
    process.env.GOOGLE_OAUTH_REDIRECT_URI = 'https://pay.staykosh.example/api/v2/observers/gmail/oauth/callback';
    process.env.STAYKOSH_APP_URL = 'https://staykosh.example';
    process.env.HOSTED_CHECKOUT_ENABLED = 'false';
    process.env.OUTBOX_WORKER_ENABLED = 'false';
    process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS = 'true';
    process.env.ALLOW_PRIVATE_WEBHOOKS_IN_DEV = 'true';
    for (const [k, v] of Object.entries(extra)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }

  test('1. vercel-entrypoint.js boots PG-only in VERCEL=1 + NODE_ENV=production without node:sqlite or berryprotocol and preserves vercel.json structure', () => {
    const entrypointUrl = pathToFileURL(path.join(REPO_ROOT, 'apps/payment-api/vercel-entrypoint.js')).href;
    const script = `
      const mod = await import(${JSON.stringify(entrypointUrl)});
      const handler = mod.default;
      const loadedSqlite = process.moduleLoadList.some((m) => m.toLowerCase().includes('sqlite'));
      const loadedBerry = process.moduleLoadList.some((m) => m.toLowerCase().includes('berryprotocol'));
      console.log(JSON.stringify({
        typeofHandler: typeof handler,
        loadedSqlite,
        loadedBerry
      }));
    `;
    const stdout = execFileSync(process.execPath, ['--input-type=module', '-e', script], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        VERCEL: '1',
        NODE_ENV: 'production',
        DATABASE_URL: 'postgresql://user:pass@ep-synthetic-pooler.us-east-2.aws.neon.tech/neondb?sslmode=verify-full',
        RATE_LIMIT_REDIS_REST_URL: 'https://synthetic-upstash.example.com',
        RATE_LIMIT_REDIS_REST_TOKEN: `redis_${crypto.randomBytes(20).toString('hex')}`,
        ADMIN_API_TOKEN: TEST_ADMIN_TOKEN,
        OBSERVER_API_TOKEN: TEST_OBSERVER_TOKEN,
        CRON_SECRET: TEST_CRON_SECRET,
        ENCRYPTION_MASTER_KEY: TEST_MASTER_KEY,
        JWT_SECRET: `jwt_${crypto.randomBytes(24).toString('hex')}`
      },
      encoding: 'utf8'
    });
    const parsed = JSON.parse(stdout.trim());
    assert.equal(parsed.typeofHandler, 'function');
    assert.equal(parsed.loadedSqlite, false);
    assert.equal(parsed.loadedBerry, false);

    const vercelConfig = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'vercel.json'), 'utf8'));
    assert.ok(vercelConfig.services?.['payment-api']);
    assert.equal(Object.keys(vercelConfig.services).length, 1, 'vercel.json should only deploy payment-api');
    const cronPaths = (vercelConfig.crons || []).map((c) => c.path);
    assert.ok(cronPaths.includes('/api/v2/jobs/drain'));
    assert.ok(cronPaths.includes('/api/v2/observers/gmail/poll-all'));
  });

  test('2. PgDatabase applies conservative serverless Neon pooling defaults when VERCEL=1', async () => {
    const prevVercel = process.env.VERCEL;
    process.env.VERCEL = '1';
    let pgDb;
    try {
      pgDb = new PgDatabase({
        connectionString: 'postgresql://user:pass@ep-synthetic-pooler.us-east-2.aws.neon.tech/neondb?sslmode=verify-full'
      });
      assert.equal(pgDb.pool.options.max, 5);
      assert.equal(pgDb.pool.options.min, 0);
      assert.equal(pgDb.pool.options.idleTimeoutMillis, 5000);
      assert.equal(pgDb.pool.options.allowExitOnIdle, true);
    } finally {
      if (prevVercel === undefined) delete process.env.VERCEL;
      else process.env.VERCEL = prevVercel;
      if (pgDb) await pgDb.close().catch(() => {});
    }
  });

  test('3. Android rawBody HMAC preserves UTF-8 bytes, records UTR accurately (OBSERVED_SUCCESS only), and fails closed 400 when rawBody is missing', async () => {
    applyTestEnv();
    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });
    const instance = await startHttpApp({
      pgDb,
      enforceProductionSecrets: false,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true }
    });

    try {
      const mRes = await (
        await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          body: JSON.stringify({
            name: 'StayKosh Rent Hostel',
            receivingAccount: { label: 'Rent Account', vpa: 'rent@okicici', payeeName: 'Rent Hostel' }
          })
        })
      ).json();
      const apiKey = mRes.credential.apiKey || mRes.credential.rawApiKey;
      const raId = mRes.receivingAccount.id;

      const ordRes = await (
        await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey, 'Idempotency-Key': 'stage2-and-utf8' },
          body: JSON.stringify({ merchantOrderId: 'SK_RENT_UTF8_1', amount: '15000.00', receivingAccountId: raId })
        })
      ).json();
      const trRef = ordRes.activeAttempt.upiTrRef;

      const pairTok = await (
        await fetch(`${instance.baseUrl}/api/v2/merchant/observers/android/pair-token`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
          body: JSON.stringify({ receivingAccountId: raId, allowedCaptureMode: 'NOTIFICATION_LISTENER' })
        })
      ).json();
      const paired = await (
        await fetch(`${instance.baseUrl}/api/v2/observers/android/pair`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            pairToken: pairTok.pairToken,
            deviceName: 'Warden Phone',
            captureMode: 'NOTIFICATION_LISTENER',
            appFlavor: 'play-safe'
          })
        })
      ).json();

      // Send payload with multi-byte UTF-8 rupees symbol + non-canonical key spacing
      const rawBody = `{"signalKind":"NOTIFICATION",  "packageName":"com.google.android.apps.nbu.paisa.user","title":"Google Pay ₹","text":"Received ₹15,000.00 Ref: ${trRef} UTR 912345678901","clientMessageId":"utf8_msg_1"}`;
      const ts = String(Date.now());
      const sig = AndroidObserverService.signPayloadForDevice({
        deviceSecret: paired.deviceSecret,
        timestamp: ts,
        method: 'POST',
        path: '/api/v2/observers/android/events',
        rawBody
      });

      const evtRes = await fetch(`${instance.baseUrl}/api/v2/observers/android/events`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'X-Device-Id': paired.device.id,
          'X-Device-Timestamp': ts,
          'X-Device-Signature': sig
        },
        body: rawBody
      });
      assert.equal(evtRes.status, 200);
      const evtJson = await evtRes.json();
      assert.equal(evtJson.observed, true);
      assert.equal(evtJson.outcomeStatus, PaymentStatus.OBSERVED_SUCCESS);

      const obsRow = [...memPool.state.transaction_observations.values()].find(
        (r) => r.matched_payment_order_id === ordRes.paymentOrderId
      );
      assert.equal(obsRow?.utr_normalized, '912345678901');
      const utrClaim = [...memPool.state.utr_references.values()].find(
        (r) => r.payment_order_id === ordRes.paymentOrderId
      );
      assert.equal(utrClaim?.utr_normalized, '912345678901');

      const statusAfter = await (
        await fetch(`${instance.baseUrl}/api/v2/payments/orders/${ordRes.paymentOrderId}/status`, {
          headers: { 'X-Merchant-Key': apiKey }
        })
      ).json();
      assert.equal(statusAfter.status, PaymentStatus.OBSERVED_SUCCESS);
      assert.equal(statusAfter.settlementState, 'NOT_RECONCILED');

      // Fail-closed 400 RAW_BODY_UNAVAILABLE when pre-parsed object body arrives without raw stream bytes
      const requestHandler = instance.app.rawServer.listeners('request')[0];
      const fakeReq = new EventEmitter();
      fakeReq.method = 'POST';
      fakeReq.url = '/api/v2/observers/android/events';
      fakeReq.headers = {
        'content-type': 'application/json',
        'x-device-id': paired.device.id,
        'x-device-timestamp': ts,
        'x-device-signature': sig
      };
      fakeReq.body = JSON.parse(rawBody);
      fakeReq.readableEnded = true;
      fakeReq.socket = { remoteAddress: '127.0.0.1' };

      const fakeRes = await new Promise((resolve) => {
        const state = { status: 0, headers: {}, body: '' };
        const res = {
          setHeader(k, v) { state.headers[k.toLowerCase()] = v; },
          writeHead(s, h) {
            state.status = s;
            if (h) Object.assign(state.headers, h);
          },
          end(chunk) {
            if (chunk) state.body += String(chunk);
            resolve(state);
          }
        };
        requestHandler(fakeReq, res);
      });
      assert.equal(fakeRes.status, 400);
      assert.equal(JSON.parse(fakeRes.body).code, 'RAW_BODY_UNAVAILABLE');
    } finally {
      await instance.close();
    }
  });

  test('4. Authenticated GET /api/v2/observers/gmail/poll-all deduplicates IDs before full fetch and maps Gmail UTR cleanly', async () => {
    applyTestEnv();
    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });

    let gmailHistoryCall = 0;
    const fullFetchedIds = [];
    const mockFetch = async (url) => {
      const target = String(url);
      if (target.startsWith('https://oauth2.googleapis.com/token')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            access_token: 'ya29_stage2_access',
            expires_in: 3600,
            refresh_token: '1//0g_stage2_refresh_token'
          })
        };
      }
      if (target.startsWith('https://gmail.googleapis.com/gmail/v1/users/me/profile')) {
        return { ok: true, status: 200, json: async () => ({ emailAddress: 'owner-rent@staykosh.example' }) };
      }
      if (target.includes('/messages?')) {
        gmailHistoryCall += 1;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            messages:
              gmailHistoryCall === 1
                ? [{ id: 'gmail_dup_1' }]
                : [{ id: 'gmail_dup_1' }, { id: 'gmail_new_2' }]
          })
        };
      }
      if (target.includes('/messages/')) {
        const msgId = target.split('/messages/')[1].split('?')[0];
        fullFetchedIds.push(msgId);
        const text =
          msgId === 'gmail_dup_1'
            ? 'Your account credited INR 100.00 Ref: OTHERREF'
            : `Rs. 12000.00 credited to a/c via UPI. Ref: ${globalThis.__stage2GmailTrRef} UTR: 923456789012`;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            id: msgId,
            snippet: text,
            payload: {
              headers: [
                { name: 'From', value: 'alerts@hdfcbank.net' },
                { name: 'Subject', value: 'UPI Credit Alert' }
              ],
              body: { data: Buffer.from(text, 'utf8').toString('base64url') }
            }
          })
        };
      }
      throw new Error(`Unexpected mockFetch URL: ${target}`);
    };

    const instance = await startHttpApp({
      pgDb,
      enforceProductionSecrets: false,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true },
      fetchImpl: mockFetch
    });

    try {
      const mRes = await (
        await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          body: JSON.stringify({
            name: 'StayKosh Gmail Hostel',
            receivingAccount: { label: 'Gmail Account', vpa: 'gmail@hdfcbank', payeeName: 'Gmail Hostel' }
          })
        })
      ).json();
      const apiKey = mRes.credential.apiKey || mRes.credential.rawApiKey;
      const raId = mRes.receivingAccount.id;

      const ordRes = await (
        await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey, 'Idempotency-Key': 'stage2-gmail-ord' },
          body: JSON.stringify({ merchantOrderId: 'SK_GMAIL_1', amount: '12000.00', receivingAccountId: raId })
        })
      ).json();
      globalThis.__stage2GmailTrRef = ordRes.activeAttempt.upiTrRef;

      // Connect Gmail OAuth
      const authStart = await (
        await fetch(`${instance.baseUrl}/api/v2/merchant/observers/gmail/oauth/start`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
          body: JSON.stringify({ receivingAccountId: raId, returnUrl: 'https://staykosh.example/owner/setup' })
        })
      ).json();
      const authUrl = new URL(authStart.authorizationUrl);
      const state = authUrl.searchParams.get('state');
      const cbRes = await fetch(
        `${instance.baseUrl}/api/v2/observers/gmail/oauth/callback?code=auth_code_1&state=${encodeURIComponent(state)}`,
        { redirect: 'manual' }
      );
      assert.equal(cbRes.status, 302);

      // Unauthenticated poll-all rejected 401
      const unauth = await fetch(`${instance.baseUrl}/api/v2/observers/gmail/poll-all`);
      assert.equal(unauth.status, 401);

      // First cron poll sees gmail_dup_1
      const poll1Res = await fetch(`${instance.baseUrl}/api/v2/observers/gmail/poll-all`, {
        headers: { Authorization: `Bearer ${TEST_CRON_SECRET}` }
      });
      assert.equal(poll1Res.status, 200);
      assert.deepEqual(fullFetchedIds, ['gmail_dup_1']);

      // Make connection stale so second cron poll picks it up immediately
      for (const conn of memPool.state.gmail_observer_connections.values()) {
        conn.last_polled_at = new Date(Date.now() - 120000);
      }

      // Second cron poll returns [gmail_dup_1, gmail_new_2] -> MUST NOT re-fetch gmail_dup_1 full payload!
      const poll2Res = await fetch(`${instance.baseUrl}/api/v2/observers/gmail/poll-all`, {
        headers: { Authorization: `Bearer ${TEST_CRON_SECRET}` }
      });
      assert.equal(poll2Res.status, 200);
      assert.deepEqual(fullFetchedIds, ['gmail_dup_1', 'gmail_new_2']);

      const obsRow = [...memPool.state.transaction_observations.values()].find(
        (r) => r.matched_payment_order_id === ordRes.paymentOrderId
      );
      assert.equal(obsRow?.utr_normalized, '923456789012');

      const statusAfter = await (
        await fetch(`${instance.baseUrl}/api/v2/payments/orders/${ordRes.paymentOrderId}/status`, {
          headers: { 'X-Merchant-Key': apiKey }
        })
      ).json();
      assert.equal(statusAfter.status, PaymentStatus.OBSERVED_SUCCESS);
      assert.equal(statusAfter.settlementState, 'NOT_RECONCILED');
    } finally {
      delete globalThis.__stage2GmailTrRef;
      await instance.close();
    }
  });

  test('5. GET /api/v2/jobs/drain auth + skipGmailPoll, expired lease DEAD_LETTER & releaseUnstartedJobs', async () => {
    applyTestEnv();
    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });

    let gmailPollCount = 0;
    const delivered = [];
    const instance = await startHttpApp({
      pgDb,
      enforceProductionSecrets: false,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true },
      observerOptions: {
        gmailService: {
          async pollAllActive() {
            gmailPollCount += 1;
            return { polledAccounts: 0 };
          }
        }
      },
      workerOptions: {
        httpDeliver: async (url, opts) => {
          delivered.push({ url, raw: opts.body, headers: opts.headers });
          return { status: 200, ok: true };
        }
      }
    });

    try {
      // Unauthenticated GET rejected 401
      assert.equal((await fetch(`${instance.baseUrl}/api/v2/jobs/drain`)).status, 401);

      // Authenticated GET with CRON_SECRET runs & skips Gmail poll unless includeGmail=true
      const drainRes = await fetch(`${instance.baseUrl}/api/v2/jobs/drain?maxJobs=5&timeBudgetMs=5000`, {
        headers: { Authorization: `Bearer ${TEST_CRON_SECRET}` }
      });
      assert.equal(drainRes.status, 200);
      const drainJson = await drainRes.json();
      assert.equal(drainJson.ok, true);
      assert.equal(gmailPollCount, 0);

      // Provision real merchant with loopback webhook URL for local worker tests
      const mRes = await (
        await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          body: JSON.stringify({
            name: 'Worker Lease Test Hostel',
            webhookUrl: 'http://127.0.0.1:19999/api/payments/youpi/webhook',
            receivingAccount: { label: 'Worker Test', vpa: 'worker@sbi', payeeName: 'Worker Hostel' }
          })
        })
      ).json();
      const merchantId = mRes.merchant.id;
      const apiKey = mRes.credential.apiKey || mRes.credential.rawApiKey;
      const raId = mRes.receivingAccount.id;
      const ord1 = await (
        await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey, 'Idempotency-Key': 'budget-ord-1' },
          body: JSON.stringify({ merchantOrderId: 'BUDGET_1', amount: '100.00', receivingAccountId: raId })
        })
      ).json();
      await fetch(`${instance.baseUrl}/api/v2/jobs/drain`, {
        headers: { Authorization: `Bearer ${TEST_CRON_SECRET}` }
      });

      // Expired LOCKED job at attempts >= max_attempts must move to DEAD_LETTER
      const jobRepo = new PgBackgroundJobRepository(pgDb);
      const exhaustedJob = await jobRepo.enqueueJob({
        jobType: 'WEBHOOK_STATUS_DISPATCH',
        merchantId,
        paymentOrderId: ord1.paymentOrderId,
        payload: { merchantId, newStatus: 'RECONCILED' },
        maxAttempts: 2
      });
      const deadRow = memPool.state.background_jobs.get(exhaustedJob.id);
      deadRow.status = 'LOCKED';
      deadRow.attempts = 2;
      deadRow.locked_by = 'crashed-worker';
      deadRow.locked_until = new Date(Date.now() - 10000);

      // Plus 2 pending jobs to verify timeBudgetMs + releaseUnstartedJobs
      const j1 = await jobRepo.enqueueJob({
        jobType: 'WEBHOOK_STATUS_DISPATCH',
        merchantId,
        paymentOrderId: ord1.paymentOrderId,
        payload: { merchantId, newStatus: 'RECONCILED' }
      });
      const j2 = await jobRepo.enqueueJob({
        jobType: 'WEBHOOK_STATUS_DISPATCH',
        merchantId,
        paymentOrderId: ord1.paymentOrderId,
        payload: { merchantId, newStatus: 'RECONCILED' }
      });

      const sleepWorker = new DurableOutboxWorker(pgDb, {
        workerId: 'budget-worker',
        batchSize: 5,
        httpDeliver: async (url, opts) => {
          await new Promise((r) => setTimeout(r, 40));
          delivered.push({ url, raw: opts.body, headers: opts.headers });
          return { status: 200, ok: true };
        }
      });

      const budgetSummary = await sleepWorker.runOnce({
        sweepTimeouts: false,
        maxJobs: 5,
        timeBudgetMs: 15,
        skipGmailPoll: true
      });

      const deadRowAfter = memPool.state.background_jobs.get(exhaustedJob.id);
      assert.equal(deadRowAfter.status, 'DEAD_LETTER', 'Expired max-attempt LOCKED lease must transition to DEAD_LETTER');
      assert.equal(budgetSummary.claimed, 2);
      assert.equal(budgetSummary.completed, 1);
      assert.equal(budgetSummary.releasedUnstarted, 1);

      const remaining = memPool.state.background_jobs.get(j2.id);
      assert.equal(remaining.status, 'PENDING');
      assert.equal(remaining.locked_by, null);
    } finally {
      await instance.close();
    }
  });

  test('6. Defensive utr alias, VERCEL=1 bounded inline CSV drain, and duplicate CSV / payment / webhook rejection', async () => {
    const prevVercel = process.env.VERCEL;
    process.env.VERCEL = '1';
    applyTestEnv();

    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });
    const webhooks = [];
    const instance = await startHttpApp({
      pgDb,
      enforceProductionSecrets: false,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true },
      workerOptions: {
        httpDeliver: async (url, opts) => {
          webhooks.push({ url, headers: opts.headers, raw: opts.body, body: JSON.parse(opts.body) });
          return { status: 200, ok: true };
        }
      }
    });

    try {
      const createdMerch = await (
        await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          body: JSON.stringify({
            name: 'StayKosh Ledger Hostel',
            webhookUrl: 'http://127.0.0.1:19998/api/payments/youpi/webhook',
            receivingAccount: { label: 'Main Hostel', vpa: 'main@sbi', payeeName: 'Main Hostel' }
          })
        })
      ).json();
      const apiKey = createdMerch.credential.apiKey || createdMerch.credential.rawApiKey;
      const raId = createdMerch.receivingAccount.id;
      const merchantId = createdMerch.merchant.id;
      const signingTarget = await new PgMerchantRepository(pgDb).getWebhookSigningTarget(merchantId);
      const webhookSecret = signingTarget.webhookSecret;

      const ordRes = await (
        await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey, 'Idempotency-Key': 'stage2-csv-1' },
          body: JSON.stringify({ merchantOrderId: 'fee_rent_row_101', amount: '8500.00', receivingAccountId: raId })
        })
      ).json();
      const trRef = ordRes.activeAttempt.upiTrRef;

      // Direct service call using legacy `{ utr }` alias (no utrNormalized passed) without student-submitted UTR
      const svc = new ConcurrentPaymentService(pgDb, {
        merchantRepo: new PgMerchantRepository(pgDb),
        orderRepo: new PgPaymentOrderRepository(pgDb),
        observationRepo: new PgObservationRepository(pgDb),
        jobRepo: new PgBackgroundJobRepository(pgDb)
      });
      const obsRes = await svc.ingestObservation({
        merchantId,
        receivingAccountId: raId,
        source: 'ANDROID_NOTIFICATION',
        amountPaise: '850000',
        utr: '934567890123',
        upiTrRef: trRef
      });
      assert.equal(obsRes.outcomeStatus, PaymentStatus.OBSERVED_SUCCESS);
      const obsRow = [...memPool.state.transaction_observations.values()].find(
        (r) => r.matched_payment_order_id === ordRes.paymentOrderId
      );
      assert.equal(obsRow?.utr_normalized, '934567890123');

      // Authoritative Bank Statement CSV import settles rent fee + VERCEL=1 inline drain delivers webhook
      const todayIst = calendarDateInIndia(new Date());
      const csvText = [
        'Date,Narration,UTR,Credit,Debit',
        `${todayIst},UPI/${trRef}/934567890123/Rent,934567890123,8500.00,0.00`
      ].join('\n');

      const csvRes1 = await (
        await fetch(`${instance.baseUrl}/api/v2/admin/statements/import`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          body: JSON.stringify({ merchantId, receivingAccountId: raId, csvText })
        })
      ).json();
      assert.equal(csvRes1.reconciled, 1);

      const reconciledWh = webhooks.filter((w) => w.body.status === PaymentStatus.RECONCILED);
      assert.equal(reconciledWh.length, 1, 'VERCEL=1 inline outbox drain must deliver RECONCILED webhook');
      assert.equal(reconciledWh[0].body.utr, '934567890123');
      const sigVerify = verifyWebhookSignatureV2({
        rawBody: reconciledWh[0].raw,
        signatureHeader: reconciledWh[0].headers['X-YouPI-Signature'] || reconciledWh[0].headers['x-youpi-signature'],
        timestampHeader: reconciledWh[0].headers['X-YouPI-Timestamp'] || reconciledWh[0].headers['x-youpi-timestamp'],
        deliveryId: reconciledWh[0].headers['X-YouPI-Delivery'] || reconciledWh[0].headers['x-youpi-delivery'],
        secret: webhookSecret
      });
      assert.equal(sigVerify.valid, true);

      // Re-importing identical CSV row must NOT double-settle or duplicate webhook
      const csvRes2 = await (
        await fetch(`${instance.baseUrl}/api/v2/admin/statements/import`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          body: JSON.stringify({ merchantId, receivingAccountId: raId, csvText })
        })
      ).json();
      assert.equal(csvRes2.reconciled, 0);
      assert.equal(webhooks.filter((w) => w.body.status === PaymentStatus.RECONCILED).length, 1);
    } finally {
      if (prevVercel === undefined) delete process.env.VERCEL;
      else process.env.VERCEL = prevVercel;
      await instance.close();
    }
  });

  test('7. Redis key-prefix namespace isolation protects production keys from test-key collision', () => {
    const prevNodeEnv = process.env.NODE_ENV;
    const prevPrefix = process.env.RATE_LIMIT_KEY_PREFIX;
    const prevRedisUrl = process.env.RATE_LIMIT_REDIS_REST_URL;
    const prevRedisTok = process.env.RATE_LIMIT_REDIS_REST_TOKEN;

    try {
      process.env.RATE_LIMIT_REDIS_REST_URL = 'https://mock-upstash.example.com';
      process.env.RATE_LIMIT_REDIS_REST_TOKEN = 'mock_upstash_tok_1234567890';
      delete process.env.RATE_LIMIT_KEY_PREFIX;

      process.env.NODE_ENV = 'production';
      const prodDefault = createRateLimiterFromEnv();
      assert.equal(prodDefault.store.keyPrefix, 'youpi:prod:rl:');

      process.env.RATE_LIMIT_KEY_PREFIX = 'youpi:prod:v2';
      const prodNormalized = createRateLimiterFromEnv();
      assert.equal(prodNormalized.store.keyPrefix, 'youpi:prod:v2:');

      process.env.RATE_LIMIT_KEY_PREFIX = 'youpi:test:rl:';
      assert.throws(
        () => createRateLimiterFromEnv(),
        (err) => err && err.code === 'INVALID_RATE_LIMIT_KEY_PREFIX'
      );

      process.env.NODE_ENV = 'test';
      const nonProd = createRateLimiterFromEnv();
      assert.equal(nonProd.store.keyPrefix, 'youpi:test:rl:');
    } finally {
      if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = prevNodeEnv;
      if (prevPrefix === undefined) delete process.env.RATE_LIMIT_KEY_PREFIX;
      else process.env.RATE_LIMIT_KEY_PREFIX = prevPrefix;
      if (prevRedisUrl === undefined) delete process.env.RATE_LIMIT_REDIS_REST_URL;
      else process.env.RATE_LIMIT_REDIS_REST_URL = prevRedisUrl;
      if (prevRedisTok === undefined) delete process.env.RATE_LIMIT_REDIS_REST_TOKEN;
      else process.env.RATE_LIMIT_REDIS_REST_TOKEN = prevRedisTok;
    }
  });

  test('8. Render production hardening: render.yaml avoids free tier, health/metrics endpoints work, and worker stopAndDrain waits for active tick', async () => {
    const renderYaml = fs.readFileSync(path.join(REPO_ROOT, 'render.yaml'), 'utf8');
    assert.match(renderYaml, /plan:\s*starter/);
    assert.doesNotMatch(renderYaml, /plan:\s*free/);
    assert.ok(renderYaml.includes('RATE_LIMIT_KEY_PREFIX'));
    assert.ok(renderYaml.includes('youpi:prod:rl:'));

    applyTestEnv();
    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });
    const instance = await startHttpApp({
      pgDb,
      enforceProductionSecrets: false,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true }
    });

    try {
      const liveRes = await fetch(`${instance.baseUrl}/api/v2/health/live`);
      assert.equal(liveRes.status, 200);
      assert.equal((await liveRes.json()).status, 'alive');

      const readyRes = await fetch(`${instance.baseUrl}/api/v2/health/ready`);
      assert.equal(readyRes.status, 200);
      assert.equal((await readyRes.json()).status, 'ready');

      assert.equal((await fetch(`${instance.baseUrl}/api/v2/ops/metrics`)).status, 401);
      const metricsRes = await fetch(`${instance.baseUrl}/api/v2/ops/metrics`, {
        headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` }
      });
      assert.equal(metricsRes.status, 200);
      const metricsJson = await metricsRes.json();
      assert.equal(metricsJson.status, 'ok');
      assert.ok(metricsJson.outbox?.workerId);

      // Verify stopAndDrain waits cleanly for an in-flight worker tick
      let tickCompleted = false;
      const drainingWorker = new DurableOutboxWorker(pgDb, {
        workerId: 'drain-test-worker',
        pollIntervalMs: 10
      });
      drainingWorker.runOnce = async () => {
        await new Promise((r) => setTimeout(r, 60));
        tickCompleted = true;
        return { claimed: 0 };
      };
      drainingWorker.startLoop();
      await new Promise((r) => setTimeout(r, 25));
      await drainingWorker.stopAndDrain({ timeoutMs: 2000 });
      assert.equal(tickCompleted, true, 'stopAndDrain must await active tick before closing DB pool');
    } finally {
      await instance.close();
    }
  });
});
