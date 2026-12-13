import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import {
  getEncryptionMasterKey,
  verifyWebhookSignatureV2,
  PaymentStatus,
  ActorRole
} from '@youpi/common';
import {
  PgDatabase,
  PgMerchantRepository,
  PgBackgroundJobRepository
} from '@youpi/db';
import { InMemoryPostgresPool } from '../../../../packages/db/src/__tests__/pg-mock-harness.js';
import { AndroidObserverService, DurableOutboxWorker, generateUpiTrRef } from '@youpi/core';
import { createPgPaymentApp } from '../pg-app.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../../../..');

function signCashfreeWebhook(rawBody, secret, timestampMs = Date.now()) {
  const ts = String(timestampMs);
  const sig = crypto
    .createHmac('sha256', secret)
    .update(`${ts}${rawBody}`)
    .digest('base64');
  return { 'x-webhook-timestamp': ts, 'x-webhook-signature': sig };
}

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

describe('Phase 3 V2: Cashfree PG + Easy Split, Central Gmail OAuth Observer V2 & Play-Safe Android Companion', () => {
  const TEST_ADMIN_TOKEN = 'adm_phase3_token_1234567890abcdef123456';
  const TEST_OBSERVER_TOKEN = 'obs_phase3_token_1234567890abcdef123456';
  const TEST_MASTER_KEY = getEncryptionMasterKey();
  const CASHFREE_SECRET = 'cfsk_ma_test_secret_1234567890';
  const CASHFREE_WEBHOOK_SECRET = 'cfwh_test_secret_1234567890';

  function applyTestEnv() {
    process.env.ADMIN_API_TOKEN = TEST_ADMIN_TOKEN;
    process.env.OBSERVER_API_TOKEN = TEST_OBSERVER_TOKEN;
    process.env.ENCRYPTION_MASTER_KEY = TEST_MASTER_KEY;
    process.env.JWT_SECRET = 'jwt_phase3_test_secret_1234567890abcdef';
    process.env.GOOGLE_OAUTH_CLIENT_ID = 'google_client_phase3_test';
    process.env.GOOGLE_OAUTH_CLIENT_SECRET = 'google_secret_phase3_test';
    process.env.GOOGLE_OAUTH_REDIRECT_URI = 'https://pay.staykosh.example/api/v2/observers/gmail/oauth/callback';
    process.env.STAYKOSH_APP_URL = 'https://staykosh-phi.vercel.app';
    process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS = 'true';
    process.env.ALLOW_PRIVATE_WEBHOOKS_IN_DEV = 'true';
  }

  test('1. Cashfree PG + Easy Split E2E: order creation, webhook HMAC rejection, amount mismatch hold, S2S double-verified settlement, duplicate replay, sync & refund', async () => {
    applyTestEnv();
    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });

    // Capture StayKosh webhooks on a real localhost listener
    const receivedMerchantWebhooks = [];
    const webhookSink = http.createServer((req, res) => {
      let raw = '';
      req.on('data', (c) => { raw += c; });
      req.on('end', () => {
        receivedMerchantWebhooks.push({ headers: req.headers, body: JSON.parse(raw || '{}') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((resolve) => webhookSink.listen(0, '127.0.0.1', resolve));
    const merchantWebhookUrl = `http://127.0.0.1:${webhookSink.address().port}/api/payments/youpi/webhook`;

    // Stateful mock Cashfree PG API server behavior
    const cashfreeOrdersSeen = [];
    let mockCashfreePayments = [];
    let mockRefundCalls = [];

    const mockFetch = async (url, opts = {}) => {
      const target = String(url);
      const parsedBody = opts.body ? JSON.parse(opts.body) : null;

      if (target.endsWith('/orders') && opts.method === 'POST') {
        cashfreeOrdersSeen.push(parsedBody);
        return new Response(
          JSON.stringify({
            order_id: parsedBody.order_id,
            payment_session_id: `session_${parsedBody.order_id}`,
            order_status: 'ACTIVE'
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (target.endsWith('/orders/sessions') && opts.method === 'POST') {
        return new Response(
          JSON.stringify({
            cf_payment_id: '519000111',
            payment_method: 'upi',
            data: {
              payload: {
                default: 'upi://pay?pa=cashfree@yesbank&pn=Cashfree&tr=CF519000111&am=1500.00&cu=INR',
                gpay: 'tez://upi/pay?pa=cashfree@yesbank&am=1500.00',
                phonepe: 'phonepe://pay?pa=cashfree@yesbank&am=1500.00',
                paytm: 'paytmmp://pay?pa=cashfree@yesbank&am=1500.00'
              }
            }
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      if (target.includes('/payments') && opts.method === 'GET') {
        return new Response(JSON.stringify(mockCashfreePayments), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        });
      }

      if (target.endsWith('/refunds') && opts.method === 'POST') {
        mockRefundCalls.push(parsedBody);
        return new Response(
          JSON.stringify({
            cf_refund_id: 'cfref_999111',
            refund_id: parsedBody.refund_id,
            refund_status: 'PENDING'
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }

      throw new Error(`Unexpected external fetch URL in test #1: ${target}`);
    };

    const instance = await startHttpApp({
      pgDb,
      enforceProductionSecrets: false,
      startWorkerLoop: false,
      fetchImpl: mockFetch,
      serverOptions: { disableRateLimit: true }
    });

    try {
      // Admin provisions hostel merchant + Cashfree receiving account
      const createMerchRes = await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${TEST_ADMIN_TOKEN}`
        },
        body: JSON.stringify({
          name: 'StayKosh Hostel Cashfree',
          webhookUrl: merchantWebhookUrl,
          receivingAccount: {
            label: 'Cashfree Primary Hostel Account',
            vpa: 'hostel@okicici',
            payeeName: 'StayKosh Residency'
          }
        })
      });
      assert.equal(createMerchRes.status, 201);
      const merchJson = await createMerchRes.json();
      const merchantId = merchJson.merchant.id;
      const apiKey = merchJson.credential.apiKey || merchJson.credential.rawApiKey;
      const raId = merchJson.receivingAccount.id;

      // Upgrade receiving account to CASHFREE_PG + Easy Split + encrypted secrets
      const patchRaRes = await fetch(`${instance.baseUrl}/api/v2/merchant/receiving-accounts/${raId}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-Merchant-Key': apiKey
        },
        body: JSON.stringify({
          paymentMode: 'CASHFREE_PG',
          providerEnvironment: 'SANDBOX',
          providerConfig: { splitVendorId: 'hostel_vendor_alpha', splitType: 'PERCENTAGE', splitPercentage: 100 },
          providerCredentials: {
            clientId: 'cf_client_test_01',
            clientSecret: CASHFREE_SECRET,
            webhookSecret: CASHFREE_WEBHOOK_SECRET
          }
        })
      });
      assert.equal(patchRaRes.status, 200);
      const patchRaJson = await patchRaRes.json();
      assert.equal(patchRaJson.receivingAccount.paymentMode, 'CASHFREE_PG');
      assert.equal(patchRaJson.receivingAccount.hasProviderCredentials, true);
      assert.equal(patchRaJson.receivingAccount.providerCredentials, undefined);

      // 1A. Create order -> Cashfree Easy Split + UPI session created
      const createOrdRes = await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Merchant-Key': apiKey,
          'Idempotency-Key': 'cf-idem-order-1'
        },
        body: JSON.stringify({
          merchantOrderId: 'SK_CF_ORD_100',
          amount: '1500.00',
          receivingAccountId: raId,
          customer: { studentId: 'stu_01', email: 'stu01@hostel.test', phoneNumber: '9876543210' }
        })
      });
      assert.equal(createOrdRes.status, 201);
      const ordJson = await createOrdRes.json();
      assert.equal(ordJson.externalProvider, 'CASHFREE_PG');
      assert.ok(ordJson.upiUri.startsWith('upi://pay'));
      assert.ok(ordJson.providerPaymentLinks?.gpay?.startsWith('tez://'));
      assert.equal(cashfreeOrdersSeen.length, 1);
      assert.equal(cashfreeOrdersSeen[0].order_splits[0].vendor_id, 'hostel_vendor_alpha');
      assert.equal(cashfreeOrdersSeen[0].order_splits[0].percentage, 100);

      const orderId = ordJson.paymentOrderId;

      // 1B. Reject forged Cashfree webhook signature -> order remains PENDING
      const badPayload = JSON.stringify({
        type: 'PAYMENT_SUCCESS_WEBHOOK',
        data: { order: { order_id: orderId, order_amount: 1500 }, payment: { cf_payment_id: '519000111', payment_status: 'SUCCESS', payment_amount: 1500, bank_reference: '412345678901' } }
      });
      const badWhRes = await fetch(`${instance.baseUrl}/api/v2/providers/cashfree/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-webhook-timestamp': String(Date.now()), 'x-webhook-signature': 'invalid_base64_sig' },
        body: badPayload
      });
      assert.equal(badWhRes.status, 401);

      // 1C. Valid signature, BUT S2S API returns PENDING -> MUST NOT settle!
      mockCashfreePayments = [{ cf_payment_id: '519000111', payment_status: 'PENDING', payment_amount: 1500, payment_currency: 'INR' }];
      const pendingWhRaw = JSON.stringify({
        id: 'cf_evt_pending_1',
        type: 'PAYMENT_SUCCESS_WEBHOOK',
        data: { order: { order_id: orderId, order_amount: 1500 }, payment: { cf_payment_id: '519000111', payment_status: 'SUCCESS', payment_amount: 1500, bank_reference: '412345678901' } }
      });
      const pendingWhRes = await fetch(`${instance.baseUrl}/api/v2/providers/cashfree/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...signCashfreeWebhook(pendingWhRaw, CASHFREE_WEBHOOK_SECRET) },
        body: pendingWhRaw
      });
      assert.equal(pendingWhRes.status, 200);
      const pendingWhJson = await pendingWhRes.json();
      assert.equal(pendingWhJson.settled, false);
      assert.equal(pendingWhJson.status, PaymentStatus.PENDING);

      // 1D. Valid signature + S2S API confirms SUCCESS + exact ₹1500 + UTR -> RECONCILED + Outbox fires to StayKosh!
      mockCashfreePayments = [{ cf_payment_id: '519000111', payment_status: 'SUCCESS', payment_amount: 1500, payment_currency: 'INR', bank_reference: '412345678901' }];
      const okWhRaw = JSON.stringify({
        id: 'cf_evt_success_1',
        type: 'PAYMENT_SUCCESS_WEBHOOK',
        data: { order: { order_id: orderId, order_amount: 1500 }, payment: { cf_payment_id: '519000111', payment_status: 'SUCCESS', payment_amount: 1500, payment_currency: 'INR', bank_reference: '412345678901' } }
      });
      const okWhRes = await fetch(`${instance.baseUrl}/api/v2/providers/cashfree/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...signCashfreeWebhook(okWhRaw, CASHFREE_WEBHOOK_SECRET) },
        body: okWhRaw
      });
      assert.equal(okWhRes.status, 200);
      const okWhJson = await okWhRes.json();
      assert.equal(okWhJson.settled, true);
      assert.equal(okWhJson.order.status, PaymentStatus.RECONCILED);
      assert.equal(okWhJson.order.settlementSource, 'PA_WEBHOOK_VERIFIED');
      assert.equal(okWhJson.order.activeAttempt.utr, '412345678901');

      // Duplicate webhook replay returns idempotent 200 without duplicating settlement
      const dupWhRes = await fetch(`${instance.baseUrl}/api/v2/providers/cashfree/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...signCashfreeWebhook(okWhRaw, CASHFREE_WEBHOOK_SECRET) },
        body: okWhRaw
      });
      assert.equal(dupWhRes.status, 200);
      assert.equal((await dupWhRes.json()).idempotentReplay, true);

      // Drain durable outbox -> delivers signed YouPI webhook to StayKosh listener
      await instance.app.outboxWorker.runOnce({ sweepTimeouts: false });
      assert.ok(receivedMerchantWebhooks.some((w) => w.body.status === 'RECONCILED' && w.body.utr === '412345678901'));

      // 1E. Cashfree Wrong-Amount Tamper -> escalates to MANUAL_REVIEW, NEVER settles!
      const wrongAmtOrdRes = await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Merchant-Key': apiKey,
          'Idempotency-Key': 'cf-idem-order-wrong-amt'
        },
        body: JSON.stringify({ merchantOrderId: 'SK_CF_ORD_WRONG', amount: '2000.00', receivingAccountId: raId })
      });
      const wrongOrdId = (await wrongAmtOrdRes.json()).paymentOrderId;
      mockCashfreePayments = [{ cf_payment_id: '519000222', payment_status: 'SUCCESS', payment_amount: 1900, payment_currency: 'INR', bank_reference: '998877665544' }];
      const wrongWhRaw = JSON.stringify({
        id: 'cf_evt_wrong_amt',
        type: 'PAYMENT_SUCCESS_WEBHOOK',
        data: { order: { order_id: wrongOrdId, order_amount: 1900 }, payment: { cf_payment_id: '519000222', payment_status: 'SUCCESS', payment_amount: 1900, bank_reference: '998877665544' } }
      });
      const wrongWhRes = await fetch(`${instance.baseUrl}/api/v2/providers/cashfree/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...signCashfreeWebhook(wrongWhRaw, CASHFREE_WEBHOOK_SECRET) },
        body: wrongWhRaw
      });
      assert.equal(wrongWhRes.status, 409);
      const wrongStatus = await (await fetch(`${instance.baseUrl}/api/v2/payments/orders/${wrongOrdId}/status`, {
        headers: { 'X-Merchant-Key': apiKey }
      })).json();
      assert.equal(wrongStatus.status, PaymentStatus.MANUAL_REVIEW);

      // 1F. Missed-webhook + Late-Success S2S Sync (`EXPIRED` -> `RECONCILED` via `PA_API_VERIFIED`)
      const lateOrdRes = await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Merchant-Key': apiKey,
          'Idempotency-Key': 'cf-idem-order-late'
        },
        body: JSON.stringify({ merchantOrderId: 'SK_CF_ORD_LATE', amount: '1200.00', receivingAccountId: raId })
      });
      const lateOrdId = (await lateOrdRes.json()).paymentOrderId;
      // Simulate timer expiry
      await memPool.query('UPDATE payment_orders SET expires_at = $1 WHERE id = $2', [new Date(Date.now() - 10_000), lateOrdId]);
      await instance.app.outboxWorker.runOnce({ sweepTimeouts: true });
      let lateStatus = await (await fetch(`${instance.baseUrl}/api/v2/payments/orders/${lateOrdId}/status`, {
        headers: { 'X-Merchant-Key': apiKey }
      })).json();
      assert.equal(lateStatus.status, PaymentStatus.EXPIRED);

      // Student actually finished UPI payment on Cashfree right at timeout -> S2S sync settles cleanly!
      mockCashfreePayments = [{ cf_payment_id: '519000333', payment_status: 'SUCCESS', payment_amount: 1200, payment_currency: 'INR', bank_reference: '554433221100' }];
      const syncRes = await fetch(`${instance.baseUrl}/api/v2/payments/orders/${lateOrdId}/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
        body: JSON.stringify({})
      });
      assert.equal(syncRes.status, 200);
      const syncJson = await syncRes.json();
      assert.equal(syncJson.settled, true);
      assert.equal(syncJson.order.status, PaymentStatus.RECONCILED);
      assert.equal(syncJson.order.settlementSource, 'PA_API_VERIFIED');

      // 1G. Refund via Cashfree PG -> REFUND_PENDING -> REFUND_STATUS_WEBHOOK -> REFUNDED
      const refInitRes = await fetch(`${instance.baseUrl}/api/v2/payments/orders/${orderId}/refund`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        body: JSON.stringify({ merchantId, reason: 'Duplicate payment reversal' })
      });
      assert.equal(refInitRes.status, 200);
      assert.equal((await refInitRes.json()).status, PaymentStatus.REFUND_PENDING);
      assert.equal(mockRefundCalls.length, 1);

      const refWhRaw = JSON.stringify({
        id: 'cf_ref_evt_1',
        type: 'REFUND_STATUS_WEBHOOK',
        data: { order: { order_id: orderId }, refund: { cf_refund_id: 'cfref_999111', refund_status: 'SUCCESS', refund_arn: 'ARN1234567890' } }
      });
      const refWhRes = await fetch(`${instance.baseUrl}/api/v2/providers/cashfree/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...signCashfreeWebhook(refWhRaw, CASHFREE_WEBHOOK_SECRET) },
        body: refWhRaw
      });
      assert.equal(refWhRes.status, 200);
      assert.equal((await refWhRes.json()).order.status, PaymentStatus.REFUNDED);
    } finally {
      await instance.close();
      if (typeof webhookSink.closeAllConnections === 'function') webhookSink.closeAllConnections();
      await new Promise((r) => webhookSink.close(r));
    }
  });

  test('2. Central Gmail OAuth Observer V2: OAuth consent/state protection, encrypted token, provisional OBSERVED_SUCCESS only, dedup, expiration & revocation', async () => {
    applyTestEnv();
    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });

    let revokedGoogleToken = null;
    let googleRefreshShouldFail = false;

    const fakeEmailSubject = 'Credit Alert: INR 1500.00 credited to your A/c XX4274';
    const fakeEmailBody = 'Dear Customer, Rs. 1500.00 credited to your account via UPI/CR/445566778899 from student@okhdfcbank Ref: YPI_TO_REPLACE';
    let dynamicOrderTr = '';

    const mockFetch = async (url, opts = {}) => {
      const target = String(url);
      if (target === 'https://oauth2.googleapis.com/token') {
        const bodyStr = String(opts.body || '');
        if (bodyStr.includes('grant_type=authorization_code')) {
          return new Response(
            JSON.stringify({
              access_token: 'ya29_test_access_1',
              refresh_token: '1//0g_test_refresh_secret_token',
              expires_in: 3600,
              scope: 'https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/userinfo.email'
            }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
        if (bodyStr.includes('grant_type=refresh_token')) {
          if (googleRefreshShouldFail) {
            return new Response(JSON.stringify({ error: 'invalid_grant', error_description: 'Token has been revoked' }), {
              status: 400,
              headers: { 'Content-Type': 'application/json' }
            });
          }
          return new Response(JSON.stringify({ access_token: 'ya29_test_refreshed_2', expires_in: 3600 }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' }
          });
        }
      }
      if (target === 'https://www.googleapis.com/oauth2/v2/userinfo') {
        return new Response(JSON.stringify({ email: 'hostel-alerts@staykosh.example' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        });
      }
      if (target.startsWith('https://oauth2.googleapis.com/revoke')) {
        revokedGoogleToken = decodeURIComponent(target.split('token=')[1] || '');
        return new Response(JSON.stringify({}), { status: 200 });
      }
      if (target.startsWith('https://gmail.googleapis.com/gmail/v1/users/me/messages?')) {
        return new Response(JSON.stringify({ messages: [{ id: 'gm_msg_valid_1' }, { id: 'gm_msg_spoof_2' }, { id: 'gm_msg_debit_3' }] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        });
      }
      if (target.includes('/messages/gm_msg_valid_1')) {
        const bodyData = Buffer.from(fakeEmailBody.replace('YPI_TO_REPLACE', dynamicOrderTr), 'utf8').toString('base64url');
        return new Response(JSON.stringify({
          id: 'gm_msg_valid_1',
          payload: {
            mimeType: 'text/plain',
            headers: [
              { name: 'From', value: 'HDFC Bank Alerts <alerts@hdfcbank.net>' },
              { name: 'Subject', value: fakeEmailSubject },
              { name: 'Date', value: new Date().toUTCString() }
            ],
            body: { data: bodyData }
          }
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (target.includes('/messages/gm_msg_spoof_2')) {
        const bodyData = Buffer.from('Rs. 1500.00 credited Ref: 999999999999', 'utf8').toString('base64url');
        return new Response(JSON.stringify({
          id: 'gm_msg_spoof_2',
          payload: {
            mimeType: 'text/plain',
            headers: [
              { name: 'From', value: 'Scammer <attacker@gmail.com>' },
              { name: 'Subject', value: 'Payment credited' }
            ],
            body: { data: bodyData }
          }
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (target.includes('/messages/gm_msg_debit_3')) {
        const bodyData = Buffer.from('Rs. 1500.00 debited from your A/c XX4274.', 'utf8').toString('base64url');
        return new Response(JSON.stringify({
          id: 'gm_msg_debit_3',
          payload: {
            mimeType: 'text/plain',
            headers: [
              { name: 'From', value: 'HDFC Bank <alerts@hdfcbank.net>' },
              { name: 'Subject', value: 'Debit Alert' }
            ],
            body: { data: bodyData }
          }
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      throw new Error(`Unexpected Gmail fetch URL: ${target}`);
    };

    const instance = await startHttpApp({
      pgDb,
      enforceProductionSecrets: false,
      startWorkerLoop: false,
      fetchImpl: mockFetch,
      serverOptions: { disableRateLimit: true }
    });

    try {
      const mRes = await (await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        body: JSON.stringify({
          name: 'StayKosh Gmail Hostel',
          receivingAccount: { label: 'Primary', vpa: 'hostel@sbi', payeeName: 'Hostel Gmail' }
        })
      })).json();
      const apiKey = mRes.credential.apiKey || mRes.credential.rawApiKey;
      const raId = mRes.receivingAccount.id;

      // Create Direct UPI order waiting to be observed
      const ordRes = await (await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey, 'Idempotency-Key': 'gm-ord-1' },
        body: JSON.stringify({ merchantOrderId: 'SK_GM_1', amount: '1500.00', receivingAccountId: raId })
      })).json();
      dynamicOrderTr = ordRes.activeAttempt.upiTrRef;

      // Start OAuth connect
      const startRes = await fetch(`${instance.baseUrl}/api/v2/merchant/observers/gmail/oauth/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
        body: JSON.stringify({ receivingAccountId: raId, returnUrl: 'https://staykosh-phi.vercel.app/owner/setup' })
      });
      assert.equal(startRes.status, 200);
      const startJson = await startRes.json();
      const stateParam = new URL(startJson.authorizationUrl).searchParams.get('state');
      assert.ok(stateParam);
      assert.equal(startJson.disclosures.googleVerificationRequired, true);

      // Callback exchanges code & redirects safely to allowlisted origin; token encrypted & never leaked!
      const cbRes = await fetch(`${instance.baseUrl}/api/v2/observers/gmail/oauth/callback?code=auth_code_ok&state=${encodeURIComponent(stateParam)}`, {
        redirect: 'manual'
      });
      assert.equal(cbRes.status, 302);
      assert.ok(cbRes.headers.get('location').startsWith('https://staykosh-phi.vercel.app/owner/setup?gmailObserver=connected'));

      // Replay of same state fails 400
      const replayCb = await fetch(`${instance.baseUrl}/api/v2/observers/gmail/oauth/callback?code=auth_code_ok&state=${encodeURIComponent(stateParam)}`);
      assert.equal(replayCb.status, 400);

      // Status reports CONNECTED + hasRefreshToken without leaking plaintext token
      const statusRes = await (await fetch(`${instance.baseUrl}/api/v2/merchant/observers/gmail/status?receivingAccountId=${raId}`, {
        headers: { 'X-Merchant-Key': apiKey }
      })).json();
      assert.equal(statusRes.connection.oauthStatus, 'CONNECTED');
      assert.equal(statusRes.connection.hasRefreshToken, true);
      assert.equal(statusRes.connection.connectedEmail, 'hostel-alerts@staykosh.example');
      assert.ok(!JSON.stringify(statusRes).includes('1//0g_test_refresh_secret_token'));

      // Poll processes valid bank alert (ignores @gmail.com spoof & ignores debit), deduplicates on repeat!
      const poll1 = await (await fetch(`${instance.baseUrl}/api/v2/merchant/observers/gmail/poll`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
        body: JSON.stringify({ receivingAccountId: raId })
      })).json();
      assert.equal(poll1.observedCount, 1);
      assert.equal(poll1.ignoredCount, 2);

      // Verify order moved ONLY to OBSERVED_SUCCESS (NOT RECONCILED!)
      const ordAfterGmail = await (await fetch(`${instance.baseUrl}/api/v2/payments/orders/${ordRes.paymentOrderId}/status`, {
        headers: { 'X-Merchant-Key': apiKey }
      })).json();
      assert.equal(ordAfterGmail.status, PaymentStatus.OBSERVED_SUCCESS);
      assert.equal(ordAfterGmail.settlementState, 'NOT_RECONCILED');
      assert.equal(ordAfterGmail.reservationHeld, true);

      // Second poll deduplicates all 3 previously seen messages
      const poll2 = await (await fetch(`${instance.baseUrl}/api/v2/merchant/observers/gmail/poll`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
        body: JSON.stringify({ receivingAccountId: raId })
      })).json();
      assert.equal(poll2.duplicateCount, 3);
      assert.equal(poll2.observedCount, 0);

      // Simulate Google revoking token -> poll gracefully marks TOKEN_EXPIRED
      googleRefreshShouldFail = true;
      const pollExpired = await (await fetch(`${instance.baseUrl}/api/v2/merchant/observers/gmail/poll`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
        body: JSON.stringify({ receivingAccountId: raId })
      })).json();
      assert.equal(pollExpired.polled, false);
      assert.equal(pollExpired.reason, 'TOKEN_EXPIRED_OR_REVOKED');

      // Owner disconnect calls Google /revoke and scrubs DB refresh token cleanly
      const discRes = await (await fetch(`${instance.baseUrl}/api/v2/merchant/observers/gmail/disconnect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
        body: JSON.stringify({ receivingAccountId: raId })
      })).json();
      assert.equal(discRes.disconnected, true);
      assert.equal(revokedGoogleToken, '1//0g_test_refresh_secret_token');
      assert.equal(discRes.connection.oauthStatus, 'REVOKED');
      assert.equal(discRes.connection.hasRefreshToken, false);
    } finally {
      await instance.close();
    }
  });

  test('3. Compliant Android Companion V2 + Sideload Flavor Split: manifest hygiene, HMAC signing, package allowlist, SMS block on Play build & revocation', async () => {
    applyTestEnv();

    // 3A. Verify Play Store Manifest contains ZERO SMS permissions and ZERO SmsReceiver, isolated in src/sideload/
    const mainManifest = fs.readFileSync(
      path.join(REPO_ROOT, 'apps/android-observer-app/app/src/main/AndroidManifest.xml'),
      'utf8'
    );
    assert.ok(!mainManifest.includes('READ_SMS'), 'Play Store manifest must NOT declare READ_SMS');
    assert.ok(!mainManifest.includes('RECEIVE_SMS'), 'Play Store manifest must NOT declare RECEIVE_SMS');
    assert.ok(!mainManifest.includes('SmsReceiver'), 'Play Store manifest must NOT declare SmsReceiver');
    assert.ok(mainManifest.includes('BIND_NOTIFICATION_LISTENER_SERVICE'), 'Play Store manifest keeps NotificationListenerService');

    const sideloadManifest = fs.readFileSync(
      path.join(REPO_ROOT, 'apps/android-observer-app/app/src/sideload/AndroidManifest.xml'),
      'utf8'
    );
    assert.ok(sideloadManifest.includes('READ_SMS') && sideloadManifest.includes('RECEIVE_SMS'));
    assert.ok(sideloadManifest.includes('SmsReceiver'));

    const gradleBuild = fs.readFileSync(
      path.join(REPO_ROOT, 'apps/android-observer-app/app/build.gradle.kts'),
      'utf8'
    );
    assert.ok(gradleBuild.includes('create("playSafe")') && gradleBuild.includes('create("sideload")'));

    // 3B. Live HTTP V2 Pairing + Signed Notification / Sideload SMS flows
    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });

    const instance = await startHttpApp({
      pgDb,
      enforceProductionSecrets: false,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true }
    });

    try {
      const mRes = await (await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        body: JSON.stringify({
          name: 'StayKosh Android Hostel',
          receivingAccount: { label: 'Primary', vpa: 'hostel@okaxis', payeeName: 'Hostel Android' }
        })
      })).json();
      const apiKey = mRes.credential.apiKey || mRes.credential.rawApiKey;
      const raId = mRes.receivingAccount.id;

      // Order 1 (observed via Play-Safe NotificationListener)
      const ord1 = await (await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey, 'Idempotency-Key': 'and-ord-1' },
        body: JSON.stringify({ merchantOrderId: 'SK_AND_1', amount: '2500.00', receivingAccountId: raId })
      })).json();

      // Generate Play-safe pairing token
      const ptRes = await (await fetch(`${instance.baseUrl}/api/v2/merchant/observers/android/pair-token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
        body: JSON.stringify({ receivingAccountId: raId, allowedCaptureMode: 'NOTIFICATION_LISTENER' })
      })).json();
      assert.ok(ptRes.pairToken.startsWith('ypair_'));

      // Pairing token refuses SIDELOAD_SMS elevation when session was NOTIFICATION_LISTENER!
      const badModePair = await fetch(`${instance.baseUrl}/api/v2/observers/android/pair`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pairToken: ptRes.pairToken,
          deviceName: 'Pixel Play',
          captureMode: 'SIDELOAD_SMS',
          appFlavor: 'sideload-sms'
        })
      });
      assert.equal(badModePair.status, 403);

      // Pair Play-safe device cleanly
      const pairOkRes = await fetch(`${instance.baseUrl}/api/v2/observers/android/pair`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pairToken: ptRes.pairToken,
          deviceName: 'Warden Pixel 7',
          captureMode: 'NOTIFICATION_LISTENER',
          appFlavor: 'play-safe'
        })
      });
      assert.equal(pairOkRes.status, 201);
      const { device: playDevice, deviceSecret: playSecret } = await pairOkRes.json();

      // Reusing single-use pairing token fails
      const replayPair = await fetch(`${instance.baseUrl}/api/v2/observers/android/pair`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pairToken: ptRes.pairToken, deviceName: 'Rogue' })
      });
      assert.equal(replayPair.status, 400);

      async function postSignedDevice(pathUrl, bodyObj, deviceId = playDevice.id, secret = playSecret, overrideSig = null) {
        const rawBody = JSON.stringify(bodyObj);
        const ts = String(Date.now());
        const sig = overrideSig || AndroidObserverService.signPayloadForDevice({
          deviceSecret: secret,
          timestamp: ts,
          method: 'POST',
          path: pathUrl,
          rawBody
        });
        return fetch(`${instance.baseUrl}${pathUrl}`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Device-Id': deviceId,
            'X-Device-Timestamp': ts,
            'X-Device-Signature': sig
          },
          body: rawBody
        });
      }

      // Invalid signature rejected 401
      const badSigRes = await postSignedDevice('/api/v2/observers/android/events', {
        signalKind: 'NOTIFICATION',
        packageName: 'com.google.android.apps.nbu.paisa.user',
        text: 'Rs. 2500.00 received'
      }, playDevice.id, playSecret, '0'.repeat(64));
      assert.equal(badSigRes.status, 401);

      // Untrusted package (e.g. com.whatsapp) rejected 403
      const badPkgRes = await postSignedDevice('/api/v2/observers/android/events', {
        signalKind: 'NOTIFICATION',
        packageName: 'com.whatsapp',
        title: 'Fake Friend',
        text: `Rs. 2500.00 received Ref: ${ord1.activeAttempt.upiTrRef}`
      });
      assert.equal(badPkgRes.status, 403);

      // Play-safe device trying to emit SMS signal denied 403
      const smsDeniedRes = await postSignedDevice('/api/v2/observers/android/events', {
        signalKind: 'SMS',
        sender: 'HDFCBK',
        text: `Rs. 2500.00 credited Ref ${ord1.activeAttempt.upiTrRef}`
      });
      assert.equal(smsDeniedRes.status, 403);

      // Valid signed GPay notification -> provisional OBSERVED_SUCCESS ONLY (NEVER RECONCILED!)
      const validNotifRes = await postSignedDevice('/api/v2/observers/android/events', {
        signalKind: 'NOTIFICATION',
        packageName: 'com.google.android.apps.nbu.paisa.user',
        title: 'Google Pay',
        text: `Received Rs. 2500.00 Ref: ${ord1.activeAttempt.upiTrRef} UTR 778899001122`,
        clientMessageId: 'notif_gpay_msg_1'
      });
      assert.equal(validNotifRes.status, 200);
      const validNotifJson = await validNotifRes.json();
      assert.equal(validNotifJson.observed, true);
      assert.equal(validNotifJson.outcomeStatus, PaymentStatus.OBSERVED_SUCCESS);

      const ord1Status = await (await fetch(`${instance.baseUrl}/api/v2/payments/orders/${ord1.paymentOrderId}/status`, {
        headers: { 'X-Merchant-Key': apiKey }
      })).json();
      assert.equal(ord1Status.status, PaymentStatus.OBSERVED_SUCCESS);
      assert.equal(ord1Status.settlementState, 'NOT_RECONCILED');

      // Revoking Android device blocks further signed requests with 403!
      const revokeRes = await fetch(`${instance.baseUrl}/api/v2/merchant/observers/android/devices/${playDevice.id}/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
        body: JSON.stringify({ reason: 'Lost phone' })
      });
      assert.equal(revokeRes.status, 200);

      const afterRevokeRes = await postSignedDevice('/api/v2/observers/android/events', {
        signalKind: 'NOTIFICATION',
        packageName: 'com.google.android.apps.nbu.paisa.user',
        text: 'Rs. 100.00 received'
      });
      assert.equal(afterRevokeRes.status, 403);
    } finally {
      await instance.close();
    }
  });

  test('4. Multi-process worker lease recovery: crashed Worker A expired lease is reclaimed by Worker B and delivers signed X-YouPI-Signature once', async () => {
    applyTestEnv();
    const memPool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool: memPool });

    const deliveredEvents = [];
    const webhookSink = http.createServer((req, res) => {
      let raw = '';
      req.on('data', (c) => { raw += c; });
      req.on('end', () => {
        deliveredEvents.push({ headers: req.headers, raw, body: JSON.parse(raw || '{}') });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((resolve) => webhookSink.listen(0, '127.0.0.1', resolve));
    const webhookUrl = `http://127.0.0.1:${webhookSink.address().port}/api/payments/youpi/webhook`;

    let mockCashfreePayments = [
      { cf_payment_id: '519009999', payment_status: 'SUCCESS', payment_amount: 950, payment_currency: 'INR', bank_reference: '778899001122' }
    ];
    const mockFetch = async (url, opts = {}) => {
      const target = String(url);
      const parsedBody = opts.body ? JSON.parse(opts.body) : null;
      if (target.endsWith('/orders') && opts.method === 'POST') {
        return new Response(
          JSON.stringify({ order_id: parsedBody.order_id, payment_session_id: `session_${parsedBody.order_id}`, order_status: 'ACTIVE' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (target.endsWith('/orders/sessions') && opts.method === 'POST') {
        return new Response(
          JSON.stringify({ cf_payment_id: '519009999', payment_method: 'upi', data: { payload: { default: 'upi://pay?pa=cashfree@yesbank&am=950.00&cu=INR' } } }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (target.includes('/payments') && opts.method === 'GET') {
        return new Response(JSON.stringify(mockCashfreePayments), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      throw new Error(`Unexpected fetch URL in worker recovery test: ${target}`);
    };

    const instance = await startHttpApp({
      pgDb,
      enforceProductionSecrets: false,
      startWorkerLoop: false,
      fetchImpl: mockFetch,
      serverOptions: { disableRateLimit: true }
    });

    try {
      const createMerchRes = await (await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        body: JSON.stringify({
          name: 'StayKosh Worker Recovery Hostel',
          webhookUrl,
          receivingAccount: { label: 'Recovery Cashfree', vpa: 'recovery@okicici', payeeName: 'Recovery Hostel' }
        })
      })).json();
      const apiKey = createMerchRes.credential.apiKey || createMerchRes.credential.rawApiKey;
      const merchantId = createMerchRes.merchant.id;
      const raId = createMerchRes.receivingAccount.id;
      const signingTarget = await new PgMerchantRepository(pgDb).getWebhookSigningTarget(merchantId);

      await fetch(`${instance.baseUrl}/api/v2/merchant/receiving-accounts/${raId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey },
        body: JSON.stringify({
          paymentMode: 'CASHFREE_PG',
          providerEnvironment: 'SANDBOX',
          providerCredentials: {
            clientId: 'cf_client_rec',
            clientSecret: CASHFREE_SECRET,
            webhookSecret: CASHFREE_WEBHOOK_SECRET
          }
        })
      });

      const ord = await (await fetch(`${instance.baseUrl}/api/v2/payments/orders`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Merchant-Key': apiKey, 'Idempotency-Key': 'worker-rec-ord-1' },
        body: JSON.stringify({ merchantOrderId: 'SK_WORKER_REC_1', amount: '950.00', receivingAccountId: raId })
      })).json();

      const whRaw = JSON.stringify({
        id: 'cf_evt_worker_rec_1',
        type: 'PAYMENT_SUCCESS_WEBHOOK',
        data: { order: { order_id: ord.paymentOrderId, order_amount: 950 }, payment: mockCashfreePayments[0] }
      });
      const whRes = await fetch(`${instance.baseUrl}/api/v2/providers/cashfree/webhook`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...signCashfreeWebhook(whRaw, CASHFREE_WEBHOOK_SECRET) },
        body: whRaw
      });
      assert.equal(whRes.status, 200);

      // Worker A acquires an already-expiring lease and crashes before delivery or completion
      const jobRepoA = new PgBackgroundJobRepository(pgDb);
      const workerAClaimed = await jobRepoA.claimNextBatch({
        workerId: 'worker-crash-a',
        limit: 10,
        leaseSeconds: -5
      });
      assert.ok(workerAClaimed.length >= 1, 'Worker A must claim pending outbox webhook job');
      assert.equal(deliveredEvents.length, 0, 'Crashed Worker A has not delivered webhook');

      // Separate Worker B instance recovers expired lease and dispatches each webhook strictly once with valid HMAC signature
      const workerB = new DurableOutboxWorker(pgDb, { workerId: 'worker-recovery-b', leaseSeconds: 30 });
      const runSummary = await workerB.runOnce({ sweepTimeouts: false });
      assert.equal(runSummary.reclaimedLeases, workerAClaimed.length, 'Worker B must reclaim every crashed Worker A lease');
      assert.equal(runSummary.completed, workerAClaimed.length);
      assert.equal(deliveredEvents.length, workerAClaimed.length, 'Each queued outbox event delivered strictly once');

      for (const ev of deliveredEvents) {
        const sigCheck = verifyWebhookSignatureV2({
          rawBody: ev.raw,
          signatureHeader: ev.headers['x-youpi-signature'],
          timestampHeader: ev.headers['x-youpi-timestamp'],
          deliveryId: ev.headers['x-youpi-delivery'],
          secret: signingTarget.webhookSecret
        });
        assert.equal(sigCheck.valid, true, 'Recovered webhook must carry a valid X-YouPI-Signature');
      }

      const reconciledEvents = deliveredEvents.filter((e) => e.body.status === PaymentStatus.RECONCILED);
      assert.equal(reconciledEvents.length, 1, 'RECONCILED webhook must be delivered strictly once after crash recovery');
      assert.equal(reconciledEvents[0].body.utr, '778899001122');

      // Re-running Worker B produces zero duplicate deliveries
      const secondSummary = await workerB.runOnce({ sweepTimeouts: false });
      assert.equal(secondSummary.claimed, 0);
      assert.equal(deliveredEvents.length, workerAClaimed.length);
    } finally {
      await instance.close();
      if (typeof webhookSink.closeAllConnections === 'function') webhookSink.closeAllConnections();
      await new Promise((r) => webhookSink.close(r));
    }
  });

  test('5. Initial merchant provisioning persists explicit providerEnvironment (LIVE/SANDBOX) and paymentMode while preserving safe omitted-field defaults and validation', async () => {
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
      // A. Explicit LIVE + DIRECT_UPI persists cleanly on initial merchant creation
      const liveCreateRes = await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        body: JSON.stringify({
          name: 'StayKosh LIVE Hostel',
          receivingAccount: {
            label: 'Primary Rent UPI',
            vpa: 'live.hostel@ybl',
            payeeName: 'Live Hostel',
            paymentMode: 'DIRECT_UPI',
            providerEnvironment: 'LIVE'
          },
          initialCredential: { environment: 'LIVE', scopes: ['payments:read', 'payments:write'] }
        })
      });
      assert.equal(liveCreateRes.status, 201);
      const liveCreateJson = await liveCreateRes.json();
      assert.equal(liveCreateJson.credential.environment, 'LIVE');
      assert.equal(liveCreateJson.receivingAccount.paymentMode, 'DIRECT_UPI');
      assert.equal(liveCreateJson.receivingAccount.providerEnvironment, 'LIVE');

      const liveVerifyAdminRes = await fetch(
        `${instance.baseUrl}/api/v2/admin/merchants/${liveCreateJson.merchant.id}/receiving-accounts/${liveCreateJson.receivingAccount.id}`,
        { headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` } }
      );
      assert.equal(liveVerifyAdminRes.status, 200);
      const liveVerifyAdminJson = await liveVerifyAdminRes.json();
      assert.equal(liveVerifyAdminJson.receivingAccount.providerEnvironment, 'LIVE');
      assert.equal(liveVerifyAdminJson.receivingAccount.paymentMode, 'DIRECT_UPI');

      const liveVerifyMerchRes = await fetch(
        `${instance.baseUrl}/api/v2/merchant/receiving-accounts/${liveCreateJson.receivingAccount.id}`,
        { headers: { 'X-Merchant-Key': liveCreateJson.credential.apiKey } }
      );
      assert.equal(liveVerifyMerchRes.status, 200);
      const liveVerifyMerchJson = await liveVerifyMerchRes.json();
      assert.equal(liveVerifyMerchJson.receivingAccount.providerEnvironment, 'LIVE');
      assert.equal(liveVerifyMerchJson.receivingAccount.merchantId, liveCreateJson.merchant.id);

      // B. Explicit SANDBOX is NOT silently upgraded to LIVE even when credential environment is LIVE
      const sbxCreateRes = await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        body: JSON.stringify({
          name: 'Explicit Sandbox Hostel',
          receivingAccount: {
            label: 'Cashfree Sandbox RA',
            vpa: 'sandbox.cf@okicici',
            payeeName: 'Sandbox CF',
            paymentMode: 'CASHFREE_PG',
            providerEnvironment: 'SANDBOX'
          },
          initialCredential: { environment: 'LIVE' }
        })
      });
      assert.equal(sbxCreateRes.status, 201);
      const sbxCreateJson = await sbxCreateRes.json();
      assert.equal(sbxCreateJson.credential.environment, 'LIVE');
      assert.equal(sbxCreateJson.receivingAccount.paymentMode, 'CASHFREE_PG');
      assert.equal(sbxCreateJson.receivingAccount.providerEnvironment, 'SANDBOX');

      // C. Omitting providerEnvironment and paymentMode preserves safe defaults (SANDBOX + DIRECT_UPI)
      const omitCreateRes = await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        body: JSON.stringify({
          name: 'Omitted Defaults Hostel',
          receivingAccount: {
            label: 'Default VPA',
            vpa: 'defaults@okicici',
            payeeName: 'Default Hostel'
          },
          initialCredential: { environment: 'LIVE' }
        })
      });
      assert.equal(omitCreateRes.status, 201);
      const omitCreateJson = await omitCreateRes.json();
      assert.equal(omitCreateJson.credential.environment, 'LIVE');
      assert.equal(omitCreateJson.receivingAccount.paymentMode, 'DIRECT_UPI');
      assert.equal(omitCreateJson.receivingAccount.providerEnvironment, 'SANDBOX');

      // D. PATCH upgrades SANDBOX -> LIVE cleanly while preserving merchantId and VPA
      const patchRes = await fetch(
        `${instance.baseUrl}/api/v2/admin/merchants/${omitCreateJson.merchant.id}/receiving-accounts/${omitCreateJson.receivingAccount.id}`,
        {
          method: 'PATCH',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          body: JSON.stringify({ providerEnvironment: 'LIVE', paymentMode: 'DIRECT_UPI' })
        }
      );
      assert.equal(patchRes.status, 200);
      const patchJson = await patchRes.json();
      assert.equal(patchJson.receivingAccount.providerEnvironment, 'LIVE');
      assert.equal(patchJson.receivingAccount.paymentMode, 'DIRECT_UPI');
      assert.equal(patchJson.receivingAccount.vpa, 'defaults@okicici');
      assert.equal(patchJson.receivingAccount.merchantId, omitCreateJson.merchant.id);

      // E. Validation rejects invalid/empty providerEnvironment, invalid paymentMode, and unexpected providerConfig/providerCredentials cleanly (HTTP 400)
      for (const badBody of [
        { name: 'Bad Env', receivingAccount: { label: 'Primary', vpa: 'bad1@okicici', providerEnvironment: 'PROD' } },
        { name: 'Empty Env', receivingAccount: { label: 'Primary', vpa: 'bad2@okicici', providerEnvironment: '' } },
        { name: 'Bad Mode', receivingAccount: { label: 'Primary', vpa: 'bad3@okicici', paymentMode: 'AGGREGATOR_X' } },
        {
          name: 'Credential PassThrough Blocked',
          receivingAccount: {
            label: 'Primary',
            vpa: 'bad4@okicici',
            providerCredentials: { clientId: 'cf_id', clientSecret: 'cf_secret_raw' }
          }
        },
        {
          name: 'Config PassThrough Blocked',
          receivingAccount: {
            label: 'Primary',
            vpa: 'bad5@okicici',
            providerConfig: { splitVendorId: 'v1' }
          }
        }
      ]) {
        const badRes = await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          body: JSON.stringify(badBody)
        });
        assert.equal(badRes.status, 400);
        const badJson = await badRes.json();
        assert.equal(badJson.code, 'INVALID_REQUEST');
      }

      // F. Non-admin (merchant API key or unauthenticated) cannot invoke POST /api/v2/admin/merchants
      const unauthAdminRes = await fetch(`${instance.baseUrl}/api/v2/admin/merchants`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Merchant-Key': liveCreateJson.credential.apiKey
        },
        body: JSON.stringify({
          name: 'Unauthorized Merch Attempt',
          receivingAccount: { label: 'Primary', vpa: 'unauth@ybl', paymentMode: 'DIRECT_UPI', providerEnvironment: 'LIVE' }
        })
      });
      assert.equal(unauthAdminRes.status, 401);
    } finally {
      await instance.close();
    }
  });
});
