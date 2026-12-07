/**
 * Phase 2.5 — YouPI-PG V2 Integration Foundation Test Suite
 *
 * Dual-mode:
 * - When `TEST_DATABASE_URL` (or `DATABASE_URL`) is set: runs against real PostgreSQL 17 inside
 *   an isolated temporary schema (`youpi_p25_<hex>`) cleaned up via `DROP SCHEMA ... CASCADE`.
 * - Otherwise: runs against `InMemoryPostgresPool` so offline CI stays fast and deterministic.
 * - When `RATE_LIMIT_REDIS_REST_URL` & `RATE_LIMIT_REDIS_REST_TOKEN` are set: also verifies live
 *   multi-instance Redis REST quota coordination using isolated prefixed keys.
 */
import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';
import '../../../../scripts/test-support.js';
import {
  verifyWebhookSignatureV2,
  RedisRestRateLimitStore,
  getAdminToken,
  getObserverToken
} from '@youpi/common';
import { PgDatabase, runPgMigrations } from '@youpi/db';
import { InMemoryPostgresPool } from '../../../../packages/db/src/__tests__/pg-mock-harness.js';
import { startPgServer } from '../pg-app.js';
import { CheckoutServer } from '../../../checkout-portal/src/server.js';

const LIVE_DSN = process.env.TEST_DATABASE_URL || '';
const LIVE_REDIS_URL = process.env.RATE_LIMIT_REDIS_REST_URL || '';
const LIVE_REDIS_TOKEN = process.env.RATE_LIMIT_REDIS_REST_TOKEN || '';

const ADMIN_TOKEN = process.env.ADMIN_API_TOKEN || getAdminToken();
const OBSERVER_TOKEN = process.env.OBSERVER_API_TOKEN || getObserverToken();
const CRON_SECRET = process.env.CRON_SECRET || 'phase25_synthetic_cron_secret_32chars_min';
process.env.CRON_SECRET = CRON_SECRET;

function rawHttp(baseUrl, reqPath, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(reqPath, baseUrl);
    const hdrs = { ...headers };
    let payloadStr = null;
    if (body !== null && body !== undefined) {
      payloadStr = typeof body === 'string' ? body : JSON.stringify(body);
      if (!hdrs['Content-Type'] && !hdrs['content-type']) {
        hdrs['Content-Type'] = 'application/json';
      }
      hdrs['Content-Length'] = Buffer.byteLength(payloadStr);
    }

    const req = http.request(
      {
        hostname: url.hostname,
        port: url.port,
        path: `${url.pathname}${url.search}`,
        method,
        agent: false,
        headers: hdrs
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed = null;
          try {
            parsed = text ? JSON.parse(text) : null;
          } catch {
            parsed = null;
          }
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text,
            body: parsed
          });
        });
      }
    );
    req.on('error', reject);
    if (payloadStr !== null) req.write(payloadStr);
    req.end();
  });
}

function extractCookiePair(setCookieHeader, name) {
  const list = Array.isArray(setCookieHeader) ? setCookieHeader : setCookieHeader ? [setCookieHeader] : [];
  for (const raw of list) {
    const firstSeg = String(raw).split(';')[0].trim();
    if (firstSeg.startsWith(`${name}=`)) return firstSeg;
  }
  return '';
}

function buildLiveSchemaDsn(baseDsn, schema) {
  const sep = baseDsn.includes('?') ? '&' : '?';
  return `${baseDsn}${sep}options=-c%20search_path%3D${schema}`;
}

describe(`Phase 2.5 — YouPI-PG V2 Integration Foundation (${LIVE_DSN ? 'LIVE POSTGRESQL 17' : 'Offline PG Harness'})`, () => {
  let pgDb;
  let testSchema = '';
  let apiServer;
  let portalHttpServer;
  let apiBaseUrl;
  let portalBaseUrl;

  const webhookDeliveries = [];
  const webhookSecretsByMerchant = new Map();
  const seenWebhookDeliveries = new Set();

  let merchantA;
  let merchantAKey;
  let merchantAWebhookSecret;
  let accountA1;
  let accountA2;

  let merchantB;
  let merchantBKey;

  before(async () => {
    if (LIVE_DSN) {
      testSchema = `youpi_p25_${crypto.randomBytes(4).toString('hex')}`;
      pgDb = new PgDatabase({
        connectionString: buildLiveSchemaDsn(LIVE_DSN, testSchema),
        max: 20,
        acquireTimeoutMs: 15000,
        connectionTimeoutMillis: 15000
      });
      await pgDb.query(`CREATE SCHEMA IF NOT EXISTS ${testSchema}`);
      await runPgMigrations(pgDb);
    } else {
      pgDb = new PgDatabase({ pool: new InMemoryPostgresPool() });
    }

    // Boot CheckoutServer on ephemeral port first? Wait: CheckoutServer needs apiBaseUrl,
    // and Payment API needs checkoutBaseUrl. Boot API first, then start Portal and point
    // `process.env.CHECKOUT_PUBLIC_URL` dynamically (no restart needed).
    apiServer = await startPgServer(0, {
      pgDb,
      startWorkerLoop: false,
      serverOptions: { disableRateLimit: true },
      workerOptions: {
        httpDeliver: async (url, req) => {
          const body = JSON.parse(req.body);
          webhookDeliveries.push({
            url,
            headers: req.headers,
            body,
            rawBody: req.body
          });
          return { status: 200, ok: true };
        }
      }
    });
    apiBaseUrl = `http://127.0.0.1:${apiServer.port}`;

    const portal = new CheckoutServer({ apiBaseUrl });
    await new Promise((resolve) => {
      portalHttpServer = portal.createServer().listen(0, '127.0.0.1', () => {
        portalBaseUrl = `http://127.0.0.1:${portalHttpServer.address().port}`;
        process.env.CHECKOUT_PUBLIC_URL = portalBaseUrl;
        resolve();
      });
    });
  });

  after(async () => {
    delete process.env.CHECKOUT_PUBLIC_URL;
    if (portalHttpServer) {
      if (typeof portalHttpServer.closeIdleConnections === 'function') portalHttpServer.closeIdleConnections();
      if (typeof portalHttpServer.closeAllConnections === 'function') portalHttpServer.closeAllConnections();
      await new Promise((cb) => portalHttpServer.close(cb));
    }
    if (apiServer) await apiServer.close();
    if (pgDb) {
      if (LIVE_DSN && testSchema) {
        await pgDb.query(`DROP SCHEMA IF EXISTS ${testSchema} CASCADE`).catch(() => {});
      }
      await pgDb.close();
    }
  });

  test('1. Admin V2 provisioning creates merchant + primary VPA + scoped key atomically & never leaks secrets', async () => {
    // Unauthorized / merchant token rejected by admin route
    const unauth = await rawHttp(apiBaseUrl, '/api/v2/admin/merchants', {
      method: 'POST',
      body: { name: 'Unauthorized Hostel' }
    });
    assert.equal(unauth.status, 401);

    const createRes = await rawHttp(apiBaseUrl, '/api/v2/admin/merchants', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      body: {
        name: 'StayKosh Boys Hostel Alpha',
        email: 'billing-alpha@staykosh.test',
        webhookUrl: 'https://hooks.staykosh.test/api/youpi',
        defaultExpirySeconds: 300,
        metadata: { branding: { appName: 'StayKosh Pay', primaryColor: '#1246b5' } },
        primaryReceivingAccount: {
          label: 'Block A Collection',
          vpa: 'blocka.staykosh@icici',
          payeeName: 'StayKosh Block A'
        },
        initialCredential: { environment: 'LIVE', scopes: ['payments:read', 'payments:write'] }
      }
    });

    assert.equal(createRes.status, 201);
    assert.ok(createRes.body.merchant?.id?.startsWith('merch_'));
    assert.equal(createRes.body.merchant.hasWebhookSecret, true);
    assert.ok(createRes.body.webhookSecret?.startsWith('whsec_'));
    assert.ok(createRes.body.credential?.apiKey?.startsWith('yp_live_'));
    assert.equal(createRes.body.credential?.keyHash, undefined);
    assert.equal(createRes.body.receivingAccount?.isPrimary, true);

    merchantA = createRes.body.merchant;
    merchantAWebhookSecret = createRes.body.webhookSecret;
    webhookSecretsByMerchant.set(merchantA.id, merchantAWebhookSecret);
    merchantAKey = createRes.body.credential.apiKey;
    accountA1 = createRes.body.receivingAccount;

    // Subsequent GET / list must NOT return webhookSecret or encrypted blob
    const getRes = await rawHttp(apiBaseUrl, `/api/v2/admin/merchants/${merchantA.id}`, {
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` }
    });
    assert.equal(getRes.status, 200);
    assert.equal(getRes.body.merchant.webhookSecret, undefined);
    assert.equal(getRes.body.merchant.webhook_secret_encrypted, undefined);
    assert.equal(getRes.body.merchant.hasWebhookSecret, true);

    const listRes = await rawHttp(apiBaseUrl, '/api/v2/admin/merchants', {
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` }
    });
    assert.equal(listRes.status, 200);
    assert.ok(listRes.body.merchants.some((m) => m.id === merchantA.id));
    for (const m of listRes.body.merchants) {
      assert.equal(m.webhookSecret, undefined);
      assert.equal(m.webhook_secret_encrypted, undefined);
    }

    // Create second tenant Merchant B for isolation tests
    const createB = await rawHttp(apiBaseUrl, '/api/v2/admin/merchants', {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      body: {
        name: 'StayKosh Girls Hostel Beta',
        webhookUrl: 'https://hooks.staykosh.test/api/youpi-beta',
        primaryReceivingAccount: {
          label: 'Beta Main',
          vpa: 'beta.staykosh@hdfcbank',
          payeeName: 'StayKosh Beta'
        }
      }
    });
    assert.equal(createB.status, 201);
    merchantB = createB.body.merchant;
    merchantBKey = createB.body.credential.apiKey;
    webhookSecretsByMerchant.set(merchantB.id, createB.body.webhookSecret);

    // Merchant API key cannot access admin provisioning endpoints
    const merchAsAdmin = await rawHttp(apiBaseUrl, '/api/v2/admin/merchants', {
      headers: { Authorization: `Bearer ${merchantAKey}` }
    });
    assert.equal(merchAsAdmin.status, 401);
  });

  test('2. Receiving accounts: multi-VPA routing, duplicate/invalid guards, set-primary, deactivate preserves history', async () => {
    // Reject invalid VPA
    const invalidVpa = await rawHttp(apiBaseUrl, `/api/v2/admin/merchants/${merchantA.id}/receiving-accounts`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      body: { label: 'Invalid', vpa: 'not_a_vpa', payeeName: 'Bad' }
    });
    assert.equal(invalidVpa.status, 400);

    // Reject duplicate VPA for same merchant (case-insensitive)
    const dupVpa = await rawHttp(apiBaseUrl, `/api/v2/admin/merchants/${merchantA.id}/receiving-accounts`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      body: { label: 'Duplicate Block A', vpa: 'BlockA.StayKosh@ICICI', payeeName: 'Dup' }
    });
    assert.equal(dupVpa.status, 409);
    assert.equal(dupVpa.body.code, 'DUPLICATE_RECEIVING_ACCOUNT_VPA');

    // Add secondary account via merchant self-service endpoint
    const addA2 = await rawHttp(apiBaseUrl, '/api/v2/merchant/receiving-accounts', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey },
      body: {
        label: 'Block B Collection',
        vpa: 'blockb.staykosh@sbi',
        payeeName: 'StayKosh Block B',
        isPrimary: false
      }
    });
    assert.equal(addA2.status, 201);
    accountA2 = addA2.body.receivingAccount;
    assert.equal(accountA2.isPrimary, false);

    // Explicitly route an order to accountA2
    const ordExplicit = await rawHttp(apiBaseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_route_a2' },
      body: { merchantOrderId: 'SK_ROUTE_A2_001', amount: '2500.00', receivingAccountId: accountA2.id }
    });
    assert.equal(ordExplicit.status, 201);
    assert.ok(ordExplicit.body.upiUri.includes('blockb.staykosh%40sbi'));

    // Promote A2 to primary & confirm A1 demotes
    const prom = await rawHttp(apiBaseUrl, `/api/v2/merchant/receiving-accounts/${accountA2.id}/set-primary`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey }
    });
    assert.equal(prom.status, 200);
    assert.equal(prom.body.receivingAccount.isPrimary, true);

    const listAccs = await rawHttp(apiBaseUrl, '/api/v2/merchant/receiving-accounts', {
      headers: { 'X-Merchant-Key': merchantAKey }
    });
    assert.equal(listAccs.status, 200);
    const a1Now = listAccs.body.receivingAccounts.find((r) => r.id === accountA1.id);
    const a2Now = listAccs.body.receivingAccounts.find((r) => r.id === accountA2.id);
    assert.equal(a1Now.isPrimary, false);
    assert.equal(a2Now.isPrimary, true);

    // Deactivate A1; historical/new check: A1 rejected for new orders while A1 row remains intact
    const deact = await rawHttp(apiBaseUrl, `/api/v2/merchant/receiving-accounts/${accountA1.id}/deactivate`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey }
    });
    assert.equal(deact.status, 200);
    assert.equal(deact.body.receivingAccount.isActive, false);

    const inactiveOrder = await rawHttp(apiBaseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_inactive_ra' },
      body: { merchantOrderId: 'SK_INACTIVE_RA', amount: '100.00', receivingAccountId: accountA1.id }
    });
    assert.equal(inactiveOrder.status, 400);
    assert.equal(inactiveOrder.body.code, 'NO_RECEIVING_ACCOUNT');

    // Reactivate A1 and restore as primary cleanly
    const reactA1 = await rawHttp(apiBaseUrl, `/api/v2/admin/merchants/${merchantA.id}/receiving-accounts/${accountA1.id}/set-primary`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      body: { activate: true }
    });
    assert.equal(reactA1.status, 200);
    assert.equal(reactA1.body.receivingAccount.isActive, true);
    assert.equal(reactA1.body.receivingAccount.isPrimary, true);
  });

  test('3. Cross-tenant isolation, webhook secret rejection as API key & read-only scope check', async () => {
    // Merchant B with forged X-Merchant-Id header
    const forgedHdr = await rawHttp(apiBaseUrl, '/api/v2/merchant/me', {
      headers: { 'X-Merchant-Key': merchantBKey, 'X-Merchant-Id': merchantA.id }
    });
    assert.equal(forgedHdr.status, 403);
    assert.equal(forgedHdr.body.code, 'MERCHANT_TENANT_MISMATCH');

    // Merchant B tries reading/updating Merchant A receiving account directly
    const crossGet = await rawHttp(apiBaseUrl, `/api/v2/merchant/receiving-accounts/${accountA1.id}`, {
      headers: { 'X-Merchant-Key': merchantBKey }
    });
    assert.equal(crossGet.status, 404);

    const crossPatch = await rawHttp(apiBaseUrl, `/api/v2/merchant/receiving-accounts/${accountA1.id}`, {
      method: 'PATCH',
      headers: { 'X-Merchant-Key': merchantBKey },
      body: { label: 'Hijacked' }
    });
    assert.equal(crossPatch.status, 404);

    const crossCreate = await rawHttp(apiBaseUrl, '/api/v2/merchant/receiving-accounts', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantBKey },
      body: { merchantId: merchantA.id, label: 'Evil', vpa: 'evil@icici', payeeName: 'Evil' }
    });
    assert.equal(crossCreate.status, 403);

    // Webhook secret rejected as API key
    const whAsKey = await rawHttp(apiBaseUrl, '/api/v2/merchant/me', {
      headers: { 'X-Merchant-Key': merchantAWebhookSecret }
    });
    assert.equal(whAsKey.status, 401);

    // Read-only credential cannot mutate merchant receiving accounts
    const roIssue = await rawHttp(apiBaseUrl, `/api/v2/admin/merchants/${merchantA.id}/credentials`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      body: { environment: 'LIVE', scopes: ['payments:read'] }
    });
    assert.equal(roIssue.status, 201);

    const roRead = await rawHttp(apiBaseUrl, '/api/v2/merchant/me', {
      headers: { 'X-Merchant-Key': roIssue.body.apiKey }
    });
    assert.equal(roRead.status, 200);

    const roWrite = await rawHttp(apiBaseUrl, '/api/v2/merchant/receiving-accounts', {
      method: 'POST',
      headers: { 'X-Merchant-Key': roIssue.body.apiKey },
      body: { label: 'RO Blocked', vpa: 'ro@icici', payeeName: 'RO' }
    });
    assert.equal(roWrite.status, 403);
    assert.equal(roWrite.body.code, 'INSUFFICIENT_SCOPE');

    // Revoke read-only key and verify immediate 401
    const revRo = await rawHttp(
      apiBaseUrl,
      `/api/v2/admin/merchants/${merchantA.id}/credentials/${roIssue.body.credentialId}/revoke`,
      { method: 'POST', headers: { Authorization: `Bearer ${ADMIN_TOKEN}` } }
    );
    assert.equal(revRo.status, 200);
    assert.equal(revRo.body.credential.status, 'REVOKED');

    const afterRev = await rawHttp(apiBaseUrl, '/api/v2/merchant/me', {
      headers: { 'X-Merchant-Key': roIssue.body.apiKey }
    });
    assert.equal(afterRev.status, 401);
  });

  test('4. API key rotation, webhook secret rotation & merchant suspend/reactivate enforcement', async () => {
    const credsList = await rawHttp(apiBaseUrl, `/api/v2/admin/merchants/${merchantA.id}/credentials`, {
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` }
    });
    assert.equal(credsList.status, 200);
    for (const c of credsList.body.credentials) {
      assert.equal(c.keyHash, undefined);
      assert.equal(c.key_hash, undefined);
    }
    const activeCred = credsList.body.credentials.find((c) => c.status === 'ACTIVE');
    assert.ok(activeCred);

    // Rotate API key -> old fails immediately, new succeeds
    const oldKey = merchantAKey;
    const rotatedCred = await rawHttp(
      apiBaseUrl,
      `/api/v2/admin/merchants/${merchantA.id}/credentials/${activeCred.credentialId}/rotate`,
      { method: 'POST', headers: { Authorization: `Bearer ${ADMIN_TOKEN}` } }
    );
    assert.equal(rotatedCred.status, 201);
    assert.ok(rotatedCred.body.apiKey.startsWith('yp_live_'));
    assert.equal(rotatedCred.body.previousRevoked, true);
    merchantAKey = rotatedCred.body.apiKey;

    const oldAuthAttempt = await rawHttp(apiBaseUrl, '/api/v2/merchant/me', {
      headers: { 'X-Merchant-Key': oldKey }
    });
    assert.equal(oldAuthAttempt.status, 401);

    const newAuthAttempt = await rawHttp(apiBaseUrl, '/api/v2/merchant/me', {
      headers: { 'X-Merchant-Key': merchantAKey }
    });
    assert.equal(newAuthAttempt.status, 200);

    // Suspend merchant -> active key blocked immediately
    const susp = await rawHttp(apiBaseUrl, `/api/v2/admin/merchants/${merchantA.id}/suspend`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      body: { reason: 'Compliance pause check' }
    });
    assert.equal(susp.status, 200);
    assert.equal(susp.body.merchant.status, 'SUSPENDED');

    const suspendedOrderTry = await rawHttp(apiBaseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_susp_block' },
      body: { merchantOrderId: 'SK_SUSP_001', amount: '500.00' }
    });
    assert.equal(suspendedOrderTry.status, 401);

    // Reactivate merchant
    const react = await rawHttp(apiBaseUrl, `/api/v2/admin/merchants/${merchantA.id}/reactivate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` }
    });
    assert.equal(react.status, 200);
    assert.equal(react.body.merchant.status, 'ACTIVE');

    // Rotate webhook secret -> returned once, never on GET
    const oldWhSecret = merchantAWebhookSecret;
    const rotWh = await rawHttp(apiBaseUrl, `/api/v2/admin/merchants/${merchantA.id}/webhook-secret/rotate`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` }
    });
    assert.equal(rotWh.status, 200);
    assert.ok(rotWh.body.webhookSecret.startsWith('whsec_'));
    assert.notEqual(rotWh.body.webhookSecret, oldWhSecret);
    merchantAWebhookSecret = rotWh.body.webhookSecret;
    webhookSecretsByMerchant.set(merchantA.id, merchantAWebhookSecret);
  });

  test('5. V2 order responses + CheckoutServer portal rendering + HttpOnly cookie + zero leaks', async () => {
    // 5a. Disabled hosted checkout omits checkoutUrl (null)
    const prevHostedFlag = process.env.HOSTED_CHECKOUT_ENABLED;
    process.env.HOSTED_CHECKOUT_ENABLED = 'false';
    try {
      const noUrlRes = await rawHttp(apiBaseUrl, '/api/v2/payments/orders', {
        method: 'POST',
        headers: { 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_no_hosted_url' },
        body: { merchantOrderId: 'SK_NO_URL_001', amount: '1200.00', clientChannel: 'MOBILE' }
      });
      assert.equal(noUrlRes.status, 201);
      assert.equal(noUrlRes.body.checkoutUrl, null);
      assert.ok(noUrlRes.body.attemptId);
      assert.ok(noUrlRes.body.upiUri.startsWith('upi://pay?'));
    } finally {
      if (prevHostedFlag === undefined) delete process.env.HOSTED_CHECKOUT_ENABLED;
      else process.env.HOSTED_CHECKOUT_ENABLED = prevHostedFlag;
    }

    // 5b. Enabled hosted checkout exposes checkoutUrl without statusToken leakage
    const ordRes = await rawHttp(apiBaseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_portal_v2_1' },
      body: {
        merchantOrderId: 'SK_PORTAL_001',
        amount: '4500.00',
        clientChannel: 'WEB',
        returnUrl: 'https://staykosh.test/payments/complete',
        customer: {
          studentId: 'stu_portal_1',
          email: 'hidden.pii@staykosh.test',
          phoneNumber: '9999988888'
        },
        metadata: { internalRoomSlot: 'A-104-SECRET' }
      }
    });
    assert.equal(ordRes.status, 201);
    const ordId = ordRes.body.paymentOrderId;
    assert.equal(ordRes.body.attemptId, ordRes.body.activeAttempt.attemptId);
    assert.equal(ordRes.body.upiUri, ordRes.body.activeAttempt.upiUri);
    assert.equal(ordRes.body.checkoutUrl, `${portalBaseUrl}/checkout/${ordId}`);
    assert.equal(ordRes.body.checkoutUrl.includes('sttok_'), false);
    assert.equal(ordRes.body.isUncertain, false);
    assert.equal(ordRes.body.awaitingReconciliation, false);
    assert.ok(ordRes.body.expiresAt);

    // Status by merchantOrderId includes all fields too
    const byMerchOrder = await rawHttp(
      apiBaseUrl,
      `/api/v2/payments/orders/by-merchant-order/SK_PORTAL_001/status`,
      { headers: { 'X-Merchant-Key': merchantAKey } }
    );
    assert.equal(byMerchOrder.status, 200);
    assert.equal(byMerchOrder.body.paymentOrderId, ordId);
    assert.equal(byMerchOrder.body.checkoutUrl, `${portalBaseUrl}/checkout/${ordId}`);

    // Direct unauthenticated /api/v2/checkout/:id/state must fail closed 401
    const unauthState = await rawHttp(portalBaseUrl, `/api/v2/checkout/${ordId}/state`);
    assert.equal(unauthState.status, 401);

    // URL query token must be rejected 400
    const urlLeak = await rawHttp(
      portalBaseUrl,
      `/api/v2/checkout/${ordId}/state?statusToken=${ordRes.body.statusToken}`
    );
    assert.equal(urlLeak.status, 400);
    assert.equal(urlLeak.body.code, 'STATUS_TOKEN_IN_URL_FORBIDDEN');

    // Open Checkout Portal SSR page: renders HTML, sets HttpOnly cookie, zero secret/PII leakage
    const pageRes = await rawHttp(portalBaseUrl, `/checkout/${ordId}`);
    assert.equal(pageRes.status, 200);
    assert.ok(pageRes.text.includes('StayKosh Pay'));
    assert.ok(pageRes.text.includes('4500.00'));
    assert.equal(pageRes.text.includes('whsec_'), false);
    assert.equal(pageRes.text.includes('yp_live_'), false);
    assert.equal(pageRes.text.includes('hidden.pii@staykosh.test'), false);
    assert.equal(pageRes.text.includes('9999988888'), false);
    assert.equal(pageRes.text.includes('A-104-SECRET'), false);
    assert.equal(pageRes.text.includes('sttok_'), false);

    const setCookieHeader = pageRes.headers['set-cookie'];
    const cookiePair = extractCookiePair(setCookieHeader, 'ypg_checkout');
    assert.ok(cookiePair.startsWith('ypg_checkout=sttok_'));
    const rawCookieLine = Array.isArray(setCookieHeader) ? setCookieHeader.join(';') : String(setCookieHeader || '');
    assert.ok(/HttpOnly/i.test(rawCookieLine));

    // Unknown V2 order returns 404 from portal
    const missingPage = await rawHttp(portalBaseUrl, '/checkout/ord_does_not_exist_123');
    assert.equal(missingPage.status, 404);

    // QR SVG succeeds while PENDING
    const qrOpen = await rawHttp(portalBaseUrl, `/checkout/${ordId}/qr.svg`, {
      headers: { Cookie: cookiePair }
    });
    assert.equal(qrOpen.status, 200);
    assert.ok(qrOpen.headers['content-type'].includes('image/svg+xml'));
    assert.ok(qrOpen.text.includes('<svg'));

    // Browser polling through Portal /api proxy using HttpOnly cookie
    const proxyState = await rawHttp(portalBaseUrl, `/api/v2/checkout/${ordId}/state`, {
      headers: { Cookie: cookiePair }
    });
    assert.equal(proxyState.status, 200);
    assert.equal(proxyState.body.gatewayApiVersion, 'v2');
    assert.equal(proxyState.body.status, 'PENDING');
    assert.equal(proxyState.body.canClickPaymentDone, true);
    assert.ok(proxyState.body.upiUri.startsWith('upi://pay?'));
    assert.equal(proxyState.body.statusToken, undefined);
    assert.equal(proxyState.body.metadata, undefined);
    assert.equal(proxyState.body.version, undefined);
    assert.equal(proxyState.body.reconciledBy, undefined);

    // Customer submits payment via checkout portal bridge -> moves PENDING -> PROCESSING + reservationHeld
    const custSub = await rawHttp(portalBaseUrl, `/api/v2/checkout/${ordId}/customer-submitted`, {
      method: 'POST',
      headers: { Cookie: cookiePair },
      body: {}
    });
    assert.equal(custSub.status, 200);
    assert.equal(custSub.body.status, 'PROCESSING');
    assert.equal(custSub.body.reservationHeld, true);
    assert.equal(custSub.body.isUncertain, true);
    assert.equal(custSub.body.awaitingReconciliation, true);
    assert.equal(custSub.body.upiUri, null); // Non-payable UPI URI redacted
    assert.equal(custSub.body.canRetry, false);
    assert.equal(custSub.body.canCancel, false);

    // QR SVG blocked cleanly while PROCESSING
    const qrProc = await rawHttp(portalBaseUrl, `/checkout/${ordId}/qr.svg`, {
      headers: { Cookie: cookiePair }
    });
    assert.equal(qrProc.status, 409);

    // Retry blocked while uncertain PROCESSING
    const blockedRetry = await rawHttp(portalBaseUrl, `/api/v2/checkout/${ordId}/retry`, {
      method: 'POST',
      headers: { Cookie: cookiePair },
      body: {}
    });
    assert.equal(blockedRetry.status, 409);

    // Even if admin fails ordId later, retry stays permanently blocked because Attempt #1 was customer-submitted
    const adminFailSubmitted = await rawHttp(apiBaseUrl, `/api/v2/payments/orders/${ordId}/fail`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      body: {
        merchantId: merchantA.id,
        notes: 'Confirmed PSP timeout from NPCI trace log after customer submission',
        evidence: { pspStatus: 'TIMEOUT', checkedAt: new Date().toISOString() }
      }
    });
    assert.equal(adminFailSubmitted.status, 200);
    assert.equal(adminFailSubmitted.body.status, 'FAILED');
    assert.equal(adminFailSubmitted.body.canRetry, false);

    // Retryable order (failed BEFORE customer-submitted) retries via /api/v2/checkout/:id/retry -> Attempt #2
    const retryableOrd = await rawHttp(apiBaseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_portal_retry_1' },
      body: { merchantOrderId: 'SK_PORTAL_RETRY_001', amount: '1600.00', clientChannel: 'WEB' }
    });
    assert.equal(retryableOrd.status, 201);
    const retryOrdId = retryableOrd.body.paymentOrderId;
    const retryPage = await rawHttp(portalBaseUrl, `/checkout/${retryOrdId}`);
    assert.equal(retryPage.status, 200);
    const retryCookie = extractCookiePair(retryPage.headers['set-cookie'], 'ypg_checkout');
    assert.ok(retryCookie.startsWith('ypg_checkout=sttok_'));

    const openFail = await rawHttp(apiBaseUrl, `/api/v2/payments/orders/${retryOrdId}/fail`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey },
      body: { reason: 'BANK_INTENT_UNAVAILABLE' }
    });
    assert.equal(openFail.status, 200);
    assert.equal(openFail.body.status, 'FAILED');
    assert.equal(openFail.body.canRetry, true);

    const retryCheckout = await rawHttp(portalBaseUrl, `/api/v2/checkout/${retryOrdId}/retry`, {
      method: 'POST',
      headers: { Cookie: retryCookie },
      body: {}
    });
    assert.equal(retryCheckout.status, 201);
    assert.equal(retryCheckout.body.status, 'PENDING');
    assert.equal(retryCheckout.body.attemptNumber, 2);
    assert.ok(retryCheckout.body.attemptId && retryCheckout.body.attemptId !== retryableOrd.body.attemptId);
    assert.ok(retryCheckout.body.upiUri.startsWith('upi://pay?'));

    // Cancel from portal endpoint moves PENDING -> CANCELLED
    const cancelCheckout = await rawHttp(portalBaseUrl, `/api/v2/checkout/${retryOrdId}/cancel`, {
      method: 'POST',
      headers: { Cookie: retryCookie },
      body: { reason: 'STUDENT_BACKED_OUT' }
    });
    assert.equal(cancelCheckout.status, 200);
    assert.equal(cancelCheckout.body.status, 'CANCELLED');
    assert.equal(cancelCheckout.body.upiUri, null);
  });

  test('6. Webhook V2 schema, X-YouPI-Merchant-Id lookup, HMAC tamper/replay guards & OBSERVED_SUCCESS vs RECONCILED', async () => {
    const startCount = webhookDeliveries.length;
    const ordRes = await rawHttp(apiBaseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_whk_v2_1' },
      body: { merchantOrderId: 'SK_WHK_001', amount: '7800.00' }
    });
    assert.equal(ordRes.status, 201);
    const { paymentOrderId, activeAttempt } = ordRes.body;

    // Observer marks OBSERVED_SUCCESS (NOT bank settlement!)
    const obsRes = await rawHttp(apiBaseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${OBSERVER_TOKEN}` },
      body: {
        merchantId: merchantA.id,
        source: 'GMAIL',
        externalEventId: `gmail_p25_${Date.now()}`,
        receivingAccountId: accountA1.id,
        amountPaise: '780000',
        upiTrRef: activeAttempt.upiTrRef,
        utr: '423456789012'
      }
    });
    assert.equal(obsRes.status, 200);
    assert.equal(obsRes.body.outcomeStatus, 'OBSERVED_SUCCESS');

    // Reconciler settles -> RECONCILED
    const recRes = await rawHttp(apiBaseUrl, `/api/v2/payments/orders/${paymentOrderId}/reconcile`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
      body: {
        merchantId: merchantA.id,
        utr: '423456789012',
        sourceType: 'BANK_STATEMENT',
        notes: 'Matched against HDFC bank statement row #44'
      }
    });
    assert.equal(recRes.status, 200);
    assert.equal(recRes.body.status, 'RECONCILED');
    assert.equal(recRes.body.settlementState, 'RECONCILED');
    assert.equal(recRes.body.reservationHeld, false);

    // Drain via CRON_SECRET
    const drainRes = await rawHttp(apiBaseUrl, '/api/v2/jobs/drain', {
      method: 'POST',
      headers: { Authorization: `Bearer ${CRON_SECRET}` }
    });
    assert.equal(drainRes.status, 200);
    assert.ok(drainRes.body.completed >= 3);

    const orderEvents = webhookDeliveries
      .slice(startCount)
      .filter((d) => d.body.paymentOrderId === paymentOrderId);
    assert.ok(orderEvents.some((d) => d.body.event === 'PAYMENT.OBSERVED_SUCCESS'));
    assert.ok(orderEvents.some((d) => d.body.event === 'PAYMENT.RECONCILED'));

    const obsWh = orderEvents.find((d) => d.body.event === 'PAYMENT.OBSERVED_SUCCESS');
    const recWh = orderEvents.find((d) => d.body.event === 'PAYMENT.RECONCILED');

    // Validate full V2 schema + headers + signature against rotated merchantAWebhookSecret
    for (const wh of [obsWh, recWh]) {
      assert.equal(wh.headers['X-YouPI-Merchant-Id'], merchantA.id);
      assert.equal(wh.headers['X-YouPI-Delivery'], wh.body.deliveryId);
      assert.equal(wh.body.eventVersion, '2.0');
      assert.ok(wh.body.eventId?.startsWith('evt_'));
      assert.equal(wh.body.merchantId, merchantA.id);
      assert.equal(wh.body.attemptId, activeAttempt.attemptId);
      assert.equal(wh.body.utr, '423456789012');
      assert.equal(wh.body.amount, '7800.00');
      assert.equal(wh.body.amountPaise, '780000');

      const lookedUpSecret = webhookSecretsByMerchant.get(wh.headers['X-YouPI-Merchant-Id']);
      const sigOk = verifyWebhookSignatureV2({
        rawBody: wh.rawBody,
        signatureHeader: wh.headers['X-YouPI-Signature'],
        timestampHeader: wh.headers['X-YouPI-Timestamp'],
        deliveryId: wh.headers['X-YouPI-Delivery'],
        secret: lookedUpSecret,
        seenDeliveryIds: seenWebhookDeliveries
      });
      assert.equal(sigOk.valid, true);
    }

    assert.equal(obsWh.body.settlementState, 'NOT_RECONCILED');
    assert.equal(obsWh.body.reservationHeld, true);
    assert.equal(obsWh.body.settledAt, null);

    assert.equal(recWh.body.settlementState, 'RECONCILED');
    assert.equal(recWh.body.reservationHeld, false);
    assert.ok(recWh.body.settledAt);

    // Negative security checks: tamper, wrong secret, stale timestamp, replay
    const tampered = verifyWebhookSignatureV2({
      rawBody: recWh.rawBody.replace('7800.00', '99999.00'),
      signatureHeader: recWh.headers['X-YouPI-Signature'],
      timestampHeader: recWh.headers['X-YouPI-Timestamp'],
      secret: merchantAWebhookSecret
    });
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, 'INVALID_HMAC_SIGNATURE');

    const stale = verifyWebhookSignatureV2({
      rawBody: recWh.rawBody,
      signatureHeader: recWh.headers['X-YouPI-Signature'],
      timestampHeader: recWh.headers['X-YouPI-Timestamp'],
      secret: merchantAWebhookSecret,
      nowSeconds: Number(recWh.headers['X-YouPI-Timestamp']) + 900
    });
    assert.equal(stale.valid, false);
    assert.equal(stale.reason, 'TIMESTAMP_OUT_OF_TOLERANCE');

    const replay = verifyWebhookSignatureV2({
      rawBody: recWh.rawBody,
      signatureHeader: recWh.headers['X-YouPI-Signature'],
      timestampHeader: recWh.headers['X-YouPI-Timestamp'],
      deliveryId: recWh.headers['X-YouPI-Delivery'],
      secret: merchantAWebhookSecret,
      seenDeliveryIds: seenWebhookDeliveries
    });
    assert.equal(replay.valid, false);
    assert.equal(replay.reason, 'DUPLICATE_DELIVERY_REPLAY');

    // Non-reconciler role blocked from observer/reconcile/fail-uncertain actions
    const merchantTriesReconcile = await rawHttp(
      apiBaseUrl,
      `/api/v2/payments/orders/${paymentOrderId}/reconcile`,
      {
        method: 'POST',
        headers: { 'X-Merchant-Key': merchantAKey },
        body: { utr: '999888777666' }
      }
    );
    assert.equal(merchantTriesReconcile.status, 401);

    const observerTriesReconcile = await rawHttp(
      apiBaseUrl,
      `/api/v2/payments/orders/${paymentOrderId}/reconcile`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${OBSERVER_TOKEN}` },
        body: { merchantId: merchantA.id, utr: '999888777666' }
      }
    );
    assert.equal(observerTriesReconcile.status, 403);
    assert.equal(observerTriesReconcile.body.code, 'OBSERVER_FORBIDDEN_TO_RECONCILE');
  });

  test('7. Expiry sweeps (PENDING->EXPIRED, PROCESSING->PENDING_VERIFICATION), late credit->MANUAL_REVIEW & blocks', async () => {
    const startCount = webhookDeliveries.length;

    // Order 1: Pending -> expires past window
    const ordPending = await rawHttp(apiBaseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_exp_pending' },
      body: { merchantOrderId: 'SK_EXP_PEND_1', amount: '1900.00', expiresInSeconds: 30 }
    });
    assert.equal(ordPending.status, 201);

    // Order 2: Processing -> moves to PENDING_VERIFICATION with reservationHeld = true
    const ordProc = await rawHttp(apiBaseUrl, '/api/v2/payments/orders', {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey, 'Idempotency-Key': 'idem_exp_proc' },
      body: { merchantOrderId: 'SK_EXP_PROC_1', amount: '2100.00', expiresInSeconds: 30 }
    });
    assert.equal(ordProc.status, 201);

    await rawHttp(apiBaseUrl, `/api/v2/payments/orders/${ordProc.body.paymentOrderId}/customer-submitted`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey },
      body: {}
    });

    // Fast-forward expires_at in DB cleanly for test determinism
    const pastIso = new Date(Date.now() - 120_000).toISOString();
    await pgDb.query(
      `UPDATE payment_orders SET expires_at = $1 WHERE id = $2`,
      [pastIso, ordPending.body.paymentOrderId]
    );
    await pgDb.query(
      `UPDATE payment_orders SET expires_at = $1 WHERE id = $2`,
      [pastIso, ordProc.body.paymentOrderId]
    );

    const drainSweep = await rawHttp(apiBaseUrl, '/api/v2/jobs/drain', {
      method: 'POST',
      headers: { Authorization: `Bearer ${CRON_SECRET}` }
    });
    assert.equal(drainSweep.status, 200);
    assert.ok(drainSweep.body.sweptExpiredCount >= 2);

    const stPend = await rawHttp(apiBaseUrl, `/api/v2/payments/orders/${ordPending.body.paymentOrderId}/status`, {
      headers: { 'X-Merchant-Key': merchantAKey }
    });
    assert.equal(stPend.body.status, 'EXPIRED');
    assert.equal(stPend.body.reservationHeld, false);
    assert.equal(stPend.body.canRetry, false);

    const stProc = await rawHttp(apiBaseUrl, `/api/v2/payments/orders/${ordProc.body.paymentOrderId}/status`, {
      headers: { 'X-Merchant-Key': merchantAKey }
    });
    assert.equal(stProc.body.status, 'PENDING_VERIFICATION');
    assert.equal(stProc.body.reservationHeld, true);
    assert.equal(stProc.body.isUncertain, true);

    // Merchant cannot retry EXPIRED order OR fail uncertain PENDING_VERIFICATION order
    const retryExpired = await rawHttp(apiBaseUrl, `/api/v2/payments/orders/${ordPending.body.paymentOrderId}/retry`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': merchantAKey },
      body: {}
    });
    assert.equal(retryExpired.status, 409);

    const merchFailUncertain = await rawHttp(
      apiBaseUrl,
      `/api/v2/payments/orders/${ordProc.body.paymentOrderId}/fail`,
      {
        method: 'POST',
        headers: { 'X-Merchant-Key': merchantAKey },
        body: { reason: 'Client wants to fail uncertain' }
      }
    );
    assert.equal(merchFailUncertain.status, 409);

    // Late observer credit arrives on EXPIRED order -> escalates to MANUAL_REVIEW, then RECONCILED
    const lateObs = await rawHttp(apiBaseUrl, '/api/v2/observers/events', {
      method: 'POST',
      headers: { Authorization: `Bearer ${OBSERVER_TOKEN}` },
      body: {
        merchantId: merchantA.id,
        source: 'SMS_GATEWAY',
        externalEventId: `sms_late_exp_${Date.now()}`,
        receivingAccountId: accountA1.id,
        amountPaise: '190000',
        upiTrRef: ordPending.body.activeAttempt.upiTrRef,
        utr: '523456789099'
      }
    });
    assert.equal(lateObs.status, 200);
    assert.equal(lateObs.body.latePaymentEscalated, true);
    assert.equal(lateObs.body.outcomeStatus, 'MANUAL_REVIEW');

    const settleLate = await rawHttp(
      apiBaseUrl,
      `/api/v2/payments/orders/${ordPending.body.paymentOrderId}/reconcile`,
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${ADMIN_TOKEN}` },
        body: {
          merchantId: merchantA.id,
          utr: '523456789099',
          sourceType: 'BANK_STATEMENT',
          notes: 'Late credit settled on bank statement reconciliation'
        }
      }
    );
    assert.equal(settleLate.status, 200);
    assert.equal(settleLate.body.status, 'RECONCILED');

    await rawHttp(apiBaseUrl, '/api/v2/jobs/drain', {
      method: 'POST',
      headers: { Authorization: `Bearer ${CRON_SECRET}` }
    });
    const sweepEvents = webhookDeliveries.slice(startCount);
    assert.ok(sweepEvents.some((d) => d.body.paymentOrderId === ordPending.body.paymentOrderId && d.body.event === 'PAYMENT.EXPIRED'));
    assert.ok(sweepEvents.some((d) => d.body.paymentOrderId === ordPending.body.paymentOrderId && d.body.event === 'PAYMENT.MANUAL_REVIEW'));
    assert.ok(sweepEvents.some((d) => d.body.paymentOrderId === ordPending.body.paymentOrderId && d.body.event === 'PAYMENT.RECONCILED'));
    assert.ok(sweepEvents.some((d) => d.body.paymentOrderId === ordProc.body.paymentOrderId && d.body.event === 'PAYMENT.PENDING_VERIFICATION'));
  });
});

describe('Phase 2.5 — Live Upstash Redis REST Distributed Quota Check', { skip: !(LIVE_REDIS_URL && LIVE_REDIS_TOKEN) }, () => {
  const runPrefix = `youpi:rl:p25:${crypto.randomBytes(4).toString('hex')}:`;
  let pgDb;
  let srv1;
  let srv2;

  before(async () => {
    pgDb = new PgDatabase({ pool: new InMemoryPostgresPool() });
    const sharedStore = new RedisRestRateLimitStore({
      restUrl: LIVE_REDIS_URL,
      restToken: LIVE_REDIS_TOKEN,
      keyPrefix: runPrefix,
      timeoutMs: 5000
    });
    const opts = {
      pgDb,
      startWorkerLoop: false,
      serverOptions: {
        rateLimitStore: sharedStore,
        windowMs: 30_000,
        adminRateLimitMax: 3,
        rateLimitDefaultMax: 3,
        getReadRateLimitMax: 3
      }
    };
    srv1 = await startPgServer(0, opts);
    srv2 = await startPgServer(0, opts);
  });

  after(async () => {
    if (srv1) await srv1.close();
    if (srv2) await srv2.close();
    if (pgDb) await pgDb.close();
  });

  test('Shared Redis REST coordinates admin quota across two independent payment-api instances', async () => {
    const u1 = `http://127.0.0.1:${srv1.port}`;
    const u2 = `http://127.0.0.1:${srv2.port}`;
    const hdr = { Authorization: `Bearer ${ADMIN_TOKEN}` };

    const r1 = await rawHttp(u1, '/api/v2/admin/merchants', { headers: hdr });
    const r2 = await rawHttp(u2, '/api/v2/admin/merchants', { headers: hdr });
    const r3 = await rawHttp(u1, '/api/v2/admin/merchants', { headers: hdr });
    const r4 = await rawHttp(u2, '/api/v2/admin/merchants', { headers: hdr });

    assert.equal(r1.status, 200);
    assert.equal(r2.status, 200);
    assert.equal(r3.status, 200);
    assert.equal(r4.status, 429);
    assert.ok(Number(r4.headers['retry-after']) >= 1);
  });
});
