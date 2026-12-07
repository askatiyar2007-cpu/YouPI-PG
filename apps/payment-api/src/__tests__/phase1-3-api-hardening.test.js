import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  TEST_ADMIN_TOKEN,
  TEST_OBSERVER_TOKEN
} from '../../../../scripts/test-support.js';
import {
  clearSecretCacheForTests,
  RedisRestRateLimitStore
} from '@youpi/common';
import { PgDatabase } from '@youpi/db';
import { InMemoryPostgresPool } from '../../../../packages/db/src/__tests__/pg-mock-harness.js';
import { createPgPaymentApp, startPgServer } from '../pg-app.js';

function saveEnv(keys) {
  const snapshot = {};
  for (const k of keys) snapshot[k] = process.env[k];
  return snapshot;
}

function restoreEnv(snapshot) {
  for (const [k, v] of Object.entries(snapshot)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  clearSecretCacheForTests();
}

function httpJson(url, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const payload = body !== null ? JSON.stringify(body) : null;
    const req = http.request(
      parsed,
      {
        method,
        headers: {
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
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
          resolve({ status: res.statusCode, headers: res.headers, json, raw });
        });
      }
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function seedTestMerchant(pgDb) {
  const app = createPgPaymentApp({ pgDb, startWorkerLoop: false });
  const merch = await app.repos.merchantRepo.createMerchant({
    name: 'Hardening Test Hostel',
    webhookUrl: 'https://staykosh.example/webhooks/payments',
    webhookSecret: 'whsec_test_hardening_999'
  });
  const cred = await app.repos.merchantRepo.issueApiCredential(merch.id, { environment: 'LIVE' });
  await app.repos.merchantRepo.createReceivingAccount({
    merchantId: merch.id,
    label: 'Primary Hostel VPA',
    vpa: 'hostel1@icici',
    payeeName: 'Hostel One',
    isPrimary: true
  });
  return { merch, cred };
}

test('[InMemoryPostgresPool + failure injection] Phase 1.3: production startup fails fast on missing/weak secrets and boots when valid', async () => {
  const keys = ['NODE_ENV', 'ENCRYPTION_MASTER_KEY', 'JWT_SECRET', 'ADMIN_API_TOKEN', 'OBSERVER_API_TOKEN'];
  const snap = saveEnv(keys);
  try {
    process.env.NODE_ENV = 'production';
    delete process.env.JWT_SECRET;
    clearSecretCacheForTests();

    const pool = new InMemoryPostgresPool();
    const pgDb = new PgDatabase({ pool });

    assert.throws(
      () => createPgPaymentApp({ pgDb, startWorkerLoop: false, serverOptions: { disableRateLimit: true } }),
      (err) => err.code === 'INVALID_PRODUCTION_SECRETS' && err.message.includes('JWT_SECRET')
    );

    process.env.JWT_SECRET = 'valid_prod_jwt_secret_1234567890abcdef1234567890';
    process.env.ENCRYPTION_MASTER_KEY = 'bad';
    clearSecretCacheForTests();
    assert.throws(
      () => createPgPaymentApp({ pgDb, startWorkerLoop: false, serverOptions: { disableRateLimit: true } }),
      (err) => err.code === 'INVALID_PRODUCTION_SECRETS' && err.message.includes('ENCRYPTION_MASTER_KEY')
    );

    process.env.ENCRYPTION_MASTER_KEY = snap.ENCRYPTION_MASTER_KEY;
    clearSecretCacheForTests();
    const app = createPgPaymentApp({ pgDb, startWorkerLoop: false, serverOptions: { disableRateLimit: true } });
    assert.ok(app.server);
    await app.destroy();
    await pgDb.close();
  } finally {
    restoreEnv(snap);
  }
});

test('[InMemoryPostgresPool + failure injection] Phase 1.3: DB queue saturation, timeouts, and outages return 503 Retry-After without SQL leaks or false failures', async () => {
  const memPool = new InMemoryPostgresPool();
  const pgDb = new PgDatabase({
    pool: memPool,
    max: 1,
    maxWaiters: 1,
    acquireTimeoutMs: 50
  });
  const { cred } = await seedTestMerchant(pgDb);

  const server = await startPgServer(0, {
    pgDb,
    startWorkerLoop: false,
    serverOptions: { disableRateLimit: true }
  });
  const baseUrl = `http://127.0.0.1:${server.port}`;

  try {
    // 1) Create a real order first
    const created = await httpJson(`${baseUrl}/api/v2/payments/orders`, {
      method: 'POST',
      headers: {
        'X-Merchant-Key': cred.apiKey,
        'Idempotency-Key': 'idem_outage_safe_1'
      },
      body: {
        merchantOrderId: 'HOSTEL_OUTAGE_1',
        amount: '7500.00',
        clientChannel: 'MOBILE'
      }
    });
    assert.equal(created.status, 201);
    const orderId = created.json.paymentOrderId;
    const initialStatus = created.json.status;
    assert.ok(orderId);

    // 2) Inject DB saturation delay -> concurrent bursts hit 503 DB_QUEUE_FULL / DB_CHECKOUT_TIMEOUT (never 500)
    let holdResolve = null;
    const origConnect = memPool.connect.bind(memPool);
    let holdNextQuery = true;
    let disconnectAllQueries = false;

    memPool.connect = async () => {
      if (disconnectAllQueries) {
        const err = new Error('postgres://secret_user:super_secret_pw@db.internal:5432/prod ECONNREFUSED');
        err.code = 'ECONNREFUSED';
        throw err;
      }
      const client = await origConnect();
      if (!holdNextQuery) return client;
      holdNextQuery = false;
      const origQuery = client.query.bind(client);
      client.query = async (sql, params) => {
        if (String(sql).toUpperCase().includes('FROM MERCHANT_CREDENTIALS')) {
          await new Promise((r) => { holdResolve = r; });
        }
        return origQuery(sql, params);
      };
      return client;
    };

    const req1 = httpJson(`${baseUrl}/api/v2/payments/orders`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': cred.apiKey, 'Idempotency-Key': 'idem_slow_1' },
      body: { merchantOrderId: 'HOSTEL_SLOW_1', amount: '5000.00' }
    });
    await new Promise((r) => setTimeout(r, 15));

    const req2 = httpJson(`${baseUrl}/api/v2/payments/orders`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': cred.apiKey, 'Idempotency-Key': 'idem_slow_2' },
      body: { merchantOrderId: 'HOSTEL_SLOW_2', amount: '5000.00' }
    });
    const req3 = httpJson(`${baseUrl}/api/v2/payments/orders`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': cred.apiKey, 'Idempotency-Key': 'idem_slow_3' },
      body: { merchantOrderId: 'HOSTEL_SLOW_3', amount: '5000.00' }
    });

    const [r2, r3] = await Promise.all([req2, req3]);
    assert.equal(r2.status, 503);
    assert.equal(r3.status, 503);
    assert.ok(r2.headers['retry-after']);
    assert.ok(r3.headers['retry-after']);
    assert.ok(['DB_QUEUE_FULL', 'DB_CHECKOUT_TIMEOUT'].includes(r2.json.code));
    assert.ok(['DB_QUEUE_FULL', 'DB_CHECKOUT_TIMEOUT'].includes(r3.json.code));
    assert.equal(r3.json.recoveryAction, 'POLL_STATUS_OR_RETRY_WITH_IDEMPOTENCY_KEY');

    holdResolve?.();
    await req1;

    // 3) Simulate temporary full PG disconnect + confirm zero DSN/SQL leak + safe idempotent recovery
    disconnectAllQueries = true;
    const duringOutage = await httpJson(`${baseUrl}/api/v2/payments/orders`, {
      method: 'POST',
      headers: {
        'X-Merchant-Key': cred.apiKey,
        'Idempotency-Key': 'idem_outage_safe_1'
      },
      body: { merchantOrderId: 'HOSTEL_OUTAGE_1', amount: '7500.00', clientChannel: 'MOBILE' }
    });
    assert.equal(duringOutage.status, 503);
    assert.ok(duringOutage.headers['retry-after']);
    assert.ok(!duringOutage.raw.includes('super_secret_pw'), 'DSN credentials must never leak');
    assert.ok(!duringOutage.raw.includes('SELECT '), 'SQL queries must never leak');

    // Liveness stays 200 during outage; readiness returns 503
    const liveRes = await httpJson(`${baseUrl}/api/v2/health/live`);
    assert.equal(liveRes.status, 200);
    assert.equal(liveRes.json.status, 'alive');

    const readyDown = await httpJson(`${baseUrl}/api/v2/health/ready`);
    assert.equal(readyDown.status, 503);
    assert.ok(readyDown.headers['retry-after']);
    assert.ok(!readyDown.raw.includes('super_secret_pw'));

    // Recover DB -> order stays CREATED (never failed by server error) and idempotent replay returns same order
    disconnectAllQueries = false;
    memPool.connect = origConnect;

    const statusPoll = await httpJson(`${baseUrl}/api/v2/payments/orders/${orderId}/status`, {
      headers: { 'X-Merchant-Key': cred.apiKey }
    });
    assert.equal(statusPoll.status, 200);
    assert.equal(statusPoll.json.paymentOrderId, orderId);
    assert.equal(statusPoll.json.status, initialStatus);

    const replayAfterRecovery = await httpJson(`${baseUrl}/api/v2/payments/orders`, {
      method: 'POST',
      headers: {
        'X-Merchant-Key': cred.apiKey,
        'Idempotency-Key': 'idem_outage_safe_1'
      },
      body: { merchantOrderId: 'HOSTEL_OUTAGE_1', amount: '7500.00', clientChannel: 'MOBILE' }
    });
    assert.equal(replayAfterRecovery.status, 201);
    assert.equal(replayAfterRecovery.json.paymentOrderId, orderId);
    assert.equal(replayAfterRecovery.json.idempotentReplay, true);
  } finally {
    await server.close();
    await pgDb.close();
  }
});

test('[InMemoryPostgresPool + mock Redis REST] Phase 1.3: cached readiness, admin-only ops/metrics, and multi-instance rate limiting (429 & 503)', async () => {
  const memPool = new InMemoryPostgresPool();
  const origConnect = memPool.connect.bind(memPool);
  let pingSqlCalls = 0;
  memPool.connect = async () => {
    const client = await origConnect();
    const origClientQuery = client.query.bind(client);
    client.query = async (sql, params) => {
      if (String(sql).includes('AS server_version')) pingSqlCalls += 1;
      return origClientQuery(sql, params);
    };
    return client;
  };

  const pgDb = new PgDatabase({ pool: memPool, max: 10, maxWaiters: 20 });
  const { cred } = await seedTestMerchant(pgDb);

  const sharedRedisCounts = new Map();
  let simulateRedisDown = false;
  const sharedFetch = async (_url, init) => {
    if (simulateRedisDown) {
      return { ok: false, status: 503, async json() { return { error: 'down' }; } };
    }
    const body = JSON.parse(init.body);
    const key = body[3];
    const next = (sharedRedisCounts.get(key) || 0) + 1;
    sharedRedisCounts.set(key, next);
    return {
      ok: true,
      status: 200,
      async json() { return { result: [next, 60000] }; }
    };
  };

  const serverA = await startPgServer(0, {
    pgDb,
    startWorkerLoop: false,
    serverOptions: {
      rateLimitStore: new RedisRestRateLimitStore({
        restUrl: 'https://redis.mock.internal',
        restToken: 'tok_a',
        fetchImpl: sharedFetch
      }),
      v2OrderRateLimitMax: 2
    }
  });
  const serverB = await startPgServer(0, {
    pgDb,
    startWorkerLoop: false,
    serverOptions: {
      rateLimitStore: new RedisRestRateLimitStore({
        restUrl: 'https://redis.mock.internal',
        restToken: 'tok_b',
        fetchImpl: sharedFetch
      }),
      v2OrderRateLimitMax: 2
    }
  });

  const urlA = `http://127.0.0.1:${serverA.port}`;
  const urlB = `http://127.0.0.1:${serverB.port}`;

  try {
    // 1) Coalesced/cached readiness burst executes only 1 DB ping SQL within cache window
    const burst = await Promise.all(
      Array.from({ length: 10 }, () => httpJson(`${urlA}/api/v2/health/ready`))
    );
    for (const r of burst) {
      assert.equal(r.status, 200);
      assert.equal(r.json.status, 'ready');
    }
    assert.equal(pingSqlCalls, 1, 'Readiness burst should coalesce/cache PG ping');

    // 2) Admin-only ops/metrics authentication & zero secret leaks
    const unauthMetrics = await httpJson(`${urlA}/api/v2/ops/metrics`);
    assert.equal(unauthMetrics.status, 401);

    const observerForbidden = await httpJson(`${urlA}/api/v2/ops/metrics`, {
      headers: { Authorization: `Bearer ${TEST_OBSERVER_TOKEN}` }
    });
    assert.equal(observerForbidden.status, 403);

    const merchForbidden = await httpJson(`${urlA}/api/v2/ops/metrics`, {
      headers: { Authorization: `Bearer ${cred.apiKey}` }
    });
    assert.equal(merchForbidden.status, 403);

    const adminMetrics = await httpJson(`${urlA}/api/v2/ops/metrics`, {
      headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` }
    });
    assert.equal(adminMetrics.status, 200);
    assert.equal(adminMetrics.json.rateLimiter.isDistributed, true);
    assert.ok(adminMetrics.json.pool);
    assert.ok(adminMetrics.json.outbox.queue);
    assert.ok(!adminMetrics.raw.includes(TEST_ADMIN_TOKEN));
    assert.ok(!adminMetrics.raw.includes(process.env.ENCRYPTION_MASTER_KEY));

    // 3) Cross-instance quota enforcement across serverA and serverB -> 3rd hit returns 429 + Retry-After
    const r1 = await httpJson(`${urlA}/api/v2/payments/orders`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': cred.apiKey, 'Idempotency-Key': 'rl_shared_1' },
      body: { merchantOrderId: 'RL_SHARED_1', amount: '100.00' }
    });
    assert.equal(r1.status, 201);

    const r2 = await httpJson(`${urlB}/api/v2/payments/orders`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': cred.apiKey, 'Idempotency-Key': 'rl_shared_2' },
      body: { merchantOrderId: 'RL_SHARED_2', amount: '100.00' }
    });
    assert.equal(r2.status, 201);

    const r3 = await httpJson(`${urlA}/api/v2/payments/orders`, {
      method: 'POST',
      headers: { 'X-Merchant-Key': cred.apiKey, 'Idempotency-Key': 'rl_shared_3' },
      body: { merchantOrderId: 'RL_SHARED_3', amount: '100.00' }
    });
    assert.equal(r3.status, 429);
    assert.equal(r3.json.code, 'TOO_MANY_REQUESTS');
    assert.ok(r3.headers['retry-after']);

    // 4) Sensitive admin endpoint fails closed (503) when Redis REST is down
    simulateRedisDown = true;
    const drainOutage = await httpJson(`${urlA}/api/v2/jobs/drain`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` }
    });
    assert.equal(drainOutage.status, 503);
    assert.equal(drainOutage.json.code, 'RATE_LIMIT_BACKEND_UNAVAILABLE');
    assert.ok(drainOutage.headers['retry-after']);
  } finally {
    await serverA.close();
    await serverB.close();
    await pgDb.close();
  }
});

test('[InMemoryPostgresPool + mock HTTP] Phase 1.3: outbox worker crash lease recovery, jittered retry schedule, and dead-letter accounting', async () => {
  const memPool = new InMemoryPostgresPool();
  const pgDb = new PgDatabase({ pool: memPool });
  const app = createPgPaymentApp({ pgDb, startWorkerLoop: false });

  try {
    const merch = await app.repos.merchantRepo.createMerchant({
      name: 'Outbox Crash Hostel',
      webhookUrl: 'https://staykosh.example/webhooks/outbox',
      webhookSecret: 'whsec_outbox_hardening_1'
    });
    await app.repos.merchantRepo.createReceivingAccount({
      merchantId: merch.id,
      label: 'Hostel Account',
      vpa: 'outbox@icici',
      payeeName: 'Hostel',
      isPrimary: true
    });

    await app.repos.jobRepo.enqueueJob({
      jobType: 'WEBHOOK_STATUS_DISPATCH',
      dedupKey: 'crash-test-job-1',
      merchantId: merch.id,
      paymentOrderId: null,
      maxAttempts: 2,
      payload: {
        paymentOrderId: 'ord_sim_1',
        merchantId: merch.id,
        newStatus: 'VERIFIED'
      }
    });

    // Simulate worker #1 claiming with expired lease (crashed mid-flight)
    const claimed = await app.repos.jobRepo.claimNextBatch({
      workerId: 'crashed-worker-1',
      limit: 5,
      leaseSeconds: -5
    });
    assert.equal(claimed.length, 1);

    // Worker #2 recovers expired lease, attempts delivery, receives 502 once, and schedules future retry
    let deliverStatus = 502;
    const origDeliver = app.outboxWorker.httpDeliver;
    app.outboxWorker.httpDeliver = async () => ({
      status: deliverStatus,
      ok: deliverStatus >= 200 && deliverStatus < 300
    });

    const firstRecovery = await app.outboxWorker.runOnce({ sweepTimeouts: false });
    assert.equal(firstRecovery.reclaimedLeases, 1);
    assert.equal(firstRecovery.failed, 1);
    assert.equal(firstRecovery.deadLettered, 1); // maxAttempts was 2 (claim 1 + reclaim 2)

    const whRows = [...memPool.state.webhook_events.values()];
    assert.equal(whRows.length, 1);
    assert.equal(whRows[0].status, 'DEAD_LETTER');
    assert.ok(whRows[0].next_attempt_at instanceof Date);
    assert.ok(whRows[0].next_attempt_at.getTime() > Date.now() - 1000);

    const metrics = app.outboxWorker.getMetrics();
    assert.equal(metrics.reclaimedLeasesTotal, 1);
    assert.equal(metrics.webhookDeadLettersTotal, 1);

    app.outboxWorker.httpDeliver = origDeliver;
  } finally {
    await app.destroy();
    await pgDb.close();
  }
});
