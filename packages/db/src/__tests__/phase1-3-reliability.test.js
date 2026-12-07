import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import '../../../../scripts/test-support.js';
import {
  clearSecretCacheForTests,
  validateProductionSecrets,
  getEncryptionMasterKey,
  getJwtSecret,
  encryptAtRest,
  decryptAtRest,
  reencryptWithPrimaryKey,
  DistributedRateLimiter,
  InMemoryRateLimitStore,
  RedisRestRateLimitStore,
  createRateLimiterFromEnv
} from '@youpi/common';
import {
  PgDatabase,
  resolvePostgresPoolConfig,
  PgMerchantRepository,
  DatabaseCapacityError,
  DatabaseTimeoutError,
  DatabaseUnavailableError,
  ConfigurationError
} from '../index.js';
import { InMemoryPostgresPool } from './pg-mock-harness.js';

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

test('[offline mock] Phase 1.3: production TLS verification rejects insecure ssl modes and rejectUnauthorized=false', () => {
  const snap = saveEnv(['NODE_ENV', 'PGSSLMODE', 'PG_SSL_REJECT_UNAUTHORIZED']);
  try {
    process.env.NODE_ENV = 'production';
    delete process.env.PGSSLMODE;
    delete process.env.PG_SSL_REJECT_UNAUTHORIZED;

    assert.throws(
      () =>
        resolvePostgresPoolConfig({
          connectionString: 'postgresql://user:pass@db.example.com:5432/youpi?sslmode=disable'
        }),
      (err) => err instanceof ConfigurationError && err.code === 'INSECURE_POSTGRES_TLS'
    );

    assert.throws(
      () =>
        resolvePostgresPoolConfig({
          connectionString: 'postgresql://user:pass@db.example.com:5432/youpi?sslmode=no-verify'
        }),
      (err) => err instanceof ConfigurationError && err.code === 'INSECURE_POSTGRES_TLS'
    );

    assert.throws(
      () =>
        resolvePostgresPoolConfig({
          connectionString: 'postgresql://user:pass@db.example.com:5432/youpi',
          ssl: { rejectUnauthorized: false }
        }),
      (err) => err instanceof ConfigurationError && err.code === 'INSECURE_POSTGRES_TLS'
    );

    process.env.PG_SSL_REJECT_UNAUTHORIZED = 'false';
    assert.throws(
      () =>
        resolvePostgresPoolConfig({
          connectionString: 'postgresql://user:pass@db.example.com:5432/youpi?sslmode=require'
        }),
      (err) => err instanceof ConfigurationError && err.code === 'INSECURE_POSTGRES_TLS'
    );
    delete process.env.PG_SSL_REJECT_UNAUTHORIZED;

    const okCfg = resolvePostgresPoolConfig({
      connectionString: 'postgresql://user:pass@db.example.com:5432/youpi?sslmode=verify-full'
    });
    assert.equal(okCfg._tlsVerified, true);
    assert.equal(okCfg.ssl.rejectUnauthorized, true);

    process.env.NODE_ENV = 'test';
    const devCfg = resolvePostgresPoolConfig({
      connectionString: 'postgresql://user:pass@127.0.0.1:5432/youpi?sslmode=disable'
    });
    assert.equal(devCfg._tlsVerified, false);
  } finally {
    restoreEnv(snap);
  }
});

test('[offline mock] Phase 1.3: production secret validation rejects missing/weak keys and supports zero-downtime key rotation', async () => {
  const keys = [
    'NODE_ENV',
    'ENCRYPTION_MASTER_KEY',
    'ENCRYPTION_MASTER_KEY_PREVIOUS',
    'JWT_SECRET',
    'ADMIN_API_TOKEN',
    'OBSERVER_API_TOKEN'
  ];
  const snap = saveEnv(keys);
  try {
    process.env.NODE_ENV = 'production';
    clearSecretCacheForTests();

    const badSecretSample = 'dev-weak-placeholder-value-not-safe';
    assert.throws(
      () =>
        validateProductionSecrets({
          env: {
            ENCRYPTION_MASTER_KEY: '0'.repeat(64),
            JWT_SECRET: badSecretSample,
            ADMIN_API_TOKEN: '',
            OBSERVER_API_TOKEN: 'obs-short'
          }
        }),
      (err) => {
        assert.equal(err.code, 'INVALID_PRODUCTION_SECRETS');
        assert.ok(err.message.includes('ENCRYPTION_MASTER_KEY'));
        assert.ok(err.message.includes('JWT_SECRET'));
        assert.ok(err.message.includes('ADMIN_API_TOKEN'));
        assert.ok(err.message.includes('OBSERVER_API_TOKEN'));
        assert.ok(!err.message.includes(badSecretSample), 'Secret values must never appear in error messages');
        return true;
      }
    );

    const oldKey = '9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a0';
    const newKey = '1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809';

    process.env.ENCRYPTION_MASTER_KEY = oldKey;
    process.env.JWT_SECRET = 'prod_jwt_signing_secret_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d';
    process.env.ADMIN_API_TOKEN = 'prod_admin_bearer_token_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d';
    process.env.OBSERVER_API_TOKEN = 'prod_observer_bearer_token_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d';
    clearSecretCacheForTests();

    assert.equal(validateProductionSecrets().valid, true);
    assert.equal(getEncryptionMasterKey(), oldKey);
    assert.ok(getJwtSecret().length >= 32);

    const pgDb = new PgDatabase({ pool: new InMemoryPostgresPool() });
    const oldRepo = new PgMerchantRepository(pgDb, { masterKey: oldKey });
    const merch = await oldRepo.createMerchant({
      name: 'Key Rotation Hostel',
      webhookUrl: 'https://staykosh.example/webhooks/youpi',
      webhookSecret: 'whsec_initial_rotation_secret_value'
    });

    const cipherUnderOld = encryptAtRest('hostel-secret-payload');
    process.env.ENCRYPTION_MASTER_KEY = newKey;
    process.env.ENCRYPTION_MASTER_KEY_PREVIOUS = oldKey;
    clearSecretCacheForTests();

    // Common envelope decryption + re-encryption
    assert.equal(decryptAtRest(cipherUnderOld), 'hostel-secret-payload');
    const rotatedEnvelope = reencryptWithPrimaryKey(cipherUnderOld);
    assert.equal(rotatedEnvelope.rotated, true);
    assert.equal(rotatedEnvelope.decrypted, true);

    // Merchant repository decryption + DB rotation using keyring
    const rotatingRepo = new PgMerchantRepository(pgDb, {
      masterKey: newKey,
      previousMasterKeys: [oldKey]
    });
    const signingBefore = await rotatingRepo.getWebhookSigningTarget(merch.id);
    assert.equal(signingBefore.webhookSecret, 'whsec_initial_rotation_secret_value');

    const rotationOutcome = await rotatingRepo.rotateMerchantWebhookEncryptionKey(merch.id);
    assert.equal(rotationOutcome.rotated, true);

    const newKeyOnlyRepo = new PgMerchantRepository(pgDb, { masterKey: newKey, previousMasterKeys: [] });
    const signingAfter = await newKeyOnlyRepo.getWebhookSigningTarget(merch.id);
    assert.equal(signingAfter.webhookSecret, 'whsec_initial_rotation_secret_value');

    delete process.env.ENCRYPTION_MASTER_KEY_PREVIOUS;
    clearSecretCacheForTests();
    assert.equal(decryptAtRest(rotatedEnvelope.value), 'hostel-secret-payload');
    await pgDb.close();
  } finally {
    restoreEnv(snap);
  }
});

test('[offline mock] Phase 1.3: bounded admission queue rejects excess waiters with DB_QUEUE_FULL and checkout deadlines throw DB_CHECKOUT_TIMEOUT without leaks', async () => {
  let heldCount = 0;
  const releaseGate = [];

  const slowPool = {
    totalCount: 1,
    idleCount: 0,
    waitingCount: 0,
    async connect() {
      return {
        releasedWithDestroy: [],
        async query(sql) {
          const upper = String(sql).trim().toUpperCase();
          if (upper.startsWith('BEGIN') || upper === 'COMMIT' || upper === 'ROLLBACK') return { rows: [] };
          if (upper.includes('HOLD_SLOT')) {
            heldCount += 1;
            await new Promise((resolve) => releaseGate.push(resolve));
            return { rows: [{ ok: true }] };
          }
          return { rows: [{ server_time: new Date(), server_version: 'MockPG 17', database_name: 'mock' }] };
        },
        release(destroy) {
          this.releasedWithDestroy.push(Boolean(destroy));
        }
      };
    },
    async end() {}
  };

  const pgDb = new PgDatabase({
    pool: slowPool,
    max: 1,
    maxWaiters: 1,
    acquireTimeoutMs: 60
  });

  // Occupy single slot + 1 waiter cleanly, while 3rd simultaneous caller hits DB_QUEUE_FULL
  const p1 = pgDb.query('SELECT HOLD_SLOT');
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(heldCount, 1);

  const p2 = pgDb.query('SELECT FAST');
  // Now 1 active slot and 1 waiter in queue (maxWaiters = 1): 3rd request fails fast!
  assert.equal(pgDb.hasAdmissionCapacity(), false);
  await assert.rejects(
    pgDb.query('SELECT OVER_CAPACITY'),
    (err) => err instanceof DatabaseCapacityError && err.code === 'DB_QUEUE_FULL' && err.httpStatus === 503
  );

  // Let p2 exceed acquireTimeoutMs -> DB_CHECKOUT_TIMEOUT
  await assert.rejects(
    p2,
    (err) => err instanceof DatabaseTimeoutError && err.code === 'DB_CHECKOUT_TIMEOUT' && err.httpStatus === 503
  );

  // Release p1 slot and confirm zero slot leaks + normal recovery
  while (releaseGate.length > 0) releaseGate.shift()();
  await p1;

  assert.equal(pgDb.hasAdmissionCapacity(), true);
  const recovery = await pgDb.ping();
  assert.equal(recovery.ok, true);

  const metrics = pgDb.getMetrics();
  assert.equal(metrics.activeSlots, 0);
  assert.equal(metrics.queuedWaiters, 0);
  assert.equal(metrics.queueRejections, 1);
  assert.equal(metrics.checkoutTimeouts, 1);
  assert.equal(metrics.maxObservedWaiters, 1);
  await pgDb.close();
});

test('[offline mock] Phase 1.3: broken clients are destroyed via release(true) and mutating vs readOnly/idempotent txs handle disconnects safely', async () => {
  const destroyCalls = [];
  let mutatingSideEffects = 0;
  let transientFailures = 1;

  const flakyPool = {
    totalCount: 2,
    idleCount: 1,
    waitingCount: 0,
    async connect() {
      return {
        async query(sql) {
          const upper = String(sql).trim().toUpperCase();
          if (upper.startsWith('BEGIN')) return { rows: [] };
          if (upper === 'ROLLBACK') throw new Error('socket hang up during rollback');
          if (upper === 'COMMIT') return { rows: [] };
          if (upper.includes('SIDE_EFFECT_WRITE')) {
            mutatingSideEffects += 1;
            const err = new Error('Connection terminated unexpectedly');
            err.code = 'ECONNRESET';
            throw err;
          }
          if (upper.includes('IDEMPOTENT_READ')) {
            if (transientFailures > 0) {
              transientFailures -= 1;
              const err = new Error('Connection reset by peer');
              err.code = 'ECONNRESET';
              throw err;
            }
            return { rows: [{ recovered: true }] };
          }
          return { rows: [] };
        },
        release(destroy) {
          destroyCalls.push(Boolean(destroy));
        }
      };
    },
    async end() {}
  };

  const pgDb = new PgDatabase({ pool: flakyPool, max: 2, maxWaiters: 4 });

  // Mid-tx disconnect on non-idempotent mutating transaction must NOT retry side effects
  await assert.rejects(
    pgDb.withTransaction(async (client) => {
      await client.query('INSERT INTO SIDE_EFFECT_WRITE');
    }),
    (err) => err instanceof DatabaseUnavailableError && err.code === 'DB_CONNECTION_UNAVAILABLE'
  );
  assert.equal(mutatingSideEffects, 1, 'Mutating mid-tx disconnect must never double-execute');
  assert.ok(destroyCalls.includes(true), 'Broken client must be passed release(true)');

  // Idempotent read-only tx retries cleanly on connection drop and recovers
  const res = await pgDb.withTransaction(
    async (client) => {
      const r = await client.query('SELECT IDEMPOTENT_READ');
      return r.rows[0];
    },
    { readOnly: true, maxRetries: 2 }
  );
  assert.deepEqual(res, { recovered: true });
  assert.ok(pgDb.getMetrics().disconnections >= 1);
  await pgDb.close();

  // Regression: checked-out EventEmitter pg.Client emitting async 'error' (e.g. FATAL 57P01) must never crash process
  const asyncDestroyCalls = [];
  let leasedClientRef = null;
  const asyncEventPool = {
    totalCount: 1,
    idleCount: 1,
    waitingCount: 0,
    on() {},
    async connect() {
      const c = new EventEmitter();
      c.query = async (sql) => {
        const up = String(sql).trim().toUpperCase();
        if (up.startsWith('BEGIN')) return { rows: [] };
        if (up === 'ROLLBACK' || up.includes('AFTER_FATAL')) {
          const err = new Error('Client has encountered a connection error and is not queryable');
          throw err;
        }
        return { rows: [] };
      };
      c.release = (destroy) => asyncDestroyCalls.push(Boolean(destroy));
      leasedClientRef = c;
      return c;
    },
    async end() {}
  };
  const asyncDb = new PgDatabase({ pool: asyncEventPool, max: 1, maxWaiters: 2 });
  await assert.rejects(
    asyncDb.withTransaction(async (client) => {
      const fatal = new Error('terminating connection due to administrator command');
      fatal.code = '57P01';
      client.emit('error', fatal);
      await client.query('SELECT AFTER_FATAL');
    }),
    (err) => err instanceof DatabaseUnavailableError && err.code === 'DB_CONNECTION_UNAVAILABLE'
  );
  assert.deepEqual(asyncDestroyCalls, [true]);
  assert.equal(leasedClientRef.listenerCount('error'), 0);
  await asyncDb.close();
});

test('[offline mock] Phase 1.3: DistributedRateLimiter enforces merchant isolation, shared Redis REST quotas, and fail-closed/open modes', async () => {
  const localStore = new InMemoryRateLimitStore();
  assert.equal(localStore.isDistributed, false);

  const limiter = new DistributedRateLimiter({
    store: localStore,
    v2OrderRateLimitMax: 2
  });

  // Pre-auth IP partitioning ignores forged X-Merchant-Id and unverified key prefixes
  const reqA = (i) => ({
    method: 'POST',
    socket: { remoteAddress: '10.0.0.10' },
    headers: {
      'x-merchant-id': `merch_forged_${i}`,
      'x-merchant-key': `yp_live_merchantA.secret_${i}`
    }
  });
  const reqForgedOther = {
    method: 'POST',
    socket: { remoteAddress: '10.0.0.10' },
    headers: {
      'x-merchant-id': 'merch_victim_B',
      'x-merchant-key': 'yp_live_merchantB.secret_1'
    }
  };

  assert.equal((await limiter.checkRequest(reqA(1), '/api/v2/payments/orders')).allowed, true);
  assert.equal((await limiter.checkRequest(reqA(2), '/api/v2/payments/orders')).allowed, true);
  const blockedIp = await limiter.checkRequest(reqForgedOther, '/api/v2/payments/orders');
  assert.equal(blockedIp.allowed, false, 'Pre-auth IP limit must not be bypassed via forged headers');

  // Post-auth per-merchant isolation keeps authenticated Merchant B unaffected when Merchant A is throttled
  assert.equal((await limiter.checkAuthenticatedMerchant('merch_A', reqA(1), '/api/v2/payments/orders')).allowed, true);
  assert.equal((await limiter.checkAuthenticatedMerchant('merch_A', reqA(2), '/api/v2/payments/orders')).allowed, true);
  const blockedMerchA = await limiter.checkAuthenticatedMerchant('merch_A', reqA(3), '/api/v2/payments/orders');
  assert.equal(blockedMerchA.allowed, false);
  assert.equal((await limiter.checkAuthenticatedMerchant('merch_B', reqForgedOther, '/api/v2/payments/orders')).allowed, true);

  const reqB = {
    method: 'POST',
    socket: { remoteAddress: '10.0.0.22' },
    headers: { 'x-merchant-key': 'yp_live_merchantB.secret_1' }
  };

  // Mock shared Redis/Upstash REST backend across two separate limiter instances
  const sharedCounts = new Map();
  let redisDown = false;
  const mockRedisFetch = async (_url, init) => {
    if (redisDown) throw new Error('ECONNREFUSED redis-rest');
    const body = JSON.parse(init.body);
    assert.equal(body[0], 'EVAL');
    const key = body[3];
    const next = (sharedCounts.get(key) || 0) + 1;
    sharedCounts.set(key, next);
    return {
      ok: true,
      status: 200,
      async json() {
        return { result: [next, 60000] };
      }
    };
  };

  const storeInst1 = new RedisRestRateLimitStore({
    restUrl: 'https://redis-rest.mock.local',
    restToken: 'mock-token',
    fetchImpl: mockRedisFetch
  });
  const storeInst2 = new RedisRestRateLimitStore({
    restUrl: 'https://redis-rest.mock.local',
    restToken: 'mock-token',
    fetchImpl: mockRedisFetch
  });
  assert.equal(storeInst1.isDistributed, true);

  const l1 = createRateLimiterFromEnv({ rateLimitStore: storeInst1, v2OrderRateLimitMax: 3 });
  const l2 = createRateLimiterFromEnv({ rateLimitStore: storeInst2, v2OrderRateLimitMax: 3 });

  assert.equal((await l1.checkRequest(reqB, '/api/v2/payments/orders')).allowed, true);
  assert.equal((await l2.checkRequest(reqB, '/api/v2/payments/orders')).allowed, true);
  assert.equal((await l1.checkRequest(reqB, '/api/v2/payments/orders')).allowed, true);
  const fourthAcrossInstances = await l2.checkRequest(reqB, '/api/v2/payments/orders');
  assert.equal(fourthAcrossInstances.allowed, false);
  assert.equal(fourthAcrossInstances.isDistributed, true);

  // Redis outage: sensitive route (/manual-utr) fails closed with 503; standard v2 orders fail open
  redisDown = true;
  const sensitiveOutage = await l1.checkRequest(
    { method: 'POST', socket: { remoteAddress: '10.0.0.99' }, headers: {} },
    '/api/v1/checkout/ord_1/manual-utr'
  );
  assert.equal(sensitiveOutage.allowed, false);
  assert.equal(sensitiveOutage.providerUnavailable, true);
  assert.equal(sensitiveOutage.statusCode, 503);

  const orderFailOpen = await l1.checkRequest(reqB, '/api/v2/payments/orders');
  assert.equal(orderFailOpen.allowed, true);
  assert.equal(orderFailOpen.degradedFailOpen, true);

  // Mandating distributed mode without Redis throws cleanly (even if live Redis env vars exist)
  const redisKeys = [
    'RATE_LIMIT_REDIS_REST_URL',
    'RATE_LIMIT_REDIS_REST_TOKEN',
    'UPSTASH_REDIS_REST_URL',
    'UPSTASH_REDIS_REST_TOKEN',
    'YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT'
  ];
  const prevRedisEnv = Object.fromEntries(redisKeys.map((k) => [k, process.env[k]]));
  try {
    for (const k of redisKeys) delete process.env[k];
    assert.throws(
      () => createRateLimiterFromEnv({ requireDistributedRateLimit: true }),
      /Distributed rate-limit backend is required/
    );
  } finally {
    for (const k of redisKeys) {
      if (prevRedisEnv[k] === undefined) delete process.env[k];
      else process.env[k] = prevRedisEnv[k];
    }
  }
});
