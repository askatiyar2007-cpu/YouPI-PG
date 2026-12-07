/**
 * Phase 1 Concurrency & Latency Benchmark for YouPI-PG V2 Payment API.
 *
 * Fires `TOTAL_REQUESTS = 1000` simulated student order creation requests across `CONCURRENCY = 200`
 * parallel HTTP connections (including identical-amount Hostel fee orders across WEB & MOBILE).
 * Uses `DATABASE_URL` when configured, or clearly identifies loopback `InMemoryPostgresPool` mode.
 */
import http from 'node:http';
import crypto from 'node:crypto';
import { PgDatabase, runPgMigrations } from '../packages/db/src/index.js';
import { InMemoryPostgresPool } from '../packages/db/src/__tests__/pg-mock-harness.js';
import { startPgServer } from '../apps/payment-api/src/pg-app.js';

const TOTAL_REQUESTS = Number(process.env.BENCH_TOTAL_REQUESTS || 1000);
const CONCURRENCY = Number(process.env.BENCH_CONCURRENCY || 200);
const LIVE_DSN = process.env.TEST_DATABASE_URL || process.env.DATABASE_URL || '';

function postOrder(agent, baseUrl, merchantKey, idx) {
  return new Promise((resolve, reject) => {
    const startNs = process.hrtime.bigint();
    const payload = JSON.stringify({
      merchantOrderId: `BENCH_HOSTEL_${idx}`,
      amount: idx % 3 === 0 ? '15000.00' : idx % 3 === 1 ? '12500.00' : '8500.00',
      clientChannel: idx % 2 === 0 ? 'WEB' : 'MOBILE',
      customer: { studentId: `stu_${idx}`, hostelId: `hostel_${idx % 5}` }
    });

    const url = new URL('/api/v2/payments/orders', baseUrl);
    const req = http.request(
      url,
      {
        method: 'POST',
        agent,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
          'X-Merchant-Key': merchantKey,
          'Idempotency-Key': `bench_idem_${idx}`
        }
      },
      (res) => {
        res.resume();
        res.on('end', () => {
          const latencyMs = Number(process.hrtime.bigint() - startNs) / 1e6;
          resolve({ status: res.statusCode, latencyMs });
        });
      }
    );
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx];
}

async function main() {
  const poolOpts = {};
  if (process.env.BENCH_PG_MAX) poolOpts.max = Number(process.env.BENCH_PG_MAX);
  if (process.env.BENCH_PG_MAX_WAITERS !== undefined) {
    poolOpts.maxWaiters = Number(process.env.BENCH_PG_MAX_WAITERS);
  }
  if (process.env.BENCH_PG_ACQUIRE_TIMEOUT_MS) {
    poolOpts.acquireTimeoutMs = Number(process.env.BENCH_PG_ACQUIRE_TIMEOUT_MS);
  }

  let pgDb;
  let testSchema = '';
  if (LIVE_DSN) {
    testSchema = `youpi_bench_${crypto.randomBytes(4).toString('hex')}`;
    const sep = LIVE_DSN.includes('?') ? '&' : '?';
    pgDb = new PgDatabase({
      connectionString: `${LIVE_DSN}${sep}options=-c%20search_path%3D${testSchema}`,
      max: poolOpts.max || 25,
      ...poolOpts
    });
    await pgDb.query(`CREATE SCHEMA IF NOT EXISTS ${testSchema}`);
    await runPgMigrations(pgDb);
  } else {
    pgDb = new PgDatabase({
      pool: new InMemoryPostgresPool(),
      ...poolOpts
    });
  }

  const server = await startPgServer(0, {
    pgDb,
    startWorkerLoop: false,
    serverOptions: { disableRateLimit: true }
  });
  const baseUrl = `http://127.0.0.1:${server.port}`;

  const { merchantRepo } = server.app.repos;
  const merch = await merchantRepo.createMerchant({ name: 'Benchmark Hostel' });
  const cred = await merchantRepo.issueApiCredential(merch.id, { environment: 'LIVE' });
  await merchantRepo.createReceivingAccount({
    merchantId: merch.id,
    label: 'Benchmark VPA',
    vpa: 'bench@icici',
    payeeName: 'Benchmark Hostel',
    isPrimary: true
  });

  const agent = new http.Agent({ keepAlive: true, maxSockets: CONCURRENCY });
  const latencies = [];
  const statuses = new Map();
  let errors = 0;

  // Warmup 20 requests
  await Promise.all(
    Array.from({ length: 20 }, (_, i) => postOrder(agent, baseUrl, cred.apiKey, `warmup_${i}`))
  );

  let nextIdx = 0;
  const wallStart = process.hrtime.bigint();

  async function worker() {
    while (true) {
      const idx = nextIdx++;
      if (idx >= TOTAL_REQUESTS) break;
      try {
        const res = await postOrder(agent, baseUrl, cred.apiKey, idx);
        latencies.push(res.latencyMs);
        statuses.set(res.status, (statuses.get(res.status) || 0) + 1);
      } catch {
        errors += 1;
      }
    }
  }

  await Promise.all(Array.from({ length: CONCURRENCY }, () => worker()));
  const totalWallMs = Number(process.hrtime.bigint() - wallStart) / 1e6;
  latencies.sort((a, b) => a - b);

  const dbHealth = await pgDb.ping().catch(() => ({}));
  const poolMetrics = pgDb.getMetrics();
  const summary = {
    mode: LIVE_DSN ? 'LIVE_POSTGRESQL' : 'IN_MEMORY_POSTGRES_EMULATOR_LOCAL_LOOPBACK',
    connectionType: LIVE_DSN ? (/-pooler\./i.test(LIVE_DSN) ? 'pooled' : 'direct') : 'in-memory',
    serverVersion: dbHealth.serverVersion || null,
    totalRequests: TOTAL_REQUESTS,
    concurrency: CONCURRENCY,
    succeeded201: statuses.get(201) || 0,
    rejected503: statuses.get(503) || 0,
    rateLimited429: statuses.get(429) || 0,
    errors500: statuses.get(500) || 0,
    timeouts: poolMetrics.checkoutTimeouts,
    queueRejections: poolMetrics.queueRejections,
    maxObservedWaiters: poolMetrics.maxObservedWaiters,
    avgAcquireWaitMs: poolMetrics.avgAcquireWaitMs,
    maxObservedActive: poolMetrics.maxObservedActive,
    statuses: Object.fromEntries(statuses),
    errors,
    totalWallMs: Number(totalWallMs.toFixed(2)),
    throughputReqPerSec: Number(((TOTAL_REQUESTS / totalWallMs) * 1000).toFixed(2)),
    latencyMs: {
      min: Number((latencies[0] || 0).toFixed(2)),
      p50: Number(percentile(latencies, 50).toFixed(2)),
      p95: Number(percentile(latencies, 95).toFixed(2)),
      p99: Number(percentile(latencies, 99).toFixed(2)),
      max: Number((latencies[latencies.length - 1] || 0).toFixed(2))
    }
  };

  console.log(JSON.stringify(summary, null, 2));

  agent.destroy();
  await server.close();
  if (LIVE_DSN && testSchema) {
    await pgDb.query(`DROP SCHEMA IF EXISTS ${testSchema} CASCADE`).catch(() => {});
  }
  await pgDb.close();
}

main().catch((err) => {
  console.error('[benchmark-phase1-concurrent] Error:', err);
  process.exit(1);
});
