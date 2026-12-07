import {
  PgDatabase,
  PgMerchantRepository,
  PgIdempotencyRepository,
  PgPaymentOrderRepository,
  PgObservationRepository,
  PgBackgroundJobRepository,
  PgObserverInfraRepository
} from '@youpi/db/pg';
import { validateProductionSecrets } from '@youpi/common';
import {
  ConcurrentPaymentService,
  DurableOutboxWorker,
  PgStatementReconciliationService,
  CentralGmailObserverService,
  AndroidObserverService
} from '@youpi/core/pg';
import { HttpServer } from './server.js';
import { registerV2PaymentRoutes } from './routes/v2-payments.routes.js';
import { registerV2MerchantRoutes } from './routes/v2-merchants.routes.js';
import { registerV2ObserverRoutes } from './routes/v2-observers.routes.js';

/**
 * Creates a stateless, horizontally scalable PostgreSQL-backed payment HTTP app.
 * Uses `pg.Pool`, PostgreSQL row locks (`FOR UPDATE SKIP LOCKED`), DB-enforced idempotency,
 * durable outbox dispatch, bounded admission control, and pluggable distributed rate limiting.
 */
export function createPgPaymentApp(options = {}) {
  const isProd = String(process.env.NODE_ENV || '').toLowerCase() === 'production';
  const enforceProdSecrets =
    options.enforceProductionSecrets === true ||
    (options.enforceProductionSecrets !== false && isProd);

  if (enforceProdSecrets) {
    validateProductionSecrets({
      requireJwt: options.requireJwtSecret !== false,
      requireEncryptionKey: true,
      requireServiceTokens: options.requireServiceTokens !== false
    });
  }

  const pgDb = options.pgDb || new PgDatabase(options.dbOptions || {});
  const merchantRepo = new PgMerchantRepository(pgDb, options.merchantRepoOptions || {});
  const idempotencyRepo = new PgIdempotencyRepository(pgDb);
  const orderRepo = new PgPaymentOrderRepository(pgDb);
  const observationRepo = new PgObservationRepository(pgDb);
  const jobRepo = new PgBackgroundJobRepository(pgDb);
  const observerInfraRepo = new PgObserverInfraRepository(pgDb, options.merchantRepoOptions || {});

  const paymentService = new ConcurrentPaymentService(pgDb, {
    merchantRepo,
    idempotencyRepo,
    orderRepo,
    observationRepo,
    jobRepo,
    observerInfraRepo,
    fetchImpl: options.fetchImpl,
    matchWindowMs: options.matchWindowMs,
    checkoutBaseUrl: options.checkoutBaseUrl || null
  });

  const gmailObserverService = new CentralGmailObserverService(pgDb, {
    observerInfraRepo,
    merchantRepo,
    paymentService,
    fetchImpl: options.fetchImpl
  });

  const androidObserverService = new AndroidObserverService(pgDb, {
    observerInfraRepo,
    merchantRepo,
    paymentService
  });

  const outboxWorker = new DurableOutboxWorker(pgDb, {
    jobRepo,
    merchantRepo,
    orderRepo,
    gmailObserverService,
    ...(options.workerOptions || {})
  });
  const statementService = new PgStatementReconciliationService(pgDb, {
    merchantRepo,
    orderRepo,
    observationRepo
  });

  const server = new HttpServer(options.serverOptions || {});
  if (isProd && !options.serverOptions?.disableRateLimit && server.rateLimiter && !server.rateLimiter.isDistributed) {
    console.warn(
      '[youpi-pg/rate-limit] WARNING: Running in NODE_ENV=production with explicit single-instance override (YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT=true). Configure RATE_LIMIT_REDIS_REST_URL and RATE_LIMIT_REDIS_REST_TOKEN for multi-instance deployments.'
    );
  }

  registerV2PaymentRoutes(server, {
    pgDb,
    merchantRepo,
    paymentService,
    statementService,
    outboxWorker,
    jobRepo,
    rateLimiter: server.rateLimiter,
    checkoutBaseUrl: options.checkoutBaseUrl || null
  });

  registerV2MerchantRoutes(server, {
    pgDb,
    merchantRepo,
    observationRepo,
    rateLimiter: server.rateLimiter
  });

  registerV2ObserverRoutes(server, {
    merchantRepo,
    gmailObserverService,
    androidObserverService,
    observerInfraRepo,
    rateLimiter: server.rateLimiter
  });

  const shouldStartLoop =
    options.startWorkerLoop !== undefined
      ? Boolean(options.startWorkerLoop)
      : process.env.OUTBOX_WORKER_ENABLED === 'true' && !process.env.VERCEL;

  if (shouldStartLoop) {
    outboxWorker.startLoop();
  }

  return {
    server,
    rawServer: server.createServer(),
    pgDb,
    rateLimiter: server.rateLimiter,
    repos: {
      merchantRepo,
      idempotencyRepo,
      orderRepo,
      observationRepo,
      jobRepo,
      observerInfraRepo
    },
    paymentService,
    gmailObserverService,
    androidObserverService,
    statementService,
    outboxWorker,
    async destroy() {
      if (typeof outboxWorker.stopAndDrain === 'function') {
        await outboxWorker.stopAndDrain({ timeoutMs: 8000 });
      } else {
        outboxWorker.stopLoop();
      }
      if (!options.pgDb) {
        await pgDb.close();
      }
    }
  };
}

export async function startPgServer(port = null, options = {}) {
  const finalPort = port ?? Number(process.env.PORT || process.env.PAYMENT_API_PORT || 6100);
  const app = createPgPaymentApp(options);
  const bindHost = process.env.YOUPI_BIND_HOST || (process.env.RENDER ? '0.0.0.0' : '127.0.0.1');

  return new Promise((resolve, reject) => {
    const instance = app.rawServer.listen(finalPort, bindHost, () => {
      resolve({
        app,
        port: instance.address()?.port || finalPort,
        close: () =>
          new Promise((cb) => {
            if (typeof instance.closeIdleConnections === 'function') {
              instance.closeIdleConnections();
            }
            if (typeof instance.closeAllConnections === 'function') {
              instance.closeAllConnections();
            }
            instance.close(async () => {
              await app.destroy();
              cb();
            });
          })
      });
    });
    instance.on('error', reject);
  });
}
