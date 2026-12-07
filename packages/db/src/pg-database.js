import pg from 'pg';
import {
  ConfigurationError,
  DatabaseCapacityError,
  DatabaseTimeoutError,
  DatabaseUnavailableError,
  classifyPostgresError
} from './pg-repositories/shared.js';

const { Pool } = pg;

const RETRYABLE_PG_CODES = new Set([
  '40001', // serialization_failure
  '40P01', // deadlock_detected
  '55P03'  // lock_not_available
]);

const INSECURE_SSL_MODES = new Set(['disable', 'allow', 'prefer', 'no-verify']);
const VERIFIED_SSL_MODES = new Set(['require', 'verify-ca', 'verify-full']);

/**
 * Validates and builds safe PostgreSQL pool configuration.
 * - Enforces fail-closed requirement that DATABASE_URL is configured unless a custom Pool/client is injected.
 * - Enforces certificate verification in NODE_ENV=production (rejects rejectUnauthorized: false and insecure sslmodes).
 * - Exposes bounded pool sizing and admission queue parameters for multi-instance deployments.
 */
export function resolvePostgresPoolConfig(options = {}) {
  const connectionString =
    options.connectionString ||
    options.databaseUrl ||
    process.env.DATABASE_URL ||
    process.env.POSTGRES_URL;

  if (!connectionString || typeof connectionString !== 'string' || !connectionString.trim()) {
    throw new ConfigurationError(
      'PostgreSQL DATABASE_URL is required. SQLite runtime fallback is disabled for PostgreSQL mode.',
      'DATABASE_URL_REQUIRED'
    );
  }

  const trimmed = connectionString.trim();
  if (!/^postgres(ql)?:\/\//i.test(trimmed)) {
    throw new ConfigurationError(
      'Invalid DATABASE_URL protocol: expected postgres:// or postgresql://',
      'INVALID_DATABASE_URL'
    );
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(trimmed);
  } catch {
    throw new ConfigurationError(
      'Invalid DATABASE_URL format: unable to parse PostgreSQL URL safely',
      'INVALID_DATABASE_URL'
    );
  }

  const isProduction = String(process.env.NODE_ENV || '').toLowerCase() === 'production';
  const sslMode = String(options.sslMode || process.env.PGSSLMODE || '').trim().toLowerCase();
  const urlSslMode = String(parsedUrl.searchParams.get('sslmode') || '').trim().toLowerCase();
  const effectiveSslMode = sslMode || urlSslMode;
  const rejectUnauthEnv = String(process.env.PG_SSL_REJECT_UNAUTHORIZED || '').trim().toLowerCase();

  // Production TLS enforcement: never disable certificate validation
  if (isProduction) {
    if (
      options.ssl === false ||
      (options.ssl && typeof options.ssl === 'object' && options.ssl.rejectUnauthorized === false) ||
      rejectUnauthEnv === 'false' ||
      INSECURE_SSL_MODES.has(effectiveSslMode)
    ) {
      throw new ConfigurationError(
        'Production PostgreSQL connections must enforce TLS certificate verification (rejectUnauthorized: false and insecure sslmode values are forbidden).',
        'INSECURE_POSTGRES_TLS'
      );
    }
  }

  const wantsSsl =
    options.ssl !== undefined
      ? options.ssl
      : VERIFIED_SSL_MODES.has(effectiveSslMode) || effectiveSslMode === 'no-verify' || isProduction
        ? {
            rejectUnauthorized:
              isProduction ||
              (effectiveSslMode !== 'no-verify' && rejectUnauthEnv !== 'false')
          }
        : false;

  const isServerless = Boolean(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME);
  const max = Math.max(1, Number(options.max ?? process.env.PG_POOL_MAX ?? (isServerless ? 5 : 20)));
  const min = Math.max(0, Math.min(max, Number(options.min ?? process.env.PG_POOL_MIN ?? (isServerless ? 0 : 2))));
  const maxWaiters = Math.max(
    0,
    Number(options.maxWaiters ?? process.env.PG_POOL_MAX_WAITERS ?? max * 4)
  );
  const connectionTimeoutMillis = Math.max(
    50,
    Number(options.connectionTimeoutMillis ?? process.env.PG_CONNECT_TIMEOUT_MS ?? 5000)
  );
  const acquireTimeoutMillis = Math.max(
    10,
    Number(
      options.acquireTimeoutMs ??
        options.acquireTimeoutMillis ??
        process.env.PG_ACQUIRE_TIMEOUT_MS ??
        connectionTimeoutMillis
    )
  );

  return {
    connectionString: trimmed,
    max,
    min,
    maxWaiters,
    acquireTimeoutMillis,
    idleTimeoutMillis: Number(
      options.idleTimeoutMillis ?? process.env.PG_IDLE_TIMEOUT_MS ?? (isServerless ? 5000 : 30000)
    ),
    ...(options.allowExitOnIdle !== undefined
      ? { allowExitOnIdle: Boolean(options.allowExitOnIdle) }
      : isServerless
        ? { allowExitOnIdle: true }
        : {}),
    connectionTimeoutMillis,
    statement_timeout: Number(options.statementTimeoutMs ?? process.env.PG_STATEMENT_TIMEOUT_MS ?? 10000),
    application_name: options.applicationName || 'youpi-pg-payment-api',
    ...(wantsSsl ? { ssl: wantsSsl } : {}),
    _tlsVerified: Boolean(
      wantsSsl === true ||
        (wantsSsl && typeof wantsSsl === 'object' && wantsSsl.rejectUnauthorized !== false)
    )
  };
}

function buildPoolOnlyConfig(resolved) {
  const { maxWaiters: _mw, acquireTimeoutMillis: _at, _tlsVerified: _tv, ...pgPoolOpts } = resolved;
  return pgPoolOpts;
}

/**
 * Production PostgreSQL persistence gateway built on pg.Pool with:
 * - Bounded admission control (`max` + `maxWaiters` + `acquireTimeoutMs`) preventing unbounded memory/wait pileups
 * - Guaranteed connection/slot release and broken-client eviction (`client.release(true)`)
 * - Classified 503 infrastructure errors (`DB_QUEUE_FULL`, `DB_CHECKOUT_TIMEOUT`, `DB_QUERY_TIMEOUT`, `DB_CONNECTION_UNAVAILABLE`)
 * - Safe bounded retry with jitter ONLY for PG serialization/deadlock conflicts or explicit idempotent/readOnly pre-work failures
 * - Cached/deduplicated health checks & safe non-sensitive metrics
 */
export class PgDatabase {
  /**
   * @param {{
   *   connectionString?: string,
   *   databaseUrl?: string,
   *   pool?: import('pg').Pool,
   *   max?: number,
   *   min?: number,
   *   maxWaiters?: number,
   *   acquireTimeoutMs?: number,
   *   idleTimeoutMillis?: number,
   *   connectionTimeoutMillis?: number,
   *   statementTimeoutMs?: number,
   *   ssl?: boolean | Record<string, unknown>,
   *   sslMode?: string,
   *   applicationName?: string
   * }} [options]
   */
  constructor(options = {}) {
    this.dialect = 'postgres';
    this._ownsPool = !options.pool;
    let resolvedConfig = null;

    if (options.pool) {
      this.pool = options.pool;
      this.poolMax = Math.max(1, Number(options.max ?? options.pool?.options?.max ?? process.env.PG_POOL_MAX ?? 20));
      this.maxWaiters = Math.max(
        0,
        Number(options.maxWaiters ?? process.env.PG_POOL_MAX_WAITERS ?? this.poolMax * 4)
      );
      this.acquireTimeoutMs = Math.max(
        10,
        Number(options.acquireTimeoutMs ?? process.env.PG_ACQUIRE_TIMEOUT_MS ?? process.env.PG_CONNECT_TIMEOUT_MS ?? 5000)
      );
      this.tlsVerified = options.tlsVerified !== undefined ? Boolean(options.tlsVerified) : true;
    } else {
      resolvedConfig = resolvePostgresPoolConfig(options);
      this.poolMax = resolvedConfig.max;
      this.maxWaiters = resolvedConfig.maxWaiters;
      this.acquireTimeoutMs = resolvedConfig.acquireTimeoutMillis;
      this.tlsVerified = resolvedConfig._tlsVerified;
      this.pool = new Pool(buildPoolOnlyConfig(resolvedConfig));
    }

    this._activeSlots = 0;
    this._waitQueue = [];
    this._pingCache = { expiresAt: 0, result: null, pending: null };

    this.metrics = {
      checkoutTimeouts: 0,
      queueRejections: 0,
      connectionErrors: 0,
      queryFailures: 0,
      disconnections: 0,
      transactionRetries: 0,
      maxObservedActive: 0,
      maxObservedWaiters: 0,
      totalAcquireWaitMs: 0,
      acquireCount: 0,
      lastHealthyAt: null,
      lastErrorAt: null,
      lastErrorCode: null
    };

    if (typeof this.pool.on === 'function') {
      this.pool.on('error', (err) => {
        this.metrics.disconnections += 1;
        this.metrics.lastErrorAt = new Date().toISOString();
        this.metrics.lastErrorCode = typeof err?.code === 'string' ? err.code : 'POOL_IDLE_ERROR';
        console.error('[youpi-pg/db] Unexpected idle PostgreSQL client error:', this.metrics.lastErrorCode);
      });
    }
  }

  async _acquireSlot() {
    if (this._activeSlots < this.poolMax && this._waitQueue.length === 0) {
      this._activeSlots += 1;
      if (this._activeSlots > this.metrics.maxObservedActive) {
        this.metrics.maxObservedActive = this._activeSlots;
      }
      this.metrics.acquireCount += 1;
      return 0;
    }

    if (this._waitQueue.length >= this.maxWaiters) {
      this.metrics.queueRejections += 1;
      this.metrics.lastErrorAt = new Date().toISOString();
      this.metrics.lastErrorCode = 'DB_QUEUE_FULL';
      throw new DatabaseCapacityError(
        'Database admission queue at capacity; do not fail payment—retry safely with same Idempotency-Key or poll status',
        {
          maxConcurrent: this.poolMax,
          maxWaiters: this.maxWaiters,
          queuedWaiters: this._waitQueue.length
        },
        2
      );
    }

    return new Promise((resolve, reject) => {
      const enqueuedAt = Date.now();
      const waiter = {
        settled: false,
        enqueuedAt,
        resolve,
        reject,
        timer: null
      };

      waiter.timer = setTimeout(() => {
        if (waiter.settled) return;
        waiter.settled = true;
        const idx = this._waitQueue.indexOf(waiter);
        if (idx >= 0) {
          this._waitQueue.splice(idx, 1);
        }
        this.metrics.checkoutTimeouts += 1;
        this.metrics.lastErrorAt = new Date().toISOString();
        this.metrics.lastErrorCode = 'DB_CHECKOUT_TIMEOUT';
        reject(
          new DatabaseTimeoutError(
            'Database connection checkout deadline exceeded; payment state preserved—poll order status before retrying',
            'DB_CHECKOUT_TIMEOUT',
            { acquireTimeoutMs: this.acquireTimeoutMs },
            2
          )
        );
      }, this.acquireTimeoutMs);

      if (typeof waiter.timer.unref === 'function') {
        waiter.timer.unref();
      }

      this._waitQueue.push(waiter);
      if (this._waitQueue.length > this.metrics.maxObservedWaiters) {
        this.metrics.maxObservedWaiters = this._waitQueue.length;
      }
    });
  }

  _releaseSlot() {
    while (this._waitQueue.length > 0) {
      const next = this._waitQueue.shift();
      if (!next || next.settled) continue;
      next.settled = true;
      if (next.timer) clearTimeout(next.timer);
      const waitMs = Math.max(0, Date.now() - next.enqueuedAt);
      this.metrics.totalAcquireWaitMs += waitMs;
      this.metrics.acquireCount += 1;
      next.resolve(waitMs);
      return;
    }
    this._activeSlots = Math.max(0, this._activeSlots - 1);
  }

  _attachLeasedClientGuard(client) {
    if (!client || typeof client.on !== 'function') {
      return { hasErrored: () => false, detach: () => {} };
    }
    let asyncErr = null;
    const onError = (err) => {
      if (!asyncErr) {
        asyncErr = err;
        this.metrics.disconnections += 1;
        this._recordInfraError(err);
      }
    };
    client.on('error', onError);
    return {
      hasErrored: () => Boolean(asyncErr),
      detach: () => {
        if (typeof client.off === 'function') {
          client.off('error', onError);
        } else if (typeof client.removeListener === 'function') {
          client.removeListener('error', onError);
        }
      }
    };
  }

  async _connectClientWithDeadline() {
    let timer = null;
    let timedOut = false;

    const connectPromise = this.pool.connect().then((client) => {
      if (timedOut && client && typeof client.release === 'function') {
        try {
          client.release(true);
        } catch {}
      }
      return client;
    });
    connectPromise.catch(() => {});

    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        this.metrics.checkoutTimeouts += 1;
        this.metrics.lastErrorAt = new Date().toISOString();
        this.metrics.lastErrorCode = 'DB_CHECKOUT_TIMEOUT';
        reject(
          new DatabaseTimeoutError(
            'Database pool.connect() deadline exceeded; payment state preserved—poll status before retrying',
            'DB_CHECKOUT_TIMEOUT',
            { acquireTimeoutMs: this.acquireTimeoutMs },
            2
          )
        );
      }, this.acquireTimeoutMs);
      if (typeof timer.unref === 'function') timer.unref();
    });

    try {
      return await Promise.race([connectPromise, timeoutPromise]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /**
   * Executes a single parameterized SQL query via pool (or injected tx client).
   * @param {string} sql
   * @param {unknown[]} [params]
   * @param {{ query: Function } | null} [client]
   * @param {{ readOnly?: boolean, idempotent?: boolean, maxRetries?: number }} [options]
   */
  async query(sql, params = [], client = null, options = {}) {
    if (client) {
      try {
        const res = await client.query(sql, params);
        this.metrics.lastHealthyAt = new Date().toISOString();
        return res;
      } catch (err) {
        this._recordInfraError(err);
        throw err;
      }
    }

    const allowRetry = Boolean(options.readOnly || options.idempotent);
    const maxRetries = allowRetry ? Math.max(0, Number(options.maxRetries ?? 1)) : 0;
    let attempt = 0;

    while (true) {
      let sleepMs = 0;
      let leasedClient = null;
      let clientGuard = null;
      let destroyClient = false;
      await this._acquireSlot();
      try {
        leasedClient = await this._connectClientWithDeadline();
        clientGuard = this._attachLeasedClientGuard(leasedClient);
        const res = await leasedClient.query(sql, params);
        this.metrics.lastHealthyAt = new Date().toISOString();
        return res;
      } catch (err) {
        const classified = classifyPostgresError(err);
        if (classified instanceof DatabaseUnavailableError || classified instanceof DatabaseTimeoutError || clientGuard?.hasErrored?.()) {
          destroyClient = true;
          if (!clientGuard?.hasErrored?.()) {
            this.metrics.disconnections += 1;
          }
        }
        if (allowRetry && classified instanceof DatabaseUnavailableError && attempt < maxRetries) {
          attempt += 1;
          this.metrics.transactionRetries += 1;
          sleepMs = Math.min(200, 20 * 2 ** (attempt - 1)) + Math.floor(Math.random() * 20);
        } else {
          this._recordInfraError(err, classified);
          if (classified) throw classified;
          throw err;
        }
      } finally {
        const hadAsyncError = clientGuard?.hasErrored?.() || false;
        clientGuard?.detach?.();
        if (leasedClient && typeof leasedClient.release === 'function') {
          try {
            leasedClient.release(destroyClient || hadAsyncError);
          } catch {
            try {
              leasedClient.release();
            } catch {}
          }
        }
        this._releaseSlot();
      }
      if (sleepMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, sleepMs));
      }
    }
  }

  _recordInfraError(err, preClassified = undefined) {
    const classified = preClassified !== undefined ? preClassified : classifyPostgresError(err);
    if (!classified) return;
    if (classified instanceof DatabaseUnavailableError) {
      this.metrics.connectionErrors += 1;
    } else if (classified instanceof DatabaseTimeoutError || classified.code === 'DB_TRANSIENT_CONFLICT') {
      this.metrics.queryFailures += 1;
    }
    this.metrics.lastErrorAt = new Date().toISOString();
    this.metrics.lastErrorCode = classified.code;
  }

  /**
   * Returns the first row or null.
   */
  async queryOne(sql, params = [], client = null, options = {}) {
    const result = await this.query(sql, params, client, options);
    return result.rows && result.rows.length > 0 ? result.rows[0] : null;
  }

  /**
   * Returns all rows.
   */
  async queryAll(sql, params = [], client = null, options = {}) {
    const result = await this.query(sql, params, client, options);
    return result.rows || [];
  }

  /**
   * Executes callback inside an explicit ACID PostgreSQL transaction with automatic
   * ROLLBACK on errors, safe broken-client destruction (`client.release(true)`), and
   * bounded jittered retry ONLY for serialization/deadlock conflicts or pre-execution/idempotent drops.
   *
   * @template T
   * @param {(client: import('pg').PoolClient) => Promise<T>} fn
   * @param {{ isolationLevel?: 'READ COMMITTED'|'REPEATABLE READ'|'SERIALIZABLE', maxRetries?: number, readOnly?: boolean, idempotent?: boolean }} [options]
   * @returns {Promise<T>}
   */
  async withTransaction(fn, options = {}) {
    const isolationLevel = options.isolationLevel || 'READ COMMITTED';
    const maxRetries = Math.max(0, Number(options.maxRetries ?? 2));
    const readOnlyClause = options.readOnly ? ' READ ONLY' : '';

    let attempt = 0;
    while (true) {
      let sleepBeforeRetryMs = 0;
      let client = null;
      let clientGuard = null;
      let startedWork = false;
      let destroyClient = false;

      await this._acquireSlot();
      try {
        client = await this._connectClientWithDeadline();
        clientGuard = this._attachLeasedClientGuard(client);
        await client.query(`BEGIN ISOLATION LEVEL ${isolationLevel}${readOnlyClause}`);
        startedWork = true;
        const result = await fn(client);
        await client.query('COMMIT');
        this.metrics.lastHealthyAt = new Date().toISOString();
        return result;
      } catch (err) {
        if (client && startedWork) {
          try {
            await client.query('ROLLBACK');
          } catch (rollbackErr) {
            destroyClient = true;
            this.metrics.disconnections += 1;
            console.error('[youpi-pg/db] Rollback error:', rollbackErr?.message || rollbackErr);
          }
        }

        const classified = classifyPostgresError(err);
        if (classified instanceof DatabaseUnavailableError || classified instanceof DatabaseTimeoutError || clientGuard?.hasErrored?.()) {
          destroyClient = true;
        }

        const code = err?.code;
        const isRetryablePgConflict = RETRYABLE_PG_CODES.has(code);
        const isSafeConnectionDrop =
          classified instanceof DatabaseUnavailableError &&
          (!startedWork || options.readOnly === true || options.idempotent === true);

        if ((isRetryablePgConflict || isSafeConnectionDrop) && attempt < maxRetries) {
          attempt += 1;
          this.metrics.transactionRetries += 1;
          const baseMs = Math.min(250, 15 * 2 ** (attempt - 1));
          sleepBeforeRetryMs = baseMs + Math.floor(Math.random() * 25);
        } else {
          this._recordInfraError(err, classified);
          if (classified) throw classified;
          throw err;
        }
      } finally {
        const hadAsyncError = clientGuard?.hasErrored?.() || false;
        clientGuard?.detach?.();
        if (client) {
          try {
            client.release(destroyClient || hadAsyncError);
          } catch {
            try {
              client.release();
            } catch {}
          }
        }
        this._releaseSlot();
      }

      if (sleepBeforeRetryMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, sleepBeforeRetryMs));
      }
    }
  }

  /**
   * Health probe verifying live PostgreSQL connectivity + PostgreSQL server version.
   * Supports bounded result caching & in-flight probe coalescing (`maxCacheAgeMs`) so
   * high-frequency readiness checks do not overload PostgreSQL.
   */
  async ping({ maxCacheAgeMs = 0 } = {}) {
    const now = Date.now();
    if (maxCacheAgeMs > 0 && this._pingCache.result && now < this._pingCache.expiresAt) {
      return {
        ...this._pingCache.result,
        pool: this.getPoolStats(),
        cached: true
      };
    }

    if (maxCacheAgeMs > 0 && this._pingCache.pending) {
      return this._pingCache.pending;
    }

    const executePing = async () => {
      const started = Date.now();
      const row = await this.queryOne(
        'SELECT NOW() AS server_time, version() AS server_version, current_database() AS database_name',
        [],
        null,
        { readOnly: true, maxRetries: 1 }
      );
      const res = {
        ok: true,
        dialect: 'postgres',
        latencyMs: Date.now() - started,
        serverTime: row?.server_time || null,
        serverVersion: row?.server_version || null,
        databaseName: row?.database_name || null,
        pool: this.getPoolStats(),
        cached: false
      };
      if (maxCacheAgeMs > 0) {
        this._pingCache.result = res;
        this._pingCache.expiresAt = Date.now() + maxCacheAgeMs;
      }
      return res;
    };

    if (maxCacheAgeMs > 0) {
      this._pingCache.pending = executePing().finally(() => {
        this._pingCache.pending = null;
      });
      return this._pingCache.pending;
    }

    return executePing();
  }

  /**
   * Returns true if admission capacity allows accepting new DB work.
   */
  hasAdmissionCapacity() {
    return this._activeSlots < this.poolMax || this._waitQueue.length < this.maxWaiters;
  }

  /**
   * Exposes non-sensitive pg.Pool metrics for telemetry and capacity monitoring.
   */
  getPoolStats() {
    return {
      max: this.poolMax,
      totalCount: Number(this.pool.totalCount ?? 0),
      idleCount: Number(this.pool.idleCount ?? 0),
      waitingCount: Number(this.pool.waitingCount ?? 0),
      activeSlots: this._activeSlots,
      queuedWaiters: this._waitQueue.length,
      maxWaiters: this.maxWaiters
    };
  }

  /**
   * Exposes detailed non-sensitive admission & infrastructure reliability metrics.
   */
  getMetrics() {
    const avgAcquireWaitMs =
      this.metrics.acquireCount > 0
        ? Number((this.metrics.totalAcquireWaitMs / this.metrics.acquireCount).toFixed(2))
        : 0;

    return {
      ...this.getPoolStats(),
      acquireTimeoutMs: this.acquireTimeoutMs,
      maxObservedActive: this.metrics.maxObservedActive,
      maxObservedWaiters: this.metrics.maxObservedWaiters,
      checkoutTimeouts: this.metrics.checkoutTimeouts,
      queueRejections: this.metrics.queueRejections,
      connectionErrors: this.metrics.connectionErrors,
      queryFailures: this.metrics.queryFailures,
      disconnections: this.metrics.disconnections,
      transactionRetries: this.metrics.transactionRetries,
      avgAcquireWaitMs,
      lastHealthyAt: this.metrics.lastHealthyAt,
      lastErrorAt: this.metrics.lastErrorAt,
      lastErrorCode: this.metrics.lastErrorCode,
      tlsVerified: this.tlsVerified
    };
  }

  async close() {
    this._pingCache.expiresAt = 0;
    this._pingCache.result = null;
    while (this._waitQueue.length > 0) {
      const waiter = this._waitQueue.shift();
      if (!waiter || waiter.settled) continue;
      waiter.settled = true;
      if (waiter.timer) clearTimeout(waiter.timer);
      waiter.reject(
        new DatabaseUnavailableError(
          'Database pool closed while request waiting for connection',
          'DB_POOL_CLOSED',
          {},
          2
        )
      );
    }
    if (this._ownsPool && typeof this.pool.end === 'function') {
      await this.pool.end();
    }
  }
}
