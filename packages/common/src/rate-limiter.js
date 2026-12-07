import crypto from 'node:crypto';

const DEFAULT_WINDOW_MS = 60_000;
const LUA_ATOMIC_WINDOW_INCR = `
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  ttl = tonumber(ARGV[1])
end
return { current, ttl }
`.trim();

/**
 * In-memory rate-limit backing store for single-process development, local tests, and fallback.
 * Explicitly declares `isDistributed = false` — NOT shared across multiple server instances.
 */
export class InMemoryRateLimitStore {
  constructor(options = {}) {
    this.isDistributed = false;
    this.backendName = 'in_memory_process_local';
    this.maxEntries = Math.max(100, Number(options.maxEntries ?? 25_000));
    this._buckets = new Map();
  }

  async checkAndIncrement({ scopeKey, windowMs, maxRequests, nowMs = Date.now() }) {
    if (this._buckets.size >= this.maxEntries) {
      for (const [k, entry] of this._buckets) {
        if (entry.resetAtMs <= nowMs) {
          this._buckets.delete(k);
        }
      }
      while (this._buckets.size >= this.maxEntries) {
        const oldestKey = this._buckets.keys().next().value;
        if (oldestKey === undefined) break;
        this._buckets.delete(oldestKey);
      }
    }

    let bucket = this._buckets.get(scopeKey);
    if (!bucket || bucket.resetAtMs <= nowMs) {
      bucket = { count: 0, resetAtMs: nowMs + windowMs };
      this._buckets.set(scopeKey, bucket);
    }

    bucket.count += 1;
    const allowed = bucket.count <= maxRequests;
    const remaining = Math.max(0, maxRequests - bucket.count);
    const retryAfterSeconds = Math.max(1, Math.ceil((bucket.resetAtMs - nowMs) / 1000));

    return {
      allowed,
      count: bucket.count,
      remaining,
      limit: maxRequests,
      resetAtMs: bucket.resetAtMs,
      retryAfterSeconds
    };
  }
}

/**
 * Shared multi-instance Redis / Upstash REST-compatible atomic rate-limit store.
 * Uses a single atomic Lua script (`INCR` + `PEXPIRE`) over HTTP POST so multiple
 * serverless functions or container replicas share strict distributed quotas without Redis NPM dependencies.
 */
export function normalizeRedisKeyPrefix(rawPrefix, fallback = 'youpi:rl:') {
  const candidate = String(rawPrefix || fallback).trim() || fallback;
  return candidate.endsWith(':') ? candidate : `${candidate}:`;
}

export class RedisRestRateLimitStore {
  /**
   * @param {{
   *   restUrl: string,
   *   restToken: string,
   *   keyPrefix?: string,
   *   timeoutMs?: number,
   *   fetchImpl?: typeof fetch
   * }} options
   */
  constructor(options = {}) {
    if (!options.restUrl || !options.restToken) {
      throw new Error('RedisRestRateLimitStore requires restUrl and restToken');
    }
    this.isDistributed = true;
    this.backendName = 'redis_rest_shared';
    this.restUrl = String(options.restUrl).replace(/\/+$/, '');
    this.restToken = String(options.restToken);
    const defaultPrefix =
      String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production'
        ? 'youpi:prod:rl:'
        : 'youpi:rl:';
    this.keyPrefix = normalizeRedisKeyPrefix(
      options.keyPrefix ?? process.env.RATE_LIMIT_KEY_PREFIX ?? process.env.YOUPI_REDIS_KEY_PREFIX ?? defaultPrefix,
      defaultPrefix
    );
    this.timeoutMs = Math.max(100, Number(options.timeoutMs ?? process.env.RATE_LIMIT_TIMEOUT_MS ?? 1500));
    this.fetchImpl = options.fetchImpl || globalThis.fetch;
  }

  async checkAndIncrement({ scopeKey, windowMs, maxRequests, nowMs = Date.now() }) {
    if (typeof this.fetchImpl !== 'function') {
      throw new Error('Fetch implementation unavailable for shared rate-limit store');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    if (typeof timer.unref === 'function') timer.unref();

    const redisKey = `${this.keyPrefix}${scopeKey}`;
    try {
      const response = await this.fetchImpl(this.restUrl, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${this.restToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(['EVAL', LUA_ATOMIC_WINDOW_INCR, '1', redisKey, String(windowMs)]),
        signal: controller.signal
      });

      if (!response.ok) {
        const err = new Error(`Shared rate-limit backend returned HTTP ${response.status}`);
        err.code = 'RATE_LIMIT_BACKEND_HTTP_ERROR';
        throw err;
      }

      const payload = await response.json();
      const raw = payload && typeof payload === 'object' && 'result' in payload ? payload.result : payload;
      if (!Array.isArray(raw) || raw.length < 2) {
        const err = new Error('Unexpected response shape from shared rate-limit backend');
        err.code = 'RATE_LIMIT_BACKEND_PROTOCOL_ERROR';
        throw err;
      }

      const count = Number(raw[0]);
      const pttl = Math.max(1000, Number(raw[1] > 0 ? raw[1] : windowMs));
      const resetAtMs = nowMs + pttl;
      const allowed = count <= maxRequests;
      const remaining = Math.max(0, maxRequests - count);
      const retryAfterSeconds = Math.max(1, Math.ceil(pttl / 1000));

      return {
        allowed,
        count,
        remaining,
        limit: maxRequests,
        resetAtMs,
        retryAfterSeconds
      };
    } finally {
      clearTimeout(timer);
    }
  }
}

function hashSubjectDigest(rawValue) {
  return crypto.createHash('sha256').update(String(rawValue)).digest('hex').slice(0, 16);
}

function resolveClientIp(req, options = {}) {
  const trustProxy = options.trustProxy ?? process.env.YOUPI_TRUST_PROXY === 'true';
  if (trustProxy) {
    const xff = req?.headers?.['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      return xff.split(',')[0].trim();
    }
  }
  return req?.socket?.remoteAddress || 'unknown';
}

/**
 * Classifies endpoint into isolated rate-limit policy groups so noisy traffic or one merchant
 * cannot starve critical authentication, webhook ingestion, status polling, or competing merchants.
 *
 * Pre-auth checks partition strictly by hashed client IP (never trusting unverified X-Merchant-Id
 * or spoofed key prefixes). Authenticated per-merchant quotas run separately via
 * `checkAuthenticatedMerchant(...)` after cryptographic API key verification.
 */
export function resolveRateLimitPolicy(method, pathname, options = {}) {
  const upperMethod = String(method || 'GET').toUpperCase();
  if (upperMethod === 'OPTIONS' || upperMethod === 'HEAD') {
    return null;
  }

  const windowMs = Math.max(1000, Number(options.windowMs ?? process.env.YOUPI_RATE_LIMIT_WINDOW_MS ?? DEFAULT_WINDOW_MS));
  const defaultLimit = Math.max(1, Number(options.rateLimitDefaultMax ?? process.env.YOUPI_RATE_LIMIT_MAX ?? 120));
  const v2OrderLimit = Math.max(1, Number(options.v2OrderRateLimitMax ?? process.env.YOUPI_V2_RATE_LIMIT_MAX ?? 5000));
  const getReadLimit = Math.max(
    1,
    Number(options.getReadRateLimitMax ?? options.readRateLimitMax ?? process.env.YOUPI_READ_RATE_LIMIT_MAX ?? 600)
  );
  const adminLimit = Math.max(1, Number(options.adminRateLimitMax ?? process.env.YOUPI_ADMIN_RATE_LIMIT_MAX ?? 60));
  const observerLimit = Math.max(1, Number(options.observerRateLimitMax ?? process.env.YOUPI_OBSERVER_RATE_LIMIT_MAX ?? 600));
  const otpLimit = Math.max(1, Number(options.otpRateLimitMax ?? process.env.YOUPI_OTP_RATE_LIMIT_MAX ?? 15));

  if (upperMethod === 'GET') {
    if (
      pathname === '/health' ||
      pathname === '/healthz' ||
      pathname === '/api/v2/health' ||
      pathname.startsWith('/api/v2/health/')
    ) {
      return null;
    }
    if (
      pathname.startsWith('/api/v2/ops/') ||
      pathname.startsWith('/api/v2/jobs') ||
      pathname.startsWith('/api/v2/admin/') ||
      pathname.startsWith('/api/v1/admin/')
    ) {
      return { group: 'auth-admin-read', maxRequests: adminLimit, windowMs, partitionBy: 'ip_and_group', sensitive: true };
    }
    return { group: 'status-read', maxRequests: getReadLimit, windowMs, partitionBy: 'ip_and_group', sensitive: false };
  }

  if (upperMethod !== 'POST' && upperMethod !== 'PUT' && upperMethod !== 'DELETE' && upperMethod !== 'PATCH') {
    return null;
  }

  if (/\/manual-utr$/.test(pathname)) {
    return { group: 'manual-utr', maxRequests: 8, windowMs, partitionBy: 'ip_and_path', sensitive: true };
  }
  if (pathname.startsWith('/api/v1/auth/') || /\/(otp|login|verify-otp|challenge)/.test(pathname)) {
    return { group: 'auth-otp', maxRequests: otpLimit, windowMs, partitionBy: 'ip_and_path', sensitive: true };
  }
  if (
    pathname.startsWith('/api/v1/admin/') ||
    pathname.startsWith('/api/v2/admin/') ||
    pathname.startsWith('/api/v2/jobs') ||
    /\/reconcile$/.test(pathname) ||
    /\/refund(-complete)?$/.test(pathname)
  ) {
    return { group: 'auth-admin', maxRequests: adminLimit, windowMs, partitionBy: 'ip_and_group', sensitive: true };
  }
  if (pathname.startsWith('/api/v2/observers/') || pathname.startsWith('/api/v1/pollers/')) {
    return { group: 'observer-webhook', maxRequests: observerLimit, windowMs, partitionBy: 'ip_and_group', sensitive: false };
  }
  if (pathname.startsWith('/api/v2/webhooks/') || pathname.startsWith('/api/v1/webhooks/')) {
    return { group: 'observer-webhook', maxRequests: observerLimit, windowMs, partitionBy: 'ip_and_group', sensitive: false };
  }
  if (pathname.startsWith('/api/v2/payments')) {
    return { group: 'v2-payments', maxRequests: v2OrderLimit, windowMs, partitionBy: 'ip_and_group', sensitive: false };
  }
  if (pathname.startsWith('/api/v2/merchant')) {
    return { group: 'v2-merchant', maxRequests: v2OrderLimit, windowMs, partitionBy: 'ip_and_group', sensitive: false };
  }
  if (pathname.startsWith('/api/v2/checkout/')) {
    return { group: 'v2-checkout-action', maxRequests: Math.max(defaultLimit, 120), windowMs, partitionBy: 'ip_and_path', sensitive: false };
  }
  if (pathname === '/api/v1/payments') {
    return { group: 'v1-payments-create', maxRequests: 20, windowMs, partitionBy: 'ip_and_group', sensitive: false };
  }
  return { group: 'default', maxRequests: defaultLimit, windowMs, partitionBy: 'ip_and_path', sensitive: false };
}

/**
 * Coordinates merchant-isolated, endpoint-specific rate limiting backed by either a shared
 * distributed store or explicit process-local store, with metrics, bounded emergency fallback,
 * and configurable failure handling.
 */
export class DistributedRateLimiter {
  /**
   * @param {{
   *   store?: InMemoryRateLimitStore | RedisRestRateLimitStore | { isDistributed: boolean, backendName: string, checkAndIncrement: Function },
   *   failureMode?: 'fail-closed' | 'fail-open',
   *   sensitiveFailureMode?: 'fail-closed' | 'fail-open',
   *   trustProxy?: boolean,
   *   windowMs?: number,
   *   rateLimitDefaultMax?: number,
   *   v2OrderRateLimitMax?: number,
   *   getReadRateLimitMax?: number,
   *   adminRateLimitMax?: number,
   *   observerRateLimitMax?: number,
   *   otpRateLimitMax?: number,
   *   degradedMaxRequests?: number
   * }} [options]
   */
  constructor(options = {}) {
    this.store = options.store || new InMemoryRateLimitStore();
    this.emergencyFallbackStore = new InMemoryRateLimitStore({ maxEntries: 5000 });
    this.failureMode = String(options.failureMode || process.env.YOUPI_RATE_LIMIT_FAILURE_MODE || 'fail-open').toLowerCase();
    this.sensitiveFailureMode = String(options.sensitiveFailureMode || process.env.YOUPI_SENSITIVE_RATE_LIMIT_FAILURE_MODE || 'fail-closed').toLowerCase();
    this.options = options;
    this.metrics = {
      allowedTotal: 0,
      rejectionsTotal: 0,
      providerErrorsTotal: 0,
      providerUnavailableRejectionsTotal: 0,
      degradedFallbackRejectionsTotal: 0,
      rejectionsByGroup: {}
    };
  }

  get isDistributed() {
    return Boolean(this.store?.isDistributed);
  }

  get backendName() {
    return String(this.store?.backendName || 'unknown');
  }

  async _runStoreCheck(scopeKey, policy) {
    try {
      const outcome = await this.store.checkAndIncrement({
        scopeKey,
        windowMs: policy.windowMs,
        maxRequests: policy.maxRequests
      });

      if (!outcome.allowed) {
        this.metrics.rejectionsTotal += 1;
        this.metrics.rejectionsByGroup[policy.group] = (this.metrics.rejectionsByGroup[policy.group] || 0) + 1;
      } else {
        this.metrics.allowedTotal += 1;
      }

      return {
        ...outcome,
        group: policy.group,
        isDistributed: this.isDistributed,
        backendName: this.backendName
      };
    } catch {
      this.metrics.providerErrorsTotal += 1;
      const mode = policy.sensitive ? this.sensitiveFailureMode : this.failureMode;
      if (mode === 'fail-closed') {
        this.metrics.providerUnavailableRejectionsTotal += 1;
        return {
          allowed: false,
          providerUnavailable: true,
          statusCode: 503,
          code: 'RATE_LIMIT_BACKEND_UNAVAILABLE',
          retryAfterSeconds: 5,
          group: policy.group,
          isDistributed: this.isDistributed,
          backendName: this.backendName
        };
      }

      // Bounded process-local emergency cap during fail-open outage so Redis drops never leave endpoints unbounded.
      const emergencyMax = Math.max(
        1,
        Math.min(
          policy.maxRequests,
          Number(this.options.degradedMaxRequests ?? Math.ceil(policy.maxRequests * 0.5))
        )
      );
      const fallbackOutcome = await this.emergencyFallbackStore.checkAndIncrement({
        scopeKey: `fallback:${scopeKey}`,
        windowMs: policy.windowMs,
        maxRequests: emergencyMax
      });

      if (!fallbackOutcome.allowed) {
        this.metrics.rejectionsTotal += 1;
        this.metrics.degradedFallbackRejectionsTotal += 1;
        this.metrics.rejectionsByGroup[policy.group] = (this.metrics.rejectionsByGroup[policy.group] || 0) + 1;
        return {
          ...fallbackOutcome,
          degradedFailOpen: true,
          emergencyLimitExceeded: true,
          group: policy.group,
          isDistributed: this.isDistributed,
          backendName: this.backendName
        };
      }

      this.metrics.allowedTotal += 1;
      return {
        ...fallbackOutcome,
        allowed: true,
        degradedFailOpen: true,
        group: policy.group,
        isDistributed: this.isDistributed,
        backendName: this.backendName
      };
    }
  }

  /**
   * Pre-authentication IP/path guard. Never inspects untrusted X-Merchant-Id headers or unverified keys.
   */
  async checkRequest(req, pathname) {
    const policy = resolveRateLimitPolicy(req?.method, pathname, this.options);
    if (!policy) {
      return { allowed: true, bypassed: true, isDistributed: this.isDistributed, backendName: this.backendName };
    }

    const ip = resolveClientIp(req, this.options);
    const subjectKey =
      policy.partitionBy === 'ip_and_path'
        ? `ip:${hashSubjectDigest(ip)}:${pathname}`
        : `ip:${hashSubjectDigest(ip)}`;

    return this._runStoreCheck(`${policy.group}:${subjectKey}`, policy);
  }

  /**
   * Post-authentication per-merchant quota check invoked strictly after cryptographic API-key verification.
   */
  async checkAuthenticatedMerchant(merchantId, req, pathname) {
    if (!merchantId) {
      return { allowed: true, bypassed: true, isDistributed: this.isDistributed, backendName: this.backendName };
    }
    const policy = resolveRateLimitPolicy(req?.method || 'POST', pathname, this.options);
    if (!policy) {
      return { allowed: true, bypassed: true, isDistributed: this.isDistributed, backendName: this.backendName };
    }
    const scopeKey = `${policy.group}:auth_merch:${hashSubjectDigest(String(merchantId))}`;
    return this._runStoreCheck(scopeKey, policy);
  }

  getMetrics() {
    return {
      isDistributed: this.isDistributed,
      backendName: this.backendName,
      failureMode: this.failureMode,
      sensitiveFailureMode: this.sensitiveFailureMode,
      allowedTotal: this.metrics.allowedTotal,
      rejectionsTotal: this.metrics.rejectionsTotal,
      providerErrorsTotal: this.metrics.providerErrorsTotal,
      providerUnavailableRejectionsTotal: this.metrics.providerUnavailableRejectionsTotal,
      degradedFallbackRejectionsTotal: this.metrics.degradedFallbackRejectionsTotal,
      rejectionsByGroup: { ...this.metrics.rejectionsByGroup }
    };
  }
}

/**
 * Factory selecting a shared Redis/Upstash REST rate limiter when configured, or explicit
 * process-local InMemoryRateLimitStore otherwise.
 * In NODE_ENV=production, distributed Redis is required unless explicitly opted into single-instance
 * operation via `YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT=true` or `allowInMemoryInProduction: true`.
 */
export function createRateLimiterFromEnv(options = {}) {
  if (options.rateLimiter) return options.rateLimiter;

  const restUrl =
    options.redisRestUrl ||
    process.env.RATE_LIMIT_REDIS_REST_URL ||
    process.env.UPSTASH_REDIS_REST_URL ||
    '';
  const restToken =
    options.redisRestToken ||
    process.env.RATE_LIMIT_REDIS_REST_TOKEN ||
    process.env.UPSTASH_REDIS_REST_TOKEN ||
    '';

  const isProd = String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production';
  const rawEnvPrefix = process.env.RATE_LIMIT_KEY_PREFIX ?? process.env.YOUPI_REDIS_KEY_PREFIX;
  const resolvedKeyPrefix = normalizeRedisKeyPrefix(
    options.keyPrefix ?? rawEnvPrefix ?? (isProd ? 'youpi:prod:rl:' : 'youpi:rl:'),
    isProd ? 'youpi:prod:rl:' : 'youpi:rl:'
  );

  if (isProd && !options.keyPrefix && /(?:^|:)(test|dev|staging|local)(?::|$)/i.test(resolvedKeyPrefix)) {
    const err = new Error(
      `Production Redis key prefix must be isolated from test/dev/staging namespaces (got "${resolvedKeyPrefix}")`
    );
    err.code = 'INVALID_RATE_LIMIT_KEY_PREFIX';
    throw err;
  }

  let store = options.rateLimitStore || null;
  if (!store && restUrl && restToken) {
    store = new RedisRestRateLimitStore({
      restUrl,
      restToken,
      keyPrefix: resolvedKeyPrefix,
      fetchImpl: options.fetchImpl
    });
  } else if (!store) {
    store = new InMemoryRateLimitStore(options);
  }
  const allowSingleInstanceInProd =
    Boolean(options.allowInMemoryInProduction) ||
    String(process.env.YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT || '').toLowerCase() === 'true';

  const requireDistributed =
    options.requireDistributedRateLimit !== undefined
      ? Boolean(options.requireDistributedRateLimit)
      : isProd
        ? !allowSingleInstanceInProd
        : String(process.env.YOUPI_REQUIRE_DISTRIBUTED_RATE_LIMIT || '').toLowerCase() === 'true';

  if (requireDistributed && !store.isDistributed) {
    const err = new Error(
      'Distributed rate-limit backend is required in NODE_ENV=production (configure RATE_LIMIT_REDIS_REST_URL and RATE_LIMIT_REDIS_REST_TOKEN, or set YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT=true for single-instance deployment).'
    );
    err.code = 'DISTRIBUTED_RATE_LIMIT_REQUIRED';
    throw err;
  }

  return new DistributedRateLimiter({ ...options, store });
}
