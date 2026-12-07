export interface RateLimitCheckResult {
  allowed: boolean;
  bypassed?: boolean;
  providerUnavailable?: boolean;
  degradedFailOpen?: boolean;
  emergencyLimitExceeded?: boolean;
  statusCode?: number;
  code?: string;
  count?: number;
  remaining?: number;
  limit?: number;
  resetAtMs?: number;
  retryAfterSeconds?: number;
  group?: string;
  isDistributed: boolean;
  backendName: string;
}

export interface RateLimitStore {
  isDistributed: boolean;
  backendName: string;
  checkAndIncrement(params: {
    scopeKey: string;
    windowMs: number;
    maxRequests: number;
    nowMs?: number;
  }): Promise<{
    allowed: boolean;
    count: number;
    remaining: number;
    limit: number;
    resetAtMs: number;
    retryAfterSeconds: number;
  }>;
}

export class InMemoryRateLimitStore implements RateLimitStore {
  isDistributed: boolean;
  backendName: string;
  constructor(options?: { maxEntries?: number });
  checkAndIncrement(params: {
    scopeKey: string;
    windowMs: number;
    maxRequests: number;
    nowMs?: number;
  }): Promise<{
    allowed: boolean;
    count: number;
    remaining: number;
    limit: number;
    resetAtMs: number;
    retryAfterSeconds: number;
  }>;
}

export class RedisRestRateLimitStore implements RateLimitStore {
  isDistributed: boolean;
  backendName: string;
  readonly keyPrefix: string;
  constructor(options: {
    restUrl: string;
    restToken: string;
    keyPrefix?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
  });
  checkAndIncrement(params: {
    scopeKey: string;
    windowMs: number;
    maxRequests: number;
    nowMs?: number;
  }): Promise<{
    allowed: boolean;
    count: number;
    remaining: number;
    limit: number;
    resetAtMs: number;
    retryAfterSeconds: number;
  }>;
}

export class DistributedRateLimiter {
  readonly isDistributed: boolean;
  readonly backendName: string;
  constructor(options?: Record<string, unknown>);
  checkRequest(req: unknown, pathname: string): Promise<RateLimitCheckResult>;
  checkAuthenticatedMerchant(merchantId: string, req: unknown, pathname: string): Promise<RateLimitCheckResult>;
  getMetrics(): {
    isDistributed: boolean;
    backendName: string;
    failureMode: string;
    sensitiveFailureMode: string;
    allowedTotal: number;
    rejectionsTotal: number;
    providerErrorsTotal: number;
    providerUnavailableRejectionsTotal: number;
    degradedFallbackRejectionsTotal: number;
    rejectionsByGroup: Record<string, number>;
  };
}

export function resolveRateLimitPolicy(
  method: string,
  pathname: string,
  options?: Record<string, unknown>
): {
  group: string;
  maxRequests: number;
  windowMs: number;
  partitionBy: string;
  sensitive: boolean;
} | null;

export function createRateLimiterFromEnv(options?: Record<string, unknown>): DistributedRateLimiter;
