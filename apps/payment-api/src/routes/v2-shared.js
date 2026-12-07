import {
  getAdminToken,
  getObserverToken,
  safeEqual
} from '@youpi/common';
import {
  DomainError,
  ServiceUnavailableError,
  classifyPostgresError
} from '@youpi/db/pg';
import { HttpServer } from '../server.js';

export function getBearerToken(req) {
  const header = req.headers['authorization'] || '';
  const match = /^Bearer\s+(.+)$/i.exec(header);
  return match ? match[1].trim() : '';
}

export function isAdminTokenPresent(req) {
  const token = getBearerToken(req);
  return Boolean(token) && safeEqual(token, getAdminToken());
}

export function isObserverTokenPresent(req) {
  const token = getBearerToken(req);
  return Boolean(token) && (safeEqual(token, getObserverToken()) || safeEqual(token, getAdminToken()));
}

export function isCronOrAdminAuthorized(req) {
  if (isAdminTokenPresent(req)) return true;
  const cronSecret = process.env.CRON_SECRET;
  const token = getBearerToken(req);
  return Boolean(cronSecret && token && safeEqual(token, cronSecret));
}

export async function authenticateMerchantRequest(req, merchantRepo) {
  const rawKey =
    req.headers['x-merchant-key'] ||
    (getBearerToken(req).startsWith('yp_') ? getBearerToken(req) : '');
  if (!rawKey) return null;

  const auth = await merchantRepo.authenticateApiKey(rawKey);
  if (!auth) return { valid: false, reason: 'INVALID_MERCHANT_API_KEY' };

  const headerMerchantId = req.headers['x-merchant-id'];
  if (headerMerchantId && String(headerMerchantId).trim() !== auth.merchantId) {
    return { valid: false, status: 403, reason: 'MERCHANT_TENANT_MISMATCH' };
  }
  return { valid: true, auth };
}

export function sanitizeErrorMessage(msg) {
  return String(msg || 'Database unreachable')
    .replace(/(postgres(?:ql)?|rediss?):\/\/[^@\s]+@/gi, '$1://[REDACTED]@')
    .replace(/\bsttok_[A-Za-z0-9._-]+\b/g, 'sttok_[REDACTED]')
    .replace(/\byp_(?:live|test)_[A-Za-z0-9._-]+\b/g, 'yp_[REDACTED]')
    .replace(/\bwhsec_[A-Za-z0-9._-]+\b/g, 'whsec_[REDACTED]');
}

export function handleV2RouteError(res, err) {
  const resolved = err instanceof DomainError ? err : classifyPostgresError(err);
  if (resolved instanceof ServiceUnavailableError) {
    const retryAfter = Math.max(1, Number(resolved.retryAfterSeconds || 2));
    res.setHeader('Retry-After', String(retryAfter));
    console.error('[payment-api/v2] Service unavailable:', resolved.code, sanitizeErrorMessage(resolved.message));
    return HttpServer.json(res, 503, {
      error: sanitizeErrorMessage(resolved.message),
      code: resolved.code || 'SERVICE_UNAVAILABLE',
      retryAfterSeconds: retryAfter,
      recoveryAction: 'POLL_STATUS_OR_RETRY_WITH_IDEMPOTENCY_KEY',
      details: resolved.details || {}
    });
  }
  if (resolved instanceof DomainError) {
    return HttpServer.json(res, resolved.httpStatus || 400, {
      error: sanitizeErrorMessage(resolved.message),
      code: resolved.code,
      details: resolved.details || {}
    });
  }
  if (err?.message === 'Payload Too Large') {
    return HttpServer.json(res, 413, { error: 'Payload too large', code: 'PAYLOAD_TOO_LARGE' });
  }
  if (err?.message === 'Invalid JSON body' || err?.message === 'Malformed JSON body') {
    return HttpServer.json(res, 400, { error: 'Malformed JSON body', code: 'INVALID_JSON' });
  }
  console.error('[payment-api/v2] Unhandled route error:', sanitizeErrorMessage(err?.message));
  return HttpServer.json(res, 500, { error: 'Internal Server Error', code: 'INTERNAL_ERROR' });
}

export async function enforceAuthenticatedMerchantRateLimit(rateLimiter, req, res, merchCheck, pathname) {
  if (!rateLimiter || typeof rateLimiter.checkAuthenticatedMerchant !== 'function' || !merchCheck?.valid) {
    return false;
  }
  const rl = await rateLimiter.checkAuthenticatedMerchant(merchCheck.auth.merchantId, req, pathname);
  if (rl.allowed) return false;
  res.setHeader('Retry-After', String(rl.retryAfterSeconds || 60));
  if (rl.providerUnavailable) {
    HttpServer.json(res, rl.statusCode || 503, {
      error: 'Rate-limit coordination backend temporarily unavailable. Please retry shortly.',
      code: rl.code || 'RATE_LIMIT_BACKEND_UNAVAILABLE',
      retryAfterSeconds: rl.retryAfterSeconds || 5
    });
    return true;
  }
  HttpServer.json(res, 429, {
    error: 'Too many requests for merchant account. Please retry shortly.',
    code: 'TOO_MANY_REQUESTS',
    group: rl.group,
    retryAfterSeconds: rl.retryAfterSeconds || 60
  });
  return true;
}

export function merchantHasWriteScope(auth) {
  const scopes = Array.isArray(auth?.scopes) ? auth.scopes : [];
  return scopes.includes('payments:write') || scopes.includes('merchant:write') || scopes.includes('*');
}
