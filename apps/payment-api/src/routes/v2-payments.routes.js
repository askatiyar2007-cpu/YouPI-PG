import {
  ActorRole,
  PaymentStatus,
  getInternalServiceToken,
  issueOrderStatusToken,
  isInternalServiceRequest,
  safeEqual,
  normalizeClientChannel,
  verifyOrderStatusToken
} from '@youpi/common';
import {
  classifyPostgresError
} from '@youpi/db/pg';
import { HttpServer } from '../server.js';
import {
  getBearerToken,
  isAdminTokenPresent,
  isObserverTokenPresent,
  isCronOrAdminAuthorized,
  authenticateMerchantRequest,
  sanitizeErrorMessage,
  handleV2RouteError as handleRouteError,
  enforceAuthenticatedMerchantRateLimit
} from './v2-shared.js';

function parseCookieValue(req, name) {
  const raw = req?.headers?.cookie;
  if (!raw || typeof raw !== 'string') return '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    if (part.slice(0, idx).trim() === name) {
      return part.slice(idx + 1).trim();
    }
  }
  return '';
}

function resolveRequestCheckoutBaseUrl(req, fallbackBase = null) {
  if (String(process.env.HOSTED_CHECKOUT_ENABLED || '').trim().toLowerCase() === 'false') {
    return null;
  }
  const configured = [
    fallbackBase,
    process.env.CHECKOUT_PUBLIC_URL,
    process.env.PUBLIC_APP_URL,
    process.env.CHECKOUT_PORTAL_URL,
    process.env.BASE_CHECKOUT_URL,
    process.env.CHECKOUT_BASE_URL
  ];
  for (const cand of configured) {
    const clean = typeof cand === 'string' ? cand.trim().replace(/\/+$/, '') : '';
    if (clean && /^https?:\/\//i.test(clean)) {
      return clean;
    }
  }
  if (String(process.env.HOSTED_CHECKOUT_ENABLED || '').trim().toLowerCase() === 'true') {
    const rawHost = String(req?.headers?.['x-forwarded-host'] || req?.headers?.host || '').split(',')[0].trim();
    if (rawHost && /^[a-z0-9.-]+(?::\d{1,5})?$/i.test(rawHost)) {
      const forwardedProto = String(req?.headers?.['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
      const proto = forwardedProto === 'http' || forwardedProto === 'https'
        ? forwardedProto
        : (/^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(rawHost) ? 'http' : 'https');
      return `${proto}://${rawHost}`;
    }
  }
  return null;
}

function attachCheckoutUrl(view, req, fallbackBase = null) {
  if (!view || !view.paymentOrderId) return view;
  if (view.checkoutUrl) return view;
  const base = resolveRequestCheckoutBaseUrl(req, fallbackBase);
  return {
    ...view,
    checkoutUrl: base ? `${base}/checkout/${encodeURIComponent(view.paymentOrderId)}` : null
  };
}

function isAuthorizedInternalRender(req) {
  if (isInternalServiceRequest(req)) return true;
  if (String(process.env.YOUPI_ALLOW_REMOTE_INTERNAL_RENDER || '').trim().toLowerCase() === 'true') {
    if (String(req?.headers?.['x-internal-render'] || '').toLowerCase() !== 'true') return false;
    const match = /^Bearer\s+(.+)$/i.exec(req?.headers?.authorization || '');
    const presented = (match ? match[1].trim() : '') || String(req?.headers?.['x-internal-token'] || '');
    return Boolean(presented) && safeEqual(presented, getInternalServiceToken());
  }
  return false;
}

/**
 * Registers client-neutral V2 PostgreSQL payment routes for StayKosh Web, Mobile, and API clients.
 */
export function registerV2PaymentRoutes(
  server,
  { pgDb, merchantRepo, paymentService, statementService = null, outboxWorker, jobRepo, rateLimiter = null, checkoutBaseUrl = null }
) {
  async function evaluateReadiness({ readyStatus = 'ok', includeOutbox = true } = {}) {
    if (typeof pgDb.hasAdmissionCapacity === 'function' && !pgDb.hasAdmissionCapacity()) {
      return {
        httpStatus: 503,
        retryAfterSeconds: 2,
        body: {
          status: 'degraded',
          code: 'DB_QUEUE_FULL',
          service: 'youpi-payment-api-v2',
          retryAfterSeconds: 2,
          database: {
            ok: false,
            capacityExhausted: true,
            pool: typeof pgDb.getPoolStats === 'function' ? pgDb.getPoolStats() : null
          }
        }
      };
    }

    try {
      const dbHealth = await pgDb.ping({ maxCacheAgeMs: 1000 });
      const body = {
        status: readyStatus,
        service: 'youpi-payment-api-v2',
        database: dbHealth
      };
      if (includeOutbox) {
        body.outboxWorker = { workerId: outboxWorker.workerId };
      }
      return { httpStatus: 200, body };
    } catch (err) {
      const resolved = classifyPostgresError(err);
      const retryAfter = Math.max(1, Number(resolved?.retryAfterSeconds || 2));
      return {
        httpStatus: 503,
        retryAfterSeconds: retryAfter,
        body: {
          status: 'degraded',
          code: resolved?.code || 'DB_CONNECTION_UNAVAILABLE',
          service: 'youpi-payment-api-v2',
          retryAfterSeconds: retryAfter,
          database: {
            ok: false,
            error: sanitizeErrorMessage(resolved?.message || err?.message)
          }
        }
      };
    }
  }

  // Pure process liveness probe (zero DB dependency so saturated DB never restarts healthy pods needlessly)
  server.get('/api/v2/health/live', async (_req, res) => {
    return HttpServer.json(res, 200, {
      status: 'alive',
      service: 'youpi-payment-api-v2',
      uptimeSeconds: Math.floor(process.uptime()),
      outboxWorker: {
        workerId: outboxWorker.workerId
      }
    });
  });

  // Capacity-aware & coalesced readiness probe
  server.get('/api/v2/health/ready', async (_req, res) => {
    const check = await evaluateReadiness({ readyStatus: 'ready', includeOutbox: true });
    if (check.retryAfterSeconds) {
      res.setHeader('Retry-After', String(check.retryAfterSeconds));
    }
    return HttpServer.json(res, check.httpStatus, check.body);
  });

  // Health check validating actual PostgreSQL connectivity & pool stats (never leaks DSN/secrets)
  server.get('/api/v2/health', async (_req, res) => {
    const check = await evaluateReadiness({ readyStatus: 'ok', includeOutbox: true });
    if (check.retryAfterSeconds) {
      res.setHeader('Retry-After', String(check.retryAfterSeconds));
    }
    return HttpServer.json(res, check.httpStatus, check.body);
  });

  // Alias `/health` when running standalone PostgreSQL server
  server.get('/health', async (_req, res) => {
    const check = await evaluateReadiness({ readyStatus: 'ok', includeOutbox: false });
    if (check.retryAfterSeconds) {
      res.setHeader('Retry-After', String(check.retryAfterSeconds));
    }
    return HttpServer.json(res, check.httpStatus, {
      status: check.httpStatus === 200 ? 'ok' : 'error',
      code: check.body.code,
      database: check.body.database,
      ...(check.httpStatus === 200 ? {} : { error: check.body.database?.error || 'Database unreachable' })
    });
  });

  // Admin-only non-sensitive operational visibility endpoint
  server.get('/api/v2/ops/metrics', async (req, res) => {
    const bearer = getBearerToken(req);
    if (!bearer) {
      return HttpServer.json(res, 401, {
        error: 'Admin authorization required',
        code: 'ADMIN_AUTH_REQUIRED'
      });
    }
    if (!isAdminTokenPresent(req)) {
      return HttpServer.json(res, 403, {
        error: 'Forbidden: admin token required for operational metrics',
        code: 'ADMIN_FORBIDDEN'
      });
    }

    const activeLimiter = rateLimiter || server.rateLimiter || null;
    const poolMetrics = typeof pgDb.getMetrics === 'function' ? pgDb.getMetrics() : pgDb.getPoolStats();
    const workerMetrics =
      typeof outboxWorker.getMetrics === 'function'
        ? outboxWorker.getMetrics()
        : { workerId: outboxWorker.workerId };

    let queueMetrics = null;
    let queueError = null;
    if (jobRepo && typeof jobRepo.getQueueMetrics === 'function') {
      try {
        queueMetrics = await jobRepo.getQueueMetrics();
      } catch (err) {
        queueError = sanitizeErrorMessage(err?.message || 'Queue metrics unavailable');
      }
    }

    return HttpServer.json(res, 200, {
      status: queueError ? 'degraded' : 'ok',
      service: 'youpi-payment-api-v2',
      pool: poolMetrics,
      rateLimiter: activeLimiter && typeof activeLimiter.getMetrics === 'function' ? activeLimiter.getMetrics() : null,
      outbox: {
        ...workerMetrics,
        ...(queueMetrics ? { queue: queueMetrics } : {}),
        ...(queueError ? { queueError } : {})
      },
      runtime: {
        nodeEnv: process.env.NODE_ENV || 'development',
        uptimeSeconds: Math.floor(process.uptime())
      }
    });
  });

  // Create concurrent payment order + Attempt #1 (DB-enforced Idempotency-Key + zero global VPA lock)
  server.post('/api/v2/payments/orders', async (req, res) => {
    try {
      const merchCheck = await authenticateMerchantRequest(req, merchantRepo);
      if (!merchCheck) {
        return HttpServer.json(res, 401, {
          error: 'Merchant API credential required (X-Merchant-Key or Bearer yp_...)',
          code: 'MERCHANT_AUTH_REQUIRED'
        });
      }
      if (!merchCheck.valid) {
        return HttpServer.json(res, merchCheck.status || 401, {
          error: 'Invalid or revoked merchant API credential',
          code: merchCheck.reason
        });
      }
      if (await enforceAuthenticatedMerchantRateLimit(rateLimiter, req, res, merchCheck, '/api/v2/payments/orders')) {
        return;
      }

      const body = await HttpServer.parseBody(req);
      const idempotencyKey =
        req.headers['idempotency-key'] || body.idempotencyKey || null;
      const clientChannel = normalizeClientChannel(
        req.headers['x-client-channel'] || body.clientChannel
      );

      const result = await paymentService.createOrReplayOrder({
        merchantId: merchCheck.auth.merchantId,
        merchantOrderId: body.merchantOrderId || body.orderId,
        idempotencyKey,
        amount: body.amount,
        amountPaise: body.amountPaise,
        currency: body.currency || 'INR',
        clientChannel,
        receivingAccountId: body.receivingAccountId || null,
        expiresInSeconds: body.expiresInSeconds ?? null,
        returnUrl: body.returnUrl || null,
        callbackUrl: body.callbackUrl || null,
        customer: body.customer || {},
        metadata: body.metadata || {},
        actorRole: ActorRole.MERCHANT,
        actorId: merchCheck.auth.keyId,
        authenticatedMerchant: merchCheck.auth
      });

      return HttpServer.json(res, result.httpStatus, attachCheckoutUrl(result.body, req, checkoutBaseUrl));
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Authenticated merchant recovery lookup by merchantOrderId (useful when POST create HTTP response is lost on mobile/web)
  server.get('/api/v2/payments/orders/by-merchant-order/:merchantOrderId/status', async (req, res, params) => {
    try {
      const merchCheck = await authenticateMerchantRequest(req, merchantRepo);
      if (!merchCheck) {
        return HttpServer.json(res, 401, { error: 'Merchant authentication required', code: 'MERCHANT_AUTH_REQUIRED' });
      }
      if (!merchCheck.valid) {
        return HttpServer.json(res, merchCheck.status || 401, { error: 'Invalid merchant API credential', code: merchCheck.reason });
      }
      if (
        await enforceAuthenticatedMerchantRateLimit(
          rateLimiter,
          req,
          res,
          merchCheck,
          `/api/v2/payments/orders/by-merchant-order/${params.merchantOrderId}/status`
        )
      ) {
        return;
      }
      const view = await paymentService.getOrderStatusByMerchantOrderId({
        merchantId: merchCheck.auth.merchantId,
        merchantOrderId: decodeURIComponent(params.merchantOrderId)
      });
      return HttpServer.json(res, 200, attachCheckoutUrl(view, req, checkoutBaseUrl));
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Read order status + active attempt (requires merchant API key, admin bearer, or signed X-Status-Token capability)
  server.get('/api/v2/payments/orders/:id/status', async (req, res, params) => {
    try {
      const parsedUrl = new URL(req.url, 'http://localhost');
      if (
        parsedUrl.searchParams.has('statusToken') ||
        parsedUrl.searchParams.has('status_token') ||
        parsedUrl.searchParams.has('token')
      ) {
        return HttpServer.json(res, 400, {
          error: 'Status tokens must be sent in X-Status-Token or Authorization header, never in URL query parameters',
          code: 'STATUS_TOKEN_IN_URL_FORBIDDEN'
        });
      }
      const merchCheck = await authenticateMerchantRequest(req, merchantRepo);
      const isAdmin = isAdminTokenPresent(req);
      if (merchCheck && !merchCheck.valid) {
        return HttpServer.json(res, merchCheck.status || 401, {
          error: 'Invalid merchant API credential',
          code: merchCheck.reason
        });
      }
      if (merchCheck?.valid) {
        if (
          await enforceAuthenticatedMerchantRateLimit(
            rateLimiter,
            req,
            res,
            merchCheck,
            `/api/v2/payments/orders/${params.id}/status`
          )
        ) {
          return;
        }
      }

      let tokenCheck = null;
      if (!merchCheck?.valid && !isAdmin) {
        const headerTok = typeof req.headers['x-status-token'] === 'string' ? req.headers['x-status-token'].trim() : '';
        const bearerTok = getBearerToken(req);
        const presentedStatusToken = headerTok || (bearerTok.startsWith('sttok_') ? bearerTok : '');
        if (!presentedStatusToken) {
          return HttpServer.json(res, 401, {
            error: 'Authorization required (X-Status-Token, Bearer sttok_..., merchant API key, or admin bearer)',
            code: 'STATUS_AUTH_REQUIRED'
          });
        }
        const studentHint =
          typeof req.headers['x-student-id'] === 'string' ? req.headers['x-student-id'].trim() : null;
        tokenCheck = verifyOrderStatusToken(presentedStatusToken, params.id, {
          expectedStudentId: studentHint || null
        });
        if (!tokenCheck.valid) {
          return HttpServer.json(res, tokenCheck.statusCode || 401, {
            error: 'Invalid, expired, or mismatched status token',
            code: tokenCheck.reason || 'INVALID_STATUS_TOKEN'
          });
        }
      }

      const merchantId = merchCheck?.valid ? merchCheck.auth.merchantId : null;
      const view = await paymentService.getOrderStatus({
        paymentOrderId: params.id,
        merchantId
      });

      const viewWithCheckout = attachCheckoutUrl(view, req, checkoutBaseUrl);
      if (!merchCheck?.valid && !isAdmin) {
        if (tokenCheck?.merchantId && tokenCheck.merchantId !== viewWithCheckout.merchantId) {
          return HttpServer.json(res, 403, {
            error: 'Status token does not belong to order merchant',
            code: 'STATUS_TOKEN_ORDER_MISMATCH'
          });
        }
        // Minimal public client status projection: omits attempt history, customer metadata, UTRs, and statusToken
        return HttpServer.json(res, 200, {
          paymentOrderId: viewWithCheckout.paymentOrderId,
          merchantOrderId: viewWithCheckout.merchantOrderId,
          status: viewWithCheckout.status,
          settlementState: viewWithCheckout.settlementState,
          reservationHeld: viewWithCheckout.reservationHeld,
          isUncertain: viewWithCheckout.isUncertain,
          awaitingReconciliation: viewWithCheckout.awaitingReconciliation,
          canRetry: viewWithCheckout.canRetry,
          canCancel: viewWithCheckout.canCancel,
          amount: viewWithCheckout.amount,
          amountPaise: viewWithCheckout.amountPaise,
          currency: viewWithCheckout.currency,
          clientChannel: viewWithCheckout.clientChannel,
          attemptId: viewWithCheckout.attemptId,
          checkoutUrl: viewWithCheckout.checkoutUrl,
          expiresAt: viewWithCheckout.expiresAt,
          updatedAt: viewWithCheckout.updatedAt
        });
      }

      return HttpServer.json(res, 200, viewWithCheckout);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Student submits payment ("I have paid") -> PENDING -> PROCESSING with reservationHeld = true
  server.post('/api/v2/payments/orders/:id/customer-submitted', async (req, res, params) => {
    try {
      const merchCheck = await authenticateMerchantRequest(req, merchantRepo);
      if (!merchCheck || !merchCheck.valid) {
        return HttpServer.json(res, merchCheck?.status || 401, {
          error: 'Merchant authentication required',
          code: merchCheck?.reason || 'AUTH_REQUIRED'
        });
      }
      if (
        await enforceAuthenticatedMerchantRateLimit(
          rateLimiter,
          req,
          res,
          merchCheck,
          `/api/v2/payments/orders/${params.id}/customer-submitted`
        )
      ) {
        return;
      }
      const body = await HttpServer.parseBody(req);
      const clientChannel = normalizeClientChannel(req.headers['x-client-channel'] || body.clientChannel);

      const view = await paymentService.markCustomerSubmittedPayment({
        paymentOrderId: params.id,
        merchantId: merchCheck.auth.merchantId,
        utr: body.utr || null,
        payerVpa: body.payerVpa || null,
        clientChannel,
        actorId: body.actorId || 'student-client'
      });
      return HttpServer.json(res, 200, view);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Verified attempt failure recording (uncertain PROCESSING / PENDING_VERIFICATION require ADMIN/RECONCILER)
  server.post('/api/v2/payments/orders/:id/fail', async (req, res, params) => {
    try {
      const isAdmin = isAdminTokenPresent(req);
      const merchCheck = isAdmin ? null : await authenticateMerchantRequest(req, merchantRepo);
      if (!isAdmin && (!merchCheck || !merchCheck.valid)) {
        return HttpServer.json(res, merchCheck?.status || 401, {
          error: 'Merchant or admin authentication required',
          code: merchCheck?.reason || 'AUTH_REQUIRED'
        });
      }
      if (
        !isAdmin &&
        (await enforceAuthenticatedMerchantRateLimit(
          rateLimiter,
          req,
          res,
          merchCheck,
          `/api/v2/payments/orders/${params.id}/fail`
        ))
      ) {
        return;
      }
      const body = await HttpServer.parseBody(req);
      if (isAdmin && (!body.merchantId || !String(body.merchantId).trim())) {
        return HttpServer.json(res, 400, {
          error: 'merchantId is required when failing an order with admin authorization',
          code: 'INVALID_REQUEST'
        });
      }
      const view = await paymentService.failOrder({
        paymentOrderId: params.id,
        merchantId: isAdmin ? String(body.merchantId).trim() : merchCheck.auth.merchantId,
        reason: body.reason || (isAdmin ? 'ADMIN_MARKED_FAILED' : 'VERIFIED_PSP_OR_CLIENT_FAILURE'),
        actorRole: isAdmin ? ActorRole.ADMIN : ActorRole.MERCHANT,
        actorId: isAdmin ? (body.actorId || 'admin') : merchCheck.auth.keyId,
        notes: body.notes || null,
        evidence: isAdmin ? (body.evidence || {}) : {},
        serverAuthContext: isAdmin
          ? { verified: true, role: ActorRole.ADMIN, actorId: body.actorId || 'admin' }
          : { verified: true, role: ActorRole.MERCHANT, actorId: merchCheck.auth.keyId }
      });
      return HttpServer.json(res, 200, view);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Student / merchant initiates retry -> creates NEW payment_attempts row without overwriting history
  server.post('/api/v2/payments/orders/:id/retry', async (req, res, params) => {
    try {
      const merchCheck = await authenticateMerchantRequest(req, merchantRepo);
      if (!merchCheck || !merchCheck.valid) {
        return HttpServer.json(res, merchCheck?.status || 401, {
          error: 'Merchant authentication required',
          code: merchCheck?.reason || 'AUTH_REQUIRED'
        });
      }
      if (
        await enforceAuthenticatedMerchantRateLimit(
          rateLimiter,
          req,
          res,
          merchCheck,
          `/api/v2/payments/orders/${params.id}/retry`
        )
      ) {
        return;
      }
      const body = await HttpServer.parseBody(req);
      const clientChannel = normalizeClientChannel(req.headers['x-client-channel'] || body.clientChannel);
      const idempotencyKey = req.headers['idempotency-key'] || body.idempotencyKey || null;

      const view = await paymentService.retryPaymentAttempt({
        paymentOrderId: params.id,
        merchantId: merchCheck.auth.merchantId,
        clientChannel,
        expiresInSeconds: body.expiresInSeconds ?? null,
        idempotencyKey,
        actorRole: ActorRole.MERCHANT,
        actorId: merchCheck.auth.keyId
      });
      return HttpServer.json(res, 201, attachCheckoutUrl(view, req, checkoutBaseUrl));
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Explicit cancellation before processing/uncertain hold
  server.post('/api/v2/payments/orders/:id/cancel', async (req, res, params) => {
    try {
      const merchCheck = await authenticateMerchantRequest(req, merchantRepo);
      if (!merchCheck || !merchCheck.valid) {
        return HttpServer.json(res, merchCheck?.status || 401, {
          error: 'Merchant authentication required',
          code: merchCheck?.reason || 'AUTH_REQUIRED'
        });
      }
      if (
        await enforceAuthenticatedMerchantRateLimit(
          rateLimiter,
          req,
          res,
          merchCheck,
          `/api/v2/payments/orders/${params.id}/cancel`
        )
      ) {
        return;
      }
      const body = await HttpServer.parseBody(req);
      const view = await paymentService.cancelOrder({
        paymentOrderId: params.id,
        merchantId: merchCheck.auth.merchantId,
        reason: body.reason || 'CANCELLED_BY_MERCHANT_OR_STUDENT',
        actorRole: ActorRole.MERCHANT,
        actorId: merchCheck.auth.keyId
      });
      return HttpServer.json(res, 200, view);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Observer signal ingestion (strict bearer token required — zero X-Device-Id bypass!)
  server.post('/api/v2/observers/events', async (req, res) => {
    try {
      if (!isObserverTokenPresent(req)) {
        return HttpServer.json(res, 401, {
          error: 'Observer or admin Bearer credential required',
          code: 'OBSERVER_AUTH_REQUIRED'
        });
      }
      const body = await HttpServer.parseBody(req);
      const result = await paymentService.ingestObservation({
        merchantId: body.merchantId,
        receivingAccountId: body.receivingAccountId,
        source: body.source || 'SMS_GATEWAY',
        externalEventId: body.externalEventId || null,
        amountPaise: body.amountPaise,
        utrNormalized: body.utr || body.utrNormalized || null,
        upiTrRef: body.upiTrRef || body.tr || null,
        senderVpa: body.senderVpa || null,
        observedAt: body.observedAt || new Date(),
        rawPayload: body.rawPayload || {}
      });
      return HttpServer.json(res, 200, result);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Authoritative bank-statement / admin reconciliation (observers strictly denied 403!)
  server.post('/api/v2/payments/orders/:id/reconcile', async (req, res, params) => {
    try {
      if (!isAdminTokenPresent(req)) {
        const status = isObserverTokenPresent(req) ? 403 : 401;
        return HttpServer.json(res, status, {
          error: status === 403
            ? 'Observers are forbidden from marking orders RECONCILED'
            : 'Admin or reconciler authorization required',
          code: status === 403 ? 'OBSERVER_FORBIDDEN_TO_RECONCILE' : 'ADMIN_AUTH_REQUIRED'
        });
      }
      const body = await HttpServer.parseBody(req);
      const view = await paymentService.reconcileOrder({
        merchantId: body.merchantId,
        paymentOrderId: params.id,
        bankReferenceUtr: body.utr || body.bankReferenceUtr || null,
        amountPaise: body.amountPaise ?? null,
        actorRole: body.actorRole === ActorRole.ADMIN ? ActorRole.ADMIN : ActorRole.RECONCILER,
        actorId: body.actorId || 'admin-reconciler',
        sourceType: body.sourceType || 'BANK_STATEMENT',
        manualOverride: Boolean(body.manualOverride),
        notes: body.notes || null,
        evidence: body.evidence || {}
      });
      if (view?.conflict) {
        return HttpServer.json(res, view.httpStatus || 409, view);
      }
      if (
        process.env.VERCEL === '1' &&
        process.env.OUTBOX_INLINE_DRAIN_ON_SETTLE !== 'false' &&
        typeof outboxWorker?.runOnce === 'function'
      ) {
        await outboxWorker.runOnce({ sweepTimeouts: false, maxJobs: 3, timeBudgetMs: 3500, skipGmailPoll: true }).catch(() => {});
      }
      return HttpServer.json(res, 200, view);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Initiate and complete refunds (RECONCILED -> REFUND_PENDING -> REFUNDED)
  server.post('/api/v2/payments/orders/:id/refund', async (req, res, params) => {
    try {
      if (!isAdminTokenPresent(req)) {
        return HttpServer.json(res, 401, { error: 'Admin authorization required', code: 'ADMIN_AUTH_REQUIRED' });
      }
      const body = await HttpServer.parseBody(req);
      const view = await paymentService.initiateRefund({
        merchantId: body.merchantId,
        paymentOrderId: params.id,
        reason: body.reason || 'REFUND_REQUESTED',
        actorRole: ActorRole.ADMIN,
        actorId: body.actorId || 'admin'
      });
      return HttpServer.json(res, 200, view);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  server.post('/api/v2/payments/orders/:id/refund-complete', async (req, res, params) => {
    try {
      if (!isAdminTokenPresent(req)) {
        return HttpServer.json(res, 401, { error: 'Admin authorization required', code: 'ADMIN_AUTH_REQUIRED' });
      }
      const body = await HttpServer.parseBody(req);
      const view = await paymentService.completeRefund({
        merchantId: body.merchantId,
        paymentOrderId: params.id,
        refundUtr: body.refundUtr || null,
        manualOverride: Boolean(body.manualOverride),
        notes: body.notes || null,
        evidence: body.evidence || {},
        actorRole: body.manualOverride ? ActorRole.ADMIN : ActorRole.RECONCILER,
        actorId: body.actorId || (body.manualOverride ? 'admin' : 'reconciler')
      });
      return HttpServer.json(res, 200, view);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Bank statement CSV import & V2 reconciliation (strict admin authorization; observers denied 403)
  server.post('/api/v2/admin/statements/import', async (req, res) => {
    try {
      if (!isAdminTokenPresent(req)) {
        const status = isObserverTokenPresent(req) ? 403 : 401;
        return HttpServer.json(res, status, {
          error:
            status === 403
              ? 'Observers are forbidden from importing bank statements'
              : 'Admin authorization required',
          code: status === 403 ? 'OBSERVER_FORBIDDEN' : 'ADMIN_AUTH_REQUIRED'
        });
      }
      if (!statementService) {
        return HttpServer.json(res, 503, {
          error: 'Statement reconciliation service unavailable',
          code: 'STATEMENT_SERVICE_UNAVAILABLE'
        });
      }
      const body = await HttpServer.parseBody(req);
      const summary = await statementService.importCsv({
        merchantId: body.merchantId,
        receivingAccountId: body.receivingAccountId,
        csvText: body.csvText ?? body.csv ?? '',
        actorId: body.actorId || 'admin-statement-importer'
      });
      if (
        process.env.VERCEL === '1' &&
        process.env.OUTBOX_INLINE_DRAIN_ON_SETTLE !== 'false' &&
        Number(summary?.reconciled || 0) > 0 &&
        typeof outboxWorker?.runOnce === 'function'
      ) {
        await outboxWorker.runOnce({ sweepTimeouts: false, maxJobs: 3, timeBudgetMs: 3500, skipGmailPoll: true }).catch(() => {});
      }
      return HttpServer.json(res, 200, summary);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Serverless-friendly outbox/timeout drain endpoint + job visibility (GET for Vercel Cron + POST for manual ops)
  async function handleJobsDrain(req, res) {
    try {
      if (!isCronOrAdminAuthorized(req)) {
        return HttpServer.json(res, 401, { error: 'Admin or CRON_SECRET required', code: 'AUTH_REQUIRED' });
      }
      const isGet = String(req.method || 'POST').toUpperCase() === 'GET';
      const maxJobs = req.query?.maxJobs ? Math.max(1, Math.min(25, Number(req.query.maxJobs))) : null;
      const timeBudgetMs = req.query?.timeBudgetMs
        ? Math.max(1000, Math.min(50000, Number(req.query.timeBudgetMs)))
        : null;
      const result = await outboxWorker.runOnce({
        sweepTimeouts: true,
        ...(maxJobs ? { maxJobs } : {}),
        ...(timeBudgetMs ? { timeBudgetMs } : {}),
        ...(isGet && req.query?.includeGmail !== 'true' ? { skipGmailPoll: true } : {})
      });
      return HttpServer.json(res, 200, { ok: true, ...result });
    } catch (err) {
      return handleRouteError(res, err);
    }
  }

  server.get('/api/v2/jobs/drain', handleJobsDrain);
  server.post('/api/v2/jobs/drain', handleJobsDrain);

  server.get('/api/v2/jobs', async (req, res) => {
    try {
      if (!isAdminTokenPresent(req)) {
        return HttpServer.json(res, 401, { error: 'Admin authorization required', code: 'ADMIN_AUTH_REQUIRED' });
      }
      const url = new URL(req.url, 'http://localhost');
      const status = url.searchParams.get('status') || null;
      const merchantId = url.searchParams.get('merchantId') || null;
      const paymentOrderId = url.searchParams.get('paymentOrderId') || null;
      const jobs = await jobRepo.listJobs({ merchantId, status, paymentOrderId, limit: 100 });
      return HttpServer.json(res, 200, { jobs });
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Active S2S Payment Aggregator sync (Cashfree PG GET /pg/orders/{id}/payments)
  server.post('/api/v2/payments/orders/:id/sync', async (req, res, params) => {
    try {
      const isAdmin = isAdminTokenPresent(req);
      const merchCheck = await authenticateMerchantRequest(req, merchantRepo);
      if (!isAdmin && (!merchCheck || !merchCheck.valid)) {
        return HttpServer.json(res, merchCheck?.status || 401, {
          error: 'Merchant API key or Admin Bearer authorization required',
          code: merchCheck?.reason || 'AUTH_REQUIRED'
        });
      }
      if (
        merchCheck?.valid &&
        (await enforceAuthenticatedMerchantRateLimit(
          rateLimiter,
          req,
          res,
          merchCheck,
          `/api/v2/payments/orders/${params.id}/sync`
        ))
      ) {
        return;
      }
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const merchantId = merchCheck?.valid ? merchCheck.auth.merchantId : String(body?.merchantId || '').trim();
      if (!merchantId) {
        return HttpServer.json(res, 400, { error: 'merchantId is required when invoking via admin', code: 'INVALID_REQUEST' });
      }
      const result = await paymentService.syncOrderWithProvider({
        merchantId,
        paymentOrderId: params.id,
        actorId: merchCheck?.valid ? merchCheck.auth.keyId : 'admin_sync'
      });
      return HttpServer.json(res, result?.conflict ? 409 : 200, result);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // Authoritative Cashfree PG Inbound Webhook Endpoint (Signature + S2S Double-Verified)
  server.post('/api/v2/providers/cashfree/webhook', async (req, res) => {
    try {
      const body = await HttpServer.parseBody(req);
      const result = await paymentService.handleProviderWebhook({
        provider: 'CASHFREE_PG',
        rawBody: req.rawBody ?? JSON.stringify(body),
        headers: req.headers || {},
        body
      });
      return HttpServer.json(res, result.httpStatus || 200, result);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  // ===========================================================================
  // V2 HOSTED CHECKOUT PORTAL BRIDGE (Mounted in PostgreSQL API; strict redaction)
  // ===========================================================================

  async function resolveAuthorizedCheckoutContext(req, res, paymentOrderId, routePattern) {
    const parsedUrl = new URL(req.url, 'http://localhost');
    if (
      parsedUrl.searchParams.has('statusToken') ||
      parsedUrl.searchParams.has('status_token') ||
      parsedUrl.searchParams.has('token')
    ) {
      HttpServer.json(res, 400, {
        error: 'Status tokens must not be transmitted in URL query parameters',
        code: 'STATUS_TOKEN_IN_URL_FORBIDDEN'
      });
      return null;
    }

    const isInternal = isAuthorizedInternalRender(req);
    const isAdmin = isAdminTokenPresent(req);
    const merchCheck = await authenticateMerchantRequest(req, merchantRepo);

    if (merchCheck && !merchCheck.valid) {
      HttpServer.json(res, merchCheck.status || 401, {
        error: 'Invalid merchant API credential',
        code: merchCheck.reason
      });
      return null;
    }
    if (merchCheck?.valid) {
      if (await enforceAuthenticatedMerchantRateLimit(rateLimiter, req, res, merchCheck, routePattern)) {
        return null;
      }
    }

    let tokenCheck = null;
    if (!isInternal && !isAdmin && !merchCheck?.valid) {
      const headerTok = typeof req.headers['x-status-token'] === 'string' ? req.headers['x-status-token'].trim() : '';
      const bearerTok = getBearerToken(req);
      const cookieTok = parseCookieValue(req, 'ypg_checkout');
      const presentedToken = headerTok || (bearerTok.startsWith('sttok_') ? bearerTok : '') || cookieTok;

      if (!presentedToken) {
        HttpServer.json(res, 401, {
          error: 'Checkout session authorization required (HttpOnly cookie, X-Status-Token, or merchant key)',
          code: 'CHECKOUT_AUTH_REQUIRED'
        });
        return null;
      }
      const studentHint =
        typeof req.headers['x-student-id'] === 'string' ? req.headers['x-student-id'].trim() : null;
      tokenCheck = verifyOrderStatusToken(presentedToken, paymentOrderId, {
        expectedStudentId: studentHint || null
      });
      if (!tokenCheck.valid) {
        HttpServer.json(res, tokenCheck.statusCode || 401, {
          error: 'Invalid, expired, or mismatched checkout authorization',
          code: tokenCheck.reason || 'INVALID_STATUS_TOKEN'
        });
        return null;
      }
    }

    const checkoutState = await paymentService.getCheckoutOrderState({
      paymentOrderId,
      merchantId: merchCheck?.valid ? merchCheck.auth.merchantId : null
    });

    if (tokenCheck?.merchantId && tokenCheck.merchantId !== checkoutState.merchantId) {
      HttpServer.json(res, 403, {
        error: 'Checkout token does not belong to order merchant',
        code: 'STATUS_TOKEN_ORDER_MISMATCH'
      });
      return null;
    }

    return {
      isInternal,
      isAdmin,
      merchAuth: merchCheck?.valid ? merchCheck.auth : null,
      checkoutState
    };
  }

  server.get('/api/v2/checkout/:id/state', async (req, res, params) => {
    try {
      const ctx = await resolveAuthorizedCheckoutContext(
        req,
        res,
        params.id,
        `/api/v2/checkout/${params.id}/state`
      );
      if (!ctx) return;

      if (ctx.isInternal) {
        const cookieToken = issueOrderStatusToken({
          paymentOrderId: ctx.checkoutState.paymentOrderId,
          merchantId: ctx.checkoutState.merchantId,
          studentId: null
        });
        const maxAge = Math.max(300, Number(ctx.checkoutState.timeRemainingSeconds || 0) + 300);
        const isHttps =
          String(process.env.NODE_ENV || '').toLowerCase() === 'production' ||
          String(req.headers['x-forwarded-proto'] || '').toLowerCase() === 'https';
        res.setHeader(
          'Set-Cookie',
          `ypg_checkout=${cookieToken}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${isHttps ? '; Secure' : ''}`
        );
      }

      return HttpServer.json(res, 200, ctx.checkoutState);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  server.post('/api/v2/checkout/:id/customer-submitted', async (req, res, params) => {
    try {
      const ctx = await resolveAuthorizedCheckoutContext(
        req,
        res,
        params.id,
        `/api/v2/checkout/${params.id}/customer-submitted`
      );
      if (!ctx) return;

      const body = await HttpServer.parseBody(req);
      const clientChannel = normalizeClientChannel(req.headers['x-client-channel'] || body.clientChannel);

      await paymentService.markCustomerSubmittedPayment({
        paymentOrderId: params.id,
        merchantId: ctx.checkoutState.merchantId,
        utr: body.utr || null,
        payerVpa: body.payerVpa || null,
        clientChannel,
        actorId: ctx.merchAuth ? ctx.merchAuth.keyId : 'hosted-checkout-customer'
      });

      const updated = await paymentService.getCheckoutOrderState({
        paymentOrderId: params.id,
        merchantId: ctx.checkoutState.merchantId
      });
      return HttpServer.json(res, 200, updated);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  server.post('/api/v2/checkout/:id/retry', async (req, res, params) => {
    try {
      const ctx = await resolveAuthorizedCheckoutContext(
        req,
        res,
        params.id,
        `/api/v2/checkout/${params.id}/retry`
      );
      if (!ctx) return;

      const body = await HttpServer.parseBody(req);
      const clientChannel = normalizeClientChannel(req.headers['x-client-channel'] || body.clientChannel);
      const idempotencyKey = req.headers['idempotency-key'] || body.idempotencyKey || null;

      await paymentService.retryPaymentAttempt({
        paymentOrderId: params.id,
        merchantId: ctx.checkoutState.merchantId,
        clientChannel,
        expiresInSeconds: body.expiresInSeconds ?? null,
        idempotencyKey,
        actorRole: ctx.merchAuth ? ActorRole.MERCHANT : ActorRole.CUSTOMER,
        actorId: ctx.merchAuth ? ctx.merchAuth.keyId : 'hosted-checkout-customer'
      });

      const updated = await paymentService.getCheckoutOrderState({
        paymentOrderId: params.id,
        merchantId: ctx.checkoutState.merchantId
      });
      return HttpServer.json(res, 201, updated);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });

  server.post('/api/v2/checkout/:id/cancel', async (req, res, params) => {
    try {
      const ctx = await resolveAuthorizedCheckoutContext(
        req,
        res,
        params.id,
        `/api/v2/checkout/${params.id}/cancel`
      );
      if (!ctx) return;

      const body = await HttpServer.parseBody(req);
      await paymentService.cancelOrder({
        paymentOrderId: params.id,
        merchantId: ctx.checkoutState.merchantId,
        reason: body.reason || 'CANCELLED_FROM_HOSTED_CHECKOUT',
        actorRole: ctx.merchAuth ? ActorRole.MERCHANT : ActorRole.CUSTOMER,
        actorId: ctx.merchAuth ? ctx.merchAuth.keyId : 'hosted-checkout-customer'
      });

      const updated = await paymentService.getCheckoutOrderState({
        paymentOrderId: params.id,
        merchantId: ctx.checkoutState.merchantId
      });
      return HttpServer.json(res, 200, updated);
    } catch (err) {
      return handleRouteError(res, err);
    }
  });
}
