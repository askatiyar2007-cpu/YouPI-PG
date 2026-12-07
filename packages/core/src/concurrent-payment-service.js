import crypto from 'node:crypto';
import {
  PaymentStatus,
  ActorRole,
  RECONCILIATION_SETTLEMENT_SOURCE_TYPES,
  toPaise,
  buildConcurrentUpiUri,
  normalizeClientChannel,
  canonicalRequestHash,
  sanitizeClientPaymentView,
  issueOrderStatusToken
} from '@youpi/common';
import {
  PgMerchantRepository,
  PgIdempotencyRepository,
  PgPaymentOrderRepository,
  PgObservationRepository,
  PgBackgroundJobRepository,
  PgObserverInfraRepository,
  newId,
  DomainError,
  IdempotencyConflictError,
  InvalidStateTransitionError,
  DuplicateUtrError
} from '@youpi/db/pg';
import { PaymentProviderRegistry } from './providers/provider-registry.js';
import { CashfreePgProvider } from './providers/cashfree-pg.provider.js';

const DEFAULT_MATCH_WINDOW_MS = 30 * 60 * 1000;

export function generateUpiTrRef(merchantId = 'MERCH') {
  const prefix = String(merchantId).replace(/[^a-zA-Z0-9]/g, '').slice(0, 6).toUpperCase() || 'YOUPI';
  const ts = Date.now().toString(36).toUpperCase();
  const rnd = crypto.randomBytes(6).toString('hex').toUpperCase();
  return `YPI${prefix}${ts}${rnd}`.slice(0, 35);
}

/**
 * Concurrent Multi-Student / Multi-Order Payment Engine backed exclusively by PostgreSQL.
 *
 * Key invariants:
 * - Zero global single-VPA mutex: unlimited concurrent orders (including identical amounts) execute independently.
 * - Strict DB idempotency on `(merchant_id, operation, idempotency_key)` + payload hash conflict rejection.
 * - Full `payment_attempts` retry history preserved forever.
 * - Uncertain states (`PROCESSING`, `OBSERVED_SUCCESS`, `PENDING_VERIFICATION`, `MANUAL_REVIEW`, `REFUND_PENDING`)
 *   hold `reservation_held = true` so callers never release rooms/seats prematurely.
 * - Observers (`GMAIL`, `GOOGLE_MESSAGES`, `SMS_GATEWAY`) can only attribute to `OBSERVED_SUCCESS` or escalate
 *   to `MANUAL_REVIEW`; only `RECONCILER` / `ADMIN` can move orders to `RECONCILED`.
 */
const GENERIC_AUDIT_REASONS = new Set([
  'payment_failed',
  'admin_marked_failed',
  'verified_psp_or_client_failure',
  'cancelled_by_caller',
  'cancelled_by_merchant_or_student',
  'admin',
  'override',
  'manual',
  'cancel',
  'failed',
  'reason',
  'check',
  'test',
  'testing'
]);

const NON_EVIDENCE_CONTROL_KEYS = new Set([
  'manualOverride',
  'hasAuthoritativeFailure',
  'action',
  'actorRole',
  'actorId'
]);

function hasConcreteEvidenceContent(evidence) {
  if (!evidence || typeof evidence !== 'object' || Array.isArray(evidence)) {
    return false;
  }
  for (const [key, val] of Object.entries(evidence)) {
    if (NON_EVIDENCE_CONTROL_KEYS.has(key)) continue;
    if (typeof val === 'string' && val.trim().length >= 3) return true;
    if (typeof val === 'number' && Number.isFinite(val)) return true;
    if (typeof val === 'boolean' && val === true && /verified|confirmed/i.test(key)) return true;
    if (Array.isArray(val) && val.some((item) => typeof item === 'string' && item.trim().length >= 3)) {
      return true;
    }
    if (val && typeof val === 'object' && !Array.isArray(val) && hasConcreteEvidenceContent(val)) {
      return true;
    }
  }
  return false;
}

function validateAuditNotesText(rawNotes, actionLabel = 'Manual override') {
  const trimmed = String(rawNotes || '').trim();
  if (trimmed.length < 12) {
    throw new DomainError(
      `${actionLabel} requires descriptive audit notes (>= 12 chars, >= 2 words)`,
      'MISSING_OVERRIDE_NOTES',
      400
    );
  }
  const lower = trimmed.toLowerCase();
  if (GENERIC_AUDIT_REASONS.has(lower)) {
    throw new DomainError(
      `${actionLabel} audit notes cannot use generic placeholder text`,
      'MISSING_OVERRIDE_NOTES',
      400
    );
  }
  if (/^(.)\1+$/.test(trimmed) || /^(.{1,3})\1+$/.test(trimmed)) {
    throw new DomainError(
      `${actionLabel} audit notes contain repeated characters and insufficient detail`,
      'MISSING_OVERRIDE_NOTES',
      400
    );
  }
  const meaningfulTokens = trimmed.split(/\s+/).filter((tok) => /[a-zA-Z0-9]{2,}/.test(tok));
  if (meaningfulTokens.length < 2) {
    throw new DomainError(
      `${actionLabel} audit notes must include specific diagnostic context (>= 2 tokens)`,
      'MISSING_OVERRIDE_NOTES',
      400
    );
  }
  return trimmed;
}

export class ConcurrentPaymentService {
  /**
   * @param {import('@youpi/db').PgDatabase} pgDb
   * @param {{
   *   merchantRepo?: PgMerchantRepository,
   *   idempotencyRepo?: PgIdempotencyRepository,
   *   orderRepo?: PgPaymentOrderRepository,
   *   observationRepo?: PgObservationRepository,
   *   jobRepo?: PgBackgroundJobRepository,
   *   matchWindowMs?: number
   * }} [deps]
   */
  constructor(pgDb, deps = {}) {
    if (!pgDb) {
      throw new Error('ConcurrentPaymentService requires a PostgreSQL PgDatabase instance');
    }
    this.db = pgDb;
    this.merchantRepo = deps.merchantRepo || new PgMerchantRepository(pgDb);
    this.idempotencyRepo = deps.idempotencyRepo || new PgIdempotencyRepository(pgDb);
    this.orderRepo = deps.orderRepo || new PgPaymentOrderRepository(pgDb);
    this.observationRepo = deps.observationRepo || new PgObservationRepository(pgDb);
    this.jobRepo = deps.jobRepo || new PgBackgroundJobRepository(pgDb);
    this.observerInfraRepo = deps.observerInfraRepo || new PgObserverInfraRepository(pgDb);
    this.providerRegistry = deps.providerRegistry || new PaymentProviderRegistry({ fetchImpl: deps.fetchImpl });
    this.cashfreeProvider = deps.cashfreeProvider || new CashfreePgProvider({ fetchImpl: deps.fetchImpl });
    this.matchWindowMs = Number(deps.matchWindowMs ?? DEFAULT_MATCH_WINDOW_MS);
    this.checkoutBaseUrl = deps.checkoutBaseUrl || null;
  }

  _resolveCheckoutBaseUrl(overrideBase = null) {
    if (String(process.env.HOSTED_CHECKOUT_ENABLED || '').trim().toLowerCase() === 'false') {
      return null;
    }
    const candidates = [
      overrideBase,
      this.checkoutBaseUrl,
      process.env.CHECKOUT_PUBLIC_URL,
      process.env.PUBLIC_APP_URL,
      process.env.CHECKOUT_PORTAL_URL,
      process.env.BASE_CHECKOUT_URL,
      process.env.CHECKOUT_BASE_URL
    ];
    for (const c of candidates) {
      const clean = typeof c === 'string' ? c.trim().replace(/\/+$/, '') : '';
      if (clean && /^https?:\/\//i.test(clean)) {
        return clean;
      }
    }
    return null;
  }

  _buildCheckoutUrl(paymentOrderId, checkoutBaseUrl = null) {
    const base = this._resolveCheckoutBaseUrl(checkoutBaseUrl);
    return base ? `${base}/checkout/${encodeURIComponent(paymentOrderId)}` : null;
  }

  _withCheckoutUrl(view, checkoutBaseUrl = null) {
    if (!view || !view.paymentOrderId) return view;
    const resolved = view.checkoutUrl || this._buildCheckoutUrl(view.paymentOrderId, checkoutBaseUrl);
    if (!resolved && view.checkoutUrl === undefined) {
      return { ...view, checkoutUrl: null };
    }
    return { ...view, checkoutUrl: resolved || null };
  }

  _resolveAmountPaise({ amountPaise, amount }) {
    if (amountPaise !== undefined && amountPaise !== null && String(amountPaise).trim() !== '') {
      const n = BigInt(String(amountPaise));
      if (n <= 0n) throw new DomainError('amountPaise must be greater than 0', 'INVALID_AMOUNT', 400);
      return n;
    }
    if (amount !== undefined && amount !== null) {
      return toPaise(amount);
    }
    throw new DomainError('Either amount or amountPaise is required', 'INVALID_AMOUNT', 400);
  }

  _withStatusToken(view, order = null) {
    if (!view || !view.paymentOrderId) return view;
    const studentId = order?.customerRef || view.metadata?.studentId || null;
    return {
      ...view,
      statusToken: issueOrderStatusToken({
        paymentOrderId: view.paymentOrderId,
        merchantId: view.merchantId,
        studentId
      })
    };
  }

  /**
   * Creates a new concurrent payment order + Attempt #1 atomically, OR replays an identical idempotent request.
   */
  async createOrReplayOrder({
    merchantId,
    merchantOrderId,
    idempotencyKey = null,
    amount = null,
    amountPaise = null,
    currency = 'INR',
    clientChannel = 'WEB',
    receivingAccountId = null,
    expiresInSeconds = null,
    returnUrl = null,
    callbackUrl = null,
    customer = {},
    metadata = {},
    actorRole = ActorRole.MERCHANT,
    actorId = null,
    authenticatedMerchant = null
  }) {
    if (!merchantId || !merchantOrderId || !String(merchantOrderId).trim()) {
      throw new DomainError('merchantId and merchantOrderId are required', 'INVALID_REQUEST', 400);
    }

    const cleanOrderId = String(merchantOrderId).trim();
    const resolvedPaise = this._resolveAmountPaise({ amountPaise, amount });
    const normalizedChannel = normalizeClientChannel(clientChannel);
    const normalizedCurrency = String(currency || 'INR').trim().toUpperCase();
    const cleanIdempotencyKey = idempotencyKey ? String(idempotencyKey).trim() : null;

    const requestHash = canonicalRequestHash({
      merchantId,
      merchantOrderId: cleanOrderId,
      amountPaise: resolvedPaise.toString(),
      currency: normalizedCurrency,
      receivingAccountId: receivingAccountId || null,
      clientChannel: normalizedChannel,
      customerRef: customer?.studentId || customer?.customerRef || null
    });

    let createClaimRecordId = null;
    const initialResult = await this.db.withTransaction(async (client) => {
      if (cleanIdempotencyKey) {
        const claim = await this.idempotencyRepo.claimOrReplay(
          {
            merchantId,
            operation: 'CREATE_ORDER',
            idempotencyKey: cleanIdempotencyKey,
            requestHash
          },
          client
        );
        createClaimRecordId = claim.recordId || null;

        if (claim.mode === 'REPLAY') {
          const replayOrderView = claim.paymentOrderId
            ? await this.orderRepo.findOrderWithAttempts(claim.paymentOrderId, { merchantId }, client)
            : null;
          const baseView = replayOrderView
            ? sanitizeClientPaymentView(
                { ...replayOrderView.order, attempts: replayOrderView.attempts },
                replayOrderView.activeAttempt
              )
            : claim.responseBody;
          const withUrl = this._withCheckoutUrl(
            claim.responseBody
              ? {
                  ...baseView,
                  ...claim.responseBody,
                  attemptId: claim.responseBody.attemptId ?? baseView?.attemptId ?? null,
                  upiUri: claim.responseBody.upiUri ?? baseView?.upiUri ?? null,
                  isUncertain: claim.responseBody.isUncertain ?? baseView?.isUncertain ?? false,
                  awaitingReconciliation:
                    claim.responseBody.awaitingReconciliation ?? baseView?.awaitingReconciliation ?? false,
                  payeeName: claim.responseBody.payeeName ?? baseView?.payeeName ?? null
                }
              : baseView
          );
          return {
            httpStatus: claim.responseStatus || 200,
            body: {
              ...this._withStatusToken(
                withUrl,
                replayOrderView?.order || { customerRef: customer?.studentId || customer?.customerRef || null }
              ),
              idempotentReplay: true
            }
          };
        }
      }

      const merchant = authenticatedMerchant
        ? { id: authenticatedMerchant.merchantId, status: 'ACTIVE', defaultExpirySeconds: authenticatedMerchant.defaultExpirySeconds }
        : await this.merchantRepo.findById(merchantId, client);
      if (!merchant || merchant.status !== 'ACTIVE') {
        throw new DomainError('Merchant is missing or inactive', 'MERCHANT_INACTIVE', 403);
      }

      // Check existing `(merchant_id, merchant_order_id)` idempotency fallback
      const existingByOrder = await this.orderRepo.findByMerchantOrderId(merchantId, cleanOrderId, client);
      if (existingByOrder) {
        if (BigInt(existingByOrder.order.amountPaise) !== resolvedPaise) {
          throw new IdempotencyConflictError(
            `merchantOrderId "${cleanOrderId}" already exists with different amount`,
            { merchantOrderId: cleanOrderId }
          );
        }
        const view = sanitizeClientPaymentView(
          { ...existingByOrder.order, attempts: existingByOrder.attempts },
          existingByOrder.activeAttempt
        );
        const replayBody = { ...this._withStatusToken(view, existingByOrder.order), idempotentReplay: true };
        if (cleanIdempotencyKey) {
          await this.idempotencyRepo.complete(
            {
              merchantId,
              operation: 'CREATE_ORDER',
              idempotencyKey: cleanIdempotencyKey,
              responseStatus: 200,
              responseBody: view,
              paymentOrderId: existingByOrder.order.id
            },
            client
          );
        }
        return { httpStatus: 200, body: replayBody };
      }

      const receivingAccount = await this.merchantRepo.resolveReceivingAccount(
        merchantId,
        receivingAccountId,
        client
      );
      if (!receivingAccount) {
        throw new DomainError(
          'No active UPI receiving account configured for merchant',
          'NO_RECEIVING_ACCOUNT',
          400
        );
      }

      const ttlSecs = Math.max(
        30,
        Math.min(3600, Number(expiresInSeconds ?? merchant.defaultExpirySeconds ?? 300))
      );
      const expiresAt = new Date(Date.now() + ttlSecs * 1000);
      const upiTrRef = generateUpiTrRef(merchantId);

      if (receivingAccount.paymentMode === 'CASHFREE_PG') {
        const accountCtx = await this.merchantRepo.getReceivingAccountProviderContext(
          merchantId,
          receivingAccount.id,
          client
        );
        const cashfreeCfg = this.providerRegistry.resolveCashfreeConfig(
          accountCtx?.account || receivingAccount,
          accountCtx?.credentials || null
        );
        return {
          deferredProviderCreate: true,
          orderId: newId('ord'),
          receivingAccount,
          cashfreeCfg,
          expiresAt,
          upiTrRef,
          claimRecordId: createClaimRecordId
        };
      }

      const upiUri = buildConcurrentUpiUri({
        payeeVpa: receivingAccount.vpa,
        payeeName: receivingAccount.payeeName,
        amountPaise: resolvedPaise,
        transactionRef: upiTrRef,
        transactionNote: `${cleanOrderId} ${upiTrRef}`.slice(0, 50),
        currency: normalizedCurrency
      });

      const created = await this.orderRepo.createConcurrentOrderWithAttempt(
        {
          merchantId,
          merchantOrderId: cleanOrderId,
          receivingAccountId: receivingAccount.id,
          payeeVpa: receivingAccount.vpa,
          amountPaise: resolvedPaise.toString(),
          currency: normalizedCurrency,
          clientChannel: normalizedChannel,
          idempotencyKey: cleanIdempotencyKey,
          upiTrRef,
          upiUri,
          expiresAt,
          customerRef: customer?.studentId || customer?.customerRef || null,
          customerEmail: customer?.email || null,
          customerPhone: customer?.phoneNumber || customer?.phone || null,
          returnUrl,
          callbackUrl,
          metadata: {
            ...metadata,
            hostelId: customer?.hostelId || metadata?.hostelId || null
          },
          actorRole,
          actorId: actorId || merchantId
        },
        client
      );

      const view = this._withCheckoutUrl(
        sanitizeClientPaymentView(
          { ...created.order, payeeName: receivingAccount.payeeName, attempts: created.attempts },
          created.activeAttempt
        )
      );
      const responseBody = { ...this._withStatusToken(view, created.order), idempotentReplay: false };

      if (cleanIdempotencyKey) {
        await this.idempotencyRepo.complete(
          {
            merchantId,
            operation: 'CREATE_ORDER',
            idempotencyKey: cleanIdempotencyKey,
            responseStatus: 201,
            responseBody: view,
            paymentOrderId: created.order.id
          },
          client
        );
      }

      return { httpStatus: 201, body: responseBody };
    });

    if (!initialResult?.deferredProviderCreate) {
      return initialResult;
    }

    const { orderId, receivingAccount, cashfreeCfg, expiresAt, upiTrRef, claimRecordId } = initialResult;
    let providerSession;
    try {
      providerSession = await this.cashfreeProvider.createOrderAndUpiSession({
        orderId,
        merchantOrderId: cleanOrderId,
        amountPaise: resolvedPaise,
        currency: normalizedCurrency,
        customerRef: customer?.studentId || customer?.customerRef || null,
        customerEmail: customer?.email || null,
        customerPhone: customer?.phoneNumber || customer?.phone || null,
        returnUrl,
        providerConfig: cashfreeCfg.providerConfig,
        credentials: cashfreeCfg
      });
    } catch (err) {
      if (claimRecordId) {
        await this.db
          .query(`DELETE FROM idempotency_records WHERE id = $1 AND completed_at IS NULL`, [claimRecordId])
          .catch(() => {});
      }
      throw err;
    }

    return this.db.withTransaction(async (client) => {
      const created = await this.orderRepo.createConcurrentOrderWithAttempt(
        {
          orderId,
          merchantId,
          merchantOrderId: cleanOrderId,
          receivingAccountId: receivingAccount.id,
          payeeVpa: receivingAccount.vpa,
          amountPaise: resolvedPaise.toString(),
          currency: normalizedCurrency,
          clientChannel: normalizedChannel,
          idempotencyKey: cleanIdempotencyKey,
          upiTrRef,
          upiUri: providerSession.upiUri,
          externalProvider: providerSession.externalProvider,
          externalProviderOrderId: providerSession.externalProviderOrderId,
          externalProviderSessionId: providerSession.externalProviderSessionId,
          externalProviderPaymentId: providerSession.externalProviderPaymentId,
          providerPaymentLinks: providerSession.providerPaymentLinks,
          expiresAt,
          customerRef: customer?.studentId || customer?.customerRef || null,
          customerEmail: customer?.email || null,
          customerPhone: customer?.phoneNumber || customer?.phone || null,
          returnUrl,
          callbackUrl,
          metadata: {
            ...metadata,
            hostelId: customer?.hostelId || metadata?.hostelId || null
          },
          actorRole,
          actorId: actorId || merchantId
        },
        client
      );

      const view = this._withCheckoutUrl(
        sanitizeClientPaymentView(
          { ...created.order, payeeName: receivingAccount.payeeName, attempts: created.attempts },
          created.activeAttempt
        )
      );
      const responseBody = { ...this._withStatusToken(view, created.order), idempotentReplay: false };

      if (cleanIdempotencyKey) {
        await this.idempotencyRepo.complete(
          {
            merchantId,
            operation: 'CREATE_ORDER',
            idempotencyKey: cleanIdempotencyKey,
            responseStatus: 201,
            responseBody: view,
            paymentOrderId: created.order.id
          },
          client
        );
      }

      return { httpStatus: 201, body: responseBody };
    });
  }

  async getOrderStatus({ paymentOrderId, merchantId = null, checkoutBaseUrl = null }) {
    const found = await this.orderRepo.findOrderWithAttempts(paymentOrderId, { merchantId });
    if (!found) {
      throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
    }
    return this._withCheckoutUrl(
      sanitizeClientPaymentView({ ...found.order, attempts: found.attempts }, found.activeAttempt),
      checkoutBaseUrl
    );
  }

  async getOrderStatusByMerchantOrderId({ merchantId, merchantOrderId, checkoutBaseUrl = null }) {
    if (!merchantId || !merchantOrderId) {
      throw new DomainError('merchantId and merchantOrderId are required', 'INVALID_REQUEST', 400);
    }
    const found = await this.orderRepo.findByMerchantOrderId(merchantId, String(merchantOrderId).trim());
    if (!found) {
      throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
    }
    const view = this._withCheckoutUrl(
      sanitizeClientPaymentView({ ...found.order, attempts: found.attempts }, found.activeAttempt),
      checkoutBaseUrl
    );
    return this._withStatusToken(view, found.order);
  }

  /**
   * Returns a strictly redacted customer-safe checkout state for hosted checkout / portal SSR.
   * Never includes merchant credentials, webhook secrets, customer PII, UTRs, DB internals, or statusToken.
   */
  async getCheckoutOrderState({ paymentOrderId, merchantId = null } = {}) {
    const found = await this.orderRepo.findOrderWithAttempts(paymentOrderId, { merchantId });
    if (!found) {
      throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
    }
    const merchant = await this.merchantRepo.findById(found.order.merchantId);
    const view = sanitizeClientPaymentView(
      { ...found.order, attempts: found.attempts },
      found.activeAttempt
    );

    const expiresMs = view.expiresAt ? new Date(view.expiresAt).getTime() : 0;
    const timeRemainingSeconds = expiresMs > 0
      ? Math.max(0, Math.floor((expiresMs - Date.now()) / 1000))
      : 0;
    const isPayable =
      (view.status === PaymentStatus.INITIATED || view.status === PaymentStatus.PENDING) &&
      timeRemainingSeconds > 0;

    const rawBranding =
      merchant?.metadata?.branding && typeof merchant.metadata.branding === 'object'
        ? merchant.metadata.branding
        : {};
    const safeBranding = {};
    for (const key of [
      'appName',
      'primaryColor',
      'logoUrl',
      'sidebarNotice',
      'footerGuarantee',
      'trustBadgeText',
      'supportEmail',
      'supportEmails',
      'supportMobile',
      'supportMobiles',
      'privacyPolicyUrl',
      'termsUrl'
    ]) {
      if (rawBranding[key] !== undefined) safeBranding[key] = rawBranding[key];
    }

    return {
      gatewayApiVersion: 'v2',
      paymentOrderId: view.paymentOrderId,
      paymentId: view.paymentOrderId,
      id: view.paymentOrderId,
      merchantId: view.merchantId,
      merchantOrderId: view.merchantOrderId,
      orderId: view.merchantOrderId,
      merchantName: merchant?.name || view.payeeName || 'Merchant Checkout',
      payeeName: view.payeeName || merchant?.name || null,
      status: view.status,
      settlementState: view.settlementState,
      reservationHeld: view.reservationHeld,
      isUncertain: view.isUncertain,
      awaitingReconciliation: view.awaitingReconciliation,
      canRetry: view.canRetry,
      canCancel: view.canCancel,
      canClickPaymentDone: isPayable,
      amount: view.amount,
      amountPaise: view.amountPaise,
      currency: view.currency,
      clientChannel: view.clientChannel,
      sellingMode: 'ONLINE',
      enabledMethods: ['UPI'],
      method: 'UPI',
      attemptId: view.attemptId,
      attemptNumber: view.activeAttempt?.attemptNumber ?? null,
      upiTrRef: view.activeAttempt?.upiTrRef || null,
      upiUri: isPayable ? view.upiUri : null,
      qrSvgUrl: isPayable && view.upiUri ? `/checkout/${encodeURIComponent(view.paymentOrderId)}/qr.svg` : null,
      ...(view.externalProvider ? { externalProvider: view.externalProvider } : {}),
      ...(view.providerPaymentLinks ? { providerPaymentLinks: view.providerPaymentLinks } : {}),
      returnUrl: found.order.returnUrl || null,
      expiresAt: view.expiresAt,
      timeRemainingSeconds,
      updatedAt: view.updatedAt,
      branding: safeBranding
    };
  }

  async markCustomerSubmittedPayment({
    paymentOrderId,
    merchantId,
    utr = null,
    payerVpa = null,
    clientChannel = 'WEB',
    actorId = 'customer'
  }) {
    if (!merchantId || !String(merchantId).trim()) {
      throw new DomainError('merchantId is required', 'INVALID_REQUEST', 400);
    }
    const rawUtr = utr === null || utr === undefined ? '' : String(utr).trim();
    const cleanUtr = rawUtr ? rawUtr.toUpperCase() : null;
    if (cleanUtr && !/^[A-Z0-9_-]{4,64}$/.test(cleanUtr)) {
      throw new DomainError('Invalid UTR format', 'INVALID_UTR', 400);
    }

    return this.db.withTransaction(async (client) => {
      const current = await this.orderRepo.findOrderWithAttempts(
        paymentOrderId,
        { merchantId, forUpdate: true },
        client
      );
      if (!current) {
        throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
      }

      if (cleanUtr) {
        const existingAttempt = await this.orderRepo.findAttemptByAccountAndUtr(
          current.order.receivingAccountId,
          cleanUtr,
          {},
          client
        );
        if (
          existingAttempt &&
          (existingAttempt.paymentOrderId !== paymentOrderId ||
            existingAttempt.id !== current.order.activeAttemptId)
        ) {
          throw new DuplicateUtrError(
            `UTR ${cleanUtr} is already bound to payment order ${existingAttempt.paymentOrderId}`,
            {
              existingOrderId: existingAttempt.paymentOrderId,
              conflictingOrderId: paymentOrderId,
              utr: cleanUtr
            }
          );
        }
        const existingRef = await this.observationRepo.findUtrReference(
          current.order.receivingAccountId,
          cleanUtr,
          client
        );
        if (existingRef && existingRef.payment_order_id && existingRef.payment_order_id !== paymentOrderId) {
          throw new DuplicateUtrError(
            `UTR ${cleanUtr} is already bound to payment order ${existingRef.payment_order_id}`,
            {
              existingOrderId: existingRef.payment_order_id,
              conflictingOrderId: paymentOrderId,
              utr: cleanUtr
            }
          );
        }
      }

      const updated = await this.orderRepo.transitionOrderState(
        {
          paymentOrderId,
          merchantId,
          nextStatus: PaymentStatus.PROCESSING,
          actorRole: ActorRole.CUSTOMER,
          actorId,
          attemptStatus: PaymentStatus.PROCESSING,
          utr: cleanUtr,
          payerVpa: payerVpa ? String(payerVpa).trim().toLowerCase() : null,
          metadataPatch: {
            lastCustomerSubmitChannel: normalizeClientChannel(clientChannel),
            lastCustomerSubmitAt: new Date().toISOString()
          }
        },
        client
      );

      return sanitizeClientPaymentView(
        { ...updated.order, attempts: updated.attempts },
        updated.activeAttempt
      );
    });
  }

  async retryPaymentAttempt({
    paymentOrderId,
    merchantId,
    clientChannel = 'WEB',
    expiresInSeconds = null,
    idempotencyKey = null,
    actorRole = ActorRole.CUSTOMER,
    actorId = 'customer'
  }) {
    const normalizedChannel = normalizeClientChannel(clientChannel);
    const requestHash = canonicalRequestHash({
      paymentOrderId,
      merchantId,
      clientChannel: normalizedChannel,
      expiresInSeconds: expiresInSeconds ?? null
    });

    let retryClaimRecordId = null;
    const initialRetry = await this.db.withTransaction(async (client) => {
      if (idempotencyKey) {
        const claim = await this.idempotencyRepo.claimOrReplay(
          {
            merchantId,
            operation: `RETRY_ORDER:${paymentOrderId}`,
            idempotencyKey,
            requestHash
          },
          client
        );
        retryClaimRecordId = claim.recordId || null;
        if (claim.mode === 'REPLAY') {
          const replayOrderView = await this.orderRepo.findOrderWithAttempts(
            paymentOrderId,
            { merchantId },
            client
          );
          const withUrl = this._withCheckoutUrl(claim.responseBody);
          return {
            ...this._withStatusToken(withUrl, replayOrderView?.order || null),
            idempotentReplay: true
          };
        }
      }

      const current = await this.orderRepo.findOrderWithAttempts(paymentOrderId, { merchantId }, client);
      if (!current) {
        throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
      }

      const merchant = await this.merchantRepo.findById(merchantId, client);
      if (!merchant || merchant.status !== 'ACTIVE') {
        throw new DomainError('Merchant is missing or inactive', 'MERCHANT_INACTIVE', 403);
      }
      const receivingAccount = await this.merchantRepo.findReceivingAccountById(
        merchantId,
        current.order.receivingAccountId,
        client
      );
      if (!receivingAccount || !receivingAccount.isActive) {
        throw new DomainError('Receiving account inactive', 'NO_RECEIVING_ACCOUNT', 400);
      }

      const ttlSecs = Math.max(
        30,
        Math.min(3600, Number(expiresInSeconds ?? merchant?.defaultExpirySeconds ?? 300))
      );
      const expiresAt = new Date(Date.now() + ttlSecs * 1000);
      const upiTrRef = generateUpiTrRef(merchantId);

      if (current.order.externalProvider === 'CASHFREE_PG' || receivingAccount.paymentMode === 'CASHFREE_PG') {
        const accountCtx = await this.merchantRepo.getReceivingAccountProviderContext(
          merchantId,
          receivingAccount.id,
          client
        );
        const cashfreeCfg = this.providerRegistry.resolveCashfreeConfig(
          accountCtx?.account || receivingAccount,
          accountCtx?.credentials || null
        );
        const nextAttemptNum = Number(current.order.attemptsCount || current.attempts?.length || 1) + 1;
        return {
          deferredProviderRetry: true,
          current,
          receivingAccount,
          cashfreeCfg,
          expiresAt,
          upiTrRef,
          nextExternalOrderId: `${current.order.id}_a${nextAttemptNum}`,
          claimRecordId: retryClaimRecordId
        };
      }

      const upiUri = buildConcurrentUpiUri({
        payeeVpa: receivingAccount.vpa,
        payeeName: receivingAccount.payeeName,
        amountPaise: BigInt(current.order.amountPaise),
        transactionRef: upiTrRef,
        transactionNote: `${current.order.merchantOrderId} ${upiTrRef}`.slice(0, 50),
        currency: current.order.currency
      });

      const updated = await this.orderRepo.createRetryAttempt(
        {
          paymentOrderId,
          merchantId,
          upiTrRef,
          upiUri,
          clientChannel: normalizedChannel,
          expiresAt,
          actorRole,
          actorId
        },
        client
      );

      const view = this._withCheckoutUrl(
        sanitizeClientPaymentView(
          { ...updated.order, attempts: updated.attempts },
          updated.activeAttempt
        )
      );

      if (idempotencyKey) {
        await this.idempotencyRepo.complete(
          {
            merchantId,
            operation: `RETRY_ORDER:${paymentOrderId}`,
            idempotencyKey,
            responseStatus: 201,
            responseBody: view,
            paymentOrderId
          },
          client
        );
      }

      return { ...this._withStatusToken(view, updated.order), idempotentReplay: false };
    });

    if (!initialRetry?.deferredProviderRetry) {
      return initialRetry;
    }

    const { current, cashfreeCfg, expiresAt, upiTrRef, nextExternalOrderId, claimRecordId } = initialRetry;
    let providerSession;
    try {
      providerSession = await this.cashfreeProvider.createOrderAndUpiSession({
        orderId: nextExternalOrderId,
        merchantOrderId: current.order.merchantOrderId,
        amountPaise: BigInt(current.order.amountPaise),
        currency: current.order.currency,
        customerRef: current.order.customerRef,
        customerEmail: current.order.customerEmail,
        customerPhone: current.order.customerPhone,
        returnUrl: current.order.returnUrl,
        providerConfig: cashfreeCfg.providerConfig,
        credentials: cashfreeCfg
      });
    } catch (err) {
      if (claimRecordId) {
        await this.db
          .query(`DELETE FROM idempotency_records WHERE id = $1 AND completed_at IS NULL`, [claimRecordId])
          .catch(() => {});
      }
      throw err;
    }

    return this.db.withTransaction(async (client) => {
      const updated = await this.orderRepo.createRetryAttempt(
        {
          paymentOrderId,
          merchantId,
          upiTrRef,
          upiUri: providerSession.upiUri,
          clientChannel: normalizedChannel,
          expiresAt,
          actorRole,
          actorId,
          externalProvider: providerSession.externalProvider,
          externalProviderOrderId: providerSession.externalProviderOrderId,
          externalProviderSessionId: providerSession.externalProviderSessionId,
          externalProviderPaymentId: providerSession.externalProviderPaymentId,
          providerPaymentLinks: providerSession.providerPaymentLinks
        },
        client
      );

      const view = this._withCheckoutUrl(
        sanitizeClientPaymentView(
          { ...updated.order, attempts: updated.attempts },
          updated.activeAttempt
        )
      );

      if (idempotencyKey) {
        await this.idempotencyRepo.complete(
          {
            merchantId,
            operation: `RETRY_ORDER:${paymentOrderId}`,
            idempotencyKey,
            responseStatus: 201,
            responseBody: view,
            paymentOrderId
          },
          client
        );
      }

      return { ...this._withStatusToken(view, updated.order), idempotentReplay: false };
    });
  }

  async cancelOrder({
    paymentOrderId,
    merchantId,
    reason = 'CANCELLED_BY_CALLER',
    actorRole = ActorRole.CUSTOMER,
    actorId = 'customer',
    manualOverride = false,
    notes = null,
    evidence = {},
    serverAuthContext = null
  }) {
    if (!merchantId || !String(merchantId).trim()) {
      throw new DomainError('merchantId is required for cancelling an order', 'INVALID_REQUEST', 400);
    }
    const cleanRole = String(actorRole || ActorRole.CUSTOMER).toUpperCase();
    return this.db.withTransaction(async (client) => {
      const current = await this.orderRepo.findOrderWithAttempts(
        paymentOrderId,
        { merchantId, forUpdate: true },
        client
      );
      if (!current) {
        throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
      }

      const isManualReview = current.order.status === PaymentStatus.MANUAL_REVIEW;
      let resolvedNotes = notes || (reason !== 'CANCELLED_BY_CALLER' ? reason : '');
      let derivedManualOverride = false;

      if (isManualReview) {
        const hasPrivilegedRole = [ActorRole.ADMIN, ActorRole.RECONCILER].includes(cleanRole);
        const serverVerified =
          serverAuthContext === null ||
          serverAuthContext === undefined ||
          (Boolean(serverAuthContext.verified) && [ActorRole.ADMIN, ActorRole.RECONCILER].includes(String(serverAuthContext.role || '').toUpperCase()));
        if (!hasPrivilegedRole || !serverVerified || !manualOverride) {
          throw new InvalidStateTransitionError(
            `Actor role ${cleanRole} cannot release MANUAL_REVIEW reservation via CANCELLED without explicit admin override`,
            { paymentOrderId, from: current.order.status, to: PaymentStatus.CANCELLED, actorRole: cleanRole }
          );
        }
        resolvedNotes = validateAuditNotesText(resolvedNotes, 'Cancelling MANUAL_REVIEW order');
        if (!hasConcreteEvidenceContent(evidence)) {
          throw new DomainError(
            'Cancelling a MANUAL_REVIEW order requires non-empty structured provenance evidence',
            'MISSING_AUTHORITATIVE_EVIDENCE',
            400
          );
        }
        derivedManualOverride = true;
      }

      const updated = await this.orderRepo.transitionOrderState(
        {
          paymentOrderId,
          merchantId,
          nextStatus: PaymentStatus.CANCELLED,
          actorRole: cleanRole,
          actorId,
          reason,
          manualOverride: derivedManualOverride,
          metadataPatch: isManualReview
            ? { manualResolutionNotes: resolvedNotes, manualResolutionAction: 'CANCELLED' }
            : null
        },
        client
      );
      if (isManualReview) {
        await this.observationRepo.recordReconciliation(
          {
            merchantId,
            receivingAccountId: updated.order.receivingAccountId,
            paymentOrderId,
            paymentAttemptId: updated.activeAttempt?.id || null,
            sourceType: 'ADMIN_MANUAL',
            bankReferenceUtr: updated.activeAttempt?.utr || null,
            previousStatus: updated.previousStatus,
            newStatus: PaymentStatus.CANCELLED,
            actorRole: cleanRole,
            actorId,
            notes: resolvedNotes,
            evidence: {
              ...evidence,
              serverVerifiedRole: cleanRole,
              manualOverride: derivedManualOverride,
              action: 'CANCELLED'
            }
          },
          client
        );
      }
      return sanitizeClientPaymentView(
        { ...updated.order, attempts: updated.attempts },
        updated.activeAttempt
      );
    });
  }

  async failOrder({
    paymentOrderId,
    merchantId,
    reason = 'PAYMENT_FAILED',
    actorRole = ActorRole.CUSTOMER,
    actorId = 'customer',
    hasAuthoritativeFailure: _ignoredCallerFailureFlag = false,
    manualOverride: _ignoredCallerOverrideFlag = false,
    notes = null,
    evidence = {},
    serverAuthContext = null
  }) {
    if (!merchantId || !String(merchantId).trim()) {
      throw new DomainError('merchantId is required for failing an order', 'INVALID_REQUEST', 400);
    }
    const cleanRole = String(actorRole || ActorRole.CUSTOMER).toUpperCase();
    return this.db.withTransaction(async (client) => {
      // Acquire row-level FOR UPDATE lock BEFORE reading status or validating override permissions
      // so concurrent PENDING -> PROCESSING transitions can never bypass uncertain-state audit checks.
      const current = await this.orderRepo.findOrderWithAttempts(
        paymentOrderId,
        { merchantId, forUpdate: true },
        client
      );
      if (!current) {
        throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
      }
      const isGenericAdminReason =
        !reason ||
        reason === 'PAYMENT_FAILED' ||
        reason === 'ADMIN_MARKED_FAILED' ||
        reason === 'VERIFIED_PSP_OR_CLIENT_FAILURE';
      let resolvedNotes = notes || (!isGenericAdminReason ? reason : '');
      const lockedStatus = current.order.status;
      const isUncertainOrManual = [
        PaymentStatus.PROCESSING,
        PaymentStatus.PENDING_VERIFICATION,
        PaymentStatus.MANUAL_REVIEW
      ].includes(lockedStatus);

      let derivedAuthoritativeFailure = false;
      let derivedManualOverride = false;

      if (isUncertainOrManual) {
        const hasPrivilegedRole = [ActorRole.ADMIN, ActorRole.RECONCILER].includes(cleanRole);
        const serverVerified =
          serverAuthContext === null ||
          serverAuthContext === undefined ||
          (Boolean(serverAuthContext.verified) &&
            [ActorRole.ADMIN, ActorRole.RECONCILER].includes(String(serverAuthContext.role || '').toUpperCase()));

        if (!hasPrivilegedRole || !serverVerified) {
          throw new InvalidStateTransitionError(
            `Actor role ${cleanRole} is forbidden from failing uncertain ${lockedStatus} order; authoritative reconciliation required`,
            { paymentOrderId, currentStatus: lockedStatus, actorRole: cleanRole }
          );
        }

        resolvedNotes = validateAuditNotesText(resolvedNotes, `Failing ${lockedStatus} order`);
        if (!hasConcreteEvidenceContent(evidence)) {
          throw new DomainError(
            `Failing ${lockedStatus} order requires non-empty structured provenance evidence (caller booleans alone are insufficient)`,
            'MISSING_AUTHORITATIVE_EVIDENCE',
            400
          );
        }

        derivedAuthoritativeFailure = true;
        derivedManualOverride = lockedStatus === PaymentStatus.MANUAL_REVIEW;
      }

      const updated = await this.orderRepo.transitionOrderState(
        {
          paymentOrderId,
          merchantId,
          nextStatus: PaymentStatus.FAILED,
          actorRole: cleanRole,
          actorId,
          reason,
          hasAuthoritativeFailure: derivedAuthoritativeFailure,
          manualOverride: derivedManualOverride,
          metadataPatch: isUncertainOrManual
            ? { manualResolutionNotes: resolvedNotes, manualResolutionAction: 'FAILED' }
            : null
        },
        client
      );
      if (isUncertainOrManual) {
        await this.observationRepo.recordReconciliation(
          {
            merchantId,
            receivingAccountId: updated.order.receivingAccountId,
            paymentOrderId,
            paymentAttemptId: updated.activeAttempt?.id || null,
            sourceType: 'ADMIN_MANUAL',
            bankReferenceUtr: updated.activeAttempt?.utr || null,
            previousStatus: updated.previousStatus,
            newStatus: PaymentStatus.FAILED,
            actorRole: cleanRole,
            actorId,
            notes: resolvedNotes,
            evidence: {
              ...evidence,
              serverVerifiedRole: cleanRole,
              hasAuthoritativeFailure: derivedAuthoritativeFailure,
              manualOverride: derivedManualOverride,
              action: 'FAILED'
            }
          },
          client
        );
      }
      return sanitizeClientPaymentView(
        { ...updated.order, attempts: updated.attempts },
        updated.activeAttempt
      );
    });
  }

  /**
   * Concurrent-safe observation ingestion & matching hierarchy (fail-closed):
   *  1. Idempotency / duplicate suppression `(receiving_account_id, fingerprint)`
   *  2. Exact `upiTrRef` match against `payment_attempts` (with cross-account & integer-paise checks)
   *  3. Exact `(receiving_account_id, utr)` match (`payment_attempts.utr` or `utr_references`)
   *  4. Stripped-`tr` credits NEVER guess across open orders; escalate held orders safely to `MANUAL_REVIEW`
   *  5. Observers ONLY move to `OBSERVED_SUCCESS` or `MANUAL_REVIEW` — NEVER `RECONCILED`.
   */
  async ingestObservation({
    merchantId,
    receivingAccountId,
    source,
    externalEventId = null,
    amountPaise,
    utrNormalized = null,
    utr = null,
    upiTrRef = null,
    senderVpa = null,
    observedAt = new Date(),
    rawPayload = {},
    fingerprint = null
  }) {
    const resolvedPaise = BigInt(String(amountPaise));
    if (resolvedPaise <= 0n) {
      throw new DomainError('Observation amountPaise must be > 0', 'INVALID_AMOUNT', 400);
    }

    const rawUtrInput = utrNormalized ?? utr ?? null;
    const cleanUtr = rawUtrInput ? String(rawUtrInput).trim().toUpperCase() : null;
    const cleanTr = upiTrRef ? String(upiTrRef).trim() : null;
    const obsDate = observedAt instanceof Date ? observedAt : new Date(observedAt);
    const computedFingerprint =
      fingerprint ||
      crypto
        .createHash('sha256')
        .update(
          [
            receivingAccountId,
            resolvedPaise.toString(),
            cleanUtr || '',
            cleanTr || '',
            Math.floor(obsDate.getTime() / 60000)
          ].join('|')
        )
        .digest('hex');

    return this.db.withTransaction(async (client) => {
      const receivingAccount = await this.merchantRepo.findReceivingAccountById(
        merchantId,
        receivingAccountId,
        client
      );
      if (!receivingAccount) {
        throw new DomainError(
          'Receiving account not found for merchant',
          'RECEIVING_ACCOUNT_TENANT_MISMATCH',
          403,
          { merchantId, receivingAccountId }
        );
      }

      const rec = await this.observationRepo.recordObservationIdempotent(
        {
          merchantId,
          receivingAccountId,
          source,
          externalEventId,
          fingerprint: computedFingerprint,
          amountPaise: resolvedPaise.toString(),
          utrNormalized: cleanUtr,
          upiTrRef: cleanTr,
          senderVpa,
          observedAt: obsDate,
          rawPayload
        },
        client
      );

      if (rec.duplicate) {
        return {
          duplicate: true,
          observation: rec.observation,
          outcomeStatus: rec.observation.attributionStatus,
          matchedPaymentOrderId: rec.observation.matchedPaymentOrderId
        };
      }

      const obs = rec.observation;

      // Priority 1: Exact `tr` reference attribution (handles simultaneous identical-amount orders cleanly!)
      if (cleanTr) {
        const attempt = await this.orderRepo.findAttemptByUpiTrRef(cleanTr, { merchantId }, client);
        if (attempt) {
          if (attempt.receivingAccountId !== receivingAccountId) {
            const updatedObs = await this.observationRepo.updateAttribution(
              obs.id,
              {
                attributionStatus: 'AMBIGUOUS',
                matchedPaymentOrderId: attempt.paymentOrderId,
                matchedPaymentAttemptId: attempt.id,
                ambiguityReason: 'CROSS_ACCOUNT_TR_MISMATCH'
              },
              client
            );
            return {
              duplicate: false,
              ambiguous: true,
              observation: updatedObs,
              outcomeStatus: PaymentStatus.MANUAL_REVIEW,
              matchedPaymentOrderId: null
            };
          }

          const orderView = await this.orderRepo.findOrderWithAttempts(
            attempt.paymentOrderId,
            { merchantId },
            client
          );
          if (orderView) {
            return this._applyMatchedOrderAttribution(
              {
                observation: obs,
                order: orderView.order,
                attempt,
                attempts: orderView.attempts,
                amountPaise: resolvedPaise,
                utrNormalized: cleanUtr,
                senderVpa,
                source,
                matchBasis: 'EXACT_TR_REF'
              },
              client
            );
          }
        }
      }

      // Priority 1B: Exact `(receiving_account_id, utr)` match (e.g. customer submitted UTR or prior bound UTR ref)
      if (cleanUtr) {
        let utrOrderId = null;
        let utrAttempt = await this.orderRepo.findAttemptByAccountAndUtr(
          receivingAccountId,
          cleanUtr,
          { merchantId },
          client
        );
        let utrAttemptId = utrAttempt?.id || null;
        if (utrAttempt) {
          utrOrderId = utrAttempt.paymentOrderId;
        } else {
          const utrRef = await this.observationRepo.findUtrReference(receivingAccountId, cleanUtr, client);
          if (utrRef && utrRef.merchant_id === merchantId && utrRef.payment_order_id) {
            utrOrderId = utrRef.payment_order_id;
            utrAttemptId = utrRef.payment_attempt_id || null;
          }
        }
        if (utrOrderId) {
          const orderView = await this.orderRepo.findOrderWithAttempts(
            utrOrderId,
            { merchantId },
            client
          );
          if (orderView) {
            const targetAttempt =
              utrAttempt ||
              orderView.attempts.find((a) => a.id === utrAttemptId) ||
              orderView.activeAttempt;
            return this._applyMatchedOrderAttribution(
              {
                observation: obs,
                order: orderView.order,
                attempt: targetAttempt,
                attempts: orderView.attempts,
                amountPaise: resolvedPaise,
                utrNormalized: cleanUtr,
                senderVpa,
                source,
                matchBasis: 'EXACT_ACCOUNT_UTR'
              },
              client
            );
          }
        }
      }

      // Priority 2 (Fail-Closed): Without exact `tr` or prior verified UTR binding, NEVER auto-settle
      // to OBSERVED_SUCCESS even if only 1 open order exists! Search ALL statuses in window so concurrent
      // or already-settled identical-amount orders are never hidden or misattributed.
      const fromTime = new Date(obsDate.getTime() - 2 * this.matchWindowMs);
      const toTime = new Date(obsDate.getTime() + 5 * 60 * 1000);
      const allCandidates = await this.orderRepo.listConcurrentCandidatesByAccountAndAmount(
        {
          receivingAccountId,
          merchantId,
          amountPaise: resolvedPaise.toString(),
          statuses: Object.values(PaymentStatus),
          fromTime,
          toTime
        },
        client
      );

      if (allCandidates.length === 0) {
        const lateObs = await this.observationRepo.updateAttribution(
          obs.id,
          {
            attributionStatus: 'LATE_UNMATCHED',
            ambiguityReason: 'NO_MATCHING_ORDER_IN_WINDOW'
          },
          client
        );
        return {
          duplicate: false,
          observation: lateObs,
          outcomeStatus: 'LATE_UNMATCHED',
          matchedPaymentOrderId: null
        };
      }

      const terminalLateStates = [PaymentStatus.EXPIRED, PaymentStatus.CANCELLED, PaymentStatus.FAILED];
      const allHistoricalLate = allCandidates.every((c) => terminalLateStates.includes(c.order.status));

      if (allHistoricalLate && allCandidates.length === 1) {
        const lateCand = allCandidates[0];
        const lateOrder = lateCand.order;
        const escalated = await this.orderRepo.transitionOrderState(
          {
            paymentOrderId: lateOrder.id,
            merchantId,
            nextStatus: PaymentStatus.MANUAL_REVIEW,
            actorRole: ActorRole.OBSERVER,
            actorId: `observer:${source}`,
            hasLateEvidence: true,
            payerVpa: senderVpa,
            reason: 'LATE_PAYMENT_RECEIVED_AFTER_EXPIRY',
            metadataPatch: {
              lateObservationId: obs.id,
              candidateUtr: cleanUtr || null
            }
          },
          client
        );

        await this.observationRepo.recordReconciliation(
          {
            merchantId,
            receivingAccountId,
            paymentOrderId: lateOrder.id,
            paymentAttemptId: lateCand.latestAttemptId,
            sourceType: 'LATE_PAYMENT_ESCALATION',
            bankReferenceUtr: cleanUtr,
            previousStatus: lateOrder.status,
            newStatus: PaymentStatus.MANUAL_REVIEW,
            actorRole: ActorRole.OBSERVER,
            actorId: `observer:${source}`,
            notes: 'Stripped-tr late credit received on expired/cancelled/failed order; held in MANUAL_REVIEW without claiming UTR lock',
            evidence: { observationId: obs.id, source, candidateUtr: cleanUtr }
          },
          client
        );

        const updatedObs = await this.observationRepo.updateAttribution(
          obs.id,
          {
            attributionStatus: 'LATE_UNMATCHED',
            matchedPaymentOrderId: lateOrder.id,
            matchedPaymentAttemptId: lateCand.latestAttemptId,
            ambiguityReason: 'LATE_PAYMENT_AFTER_EXPIRY'
          },
          client
        );

        return {
          duplicate: false,
          latePaymentEscalated: true,
          observation: updatedObs,
          outcomeStatus: PaymentStatus.MANUAL_REVIEW,
          matchedPaymentOrderId: lateOrder.id,
          order: escalated.order
        };
      }

      if (allHistoricalLate && allCandidates.length > 1) {
        const updatedObs = await this.observationRepo.updateAttribution(
          obs.id,
          {
            attributionStatus: 'AMBIGUOUS',
            ambiguityReason: `AMBIGUOUS_LATE_CREDITS_MULTIPLE_ORDERS (${allCandidates.length})`
          },
          client
        );
        return {
          duplicate: false,
          ambiguous: true,
          latePaymentEscalated: false,
          observation: updatedObs,
          outcomeStatus: PaymentStatus.MANUAL_REVIEW,
          matchedPaymentOrderId: null,
          candidateOrderIds: allCandidates.map((c) => c.order.id)
        };
      }

      // Stripped-tr observation with open/uncertain/settled order(s): FAIL CLOSED!
      // Never credit OBSERVED_SUCCESS on amount+window guesses alone.
      const ambiguityReason =
        allCandidates.length === 1
          ? 'STRIPPED_TR_UNVERIFIED_REQUIRES_RECONCILIATION'
          : `MULTIPLE_CONCURRENT_OR_RECENT_CANDIDATES (${allCandidates.length} orders share account+amount ${resolvedPaise})`;

      const updatedObs = await this.observationRepo.updateAttribution(
        obs.id,
        {
          attributionStatus: 'AMBIGUOUS',
          matchedPaymentOrderId: null,
          matchedPaymentAttemptId: null,
          ambiguityReason
        },
        client
      );

      const heldOrders = [];
      for (const cand of allCandidates) {
        if ([PaymentStatus.PROCESSING, PaymentStatus.PENDING_VERIFICATION].includes(cand.order.status)) {
          const escalated = await this.orderRepo.transitionOrderState(
            {
              paymentOrderId: cand.order.id,
              merchantId,
              nextStatus: PaymentStatus.MANUAL_REVIEW,
              actorRole: ActorRole.OBSERVER,
              actorId: `observer:${source}`,
              reason: ambiguityReason,
              metadataPatch: {
                ambiguousObservationId: obs.id,
                candidateUtr: cleanUtr || null,
                candidateOrderCount: allCandidates.length
              }
            },
            client
          );
          await this.observationRepo.recordReconciliation(
            {
              merchantId,
              receivingAccountId,
              paymentOrderId: cand.order.id,
              paymentAttemptId: cand.latestAttemptId,
              sourceType: 'AMBIGUOUS_OBSERVATION_HOLD',
              bankReferenceUtr: cleanUtr,
              previousStatus: cand.order.status,
              newStatus: PaymentStatus.MANUAL_REVIEW,
              actorRole: ActorRole.OBSERVER,
              actorId: `observer:${source}`,
              notes: ambiguityReason,
              evidence: {
                observationId: obs.id,
                source,
                candidateOrderIds: allCandidates.map((c) => c.order.id)
              }
            },
            client
          );
          heldOrders.push(escalated.order);
        }
      }

      await this.observationRepo.recordAuditLog(
        {
          merchantId,
          actorType: ActorRole.OBSERVER,
          actorId: `observer:${source}`,
          action: 'STRIPPED_TR_ROUTED_FOR_RECONCILIATION',
          entityType: 'transaction_observation',
          entityId: obs.id,
          details: {
            receivingAccountId,
            amountPaise: resolvedPaise.toString(),
            candidateUtr: cleanUtr,
            ambiguityReason,
            candidateOrderIds: allCandidates.map((c) => c.order.id),
            heldOrderIds: heldOrders.map((o) => o.id)
          }
        },
        client
      );

      return {
        duplicate: false,
        ambiguous: true,
        requiresReconciliation: true,
        observation: updatedObs,
        outcomeStatus: PaymentStatus.MANUAL_REVIEW,
        matchedPaymentOrderId: null,
        candidateOrderIds: allCandidates.map((c) => c.order.id),
        heldOrders
      };
    });
  }

  async _applyMatchedOrderAttribution(
    { observation, order, attempt, attempts = [], amountPaise, utrNormalized, senderVpa, source, matchBasis },
    client
  ) {
    // 1. Amount mismatch -> NEVER credit or reconcile; escalate to MANUAL_REVIEW!
    if (BigInt(order.amountPaise) !== BigInt(amountPaise)) {
      const res = await this.orderRepo.transitionOrderState(
        {
          paymentOrderId: order.id,
          merchantId: order.merchantId,
          nextStatus: PaymentStatus.MANUAL_REVIEW,
          actorRole: ActorRole.OBSERVER,
          actorId: `observer:${source}`,
          attemptId: attempt?.id,
          utr: utrNormalized,
          payerVpa: senderVpa,
          reason: `AMOUNT_MISMATCH_EXPECTED_${order.amountPaise}_GOT_${amountPaise}`
        },
        client
      );
      const updatedObs = await this.observationRepo.updateAttribution(
        observation.id,
        {
          attributionStatus: 'AMBIGUOUS',
          matchedPaymentOrderId: order.id,
          matchedPaymentAttemptId: attempt?.id || null,
          ambiguityReason: 'AMOUNT_MISMATCH'
        },
        client
      );
      return {
        duplicate: false,
        observation: updatedObs,
        outcomeStatus: PaymentStatus.MANUAL_REVIEW,
        matchedPaymentOrderId: order.id,
        order: res.order
      };
    }

    // 2. Late arrival on EXPIRED, CANCELLED, or FAILED order -> MANUAL_REVIEW (never OBSERVED_SUCCESS directly!)
    if ([PaymentStatus.EXPIRED, PaymentStatus.CANCELLED, PaymentStatus.FAILED].includes(order.status)) {
      if (utrNormalized) {
        await this.observationRepo.claimUtrReference(
          {
            merchantId: order.merchantId,
            receivingAccountId: order.receivingAccountId,
            utrNormalized,
            amountPaise: amountPaise.toString(),
            firstSource: source,
            paymentOrderId: order.id,
            paymentAttemptId: attempt?.id || null
          },
          client
        );
      }

      const res = await this.orderRepo.transitionOrderState(
        {
          paymentOrderId: order.id,
          merchantId: order.merchantId,
          nextStatus: PaymentStatus.MANUAL_REVIEW,
          actorRole: ActorRole.OBSERVER,
          actorId: `observer:${source}`,
          attemptId: attempt?.id,
          utr: utrNormalized,
          payerVpa: senderVpa,
          hasLateEvidence: true,
          reason: `LATE_PAYMENT_SIGNAL_${matchBasis}`
        },
        client
      );

      await this.observationRepo.recordReconciliation(
        {
          merchantId: order.merchantId,
          receivingAccountId: order.receivingAccountId,
          paymentOrderId: order.id,
          paymentAttemptId: attempt?.id || null,
          sourceType: 'LATE_PAYMENT_ESCALATION',
          bankReferenceUtr: utrNormalized,
          previousStatus: order.status,
          newStatus: PaymentStatus.MANUAL_REVIEW,
          actorRole: ActorRole.OBSERVER,
          actorId: `observer:${source}`,
          notes: `Late credit received on ${order.status} order; held in MANUAL_REVIEW`,
          evidence: { observationId: observation.id, source, matchBasis }
        },
        client
      );

      const updatedObs = await this.observationRepo.updateAttribution(
        observation.id,
        {
          attributionStatus: 'LATE_UNMATCHED',
          matchedPaymentOrderId: order.id,
          matchedPaymentAttemptId: attempt?.id || null,
          ambiguityReason: 'ORDER_WAS_EXPIRED_CANCELLED_OR_FAILED'
        },
        client
      );
      return {
        duplicate: false,
        latePaymentEscalated: true,
        observation: updatedObs,
        outcomeStatus: PaymentStatus.MANUAL_REVIEW,
        matchedPaymentOrderId: order.id,
        order: res.order
      };
    }

    // 3. Multi-attempt double-payment / conflicting-attempt protection on the same order
    const siblingAttempts = Array.isArray(attempts) ? attempts.filter((a) => a.id !== attempt?.id) : [];
    const conflictingPaidSibling = siblingAttempts.find(
      (a) =>
        [PaymentStatus.OBSERVED_SUCCESS, PaymentStatus.RECONCILED].includes(a.status) ||
        (a.utr && utrNormalized && a.utr.toUpperCase() !== utrNormalized.toUpperCase())
    );
    const processingNewerSibling =
      attempt &&
      attempt.id !== order.activeAttemptId &&
      siblingAttempts.some((a) => a.status === PaymentStatus.PROCESSING);

    if (conflictingPaidSibling || processingNewerSibling) {
      const conflictReason = conflictingPaidSibling
        ? `DOUBLE_PAYMENT_DIFFERENT_ATTEMPT (${conflictingPaidSibling.id} vs ${attempt?.id})`
        : `DELAYED_EARLIER_ATTEMPT_PAID_WHILE_RETRY_PROCESSING (${attempt?.id})`;

      const res =
        [PaymentStatus.RECONCILED, PaymentStatus.MANUAL_REVIEW].includes(order.status)
          ? { order }
          : await this.orderRepo.transitionOrderState(
              {
                paymentOrderId: order.id,
                merchantId: order.merchantId,
                nextStatus: PaymentStatus.MANUAL_REVIEW,
                actorRole: ActorRole.OBSERVER,
                actorId: `observer:${source}`,
                attemptId: attempt?.id,
                utr: utrNormalized,
                payerVpa: senderVpa,
                reason: conflictReason
              },
              client
            );

      const updatedObs = await this.observationRepo.updateAttribution(
        observation.id,
        {
          attributionStatus: 'AMBIGUOUS',
          matchedPaymentOrderId: order.id,
          matchedPaymentAttemptId: attempt?.id || null,
          ambiguityReason: conflictReason
        },
        client
      );
      return {
        duplicate: false,
        ambiguous: true,
        observation: updatedObs,
        outcomeStatus: res.order.status,
        matchedPaymentOrderId: order.id,
        order: res.order
      };
    }

    // 4. Conflicting UTR check on customer-submitted / already-observed / manual-review / reconciled order
    const existingUtr = attempt?.utr || null;
    if (
      [
        PaymentStatus.PROCESSING,
        PaymentStatus.PENDING_VERIFICATION,
        PaymentStatus.OBSERVED_SUCCESS,
        PaymentStatus.MANUAL_REVIEW,
        PaymentStatus.RECONCILED
      ].includes(order.status) &&
      utrNormalized &&
      existingUtr &&
      existingUtr.toUpperCase() !== utrNormalized.toUpperCase()
    ) {
      const res =
        [PaymentStatus.RECONCILED, PaymentStatus.MANUAL_REVIEW].includes(order.status)
          ? { order }
          : await this.orderRepo.transitionOrderState(
              {
                paymentOrderId: order.id,
                merchantId: order.merchantId,
                nextStatus: PaymentStatus.MANUAL_REVIEW,
                actorRole: ActorRole.OBSERVER,
                actorId: `observer:${source}`,
                reason: `CONFLICTING_UTR_${existingUtr}_VS_${utrNormalized}`
              },
              client
            );

      const updatedObs = await this.observationRepo.updateAttribution(
        observation.id,
        {
          attributionStatus: 'AMBIGUOUS',
          matchedPaymentOrderId: order.id,
          matchedPaymentAttemptId: attempt?.id || null,
          ambiguityReason: 'CONFLICTING_UTR'
        },
        client
      );
      return {
        duplicate: false,
        ambiguous: true,
        observation: updatedObs,
        outcomeStatus: res.order.status,
        matchedPaymentOrderId: order.id,
        order: res.order
      };
    }

    // 4B. Protect against a malicious customer on another order pre-submitting the real payer's UTR before bank signal arrives
    if (matchBasis === 'EXACT_TR_REF' && utrNormalized) {
      const existingRef = await this.observationRepo.findUtrReference(
        order.receivingAccountId,
        utrNormalized,
        client
      );
      if (!existingRef) {
        const collidingAttempt = await this.orderRepo.findAttemptByAccountAndUtr(
          order.receivingAccountId,
          utrNormalized,
          {},
          client
        );
        if (collidingAttempt && collidingAttempt.paymentOrderId !== order.id) {
          const conflictingOrderRes =
            [PaymentStatus.RECONCILED, PaymentStatus.MANUAL_REVIEW].includes(order.status)
              ? { order }
              : await this.orderRepo.transitionOrderState(
                  {
                    paymentOrderId: order.id,
                    merchantId: order.merchantId,
                    nextStatus: PaymentStatus.MANUAL_REVIEW,
                    actorRole: ActorRole.OBSERVER,
                    actorId: `observer:${source}`,
                    attemptId: attempt?.id,
                    payerVpa: senderVpa,
                    reason: `CROSS_ORDER_UTR_CONFLICT_${utrNormalized}_CLAIMED_BY_${collidingAttempt.paymentOrderId}`
                  },
                  client
                );
          const otherOrderView = await this.orderRepo.findOrderWithAttempts(
            collidingAttempt.paymentOrderId,
            { merchantId: collidingAttempt.merchantId },
            client
          );
          if (
            otherOrderView &&
            [PaymentStatus.PROCESSING, PaymentStatus.PENDING_VERIFICATION, PaymentStatus.OBSERVED_SUCCESS].includes(
              otherOrderView.order.status
            )
          ) {
            await this.orderRepo.transitionOrderState(
              {
                paymentOrderId: otherOrderView.order.id,
                merchantId: otherOrderView.order.merchantId,
                nextStatus: PaymentStatus.MANUAL_REVIEW,
                actorRole: ActorRole.OBSERVER,
                actorId: `observer:${source}`,
                reason: `CROSS_ORDER_UTR_CONFLICT_WITH_${order.id}`
              },
              client
            );
          }
          const updatedObs = await this.observationRepo.updateAttribution(
            observation.id,
            {
              attributionStatus: 'AMBIGUOUS',
              matchedPaymentOrderId: null,
              matchedPaymentAttemptId: null,
              ambiguityReason: 'CROSS_ORDER_UTR_CONFLICT'
            },
            client
          );
          return {
            duplicate: false,
            ambiguous: true,
            observation: updatedObs,
            outcomeStatus: conflictingOrderRes.order.status,
            matchedPaymentOrderId: null,
            candidateOrderIds: [order.id, collidingAttempt.paymentOrderId],
            order: conflictingOrderRes.order
          };
        }
      }
    }

    // 4. Claim canonical UTR ownership (prevents same UTR settling two orders!)
    if (utrNormalized) {
      await this.observationRepo.claimUtrReference(
        {
          merchantId: order.merchantId,
          receivingAccountId: order.receivingAccountId,
          utrNormalized,
          amountPaise: amountPaise.toString(),
          firstSource: source,
          paymentOrderId: order.id,
          paymentAttemptId: attempt?.id || null
        },
        client
      );
    }

    // 5. Transition to OBSERVED_SUCCESS (NEVER directly to RECONCILED!)
    const targetNextStatus =
      order.status === PaymentStatus.RECONCILED ? PaymentStatus.RECONCILED : PaymentStatus.OBSERVED_SUCCESS;

    const updatedOrder =
      order.status === PaymentStatus.RECONCILED
        ? { order }
        : await this.orderRepo.transitionOrderState(
            {
              paymentOrderId: order.id,
              merchantId: order.merchantId,
              nextStatus: targetNextStatus,
              actorRole: ActorRole.OBSERVER,
              actorId: `observer:${source}`,
              attemptId: attempt?.id,
              utr: utrNormalized,
              payerVpa: senderVpa,
              metadataPatch: { matchBasis, lastObservedSource: source }
            },
            client
          );

    const updatedObs = await this.observationRepo.updateAttribution(
      observation.id,
      {
        attributionStatus: 'ATTRIBUTED',
        matchedPaymentOrderId: order.id,
        matchedPaymentAttemptId: attempt?.id || null
      },
      client
    );

    return {
      duplicate: false,
      matchBasis,
      observation: updatedObs,
      outcomeStatus: updatedOrder.order.status,
      matchedPaymentOrderId: order.id,
      order: updatedOrder.order
    };
  }

  /**
   * Authoritative bank statement / admin reconciliation.
   * Rejects OBSERVER actor roles! Only RECONCILER or ADMIN may reconcile.
   */
  async reconcileOrder({
    merchantId,
    paymentOrderId,
    bankReferenceUtr = null,
    amountPaise = null,
    actorRole = ActorRole.RECONCILER,
    actorId = 'statement_importer',
    sourceType = 'BANK_STATEMENT',
    manualOverride = false,
    notes = null,
    evidence = {}
  }) {
    if (!merchantId || !String(merchantId).trim()) {
      throw new DomainError('merchantId is required for reconciliation', 'INVALID_REQUEST', 400);
    }
    const cleanRole = String(actorRole || ActorRole.RECONCILER).toUpperCase();
    if (![ActorRole.RECONCILER, ActorRole.ADMIN].includes(cleanRole)) {
      throw new InvalidStateTransitionError(
        `Role ${actorRole} is forbidden from reconciling orders; use OBSERVED_SUCCESS instead`
      );
    }

    const cleanSourceType = String(sourceType || 'BANK_STATEMENT').trim();
    if (!RECONCILIATION_SETTLEMENT_SOURCE_TYPES.includes(cleanSourceType)) {
      throw new DomainError(
        `Invalid sourceType "${cleanSourceType}" for settlement reconciliation; allowed: ${RECONCILIATION_SETTLEMENT_SOURCE_TYPES.join(', ')}`,
        'INVALID_RECONCILIATION_SOURCE_TYPE',
        400
      );
    }

    const rawUtr = bankReferenceUtr === null || bankReferenceUtr === undefined ? '' : String(bankReferenceUtr).trim();
    const cleanUtr = rawUtr ? rawUtr.toUpperCase() : null;
    const isAdminManualNoUtr = cleanSourceType === 'ADMIN_MANUAL' && cleanRole === ActorRole.ADMIN && Boolean(manualOverride);

    if (!cleanUtr && !isAdminManualNoUtr) {
      throw new DomainError(
        'bankReferenceUtr / utr is required to reconcile an order (explicit ADMIN_MANUAL override with verified evidence required otherwise)',
        'MISSING_BANK_REFERENCE_UTR',
        400
      );
    }
    if (cleanUtr && !/^[A-Z0-9_-]{4,64}$/.test(cleanUtr)) {
      throw new DomainError('Invalid bank reference UTR format', 'INVALID_UTR', 400);
    }
    let validatedOverrideNotes = notes;
    if (isAdminManualNoUtr) {
      validatedOverrideNotes = validateAuditNotesText(notes, 'ADMIN_MANUAL reconciliation override');
      if (!hasConcreteEvidenceContent(evidence)) {
        throw new DomainError(
          'ADMIN_MANUAL reconciliation override requires non-empty structured provenance evidence',
          'MISSING_AUTHORITATIVE_EVIDENCE',
          400
        );
      }
    }

    return this.db.withTransaction(async (client) => {
      // Acquire FOR UPDATE row locks on payment_orders & payment_attempts BEFORE checking
      // bound UTRs or reconciliation status so competing UTR_A vs UTR_B transactions serialize safely.
      const current = await this.orderRepo.findOrderWithAttempts(
        paymentOrderId,
        { merchantId, forUpdate: true },
        client
      );
      if (!current) {
        throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
      }

      if (amountPaise !== null && BigInt(amountPaise) !== BigInt(current.order.amountPaise)) {
        throw new DomainError(
          `Reconciliation amount mismatch: order expects ${current.order.amountPaise}, statement reports ${amountPaise}`,
          'RECONCILIATION_AMOUNT_MISMATCH',
          422
        );
      }

      const settledUtrs =
        typeof this.observationRepo.findSettlementUtrsByOrder === 'function'
          ? await this.observationRepo.findSettlementUtrsByOrder(paymentOrderId, client)
          : [];
      const boundUtrs = [
        ...new Set([
          ...current.attempts.filter((a) => a.utr).map((a) => String(a.utr).trim().toUpperCase()),
          ...settledUtrs
        ])
      ];

      if (cleanUtr) {
        const conflictingUtr = boundUtrs.find((u) => u !== cleanUtr);
        const alreadySettledWithoutRequestedUtr =
          current.order.status === PaymentStatus.RECONCILED && !boundUtrs.includes(cleanUtr);

        if (conflictingUtr || alreadySettledWithoutRequestedUtr) {
          if (![PaymentStatus.RECONCILED, PaymentStatus.MANUAL_REVIEW].includes(current.order.status)) {
            await this.orderRepo.transitionOrderState(
              {
                paymentOrderId,
                merchantId,
                nextStatus: PaymentStatus.MANUAL_REVIEW,
                actorRole: cleanRole,
                actorId,
                reason: `RECONCILIATION_UTR_CONFLICT_${conflictingUtr || 'MANUAL_SETTLED'}_VS_${cleanUtr}`,
                metadataPatch: {
                  conflictingBankUtr: cleanUtr,
                  existingRecordedUtr: conflictingUtr || null
                }
              },
              client
            );
          }

          await this.observationRepo.recordReconciliation(
            {
              merchantId,
              receivingAccountId: current.order.receivingAccountId,
              paymentOrderId,
              paymentAttemptId: current.activeAttempt?.id || null,
              sourceType: 'RECONCILIATION_CONFLICT',
              bankReferenceUtr: cleanUtr,
              previousStatus: current.order.status,
              newStatus:
                current.order.status === PaymentStatus.RECONCILED
                  ? PaymentStatus.RECONCILED
                  : PaymentStatus.MANUAL_REVIEW,
              actorRole: cleanRole,
              actorId,
              notes:
                notes ||
                `Conflicting UTR during reconciliation: existing=${conflictingUtr || 'MANUAL_SETTLED'}, presented=${cleanUtr}`,
              evidence: {
                ...(evidence || {}),
                existingUtr: conflictingUtr || null,
                presentedUtr: cleanUtr,
                conflict: true
              }
            },
            client
          );

          const conflictView = await this.orderRepo.findOrderWithAttempts(paymentOrderId, { merchantId }, client);
          return {
            conflict: true,
            code: 'RECONCILIATION_UTR_CONFLICT',
            httpStatus: 409,
            error: conflictingUtr
              ? `Order already carries conflicting UTR ${conflictingUtr}; cannot bind ${cleanUtr}`
              : `Order is already RECONCILED without UTR ${cleanUtr}; cannot falsely report UTR settlement`,
            order: sanitizeClientPaymentView(
              { ...conflictView.order, attempts: conflictView.attempts },
              conflictView.activeAttempt
            )
          };
        }
      }

      // Already RECONCILED with matching UTR (or valid manual replay without conflicting UTR):
      // return idempotently without mutating order, claiming extra UTRs, or inserting duplicate settlement rows.
      if (current.order.status === PaymentStatus.RECONCILED) {
        return sanitizeClientPaymentView(
          { ...current.order, attempts: current.attempts },
          current.activeAttempt
        );
      }

      if (cleanUtr) {
        await this.observationRepo.claimUtrReference(
          {
            merchantId,
            receivingAccountId: current.order.receivingAccountId,
            utrNormalized: cleanUtr,
            amountPaise: current.order.amountPaise,
            firstSource: cleanSourceType,
            paymentOrderId,
            paymentAttemptId: current.activeAttempt?.id || null
          },
          client
        );
      }

      const transition = await this.orderRepo.transitionOrderState(
        {
          paymentOrderId,
          merchantId,
          nextStatus: PaymentStatus.RECONCILED,
          actorRole: cleanRole,
          actorId,
          utr: cleanUtr,
          reconciledBy: actorId,
          hasLateEvidence: [PaymentStatus.EXPIRED, PaymentStatus.CANCELLED].includes(current.order.status),
          manualOverride: isAdminManualNoUtr,
          metadataPatch: isAdminManualNoUtr
            ? { verificationLevel: 'ADMIN_MANUAL_OVERRIDE', manualOverrideNotes: validatedOverrideNotes }
            : null
        },
        client
      );

      if (transition.changed) {
        await this.observationRepo.recordReconciliation(
          {
            merchantId,
            receivingAccountId: current.order.receivingAccountId,
            paymentOrderId,
            paymentAttemptId: current.activeAttempt?.id || null,
            sourceType: cleanSourceType,
            bankReferenceUtr: cleanUtr,
            previousStatus: transition.previousStatus,
            newStatus: PaymentStatus.RECONCILED,
            actorRole: cleanRole,
            actorId,
            notes: validatedOverrideNotes,
            evidence: isAdminManualNoUtr
              ? { ...(evidence || {}), serverVerifiedRole: cleanRole, verificationLevel: 'ADMIN_MANUAL_OVERRIDE' }
              : evidence
          },
          client
        );
      }

      return sanitizeClientPaymentView(
        { ...transition.order, attempts: transition.attempts },
        transition.activeAttempt
      );
    });
  }

  async initiateRefund({
    merchantId,
    paymentOrderId,
    reason = 'REFUND_INITIATED',
    actorRole = ActorRole.ADMIN,
    actorId = 'admin'
  }) {
    if (!merchantId || !String(merchantId).trim()) {
      throw new DomainError('merchantId is required for initiating refund', 'INVALID_REQUEST', 400);
    }

    const existing = await this.orderRepo.findOrderWithAttempts(paymentOrderId, { merchantId });
    if (!existing) {
      throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
    }

    let providerRefund = null;
    if (
      existing.order.externalProvider === 'CASHFREE_PG' &&
      existing.order.externalProviderOrderId &&
      existing.order.status === PaymentStatus.RECONCILED
    ) {
      const accountCtx = await this.merchantRepo.getReceivingAccountProviderContext(
        merchantId,
        existing.order.receivingAccountId
      );
      const cashfreeCfg = this.providerRegistry.resolveCashfreeConfig(
        accountCtx?.account,
        accountCtx?.credentials
      );
      providerRefund = await this.cashfreeProvider.initiateRefund({
        externalProviderOrderId: existing.order.externalProviderOrderId,
        refundId: `ref_${existing.order.id.replace(/[^a-zA-Z0-9]/g, '').slice(0, 20)}`,
        amountPaise: existing.order.amountPaise,
        refundNote: reason,
        credentials: cashfreeCfg
      });
    }

    return this.db.withTransaction(async (client) => {
      const transition = await this.orderRepo.transitionOrderState(
        {
          paymentOrderId,
          merchantId,
          nextStatus: PaymentStatus.REFUND_PENDING,
          actorRole,
          actorId,
          reason,
          metadataPatch: providerRefund
            ? { cfRefundId: providerRefund.cfRefundId, refundId: providerRefund.refundId }
            : null
        },
        client
      );
      await this.observationRepo.recordReconciliation(
        {
          merchantId,
          receivingAccountId: transition.order.receivingAccountId,
          paymentOrderId,
          paymentAttemptId: transition.activeAttempt?.id || null,
          sourceType: 'REFUND_SETTLEMENT',
          previousStatus: transition.previousStatus,
          newStatus: PaymentStatus.REFUND_PENDING,
          actorRole,
          actorId,
          notes: reason
        },
        client
      );
      return sanitizeClientPaymentView(
        { ...transition.order, attempts: transition.attempts },
        transition.activeAttempt
      );
    });
  }

  async completeRefund({
    merchantId,
    paymentOrderId,
    refundUtr = null,
    manualOverride = false,
    notes = null,
    evidence = {},
    actorRole = ActorRole.RECONCILER,
    actorId = 'refund_settler'
  }) {
    if (!merchantId || !String(merchantId).trim()) {
      throw new DomainError('merchantId is required for completing refund', 'INVALID_REQUEST', 400);
    }
    const cleanRole = String(actorRole || ActorRole.RECONCILER).toUpperCase();
    if (![ActorRole.RECONCILER, ActorRole.ADMIN].includes(cleanRole)) {
      throw new InvalidStateTransitionError(
        `Role ${actorRole} is forbidden from completing refunds`
      );
    }
    if (manualOverride && cleanRole !== ActorRole.ADMIN) {
      throw new InvalidStateTransitionError(
        'Only ADMIN may complete a manual refund override without refundUtr'
      );
    }
    const rawRefundUtr = refundUtr === null || refundUtr === undefined ? '' : String(refundUtr).trim();
    const cleanRefundUtr = rawRefundUtr ? rawRefundUtr.toUpperCase() : null;
    if (!cleanRefundUtr && !manualOverride) {
      throw new DomainError('refundUtr is required to complete a refund', 'MISSING_REFUND_UTR', 400);
    }
    if (cleanRefundUtr && !/^[A-Z0-9_-]{4,64}$/.test(cleanRefundUtr)) {
      throw new DomainError('Invalid refundUtr format', 'INVALID_UTR', 400);
    }
    let validatedRefundNotes = notes;
    if (manualOverride) {
      validatedRefundNotes = validateAuditNotesText(notes, 'Manual refund override');
      if (!hasConcreteEvidenceContent(evidence)) {
        throw new DomainError(
          'Manual refund override requires non-empty structured provenance evidence',
          'MISSING_AUTHORITATIVE_EVIDENCE',
          400
        );
      }
    }

    return this.db.withTransaction(async (client) => {
      const current = await this.orderRepo.findOrderWithAttempts(
        paymentOrderId,
        { merchantId, forUpdate: true },
        client
      );
      if (!current) {
        throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
      }

      if (cleanRefundUtr) {
        const existingRefund = await this.observationRepo.findCompletedRefundByAccountAndUtr(
          current.order.receivingAccountId,
          cleanRefundUtr,
          client
        );
        if (existingRefund && existingRefund.payment_order_id !== paymentOrderId) {
          throw new DuplicateUtrError(
            `Refund UTR ${cleanRefundUtr} is already bound to completed refund on order ${existingRefund.payment_order_id}`,
            {
              scope: 'REFUND_UTR',
              refundUtr: cleanRefundUtr,
              existingOrderId: existingRefund.payment_order_id,
              conflictingOrderId: paymentOrderId
            }
          );
        }
      }

      const transition = await this.orderRepo.transitionOrderState(
        {
          paymentOrderId,
          merchantId,
          nextStatus: PaymentStatus.REFUNDED,
          actorRole: cleanRole,
          actorId,
          manualOverride: Boolean(manualOverride),
          metadataPatch: {
            refundUtr: cleanRefundUtr,
            refundedAt: new Date().toISOString(),
            ...(manualOverride ? { refundManualOverride: true, refundOverrideNotes: validatedRefundNotes } : {})
          }
        },
        client
      );
      await this.observationRepo.recordReconciliation(
        {
          merchantId,
          receivingAccountId: transition.order.receivingAccountId,
          paymentOrderId,
          paymentAttemptId: transition.activeAttempt?.id || null,
          sourceType: 'REFUND_SETTLEMENT',
          bankReferenceUtr: cleanRefundUtr,
          previousStatus: transition.previousStatus,
          newStatus: PaymentStatus.REFUNDED,
          actorRole: cleanRole,
          actorId,
          notes: validatedRefundNotes || 'Refund completed',
          evidence: manualOverride ? { ...(evidence || {}), manualOverride: true, notes: validatedRefundNotes } : (evidence || {})
        },
        client
      );
      return sanitizeClientPaymentView(
        { ...transition.order, attempts: transition.attempts },
        transition.activeAttempt
      );
    });
  }

  async _confirmCashfreeSuccessAndSettle({
    order,
    providerPayments,
    expectedCfPaymentId = null,
    fallbackUtr = null,
    sourceType = 'PA_WEBHOOK_VERIFIED',
    actorId = 'cashfree_pg_webhook',
    eventEvidence = {}
  }) {
    const successAttempts = (providerPayments || []).filter((p) => p.paymentStatus === 'SUCCESS');
    const matched = expectedCfPaymentId
      ? successAttempts.find((p) => p.cfPaymentId === expectedCfPaymentId) || successAttempts[0]
      : successAttempts[0];

    if (!matched) {
      return { settled: false, reason: 'PA_API_NO_SUCCESS_PAYMENT', status: order.status };
    }

    const expectedPaise = BigInt(order.amountPaise);
    if (matched.currency && matched.currency !== order.currency) {
      await this.db.withTransaction(async (client) => {
        if (![PaymentStatus.RECONCILED, PaymentStatus.MANUAL_REVIEW].includes(order.status)) {
          await this.orderRepo.transitionOrderState(
            {
              paymentOrderId: order.id,
              merchantId: order.merchantId,
              nextStatus: PaymentStatus.MANUAL_REVIEW,
              actorRole: ActorRole.RECONCILER,
              actorId,
              reason: `PA_CURRENCY_MISMATCH_${order.currency}_VS_${matched.currency}`,
              metadataPatch: { providerConflict: true, expectedCurrency: order.currency, receivedCurrency: matched.currency }
            },
            client
          );
        }
        await this.observationRepo.recordReconciliation(
          {
            merchantId: order.merchantId,
            receivingAccountId: order.receivingAccountId,
            paymentOrderId: order.id,
            paymentAttemptId: order.activeAttemptId,
            sourceType: 'RECONCILIATION_CONFLICT',
            bankReferenceUtr: matched.bankReferenceUtr || fallbackUtr,
            previousStatus: order.status,
            newStatus: PaymentStatus.MANUAL_REVIEW,
            actorRole: ActorRole.RECONCILER,
            actorId,
            notes: `Cashfree currency mismatch (${matched.currency} != ${order.currency})`,
            evidence: { ...eventEvidence, cfPaymentId: matched.cfPaymentId }
          },
          client
        );
      });
      return { settled: false, conflict: true, status: PaymentStatus.MANUAL_REVIEW, code: 'PA_CURRENCY_MISMATCH' };
    }

    if (matched.amountPaise === null || matched.amountPaise !== expectedPaise) {
      await this.db.withTransaction(async (client) => {
        if (![PaymentStatus.RECONCILED, PaymentStatus.MANUAL_REVIEW].includes(order.status)) {
          await this.orderRepo.transitionOrderState(
            {
              paymentOrderId: order.id,
              merchantId: order.merchantId,
              nextStatus: PaymentStatus.MANUAL_REVIEW,
              actorRole: ActorRole.RECONCILER,
              actorId,
              reason: `PA_AMOUNT_MISMATCH_${expectedPaise.toString()}_VS_${String(matched.amountPaise)}`,
              metadataPatch: {
                providerConflict: true,
                expectedAmountPaise: expectedPaise.toString(),
                receivedAmountPaise: matched.amountPaise ? matched.amountPaise.toString() : null
              }
            },
            client
          );
        }
        await this.observationRepo.recordReconciliation(
          {
            merchantId: order.merchantId,
            receivingAccountId: order.receivingAccountId,
            paymentOrderId: order.id,
            paymentAttemptId: order.activeAttemptId,
            sourceType: 'RECONCILIATION_CONFLICT',
            bankReferenceUtr: matched.bankReferenceUtr || fallbackUtr,
            previousStatus: order.status,
            newStatus: PaymentStatus.MANUAL_REVIEW,
            actorRole: ActorRole.RECONCILER,
            actorId,
            notes: `Cashfree amount mismatch (expected ${expectedPaise}p, got ${matched.amountPaise}p)`,
            evidence: { ...eventEvidence, cfPaymentId: matched.cfPaymentId }
          },
          client
        );
      });
      return { settled: false, conflict: true, status: PaymentStatus.MANUAL_REVIEW, code: 'PA_AMOUNT_MISMATCH' };
    }

    const verifiedUtr = matched.bankReferenceUtr || fallbackUtr || (matched.cfPaymentId ? `CF${matched.cfPaymentId}` : null);
    const reconciled = await this.reconcileOrder({
      merchantId: order.merchantId,
      paymentOrderId: order.id,
      bankReferenceUtr: verifiedUtr,
      amountPaise: matched.amountPaise,
      actorRole: ActorRole.RECONCILER,
      actorId,
      sourceType,
      notes: `Independently verified via Cashfree PG payments API (cf_payment_id=${matched.cfPaymentId || 'n/a'})`,
      evidence: {
        ...eventEvidence,
        provider: 'CASHFREE_PG',
        cfPaymentId: matched.cfPaymentId,
        bankReferenceUtr: verifiedUtr,
        verifiedAmountPaise: matched.amountPaise.toString(),
        apiConfirmed: true
      }
    });

    if (reconciled?.conflict) {
      return { settled: false, ...reconciled };
    }

    await this.orderRepo.updateOrderSettlementSource(order.id, { settlementSource: sourceType });
    const latest = await this.orderRepo.findOrderWithAttempts(order.id, { merchantId: order.merchantId });
    return {
      settled: true,
      order: sanitizeClientPaymentView({ ...latest.order, attempts: latest.attempts }, latest.activeAttempt)
    };
  }

  /**
   * Handles inbound Cashfree PG webhook callbacks with:
   * 1. Raw-body HMAC-SHA256 signature verification (fail-closed)
   * 2. Durable delivery idempotency (`provider_webhook_deliveries`)
   * 3. Independent S2S `GET /pg/orders/{id}/payments` double verification before settlement
   */
  async handleProviderWebhook({ provider = 'CASHFREE_PG', rawBody, headers = {}, body = null }) {
    const cleanProvider = String(provider || 'CASHFREE_PG').trim().toUpperCase();
    if (cleanProvider !== 'CASHFREE_PG') {
      throw new DomainError(`Unsupported webhook provider: ${cleanProvider}`, 'UNSUPPORTED_PROVIDER', 400);
    }

    const parsedBody = body && typeof body === 'object' ? body : JSON.parse(rawBody || '{}');
    const parsed = this.cashfreeProvider.parseWebhookEvent(parsedBody);

    let found = parsed.externalOrderId
      ? await this.orderRepo.findByExternalProviderOrderId('CASHFREE_PG', parsed.externalOrderId)
      : null;

    let cashfreeCfg = null;
    if (found) {
      const accountCtx = await this.merchantRepo.getReceivingAccountProviderContext(
        found.order.merchantId,
        found.order.receivingAccountId
      );
      cashfreeCfg = this.providerRegistry.resolveCashfreeConfig(
        accountCtx?.account,
        accountCtx?.credentials
      );
    }

    const verifySecret =
      cashfreeCfg?.webhookSecret ||
      process.env.CASHFREE_WEBHOOK_SECRET ||
      process.env.CASHFREE_CLIENT_SECRET ||
      '';

    const sigCheck = this.cashfreeProvider.verifyWebhookSignature({
      rawBody: typeof rawBody === 'string' ? rawBody : JSON.stringify(parsedBody),
      timestamp: headers['x-webhook-timestamp'],
      signature: headers['x-webhook-signature'],
      secret: verifySecret
    });

    if (!sigCheck.valid) {
      if (found) {
        await this.observationRepo.recordAuditLog({
          merchantId: found.order.merchantId,
          actorType: ActorRole.SYSTEM,
          actorId: 'cashfree_pg_webhook',
          action: 'PROVIDER_WEBHOOK_SIGNATURE_REJECTED',
          entityType: 'payment_order',
          entityId: found.order.id,
          details: { reason: sigCheck.reason, eventType: parsed.eventType }
        });
      }
      return {
        accepted: false,
        httpStatus: 401,
        code: sigCheck.reason || 'INVALID_WEBHOOK_SIGNATURE',
        error: 'Cashfree webhook signature verification failed'
      };
    }

    if (!found) {
      return {
        accepted: false,
        httpStatus: 404,
        code: 'ORDER_NOT_FOUND',
        error: `No Cashfree order matched externalOrderId=${parsed.externalOrderId}`
      };
    }

    const deliveryClaim = await this.observerInfraRepo.claimProviderWebhookDelivery({
      provider: 'CASHFREE_PG',
      externalEventId: parsed.eventId,
      externalOrderId: parsed.externalOrderId,
      paymentOrderId: found.order.id,
      eventType: parsed.eventType
    });

    if (!deliveryClaim.claimed) {
      return {
        accepted: true,
        idempotentReplay: true,
        httpStatus: 200,
        order: sanitizeClientPaymentView({ ...found.order, attempts: found.attempts }, found.activeAttempt)
      };
    }

    try {
      let result = { accepted: true, httpStatus: 200, eventType: parsed.eventType };

      if (parsed.eventType === 'REFUND_STATUS_WEBHOOK') {
        if (parsed.paymentStatus === 'SUCCESS' && found.order.status === PaymentStatus.REFUND_PENDING) {
          const completed = await this.completeRefund({
            merchantId: found.order.merchantId,
            paymentOrderId: found.order.id,
            refundUtr: parsed.refundArn || (parsed.cfRefundId ? `CFRF${parsed.cfRefundId}` : `CFRF_${parsed.eventId}`),
            actorRole: ActorRole.RECONCILER,
            actorId: 'cashfree_pg_webhook',
            notes: 'Refund settled via verified Cashfree webhook',
            evidence: { provider: 'CASHFREE_PG', cfRefundId: parsed.cfRefundId, refundArn: parsed.refundArn }
          });
          result = { accepted: true, httpStatus: 200, order: completed };
        }
      } else if (parsed.eventType === 'PAYMENT_SUCCESS_WEBHOOK' || parsed.paymentStatus === 'SUCCESS') {
        const payments = await this.cashfreeProvider.fetchOrderPayments({
          externalProviderOrderId: parsed.externalOrderId || found.order.externalProviderOrderId,
          credentials: cashfreeCfg
        });
        const settled = await this._confirmCashfreeSuccessAndSettle({
          order: found.order,
          providerPayments: payments,
          expectedCfPaymentId: parsed.cfPaymentId,
          fallbackUtr: parsed.bankReferenceUtr,
          sourceType: 'PA_WEBHOOK_VERIFIED',
          actorId: 'cashfree_pg_webhook',
          eventEvidence: { eventId: parsed.eventId, eventType: parsed.eventType }
        });
        result = { accepted: true, httpStatus: settled.conflict ? 409 : 200, ...settled };
      } else if (
        (parsed.eventType === 'PAYMENT_FAILED_WEBHOOK' || parsed.eventType === 'PAYMENT_USER_DROPPED_WEBHOOK') &&
        [PaymentStatus.INITIATED, PaymentStatus.PENDING].includes(found.order.status)
      ) {
        const payments = await this.cashfreeProvider.fetchOrderPayments({
          externalProviderOrderId: parsed.externalOrderId || found.order.externalProviderOrderId,
          credentials: cashfreeCfg
        });
        const hasAnySuccess = payments.some((p) => p.paymentStatus === 'SUCCESS');
        if (hasAnySuccess) {
          const settled = await this._confirmCashfreeSuccessAndSettle({
            order: found.order,
            providerPayments: payments,
            sourceType: 'PA_API_VERIFIED',
            actorId: 'cashfree_pg_webhook',
            eventEvidence: { eventId: parsed.eventId, recoveredFromFailedWebhook: true }
          });
          result = { accepted: true, httpStatus: 200, ...settled };
        } else {
          const transitioned = await this.db.withTransaction((client) =>
            this.orderRepo.transitionOrderState(
              {
                paymentOrderId: found.order.id,
                merchantId: found.order.merchantId,
                nextStatus: PaymentStatus.FAILED,
                actorRole: ActorRole.SYSTEM,
                actorId: 'cashfree_pg_webhook',
                hasAuthoritativeFailure: true,
                reason: parsed.eventType,
                metadataPatch: { lastProviderEvent: parsed.eventType, cfPaymentId: parsed.cfPaymentId }
              },
              client
            )
          );
          result = {
            accepted: true,
            httpStatus: 200,
            order: sanitizeClientPaymentView(
              { ...transitioned.order, attempts: transitioned.attempts },
              transitioned.activeAttempt
            )
          };
        }
      }

      await this.observerInfraRepo.markProviderWebhookCompleted(deliveryClaim.delivery.id, {
        paymentOrderId: found.order.id
      });
      return result;
    } catch (err) {
      await this.observerInfraRepo.markProviderWebhookFailed(deliveryClaim.delivery.id).catch(() => {});
      throw err;
    }
  }

  /**
   * Active server-to-server reconciliation against Cashfree PG (`GET /pg/orders/{id}/payments`).
   * Safely settles missed/delayed webhooks as well as late-arriving payments on EXPIRED/CANCELLED orders.
   */
  async syncOrderWithProvider({ merchantId, paymentOrderId, actorId = 'cashfree_pg_sync' }) {
    if (!merchantId || !String(merchantId).trim()) {
      throw new DomainError('merchantId is required for provider sync', 'INVALID_REQUEST', 400);
    }
    const found = await this.orderRepo.findOrderWithAttempts(paymentOrderId, { merchantId });
    if (!found) {
      throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
    }

    if (found.order.externalProvider !== 'CASHFREE_PG' || !found.order.externalProviderOrderId) {
      return {
        synced: false,
        reason: 'DIRECT_UPI_REQUIRES_BANK_STATEMENT_IMPORT',
        order: sanitizeClientPaymentView({ ...found.order, attempts: found.attempts }, found.activeAttempt)
      };
    }

    if (found.order.status === PaymentStatus.RECONCILED) {
      return {
        synced: true,
        alreadyReconciled: true,
        order: sanitizeClientPaymentView({ ...found.order, attempts: found.attempts }, found.activeAttempt)
      };
    }

    const accountCtx = await this.merchantRepo.getReceivingAccountProviderContext(
      merchantId,
      found.order.receivingAccountId
    );
    const cashfreeCfg = this.providerRegistry.resolveCashfreeConfig(
      accountCtx?.account,
      accountCtx?.credentials
    );

    const payments = await this.cashfreeProvider.fetchOrderPayments({
      externalProviderOrderId: found.order.externalProviderOrderId,
      credentials: cashfreeCfg
    });

    const settled = await this._confirmCashfreeSuccessAndSettle({
      order: found.order,
      providerPayments: payments,
      sourceType: 'PA_API_VERIFIED',
      actorId,
      eventEvidence: { syncInitiatedBy: actorId, externalProviderOrderId: found.order.externalProviderOrderId }
    });

    if (settled.settled || settled.conflict) {
      return { synced: true, ...settled };
    }

    return {
      synced: true,
      settled: false,
      providerPaymentsCount: payments.length,
      latestProviderStatus: payments[0]?.paymentStatus || 'NOT_ATTEMPTED',
      order: sanitizeClientPaymentView({ ...found.order, attempts: found.attempts }, found.activeAttempt)
    };
  }
}
