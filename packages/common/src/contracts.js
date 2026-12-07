/**
 * Public and Internal API Contracts, DTO definitions, and Webhook Payloads.
 */

export const DefaultBranding = Object.freeze({
  appName: 'YOUPI PG',
  primaryColor: '#2563eb',
  logoUrl: null
});

/**
 * Normalizes an email address to trimmed lowercase.
 * @param {string} email
 * @returns {string}
 */
export function normalizeEmail(email) {
  if (!email || typeof email !== 'string') return '';
  return email.trim().toLowerCase();
}

/**
 * Validates email format with standard requirements.
 * @param {string} email
 * @returns {boolean}
 */
export function isValidEmail(email) {
  const norm = normalizeEmail(email);
  if (!norm) return false;
  return /^[^\s@]+@[^\s@]+\.[a-zA-Z]{2,}$/.test(norm);
}

/**
 * Normalizes a mobile number to canonical 10 digits (stripping prefixes and country codes).
 * @param {string} mobile
 * @returns {string}
 */
export function normalizeMobile(mobile) {
  if (!mobile) return '';
  const cleaned = String(mobile).replace(/\D/g, '');
  if (cleaned.length >= 10) {
    return cleaned.slice(-10);
  }
  return cleaned;
}

/**
 * Validates canonical Indian 10-digit mobile number format.
 * @param {string} mobile
 * @returns {boolean}
 */
export function isValidMobile(mobile) {
  const norm = normalizeMobile(mobile);
  return /^[6-9]\d{9}$/.test(norm);
}

import crypto from 'node:crypto';
import { PaymentStatus, ClientChannel } from './enums.js';
import { isUncertainHoldState, RETRYABLE_ORDER_STATES } from './state-transitions.js';

/**
 * Validates password strength (minimum 6 characters).
 * @param {string} password
 * @returns {boolean}
 */
export function isValidPassword(password) {
  return typeof password === 'string' && password.length >= 6;
}

/**
 * Normalizes client channel for web, mobile, and API consumers.
 * @param {string|null|undefined} channel
 * @returns {string}
 */
export function normalizeClientChannel(channel) {
  const norm = String(channel || '').trim().toUpperCase();
  if (norm === ClientChannel.MOBILE) return ClientChannel.MOBILE;
  if (norm === ClientChannel.API) return ClientChannel.API;
  return ClientChannel.WEB;
}

/**
 * Computes deterministic SHA-256 hash of a normalized JSON object so idempotency checks
 * detect conflicting payloads (e.g. same idempotency key reused with a different amount or orderId).
 * @param {unknown} payload
 * @returns {string}
 */
export function canonicalRequestHash(payload) {
  const sortValue = (val) => {
    if (val === null || val === undefined) return null;
    if (typeof val === 'bigint') return val.toString();
    if (Array.isArray(val)) return val.map(sortValue);
    if (typeof val === 'object') {
      const sorted = {};
      for (const key of Object.keys(val).sort()) {
        if (val[key] !== undefined) {
          sorted[key] = sortValue(val[key]);
        }
      }
      return sorted;
    }
    return val;
  };
  return crypto.createHash('sha256').update(JSON.stringify(sortValue(payload))).digest('hex');
}

/**
 * Projects an internal payment order + attempt record into a strict client-safe DTO.
 * Never exposes merchant secrets, internal credentials, Gmail/SMS OAuth tokens, or raw observer secrets.
 * @param {Record<string, any>} order
 * @param {Record<string, any>|null} [activeAttempt]
 * @returns {Record<string, any>}
 */
export function sanitizeClientPaymentView(order, activeAttempt = null) {
  const status = order.status || PaymentStatus.PENDING;
  const settlementState =
    status === PaymentStatus.RECONCILED
      ? 'RECONCILED'
      : status === PaymentStatus.REFUND_PENDING
        ? 'REFUND_PENDING'
        : status === PaymentStatus.REFUNDED
          ? 'REFUNDED'
          : 'NOT_RECONCILED';

  const sanitizeAttempt = (att) => {
    if (!att) return null;
    return {
      attemptId: att.id || att.attemptId,
      attemptNumber: Number(att.attemptNumber ?? att.attempt_number ?? 1),
      status: att.status || PaymentStatus.PENDING,
      upiTrRef: att.upiTrRef || att.upi_tr_ref || '',
      payeeVpa: att.payeeVpa ?? att.payee_vpa ?? null,
      upiUri: att.upiUri ?? att.upi_uri ?? null,
      utr: att.utr ?? null,
      failureReason: att.failureReason ?? att.failure_reason ?? null,
      expiresAt: att.expiresAt ?? att.expires_at ?? null,
      createdAt: att.createdAt ?? att.created_at ?? null,
      ...(att.externalProvider || att.external_provider
        ? {
            externalProvider: att.externalProvider || att.external_provider,
            externalProviderPaymentId: att.externalProviderPaymentId ?? att.external_provider_payment_id ?? null,
            providerPaymentLinks: att.providerPaymentLinks ?? att.provider_payment_links ?? null
          }
        : {})
    };
  };

  const resolvedAttempt = sanitizeAttempt(activeAttempt || order.activeAttempt || null);
  const rawAttempts = Array.isArray(order.attempts)
    ? order.attempts
    : activeAttempt || order.activeAttempt
      ? [activeAttempt || order.activeAttempt]
      : [];
  const attemptsList = Array.isArray(order.attempts)
    ? order.attempts.map(sanitizeAttempt).filter(Boolean)
    : undefined;
  const hasBlockingAttempt = rawAttempts.some((att) => {
    if (!att) return false;
    const attStatus = att.status || PaymentStatus.PENDING;
    return (
      isUncertainHoldState(attStatus) ||
      attStatus === PaymentStatus.RECONCILED ||
      Boolean(att.submittedByCustomerAt ?? att.submitted_by_customer_at) ||
      Boolean(att.utr)
    );
  });

  const rawMeta = order.metadata && typeof order.metadata === 'object' ? order.metadata : {};
  const safeMeta = {};
  const forbiddenMetaKeys = new Set([
    'webhookSecret',
    'webhook_secret',
    'webhookSecretEncrypted',
    'webhook_secret_encrypted',
    'apiKey',
    'api_key',
    'keyHash',
    'key_hash',
    'password',
    'refreshToken',
    'refresh_token'
  ]);
  for (const [k, v] of Object.entries(rawMeta)) {
    if (!forbiddenMetaKeys.has(k)) safeMeta[k] = v;
  }

  const isUncertain = isUncertainHoldState(status);
  const awaitingReconciliation = [
    PaymentStatus.PROCESSING,
    PaymentStatus.OBSERVED_SUCCESS,
    PaymentStatus.PENDING_VERIFICATION,
    PaymentStatus.MANUAL_REVIEW
  ].includes(status);

  return {
    paymentOrderId: order.id || order.paymentOrderId,
    merchantId: order.merchantId || order.merchant_id,
    merchantOrderId: order.merchantOrderId || order.merchant_order_id,
    status,
    settlementState,
    reservationHeld:
      order.reservationHeld !== undefined
        ? Boolean(order.reservationHeld)
        : order.reservation_held !== undefined
          ? Boolean(order.reservation_held)
          : isUncertain,
    isUncertain,
    awaitingReconciliation,
    canRetry: RETRYABLE_ORDER_STATES.includes(status) && !hasBlockingAttempt,
    canCancel: status === PaymentStatus.INITIATED || status === PaymentStatus.PENDING,
    amount: order.amount || '0.00',
    amountPaise: String(order.amountPaise ?? order.amount_paise ?? '0'),
    currency: order.currency || 'INR',
    clientChannel: normalizeClientChannel(order.clientChannel ?? order.client_channel),
    attemptId: resolvedAttempt?.attemptId || null,
    upiUri: resolvedAttempt?.upiUri || null,
    payeeName: order.payeeName || order.payee_name || null,
    checkoutUrl: order.checkoutUrl ?? order.checkout_url ?? null,
    activeAttempt: resolvedAttempt,
    attemptsCount: Number(order.attemptsCount ?? attemptsList?.length ?? (resolvedAttempt ? 1 : 0)),
    ...(attemptsList ? { attemptHistory: attemptsList } : {}),
    reconciledAt: order.reconciledAt ?? order.reconciled_at ?? null,
    expiresAt: order.expiresAt ?? order.expires_at ?? null,
    createdAt:
      order.createdAt instanceof Date
        ? order.createdAt.toISOString()
        : order.createdAt
          ? String(order.createdAt)
          : order.created_at instanceof Date
            ? order.created_at.toISOString()
            : order.created_at
              ? String(order.created_at)
              : order.updatedAt instanceof Date
                ? order.updatedAt.toISOString()
                : String(order.updatedAt || order.updated_at || new Date().toISOString()),
    updatedAt: order.updatedAt ?? order.updated_at ?? null,
    metadata: safeMeta,
    ...(order.externalProvider || order.external_provider
      ? {
          externalProvider: order.externalProvider || order.external_provider,
          externalProviderOrderId: order.externalProviderOrderId ?? order.external_provider_order_id ?? null,
          settlementSource: order.settlementSource ?? order.settlement_source ?? null,
          ...(resolvedAttempt?.providerPaymentLinks ? { providerPaymentLinks: resolvedAttempt.providerPaymentLinks } : {})
        }
      : {})
  };
}

