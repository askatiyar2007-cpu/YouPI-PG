import crypto from 'node:crypto';
import { isUncertainHoldState } from '@youpi/common';

export class DomainError extends Error {
  constructor(message, code, httpStatus = 400, details = {}) {
    super(message);
    this.name = this.constructor.name;
    this.code = code;
    this.httpStatus = httpStatus;
    this.details = details;
  }
}

export class IdempotencyConflictError extends DomainError {
  constructor(message = 'Idempotency-Key reused with a different request payload', details = {}) {
    super(message, 'IDEMPOTENCY_PAYLOAD_MISMATCH', 422, details);
  }
}

export class IdempotencyInFlightError extends DomainError {
  constructor(message = 'Concurrent request with same Idempotency-Key is still in progress', details = {}) {
    super(message, 'IDEMPOTENCY_IN_FLIGHT', 409, details);
  }
}

export class InvalidStateTransitionError extends DomainError {
  constructor(message, details = {}) {
    super(message, 'INVALID_STATE_TRANSITION', 409, details);
  }
}

export class ConcurrentStateConflictError extends DomainError {
  constructor(message = 'Payment order state changed concurrently', details = {}) {
    super(message, 'CONCURRENT_STATE_CONFLICT', 409, details);
  }
}

export class DuplicateUtrError extends DomainError {
  constructor(message = 'UTR already bound to a different payment order', details = {}) {
    super(message, 'DUPLICATE_UTR_CONFLICT', 409, details);
  }
}

export class ServiceUnavailableError extends DomainError {
  constructor(
    message = 'Service temporarily at capacity or unavailable; do not assume payment failed—poll status or retry safely',
    code = 'SERVICE_UNAVAILABLE',
    details = {},
    retryAfterSeconds = 2
  ) {
    super(message, code, 503, details);
    this.retryAfterSeconds = Math.max(1, Number(retryAfterSeconds || 2));
  }
}

export class DatabaseCapacityError extends ServiceUnavailableError {
  constructor(
    message = 'Database admission queue at capacity; retry safely with the same Idempotency-Key or poll payment status',
    details = {},
    retryAfterSeconds = 2
  ) {
    super(message, 'DB_QUEUE_FULL', details, retryAfterSeconds);
  }
}

export class DatabaseTimeoutError extends ServiceUnavailableError {
  constructor(
    message = 'Database operation timed out; payment state preserved—poll order status before retrying',
    code = 'DB_CHECKOUT_TIMEOUT',
    details = {},
    retryAfterSeconds = 2
  ) {
    super(message, code, details, retryAfterSeconds);
  }
}

export class DatabaseUnavailableError extends ServiceUnavailableError {
  constructor(
    message = 'Temporary database connectivity interruption; payment state preserved—retry safely or poll status',
    details = {},
    retryAfterSeconds = 3
  ) {
    super(message, 'DB_CONNECTION_UNAVAILABLE', details, retryAfterSeconds);
  }
}

export class RateLimitBackendUnavailableError extends ServiceUnavailableError {
  constructor(
    message = 'Shared rate-limit backend temporarily unavailable; retry shortly',
    details = {},
    retryAfterSeconds = 5
  ) {
    super(message, 'RATE_LIMIT_BACKEND_UNAVAILABLE', details, retryAfterSeconds);
  }
}

export class ConfigurationError extends DomainError {
  constructor(message, code = 'INVALID_CONFIGURATION', details = {}) {
    super(message, code, 500, details);
  }
}

const PG_CONNECTION_CODES = new Set([
  '08000',
  '08001',
  '08003',
  '08004',
  '08006',
  '08007',
  '08P01',
  '57P01',
  '57P02',
  '57P03',
  '53300',
  'ECONNREFUSED',
  'ECONNRESET',
  'ETIMEDOUT',
  'EPIPE',
  'ENOTFOUND',
  'EAI_AGAIN',
  'ENETUNREACH',
  'EHOSTUNREACH'
]);

const PG_TRANSIENT_CONFLICT_CODES = new Set(['40001', '40P01', '55P03']);

/**
 * Classifies PostgreSQL / pg.Pool infrastructure exceptions cleanly into non-sensitive
 * 503 ServiceUnavailableError subclasses while leaving business DomainErrors and SQL
 * constraint errors (23505/23503/etc.) intact.
 */
export function classifyPostgresError(err) {
  if (!err) return null;
  if (err instanceof DomainError) return err;

  const code = typeof err.code === 'string' ? err.code : '';
  const msg = String(err.message || '');

  if (code === '57014' || /statement timeout|canceling statement due to statement timeout|query read timeout/i.test(msg)) {
    return new DatabaseTimeoutError(
      'Database query deadline exceeded; payment state preserved—poll status before retrying',
      'DB_QUERY_TIMEOUT',
      { pgCode: code || '57014' },
      2
    );
  }

  if (/timeout exceeded when trying to connect|connection timeout|acquire timeout/i.test(msg)) {
    return new DatabaseTimeoutError(
      'Database connection pool checkout timed out; payment state preserved—retry safely or poll status',
      'DB_CHECKOUT_TIMEOUT',
      { pgCode: code || null },
      2
    );
  }

  if (
    PG_CONNECTION_CODES.has(code) ||
    /connection terminated unexpectedly|client has encountered a connection error|cannot use a pool after calling end|terminating connection due to administrator command/i.test(msg)
  ) {
    return new DatabaseUnavailableError(
      'Temporary database connectivity interruption; payment state preserved—retry safely or poll status',
      { pgCode: code || null },
      3
    );
  }

  if (PG_TRANSIENT_CONFLICT_CODES.has(code)) {
    return new ServiceUnavailableError(
      'Database lock contention persisted after retries; retry safely with same Idempotency-Key',
      'DB_TRANSIENT_CONFLICT',
      { pgCode: code },
      1
    );
  }

  if (code === '23505') {
    const constraint = typeof err.constraint === 'string' ? err.constraint : '';
    if (
      constraint === 'uq_payment_attempts_account_utr' ||
      constraint === 'uq_utr_references_account_utr' ||
      constraint === 'uq_reconciliation_refund_account_utr' ||
      constraint === 'uq_bank_statement_credit_utr' ||
      /uq_payment_attempts_account_utr|uq_utr_references_account_utr|uq_reconciliation_refund_account_utr|uq_bank_statement_credit_utr/i.test(
        msg
      )
    ) {
      const isRefund =
        constraint === 'uq_reconciliation_refund_account_utr' ||
        /uq_reconciliation_refund_account_utr/i.test(msg);
      const isStatement =
        constraint === 'uq_bank_statement_credit_utr' || /uq_bank_statement_credit_utr/i.test(msg);
      return new DuplicateUtrError(
        isRefund
          ? 'Refund UTR is already bound to a different completed refund on this receiving account'
          : isStatement
            ? 'Statement credit UTR has already been imported in a previous bank statement'
            : 'UTR already bound to a different payment order',
        {
          pgCode: code,
          constraint: constraint || null,
          scope: isRefund ? 'REFUND_UTR' : isStatement ? 'BANK_STATEMENT_UTR' : 'PAYMENT_UTR'
        }
      );
    }
    if (
      constraint === 'uq_reconciliation_single_settlement_per_order' ||
      /uq_reconciliation_single_settlement_per_order/i.test(msg)
    ) {
      return new ConcurrentStateConflictError(
        'Payment order already has a settlement reconciliation record',
        { pgCode: code, constraint: constraint || null }
      );
    }
    if (
      constraint === 'bank_statement_imports_receiving_account_id_file_hash_key' ||
      /bank_statement_imports_receiving_account_id_file_hash_key/i.test(msg)
    ) {
      return new ConcurrentStateConflictError(
        'Bank statement file with the same hash was already imported concurrently',
        { pgCode: code, constraint: constraint || null }
      );
    }
    if (
      constraint === 'bank_statement_lines_receiving_account_id_source_hash_key' ||
      /bank_statement_lines_receiving_account_id_source_hash_key/i.test(msg)
    ) {
      return new DomainError(
        'Duplicate bank statement row detected (identical source hash)',
        'DUPLICATE_STATEMENT_LINE',
        409,
        { pgCode: code, constraint: constraint || null }
      );
    }
    if (
      constraint === 'uq_receiving_accounts_merchant_vpa' ||
      /uq_receiving_accounts_merchant_vpa/i.test(msg)
    ) {
      return new DomainError(
        'A receiving account with this VPA already exists for the merchant',
        'DUPLICATE_RECEIVING_ACCOUNT_VPA',
        409,
        { pgCode: code, constraint: constraint || null }
      );
    }
    if (
      constraint === 'merchant_credentials_key_id_key' ||
      /merchant_credentials_key_id_key/i.test(msg)
    ) {
      return new DomainError(
        'API credential key identifier conflict',
        'DUPLICATE_CREDENTIAL_KEY',
        409,
        { pgCode: code, constraint: constraint || null }
      );
    }
  }

  if (code === '23514') {
    const constraint = typeof err.constraint === 'string' ? err.constraint : '';
    return new DomainError(
      `Invalid value violates database check constraint${constraint ? ` (${constraint})` : ''}`,
      'CHECK_CONSTRAINT_VIOLATION',
      400,
      { pgCode: code, constraint: constraint || null }
    );
  }

  return null;
}

export function newId(prefix) {
  return `${prefix}_${crypto.randomUUID().replace(/-/g, '')}`;
}

export function normalizeSecretHash(secret) {
  return crypto.createHash('sha256').update(String(secret)).digest('hex');
}

export function generateScopedApiKey(environment = 'LIVE') {
  const prefix = environment === 'TEST' ? 'yp_test' : 'yp_live';
  const keyId = `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
  const rawSecret = crypto.randomBytes(24).toString('hex');
  return {
    keyId,
    rawApiKey: `${keyId}.${rawSecret}`,
    keyHash: normalizeSecretHash(`${keyId}.${rawSecret}`)
  };
}

export function verifyApiKeyHash(rawApiKey, storedHash) {
  if (!rawApiKey || !storedHash || typeof rawApiKey !== 'string') return false;
  const candidate = Buffer.from(normalizeSecretHash(rawApiKey), 'hex');
  const expected = Buffer.from(storedHash, 'hex');
  if (candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

export function mapOrderRow(row) {
  if (!row) return null;
  const amountPaise = row.amount_paise !== undefined && row.amount_paise !== null ? String(row.amount_paise) : '0';
  const rupeesNum = Number(BigInt(amountPaise)) / 100;
  return {
    id: row.id,
    merchantId: row.merchant_id,
    merchantOrderId: row.merchant_order_id,
    receivingAccountId: row.receiving_account_id,
    amountPaise,
    amount: rupeesNum.toFixed(2),
    currency: row.currency || 'INR',
    status: row.status,
    reservationHeld:
      row.reservation_held !== undefined
        ? Boolean(row.reservation_held)
        : isUncertainHoldState(row.status),
    clientChannel: row.client_channel || 'WEB',
    idempotencyKey: row.idempotency_key || null,
    activeAttemptId: row.active_attempt_id || null,
    attemptsCount: Number(row.attempts_count ?? 0),
    customerRef: row.customer_ref || null,
    customerEmail: row.customer_email || null,
    customerPhone: row.customer_phone || null,
    returnUrl: row.return_url || null,
    callbackUrl: row.callback_url || null,
    metadata: row.metadata && typeof row.metadata === 'object' ? row.metadata : {},
    expiresAt: row.expires_at instanceof Date ? row.expires_at.toISOString() : row.expires_at,
    observedAt: row.observed_at instanceof Date ? row.observed_at.toISOString() : row.observed_at || null,
    reconciledAt: row.reconciled_at instanceof Date ? row.reconciled_at.toISOString() : row.reconciled_at || null,
    reconciledBy: row.reconciled_by || null,
    cancelledAt: row.cancelled_at instanceof Date ? row.cancelled_at.toISOString() : row.cancelled_at || null,
    externalProvider: row.external_provider || null,
    externalProviderOrderId: row.external_provider_order_id || null,
    externalProviderSessionId: row.external_provider_session_id || null,
    settlementSource: row.settlement_source || null,
    version: Number(row.version ?? 1),
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
    updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at
  };
}

export function mapAttemptRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    paymentOrderId: row.payment_order_id,
    merchantId: row.merchant_id,
    receivingAccountId: row.receiving_account_id,
    attemptNumber: Number(row.attempt_number),
    status: row.status,
    upiTrRef: row.upi_tr_ref,
    upiUri: row.upi_uri || null,
    payeeVpa: row.payee_vpa || null,
    clientChannel: row.client_channel || 'WEB',
    utr: row.utr || null,
    payerVpa: row.payer_vpa || null,
    failureReason: row.failure_reason || null,
    externalProvider: row.external_provider || null,
    externalProviderPaymentId: row.external_provider_payment_id || null,
    providerPaymentLinks:
      row.provider_payment_links && typeof row.provider_payment_links === 'object'
        ? row.provider_payment_links
        : null,
    submittedByCustomerAt:
      row.submitted_by_customer_at instanceof Date
        ? row.submitted_by_customer_at.toISOString()
        : row.submitted_by_customer_at || null,
    expiresAt: row.expires_at instanceof Date ? row.expires_at.toISOString() : row.expires_at,
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
    updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at
  };
}
