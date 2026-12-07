/**
 * Canonical 12-state concurrent payment order lifecycle + legacy compatibility aliases.
 */
export const PaymentStatus = Object.freeze({
  INITIATED: 'INITIATED',
  PENDING: 'PENDING',
  /** @deprecated Legacy single-slot queue state retained for backward compatibility. */
  QUEUED: 'QUEUED',
  /** @deprecated Legacy single-slot active state retained for backward compatibility. */
  ACTIVE: 'ACTIVE',
  PROCESSING: 'PROCESSING',
  /** Observer alert matched. Not a bank-statement confirmation. Do not settle/fulfill. */
  OBSERVED_SUCCESS: 'OBSERVED_SUCCESS',
  /** Outcome uncertain after timeout or partial verification; reservation remains held. */
  PENDING_VERIFICATION: 'PENDING_VERIFICATION',
  /** Authoritative bank-statement or verified admin match. Observers must never set this. */
  RECONCILED: 'RECONCILED',
  /** Ambiguous or suspicious evidence; reservation held for manual resolution. */
  MANUAL_REVIEW: 'MANUAL_REVIEW',
  /** @deprecated COD or counter order placed. Not an observer settlement. */
  SUCCESS: 'SUCCESS',
  FAILED: 'FAILED',
  EXPIRED: 'EXPIRED',
  CANCELLED: 'CANCELLED',
  REFUND_PENDING: 'REFUND_PENDING',
  REFUNDED: 'REFUNDED'
});

/**
 * Exact 12 canonical payment states for Phase 1 concurrent payment orders.
 */
export const CANONICAL_PAYMENT_STATES = Object.freeze([
  PaymentStatus.INITIATED,
  PaymentStatus.PENDING,
  PaymentStatus.PROCESSING,
  PaymentStatus.OBSERVED_SUCCESS,
  PaymentStatus.PENDING_VERIFICATION,
  PaymentStatus.RECONCILED,
  PaymentStatus.FAILED,
  PaymentStatus.EXPIRED,
  PaymentStatus.CANCELLED,
  PaymentStatus.MANUAL_REVIEW,
  PaymentStatus.REFUND_PENDING,
  PaymentStatus.REFUNDED
]);

/**
 * Public-facing payment outcomes consumed by external merchants and StayKosh clients.
 */
export const PublicPaymentOutcome = Object.freeze({
  PENDING: 'PENDING',
  PROCESSING: 'PROCESSING',
  OBSERVED_SUCCESS: 'OBSERVED_SUCCESS',
  PENDING_VERIFICATION: 'PENDING_VERIFICATION',
  RECONCILED: 'RECONCILED',
  MANUAL_REVIEW: 'MANUAL_REVIEW',
  SUCCESS: 'SUCCESS',
  FAILED: 'FAILED',
  EXPIRED: 'EXPIRED',
  CANCELLED: 'CANCELLED',
  REFUND_PENDING: 'REFUND_PENDING',
  REFUNDED: 'REFUNDED'
});

/**
 * Supported client channels calling the gateway APIs (client-neutral contract).
 */
export const ClientChannel = Object.freeze({
  WEB: 'WEB',
  MOBILE: 'MOBILE',
  API: 'API'
});

/**
 * Actor roles used to authorize state transitions (e.g., observers cannot reconcile).
 */
export const ActorRole = Object.freeze({
  SYSTEM: 'SYSTEM',
  CUSTOMER: 'CUSTOMER',
  MERCHANT: 'MERCHANT',
  ADMIN: 'ADMIN',
  OBSERVER: 'OBSERVER',
  RECONCILER: 'RECONCILER'
});

/**
 * Supported payment modalities.
 */
export const PaymentMethod = Object.freeze({
  UPI: 'UPI',
  MANUAL_UPI: 'MANUAL_UPI',
  COD: 'COD',
  CASH_COUNTER: 'CASH_COUNTER',
  CARD_COUNTER: 'CARD_COUNTER'
});

/**
 * Merchant gateway selling modes.
 */
export const SellingMode = Object.freeze({
  ONLINE: 'ONLINE',
  OFFLINE: 'OFFLINE'
});

/**
 * Observation channel sources feeding the payment detection engine (2-Layer: SMS + Gmail).
 * Android observer layer is completely removed.
 */
export const ObserverSource = Object.freeze({
  GMAIL: 'GMAIL',
  GOOGLE_MESSAGES: 'GOOGLE_MESSAGES',
  ANDROID_OBSERVER: 'ANDROID_OBSERVER',
  SMS_GATEWAY: 'SMS_GATEWAY',
  MANUAL_COUNTER: 'MANUAL_COUNTER'
});

/**
 * Attribution status for raw observations.
 */
export const ObservationAttributionStatus = Object.freeze({
  UNATTRIBUTED: 'UNATTRIBUTED',
  ATTRIBUTED: 'ATTRIBUTED',
  LATE_UNMATCHED: 'LATE_UNMATCHED',
  DUPLICATE_IGNORED: 'DUPLICATE_IGNORED',
  AMBIGUOUS: 'AMBIGUOUS'
});

/**
 * Support ticket lifecycle states.
 */
export const TicketStatus = Object.freeze({
  OPEN: 'OPEN',
  IN_PROGRESS: 'IN_PROGRESS',
  RESOLVED: 'RESOLVED',
  CLOSED: 'CLOSED'
});

/**
 * Live chat message sender identity type.
 */
export const SenderType = Object.freeze({
  CUSTOMER: 'CUSTOMER',
  ADMIN: 'ADMIN'
});

/**
 * Audit log actor classifications.
 */
export const AuditActorType = Object.freeze({
  SYSTEM: 'SYSTEM',
  CUSTOMER: 'CUSTOMER',
  ADMIN: 'ADMIN',
  OBSERVER: 'OBSERVER'
});

export const PaymentAccountMode = Object.freeze({
  DIRECT_UPI: 'DIRECT_UPI',
  CASHFREE_PG: 'CASHFREE_PG'
});

/**
 * Validated PostgreSQL source_type values for `reconciliation_records`.
 */
export const ReconciliationSourceType = Object.freeze({
  BANK_STATEMENT: 'BANK_STATEMENT',
  ADMIN_MANUAL: 'ADMIN_MANUAL',
  PA_WEBHOOK_VERIFIED: 'PA_WEBHOOK_VERIFIED',
  PA_API_VERIFIED: 'PA_API_VERIFIED',
  LATE_PAYMENT_ESCALATION: 'LATE_PAYMENT_ESCALATION',
  REFUND_SETTLEMENT: 'REFUND_SETTLEMENT',
  AMBIGUOUS_OBSERVATION_HOLD: 'AMBIGUOUS_OBSERVATION_HOLD',
  RECONCILIATION_CONFLICT: 'RECONCILIATION_CONFLICT'
});

export const RECONCILIATION_SOURCE_TYPES = Object.freeze(Object.values(ReconciliationSourceType));

export const RECONCILIATION_SETTLEMENT_SOURCE_TYPES = Object.freeze([
  ReconciliationSourceType.BANK_STATEMENT,
  ReconciliationSourceType.ADMIN_MANUAL,
  ReconciliationSourceType.PA_WEBHOOK_VERIFIED,
  ReconciliationSourceType.PA_API_VERIFIED
]);
