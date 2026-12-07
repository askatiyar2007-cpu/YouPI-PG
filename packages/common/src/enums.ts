/**
 * Canonical 12-state concurrent payment order lifecycle + legacy compatibility aliases.
 */
export enum PaymentStatus {
  INITIATED = 'INITIATED',
  PENDING = 'PENDING',
  /** @deprecated Legacy single-slot queue state retained for backward compatibility. */
  QUEUED = 'QUEUED',
  /** @deprecated Legacy single-slot active state retained for backward compatibility. */
  ACTIVE = 'ACTIVE',
  PROCESSING = 'PROCESSING',
  /** Observer alert matched (notification/SMS/Gmail). Never equates to settled/reconciled. */
  OBSERVED_SUCCESS = 'OBSERVED_SUCCESS',
  /** Outcome uncertain after timeout or partial verification; reservation remains held. */
  PENDING_VERIFICATION = 'PENDING_VERIFICATION',
  /** Verified via bank statement / explicit authoritative reconciliation. */
  RECONCILED = 'RECONCILED',
  /** @deprecated Legacy COD/counter immediate placement state. */
  SUCCESS = 'SUCCESS',
  FAILED = 'FAILED',
  EXPIRED = 'EXPIRED',
  CANCELLED = 'CANCELLED',
  /** Ambiguous collision, mismatch, or late conflicting evidence; reservation held for review. */
  MANUAL_REVIEW = 'MANUAL_REVIEW',
  REFUND_PENDING = 'REFUND_PENDING',
  REFUNDED = 'REFUNDED'
}

/**
 * Exact 12 canonical payment states mandated for Phase 1 concurrent payment orders.
 */
export const CANONICAL_PAYMENT_STATES = [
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
] as const;

/**
 * Public-facing payment outcomes consumed by external merchants and StayKosh clients.
 */
export enum PublicPaymentOutcome {
  PENDING = 'PENDING',
  PROCESSING = 'PROCESSING',
  OBSERVED_SUCCESS = 'OBSERVED_SUCCESS',
  PENDING_VERIFICATION = 'PENDING_VERIFICATION',
  RECONCILED = 'RECONCILED',
  MANUAL_REVIEW = 'MANUAL_REVIEW',
  SUCCESS = 'SUCCESS',
  FAILED = 'FAILED',
  EXPIRED = 'EXPIRED',
  CANCELLED = 'CANCELLED',
  REFUND_PENDING = 'REFUND_PENDING',
  REFUNDED = 'REFUNDED'
}

/**
 * Supported client channels calling the gateway APIs (client-neutral contract).
 */
export enum ClientChannel {
  WEB = 'WEB',
  MOBILE = 'MOBILE',
  API = 'API'
}

/**
 * Privileged and automated actor classifications for transition authorization.
 */
export enum ActorRole {
  SYSTEM = 'SYSTEM',
  CUSTOMER = 'CUSTOMER',
  MERCHANT = 'MERCHANT',
  ADMIN = 'ADMIN',
  OBSERVER = 'OBSERVER',
  RECONCILER = 'RECONCILER'
}

/**
 * Supported payment modalities.
 */
export enum PaymentMethod {
  UPI = 'UPI',
  MANUAL_UPI = 'MANUAL_UPI',
  COD = 'COD',
  CASH_COUNTER = 'CASH_COUNTER',
  CARD_COUNTER = 'CARD_COUNTER'
}

/**
 * Merchant gateway selling modes.
 */
export enum SellingMode {
  ONLINE = 'ONLINE',
  OFFLINE = 'OFFLINE'
}

/**
 * Observation channel sources feeding the payment detection engine (2-Layer: SMS + Gmail).
 * Android observer layer is completely removed.
 */
export enum ObserverSource {
  GMAIL = 'GMAIL',
  GOOGLE_MESSAGES = 'GOOGLE_MESSAGES',
  ANDROID_OBSERVER = 'ANDROID_OBSERVER',
  SMS_GATEWAY = 'SMS_GATEWAY',
  MANUAL_COUNTER = 'MANUAL_COUNTER'
}

/**
 * Attribution status for raw observations.
 */
export enum ObservationAttributionStatus {
  UNATTRIBUTED = 'UNATTRIBUTED',
  ATTRIBUTED = 'ATTRIBUTED',
  LATE_UNMATCHED = 'LATE_UNMATCHED',
  DUPLICATE_IGNORED = 'DUPLICATE_IGNORED',
  AMBIGUOUS = 'AMBIGUOUS'
}

/**
 * Support ticket lifecycle states.
 */
export enum TicketStatus {
  OPEN = 'OPEN',
  IN_PROGRESS = 'IN_PROGRESS',
  RESOLVED = 'RESOLVED',
  CLOSED = 'CLOSED'
}

/**
 * Live chat message sender identity type.
 */
export enum SenderType {
  CUSTOMER = 'CUSTOMER',
  ADMIN = 'ADMIN'
}

/**
 * Audit log actor classifications.
 */
export enum AuditActorType {
  SYSTEM = 'SYSTEM',
  CUSTOMER = 'CUSTOMER',
  ADMIN = 'ADMIN',
  OBSERVER = 'OBSERVER'
}

export enum PaymentAccountMode {
  DIRECT_UPI = 'DIRECT_UPI',
  CASHFREE_PG = 'CASHFREE_PG'
}

export enum ReconciliationSourceType {
  BANK_STATEMENT = 'BANK_STATEMENT',
  ADMIN_MANUAL = 'ADMIN_MANUAL',
  PA_WEBHOOK_VERIFIED = 'PA_WEBHOOK_VERIFIED',
  PA_API_VERIFIED = 'PA_API_VERIFIED',
  LATE_PAYMENT_ESCALATION = 'LATE_PAYMENT_ESCALATION',
  REFUND_SETTLEMENT = 'REFUND_SETTLEMENT',
  AMBIGUOUS_OBSERVATION_HOLD = 'AMBIGUOUS_OBSERVATION_HOLD',
  RECONCILIATION_CONFLICT = 'RECONCILIATION_CONFLICT'
}

export const RECONCILIATION_SOURCE_TYPES = [
  ReconciliationSourceType.BANK_STATEMENT,
  ReconciliationSourceType.ADMIN_MANUAL,
  ReconciliationSourceType.PA_WEBHOOK_VERIFIED,
  ReconciliationSourceType.PA_API_VERIFIED,
  ReconciliationSourceType.LATE_PAYMENT_ESCALATION,
  ReconciliationSourceType.REFUND_SETTLEMENT,
  ReconciliationSourceType.AMBIGUOUS_OBSERVATION_HOLD,
  ReconciliationSourceType.RECONCILIATION_CONFLICT
] as const;

export const RECONCILIATION_SETTLEMENT_SOURCE_TYPES = [
  ReconciliationSourceType.BANK_STATEMENT,
  ReconciliationSourceType.ADMIN_MANUAL,
  ReconciliationSourceType.PA_WEBHOOK_VERIFIED,
  ReconciliationSourceType.PA_API_VERIFIED
] as const;
