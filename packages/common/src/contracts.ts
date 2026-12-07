import {
  PaymentStatus,
  PublicPaymentOutcome,
  PaymentMethod,
  ObserverSource,
  TicketStatus,
  SenderType,
  ClientChannel
} from './enums.js';
import { isUncertainHoldState, RETRYABLE_ORDER_STATES } from './state-transitions.js';

// --- Merchant API Contracts ---
export interface CreatePaymentRequest {
  orderId: string;
  amount: string | number; // e.g. "200.00" or 200
  currency?: string;
  returnUrl?: string;
  method?: PaymentMethod;
  customer?: {
    phoneNumber: string;
    fullName?: string;
  };
  metadata?: Record<string, unknown>;
}

export interface CreatePaymentResponse {
  paymentId: string;
  orderId: string;
  amount: string;
  amountPaise: string;
  currency: string;
  status: PaymentStatus;
  checkoutUrl: string;
}

export interface QueryPaymentResponse {
  paymentId: string;
  orderId: string;
  amount: string;
  currency: string;
  status: PublicPaymentOutcome | PaymentStatus;
  method: PaymentMethod;
  completedAt?: string;
  metadata?: Record<string, unknown>;
}

// --- Checkout Portal Contracts ---
export interface CheckoutStateResponse {
  paymentId: string;
  orderId: string;
  merchantName: string;
  amount: string;
  amountPaise: string;
  currency: string;
  status: PaymentStatus;
  method: PaymentMethod;
  queuePosition: number;
  timeRemainingSeconds: number;
  upiUri?: string;
  payeeVpa?: string;
  payeeName?: string;
  canClickPaymentDone: boolean;
  branding: {
    appName: string;
    primaryColor: string;
    logoUrl?: string;
  };
}

// --- Webhook Payload Contract ---
export interface WebhookEventPayload {
  event: PublicPaymentOutcome;
  paymentId: string;
  orderId: string;
  amount: string;
  amountPaise: number;
  currency: string;
  method: PaymentMethod;
  completedAt?: string;
  metadata?: Record<string, unknown>;
}

// --- Observer Payload Contracts ---
export interface AndroidObservationPayload {
  deviceId: string;
  source: ObserverSource.ANDROID_OBSERVER;
  amountPaise: number;
  observedAt: string;
  observationId?: string;
  senderVpa?: string;
  bankReferenceNumber?: string;
  rawNotification?: Record<string, unknown>;
}

export interface AndroidHeartbeatPayload {
  deviceId: string;
  timestamp: string;
  batteryLevel?: number;
  appVersion?: string;
}

// --- Customer & Support Contracts ---
export interface CustomerProfile {
  id: string;
  name: string;
  email: string;
  mobileNumber: string;
  status: string;
  lastLoginAt?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CustomerRegisterRequest {
  name: string;
  email: string;
  mobileNumber: string;
  password: string;
}

export interface CustomerLoginRequest {
  identifier?: string;
  email?: string;
  mobileNumber?: string;
  password: string;
}

export interface CustomerSessionDto {
  id: string;
  customerId: string;
  token: string;
  expiresAt: string;
  isActive: boolean;
  createdAt: string;
}

/**
 * Normalizes an email address to trimmed lowercase.
 */
export function normalizeEmail(email: string | null | undefined): string {
  if (!email || typeof email !== 'string') return '';
  return email.trim().toLowerCase();
}

/**
 * Validates email format with standard requirements.
 */
export function isValidEmail(email: string | null | undefined): boolean {
  const norm = normalizeEmail(email);
  if (!norm) return false;
  return /^[^\s@]+@[^\s@]+\.[a-zA-Z]{2,}$/.test(norm);
}

/**
 * Normalizes a mobile number to canonical 10 digits (stripping prefixes and country codes).
 */
export function normalizeMobile(mobile: string | null | undefined): string {
  if (!mobile) return '';
  const cleaned = String(mobile).replace(/\D/g, '');
  if (cleaned.length >= 10) {
    return cleaned.slice(-10);
  }
  return cleaned;
}

/**
 * Validates canonical Indian 10-digit mobile number format.
 */
export function isValidMobile(mobile: string | null | undefined): boolean {
  const norm = normalizeMobile(mobile);
  return /^[6-9]\d{9}$/.test(norm);
}

/**
 * Validates password strength (minimum 6 characters).
 */
export function isValidPassword(password: string | null | undefined): boolean {
  return typeof password === 'string' && password.length >= 6;
}

export interface SupportTicketSummary {
  id: string;
  subject: string;
  status: TicketStatus;
  paymentId?: string;
  createdAt: string;
  updatedAt: string;
}

export interface TicketMessageDto {
  id: string;
  ticketId: string;
  senderType: SenderType;
  senderId: string;
  message: string;
  createdAt: string;
}

// --- Phase 1 Client-Neutral Concurrent Order & Attempt Contracts (Web + Mobile) ---

export interface CreateOrderRequestV2 {
  merchantOrderId: string;
  amount: string | number;
  amountPaise?: string;
  currency?: string;
  clientChannel?: ClientChannel;
  receivingAccountId?: string;
  expiresInSeconds?: number;
  returnUrl?: string;
  callbackUrl?: string;
  customer?: {
    studentId?: string;
    hostelId?: string;
    fullName?: string;
    email?: string;
    phoneNumber?: string;
  };
  metadata?: Record<string, unknown>;
}

export interface PaymentAttemptDto {
  attemptId: string;
  attemptNumber: number;
  status: string;
  upiTrRef: string;
  payeeVpa?: string | null;
  upiUri?: string | null;
  utr?: string | null;
  failureReason?: string | null;
  expiresAt?: string | null;
  createdAt: string;
  externalProvider?: string | null;
  externalProviderPaymentId?: string | null;
  providerPaymentLinks?: Record<string, unknown> | null;
}

export interface CreateOrderResponseV2 {
  paymentOrderId: string;
  merchantId: string;
  merchantOrderId: string;
  status: PaymentStatus;
  settlementState: 'NOT_RECONCILED' | 'RECONCILED' | 'REFUND_PENDING' | 'REFUNDED';
  reservationHeld: boolean;
  isUncertain: boolean;
  awaitingReconciliation: boolean;
  amount: string;
  amountPaise: string;
  currency: string;
  clientChannel: ClientChannel;
  idempotentReplay: boolean;
  attemptId: string | null;
  upiUri: string | null;
  payeeName?: string | null;
  checkoutUrl?: string | null;
  activeAttempt: PaymentAttemptDto;
  expiresAt: string | null;
  createdAt: string;
  statusToken?: string;
}

export interface PaymentStatusResponseV2 {
  paymentOrderId: string;
  merchantId: string;
  merchantOrderId: string;
  status: PaymentStatus;
  settlementState: 'NOT_RECONCILED' | 'RECONCILED' | 'REFUND_PENDING' | 'REFUNDED';
  reservationHeld: boolean;
  isUncertain: boolean;
  awaitingReconciliation: boolean;
  canRetry: boolean;
  canCancel: boolean;
  amount: string;
  amountPaise: string;
  currency: string;
  clientChannel: ClientChannel;
  attemptId: string | null;
  upiUri: string | null;
  payeeName?: string | null;
  checkoutUrl?: string | null;
  activeAttempt: PaymentAttemptDto | null;
  attemptsCount: number;
  attemptHistory?: PaymentAttemptDto[];
  reconciledAt?: string | null;
  expiresAt: string | null;
  createdAt: string;
  updatedAt: string;
  metadata?: Record<string, unknown>;
  statusToken?: string;
  externalProvider?: string | null;
  externalProviderOrderId?: string | null;
  settlementSource?: string | null;
}

export interface WebhookEventV2 {
  eventId: string;
  deliveryId: string;
  event: string;
  eventVersion: '2.0';
  merchantId: string;
  paymentOrderId: string;
  attemptId: string | null;
  merchantOrderId: string;
  amount: string | null;
  amountPaise: string;
  currency: string;
  status: PaymentStatus;
  settlementState: 'NOT_RECONCILED' | 'RECONCILED' | 'REFUND_PENDING' | 'REFUNDED';
  reservationHeld: boolean;
  utr: string | null;
  settledAt?: string | null;
  emittedAt: string;
}

export function normalizeClientChannel(channel: string | null | undefined): ClientChannel {
  const norm = String(channel || '').trim().toUpperCase();
  if (norm === ClientChannel.MOBILE) return ClientChannel.MOBILE;
  if (norm === ClientChannel.API) return ClientChannel.API;
  return ClientChannel.WEB;
}

export function sanitizeClientPaymentView(order: Record<string, unknown>, activeAttempt?: Record<string, unknown> | null): PaymentStatusResponseV2 {
  const status = String(order.status || PaymentStatus.PENDING) as PaymentStatus;
  const settlementState =
    status === PaymentStatus.RECONCILED
      ? 'RECONCILED'
      : status === PaymentStatus.REFUND_PENDING
        ? 'REFUND_PENDING'
        : status === PaymentStatus.REFUNDED
          ? 'REFUNDED'
          : 'NOT_RECONCILED';

  const attemptsRaw = Array.isArray(order.attempts) ? (order.attempts as Record<string, unknown>[]) : undefined;
  const rawAttempts = attemptsRaw ?? (activeAttempt ? [activeAttempt] : []);
  const hasBlockingAttempt = rawAttempts.some((att) => {
    if (!att) return false;
    const attStatus = String(att.status || PaymentStatus.PENDING);
    return (
      isUncertainHoldState(attStatus) ||
      attStatus === PaymentStatus.RECONCILED ||
      Boolean(att.submittedByCustomerAt ?? att.submitted_by_customer_at) ||
      Boolean(att.utr)
    );
  });

  const sanitizeAttempt = (att: Record<string, unknown> | null | undefined): PaymentAttemptDto | null => {
    if (!att) return null;
    return {
      attemptId: String(att.id || att.attemptId),
      attemptNumber: Number(att.attemptNumber ?? att.attempt_number ?? 1),
      status: String(att.status || PaymentStatus.PENDING),
      upiTrRef: String(att.upiTrRef || att.upi_tr_ref || ''),
      payeeVpa: att.payeeVpa ? String(att.payeeVpa) : null,
      upiUri: att.upiUri ? String(att.upiUri) : null,
      utr: att.utr ? String(att.utr) : null,
      failureReason: att.failureReason ? String(att.failureReason) : att.failure_reason ? String(att.failure_reason) : null,
      expiresAt: att.expiresAt ? String(att.expiresAt) : att.expires_at ? String(att.expires_at) : null,
      createdAt: String(att.createdAt || att.created_at || new Date().toISOString()),
      ...(att.externalProvider || att.external_provider
        ? {
            externalProvider: String(att.externalProvider || att.external_provider),
            externalProviderPaymentId: (att.externalProviderPaymentId ?? att.external_provider_payment_id ?? null) as string | null,
            providerPaymentLinks: (att.providerPaymentLinks ?? att.provider_payment_links ?? null) as Record<string, unknown> | null
          }
        : {})
    };
  };

  const rawMeta = order.metadata && typeof order.metadata === 'object' ? (order.metadata as Record<string, unknown>) : {};
  const safeMeta: Record<string, unknown> = {};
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

  const resolvedAttempt = sanitizeAttempt(activeAttempt || (order.activeAttempt as Record<string, unknown> | undefined));
  const isUncertain = isUncertainHoldState(status);
  const awaitingReconciliation = [
    PaymentStatus.PROCESSING,
    PaymentStatus.OBSERVED_SUCCESS,
    PaymentStatus.PENDING_VERIFICATION,
    PaymentStatus.MANUAL_REVIEW
  ].includes(status);

  return {
    paymentOrderId: String(order.id || order.paymentOrderId),
    merchantId: String(order.merchantId || order.merchant_id),
    merchantOrderId: String(order.merchantOrderId || order.merchant_order_id),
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
    amount: String(order.amount || '0.00'),
    amountPaise: String(order.amountPaise ?? order.amount_paise ?? '0'),
    currency: String(order.currency || 'INR'),
    clientChannel: normalizeClientChannel(String(order.clientChannel ?? order.client_channel ?? ClientChannel.WEB)),
    attemptId: resolvedAttempt?.attemptId || null,
    upiUri: resolvedAttempt?.upiUri || null,
    payeeName: order.payeeName ? String(order.payeeName) : order.payee_name ? String(order.payee_name) : null,
    checkoutUrl: order.checkoutUrl ? String(order.checkoutUrl) : order.checkout_url ? String(order.checkout_url) : null,
    activeAttempt: resolvedAttempt,
    attemptsCount: Number(order.attemptsCount ?? attemptsRaw?.length ?? (activeAttempt ? 1 : 0)),
    ...(attemptsRaw ? { attemptHistory: attemptsRaw.map((a) => sanitizeAttempt(a)!).filter(Boolean) } : {}),
    reconciledAt: order.reconciledAt ? String(order.reconciledAt) : order.reconciled_at ? String(order.reconciled_at) : null,
    expiresAt: order.expiresAt ? String(order.expiresAt) : order.expires_at ? String(order.expires_at) : null,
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
    updatedAt: String(order.updatedAt || order.updated_at || new Date().toISOString()),
    metadata: safeMeta,
    ...(order.externalProvider || order.external_provider
      ? {
          externalProvider: String(order.externalProvider || order.external_provider),
          externalProviderOrderId: (order.externalProviderOrderId ?? order.external_provider_order_id ?? null) as string | null,
          settlementSource: (order.settlementSource ?? order.settlement_source ?? null) as string | null,
          ...(resolvedAttempt?.providerPaymentLinks ? { providerPaymentLinks: resolvedAttempt.providerPaymentLinks } : {})
        }
      : {})
  };
}
