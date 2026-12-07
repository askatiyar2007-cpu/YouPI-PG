import { PaymentStatus, ActorRole } from './enums.js';

/**
 * Allowed payment session & order state transitions.
 *
 * Keeps backward compatibility for legacy `payment_sessions` while enforcing all
 * 12 canonical Phase 1 concurrent payment states on `payment_orders`.
 */
export const VALID_TRANSITIONS = Object.freeze({
  [PaymentStatus.INITIATED]: [
    PaymentStatus.PENDING,
    PaymentStatus.ACTIVE,
    PaymentStatus.QUEUED,
    PaymentStatus.PROCESSING,
    PaymentStatus.CANCELLED,
    PaymentStatus.EXPIRED,
    PaymentStatus.FAILED,
    PaymentStatus.MANUAL_REVIEW,
    // COD: placing a Cash-on-Delivery order is a business success even before any UPI slot.
    PaymentStatus.SUCCESS
  ],
  [PaymentStatus.PENDING]: [
    PaymentStatus.PROCESSING,
    PaymentStatus.OBSERVED_SUCCESS,
    PaymentStatus.PENDING_VERIFICATION,
    PaymentStatus.MANUAL_REVIEW,
    PaymentStatus.FAILED,
    PaymentStatus.EXPIRED,
    PaymentStatus.CANCELLED
  ],
  [PaymentStatus.QUEUED]: [
    PaymentStatus.ACTIVE,
    PaymentStatus.CANCELLED,
    PaymentStatus.EXPIRED,
    PaymentStatus.MANUAL_REVIEW,
    // COD: a queued UPI order can be converted to a placed COD order.
    PaymentStatus.SUCCESS
  ],
  [PaymentStatus.ACTIVE]: [
    PaymentStatus.PROCESSING,
    // Observer match. Not a bank-statement confirmation.
    PaymentStatus.OBSERVED_SUCCESS,
    PaymentStatus.PENDING_VERIFICATION,
    PaymentStatus.MANUAL_REVIEW,
    // COD / cashier confirmation only. UPI alert code must not use SUCCESS.
    PaymentStatus.SUCCESS,
    PaymentStatus.FAILED,
    PaymentStatus.EXPIRED,
    PaymentStatus.CANCELLED
  ],
  [PaymentStatus.PROCESSING]: [
    PaymentStatus.OBSERVED_SUCCESS,
    PaymentStatus.PENDING_VERIFICATION,
    PaymentStatus.MANUAL_REVIEW,
    PaymentStatus.SUCCESS,
    PaymentStatus.FAILED,
    PaymentStatus.EXPIRED
  ],
  [PaymentStatus.OBSERVED_SUCCESS]: [
    PaymentStatus.PENDING_VERIFICATION,
    PaymentStatus.RECONCILED,
    PaymentStatus.MANUAL_REVIEW,
    PaymentStatus.REFUND_PENDING
  ],
  [PaymentStatus.PENDING_VERIFICATION]: [
    PaymentStatus.OBSERVED_SUCCESS,
    PaymentStatus.RECONCILED,
    PaymentStatus.MANUAL_REVIEW,
    PaymentStatus.FAILED
  ],
  [PaymentStatus.MANUAL_REVIEW]: [
    PaymentStatus.RECONCILED,
    PaymentStatus.FAILED,
    PaymentStatus.CANCELLED
  ],
  [PaymentStatus.RECONCILED]: [
    PaymentStatus.REFUND_PENDING
  ],
  [PaymentStatus.REFUND_PENDING]: [
    PaymentStatus.REFUNDED,
    PaymentStatus.MANUAL_REVIEW
  ],
  [PaymentStatus.REFUNDED]: [],
  [PaymentStatus.SUCCESS]: [],
  [PaymentStatus.FAILED]: [],
  [PaymentStatus.EXPIRED]: [],
  [PaymentStatus.CANCELLED]: []
});

/**
 * Canonical 12-state concurrent payment order transition graph.
 * Includes late-arrival escalation from EXPIRED -> MANUAL_REVIEW when late UPI
 * evidence arrives after timer expiration.
 */
export const CONCURRENT_ORDER_TRANSITIONS = Object.freeze({
  [PaymentStatus.INITIATED]: [
    PaymentStatus.PENDING,
    PaymentStatus.PROCESSING,
    PaymentStatus.CANCELLED,
    PaymentStatus.EXPIRED,
    PaymentStatus.FAILED,
    PaymentStatus.MANUAL_REVIEW
  ],
  [PaymentStatus.PENDING]: [
    PaymentStatus.PROCESSING,
    PaymentStatus.OBSERVED_SUCCESS,
    PaymentStatus.PENDING_VERIFICATION,
    PaymentStatus.RECONCILED,
    PaymentStatus.MANUAL_REVIEW,
    PaymentStatus.FAILED,
    PaymentStatus.EXPIRED,
    PaymentStatus.CANCELLED
  ],
  [PaymentStatus.PROCESSING]: [
    PaymentStatus.OBSERVED_SUCCESS,
    PaymentStatus.PENDING_VERIFICATION,
    PaymentStatus.RECONCILED,
    PaymentStatus.MANUAL_REVIEW,
    PaymentStatus.FAILED
  ],
  [PaymentStatus.OBSERVED_SUCCESS]: [
    PaymentStatus.PENDING_VERIFICATION,
    PaymentStatus.RECONCILED,
    PaymentStatus.MANUAL_REVIEW,
    PaymentStatus.REFUND_PENDING
  ],
  [PaymentStatus.PENDING_VERIFICATION]: [
    PaymentStatus.OBSERVED_SUCCESS,
    PaymentStatus.RECONCILED,
    PaymentStatus.MANUAL_REVIEW,
    PaymentStatus.FAILED
  ],
  [PaymentStatus.MANUAL_REVIEW]: [
    PaymentStatus.RECONCILED,
    PaymentStatus.FAILED,
    PaymentStatus.CANCELLED,
    PaymentStatus.REFUND_PENDING
  ],
  [PaymentStatus.RECONCILED]: [
    PaymentStatus.REFUND_PENDING
  ],
  [PaymentStatus.REFUND_PENDING]: [
    PaymentStatus.REFUNDED,
    PaymentStatus.MANUAL_REVIEW
  ],
  [PaymentStatus.REFUNDED]: [],
  [PaymentStatus.FAILED]: [PaymentStatus.PENDING, PaymentStatus.MANUAL_REVIEW],
  [PaymentStatus.EXPIRED]: [PaymentStatus.MANUAL_REVIEW, PaymentStatus.RECONCILED],
  [PaymentStatus.CANCELLED]: [PaymentStatus.PENDING, PaymentStatus.MANUAL_REVIEW]
});

/** States that require the host application (e.g. StayKosh) to keep bed/slot reservation held. */
export const UNCERTAIN_RESERVATION_HOLD_STATES = Object.freeze([
  PaymentStatus.PROCESSING,
  PaymentStatus.OBSERVED_SUCCESS,
  PaymentStatus.PENDING_VERIFICATION,
  PaymentStatus.MANUAL_REVIEW,
  PaymentStatus.REFUND_PENDING
]);

/** States eligible for customer-initiated retry attempt (creating a new attempt row). */
export const RETRYABLE_ORDER_STATES = Object.freeze([
  PaymentStatus.PENDING,
  PaymentStatus.FAILED,
  PaymentStatus.CANCELLED
]);

/** Slot-releasing outcomes. OBSERVED_SUCCESS is not bank settlement. */
export const SLOT_RELEASE_STATES = Object.freeze([
  PaymentStatus.OBSERVED_SUCCESS,
  PaymentStatus.RECONCILED,
  PaymentStatus.MANUAL_REVIEW,
  PaymentStatus.SUCCESS,
  PaymentStatus.FAILED,
  PaymentStatus.EXPIRED,
  PaymentStatus.CANCELLED,
  PaymentStatus.REFUNDED
]);

/**
 * Public/dispatch outcomes. OBSERVED_SUCCESS and MANUAL_REVIEW are included so webhooks
 * and the queue treat them as closed, but they are not immutable: a future statement
 * match may move them to RECONCILED. No observer path performs that move.
 */
export const TERMINAL_STATES = Object.freeze([
  PaymentStatus.OBSERVED_SUCCESS,
  PaymentStatus.RECONCILED,
  PaymentStatus.MANUAL_REVIEW,
  PaymentStatus.SUCCESS,
  PaymentStatus.FAILED,
  PaymentStatus.EXPIRED,
  PaymentStatus.CANCELLED,
  PaymentStatus.REFUNDED
]);

/** States considered truly final for concurrent payment orders. */
export const ORDER_TERMINAL_STATES = Object.freeze([
  PaymentStatus.RECONCILED,
  PaymentStatus.FAILED,
  PaymentStatus.EXPIRED,
  PaymentStatus.CANCELLED,
  PaymentStatus.REFUNDED
]);

/** States that must not change again without exceptional late-evidence escalation. */
export const IMMUTABLE_STATES = Object.freeze([
  PaymentStatus.RECONCILED,
  PaymentStatus.SUCCESS,
  PaymentStatus.FAILED,
  PaymentStatus.EXPIRED,
  PaymentStatus.CANCELLED,
  PaymentStatus.REFUNDED
]);

/** States that occupy a merchant's legacy single UPI concurrency slot. */
export const SLOT_OCCUPYING_STATES = Object.freeze([
  PaymentStatus.ACTIVE,
  PaymentStatus.PROCESSING
]);

/**
 * Validates whether a legacy payment session transition is permitted.
 * @param {string} currentState
 * @param {string} nextState
 * @returns {boolean}
 */
export function isValidTransition(currentState, nextState) {
  const allowed = VALID_TRANSITIONS[currentState];
  if (!allowed) return false;
  return allowed.includes(nextState);
}

/**
 * Validates whether a concurrent payment order transition is permitted for the given actor.
 * Enforces invariant: OBSERVER actors can NEVER move an order to RECONCILED, REFUND_PENDING, or REFUNDED.
 * Enforces MANUAL_REVIEW / uncertain reservation-hold locks until explicit authorized resolution.
 *
 * @param {string} currentState
 * @param {string} nextState
 * @param {{ actorRole?: string, hasLateEvidence?: boolean, hasAuthoritativeFailure?: boolean, manualOverride?: boolean }} [options]
 * @returns {{ allowed: boolean, reason?: string }}
 */
export function authorizeOrderTransition(currentState, nextState, options = {}) {
  const actorRole = String(options.actorRole || ActorRole.SYSTEM).toUpperCase();
  const allowed = CONCURRENT_ORDER_TRANSITIONS[currentState];
  if (!allowed || !allowed.includes(nextState)) {
    return {
      allowed: false,
      reason: `Transition ${currentState} -> ${nextState} is not allowed in concurrent order state machine`
    };
  }

  // Notification/observer signals MUST NEVER directly settle/reconcile payments or process refunds.
  if (
    actorRole === ActorRole.OBSERVER &&
    [
      PaymentStatus.RECONCILED,
      PaymentStatus.REFUND_PENDING,
      PaymentStatus.REFUNDED,
      PaymentStatus.SUCCESS
    ].includes(nextState)
  ) {
    return {
      allowed: false,
      reason: `Actor role ${actorRole} is forbidden from transitioning to ${nextState}`
    };
  }

  // Only RECONCILER or ADMIN may mark RECONCILED or handle refunds (initiate or complete).
  if (
    [PaymentStatus.RECONCILED, PaymentStatus.REFUND_PENDING, PaymentStatus.REFUNDED].includes(nextState) &&
    ![ActorRole.RECONCILER, ActorRole.ADMIN].includes(actorRole)
  ) {
    return {
      allowed: false,
      reason: `Only RECONCILER or ADMIN may transition an order to ${nextState} (got ${actorRole})`
    };
  }

  // MANUAL_REVIEW orders hold disputed/ambiguous reservations: merchants/customers may never fail or cancel them,
  // and even ADMIN/RECONCILER must present explicit authoritative failure evidence or an audited manual override.
  if (
    currentState === PaymentStatus.MANUAL_REVIEW &&
    [PaymentStatus.FAILED, PaymentStatus.CANCELLED].includes(nextState)
  ) {
    if (![ActorRole.ADMIN, ActorRole.RECONCILER].includes(actorRole)) {
      return {
        allowed: false,
        reason: `Actor role ${actorRole} cannot release MANUAL_REVIEW reservation via ${nextState}; authoritative reconciliation required`
      };
    }
    if (!options.hasAuthoritativeFailure && !options.manualOverride) {
      return {
        allowed: false,
        reason: `Resolving MANUAL_REVIEW -> ${nextState} requires explicit authoritative failure evidence or audited manualOverride`
      };
    }
  }

  // Prevent non-admin / non-reconciler actors from failing uncertain payments without authoritative failure proof.
  if (
    [PaymentStatus.PROCESSING, PaymentStatus.PENDING_VERIFICATION].includes(currentState) &&
    nextState === PaymentStatus.FAILED &&
    ![ActorRole.ADMIN, ActorRole.RECONCILER].includes(actorRole) &&
    !options.hasAuthoritativeFailure
  ) {
    return {
      allowed: false,
      reason: `Only ADMIN or RECONCILER may fail uncertain ${currentState} order without authoritative failure evidence`
    };
  }

  // Escalating EXPIRED or CANCELLED to MANUAL_REVIEW requires explicit late payment evidence.
  if (
    [PaymentStatus.EXPIRED, PaymentStatus.CANCELLED].includes(currentState) &&
    nextState === PaymentStatus.MANUAL_REVIEW &&
    !options.hasLateEvidence
  ) {
    return {
      allowed: false,
      reason: `Transition ${currentState} -> MANUAL_REVIEW requires late payment evidence`
    };
  }

  // Moving from FAILED or CANCELLED -> PENDING represents explicit retry attempt creation.
  if (
    [PaymentStatus.FAILED, PaymentStatus.CANCELLED].includes(currentState) &&
    nextState === PaymentStatus.PENDING &&
    actorRole === ActorRole.OBSERVER
  ) {
    return {
      allowed: false,
      reason: `Observers cannot reopen ${currentState} orders for retry`
    };
  }

  return { allowed: true };
}

/** True when reservation must remain held to prevent double-booking or premature release. */
export function isUncertainHoldState(status) {
  return UNCERTAIN_RESERVATION_HOLD_STATES.includes(status);
}

/** True when an order in this state guarantees bank/authoritative settlement or refund. */
export function isSettledForBooking(status) {
  return status === PaymentStatus.RECONCILED;
}

/** True when the state is a final, terminal outcome in legacy sessions. */
export function isTerminalStatus(status) {
  return TERMINAL_STATES.includes(status);
}

/** True when the state is final for concurrent payment orders. */
export function isOrderTerminalStatus(status) {
  return ORDER_TERMINAL_STATES.includes(status);
}

/** True when the state holds a merchant concurrency slot. */
export function holdsSlot(status) {
  return SLOT_OCCUPYING_STATES.includes(status);
}