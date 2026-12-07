import { PaymentStatus } from './enums.js';

export declare const VALID_TRANSITIONS: Readonly<Record<string, readonly string[]>>;
export declare const CONCURRENT_ORDER_TRANSITIONS: Readonly<Record<string, readonly string[]>>;
export declare const UNCERTAIN_RESERVATION_HOLD_STATES: readonly string[];
export declare const RETRYABLE_ORDER_STATES: readonly string[];
export declare const SLOT_RELEASE_STATES: readonly string[];
export declare const TERMINAL_STATES: readonly string[];
export declare const ORDER_TERMINAL_STATES: readonly string[];
export declare const IMMUTABLE_STATES: readonly string[];
export declare const SLOT_OCCUPYING_STATES: readonly string[];

export interface AuthorizeOrderTransitionOptions {
  actorRole?: string;
  hasLateEvidence?: boolean;
  hasAuthoritativeFailure?: boolean;
  manualOverride?: boolean;
}

export interface TransitionAuthorizationResult {
  allowed: boolean;
  reason?: string;
}

export declare function isValidTransition(currentState: PaymentStatus | string, nextState: PaymentStatus | string): boolean;
export declare function authorizeOrderTransition(
  currentState: PaymentStatus | string,
  nextState: PaymentStatus | string,
  options?: AuthorizeOrderTransitionOptions
): TransitionAuthorizationResult;
export declare function isUncertainHoldState(status: PaymentStatus | string): boolean;
export declare function isSettledForBooking(status: PaymentStatus | string): boolean;
export declare function isTerminalStatus(status: PaymentStatus | string): boolean;
export declare function isOrderTerminalStatus(status: PaymentStatus | string): boolean;
export declare function holdsSlot(status: PaymentStatus | string): boolean;
