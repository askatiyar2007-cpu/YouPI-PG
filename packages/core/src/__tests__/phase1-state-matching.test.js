import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PaymentStatus,
  CANONICAL_PAYMENT_STATES,
  ActorRole,
  ClientChannel,
  authorizeOrderTransition,
  isUncertainHoldState,
  isSettledForBooking,
  buildConcurrentUpiUri,
  sanitizeClientPaymentView,
  generateHmac,
  verifyWebhookSignatureV2
} from '@youpi/common';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

describe('Phase 1 Canonical 12-State Machine, Roles, UPI URI & Secret Sanitization', () => {
  test('exports all 12 canonical states and stays aligned between enums.ts and enums.js', async () => {
    assert.equal(CANONICAL_PAYMENT_STATES.length, 12);
    const expected = [
      'INITIATED', 'PENDING', 'PROCESSING', 'OBSERVED_SUCCESS',
      'PENDING_VERIFICATION', 'RECONCILED', 'FAILED', 'EXPIRED',
      'CANCELLED', 'MANUAL_REVIEW', 'REFUND_PENDING', 'REFUNDED'
    ];
    assert.deepEqual([...CANONICAL_PAYMENT_STATES], expected);

    const enumsTs = await fs.readFile(path.resolve(__dirname, '../../../common/src/enums.ts'), 'utf8');
    for (const st of expected) {
      assert.ok(enumsTs.includes(`${st} = '${st}'`), `enums.ts missing ${st}`);
    }
  });

  test('enforces strict role guard: OBSERVER can never mark RECONCILED or REFUNDED', () => {
    const obsToObserved = authorizeOrderTransition(PaymentStatus.PENDING, PaymentStatus.OBSERVED_SUCCESS, {
      actorRole: ActorRole.OBSERVER
    });
    assert.equal(obsToObserved.allowed, true);

    const obsToReconciled = authorizeOrderTransition(PaymentStatus.OBSERVED_SUCCESS, PaymentStatus.RECONCILED, {
      actorRole: ActorRole.OBSERVER
    });
    assert.equal(obsToReconciled.allowed, false);
    assert.match(obsToReconciled.reason, /forbidden/i);

    const reconcilerOk = authorizeOrderTransition(PaymentStatus.OBSERVED_SUCCESS, PaymentStatus.RECONCILED, {
      actorRole: ActorRole.RECONCILER
    });
    assert.equal(reconcilerOk.allowed, true);

    const refundStart = authorizeOrderTransition(PaymentStatus.RECONCILED, PaymentStatus.REFUND_PENDING, {
      actorRole: ActorRole.ADMIN
    });
    const refundFinish = authorizeOrderTransition(PaymentStatus.REFUND_PENDING, PaymentStatus.REFUNDED, {
      actorRole: ActorRole.RECONCILER
    });
    assert.equal(refundStart.allowed, true);
    assert.equal(refundFinish.allowed, true);
  });

  test('uncertain outcomes hold reservations while late arrival after EXPIRED requires evidence', () => {
    for (const st of [
      PaymentStatus.PROCESSING,
      PaymentStatus.OBSERVED_SUCCESS,
      PaymentStatus.PENDING_VERIFICATION,
      PaymentStatus.MANUAL_REVIEW,
      PaymentStatus.REFUND_PENDING
    ]) {
      assert.equal(isUncertainHoldState(st), true, `${st} must hold reservation`);
      assert.equal(isSettledForBooking(st), false, `${st} must NOT be considered settled`);
    }
    assert.equal(isUncertainHoldState(PaymentStatus.EXPIRED), false);
    assert.equal(isSettledForBooking(PaymentStatus.RECONCILED), true);

    assert.equal(
      authorizeOrderTransition(PaymentStatus.EXPIRED, PaymentStatus.MANUAL_REVIEW, {
        actorRole: ActorRole.OBSERVER,
        hasLateEvidence: false
      }).allowed,
      false
    );
    assert.equal(
      authorizeOrderTransition(PaymentStatus.EXPIRED, PaymentStatus.MANUAL_REVIEW, {
        actorRole: ActorRole.OBSERVER,
        hasLateEvidence: true
      }).allowed,
      true
    );
  });

  test('buildConcurrentUpiUri includes unique transactionRef tr, am, cu, pa, pn for parallel payers', () => {
    const uri = buildConcurrentUpiUri({
      payeeVpa: 'hostel@icici',
      payeeName: 'Sunrise Hostel',
      amountPaise: 1500000n,
      transactionRef: 'YPIMER01ABC123',
      transactionNote: 'Room 101 Rent'
    });
    assert.ok(uri.startsWith('upi://pay?'));
    const parsed = new URL(uri);
    assert.equal(parsed.searchParams.get('pa'), 'hostel@icici');
    assert.equal(parsed.searchParams.get('am'), '15000.00');
    assert.equal(parsed.searchParams.get('cu'), 'INR');
    assert.equal(parsed.searchParams.get('tr'), 'YPIMER01ABC123');
  });

  test('sanitizeClientPaymentView exposes uniform Web/Mobile fields and strips secrets', () => {
    const dto = sanitizeClientPaymentView({
      id: 'ord_123',
      merchantId: 'merch_1',
      merchantOrderId: 'BOOKING-99',
      status: PaymentStatus.OBSERVED_SUCCESS,
      amount: '15000.00',
      amountPaise: '1500000',
      currency: 'INR',
      clientChannel: ClientChannel.MOBILE,
      webhookSecret: 'SUPER_SECRET_DO_NOT_LEAK',
      keyHash: 'HASH_DO_NOT_LEAK',
      metadata: {
        hostelId: 'hostel_101',
        studentId: 'stu_42',
        webhookSecret: 'META_SECRET_LEAK',
        apiKey: 'META_API_KEY_LEAK',
        refreshToken: 'META_REFRESH_LEAK'
      },
      attempts: [
        { id: 'att_1', attemptNumber: 1, status: PaymentStatus.FAILED, upiTrRef: 'TR1' },
        { id: 'att_2', attemptNumber: 2, status: PaymentStatus.OBSERVED_SUCCESS, upiTrRef: 'TR2', utr: 'UTR99' }
      ]
    });

    assert.equal(dto.status, 'OBSERVED_SUCCESS');
    assert.equal(dto.settlementState, 'NOT_RECONCILED');
    assert.equal(dto.reservationHeld, true);
    assert.equal(dto.clientChannel, 'MOBILE');
    assert.equal(dto.attemptsCount, 2);
    assert.equal(dto.webhookSecret, undefined);
    assert.equal(dto.keyHash, undefined);
    assert.equal(dto.metadata.hostelId, 'hostel_101');
    assert.equal(dto.metadata.studentId, 'stu_42');
    assert.equal(dto.metadata.webhookSecret, undefined);
    assert.equal(dto.metadata.apiKey, undefined);
    assert.equal(dto.metadata.refreshToken, undefined);
  });

  test('Phase 1.1: CANCELLED and FAILED are cleanly retryable while uncertain states stay locked; observers blocked', () => {
    assert.equal(
      authorizeOrderTransition(PaymentStatus.CANCELLED, PaymentStatus.PENDING, {
        actorRole: ActorRole.CUSTOMER
      }).allowed,
      true
    );
    assert.equal(
      authorizeOrderTransition(PaymentStatus.FAILED, PaymentStatus.PENDING, {
        actorRole: ActorRole.MERCHANT
      }).allowed,
      true
    );
    assert.equal(
      authorizeOrderTransition(PaymentStatus.CANCELLED, PaymentStatus.PENDING, {
        actorRole: ActorRole.OBSERVER
      }).allowed,
      false
    );
    assert.equal(
      authorizeOrderTransition(PaymentStatus.FAILED, PaymentStatus.MANUAL_REVIEW, {
        actorRole: ActorRole.OBSERVER,
        hasLateEvidence: true
      }).allowed,
      true
    );

    for (const uncertain of [
      PaymentStatus.PROCESSING,
      PaymentStatus.PENDING_VERIFICATION,
      PaymentStatus.OBSERVED_SUCCESS,
      PaymentStatus.MANUAL_REVIEW
    ]) {
      assert.equal(
        authorizeOrderTransition(uncertain, PaymentStatus.PENDING, {
          actorRole: ActorRole.MERCHANT
        }).allowed,
        false,
        `${uncertain} must NEVER directly retry back to PENDING`
      );
    }
  });

  test('Phase 1.1: verifyWebhookSignatureV2 enforces HMAC, timestamp window, header parity, and replay suppression', () => {
    const rawBody = JSON.stringify({ event: 'payment.reconciled', paymentOrderId: 'ord_1' });
    const secret = 'whsec_test_verification_secret';
    const ts = 1_765_000_000;
    const sig = generateHmac(`${ts}.${rawBody}`, secret);
    const sigHeader = `t=${ts},v2=${sig}`;
    const seen = new Set();

    const ok = verifyWebhookSignatureV2({
      rawBody,
      signatureHeader: sigHeader,
      timestampHeader: String(ts),
      deliveryId: 'deliv_1',
      secret,
      nowSeconds: ts + 15,
      seenDeliveryIds: seen
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.timestamp, ts);

    const replay = verifyWebhookSignatureV2({
      rawBody,
      signatureHeader: sigHeader,
      timestampHeader: String(ts),
      deliveryId: 'deliv_1',
      secret,
      nowSeconds: ts + 20,
      seenDeliveryIds: seen
    });
    assert.equal(replay.valid, false);
    assert.equal(replay.reason, 'DUPLICATE_DELIVERY_REPLAY');

    const stale = verifyWebhookSignatureV2({
      rawBody,
      signatureHeader: sigHeader,
      secret,
      nowSeconds: ts + 601,
      toleranceSeconds: 300
    });
    assert.equal(stale.valid, false);
    assert.equal(stale.reason, 'TIMESTAMP_OUT_OF_TOLERANCE');

    const headerMismatch = verifyWebhookSignatureV2({
      rawBody,
      signatureHeader: sigHeader,
      timestampHeader: String(ts + 1),
      secret,
      nowSeconds: ts
    });
    assert.equal(headerMismatch.valid, false);
    assert.equal(headerMismatch.reason, 'TIMESTAMP_HEADER_MISMATCH');

    const badSig = verifyWebhookSignatureV2({
      rawBody: `${rawBody} `,
      signatureHeader: sigHeader,
      secret,
      nowSeconds: ts
    });
    assert.equal(badSig.valid, false);
    assert.equal(badSig.reason, 'INVALID_HMAC_SIGNATURE');
  });
});
