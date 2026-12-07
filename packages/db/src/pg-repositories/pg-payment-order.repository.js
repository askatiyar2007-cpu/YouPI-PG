import {
  PaymentStatus,
  ActorRole,
  authorizeOrderTransition,
  isUncertainHoldState,
  RETRYABLE_ORDER_STATES,
  UNCERTAIN_RESERVATION_HOLD_STATES
} from '@youpi/common';
import {
  newId,
  mapOrderRow,
  mapAttemptRow,
  InvalidStateTransitionError,
  ConcurrentStateConflictError,
  DomainError
} from './shared.js';

export class PgPaymentOrderRepository {
  /**
   * @param {import('../pg-database.js').PgDatabase} pgDb
   */
  constructor(pgDb) {
    this.db = pgDb;
  }

  /**
   * Atomically creates a concurrent payment order AND its initial Attempt #1 row
   * inside the caller's PostgreSQL transaction. Does NOT acquire any global single-VPA lock.
   */
  async createConcurrentOrderWithAttempt(data, client) {
    const orderId = data.orderId || newId('ord');
    const attemptId = data.attemptId || newId('att');
    const now = new Date();
    const expiresAt = data.expiresAt instanceof Date ? data.expiresAt : new Date(data.expiresAt);

    const orderRow = await this.db.queryOne(
      `INSERT INTO payment_orders (
        id, merchant_id, merchant_order_id, receiving_account_id,
        amount_paise, currency, status, reservation_held, client_channel,
        idempotency_key, active_attempt_id, attempts_count,
        customer_ref, customer_email, customer_phone,
        return_url, callback_url, metadata, expires_at,
        external_provider, external_provider_order_id, external_provider_session_id, settlement_source
      ) VALUES (
        $1, $2, $3, $4,
        $5::bigint, $6, $7, $8, $9,
        $10, $11, 1,
        $12, $13, $14,
        $15, $16, $17::jsonb, $18,
        $19, $20, $21, $22
      )
      RETURNING *`,
      [
        orderId,
        data.merchantId,
        data.merchantOrderId,
        data.receivingAccountId,
        String(data.amountPaise),
        data.currency || 'INR',
        PaymentStatus.PENDING,
        false,
        data.clientChannel || 'WEB',
        data.idempotencyKey || null,
        attemptId,
        data.customerRef || null,
        data.customerEmail || null,
        data.customerPhone || null,
        data.returnUrl || null,
        data.callbackUrl || null,
        JSON.stringify(data.metadata || {}),
        expiresAt,
        data.externalProvider || null,
        data.externalProviderOrderId || null,
        data.externalProviderSessionId || null,
        data.settlementSource || null
      ],
      client
    );

    const attemptRow = await this.db.queryOne(
      `INSERT INTO payment_attempts (
        id, payment_order_id, merchant_id, receiving_account_id,
        attempt_number, status, upi_tr_ref, upi_uri, client_channel, expires_at,
        external_provider, external_provider_payment_id, provider_payment_links
      ) VALUES ($1, $2, $3, $4, 1, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)
      RETURNING *`,
      [
        attemptId,
        orderId,
        data.merchantId,
        data.receivingAccountId,
        PaymentStatus.PENDING,
        data.upiTrRef,
        data.upiUri,
        data.clientChannel || 'WEB',
        expiresAt,
        data.externalProvider || null,
        data.externalProviderPaymentId || null,
        data.providerPaymentLinks ? JSON.stringify(data.providerPaymentLinks) : null
      ],
      client
    );

    await this.db.query(
      `INSERT INTO audit_logs (id, merchant_id, actor_type, actor_id, action, entity_type, entity_id, details)
       VALUES ($1, $2, $3, $4, 'ORDER_CREATED', 'payment_order', $5, $6::jsonb)`,
      [
        newId('aud'),
        data.merchantId,
        data.actorRole || ActorRole.MERCHANT,
        data.actorId || data.merchantId,
        orderId,
        JSON.stringify({
          merchantOrderId: data.merchantOrderId,
          amountPaise: String(data.amountPaise),
          receivingAccountId: data.receivingAccountId,
          attemptNumber: 1,
          upiTrRef: data.upiTrRef,
          clientChannel: data.clientChannel || 'WEB',
          createdAt: now.toISOString()
        })
      ],
      client
    );

    const order = mapOrderRow(orderRow);
    const activeAttempt = {
      ...mapAttemptRow(attemptRow),
      payeeVpa: data.payeeVpa || null
    };
    return { order, activeAttempt, attempts: [activeAttempt] };
  }

  async findOrderWithAttempts(paymentOrderId, { merchantId = null, forUpdate = false } = {}, client = null) {
    const params = merchantId ? [paymentOrderId, merchantId] : [paymentOrderId];
    const whereClause = merchantId ? 'po.id = $1 AND po.merchant_id = $2' : 'po.id = $1';
    const orderLockClause = forUpdate && client ? ' FOR UPDATE OF po' : '';
    const attemptLockClause = forUpdate && client ? ' FOR UPDATE' : '';

    const orderRow = await this.db.queryOne(
      `SELECT po.*, ra.vpa AS payee_vpa, ra.payee_name
       FROM payment_orders po
       JOIN receiving_accounts ra
         ON ra.id = po.receiving_account_id AND ra.merchant_id = po.merchant_id
       WHERE ${whereClause}${orderLockClause}`,
      params,
      client
    );
    if (!orderRow) return null;

    const attemptRows = await this.db.queryAll(
      `SELECT pa.*, $2::text AS payee_vpa
       FROM payment_attempts pa
       WHERE pa.payment_order_id = $1
       ORDER BY pa.attempt_number ASC${attemptLockClause}`,
      [orderRow.id, orderRow.payee_vpa],
      client
    );

    const order = mapOrderRow(orderRow);
    order.payeeVpa = orderRow.payee_vpa;
    order.payeeName = orderRow.payee_name;
    const attempts = attemptRows.map(mapAttemptRow);
    const activeAttempt =
      attempts.find((a) => a.id === order.activeAttemptId) ||
      attempts[attempts.length - 1] ||
      null;

    return { order, activeAttempt, attempts };
  }

  async findByMerchantOrderId(merchantId, merchantOrderId, client = null) {
    const row = await this.db.queryOne(
      `SELECT id FROM payment_orders WHERE merchant_id = $1 AND merchant_order_id = $2`,
      [merchantId, merchantOrderId],
      client
    );
    if (!row) return null;
    return this.findOrderWithAttempts(row.id, { merchantId }, client);
  }

  async findByExternalProviderOrderId(externalProvider, externalProviderOrderId, { merchantId = null } = {}, client = null) {
    const cleanProvider = String(externalProvider || '').trim().toUpperCase();
    const cleanExtId = String(externalProviderOrderId || '').trim();
    if (!cleanProvider || !cleanExtId) return null;
    const params = merchantId ? [cleanProvider, cleanExtId, merchantId] : [cleanProvider, cleanExtId];
    const where = merchantId
      ? 'external_provider = $1 AND external_provider_order_id = $2 AND merchant_id = $3'
      : 'external_provider = $1 AND external_provider_order_id = $2';
    let row = await this.db.queryOne(
      `SELECT id, merchant_id FROM payment_orders WHERE ${where} LIMIT 1`,
      params,
      client
    );
    if (!row) {
      const baseOrderId = cleanExtId.replace(/_a\d+$/i, '');
      const baseParams = merchantId ? [cleanProvider, baseOrderId, merchantId] : [cleanProvider, baseOrderId];
      const baseWhere = merchantId
        ? 'external_provider = $1 AND id = $2 AND merchant_id = $3'
        : 'external_provider = $1 AND id = $2';
      row = await this.db.queryOne(
        `SELECT id, merchant_id FROM payment_orders WHERE ${baseWhere} LIMIT 1`,
        baseParams,
        client
      );
    }
    if (!row) return null;
    return this.findOrderWithAttempts(row.id, { merchantId: row.merchant_id }, client);
  }

  async updateOrderSettlementSource(paymentOrderId, { settlementSource = null, externalProviderSessionId = null } = {}, client = null) {
    const row = await this.db.queryOne(
      `UPDATE payment_orders
       SET settlement_source = COALESCE($2, settlement_source),
           external_provider_session_id = COALESCE($3, external_provider_session_id),
           updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [paymentOrderId, settlementSource, externalProviderSessionId],
      client
    );
    return mapOrderRow(row);
  }

  async findAttemptByUpiTrRef(upiTrRef, { merchantId = null } = {}, client = null) {
    const params = merchantId ? [upiTrRef, merchantId] : [upiTrRef];
    const where = merchantId
      ? 'pa.upi_tr_ref = $1 AND pa.merchant_id = $2'
      : 'pa.upi_tr_ref = $1';
    const row = await this.db.queryOne(
      `SELECT pa.*, ra.vpa AS payee_vpa
       FROM payment_attempts pa
       JOIN receiving_accounts ra
         ON ra.id = pa.receiving_account_id AND ra.merchant_id = pa.merchant_id
       WHERE ${where}`,
      params,
      client
    );
    return mapAttemptRow(row);
  }

  async findAttemptByAccountAndUtr(receivingAccountId, utrNormalized, { merchantId = null } = {}, client = null) {
    const cleanUtr = utrNormalized ? String(utrNormalized).trim().toUpperCase() : '';
    if (!cleanUtr) return null;
    const params = merchantId ? [receivingAccountId, cleanUtr, merchantId] : [receivingAccountId, cleanUtr];
    const where = merchantId
      ? 'pa.receiving_account_id = $1 AND UPPER(pa.utr) = $2 AND pa.merchant_id = $3'
      : 'pa.receiving_account_id = $1 AND UPPER(pa.utr) = $2';
    const row = await this.db.queryOne(
      `SELECT pa.*, ra.vpa AS payee_vpa
       FROM payment_attempts pa
       JOIN receiving_accounts ra
         ON ra.id = pa.receiving_account_id AND ra.merchant_id = pa.merchant_id
       WHERE ${where}
       LIMIT 1`,
      params,
      client
    );
    return mapAttemptRow(row);
  }

  async listConcurrentCandidatesByAccountAndAmount(
    { receivingAccountId, merchantId, amountPaise, statuses, fromTime, toTime },
    client = null
  ) {
    const rows = await this.db.queryAll(
      `SELECT po.*, pa.id AS latest_attempt_id, pa.upi_tr_ref, pa.attempt_number, pa.status AS attempt_status
       FROM payment_orders po
       LEFT JOIN payment_attempts pa ON pa.id = po.active_attempt_id
       WHERE po.receiving_account_id = $1
         AND po.merchant_id = $2
         AND po.amount_paise = $3::bigint
         AND po.status = ANY($4::text[])
         AND po.created_at BETWEEN $5 AND $6
       ORDER BY po.created_at ASC`,
      [
        receivingAccountId,
        merchantId,
        String(amountPaise),
        statuses,
        fromTime,
        toTime
      ],
      client
    );

    return rows.map((row) => ({
      order: mapOrderRow(row),
      latestAttemptId: row.latest_attempt_id || null,
      upiTrRef: row.upi_tr_ref || null,
      attemptNumber: row.attempt_number ? Number(row.attempt_number) : null,
      attemptStatus: row.attempt_status || null
    }));
  }

  /**
   * Creates a new retry attempt (`attempt_number + 1`) on an existing payment order WITHOUT
   * ever overwriting or erasing prior payment attempts.
   */
  async createRetryAttempt(
    {
      paymentOrderId,
      merchantId,
      upiTrRef,
      upiUri,
      clientChannel = 'WEB',
      expiresAt,
      actorRole = ActorRole.CUSTOMER,
      actorId = null,
      externalProvider = null,
      externalProviderOrderId = null,
      externalProviderSessionId = null,
      externalProviderPaymentId = null,
      providerPaymentLinks = null
    },
    client
  ) {
    const locked = await this.db.queryOne(
      `SELECT po.*, ra.vpa AS payee_vpa
       FROM payment_orders po
       JOIN receiving_accounts ra
         ON ra.id = po.receiving_account_id AND ra.merchant_id = po.merchant_id
       WHERE po.id = $1 AND po.merchant_id = $2
       FOR UPDATE OF po`,
      [paymentOrderId, merchantId],
      client
    );

    if (!locked) {
      throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
    }

    if (actorRole === ActorRole.OBSERVER) {
      throw new InvalidStateTransitionError('Observers cannot initiate retry attempts on payment orders', {
        paymentOrderId,
        actorRole
      });
    }

    if (!RETRYABLE_ORDER_STATES.includes(locked.status)) {
      throw new InvalidStateTransitionError(
        `Cannot create retry attempt while payment order is in state ${locked.status}`,
        { paymentOrderId, currentStatus: locked.status }
      );
    }

    if ([PaymentStatus.FAILED, PaymentStatus.CANCELLED].includes(locked.status)) {
      const retryAuth = authorizeOrderTransition(locked.status, PaymentStatus.PENDING, { actorRole });
      if (!retryAuth.allowed) {
        throw new InvalidStateTransitionError(retryAuth.reason, {
          paymentOrderId,
          currentStatus: locked.status,
          actorRole
        });
      }
    }

    // Attempt-level safety guard: NEVER supersede an uncertain, submitted, or settled attempt.
    const existingAttempts = await this.db.queryAll(
      `SELECT * FROM payment_attempts WHERE payment_order_id = $1 ORDER BY attempt_number ASC FOR UPDATE`,
      [paymentOrderId],
      client
    );
    for (const att of existingAttempts) {
      if (
        UNCERTAIN_RESERVATION_HOLD_STATES.includes(att.status) ||
        att.status === PaymentStatus.RECONCILED ||
        att.submitted_by_customer_at !== null ||
        att.utr !== null
      ) {
        throw new InvalidStateTransitionError(
          `Cannot supersede uncertain or submitted attempt #${att.attempt_number} (status=${att.status})`,
          { paymentOrderId, blockingAttemptId: att.id, blockingAttemptStatus: att.status }
        );
      }
    }

    // Mark any prior unsubmitted open attempt on this order as FAILED ('SUPERSEDED_BY_RETRY'), never deleting it
    await this.db.query(
      `UPDATE payment_attempts
       SET status = $2,
           failure_reason = COALESCE(failure_reason, 'SUPERSEDED_BY_RETRY'),
           updated_at = NOW()
       WHERE payment_order_id = $1
         AND status IN ('INITIATED', 'PENDING')`,
      [paymentOrderId, PaymentStatus.FAILED],
      client
    );

    const nextAttemptNumber = Number(locked.attempts_count || 0) + 1;
    const newAttemptId = newId('att');
    const resolvedExpiresAt = expiresAt instanceof Date ? expiresAt : new Date(expiresAt);

    const attemptRow = await this.db.queryOne(
      `INSERT INTO payment_attempts (
        id, payment_order_id, merchant_id, receiving_account_id,
        attempt_number, status, upi_tr_ref, upi_uri, client_channel, expires_at,
        external_provider, external_provider_payment_id, provider_payment_links
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb)
      RETURNING *`,
      [
        newAttemptId,
        paymentOrderId,
        merchantId,
        locked.receiving_account_id,
        nextAttemptNumber,
        PaymentStatus.PENDING,
        upiTrRef,
        upiUri,
        clientChannel,
        resolvedExpiresAt,
        externalProvider,
        externalProviderPaymentId,
        providerPaymentLinks ? JSON.stringify(providerPaymentLinks) : null
      ],
      client
    );

    await this.db.queryOne(
      `UPDATE payment_orders
       SET status = $3,
           reservation_held = FALSE,
           active_attempt_id = $4,
           attempts_count = $5,
           client_channel = $6,
           expires_at = $7,
           external_provider_session_id = COALESCE($8, external_provider_session_id),
           external_provider_order_id = COALESCE($9, external_provider_order_id),
           version = version + 1,
           updated_at = NOW()
       WHERE id = $1 AND merchant_id = $2
       RETURNING *`,
      [
        paymentOrderId,
        merchantId,
        PaymentStatus.PENDING,
        newAttemptId,
        nextAttemptNumber,
        clientChannel,
        resolvedExpiresAt,
        externalProviderSessionId,
        externalProviderOrderId
      ],
      client
    );

    await this.db.query(
      `INSERT INTO audit_logs (id, merchant_id, actor_type, actor_id, action, entity_type, entity_id, details)
       VALUES ($1, $2, $3, $4, 'PAYMENT_RETRY_ATTEMPT_CREATED', 'payment_order', $5, $6::jsonb)`,
      [
        newId('aud'),
        merchantId,
        actorRole,
        actorId || merchantId,
        paymentOrderId,
        JSON.stringify({
          attemptId: newAttemptId,
          attemptNumber: nextAttemptNumber,
          upiTrRef,
          previousOrderStatus: locked.status
        })
      ],
      client
    );

    return this.findOrderWithAttempts(paymentOrderId, { merchantId }, client);
  }

  /**
   * Authoritatively transitions a payment order under PostgreSQL row-level locking (`FOR UPDATE`),
   * enforces role-based state transition rules (`authorizeOrderTransition`), maintains
   * `reservation_held` for uncertain outcomes, updates the targeted attempt, and writes audit logs.
   */
  async transitionOrderState(
    {
      paymentOrderId,
      merchantId = null,
      nextStatus,
      actorRole = ActorRole.SYSTEM,
      actorId = 'system',
      reason = null,
      attemptId = null,
      attemptStatus = null,
      utr = null,
      payerVpa = null,
      hasLateEvidence = false,
      hasAuthoritativeFailure = false,
      manualOverride = false,
      reconciledBy = null,
      metadataPatch = null,
      optimisticVersion = null
    },
    client
  ) {
    const params = merchantId ? [paymentOrderId, merchantId] : [paymentOrderId];
    const where = merchantId ? 'id = $1 AND merchant_id = $2' : 'id = $1';

    const locked = await this.db.queryOne(
      `SELECT * FROM payment_orders WHERE ${where} FOR UPDATE`,
      params,
      client
    );
    if (!locked) {
      throw new DomainError('Payment order not found', 'ORDER_NOT_FOUND', 404);
    }

    if (optimisticVersion !== null && Number(locked.version) !== Number(optimisticVersion)) {
      throw new ConcurrentStateConflictError(
        `Expected version ${optimisticVersion} but found ${locked.version}`,
        { paymentOrderId, expected: optimisticVersion, actual: locked.version }
      );
    }

    // Idempotent no-op if already at exact target non-transient terminal/hold state
    if (locked.status === nextStatus && [PaymentStatus.OBSERVED_SUCCESS, PaymentStatus.RECONCILED].includes(nextStatus)) {
      return {
        changed: false,
        previousStatus: locked.status,
        ...(await this.findOrderWithAttempts(locked.id, { merchantId: locked.merchant_id }, client))
      };
    }

    const authz = authorizeOrderTransition(locked.status, nextStatus, {
      actorRole,
      hasLateEvidence,
      hasAuthoritativeFailure,
      manualOverride
    });
    if (!authz.allowed) {
      throw new InvalidStateTransitionError(authz.reason, {
        paymentOrderId: locked.id,
        from: locked.status,
        to: nextStatus,
        actorRole
      });
    }

    const reservationHeld = isUncertainHoldState(nextStatus);
    const targetAttemptId = attemptId || locked.active_attempt_id;
    const resolvedAttemptStatus = attemptStatus || nextStatus;
    const mergedMetadata =
      metadataPatch && typeof metadataPatch === 'object'
        ? { ...(locked.metadata || {}), ...metadataPatch }
        : locked.metadata || {};

    if (targetAttemptId && resolvedAttemptStatus !== PaymentStatus.REFUND_PENDING && resolvedAttemptStatus !== PaymentStatus.REFUNDED) {
      await this.db.query(
        `UPDATE payment_attempts
         SET status = $2,
             utr = COALESCE(utr, $3),
             payer_vpa = COALESCE(payer_vpa, $4),
             failure_reason = CASE WHEN $5::text IS NOT NULL THEN $5 ELSE failure_reason END,
             submitted_by_customer_at = CASE
               WHEN $2 = 'PROCESSING' AND submitted_by_customer_at IS NULL THEN NOW()
               ELSE submitted_by_customer_at
             END,
             updated_at = NOW()
         WHERE id = $1 AND payment_order_id = $6`,
        [
          targetAttemptId,
          resolvedAttemptStatus,
          utr,
          payerVpa,
          [PaymentStatus.FAILED, PaymentStatus.EXPIRED, PaymentStatus.CANCELLED, PaymentStatus.MANUAL_REVIEW].includes(nextStatus)
            ? reason
            : null,
          locked.id
        ],
        client
      );

      // If delayed evidence settled/escalated an earlier attempt, close any lingering unsubmitted open sibling attempt
      if (
        targetAttemptId !== locked.active_attempt_id &&
        [PaymentStatus.OBSERVED_SUCCESS, PaymentStatus.RECONCILED, PaymentStatus.MANUAL_REVIEW].includes(nextStatus)
      ) {
        await this.db.query(
          `UPDATE payment_attempts
           SET status = $3,
               failure_reason = COALESCE(failure_reason, 'SUPERSEDED_BY_EARLIER_ATTEMPT_CREDIT'),
               updated_at = NOW()
           WHERE payment_order_id = $1
             AND id <> $2
             AND status IN ('INITIATED', 'PENDING')`,
          [locked.id, targetAttemptId, PaymentStatus.CANCELLED],
          client
        );
      }
    }

    await this.db.query(
      `UPDATE payment_orders
       SET status = $2,
           reservation_held = $3,
           observed_at = CASE
             WHEN $2 = 'OBSERVED_SUCCESS' AND observed_at IS NULL THEN NOW()
             ELSE observed_at
           END,
           reconciled_at = CASE
             WHEN $2 = 'RECONCILED' THEN COALESCE(reconciled_at, NOW())
             ELSE reconciled_at
           END,
           reconciled_by = COALESCE($4, reconciled_by),
           cancelled_at = CASE
             WHEN $2 = 'CANCELLED' THEN COALESCE(cancelled_at, NOW())
             ELSE cancelled_at
           END,
           metadata = $5::jsonb,
           active_attempt_id = COALESCE($6, active_attempt_id),
           version = version + 1,
           updated_at = NOW()
       WHERE id = $1`,
      [locked.id, nextStatus, reservationHeld, reconciledBy, JSON.stringify(mergedMetadata), targetAttemptId],
      client
    );

    await this.db.query(
      `INSERT INTO audit_logs (id, merchant_id, actor_type, actor_id, action, entity_type, entity_id, details)
       VALUES ($1, $2, $3, $4, 'ORDER_STATE_TRANSITION', 'payment_order', $5, $6::jsonb)`,
      [
        newId('aud'),
        locked.merchant_id,
        actorRole,
        actorId,
        locked.id,
        JSON.stringify({
          previousStatus: locked.status,
          nextStatus,
          reservationHeld,
          attemptId: targetAttemptId,
          utr: utr || null,
          reason: reason || null
        })
      ],
      client
    );

    const view = await this.findOrderWithAttempts(locked.id, { merchantId: locked.merchant_id }, client);
    return {
      changed: true,
      previousStatus: locked.status,
      ...view
    };
  }

  /**
   * Sweeps timed-out open payment orders safely using `FOR UPDATE SKIP LOCKED`.
   * - `INITIATED` / `PENDING` without customer processing -> cleanly moves to `EXPIRED` (`reservation_held = false`)
   * - `PROCESSING` (customer indicated payment / in-flight verification) -> moves to `PENDING_VERIFICATION`
   *   with `reservation_held = true` so ambiguous funds never cause silent double-booking or false failure!
   */
  async sweepExpiredOrders({ limit = 100 } = {}, client) {
    const dueRows = await this.db.queryAll(
      `SELECT id, merchant_id, status
       FROM payment_orders
       WHERE status IN ('INITIATED', 'PENDING', 'PROCESSING')
         AND expires_at <= NOW()
       ORDER BY expires_at ASC
       LIMIT $1
       FOR UPDATE SKIP LOCKED`,
      [limit],
      client
    );

    const transitioned = [];
    for (const row of dueRows) {
      const targetStatus =
        row.status === PaymentStatus.PROCESSING
          ? PaymentStatus.PENDING_VERIFICATION
          : PaymentStatus.EXPIRED;
      const res = await this.transitionOrderState(
        {
          paymentOrderId: row.id,
          merchantId: row.merchant_id,
          nextStatus: targetStatus,
          actorRole: ActorRole.SYSTEM,
          actorId: 'timeout_sweeper',
          reason:
            targetStatus === PaymentStatus.PENDING_VERIFICATION
              ? 'CHECKOUT_TIMER_ELAPSED_DURING_PROCESSING'
              : 'CHECKOUT_WINDOW_EXPIRED'
        },
        client
      );
      transitioned.push(res.order);
    }

    return transitioned;
  }
}
