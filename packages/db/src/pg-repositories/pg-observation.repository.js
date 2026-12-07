import { RECONCILIATION_SOURCE_TYPES } from '@youpi/common';
import { newId, DuplicateUtrError, DomainError } from './shared.js';

export class PgObservationRepository {
  /**
   * @param {import('../pg-database.js').PgDatabase} pgDb
   */
  constructor(pgDb) {
    this.db = pgDb;
  }

  /**
   * Inserts an observation idempotently based on `(receiving_account_id, fingerprint)`
   * and optional `(receiving_account_id, source, external_event_id)`.
   */
  async recordObservationIdempotent(data, client) {
    const id = data.id || newId('obs');
    const row = await this.db.queryOne(
      `INSERT INTO transaction_observations (
        id, merchant_id, receiving_account_id, source, external_event_id,
        fingerprint, amount_paise, utr_normalized, upi_tr_ref, sender_vpa,
        attribution_status, raw_payload, observed_at
      ) VALUES (
        $1, $2, $3, $4, $5,
        $6, $7::bigint, $8, $9, $10,
        'UNATTRIBUTED', $11::jsonb, $12
      )
      ON CONFLICT DO NOTHING
      RETURNING *`,
      [
        id,
        data.merchantId,
        data.receivingAccountId,
        data.source,
        data.externalEventId || null,
        data.fingerprint,
        String(data.amountPaise),
        data.utrNormalized || null,
        data.upiTrRef || null,
        data.senderVpa || null,
        JSON.stringify(data.rawPayload || {}),
        data.observedAt instanceof Date ? data.observedAt : new Date(data.observedAt || Date.now())
      ],
      client
    );

    if (row) {
      return { inserted: true, duplicate: false, observation: this._mapObservation(row) };
    }

    const existing = await this.db.queryOne(
      `SELECT * FROM transaction_observations
       WHERE receiving_account_id = $1
         AND (fingerprint = $2 OR ($3::text IS NOT NULL AND source = $4 AND external_event_id = $3))
       LIMIT 1`,
      [data.receivingAccountId, data.fingerprint, data.externalEventId || null, data.source],
      client
    );

    return {
      inserted: false,
      duplicate: true,
      observation: this._mapObservation(existing)
    };
  }

  async updateAttribution(
    observationId,
    { attributionStatus, matchedPaymentOrderId = null, matchedPaymentAttemptId = null, ambiguityReason = null },
    client
  ) {
    const row = await this.db.queryOne(
      `UPDATE transaction_observations
       SET attribution_status = $2,
           matched_payment_order_id = $3,
           matched_payment_attempt_id = $4,
           ambiguity_reason = $5
       WHERE id = $1
       RETURNING *`,
      [observationId, attributionStatus, matchedPaymentOrderId, matchedPaymentAttemptId, ambiguityReason],
      client
    );
    return this._mapObservation(row);
  }

  /**
   * Claims unique UTR ownership per receiving account inside `utr_references`.
   * Same order + same UTR = idempotent no-op.
   * Different order + same UTR = throws DuplicateUtrError so one bank credit cannot settle two orders!
   */
  async claimUtrReference(
    { merchantId, receivingAccountId, utrNormalized, amountPaise, firstSource, paymentOrderId, paymentAttemptId },
    client
  ) {
    if (!utrNormalized) return { claimed: false };

    const inserted = await this.db.queryOne(
      `INSERT INTO utr_references (
        id, merchant_id, receiving_account_id, utr_normalized,
        amount_paise, first_source, payment_order_id, payment_attempt_id
      ) VALUES ($1, $2, $3, $4, $5::bigint, $6, $7, $8)
      ON CONFLICT (receiving_account_id, utr_normalized) DO NOTHING
      RETURNING *`,
      [
        newId('utr'),
        merchantId,
        receivingAccountId,
        utrNormalized,
        String(amountPaise),
        firstSource,
        paymentOrderId,
        paymentAttemptId
      ],
      client
    );

    if (inserted) {
      return { claimed: true, newlyCreated: true, record: inserted };
    }

    const existing = await this.db.queryOne(
      `SELECT * FROM utr_references
       WHERE receiving_account_id = $1 AND utr_normalized = $2
       FOR UPDATE`,
      [receivingAccountId, utrNormalized],
      client
    );

    if (existing && existing.payment_order_id && existing.payment_order_id !== paymentOrderId) {
      throw new DuplicateUtrError(
        `UTR ${utrNormalized} is already bound to payment order ${existing.payment_order_id}`,
        { existingOrderId: existing.payment_order_id, conflictingOrderId: paymentOrderId, utr: utrNormalized }
      );
    }

    return { claimed: true, newlyCreated: false, record: existing };
  }

  async findUtrReference(receivingAccountId, utrNormalized, client = null) {
    const cleanUtr = utrNormalized ? String(utrNormalized).trim().toUpperCase() : '';
    if (!receivingAccountId || !cleanUtr) return null;
    return this.db.queryOne(
      `SELECT * FROM utr_references
       WHERE receiving_account_id = $1 AND utr_normalized = $2
       LIMIT 1`,
      [receivingAccountId, cleanUtr],
      client
    );
  }

  async recordAuditLog(
    { merchantId = null, actorType, actorId = null, action, entityType, entityId = null, details = {} },
    client
  ) {
    await this.db.query(
      `INSERT INTO audit_logs (id, merchant_id, actor_type, actor_id, action, entity_type, entity_id, details)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)`,
      [
        newId('aud'),
        merchantId,
        actorType,
        actorId,
        action,
        entityType,
        entityId,
        JSON.stringify(details || {})
      ],
      client
    );
  }

  async recordReconciliation(
    {
      merchantId,
      receivingAccountId = null,
      paymentOrderId,
      paymentAttemptId = null,
      sourceType,
      bankReferenceUtr = null,
      previousStatus,
      newStatus,
      actorRole,
      actorId,
      notes = null,
      evidence = {}
    },
    client
  ) {
    const cleanSourceType = String(sourceType || '').trim();
    if (!RECONCILIATION_SOURCE_TYPES.includes(cleanSourceType)) {
      throw new DomainError(
        `Invalid reconciliation sourceType "${cleanSourceType}"`,
        'INVALID_RECONCILIATION_SOURCE_TYPE',
        400,
        { sourceType: cleanSourceType, allowed: RECONCILIATION_SOURCE_TYPES }
      );
    }
    const normalizedUtr = bankReferenceUtr ? String(bankReferenceUtr).trim().toUpperCase() : null;
    const row = await this.db.queryOne(
      `INSERT INTO reconciliation_records (
        id, merchant_id, receiving_account_id, payment_order_id, payment_attempt_id,
        source_type, bank_reference_utr, previous_status, new_status,
        actor_role, actor_id, notes, evidence
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb)
      RETURNING *`,
      [
        newId('rec'),
        merchantId,
        receivingAccountId,
        paymentOrderId,
        paymentAttemptId,
        cleanSourceType,
        normalizedUtr,
        previousStatus,
        newStatus,
        actorRole,
        actorId,
        notes,
        JSON.stringify(evidence || {})
      ],
      client
    );
    return row;
  }

  async findCompletedRefundByAccountAndUtr(receivingAccountId, refundUtr, client = null) {
    const cleanUtr = refundUtr ? String(refundUtr).trim().toUpperCase() : '';
    if (!receivingAccountId || !cleanUtr) return null;
    return this.db.queryOne(
      `SELECT * FROM reconciliation_records
       WHERE source_type = 'REFUND_SETTLEMENT'
         AND new_status = 'REFUNDED'
         AND receiving_account_id = $1
         AND bank_reference_utr = $2
       LIMIT 1`,
      [receivingAccountId, cleanUtr],
      client
    );
  }

  async findSettlementUtrsByOrder(paymentOrderId, client = null) {
    if (!paymentOrderId) return [];
    const rows = await this.db.queryAll(
      `SELECT DISTINCT bank_reference_utr
       FROM reconciliation_records
       WHERE payment_order_id = $1
         AND new_status = 'RECONCILED'
         AND source_type IN ('BANK_STATEMENT', 'ADMIN_MANUAL')
         AND bank_reference_utr IS NOT NULL`,
      [paymentOrderId],
      client
    );
    return rows.map((r) => String(r.bank_reference_utr).trim().toUpperCase()).filter(Boolean);
  }

  _mapObservation(row) {
    if (!row) return null;
    return {
      id: row.id,
      merchantId: row.merchant_id,
      receivingAccountId: row.receiving_account_id,
      source: row.source,
      externalEventId: row.external_event_id || null,
      fingerprint: row.fingerprint,
      amountPaise: String(row.amount_paise),
      utrNormalized: row.utr_normalized || null,
      upiTrRef: row.upi_tr_ref || null,
      senderVpa: row.sender_vpa || null,
      attributionStatus: row.attribution_status,
      matchedPaymentOrderId: row.matched_payment_order_id || null,
      matchedPaymentAttemptId: row.matched_payment_attempt_id || null,
      ambiguityReason: row.ambiguity_reason || null,
      rawPayload: row.raw_payload || {},
      observedAt: row.observed_at instanceof Date ? row.observed_at.toISOString() : row.observed_at
    };
  }
}
