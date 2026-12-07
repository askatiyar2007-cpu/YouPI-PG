import { newId, IdempotencyConflictError, IdempotencyInFlightError } from './shared.js';

/**
 * PostgreSQL-enforced Idempotency Repository.
 * Uniqueness enforced atomically on `(merchant_id, operation, idempotency_key)` with
 * payload hash verification and stale crash-lease recovery.
 */
export class PgIdempotencyRepository {
  /**
   * @param {import('../pg-database.js').PgDatabase} pgDb
   */
  constructor(pgDb) {
    this.db = pgDb;
  }

  /**
   * Must be called inside a DB transaction (`client`) or acquires/validates atomically.
   * Returns `{ mode: 'ACQUIRED' | 'REPLAY', responseStatus?, responseBody?, paymentOrderId? }`.
   */
  async claimOrReplay({ merchantId, operation, idempotencyKey, requestHash, lockSeconds = 30 }, client) {
    if (!idempotencyKey || typeof idempotencyKey !== 'string' || !idempotencyKey.trim()) {
      throw new Error('idempotencyKey is required');
    }
    const cleanKey = idempotencyKey.trim();
    const id = newId('idem');

    const inserted = await this.db.queryOne(
      `INSERT INTO idempotency_records (
        id, merchant_id, operation, idempotency_key, request_hash, locked_until
      ) VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(secs => $6))
      ON CONFLICT (merchant_id, operation, idempotency_key) DO NOTHING
      RETURNING *`,
      [id, merchantId, operation, cleanKey, requestHash, lockSeconds],
      client
    );

    if (inserted) {
      return { mode: 'ACQUIRED', recordId: inserted.id };
    }

    const existing = await this.db.queryOne(
      `SELECT *
       FROM idempotency_records
       WHERE merchant_id = $1 AND operation = $2 AND idempotency_key = $3
       FOR UPDATE`,
      [merchantId, operation, cleanKey],
      client
    );

    if (!existing) {
      throw new IdempotencyInFlightError('Idempotency key vanished mid-flight; retry safely');
    }

    if (existing.request_hash !== requestHash) {
      throw new IdempotencyConflictError(
        `Idempotency-Key "${cleanKey}" was already used with a different payload`,
        { merchantId, operation, idempotencyKey: cleanKey }
      );
    }

    if (existing.completed_at !== null && existing.response_body !== null) {
      return {
        mode: 'REPLAY',
        responseStatus: Number(existing.response_status || 200),
        responseBody: existing.response_body,
        paymentOrderId: existing.payment_order_id || null
      };
    }

    const lockExpiry = existing.locked_until ? new Date(existing.locked_until).getTime() : 0;
    if (lockExpiry > Date.now()) {
      throw new IdempotencyInFlightError(
        `Request for Idempotency-Key "${cleanKey}" is currently in progress`
      );
    }

    // Previous worker crashed before completing; safely recover lease
    await this.db.query(
      `UPDATE idempotency_records
       SET locked_until = NOW() + make_interval(secs => $4)
       WHERE id = $1 AND merchant_id = $2 AND operation = $3`,
      [existing.id, merchantId, operation, lockSeconds],
      client
    );

    return { mode: 'ACQUIRED', recordId: existing.id, recoveredStaleLock: true };
  }

  async complete({ merchantId, operation, idempotencyKey, responseStatus, responseBody, paymentOrderId = null }, client) {
    await this.db.query(
      `UPDATE idempotency_records
       SET response_status = $4,
           response_body = $5::jsonb,
           payment_order_id = COALESCE($6, payment_order_id),
           completed_at = NOW(),
           locked_until = NOW()
       WHERE merchant_id = $1 AND operation = $2 AND idempotency_key = $3`,
      [merchantId, operation, idempotencyKey.trim(), responseStatus, JSON.stringify(responseBody), paymentOrderId],
      client
    );
  }
}
