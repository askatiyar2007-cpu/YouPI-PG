import { newId } from './shared.js';

/**
 * Durable PostgreSQL-backed background job & webhook delivery repository.
 * Replaces in-memory timers / EventEmitter fire-and-forget dispatch using
 * `FOR UPDATE SKIP LOCKED` and recoverable worker leases (no Redis required).
 */
export class PgBackgroundJobRepository {
  /**
   * @param {import('../pg-database.js').PgDatabase} pgDb
   */
  constructor(pgDb) {
    this.db = pgDb;
    this.lastReclaimedCount = 0;
    this.lastDeadLetteredExpiredCount = 0;
  }

  async enqueueJob(
    { jobType, dedupKey = null, merchantId = null, paymentOrderId = null, payload = {}, runAt = null, maxAttempts = 8 },
    client = null
  ) {
    const id = newId('job');
    const row = await this.db.queryOne(
      `INSERT INTO background_jobs (
        id, job_type, dedup_key, merchant_id, payment_order_id,
        payload, status, run_at, max_attempts
      ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'PENDING', COALESCE($7, NOW()), $8)
      ON CONFLICT (dedup_key) DO NOTHING
      RETURNING *`,
      [id, jobType, dedupKey, merchantId, paymentOrderId, JSON.stringify(payload || {}), runAt, maxAttempts],
      client
    );
    return row;
  }

  /**
   * Reclaims any expired `LOCKED` job leases from crashed workers, then claims up to `limit`
   * due jobs atomically using PostgreSQL `FOR UPDATE SKIP LOCKED`.
   */
  async claimNextBatch({ workerId, jobTypes = null, limit = 10, leaseSeconds = 30 }) {
    return this.db.withTransaction(async (client) => {
      // Dead-letter expired leases that already exhausted retry budget so crashed jobs cannot loop forever
      const deadLetteredExpired = await this.db.queryAll(
        `UPDATE background_jobs
         SET status = 'DEAD_LETTER',
             locked_by = NULL,
             locked_until = NULL,
             last_error = COALESCE(last_error, 'Previous worker lease expired at max attempts'),
             updated_at = NOW()
         WHERE status = 'LOCKED'
           AND locked_until <= NOW()
           AND attempts >= max_attempts
         RETURNING id`,
        [],
        client
      );
      this.lastDeadLetteredExpiredCount = deadLetteredExpired.length;

      // Recover crashed worker leases without dropping or duplicating remaining retries
      const reclaimedRows = await this.db.queryAll(
        `UPDATE background_jobs
         SET status = 'PENDING',
             locked_by = NULL,
             locked_until = NULL,
             last_error = COALESCE(last_error, 'Previous worker lease expired (crash recovery)'),
             updated_at = NOW()
         WHERE status = 'LOCKED'
           AND locked_until <= NOW()
           AND attempts < max_attempts
         RETURNING id`,
        [],
        client
      );
      this.lastReclaimedCount = reclaimedRows.length;

      const typeFilter = Array.isArray(jobTypes) && jobTypes.length > 0;
      const params = typeFilter ? [limit, workerId, leaseSeconds, jobTypes] : [limit, workerId, leaseSeconds];
      const whereType = typeFilter ? 'AND job_type = ANY($4::text[])' : '';

      const claimed = await this.db.queryAll(
        `WITH candidate AS (
          SELECT id
          FROM background_jobs
          WHERE status = 'PENDING'
            AND run_at <= NOW()
            ${whereType}
          ORDER BY run_at ASC, created_at ASC
          LIMIT $1
          FOR UPDATE SKIP LOCKED
        )
        UPDATE background_jobs bj
        SET status = 'LOCKED',
            locked_by = $2,
            locked_until = NOW() + make_interval(secs => $3),
            attempts = bj.attempts + 1,
            updated_at = NOW()
        FROM candidate
        WHERE bj.id = candidate.id
        RETURNING bj.*`,
        params,
        client
      );

      return claimed;
    }, { idempotent: true });
  }

  async releaseUnstartedJobs(jobIds, workerId, client = null) {
    const cleanIds = Array.isArray(jobIds) ? jobIds.map((id) => String(id || '').trim()).filter(Boolean) : [];
    if (cleanIds.length === 0) return [];
    return this.db.queryAll(
      `UPDATE background_jobs
       SET status = 'PENDING',
           locked_by = NULL,
           locked_until = NULL,
           attempts = GREATEST(0, attempts - 1),
           updated_at = NOW()
       WHERE id = ANY($1::text[])
         AND status = 'LOCKED'
         AND locked_by = $2
       RETURNING id`,
      [cleanIds, workerId],
      client
    );
  }

  async completeJob(jobId, workerId, client = null) {
    return this.db.queryOne(
      `UPDATE background_jobs
       SET status = 'COMPLETED',
           locked_by = NULL,
           locked_until = NULL,
           completed_at = NOW(),
           updated_at = NOW()
       WHERE id = $1 AND (locked_by = $2 OR locked_by IS NULL)
       RETURNING *`,
      [jobId, workerId],
      client
    );
  }

  async failOrDeadLetterJob(
    jobId,
    workerId,
    errorMessage,
    { baseBackoffSeconds = 5, permanent = false } = {},
    client = null
  ) {
    const row = await this.db.queryOne(
      `SELECT id, attempts, max_attempts FROM background_jobs WHERE id = $1`,
      [jobId],
      client
    );
    if (!row) return null;

    const exhausted = Boolean(permanent) || Number(row.attempts) >= Number(row.max_attempts);
    const rawBackoff = Math.min(3600, baseBackoffSeconds * 2 ** Math.max(0, Number(row.attempts) - 1));
    const jitterMultiplier = 0.8 + Math.random() * 0.4;
    const delaySecs = Math.max(1, Math.round(rawBackoff * jitterMultiplier));

    return this.db.queryOne(
      `UPDATE background_jobs
       SET status = $2,
           locked_by = NULL,
           locked_until = NULL,
           last_error = $3,
           run_at = CASE WHEN $2 = 'PENDING' THEN NOW() + make_interval(secs => $4) ELSE run_at END,
           updated_at = NOW()
       WHERE id = $1 AND (locked_by = $5 OR locked_by IS NULL)
       RETURNING *`,
      [jobId, exhausted ? 'DEAD_LETTER' : 'PENDING', String(errorMessage || 'Unknown error'), delaySecs, workerId],
      client
    );
  }

  async listJobs({ merchantId = null, status = null, paymentOrderId = null, limit = 50 } = {}, client = null) {
    const conditions = [];
    const params = [];
    if (merchantId) {
      params.push(merchantId);
      conditions.push(`merchant_id = $${params.length}`);
    }
    if (status) {
      params.push(status);
      conditions.push(`status = $${params.length}`);
    }
    if (paymentOrderId) {
      params.push(paymentOrderId);
      conditions.push(`payment_order_id = $${params.length}`);
    }
    params.push(limit);
    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    return this.db.queryAll(
      `SELECT * FROM background_jobs ${whereClause} ORDER BY created_at DESC LIMIT $${params.length}`,
      params,
      client,
      { readOnly: true }
    );
  }

  async createOrGetWebhookEvent({ merchantId, paymentOrderId, eventType, deliveryKey, payload }, client = null) {
    const inserted = await this.db.queryOne(
      `INSERT INTO webhook_events (
        id, merchant_id, payment_order_id, event_type, delivery_key, payload, status
      ) VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'PENDING')
      ON CONFLICT (delivery_key) DO NOTHING
      RETURNING *`,
      [newId('whk'), merchantId, paymentOrderId, eventType, deliveryKey, JSON.stringify(payload || {})],
      client
    );
    if (inserted) return inserted;

    return this.db.queryOne(
      `SELECT * FROM webhook_events WHERE delivery_key = $1`,
      [deliveryKey],
      client
    );
  }

  async markWebhookDelivered(webhookEventId, httpStatus, client = null) {
    return this.db.queryOne(
      `UPDATE webhook_events
       SET status = 'DELIVERED',
           attempts = attempts + 1,
           last_http_status = $2,
           delivered_at = NOW(),
           updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [webhookEventId, httpStatus ?? 200],
      client
    );
  }

  async markWebhookFailed(
    webhookEventId,
    { httpStatus = null, errorMessage, deadLetter = false, attempt = 1, baseBackoffSeconds = 5 },
    client = null
  ) {
    const rawBackoff = Math.min(3600, baseBackoffSeconds * 2 ** Math.max(0, Number(attempt) - 1));
    const jitterSecs = Math.max(1, Math.round(rawBackoff * (0.8 + Math.random() * 0.4)));
    return this.db.queryOne(
      `UPDATE webhook_events
       SET status = $2,
           attempts = attempts + 1,
           last_http_status = $3,
           last_error = $4,
           next_attempt_at = NOW() + make_interval(secs => $5),
           updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [webhookEventId, deadLetter ? 'DEAD_LETTER' : 'FAILED', httpStatus, String(errorMessage || 'Delivery failed'), jitterSecs],
      client
    );
  }

  /**
   * Returns aggregate non-sensitive queue depth & webhook retry/dead-letter telemetry.
   */
  async getQueueMetrics(client = null) {
    const jobCounts = await this.db.queryOne(
      `SELECT
         COUNT(*) FILTER (WHERE status = 'PENDING')::int AS pending_jobs,
         COUNT(*) FILTER (WHERE status = 'LOCKED')::int AS locked_jobs,
         COUNT(*) FILTER (WHERE status = 'LOCKED' AND locked_until <= NOW())::int AS expired_leases,
         COUNT(*) FILTER (WHERE status = 'DEAD_LETTER')::int AS dead_letter_jobs
       FROM background_jobs`,
      [],
      client,
      { readOnly: true }
    );

    const whCounts = await this.db.queryOne(
      `SELECT
         COUNT(*) FILTER (WHERE status = 'PENDING')::int AS pending_webhooks,
         COUNT(*) FILTER (WHERE status = 'FAILED')::int AS retry_webhooks,
         COUNT(*) FILTER (WHERE status = 'DEAD_LETTER')::int AS dead_letter_webhooks,
         COUNT(*) FILTER (WHERE status = 'DELIVERED')::int AS delivered_webhooks
       FROM webhook_events`,
      [],
      client,
      { readOnly: true }
    );

    return {
      pendingJobs: Number(jobCounts?.pending_jobs ?? 0),
      lockedJobs: Number(jobCounts?.locked_jobs ?? 0),
      expiredLeases: Number(jobCounts?.expired_leases ?? 0),
      deadLetterJobs: Number(jobCounts?.dead_letter_jobs ?? 0),
      pendingWebhooks: Number(whCounts?.pending_webhooks ?? 0),
      retryWebhooks: Number(whCounts?.retry_webhooks ?? 0),
      deadLetterWebhooks: Number(whCounts?.dead_letter_webhooks ?? 0),
      deliveredWebhooks: Number(whCounts?.delivered_webhooks ?? 0)
    };
  }
}
