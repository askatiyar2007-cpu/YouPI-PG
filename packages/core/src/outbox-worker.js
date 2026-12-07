import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import {
  generateHmac,
  validateOutboundWebhookUrl,
  isPrivateNetworkAddress,
  privateWebhooksAllowed
} from '@youpi/common';
import {
  PgBackgroundJobRepository,
  PgMerchantRepository,
  PgPaymentOrderRepository
} from '@youpi/db/pg';

const DEFAULT_MAX_WEBHOOK_RESPONSE_BYTES = 64 * 1024;
const DEFAULT_CONNECT_TIMEOUT_MS = 3000;

export class SsrfBlockedError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SsrfBlockedError';
    this.code = 'SSRF_BLOCKED_WEBHOOK_URL';
    this.isPermanentSsrf = true;
  }
}

/**
 * Durable PostgreSQL Transactional Outbox & Lease-Based Background Worker (No Redis).
 *
 * Processes:
 * - `WEBHOOK_STATUS_DISPATCH`: HMAC-SHA256 signed webhook delivery with unique delivery key,
 *   exponential backoff retry, and dead-letter persistence.
 * - Periodic timeout sweeps (`sweepExpiredOrders`): transitions unsubmitted expired orders to
 *   `EXPIRED`, and timed-out `PROCESSING` orders to `PENDING_VERIFICATION` while preserving
 *   `reservation_held = true`.
 */
export class DurableOutboxWorker {
  /**
   * @param {import('@youpi/db').PgDatabase} pgDb
   * @param {{
   *   workerId?: string,
   *   jobRepo?: PgBackgroundJobRepository,
   *   merchantRepo?: PgMerchantRepository,
   *   orderRepo?: PgPaymentOrderRepository,
   *   httpDeliver?: (url: string, req: { headers: Record<string,string>, body: string, timeoutMs: number }) => Promise<{ status: number, ok: boolean, body?: string }>,
   *   leaseSeconds?: number,
   *   batchSize?: number,
   *   pollIntervalMs?: number,
   *   webhookTimeoutMs?: number
   * }} [options]
   */
  constructor(pgDb, options = {}) {
    const isServerless = Boolean(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME);
    this.db = pgDb;
    this.workerId = options.workerId || `worker-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
    this.jobRepo = options.jobRepo || new PgBackgroundJobRepository(pgDb);
    this.merchantRepo = options.merchantRepo || new PgMerchantRepository(pgDb);
    this.orderRepo = options.orderRepo || new PgPaymentOrderRepository(pgDb);
    this.leaseSeconds = Number(options.leaseSeconds ?? process.env.OUTBOX_LEASE_SECONDS ?? (isServerless ? 75 : 30));
    this.batchSize = Number(options.batchSize ?? process.env.OUTBOX_BATCH_SIZE ?? (isServerless ? 10 : 20));
    this.timeBudgetMs = Number(options.timeBudgetMs ?? process.env.OUTBOX_TIME_BUDGET_MS ?? (isServerless ? 25000 : 0));
    this.pollIntervalMs = Number(options.pollIntervalMs ?? process.env.OUTBOX_WORKER_POLL_MS ?? 1000);
    this.webhookTimeoutMs = Number(options.webhookTimeoutMs ?? 5000);
    this.httpDeliver = options.httpDeliver || defaultWebhookHttpDeliver;
    this.dnsLookup = options.dnsLookup || null;
    this.gmailObserverService = options.gmailObserverService || null;
    this._usedDefaultHttpDeliver = !options.httpDeliver;
    this._timer = null;
    this._running = false;
    this._activeRunPromise = null;
    this.metrics = {
      runsTotal: 0,
      reclaimedLeasesTotal: 0,
      deadLetteredExpiredTotal: 0,
      releasedUnstartedTotal: 0,
      webhookRetriesTotal: 0,
      webhookDeadLettersTotal: 0,
      webhookDeliveredTotal: 0,
      workerTickErrorsTotal: 0,
      lastTickErrorAt: null,
      lastSuccessfulTickAt: null
    };
  }

  /**
   * Executes one full crash-recoverable drain tick (suitable for cron invocation and tests).
   */
  async runOnce({ sweepTimeouts = true, maxJobs = null, timeBudgetMs = null, skipGmailPoll = false } = {}) {
    const effectiveLimit = Math.max(1, Math.min(50, Number(maxJobs ?? this.batchSize ?? 10)));
    const effectiveBudgetMs = Math.max(0, Number(timeBudgetMs ?? this.timeBudgetMs ?? 0));
    const deadlineMs = effectiveBudgetMs > 0 ? Date.now() + effectiveBudgetMs : null;

    const summary = {
      workerId: this.workerId,
      claimed: 0,
      completed: 0,
      failed: 0,
      deadLettered: 0,
      reclaimedLeases: 0,
      deadLetteredExpired: 0,
      releasedUnstarted: 0,
      timedOutBudget: false,
      sweptExpiredCount: 0
    };
    this.metrics.runsTotal += 1;

    if (sweepTimeouts) {
      const swept = await this.db.withTransaction(
        (client) => this.orderRepo.sweepExpiredOrders({ limit: 100 }, client),
        { idempotent: true }
      );
      summary.sweptExpiredCount = swept.length;
    }

    const jobs = await this.jobRepo.claimNextBatch({
      workerId: this.workerId,
      limit: effectiveLimit,
      leaseSeconds: this.leaseSeconds
    });

    summary.reclaimedLeases = Number(this.jobRepo.lastReclaimedCount || 0);
    summary.deadLetteredExpired = Number(this.jobRepo.lastDeadLetteredExpiredCount || 0);
    this.metrics.reclaimedLeasesTotal += summary.reclaimedLeases;
    this.metrics.deadLetteredExpiredTotal += summary.deadLetteredExpired;
    summary.claimed = jobs.length;

    for (let idx = 0; idx < jobs.length; idx += 1) {
      if (deadlineMs && Date.now() >= deadlineMs) {
        const remainingIds = jobs.slice(idx).map((j) => j.id);
        if (remainingIds.length > 0 && typeof this.jobRepo.releaseUnstartedJobs === 'function') {
          await this.jobRepo.releaseUnstartedJobs(remainingIds, this.workerId);
        }
        summary.releasedUnstarted = remainingIds.length;
        summary.timedOutBudget = true;
        this.metrics.releasedUnstartedTotal += remainingIds.length;
        break;
      }

      const job = jobs[idx];
      try {
        await this._executeJob(job);
        await this.jobRepo.completeJob(job.id, this.workerId);
        summary.completed += 1;
        this.metrics.webhookDeliveredTotal += 1;
      } catch (err) {
        const isPermanent = Boolean(err?.isPermanentSsrf || /^SSRF_BLOCKED_/i.test(String(err?.message || '')));
        const updatedJob = await this.jobRepo.failOrDeadLetterJob(
          job.id,
          this.workerId,
          err?.message || 'Job failed',
          { permanent: isPermanent }
        );
        summary.failed += 1;
        if (updatedJob?.status === 'DEAD_LETTER') {
          summary.deadLettered += 1;
          this.metrics.webhookDeadLettersTotal += 1;
        } else {
          this.metrics.webhookRetriesTotal += 1;
        }
      }
    }

    if (
      !skipGmailPoll &&
      this.gmailObserverService &&
      String(process.env.GMAIL_OBSERVER_POLL_ENABLED || '').trim().toLowerCase() === 'true' &&
      (!deadlineMs || Date.now() < deadlineMs - 2000)
    ) {
      try {
        const gmailBudgetMs = deadlineMs ? Math.max(1000, deadlineMs - Date.now()) : 0;
        summary.gmailPoll = await this.gmailObserverService.pollAllActive({
          staleAfterSeconds: 45,
          limit: 20,
          timeBudgetMs: gmailBudgetMs
        });
      } catch (err) {
        summary.gmailPollError = err?.message || 'Gmail observer poll failed';
      }
    }

    this.metrics.lastSuccessfulTickAt = new Date().toISOString();
    return summary;
  }

  getMetrics() {
    return {
      workerId: this.workerId,
      running: this._running,
      loopActive: Boolean(this._timer),
      ...this.metrics
    };
  }

  async _executeJob(job) {
    if (job.job_type === 'WEBHOOK_STATUS_DISPATCH') {
      return this._processWebhookDispatchJob(job);
    }
    throw new Error(`Unknown background job type: ${job.job_type}`);
  }

  async _processWebhookDispatchJob(job) {
    const payload = job.payload || {};
    const merchantId = job.merchant_id || payload.merchantId;
    const target = await this.merchantRepo.getWebhookSigningTarget(merchantId);

    // Merchant has no webhook_url configured — mark completed cleanly without retry loop
    if (!target || !target.webhookUrl) {
      return { skipped: 'NO_WEBHOOK_URL' };
    }

    const urlCheck = validateOutboundWebhookUrl(target.webhookUrl);
    if (!urlCheck.valid) {
      await this._recordSsrfBlocked({
        job,
        merchantId,
        payload,
        host: null,
        reason: 'SSRF_BLOCKED_INVALID_URL'
      });
      throw new SsrfBlockedError(`SSRF_BLOCKED_WEBHOOK_URL: ${urlCheck.error}`);
    }

    // Resolve and validate DNS once so outbound HTTP connects strictly to the verified pinned IP (zero DNS TOCTOU).
    const usingDefaultDeliver = this.httpDeliver === defaultWebhookHttpDeliver;
    let pinnedTarget = null;
    if (usingDefaultDeliver || typeof this.dnsLookup === 'function') {
      try {
        pinnedTarget = await assertPublicWebhookDestination(urlCheck.url, this.dnsLookup || dns.promises.lookup);
      } catch (ssrfErr) {
        await this._recordSsrfBlocked({
          job,
          merchantId,
          payload,
          host: urlCheck.url.hostname,
          reason: 'SSRF_BLOCKED_DNS_RESOLUTION'
        });
        throw ssrfErr;
      }
    }

    const orderView = await this.orderRepo.findOrderWithAttempts(job.payment_order_id, { merchantId });
    const status = payload.newStatus || orderView?.order?.status;
    const settlementState =
      status === 'RECONCILED'
        ? 'RECONCILED'
        : status === 'REFUND_PENDING'
          ? 'REFUND_PENDING'
          : status === 'REFUNDED'
            ? 'REFUNDED'
            : 'NOT_RECONCILED';

    const settledAttempt = (orderView?.attempts || []).find(
      (a) => a.utr && ['RECONCILED', 'OBSERVED_SUCCESS', 'MANUAL_REVIEW', 'REFUND_PENDING', 'REFUNDED'].includes(a.status)
    );
    const resolvedAttemptId =
      payload.attemptId || settledAttempt?.id || orderView?.activeAttempt?.id || orderView?.order?.activeAttemptId || null;
    const hasAttributionUtr = ['PROCESSING', 'OBSERVED_SUCCESS', 'PENDING_VERIFICATION', 'MANUAL_REVIEW', 'RECONCILED', 'REFUND_PENDING', 'REFUNDED'].includes(status);
    const resolvedUtr = hasAttributionUtr
      ? (payload.utr || settledAttempt?.utr || orderView?.activeAttempt?.utr || null)
      : null;

    const deliveryKey = job.dedup_key || `whk:${job.id}`;
    const eventId = job.id ? `evt_${String(job.id).replace(/^job_/, '')}` : deliveryKey;
    const eventBody = {
      eventId,
      deliveryId: deliveryKey,
      event: `PAYMENT.${status}`,
      eventVersion: '2.0',
      merchantId,
      paymentOrderId: job.payment_order_id,
      attemptId: resolvedAttemptId,
      merchantOrderId: payload.merchantOrderId || orderView?.order?.merchantOrderId,
      amount: orderView?.order?.amount || null,
      amountPaise: String(payload.amountPaise || orderView?.order?.amountPaise || '0'),
      currency: orderView?.order?.currency || 'INR',
      status,
      settlementState,
      reservationHeld:
        payload.reservationHeld !== undefined
          ? Boolean(payload.reservationHeld)
          : (orderView?.order?.reservationHeld ?? false),
      utr: resolvedUtr,
      settledAt: status === 'RECONCILED' ? (orderView?.order?.reconciledAt || null) : null,
      emittedAt: new Date().toISOString()
    };

    const webhookRow = await this.jobRepo.createOrGetWebhookEvent({
      merchantId,
      paymentOrderId: job.payment_order_id,
      eventType: eventBody.event,
      deliveryKey,
      payload: eventBody
    });

    if (webhookRow?.status === 'DELIVERED') {
      return { alreadyDelivered: true, deliveryKey };
    }

    const bodyJson = JSON.stringify(eventBody);
    const timestamp = String(Math.floor(Date.now() / 1000));
    const v2Signature = generateHmac(`${timestamp}.${bodyJson}`, target.webhookSecret);

    let result;
    try {
      result = await this.httpDeliver(target.webhookUrl, {
        headers: {
          'Content-Type': 'application/json',
          'X-YouPI-Signature': `t=${timestamp},v2=${v2Signature}`,
          'X-YouPI-Delivery': deliveryKey,
          'X-YouPI-Timestamp': timestamp,
          'X-YouPI-Merchant-Id': merchantId
        },
        body: bodyJson,
        timeoutMs: this.webhookTimeoutMs,
        pinnedTarget,
        dnsLookup: this.dnsLookup || dns.promises.lookup
      });
    } catch (networkErr) {
      const isPermanent = Boolean(
        networkErr?.isPermanentSsrf || /^SSRF_BLOCKED_/i.test(String(networkErr?.message || ''))
      );
      if (isPermanent) {
        await this._recordSsrfAudit({
          merchantId,
          paymentOrderId: job.payment_order_id,
          host: urlCheck.url.hostname,
          reason: 'SSRF_BLOCKED_REDIRECT_OR_TRANSPORT'
        });
      }
      await this.jobRepo.markWebhookFailed(webhookRow.id, {
        errorMessage: isPermanent
          ? 'SSRF_BLOCKED_WEBHOOK_URL: Blocked non-public destination'
          : (networkErr?.message || 'Webhook network error'),
        deadLetter: isPermanent || Number(job.attempts) >= Number(job.max_attempts),
        attempt: Number(job.attempts || 1)
      });
      throw networkErr;
    }

    if (!result || !result.ok) {
      const statusErr = new Error(`Webhook receiver returned HTTP ${result?.status ?? 'UNKNOWN'}`);
      await this.jobRepo.markWebhookFailed(webhookRow.id, {
        httpStatus: result?.status ?? null,
        errorMessage: statusErr.message,
        deadLetter: Number(job.attempts) >= Number(job.max_attempts),
        attempt: Number(job.attempts || 1)
      });
      throw statusErr;
    }

    await this.jobRepo.markWebhookDelivered(webhookRow.id, result.status);
    return { delivered: true, httpStatus: result.status, deliveryKey };
  }

  async _recordSsrfBlocked({ job, merchantId, payload = {}, host = null, reason = 'SSRF_BLOCKED' }) {
    try {
      const deliveryKey = job?.dedup_key || `whk:${job?.id || crypto.randomUUID()}`;
      const status = payload.newStatus || 'UNKNOWN';
      const eventBody = {
        deliveryId: deliveryKey,
        event: `PAYMENT.${status}`,
        status,
        paymentOrderId: job?.payment_order_id || null,
        merchantOrderId: payload.merchantOrderId || null,
        amountPaise: String(payload.amountPaise || '0'),
        blockedReason: reason,
        emittedAt: new Date().toISOString()
      };
      if (
        typeof this.jobRepo?.createOrGetWebhookEvent === 'function' &&
        typeof this.jobRepo?.markWebhookFailed === 'function'
      ) {
        const webhookRow = await this.jobRepo.createOrGetWebhookEvent({
          merchantId,
          paymentOrderId: job?.payment_order_id || null,
          eventType: eventBody.event,
          deliveryKey,
          payload: eventBody
        });
        if (webhookRow?.id) {
          await this.jobRepo.markWebhookFailed(webhookRow.id, {
            errorMessage: `SSRF_BLOCKED_WEBHOOK_URL (${reason})`,
            deadLetter: true,
            attempt: Number(job?.attempts || 1)
          });
        }
      }
    } catch {
      // Best-effort webhook DEAD_LETTER persistence; never mask SsrfBlockedError propagation
    }
    await this._recordSsrfAudit({
      merchantId,
      paymentOrderId: job?.payment_order_id || null,
      host,
      reason
    });
  }

  async _recordSsrfAudit({ merchantId, paymentOrderId, host, reason }) {
    try {
      await this.db.query(
        `INSERT INTO audit_logs (id, merchant_id, actor_type, actor_id, action, entity_type, entity_id, details)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb)`,
        [
          `aud_${crypto.randomUUID().replace(/-/g, '')}`,
          merchantId || null,
          'SYSTEM',
          this.workerId,
          'WEBHOOK_SSRF_BLOCKED',
          'payment_order',
          paymentOrderId || null,
          JSON.stringify({ host: host || null, reason })
        ]
      );
    } catch {
      // Best-effort audit persistence; never mask SsrfBlockedError propagation
    }
  }

  startLoop() {
    if (this._timer) return;
    const tick = async () => {
      if (this._running) return;
      this._running = true;
      const runPromise = this.runOnce();
      this._activeRunPromise = runPromise;
      try {
        await runPromise;
      } catch (err) {
        this.metrics.workerTickErrorsTotal += 1;
        this.metrics.lastTickErrorAt = new Date().toISOString();
        const safeMsg = String(err?.message || err).replace(/postgres(ql)?:\/\/[^@\s]+@/gi, 'postgres://[REDACTED]@');
        console.error('[youpi-pg/outbox-worker] Tick error:', safeMsg);
      } finally {
        this._activeRunPromise = null;
        this._running = false;
      }
    };
    this._timer = setInterval(tick, this.pollIntervalMs);
    if (typeof this._timer.unref === 'function') {
      this._timer.unref();
    }
  }

  stopLoop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }

  async stopAndDrain({ timeoutMs = 8000 } = {}) {
    this.stopLoop();
    const pending = this._activeRunPromise;
    if (!pending) return;
    const boundedMs = Math.max(50, Number(timeoutMs || 8000));
    let timer;
    await Promise.race([
      pending.catch(() => {}),
      new Promise((resolve) => {
        timer = setTimeout(resolve, boundedMs);
        if (typeof timer.unref === 'function') timer.unref();
      })
    ]);
    if (timer) clearTimeout(timer);
  }
}

export async function assertPublicWebhookDestination(parsedUrl, lookupFn = dns.promises.lookup) {
  const allowPrivate = privateWebhooksAllowed();
  const hostname = (parsedUrl.hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!allowPrivate && isPrivateNetworkAddress(hostname)) {
    throw new SsrfBlockedError('SSRF_BLOCKED_WEBHOOK_URL: Target resolves to a loopback or private address');
  }
  const literalFamily = net.isIP(hostname);
  if (literalFamily) {
    return { address: hostname, family: literalFamily };
  }
  if (allowPrivate && lookupFn === dns.promises.lookup) {
    // Allow synthetic/private test domains when operator explicitly enabled YOUPI_ALLOW_PRIVATE_WEBHOOKS=true
    try {
      const records = await lookupFn(hostname, { all: true });
      const first = (Array.isArray(records) ? records : [records]).find((r) => r && net.isIP(r.address));
      if (first) return { address: first.address, family: first.family || net.isIP(first.address) };
    } catch {}
    return null;
  }
  const records = await lookupFn(hostname, { all: true });
  const list = Array.isArray(records) ? records : [records];
  const validRecords = list.filter((rec) => rec && typeof rec.address === 'string' && net.isIP(rec.address));
  if (validRecords.length === 0) {
    throw new SsrfBlockedError(`SSRF_BLOCKED_WEBHOOK_URL: Hostname "${hostname}" did not resolve to any valid IP`);
  }
  for (const rec of validRecords) {
    if (!allowPrivate && isPrivateNetworkAddress(rec.address)) {
      throw new SsrfBlockedError(`SSRF_BLOCKED_WEBHOOK_URL: Hostname resolved to private/loopback IP (${rec.address})`);
    }
  }
  const first = validRecords[0];
  return {
    address: first.address,
    family: first.family || net.isIP(first.address)
  };
}

function validateRedirectTarget(locationHeader, sourceUrl) {
  if (!locationHeader) return { ssrfBlocked: false };
  let resolved;
  try {
    resolved = new URL(locationHeader, sourceUrl);
  } catch {
    return { ssrfBlocked: true, reason: 'SSRF_BLOCKED_WEBHOOK_URL: Redirect Location is not a valid URL' };
  }
  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
    return {
      ssrfBlocked: true,
      reason: `SSRF_BLOCKED_WEBHOOK_URL: Redirect to unsupported scheme ${resolved.protocol}`
    };
  }
  if (resolved.origin !== sourceUrl.origin) {
    return {
      ssrfBlocked: true,
      reason: `SSRF_BLOCKED_WEBHOOK_URL: Cross-origin redirect blocked (${resolved.origin})`
    };
  }
  const check = validateOutboundWebhookUrl(resolved.toString());
  if (!check.valid) {
    return { ssrfBlocked: true, reason: `SSRF_BLOCKED_WEBHOOK_URL: Redirect target blocked (${check.error})` };
  }
  return { ssrfBlocked: false };
}

export async function defaultWebhookHttpDeliver(
  url,
  {
    headers = {},
    body = '',
    timeoutMs = 5000,
    connectTimeoutMs = DEFAULT_CONNECT_TIMEOUT_MS,
    maxResponseBytes = DEFAULT_MAX_WEBHOOK_RESPONSE_BYTES,
    pinnedTarget = null,
    dnsLookup = dns.promises.lookup,
    transport = null
  } = {}
) {
  const check = validateOutboundWebhookUrl(url);
  if (!check.valid) {
    throw new SsrfBlockedError(`SSRF_BLOCKED_WEBHOOK_URL: ${check.error}`);
  }
  const parsedUrl = check.url;
  const resolvedPin = pinnedTarget || (await assertPublicWebhookDestination(parsedUrl, dnsLookup));
  if (!resolvedPin && !privateWebhooksAllowed()) {
    throw new SsrfBlockedError('SSRF_BLOCKED_WEBHOOK_URL: Could not verify public IP resolution');
  }
  const isHttps = parsedUrl.protocol === 'https:';
  const reqTransport = transport || (isHttps ? https : http);

  const pinnedLookup = resolvedPin
    ? (_host, opts, cb) => {
        const callback = typeof opts === 'function' ? opts : cb;
        const entry = {
          address: resolvedPin.address,
          family: resolvedPin.family || net.isIP(resolvedPin.address) || 4
        };
        if (opts && typeof opts === 'object' && opts.all) {
          return callback(null, [entry]);
        }
        return callback(null, entry.address, entry.family);
      }
    : undefined;

  return new Promise((resolve, reject) => {
    let settled = false;
    let connectTimer = null;
    let totalTimer = null;
    let currentSocket = null;

    const finishError = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(connectTimer);
      clearTimeout(totalTimer);
      reject(err);
    };

    const finishOk = (outcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(connectTimer);
      clearTimeout(totalTimer);
      resolve(outcome);
    };

    const payloadBytes = Buffer.byteLength(String(body || ''), 'utf8');
    const requestHeaders = {
      ...headers,
      'Content-Length': String(payloadBytes)
    };

    const normalizedHost = parsedUrl.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');
    const req = reqTransport.request(
      {
        protocol: parsedUrl.protocol,
        hostname: normalizedHost,
        port: parsedUrl.port ? Number(parsedUrl.port) : isHttps ? 443 : 80,
        path: `${parsedUrl.pathname || '/'}${parsedUrl.search || ''}`,
        method: 'POST',
        headers: requestHeaders,
        // Disable agent keep-alive socket pooling so every delivery connects freshly to the pinned DNS target
        agent: false,
        lookup: pinnedLookup,
        ...(isHttps
          ? {
              ...(net.isIP(normalizedHost) ? {} : { servername: normalizedHost }),
              rejectUnauthorized: true
            }
          : {})
      },
      (res) => {
        const status = Number(res.statusCode || 0);
        if (status >= 300 && status < 400) {
          const redir = validateRedirectTarget(res.headers?.location, parsedUrl);
          res.destroy();
          if (redir.ssrfBlocked) {
            return finishError(new SsrfBlockedError(redir.reason));
          }
          return finishOk({ status, ok: false });
        }

        let receivedBytes = 0;
        const chunks = [];
        res.on('data', (chunk) => {
          receivedBytes += chunk.length;
          if (receivedBytes > maxResponseBytes) {
            res.destroy();
            req.destroy();
            finishError(new Error(`WEBHOOK_RESPONSE_TOO_LARGE: Response exceeded ${maxResponseBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          finishOk({
            status,
            ok: status >= 200 && status < 300,
            body: Buffer.concat(chunks).toString('utf8')
          });
        });
        res.on('error', (err) => finishError(err));
      }
    );

    totalTimer = setTimeout(() => {
      const err = new Error(`WEBHOOK_REQUEST_TIMEOUT: Exceeded ${timeoutMs}ms`);
      req.destroy(err);
      finishError(err);
    }, Math.max(50, Number(timeoutMs || 5000)));

    req.on('socket', (socket) => {
      currentSocket = socket;
      if (socket && !socket.connecting) return;
      connectTimer = setTimeout(() => {
        const err = new Error(`WEBHOOK_CONNECT_TIMEOUT: Connection exceeded ${connectTimeoutMs}ms`);
        req.destroy(err);
        finishError(err);
      }, Math.max(25, Math.min(Number(connectTimeoutMs || DEFAULT_CONNECT_TIMEOUT_MS), Number(timeoutMs || 5000))));
      if (isHttps) {
        socket?.once?.('secureConnect', () => clearTimeout(connectTimer));
      } else {
        socket?.once?.('connect', () => clearTimeout(connectTimer));
      }
    });

    req.on('error', (err) => {
      if (settled) return;
      clearTimeout(connectTimer);
      clearTimeout(totalTimer);
      if (currentSocket && !currentSocket.destroyed) {
        currentSocket.destroy();
      }
      finishError(err);
    });

    if (payloadBytes > 0) {
      req.write(body);
    }
    req.end();
  });
}
