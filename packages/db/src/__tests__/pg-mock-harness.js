import crypto from 'node:crypto';
import { CANONICAL_PAYMENT_STATES, RECONCILIATION_SOURCE_TYPES } from '@youpi/common';

const ALLOWED_STATES_SET = new Set(CANONICAL_PAYMENT_STATES);
const ALLOWED_RECONCILIATION_SOURCE_TYPES = new Set(RECONCILIATION_SOURCE_TYPES);

/**
 * Deterministic in-memory PostgreSQL test harness used ONLY for offline unit/API/benchmark tests
 * when a live PostgreSQL 17 instance (`DATABASE_URL` / `TEST_DATABASE_URL`) is unavailable locally.
 *
 * Explicitly simulates:
 * - ACID transaction snapshots & ROLLBACK on exception
 * - Parameter count binding checks ($1..$n === params.length)
 * - Row-level async write serialization (`FOR UPDATE`) and `FOR UPDATE SKIP LOCKED`
 * - Unique indexes: merchants, credentials(key_id), receiving_accounts(merchant_id, vpa),
 *   payment_orders(merchant_id, merchant_order_id), payment_attempts(upi_tr_ref),
 *   payment_attempts(payment_order_id open attempt), idempotency_records(merchant_id, operation, key),
 *   utr_references(receiving_account_id, utr_normalized), transaction_observations(fingerprint/external_event_id),
 *   background_jobs(dedup_key), webhook_events(delivery_key)
 * - Outbox trigger simulation on payment_orders insert / status update
 *
 * NOTE: Live PostgreSQL 17 query planning, MVCC visibility, WAL durability, and network I/O
 * must still be verified against real Postgres via `pg-live-concurrency.integration.test.js`.
 */
export class InMemoryPostgresPool {
  constructor() {
    this.totalCount = 1;
    this.idleCount = 1;
    this.waitingCount = 0;
    this._txQueue = Promise.resolve();
    this._inActiveTx = false;
    this.state = createEmptyState();
    this.executedQueries = [];
  }

  on() {}

  async connect() {
    return new InMemoryPoolClient(this);
  }

  async query(sql, params = []) {
    return this._execute(sql, params, null);
  }

  async end() {}

  async _execute(sql, params = [], txState = null) {
    const cleanSql = String(sql).replace(/\s+/g, ' ').trim();
    const maxParam = findMaxParamIndex(cleanSql);
    if (maxParam > params.length) {
      throw new Error(`SQL parameter mismatch: references $${maxParam} but received ${params.length} params`);
    }
    this.executedQueries.push({ sql: cleanSql, paramCount: params.length });

    const db = txState || this.state;

    // Ping / health
    if (cleanSql.startsWith('SELECT NOW() AS server_time')) {
      return {
        rows: [{
          server_time: new Date(),
          server_version: 'InMemoryPostgresEmulator (offline harness — set DATABASE_URL for live PostgreSQL 17)',
          database_name: 'youpi_offline_emulator'
        }]
      };
    }

    // Schema migrations status check
    if (cleanSql.includes("to_regclass('schema_migrations')") || cleanSql.includes("to_regclass('public.schema_migrations')")) {
      return { rows: [{ table_name: 'schema_migrations' }] };
    }
    if (cleanSql.startsWith('SELECT version, name, checksum FROM schema_migrations')) {
      return { rows: [...db.schema_migrations] };
    }
    if (cleanSql.startsWith('SELECT version, checksum, applied_at FROM schema_migrations')) {
      return { rows: [...db.schema_migrations] };
    }

    // MERCHANTS
    if (cleanSql.startsWith('INSERT INTO merchants')) {
      const [id, name, email, status, webhook_url, webhook_secret_encrypted, fee_mode, default_expiry_seconds, metadataJson] = params;
      if (db.merchants.has(id)) throw pgUniqueError('merchants_pkey');
      const now = new Date();
      const row = {
        id,
        name,
        email,
        status,
        webhook_url,
        webhook_secret_encrypted,
        fee_mode,
        default_expiry_seconds,
        metadata: JSON.parse(metadataJson),
        created_at: now,
        updated_at: now
      };
      db.merchants.set(id, row);
      return { rows: [{ ...clone(row), has_webhook_secret: Boolean(webhook_secret_encrypted) }] };
    }

    if (cleanSql.startsWith('SELECT id, name, email, status, webhook_url') && cleanSql.includes('FROM merchants WHERE id = $1')) {
      const m = db.merchants.get(params[0]);
      return { rows: m ? [{ ...clone(m), has_webhook_secret: Boolean(m.webhook_secret_encrypted) }] : [] };
    }

    if (cleanSql.startsWith('SELECT id, name, email, status, webhook_url') && cleanSql.includes('FROM merchants WHERE status = $1')) {
      const [statusFilter, limit, offset] = params;
      const rows = [...db.merchants.values()]
        .filter((m) => m.status === statusFilter)
        .sort((a, b) => b.created_at - a.created_at)
        .slice(Number(offset || 0), Number(offset || 0) + Number(limit || 50))
        .map((m) => ({ ...clone(m), has_webhook_secret: Boolean(m.webhook_secret_encrypted) }));
      return { rows };
    }

    if (cleanSql.startsWith('SELECT id, name, email, status, webhook_url') && cleanSql.includes('FROM merchants ORDER BY')) {
      const [limit, offset] = params;
      const rows = [...db.merchants.values()]
        .sort((a, b) => b.created_at - a.created_at)
        .slice(Number(offset || 0), Number(offset || 0) + Number(limit || 50))
        .map((m) => ({ ...clone(m), has_webhook_secret: Boolean(m.webhook_secret_encrypted) }));
      return { rows };
    }

    if (cleanSql.startsWith('SELECT id, status FROM merchants WHERE id = $1')) {
      const m = db.merchants.get(params[0]);
      return { rows: m ? [{ id: m.id, status: m.status }] : [] };
    }

    if (cleanSql.startsWith('SELECT id FROM merchants WHERE id = $1')) {
      const m = db.merchants.get(params[0]);
      return { rows: m ? [{ id: m.id }] : [] };
    }

    if (cleanSql.startsWith('SELECT id, webhook_url, webhook_secret_encrypted, status FROM merchants WHERE id = $1')) {
      const m = db.merchants.get(params[0]);
      return { rows: m ? [clone(m)] : [] };
    }

    if (cleanSql.startsWith('SELECT id, webhook_secret_encrypted FROM merchants WHERE id = $1')) {
      const m = db.merchants.get(params[0]);
      return { rows: m ? [clone(m)] : [] };
    }

    if (cleanSql.startsWith('UPDATE merchants SET name = $2')) {
      const [id, name, email, status, webhook_url, fee_mode, default_expiry_seconds, metadataJson] = params;
      const m = cow(db.merchants, id);
      if (!m) return { rows: [] };
      m.name = name;
      m.email = email;
      m.status = status;
      m.webhook_url = webhook_url;
      m.fee_mode = fee_mode;
      m.default_expiry_seconds = default_expiry_seconds;
      m.metadata = JSON.parse(metadataJson);
      m.updated_at = new Date();
      return { rows: [{ ...clone(m), has_webhook_secret: Boolean(m.webhook_secret_encrypted) }] };
    }

    if (cleanSql.startsWith('UPDATE merchants SET webhook_secret_encrypted = $2')) {
      const m = cow(db.merchants, params[0]);
      if (m) {
        m.webhook_secret_encrypted = params[1];
        m.updated_at = new Date();
      }
      return { rows: m ? [{ ...clone(m), has_webhook_secret: Boolean(m.webhook_secret_encrypted) }] : [] };
    }

    // MERCHANT CREDENTIALS
    if (cleanSql.startsWith('INSERT INTO merchant_credentials')) {
      const [id, merchant_id, key_id, key_hash, environment, scopes, expires_at] = params;
      if (!db.merchants.has(merchant_id)) throw pgFkError('merchant_credentials_merchant_id_fkey');
      for (const existing of db.merchant_credentials.values()) {
        if (existing.key_id === key_id) throw pgUniqueError('merchant_credentials_key_id_key');
      }
      const row = {
        id,
        merchant_id,
        key_id,
        key_hash,
        environment,
        scopes: [...scopes],
        status: 'ACTIVE',
        expires_at,
        last_used_at: null,
        created_at: new Date()
      };
      db.merchant_credentials.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.includes('FROM merchant_credentials mc JOIN merchants m')) {
      const keyId = params[0];
      for (const cred of db.merchant_credentials.values()) {
        if (cred.key_id === keyId) {
          const merch = db.merchants.get(cred.merchant_id);
          if (!merch) return { rows: [] };
          return {
            rows: [{
              credential_id: cred.id,
              merchant_id: cred.merchant_id,
              key_id: cred.key_id,
              key_hash: cred.key_hash,
              environment: cred.environment,
              scopes: [...cred.scopes],
              credential_status: cred.status,
              expires_at: cred.expires_at,
              merchant_name: merch.name,
              merchant_status: merch.status,
              default_expiry_seconds: merch.default_expiry_seconds
            }]
          };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE merchant_credentials SET last_used_at')) {
      const c = db.merchant_credentials.get(params[0]);
      if (c && (!c.last_used_at || Date.now() - new Date(c.last_used_at).getTime() >= 300_000)) {
        c.last_used_at = new Date();
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('SELECT id, merchant_id, key_id, environment, scopes, status, expires_at, last_used_at, created_at FROM merchant_credentials WHERE merchant_id = $1')) {
      const activeOnly = cleanSql.includes("AND status = 'ACTIVE'");
      const rows = [...db.merchant_credentials.values()]
        .filter((c) => c.merchant_id === params[0] && (!activeOnly || c.status === 'ACTIVE'))
        .sort((a, b) => b.created_at - a.created_at)
        .map((c) => clone(c));
      return { rows };
    }

    if (cleanSql.startsWith('SELECT id, merchant_id, key_id, environment, scopes, status, expires_at, last_used_at, created_at FROM merchant_credentials WHERE id = $1 AND merchant_id = $2')) {
      const c = db.merchant_credentials.get(params[0]);
      return { rows: c && c.merchant_id === params[1] ? [clone(c)] : [] };
    }

    if (cleanSql.startsWith("UPDATE merchant_credentials SET status = 'REVOKED' WHERE id = $1 AND merchant_id = $2")) {
      const c = cow(db.merchant_credentials, params[0]);
      if (!c || c.merchant_id !== params[1]) return { rows: [] };
      c.status = 'REVOKED';
      return { rows: [clone(c)] };
    }

    // RECEIVING ACCOUNTS
    if (cleanSql.startsWith('UPDATE receiving_accounts SET is_primary = FALSE, updated_at = NOW() WHERE merchant_id = $1 AND id <> $2')) {
      for (const [id, ra] of db.receiving_accounts.entries()) {
        if (ra.merchant_id === params[0] && id !== params[1] && ra.is_primary) {
          const updated = cow(db.receiving_accounts, id);
          updated.is_primary = false;
          updated.updated_at = new Date();
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE receiving_accounts SET is_primary = FALSE, updated_at = NOW() WHERE merchant_id = $1 AND is_primary = TRUE')) {
      for (const [id, ra] of db.receiving_accounts.entries()) {
        if (ra.merchant_id === params[0] && ra.is_primary) {
          const updated = cow(db.receiving_accounts, id);
          updated.is_primary = false;
          updated.updated_at = new Date();
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE receiving_accounts SET label = $3')) {
      const [
        id, merchant_id, label, vpa, payee_name, provider_name, bank_account_last4, is_active, is_primary, concurrency_mode,
        payment_mode, provider_environment, provider_config_json, provider_credentials_encrypted
      ] = params;
      const ra = cow(db.receiving_accounts, id);
      if (!ra || ra.merchant_id !== merchant_id) return { rows: [] };
      for (const existing of db.receiving_accounts.values()) {
        if (existing.id !== id && existing.merchant_id === merchant_id && existing.vpa.toLowerCase() === vpa.toLowerCase()) {
          throw pgUniqueError('uq_receiving_accounts_merchant_vpa');
        }
      }
      ra.label = label;
      ra.vpa = vpa;
      ra.payee_name = payee_name;
      ra.provider_name = provider_name;
      ra.bank_account_last4 = bank_account_last4;
      ra.is_active = is_active;
      ra.is_primary = is_primary;
      ra.concurrency_mode = concurrency_mode;
      if (params.length >= 14) {
        ra.payment_mode = payment_mode || 'DIRECT_UPI';
        ra.provider_environment = provider_environment || 'SANDBOX';
        ra.provider_config = typeof provider_config_json === 'string' ? JSON.parse(provider_config_json) : (provider_config_json || {});
        ra.provider_credentials_encrypted = provider_credentials_encrypted || null;
      }
      ra.updated_at = new Date();
      return { rows: [clone(ra)] };
    }

    if (cleanSql.startsWith('INSERT INTO receiving_accounts')) {
      const [
        id, merchant_id, label, vpa, payee_name, provider_name, bank_account_last4, is_active, is_primary, concurrency_mode,
        payment_mode, provider_environment, provider_config_json, provider_credentials_encrypted
      ] = params;
      if (!db.merchants.has(merchant_id)) throw pgFkError('receiving_accounts_merchant_id_fkey');
      for (const existing of db.receiving_accounts.values()) {
        if (existing.merchant_id === merchant_id && existing.vpa.toLowerCase() === vpa.toLowerCase()) {
          throw pgUniqueError('uq_receiving_accounts_merchant_vpa');
        }
      }
      const now = new Date();
      const row = {
        id, merchant_id, label, vpa, payee_name, provider_name, bank_account_last4,
        is_active, is_primary, concurrency_mode,
        payment_mode: params.length >= 11 ? (payment_mode || 'DIRECT_UPI') : 'DIRECT_UPI',
        provider_environment: params.length >= 12 ? (provider_environment || 'SANDBOX') : 'SANDBOX',
        provider_config: params.length >= 13 && provider_config_json ? JSON.parse(provider_config_json) : {},
        provider_credentials_encrypted: params.length >= 14 ? (provider_credentials_encrypted || null) : null,
        created_at: now, updated_at: now
      };
      db.receiving_accounts.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.includes('FROM receiving_accounts WHERE id = $1 AND merchant_id = $2 AND is_active = TRUE')) {
      const ra = db.receiving_accounts.get(params[0]);
      return { rows: ra && ra.merchant_id === params[1] && ra.is_active ? [clone(ra)] : [] };
    }

    if (cleanSql.includes('FROM receiving_accounts WHERE merchant_id = $1 AND is_active = TRUE ORDER BY') && cleanSql.includes('LIMIT 1')) {
      const list = [...db.receiving_accounts.values()]
        .filter((r) => r.merchant_id === params[0] && r.is_active)
        .sort((a, b) => Number(b.is_primary) - Number(a.is_primary) || a.created_at - b.created_at);
      return { rows: list.length ? [clone(list[0])] : [] };
    }

    if (cleanSql.startsWith('SELECT * FROM receiving_accounts WHERE merchant_id = $1')) {
      const activeOnly = cleanSql.includes('AND is_active = TRUE');
      const rows = [...db.receiving_accounts.values()]
        .filter((r) => r.merchant_id === params[0] && (!activeOnly || r.is_active))
        .sort((a, b) => Number(b.is_primary) - Number(a.is_primary) || a.created_at - b.created_at)
        .map((r) => clone(r));
      return { rows };
    }

    if (cleanSql.startsWith('SELECT * FROM receiving_accounts WHERE id = $1 AND merchant_id = $2')) {
      const ra = db.receiving_accounts.get(params[0]);
      return { rows: ra && ra.merchant_id === params[1] ? [clone(ra)] : [] };
    }

    if (cleanSql.startsWith('SELECT id, merchant_id FROM receiving_accounts WHERE id = $1')) {
      const ra = db.receiving_accounts.get(params[0]);
      return { rows: ra ? [{ id: ra.id, merchant_id: ra.merchant_id }] : [] };
    }

    // IDEMPOTENCY RECORDS
    if (cleanSql.startsWith('INSERT INTO idempotency_records')) {
      const [id, merchant_id, operation, idempotency_key, request_hash, lockSeconds] = params;
      const composite = `${merchant_id}::${operation}::${idempotency_key}`;
      if (db.idempotency_by_composite.has(composite)) {
        return { rows: [] };
      }
      const now = new Date();
      const row = {
        id,
        merchant_id,
        operation,
        idempotency_key,
        request_hash,
        response_status: null,
        response_body: null,
        payment_order_id: null,
        locked_until: new Date(now.getTime() + Number(lockSeconds) * 1000),
        completed_at: null,
        expires_at: new Date(now.getTime() + 86400 * 1000),
        created_at: now
      };
      db.idempotency_records.set(id, row);
      db.idempotency_by_composite.set(composite, id);
      return { rows: [clone(row)] };
    }

    if (cleanSql.includes('FROM idempotency_records WHERE merchant_id = $1 AND operation = $2 AND idempotency_key = $3')) {
      const composite = `${params[0]}::${params[1]}::${params[2]}`;
      const recId = db.idempotency_by_composite.get(composite);
      return { rows: recId ? [clone(db.idempotency_records.get(recId))] : [] };
    }

    if (cleanSql.startsWith('UPDATE idempotency_records SET locked_until = NOW()')) {
      const row = cow(db.idempotency_records, params[0]);
      if (row) row.locked_until = new Date(Date.now() + Number(params[3]) * 1000);
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE idempotency_records SET response_status = $4')) {
      const [merchant_id, operation, idempotency_key, response_status, responseBodyJson, payment_order_id] = params;
      const composite = `${merchant_id}::${operation}::${idempotency_key}`;
      const recId = db.idempotency_by_composite.get(composite);
      if (recId) {
        const row = cow(db.idempotency_records, recId);
        row.response_status = response_status;
        row.response_body = JSON.parse(responseBodyJson);
        row.payment_order_id = payment_order_id || row.payment_order_id;
        row.completed_at = new Date();
        row.locked_until = new Date();
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('DELETE FROM idempotency_records WHERE id = $1 AND completed_at IS NULL')) {
      const row = db.idempotency_records.get(params[0]);
      if (row && row.completed_at === null) {
        const composite = `${row.merchant_id}::${row.operation}::${row.idempotency_key}`;
        db.idempotency_by_composite.delete(composite);
        db.idempotency_records.delete(params[0]);
      }
      return { rows: [] };
    }

    // PAYMENT ORDERS
    if (cleanSql.startsWith('INSERT INTO payment_orders')) {
      const [
        id, merchant_id, merchant_order_id, receiving_account_id,
        amount_paise, currency, status, reservation_held, client_channel,
        idempotency_key, active_attempt_id,
        customer_ref, customer_email, customer_phone,
        return_url, callback_url, metadataJson, expires_at,
        external_provider, external_provider_order_id, external_provider_session_id, settlement_source
      ] = params;

      if (!ALLOWED_STATES_SET.has(status)) {
        throw pgCheckError('payment_orders_status_check', status);
      }
      if (BigInt(String(amount_paise)) <= 0n) {
        throw pgCheckError('payment_orders_amount_paise_check', amount_paise);
      }

      const ra = db.receiving_accounts.get(receiving_account_id);
      if (!ra || ra.merchant_id !== merchant_id) throw pgFkError('payment_orders_receiving_account_fkey');

      for (const o of db.payment_orders.values()) {
        if (o.merchant_id === merchant_id && o.merchant_order_id === merchant_order_id) {
          throw pgUniqueError('payment_orders_merchant_id_merchant_order_id_key');
        }
      }

      const now = new Date();
      const row = {
        id, merchant_id, merchant_order_id, receiving_account_id,
        amount_paise: String(amount_paise),
        currency,
        status,
        reservation_held: Boolean(reservation_held),
        client_channel,
        idempotency_key,
        active_attempt_id,
        attempts_count: 1,
        customer_ref,
        customer_email,
        customer_phone,
        return_url,
        callback_url,
        metadata: JSON.parse(metadataJson),
        expires_at: expires_at instanceof Date ? expires_at : new Date(expires_at),
        external_provider: params.length >= 19 ? (external_provider || null) : null,
        external_provider_order_id: params.length >= 20 ? (external_provider_order_id || null) : null,
        external_provider_session_id: params.length >= 21 ? (external_provider_session_id || null) : null,
        settlement_source: params.length >= 22 ? (settlement_source || null) : null,
        observed_at: null,
        reconciled_at: null,
        reconciled_by: null,
        cancelled_at: null,
        version: 1,
        created_at: now,
        updated_at: now
      };
      db.payment_orders.set(id, row);
      enqueueOutboxFromTrigger(db, null, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('SELECT id, merchant_id FROM payment_orders WHERE external_provider = $1 AND external_provider_order_id = $2')) {
      for (const o of db.payment_orders.values()) {
        if (
          o.external_provider === params[0] &&
          o.external_provider_order_id === params[1] &&
          (params.length < 3 || o.merchant_id === params[2])
        ) {
          return { rows: [{ id: o.id, merchant_id: o.merchant_id }] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('SELECT id, merchant_id FROM payment_orders WHERE external_provider = $1 AND id = $2')) {
      const o = db.payment_orders.get(params[1]);
      if (o && o.external_provider === params[0] && (params.length < 3 || o.merchant_id === params[2])) {
        return { rows: [{ id: o.id, merchant_id: o.merchant_id }] };
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE payment_orders SET settlement_source = COALESCE($2')) {
      const [id, settlement_source, external_provider_session_id] = params;
      const o = cow(db.payment_orders, id);
      if (!o) return { rows: [] };
      if (settlement_source) o.settlement_source = settlement_source;
      if (external_provider_session_id) o.external_provider_session_id = external_provider_session_id;
      o.updated_at = new Date();
      return { rows: [clone(o)] };
    }

    if (cleanSql.startsWith('SELECT po.*, ra.vpa AS payee_vpa, ra.payee_name FROM payment_orders po')) {
      const order = db.payment_orders.get(params[0]);
      if (!order) return { rows: [] };
      if (params.length > 1 && order.merchant_id !== params[1]) return { rows: [] };
      const ra = db.receiving_accounts.get(order.receiving_account_id);
      return { rows: [{ ...clone(order), payee_vpa: ra?.vpa || null, payee_name: ra?.payee_name || null }] };
    }

    if (cleanSql.startsWith('SELECT id FROM payment_orders WHERE merchant_id = $1 AND merchant_order_id = $2')) {
      for (const o of db.payment_orders.values()) {
        if (o.merchant_id === params[0] && o.merchant_order_id === params[1]) {
          return { rows: [{ id: o.id }] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('SELECT po.*, ra.vpa AS payee_vpa FROM payment_orders po JOIN receiving_accounts ra') && cleanSql.includes('FOR UPDATE OF po')) {
      const o = db.payment_orders.get(params[0]);
      if (!o || o.merchant_id !== params[1]) return { rows: [] };
      const ra = db.receiving_accounts.get(o.receiving_account_id);
      return { rows: [{ ...clone(o), payee_vpa: ra?.vpa || null }] };
    }

    if (cleanSql.startsWith('SELECT * FROM payment_orders WHERE id = $1')) {
      const o = db.payment_orders.get(params[0]);
      if (!o) return { rows: [] };
      if (params.length > 1 && o.merchant_id !== params[1]) return { rows: [] };
      return { rows: [clone(o)] };
    }

    if (cleanSql.includes('FROM payment_orders po LEFT JOIN payment_attempts pa ON pa.id = po.active_attempt_id')) {
      const [receivingAccountId, merchantId, amountPaise, statuses, fromTime, toTime] = params;
      const fromMs = new Date(fromTime).getTime();
      const toMs = new Date(toTime).getTime();
      const statusSet = new Set(statuses);
      const rows = [...db.payment_orders.values()]
        .filter((o) =>
          o.receiving_account_id === receivingAccountId &&
          o.merchant_id === merchantId &&
          String(o.amount_paise) === String(amountPaise) &&
          statusSet.has(o.status) &&
          o.created_at.getTime() >= fromMs &&
          o.created_at.getTime() <= toMs
        )
        .sort((a, b) => a.created_at - b.created_at)
        .map((o) => {
          const att = db.payment_attempts.get(o.active_attempt_id);
          return {
            ...clone(o),
            latest_attempt_id: att?.id || null,
            upi_tr_ref: att?.upi_tr_ref || null,
            attempt_number: att?.attempt_number || null,
            attempt_status: att?.status || null
          };
        });
      return { rows };
    }

    if (cleanSql.includes("FROM payment_orders WHERE status IN ('INITIATED', 'PENDING', 'PROCESSING') AND expires_at <= NOW()")) {
      const limit = Number(params[0] || 100);
      const nowMs = Date.now();
      const due = [...db.payment_orders.values()]
        .filter((o) => ['INITIATED', 'PENDING', 'PROCESSING'].includes(o.status) && o.expires_at.getTime() <= nowMs)
        .sort((a, b) => a.expires_at - b.expires_at)
        .slice(0, limit)
        .map((o) => ({ id: o.id, merchant_id: o.merchant_id, status: o.status }));
      return { rows: due };
    }

    if (cleanSql.startsWith('UPDATE payment_orders SET status = $3, reservation_held = FALSE')) {
      const [id, merchant_id, status, active_attempt_id, attempts_count, client_channel, expires_at, external_provider_session_id, external_provider_order_id] = params;
      const cur = db.payment_orders.get(id);
      if (cur && cur.merchant_id === merchant_id) {
        const old = clone(cur);
        const o = cow(db.payment_orders, id);
        o.status = status;
        o.reservation_held = false;
        o.active_attempt_id = active_attempt_id;
        o.attempts_count = attempts_count;
        o.client_channel = client_channel;
        o.expires_at = expires_at instanceof Date ? expires_at : new Date(expires_at);
        if (external_provider_session_id) o.external_provider_session_id = external_provider_session_id;
        if (external_provider_order_id) o.external_provider_order_id = external_provider_order_id;
        o.version += 1;
        o.updated_at = new Date();
        if (old.status !== o.status) enqueueOutboxFromTrigger(db, old, o);
        return { rows: [clone(o)] };
      }
      return { rows: cur ? [clone(cur)] : [] };
    }

    if (cleanSql.startsWith('UPDATE payment_orders SET status = $2, reservation_held = $3')) {
      const [id, nextStatus, reservationHeld, reconciledBy, metadataJson, targetAttemptId] = params;
      if (!ALLOWED_STATES_SET.has(nextStatus)) {
        throw pgCheckError('payment_orders_status_check', nextStatus);
      }
      const cur = db.payment_orders.get(id);
      if (cur) {
        const old = clone(cur);
        const o = cow(db.payment_orders, id);
        o.status = nextStatus;
        o.reservation_held = Boolean(reservationHeld);
        if (nextStatus === 'OBSERVED_SUCCESS' && !o.observed_at) o.observed_at = new Date();
        if (nextStatus === 'RECONCILED' && !o.reconciled_at) o.reconciled_at = new Date();
        if (reconciledBy) o.reconciled_by = reconciledBy;
        if (nextStatus === 'CANCELLED' && !o.cancelled_at) o.cancelled_at = new Date();
        if (targetAttemptId) o.active_attempt_id = targetAttemptId;
        o.metadata = JSON.parse(metadataJson);
        o.version += 1;
        o.updated_at = new Date();
        if (old.status !== o.status) enqueueOutboxFromTrigger(db, old, o);
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE payment_orders SET expires_at = $1 WHERE id = $2')) {
      const [expiresAt, id] = params;
      const o = cow(db.payment_orders, id);
      if (o) {
        o.expires_at = expiresAt instanceof Date ? expiresAt : new Date(expiresAt);
        o.updated_at = new Date();
      }
      return { rows: o ? [clone(o)] : [] };
    }

    // PAYMENT ATTEMPTS
    if (cleanSql.startsWith('INSERT INTO payment_attempts')) {
      let id, payment_order_id, merchant_id, receiving_account_id, attempt_number, status, upi_tr_ref, upi_uri, client_channel, expires_at,
        external_provider = null, external_provider_payment_id = null, provider_payment_links_json = null;
      if (params.length === 9) {
        [id, payment_order_id, merchant_id, receiving_account_id, status, upi_tr_ref, upi_uri, client_channel, expires_at] = params;
        attempt_number = 1;
      } else if (params.length === 10) {
        [id, payment_order_id, merchant_id, receiving_account_id, attempt_number, status, upi_tr_ref, upi_uri, client_channel, expires_at] = params;
      } else if (params.length === 12) {
        [id, payment_order_id, merchant_id, receiving_account_id, status, upi_tr_ref, upi_uri, client_channel, expires_at, external_provider, external_provider_payment_id, provider_payment_links_json] = params;
        attempt_number = 1;
      } else {
        [id, payment_order_id, merchant_id, receiving_account_id, attempt_number, status, upi_tr_ref, upi_uri, client_channel, expires_at, external_provider, external_provider_payment_id, provider_payment_links_json] = params;
      }
      for (const a of db.payment_attempts.values()) {
        if (a.upi_tr_ref === upi_tr_ref) throw pgUniqueError('payment_attempts_upi_tr_ref_key');
        if (a.payment_order_id === payment_order_id && a.attempt_number === attempt_number) {
          throw pgUniqueError('payment_attempts_order_attempt_num_key');
        }
        if (a.payment_order_id === payment_order_id && ['INITIATED', 'PENDING', 'PROCESSING'].includes(a.status) && ['INITIATED', 'PENDING', 'PROCESSING'].includes(status)) {
          throw pgUniqueError('uq_payment_attempts_one_open_per_order');
        }
      }
      const now = new Date();
      const row = {
        id, payment_order_id, merchant_id, receiving_account_id,
        attempt_number, status, upi_tr_ref, upi_uri, client_channel,
        external_provider: external_provider || null,
        external_provider_payment_id: external_provider_payment_id || null,
        provider_payment_links: provider_payment_links_json ? JSON.parse(provider_payment_links_json) : null,
        utr: null, payer_vpa: null, failure_reason: null, submitted_by_customer_at: null,
        expires_at: expires_at instanceof Date ? expires_at : new Date(expires_at),
        created_at: now, updated_at: now
      };
      db.payment_attempts.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.includes('FROM payment_attempts WHERE payment_order_id = $1 ORDER BY attempt_number ASC')) {
      const rows = [...db.payment_attempts.values()]
        .filter((a) => a.payment_order_id === params[0])
        .sort((a, b) => a.attempt_number - b.attempt_number)
        .map((a) => clone(a));
      return { rows };
    }

    if (cleanSql.includes('FROM payment_attempts pa WHERE pa.payment_order_id = $1 ORDER BY pa.attempt_number ASC')) {
      const rows = [...db.payment_attempts.values()]
        .filter((a) => a.payment_order_id === params[0])
        .sort((a, b) => a.attempt_number - b.attempt_number)
        .map((a) => ({ ...clone(a), payee_vpa: params[1] }));
      return { rows };
    }

    if (cleanSql.includes('FROM payment_attempts pa JOIN receiving_accounts ra') && cleanSql.includes('pa.upi_tr_ref = $1')) {
      for (const a of db.payment_attempts.values()) {
        if (a.upi_tr_ref === params[0] && (params.length < 2 || a.merchant_id === params[1])) {
          const ra = db.receiving_accounts.get(a.receiving_account_id);
          return { rows: [{ ...clone(a), payee_vpa: ra?.vpa || null }] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.includes('FROM payment_attempts pa JOIN receiving_accounts ra') && cleanSql.includes('UPPER(pa.utr) = $2')) {
      const targetUtr = String(params[1] || '').trim().toUpperCase();
      for (const a of db.payment_attempts.values()) {
        if (
          a.receiving_account_id === params[0] &&
          a.utr &&
          String(a.utr).trim().toUpperCase() === targetUtr &&
          (params.length < 3 || a.merchant_id === params[2])
        ) {
          const ra = db.receiving_accounts.get(a.receiving_account_id);
          return { rows: [{ ...clone(a), payee_vpa: ra?.vpa || null }] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE payment_attempts SET status = $2, failure_reason = COALESCE')) {
      const [orderId, nextStatus] = params;
      for (const aCur of [...db.payment_attempts.values()]) {
        if (aCur.payment_order_id === orderId && ['INITIATED', 'PENDING'].includes(aCur.status)) {
          const a = cow(db.payment_attempts, aCur.id);
          a.status = nextStatus;
          a.failure_reason = a.failure_reason || 'SUPERSEDED_BY_RETRY';
          a.updated_at = new Date();
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE payment_attempts SET status = $3, failure_reason = COALESCE')) {
      const [orderId, targetAttemptId, nextStatus] = params;
      for (const aCur of [...db.payment_attempts.values()]) {
        if (
          aCur.payment_order_id === orderId &&
          aCur.id !== targetAttemptId &&
          ['INITIATED', 'PENDING'].includes(aCur.status)
        ) {
          const a = cow(db.payment_attempts, aCur.id);
          a.status = nextStatus;
          a.failure_reason = a.failure_reason || 'SUPERSEDED_BY_EARLIER_ATTEMPT_CREDIT';
          a.updated_at = new Date();
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE payment_attempts SET status = $2, utr = COALESCE')) {
      const [attemptId, nextStatus, utr, payerVpa, failureReason, orderId] = params;
      const attCur = db.payment_attempts.get(attemptId);
      if (attCur && attCur.payment_order_id === orderId) {
        if (utr) {
          const upperUtr = String(utr).trim().toUpperCase();
          for (const other of db.payment_attempts.values()) {
            if (other.id !== attCur.id && other.receiving_account_id === attCur.receiving_account_id && other.utr && String(other.utr).trim().toUpperCase() === upperUtr) {
              throw pgUniqueError('uq_payment_attempts_account_utr');
            }
          }
        }
        const att = cow(db.payment_attempts, attemptId);
        att.status = nextStatus;
        if (utr && !att.utr) att.utr = utr;
        if (payerVpa && !att.payer_vpa) att.payer_vpa = payerVpa;
        if (failureReason) att.failure_reason = failureReason;
        if (nextStatus === 'PROCESSING' && !att.submitted_by_customer_at) att.submitted_by_customer_at = new Date();
        att.updated_at = new Date();
      }
      return { rows: [] };
    }

    // OBSERVATIONS & UTR REFERENCES & RECONCILIATION RECORDS
    if (cleanSql.startsWith('INSERT INTO transaction_observations')) {
      const [id, merchant_id, receiving_account_id, source, external_event_id, fingerprint, amount_paise, utr_normalized, upi_tr_ref, sender_vpa, rawPayloadJson, observed_at] = params;
      const ra = db.receiving_accounts.get(receiving_account_id);
      if (!ra || ra.merchant_id !== merchant_id) {
        throw pgFkError('transaction_observations_receiving_account_fkey');
      }
      for (const existing of db.transaction_observations.values()) {
        if (existing.receiving_account_id === receiving_account_id && existing.fingerprint === fingerprint) {
          return { rows: [] };
        }
        if (external_event_id && existing.receiving_account_id === receiving_account_id && existing.source === source && existing.external_event_id === external_event_id) {
          return { rows: [] };
        }
      }
      const row = {
        id, merchant_id, receiving_account_id, source, external_event_id, fingerprint,
        amount_paise: String(amount_paise), utr_normalized, upi_tr_ref, sender_vpa,
        attribution_status: 'UNATTRIBUTED',
        matched_payment_order_id: null,
        matched_payment_attempt_id: null,
        ambiguity_reason: null,
        raw_payload: JSON.parse(rawPayloadJson),
        observed_at: observed_at instanceof Date ? observed_at : new Date(observed_at),
        created_at: new Date()
      };
      db.transaction_observations.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.includes('FROM transaction_observations WHERE receiving_account_id = $1 AND (fingerprint = $2')) {
      const [raId, fp, extId, src] = params;
      for (const existing of db.transaction_observations.values()) {
        if (existing.receiving_account_id === raId && (existing.fingerprint === fp || (extId && existing.source === src && existing.external_event_id === extId))) {
          return { rows: [clone(existing)] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE transaction_observations SET attribution_status = $2')) {
      const [id, attribution_status, matched_payment_order_id, matched_payment_attempt_id, ambiguity_reason] = params;
      const obs = cow(db.transaction_observations, id);
      if (obs) {
        obs.attribution_status = attribution_status;
        obs.matched_payment_order_id = matched_payment_order_id;
        obs.matched_payment_attempt_id = matched_payment_attempt_id;
        obs.ambiguity_reason = ambiguity_reason;
      }
      return { rows: obs ? [clone(obs)] : [] };
    }

    if (cleanSql.startsWith('INSERT INTO utr_references')) {
      const [id, merchant_id, receiving_account_id, utr_normalized, amount_paise, first_source, payment_order_id, payment_attempt_id] = params;
      const key = `${receiving_account_id}::${utr_normalized}`;
      if (db.utr_by_account.has(key)) return { rows: [] };
      const row = {
        id, merchant_id, receiving_account_id, utr_normalized,
        amount_paise: String(amount_paise), first_source, payment_order_id, payment_attempt_id,
        created_at: new Date()
      };
      db.utr_references.set(id, row);
      db.utr_by_account.set(key, id);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('SELECT * FROM utr_references WHERE receiving_account_id = $1 AND utr_normalized = $2')) {
      const id = db.utr_by_account.get(`${params[0]}::${params[1]}`);
      return { rows: id ? [clone(db.utr_references.get(id))] : [] };
    }

    if (cleanSql.startsWith('INSERT INTO reconciliation_records')) {
      let id, merchant_id, receiving_account_id, payment_order_id, payment_attempt_id, source_type, bank_reference_utr, previous_status, new_status, actor_role, actor_id, notes, evidenceJson;
      if (params.length === 13) {
        [id, merchant_id, receiving_account_id, payment_order_id, payment_attempt_id, source_type, bank_reference_utr, previous_status, new_status, actor_role, actor_id, notes, evidenceJson] = params;
      } else {
        [id, merchant_id, payment_order_id, payment_attempt_id, source_type, bank_reference_utr, previous_status, new_status, actor_role, actor_id, notes, evidenceJson] = params;
        receiving_account_id = null;
      }
      if (!ALLOWED_RECONCILIATION_SOURCE_TYPES.has(source_type)) {
        throw pgCheckError('reconciliation_records_source_type_check', source_type);
      }
      const po = db.payment_orders.get(payment_order_id);
      if (!po || po.merchant_id !== merchant_id) {
        throw pgFkError('reconciliation_records_payment_order_id_merchant_id_fkey');
      }
      if (receiving_account_id) {
        const ra = db.receiving_accounts.get(receiving_account_id);
        if (!ra || ra.merchant_id !== merchant_id) {
          throw pgFkError('reconciliation_records_receiving_account_fkey');
        }
      }
      const settlementSources = ['BANK_STATEMENT', 'ADMIN_MANUAL', 'PA_WEBHOOK_VERIFIED', 'PA_API_VERIFIED'];
      for (const existingRec of db.reconciliation_records.values()) {
        if (
          new_status === 'RECONCILED' &&
          settlementSources.includes(source_type) &&
          existingRec.payment_order_id === payment_order_id &&
          existingRec.new_status === 'RECONCILED' &&
          settlementSources.includes(existingRec.source_type)
        ) {
          throw pgUniqueError('uq_reconciliation_single_settlement_per_order');
        }
        if (
          source_type === 'REFUND_SETTLEMENT' &&
          new_status === 'REFUNDED' &&
          receiving_account_id &&
          bank_reference_utr &&
          existingRec.source_type === 'REFUND_SETTLEMENT' &&
          existingRec.new_status === 'REFUNDED' &&
          existingRec.receiving_account_id === receiving_account_id &&
          existingRec.bank_reference_utr === bank_reference_utr
        ) {
          throw pgUniqueError('uq_reconciliation_refund_account_utr');
        }
      }
      const row = {
        id, merchant_id, receiving_account_id, payment_order_id, payment_attempt_id, source_type,
        bank_reference_utr, previous_status, new_status, actor_role, actor_id, notes,
        evidence: JSON.parse(evidenceJson),
        created_at: new Date()
      };
      db.reconciliation_records.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.includes('FROM reconciliation_records WHERE source_type = \'REFUND_SETTLEMENT\'')) {
      const [receivingAccountId, refundUtr] = params;
      for (const r of db.reconciliation_records.values()) {
        if (
          r.source_type === 'REFUND_SETTLEMENT' &&
          r.new_status === 'REFUNDED' &&
          r.receiving_account_id === receivingAccountId &&
          r.bank_reference_utr === refundUtr
        ) {
          return { rows: [clone(r)] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('SELECT DISTINCT bank_reference_utr FROM reconciliation_records WHERE payment_order_id = $1')) {
      const seen = new Set();
      const settlementSources = ['BANK_STATEMENT', 'ADMIN_MANUAL', 'PA_WEBHOOK_VERIFIED', 'PA_API_VERIFIED'];
      for (const r of db.reconciliation_records.values()) {
        if (
          r.payment_order_id === params[0] &&
          r.new_status === 'RECONCILED' &&
          settlementSources.includes(r.source_type) &&
          r.bank_reference_utr
        ) {
          seen.add(r.bank_reference_utr);
        }
      }
      return { rows: [...seen].map((u) => ({ bank_reference_utr: u })) };
    }

    // BANK STATEMENT IMPORTS & LINES (V2 CSV Reconciliation)
    if (cleanSql.startsWith('INSERT INTO bank_statement_imports')) {
      const [id, merchant_id, receiving_account_id, file_hash, total_rows, accepted_rows, imported_by] = params;
      const ra = db.receiving_accounts.get(receiving_account_id);
      if (!ra || ra.merchant_id !== merchant_id) throw pgFkError('bank_statement_imports_receiving_account_fkey');
      const key = `${receiving_account_id}::${file_hash}`;
      if (db.statement_imports_by_hash.has(key)) {
        if (cleanSql.includes('ON CONFLICT (receiving_account_id, file_hash) DO NOTHING')) {
          return { rows: [] };
        }
        throw pgUniqueError('bank_statement_imports_receiving_account_id_file_hash_key');
      }
      const now = new Date();
      const row = {
        id,
        merchant_id,
        receiving_account_id,
        file_hash,
        status: 'COMPLETED',
        total_rows: Number(total_rows),
        accepted_rows: Number(accepted_rows),
        rejected_rows: 0,
        reconciled_count: 0,
        duplicate_count: 0,
        conflict_count: 0,
        unmatched_count: 0,
        ignored_count: 0,
        errors: [],
        imported_by: imported_by || null,
        created_at: now,
        updated_at: now
      };
      db.bank_statement_imports.set(id, row);
      db.statement_imports_by_hash.set(key, id);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('SELECT * FROM bank_statement_imports WHERE receiving_account_id = $1 AND file_hash = $2')) {
      const id = db.statement_imports_by_hash.get(`${params[0]}::${params[1]}`);
      return { rows: id ? [clone(db.bank_statement_imports.get(id))] : [] };
    }

    if (cleanSql.startsWith('UPDATE bank_statement_imports SET reconciled_count = $2')) {
      const [id, reconciled_count, duplicate_count, conflict_count, unmatched_count, ignored_count] = params;
      const row = cow(db.bank_statement_imports, id);
      if (row) {
        row.reconciled_count = Number(reconciled_count);
        row.duplicate_count = Number(duplicate_count);
        row.conflict_count = Number(conflict_count);
        row.unmatched_count = Number(unmatched_count);
        row.ignored_count = Number(ignored_count);
        row.updated_at = new Date();
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('SELECT * FROM bank_statement_lines WHERE import_id = $1')) {
      const rows = [...db.bank_statement_lines.values()]
        .filter((l) => l.import_id === params[0])
        .sort((a, b) => Number(a.row_number ?? 0) - Number(b.row_number ?? 0) || a.imported_at - b.imported_at)
        .map(clone);
      return { rows };
    }

    if (cleanSql.startsWith('SELECT * FROM bank_statement_lines WHERE receiving_account_id = $1 AND source_hash = $2')) {
      const key = `${params[0]}::${params[1]}`;
      const id = db.statement_by_hash.get(key);
      return { rows: id ? [clone(db.bank_statement_lines.get(id))] : [] };
    }

    if (cleanSql.startsWith("SELECT * FROM bank_statement_lines WHERE receiving_account_id = $1 AND utr = $2 AND direction = 'CREDIT'")) {
      for (const line of db.bank_statement_lines.values()) {
        if (line.receiving_account_id === params[0] && line.utr === params[1] && line.direction === 'CREDIT') {
          return { rows: [clone(line)] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('INSERT INTO bank_statement_lines')) {
      let id, merchant_id, receiving_account_id, import_id, row_number, source_hash, booked_on, amount_paise, direction, utr, narration, imported_by;
      if (params.length === 12) {
        [id, merchant_id, receiving_account_id, import_id, row_number, source_hash, booked_on, amount_paise, direction, utr, narration, imported_by] = params;
      } else {
        [id, merchant_id, receiving_account_id, source_hash, booked_on, amount_paise, direction, utr, narration, imported_by] = params;
        import_id = null;
        row_number = null;
      }
      if (!['CREDIT', 'DEBIT'].includes(direction)) throw pgCheckError('bank_statement_lines_direction_check', direction);
      if (BigInt(String(amount_paise)) <= 0n) throw pgCheckError('bank_statement_lines_amount_paise_check', amount_paise);
      const key = `${receiving_account_id}::${source_hash}`;
      if (db.statement_by_hash.has(key)) throw pgUniqueError('bank_statement_lines_receiving_account_id_source_hash_key');
      if (direction === 'CREDIT' && utr) {
        for (const existingLine of db.bank_statement_lines.values()) {
          if (existingLine.receiving_account_id === receiving_account_id && existingLine.utr === utr && existingLine.direction === 'CREDIT') {
            throw pgUniqueError('uq_bank_statement_credit_utr');
          }
        }
      }
      const now = new Date();
      const row = {
        id,
        merchant_id,
        receiving_account_id,
        import_id,
        row_number,
        source_hash,
        booked_on,
        amount_paise: String(amount_paise),
        currency: 'INR',
        direction,
        utr: utr || null,
        narration,
        match_status: 'UNMATCHED',
        match_reason: null,
        payment_order_id: null,
        imported_by: imported_by || null,
        imported_at: now,
        updated_at: now
      };
      db.bank_statement_lines.set(id, row);
      db.statement_by_hash.set(key, id);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('UPDATE bank_statement_lines SET match_status = $2')) {
      const [id, match_status, match_reason, payment_order_id] = params;
      const line = cow(db.bank_statement_lines, id);
      if (line) {
        line.match_status = match_status;
        line.match_reason = match_reason;
        line.payment_order_id = payment_order_id;
        line.updated_at = new Date();
      }
      return { rows: line ? [clone(line)] : [] };
    }

    // AUDIT LOGS
    if (cleanSql.startsWith('INSERT INTO audit_logs')) {
      let id, merchant_id, actor_type, actor_id, action, entity_type, entity_id, detailsJson;
      if (params.length === 6) {
        [id, merchant_id, actor_type, actor_id, entity_id, detailsJson] = params;
        const actionMatch = /VALUES\s*\(\$1,\s*\$2,\s*\$3,\s*\$4,\s*'([^']+)',\s*'([^']+)'/i.exec(cleanSql);
        action = actionMatch ? actionMatch[1] : 'UNKNOWN_ACTION';
        entity_type = actionMatch ? actionMatch[2] : 'payment_order';
      } else {
        [id, merchant_id, actor_type, actor_id, action, entity_type, entity_id, detailsJson] = params;
      }
      db.audit_logs.push({
        id, merchant_id, actor_type, actor_id, action, entity_type, entity_id,
        details: typeof detailsJson === 'string' ? JSON.parse(detailsJson) : (detailsJson || {}),
        created_at: new Date()
      });
      return { rows: [] };
    }

    // BACKGROUND JOBS & WEBHOOK EVENTS
    if (cleanSql.startsWith('INSERT INTO background_jobs')) {
      const [id, job_type, dedup_key, merchant_id, payment_order_id, payloadJson, runAt, max_attempts] = params;
      if (dedup_key) {
        for (const existing of db.background_jobs.values()) {
          if (existing.dedup_key === dedup_key) return { rows: [] };
        }
      }
      const now = new Date();
      const row = {
        id, job_type, dedup_key, merchant_id, payment_order_id,
        payload: JSON.parse(payloadJson),
        status: 'PENDING',
        attempts: 0,
        max_attempts: max_attempts || 8,
        run_at: runAt ? new Date(runAt) : now,
        locked_by: null,
        locked_until: null,
        last_error: null,
        completed_at: null,
        created_at: now,
        updated_at: now
      };
      db.background_jobs.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith("UPDATE background_jobs SET status = 'DEAD_LETTER', locked_by = NULL")) {
      const nowMs = Date.now();
      const deadLettered = [];
      for (const jobCur of [...db.background_jobs.values()]) {
        if (
          jobCur.status === 'LOCKED' &&
          jobCur.locked_until &&
          jobCur.locked_until.getTime() <= nowMs &&
          Number(jobCur.attempts) >= Number(jobCur.max_attempts)
        ) {
          const job = cow(db.background_jobs, jobCur.id);
          job.status = 'DEAD_LETTER';
          job.locked_by = null;
          job.locked_until = null;
          job.last_error = job.last_error || 'Previous worker lease expired at max attempts';
          job.updated_at = new Date();
          deadLettered.push({ id: job.id });
        }
      }
      return { rows: deadLettered };
    }

    if (cleanSql.startsWith("UPDATE background_jobs SET status = 'PENDING', locked_by = NULL, locked_until = NULL, attempts = GREATEST")) {
      const ids = new Set(Array.isArray(params[0]) ? params[0] : []);
      const workerId = params[1];
      const released = [];
      for (const id of ids) {
        const jobCur = db.background_jobs.get(id);
        if (jobCur && jobCur.status === 'LOCKED' && jobCur.locked_by === workerId) {
          const job = cow(db.background_jobs, id);
          job.status = 'PENDING';
          job.locked_by = null;
          job.locked_until = null;
          job.attempts = Math.max(0, Number(job.attempts || 0) - 1);
          job.updated_at = new Date();
          released.push({ id: job.id });
        }
      }
      return { rows: released };
    }

    if (cleanSql.startsWith("UPDATE background_jobs SET status = 'PENDING', locked_by = NULL")) {
      const nowMs = Date.now();
      const reclaimed = [];
      for (const jobCur of [...db.background_jobs.values()]) {
        if (
          jobCur.status === 'LOCKED' &&
          jobCur.locked_until &&
          jobCur.locked_until.getTime() <= nowMs &&
          Number(jobCur.attempts) < Number(jobCur.max_attempts)
        ) {
          const job = cow(db.background_jobs, jobCur.id);
          job.status = 'PENDING';
          job.locked_by = null;
          job.locked_until = null;
          job.last_error = job.last_error || 'Previous worker lease expired (crash recovery)';
          job.updated_at = new Date();
          reclaimed.push({ id: job.id });
        }
      }
      return { rows: reclaimed };
    }

    if (cleanSql.startsWith('WITH candidate AS ( SELECT id FROM background_jobs')) {
      const limit = Number(params[0]);
      const workerId = params[1];
      const leaseSeconds = Number(params[2]);
      const jobTypes = params.length >= 4 ? new Set(params[3]) : null;
      const nowMs = Date.now();

      const candidates = [...db.background_jobs.values()]
        .filter((j) =>
          j.status === 'PENDING' &&
          j.run_at.getTime() <= nowMs &&
          (!jobTypes || jobTypes.has(j.job_type))
        )
        .sort((a, b) => a.run_at - b.run_at || a.created_at - b.created_at)
        .slice(0, limit);

      const claimed = [];
      for (const jCur of candidates) {
        const j = cow(db.background_jobs, jCur.id);
        j.status = 'LOCKED';
        j.locked_by = workerId;
        j.locked_until = new Date(nowMs + leaseSeconds * 1000);
        j.attempts += 1;
        j.updated_at = new Date();
        claimed.push(clone(j));
      }
      return { rows: claimed };
    }

    if (cleanSql.startsWith("UPDATE background_jobs SET status = 'COMPLETED'")) {
      const [id, workerId] = params;
      const jCur = db.background_jobs.get(id);
      if (jCur && (jCur.locked_by === workerId || jCur.locked_by === null)) {
        const j = cow(db.background_jobs, id);
        j.status = 'COMPLETED';
        j.locked_by = null;
        j.locked_until = null;
        j.completed_at = new Date();
        j.updated_at = new Date();
        return { rows: [clone(j)] };
      }
      return { rows: jCur ? [clone(jCur)] : [] };
    }

    if (cleanSql.startsWith('SELECT id, attempts, max_attempts FROM background_jobs WHERE id = $1')) {
      const j = db.background_jobs.get(params[0]);
      return { rows: j ? [{ id: j.id, attempts: j.attempts, max_attempts: j.max_attempts }] : [] };
    }

    if (cleanSql.startsWith('UPDATE background_jobs SET status = $2, locked_by = NULL')) {
      const [id, nextStatus, lastError, delaySecs, workerId] = params;
      const jCur = db.background_jobs.get(id);
      if (jCur && (jCur.locked_by === workerId || jCur.locked_by === null)) {
        const j = cow(db.background_jobs, id);
        j.status = nextStatus;
        j.locked_by = null;
        j.locked_until = null;
        j.last_error = lastError;
        if (nextStatus === 'PENDING') {
          j.run_at = new Date(Date.now() + Number(delaySecs) * 1000);
        }
        j.updated_at = new Date();
        return { rows: [clone(j)] };
      }
      return { rows: jCur ? [clone(jCur)] : [] };
    }

    if (cleanSql.includes('FROM background_jobs') && cleanSql.includes('ORDER BY created_at DESC LIMIT')) {
      const limit = Number(params[params.length - 1]);
      let rows = [...db.background_jobs.values()];
      // Reconstruct simple positional filters from query string
      const mMatch = /merchant_id = \$(\d+)/.exec(cleanSql);
      if (mMatch) rows = rows.filter((r) => r.merchant_id === params[Number(mMatch[1]) - 1]);
      const sMatch = /status = \$(\d+)/.exec(cleanSql);
      if (sMatch) rows = rows.filter((r) => r.status === params[Number(sMatch[1]) - 1]);
      const pMatch = /payment_order_id = \$(\d+)/.exec(cleanSql);
      if (pMatch) rows = rows.filter((r) => r.payment_order_id === params[Number(pMatch[1]) - 1]);
      rows.sort((a, b) => b.created_at - a.created_at);
      return { rows: rows.slice(0, limit).map(clone) };
    }

    if (cleanSql.startsWith('INSERT INTO webhook_events')) {
      const [id, merchant_id, payment_order_id, event_type, delivery_key, payloadJson] = params;
      if (db.webhooks_by_delivery.has(delivery_key)) return { rows: [] };
      const now = new Date();
      const row = {
        id, merchant_id, payment_order_id, event_type, delivery_key,
        payload: JSON.parse(payloadJson),
        status: 'PENDING',
        attempts: 0,
        last_http_status: null,
        last_error: null,
        next_attempt_at: now,
        delivered_at: null,
        created_at: now,
        updated_at: now
      };
      db.webhook_events.set(id, row);
      db.webhooks_by_delivery.set(delivery_key, id);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('SELECT * FROM webhook_events WHERE delivery_key = $1')) {
      const id = db.webhooks_by_delivery.get(params[0]);
      return { rows: id ? [clone(db.webhook_events.get(id))] : [] };
    }

    if (cleanSql.startsWith("UPDATE webhook_events SET status = 'DELIVERED'")) {
      const row = cow(db.webhook_events, params[0]);
      if (row) {
        row.status = 'DELIVERED';
        row.attempts += 1;
        row.last_http_status = params[1];
        row.delivered_at = new Date();
        row.updated_at = new Date();
      }
      return { rows: row ? [clone(row)] : [] };
    }

    if (cleanSql.startsWith('UPDATE webhook_events SET status = $2, attempts = attempts + 1')) {
      const row = cow(db.webhook_events, params[0]);
      if (row) {
        row.status = params[1];
        row.attempts += 1;
        row.last_http_status = params[2];
        row.last_error = params[3];
        if (params[4] !== undefined && params[4] !== null) {
          row.next_attempt_at = new Date(Date.now() + Number(params[4]) * 1000);
        }
        row.updated_at = new Date();
      }
      return { rows: row ? [clone(row)] : [] };
    }

    if (cleanSql.includes('FROM background_jobs') && cleanSql.includes('AS pending_jobs')) {
      const now = Date.now();
      let pendingJobs = 0;
      let lockedJobs = 0;
      let expiredLeases = 0;
      let deadLetterJobs = 0;
      for (const job of db.background_jobs.values()) {
        if (job.status === 'PENDING') pendingJobs += 1;
        if (job.status === 'LOCKED') {
          lockedJobs += 1;
          if (job.locked_until && new Date(job.locked_until).getTime() <= now) {
            expiredLeases += 1;
          }
        }
        if (job.status === 'DEAD_LETTER') deadLetterJobs += 1;
      }
      return {
        rows: [
          {
            pending_jobs: pendingJobs,
            locked_jobs: lockedJobs,
            expired_leases: expiredLeases,
            dead_letter_jobs: deadLetterJobs
          }
        ]
      };
    }

    if (cleanSql.includes('FROM webhook_events') && cleanSql.includes('AS pending_webhooks')) {
      let pendingWebhooks = 0;
      let retryWebhooks = 0;
      let deadLetterWebhooks = 0;
      let deliveredWebhooks = 0;
      for (const wh of db.webhook_events.values()) {
        if (wh.status === 'PENDING') pendingWebhooks += 1;
        if (wh.status === 'FAILED') retryWebhooks += 1;
        if (wh.status === 'DEAD_LETTER') deadLetterWebhooks += 1;
        if (wh.status === 'DELIVERED') deliveredWebhooks += 1;
      }
      return {
        rows: [
          {
            pending_webhooks: pendingWebhooks,
            retry_webhooks: retryWebhooks,
            dead_letter_webhooks: deadLetterWebhooks,
            delivered_webhooks: deliveredWebhooks
          }
        ]
      };
    }

    // PHASE 3: GMAIL OAUTH STATES & CONNECTIONS
    if (cleanSql.startsWith('INSERT INTO gmail_oauth_states')) {
      const [id, state_hash, merchant_id, receiving_account_id, actor_id, return_url, expires_at] = params;
      const row = {
        id, state_hash, merchant_id, receiving_account_id, actor_id, return_url,
        expires_at: expires_at instanceof Date ? expires_at : new Date(expires_at),
        consumed_at: null,
        created_at: new Date()
      };
      db.gmail_oauth_states.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('UPDATE gmail_oauth_states SET consumed_at = NOW() WHERE state_hash = $1')) {
      const nowMs = Date.now();
      for (const s of db.gmail_oauth_states.values()) {
        if (s.state_hash === params[0] && !s.consumed_at && s.expires_at.getTime() > nowMs) {
          const updated = cow(db.gmail_oauth_states, s.id);
          updated.consumed_at = new Date();
          return { rows: [clone(updated)] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('INSERT INTO gmail_observer_connections')) {
      const [id, merchant_id, receiving_account_id, connected_email, scopes, oauth_status, encrypted_refresh_token, token_expires_at, is_enabled, metadataJson] = params;
      const now = new Date();
      let existing = null;
      for (const c of db.gmail_observer_connections.values()) {
        if (c.receiving_account_id === receiving_account_id) {
          existing = c;
          break;
        }
      }
      if (existing) {
        const upd = cow(db.gmail_observer_connections, existing.id);
        if (connected_email) upd.connected_email = connected_email;
        upd.scopes = Array.isArray(scopes) ? [...scopes] : [];
        upd.oauth_status = oauth_status;
        if (encrypted_refresh_token) upd.encrypted_refresh_token = encrypted_refresh_token;
        upd.token_expires_at = token_expires_at ? new Date(token_expires_at) : null;
        upd.consent_granted_at = upd.consent_granted_at || now;
        upd.consent_revoked_at = null;
        upd.is_enabled = Boolean(is_enabled);
        upd.last_error = null;
        upd.consecutive_errors = 0;
        upd.metadata = { ...(upd.metadata || {}), ...JSON.parse(metadataJson || '{}') };
        upd.updated_at = now;
        return { rows: [clone(upd)] };
      }
      const row = {
        id, merchant_id, receiving_account_id, connected_email,
        scopes: Array.isArray(scopes) ? [...scopes] : [],
        oauth_status, encrypted_refresh_token,
        token_expires_at: token_expires_at ? new Date(token_expires_at) : null,
        consent_granted_at: now, consent_revoked_at: null,
        is_enabled: Boolean(is_enabled), last_polled_at: null, last_observation_at: null,
        last_error: null, emails_observed_count: 0, consecutive_errors: 0,
        metadata: JSON.parse(metadataJson || '{}'),
        created_at: now, updated_at: now
      };
      db.gmail_observer_connections.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('SELECT * FROM gmail_observer_connections WHERE merchant_id = $1 AND receiving_account_id = $2')) {
      for (const c of db.gmail_observer_connections.values()) {
        if (c.merchant_id === params[0] && c.receiving_account_id === params[1]) return { rows: [clone(c)] };
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('SELECT * FROM gmail_observer_connections WHERE merchant_id = $1 ORDER BY')) {
      const rows = [...db.gmail_observer_connections.values()]
        .filter((c) => c.merchant_id === params[0])
        .sort((a, b) => a.created_at - b.created_at)
        .map(clone);
      return { rows };
    }

    if (cleanSql.startsWith("SELECT * FROM gmail_observer_connections WHERE oauth_status = 'CONNECTED'")) {
      const staleMs = Number(params[0] || 45) * 1000;
      const limit = Number(params[1] || 50);
      const cutoff = Date.now() - staleMs;
      const rows = [...db.gmail_observer_connections.values()]
        .filter((c) => c.oauth_status === 'CONNECTED' && c.is_enabled && c.encrypted_refresh_token && (!c.last_polled_at || c.last_polled_at.getTime() <= cutoff))
        .sort((a, b) => (a.last_polled_at?.getTime() || 0) - (b.last_polled_at?.getTime() || 0))
        .slice(0, limit)
        .map(clone);
      return { rows };
    }

    if (cleanSql.startsWith('UPDATE gmail_observer_connections SET last_polled_at = NOW(), last_observation_at =')) {
      const [merchant_id, receiving_account_id, count] = params;
      for (const c of db.gmail_observer_connections.values()) {
        if (c.merchant_id === merchant_id && c.receiving_account_id === receiving_account_id) {
          const upd = cow(db.gmail_observer_connections, c.id);
          const now = new Date();
          upd.last_polled_at = now;
          if (Number(count) > 0) upd.last_observation_at = now;
          upd.emails_observed_count += Number(count || 0);
          upd.consecutive_errors = 0;
          upd.last_error = null;
          upd.updated_at = now;
          return { rows: [clone(upd)] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE gmail_observer_connections SET last_polled_at = NOW(), consecutive_errors =')) {
      const [merchant_id, receiving_account_id, errMsg, nextStatus] = params;
      for (const c of db.gmail_observer_connections.values()) {
        if (c.merchant_id === merchant_id && c.receiving_account_id === receiving_account_id) {
          const upd = cow(db.gmail_observer_connections, c.id);
          upd.last_polled_at = new Date();
          upd.consecutive_errors += 1;
          upd.last_error = errMsg;
          if (nextStatus) upd.oauth_status = nextStatus;
          upd.updated_at = new Date();
          return { rows: [clone(upd)] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith("UPDATE gmail_observer_connections SET oauth_status = 'REVOKED'")) {
      const [merchant_id, receiving_account_id, reason] = params;
      for (const c of db.gmail_observer_connections.values()) {
        if (c.merchant_id === merchant_id && c.receiving_account_id === receiving_account_id) {
          const upd = cow(db.gmail_observer_connections, c.id);
          const now = new Date();
          upd.oauth_status = 'REVOKED';
          upd.is_enabled = false;
          upd.encrypted_refresh_token = null;
          upd.consent_revoked_at = now;
          upd.last_error = reason;
          upd.updated_at = now;
          return { rows: [clone(upd)] };
        }
      }
      return { rows: [] };
    }

    // OBSERVER PROCESSED MESSAGES
    if (cleanSql.startsWith('SELECT external_message_id FROM observer_processed_messages')) {
      const [receiving_account_id, source, ids] = params;
      const wanted = new Set(Array.isArray(ids) ? ids : []);
      const rows = [];
      for (const extId of wanted) {
        if (db.observer_processed_by_key.has(`${receiving_account_id}::${source}::${extId}`)) {
          rows.push({ external_message_id: extId });
        }
      }
      return { rows };
    }

    if (cleanSql.startsWith('INSERT INTO observer_processed_messages')) {
      const [id, merchant_id, receiving_account_id, source, external_message_id] = params;
      const key = `${receiving_account_id}::${source}::${external_message_id}`;
      if (db.observer_processed_by_key.has(key)) return { rows: [] };
      const row = { id, merchant_id, receiving_account_id, source, external_message_id, processed_at: new Date() };
      db.observer_processed_messages.set(id, row);
      db.observer_processed_by_key.set(key, id);
      return { rows: [clone(row)] };
    }

    // ANDROID PAIRING & DEVICES
    if (cleanSql.startsWith('INSERT INTO android_device_pairing_sessions')) {
      const [id, token_hash, merchant_id, receiving_account_id, allowed_capture_mode, consent_text, expires_at] = params;
      const row = {
        id, token_hash, merchant_id, receiving_account_id, allowed_capture_mode, consent_text,
        expires_at: expires_at instanceof Date ? expires_at : new Date(expires_at),
        consumed_at: null, consumed_device_id: null, created_at: new Date()
      };
      db.android_device_pairing_sessions.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('SELECT * FROM android_device_pairing_sessions WHERE token_hash = $1')) {
      const nowMs = Date.now();
      for (const s of db.android_device_pairing_sessions.values()) {
        if (s.token_hash === params[0] && !s.consumed_at && s.expires_at.getTime() > nowMs) {
          return { rows: [clone(s)] };
        }
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('UPDATE android_device_pairing_sessions SET consumed_at = NOW()')) {
      const s = cow(db.android_device_pairing_sessions, params[0]);
      if (s) {
        s.consumed_at = new Date();
        s.consumed_device_id = params[1];
      }
      return { rows: [] };
    }

    if (cleanSql.startsWith('INSERT INTO android_observer_devices')) {
      const [id, merchant_id, receiving_account_id, device_name, device_model, capture_mode, app_flavor, secret_hash, device_secret_encrypted] = params;
      const now = new Date();
      const row = {
        id, merchant_id, receiving_account_id, device_name, device_model, capture_mode, app_flavor,
        secret_hash, device_secret_encrypted, is_active: true, consent_granted_at: now,
        revoked_at: null, revoked_reason: null, last_heartbeat_at: null, last_observation_at: null,
        last_error: null, messages_observed_count: 0, created_at: now, updated_at: now
      };
      db.android_observer_devices.set(id, row);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('SELECT * FROM android_observer_devices WHERE id = $1')) {
      const d = db.android_observer_devices.get(params[0]);
      return { rows: d ? [clone(d)] : [] };
    }

    if (cleanSql.startsWith('SELECT * FROM android_observer_devices WHERE merchant_id = $1')) {
      const filterRa = params.length > 1 ? params[1] : null;
      const rows = [...db.android_observer_devices.values()]
        .filter((d) => d.merchant_id === params[0] && (!filterRa || d.receiving_account_id === filterRa))
        .sort((a, b) => b.created_at - a.created_at)
        .map(clone);
      return { rows };
    }

    if (cleanSql.startsWith('UPDATE android_observer_devices SET last_heartbeat_at = NOW(), last_error = $2')) {
      const d = cow(db.android_observer_devices, params[0]);
      if (!d || !d.is_active) return { rows: [] };
      d.last_heartbeat_at = new Date();
      d.last_error = params[1];
      d.updated_at = new Date();
      return { rows: [clone(d)] };
    }

    if (cleanSql.startsWith('UPDATE android_observer_devices SET last_observation_at = NOW()')) {
      const d = cow(db.android_observer_devices, params[0]);
      if (!d || !d.is_active) return { rows: [] };
      const now = new Date();
      d.last_observation_at = now;
      d.last_heartbeat_at = now;
      d.messages_observed_count += 1;
      d.last_error = null;
      d.updated_at = now;
      return { rows: [clone(d)] };
    }

    if (cleanSql.startsWith('UPDATE android_observer_devices SET is_active = FALSE, revoked_at = NOW()')) {
      const [id, merchant_id, reason] = params;
      const d = cow(db.android_observer_devices, id);
      if (!d || d.merchant_id !== merchant_id) return { rows: [] };
      const now = new Date();
      d.is_active = false;
      d.revoked_at = now;
      d.revoked_reason = reason;
      d.device_secret_encrypted = null;
      d.updated_at = now;
      return { rows: [clone(d)] };
    }

    // PROVIDER WEBHOOK DELIVERIES
    if (cleanSql.startsWith('INSERT INTO provider_webhook_deliveries')) {
      const [id, provider, external_event_id, external_order_id, payment_order_id, event_type] = params;
      const key = `${provider}::${external_event_id}`;
      if (db.provider_webhooks_by_key.has(key)) return { rows: [] };
      const row = {
        id, provider, external_event_id, external_order_id, payment_order_id, event_type,
        status: 'PROCESSING', created_at: new Date(), completed_at: null
      };
      db.provider_webhook_deliveries.set(id, row);
      db.provider_webhooks_by_key.set(key, id);
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith('SELECT * FROM provider_webhook_deliveries WHERE provider = $1 AND external_event_id = $2')) {
      const id = db.provider_webhooks_by_key.get(`${params[0]}::${params[1]}`);
      return { rows: id ? [clone(db.provider_webhook_deliveries.get(id))] : [] };
    }

    if (cleanSql.startsWith("UPDATE provider_webhook_deliveries SET status = 'PROCESSING', completed_at = NULL")) {
      const row = cow(db.provider_webhook_deliveries, params[0]);
      if (!row || row.status !== 'FAILED') return { rows: [] };
      row.status = 'PROCESSING';
      row.completed_at = null;
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith("UPDATE provider_webhook_deliveries SET status = 'COMPLETED'")) {
      const row = cow(db.provider_webhook_deliveries, params[0]);
      if (!row) return { rows: [] };
      row.status = 'COMPLETED';
      if (params[1]) row.payment_order_id = params[1];
      row.completed_at = new Date();
      return { rows: [clone(row)] };
    }

    if (cleanSql.startsWith("UPDATE provider_webhook_deliveries SET status = 'FAILED'")) {
      const row = cow(db.provider_webhook_deliveries, params[0]);
      if (!row) return { rows: [] };
      row.status = 'FAILED';
      return { rows: [clone(row)] };
    }

    throw new Error(`InMemoryPostgresEmulator unhandled SQL: ${cleanSql}`);
  }
}

class InMemoryPoolClient {
  constructor(pool) {
    this.pool = pool;
    this._txSnapshot = null;
    this._releaseLock = null;
  }

  async query(sql, params = []) {
    const clean = String(sql).replace(/\s+/g, ' ').trim().toUpperCase();
    if (clean.startsWith('BEGIN')) {
      let release;
      const nextLock = new Promise((r) => { release = r; });
      const prev = this.pool._txQueue;
      this.pool._txQueue = prev.then(() => nextLock, () => nextLock);
      await prev;
      this._releaseLock = release;
      this._txSnapshot = cloneState(this.pool.state);
      return { rows: [] };
    }
    if (clean === 'COMMIT') {
      this._txSnapshot = null;
      if (this._releaseLock) {
        const rel = this._releaseLock;
        this._releaseLock = null;
        rel();
      }
      return { rows: [] };
    }
    if (clean === 'ROLLBACK') {
      if (this._txSnapshot) {
        this.pool.state = this._txSnapshot;
        this._txSnapshot = null;
      }
      if (this._releaseLock) {
        const rel = this._releaseLock;
        this._releaseLock = null;
        rel();
      }
      return { rows: [] };
    }

    return this.pool._execute(sql, params, null);
  }

  release() {
    if (this._releaseLock) {
      const rel = this._releaseLock;
      this._releaseLock = null;
      rel();
    }
  }
}

function enqueueOutboxFromTrigger(db, oldRow, newRow) {
  if (!oldRow || oldRow.status !== newRow.status) {
    const dedupKey = `order-status:${newRow.id}:v${newRow.version}:${newRow.status}`;
    for (const existing of db.background_jobs.values()) {
      if (existing.dedup_key === dedupKey) return;
    }
    const id = `job_${crypto.createHash('md5').update(`${dedupKey}:${Date.now()}:${Math.random()}`).digest('hex')}`;
    const now = new Date();
    db.background_jobs.set(id, {
      id,
      job_type: 'WEBHOOK_STATUS_DISPATCH',
      dedup_key: dedupKey,
      merchant_id: newRow.merchant_id,
      payment_order_id: newRow.id,
      payload: {
        paymentOrderId: newRow.id,
        merchantId: newRow.merchant_id,
        merchantOrderId: newRow.merchant_order_id,
        previousStatus: oldRow ? oldRow.status : null,
        newStatus: newRow.status,
        reservationHeld: newRow.reservation_held,
        amountPaise: String(newRow.amount_paise),
        version: newRow.version
      },
      status: 'PENDING',
      attempts: 0,
      max_attempts: 8,
      run_at: now,
      locked_by: null,
      locked_until: null,
      last_error: null,
      completed_at: null,
      created_at: now,
      updated_at: now
    });
  }
}

function findMaxParamIndex(sql) {
  let max = 0;
  for (const m of sql.matchAll(/\$(\d+)/g)) {
    const n = Number(m[1]);
    if (n > max) max = n;
  }
  return max;
}

function createEmptyState() {
  return {
    schema_migrations: [],
    merchants: new Map(),
    merchant_credentials: new Map(),
    receiving_accounts: new Map(),
    payment_orders: new Map(),
    payment_attempts: new Map(),
    utr_references: new Map(),
    utr_by_account: new Map(),
    transaction_observations: new Map(),
    idempotency_records: new Map(),
    idempotency_by_composite: new Map(),
    webhook_events: new Map(),
    webhooks_by_delivery: new Map(),
    background_jobs: new Map(),
    reconciliation_records: new Map(),
    bank_statement_imports: new Map(),
    statement_imports_by_hash: new Map(),
    bank_statement_lines: new Map(),
    statement_by_hash: new Map(),
    gmail_oauth_states: new Map(),
    gmail_observer_connections: new Map(),
    observer_processed_messages: new Map(),
    observer_processed_by_key: new Map(),
    android_device_pairing_sessions: new Map(),
    android_observer_devices: new Map(),
    provider_webhook_deliveries: new Map(),
    provider_webhooks_by_key: new Map(),
    audit_logs: []
  };
}

function cow(map, key) {
  const cur = map.get(key);
  if (!cur) return null;
  const copy = clone(cur);
  map.set(key, copy);
  return copy;
}

function cloneState(state) {
  return {
    schema_migrations: state.schema_migrations.slice(),
    merchants: new Map(state.merchants),
    merchant_credentials: new Map(state.merchant_credentials),
    receiving_accounts: new Map(state.receiving_accounts),
    payment_orders: new Map(state.payment_orders),
    payment_attempts: new Map(state.payment_attempts),
    utr_references: new Map(state.utr_references),
    utr_by_account: new Map(state.utr_by_account),
    transaction_observations: new Map(state.transaction_observations),
    idempotency_records: new Map(state.idempotency_records),
    idempotency_by_composite: new Map(state.idempotency_by_composite),
    webhook_events: new Map(state.webhook_events),
    webhooks_by_delivery: new Map(state.webhooks_by_delivery),
    background_jobs: new Map(state.background_jobs),
    reconciliation_records: new Map(state.reconciliation_records),
    bank_statement_imports: new Map(state.bank_statement_imports),
    statement_imports_by_hash: new Map(state.statement_imports_by_hash),
    bank_statement_lines: new Map(state.bank_statement_lines),
    statement_by_hash: new Map(state.statement_by_hash),
    gmail_oauth_states: new Map(state.gmail_oauth_states),
    gmail_observer_connections: new Map(state.gmail_observer_connections),
    observer_processed_messages: new Map(state.observer_processed_messages),
    observer_processed_by_key: new Map(state.observer_processed_by_key),
    android_device_pairing_sessions: new Map(state.android_device_pairing_sessions),
    android_observer_devices: new Map(state.android_observer_devices),
    provider_webhook_deliveries: new Map(state.provider_webhook_deliveries),
    provider_webhooks_by_key: new Map(state.provider_webhooks_by_key),
    audit_logs: state.audit_logs.slice()
  };
}

function clone(val) {
  if (val === null || val === undefined || typeof val !== 'object') return val;
  if (val instanceof Date) return new Date(val.getTime());
  if (Array.isArray(val)) return val.map(clone);
  const out = {};
  for (const k of Object.keys(val)) {
    const v = val[k];
    if (v instanceof Date) {
      out[k] = new Date(v.getTime());
    } else if (Array.isArray(v)) {
      out[k] = v.map(clone);
    } else if (v && typeof v === 'object') {
      out[k] = { ...v };
    } else {
      out[k] = v;
    }
  }
  return out;
}

function pgUniqueError(constraint) {
  const err = new Error(`duplicate key value violates unique constraint "${constraint}"`);
  err.code = '23505';
  err.constraint = constraint;
  return err;
}

function pgFkError(constraint) {
  const err = new Error(`violates foreign key constraint "${constraint}"`);
  err.code = '23503';
  err.constraint = constraint;
  return err;
}

function pgCheckError(constraint, val) {
  const err = new Error(`new row violates check constraint "${constraint}" (value=${String(val)})`);
  err.code = '23514';
  err.constraint = constraint;
  return err;
}
