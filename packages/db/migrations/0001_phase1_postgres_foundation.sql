-- StayKosh x YouPI-PG Phase 1 Foundation Schema (PostgreSQL 17)
-- Strict tenant isolation, DB-enforced idempotency, concurrent multi-order attempts,
-- transactional background_jobs outbox, and complete 12-state lifecycle.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  checksum TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS merchants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT,
  status TEXT NOT NULL DEFAULT 'ACTIVE'
    CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DISABLED')),
  webhook_url TEXT,
  webhook_secret_encrypted TEXT,
  fee_mode TEXT NOT NULL DEFAULT 'SUBSCRIPTION',
  default_expiry_seconds INTEGER NOT NULL DEFAULT 300
    CHECK (default_expiry_seconds BETWEEN 30 AND 3600),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Dedicated merchant API authentication credentials table.
-- Strictly separated from webhook_secret_encrypted so webhook HMAC secrets are never
-- accepted or confused as API keys.
CREATE TABLE IF NOT EXISTS merchant_credentials (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
  key_id TEXT NOT NULL UNIQUE,
  key_hash TEXT NOT NULL,
  environment TEXT NOT NULL DEFAULT 'LIVE'
    CHECK (environment IN ('LIVE', 'TEST')),
  scopes TEXT[] NOT NULL DEFAULT ARRAY['payments:read', 'payments:write']::text[],
  status TEXT NOT NULL DEFAULT 'ACTIVE'
    CHECK (status IN ('ACTIVE', 'REVOKED')),
  expires_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_merchant_credentials_lookup
  ON merchant_credentials(merchant_id, status);

CREATE TABLE IF NOT EXISTS receiving_accounts (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
  label TEXT NOT NULL,
  vpa TEXT NOT NULL,
  payee_name TEXT NOT NULL,
  provider_name TEXT,
  bank_account_last4 TEXT,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  is_primary BOOLEAN NOT NULL DEFAULT FALSE,
  concurrency_mode TEXT NOT NULL DEFAULT 'MULTI_ORDER'
    CHECK (concurrency_mode IN ('MULTI_ORDER', 'SINGLE_SLOT_LEGACY')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (id, merchant_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_receiving_accounts_merchant_vpa
  ON receiving_accounts(merchant_id, LOWER(vpa));

CREATE TABLE IF NOT EXISTS payment_orders (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id),
  merchant_order_id TEXT NOT NULL,
  receiving_account_id TEXT NOT NULL,
  amount_paise BIGINT NOT NULL CHECK (amount_paise > 0),
  currency TEXT NOT NULL DEFAULT 'INR',
  status TEXT NOT NULL DEFAULT 'PENDING'
    CHECK (status IN (
      'INITIATED',
      'PENDING',
      'PROCESSING',
      'OBSERVED_SUCCESS',
      'PENDING_VERIFICATION',
      'RECONCILED',
      'FAILED',
      'EXPIRED',
      'CANCELLED',
      'MANUAL_REVIEW',
      'REFUND_PENDING',
      'REFUNDED'
    )),
  reservation_held BOOLEAN NOT NULL DEFAULT FALSE,
  client_channel TEXT NOT NULL DEFAULT 'WEB'
    CHECK (client_channel IN ('WEB', 'MOBILE', 'API')),
  idempotency_key TEXT,
  active_attempt_id TEXT,
  attempts_count INTEGER NOT NULL DEFAULT 0 CHECK (attempts_count >= 0),
  customer_ref TEXT,
  customer_email TEXT,
  customer_phone TEXT,
  return_url TEXT,
  callback_url TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  expires_at TIMESTAMPTZ NOT NULL,
  observed_at TIMESTAMPTZ,
  reconciled_at TIMESTAMPTZ,
  reconciled_by TEXT,
  cancelled_at TIMESTAMPTZ,
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id),
  UNIQUE (id, merchant_id),
  UNIQUE (merchant_id, merchant_order_id)
);

CREATE INDEX IF NOT EXISTS idx_payment_orders_merchant_status_exp
  ON payment_orders(merchant_id, status, expires_at);

CREATE INDEX IF NOT EXISTS idx_payment_orders_concurrent_match
  ON payment_orders(receiving_account_id, amount_paise, status, created_at);

CREATE INDEX IF NOT EXISTS idx_payment_orders_timeout_sweep
  ON payment_orders(status, expires_at)
  WHERE status IN ('INITIATED', 'PENDING', 'PROCESSING');

CREATE TABLE IF NOT EXISTS payment_attempts (
  id TEXT PRIMARY KEY,
  payment_order_id TEXT NOT NULL,
  merchant_id TEXT NOT NULL,
  receiving_account_id TEXT NOT NULL,
  attempt_number INTEGER NOT NULL CHECK (attempt_number >= 1),
  status TEXT NOT NULL DEFAULT 'PENDING'
    CHECK (status IN (
      'INITIATED',
      'PENDING',
      'PROCESSING',
      'OBSERVED_SUCCESS',
      'PENDING_VERIFICATION',
      'RECONCILED',
      'FAILED',
      'EXPIRED',
      'CANCELLED',
      'MANUAL_REVIEW'
    )),
  upi_tr_ref TEXT NOT NULL UNIQUE,
  upi_uri TEXT,
  client_channel TEXT NOT NULL DEFAULT 'WEB'
    CHECK (client_channel IN ('WEB', 'MOBILE', 'API')),
  utr TEXT,
  payer_vpa TEXT,
  failure_reason TEXT,
  submitted_by_customer_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (payment_order_id, merchant_id)
    REFERENCES payment_orders(id, merchant_id) ON DELETE CASCADE,
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id),
  UNIQUE (payment_order_id, attempt_number)
);

-- Guarantees only one open attempt exists per order at a time while preserving full history.
CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_attempts_one_open_per_order
  ON payment_attempts(payment_order_id)
  WHERE status IN ('INITIATED', 'PENDING', 'PROCESSING');

-- Guarantees strict 1-to-1 UTR ownership per receiving account.
CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_attempts_account_utr
  ON payment_attempts(receiving_account_id, utr)
  WHERE utr IS NOT NULL;

CREATE TABLE IF NOT EXISTS utr_references (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id),
  receiving_account_id TEXT NOT NULL,
  utr_normalized TEXT NOT NULL,
  amount_paise BIGINT NOT NULL CHECK (amount_paise > 0),
  first_source TEXT NOT NULL,
  payment_order_id TEXT,
  payment_attempt_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id),
  UNIQUE (receiving_account_id, utr_normalized)
);

CREATE TABLE IF NOT EXISTS transaction_observations (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id),
  receiving_account_id TEXT NOT NULL,
  source TEXT NOT NULL
    CHECK (source IN ('GMAIL', 'GOOGLE_MESSAGES', 'SMS_GATEWAY', 'BANK_STATEMENT', 'MANUAL_COUNTER', 'WEBHOOK_CALLBACK')),
  external_event_id TEXT,
  fingerprint TEXT NOT NULL,
  amount_paise BIGINT NOT NULL CHECK (amount_paise > 0),
  utr_normalized TEXT,
  upi_tr_ref TEXT,
  sender_vpa TEXT,
  attribution_status TEXT NOT NULL DEFAULT 'UNATTRIBUTED'
    CHECK (attribution_status IN ('UNATTRIBUTED', 'ATTRIBUTED', 'LATE_UNMATCHED', 'DUPLICATE_IGNORED', 'AMBIGUOUS')),
  matched_payment_order_id TEXT,
  matched_payment_attempt_id TEXT,
  ambiguity_reason TEXT,
  raw_payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  observed_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id),
  UNIQUE (receiving_account_id, fingerprint)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_observations_source_event
  ON transaction_observations(receiving_account_id, source, external_event_id)
  WHERE external_event_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_observations_unattributed_lookup
  ON transaction_observations(receiving_account_id, amount_paise, observed_at)
  WHERE attribution_status IN ('UNATTRIBUTED', 'AMBIGUOUS');

CREATE TABLE IF NOT EXISTS idempotency_records (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
  operation TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  response_status INTEGER,
  response_body JSONB,
  payment_order_id TEXT,
  locked_until TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '30 seconds'),
  completed_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '24 hours'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (merchant_id, operation, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_idempotency_expiry
  ON idempotency_records(expires_at);

CREATE TABLE IF NOT EXISTS webhook_events (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
  payment_order_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  delivery_key TEXT NOT NULL UNIQUE,
  payload JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING'
    CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED', 'DEAD_LETTER')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  last_http_status INTEGER,
  last_error TEXT,
  next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  delivered_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_webhook_events_pending
  ON webhook_events(status, next_attempt_at)
  WHERE status IN ('PENDING', 'FAILED');

CREATE TABLE IF NOT EXISTS background_jobs (
  id TEXT PRIMARY KEY,
  job_type TEXT NOT NULL,
  dedup_key TEXT UNIQUE,
  merchant_id TEXT,
  payment_order_id TEXT,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'PENDING'
    CHECK (status IN ('PENDING', 'LOCKED', 'COMPLETED', 'FAILED', 'DEAD_LETTER')),
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts INTEGER NOT NULL DEFAULT 8 CHECK (max_attempts >= 1),
  run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  locked_by TEXT,
  locked_until TIMESTAMPTZ,
  last_error TEXT,
  completed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_background_jobs_claim
  ON background_jobs(run_at, created_at)
  WHERE status = 'PENDING';

CREATE INDEX IF NOT EXISTS idx_background_jobs_stale_locks
  ON background_jobs(locked_until)
  WHERE status = 'LOCKED';

CREATE TABLE IF NOT EXISTS reconciliation_records (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id),
  payment_order_id TEXT NOT NULL,
  payment_attempt_id TEXT,
  source_type TEXT NOT NULL
    CHECK (source_type IN ('BANK_STATEMENT', 'ADMIN_MANUAL', 'LATE_PAYMENT_ESCALATION', 'REFUND_SETTLEMENT')),
  bank_reference_utr TEXT,
  previous_status TEXT NOT NULL,
  new_status TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  notes TEXT,
  evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (payment_order_id, merchant_id)
    REFERENCES payment_orders(id, merchant_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_reconciliation_records_order
  ON reconciliation_records(payment_order_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  merchant_id TEXT,
  actor_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_entity
  ON audit_logs(entity_type, entity_id, created_at DESC);

-- Transactional Outbox Trigger: ensures every payment_orders state transition atomically
-- records an outbox notification job in the same DB transaction, immune to app crashes.
CREATE OR REPLACE FUNCTION fn_enqueue_payment_order_outbox()
RETURNS TRIGGER AS $$
DECLARE
  v_dedup_key TEXT;
BEGIN
  IF (TG_OP = 'INSERT' OR NEW.status IS DISTINCT FROM OLD.status) THEN
    v_dedup_key := 'order-status:' || NEW.id || ':v' || NEW.version || ':' || NEW.status;
    INSERT INTO background_jobs (
      id,
      job_type,
      dedup_key,
      merchant_id,
      payment_order_id,
      payload,
      status,
      run_at
    ) VALUES (
      'job_' || md5(v_dedup_key || clock_timestamp()::text),
      'WEBHOOK_STATUS_DISPATCH',
      v_dedup_key,
      NEW.merchant_id,
      NEW.id,
      jsonb_build_object(
        'paymentOrderId', NEW.id,
        'merchantId', NEW.merchant_id,
        'merchantOrderId', NEW.merchant_order_id,
        'previousStatus', CASE WHEN TG_OP = 'UPDATE' THEN OLD.status ELSE NULL END,
        'newStatus', NEW.status,
        'reservationHeld', NEW.reservation_held,
        'amountPaise', NEW.amount_paise::text,
        'version', NEW.version
      ),
      'PENDING',
      NOW()
    )
    ON CONFLICT (dedup_key) DO NOTHING;
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_payment_orders_outbox ON payment_orders;
CREATE TRIGGER trg_payment_orders_outbox
  AFTER INSERT OR UPDATE OF status ON payment_orders
  FOR EACH ROW
  EXECUTE FUNCTION fn_enqueue_payment_order_outbox();
