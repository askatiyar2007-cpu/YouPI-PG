-- ============================================================================
-- YouPI-PG Phase 3 — Authorised PA Providers, Central Gmail OAuth Observer V2,
-- and Compliant Android Notification / Sideload SMS Observer Devices (Additive)
-- ============================================================================

-- 1. Payment Provider Configuration per Receiving Account
ALTER TABLE receiving_accounts
  ADD COLUMN IF NOT EXISTS payment_mode TEXT NOT NULL DEFAULT 'DIRECT_UPI',
  ADD COLUMN IF NOT EXISTS provider_environment TEXT NOT NULL DEFAULT 'SANDBOX',
  ADD COLUMN IF NOT EXISTS provider_config JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS provider_credentials_encrypted TEXT;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'receiving_accounts_payment_mode_check'
      AND conrelid = 'receiving_accounts'::regclass
  ) THEN
    ALTER TABLE receiving_accounts
      ADD CONSTRAINT receiving_accounts_payment_mode_check
      CHECK (payment_mode IN ('DIRECT_UPI', 'CASHFREE_PG'));
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'receiving_accounts_provider_env_check'
      AND conrelid = 'receiving_accounts'::regclass
  ) THEN
    ALTER TABLE receiving_accounts
      ADD CONSTRAINT receiving_accounts_provider_env_check
      CHECK (provider_environment IN ('SANDBOX', 'LIVE'));
  END IF;
END $$;

-- 2. Provider Order & Attempt Correlation Metadata
ALTER TABLE payment_orders
  ADD COLUMN IF NOT EXISTS external_provider TEXT,
  ADD COLUMN IF NOT EXISTS external_provider_order_id TEXT,
  ADD COLUMN IF NOT EXISTS external_provider_session_id TEXT,
  ADD COLUMN IF NOT EXISTS settlement_source TEXT;

CREATE INDEX IF NOT EXISTS idx_payment_orders_external_provider_order
  ON payment_orders(external_provider, external_provider_order_id)
  WHERE external_provider IS NOT NULL AND external_provider_order_id IS NOT NULL;

ALTER TABLE payment_attempts
  ADD COLUMN IF NOT EXISTS external_provider TEXT,
  ADD COLUMN IF NOT EXISTS external_provider_payment_id TEXT,
  ADD COLUMN IF NOT EXISTS provider_payment_links JSONB;

-- 3. Extend reconciliation_records source_type & settlement unique index for PA-verified events
DO $$
DECLARE
  con_name TEXT;
BEGIN
  FOR con_name IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    WHERE t.relname = 'reconciliation_records'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%source_type%'
  LOOP
    EXECUTE format('ALTER TABLE reconciliation_records DROP CONSTRAINT IF EXISTS %I', con_name);
  END LOOP;
END $$;

ALTER TABLE reconciliation_records
  ADD CONSTRAINT reconciliation_records_source_type_check
  CHECK (
    source_type IN (
      'BANK_STATEMENT',
      'ADMIN_MANUAL',
      'PA_WEBHOOK_VERIFIED',
      'PA_API_VERIFIED',
      'LATE_PAYMENT_ESCALATION',
      'REFUND_SETTLEMENT',
      'AMBIGUOUS_OBSERVATION_HOLD',
      'RECONCILIATION_CONFLICT'
    )
  );

DROP INDEX IF EXISTS uq_reconciliation_single_settlement_per_order;
CREATE UNIQUE INDEX IF NOT EXISTS uq_reconciliation_single_settlement_per_order
  ON reconciliation_records(payment_order_id)
  WHERE new_status = 'RECONCILED'
    AND source_type IN ('BANK_STATEMENT', 'ADMIN_MANUAL', 'PA_WEBHOOK_VERIFIED', 'PA_API_VERIFIED');

-- 3b. Extend transaction_observations source CHECK constraint to include ANDROID_OBSERVER
DO $$
DECLARE
  con_name TEXT;
BEGIN
  FOR con_name IN
    SELECT c.conname
    FROM pg_constraint c
    JOIN pg_class t ON t.oid = c.conrelid
    WHERE t.relname = 'transaction_observations'
      AND c.contype = 'c'
      AND pg_get_constraintdef(c.oid) ILIKE '%source%'
  LOOP
    EXECUTE format('ALTER TABLE transaction_observations DROP CONSTRAINT IF EXISTS %I', con_name);
  END LOOP;
END $$;

ALTER TABLE transaction_observations
  ADD CONSTRAINT transaction_observations_source_check
  CHECK (
    source IN (
      'GMAIL',
      'GOOGLE_MESSAGES',
      'ANDROID_OBSERVER',
      'SMS_GATEWAY',
      'BANK_STATEMENT',
      'MANUAL_COUNTER',
      'WEBHOOK_CALLBACK'
    )
  );

-- 4. Central Google OAuth Connections (Encrypted Refresh Tokens per Receiving Account)
CREATE TABLE IF NOT EXISTS gmail_observer_connections (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
  receiving_account_id TEXT NOT NULL,
  connected_email TEXT,
  scopes TEXT[] NOT NULL DEFAULT ARRAY[
    'https://www.googleapis.com/auth/gmail.readonly',
    'https://www.googleapis.com/auth/userinfo.email'
  ]::text[],
  oauth_status TEXT NOT NULL DEFAULT 'DISCONNECTED'
    CHECK (oauth_status IN ('DISCONNECTED', 'CONNECTED', 'TOKEN_EXPIRED', 'REVOKED', 'ERROR')),
  encrypted_refresh_token TEXT,
  token_expires_at TIMESTAMPTZ,
  consent_granted_at TIMESTAMPTZ,
  consent_revoked_at TIMESTAMPTZ,
  is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
  last_polled_at TIMESTAMPTZ,
  last_observation_at TIMESTAMPTZ,
  last_error TEXT,
  emails_observed_count INTEGER NOT NULL DEFAULT 0 CHECK (emails_observed_count >= 0),
  consecutive_errors INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_errors >= 0),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id) ON DELETE CASCADE,
  UNIQUE (receiving_account_id)
);

CREATE INDEX IF NOT EXISTS idx_gmail_observer_pollable
  ON gmail_observer_connections(oauth_status, is_enabled, last_polled_at)
  WHERE oauth_status = 'CONNECTED' AND is_enabled = TRUE;

CREATE TABLE IF NOT EXISTS gmail_oauth_states (
  id TEXT PRIMARY KEY,
  state_hash TEXT NOT NULL UNIQUE,
  merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
  receiving_account_id TEXT NOT NULL,
  actor_id TEXT,
  return_url TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id) ON DELETE CASCADE
);

-- 5. Persistent Processed Observer Message Deduplication (Survives Restarts / Containers)
CREATE TABLE IF NOT EXISTS observer_processed_messages (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
  receiving_account_id TEXT NOT NULL,
  source TEXT NOT NULL
    CHECK (source IN ('GMAIL', 'GOOGLE_MESSAGES', 'SMS_GATEWAY', 'ANDROID_OBSERVER')),
  external_message_id TEXT NOT NULL,
  processed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id) ON DELETE CASCADE,
  UNIQUE (receiving_account_id, source, external_message_id)
);

-- 6. Compliant Android Companion Device Pairing & Signed Event Telemetry (V2 PostgreSQL)
CREATE TABLE IF NOT EXISTS android_device_pairing_sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
  receiving_account_id TEXT NOT NULL,
  allowed_capture_mode TEXT NOT NULL DEFAULT 'NOTIFICATION_LISTENER'
    CHECK (allowed_capture_mode IN ('NOTIFICATION_LISTENER', 'SIDELOAD_SMS')),
  consent_text TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  consumed_device_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS android_observer_devices (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL REFERENCES merchants(id) ON DELETE CASCADE,
  receiving_account_id TEXT NOT NULL,
  device_name TEXT NOT NULL,
  device_model TEXT,
  capture_mode TEXT NOT NULL DEFAULT 'NOTIFICATION_LISTENER'
    CHECK (capture_mode IN ('NOTIFICATION_LISTENER', 'SIDELOAD_SMS')),
  app_flavor TEXT NOT NULL DEFAULT 'play-safe'
    CHECK (app_flavor IN ('play-safe', 'sideload-sms')),
  secret_hash TEXT NOT NULL,
  device_secret_encrypted TEXT,
  is_active BOOLEAN NOT NULL DEFAULT TRUE,
  consent_granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at TIMESTAMPTZ,
  revoked_reason TEXT,
  last_heartbeat_at TIMESTAMPTZ,
  last_observation_at TIMESTAMPTZ,
  last_error TEXT,
  messages_observed_count INTEGER NOT NULL DEFAULT 0 CHECK (messages_observed_count >= 0),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_android_observer_devices_merchant
  ON android_observer_devices(merchant_id, receiving_account_id, is_active);

-- 7. Inbound PA Webhook Deduplication
CREATE TABLE IF NOT EXISTS provider_webhook_deliveries (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  external_event_id TEXT NOT NULL,
  external_order_id TEXT,
  payment_order_id TEXT,
  event_type TEXT,
  status TEXT NOT NULL DEFAULT 'PROCESSING'
    CHECK (status IN ('PROCESSING', 'COMPLETED', 'FAILED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ,
  UNIQUE (provider, external_event_id)
);
