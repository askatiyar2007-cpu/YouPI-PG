-- ============================================================================
-- YouPI-PG Phase 1.7 — Additive Payment Safety, Reconciliation & Refund Integrity
-- ============================================================================

-- 1. C-01: Align reconciliation_records.source_type CHECK constraint with
--    all legitimate application attribution/reconciliation event types,
--    and add nullable tenant-scoped receiving_account_id for refund UTR scope.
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
      'LATE_PAYMENT_ESCALATION',
      'REFUND_SETTLEMENT',
      'AMBIGUOUS_OBSERVATION_HOLD',
      'RECONCILIATION_CONFLICT'
    )
  );

ALTER TABLE reconciliation_records
  ADD COLUMN IF NOT EXISTS receiving_account_id TEXT;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'reconciliation_records_receiving_account_fkey'
      AND conrelid = 'reconciliation_records'::regclass
  ) THEN
    ALTER TABLE reconciliation_records
      ADD CONSTRAINT reconciliation_records_receiving_account_fkey
      FOREIGN KEY (receiving_account_id, merchant_id)
      REFERENCES receiving_accounts(id, merchant_id);
  END IF;
END $$;

-- 2. C-04: Enforce database-level single settlement record per reconciled order
--    and unique completed refund UTR per receiving account.
CREATE UNIQUE INDEX IF NOT EXISTS uq_reconciliation_single_settlement_per_order
  ON reconciliation_records(payment_order_id)
  WHERE new_status = 'RECONCILED'
    AND source_type IN ('BANK_STATEMENT', 'ADMIN_MANUAL');

CREATE UNIQUE INDEX IF NOT EXISTS uq_reconciliation_refund_account_utr
  ON reconciliation_records(receiving_account_id, bank_reference_utr)
  WHERE source_type = 'REFUND_SETTLEMENT'
    AND new_status = 'REFUNDED'
    AND receiving_account_id IS NOT NULL
    AND bank_reference_utr IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_reconciliation_records_refund_utr
  ON reconciliation_records(merchant_id, bank_reference_utr)
  WHERE source_type = 'REFUND_SETTLEMENT'
    AND bank_reference_utr IS NOT NULL;

-- 3. C-03: Atomic bank statement batch import tracking + duplicate credit UTR guard.
CREATE TABLE IF NOT EXISTS bank_statement_imports (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL,
  receiving_account_id TEXT NOT NULL,
  file_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'COMPLETED'
    CHECK (status IN ('COMPLETED', 'FAILED')),
  total_rows INTEGER NOT NULL DEFAULT 0 CHECK (total_rows >= 0),
  accepted_rows INTEGER NOT NULL DEFAULT 0 CHECK (accepted_rows >= 0),
  rejected_rows INTEGER NOT NULL DEFAULT 0 CHECK (rejected_rows >= 0),
  reconciled_count INTEGER NOT NULL DEFAULT 0 CHECK (reconciled_count >= 0),
  duplicate_count INTEGER NOT NULL DEFAULT 0 CHECK (duplicate_count >= 0),
  conflict_count INTEGER NOT NULL DEFAULT 0 CHECK (conflict_count >= 0),
  unmatched_count INTEGER NOT NULL DEFAULT 0 CHECK (unmatched_count >= 0),
  ignored_count INTEGER NOT NULL DEFAULT 0 CHECK (ignored_count >= 0),
  errors JSONB NOT NULL DEFAULT '[]'::jsonb,
  imported_by TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id) ON DELETE CASCADE,
  UNIQUE (receiving_account_id, file_hash)
);

CREATE INDEX IF NOT EXISTS idx_bank_statement_imports_account_created
  ON bank_statement_imports(receiving_account_id, created_at DESC);

ALTER TABLE bank_statement_lines
  ADD COLUMN IF NOT EXISTS import_id TEXT REFERENCES bank_statement_imports(id) ON DELETE CASCADE,
  ADD COLUMN IF NOT EXISTS row_number INTEGER;

CREATE UNIQUE INDEX IF NOT EXISTS uq_bank_statement_credit_utr
  ON bank_statement_lines(receiving_account_id, utr)
  WHERE direction = 'CREDIT'
    AND utr IS NOT NULL;
