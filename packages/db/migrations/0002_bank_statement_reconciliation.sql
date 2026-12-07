-- ============================================================================
-- YouPI-PG Phase 1.5 — V2 Bank Statement Reconciliation Ledger (Additive)
-- ============================================================================

CREATE TABLE IF NOT EXISTS bank_statement_lines (
  id TEXT PRIMARY KEY,
  merchant_id TEXT NOT NULL,
  receiving_account_id TEXT NOT NULL,
  source_hash TEXT NOT NULL,
  booked_on DATE NOT NULL,
  amount_paise BIGINT NOT NULL CHECK (amount_paise > 0),
  currency TEXT NOT NULL DEFAULT 'INR',
  direction TEXT NOT NULL CHECK (direction IN ('CREDIT', 'DEBIT')),
  utr TEXT,
  narration TEXT NOT NULL,
  match_status TEXT NOT NULL DEFAULT 'UNMATCHED'
    CHECK (match_status IN ('UNMATCHED', 'RECONCILED', 'CONFLICT', 'IGNORED')),
  match_reason TEXT,
  payment_order_id TEXT,
  imported_by TEXT,
  imported_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (receiving_account_id, merchant_id)
    REFERENCES receiving_accounts(id, merchant_id) ON DELETE CASCADE,
  FOREIGN KEY (payment_order_id, merchant_id)
    REFERENCES payment_orders(id, merchant_id) ON DELETE SET NULL,
  UNIQUE (receiving_account_id, source_hash)
);

CREATE INDEX IF NOT EXISTS idx_bank_statement_lines_account_status
  ON bank_statement_lines(receiving_account_id, match_status, imported_at DESC);

CREATE INDEX IF NOT EXISTS idx_bank_statement_lines_utr
  ON bank_statement_lines(receiving_account_id, utr)
  WHERE utr IS NOT NULL;
