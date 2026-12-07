import crypto from 'node:crypto';
import { PaymentStatus, ActorRole } from '@youpi/common';
import {
  DomainError,
  DuplicateUtrError,
  PgMerchantRepository,
  PgPaymentOrderRepository,
  PgObservationRepository,
  newId
} from '@youpi/db/pg';
import { parseStatementCsv, MAX_STATEMENT_BYTES, MAX_STATEMENT_ROWS } from './statement-parser.js';
import { calendarDateInIndia, STATEMENT_POSTING_DAYS } from './statement-reconciliation.js';

function addCalendarDays(isoDate, days) {
  const [year, month, day] = isoDate.split('-').map(Number);
  const date = new Date(Date.UTC(year, month - 1, day));
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

function buildSourceHash(receivingAccountId, line) {
  const parts = [
    receivingAccountId,
    line.bookedOn || '',
    String(line.amountPaise),
    line.direction,
    line.utr || '',
    line.referenceCount,
    line.narration
  ];
  if (Number(line.occurrenceIndex || 0) > 0) {
    parts.push(`occ:${Number(line.occurrenceIndex)}`);
  }
  return crypto
    .createHash('sha256')
    .update(parts.join('|'))
    .digest('hex');
}

/**
 * PostgreSQL-native V2 bank statement CSV importer and reconciliation service.
 *
 * Security & financial invariants:
 * - Credit-only settlement; debits are cleanly recorded as `IGNORED`.
 * - Integer paise comparison (`BigInt`), strict INR currency match.
 * - Requires exact single 12-digit UTR/reference binding (`utr_references` or `payment_attempts.utr`);
 *   NEVER performs amount-only or FIFO fallback guessing across concurrent identical-amount orders!
 * - Enforces IST calendar posting window (`observed_on <= booked_on <= observed_on + STATEMENT_POSTING_DAYS`).
 * - Idempotent deduplication by `(receiving_account_id, source_hash)`.
 */
export class PgStatementReconciliationService {
  /**
   * @param {import('@youpi/db').PgDatabase} pgDb
   * @param {{
   *   merchantRepo?: PgMerchantRepository,
   *   orderRepo?: PgPaymentOrderRepository,
   *   observationRepo?: PgObservationRepository,
   *   postingWindowDays?: number
   * }} [deps]
   */
  constructor(pgDb, deps = {}) {
    if (!pgDb) {
      throw new Error('PgStatementReconciliationService requires a PostgreSQL PgDatabase instance');
    }
    this.db = pgDb;
    this.merchantRepo = deps.merchantRepo || new PgMerchantRepository(pgDb);
    this.orderRepo = deps.orderRepo || new PgPaymentOrderRepository(pgDb);
    this.observationRepo = deps.observationRepo || new PgObservationRepository(pgDb);
    this.postingWindowDays = Number(deps.postingWindowDays ?? STATEMENT_POSTING_DAYS);
  }

  async importCsv({
    merchantId,
    receivingAccountId,
    csvText,
    actorId = 'admin-statement-importer'
  }) {
    if (!merchantId || !String(merchantId).trim() || !receivingAccountId || !String(receivingAccountId).trim()) {
      throw new DomainError('merchantId and receivingAccountId are required', 'INVALID_REQUEST', 400);
    }
    if (typeof csvText !== 'string' || !csvText.trim()) {
      throw new DomainError('Non-empty csvText is required', 'EMPTY_CSV', 400);
    }

    const cleanMerchantId = String(merchantId).trim();
    const cleanReceivingAccountId = String(receivingAccountId).trim();
    const fileHash = crypto.createHash('sha256').update(csvText, 'utf8').digest('hex');

    const parsed = parseStatementCsv(csvText, {
      maxRows: MAX_STATEMENT_ROWS,
      maxBytes: MAX_STATEMENT_BYTES
    });
    if (parsed.error) {
      throw new DomainError(`Invalid bank statement CSV: ${parsed.error}`, parsed.error, 400, {
        fileHash,
        totalDataRows: parsed.totalDataRows || 0
      });
    }
    if (parsed.malformedRows && parsed.malformedRows.length > 0) {
      throw new DomainError(
        `Bank statement CSV contains ${parsed.malformedRows.length} malformed row(s); entire import rejected atomically`,
        'MALFORMED_CSV_ROWS',
        400,
        {
          totalRows: parsed.totalDataRows,
          acceptedRows: parsed.lines.length,
          rejectedRows: parsed.malformedRows.length,
          malformedRows: parsed.malformedRows
        }
      );
    }
    if (parsed.lines.length === 0) {
      throw new DomainError('Bank statement CSV contains no transaction rows', 'EMPTY_STATEMENT_ROWS', 400);
    }

    // Detect duplicate credit UTRs within the same statement file before starting DB mutations,
    // and assign deterministic occurrenceIndex so identical non-UTR rows (e.g., identical fee debits)
    // hash distinctly within the batch without hitting source_hash 23505.
    const seenCreditUtrs = new Map();
    const batchLineOccurrences = new Map();
    for (const line of parsed.lines) {
      if (line.direction === 'CREDIT' && line.utr) {
        const cleanLineUtr = String(line.utr).trim().toUpperCase();
        if (seenCreditUtrs.has(cleanLineUtr)) {
          throw new DuplicateUtrError(
            `Duplicate credit UTR ${cleanLineUtr} in statement CSV (rows ${seenCreditUtrs.get(cleanLineUtr)} and ${line.rowNumber}); entire import rejected`,
            {
              scope: 'BANK_STATEMENT_SAME_FILE',
              utr: cleanLineUtr,
              firstRowNumber: seenCreditUtrs.get(cleanLineUtr),
              rowNumber: line.rowNumber
            }
          );
        }
        seenCreditUtrs.set(cleanLineUtr, line.rowNumber);
      }
      const baseKey = [
        line.bookedOn || '',
        String(line.amountPaise),
        line.direction,
        line.utr || '',
        line.referenceCount,
        line.narration
      ].join('|');
      const occ = batchLineOccurrences.get(baseKey) || 0;
      batchLineOccurrences.set(baseKey, occ + 1);
      line.occurrenceIndex = occ;
    }

    // Execute the entire import batch inside ONE ACID PostgreSQL transaction so any error
    // halfway through rolls back every line, order state transition, UTR claim, and audit entry.
    return this.db.withTransaction(async (client) => {
      const receivingAccount = await this.merchantRepo.findReceivingAccountById(
        cleanMerchantId,
        cleanReceivingAccountId,
        client
      );
      if (!receivingAccount) {
        const otherAccount = await this.db.queryOne(
          `SELECT id, merchant_id FROM receiving_accounts WHERE id = $1 LIMIT 1`,
          [cleanReceivingAccountId],
          client
        );
        if (otherAccount && otherAccount.merchant_id !== cleanMerchantId) {
          throw new DomainError(
            'Receiving account belongs to a different merchant',
            'RECEIVING_ACCOUNT_TENANT_MISMATCH',
            403
          );
        }
        throw new DomainError(
          'Receiving account not found for merchant',
          'RECEIVING_ACCOUNT_NOT_FOUND',
          404
        );
      }

      const importId = newId('imp');
      const insertedImport = await this.db.queryOne(
        `INSERT INTO bank_statement_imports (
          id, merchant_id, receiving_account_id, file_hash, status,
          total_rows, accepted_rows, rejected_rows, imported_by
        ) VALUES ($1, $2, $3, $4, 'COMPLETED', $5, $6, 0, $7)
        ON CONFLICT (receiving_account_id, file_hash) DO NOTHING
        RETURNING *`,
        [
          importId,
          cleanMerchantId,
          cleanReceivingAccountId,
          fileHash,
          parsed.totalDataRows,
          parsed.lines.length,
          actorId
        ],
        client
      );

      if (!insertedImport) {
        const existingImport = await this.db.queryOne(
          `SELECT * FROM bank_statement_imports
           WHERE receiving_account_id = $1 AND file_hash = $2
           FOR UPDATE`,
          [cleanReceivingAccountId, fileHash],
          client
        );
        const existingLines = await this.db.queryAll(
          `SELECT * FROM bank_statement_lines
           WHERE import_id = $1
           ORDER BY row_number ASC, imported_at ASC`,
          [existingImport.id],
          client
        );
        const replayLines = existingLines.map((row) => ({
          rowNumber: row.row_number ?? null,
          outcome: row.match_status === 'RECONCILED' ? 'DUPLICATE' : row.match_status,
          matchStatus: row.match_status,
          matchReason: row.match_reason || (row.match_status === 'RECONCILED' ? 'ALREADY_RECONCILED' : null),
          paymentOrderId: row.payment_order_id || null,
          statementLineId: row.id,
          utr: row.utr || null
        }));
        const duplicateCount = replayLines.filter((r) => r.outcome === 'DUPLICATE').length;
        return {
          idempotentReplay: true,
          importId: existingImport.id,
          fileHash,
          merchantId: cleanMerchantId,
          receivingAccountId: cleanReceivingAccountId,
          totalRows: Number(existingImport.total_rows ?? replayLines.length),
          acceptedRows: Number(existingImport.accepted_rows ?? replayLines.length),
          rejectedRows: Number(existingImport.rejected_rows ?? 0),
          totalLines: replayLines.length,
          reconciled: 0,
          duplicates: duplicateCount,
          conflicts: Number(existingImport.conflict_count ?? 0),
          unmatched: Number(existingImport.unmatched_count ?? 0),
          ignored: Number(existingImport.ignored_count ?? 0),
          lines: replayLines
        };
      }

      const results = [];
      for (const line of parsed.lines) {
        const outcome = await this._applyLineInTransaction(
          {
            importId: insertedImport.id,
            merchantId: receivingAccount.merchantId,
            receivingAccountId: receivingAccount.id,
            line,
            actorId
          },
          client
        );
        results.push(outcome);
      }

      const reconciledCount = results.filter((r) => r.outcome === 'RECONCILED').length;
      const duplicateCount = results.filter((r) => r.outcome === 'DUPLICATE').length;
      const conflictCount = results.filter((r) => r.outcome === 'CONFLICT').length;
      const unmatchedCount = results.filter((r) => r.outcome === 'UNMATCHED').length;
      const ignoredCount = results.filter((r) => r.outcome === 'IGNORED').length;

      await this.db.query(
        `UPDATE bank_statement_imports
         SET reconciled_count = $2,
             duplicate_count = $3,
             conflict_count = $4,
             unmatched_count = $5,
             ignored_count = $6,
             updated_at = NOW()
         WHERE id = $1`,
        [insertedImport.id, reconciledCount, duplicateCount, conflictCount, unmatchedCount, ignoredCount],
        client
      );

      await this.observationRepo.recordAuditLog(
        {
          merchantId: receivingAccount.merchantId,
          actorType: ActorRole.RECONCILER,
          actorId,
          action: 'STATEMENT_IMPORT_COMPLETED',
          entityType: 'bank_statement_import',
          entityId: insertedImport.id,
          details: {
            receivingAccountId: receivingAccount.id,
            fileHash,
            totalRows: parsed.totalDataRows,
            acceptedRows: parsed.lines.length,
            rejectedRows: 0,
            reconciled: reconciledCount,
            conflicts: conflictCount,
            unmatched: unmatchedCount,
            ignored: ignoredCount
          }
        },
        client
      );

      return {
        idempotentReplay: false,
        importId: insertedImport.id,
        fileHash,
        merchantId: receivingAccount.merchantId,
        receivingAccountId: receivingAccount.id,
        totalRows: parsed.totalDataRows,
        acceptedRows: parsed.lines.length,
        rejectedRows: 0,
        totalLines: results.length,
        reconciled: reconciledCount,
        duplicates: duplicateCount,
        conflicts: conflictCount,
        unmatched: unmatchedCount,
        ignored: ignoredCount,
        lines: results
      };
    });
  }

  async _applyLineInTransaction({ importId, merchantId, receivingAccountId, line, actorId }, client) {
    const hash = buildSourceHash(receivingAccountId, line);
    const cleanUtr = line.utr ? String(line.utr).trim().toUpperCase() : null;

    const existingByHash = await this.db.queryOne(
      `SELECT * FROM bank_statement_lines
       WHERE receiving_account_id = $1 AND source_hash = $2
       FOR UPDATE`,
      [receivingAccountId, hash],
      client
    );
    if (existingByHash && existingByHash.import_id !== importId) {
      throw new DuplicateUtrError(
        `Statement row at line ${line.rowNumber} was already imported in another statement batch (${existingByHash.import_id || existingByHash.id})`,
        {
          scope: 'BANK_STATEMENT_LINE_DUPLICATE',
          rowNumber: line.rowNumber,
          utr: cleanUtr,
          existingImportId: existingByHash.import_id || null
        }
      );
    }

    if (line.direction === 'CREDIT' && cleanUtr) {
      const existingByUtr = await this.db.queryOne(
        `SELECT * FROM bank_statement_lines
         WHERE receiving_account_id = $1 AND utr = $2 AND direction = 'CREDIT'
         FOR UPDATE`,
        [receivingAccountId, cleanUtr],
        client
      );
      if (existingByUtr && existingByUtr.import_id !== importId) {
        throw new DuplicateUtrError(
          `Statement credit UTR ${cleanUtr} at row ${line.rowNumber} was already imported in another batch (${existingByUtr.import_id || existingByUtr.id})`,
          {
            scope: 'BANK_STATEMENT_UTR',
            rowNumber: line.rowNumber,
            utr: cleanUtr,
            existingImportId: existingByUtr.import_id || null
          }
        );
      }
    }

    const lineId = newId('stmt');
    const existing = await this.db.queryOne(
      `INSERT INTO bank_statement_lines (
        id, merchant_id, receiving_account_id, import_id, row_number, source_hash,
        booked_on, amount_paise, currency, direction, utr, narration,
        match_status, match_reason, payment_order_id, imported_by
      ) VALUES (
        $1, $2, $3, $4, $5, $6,
        $7::date, $8::bigint, 'INR', $9, $10, $11,
        'UNMATCHED', NULL, NULL, $12
      )
      RETURNING *`,
      [
        lineId,
        merchantId,
        receivingAccountId,
        importId,
        line.rowNumber ?? null,
        hash,
        line.bookedOn,
        String(line.amountPaise),
        line.direction,
        cleanUtr,
        line.narration,
        actorId
      ],
      client
    );

    const finish = async (matchStatus, matchReason, paymentOrderId = null, extra = {}) => {
      await this.db.query(
        `UPDATE bank_statement_lines
         SET match_status = $2,
             match_reason = $3,
             payment_order_id = $4,
             updated_at = NOW()
         WHERE id = $1`,
        [existing.id, matchStatus, matchReason, paymentOrderId],
        client
      );
      return {
        rowNumber: line.rowNumber ?? null,
        outcome: matchStatus,
        matchStatus,
        matchReason,
        paymentOrderId,
        statementLineId: existing.id,
        utr: cleanUtr,
        ...extra
      };
    };

    if (line.direction !== 'CREDIT') {
      return finish('IGNORED', 'DEBIT', null);
    }

    if (!cleanUtr) {
      const reason = line.referenceCount > 1 ? 'AMBIGUOUS_REFERENCE' : 'MISSING_REFERENCE';
      return finish('CONFLICT', reason, null);
    }

    const utrRef = await this.observationRepo.findUtrReference(receivingAccountId, cleanUtr, client);
    const utrAttempt = await this.orderRepo.findAttemptByAccountAndUtr(
      receivingAccountId,
      cleanUtr,
      { merchantId },
      client
    );

    if (
      utrRef &&
      utrAttempt &&
      utrRef.payment_order_id &&
      utrRef.payment_order_id !== utrAttempt.paymentOrderId
    ) {
      return finish('CONFLICT', 'UTR_OWNERSHIP_MISMATCH', null);
    }

    const targetOrderId =
      (utrRef && utrRef.merchant_id === merchantId ? utrRef.payment_order_id : null) ||
      utrAttempt?.paymentOrderId ||
      null;

    if (!targetOrderId) {
      await this.observationRepo.recordAuditLog(
        {
          merchantId,
          actorType: ActorRole.RECONCILER,
          actorId,
          action: 'STATEMENT_LINE_UNMATCHED',
          entityType: 'bank_statement_line',
          entityId: existing.id,
          details: {
            importId,
            rowNumber: line.rowNumber ?? null,
            receivingAccountId,
            utr: cleanUtr,
            amountPaise: String(line.amountPaise),
            bookedOn: line.bookedOn
          }
        },
        client
      );
      return finish('UNMATCHED', 'NO_MATCHING_UTR_ORDER', null);
    }

    const orderView = await this.orderRepo.findOrderWithAttempts(
      targetOrderId,
      { merchantId, forUpdate: true },
      client
    );
    if (!orderView) {
      return finish('UNMATCHED', 'ORDER_NOT_FOUND', null);
    }

    const order = orderView.order;
    const targetAttempt =
      orderView.attempts.find((a) => a.id === (utrAttempt?.id || utrRef?.payment_attempt_id)) ||
      orderView.activeAttempt;

    if ((order.currency || 'INR').toUpperCase() !== 'INR') {
      return finish('CONFLICT', 'CURRENCY_MISMATCH', null);
    }
    if (BigInt(order.amountPaise) !== BigInt(line.amountPaise)) {
      if ([PaymentStatus.OBSERVED_SUCCESS, PaymentStatus.PROCESSING, PaymentStatus.PENDING_VERIFICATION].includes(order.status)) {
        await this.orderRepo.transitionOrderState(
          {
            paymentOrderId: order.id,
            merchantId,
            nextStatus: PaymentStatus.MANUAL_REVIEW,
            actorRole: ActorRole.RECONCILER,
            actorId,
            reason: `STATEMENT_AMOUNT_MISMATCH_${order.amountPaise}_VS_${line.amountPaise}`,
            metadataPatch: { statementLineId: existing.id, statementAmountPaise: String(line.amountPaise) }
          },
          client
        );
      }
      return finish('CONFLICT', 'AMOUNT_MISMATCH', null);
    }

    if (order.status === PaymentStatus.RECONCILED) {
      return finish('RECONCILED', 'ALREADY_RECONCILED', order.id);
    }
    if ([PaymentStatus.REFUND_PENDING, PaymentStatus.REFUNDED].includes(order.status)) {
      return finish('CONFLICT', 'ORDER_ALREADY_REFUNDED', order.id);
    }

    const observedDate = calendarDateInIndia(order.observedAt || order.createdAt);
    const maxAllowedPostDate = observedDate ? addCalendarDays(observedDate, this.postingWindowDays) : null;
    if (!observedDate || !line.bookedOn || line.bookedOn < observedDate || line.bookedOn > maxAllowedPostDate) {
      if (order.status === PaymentStatus.OBSERVED_SUCCESS) {
        await this.orderRepo.transitionOrderState(
          {
            paymentOrderId: order.id,
            merchantId,
            nextStatus: PaymentStatus.MANUAL_REVIEW,
            actorRole: ActorRole.RECONCILER,
            actorId,
            reason: 'STATEMENT_DATE_OUTSIDE_WINDOW',
            metadataPatch: {
              statementLineId: existing.id,
              bookedOn: line.bookedOn,
              observedDate
            }
          },
          client
        );
      }
      return finish('CONFLICT', 'STATEMENT_DATE_OUTSIDE_WINDOW', null);
    }

    await this.observationRepo.claimUtrReference(
      {
        merchantId,
        receivingAccountId,
        utrNormalized: cleanUtr,
        amountPaise: order.amountPaise,
        firstSource: 'BANK_STATEMENT',
        paymentOrderId: order.id,
        paymentAttemptId: targetAttempt?.id || null
      },
      client
    );

    const transition = await this.orderRepo.transitionOrderState(
      {
        paymentOrderId: order.id,
        merchantId,
        nextStatus: PaymentStatus.RECONCILED,
        actorRole: ActorRole.RECONCILER,
        actorId,
        attemptId: targetAttempt?.id,
        utr: cleanUtr,
        reconciledBy: actorId,
        hasLateEvidence: [PaymentStatus.EXPIRED, PaymentStatus.CANCELLED].includes(order.status),
        metadataPatch: { statementLineId: existing.id, statementBookedOn: line.bookedOn }
      },
      client
    );

    if (transition.changed) {
      await this.observationRepo.recordReconciliation(
        {
          merchantId,
          receivingAccountId,
          paymentOrderId: order.id,
          paymentAttemptId: targetAttempt?.id || null,
          sourceType: 'BANK_STATEMENT',
          bankReferenceUtr: cleanUtr,
          previousStatus: transition.previousStatus,
          newStatus: PaymentStatus.RECONCILED,
          actorRole: ActorRole.RECONCILER,
          actorId,
          notes: `CSV statement import matched ${line.bookedOn}`,
          evidence: {
            importId,
            rowNumber: line.rowNumber ?? null,
            statementLineId: existing.id,
            sourceHash: hash,
            bookedOn: line.bookedOn
          }
        },
        client
      );
    }

    return finish('RECONCILED', 'BANK_STATEMENT_MATCH', order.id);
  }
}
