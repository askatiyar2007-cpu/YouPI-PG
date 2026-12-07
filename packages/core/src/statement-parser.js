/**
 * Parses an operator-downloaded bank statement CSV and validates strict batch integrity.
 *
 * HDFC netbanking statements use Date, Narration, Chq./Ref.No., Value Dt,
 * Withdrawal Amt., Deposit Amt., Closing Balance. A UPI credit narration is
 * dash-separated and carries one 12-digit reference, for example
 * UPI-PAYEE-name@upi-IFSC-401537805904-NOTE.
 * Other INR exports are accepted when the header names a date, a narration,
 * and a deposit/credit column. There is no bank-feed client here.
 */

export const MAX_STATEMENT_ROWS = 2000;
export const MAX_STATEMENT_BYTES = 2 * 1024 * 1024; // 2 MiB

function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let inQuotes = false;
  const src = String(text || '');
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inQuotes) {
      if (c === '"') {
        if (src[i + 1] === '"') {
          cell += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        cell += c;
      }
      continue;
    }
    if (c === '"') {
      inQuotes = true;
    } else if (c === ',') {
      row.push(cell);
      cell = '';
    } else if (c === '\r' || c === '\n') {
      if (c === '\r' && src[i + 1] === '\n') {
        i += 1;
      }
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
    } else {
      cell += c;
    }
  }
  if (cell.length > 0 || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  return { rows, unclosedQuote: inQuotes };
}

function headerKey(value) {
  return String(value || '').toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

function classifyHeader(value) {
  const h = headerKey(value);
  if (!h) return null;
  if (h === 'date' || h === 'txn date' || h === 'transaction date' || h === 'tran date') return 'date';
  if (h === 'value dt' || h === 'value date' || h.startsWith('value dt')) return 'valueDate';
  if (h === 'narration' || h === 'description' || h.includes('particular') || h.includes('remark')) return 'narration';
  if (h.includes('withdrawal') || h === 'debit' || h.startsWith('debit ')) return 'debit';
  if (h.includes('deposit') || h === 'credit' || h.startsWith('credit ')) return 'credit';
  if (h === 'currency' || h === 'ccy' || h === 'curr') return 'currency';
  if (h === 'direction' || h === 'type' || h === 'cr dr' || h === 'dr cr') return 'direction';
  if (h.includes('chq') || h.includes('ref')) return 'ref';
  return null;
}

function columnMap(headerRow) {
  const map = {};
  headerRow.forEach((cell, index) => {
    const kind = classifyHeader(cell);
    if (kind && map[kind] === undefined) map[kind] = index;
  });
  if (map.date === undefined || map.narration === undefined || map.credit === undefined) return null;
  return map;
}

export function parseStatementAmountCell(raw) {
  const text = String(raw ?? '').trim();
  if (!text || text === '-') return { paise: 0, suffix: null };
  let working = text.replace(/[₹,\s]/g, '');
  let suffix = null;
  const suffixMatch = /(cr|dr)$/i.exec(working);
  if (suffixMatch) {
    suffix = suffixMatch[1].toUpperCase();
    working = working.slice(0, -2);
  }
  if (!working || !/^\d+(\.\d{1,2})?$/.test(working)) return null;
  const [whole, frac = ''] = working.split('.');
  const paise = Number(whole) * 100 + Number(frac.padEnd(2, '0'));
  if (!Number.isSafeInteger(paise)) return null;
  return { paise, suffix };
}

export function rupeesToPaise(raw) {
  const parsed = parseStatementAmountCell(raw);
  if (!parsed) return null;
  // Standalone rupeesToPaise never converts a debit ('DR') amount into positive credit paise
  if (parsed.paise > 0 && parsed.suffix === 'DR') return null;
  return parsed.paise;
}

function isValidCalendarDate(year, month, day) {
  if (!Number.isInteger(year) || !Number.isInteger(month) || !Number.isInteger(day)) return false;
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const probe = new Date(Date.UTC(year, month - 1, day));
  return (
    probe.getUTCFullYear() === year &&
    probe.getUTCMonth() === month - 1 &&
    probe.getUTCDate() === day
  );
}

export function parseStatementDate(raw) {
  const text = String(raw || '').trim();
  let match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(text);
  if (match) {
    const [y, m, d] = [Number(match[1]), Number(match[2]), Number(match[3])];
    return isValidCalendarDate(y, m, d) ? `${match[1]}-${match[2]}-${match[3]}` : null;
  }
  match = /^(\d{2})[/-](\d{2})[/-](\d{4})$/.exec(text);
  if (match) {
    const [d, m, y] = [Number(match[1]), Number(match[2]), Number(match[3])];
    return isValidCalendarDate(y, m, d) ? `${match[3]}-${match[2]}-${match[1]}` : null;
  }
  match = /^(\d{2})[/-](\d{2})[/-](\d{2})$/.exec(text);
  if (match) {
    const year = Number(match[3]) < 70 ? 2000 + Number(match[3]) : 1900 + Number(match[3]);
    const [d, m] = [Number(match[1]), Number(match[2])];
    return isValidCalendarDate(year, m, d) ? `${year}-${match[2]}-${match[1]}` : null;
  }
  return null;
}

export function extractTwelveDigitReferences(narration, ref) {
  const found = `${ref || ''} ${narration || ''}`.match(/\d{12}/g) || [];
  return [...new Set(found)];
}

/**
 * Escapes a CSV cell safely against spreadsheet formula injection (=, +, -, @, TAB, CR)
 * and standard RFC 4180 delimiters/quotes.
 */
export function escapeCsvCell(value) {
  const raw = value === null || value === undefined ? '' : String(value);
  const formulaSafe = /^[\s]*[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(formulaSafe)) {
    return `"${formulaSafe.replace(/"/g, '""')}"`;
  }
  return formulaSafe;
}

export function formatStatementExportCsv(headers, rows) {
  const headerLine = headers.map((h) => escapeCsvCell(h)).join(',');
  const dataLines = (rows || []).map((row) =>
    headers.map((_, idx) => escapeCsvCell(Array.isArray(row) ? row[idx] : row?.[headers[idx]])).join(',')
  );
  return [headerLine, ...dataLines].join('\n');
}

/**
 * @param {string} csvText
 * @param {{ maxRows?: number, maxBytes?: number }} [options]
 * @returns {{
 *   error?: string,
 *   lines: Array<{
 *     rowNumber: number, bookedOn: string|null, amountPaise: number,
 *     direction: 'CREDIT'|'DEBIT', utr: string|null, referenceCount: number,
 *     narration: string, ref: string, currency: string
 *   }>,
 *   malformedRows: Array<{ rowNumber: number, reason: string, details?: string }>,
 *   totalDataRows: number
 * }}
 */
export function parseStatementCsv(csvText, options = {}) {
  const maxRows = Number(options.maxRows || MAX_STATEMENT_ROWS);
  const maxBytes = Number(options.maxBytes || MAX_STATEMENT_BYTES);
  const rawStr = typeof csvText === 'string' ? csvText : String(csvText || '');

  if (!rawStr.trim()) {
    return { error: 'EMPTY_CSV', lines: [], malformedRows: [], totalDataRows: 0 };
  }
  if (Buffer.byteLength(rawStr, 'utf8') > maxBytes) {
    return { error: 'STATEMENT_TOO_LARGE', lines: [], malformedRows: [], totalDataRows: 0 };
  }
  if (rawStr.includes('\u0000') || rawStr.includes('\uFFFD') || rawStr.includes('\uFEFF')) {
    return { error: 'MALFORMED_CSV_ENCODING', lines: [], malformedRows: [], totalDataRows: 0 };
  }

  const { rows, unclosedQuote } = parseCsv(rawStr);
  if (unclosedQuote) {
    return { error: 'MALFORMED_CSV_SYNTAX', lines: [], malformedRows: [], totalDataRows: 0 };
  }

  let headerAt = -1;
  let columns = null;
  const scanLimit = Math.min(rows.length, 40);
  for (let i = 0; i < scanLimit; i++) {
    const mapped = columnMap(rows[i]);
    if (mapped) {
      headerAt = i;
      columns = mapped;
      break;
    }
  }
  if (!columns) {
    const preview = rows.slice(0, scanLimit).map((r) => r.join(',')).join('\n');
    if (/[;\t|]/.test(preview) && /(date|narration|deposit|credit)/i.test(preview)) {
      return { error: 'UNSUPPORTED_DELIMITER', lines: [], malformedRows: [], totalDataRows: 0 };
    }
    return { error: 'UNSUPPORTED_STATEMENT', lines: [], malformedRows: [], totalDataRows: 0 };
  }

  const expectedColCount = rows[headerAt].length;
  const lines = [];
  const malformedRows = [];
  let totalDataRows = 0;

  for (let i = headerAt + 1; i < rows.length; i++) {
    const row = rows[i];
    const rowNumber = i + 1;
    if (row.every((c) => !String(c || '').trim())) continue;

    totalDataRows += 1;
    if (totalDataRows > maxRows) {
      return { error: 'STATEMENT_TOO_LARGE', lines: [], malformedRows, totalDataRows };
    }

    if (row.length !== expectedColCount) {
      malformedRows.push({
        rowNumber,
        reason: 'INVALID_COLUMN_COUNT',
        details: `Expected ${expectedColCount} columns, got ${row.length}`
      });
      continue;
    }

    if (columns.currency !== undefined) {
      const ccy = String(row[columns.currency] || '').trim().toUpperCase();
      if (ccy && ccy !== 'INR') {
        malformedRows.push({
          rowNumber,
          reason: 'UNSUPPORTED_CURRENCY',
          details: `Unsupported currency "${ccy}"; only INR is supported`
        });
        continue;
      }
    }

    const rawDate = String(row[columns.date] || '').trim();
    const rawValueDate = columns.valueDate !== undefined ? String(row[columns.valueDate] || '').trim() : '';
    const parsedPrimaryDate = rawDate ? parseStatementDate(rawDate) : null;
    const parsedValueDate = rawValueDate ? parseStatementDate(rawValueDate) : null;
    if ((rawValueDate && !parsedValueDate) || (!rawValueDate && !parsedPrimaryDate) || (rawDate && !parsedPrimaryDate)) {
      malformedRows.push({
        rowNumber,
        reason: 'INVALID_DATE',
        details: `Unparseable date value (${rawValueDate || rawDate || 'empty'})`
      });
      continue;
    }
    const bookedOn = parsedValueDate || parsedPrimaryDate;

    const narration = String(row[columns.narration] || '').trim();
    const ref = columns.ref === undefined ? '' : String(row[columns.ref] || '').trim();
    const creditCell = parseStatementAmountCell(row[columns.credit]);
    const debitCell = columns.debit === undefined ? { paise: 0, suffix: null } : parseStatementAmountCell(row[columns.debit]);

    if (creditCell === null) {
      malformedRows.push({ rowNumber, reason: 'INVALID_CREDIT_AMOUNT' });
      continue;
    }
    if (debitCell === null) {
      malformedRows.push({ rowNumber, reason: 'INVALID_DEBIT_AMOUNT' });
      continue;
    }
    if (creditCell.paise > 0 && creditCell.suffix === 'DR') {
      malformedRows.push({
        rowNumber,
        reason: 'DIRECTION_AMOUNT_MISMATCH',
        details: 'Credit/deposit cell cannot carry DR suffix'
      });
      continue;
    }
    if (debitCell.paise > 0 && debitCell.suffix === 'CR') {
      malformedRows.push({
        rowNumber,
        reason: 'DIRECTION_AMOUNT_MISMATCH',
        details: 'Debit/withdrawal cell cannot carry CR suffix'
      });
      continue;
    }

    const credit = creditCell.paise > 0 ? creditCell.paise : 0;
    const debit = debitCell.paise > 0 ? debitCell.paise : 0;
    if (credit > 0 && debit > 0) {
      malformedRows.push({ rowNumber, reason: 'AMBIGUOUS_CREDIT_AND_DEBIT' });
      continue;
    }
    if (credit === 0 && debit === 0) {
      malformedRows.push({ rowNumber, reason: 'ZERO_AMOUNT_ROW' });
      continue;
    }

    let direction = credit > 0 ? 'CREDIT' : 'DEBIT';
    if (columns.direction !== undefined) {
      const rawDir = String(row[columns.direction] || '').trim().toUpperCase();
      if (rawDir) {
        if (!['CR', 'CREDIT', 'DR', 'DEBIT'].includes(rawDir)) {
          malformedRows.push({ rowNumber, reason: 'INVALID_DIRECTION', details: `Unknown direction "${rawDir}"` });
          continue;
        }
        const explicitDir = rawDir.startsWith('CR') ? 'CREDIT' : 'DEBIT';
        if (explicitDir !== direction) {
          malformedRows.push({ rowNumber, reason: 'DIRECTION_AMOUNT_MISMATCH' });
          continue;
        }
        direction = explicitDir;
      }
    }

    const references = extractTwelveDigitReferences(narration, ref);
    lines.push({
      rowNumber,
      bookedOn,
      amountPaise: credit > 0 ? credit : debit,
      direction,
      utr: references.length === 1 ? references[0] : null,
      referenceCount: references.length,
      narration,
      ref,
      currency: 'INR'
    });
  }

  return { lines, malformedRows, totalDataRows };
}
