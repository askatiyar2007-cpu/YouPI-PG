import crypto from 'node:crypto';
import { safeEqual } from '@youpi/common';
import { DomainError } from '@youpi/db/pg';

export function paiseToRupeesNumber(amountPaise) {
  const big = typeof amountPaise === 'bigint' ? amountPaise : BigInt(String(amountPaise));
  const whole = big / 100n;
  const frac = big % 100n;
  return Number(`${whole.toString()}.${frac.toString().padStart(2, '0')}`);
}

export function rupeesToPaiseBigInt(amountValue) {
  if (amountValue === null || amountValue === undefined) return null;
  const raw = String(amountValue).trim();
  if (!/^\d+(?:\.\d{1,4})?$/.test(raw)) return null;
  const [intPart, decPart = ''] = raw.split('.');
  const paddedDec = (decPart + '00').slice(0, 2);
  if (decPart.length > 2 && Number(decPart.slice(2)) !== 0) {
    return null;
  }
  return BigInt(intPart) * 100n + BigInt(paddedDec);
}

function sanitizePhone(phone) {
  const digits = String(phone || '').replace(/\D+/g, '');
  if (digits.length === 10) return digits;
  if (digits.length === 12 && digits.startsWith('91')) return digits.slice(2);
  return '9999999999';
}

function sanitizeCustomerId(ref, fallback) {
  const cleaned = String(ref || fallback || 'resident').replace(/[^a-zA-Z0-9_-]/g, '_');
  return cleaned.slice(0, 48) || 'resident';
}

function extractUtrFromPaymentObject(payment) {
  if (!payment || typeof payment !== 'object') return null;
  const candidates = [
    payment.bank_reference,
    payment.payment_group === 'upi' ? payment.payment_method?.upi?.utr : null,
    payment.payment_gateway_details?.gateway_settlement_id
  ];
  for (const cand of candidates) {
    if (typeof cand === 'string' && cand.trim()) {
      const upper = cand.trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '');
      if (upper.length >= 4 && upper.length <= 64) {
        return upper;
      }
    }
  }
  return null;
}

export class CashfreePgProvider {
  constructor({ fetchImpl = null, publicApiBaseUrl = null } = {}) {
    this.fetchImpl = fetchImpl || globalThis.fetch;
    this.publicApiBaseUrl = publicApiBaseUrl || process.env.YOUPI_PUBLIC_BASE_URL || null;
  }

  _getFetch() {
    const fn = this.fetchImpl || globalThis.fetch;
    if (typeof fn !== 'function') {
      throw new DomainError('Global fetch API unavailable for Cashfree PG client', 'FETCH_UNAVAILABLE', 500);
    }
    return fn;
  }

  async _request({ baseUrl, path, method = 'GET', clientId, clientSecret, apiVersion = '2025-01-01', idempotencyKey = null, body = null }) {
    const fetchFn = this._getFetch();
    const headers = {
      Accept: 'application/json',
      'x-api-version': apiVersion,
      'x-client-id': clientId,
      'x-client-secret': clientSecret
    };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
    }
    if (idempotencyKey) {
      headers['x-idempotency-key'] = String(idempotencyKey).slice(0, 64);
    }

    let response;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      response = await fetchFn(`${baseUrl}${path}`, {
        method,
        headers,
        body: body !== null ? JSON.stringify(body) : undefined,
        signal: controller.signal
      });
    } catch (err) {
      throw new DomainError(
        `Cashfree PG network request failed: ${err?.message || 'timeout/network error'}`,
        'PROVIDER_UNAVAILABLE',
        502
      );
    } finally {
      clearTimeout(timer);
    }

    const text = await response.text();
    let json = {};
    try {
      json = text ? JSON.parse(text) : {};
    } catch {
      json = { message: text?.slice(0, 300) || 'Non-JSON Cashfree response' };
    }

    if (!response.ok) {
      throw new DomainError(
        json?.message || `Cashfree PG error (${response.status})`,
        json?.code ? `CASHFREE_${String(json.code).toUpperCase()}` : 'PROVIDER_API_ERROR',
        response.status >= 400 && response.status < 500 ? 400 : 502,
        { providerStatus: response.status, providerCode: json?.code || null }
      );
    }

    return json;
  }

  async createOrderAndUpiSession({
    orderId,
    merchantOrderId,
    amountPaise,
    currency = 'INR',
    customerRef = null,
    customerEmail = null,
    customerPhone = null,
    returnUrl = null,
    notifyUrl = null,
    existingExternalOrderId = null,
    existingPaymentSessionId = null,
    providerConfig = {},
    credentials
  }) {
    const amountRupees = paiseToRupeesNumber(amountPaise);
    const resolvedNotifyUrl =
      notifyUrl ||
      (this.publicApiBaseUrl ? `${String(this.publicApiBaseUrl).replace(/\/+$/, '')}/api/v2/providers/cashfree/webhook` : null);

    let externalOrderId = existingExternalOrderId || orderId;
    let paymentSessionId = existingPaymentSessionId || null;

    if (!paymentSessionId) {
      const orderPayload = {
        order_id: externalOrderId,
        order_amount: amountRupees,
        order_currency: currency || 'INR',
        customer_details: {
          customer_id: sanitizeCustomerId(customerRef, merchantOrderId),
          customer_email: customerEmail || 'resident@staykosh.invalid',
          customer_phone: sanitizePhone(customerPhone)
        },
        order_meta: {
          ...(returnUrl ? { return_url: returnUrl } : {}),
          ...(resolvedNotifyUrl ? { notify_url: resolvedNotifyUrl } : {}),
          payment_methods: 'upi'
        }
      };

      if (providerConfig?.splitVendorId) {
        const splitEntry = { vendor_id: String(providerConfig.splitVendorId).trim() };
        if (providerConfig.splitType === 'FLAT') {
          splitEntry.amount = amountRupees;
        } else {
          splitEntry.percentage = Number(providerConfig.splitPercentage || 100);
        }
        orderPayload.order_splits = [splitEntry];
      }

      const created = await this._request({
        baseUrl: credentials.baseUrl,
        path: '/orders',
        method: 'POST',
        clientId: credentials.clientId,
        clientSecret: credentials.clientSecret,
        apiVersion: credentials.apiVersion,
        idempotencyKey: `cf_ord_${externalOrderId}`,
        body: orderPayload
      });

      externalOrderId = created.order_id || externalOrderId;
      paymentSessionId = created.payment_session_id || null;
      if (!paymentSessionId) {
        throw new DomainError('Cashfree PG did not return payment_session_id', 'PROVIDER_INVALID_RESPONSE', 502);
      }
    }

    const sessionRes = await this._request({
      baseUrl: credentials.baseUrl,
      path: '/orders/sessions',
      method: 'POST',
      clientId: credentials.clientId,
      clientSecret: credentials.clientSecret,
      apiVersion: credentials.apiVersion,
      body: {
        payment_session_id: paymentSessionId,
        payment_method: {
          upi: {
            channel: 'link'
          }
        }
      }
    });

    const payload = sessionRes?.data?.payload && typeof sessionRes.data.payload === 'object'
      ? sessionRes.data.payload
      : {};
    const primaryUpiUri =
      payload.default ||
      payload.bhim ||
      payload.phonepe ||
      payload.gpay ||
      payload.paytm ||
      null;

    return {
      externalProvider: 'CASHFREE_PG',
      externalProviderOrderId: externalOrderId,
      externalProviderSessionId: paymentSessionId,
      externalProviderPaymentId: sessionRes?.cf_payment_id ? String(sessionRes.cf_payment_id) : null,
      upiUri: typeof primaryUpiUri === 'string' && primaryUpiUri.startsWith('upi://') ? primaryUpiUri : null,
      providerPaymentLinks: {
        ...(payload.default ? { default: payload.default } : {}),
        ...(payload.bhim ? { bhim: payload.bhim } : {}),
        ...(payload.gpay ? { gpay: payload.gpay } : {}),
        ...(payload.phonepe ? { phonepe: payload.phonepe } : {}),
        ...(payload.paytm ? { paytm: payload.paytm } : {}),
        ...(payload.web ? { web: payload.web } : {}),
        ...(sessionRes?.data?.url ? { url: sessionRes.data.url } : {})
      }
    };
  }

  verifyWebhookSignature({ rawBody, timestamp, signature, secret, toleranceSeconds = 300 }) {
    if (!secret || typeof secret !== 'string') {
      return { valid: false, reason: 'MISSING_PROVIDER_WEBHOOK_SECRET' };
    }
    const tsHeader = String(timestamp || '').trim();
    const sigHeader = String(signature || '').trim();
    if (!tsHeader || !sigHeader) {
      return { valid: false, reason: 'MISSING_WEBHOOK_SIGNATURE_HEADERS' };
    }

    const numericTs = Number(tsHeader);
    if (!Number.isFinite(numericTs)) {
      return { valid: false, reason: 'INVALID_WEBHOOK_TIMESTAMP' };
    }
    const tsMs = numericTs > 1e12 ? numericTs : numericTs * 1000;
    if (Math.abs(Date.now() - tsMs) > toleranceSeconds * 1000) {
      return { valid: false, reason: 'WEBHOOK_TIMESTAMP_OUT_OF_WINDOW' };
    }

    const signedPayload = `${tsHeader}${typeof rawBody === 'string' ? rawBody : ''}`;
    const expected = crypto.createHmac('sha256', secret).update(signedPayload).digest('base64');
    if (!safeEqual(expected, sigHeader)) {
      return { valid: false, reason: 'INVALID_WEBHOOK_SIGNATURE' };
    }

    return { valid: true };
  }

  parseWebhookEvent(body) {
    const data = body?.data && typeof body.data === 'object' ? body.data : {};
    const order = data.order && typeof data.order === 'object' ? data.order : {};
    const payment = data.payment && typeof data.payment === 'object' ? data.payment : {};
    const refund = data.refund && typeof data.refund === 'object' ? data.refund : {};

    const eventType = String(body?.type || '').trim().toUpperCase();
    const externalOrderId = order.order_id || payment.order_id || refund.order_id || null;
    const cfPaymentId = payment.cf_payment_id ? String(payment.cf_payment_id) : null;
    const cfRefundId = refund.cf_refund_id ? String(refund.cf_refund_id) : null;
    const paymentStatus = String(payment.payment_status || refund.refund_status || '').trim().toUpperCase();
    const amountPaise = rupeesToPaiseBigInt(payment.payment_amount ?? order.order_amount ?? refund.refund_amount);
    const currency = String(payment.payment_currency || order.order_currency || 'INR').trim().toUpperCase();
    const bankReferenceUtr = extractUtrFromPaymentObject(payment);
    const payerVpa =
      payment.payment_method?.upi?.upi_id ||
      payment.payment_method?.upi?.payer_vpa ||
      null;
    const refundArn = refund.refund_arn ? String(refund.refund_arn).trim().toUpperCase() : null;

    const fingerprintInput = `${eventType}:${externalOrderId || ''}:${cfPaymentId || cfRefundId || ''}:${paymentStatus}:${body?.event_time || ''}`;
    const eventId = body?.id
      ? String(body.id)
      : cfPaymentId
        ? `${eventType}:${cfPaymentId}:${paymentStatus}`
        : `cf_${crypto.createHash('sha256').update(fingerprintInput).digest('hex').slice(0, 24)}`;

    return {
      eventId,
      eventType,
      externalOrderId,
      cfPaymentId,
      cfRefundId,
      paymentStatus,
      amountPaise,
      currency,
      bankReferenceUtr,
      payerVpa: payerVpa ? String(payerVpa).trim().toLowerCase() : null,
      refundId: refund.refund_id || null,
      refundArn,
      rawSummary: {
        type: eventType,
        eventTime: body?.event_time || null,
        cfPaymentId,
        paymentStatus
      }
    };
  }

  async fetchOrderPayments({ externalProviderOrderId, credentials }) {
    const res = await this._request({
      baseUrl: credentials.baseUrl,
      path: `/orders/${encodeURIComponent(externalProviderOrderId)}/payments`,
      method: 'GET',
      clientId: credentials.clientId,
      clientSecret: credentials.clientSecret,
      apiVersion: credentials.apiVersion
    });

    const items = Array.isArray(res) ? res : (Array.isArray(res?.payments) ? res.payments : []);
    return items.map((p) => ({
      cfPaymentId: p?.cf_payment_id ? String(p.cf_payment_id) : null,
      paymentStatus: String(p?.payment_status || '').trim().toUpperCase(),
      amountPaise: rupeesToPaiseBigInt(p?.payment_amount ?? p?.order_amount),
      currency: String(p?.payment_currency || 'INR').trim().toUpperCase(),
      bankReferenceUtr: extractUtrFromPaymentObject(p),
      payerVpa: p?.payment_method?.upi?.upi_id || p?.payment_method?.upi?.payer_vpa || null,
      paymentTime: p?.payment_completion_time || p?.payment_time || null,
      errorMessage: p?.error_details?.error_description || p?.payment_message || null
    }));
  }

  async initiateRefund({ externalProviderOrderId, refundId, amountPaise, refundNote = 'StayKosh refund', credentials }) {
    const res = await this._request({
      baseUrl: credentials.baseUrl,
      path: `/orders/${encodeURIComponent(externalProviderOrderId)}/refunds`,
      method: 'POST',
      clientId: credentials.clientId,
      clientSecret: credentials.clientSecret,
      apiVersion: credentials.apiVersion,
      idempotencyKey: `cf_ref_${refundId}`,
      body: {
        refund_amount: paiseToRupeesNumber(amountPaise),
        refund_id: String(refundId).slice(0, 40),
        refund_note: String(refundNote || 'Merchant refund').slice(0, 200)
      }
    });
    return {
      cfRefundId: res?.cf_refund_id ? String(res.cf_refund_id) : null,
      refundId: res?.refund_id || refundId,
      refundStatus: String(res?.refund_status || 'PENDING').trim().toUpperCase(),
      refundArn: res?.refund_arn ? String(res.refund_arn).trim().toUpperCase() : null
    };
  }
}
