import crypto from 'node:crypto';
import { ActorRole } from '@youpi/common';
import { DomainError, PgObserverInfraRepository, PgMerchantRepository } from '@youpi/db/pg';
import { BankEmailParser } from './bank-email-parser.js';
import { extractBankUtrAndTrRef } from './bank-sms-parser.js';

export const AUTHORIZED_BANK_EMAIL_DOMAINS = Object.freeze([
  'bank.in',
  'hdfcbank.net',
  'hdfcbank.com',
  'icicibank.com',
  'sbi.co.in',
  'onlinesbi.com',
  'axisbank.com',
  'kotak.com',
  'yesbank.in',
  'indusind.com',
  'paytmbank.com',
  'paytm.com',
  'federalbank.co.in',
  'idfcfirstbank.com',
  'rblbank.com',
  'aubank.in',
  'canarabank.com',
  'bobibanking.com',
  'pnb.co.in',
  'unionbankofindia.co.in',
  'cashfree.com',
  'razorpay.com',
  'phonepe.com',
  'google.com'
]);

export const GMAIL_OBSERVER_SCOPES = Object.freeze([
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/userinfo.email'
]);

export function redactEmailLogText(str) {
  if (!str || typeof str !== 'string') return str;
  return str
    .replace(/\b(\d{4})\d{4}(\d{4})\b/g, '$1****$2')
    .replace(/(?:a\/c|account|acct)[\s:]*([xX]*\d{4}|\d{6,18})/gi, 'A/c ****')
    .replace(/\b([a-zA-Z0-9])[a-zA-Z0-9._%+-]*@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g, '$1***@$2')
    .replace(/\b(?:\+91|91)?([6-9]\d{1})\d{4}(\d{4})\b/g, '+91-$1****$2');
}

export function isAuthorizedBankEmailSender(sender) {
  if (!sender || typeof sender !== 'string') return false;
  const match = sender.match(/<([^>]+)>/);
  const cleanEmail = (match ? match[1] : sender).trim().toLowerCase();
  if (!cleanEmail.includes('@')) return false;
  const domain = cleanEmail.split('@')[1]?.trim();
  if (!domain) return false;
  return AUTHORIZED_BANK_EMAIL_DOMAINS.some((d) => domain === d || domain.endsWith(`.${d}`));
}

export function extractBodyFromGmailPayload(payload) {
  if (!payload) return '';
  const directParts = Array.isArray(payload.parts) ? payload.parts : [];
  const bodyParts = [payload, ...directParts];
  const isAttachment = (part) =>
    Boolean(part?.filename) ||
    (Array.isArray(part?.headers) &&
      part.headers.some(
        (header) =>
          String(header?.name || '').toLowerCase() === 'content-disposition' &&
          /^\s*attachment(?:\s*;|\s*$)/i.test(String(header?.value || ''))
      ));

  function collectNestedParts(container) {
    if (!container?.mimeType?.startsWith('multipart/') || isAttachment(container)) return;
    for (const child of Array.isArray(container.parts) ? container.parts : []) {
      if (isAttachment(child)) continue;
      bodyParts.push(child);
      collectNestedParts(child);
    }
  }
  for (const part of directParts) collectNestedParts(part);

  for (const mimeType of ['text/plain', 'text/html']) {
    for (const part of bodyParts) {
      if (part?.mimeType === mimeType && part?.body?.data) {
        try {
          const text = Buffer.from(part.body.data, 'base64url').toString('utf8');
          return mimeType === 'text/html' ? text.replace(/<[^>]+>/g, ' ') : text;
        } catch {
          // Ignore malformed MIME chunk
        }
      }
    }
  }

  for (const part of [payload, ...directParts]) {
    if (part?.body?.data) {
      try {
        return Buffer.from(part.body.data, 'base64url').toString('utf8');
      } catch {
        // Ignore malformed fallback chunk
      }
    }
  }
  return '';
}

function getHeader(headers, targetName) {
  if (!Array.isArray(headers)) return '';
  const lower = targetName.toLowerCase();
  const found = headers.find((h) => String(h?.name || '').toLowerCase() === lower);
  return found?.value ? String(found.value) : '';
}

export class CentralGmailObserverService {
  constructor(pgDb, { observerInfraRepo = null, merchantRepo = null, paymentService, fetchImpl = null, env = process.env } = {}) {
    if (!pgDb) throw new Error('CentralGmailObserverService requires pgDb');
    this.db = pgDb;
    this.observerInfraRepo = observerInfraRepo || new PgObserverInfraRepository(pgDb);
    this.merchantRepo = merchantRepo || new PgMerchantRepository(pgDb);
    this.paymentService = paymentService;
    this.fetchImpl = fetchImpl || globalThis.fetch;
    this.env = env || process.env;
  }

  _getFetch() {
    const fn = this.fetchImpl || globalThis.fetch;
    if (typeof fn !== 'function') {
      throw new DomainError('Global fetch API unavailable for Gmail observer', 'FETCH_UNAVAILABLE', 500);
    }
    return fn;
  }

  getOAuthConfig() {
    const clientId = String(this.env.GOOGLE_OAUTH_CLIENT_ID || '').trim();
    const clientSecret = String(this.env.GOOGLE_OAUTH_CLIENT_SECRET || '').trim();
    const redirectUri = String(
      this.env.GOOGLE_OAUTH_REDIRECT_URI ||
        (this.env.YOUPI_PUBLIC_BASE_URL
          ? `${String(this.env.YOUPI_PUBLIC_BASE_URL).replace(/\/+$/, '')}/api/v2/observers/gmail/oauth/callback`
          : '')
    ).trim();

    return {
      configured: Boolean(clientId && clientSecret && redirectUri),
      clientId,
      clientSecret,
      redirectUri,
      scopes: [...GMAIL_OBSERVER_SCOPES],
      disclosures: {
        googleVerificationRequired: true,
        restrictedScope: 'https://www.googleapis.com/auth/gmail.readonly',
        complianceNote:
          'Google restricts https://www.googleapis.com/auth/gmail.readonly. Production use by general users requires Google OAuth App Verification, a published Limited-Use Privacy Policy, and an annual Google CASA Tier 2 security assessment. Gmail alerts produce provisional OBSERVED_SUCCESS signals only — never authoritative settlement.'
      }
    };
  }

  async getStatus({ merchantId, receivingAccountId = null }) {
    const oauthConfig = this.getOAuthConfig();
    if (receivingAccountId) {
      const account = await this.merchantRepo.findReceivingAccountById(merchantId, receivingAccountId);
      if (!account) {
        throw new DomainError('Receiving account not found', 'RECEIVING_ACCOUNT_NOT_FOUND', 404);
      }
      const connection = await this.observerInfraRepo.getGmailConnection(merchantId, receivingAccountId);
      return {
        oauthConfigured: oauthConfig.configured,
        disclosures: oauthConfig.disclosures,
        connection: connection || {
          merchantId,
          receivingAccountId,
          oauthStatus: 'DISCONNECTED',
          hasRefreshToken: false,
          isEnabled: false,
          connectedEmail: null
        }
      };
    }

    const connections = await this.observerInfraRepo.listGmailConnectionsForMerchant(merchantId);
    return {
      oauthConfigured: oauthConfig.configured,
      disclosures: oauthConfig.disclosures,
      connections
    };
  }

  async startOAuthConnect({ merchantId, receivingAccountId = null, actorId = null, returnUrl = null }) {
    const cfg = this.getOAuthConfig();
    if (!cfg.configured) {
      throw new DomainError(
        'Central Google OAuth credentials are not configured on YouPI-PG server (GOOGLE_OAUTH_CLIENT_ID / SECRET / REDIRECT_URI required)',
        'GOOGLE_OAUTH_NOT_CONFIGURED',
        503
      );
    }

    const account = receivingAccountId
      ? await this.merchantRepo.findReceivingAccountById(merchantId, receivingAccountId)
      : await this.merchantRepo.resolveReceivingAccount(merchantId, null);
    if (!account) {
      throw new DomainError('Receiving account not found for merchant', 'RECEIVING_ACCOUNT_NOT_FOUND', 404);
    }

    const stateRecord = await this.observerInfraRepo.createGmailOAuthState({
      merchantId,
      receivingAccountId: account.id,
      actorId,
      returnUrl
    });

    const authUrl = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    authUrl.searchParams.set('client_id', cfg.clientId);
    authUrl.searchParams.set('redirect_uri', cfg.redirectUri);
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('access_type', 'offline');
    authUrl.searchParams.set('prompt', 'consent');
    authUrl.searchParams.set('include_granted_scopes', 'true');
    authUrl.searchParams.set('scope', cfg.scopes.join(' '));
    authUrl.searchParams.set('state', stateRecord.state);

    await this.paymentService.observationRepo.recordAuditLog({
      merchantId,
      actorType: ActorRole.MERCHANT,
      actorId: actorId || merchantId,
      action: 'GMAIL_OAUTH_STARTED',
      entityType: 'receiving_account',
      entityId: account.id,
      details: { receivingAccountId: account.id }
    });

    return {
      authorizationUrl: authUrl.toString(),
      expiresAt: stateRecord.expiresAt,
      receivingAccountId: account.id,
      scopes: cfg.scopes,
      disclosures: cfg.disclosures
    };
  }

  async handleOAuthCallback({ code = null, state = null, error = null }) {
    if (!state || typeof state !== 'string') {
      throw new DomainError('Missing OAuth state parameter', 'INVALID_OAUTH_STATE', 400);
    }
    const consumedState = await this.observerInfraRepo.consumeGmailOAuthState(state);
    if (!consumedState) {
      throw new DomainError('OAuth state is invalid, expired, or already consumed', 'INVALID_OAUTH_STATE', 400);
    }

    if (error) {
      await this.paymentService.observationRepo.recordAuditLog({
        merchantId: consumedState.merchantId,
        actorType: ActorRole.MERCHANT,
        actorId: consumedState.actorId || consumedState.merchantId,
        action: 'GMAIL_OAUTH_DENIED',
        entityType: 'receiving_account',
        entityId: consumedState.receivingAccountId,
        details: { error: String(error).slice(0, 120) }
      });
      throw new DomainError(`Google OAuth consent failed: ${error}`, 'GOOGLE_OAUTH_DENIED', 400);
    }

    if (!code || typeof code !== 'string') {
      throw new DomainError('Missing Google OAuth authorization code', 'MISSING_OAUTH_CODE', 400);
    }

    const cfg = this.getOAuthConfig();
    if (!cfg.configured) {
      throw new DomainError('Central Google OAuth is not configured on YouPI-PG', 'GOOGLE_OAUTH_NOT_CONFIGURED', 503);
    }

    const fetchFn = this._getFetch();
    const tokenRes = await fetchFn('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        code: code.trim(),
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        redirect_uri: cfg.redirectUri,
        grant_type: 'authorization_code'
      }).toString()
    });
    const tokenData = await tokenRes.json().catch(() => ({}));
    if (!tokenRes.ok || !tokenData.access_token) {
      throw new DomainError(
        tokenData.error_description || tokenData.error || 'Failed to exchange Google OAuth code',
        'GOOGLE_OAUTH_TOKEN_EXCHANGE_FAILED',
        400
      );
    }

    const existingCtx = await this.observerInfraRepo.getGmailRefreshTokenContext(
      consumedState.merchantId,
      consumedState.receivingAccountId
    );
    const refreshToken = tokenData.refresh_token || existingCtx?.refreshToken || null;
    if (!refreshToken) {
      throw new DomainError(
        'Google did not issue a refresh_token; prompt=consent is required to grant offline observer access',
        'GOOGLE_OAUTH_MISSING_REFRESH_TOKEN',
        400
      );
    }

    let connectedEmail = null;
    const profileRes = await fetchFn('https://www.googleapis.com/oauth2/v2/userinfo', {
      headers: { Authorization: `Bearer ${tokenData.access_token}` }
    }).catch(() => null);
    if (profileRes && profileRes.ok) {
      const profile = await profileRes.json().catch(() => ({}));
      connectedEmail = profile?.email ? String(profile.email).trim().toLowerCase() : null;
    }

    const grantedScopes = typeof tokenData.scope === 'string'
      ? tokenData.scope.split(/\s+/).filter(Boolean)
      : cfg.scopes;
    const tokenExpiresAt = tokenData.expires_in
      ? new Date(Date.now() + Number(tokenData.expires_in) * 1000)
      : null;

    const connection = await this.observerInfraRepo.upsertGmailConnection({
      merchantId: consumedState.merchantId,
      receivingAccountId: consumedState.receivingAccountId,
      connectedEmail,
      scopes: grantedScopes,
      oauthStatus: 'CONNECTED',
      refreshToken,
      tokenExpiresAt,
      isEnabled: true
    });

    await this.paymentService.observationRepo.recordAuditLog({
      merchantId: consumedState.merchantId,
      actorType: ActorRole.MERCHANT,
      actorId: consumedState.actorId || consumedState.merchantId,
      action: 'GMAIL_OAUTH_CONNECTED',
      entityType: 'gmail_observer_connection',
      entityId: connection.id,
      details: {
        receivingAccountId: consumedState.receivingAccountId,
        connectedEmail: redactEmailLogText(connectedEmail || 'unknown')
      }
    });

    return {
      connected: true,
      connection,
      returnUrl: consumedState.returnUrl || null
    };
  }

  async _refreshAccessToken(merchantId, receivingAccountId) {
    const cfg = this.getOAuthConfig();
    if (!cfg.configured) {
      throw new DomainError('Central Google OAuth is not configured', 'GOOGLE_OAUTH_NOT_CONFIGURED', 503);
    }
    const ctx = await this.observerInfraRepo.getGmailRefreshTokenContext(merchantId, receivingAccountId);
    if (!ctx) {
      throw new DomainError('Gmail observer is not connected for this receiving account', 'GMAIL_NOT_CONNECTED', 400);
    }

    const fetchFn = this._getFetch();
    const res = await fetchFn('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        refresh_token: ctx.refreshToken,
        grant_type: 'refresh_token'
      }).toString()
    });
    const data = await res.json().catch(() => ({}));

    if (!res.ok || !data.access_token) {
      const errCode = String(data?.error || '').toLowerCase();
      const isRevoked = errCode === 'invalid_grant' || res.status === 400 || res.status === 401;
      await this.observerInfraRepo.recordGmailPollFailure(merchantId, receivingAccountId, {
        errorMessage: data?.error_description || data?.error || `Token refresh failed (${res.status})`,
        nextStatus: isRevoked ? 'TOKEN_EXPIRED' : 'ERROR'
      });
      await this.paymentService.observationRepo.recordAuditLog({
        merchantId,
        actorType: ActorRole.SYSTEM,
        actorId: 'gmail_observer',
        action: 'GMAIL_TOKEN_REFRESH_FAILED',
        entityType: 'receiving_account',
        entityId: receivingAccountId,
        details: { error: errCode || `http_${res.status}`, nextStatus: isRevoked ? 'TOKEN_EXPIRED' : 'ERROR' }
      });
      return null;
    }

    return {
      accessToken: data.access_token,
      connection: ctx.connection
    };
  }

  async pollAccount({ merchantId, receivingAccountId, maxMessages = 15, timeBudgetMs = 0 }) {
    const budgetMs = Math.max(0, Number(timeBudgetMs || 0));
    const deadlineMs = budgetMs > 0 ? Date.now() + budgetMs : null;
    const refreshed = await this._refreshAccessToken(merchantId, receivingAccountId);
    if (!refreshed) {
      return {
        polled: false,
        reason: 'TOKEN_EXPIRED_OR_REVOKED',
        fetchedCount: 0,
        observedCount: 0,
        ignoredCount: 0,
        duplicateCount: 0
      };
    }

    const fetchFn = this._getFetch();
    const query = 'newer_than:2d (credited OR received OR UPI OR UTR OR INR OR Rs)';
    const listUrl = `https://gmail.googleapis.com/gmail/v1/users/me/messages?q=${encodeURIComponent(query)}&maxResults=${Math.min(50, Math.max(1, Number(maxMessages || 15)))}`;

    const listRes = await fetchFn(listUrl, {
      headers: { Authorization: `Bearer ${refreshed.accessToken}` }
    });
    if (!listRes.ok) {
      const nextStatus = listRes.status === 401 || listRes.status === 403 ? 'REVOKED' : 'ERROR';
      await this.observerInfraRepo.recordGmailPollFailure(merchantId, receivingAccountId, {
        errorMessage: `Gmail list failed (${listRes.status})`,
        nextStatus
      });
      return {
        polled: false,
        reason: nextStatus === 'REVOKED' ? 'GMAIL_PERMISSION_REVOKED' : 'GMAIL_API_ERROR',
        statusCode: listRes.status,
        fetchedCount: 0,
        observedCount: 0,
        ignoredCount: 0,
        duplicateCount: 0
      };
    }

    const listJson = await listRes.json().catch(() => ({}));
    const messageRefs = Array.isArray(listJson?.messages) ? listJson.messages : [];
    const candidateIds = messageRefs
      .map((ref) => (ref?.id ? String(ref.id).trim() : ''))
      .filter(Boolean);

    const alreadyProcessed =
      typeof this.observerInfraRepo?.filterProcessedObserverMessageIds === 'function' && candidateIds.length > 0
        ? await this.observerInfraRepo.filterProcessedObserverMessageIds({
            receivingAccountId,
            source: 'GMAIL',
            externalMessageIds: candidateIds
          })
        : new Set();

    let observedCount = 0;
    let ignoredCount = 0;
    let duplicateCount = 0;
    let timedOutBudget = false;

    for (const msgId of candidateIds) {
      if (deadlineMs && Date.now() >= deadlineMs) {
        timedOutBudget = true;
        break;
      }
      if (alreadyProcessed.has(msgId)) {
        duplicateCount += 1;
        continue;
      }

      const msgRes = await fetchFn(
        `https://gmail.googleapis.com/gmail/v1/users/me/messages/${encodeURIComponent(msgId)}?format=full`,
        { headers: { Authorization: `Bearer ${refreshed.accessToken}` } }
      );
      if (!msgRes.ok) continue;

      const msgJson = await msgRes.json().catch(() => null);
      if (!msgJson) continue;

      const claim = await this.observerInfraRepo.claimObserverProcessedMessage({
        merchantId,
        receivingAccountId,
        source: 'GMAIL',
        externalMessageId: msgId
      });
      if (!claim.claimed) {
        duplicateCount += 1;
        continue;
      }

      const headers = msgJson?.payload?.headers || [];
      const from = getHeader(headers, 'From');
      const subject = getHeader(headers, 'Subject');
      const dateHeader = getHeader(headers, 'Date');
      const bodyText = extractBodyFromGmailPayload(msgJson?.payload) || String(msgJson?.snippet || '');

      if (!isAuthorizedBankEmailSender(from)) {
        ignoredCount += 1;
        continue;
      }

      const parsed = BankEmailParser.parse({
        subject,
        body: bodyText,
        from,
        date: dateHeader || (msgJson.internalDate ? new Date(Number(msgJson.internalDate)) : new Date())
      });

      if (!parsed || !parsed.amountPaise || parsed.amountPaise <= 0n) {
        ignoredCount += 1;
        continue;
      }

      const { upiTrRef, utr } = extractBankUtrAndTrRef(`${subject} ${bodyText}`, parsed.bankReferenceNumber);

      await this.paymentService.ingestObservation({
        merchantId,
        receivingAccountId,
        source: 'GMAIL',
        externalEventId: `gmail:${msgId}`,
        amountPaise: parsed.amountPaise,
        utrNormalized: utr,
        upiTrRef,
        senderVpa: parsed.senderVpa || null,
        observedAt: parsed.observedAt,
        rawPayload: {
          messageId: msgId,
          from: redactEmailLogText(from),
          subject: redactEmailLogText(subject).slice(0, 160),
          provisionalOnly: true
        }
      });
      observedCount += 1;
    }

    const connection = await this.observerInfraRepo.recordGmailPollSuccess(merchantId, receivingAccountId, {
      observedCount
    });

    return {
      polled: true,
      fetchedCount: messageRefs.length,
      observedCount,
      ignoredCount,
      duplicateCount,
      timedOutBudget,
      connection
    };
  }

  async pollAllActive({ staleAfterSeconds = 45, limit = 25, maxMessagesPerAccount = 15, timeBudgetMs = 0 } = {}) {
    const defaultBudget =
      Number(timeBudgetMs || 0) > 0
        ? Number(timeBudgetMs)
        : process.env.VERCEL
          ? 25000
          : 0;
    const deadlineMs = defaultBudget > 0 ? Date.now() + defaultBudget : null;
    const effectiveLimit = Math.max(1, Math.min(50, Number(limit || 25)));
    const due = await this.observerInfraRepo.listPollableGmailConnections({ staleAfterSeconds, limit: effectiveLimit });
    let polledAccounts = 0;
    let totalObserved = 0;
    let errors = 0;
    let timedOutBudget = false;
    for (const conn of due) {
      if (deadlineMs && Date.now() >= deadlineMs) {
        timedOutBudget = true;
        break;
      }
      const remainingMs = deadlineMs ? Math.max(1000, deadlineMs - Date.now()) : 0;
      try {
        const res = await this.pollAccount({
          merchantId: conn.merchantId,
          receivingAccountId: conn.receivingAccountId,
          maxMessages: maxMessagesPerAccount,
          timeBudgetMs: remainingMs
        });
        polledAccounts += 1;
        totalObserved += Number(res.observedCount || 0);
      } catch (err) {
        errors += 1;
        await this.observerInfraRepo.recordGmailPollFailure(conn.merchantId, conn.receivingAccountId, {
          errorMessage: err?.message || 'Periodic poll failure'
        }).catch(() => {});
      }
    }
    return { dueCount: due.length, polledAccounts, totalObserved, errors, timedOutBudget };
  }

  async disconnectAccount({ merchantId, receivingAccountId, actorId = null, reason = 'USER_DISCONNECTED' }) {
    const ctx = await this.observerInfraRepo.getGmailRefreshTokenContext(merchantId, receivingAccountId);
    let remoteRevoked = false;
    if (ctx?.refreshToken) {
      try {
        const fetchFn = this._getFetch();
        const res = await fetchFn(
          `https://oauth2.googleapis.com/revoke?token=${encodeURIComponent(ctx.refreshToken)}`,
          { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
        );
        remoteRevoked = res.ok;
      } catch {
        remoteRevoked = false;
      }
    }

    const updated = await this.observerInfraRepo.revokeGmailConnection(merchantId, receivingAccountId, { reason });
    await this.paymentService.observationRepo.recordAuditLog({
      merchantId,
      actorType: ActorRole.MERCHANT,
      actorId: actorId || merchantId,
      action: 'GMAIL_OAUTH_REVOKED',
      entityType: 'receiving_account',
      entityId: receivingAccountId,
      details: { reason, remoteRevoked }
    });

    return {
      disconnected: true,
      remoteRevoked,
      connection: updated
    };
  }
}
