import { URL } from 'node:url';
import { HttpServer } from '../server.js';
import { AndroidObserverService } from '@youpi/core/pg';
import {
  authenticateMerchantRequest,
  merchantHasWriteScope,
  enforceAuthenticatedMerchantRateLimit,
  handleV2RouteError,
  isCronOrAdminAuthorized
} from './v2-shared.js';

function isSafeOAuthRedirectUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  try {
    const u = new URL(rawUrl.trim());
    if (u.protocol === 'http:' && (u.hostname === 'localhost' || u.hostname === '127.0.0.1')) {
      return true;
    }
    if (u.protocol !== 'https:') return false;
    const allowedHosts = new Set(
      [
        process.env.STAYKOSH_APP_URL,
        process.env.PUBLIC_APP_URL,
        ...(String(process.env.YOUPI_ALLOWED_ORIGINS || '').split(/[\s,]+/))
      ]
        .filter(Boolean)
        .map((v) => {
          try {
            return new URL(v.trim()).origin;
          } catch {
            return '';
          }
        })
        .filter(Boolean)
    );
    return allowedHosts.has(u.origin);
  } catch {
    return false;
  }
}

export function registerV2ObserverRoutes(
  server,
  { merchantRepo, gmailObserverService, androidObserverService, observerInfraRepo, rateLimiter = null }
) {
  async function requireMerchant(req, res, routePattern, { writeRequired = false } = {}) {
    const authResult = await authenticateMerchantRequest(req, merchantRepo);
    if (!authResult || !authResult.valid) {
      HttpServer.json(res, authResult?.status || 401, {
        error: 'Merchant authentication required (Authorization: Bearer <key> or X-Merchant-Key)',
        code: authResult?.reason || 'MERCHANT_AUTH_REQUIRED'
      });
      return null;
    }
    if (await enforceAuthenticatedMerchantRateLimit(rateLimiter, req, res, authResult, routePattern)) {
      return null;
    }
    if (writeRequired && !merchantHasWriteScope(authResult.auth)) {
      HttpServer.json(res, 403, {
        error: 'API credential lacks required write scope',
        code: 'INSUFFICIENT_SCOPE'
      });
      return null;
    }
    return authResult.auth;
  }

  async function requireSignedAndroidDevice(req, res, routePath) {
    if (req._rawBodyMissing || typeof req.rawBody !== 'string') {
      HttpServer.json(res, 400, {
        error: 'Exact raw request body is required for Android device HMAC verification',
        code: 'RAW_BODY_UNAVAILABLE'
      });
      return null;
    }
    const rawBody = req.rawBody;
    const deviceId = req.headers['x-device-id'] ? String(req.headers['x-device-id']).trim() : '';
    const timestamp = req.headers['x-device-timestamp'] || req.headers['x-timestamp'] || '';
    const signature = req.headers['x-device-signature'] || req.headers['x-signature'] || '';

    const auth = await androidObserverService.authenticateDeviceRequest({
      deviceId,
      timestamp,
      signature,
      method: req.method || 'POST',
      path: routePath,
      rawBody
    });
    if (!auth.valid) {
      HttpServer.json(res, auth.statusCode || 401, {
        error: 'Android companion device authentication failed',
        code: auth.code
      });
      return null;
    }
    return auth.device;
  }

  // ── Central Gmail Payment Observer V2 ───────────────────────────────────────────────────────

  server.get('/api/v2/merchant/observers/gmail/status', async (req, res) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/observers/gmail/status');
      if (!auth) return;
      const result = await gmailObserverService.getStatus({
        merchantId: auth.merchantId,
        receivingAccountId: req.query?.receivingAccountId || null
      });
      return HttpServer.json(res, 200, result);
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/merchant/observers/gmail/oauth/start', async (req, res) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/observers/gmail/oauth/start', { writeRequired: true });
      if (!auth) return;
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const result = await gmailObserverService.startOAuthConnect({
        merchantId: auth.merchantId,
        receivingAccountId: body.receivingAccountId || null,
        actorId: auth.keyId,
        returnUrl: body.returnUrl || null
      });
      return HttpServer.json(res, 200, result);
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  server.get('/api/v2/observers/gmail/oauth/callback', async (req, res) => {
    try {
      const result = await gmailObserverService.handleOAuthCallback({
        code: req.query?.code || null,
        state: req.query?.state || null,
        error: req.query?.error || null
      });

      if (result.returnUrl && isSafeOAuthRedirectUrl(result.returnUrl)) {
        const dest = new URL(result.returnUrl);
        dest.searchParams.set('gmailObserver', 'connected');
        if (result.connection?.receivingAccountId) {
          dest.searchParams.set('receivingAccountId', result.connection.receivingAccountId);
        }
        res.writeHead(302, { Location: dest.toString(), 'Cache-Control': 'no-store' });
        res.end();
        return;
      }

      return HttpServer.json(res, 200, {
        connected: true,
        connection: result.connection,
        message: 'Gmail observer OAuth connected cleanly. You may return to StayKosh Owner Setup.'
      });
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/merchant/observers/gmail/poll', async (req, res) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/observers/gmail/poll', { writeRequired: true });
      if (!auth) return;
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      let receivingAccountId = body.receivingAccountId || null;
      if (!receivingAccountId) {
        const acc = await merchantRepo.resolveReceivingAccount(auth.merchantId, null);
        if (!acc) {
          return HttpServer.json(res, 404, { error: 'No active receiving account found', code: 'NO_RECEIVING_ACCOUNT' });
        }
        receivingAccountId = acc.id;
      }
      const result = await gmailObserverService.pollAccount({
        merchantId: auth.merchantId,
        receivingAccountId,
        maxMessages: body.maxMessages || 15
      });
      return HttpServer.json(res, 200, result);
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/merchant/observers/gmail/disconnect', async (req, res) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/observers/gmail/disconnect', { writeRequired: true });
      if (!auth) return;
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      let receivingAccountId = body.receivingAccountId || null;
      if (!receivingAccountId) {
        const acc = await merchantRepo.resolveReceivingAccount(auth.merchantId, null);
        if (!acc) {
          return HttpServer.json(res, 404, { error: 'No active receiving account found', code: 'NO_RECEIVING_ACCOUNT' });
        }
        receivingAccountId = acc.id;
      }
      const result = await gmailObserverService.disconnectAccount({
        merchantId: auth.merchantId,
        receivingAccountId,
        actorId: auth.keyId,
        reason: body.reason || 'USER_DISCONNECTED'
      });
      return HttpServer.json(res, 200, result);
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  async function handleGmailPollAll(req, res) {
    try {
      if (!isCronOrAdminAuthorized(req)) {
        return HttpServer.json(res, 401, { error: 'Admin or CRON_SECRET required', code: 'AUTH_REQUIRED' });
      }
      const maxAccounts = req.query?.limit ? Math.max(1, Math.min(25, Number(req.query.limit))) : 10;
      const timeBudgetMs = req.query?.timeBudgetMs
        ? Math.max(1000, Math.min(50000, Number(req.query.timeBudgetMs)))
        : 25000;
      const summary = await gmailObserverService.pollAllActive({
        staleAfterSeconds: 30,
        limit: maxAccounts,
        maxMessagesPerAccount: 15,
        timeBudgetMs
      });
      return HttpServer.json(res, 200, { ok: true, ...summary });
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  }

  server.get('/api/v2/observers/gmail/poll-all', handleGmailPollAll);
  server.post('/api/v2/observers/gmail/poll-all', handleGmailPollAll);

  // ── Google Play-Compliant Android Companion / Sideload SMS V2 ───────────────────────────────

  server.post('/api/v2/merchant/observers/android/pair-token', async (req, res) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/observers/android/pair-token', { writeRequired: true });
      if (!auth) return;
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const result = await androidObserverService.createPairingToken({
        merchantId: auth.merchantId,
        receivingAccountId: body.receivingAccountId || null,
        allowedCaptureMode: body.allowedCaptureMode || 'NOTIFICATION_LISTENER',
        consentText: body.consentText || null,
        actorId: auth.keyId
      });
      return HttpServer.json(res, 201, result);
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  server.get('/api/v2/merchant/observers/android/devices', async (req, res) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/observers/android/devices');
      if (!auth) return;
      const result = await androidObserverService.listDevices(auth.merchantId, {
        receivingAccountId: req.query?.receivingAccountId || null
      });
      return HttpServer.json(res, 200, result);
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/merchant/observers/android/devices/:deviceId/revoke', async (req, res, params) => {
    try {
      const auth = await requireMerchant(req, res, `/api/v2/merchant/observers/android/devices/${params.deviceId}/revoke`, { writeRequired: true });
      if (!auth) return;
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const result = await androidObserverService.revokeDevice({
        merchantId: auth.merchantId,
        deviceId: params.deviceId,
        reason: body.reason || 'USER_REVOKED',
        actorId: auth.keyId
      });
      return HttpServer.json(res, 200, result);
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/observers/android/pair', async (req, res) => {
    try {
      const body = await HttpServer.parseBody(req);
      const redeemed = await androidObserverService.redeemPairingToken({
        pairToken: body.pairToken || body.token,
        deviceName: body.deviceName || 'Android Device',
        deviceModel: body.deviceModel || null,
        captureMode: body.captureMode || 'NOTIFICATION_LISTENER',
        appFlavor: body.appFlavor || 'play-safe'
      });
      return HttpServer.json(res, 201, redeemed);
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/observers/android/events', async (req, res) => {
    try {
      const body = await HttpServer.parseBody(req);
      const device = await requireSignedAndroidDevice(req, res, '/api/v2/observers/android/events');
      if (!device) return;
      const result = await androidObserverService.ingestDeviceEvent({ device, body });
      return HttpServer.json(res, 200, result);
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/observers/android/heartbeat', async (req, res) => {
    try {
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const device = await requireSignedAndroidDevice(req, res, '/api/v2/observers/android/heartbeat');
      if (!device) return;
      const updated = await observerInfraRepo.recordAndroidDeviceHeartbeat(device.id, {
        error: body.lastError || null
      });
      return HttpServer.json(res, 200, { ok: true, device: updated });
    } catch (err) {
      return handleV2RouteError(res, err);
    }
  });
}

export { AndroidObserverService };
