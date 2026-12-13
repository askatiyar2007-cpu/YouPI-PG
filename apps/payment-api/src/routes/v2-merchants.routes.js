import { ActorRole } from '@youpi/common';
import { DomainError } from '@youpi/db/pg';
import { HttpServer } from '../server.js';
import {
  isAdminTokenPresent,
  authenticateMerchantRequest,
  handleV2RouteError,
  enforceAuthenticatedMerchantRateLimit,
  merchantHasWriteScope
} from './v2-shared.js';

/**
 * Registers V2 Merchant, Receiving-Account & Credential Provisioning endpoints.
 *
 * Security model:
 * - `/api/v2/admin/merchants*` requires `ADMIN_API_TOKEN` bearer token (never merchant API keys).
 * - `/api/v2/merchant/*` requires valid `X-Merchant-Key` / `Bearer yp_...` and enforces strict
 *   tenant isolation against `auth.merchantId` (cross-tenant `X-Merchant-Id` or body `merchantId` rejected 403).
 */
export function registerV2MerchantRoutes(
  server,
  { pgDb, merchantRepo, observationRepo = null, rateLimiter = null }
) {
  function requireAdmin(req, res) {
    if (!isAdminTokenPresent(req)) {
      HttpServer.json(res, 401, { error: 'Admin bearer token required', code: 'UNAUTHORIZED' });
      return false;
    }
    return true;
  }

  async function requireMerchant(req, res, pathname, { writeRequired = false } = {}) {
    const check = await authenticateMerchantRequest(req, merchantRepo);
    if (!check || !check.valid) {
      HttpServer.json(res, check?.status || 401, {
        error:
          check?.status === 403
            ? 'X-Merchant-Id does not match authenticated API key merchant'
            : 'Valid X-Merchant-Key header or Bearer yp_* token required',
        code: check?.reason || 'UNAUTHORIZED'
      });
      return null;
    }
    if (await enforceAuthenticatedMerchantRateLimit(rateLimiter, req, res, check, pathname)) {
      return null;
    }
    if (writeRequired && !merchantHasWriteScope(check.auth)) {
      HttpServer.json(res, 403, {
        error: 'Credential lacks required write scope',
        code: 'INSUFFICIENT_SCOPE'
      });
      return null;
    }
    return check.auth;
  }

  async function writeAudit({ merchantId, actorId = 'admin', action, entityType, entityId, details = {} }, client = null) {
    if (!observationRepo || typeof observationRepo.recordAuditLog !== 'function') return;
    await observationRepo.recordAuditLog(
      {
        merchantId,
        actorType: ActorRole.ADMIN,
        actorId,
        action,
        entityType,
        entityId,
        details
      },
      client
    );
  }

  // ===========================================================================
  // ADMIN PROVISIONING & LIFECYCLE ENDPOINTS
  // ===========================================================================

  server.post('/api/v2/admin/merchants', async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      const body = await HttpServer.parseBody(req);
      const result = await pgDb.withTransaction(async (client) => {
        const created = await merchantRepo.createMerchant(
          {
            id: body.id || undefined,
            name: body.name,
            email: body.email || null,
            status: body.status || 'ACTIVE',
            webhookUrl: body.webhookUrl ?? null,
            webhookSecret: body.webhookSecret || undefined,
            feeMode: body.feeMode || 'SUBSCRIPTION',
            defaultExpirySeconds: body.defaultExpirySeconds ?? 300,
            metadata: body.metadata && typeof body.metadata === 'object' ? body.metadata : {}
          },
          client
        );

        let receivingAccount = null;
        const raInput = body.receivingAccount || body.primaryReceivingAccount || null;
        if (raInput || body.vpa) {
          const src = raInput || body;
          if (
            src.providerConfig !== undefined ||
            src.providerCredentials !== undefined ||
            body.providerConfig !== undefined ||
            body.providerCredentials !== undefined
          ) {
            throw new DomainError(
              'providerConfig and providerCredentials are not accepted during initial merchant provisioning',
              'INVALID_REQUEST',
              400
            );
          }
          if (src.paymentMode !== undefined && src.paymentMode !== null) {
            const normalizedMode = String(src.paymentMode).trim().toUpperCase();
            if (normalizedMode !== 'DIRECT_UPI' && normalizedMode !== 'CASHFREE_PG') {
              throw new DomainError(`Invalid paymentMode: ${src.paymentMode}`, 'INVALID_REQUEST', 400);
            }
          }
          if (src.providerEnvironment !== undefined && src.providerEnvironment !== null) {
            const normalizedEnv = String(src.providerEnvironment).trim().toUpperCase();
            if (normalizedEnv !== 'SANDBOX' && normalizedEnv !== 'LIVE') {
              throw new DomainError(`Invalid providerEnvironment: ${src.providerEnvironment}`, 'INVALID_REQUEST', 400);
            }
          }
          receivingAccount = await merchantRepo.createReceivingAccount(
            {
              merchantId: created.id,
              label: src.label || 'Primary VPA',
              vpa: src.vpa,
              payeeName: src.payeeName || created.name,
              providerName: src.providerName || null,
              bankAccountLast4: src.bankAccountLast4 || null,
              isActive: src.isActive !== undefined ? Boolean(src.isActive) : true,
              isPrimary: src.isPrimary !== undefined ? Boolean(src.isPrimary) : true,
              concurrencyMode: src.concurrencyMode || 'MULTI_ORDER',
              ...(src.paymentMode !== undefined ? { paymentMode: src.paymentMode } : {}),
              ...(src.providerEnvironment !== undefined
                ? { providerEnvironment: src.providerEnvironment }
                : {})
            },
            client
          );
        }

        let credential = null;
        if (body.issueApiKey !== false) {
          const credOpts = body.initialCredential && typeof body.initialCredential === 'object'
            ? body.initialCredential
            : {};
          credential = await merchantRepo.issueApiCredential(
            created.id,
            {
              environment: credOpts.environment || body.environment || 'LIVE',
              scopes: credOpts.scopes || body.scopes || ['payments:read', 'payments:write'],
              expiresAt: credOpts.expiresAt || null
            },
            client
          );
        }

        await writeAudit(
          {
            merchantId: created.id,
            action: 'ADMIN_CREATE_MERCHANT',
            entityType: 'merchant',
            entityId: created.id,
            details: {
              hasWebhookUrl: Boolean(created.webhookUrl),
              issuedCredentialId: credential?.credentialId || null,
              initialReceivingAccountId: receivingAccount?.id || null,
              receivingAccountPaymentMode: receivingAccount?.paymentMode || null,
              receivingAccountProviderEnvironment: receivingAccount?.providerEnvironment || null
            }
          },
          client
        );

        const { webhookSecret, ...safeMerchant } = created;
        return {
          merchant: safeMerchant,
          webhookSecret, // Shown ONCE on creation
          ...(receivingAccount ? { receivingAccount } : {}),
          ...(credential ? { credential } : {})
        };
      });

      HttpServer.json(res, 201, result);
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.get('/api/v2/admin/merchants', async (req, res) => {
    if (!requireAdmin(req, res)) return;
    try {
      const merchants = await merchantRepo.listMerchants({
        status: req.query?.status || null,
        limit: req.query?.limit,
        offset: req.query?.offset
      });
      HttpServer.json(res, 200, { merchants, count: merchants.length });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.get('/api/v2/admin/merchants/:id', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const merchant = await merchantRepo.findById(params.id);
      if (!merchant) {
        return HttpServer.json(res, 404, { error: 'Merchant not found', code: 'MERCHANT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { merchant });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.patch('/api/v2/admin/merchants/:id', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const body = await HttpServer.parseBody(req);
      const updated = await merchantRepo.updateMerchant(params.id, body);
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Merchant not found', code: 'MERCHANT_NOT_FOUND' });
      }
      await writeAudit({
        merchantId: params.id,
        action: 'ADMIN_UPDATE_MERCHANT',
        entityType: 'merchant',
        entityId: params.id,
        details: { updatedFields: Object.keys(body || {}) }
      });
      HttpServer.json(res, 200, { merchant: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/admin/merchants/:id/suspend', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const updated = await merchantRepo.updateMerchant(params.id, { status: 'SUSPENDED' });
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Merchant not found', code: 'MERCHANT_NOT_FOUND' });
      }
      await writeAudit({
        merchantId: params.id,
        action: 'ADMIN_SUSPEND_MERCHANT',
        entityType: 'merchant',
        entityId: params.id,
        details: { reason: body?.reason || 'Manual suspension' }
      });
      HttpServer.json(res, 200, { merchant: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/admin/merchants/:id/reactivate', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const updated = await merchantRepo.updateMerchant(params.id, { status: 'ACTIVE' });
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Merchant not found', code: 'MERCHANT_NOT_FOUND' });
      }
      await writeAudit({
        merchantId: params.id,
        action: 'ADMIN_REACTIVATE_MERCHANT',
        entityType: 'merchant',
        entityId: params.id
      });
      HttpServer.json(res, 200, { merchant: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/admin/merchants/:id/webhook-secret/rotate', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const rotated = await merchantRepo.rotateWebhookSecret(params.id, body?.webhookSecret ?? null);
      await writeAudit({
        merchantId: params.id,
        action: 'ADMIN_ROTATE_WEBHOOK_SECRET',
        entityType: 'merchant',
        entityId: params.id
      });
      const { webhookSecret, ...merchant } = rotated;
      HttpServer.json(res, 200, { merchant, webhookSecret });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  // --- Merchant Credentials Management ---
  server.get('/api/v2/admin/merchants/:id/credentials', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const merchant = await merchantRepo.findById(params.id);
      if (!merchant) {
        return HttpServer.json(res, 404, { error: 'Merchant not found', code: 'MERCHANT_NOT_FOUND' });
      }
      const includeRevoked = String(req.query?.includeRevoked ?? 'true').toLowerCase() !== 'false';
      const credentials = await merchantRepo.listApiCredentials(params.id, { includeRevoked });
      HttpServer.json(res, 200, { merchantId: params.id, credentials, count: credentials.length });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/admin/merchants/:id/credentials', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const issued = await merchantRepo.issueApiCredential(params.id, {
        environment: body.environment || 'LIVE',
        scopes: body.scopes || ['payments:read', 'payments:write'],
        expiresAt: body.expiresAt || null
      });
      await writeAudit({
        merchantId: params.id,
        action: 'ADMIN_ISSUE_API_CREDENTIAL',
        entityType: 'merchant_credential',
        entityId: issued.credentialId,
        details: { keyId: issued.keyId, environment: issued.environment }
      });
      HttpServer.json(res, 201, issued);
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/admin/merchants/:id/credentials/:credentialId/rotate', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const rotated = await merchantRepo.rotateApiCredential(params.id, params.credentialId, {
        revokePrevious: body.revokePrevious !== undefined ? Boolean(body.revokePrevious) : true,
        environment: body.environment,
        scopes: body.scopes,
        expiresAt: body.expiresAt
      });
      if (!rotated) {
        return HttpServer.json(res, 404, { error: 'Credential not found', code: 'CREDENTIAL_NOT_FOUND' });
      }
      await writeAudit({
        merchantId: params.id,
        action: 'ADMIN_ROTATE_API_CREDENTIAL',
        entityType: 'merchant_credential',
        entityId: rotated.credentialId,
        details: { rotatedFromCredentialId: params.credentialId, previousRevoked: rotated.previousRevoked }
      });
      HttpServer.json(res, 201, rotated);
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  const handleRevokeCredential = async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const revoked = await merchantRepo.revokeApiCredential(params.id, params.credentialId);
      if (!revoked) {
        return HttpServer.json(res, 404, { error: 'Credential not found', code: 'CREDENTIAL_NOT_FOUND' });
      }
      await writeAudit({
        merchantId: params.id,
        action: 'ADMIN_REVOKE_API_CREDENTIAL',
        entityType: 'merchant_credential',
        entityId: revoked.credentialId,
        details: { keyId: revoked.keyId }
      });
      HttpServer.json(res, 200, { credential: revoked });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  };
  server.post('/api/v2/admin/merchants/:id/credentials/:credentialId/revoke', handleRevokeCredential);
  server.delete('/api/v2/admin/merchants/:id/credentials/:credentialId', handleRevokeCredential);

  // --- Admin Receiving Accounts Management ---
  server.get('/api/v2/admin/merchants/:id/receiving-accounts', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const merchant = await merchantRepo.findById(params.id);
      if (!merchant) {
        return HttpServer.json(res, 404, { error: 'Merchant not found', code: 'MERCHANT_NOT_FOUND' });
      }
      const activeOnly = String(req.query?.activeOnly || '').toLowerCase() === 'true';
      const receivingAccounts = await merchantRepo.listReceivingAccounts(params.id, { activeOnly });
      HttpServer.json(res, 200, { merchantId: params.id, receivingAccounts, count: receivingAccounts.length });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/admin/merchants/:id/receiving-accounts', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const body = await HttpServer.parseBody(req);
      const receivingAccount = await merchantRepo.createReceivingAccount({
        ...body,
        merchantId: params.id
      });
      await writeAudit({
        merchantId: params.id,
        action: 'ADMIN_CREATE_RECEIVING_ACCOUNT',
        entityType: 'receiving_account',
        entityId: receivingAccount.id,
        details: { vpa: receivingAccount.vpa, isPrimary: receivingAccount.isPrimary }
      });
      HttpServer.json(res, 201, { receivingAccount });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.get('/api/v2/admin/merchants/:id/receiving-accounts/:accountId', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const receivingAccount = await merchantRepo.findReceivingAccountById(params.id, params.accountId);
      if (!receivingAccount) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.patch('/api/v2/admin/merchants/:id/receiving-accounts/:accountId', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const body = await HttpServer.parseBody(req);
      const updated = await merchantRepo.updateReceivingAccount(params.id, params.accountId, body);
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/admin/merchants/:id/receiving-accounts/:accountId/activate', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const updated = await merchantRepo.updateReceivingAccount(params.id, params.accountId, { isActive: true });
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/admin/merchants/:id/receiving-accounts/:accountId/deactivate', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const updated = await merchantRepo.updateReceivingAccount(params.id, params.accountId, {
        isActive: false,
        isPrimary: false
      });
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/admin/merchants/:id/receiving-accounts/:accountId/set-primary', async (req, res, params) => {
    if (!requireAdmin(req, res)) return;
    try {
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const patch = body.activate === true ? { isActive: true, isPrimary: true } : { isPrimary: true };
      const updated = await merchantRepo.updateReceivingAccount(params.id, params.accountId, patch);
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  // ===========================================================================
  // TENANT-SCOPED MERCHANT SELF-SERVICE ENDPOINTS (`X-Merchant-Key`)
  // ===========================================================================

  server.get('/api/v2/merchant/me', async (req, res) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/me');
      if (!auth) return;
      const merchant = await merchantRepo.findById(auth.merchantId);
      if (!merchant) {
        return HttpServer.json(res, 404, { error: 'Merchant not found', code: 'MERCHANT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, {
        merchant,
        credential: {
          credentialId: auth.credentialId,
          keyId: auth.keyId,
          environment: auth.environment,
          scopes: auth.scopes,
          status: 'ACTIVE'
        }
      });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.get('/api/v2/merchant/receiving-accounts', async (req, res) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/receiving-accounts');
      if (!auth) return;
      if (req.query?.merchantId && String(req.query.merchantId).trim() !== auth.merchantId) {
        return HttpServer.json(res, 403, { error: 'Cross-tenant merchantId rejected', code: 'MERCHANT_TENANT_MISMATCH' });
      }
      const activeOnly = String(req.query?.activeOnly || '').toLowerCase() === 'true';
      const receivingAccounts = await merchantRepo.listReceivingAccounts(auth.merchantId, { activeOnly });
      HttpServer.json(res, 200, { merchantId: auth.merchantId, receivingAccounts, count: receivingAccounts.length });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.get('/api/v2/merchant/receiving-accounts/:accountId', async (req, res, params) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/receiving-accounts/:accountId');
      if (!auth) return;
      const receivingAccount = await merchantRepo.findReceivingAccountById(auth.merchantId, params.accountId);
      if (!receivingAccount) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/merchant/receiving-accounts', async (req, res) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/receiving-accounts', { writeRequired: true });
      if (!auth) return;
      const body = await HttpServer.parseBody(req);
      if (body.merchantId && String(body.merchantId).trim() !== auth.merchantId) {
        return HttpServer.json(res, 403, { error: 'Cannot create receiving account for another merchant', code: 'MERCHANT_TENANT_MISMATCH' });
      }
      const receivingAccount = await merchantRepo.createReceivingAccount({
        ...body,
        merchantId: auth.merchantId
      });
      HttpServer.json(res, 201, { receivingAccount });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.patch('/api/v2/merchant/receiving-accounts/:accountId', async (req, res, params) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/receiving-accounts/:accountId', { writeRequired: true });
      if (!auth) return;
      const body = await HttpServer.parseBody(req);
      if (body.merchantId && String(body.merchantId).trim() !== auth.merchantId) {
        return HttpServer.json(res, 403, { error: 'Cross-tenant update rejected', code: 'MERCHANT_TENANT_MISMATCH' });
      }
      const updated = await merchantRepo.updateReceivingAccount(auth.merchantId, params.accountId, body);
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/merchant/receiving-accounts/:accountId/activate', async (req, res, params) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/receiving-accounts/:accountId/activate', { writeRequired: true });
      if (!auth) return;
      const updated = await merchantRepo.updateReceivingAccount(auth.merchantId, params.accountId, { isActive: true });
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/merchant/receiving-accounts/:accountId/deactivate', async (req, res, params) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/receiving-accounts/:accountId/deactivate', { writeRequired: true });
      if (!auth) return;
      const updated = await merchantRepo.updateReceivingAccount(auth.merchantId, params.accountId, {
        isActive: false,
        isPrimary: false
      });
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });

  server.post('/api/v2/merchant/receiving-accounts/:accountId/set-primary', async (req, res, params) => {
    try {
      const auth = await requireMerchant(req, res, '/api/v2/merchant/receiving-accounts/:accountId/set-primary', { writeRequired: true });
      if (!auth) return;
      const body = await HttpServer.parseBody(req).catch(() => ({}));
      const patch = body.activate === true ? { isActive: true, isPrimary: true } : { isPrimary: true };
      const updated = await merchantRepo.updateReceivingAccount(auth.merchantId, params.accountId, patch);
      if (!updated) {
        return HttpServer.json(res, 404, { error: 'Receiving account not found', code: 'RECEIVING_ACCOUNT_NOT_FOUND' });
      }
      HttpServer.json(res, 200, { receivingAccount: updated });
    } catch (err) {
      handleV2RouteError(res, err);
    }
  });
}
