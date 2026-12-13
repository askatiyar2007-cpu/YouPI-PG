import crypto from 'node:crypto';
import {
  encrypt,
  decrypt,
  getEncryptionMasterKey,
  getPreviousEncryptionMasterKeys,
  validateEncryptionMasterKeyFormat,
  validateOutboundWebhookUrl,
  isValidVpa
} from '@youpi/common';
import { ConfigurationError, DomainError, newId, generateScopedApiKey, verifyApiKeyHash } from './shared.js';

const VALID_MERCHANT_STATUSES = new Set(['ACTIVE', 'SUSPENDED', 'DISABLED']);
const VALID_CREDENTIAL_ENVS = new Set(['LIVE', 'TEST']);
const VALID_CONCURRENCY_MODES = new Set(['MULTI_ORDER', 'SINGLE_SLOT_LEGACY']);
const VALID_PAYMENT_MODES = new Set(['DIRECT_UPI', 'CASHFREE_PG']);
const VALID_PROVIDER_ENVIRONMENTS = new Set(['SANDBOX', 'LIVE']);

export class PgMerchantRepository {
  /**
   * @param {import('../pg-database.js').PgDatabase} pgDb
   * @param {{ masterKey?: string, previousMasterKeys?: string[] }} [options]
   */
  constructor(pgDb, options = {}) {
    this.db = pgDb;
    const isProduction = String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production';

    if (options.masterKey !== undefined) {
      const check = validateEncryptionMasterKeyFormat(options.masterKey);
      if (!check.valid) {
        throw new ConfigurationError(`Invalid masterKey: ${check.reason}`, 'INVALID_ENCRYPTION_MASTER_KEY');
      }
      this.masterKey = check.normalized;
    } else if (isProduction) {
      try {
        this.masterKey = getEncryptionMasterKey();
      } catch (err) {
        throw new ConfigurationError(err.message, 'INVALID_ENCRYPTION_MASTER_KEY');
      }
    } else {
      const envKey = String(process.env.ENCRYPTION_MASTER_KEY || '').trim();
      if (envKey) {
        const check = validateEncryptionMasterKeyFormat(envKey);
        if (!check.valid) {
          throw new ConfigurationError(`Invalid ENCRYPTION_MASTER_KEY: ${check.reason}`, 'INVALID_ENCRYPTION_MASTER_KEY');
        }
        this.masterKey = check.normalized;
      } else {
        this.masterKey = getEncryptionMasterKey();
      }
    }

    this.previousMasterKeys = Array.isArray(options.previousMasterKeys)
      ? options.previousMasterKeys
      : getPreviousEncryptionMasterKeys();
  }

  async createMerchant(data, client = null) {
    const cleanName = typeof data?.name === 'string' ? data.name.trim() : '';
    if (!cleanName) {
      throw new DomainError('Merchant name is required', 'INVALID_REQUEST', 400);
    }
    const cleanStatus = data.status ? String(data.status).trim().toUpperCase() : 'ACTIVE';
    if (!VALID_MERCHANT_STATUSES.has(cleanStatus)) {
      throw new DomainError(`Invalid merchant status: ${data.status}`, 'INVALID_REQUEST', 400);
    }
    const cleanWebhookUrl = data.webhookUrl ? String(data.webhookUrl).trim() : null;
    if (cleanWebhookUrl) {
      const urlCheck = validateOutboundWebhookUrl(cleanWebhookUrl);
      if (!urlCheck.valid) {
        throw new DomainError(urlCheck.error, 'INVALID_WEBHOOK_URL', 400);
      }
    }
    const defaultExpirySeconds = Number(data.defaultExpirySeconds ?? 300);
    if (!Number.isInteger(defaultExpirySeconds) || defaultExpirySeconds < 30 || defaultExpirySeconds > 3600) {
      throw new DomainError('defaultExpirySeconds must be an integer between 30 and 3600', 'INVALID_REQUEST', 400);
    }
    const id = data.id || newId('merch');
    const webhookSecret = data.webhookSecret || `whsec_${crypto.randomBytes(24).toString('hex')}`;
    const webhookSecretEncrypted = encrypt(webhookSecret, this.masterKey);

    const row = await this.db.queryOne(
      `INSERT INTO merchants (
        id, name, email, status, webhook_url, webhook_secret_encrypted,
        fee_mode, default_expiry_seconds, metadata
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb)
      RETURNING id, name, email, status, webhook_url, fee_mode, default_expiry_seconds, metadata, TRUE AS has_webhook_secret, created_at, updated_at`,
      [
        id,
        cleanName,
        data.email ? String(data.email).trim() : null,
        cleanStatus,
        cleanWebhookUrl,
        webhookSecretEncrypted,
        data.feeMode || 'SUBSCRIPTION',
        defaultExpirySeconds,
        JSON.stringify(data.metadata || {})
      ],
      client
    );

    return {
      ...this._mapMerchantSafe(row),
      webhookSecret // Returned ONLY at creation/rotation time; never stored plaintext
    };
  }

  async findById(merchantId, client = null) {
    const row = await this.db.queryOne(
      `SELECT id, name, email, status, webhook_url, fee_mode, default_expiry_seconds, metadata,
              (webhook_secret_encrypted IS NOT NULL AND webhook_secret_encrypted <> '') AS has_webhook_secret,
              created_at, updated_at
       FROM merchants
       WHERE id = $1`,
      [merchantId],
      client
    );
    return this._mapMerchantSafe(row);
  }

  async listMerchants({ status = null, limit = 50, offset = 0 } = {}, client = null) {
    const cleanLimit = Math.min(200, Math.max(1, Number.parseInt(limit, 10) || 50));
    const cleanOffset = Math.max(0, Number.parseInt(offset, 10) || 0);
    let cleanStatus = null;
    if (status) {
      cleanStatus = String(status).trim().toUpperCase();
      if (!VALID_MERCHANT_STATUSES.has(cleanStatus)) {
        throw new DomainError(`Invalid merchant status filter: ${status}`, 'INVALID_REQUEST', 400);
      }
    }

    const rows = cleanStatus
      ? await this.db.queryAll(
          `SELECT id, name, email, status, webhook_url, fee_mode, default_expiry_seconds, metadata,
                  (webhook_secret_encrypted IS NOT NULL AND webhook_secret_encrypted <> '') AS has_webhook_secret,
                  created_at, updated_at
           FROM merchants
           WHERE status = $1
           ORDER BY created_at DESC
           LIMIT $2 OFFSET $3`,
          [cleanStatus, cleanLimit, cleanOffset],
          client
        )
      : await this.db.queryAll(
          `SELECT id, name, email, status, webhook_url, fee_mode, default_expiry_seconds, metadata,
                  (webhook_secret_encrypted IS NOT NULL AND webhook_secret_encrypted <> '') AS has_webhook_secret,
                  created_at, updated_at
           FROM merchants
           ORDER BY created_at DESC
           LIMIT $1 OFFSET $2`,
          [cleanLimit, cleanOffset],
          client
        );

    return rows.map((row) => this._mapMerchantSafe(row));
  }

  async updateMerchant(merchantId, patch = {}, client = null) {
    const run = async (txClient) => {
      const existing = await this.findById(merchantId, txClient);
      if (!existing) return null;

      const nextName =
        patch.name !== undefined
          ? String(patch.name || '').trim()
          : existing.name;
      if (!nextName) {
        throw new DomainError('Merchant name cannot be empty', 'INVALID_REQUEST', 400);
      }

      const nextEmail =
        patch.email !== undefined
          ? (patch.email ? String(patch.email).trim() : null)
          : existing.email;

      const nextStatus =
        patch.status !== undefined
          ? String(patch.status || '').trim().toUpperCase()
          : existing.status;
      if (!VALID_MERCHANT_STATUSES.has(nextStatus)) {
        throw new DomainError(`Invalid merchant status: ${patch.status}`, 'INVALID_REQUEST', 400);
      }

      let nextWebhookUrl = existing.webhookUrl;
      if (patch.webhookUrl !== undefined) {
        nextWebhookUrl = patch.webhookUrl ? String(patch.webhookUrl).trim() : null;
        if (nextWebhookUrl) {
          const urlCheck = validateOutboundWebhookUrl(nextWebhookUrl);
          if (!urlCheck.valid) {
            throw new DomainError(urlCheck.error, 'INVALID_WEBHOOK_URL', 400);
          }
        }
      }

      const nextFeeMode =
        patch.feeMode !== undefined
          ? String(patch.feeMode || 'SUBSCRIPTION').trim()
          : existing.feeMode;

      const nextExpiry =
        patch.defaultExpirySeconds !== undefined
          ? Number(patch.defaultExpirySeconds)
          : existing.defaultExpirySeconds;
      if (!Number.isInteger(nextExpiry) || nextExpiry < 30 || nextExpiry > 3600) {
        throw new DomainError('defaultExpirySeconds must be an integer between 30 and 3600', 'INVALID_REQUEST', 400);
      }

      let nextMetadata = existing.metadata || {};
      if (patch.metadata !== undefined) {
        if (!patch.metadata || typeof patch.metadata !== 'object' || Array.isArray(patch.metadata)) {
          throw new DomainError('metadata must be a JSON object', 'INVALID_REQUEST', 400);
        }
        nextMetadata = patch.mergeMetadata ? { ...nextMetadata, ...patch.metadata } : { ...patch.metadata };
      }

      const updated = await this.db.queryOne(
        `UPDATE merchants
         SET name = $2,
             email = $3,
             status = $4,
             webhook_url = $5,
             fee_mode = $6,
             default_expiry_seconds = $7,
             metadata = $8::jsonb,
             updated_at = NOW()
         WHERE id = $1
         RETURNING id, name, email, status, webhook_url, fee_mode, default_expiry_seconds, metadata,
                   (webhook_secret_encrypted IS NOT NULL AND webhook_secret_encrypted <> '') AS has_webhook_secret,
                   created_at, updated_at`,
        [
          merchantId,
          nextName,
          nextEmail,
          nextStatus,
          nextWebhookUrl,
          nextFeeMode,
          nextExpiry,
          JSON.stringify(nextMetadata)
        ],
        txClient
      );
      return this._mapMerchantSafe(updated);
    };

    return client ? run(client) : this.db.withTransaction(run);
  }

  async rotateWebhookSecret(merchantId, newSecret = null, client = null) {
    let secret = null;
    if (newSecret !== null && newSecret !== undefined) {
      const trimmed = String(newSecret).trim();
      if (trimmed.length < 24 || trimmed.length > 256) {
        throw new DomainError('Provided webhookSecret must be between 24 and 256 characters', 'INVALID_REQUEST', 400);
      }
      secret = trimmed;
    } else {
      secret = `whsec_${crypto.randomBytes(24).toString('hex')}`;
    }

    const encrypted = encrypt(secret, this.masterKey);
    const row = await this.db.queryOne(
      `UPDATE merchants
       SET webhook_secret_encrypted = $2, updated_at = NOW()
       WHERE id = $1
       RETURNING id, name, email, status, webhook_url, fee_mode, default_expiry_seconds, metadata,
                 TRUE AS has_webhook_secret, created_at, updated_at`,
      [merchantId, encrypted],
      client
    );
    if (!row) {
      throw new DomainError('Merchant not found', 'MERCHANT_NOT_FOUND', 404);
    }

    return {
      ...this._mapMerchantSafe(row),
      webhookSecret: secret // Returned ONLY at rotation time
    };
  }

  /**
   * Server-only internal accessor for outbound webhook HMAC signing.
   * Supports transparent decryption across rotated keys (`previousMasterKeys`).
   * Never expose its return value in public or client-facing DTOs.
   */
  async getWebhookSigningTarget(merchantId, client = null) {
    const row = await this.db.queryOne(
      `SELECT id, webhook_url, webhook_secret_encrypted, status
       FROM merchants
       WHERE id = $1`,
      [merchantId],
      client
    );
    if (!row || !row.webhook_url || !row.webhook_secret_encrypted) return null;

    const keys = [this.masterKey, ...(this.previousMasterKeys || [])].filter(Boolean);
    let decrypted = null;
    for (const k of keys) {
      try {
        decrypted = decrypt(row.webhook_secret_encrypted, k);
        break;
      } catch {
        // Try previous rotated key
      }
    }
    if (decrypted === null) {
      throw new ConfigurationError(
        'Unable to decrypt merchant webhook secret with configured ENCRYPTION_MASTER_KEY keyring',
        'WEBHOOK_SECRET_DECRYPT_FAILED'
      );
    }

    return {
      merchantId: row.id,
      status: row.status,
      webhookUrl: row.webhook_url,
      webhookSecret: decrypted
    };
  }

  /**
   * Re-encrypts a merchant's stored webhook secret under the current primary `masterKey`
   * after decrypting with a rotated previous key.
   */
  async rotateMerchantWebhookEncryptionKey(merchantId, client = null) {
    const row = await this.db.queryOne(
      `SELECT id, webhook_secret_encrypted FROM merchants WHERE id = $1`,
      [merchantId],
      client
    );
    if (!row || !row.webhook_secret_encrypted) return { rotated: false };

    try {
      decrypt(row.webhook_secret_encrypted, this.masterKey);
      return { rotated: false };
    } catch {
      for (const prevKey of this.previousMasterKeys || []) {
        try {
          const plaintext = decrypt(row.webhook_secret_encrypted, prevKey);
          const nextCipher = encrypt(plaintext, this.masterKey);
          await this.db.query(
            `UPDATE merchants SET webhook_secret_encrypted = $2, updated_at = NOW() WHERE id = $1`,
            [merchantId, nextCipher],
            client
          );
          return { rotated: true };
        } catch {
          // Try next key
        }
      }
    }
    throw new ConfigurationError(
      'Unable to rotate merchant webhook encryption key: no configured key decrypts existing ciphertext',
      'WEBHOOK_SECRET_DECRYPT_FAILED'
    );
  }

  /**
   * Issues a dedicated merchant API credential in `merchant_credentials`.
   * Completely independent from `webhook_secret_encrypted`.
   */
  async issueApiCredential(merchantId, { environment = 'LIVE', scopes = ['payments:read', 'payments:write'], expiresAt = null } = {}, client = null) {
    const cleanEnv = String(environment || 'LIVE').trim().toUpperCase();
    if (!VALID_CREDENTIAL_ENVS.has(cleanEnv)) {
      throw new DomainError(`Invalid credential environment: ${environment}`, 'INVALID_REQUEST', 400);
    }
    const cleanScopes = Array.isArray(scopes) && scopes.length > 0
      ? [...new Set(scopes.map((s) => String(s || '').trim()).filter(Boolean))]
      : ['payments:read', 'payments:write'];
    if (cleanScopes.length === 0) {
      throw new DomainError('Credential scopes must be a non-empty array', 'INVALID_REQUEST', 400);
    }

    const merchantRow = await this.db.queryOne(
      `SELECT id, status FROM merchants WHERE id = $1`,
      [merchantId],
      client
    );
    if (!merchantRow) {
      throw new DomainError('Merchant not found', 'MERCHANT_NOT_FOUND', 404);
    }

    const { keyId, rawApiKey, keyHash } = generateScopedApiKey(cleanEnv);
    const id = newId('cred');
    const row = await this.db.queryOne(
      `INSERT INTO merchant_credentials (id, merchant_id, key_id, key_hash, environment, scopes, status, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6::text[], 'ACTIVE', $7)
       RETURNING id, merchant_id, key_id, environment, scopes, status, expires_at, created_at`,
      [id, merchantId, keyId, keyHash, cleanEnv, cleanScopes, expiresAt],
      client
    );

    return {
      credentialId: row.id,
      merchantId: row.merchant_id,
      keyId: row.key_id,
      environment: row.environment,
      scopes: row.scopes,
      status: row.status,
      expiresAt: row.expires_at instanceof Date ? row.expires_at.toISOString() : row.expires_at || null,
      apiKey: rawApiKey, // Plaintext shown once only
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at
    };
  }

  async listApiCredentials(merchantId, { includeRevoked = true } = {}, client = null) {
    const rows = includeRevoked
      ? await this.db.queryAll(
          `SELECT id, merchant_id, key_id, environment, scopes, status, expires_at, last_used_at, created_at
           FROM merchant_credentials
           WHERE merchant_id = $1
           ORDER BY created_at DESC`,
          [merchantId],
          client
        )
      : await this.db.queryAll(
          `SELECT id, merchant_id, key_id, environment, scopes, status, expires_at, last_used_at, created_at
           FROM merchant_credentials
           WHERE merchant_id = $1 AND status = 'ACTIVE'
           ORDER BY created_at DESC`,
          [merchantId],
          client
        );
    return rows.map((row) => this._mapCredentialSafe(row));
  }

  async revokeApiCredential(merchantId, credentialId, client = null) {
    const row = await this.db.queryOne(
      `UPDATE merchant_credentials
       SET status = 'REVOKED'
       WHERE id = $1 AND merchant_id = $2
       RETURNING id, merchant_id, key_id, environment, scopes, status, expires_at, last_used_at, created_at`,
      [credentialId, merchantId],
      client
    );
    return this._mapCredentialSafe(row);
  }

  async rotateApiCredential(
    merchantId,
    credentialId,
    { revokePrevious = true, environment = undefined, scopes = undefined, expiresAt = undefined } = {},
    client = null
  ) {
    const run = async (txClient) => {
      const existing = await this.db.queryOne(
        `SELECT id, merchant_id, key_id, environment, scopes, status, expires_at, last_used_at, created_at
         FROM merchant_credentials
         WHERE id = $1 AND merchant_id = $2
         FOR UPDATE`,
        [credentialId, merchantId],
        txClient
      );
      if (!existing) return null;

      const issued = await this.issueApiCredential(
        merchantId,
        {
          environment: environment ?? existing.environment,
          scopes: scopes ?? existing.scopes,
          expiresAt: expiresAt !== undefined ? expiresAt : null
        },
        txClient
      );

      if (revokePrevious && existing.status !== 'REVOKED') {
        await this.db.query(
          `UPDATE merchant_credentials SET status = 'REVOKED' WHERE id = $1 AND merchant_id = $2`,
          [credentialId, merchantId],
          txClient
        );
      }

      return {
        ...issued,
        rotatedFromCredentialId: existing.id,
        previousRevoked: Boolean(revokePrevious)
      };
    };

    return client ? run(client) : this.db.withTransaction(run);
  }

  /**
   * Authenticates a caller strictly against hashed entries in `merchant_credentials`.
   * Rejects revoked keys, expired keys, suspended merchants, and NEVER accepts webhook secrets.
   */
  async authenticateApiKey(rawApiKey, client = null) {
    if (!rawApiKey || typeof rawApiKey !== 'string') return null;
    const dotIndex = rawApiKey.indexOf('.');
    if (dotIndex <= 0) return null;
    const keyId = rawApiKey.slice(0, dotIndex).trim();

    const row = await this.db.queryOne(
      `SELECT
         mc.id AS credential_id,
         mc.merchant_id,
         mc.key_id,
         mc.key_hash,
         mc.environment,
         mc.scopes,
         mc.status AS credential_status,
         mc.expires_at,
         m.name AS merchant_name,
         m.status AS merchant_status,
         m.default_expiry_seconds
       FROM merchant_credentials mc
       JOIN merchants m ON m.id = mc.merchant_id
       WHERE mc.key_id = $1`,
      [keyId],
      client
    );

    if (!row) return null;
    if (row.credential_status !== 'ACTIVE' || row.merchant_status !== 'ACTIVE') return null;
    if (row.expires_at && new Date(row.expires_at).getTime() <= Date.now()) return null;
    if (!verifyApiKeyHash(rawApiKey, row.key_hash)) return null;

    // Throttle last_used_at writes to avoid hot-row lock contention under high concurrency
    await this.db.query(
      `UPDATE merchant_credentials
       SET last_used_at = NOW()
       WHERE id = $1
         AND (last_used_at IS NULL OR last_used_at < NOW() - INTERVAL '5 minutes')`,
      [row.credential_id],
      client
    );

    return {
      credentialId: row.credential_id,
      merchantId: row.merchant_id,
      merchantName: row.merchant_name,
      keyId: row.key_id,
      environment: row.environment,
      scopes: Array.isArray(row.scopes) ? row.scopes : [],
      defaultExpirySeconds: Number(row.default_expiry_seconds ?? 300)
    };
  }

  async createReceivingAccount(data, client = null) {
    const cleanLabel = typeof data?.label === 'string' ? data.label.trim() : '';
    const cleanPayeeName = typeof data?.payeeName === 'string' ? data.payeeName.trim() : '';
    const cleanVpa = typeof data?.vpa === 'string' ? data.vpa.trim().toLowerCase() : '';
    if (!data?.merchantId || !cleanLabel || !cleanPayeeName || !cleanVpa) {
      throw new DomainError('merchantId, label, vpa, and payeeName are required', 'INVALID_REQUEST', 400);
    }
    if (!isValidVpa(cleanVpa)) {
      throw new DomainError(`Invalid UPI VPA format: ${data.vpa}`, 'INVALID_VPA', 400);
    }
    const isActive = data.isActive !== undefined ? Boolean(data.isActive) : true;
    let isPrimary = Boolean(data.isPrimary);
    if (!isActive && isPrimary) {
      throw new DomainError('Inactive receiving account cannot be primary', 'INVALID_REQUEST', 400);
    }
    const cleanConcurrencyMode = String(data.concurrencyMode || 'MULTI_ORDER').trim().toUpperCase();
    if (!VALID_CONCURRENCY_MODES.has(cleanConcurrencyMode)) {
      throw new DomainError(`Invalid concurrencyMode: ${data.concurrencyMode}`, 'INVALID_REQUEST', 400);
    }
    const cleanPaymentMode =
      data.paymentMode !== undefined && data.paymentMode !== null
        ? String(data.paymentMode).trim().toUpperCase()
        : 'DIRECT_UPI';
    if (!VALID_PAYMENT_MODES.has(cleanPaymentMode)) {
      throw new DomainError(`Invalid paymentMode: ${data.paymentMode}`, 'INVALID_REQUEST', 400);
    }
    const cleanProviderEnv =
      data.providerEnvironment !== undefined && data.providerEnvironment !== null
        ? String(data.providerEnvironment).trim().toUpperCase()
        : 'SANDBOX';
    if (!VALID_PROVIDER_ENVIRONMENTS.has(cleanProviderEnv)) {
      throw new DomainError(`Invalid providerEnvironment: ${data.providerEnvironment}`, 'INVALID_REQUEST', 400);
    }
    const providerConfig = this._sanitizeProviderConfig(data.providerConfig || {});
    const providerCredsEncrypted = this._encryptProviderCredentials(data.providerCredentials);

    const run = async (txClient) => {
      const merchantRow = await this.db.queryOne(
        `SELECT id FROM merchants WHERE id = $1`,
        [data.merchantId],
        txClient
      );
      if (!merchantRow) {
        throw new DomainError('Merchant not found', 'MERCHANT_NOT_FOUND', 404);
      }
      if (isPrimary) {
        await this.db.query(
          `UPDATE receiving_accounts SET is_primary = FALSE, updated_at = NOW() WHERE merchant_id = $1 AND is_primary = TRUE`,
          [data.merchantId],
          txClient
        );
      }

      const id = data.id || newId('ra');
      const row = await this.db.queryOne(
        `INSERT INTO receiving_accounts (
          id, merchant_id, label, vpa, payee_name, provider_name,
          bank_account_last4, is_active, is_primary, concurrency_mode,
          payment_mode, provider_environment, provider_config, provider_credentials_encrypted
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14)
        RETURNING *`,
        [
          id,
          data.merchantId,
          cleanLabel,
          cleanVpa,
          cleanPayeeName,
          data.providerName ? String(data.providerName).trim() : null,
          data.bankAccountLast4 ? String(data.bankAccountLast4).trim() : null,
          isActive,
          isPrimary,
          cleanConcurrencyMode,
          cleanPaymentMode,
          cleanProviderEnv,
          JSON.stringify(providerConfig),
          providerCredsEncrypted
        ],
        txClient
      );
      return this._mapReceivingAccount(row);
    };

    return client ? run(client) : this.db.withTransaction(run);
  }

  async listReceivingAccounts(merchantId, { activeOnly = false } = {}, client = null) {
    const rows = activeOnly
      ? await this.db.queryAll(
          `SELECT * FROM receiving_accounts WHERE merchant_id = $1 AND is_active = TRUE ORDER BY is_primary DESC, created_at ASC`,
          [merchantId],
          client
        )
      : await this.db.queryAll(
          `SELECT * FROM receiving_accounts WHERE merchant_id = $1 ORDER BY is_primary DESC, created_at ASC`,
          [merchantId],
          client
        );
    return rows.map((row) => this._mapReceivingAccount(row));
  }

  async updateReceivingAccount(merchantId, receivingAccountId, patch = {}, client = null) {
    const run = async (txClient) => {
      const existing = await this.db.queryOne(
        `SELECT * FROM receiving_accounts WHERE id = $1 AND merchant_id = $2 FOR UPDATE`,
        [receivingAccountId, merchantId],
        txClient
      );
      if (!existing) return null;

      const nextLabel = patch.label !== undefined ? String(patch.label || '').trim() : existing.label;
      if (!nextLabel) {
        throw new DomainError('Receiving account label cannot be empty', 'INVALID_REQUEST', 400);
      }
      const nextPayeeName = patch.payeeName !== undefined ? String(patch.payeeName || '').trim() : existing.payee_name;
      if (!nextPayeeName) {
        throw new DomainError('Receiving account payeeName cannot be empty', 'INVALID_REQUEST', 400);
      }

      let nextVpa = existing.vpa;
      if (patch.vpa !== undefined) {
        nextVpa = String(patch.vpa || '').trim().toLowerCase();
        if (!isValidVpa(nextVpa)) {
          throw new DomainError(`Invalid UPI VPA format: ${patch.vpa}`, 'INVALID_VPA', 400);
        }
      }

      const nextIsActive = patch.isActive !== undefined ? Boolean(patch.isActive) : Boolean(existing.is_active);
      let nextIsPrimary = patch.isPrimary !== undefined ? Boolean(patch.isPrimary) : Boolean(existing.is_primary);
      if (!nextIsActive && patch.isPrimary === true) {
        throw new DomainError('Inactive receiving account cannot be primary', 'INVALID_REQUEST', 400);
      }
      if (!nextIsActive) {
        nextIsPrimary = false;
      }

      const nextConcurrencyMode =
        patch.concurrencyMode !== undefined
          ? String(patch.concurrencyMode || '').trim().toUpperCase()
          : existing.concurrency_mode || 'MULTI_ORDER';
      if (!VALID_CONCURRENCY_MODES.has(nextConcurrencyMode)) {
        throw new DomainError(`Invalid concurrencyMode: ${patch.concurrencyMode}`, 'INVALID_REQUEST', 400);
      }

      const nextPaymentMode =
        patch.paymentMode !== undefined
          ? String(patch.paymentMode || '').trim().toUpperCase()
          : existing.payment_mode || 'DIRECT_UPI';
      if (!VALID_PAYMENT_MODES.has(nextPaymentMode)) {
        throw new DomainError(`Invalid paymentMode: ${patch.paymentMode}`, 'INVALID_REQUEST', 400);
      }

      const nextProviderEnv =
        patch.providerEnvironment !== undefined
          ? String(patch.providerEnvironment || '').trim().toUpperCase()
          : existing.provider_environment || 'SANDBOX';
      if (!VALID_PROVIDER_ENVIRONMENTS.has(nextProviderEnv)) {
        throw new DomainError(`Invalid providerEnvironment: ${patch.providerEnvironment}`, 'INVALID_REQUEST', 400);
      }

      const existingConfig =
        existing.provider_config && typeof existing.provider_config === 'object' ? existing.provider_config : {};
      const nextProviderConfig =
        patch.providerConfig !== undefined
          ? this._sanitizeProviderConfig(
              patch.mergeProviderConfig ? { ...existingConfig, ...(patch.providerConfig || {}) } : (patch.providerConfig || {})
            )
          : existingConfig;

      let nextProviderCredsEncrypted = existing.provider_credentials_encrypted || null;
      if (patch.providerCredentials !== undefined) {
        nextProviderCredsEncrypted =
          patch.providerCredentials === null ? null : this._encryptProviderCredentials(patch.providerCredentials);
      }

      if (nextIsPrimary) {
        await this.db.query(
          `UPDATE receiving_accounts SET is_primary = FALSE, updated_at = NOW() WHERE merchant_id = $1 AND id <> $2 AND is_primary = TRUE`,
          [merchantId, receivingAccountId],
          txClient
        );
      }

      const updated = await this.db.queryOne(
        `UPDATE receiving_accounts
         SET label = $3,
             vpa = $4,
             payee_name = $5,
             provider_name = $6,
             bank_account_last4 = $7,
             is_active = $8,
             is_primary = $9,
             concurrency_mode = $10,
             payment_mode = $11,
             provider_environment = $12,
             provider_config = $13::jsonb,
             provider_credentials_encrypted = $14,
             updated_at = NOW()
         WHERE id = $1 AND merchant_id = $2
         RETURNING *`,
        [
          receivingAccountId,
          merchantId,
          nextLabel,
          nextVpa,
          nextPayeeName,
          patch.providerName !== undefined ? (patch.providerName ? String(patch.providerName).trim() : null) : existing.provider_name,
          patch.bankAccountLast4 !== undefined ? (patch.bankAccountLast4 ? String(patch.bankAccountLast4).trim() : null) : existing.bank_account_last4,
          nextIsActive,
          nextIsPrimary,
          nextConcurrencyMode,
          nextPaymentMode,
          nextProviderEnv,
          JSON.stringify(nextProviderConfig),
          nextProviderCredsEncrypted
        ],
        txClient
      );
      return this._mapReceivingAccount(updated);
    };

    return client ? run(client) : this.db.withTransaction(run);
  }

  async resolveReceivingAccount(merchantId, receivingAccountId = null, client = null) {
    if (receivingAccountId) {
      const row = await this.db.queryOne(
        `SELECT * FROM receiving_accounts
         WHERE id = $1 AND merchant_id = $2 AND is_active = TRUE`,
        [receivingAccountId, merchantId],
        client
      );
      return this._mapReceivingAccount(row);
    }

    const row = await this.db.queryOne(
      `SELECT * FROM receiving_accounts
       WHERE merchant_id = $1 AND is_active = TRUE
       ORDER BY is_primary DESC, created_at ASC
       LIMIT 1`,
      [merchantId],
      client
    );
    return this._mapReceivingAccount(row);
  }

  async findReceivingAccountById(merchantId, receivingAccountId, client = null) {
    const row = await this.db.queryOne(
      `SELECT * FROM receiving_accounts WHERE id = $1 AND merchant_id = $2`,
      [receivingAccountId, merchantId],
      client
    );
    return this._mapReceivingAccount(row);
  }

  /**
   * Server-only internal accessor returning decrypted PA provider credentials for
   * a receiving account. Never expose returned credentials in client or merchant DTOs.
   */
  async getReceivingAccountProviderContext(merchantId, receivingAccountId, client = null) {
    const row = await this.db.queryOne(
      `SELECT * FROM receiving_accounts WHERE id = $1 AND merchant_id = $2`,
      [receivingAccountId, merchantId],
      client
    );
    if (!row) return null;
    const credentials = this._decryptProviderCredentials(row.provider_credentials_encrypted);
    return {
      account: this._mapReceivingAccount(row),
      credentials
    };
  }

  _sanitizeProviderConfig(config) {
    if (!config || typeof config !== 'object' || Array.isArray(config)) {
      throw new DomainError('providerConfig must be a plain JSON object', 'INVALID_REQUEST', 400);
    }
    const clean = {};
    if (config.splitVendorId !== undefined && config.splitVendorId !== null) {
      const vendorId = String(config.splitVendorId).trim();
      if (vendorId) clean.splitVendorId = vendorId;
    }
    if (config.splitType !== undefined && config.splitType !== null) {
      const splitType = String(config.splitType).trim().toUpperCase();
      if (['PERCENTAGE', 'FLAT'].includes(splitType)) clean.splitType = splitType;
    }
    if (config.splitPercentage !== undefined && config.splitPercentage !== null) {
      const pct = Number(config.splitPercentage);
      if (Number.isFinite(pct) && pct > 0 && pct <= 100) clean.splitPercentage = pct;
    }
    if (config.returnUrlTemplate !== undefined && config.returnUrlTemplate !== null) {
      const tpl = String(config.returnUrlTemplate).trim();
      if (tpl) clean.returnUrlTemplate = tpl;
    }
    return clean;
  }

  _encryptProviderCredentials(creds) {
    if (!creds || typeof creds !== 'object' || Array.isArray(creds)) return null;
    const clean = {};
    if (creds.clientId && String(creds.clientId).trim()) clean.clientId = String(creds.clientId).trim();
    if (creds.clientSecret && String(creds.clientSecret).trim()) clean.clientSecret = String(creds.clientSecret).trim();
    if (creds.webhookSecret && String(creds.webhookSecret).trim()) clean.webhookSecret = String(creds.webhookSecret).trim();
    if (!Object.keys(clean).length) return null;
    return encrypt(JSON.stringify(clean), this.masterKey);
  }

  _decryptProviderCredentials(encrypted) {
    if (!encrypted || typeof encrypted !== 'string') return null;
    const keys = [this.masterKey, ...(this.previousMasterKeys || [])].filter(Boolean);
    for (const k of keys) {
      try {
        const plain = decrypt(encrypted, k);
        const parsed = JSON.parse(plain);
        return parsed && typeof parsed === 'object' ? parsed : null;
      } catch {
        // Try previous rotated key
      }
    }
    throw new ConfigurationError(
      'Unable to decrypt receiving account provider credentials with configured ENCRYPTION_MASTER_KEY keyring',
      'PROVIDER_CREDENTIALS_DECRYPT_FAILED'
    );
  }

  _mapMerchantSafe(row) {
    if (!row) return null;
    return {
      id: row.id,
      name: row.name,
      email: row.email || null,
      status: row.status,
      webhookUrl: row.webhook_url || null,
      hasWebhookSecret: row.has_webhook_secret !== undefined ? Boolean(row.has_webhook_secret) : true,
      feeMode: row.fee_mode,
      defaultExpirySeconds: Number(row.default_expiry_seconds ?? 300),
      metadata: row.metadata || {},
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
      updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at
    };
  }

  _mapCredentialSafe(row) {
    if (!row) return null;
    return {
      credentialId: row.id,
      merchantId: row.merchant_id,
      keyId: row.key_id,
      environment: row.environment,
      scopes: Array.isArray(row.scopes) ? row.scopes : [],
      status: row.status,
      expiresAt: row.expires_at instanceof Date ? row.expires_at.toISOString() : row.expires_at || null,
      lastUsedAt: row.last_used_at instanceof Date ? row.last_used_at.toISOString() : row.last_used_at || null,
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at
    };
  }

  _mapReceivingAccount(row) {
    if (!row) return null;
    return {
      id: row.id,
      merchantId: row.merchant_id,
      label: row.label,
      vpa: row.vpa,
      payeeName: row.payee_name,
      providerName: row.provider_name || null,
      bankAccountLast4: row.bank_account_last4 || null,
      isActive: Boolean(row.is_active),
      isPrimary: Boolean(row.is_primary),
      concurrencyMode: row.concurrency_mode || 'MULTI_ORDER',
      paymentMode: row.payment_mode || 'DIRECT_UPI',
      providerEnvironment: row.provider_environment || 'SANDBOX',
      providerConfig: row.provider_config && typeof row.provider_config === 'object' ? row.provider_config : {},
      hasProviderCredentials: Boolean(row.provider_credentials_encrypted),
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
      updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at || null
    };
  }
}
