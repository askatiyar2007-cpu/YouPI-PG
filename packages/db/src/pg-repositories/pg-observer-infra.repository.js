import crypto from 'node:crypto';
import {
  encrypt,
  decrypt,
  getEncryptionMasterKey,
  getPreviousEncryptionMasterKeys,
  validateEncryptionMasterKeyFormat
} from '@youpi/common';
import { ConfigurationError, DomainError, newId, normalizeSecretHash } from './shared.js';

const DEFAULT_GMAIL_SCOPES = [
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/userinfo.email'
];

export class PgObserverInfraRepository {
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

  _encryptSecret(plainText) {
    if (!plainText) return null;
    return encrypt(String(plainText), this.masterKey);
  }

  _decryptSecret(cipherText) {
    if (!cipherText || typeof cipherText !== 'string') return null;
    const keys = [this.masterKey, ...(this.previousMasterKeys || [])].filter(Boolean);
    for (const k of keys) {
      try {
        return decrypt(cipherText, k);
      } catch {
        // Try rotated key
      }
    }
    throw new ConfigurationError(
      'Unable to decrypt observer secret with configured ENCRYPTION_MASTER_KEY keyring',
      'OBSERVER_SECRET_DECRYPT_FAILED'
    );
  }

  _mapGmailConnectionSafe(row) {
    if (!row) return null;
    return {
      id: row.id,
      merchantId: row.merchant_id,
      receivingAccountId: row.receiving_account_id,
      connectedEmail: row.connected_email || null,
      scopes: Array.isArray(row.scopes) ? row.scopes : DEFAULT_GMAIL_SCOPES,
      oauthStatus: row.oauth_status || 'DISCONNECTED',
      hasRefreshToken: Boolean(row.encrypted_refresh_token),
      tokenExpiresAt: row.token_expires_at instanceof Date ? row.token_expires_at.toISOString() : row.token_expires_at || null,
      consentGrantedAt: row.consent_granted_at instanceof Date ? row.consent_granted_at.toISOString() : row.consent_granted_at || null,
      consentRevokedAt: row.consent_revoked_at instanceof Date ? row.consent_revoked_at.toISOString() : row.consent_revoked_at || null,
      isEnabled: Boolean(row.is_enabled),
      lastPolledAt: row.last_polled_at instanceof Date ? row.last_polled_at.toISOString() : row.last_polled_at || null,
      lastObservationAt: row.last_observation_at instanceof Date ? row.last_observation_at.toISOString() : row.last_observation_at || null,
      lastError: row.last_error || null,
      emailsObservedCount: Number(row.emails_observed_count ?? 0),
      consecutiveErrors: Number(row.consecutive_errors ?? 0),
      metadata: row.metadata && typeof row.metadata === 'object' ? row.metadata : {},
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
      updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at
    };
  }

  _mapAndroidDeviceSafe(row) {
    if (!row) return null;
    return {
      id: row.id,
      merchantId: row.merchant_id,
      receivingAccountId: row.receiving_account_id,
      deviceName: row.device_name,
      deviceModel: row.device_model || null,
      captureMode: row.capture_mode,
      appFlavor: row.app_flavor,
      isActive: Boolean(row.is_active),
      consentGrantedAt: row.consent_granted_at instanceof Date ? row.consent_granted_at.toISOString() : row.consent_granted_at || null,
      revokedAt: row.revoked_at instanceof Date ? row.revoked_at.toISOString() : row.revoked_at || null,
      revokedReason: row.revoked_reason || null,
      lastHeartbeatAt: row.last_heartbeat_at instanceof Date ? row.last_heartbeat_at.toISOString() : row.last_heartbeat_at || null,
      lastObservationAt: row.last_observation_at instanceof Date ? row.last_observation_at.toISOString() : row.last_observation_at || null,
      lastError: row.last_error || null,
      messagesObservedCount: Number(row.messages_observed_count ?? 0),
      createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
      updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : row.updated_at
    };
  }

  // ── Gmail OAuth State & Connection Lifecycle ────────────────────────────────────────────────

  async createGmailOAuthState({ merchantId, receivingAccountId, actorId = null, returnUrl = null, ttlSeconds = 600 }, client = null) {
    const rawState = `gos_${crypto.randomBytes(24).toString('hex')}`;
    const stateHash = normalizeSecretHash(rawState);
    const expiresAt = new Date(Date.now() + Math.max(60, Math.min(3600, Number(ttlSeconds || 600))) * 1000);
    const row = await this.db.queryOne(
      `INSERT INTO gmail_oauth_states (
        id, state_hash, merchant_id, receiving_account_id, actor_id, return_url, expires_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7)
      RETURNING *`,
      [newId('gos'), stateHash, merchantId, receivingAccountId, actorId, returnUrl, expiresAt],
      client
    );
    return {
      id: row.id,
      state: rawState,
      merchantId: row.merchant_id,
      receivingAccountId: row.receiving_account_id,
      returnUrl: row.return_url || null,
      expiresAt: row.expires_at instanceof Date ? row.expires_at.toISOString() : row.expires_at
    };
  }

  async consumeGmailOAuthState(rawState, client = null) {
    if (!rawState || typeof rawState !== 'string') return null;
    const stateHash = normalizeSecretHash(rawState.trim());
    const row = await this.db.queryOne(
      `UPDATE gmail_oauth_states
       SET consumed_at = NOW()
       WHERE state_hash = $1
         AND consumed_at IS NULL
         AND expires_at > NOW()
       RETURNING *`,
      [stateHash],
      client
    );
    if (!row) return null;
    return {
      id: row.id,
      merchantId: row.merchant_id,
      receivingAccountId: row.receiving_account_id,
      actorId: row.actor_id || null,
      returnUrl: row.return_url || null
    };
  }

  async upsertGmailConnection(
    {
      merchantId,
      receivingAccountId,
      connectedEmail = null,
      scopes = DEFAULT_GMAIL_SCOPES,
      oauthStatus = 'CONNECTED',
      refreshToken = null,
      tokenExpiresAt = null,
      isEnabled = true,
      metadata = {}
    },
    client = null
  ) {
    const encryptedRefresh = refreshToken ? this._encryptSecret(refreshToken) : null;
    const row = await this.db.queryOne(
      `INSERT INTO gmail_observer_connections (
        id, merchant_id, receiving_account_id, connected_email, scopes, oauth_status,
        encrypted_refresh_token, token_expires_at, consent_granted_at, consent_revoked_at,
        is_enabled, last_error, consecutive_errors, metadata
      ) VALUES ($1, $2, $3, $4, $5::text[], $6, $7, $8, NOW(), NULL, $9, NULL, 0, $10::jsonb)
      ON CONFLICT (receiving_account_id) DO UPDATE SET
        connected_email = COALESCE(EXCLUDED.connected_email, gmail_observer_connections.connected_email),
        scopes = EXCLUDED.scopes,
        oauth_status = EXCLUDED.oauth_status,
        encrypted_refresh_token = COALESCE(EXCLUDED.encrypted_refresh_token, gmail_observer_connections.encrypted_refresh_token),
        token_expires_at = EXCLUDED.token_expires_at,
        consent_granted_at = COALESCE(gmail_observer_connections.consent_granted_at, NOW()),
        consent_revoked_at = NULL,
        is_enabled = EXCLUDED.is_enabled,
        last_error = NULL,
        consecutive_errors = 0,
        metadata = gmail_observer_connections.metadata || EXCLUDED.metadata,
        updated_at = NOW()
      RETURNING *`,
      [
        newId('gmc'),
        merchantId,
        receivingAccountId,
        connectedEmail ? String(connectedEmail).trim().toLowerCase() : null,
        Array.isArray(scopes) && scopes.length ? scopes : DEFAULT_GMAIL_SCOPES,
        oauthStatus,
        encryptedRefresh,
        tokenExpiresAt ? new Date(tokenExpiresAt) : null,
        Boolean(isEnabled),
        JSON.stringify(metadata || {})
      ],
      client
    );
    return this._mapGmailConnectionSafe(row);
  }

  async getGmailConnection(merchantId, receivingAccountId, client = null) {
    const row = await this.db.queryOne(
      `SELECT * FROM gmail_observer_connections
       WHERE merchant_id = $1 AND receiving_account_id = $2`,
      [merchantId, receivingAccountId],
      client
    );
    return this._mapGmailConnectionSafe(row);
  }

  async listGmailConnectionsForMerchant(merchantId, client = null) {
    const rows = await this.db.queryAll(
      `SELECT * FROM gmail_observer_connections WHERE merchant_id = $1 ORDER BY created_at ASC`,
      [merchantId],
      client
    );
    return rows.map((r) => this._mapGmailConnectionSafe(r));
  }

  async listPollableGmailConnections({ staleAfterSeconds = 45, limit = 50 } = {}, client = null) {
    const rows = await this.db.queryAll(
      `SELECT * FROM gmail_observer_connections
       WHERE oauth_status = 'CONNECTED'
         AND is_enabled = TRUE
         AND encrypted_refresh_token IS NOT NULL
         AND (last_polled_at IS NULL OR last_polled_at <= NOW() - ($1::int * INTERVAL '1 second'))
       ORDER BY COALESCE(last_polled_at, TO_TIMESTAMP(0)) ASC
       LIMIT $2`,
      [Math.max(5, Number(staleAfterSeconds || 45)), Math.min(200, Math.max(1, Number(limit || 50)))],
      client
    );
    return rows.map((r) => this._mapGmailConnectionSafe(r));
  }

  /**
   * Server-only internal accessor returning the decrypted Google OAuth refresh token.
   */
  async getGmailRefreshTokenContext(merchantId, receivingAccountId, client = null) {
    const row = await this.db.queryOne(
      `SELECT * FROM gmail_observer_connections
       WHERE merchant_id = $1 AND receiving_account_id = $2`,
      [merchantId, receivingAccountId],
      client
    );
    if (!row || !row.encrypted_refresh_token) return null;
    return {
      connection: this._mapGmailConnectionSafe(row),
      refreshToken: this._decryptSecret(row.encrypted_refresh_token)
    };
  }

  async recordGmailPollSuccess(merchantId, receivingAccountId, { observedCount = 0 } = {}, client = null) {
    const row = await this.db.queryOne(
      `UPDATE gmail_observer_connections
       SET last_polled_at = NOW(),
           last_observation_at = CASE WHEN $3::int > 0 THEN NOW() ELSE last_observation_at END,
           emails_observed_count = emails_observed_count + $3::int,
           consecutive_errors = 0,
           last_error = NULL,
           updated_at = NOW()
       WHERE merchant_id = $1 AND receiving_account_id = $2
       RETURNING *`,
      [merchantId, receivingAccountId, Math.max(0, Number(observedCount || 0))],
      client
    );
    return this._mapGmailConnectionSafe(row);
  }

  async recordGmailPollFailure(merchantId, receivingAccountId, { errorMessage, nextStatus = null } = {}, client = null) {
    const row = await this.db.queryOne(
      `UPDATE gmail_observer_connections
       SET last_polled_at = NOW(),
           consecutive_errors = consecutive_errors + 1,
           last_error = $3,
           oauth_status = COALESCE($4, oauth_status),
           updated_at = NOW()
       WHERE merchant_id = $1 AND receiving_account_id = $2
       RETURNING *`,
      [merchantId, receivingAccountId, String(errorMessage || 'Unknown error').slice(0, 500), nextStatus],
      client
    );
    return this._mapGmailConnectionSafe(row);
  }

  async revokeGmailConnection(merchantId, receivingAccountId, { reason = 'USER_DISCONNECTED' } = {}, client = null) {
    const row = await this.db.queryOne(
      `UPDATE gmail_observer_connections
       SET oauth_status = 'REVOKED',
           is_enabled = FALSE,
           encrypted_refresh_token = NULL,
           consent_revoked_at = NOW(),
           last_error = $3,
           updated_at = NOW()
       WHERE merchant_id = $1 AND receiving_account_id = $2
       RETURNING *`,
      [merchantId, receivingAccountId, String(reason || 'USER_DISCONNECTED').slice(0, 200)],
      client
    );
    return this._mapGmailConnectionSafe(row);
  }

  // ── Persistent Processed Observer Message Deduplication ─────────────────────────────────────

  async filterProcessedObserverMessageIds({ receivingAccountId, source, externalMessageIds }, client = null) {
    const cleanSource = String(source || '').trim().toUpperCase();
    const cleanIds = Array.isArray(externalMessageIds)
      ? Array.from(new Set(externalMessageIds.map((id) => String(id || '').trim()).filter(Boolean)))
      : [];
    if (!cleanSource || !receivingAccountId || cleanIds.length === 0) {
      return new Set();
    }
    const rows = await this.db.queryAll(
      `SELECT external_message_id FROM observer_processed_messages
       WHERE receiving_account_id = $1 AND source = $2 AND external_message_id = ANY($3::text[])`,
      [receivingAccountId, cleanSource, cleanIds],
      client
    );
    return new Set(rows.map((r) => String(r.external_message_id)));
  }

  async claimObserverProcessedMessage({ merchantId, receivingAccountId, source, externalMessageId }, client = null) {
    const cleanSource = String(source || '').trim().toUpperCase();
    const cleanExtId = String(externalMessageId || '').trim();
    if (!cleanSource || !cleanExtId) {
      throw new DomainError('source and externalMessageId are required', 'INVALID_REQUEST', 400);
    }
    const row = await this.db.queryOne(
      `INSERT INTO observer_processed_messages (
        id, merchant_id, receiving_account_id, source, external_message_id
      ) VALUES ($1, $2, $3, $4, $5)
      ON CONFLICT (receiving_account_id, source, external_message_id) DO NOTHING
      RETURNING *`,
      [newId('opm'), merchantId, receivingAccountId, cleanSource, cleanExtId],
      client
    );
    return { claimed: Boolean(row), record: row };
  }

  // ── Android Companion Pairing & HMAC-Authenticated Devices ──────────────────────────────────

  async createAndroidPairingSession(
    {
      merchantId,
      receivingAccountId,
      allowedCaptureMode = 'NOTIFICATION_LISTENER',
      consentText = 'Observe incoming payment notifications and upload provisional bank alerts only.',
      ttlSeconds = 600
    },
    client = null
  ) {
    const mode = String(allowedCaptureMode || 'NOTIFICATION_LISTENER').trim().toUpperCase();
    if (!['NOTIFICATION_LISTENER', 'SIDELOAD_SMS'].includes(mode)) {
      throw new DomainError(`Invalid allowedCaptureMode: ${allowedCaptureMode}`, 'INVALID_REQUEST', 400);
    }
    const pairToken = `ypair_${crypto.randomBytes(20).toString('hex')}`;
    const tokenHash = normalizeSecretHash(pairToken);
    const expiresAt = new Date(Date.now() + Math.max(60, Math.min(3600, Number(ttlSeconds || 600))) * 1000);
    const row = await this.db.queryOne(
      `INSERT INTO android_device_pairing_sessions (
        id, token_hash, merchant_id, receiving_account_id, allowed_capture_mode, consent_text, expires_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7)
      RETURNING *`,
      [newId('aps'), tokenHash, merchantId, receivingAccountId, mode, String(consentText || '').trim(), expiresAt],
      client
    );
    return {
      sessionId: row.id,
      pairToken,
      merchantId: row.merchant_id,
      receivingAccountId: row.receiving_account_id,
      allowedCaptureMode: row.allowed_capture_mode,
      consentText: row.consent_text,
      expiresAt: row.expires_at instanceof Date ? row.expires_at.toISOString() : row.expires_at
    };
  }

  async redeemAndroidPairingSession(
    {
      pairToken,
      deviceName,
      deviceModel = null,
      captureMode = 'NOTIFICATION_LISTENER',
      appFlavor = 'play-safe'
    },
    client = null
  ) {
    if (!pairToken || typeof pairToken !== 'string') {
      throw new DomainError('pairToken is required', 'INVALID_REQUEST', 400);
    }
    const cleanMode = String(captureMode || 'NOTIFICATION_LISTENER').trim().toUpperCase();
    const cleanFlavor = String(appFlavor || 'play-safe').trim().toLowerCase();
    if (!['NOTIFICATION_LISTENER', 'SIDELOAD_SMS'].includes(cleanMode)) {
      throw new DomainError(`Invalid captureMode: ${captureMode}`, 'INVALID_REQUEST', 400);
    }
    if (!['play-safe', 'sideload-sms'].includes(cleanFlavor)) {
      throw new DomainError(`Invalid appFlavor: ${appFlavor}`, 'INVALID_REQUEST', 400);
    }
    if (cleanMode === 'SIDELOAD_SMS' && cleanFlavor !== 'sideload-sms') {
      throw new DomainError('SIDELOAD_SMS capture mode requires sideload-sms app flavor', 'COMPLIANCE_VIOLATION', 403);
    }

    const tokenHash = normalizeSecretHash(pairToken.trim());
    const deviceId = newId('and');
    const rawDeviceSecret = `ydv_${crypto.randomBytes(32).toString('hex')}`;
    const secretHash = normalizeSecretHash(rawDeviceSecret);
    const deviceSecretEncrypted = this._encryptSecret(rawDeviceSecret);

    const run = async (txClient) => {
      const session = await this.db.queryOne(
        `SELECT * FROM android_device_pairing_sessions
         WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()
         FOR UPDATE`,
        [tokenHash],
        txClient
      );
      if (!session) {
        throw new DomainError('Pairing token is invalid, expired, or already used', 'INVALID_PAIRING_TOKEN', 400);
      }
      if (cleanMode === 'SIDELOAD_SMS' && session.allowed_capture_mode !== 'SIDELOAD_SMS') {
        throw new DomainError(
          'Pairing session only authorizes Google Play-safe NOTIFICATION_LISTENER capture mode',
          'COMPLIANCE_MODE_MISMATCH',
          403
        );
      }

      const deviceRow = await this.db.queryOne(
        `INSERT INTO android_observer_devices (
          id, merchant_id, receiving_account_id, device_name, device_model,
          capture_mode, app_flavor, secret_hash, device_secret_encrypted, is_active
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE)
        RETURNING *`,
        [
          deviceId,
          session.merchant_id,
          session.receiving_account_id,
          String(deviceName || 'Android Companion').trim(),
          deviceModel ? String(deviceModel).trim() : null,
          cleanMode,
          cleanFlavor,
          secretHash,
          deviceSecretEncrypted
        ],
        txClient
      );

      await this.db.query(
        `UPDATE android_device_pairing_sessions
         SET consumed_at = NOW(), consumed_device_id = $2
         WHERE id = $1`,
        [session.id, deviceId],
        txClient
      );

      return {
        device: this._mapAndroidDeviceSafe(deviceRow),
        deviceSecret: rawDeviceSecret // Returned ONCE on pairing redemption
      };
    };

    return client ? run(client) : this.db.withTransaction(run);
  }

  async getAndroidDeviceSigningContext(deviceId, client = null) {
    if (!deviceId || typeof deviceId !== 'string') return null;
    const row = await this.db.queryOne(
      `SELECT * FROM android_observer_devices WHERE id = $1`,
      [deviceId.trim()],
      client
    );
    if (!row || !row.is_active || row.revoked_at || !row.device_secret_encrypted) {
      return null;
    }
    return {
      device: this._mapAndroidDeviceSafe(row),
      deviceSecret: this._decryptSecret(row.device_secret_encrypted)
    };
  }

  async listAndroidDevicesForMerchant(merchantId, { receivingAccountId = null } = {}, client = null) {
    const params = receivingAccountId ? [merchantId, receivingAccountId] : [merchantId];
    const where = receivingAccountId
      ? 'merchant_id = $1 AND receiving_account_id = $2'
      : 'merchant_id = $1';
    const rows = await this.db.queryAll(
      `SELECT * FROM android_observer_devices WHERE ${where} ORDER BY created_at DESC`,
      params,
      client
    );
    return rows.map((r) => this._mapAndroidDeviceSafe(r));
  }

  async recordAndroidDeviceHeartbeat(deviceId, { error = null } = {}, client = null) {
    const row = await this.db.queryOne(
      `UPDATE android_observer_devices
       SET last_heartbeat_at = NOW(),
           last_error = $2,
           updated_at = NOW()
       WHERE id = $1 AND is_active = TRUE
       RETURNING *`,
      [deviceId, error ? String(error).slice(0, 500) : null],
      client
    );
    return this._mapAndroidDeviceSafe(row);
  }

  async recordAndroidDeviceObservation(deviceId, client = null) {
    const row = await this.db.queryOne(
      `UPDATE android_observer_devices
       SET last_observation_at = NOW(),
           last_heartbeat_at = NOW(),
           messages_observed_count = messages_observed_count + 1,
           last_error = NULL,
           updated_at = NOW()
       WHERE id = $1 AND is_active = TRUE
       RETURNING *`,
      [deviceId],
      client
    );
    return this._mapAndroidDeviceSafe(row);
  }

  async revokeAndroidDevice(merchantId, deviceId, { reason = 'USER_REVOKED' } = {}, client = null) {
    const row = await this.db.queryOne(
      `UPDATE android_observer_devices
       SET is_active = FALSE,
           revoked_at = NOW(),
           revoked_reason = $3,
           device_secret_encrypted = NULL,
           updated_at = NOW()
       WHERE id = $1 AND merchant_id = $2
       RETURNING *`,
      [deviceId, merchantId, String(reason || 'USER_REVOKED').slice(0, 200)],
      client
    );
    return this._mapAndroidDeviceSafe(row);
  }

  // ── Inbound Provider Webhook Delivery Idempotency ───────────────────────────────────────────

  async claimProviderWebhookDelivery({ provider, externalEventId, externalOrderId = null, paymentOrderId = null, eventType = null }, client = null) {
    const cleanProvider = String(provider || '').trim().toUpperCase();
    const cleanEventId = String(externalEventId || '').trim();
    if (!cleanProvider || !cleanEventId) {
      throw new DomainError('provider and externalEventId are required', 'INVALID_REQUEST', 400);
    }
    const inserted = await this.db.queryOne(
      `INSERT INTO provider_webhook_deliveries (
        id, provider, external_event_id, external_order_id, payment_order_id, event_type, status
      ) VALUES ($1, $2, $3, $4, $5, $6, 'PROCESSING')
      ON CONFLICT (provider, external_event_id) DO NOTHING
      RETURNING *`,
      [newId('pwd'), cleanProvider, cleanEventId, externalOrderId, paymentOrderId, eventType],
      client
    );
    if (inserted) {
      return { claimed: true, delivery: inserted };
    }
    const existing = await this.db.queryOne(
      `SELECT * FROM provider_webhook_deliveries WHERE provider = $1 AND external_event_id = $2`,
      [cleanProvider, cleanEventId],
      client
    );
    if (existing && existing.status === 'FAILED') {
      const reclaimed = await this.db.queryOne(
        `UPDATE provider_webhook_deliveries
         SET status = 'PROCESSING', completed_at = NULL
         WHERE id = $1 AND status = 'FAILED'
         RETURNING *`,
        [existing.id],
        client
      );
      if (reclaimed) return { claimed: true, delivery: reclaimed };
    }
    return { claimed: false, delivery: existing };
  }

  async markProviderWebhookCompleted(id, { paymentOrderId = null } = {}, client = null) {
    return this.db.queryOne(
      `UPDATE provider_webhook_deliveries
       SET status = 'COMPLETED',
           payment_order_id = COALESCE($2, payment_order_id),
           completed_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [id, paymentOrderId],
      client
    );
  }

  async markProviderWebhookFailed(id, client = null) {
    return this.db.queryOne(
      `UPDATE provider_webhook_deliveries
       SET status = 'FAILED'
       WHERE id = $1
       RETURNING *`,
      [id],
      client
    );
  }
}
