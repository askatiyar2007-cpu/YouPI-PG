import crypto from 'node:crypto';
import {
  ActorRole,
  generateHmac,
  verifyHmac,
  isAllowedNotificationPackage,
  ALLOWED_NOTIFICATION_PACKAGES
} from '@youpi/common';
import { DomainError, PgObserverInfraRepository, PgMerchantRepository } from '@youpi/db/pg';
import { BankSmsParser, extractBankUtrAndTrRef } from './bank-sms-parser.js';

export const PLAY_STORE_COMPLIANCE_DISCLOSURE = Object.freeze({
  playSafeMode: 'NOTIFICATION_LISTENER',
  sideloadMode: 'SIDELOAD_SMS',
  playStorePolicySummary:
    'Google Play builds use Android NotificationListenerService only against allowlisted payment/banking app packages, with ZERO READ_SMS or RECEIVE_SMS permissions. Owners must explicitly opt in and can revoke paired devices anytime. SMS BroadcastReceiver capture is isolated strictly to the sideload-sms APK flavor.',
  allowedNotificationPackagesCount: ALLOWED_NOTIFICATION_PACKAGES.length
});

export function buildAndroidDeviceCanonicalSignaturePayload({ timestamp, method, path, rawBody }) {
  const bodyHash = crypto.createHash('sha256').update(String(rawBody || '')).digest('hex');
  return `${String(timestamp)}.${String(method || 'POST').toUpperCase()}.${String(path || '')}.${bodyHash}`;
}

export class AndroidObserverService {
  constructor(pgDb, { observerInfraRepo = null, merchantRepo = null, paymentService } = {}) {
    if (!pgDb) throw new Error('AndroidObserverService requires pgDb');
    this.db = pgDb;
    this.observerInfraRepo = observerInfraRepo || new PgObserverInfraRepository(pgDb);
    this.merchantRepo = merchantRepo || new PgMerchantRepository(pgDb);
    this.paymentService = paymentService;
  }

  async createPairingToken({
    merchantId,
    receivingAccountId = null,
    allowedCaptureMode = 'NOTIFICATION_LISTENER',
    consentText = null,
    actorId = null
  }) {
    const account = receivingAccountId
      ? await this.merchantRepo.findReceivingAccountById(merchantId, receivingAccountId)
      : await this.merchantRepo.resolveReceivingAccount(merchantId, null);
    if (!account) {
      throw new DomainError('Receiving account not found for merchant', 'RECEIVING_ACCOUNT_NOT_FOUND', 404);
    }

    const mode = String(allowedCaptureMode || 'NOTIFICATION_LISTENER').trim().toUpperCase();
    const cleanConsent =
      consentText ||
      (mode === 'SIDELOAD_SMS'
        ? 'I explicitly consent to install the sideload SMS companion flavor and forward banking credit SMS alerts to my YouPI-PG merchant account as provisional signals only.'
        : 'I explicitly consent to forward UPI/banking notification alerts via Play-safe NotificationListenerService to my YouPI-PG merchant account as provisional signals only.');

    const session = await this.observerInfraRepo.createAndroidPairingSession({
      merchantId,
      receivingAccountId: account.id,
      allowedCaptureMode: mode,
      consentText: cleanConsent
    });

    await this.paymentService.observationRepo.recordAuditLog({
      merchantId,
      actorType: ActorRole.MERCHANT,
      actorId: actorId || merchantId,
      action: 'ANDROID_PAIRING_TOKEN_ISSUED',
      entityType: 'receiving_account',
      entityId: account.id,
      details: { allowedCaptureMode: session.allowedCaptureMode, sessionId: session.sessionId }
    });

    return {
      ...session,
      compliance: PLAY_STORE_COMPLIANCE_DISCLOSURE
    };
  }

  async redeemPairingToken({
    pairToken,
    deviceName,
    deviceModel = null,
    captureMode = 'NOTIFICATION_LISTENER',
    appFlavor = 'play-safe'
  }) {
    const redeemed = await this.observerInfraRepo.redeemAndroidPairingSession({
      pairToken,
      deviceName,
      deviceModel,
      captureMode,
      appFlavor
    });

    await this.paymentService.observationRepo.recordAuditLog({
      merchantId: redeemed.device.merchantId,
      actorType: ActorRole.OBSERVER,
      actorId: redeemed.device.id,
      action: 'ANDROID_DEVICE_PAIRED',
      entityType: 'android_observer_device',
      entityId: redeemed.device.id,
      details: {
        receivingAccountId: redeemed.device.receivingAccountId,
        captureMode: redeemed.device.captureMode,
        appFlavor: redeemed.device.appFlavor
      }
    });

    return {
      ...redeemed,
      compliance: PLAY_STORE_COMPLIANCE_DISCLOSURE
    };
  }

  async listDevices(merchantId, { receivingAccountId = null } = {}) {
    const devices = await this.observerInfraRepo.listAndroidDevicesForMerchant(merchantId, { receivingAccountId });
    return {
      devices,
      count: devices.length,
      compliance: PLAY_STORE_COMPLIANCE_DISCLOSURE
    };
  }

  async revokeDevice({ merchantId, deviceId, reason = 'USER_REVOKED', actorId = null }) {
    const revoked = await this.observerInfraRepo.revokeAndroidDevice(merchantId, deviceId, { reason });
    if (!revoked) {
      throw new DomainError('Android observer device not found', 'DEVICE_NOT_FOUND', 404);
    }
    await this.paymentService.observationRepo.recordAuditLog({
      merchantId,
      actorType: ActorRole.MERCHANT,
      actorId: actorId || merchantId,
      action: 'ANDROID_DEVICE_REVOKED',
      entityType: 'android_observer_device',
      entityId: deviceId,
      details: { reason }
    });
    return { revoked: true, device: revoked };
  }

  async authenticateDeviceRequest({ deviceId, timestamp, signature, method, path, rawBody }) {
    if (!deviceId || !timestamp || !signature) {
      return { valid: false, statusCode: 401, code: 'MISSING_DEVICE_SIGNATURE_HEADERS' };
    }
    const tsNum = Number(timestamp);
    if (!Number.isFinite(tsNum)) {
      return { valid: false, statusCode: 401, code: 'INVALID_DEVICE_TIMESTAMP' };
    }
    const tsMs = tsNum > 1e12 ? tsNum : tsNum * 1000;
    if (Math.abs(Date.now() - tsMs) > 300_000) {
      return { valid: false, statusCode: 401, code: 'DEVICE_TIMESTAMP_OUT_OF_WINDOW' };
    }

    const ctx = await this.observerInfraRepo.getAndroidDeviceSigningContext(deviceId);
    if (!ctx) {
      return { valid: false, statusCode: 403, code: 'DEVICE_UNAUTHORIZED_OR_REVOKED' };
    }

    const canonical = buildAndroidDeviceCanonicalSignaturePayload({
      timestamp,
      method,
      path,
      rawBody
    });
    if (!verifyHmac(canonical, ctx.deviceSecret, String(signature).trim())) {
      await this.paymentService.observationRepo.recordAuditLog({
        merchantId: ctx.device.merchantId,
        actorType: ActorRole.OBSERVER,
        actorId: ctx.device.id,
        action: 'ANDROID_DEVICE_SIGNATURE_REJECTED',
        entityType: 'android_observer_device',
        entityId: ctx.device.id,
        details: { path }
      });
      return { valid: false, statusCode: 401, code: 'INVALID_DEVICE_SIGNATURE' };
    }

    return { valid: true, device: ctx.device };
  }

  static signPayloadForDevice({ deviceSecret, timestamp, method = 'POST', path, rawBody }) {
    const canonical = buildAndroidDeviceCanonicalSignaturePayload({ timestamp, method, path, rawBody });
    return generateHmac(canonical, deviceSecret);
  }

  async ingestDeviceEvent({ device, body }) {
    const signalKind = String(body?.signalKind || (device.captureMode === 'SIDELOAD_SMS' ? 'SMS' : 'NOTIFICATION'))
      .trim()
      .toUpperCase();

    if (signalKind === 'SMS' && (device.captureMode !== 'SIDELOAD_SMS' || device.appFlavor !== 'sideload-sms')) {
      throw new DomainError(
        'SMS permission/events are forbidden on Google Play-safe NOTIFICATION_LISTENER companion devices',
        'SMS_PERMISSION_DENIED_ON_PLAY_BUILD',
        403
      );
    }

    if (signalKind === 'NOTIFICATION') {
      const packageName = String(body?.packageName || body?.rawNotification?.package || '').trim();
      if (!packageName || !isAllowedNotificationPackage(packageName)) {
        throw new DomainError(
          `Untrusted or missing notification package: ${packageName || 'none'}`,
          'DISALLOWED_NOTIFICATION_PACKAGE',
          403
        );
      }
    } else if (signalKind !== 'SMS') {
      throw new DomainError(`Invalid Android signalKind: ${signalKind}`, 'INVALID_SIGNAL_KIND', 400);
    }

    const targetReceivingAccountId = body?.receivingAccountId || device.receivingAccountId;
    if (String(targetReceivingAccountId) !== String(device.receivingAccountId)) {
      throw new DomainError(
        'Device is bound to a single receiving account and cannot emit observations to another account',
        'DEVICE_ACCOUNT_SCOPE_VIOLATION',
        403
      );
    }

    const rawText = [
      body?.title || body?.rawNotification?.title || '',
      body?.text || body?.rawNotification?.text || body?.rawText || ''
    ]
      .filter(Boolean)
      .join(' ')
      .trim();

    if (!rawText) {
      throw new DomainError('Notification/SMS text payload cannot be empty', 'INVALID_REQUEST', 400);
    }

    const parsed = BankSmsParser.parse({
      text: rawText,
      sender: body?.sender || body?.packageName || body?.rawNotification?.package || '',
      timestamp: body?.observedAt || Date.now()
    });

    if (!parsed || !parsed.amountPaise || parsed.amountPaise <= 0n) {
      await this.observerInfraRepo.recordAndroidDeviceHeartbeat(device.id);
      return {
        accepted: true,
        observed: false,
        status: 'IGNORED_NON_CREDIT',
        reason: 'Message did not represent an incoming credit notification/SMS'
      };
    }

    const extId = String(
      body?.clientMessageId ||
        body?.externalEventId ||
        crypto.createHash('sha256').update(`${device.id}:${parsed.observedAt.toISOString()}:${rawText}`).digest('hex')
    ).trim();

    const obsSource = signalKind === 'SMS' ? 'SMS_GATEWAY' : 'ANDROID_OBSERVER';
    const claim = await this.observerInfraRepo.claimObserverProcessedMessage({
      merchantId: device.merchantId,
      receivingAccountId: targetReceivingAccountId,
      source: obsSource,
      externalMessageId: extId
    });

    if (!claim.claimed) {
      return {
        accepted: true,
        duplicate: true,
        observed: false,
        externalEventId: extId
      };
    }

    const { upiTrRef, utr } = extractBankUtrAndTrRef(rawText, body?.utr || parsed.bankReferenceNumber);

    const result = await this.paymentService.ingestObservation({
      merchantId: device.merchantId,
      receivingAccountId: targetReceivingAccountId,
      source: obsSource,
      externalEventId: extId,
      amountPaise: parsed.amountPaise,
      utrNormalized: utr,
      upiTrRef,
      senderVpa: body?.senderVpa || parsed.senderVpa || null,
      observedAt: parsed.observedAt,
      rawPayload: {
        deviceId: device.id,
        captureMode: device.captureMode,
        packageName: body?.packageName || body?.rawNotification?.package || null,
        provisionalOnly: true
      }
    });

    await this.observerInfraRepo.recordAndroidDeviceObservation(device.id);

    return {
      accepted: true,
      observed: true,
      duplicate: Boolean(result.duplicate),
      outcomeStatus: result.outcomeStatus || null,
      matchedPaymentOrderId: result.matchedPaymentOrderId || null,
      attributionStatus: result.observation?.attribution_status || result.observation?.attributionStatus || null
    };
  }
}
