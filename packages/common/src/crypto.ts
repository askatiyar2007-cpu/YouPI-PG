import crypto from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12; // 96-bit IV recommended for GCM
const AUTH_TAG_LENGTH = 16; // 128-bit auth tag

/**
 * Encrypts plaintext string using AES-256-GCM.
 * Output format: iv_hex:authTag_hex:cipher_hex
 */
export function encrypt(plaintext: string, masterKeyHex: string): string {
  const key = Buffer.from(masterKeyHex, 'hex');
  if (key.length !== 32) {
    throw new Error('Master key must be a 32-byte (64 hex characters) string.');
  }

  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });

  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final()
  ]);

  const authTag = cipher.getAuthTag();

  return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypts an AES-256-GCM ciphertext payload.
 */
export function decrypt(encryptedPayload: string, masterKeyHex: string): string {
  const key = Buffer.from(masterKeyHex, 'hex');
  if (key.length !== 32) {
    throw new Error('Master key must be a 32-byte (64 hex characters) string.');
  }

  const parts = encryptedPayload.split(':');
  if (parts.length !== 3) {
    throw new Error('Invalid encrypted payload format. Expected iv:authTag:cipher.');
  }

  const iv = Buffer.from(parts[0]!, 'hex');
  const authTag = Buffer.from(parts[1]!, 'hex');
  const encryptedText = Buffer.from(parts[2]!, 'hex');

  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([
    decipher.update(encryptedText),
    decipher.final()
  ]);

  return decrypted.toString('utf8');
}

/**
 * Generates an HMAC-SHA256 signature for webhooks and device authentication.
 */
export function generateHmac(data: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(data, 'utf8').digest('hex');
}

/**
 * Timing-safe HMAC signature verification.
 */
export function verifyHmac(data: string, secret: string, expectedSignature: string): boolean {
  const actualSignature = generateHmac(data, secret);
  const actualBuffer = Buffer.from(actualSignature, 'hex');
  const expectedBuffer = Buffer.from(expectedSignature, 'hex');

  if (actualBuffer.length !== expectedBuffer.length) {
    return false;
  }

  return crypto.timingSafeEqual(actualBuffer, expectedBuffer);
}

/**
 * Generates a cryptographically secure random hex string.
 */
export function generateRandomToken(bytes: number = 32): string {
  return crypto.randomBytes(bytes).toString('hex');
}

/**
 * Hashes a password using PBKDF2 with SHA-512 and salt.
 * Format: iterations:salt_hex:hash_hex
 */
export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const iterations = 100000;
  const hash = crypto.pbkdf2Sync(password, salt, iterations, 64, 'sha512').toString('hex');
  return `${iterations}:${salt}:${hash}`;
}

/**
 * Verifies a password against a stored PBKDF2 hash.
 */
export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 3) return false;

  const iterations = parseInt(parts[0]!, 10);
  const salt = parts[1]!;
  const originalHash = parts[2]!;

  const checkHash = crypto.pbkdf2Sync(password, salt, iterations, 64, 'sha512').toString('hex');
  return crypto.timingSafeEqual(Buffer.from(checkHash, 'hex'), Buffer.from(originalHash, 'hex'));
}

export interface VerifyWebhookSignatureV2Options {
  rawBody: string;
  signatureHeader: string;
  timestampHeader?: string | null;
  deliveryId?: string | null;
  secret: string;
  toleranceSeconds?: number;
  nowSeconds?: number;
  seenDeliveryIds?: Set<string> | null;
}

export interface VerifyWebhookSignatureV2Result {
  valid: boolean;
  reason?: string;
  timestamp?: number;
}

export function verifyWebhookSignatureV2({
  rawBody,
  signatureHeader,
  timestampHeader = null,
  deliveryId = null,
  secret,
  toleranceSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000),
  seenDeliveryIds = null
}: VerifyWebhookSignatureV2Options): VerifyWebhookSignatureV2Result {
  if (!rawBody || typeof rawBody !== 'string' || !signatureHeader || !secret) {
    return { valid: false, reason: 'MISSING_SIGNATURE_PARAMS' };
  }

  const parsedParts: Record<string, string> = {};
  for (const seg of String(signatureHeader).split(',')) {
    const eq = seg.indexOf('=');
    if (eq > 0) {
      parsedParts[seg.slice(0, eq).trim()] = seg.slice(eq + 1).trim();
    }
  }

  const ts = Number(parsedParts.t);
  const sig = parsedParts.v2;
  if (!Number.isFinite(ts) || ts <= 0 || !sig || !/^[0-9a-f]+$/i.test(sig)) {
    return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  }

  if (timestampHeader !== null && timestampHeader !== undefined && String(timestampHeader).trim() !== String(ts)) {
    return { valid: false, reason: 'TIMESTAMP_HEADER_MISMATCH' };
  }

  if (Math.abs(nowSeconds - ts) > toleranceSeconds) {
    return { valid: false, reason: 'TIMESTAMP_OUT_OF_TOLERANCE', timestamp: ts };
  }

  if (!verifyHmac(`${ts}.${rawBody}`, secret, sig)) {
    return { valid: false, reason: 'INVALID_HMAC_SIGNATURE', timestamp: ts };
  }

  if (seenDeliveryIds && deliveryId) {
    if (seenDeliveryIds.has(deliveryId)) {
      return { valid: false, reason: 'DUPLICATE_DELIVERY_REPLAY', timestamp: ts };
    }
    seenDeliveryIds.add(deliveryId);
  }

  return { valid: true, timestamp: ts };
}
