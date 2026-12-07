import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { encrypt, decrypt } from './crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
// Resolved from this file, not cwd: every service must read the same files.
const SECRETS_DIR = path.resolve(__dirname, '../../../data/.secrets');

const cache = new Map();

const WEAK_SECRET_LITERALS = new Set([
  'changeme',
  'change-me',
  'secret',
  'password',
  'default',
  'jwt_secret',
  'test-secret',
  'youpi-dev-only-key',
  'merchant_webhook_secret_for_wallet_store',
  'dev-secret',
  'admin',
  '123456',
  '12345678'
]);

function isProductionEnv() {
  return String(process.env.NODE_ENV || '').trim().toLowerCase() === 'production';
}

export function clearSecretCacheForTests() {
  cache.clear();
}

/**
 * Checks whether a generic secret/token meets minimum production entropy/length rules.
 * Returns null when acceptable, or a non-sensitive diagnostic reason string otherwise.
 */
export function getWeakSecretReason(value, { minLength = 32 } = {}) {
  if (typeof value !== 'string' || !value.trim()) {
    return 'must be a non-empty string';
  }
  const trimmed = value.trim();
  if (trimmed.length < minLength) {
    return `must be at least ${minLength} characters`;
  }
  const lower = trimmed.toLowerCase();
  if (
    WEAK_SECRET_LITERALS.has(lower) ||
    lower.includes('placeholder') ||
    lower.includes('changeme') ||
    lower.includes('change-me') ||
    lower.startsWith('dev-weak') ||
    lower.startsWith('your_generated') ||
    lower.startsWith('your_long') ||
    lower.startsWith('your_random')
  ) {
    return 'matches a forbidden default or placeholder secret';
  }
  if (/^(.)\1+$/.test(trimmed) || /^(.{1,4})\1+$/.test(trimmed)) {
    return 'has insufficient entropy (repeated pattern)';
  }
  return null;
}

/**
 * Validates that an encryption master key is exactly 64 hex characters (32 bytes / 256-bit)
 * and not a trivial/repeated placeholder pattern.
 */
export function validateEncryptionMasterKeyFormat(hexKey) {
  if (typeof hexKey !== 'string' || !hexKey.trim()) {
    return { valid: false, reason: 'must be a non-empty 64-character hex string' };
  }
  const trimmed = hexKey.trim();
  if (!/^[0-9a-f]{64}$/i.test(trimmed)) {
    return { valid: false, reason: 'must be exactly 64 hexadecimal characters (256-bit key)' };
  }
  const lower = trimmed.toLowerCase();
  if (
    /^([0-9a-f]{2})\1{31}$/.test(lower) ||
    lower === '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
  ) {
    return { valid: false, reason: 'must not use a repeated-byte or trivial sequential key' };
  }
  return { valid: true, normalized: lower };
}

/**
 * Resolves a service secret: explicit env var first.
 * In NODE_ENV=production, NEVER falls back to local disk auto-generation (`data/.secrets/`) or cached dev secrets.
 * Outside production, falls back to persisted `data/.secrets/` for local dev/tests.
 * @param {string} name file-safe secret name
 * @param {string} [envVar] env var that overrides the file
 * @returns {string}
 */
export function resolveSecret(name, envVar) {
  const fromEnv = envVar ? (process.env[envVar] || '').trim() : '';
  if (fromEnv) return fromEnv;

  if (isProductionEnv()) {
    throw new Error(
      `Missing required production secret environment variable: ${envVar || name}. Implicit disk fallback is disabled in NODE_ENV=production.`
    );
  }

  if (cache.has(name)) return cache.get(name);

  const file = path.join(SECRETS_DIR, name);
  let value = '';
  try { value = fs.readFileSync(file, 'utf8').trim(); } catch {}
  if (!value) {
    fs.mkdirSync(SECRETS_DIR, { recursive: true, mode: 0o700 });
    const fresh = crypto.randomBytes(32).toString('hex');
    try {
      fs.writeFileSync(file, fresh, { flag: 'wx', mode: 0o600 });
      value = fresh;
    } catch {
      // Another process created it first: use theirs.
      value = fs.readFileSync(file, 'utf8').trim();
    }
  }
  // Harden permissions for pre-existing stores as well as freshly generated keys.
  // chmod can be unavailable on some hosts (e.g. Windows), so fail best-effort here.
  try { fs.chmodSync(SECRETS_DIR, 0o700); } catch {}
  try { fs.chmodSync(file, 0o600); } catch {}
  cache.set(name, value);
  return value;
}

/**
 * Resolves JWT_SECRET cleanly; fails closed in NODE_ENV=production if missing or weak.
 */
export function getJwtSecret() {
  const val = resolveSecret('jwt_secret', 'JWT_SECRET');
  if (isProductionEnv()) {
    const weak = getWeakSecretReason(val, { minLength: 32 });
    if (weak) {
      throw new Error(`Invalid production JWT_SECRET: ${weak}`);
    }
  }
  return val;
}

/**
 * Validates all mandatory & optional configured secrets for production startup.
 * Fails clearly naming only variable names and validation rules—never secret values.
 */
export function validateProductionSecrets({
  env = process.env,
  requireJwt = true,
  requireEncryptionKey = true,
  requireServiceTokens = true
} = {}) {
  const errors = [];

  const encKey = String(env.ENCRYPTION_MASTER_KEY || '').trim();
  if (requireEncryptionKey) {
    if (!encKey) {
      errors.push('ENCRYPTION_MASTER_KEY is required in production (64 hex chars / 256-bit)');
    } else {
      const check = validateEncryptionMasterKeyFormat(encKey);
      if (!check.valid) errors.push(`ENCRYPTION_MASTER_KEY ${check.reason}`);
    }
  } else if (encKey) {
    const check = validateEncryptionMasterKeyFormat(encKey);
    if (!check.valid) errors.push(`ENCRYPTION_MASTER_KEY ${check.reason}`);
  }

  const prevRaw = String(env.ENCRYPTION_MASTER_KEY_PREVIOUS || '').trim();
  if (prevRaw) {
    for (const part of prevRaw.split(/[\s,]+/).filter(Boolean)) {
      const check = validateEncryptionMasterKeyFormat(part);
      if (!check.valid) {
        errors.push(`ENCRYPTION_MASTER_KEY_PREVIOUS entry ${check.reason}`);
        break;
      }
    }
  }

  const jwtSecret = String(env.JWT_SECRET || '').trim();
  if (requireJwt) {
    const weak = getWeakSecretReason(jwtSecret, { minLength: 32 });
    if (weak) errors.push(`JWT_SECRET ${weak}`);
  } else if (jwtSecret) {
    const weak = getWeakSecretReason(jwtSecret, { minLength: 32 });
    if (weak) errors.push(`JWT_SECRET ${weak}`);
  }

  const mandatoryTokens = requireServiceTokens ? ['ADMIN_API_TOKEN', 'OBSERVER_API_TOKEN'] : [];
  for (const varName of mandatoryTokens) {
    const weak = getWeakSecretReason(String(env[varName] || ''), { minLength: 32 });
    if (weak) errors.push(`${varName} ${weak}`);
  }
  if (requireServiceTokens) {
    const adminTok = String(env.ADMIN_API_TOKEN || '').trim();
    const obsTok = String(env.OBSERVER_API_TOKEN || '').trim();
    if (adminTok && obsTok && safeEqual(adminTok, obsTok)) {
      errors.push('ADMIN_API_TOKEN and OBSERVER_API_TOKEN must be distinct secrets');
    }
  }

  const optionalTokens = [
    'CRON_SECRET',
    'INTERNAL_SERVICE_TOKEN',
    'DEVICE_CREDENTIAL_KEY',
    'BLIND_INDEX_KEY',
    'ANDROID_ENROLLMENT_SECRET',
    'STATUS_TOKEN_KEY'
  ];
  for (const varName of optionalTokens) {
    const val = String(env[varName] || '').trim();
    if (val) {
      const weak = getWeakSecretReason(val, { minLength: 32 });
      if (weak) errors.push(`${varName} ${weak}`);
    }
  }

  const prevStatusRaw = String(env.STATUS_TOKEN_KEY_PREVIOUS || '').trim();
  if (prevStatusRaw) {
    for (const part of prevStatusRaw.split(/[\s,]+/).filter(Boolean)) {
      const weak = getWeakSecretReason(part, { minLength: 32 });
      if (weak) {
        errors.push(`STATUS_TOKEN_KEY_PREVIOUS entry ${weak}`);
        break;
      }
    }
  }

  if (errors.length > 0) {
    const err = new Error(`Production secret validation failed: ${errors.join('; ')}`);
    err.code = 'INVALID_PRODUCTION_SECRETS';
    err.validationErrors = errors;
    throw err;
  }

  return { valid: true };
}

/** Constant-time string comparison (length-independent via hashing). */
export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

export const getAdminToken = () => resolveSecret('admin_api_token', 'ADMIN_API_TOKEN');
export const getObserverToken = () => resolveSecret('observer_api_token', 'OBSERVER_API_TOKEN');
export const getCoinStoreWebhookSecret = () => resolveSecret('coin_store_webhook_secret', 'COIN_STORE_WEBHOOK_SECRET');

/**
 * Shared credential proving a request originated from a co-located service (server-side render
 * proxies) rather than a browser. A plain `X-Internal-Render: true` header is attacker-settable,
 * so the header is only honoured together with this secret.
 */
export const getInternalServiceToken = () => resolveSecret('internal_service_token', 'INTERNAL_SERVICE_TOKEN');

/**
 * Key used to sign device credentials and device challenges.
 *
 * Deliberately separate from the internal service token: that token is transmitted by the
 * checkout portal on every internal render, so sharing a key with it would mean a leaked
 * internal token could be used to mint a valid device credential for any device id.
 */
export const getDeviceCredentialKey = () => resolveSecret('device_credential_key', 'DEVICE_CREDENTIAL_KEY');

/**
 * Key used to index high-entropy secrets for lookup (session tokens, device tokens).
 * Separate from the internal service token so a leaked internal token cannot be used to
 * compute stored indexes.
 */
export const getBlindIndexKey = () => resolveSecret('blind_index_key', 'BLIND_INDEX_KEY');

/** True when a socket remoteAddress is loopback (IPv4 or IPv6). */
function isLoopbackRemoteAddress(remoteAddress) {
  // Fail closed: an absent or malformed address is NOT loopback. Returning true here would
  // let any request that hides its peer address satisfy the internal-service check.
  if (!remoteAddress || typeof remoteAddress !== 'string') return false;
  const addr = remoteAddress.trim().toLowerCase();
  if (!addr) return false;
  if (addr === '::1' || addr === '::ffff:127.0.0.1') return true;
  // 127.0.0.0/8
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(addr);
}

/** True only when the caller proves it is a trusted co-located internal service. */
export function isInternalServiceRequest(req) {
  if (!isLoopbackRemoteAddress(req?.socket?.remoteAddress)) return false;
  const match = /^Bearer\s+(.+)$/i.exec(req?.headers?.['authorization'] || '');
  const presented = (match ? match[1].trim() : '') || (req?.headers?.['x-internal-token'] || '');
  return Boolean(presented) && safeEqual(presented, getInternalServiceToken());
}

/**
 * Mints a server-signed device credential bound to a specific `deviceId`.
 * Format: `devtok_<deviceId>.<nonce>.<issuedAt>.<hmac>`
 * @param {string} deviceId
 * @returns {string}
 */
export function issueDeviceCredential(deviceId) {
  if (!deviceId || typeof deviceId !== 'string') {
    throw new Error('deviceId is required to issue a device credential');
  }
  const nonce = crypto.randomBytes(16).toString('hex');
  const issuedAt = String(Date.now());
  const mac = crypto
    .createHmac('sha256', getDeviceCredentialKey())
    .update(`devcred:v1:${deviceId}:${nonce}:${issuedAt}`)
    .digest('hex');
  return `devtok_${deviceId}.${nonce}.${issuedAt}.${mac}`;
}

/**
 * Verifies in constant time that a presented `deviceToken` is a genuine server-signed
 * credential issued for `deviceId`.
 * @param {string} deviceId
 * @param {string} token
 * @returns {boolean}
 */
export function verifyDeviceCredential(deviceId, token) {
  if (!deviceId || typeof deviceId !== 'string' || !token || typeof token !== 'string') {
    return false;
  }
  const prefix = `devtok_${deviceId}.`;
  if (!token.startsWith(prefix)) return false;
  const rest = token.slice(prefix.length);
  const parts = rest.split('.');
  if (parts.length !== 3) return false;
  const [nonce, issuedAt, presentedMac] = parts;
  if (!nonce || !issuedAt || !presentedMac) return false;
  const expectedMac = crypto
    .createHmac('sha256', getDeviceCredentialKey())
    .update(`devcred:v1:${deviceId}:${nonce}:${issuedAt}`)
    .digest('hex');
  return safeEqual(presentedMac, expectedMac);
}

const DEVICE_CHALLENGE_TTL_MS = 5 * 60 * 1000;
const consumedDeviceChallenges = new Map();

function deviceChallengeMac(deviceId, nonce, expiresAt) {
  return crypto
    .createHmac('sha256', getDeviceCredentialKey())
    .update(`devchal:v1:${deviceId}:${nonce}:${expiresAt}`)
    .digest('hex');
}

/**
 * Mints a short-lived, single-use challenge bound to a registered `deviceId` for
 * challenge-response token re-issuance.
 * @param {string} deviceId
 * @returns {string}
 */
export function createDeviceChallenge(deviceId) {
  if (!deviceId || typeof deviceId !== 'string') {
    throw new Error('deviceId is required to create a device challenge');
  }
  const nonce = crypto.randomBytes(16).toString('hex');
  const expiresAt = String(Date.now() + DEVICE_CHALLENGE_TTL_MS);
  const mac = deviceChallengeMac(deviceId, nonce, expiresAt);
  return `devchal_${deviceId}.${nonce}.${expiresAt}.${mac}`;
}

/**
 * Verifies and consumes a single-use device challenge bound to `deviceId`.
 * @param {string} challenge
 * @param {string} deviceId
 * @returns {boolean}
 */
export function consumeDeviceChallenge(challenge, deviceId) {
  if (typeof challenge !== 'string' || typeof deviceId !== 'string' || !deviceId) return false;
  const prefix = `devchal_${deviceId}.`;
  if (!challenge.startsWith(prefix)) return false;
  const parts = challenge.slice(prefix.length).split('.');
  if (parts.length !== 3) return false;
  const [nonce, expiresAt, mac] = parts;
  if (!nonce || !expiresAt || !mac) return false;
  if (!safeEqual(mac, deviceChallengeMac(deviceId, nonce, expiresAt))) return false;
  const now = Date.now();
  if (!(Number(expiresAt) > now)) return false;
  for (const [k, exp] of consumedDeviceChallenges) {
    if (exp <= now) consumedDeviceChallenges.delete(k);
  }
  const key = `${deviceId}:${nonce}`;
  if (consumedDeviceChallenges.has(key)) return false;
  consumedDeviceChallenges.set(key, Number(expiresAt));
  return true;
}

/** Literal that older builds seeded into databases; must never be trusted. */
export const LEGACY_DEFAULT_WEBHOOK_SECRET = 'merchant_webhook_secret_for_wallet_store';

/**
 * Master key for encrypting data at rest (merchant webhook secrets, OTPs).
 * In production, requires explicit valid 64-hex ENCRYPTION_MASTER_KEY env var.
 * Outside production, resolves persistent local secret in `data/.secrets/`.
 */
export function getEncryptionMasterKey() {
  const key = resolveSecret('encryption_master_key', 'ENCRYPTION_MASTER_KEY');
  if (isProductionEnv()) {
    const check = validateEncryptionMasterKeyFormat(key);
    if (!check.valid) {
      throw new Error(`Invalid production ENCRYPTION_MASTER_KEY: ${check.reason}`);
    }
    return check.normalized;
  }
  return key;
}

/**
 * Resolves optional rotated previous encryption keys (`ENCRYPTION_MASTER_KEY_PREVIOUS`, comma/space separated)
 * so key rotation preserves decryption access to existing database ciphertexts.
 */
export function getPreviousEncryptionMasterKeys(rawOverride = undefined) {
  const raw =
    rawOverride !== undefined
      ? String(rawOverride || '')
      : String(process.env.ENCRYPTION_MASTER_KEY_PREVIOUS || '');
  if (!raw.trim()) return [];
  const keys = [];
  for (const token of raw.split(/[\s,]+/).filter(Boolean)) {
    const check = validateEncryptionMasterKeyFormat(token);
    if (!check.valid) {
      throw new Error(`Invalid ENCRYPTION_MASTER_KEY_PREVIOUS entry: ${check.reason}`);
    }
    keys.push(check.normalized);
  }
  return keys;
}

/** Envelope prefix marking a stored value as AES-256-GCM ciphertext. */
const ENC_PREFIX = 'enc:v1:';

/** True when a stored value is in the ciphertext envelope. */
export function isEncryptedValue(value) {
  return typeof value === 'string' && value.startsWith(ENC_PREFIX);
}

/**
 * Encrypts a value for storage. Values are idempotent: an already-encrypted value is
 * returned unchanged so callers can wrap reads and writes without tracking state.
 */
export function encryptAtRest(plaintext) {
  if (plaintext === null || plaintext === undefined || plaintext === '') return plaintext;
  if (isEncryptedValue(plaintext)) return plaintext;
  return ENC_PREFIX + encrypt(String(plaintext), getEncryptionMasterKey());
}

/**
 * Decrypts a stored value, supporting key rotation via `previousMasterKeys` /
 * `ENCRYPTION_MASTER_KEY_PREVIOUS`. Transparently passes through legacy unencrypted strings.
 */
export function decryptAtRest(stored, options = {}) {
  if (!isEncryptedValue(stored)) return stored;
  const cipherPayload = stored.slice(ENC_PREFIX.length);
  const candidates = [];
  const primary = options.masterKey || getEncryptionMasterKey();
  if (primary) candidates.push(primary);
  const previous = Array.isArray(options.previousMasterKeys)
    ? options.previousMasterKeys
    : getPreviousEncryptionMasterKeys();
  for (const k of previous) {
    if (k && !candidates.includes(k)) candidates.push(k);
  }

  for (const keyHex of candidates) {
    try {
      return decrypt(cipherPayload, keyHex);
    } catch {
      // Try next key in rotation keyring
    }
  }
  // A value encrypted under a different/lost key must not silently become plaintext.
  return null;
}

/**
 * Re-encrypts a legacy/rotated value using the current primary master key without losing access.
 */
export function reencryptWithPrimaryKey(stored, options = {}) {
  if (stored === null || stored === undefined || stored === '') {
    return { value: stored, rotated: false, decrypted: true };
  }
  if (!isEncryptedValue(stored)) {
    const primary = options.masterKey || getEncryptionMasterKey();
    return { value: ENC_PREFIX + encrypt(String(stored), primary), rotated: true, decrypted: true };
  }
  const cipherPayload = stored.slice(ENC_PREFIX.length);
  const primary = options.masterKey || getEncryptionMasterKey();
  try {
    decrypt(cipherPayload, primary);
    return { value: stored, rotated: false, decrypted: true };
  } catch {
    const plaintext = decryptAtRest(stored, options);
    if (plaintext === null) {
      return { value: stored, rotated: false, decrypted: false };
    }
    return { value: ENC_PREFIX + encrypt(plaintext, primary), rotated: true, decrypted: true };
  }
}

/**
 * Keyed digest for high-entropy secrets that are only ever looked up, never read back
 * (session tokens, device tokens). Unlike a plain hash this is not brute-forceable from a
 * database dump, because the key lives outside the database.
 *
 * The key is dedicated to this purpose rather than shared with the internal service token:
 * that token travels in a request header on every internal render, so a shared key would
 * leak the indexing secret wherever those headers are logged.
 */
export function blindIndex(value, namespace = 'token') {
  if (value === null || value === undefined || value === '') return null;
  const digest = crypto.createHmac('sha256', getBlindIndexKey())
    .update(`${namespace}:${value}`)
    .digest('hex');
  return `${namespace}_v1_${digest}`;
}

/**
 * Compares a presented secret against a stored blind index in constant time.
 *
 * Rows written before the key was separated were indexed with the internal service token,
 * so that key is still accepted for existing rows; the row is re-indexed on first use.
 */
export function blindIndexMatches(value, storedIndex, namespace = 'token') {
  if (!value || !storedIndex) return false;
  const candidate = blindIndex(value, namespace);
  if (candidate && safeEqual(candidate, storedIndex)) return true;
  // Legacy index produced with the previous key.
  const legacy = crypto.createHmac('sha256', getInternalServiceToken())
    .update(`${namespace}:${value}`)
    .digest('hex');
  return safeEqual(`${namespace}_v1_${legacy}`, storedIndex);
}

/** True when the request's `Authorization: Bearer` value matches any of the given tokens. */
export function hasBearer(req, ...tokens) {
  const match = /^Bearer\s+(.+)$/i.exec(req?.headers?.['authorization'] || '');
  if (!match) return false;
  const presented = match[1].trim();
  return tokens.some(t => safeEqual(presented, t));
}

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog'
]);

const PRIVATE_IPV4_BLOCKLIST = new net.BlockList();
// Non-public IPv4 CIDRs (RFC 1122, RFC 1918, RFC 6598 CGNAT, RFC 3927 link-local/metadata,
// RFC 6890 special-use, RFC 2544 benchmarking, TEST-NET-1/2/3, 6to4 relay, multicast, reserved/broadcast)
PRIVATE_IPV4_BLOCKLIST.addSubnet('0.0.0.0', 8, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('10.0.0.0', 8, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('100.64.0.0', 10, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('127.0.0.0', 8, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('169.254.0.0', 16, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('172.16.0.0', 12, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('192.0.0.0', 24, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('192.0.2.0', 24, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('192.88.99.0', 24, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('192.168.0.0', 16, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('198.18.0.0', 15, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('198.51.100.0', 24, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('203.0.113.0', 24, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('224.0.0.0', 4, 'ipv4');
PRIVATE_IPV4_BLOCKLIST.addSubnet('240.0.0.0', 4, 'ipv4');

const PRIVATE_IPV6_BLOCKLIST = new net.BlockList();
// Non-public IPv6 CIDRs kept strictly separate from PRIVATE_IPV4_BLOCKLIST because Node's
// BlockList cross-matches IPv4 checks against ::/8 via ::ffff:0:0/96 mapping.
// Covers ::/96 (unspecified ::, loopback ::1, deprecated IPv4-compatible ::127.0.0.1),
// IPv4-translated ::ffff:0:0:0/96, NAT64, Teredo, BMW, ORCHID, doc, 6to4, ULA, link-local, site-local, multicast.
PRIVATE_IPV6_BLOCKLIST.addSubnet('::', 96, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('::ffff:0:0:0', 96, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('64:ff9b::', 96, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('64:ff9b:1::', 48, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('100::', 64, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('2001::', 32, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('2001:2::', 48, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('2001:10::', 28, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('2001:db8::', 32, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('2002::', 16, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('fc00::', 7, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('fe80::', 10, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('fec0::', 10, 'ipv6');
PRIVATE_IPV6_BLOCKLIST.addSubnet('ff00::', 8, 'ipv6');

const IPV4_MAPPED_V6_BLOCKLIST = new net.BlockList();
IPV4_MAPPED_V6_BLOCKLIST.addSubnet('::ffff:0:0', 96, 'ipv6');

function tryNormalizeNumericIpv4Literal(host) {
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host) || /^\d+\.\d+$/.test(host) || /^0[0-7]+\./.test(host)) {
    try {
      const parsed = new URL(`http://${host}`);
      if (net.isIPv4(parsed.hostname)) return parsed.hostname;
    } catch {
      return null;
    }
  }
  return null;
}

/** True for loopback, RFC1918, link-local, CGNAT, multicast, unspecified, transition IPv6, and internal addresses. */
export function isPrivateNetworkAddress(hostname) {
  let lower = String(hostname || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!lower) return true;
  // Strip IPv6 zone index (e.g., fe80::1%eth0) and any trailing DNS root dots (e.g., localhost.)
  const zoneIdx = lower.indexOf('%');
  if (zoneIdx !== -1) lower = lower.slice(0, zoneIdx);
  lower = lower.replace(/\.+$/, '');
  if (!lower) return true;

  if (BLOCKED_HOSTNAMES.has(lower)) return true;
  if (
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.localdomain') ||
    lower.endsWith('.arpa') ||
    lower.endsWith('.intranet') ||
    lower.endsWith('.corp') ||
    lower.endsWith('.home') ||
    lower.endsWith('.lan')
  ) {
    return true;
  }

  const normalizedNumericV4 = tryNormalizeNumericIpv4Literal(lower);
  if (normalizedNumericV4) {
    return PRIVATE_IPV4_BLOCKLIST.check(normalizedNumericV4, 'ipv4');
  }

  if (net.isIPv4(lower)) {
    return PRIVATE_IPV4_BLOCKLIST.check(lower, 'ipv4');
  }

  if (net.isIPv6(lower)) {
    if (PRIVATE_IPV6_BLOCKLIST.check(lower, 'ipv6')) return true;
    // Unwrap compressed or full-length IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or 0:0:0:0:0:ffff:7f00:1)
    if (IPV4_MAPPED_V6_BLOCKLIST.check(lower, 'ipv6')) {
      try {
        const canonical = new URL(`http://[${lower}]`).hostname.slice(1, -1);
        const mapped = canonical.startsWith('::ffff:') ? canonical.slice(7) : '';
        const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(mapped);
        if (hexMatch) {
          const hi = parseInt(hexMatch[1], 16);
          const lo = parseInt(hexMatch[2], 16);
          const dotted = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateNetworkAddress(dotted);
        }
        return isPrivateNetworkAddress(mapped);
      } catch {
        return true;
      }
    }
    return false;
  }

  // Reject malformed IPv4-like dotted quads (e.g., 999.0.0.1) as unsafe
  const badQuad = lower.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (badQuad) return true;

  return false;
}

/**
 * Self-hosted merchants legitimately deliver webhooks to a host on their own LAN or loopback,
 * so those are permitted only when explicitly opted in. Without the opt-in, private, loopback
 * and link-local targets (including the cloud metadata endpoint) are refused.
 */
export function privateWebhooksAllowed() {
  return process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS === 'true';
}

/**
 * Validates an operator-supplied outbound webhook URL.
 * Rejects non-HTTP(S) schemes, embedded credentials and — unless explicitly opted in —
 * loopback/private/link-local hosts, so the gateway cannot be pointed at cloud metadata
 * endpoints or its own internal admin/control-plane services (SSRF).
 * @param {string} value
 * @returns {{ valid: boolean, error?: string, url?: URL }}
 */
export function validateOutboundWebhookUrl(value) {
  const raw = typeof value === 'string' ? value.trim() : '';
  if (!raw) return { valid: false, error: 'Webhook URL is required.' };
  if (raw.length > 2048) return { valid: false, error: 'Webhook URL is too long.' };

  let url;
  try {
    url = new URL(raw);
  } catch {
    return { valid: false, error: 'Webhook URL must be a valid absolute URL.' };
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    return { valid: false, error: 'Webhook URL must use http:// or https://' };
  }
  if (url.username || url.password) {
    return { valid: false, error: 'Webhook URL must not embed credentials.' };
  }
  const hostname = (url.hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  if (!hostname) return { valid: false, error: 'Webhook URL must include a hostname.' };
  if (!privateWebhooksAllowed() && (BLOCKED_HOSTNAMES.has(hostname) || isPrivateNetworkAddress(hostname))) {
    return {
      valid: false,
      error: 'Webhook URL must not point to a loopback or private network address (set YOUPI_ALLOW_PRIVATE_WEBHOOKS=true for self-hosted LAN targets).'
    };
  }
  return { valid: true, url };
}

const STATE_WINDOW_MS = 10 * 60 * 1000;
const consumedStates = new Map();

function signStatePayload(payload) {
  return crypto.createHmac('sha256', getObserverToken()).update(`state:${payload}`).digest('hex');
}

/**
 * Creates a signed, expiring OAuth `state` value. Mint it only from an authenticated admin route:
 * the callback accepts nothing that was not minted there, which blocks login-CSRF account linking.
 */
export function createOAuthState() {
  const payload = `${crypto.randomBytes(16).toString('hex')}.${Date.now() + STATE_WINDOW_MS}`;
  return `${payload}.${signStatePayload(payload)}`;
}

/** Verifies signature and expiry, and accepts each state only once (per process). */
export function consumeOAuthState(state) {
  if (typeof state !== 'string') return false;
  const parts = state.split('.');
  if (parts.length !== 3) return false;
  const [nonce, expiresAt, mac] = parts;
  const expectedMac = signStatePayload(`${nonce}.${expiresAt}`);
  if (mac.length !== expectedMac.length || !crypto.timingSafeEqual(Buffer.from(mac, 'utf8'), Buffer.from(expectedMac, 'utf8'))) {
    return false;
  }
  const now = Date.now();
  if (!(Number(expiresAt) > now)) return false;
  for (const [key, exp] of consumedStates) if (exp <= now) consumedStates.delete(key);
  if (consumedStates.has(nonce)) return false;
  consumedStates.set(nonce, Number(expiresAt));
  return true;
}

/**
 * Resolves dedicated status-token HMAC signing key, falling back cleanly to a domain-separated
 * derivation from JWT_SECRET when STATUS_TOKEN_KEY is unset.
 */
export function getStatusTokenKey() {
  const explicit = String(process.env.STATUS_TOKEN_KEY || '').trim();
  if (explicit) return explicit;
  return crypto
    .createHmac('sha256', getJwtSecret())
    .update('youpi:domain:order_status_token_v1')
    .digest('hex');
}

/**
 * Resolves optional rotated previous status token keys (`STATUS_TOKEN_KEY_PREVIOUS`, comma/space separated)
 * so rotating STATUS_TOKEN_KEY or JWT_SECRET preserves verification of in-flight order status tokens.
 */
export function getPreviousStatusTokenKeys(rawOverride = undefined) {
  const raw =
    rawOverride !== undefined
      ? String(rawOverride || '')
      : String(process.env.STATUS_TOKEN_KEY_PREVIOUS || '');
  if (!raw.trim()) return [];
  const isProd = String(process.env.NODE_ENV || '').toLowerCase() === 'production';
  const keys = [];
  for (const token of raw.split(/[\s,]+/).filter(Boolean)) {
    if (isProd) {
      const weak = getWeakSecretReason(token, { minLength: 32 });
      if (weak) {
        throw new Error(`Invalid STATUS_TOKEN_KEY_PREVIOUS entry: ${weak}`);
      }
    }
    if (!keys.includes(token)) keys.push(token);
  }
  return keys;
}

function signStatusTokenPayload(encodedPayload, signingKey = getStatusTokenKey()) {
  return crypto
    .createHmac('sha256', signingKey)
    .update(`sttok:v1:${encodedPayload}`)
    .digest('hex');
}

/**
 * Mints a short-lived order-scoped (and optionally student-bound) HMAC-SHA256 status capability token.
 * Prevents anonymous third parties from polling or enumerating payment statuses using orderId alone.
 */
export function issueOrderStatusToken({
  paymentOrderId,
  merchantId = '',
  studentId = null,
  ttlSeconds = 3600,
  nowMs = Date.now()
}) {
  if (!paymentOrderId || typeof paymentOrderId !== 'string') {
    throw new Error('paymentOrderId is required to issue a status token');
  }
  const safeTtlSecs = Math.max(30, Math.min(86400, Number(ttlSeconds || 3600)));
  const payloadObj = {
    v: 1,
    ord: String(paymentOrderId),
    merch: merchantId ? String(merchantId) : '',
    stu: studentId ? String(studentId) : null,
    iat: Math.floor(nowMs / 1000),
    exp: Math.floor(nowMs / 1000) + safeTtlSecs
  };
  const encoded = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const mac = signStatusTokenPayload(encoded);
  return `sttok_${encoded}.${mac}`;
}

export function redactStatusToken(token) {
  if (!token || typeof token !== 'string') return '';
  if (token.length <= 12) return 'sttok_***';
  return `sttok_***${token.slice(-4)}`;
}

/**
 * Verifies an order status capability token in constant time and checks expiration, orderId binding,
 * merchantId binding, and required studentId binding whenever the token carries a `stu` claim.
 */
export function verifyOrderStatusToken(
  token,
  expectedPaymentOrderId,
  { expectedStudentId = null, expectedMerchantId = null, nowMs = Date.now() } = {}
) {
  if (!token || typeof token !== 'string' || !token.startsWith('sttok_')) {
    return { valid: false, statusCode: 401, reason: 'INVALID_STATUS_TOKEN' };
  }
  const rest = token.slice('sttok_'.length);
  const dot = rest.indexOf('.');
  if (dot <= 0) {
    return { valid: false, statusCode: 401, reason: 'INVALID_STATUS_TOKEN' };
  }
  const encoded = rest.slice(0, dot);
  const presentedMac = rest.slice(dot + 1);
  if (!presentedMac) {
    return { valid: false, statusCode: 401, reason: 'INVALID_STATUS_TOKEN' };
  }
  const candidateKeys = [getStatusTokenKey(), ...getPreviousStatusTokenKeys()];
  const macValid = candidateKeys.some((candidateKey) =>
    safeEqual(presentedMac, signStatusTokenPayload(encoded, candidateKey))
  );
  if (!macValid) {
    return { valid: false, statusCode: 401, reason: 'INVALID_STATUS_TOKEN' };
  }

  let claims;
  try {
    claims = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    return { valid: false, statusCode: 401, reason: 'INVALID_STATUS_TOKEN' };
  }

  if (!claims || claims.v !== 1 || typeof claims.ord !== 'string' || !claims.ord) {
    return { valid: false, statusCode: 401, reason: 'INVALID_STATUS_TOKEN' };
  }
  const nowSecs = Math.floor(nowMs / 1000);
  if (!Number.isFinite(Number(claims.exp)) || !(Number(claims.exp) > nowSecs)) {
    return { valid: false, statusCode: 401, reason: 'STATUS_TOKEN_EXPIRED' };
  }
  if (expectedPaymentOrderId && claims.ord !== String(expectedPaymentOrderId)) {
    return { valid: false, statusCode: 403, reason: 'STATUS_TOKEN_ORDER_MISMATCH' };
  }
  if (expectedMerchantId && claims.merch && String(claims.merch) !== String(expectedMerchantId)) {
    return { valid: false, statusCode: 403, reason: 'STATUS_TOKEN_MERCHANT_MISMATCH' };
  }

  const boundStudentId = typeof claims.stu === 'string' && claims.stu.trim() ? claims.stu.trim() : null;
  if (boundStudentId) {
    const cleanExpectedStudent =
      typeof expectedStudentId === 'string'
        ? expectedStudentId.trim()
        : expectedStudentId != null
          ? String(expectedStudentId).trim()
          : '';
    if (!cleanExpectedStudent || !/^[\w.:-]{1,128}$/.test(cleanExpectedStudent)) {
      return { valid: false, statusCode: 403, reason: 'STATUS_TOKEN_STUDENT_ID_REQUIRED' };
    }
    if (!safeEqual(boundStudentId, cleanExpectedStudent)) {
      return { valid: false, statusCode: 403, reason: 'STATUS_TOKEN_STUDENT_MISMATCH' };
    }
  } else if (expectedStudentId && String(expectedStudentId).trim()) {
    return { valid: false, statusCode: 403, reason: 'STATUS_TOKEN_STUDENT_MISMATCH' };
  }

  return {
    valid: true,
    paymentOrderId: claims.ord,
    merchantId: claims.merch || null,
    studentId: boundStudentId,
    expiresAtMs: Number(claims.exp) * 1000
  };
}
