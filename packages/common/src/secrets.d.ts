export const LEGACY_DEFAULT_WEBHOOK_SECRET: string;
export function clearSecretCacheForTests(): void;
export function getWeakSecretReason(value: unknown, options?: { minLength?: number }): string | null;
export function validateEncryptionMasterKeyFormat(hexKey: unknown): {
  valid: boolean;
  reason?: string;
  normalized?: string;
};
export function resolveSecret(name: string, envVar?: string): string;
export function getJwtSecret(): string;
export function validateProductionSecrets(options?: {
  env?: Record<string, string | undefined>;
  requireJwt?: boolean;
  requireEncryptionKey?: boolean;
  requireServiceTokens?: boolean;
}): { valid: true };
export function getAdminToken(): string;
export function getObserverToken(): string;
export function getCoinStoreWebhookSecret(): string;
export function getInternalServiceToken(): string;
export function getDeviceCredentialKey(): string;
export function getBlindIndexKey(): string;
export function getEncryptionMasterKey(): string;
export function getPreviousEncryptionMasterKeys(rawOverride?: string): string[];
export function isEncryptedValue(value: unknown): boolean;
export function encryptAtRest(plaintext: string | null | undefined): string | null | undefined;
export function decryptAtRest(
  stored: string | null | undefined,
  options?: { masterKey?: string; previousMasterKeys?: string[] }
): string | null | undefined;
export function reencryptWithPrimaryKey(
  stored: string | null | undefined,
  options?: { masterKey?: string; previousMasterKeys?: string[] }
): { value: string | null | undefined; rotated: boolean; decrypted: boolean };
export function blindIndex(value: unknown, namespace?: string): string | null;
export function blindIndexMatches(value: unknown, storedIndex: unknown, namespace?: string): boolean;
export function isInternalServiceRequest(req: unknown): boolean;
export function issueDeviceCredential(deviceId: string): string;
export function verifyDeviceCredential(deviceId: string, token: string): boolean;
export function createDeviceChallenge(deviceId: string): string;
export function consumeDeviceChallenge(challenge: string, deviceId: string): boolean;
export function isPrivateNetworkAddress(hostname: unknown): boolean;
export function privateWebhooksAllowed(): boolean;
export function validateOutboundWebhookUrl(value: unknown): { valid: boolean; error?: string; url?: URL };
export function getStatusTokenKey(): string;
export function getPreviousStatusTokenKeys(rawOverride?: string): string[];
export function redactStatusToken(token: unknown): string;
export function issueOrderStatusToken(params: {
  paymentOrderId: string;
  merchantId?: string;
  studentId?: string | null;
  ttlSeconds?: number;
  nowMs?: number;
}): string;
export function verifyOrderStatusToken(
  token: unknown,
  expectedPaymentOrderId?: string,
  options?: { expectedStudentId?: string | null; expectedMerchantId?: string | null; nowMs?: number }
): {
  valid: boolean;
  statusCode?: number;
  reason?: string;
  paymentOrderId?: string;
  merchantId?: string | null;
  studentId?: string | null;
  expiresAtMs?: number;
};
export function createOAuthState(): string;
export function consumeOAuthState(state: unknown): boolean;
export function safeEqual(a: string, b: string): boolean;
export function hasBearer(req: unknown, ...tokens: string[]): boolean;
