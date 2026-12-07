import { DomainError } from '@youpi/db/pg';

const DEFAULT_CASHFREE_SANDBOX_URL = 'https://sandbox.cashfree.com/pg';
const DEFAULT_CASHFREE_PROD_URL = 'https://api.cashfree.com/pg';

export class PaymentProviderRegistry {
  constructor({ fetchImpl = null, env = process.env } = {}) {
    this.fetchImpl = fetchImpl || globalThis.fetch;
    this.env = env || process.env;
  }

  /**
   * Resolves Cashfree PG credentials & environment configuration for a receiving account.
   * Per-account encrypted credentials take precedence; central platform env vars act as fallback
   * when StayKosh operates as platform Cashfree account with Easy Split vendor routing.
   */
  resolveCashfreeConfig(account, accountCredentials = null) {
    const environment = String(account?.providerEnvironment || this.env.CASHFREE_ENVIRONMENT || 'SANDBOX')
      .trim()
      .toUpperCase() === 'LIVE'
      ? 'LIVE'
      : 'SANDBOX';

    const overrideBaseUrl = String(this.env.CASHFREE_API_BASE_URL || '').trim().replace(/\/+$/, '');
    const baseUrl = overrideBaseUrl || (environment === 'LIVE' ? DEFAULT_CASHFREE_PROD_URL : DEFAULT_CASHFREE_SANDBOX_URL);

    const clientId = String(
      accountCredentials?.clientId ||
        this.env.CASHFREE_CLIENT_ID ||
        ''
    ).trim();
    const clientSecret = String(
      accountCredentials?.clientSecret ||
        this.env.CASHFREE_CLIENT_SECRET ||
        ''
    ).trim();
    const webhookSecret = String(
      accountCredentials?.webhookSecret ||
        this.env.CASHFREE_WEBHOOK_SECRET ||
        clientSecret ||
        ''
    ).trim();

    if (!clientId || !clientSecret) {
      throw new DomainError(
        'Cashfree PG credentials are not configured for this receiving account (missing clientId/clientSecret)',
        'PROVIDER_CREDENTIALS_MISSING',
        400
      );
    }

    const config = account?.providerConfig && typeof account.providerConfig === 'object'
      ? account.providerConfig
      : {};

    return {
      provider: 'CASHFREE_PG',
      environment,
      baseUrl,
      apiVersion: String(this.env.CASHFREE_API_VERSION || '2025-01-01').trim(),
      clientId,
      clientSecret,
      webhookSecret,
      providerConfig: config
    };
  }
}
