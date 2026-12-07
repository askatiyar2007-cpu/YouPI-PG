# YouPI-PG V2 Integration Contract & Architecture Guide (StayKosh Reference)

**API Version:** `v2` (`2.0` webhook schema)  
**Target Backends:** `apps/payment-api` (`createPgPaymentApp`) + `apps/checkout-portal` (`CheckoutServer`)  
**Storage & Coordination:** PostgreSQL 17 (primary ledger, locks, idempotency, outbox) + Redis REST / Upstash (distributed per-merchant & route-group rate limiting)

> **Security Reminder:** Every example in this document uses synthetic identifiers and placeholder tokens. Never commit or embed real `ADMIN_API_TOKEN`, `OBSERVER_API_TOKEN`, `INTERNAL_SERVICE_TOKEN`, `CRON_SECRET`, `ENCRYPTION_MASTER_KEY`, `yp_live_...` merchant keys, `whsec_...` webhook secrets, or database URLs in client code or repositories.

---

## 1. Deployment Topology & Service Roles

YouPI-PG V2 is deployed as stateless HTTP processes over PostgreSQL 17 with an optional hosted UI proxy:

1. **YouPI Payment Core API (`apps/payment-api` — `createPgPaymentApp`)**
   - Owns all V2 REST endpoints (`/api/v2/*`), transaction locking (`FOR UPDATE`, `FOR UPDATE SKIP LOCKED`), DB idempotency (`idempotency_records`), receiving-account resolution, UPI attempt/QR generation, reconciliation, and transactional outbox queueing (`trg_payment_orders_outbox` -> `background_jobs`).
   - Health & readiness:
     - `GET /api/v2/health/live` — process liveness probe (zero DB dependency).
     - `GET /api/v2/health/ready` — DB pool capacity + PostgreSQL `ping()`.
     - `GET /api/v2/health` / `GET /health` — PostgreSQL connectivity + outbox worker metadata (no secrets).
     - `GET /api/v2/ops/metrics` — admin/internal metrics (pool stats, rate limiter counters, outbox stats).
2. **YouPI Hosted Checkout Portal (`apps/checkout-portal` — `CheckoutServer`)** *(optional for web redirect / WebView UI)*
   - Renders `GET /checkout/:paymentOrderId` and `GET /checkout/:paymentOrderId/qr.svg` by calling Payment API `GET /api/v2/checkout/:id/state` server-to-server with `X-Internal-Render: true` + `X-Internal-Token` (`INTERNAL_SERVICE_TOKEN`).
   - Proxies browser `/api/*` requests directly to `PAYMENT_API_URL` (`BASE_PAYMENT_API_URL`), stripping internal-only headers (`x-internal-render`, `x-internal-token`) while forwarding `Cookie` (`ypg_checkout` `HttpOnly` cookie) or `X-Status-Token`.
3. **Outbox Webhook & Timeout Worker (`DurableOutboxWorker`)**
   - **Recommended Production Mode (Always-On Worker / Render / Container):** Set `OUTBOX_WORKER_ENABLED=true` on a persistent Node service (or dedicated worker process). `DurableOutboxWorker.startLoop()` runs every `OUTBOX_POLL_INTERVAL_MS` (`2000ms` default), claiming due jobs with `FOR UPDATE SKIP LOCKED`, reclaiming crashed worker leases (`locked_until <= NOW()`), sweeping timed-out orders (`INITIATED`/`PENDING` -> `EXPIRED`; `PROCESSING` -> `PENDING_VERIFICATION`), and dispatching signed webhooks.
   - **Serverless Fallback Mode (Vercel Cron):** When `VERCEL=1` or persistent loops are disabled, trigger `POST /api/v2/jobs/drain` on a schedule authenticated with `Authorization: Bearer <CRON_SECRET>` or `<ADMIN_API_TOKEN>`. Each call executes one full `outboxWorker.runOnce({ sweepTimeouts: true })` tick idempotently.

---

## 2. Authentication Schemes & Secret Separation

| Caller / Actor | Header Scheme | Scope & Isolation Rules |
|---|---|---|
| **Platform Admin / StayKosh Provisioning Job** | `Authorization: Bearer <ADMIN_API_TOKEN>` | Provision/suspend merchants, rotate webhook secrets, issue/rotate/revoke API keys, reconcile/fail uncertain orders, import bank CSVs, drain/inspect jobs. **Never sent from browsers or mobile apps.** |
| **Bank Observer Agent (SMS/Gmail App)** | `Authorization: Bearer <OBSERVER_API_TOKEN>` (or Admin token) | `POST /api/v2/observers/events`. Observer tokens can **only** produce observation/hold signals (`OBSERVED_SUCCESS`, `MANUAL_REVIEW`), **never** `RECONCILED` or `REFUNDED`. |
| **Scheduler / Vercel Cron** | `Authorization: Bearer <CRON_SECRET>` (or Admin token) | `POST /api/v2/jobs/drain` only. |
| **StayKosh Backend (Server-to-Server)** | `X-Merchant-Key: yp_live_<keyId>.<secret>` or `Authorization: Bearer yp_live_<keyId>.<secret>` (+ optional `X-Merchant-Id`) | Scoped strictly to `auth.merchantId` in `merchant_credentials` (SHA-256 verified, active credential & active merchant required). Mismatched `X-Merchant-Id` or cross-tenant IDs return `403 MERCHANT_TENANT_MISMATCH` / `404`. Webhook secrets (`whsec_...`) are **never** accepted as API keys. |
| **End-User Status Polling (Web / Mobile App)** | `X-Status-Token: sttok_...` or `Authorization: Bearer sttok_...` (+ optional `X-Student-Id` when bound to `customer.studentId`) | Read-only minimal status projection on `GET /api/v2/payments/orders/:id/status` or `GET /api/v2/checkout/:id/*`. URL query parameters (`?statusToken=`, `?status_token=`, `?token=`) are **strictly rejected (`400 STATUS_TOKEN_IN_URL_FORBIDDEN`)**. |
| **Hosted Checkout Browser Session** | `HttpOnly` cookie `ypg_checkout=sttok_...` (minted during internal SSR) | Used automatically via `credentials: 'same-origin'` on `/api/v2/checkout/:id/*` (`state`, `customer-submitted`, `retry`, `cancel`). Invisible to JS (`HttpOnly`). |
| **Checkout Portal SSR** | `X-Internal-Render: true` + `X-Internal-Token: <INTERNAL_SERVICE_TOKEN>` from loopback (or remote opt-in `YOUPI_ALLOW_REMOTE_INTERNAL_RENDER=true`) | Internal render proxy to fetch redacted `/api/v2/checkout/:id/state`. |

---

## 3. Merchant Provisioning, Multi-Account Setup & Credential Lifecycle

All `/api/v2/admin/merchants*` endpoints require `ADMIN_API_TOKEN` bearer auth.  
Merchant credentials and encrypted webhook secrets are **shown once** on creation/rotation and are **never** returned again on list/get endpoints (`webhookSecret`, `webhook_secret_encrypted`, and `keyHash` / `key_hash` are never exposed).

### 3.1 Admin Endpoints (`/api/v2/admin/merchants*`)

| Method & Path | Purpose | Key Request Fields / Rules |
|---|---|---|
| `POST /api/v2/admin/merchants` | Atomically create a merchant, optional primary receiving account, and initial API credential (`issueApiKey !== false`) | `{ name, email?, webhookUrl?, webhookSecret?, defaultExpirySeconds?(30..3600), receivingAccount?: { label, vpa, payeeName, providerName?, bankAccountLast4?, isPrimary? }, initialCredential?: { environment: 'LIVE'|'TEST', scopes?, expiresAt? } }` -> `201` `{ merchant, webhookSecret, receivingAccount?, credential? }` |
| `GET /api/v2/admin/merchants` | List merchants (`?status=ACTIVE|SUSPENDED|DISABLED&limit=50&offset=0`) | Returns sanitized `merchants[]` with `hasWebhookSecret: boolean` |
| `GET /api/v2/admin/merchants/:id` | Get merchant summary | `200 { merchant }` or `404 MERCHANT_NOT_FOUND` |
| `PATCH /api/v2/admin/merchants/:id` | Update `name`, `email`, `webhookUrl`, `defaultExpirySeconds`, `status`, `feeMode`, `metadata` | `webhookUrl` validated via SSRF policy (`https:` in production, public host) |
| `POST /api/v2/admin/merchants/:id/suspend` | Set `status = 'SUSPENDED'` | Immediately blocks `authenticateApiKey()` for that merchant without deleting history |
| `POST /api/v2/admin/merchants/:id/reactivate` | Set `status = 'ACTIVE'` | Restores API key auth for active credentials |
| `POST /api/v2/admin/merchants/:id/webhook-secret/rotate` | Generate (or set strong `>=24` char) new encrypted webhook secret | Returns `{ merchant, webhookSecret }` **once** |
| `GET /api/v2/admin/merchants/:id/credentials` | List credentials (`?includeRevoked=true|false`) | Omits `keyHash`; includes `credentialId`, `keyId`, `environment`, `scopes`, `status`, `expiresAt`, `lastUsedAt` |
| `POST /api/v2/admin/merchants/:id/credentials` | Issue an additional credential | `{ environment: 'LIVE'|'TEST', scopes?, expiresAt? }` -> `201` with one-time `apiKey` |
| `POST /api/v2/admin/merchants/:id/credentials/:credentialId/rotate` | Atomically issue replacement credential + revoke prior (unless `revokePrevious: false`) | `201` with `{ ...issued, rotatedFromCredentialId, previousRevoked }` |
| `POST /api/v2/admin/merchants/:id/credentials/:credentialId/revoke` (or `DELETE .../credentials/:credentialId`) | Immediately revoke API key (`status = 'REVOKED'`) | Scoped to `:id`; revoked keys fail `401` immediately |
| `GET /api/v2/admin/merchants/:id/receiving-accounts` | List merchant VPAs (`?activeOnly=true|false`) | Ordered `isPrimary DESC, createdAt ASC` |
| `POST /api/v2/admin/merchants/:id/receiving-accounts` | Create UPI receiving account | Validates `isValidVpa(vpa)`; duplicate VPA for same merchant returns `409 DUPLICATE_RECEIVING_ACCOUNT_VPA` |
| `GET /api/v2/admin/merchants/:id/receiving-accounts/:accountId` | Fetch receiving account (`404` if different merchant) | Historical accounts remain readable |
| `PATCH /api/v2/admin/merchants/:id/receiving-accounts/:accountId` | Update `label`, `payeeName`, `vpa`, `providerName`, `bankAccountLast4`, `isActive`, `isPrimary`, `concurrencyMode` | Setting `isActive: false` clears `isPrimary`; never deletes DB rows referenced by orders/attempts |
| `POST /api/v2/admin/merchants/:id/receiving-accounts/:accountId/activate` | Set `isActive: true` | `200 { receivingAccount }` |
| `POST /api/v2/admin/merchants/:id/receiving-accounts/:accountId/deactivate` | Set `isActive: false, isPrimary: false` | Future orders specifying this ID fail cleanly; historical orders/reconciliation stay intact |
| `POST /api/v2/admin/merchants/:id/receiving-accounts/:accountId/set-primary` | Atomically promote to primary active VPA (`{ activate?: boolean }`) | Demotes prior primary in same transaction; inactive account cannot be primary unless `activate: true` (`400`) |

### 3.2 Merchant Self-Service Endpoints (`X-Merchant-Key`)

Strictly isolated to `auth.merchantId`:
- `GET /api/v2/merchant/me` — returns sanitized `merchant` + active `credential` metadata (`credentialId`, `keyId`, `environment`, `scopes`).
- `GET /api/v2/merchant/receiving-accounts` — lists own accounts (`?activeOnly=true|false`).
- `GET /api/v2/merchant/receiving-accounts/:accountId` — `404` if ID belongs to another merchant.
- `POST /api/v2/merchant/receiving-accounts` — creates own receiving account (requires write scope; cross-tenant `merchantId` rejected `403`).
- `PATCH /api/v2/merchant/receiving-accounts/:accountId` — updates own receiving account.
- `POST /api/v2/merchant/receiving-accounts/:accountId/{activate|deactivate|set-primary}` — toggles own receiving account status.

---

## 4. Multi-Hostel / Multi-Account Routing

A single StayKosh hostel or multiple hostels can share one merchant with multiple `receiving_accounts`, or use separate merchants:
- **Explicit account selection:** Pass `receivingAccountId: "ra_..."` to `POST /api/v2/payments/orders`. YouPI-PG verifies `id = receivingAccountId AND merchant_id = auth.merchantId AND is_active = TRUE`. Cross-tenant or inactive accounts return `400 NO_RECEIVING_ACCOUNT`.
- **Default primary routing:** Omit `receivingAccountId`. YouPI-PG resolves the active primary account (`ORDER BY is_primary DESC, created_at ASC LIMIT 1`).
- **Retiring an old VPA:** Call `deactivate` or `set-primary` on the replacement account. Existing `payment_orders` and `payment_attempts` retain their original `receiving_account_id` foreign key cleanly for audit and late reconciliation.

---

## 5. Monetary Representation Rules

- Every internal amount and bank matching check uses exact 64-bit integer **paise** (`amount_paise BIGINT > 0` parsed with `BigInt`).
- `POST /api/v2/payments/orders` accepts **either**:
  - `amount`: decimal string or number in rupees (e.g. `"15000.00"`), converted cleanly to paise, **OR**
  - `amountPaise`: positive integer string or number (e.g. `"1500000"`).
- Responses return **both** `amount` (fixed 2-decimal string `"15000.00"`) and `amountPaise` (string `"1500000"`) to avoid floating-point rounding drift across JSON parsers.
- Currency is strictly `INR`. Bank/observer amounts must match `order.amountPaise` down to the exact single paise; any mismatch escalates to `MANUAL_REVIEW` instead of crediting or settling.

---

## 6. Idempotency & Order Correlation (`StayKosh` <-> `YouPI-PG`)

### Request Correlation Rules
- StayKosh generates a unique merchant-scoped `merchantOrderId` (e.g. `SK_INV_2026_00042`) **before** calling YouPI-PG, and persists `merchantOrderId` locally first.
- Every `POST /api/v2/payments/orders` and `POST /api/v2/payments/orders/:id/retry` request should send an `Idempotency-Key` header (recommended: stable per checkout initiation attempt, e.g. `sk_create_<invoiceId>_<attempt>`).

### Outcomes
- **First execution:** Returns `201 Created` with `idempotentReplay: false`.
- **Safe retry (same key + identical canonical payload hash):** Returns cached status/body with `idempotentReplay: true` and a fresh `statusToken` (plus current `checkoutUrl` when enabled).
- **Payload mismatch on same key:** Returns `422 IDEMPOTENCY_CONFLICT`.
- **Concurrent duplicate in-flight lock:** Returns `409 IDEMPOTENCY_IN_PROGRESS`.
- **Duplicate `merchantOrderId` without matching idempotency key:** Returns `409 DUPLICATE_MERCHANT_ORDER_ID`.
- **Lost HTTP create response recovery:** Call `GET /api/v2/payments/orders/by-merchant-order/:merchantOrderId/status` with `X-Merchant-Key`. YouPI-PG returns the full merchant order view including a fresh `statusToken`.

---

## 7. Full V2 Endpoint Reference

### 7.1 Order Creation & Status

#### `POST /api/v2/payments/orders`
- **Auth:** `X-Merchant-Key` / `Bearer yp_...`
- **Headers:** `Idempotency-Key` *(recommended)*, `X-Client-Channel: WEB | MOBILE | API`
- **Request Body:**
```json
{
  "merchantOrderId": "SK_INV_2026_001",
  "amount": "15000.00",
  "currency": "INR",
  "clientChannel": "WEB",
  "receivingAccountId": "ra_optional_account_id",
  "expiresInSeconds": 300,
  "returnUrl": "https://staykosh.example/payments/return",
  "callbackUrl": "https://staykosh.example/api/webhooks/youpi",
  "customer": {
    "studentId": "stu_101",
    "hostelId": "hostel_alpha",
    "email": "student@example.test",
    "phoneNumber": "9000000000"
  },
  "metadata": {
    "invoiceType": "HOSTEL_FEE",
    "allocationId": "alloc_101"
  }
}
```
- **Response (`201 Created`):**
```json
{
  "paymentOrderId": "ord_9b3c...",
  "merchantId": "merch_a1b2...",
  "merchantOrderId": "SK_INV_2026_001",
  "status": "PENDING",
  "settlementState": "NOT_RECONCILED",
  "reservationHeld": false,
  "isUncertain": false,
  "awaitingReconciliation": false,
  "canRetry": true,
  "canCancel": true,
  "amount": "15000.00",
  "amountPaise": "1500000",
  "currency": "INR",
  "clientChannel": "WEB",
  "attemptId": "att_7e1f...",
  "upiUri": "upi://pay?pa=hostel@icici&pn=StayKosh%20Hostel&am=15000.00&tr=YP_MERCHA_8A1B2C3D4E5F",
  "payeeName": "StayKosh Hostel",
  "checkoutUrl": "https://checkout.youpi.example/checkout/ord_9b3c...",
  "idempotentReplay": false,
  "activeAttempt": {
    "attemptId": "att_7e1f...",
    "attemptNumber": 1,
    "status": "PENDING",
    "upiTrRef": "YP_MERCHA_8A1B2C3D4E5F",
    "payeeVpa": "hostel@icici",
    "upiUri": "upi://pay?pa=...",
    "utr": null,
    "failureReason": null,
    "expiresAt": "2026-12-05T18:35:00.000Z",
    "createdAt": "2026-12-05T18:30:00.000Z"
  },
  "attemptsCount": 1,
  "attemptHistory": [ "..." ],
  "reconciledAt": null,
  "expiresAt": "2026-12-05T18:35:00.000Z",
  "createdAt": "2026-12-05T18:30:00.000Z",
  "updatedAt": "2026-12-05T18:30:00.000Z",
  "metadata": { "invoiceType": "HOSTEL_FEE", "allocationId": "alloc_101", "hostelId": "hostel_alpha" },
  "statusToken": "sttok_..."
}
```
> Note: `checkoutUrl` is populated when hosted checkout is enabled (`CHECKOUT_PUBLIC_URL`, `PUBLIC_APP_URL`, `CHECKOUT_PORTAL_URL`, `BASE_CHECKOUT_URL`, `CHECKOUT_BASE_URL`, or `HOSTED_CHECKOUT_ENABLED=true`), and `null` otherwise. `checkoutUrl` **never** includes `statusToken`.

#### `GET /api/v2/payments/orders/:id/status`
- **With `X-Merchant-Key` or `ADMIN_API_TOKEN`:** returns full merchant DTO (`paymentOrderId`, `merchantOrderId`, `status`, `settlementState`, `reservationHeld`, `isUncertain`, `awaitingReconciliation`, `attemptId`, `upiUri`, `checkoutUrl`, `activeAttempt`, `attemptHistory`, `reconciledAt`, `metadata`).
- **With `X-Status-Token` (+ `X-Student-Id` when student-bound):** returns redacted minimal client status projection (`paymentOrderId`, `merchantOrderId`, `status`, `settlementState`, `reservationHeld`, `isUncertain`, `awaitingReconciliation`, `canRetry`, `canCancel`, `amount`, `amountPaise`, `currency`, `clientChannel`, `attemptId`, `checkoutUrl`, `expiresAt`, `updatedAt`) omitting `attemptHistory`, customer metadata, UTRs, and `statusToken`.

#### `GET /api/v2/payments/orders/by-merchant-order/:merchantOrderId/status`
- **Auth:** `X-Merchant-Key` only.
- **Response (`200 OK`):** full merchant view + fresh `statusToken`.

### 7.2 Payment Actions

| Endpoint | Allowed Auth | Behavior & Invariants |
|---|---|---|
| `POST /api/v2/payments/orders/:id/customer-submitted` | `X-Merchant-Key` | Student clicked "I have paid". Moves `PENDING` -> `PROCESSING`, sets `reservationHeld = true`, optional `utr`/`payerVpa` validated & unique-checked (`409 DUPLICATE_UTR`). **Never** marks paid/reconciled. |
| `POST /api/v2/payments/orders/:id/retry` | `X-Merchant-Key` | Creates Attempt #N+1 (`PENDING`) with fresh `upiTrRef`, `upiUri`, `expiresAt` when `status` is `PENDING`/`FAILED`/`CANCELLED` and no blocking attempt exists. **Blocked (`409`)** in `PROCESSING`, `OBSERVED_SUCCESS`, `PENDING_VERIFICATION`, `MANUAL_REVIEW`, `RECONCILED`, or `EXPIRED`. |
| `POST /api/v2/payments/orders/:id/cancel` | `X-Merchant-Key` or `ADMIN_API_TOKEN` | Cancels `INITIATED` or `PENDING` -> `CANCELLED` (`reservationHeld = false`). `MANUAL_REVIEW` cancellation requires `ADMIN_API_TOKEN` + concrete `evidence` + audit `notes`. |
| `POST /api/v2/payments/orders/:id/fail` | `X-Merchant-Key` (open/non-uncertain) or `ADMIN_API_TOKEN` (required for `PROCESSING` / `PENDING_VERIFICATION` / `MANUAL_REVIEW`) | Merchant cannot force-fail uncertain hold states; Admin requires non-empty `notes` (>= 8 chars) and non-empty structured `evidence`. |
| `POST /api/v2/payments/orders/:id/reconcile` | `ADMIN_API_TOKEN` (`RECONCILER` / `ADMIN` only) | Authoritative settlement with bank statement `utr` (unless explicit `manualOverride: true` with structured `evidence` + audit `notes`). Conflicting different UTR returns `409 RECONCILIATION_UTR_CONFLICT`. |
| `POST /api/v2/payments/orders/:id/refund` | `ADMIN_API_TOKEN` | Starts refund from `RECONCILED`, `OBSERVED_SUCCESS`, or `MANUAL_REVIEW` -> `REFUND_PENDING` (`reservationHeld = true`). |
| `POST /api/v2/payments/orders/:id/refund-complete` | `ADMIN_API_TOKEN` | Settles `REFUND_PENDING` -> `REFUNDED` (`reservationHeld = false`) with unique `refundUtr` per receiving account (`409 DUPLICATE_UTR` on reuse). |

### 7.3 Hosted Checkout Bridge Routes (`/api/v2/checkout/:id/*`)

Mounted inside PostgreSQL `payment-api` and proxied transparently under `/api/*` by `checkout-portal`:
- `GET /api/v2/checkout/:id/state`
- `POST /api/v2/checkout/:id/customer-submitted`
- `POST /api/v2/checkout/:id/retry`
- `POST /api/v2/checkout/:id/cancel`

**Strict Authorization:** Requires `X-Internal-Render` + `X-Internal-Token` (portal SSR), `ypg_checkout` `HttpOnly` cookie, `X-Status-Token`, `X-Merchant-Key` (matching merchant), or `ADMIN_API_TOKEN`. URL token query parameters are rejected (`400 STATUS_TOKEN_IN_URL_FORBIDDEN`).  
**Strict Redaction:** Returns client-safe UI projection only (`gatewayApiVersion: 'v2'`, `merchantName`, `amount`, `status`, `settlementState`, `reservationHeld`, `isUncertain`, `awaitingReconciliation`, `upiUri` *only* while `INITIATED`/`PENDING` and unexpired, `qrSvgUrl`, `canRetry`, `canCancel`, `canClickPaymentDone`, `expiresAt`, `timeRemainingSeconds`, curated `branding`). Never exposes `metadata`, customer PII, UTRs, `statusToken`, credentials, webhook secrets, or internal DB columns (`version`, `reconciledBy`).

### 7.4 Observers, Bank Statements & Background Jobs

- `POST /api/v2/observers/events` (`OBSERVER_API_TOKEN` or `ADMIN_API_TOKEN`): Ingests real-time bank alert observations (`source` must be one of `'GMAIL'`, `'GOOGLE_MESSAGES'`, `'SMS_GATEWAY'`, `'BANK_STATEMENT'`, `'MANUAL_COUNTER'`, `'WEBHOOK_CALLBACK'`). Intact unique `tr` -> `OBSERVED_SUCCESS` (or `MANUAL_REVIEW` on amount mismatch / double-attempt / late arrival after `EXPIRED`). Stripped/missing `tr` with candidate orders -> routes to `MANUAL_REVIEW` and never falsely settles `OBSERVED_SUCCESS`.
- `POST /api/v2/admin/statements/import` (`ADMIN_API_TOKEN`): Atomic CSV batch import (`csvText`, `receivingAccountId`), deduplicates file hashes (`409`), protects formula injection (`=`, `+`, `-`, `@`), matches UTR / `tr` + exact `amountPaise`, promotes eligible orders (including `OBSERVED_SUCCESS`, `MANUAL_REVIEW`, and `EXPIRED`) to `RECONCILED`.
- `POST /api/v2/jobs/drain` (`CRON_SECRET` or `ADMIN_API_TOKEN`): Runs one expiry sweep + outbox webhook drain cycle.
- `GET /api/v2/jobs` (`ADMIN_API_TOKEN`): Lists background jobs (`?status=&merchantId=&paymentOrderId=`).

---

## 8. Web & Mobile Checkout Flows

### Web Checkout (StayKosh Website -> YouPI Hosted Checkout or Inline Modal)
1. StayKosh Backend creates order via `POST /api/v2/payments/orders` with `clientChannel: "WEB"` and `returnUrl`.
2. StayKosh redirects browser (or opens iframe) to `checkoutUrl` (`/checkout/ord_...`), passing **zero secrets in URL**.
3. `CheckoutServer` renders checkout UI and sets `HttpOnly` `ypg_checkout` cookie. Student scans QR (`/checkout/ord_.../qr.svg`) or clicks UPI app intent, or clicks "Payment Done" (`POST /api/v2/checkout/ord_.../customer-submitted`).
4. Portal polls `GET /api/v2/checkout/ord_.../state`. On `OBSERVED_SUCCESS` / `RECONCILED` / `MANUAL_REVIEW`, `checkout.html` notifies parent iframe (`youpi.payment_observed`, `youpi.payment_reconciled`, `youpi.payment_manual_review`) or navigates to validated `http(s)` `returnUrl`.
5. StayKosh **never** marks a hostel booking paid from browser return alone; StayKosh Backend verifies authoritative webhook or queries `GET /api/v2/payments/orders/:id/status` with `X-Merchant-Key`.

### Mobile App (StayKosh React Native / Expo)
1. StayKosh Mobile requests payment initiation from **StayKosh Backend** (Mobile never holds `X-Merchant-Key`).
2. StayKosh Backend calls `POST /api/v2/payments/orders` with `clientChannel: "MOBILE"` and returns `{ paymentOrderId, merchantOrderId, attemptId, upiUri, checkoutUrl, expiresAt, statusToken }` to Mobile.
3. Mobile either:
   - Launches native UPI deep link (`upiUri` / Android Intent URI `intent://pay?...#Intent;scheme=upi;package=...;end`), **OR**
   - Opens `checkoutUrl` in in-app WebView (`returnUrl` deep link).
4. Upon return/app-foreground, Mobile sends `X-Status-Token` header to poll status cleanly (through StayKosh Backend or read-only status endpoint) and waits for StayKosh Backend ledger confirmation via webhook / server poll.

---

## 9. Canonical 12-State Machine & Business Semantics

All 12 statuses from `@youpi/common`:
1. `INITIATED` — Initial order row created before active UPI attempt presentation (`reservationHeld = false`).
2. `PENDING` — Active payable UPI QR/Intent waiting for customer/bank action (`reservationHeld = false`, `canRetry = true`, `canCancel = true`).
3. `PROCESSING` — Customer reported payment ("I have paid") or in-flight check (`reservationHeld = true`, `isUncertain = true`, `awaitingReconciliation = true`, retries/cancel blocked).
4. `PENDING_VERIFICATION` — Checkout timer elapsed while order was `PROCESSING` (`reservationHeld = true`, `isUncertain = true`, `awaitingReconciliation = true`).
5. `OBSERVED_SUCCESS` — Real-time observer (SMS/Gmail bank alert) saw matching credit (`settlementState = 'NOT_RECONCILED'`, `reservationHeld = true`, `isUncertain = true`, `awaitingReconciliation = true`). Provisional signal only; **NOT bank settlement**.
6. `RECONCILED` — Authoritative bank settlement confirmed via bank statement CSV or evidenced admin reconciliation (`settlementState = 'RECONCILED'`, `reservationHeld = false`, `isUncertain = false`, `awaitingReconciliation = false`). **Authoritative paid state.**
7. `MANUAL_REVIEW` — Ambiguity detected (stripped `tr` with concurrent candidates, amount mismatch, conflicting UTR, double-attempt payment, or late credit on expired/cancelled/failed order). Holds reservation (`reservationHeld = true`, `isUncertain = true`, `awaitingReconciliation = true`) until Admin/Reconciler resolves.
8. `FAILED` — Payment explicitly failed (`reservationHeld = false`, `canRetry = true` if no paid/submitted blocker).
9. `EXPIRED` — `INITIATED`/`PENDING` timed out (`expires_at <= NOW()`) before payment (`reservationHeld = false`). Retries on same order are **forbidden** (`canRetry = false`); initiate a new order. Late bank credits move `EXPIRED` -> `MANUAL_REVIEW` or `RECONCILED`.
10. `CANCELLED` — Explicitly cancelled while open (`reservationHeld = false`, `canRetry = true`). Late bank credits move `CANCELLED` -> `MANUAL_REVIEW` or `RECONCILED`.
11. `REFUND_PENDING` — Refund initiated against settled/observed/manual order (`settlementState = 'REFUND_PENDING'`, `reservationHeld = true`).
12. `REFUNDED` — Refund settled with unique `refundUtr` or audited override (`settlementState = 'REFUNDED'`, `reservationHeld = false`).

### StayKosh Mapping Rule (Critical)
- Keep StayKosh bed/fee reservation **held** whenever `reservationHeld === true` (`PROCESSING`, `PENDING_VERIFICATION`, `OBSERVED_SUCCESS`, `MANUAL_REVIEW`, `REFUND_PENDING`).
- Mark an invoice **provisional/under-verification** on `OBSERVED_SUCCESS` (`settlementState === 'NOT_RECONCILED'`).
- Mark a student fee ledger entry **settled/final-paid** only when `status === 'RECONCILED'` (`settlementState === 'RECONCILED'`).

---

## 10. V2 Webhook Contract & Multi-Tenant Signature Verification

Whenever `payment_orders` inserts or changes `status`, trigger `trg_payment_orders_outbox` atomically enqueues a `WEBHOOK_STATUS_DISPATCH` job dispatched by `DurableOutboxWorker`.

### 10.1 Headers
- `Content-Type: application/json`
- `X-YouPI-Merchant-Id: <merchantId>` — non-secret tenant header for O(1) secret lookup before JSON trusting.
- `X-YouPI-Signature: t=<unixTimestampSeconds>,v2=<hmacSha256Hex>` — computed as `HMAC-SHA256(secret, `${timestamp}.${rawBody}`)`.
- `X-YouPI-Timestamp: <unixTimestampSeconds>`
- `X-YouPI-Delivery: <deliveryId>` — stable idempotency key (`order-status:<orderId>:v<version>:<status>`).

### 10.2 JSON Body (`eventVersion: "2.0"`)
```json
{
  "eventId": "evt_...",
  "deliveryId": "order-status:ord_9b3c:v3:RECONCILED",
  "event": "PAYMENT.RECONCILED",
  "eventVersion": "2.0",
  "merchantId": "merch_a1b2",
  "paymentOrderId": "ord_9b3c",
  "attemptId": "att_7e1f",
  "merchantOrderId": "SK_INV_2026_001",
  "amount": "15000.00",
  "amountPaise": "1500000",
  "currency": "INR",
  "status": "RECONCILED",
  "settlementState": "RECONCILED",
  "reservationHeld": false,
  "utr": "412345678901",
  "settledAt": "2026-12-05T18:36:12.000Z",
  "emittedAt": "2026-12-05T18:36:12.400Z"
}
```

### 10.3 Supported Webhook Events
- `PAYMENT.INITIATED` *(when inserted in `INITIATED`)*
- `PAYMENT.PENDING` *(emitted on initial order creation and retries)*
- `PAYMENT.PROCESSING`
- `PAYMENT.OBSERVED_SUCCESS` *(provisional: `settlementState: "NOT_RECONCILED"`)*
- `PAYMENT.PENDING_VERIFICATION`
- `PAYMENT.RECONCILED` *(authoritative settlement: `settlementState: "RECONCILED"`, `utr` set)*
- `PAYMENT.FAILED`
- `PAYMENT.EXPIRED`
- `PAYMENT.CANCELLED`
- `PAYMENT.MANUAL_REVIEW` *(escalated ambiguous/mismatch/late payment)*
- `PAYMENT.REFUND_PENDING`
- `PAYMENT.REFUNDED`

### 10.4 Receiver Verification & Out-of-Order Protection
1. Read raw body bytes cleanly before JSON parsing.
2. Look up merchant's decrypted webhook secret using `X-YouPI-Merchant-Id`.
3. Call `verifyWebhookSignatureV2({ rawBody, signatureHeader, timestampHeader, deliveryId, secret, toleranceSeconds: 300, seenDeliveryIds })` (verifies timestamp parity & window, timing-safe HMAC-SHA256 over `${ts}.${rawBody}`, and delivery ID deduplication).
4. Deduplicate in DB by `deliveryId`.
5. Ignore regressive out-of-order updates (e.g., if `RECONCILED` was already applied, do not regress local ledger state if an older `PAYMENT.PENDING` or `PAYMENT.OBSERVED_SUCCESS` webhook arrives late; compare order status precedence/timestamps or poll `GET /api/v2/payments/orders/:id/status`).
6. Security defaults: SSRF URL validator blocks localhost/private IPs in production (`YOUPI_ALLOW_PRIVATE_WEBHOOKS` disabled), pins DNS resolution once per attempt (anti-TOCTOU), disables HTTP keep-alive socket pooling (`agent: false`), blocks HTTP 3xx redirects to private/disallowed targets, enforces `5s` timeout & `1MB` response cap, retries transient failures up to `maxAttempts = 8` with exponential backoff + jitter, and immediately dead-letters SSRF violations.

---

## 11. Rate Limiting, Admission Control & Recovery Errors

- Partitioned via `@youpi/common` `DistributedRateLimiter` (`RedisRestRateLimitStore` in multi-instance deployments, atomic Lua `INCR` + `PEXPIRE`):
  - Pre-auth by client IP + policy group: `auth-admin` / `auth-admin-read` (60/min default, **fail-closed `503`** if Redis unavailable), `observer-webhook` (600/min), `v2-payments` / `v2-merchant` (5000/min), `status-read` (600/min), `v2-checkout-action` (120/min).
  - Post-auth per-merchant isolation (`checkAuthenticatedMerchant`) so one busy hostel/merchant never starves another.
- **Standardized Error Format:**
  `{ "error": "...", "code": "...", "retryAfterSeconds"?: number, "recoveryAction"?: "POLL_STATUS_OR_RETRY_WITH_IDEMPOTENCY_KEY", "details": {} }`
- Common codes: `400 INVALID_REQUEST` / `INVALID_VPA` / `STATUS_TOKEN_IN_URL_FORBIDDEN` / `MISSING_AUTHORITATIVE_EVIDENCE`, `401 UNAUTHORIZED` / `MERCHANT_AUTH_REQUIRED`, `403 MERCHANT_TENANT_MISMATCH` / `MERCHANT_INACTIVE` / `INSUFFICIENT_SCOPE`, `404 ORDER_NOT_FOUND` / `MERCHANT_NOT_FOUND` / `RECEIVING_ACCOUNT_NOT_FOUND`, `409 INVALID_STATE_TRANSITION` / `DUPLICATE_UTR` / `RECONCILIATION_UTR_CONFLICT` / `DUPLICATE_MERCHANT_ORDER_ID` / `DUPLICATE_RECEIVING_ACCOUNT_VPA` / `IDEMPOTENCY_IN_PROGRESS`, `422 IDEMPOTENCY_CONFLICT`, `429 TOO_MANY_REQUESTS` (`Retry-After`), `503 DB_QUEUE_FULL` / `DB_QUERY_TIMEOUT` / `RATE_LIMIT_BACKEND_UNAVAILABLE`.

---

## 12. Environment Variables (Reference Checklist)

### Core Payment API (`apps/payment-api`)
- `NODE_ENV=production`
- `DATABASE_URL` (PostgreSQL 17 TLS connection string)
- `ENCRYPTION_MASTER_KEY` (64 hex chars AES-256-GCM; optional `ENCRYPTION_MASTER_KEYS_PREVIOUS` for zero-downtime key rotation)
- `JWT_SECRET` / `STATUS_TOKEN_KEY` (optional `STATUS_TOKEN_KEY_PREVIOUS`)
- `ADMIN_API_TOKEN`, `OBSERVER_API_TOKEN`, `INTERNAL_SERVICE_TOKEN`, `CRON_SECRET`
- `RATE_LIMIT_REDIS_REST_URL`, `RATE_LIMIT_REDIS_REST_TOKEN` (Upstash REST)
- `OUTBOX_WORKER_ENABLED=true` (on persistent worker; `false` on Vercel serverless)
- `CHECKOUT_PUBLIC_URL` (e.g. `https://checkout.example.com`; optional `HOSTED_CHECKOUT_ENABLED=true`)
- `YOUPI_ALLOW_REMOTE_INTERNAL_RENDER=true` *(set only if `checkout-portal` connects over non-loopback TLS to `payment-api` using `INTERNAL_SERVICE_TOKEN`)*

### Checkout Portal (`apps/checkout-portal`)
- `NODE_ENV=production`
- `PAYMENT_API_URL` / `BASE_PAYMENT_API_URL` (Payment API origin)
- `INTERNAL_SERVICE_TOKEN` (must match Payment API)
- `CHECKOUT_FRAME_ANCESTORS` (e.g. `https://app.staykosh.example`)

---

## 13. Operations & Rollback Runbook Summary

- **Credential Leak or Compromise:** Immediately `POST /api/v2/admin/merchants/:id/credentials/:credentialId/rotate` (revokes compromised key in the same transaction) or `/revoke`. Update StayKosh server secret store with new `yp_live_...`.
- **Webhook Secret Rotation:** Rotate via `POST /api/v2/admin/merchants/:id/webhook-secret/rotate`, update StayKosh webhook verification secret (support checking both new and previous secret in StayKosh briefly during cutover), and drain pending retries via `POST /api/v2/jobs/drain`.
- **Stuck Outbox / Crash Recovery:** Inspect `GET /api/v2/jobs?status=DEAD_LETTER` or `LOCKED`; run `POST /api/v2/jobs/drain` to reclaim expired leases and sweep overdue orders cleanly without creating duplicate deliveries.

---

## 14. Explicitly Not Supported in V2 (Deferred Scope)

StayKosh integrators must **not** assume or depend on the following unimplemented behaviors:
1. **No V2 Server-Sent Events (SSE) stream:** `/api/v1/checkout/:id/stream` is V1 SQLite only and unmounted in V2. Portal & apps use bounded polling (`GET /api/v2/checkout/:id/state` / `GET /api/v2/payments/orders/:id/status`) + merchant webhooks.
2. **No V1 OTP / Device-Binding Login Gate on V2 Checkout:** `/api/v1/customer/*` and `/api/v1/devices/*` are unmounted in PostgreSQL V2.
3. **INR Currency Only:** UPI URI generation and reconciliation support `INR` strictly.
4. **No Automated PSP Payouts / Automated Refunds:** `refund` and `refund-complete` record and validate bank `refundUtr` settlement asynchronously; YouPI-PG does not initiate bank payouts itself.
5. **Single Receiving Account per `payment_order`:** Split payouts / multi-account splits inside one order are unsupported; pass one target `receivingAccountId` per order.
