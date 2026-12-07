# YouPI-PG Production Reliability & Deployment Guide

## 1. PostgreSQL Connection Architecture (Direct vs Pooled)

- **Runtime API & Outbox Worker (`DATABASE_URL`)**: Use a pooled connection string (e.g., PgBouncer / Neon `-pooler` transaction/session pool endpoint) when running multiple serverless instances or container replicas so high incoming HTTP concurrency does not exhaust database backend slots.
- **Database Migrations (`npm run db:migrate`)**: Run migrations against a direct (non-pooled) PostgreSQL connection string (`MIGRATE_DATABASE_URL` or direct `DATABASE_URL`) because transactional DDL and advisory/schema lock operations expect direct session affinity.
- **Admission Queue & Bounded Pool Sizing (`PgDatabase`)**:
  - `PG_POOL_MAX` (default `20`): Maximum concurrent active connections/slots held by one node process.
  - `PG_POOL_MIN` (default `2`): Minimum warm pool connections.
  - `PG_POOL_MAX_WAITERS` (default `PG_POOL_MAX * 4`, i.e., `80`): Bounded request admission queue size. When active slots and waiting queue are both full, `PgDatabase` fails fast with `DatabaseCapacityError` (`503 DB_QUEUE_FULL` + `Retry-After`) instead of letting memory or wait latencies grow unboundedly.
  - `PG_CONNECT_TIMEOUT_MS` (default `5000`) and `PG_ACQUIRE_TIMEOUT_MS` (default `PG_CONNECT_TIMEOUT_MS`): Bounded wait/checkout deadline. Timeouts map to `DatabaseTimeoutError` (`503 DB_CHECKOUT_TIMEOUT` / `503 DB_QUERY_TIMEOUT` + `Retry-After`).
  - `PG_STATEMENT_TIMEOUT_MS` (default `10000`) & `PG_IDLE_TIMEOUT_MS` (default `30000`).

### Calculating `PG_POOL_MAX` Across Instances

Set per-instance `PG_POOL_MAX` conservatively relative to PostgreSQL's `max_connections` (or PgBouncer pool capacity):

$$\text{PG\_POOL\_MAX} \le \left\lfloor \frac{0.75 \times \text{DB\_MAX\_CONNECTIONS}}{\text{MAX\_API\_INSTANCES} + \text{WORKER\_INSTANCES}} \right\rfloor$$

Example: On a PostgreSQL tier with `100` connections and up to `8` serverless API workers + `1` background outbox worker, reserve 25% headroom for migrations/ops and size `PG_POOL_MAX <= 8`, using `PG_POOL_MAX_WAITERS=32` to shed excess bursts cleanly with `503 Retry-After`.

---

## 2. TLS Certificate Verification

In `NODE_ENV=production`, `resolvePostgresPoolConfig()` enforces verified TLS:
- **Recommended / Allowed `sslmode`**: `verify-full` (recommended to avoid `pg-connection-string` `sslmode=require` alias deprecation warnings), `verify-ca`, or `require` (or verified `pg.Pool` TLS options with `rejectUnauthorized !== false`).
- **Rejected at startup (`INVALID_CONFIGURATION` / `INSECURE_POSTGRES_TLS`)**: `ssl: false`, `rejectUnauthorized: false`, `PG_SSL_REJECT_UNAUTHORIZED=false`, or `sslmode` set to `disable`, `allow`, `prefer`, or `no-verify`.

---

## 3. Secrets & Key Rotation

In `NODE_ENV=production`, `validateProductionSecrets()` validates mandatory and optional secrets at boot and disables fallback reads from `data/.secrets/` or in-process secret caching:

| Variable | Rule in Production | Purpose |
| :--- | :--- | :--- |
| `ENCRYPTION_MASTER_KEY` | Mandatory, exact 64 hex chars (256-bit), not weak/repeated | AES-256-GCM encryption at rest (`enc:v1:...`) |
| `ENCRYPTION_MASTER_KEY_PREVIOUS` | Optional comma/space-separated 64-hex keys | Zero-downtime decryption during key rotation |
| `JWT_SECRET` | Mandatory, `>= 32` non-weak chars | Token signing |
| `ADMIN_API_TOKEN` | Mandatory, `>= 32` non-weak chars, must differ from `OBSERVER_API_TOKEN` | Admin control plane & `/api/v2/ops/metrics` |
| `OBSERVER_API_TOKEN` | Mandatory, `>= 32` non-weak chars, must differ from `ADMIN_API_TOKEN` | Observer ingestion & signed OAuth state |
| `STATUS_TOKEN_KEY` | Optional (falls back to domain-separated HMAC from `JWT_SECRET`), `>= 32` non-weak chars if set | HMAC capability tokens (`X-Status-Token`) |
| `STATUS_TOKEN_KEY_PREVIOUS` | Optional comma/space-separated keys (`>= 32` non-weak chars each in production) | Zero-downtime verification of in-flight `X-Status-Token` tokens during key rotation |
| `CRON_SECRET`, `INTERNAL_SERVICE_TOKEN`, `DEVICE_CREDENTIAL_KEY`, `BLIND_INDEX_KEY`, `ANDROID_ENROLLMENT_SECRET` | Validated for `>= 32` non-weak chars when configured | Cron trigger, internal render, device tokens, blind indexing |

**Key Rotation Procedure (`ENCRYPTION_MASTER_KEY` & `STATUS_TOKEN_KEY`)**:
1. Move the existing key into `ENCRYPTION_MASTER_KEY_PREVIOUS` and set the new 64-hex key in `ENCRYPTION_MASTER_KEY`.
2. Deploy so `decryptAtRest()` seamlessly reads existing rows using the previous key while encrypting new writes with the primary key.
3. Run merchant secret re-encryption (`merchantRepo.rotateMerchantWebhookEncryptionKey(...)`) to upgrade stored rows to the new primary key, then remove the retired key from `ENCRYPTION_MASTER_KEY_PREVIOUS`.
4. To rotate `STATUS_TOKEN_KEY` without breaking in-flight student status polling, place the outgoing signing key (or legacy derived key) in `STATUS_TOKEN_KEY_PREVIOUS`, deploy the new `STATUS_TOKEN_KEY` (new tokens sign exclusively with `STATUS_TOKEN_KEY`), wait for active token TTL expiration, then remove `STATUS_TOKEN_KEY_PREVIOUS`.

**Statement CSV Encoding & Authentication Boundaries**:
- **Strict Statement CSV Rejection**: Bank statement CSV uploads reject UTF-8 BOM (`\uFEFF`) anywhere in the file (`MALFORMED_CSV_ENCODING`) and reject direction-mismatched `CR`/`DR` suffixes or unsafe integer totals (`MALFORMED_CSV_ROWS`) so financial amounts are never silently altered or skipped.
- **StayKosh Integration Auth Boundary**: `POST /api/v2/payments/orders` trusts `customer.studentId` only from the authenticated merchant backend (`X-Merchant-Key`). `GET /api/v2/payments/orders/:id/status` validates HMAC-signed `X-Status-Token` (`?statusToken=`, `?status_token=`, and `?token=` query parameters are rejected with `400`) and matches `X-Student-Id` against the token's `stu` claim; StayKosh session authentication remains responsible for preventing unauthorized student impersonation at the caller tier.

---

## 4. Shared Distributed Rate Limiting

`HttpServer` uses `DistributedRateLimiter`:
- **Production / Multi-Instance**: Configure `RATE_LIMIT_REDIS_REST_URL` and `RATE_LIMIT_REDIS_REST_TOKEN` (Upstash/Redis REST compatible). Uses atomic Lua `INCR` + `PEXPIRE`. When `NODE_ENV=production` runs without a distributed Redis store, startup FAILS CLOSED unless explicitly opted into single-instance mode with `YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT=true`.
- **Single-Instance / Development**: Outside production (or with explicit single-instance override), falls back to `InMemoryRateLimitStore` (`isDistributed: false`) with LRU capacity eviction.
- **Isolation & Failure Handling**:
  - Pre-auth checks partition strictly by hashed client IP (`ip_and_group` / `ip_and_path`), never trusting unverified `X-Merchant-Id` or unverified key prefixes. Post-authentication per-merchant isolation (`auth_merch:...`) runs via `checkAuthenticatedMerchant` after cryptographic API key verification.
  - Per-endpoint groups include `v2-payments`, `status-read` (`GET` status/checkout polling, bypassing `/health*`), `auth-admin-read`, `observer-webhook`, `auth-admin`, `auth-otp`, `manual-utr`, `v1-payments-create`, `default`.
  - Standard endpoints default to `YOUPI_RATE_LIMIT_FAILURE_MODE=fail-open` with a bounded per-process emergency limiter (`degradedMaxRequests` / 50% cap) so Redis outages cannot leave traffic completely unbounded; sensitive auth/admin/UTR routes default to `YOUPI_SENSITIVE_RATE_LIMIT_FAILURE_MODE=fail-closed` (`503 RATE_LIMIT_BACKEND_UNAVAILABLE` with `Retry-After`).

---

## 5. Health Probes & Operational Telemetry

- `GET /api/v2/health/live`: Process liveness probe. Executes zero SQL queries so database pauses/saturation do not cause orchestrator crash-loops.
- `GET /api/v2/health/ready`: Cached (`1000ms` TTL) & in-flight coalesced PostgreSQL readiness check (`SELECT NOW(), version(), current_database()`), gated on `pgDb.hasAdmissionCapacity()`. Returns `503` + `Retry-After: 2` when the admission queue is full or PG is unreachable.
- `GET /api/v2/health` & `GET /health`: Backward-compatible readiness aliases.
- `GET /api/v2/ops/metrics`: **Admin bearer only** (`ADMIN_API_TOKEN`). Exposes pool utilization (`max`, `activeSlots`, `queuedWaiters`, `maxObservedWaiters`, `checkoutTimeouts`, `queueRejections`, `disconnections`, `avgAcquireWaitMs`, `tlsVerified`), rate limiter metrics (`isDistributed`, `rejectionsTotal`, `providerErrorsTotal`), and outbox worker + durable queue metrics (`pendingJobs`, `lockedJobs`, `expiredLeases`, `deadLetterJobs`, `retryWebhooks`, `deadLetterWebhooks`). Contains **no DSNs, passwords, keys, or PII**.

---

## 6. Overload, Disconnect & Recovery Behavior

- **Never falsely fail payments on infra errors**: Database checkout timeouts, queue full rejections, and transient disconnects return HTTP `503` with `Retry-After` and `recoveryAction: "POLL_STATUS_OR_RETRY_WITH_IDEMPOTENCY_KEY"`. Persistent rows stay safely in PostgreSQL.
- **No broken socket reuse**: Disconnected/timed-out PostgreSQL clients are destroyed (`client.release(true)`), and closed wait queues drain cleanly (`DB_POOL_CLOSED`).
- **Safe Transaction Retries**: `PgDatabase.withTransaction()` retries only on `40001` (serialization), `40P01` (deadlock), `55P03` (lock not available), or pre-execution / explicitly `readOnly` / `idempotent` connection drops. Mutating payments with side-effect ambiguity fail fast with `503` so clients poll status or replay safely with `Idempotency-Key`.
- **Crash-Safe Outbox Recovery**: `DurableOutboxWorker` uses PostgreSQL `FOR UPDATE SKIP LOCKED`, reclaims expired `locked_until` leases automatically after worker crashes, schedules retries with exponential backoff + +/-20% jitter, pins resolved public DNS IPs directly onto outbound HTTP/HTTPS connections with TLS SNI verification (`rejectUnauthorized: true`), caps streaming response bodies, blocks redirects (`3xx`), and immediately dead-letters SSRF policy violations (`SSRF_BLOCKED_WEBHOOK_URL`).
- **Render Deployment (`render.yaml`)**: Boots the actual PostgreSQL payment API via `npm run start:prod:api` (`apps/payment-api/src/index.js --prod-api`, failing closed without SQLite fallback even if `NODE_ENV` or `DATABASE_URL` is omitted) with `/api/v2/health/live`, requiring operator-supplied `ENCRYPTION_MASTER_KEY`, `JWT_SECRET`, distinct `ADMIN_API_TOKEN`/`OBSERVER_API_TOKEN`, and distributed Redis REST configuration (unless `YOUPI_ALLOW_SINGLE_INSTANCE_RATE_LIMIT=true` is explicitly chosen for single-instance deployment).
