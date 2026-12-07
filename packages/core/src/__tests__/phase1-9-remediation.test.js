import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import '../../../../scripts/test-support.js';
import {
  ActorRole,
  PaymentStatus,
  sanitizeClientPaymentView,
  isPrivateNetworkAddress,
  validateOutboundWebhookUrl,
  validateProductionSecrets,
  issueOrderStatusToken,
  verifyOrderStatusToken,
  clearSecretCacheForTests
} from '@youpi/common';
import {
  Database,
  runMigrations,
  PaymentSessionRepository,
  PgDatabase,
  PgMerchantRepository,
  PgPaymentOrderRepository,
  PgBackgroundJobRepository,
  PgObservationRepository,
  DomainError,
  InvalidStateTransitionError,
  classifyPostgresError
} from '@youpi/db';
import {
  ConcurrentPaymentService,
  DurableOutboxWorker,
  PgStatementReconciliationService,
  StatementReconciliation,
  SsrfBlockedError,
  assertPublicWebhookDestination,
  defaultWebhookHttpDeliver,
  parseStatementCsv,
  rupeesToPaise
} from '../index.js';
import { InMemoryPostgresPool } from '../../../db/src/__tests__/pg-mock-harness.js';

function istDate(value = new Date()) {
  return new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Kolkata' }).format(value);
}

function istSlash(value = new Date()) {
  const [year, month, day] = istDate(value).split('-');
  return `${day}/${month}/${year}`;
}

function hdfcCsv(dataRows, newline = '\n') {
  return [
    'HDFC Bank Limited',
    'Account Number: 50100999888777',
    'Date,Narration,Chq./Ref.No.,Value Dt,Withdrawal Amt.,Deposit Amt.,Closing Balance',
    ...dataRows
  ].join(newline);
}

async function setupPgHarness() {
  const memPool = new InMemoryPostgresPool();
  const pgDb = new PgDatabase({ pool: memPool });
  const merchantRepo = new PgMerchantRepository(pgDb);
  const orderRepo = new PgPaymentOrderRepository(pgDb);
  const jobRepo = new PgBackgroundJobRepository(pgDb);
  const observationRepo = new PgObservationRepository(pgDb);
  const service = new ConcurrentPaymentService(pgDb, {
    merchantRepo,
    orderRepo,
    jobRepo,
    observationRepo
  });
  const statementService = new PgStatementReconciliationService(pgDb, {
    merchantRepo,
    orderRepo,
    observationRepo,
    paymentService: service
  });

  const merchant = await merchantRepo.createMerchant({ name: 'Phase 1.9 PG Harness Merchant' });
  const account = await merchantRepo.createReceivingAccount({
    merchantId: merchant.id,
    label: 'Primary Hostel VPA',
    vpa: 'phase19hostel@icici',
    payeeName: 'Phase 1.9 Hostel',
    isPrimary: true
  });

  return { memPool, pgDb, merchantRepo, orderRepo, jobRepo, observationRepo, service, statementService, merchant, account };
}

describe('Phase 1.9 P1 Concurrency, SSRF & P2 Core/DB Remediation', () => {
  test('A: P1 failOrder/cancelOrder/completeRefund enforce FOR UPDATE upfront, verify evidence/notes, reject raw booleans & roll back atomically', async () => {
    const { memPool, pgDb, orderRepo, service, merchant } = await setupPgHarness();
    try {
      const ord = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'P19_A_LOCK_1',
          idempotencyKey: 'idem_p19_a_1',
          amount: '7500.00'
        })
      ).body;
      await service.markCustomerSubmittedPayment({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id });

      // 1. Spy that findOrderWithAttempts is called with forUpdate: true BEFORE any status check/update inside failOrder
      const origFind = orderRepo.findOrderWithAttempts.bind(orderRepo);
      const findCalls = [];
      orderRepo.findOrderWithAttempts = async (id, opts = {}, client = null) => {
        findCalls.push({ id, forUpdate: Boolean(opts?.forUpdate), hasClient: Boolean(client) });
        return origFind(id, opts, client);
      };

      // Even if caller forces hasAuthoritativeFailure=true & manualOverride=true, empty evidence or weak notes fail closed!
      await assert.rejects(
        service.failOrder({
          paymentOrderId: ord.paymentOrderId,
          merchantId: merchant.id,
          actorRole: ActorRole.ADMIN,
          hasAuthoritativeFailure: true,
          manualOverride: true,
          notes: 'bad',
          evidence: {}
        }),
        (err) => err instanceof DomainError && err.code === 'MISSING_OVERRIDE_NOTES'
      );
      assert.ok(findCalls.length >= 1);
      assert.equal(findCalls[findCalls.length - 1].forUpdate, true, 'failOrder must acquire FOR UPDATE before validating');
      assert.equal(findCalls[findCalls.length - 1].hasClient, true);

      // Repeated-character or empty structured evidence with valid 12+ char notes still fails closed
      await assert.rejects(
        service.failOrder({
          paymentOrderId: ord.paymentOrderId,
          merchantId: merchant.id,
          actorRole: ActorRole.ADMIN,
          hasAuthoritativeFailure: true,
          manualOverride: true,
          notes: 'NPCI switch failure confirmed via portal',
          evidence: { manualOverride: true }
        }),
        (err) => err instanceof DomainError && err.code === 'MISSING_AUTHORITATIVE_EVIDENCE'
      );
      await assert.rejects(
        service.failOrder({
          paymentOrderId: ord.paymentOrderId,
          merchantId: merchant.id,
          actorRole: ActorRole.ADMIN,
          notes: 'aaaaaaaaaaaa',
          evidence: { pspStatusRef: 'PSP_FAIL_1' }
        }),
        (err) => err instanceof DomainError && err.code === 'MISSING_OVERRIDE_NOTES'
      );

      // 2. Simulated READ COMMITTED race: caller submits while order is still PENDING,
      // but concurrent TX commits PENDING -> PROCESSING before failOrder acquires FOR UPDATE lock.
      // Because failOrder re-reads locked state (PROCESSING), caller's empty-evidence fail MUST reject!
      const raceOrd = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'P19_A_RACE_2',
          idempotencyKey: 'idem_p19_a_race_2',
          amount: '3200.00'
        })
      ).body;
      let simulatedRaceInjected = false;
      orderRepo.findOrderWithAttempts = async (id, opts = {}, client = null) => {
        if (id === raceOrd.paymentOrderId && !simulatedRaceInjected) {
          simulatedRaceInjected = true;
          // Advance state inside memory before returning the FOR UPDATE snapshot (emulates waiting behind PG row lock)
          const row = memPool.state.payment_orders.get(id);
          row.status = PaymentStatus.PROCESSING;
          row.reservation_held = true;
        }
        return origFind(id, opts, client);
      };
      await assert.rejects(
        service.failOrder({
          paymentOrderId: raceOrd.paymentOrderId,
          merchantId: merchant.id,
          actorRole: ActorRole.MERCHANT,
          hasAuthoritativeFailure: true,
          manualOverride: true,
          notes: 'Client reported timeout before submit',
          evidence: { clientEvent: 'timeout' }
        }),
        (err) => err instanceof InvalidStateTransitionError
      );
      assert.equal((await origFind(raceOrd.paymentOrderId, { merchantId: merchant.id })).order.status, PaymentStatus.PROCESSING);
      orderRepo.findOrderWithAttempts = origFind;

      // 3. MERCHANT/CUSTOMER cannot force-fail PROCESSING even with structured evidence
      await assert.rejects(
        service.failOrder({
          paymentOrderId: ord.paymentOrderId,
          merchantId: merchant.id,
          actorRole: ActorRole.MERCHANT,
          hasAuthoritativeFailure: true,
          notes: 'Merchant claims failure on processing order',
          evidence: { pspStatusRef: 'FORGED_BY_MERCH' }
        }),
        (err) => err instanceof InvalidStateTransitionError
      );

      // 4. Atomic rollback if reconciliation record write throws -> order stays PROCESSING with reservationHeld=true
      const origRecord = service.observationRepo.recordReconciliation.bind(service.observationRepo);
      service.observationRepo.recordReconciliation = async () => {
        throw new Error('SIMULATED_AUDIT_WRITE_FAILURE');
      };
      await assert.rejects(
        service.failOrder({
          paymentOrderId: ord.paymentOrderId,
          merchantId: merchant.id,
          actorRole: ActorRole.ADMIN,
          notes: 'NPCI switch failure confirmed via portal',
          evidence: { pspStatusRef: 'NPCI_ERR_778' }
        }),
        /SIMULATED_AUDIT_WRITE_FAILURE/
      );
      service.observationRepo.recordReconciliation = origRecord;
      const afterRollback = await service.getOrderStatus({ paymentOrderId: ord.paymentOrderId, merchantId: merchant.id });
      assert.equal(afterRollback.status, PaymentStatus.PROCESSING);
      assert.equal(afterRollback.reservationHeld, true);

      // 5. Verified ADMIN with concrete evidence & descriptive notes succeeds atomically
      const adminFailRes = await service.failOrder({
        paymentOrderId: ord.paymentOrderId,
        merchantId: merchant.id,
        actorRole: ActorRole.ADMIN,
        notes: 'NPCI switch failure confirmed via portal #778',
        evidence: { pspStatusRef: 'NPCI_ERR_778' }
      });
      assert.equal(adminFailRes.status, PaymentStatus.FAILED);
      assert.equal(adminFailRes.reservationHeld, false);

      // 6. completeRefund manualOverride=true requires descriptive notes & concrete evidence
      const ordRef = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'P19_A_REFUND_3',
          idempotencyKey: 'idem_p19_a_3',
          amount: '1500.00'
        })
      ).body;
      await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ordRef.paymentOrderId,
        bankReferenceUtr: '519000111222',
        amountPaise: '150000'
      });
      await service.initiateRefund({
        merchantId: merchant.id,
        paymentOrderId: ordRef.paymentOrderId,
        actorRole: ActorRole.ADMIN,
        reason: 'Hostel room canceled'
      });
      await assert.rejects(
        service.completeRefund({
          merchantId: merchant.id,
          paymentOrderId: ordRef.paymentOrderId,
          actorRole: ActorRole.ADMIN,
          manualOverride: true,
          notes: 'Manual refund done by ops',
          evidence: {}
        }),
        (err) => err instanceof DomainError && err.code === 'MISSING_AUTHORITATIVE_EVIDENCE'
      );
      const refunded = await service.completeRefund({
        merchantId: merchant.id,
        paymentOrderId: ordRef.paymentOrderId,
        actorRole: ActorRole.ADMIN,
        manualOverride: true,
        notes: 'Manual RTGS reversal ref #REV-9910',
        evidence: { bankTicketId: 'REV-9910' }
      });
      assert.equal(refunded.status, PaymentStatus.REFUNDED);
    } finally {
      await pgDb.close();
    }
  });

  test('B: P1 reconcileOrder locks FOR UPDATE before utr_references claim and prevents competing differing-UTR hijack', async () => {
    // Explicit note: InMemoryPostgresPool serializes pool transactions behind _txQueue,
    // so below we verify BOTH SQL FOR UPDATE ordering AND a controlled two-connection
    // interleaving simulation where Tx2 reads locked committed state after Tx1 commits!
    const { memPool, pgDb, orderRepo, observationRepo, service, merchant, account } = await setupPgHarness();
    try {
      const ord1 = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'P19_B_RACE_1',
          idempotencyKey: 'idem_p19_b_1',
          amount: '6400.00'
        })
      ).body;
      const ord2 = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'P19_B_RACE_2',
          idempotencyKey: 'idem_p19_b_2',
          amount: '6400.00'
        })
      ).body;

      await service.markCustomerSubmittedPayment({ paymentOrderId: ord1.paymentOrderId, merchantId: merchant.id });
      await service.ingestObservation({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        source: 'SMS_GATEWAY',
        amountPaise: '640000',
        utrNormalized: 'P19UTR000001'
      });

      // Spy query order: FOR UPDATE OF po must appear before claimUtrReference
      const executedSql = [];
      const origQuery = pgDb.query.bind(pgDb);
      pgDb.query = async (sql, params, client, opts) => {
        executedSql.push(String(sql));
        return origQuery(sql, params, client, opts);
      };

      // Concurrent differing-UTR race on the same order -> 1 settles RECONCILED, loser gets 409 code='RECONCILIATION_UTR_CONFLICT'
      // without claiming P19UTR999999 in utr_references!
      const [r1, r2] = await Promise.all([
        service.reconcileOrder({
          merchantId: merchant.id,
          paymentOrderId: ord1.paymentOrderId,
          bankReferenceUtr: 'P19UTR000001',
          amountPaise: '640000'
        }),
        service.reconcileOrder({
          merchantId: merchant.id,
          paymentOrderId: ord1.paymentOrderId,
          bankReferenceUtr: 'P19UTR999999',
          amountPaise: '640000',
          actorRole: ActorRole.ADMIN
        })
      ]);
      pgDb.query = origQuery;

      const res1 = r1.conflict ? r2 : r1;
      const res2 = r1.conflict ? r1 : r2;

      assert.equal(res1.status, PaymentStatus.RECONCILED);
      assert.equal(res2.conflict, true);
      assert.equal(res2.httpStatus, 409);
      assert.equal(res2.code, 'RECONCILIATION_UTR_CONFLICT');

      // Controlled READ COMMITTED lock-handoff simulation without _txQueue serialization:
      // Tx2 waits at findOrderWithAttempts({ forUpdate: true }) while Tx1 commits P19UTR000001 -> settles wait,
      // then Tx2 resumes with locked committed row & sees RECONCILED without claiming loser UTR!
      const gateOrd = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'P19_B_GATE_ORD',
          idempotencyKey: 'idem_p19_b_gate',
          amount: '5100.00'
        })
      ).body;
      const gateState = { settled: false, utr: null };
      const fakeOrderRepo = {
        async findOrderWithAttempts(id, opts) {
          if (opts?.forUpdate && gateState.settled) {
            // Delay slightly so both promises were actively overlapping at entry
            return {
              order: { id, merchantId: merchant.id, receivingAccountId: account.id, status: PaymentStatus.RECONCILED, amountPaise: '510000', amount: '5100.00', metadata: {} },
              attempts: gateState.utr ? [{ id: 'att_g1', utr: gateState.utr, status: 'CONFIRMED' }] : [],
              activeAttempt: null
            };
          }
          if (opts?.forUpdate && !gateState.settled) {
            return {
              order: { id, merchantId: merchant.id, receivingAccountId: account.id, status: PaymentStatus.OBSERVED_SUCCESS, amountPaise: '510000', amount: '5100.00', metadata: {} },
              attempts: [],
              activeAttempt: null
            };
          }
          return {
            order: { id, merchantId: merchant.id, receivingAccountId: account.id, status: gateState.settled ? PaymentStatus.RECONCILED : PaymentStatus.OBSERVED_SUCCESS, amountPaise: '510000', amount: '5100.00', metadata: {} },
            attempts: gateState.utr ? [{ id: 'att_g1', utr: gateState.utr, status: 'CONFIRMED' }] : [],
            activeAttempt: null
          };
        },
        async transitionOrderState({ nextStatus, utr }) {
          if (nextStatus === PaymentStatus.RECONCILED) {
            gateState.settled = true;
            if (utr) gateState.utr = utr;
          }
          return { changed: true, previousStatus: PaymentStatus.OBSERVED_SUCCESS, order: { id: gateOrd.paymentOrderId, merchantId: merchant.id, receivingAccountId: account.id, status: nextStatus, amountPaise: '510000', amount: '5100.00' }, attempts: [], activeAttempt: null };
        }
      };
      const claimedUtrsGate = [];
      let lockWaitRelease;
      const lockWaitPromise = new Promise((r) => { lockWaitRelease = r; });
      const gateService = new ConcurrentPaymentService(
        { withTransaction: (fn) => fn({}) },
        {
          merchantRepo: {},
          orderRepo: {
            ...fakeOrderRepo,
            async findOrderWithAttempts(id, opts, client) {
              if (id === gateOrd.paymentOrderId && opts?.forUpdate && !fakeOrderRepo._seenFirst) {
                fakeOrderRepo._seenFirst = true;
                const snap = await fakeOrderRepo.findOrderWithAttempts(id, opts, client);
                return snap;
              }
              if (id === gateOrd.paymentOrderId && opts?.forUpdate) {
                await lockWaitPromise;
              }
              return fakeOrderRepo.findOrderWithAttempts(id, opts, client);
            },
            async transitionOrderState(args, client) {
              const res = await fakeOrderRepo.transitionOrderState(args, client);
              lockWaitRelease();
              return res;
            }
          },
          jobRepo: {},
          observationRepo: {
            async findSettlementUtrsByOrder() { return gateState.utr ? [gateState.utr] : []; },
            async claimUtrReference({ utrNormalized }) { claimedUtrsGate.push(utrNormalized); },
            async recordReconciliation() { return { id: 'rec_gate' }; }
          }
        }
      );
      const [gResA, gResB] = await Promise.all([
        gateService.reconcileOrder({ merchantId: merchant.id, paymentOrderId: gateOrd.paymentOrderId, bankReferenceUtr: 'GATE_UTR_FIRST', amountPaise: '510000' }),
        gateService.reconcileOrder({ merchantId: merchant.id, paymentOrderId: gateOrd.paymentOrderId, bankReferenceUtr: 'GATE_UTR_SECOND', amountPaise: '510000' })
      ]);
      assert.equal(gResA.status, PaymentStatus.RECONCILED);
      assert.equal(gResB.conflict, true);
      assert.equal(gResB.code, 'RECONCILIATION_UTR_CONFLICT');
      assert.deepEqual(claimedUtrsGate, ['GATE_UTR_FIRST'], 'Loser UTR must never be claimed after lock wake');

      // Critical invariant: loser UTR from memPool must NOT be claimed in utr_references for ord1,
      // and must still be cleanly usable by ord2!
      const winningUtr = res1.activeAttempt?.utr || [...memPool.state.utr_references.keys()].find((k) => memPool.state.utr_references.get(k).payment_order_id === ord1.paymentOrderId);
      const loserUtr = winningUtr === 'P19UTR000001' ? 'P19UTR999999' : 'P19UTR000001';
      assert.equal(memPool.state.utr_references.get(loserUtr), undefined, 'Conflicting UTR must NEVER be claimed by already-settled order');
      const ord2Settled = await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ord2.paymentOrderId,
        bankReferenceUtr: loserUtr,
        amountPaise: '640000'
      });
      assert.equal(ord2Settled.status, PaymentStatus.RECONCILED);

      const forUpdateIdx = executedSql.findIndex((s) => /FROM payment_orders po[\s\S]*FOR UPDATE OF po/i.test(s));
      const claimUtrIdx = executedSql.findIndex((s) => /INSERT INTO utr_references/i.test(s));
      assert.ok(forUpdateIdx >= 0, 'Expected FOR UPDATE OF po lock query during reconcileOrder');
      assert.ok(claimUtrIdx > forUpdateIdx, 'FOR UPDATE lock must run BEFORE INSERT INTO utr_references');

      // Sequential replay of winning UTR returns 200 idempotently
      const replay = await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ord1.paymentOrderId,
        bankReferenceUtr: winningUtr,
        amountPaise: '640000'
      });
      assert.equal(replay.status, PaymentStatus.RECONCILED);
      assert.equal(replay.conflict, undefined);

      // ADMIN_MANUAL settled order without UTR followed by conflicting UTR -> 409 conflict
      const ordManual = (
        await service.createOrReplayOrder({
          merchantId: merchant.id,
          merchantOrderId: 'P19_B_MAN_3',
          idempotencyKey: 'idem_p19_b_3',
          amount: '1800.00'
        })
      ).body;
      await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ordManual.paymentOrderId,
        sourceType: 'ADMIN_MANUAL',
        actorRole: ActorRole.ADMIN,
        manualOverride: true,
        notes: 'Settled offline via bank RM escalation #990',
        evidence: { rmRef: '990' }
      });
      const conflictAfterManual = await service.reconcileOrder({
        merchantId: merchant.id,
        paymentOrderId: ordManual.paymentOrderId,
        bankReferenceUtr: 'P19UTR_AFTER_MANUAL'
      });
      assert.equal(conflictAfterManual.conflict, true);
      assert.equal(conflictAfterManual.httpStatus, 409);
      assert.equal(memPool.state.utr_references.get('P19UTR_AFTER_MANUAL'), undefined);
    } finally {
      await pgDb.close();
    }
  });

  test('C: SSRF blocks trailing-dot, IPv4-compatible/translated/NAT64, fec0::/10, 198.18/15, forces agent=false & TLS secureConnect timeout, and logs DEAD_LETTER', async () => {
    const prevPrivate = process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS;
    delete process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS;
    try {
      const blockedTargets = [
        'http://localhost./x',
        'http://metadata.google.internal./x',
        'https://svc.internal./hook',
        'https://router.intranet/hook',
        'http://[::127.0.0.1]/x',
        'http://[::ffff:0:127.0.0.1]/x',
        'http://[64:ff9b::127.0.0.1]/x',
        'http://[fec0::1]/x',
        'http://[0:0:0:0:0:ffff:7f00:1]/x',
        'http://198.18.0.1/x',
        'http://192.0.0.1/x',
        'http://192.0.2.1/x',
        'http://198.51.100.1/x',
        'http://203.0.113.1/x',
        'http://2130706433/hook',
        'http://0x7f000001/hook',
        'http://0177.0.0.1/hook'
      ];
      for (const u of blockedTargets) {
        assert.equal(validateOutboundWebhookUrl(u).valid, false, `Expected validateOutboundWebhookUrl to block ${u}`);
        await assert.rejects(
          () => assertPublicWebhookDestination(new URL(u), async () => [{ address: '93.184.216.34', family: 4 }]),
          (err) => err instanceof SsrfBlockedError,
          `Expected assertPublicWebhookDestination to block ${u}`
        );
      }

      // Public IPv4 and IPv6 addresses must NEVER be falsely flagged!
      assert.equal(isPrivateNetworkAddress('93.184.216.34'), false);
      assert.equal(isPrivateNetworkAddress('::ffff:93.184.216.34'), false);
      assert.equal(isPrivateNetworkAddress('2606:2800:220:1:248:1893:25c8:1946'), false);
      assert.equal(validateOutboundWebhookUrl('https://hooks.staykosh.in/webhook').valid, true);

      // DNS resolution returning RFC 2544 (198.18.0.1) or NAT64 (64:ff9b::127.0.0.1) -> permanent DEAD_LETTER in both background_jobs & webhook_events + WEBHOOK_SSRF_BLOCKED audit log
      const { memPool, pgDb, merchantRepo, service } = await setupPgHarness();
      try {
        const publicMerch = await merchantRepo.createMerchant({
          name: 'P19 Hook Host',
          webhookUrl: 'https://hooks.staykosh.in/cb',
          webhookSecret: 'whsec_p19_hook_secret'
        });
        await merchantRepo.createReceivingAccount({
          merchantId: publicMerch.id,
          label: 'Hook VPA',
          vpa: 'p19hook@icici',
          payeeName: 'Hook Hostel',
          isPrimary: true
        });
        const ord = (
          await service.createOrReplayOrder({
            merchantId: publicMerch.id,
            merchantOrderId: 'P19_SSRF_AUDIT_1',
            idempotencyKey: 'idem_p19_ssrf_1',
            amount: '999.00'
          })
        ).body;

        const worker = new DurableOutboxWorker(pgDb, {
          merchantRepo,
          dnsLookup: async () => [{ address: '198.18.0.5', family: 4 }]
        });
        await worker.runOnce();

        const job = [...memPool.state.background_jobs.values()].find((j) => j.payment_order_id === ord.paymentOrderId);
        assert.equal(job.status, 'DEAD_LETTER');
        assert.match(job.last_error, /SSRF_BLOCKED_WEBHOOK_URL/);

        const whk = [...memPool.state.webhook_events.values()].find((w) => w.payment_order_id === ord.paymentOrderId);
        assert.ok(whk, 'Pre-connect SSRF rejection must record webhook_events row');
        assert.equal(whk.status, 'DEAD_LETTER');
        assert.ok(!String(whk.last_error).includes('198.18.0.5'), 'Must not leak blocked internal IP');

        const ssrfAudit = [...memPool.state.audit_logs.values()].find(
          (a) => a.entity_id === ord.paymentOrderId && a.action === 'WEBHOOK_SSRF_BLOCKED'
        );
        assert.ok(ssrfAudit, 'WEBHOOK_SSRF_BLOCKED audit log must be persisted');
      } finally {
        await pgDb.close();
      }

      // Mocked transport: agent === false is always passed AND TLS stalled handshake (TCP connect without secureConnect) aborts at connectTimeoutMs
      let capturedOpts = null;
      const stallingTransport = {
        request(opts, _onResp) {
          capturedOpts = opts;
          const req = new EventEmitter();
          const sock = new EventEmitter();
          let destroyed = false;
          sock.connecting = true;
          sock.destroyed = false;
          sock.setTimeout = () => {};
          sock.destroy = (err) => {
            if (destroyed) return;
            destroyed = true;
            sock.destroyed = true;
            req.destroyed = true;
            req.emit('error', err || new Error('Socket destroyed'));
          };
          req.destroy = (err) => sock.destroy(err);
          req.setTimeout = () => {};
          req.write = () => {};
          req.end = () => {
            req.emit('socket', sock);
            setImmediate(() => {
              if (!destroyed) {
                sock.connecting = false;
                sock.emit('connect');
              }
              // Deliberately never emit 'secureConnect' -> must trip connectTimeoutMs BEFORE timeoutMs
            });
          };
          return req;
        }
      };

      const t0 = Date.now();
      await assert.rejects(
        () =>
          defaultWebhookHttpDeliver('https://hooks.staykosh.in/tls-stall', {
            body: '{"ok":true}',
            pinnedTarget: { address: '93.184.216.34', family: 4 },
            transport: stallingTransport,
            connectTimeoutMs: 40,
            timeoutMs: 2500
          }),
        /WEBHOOK_CONNECT_TIMEOUT/i
      );
      const elapsed = Date.now() - t0;
      assert.equal(capturedOpts.agent, false, 'defaultWebhookHttpDeliver must pass agent: false to disable keep-alive pooling');
      assert.ok(elapsed < 1000, `Expected connectTimeout (40ms) to abort TLS stall quickly, took ${elapsed}ms`);
    } finally {
      if (prevPrivate === undefined) delete process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS;
      else process.env.YOUPI_ALLOW_PRIVATE_WEBHOOKS = prevPrivate;
    }
  });

  test('D: P2 CSV handles duplicate non-UTR fee rows atomically, rejects BOM, CR/DR mismatches, integer overflow & legacy SQLite malformed rows, and supports bare CR', async () => {
    const today = istSlash();
    const { memPool, pgDb, statementService, merchant, account } = await setupPgHarness();
    try {
      // 1. Two identical non-UTR fee debit rows in the same CSV import cleanly without 23505 failure
      const feeRow = `${today},SMS ALERT CHARGES,0,${today},5.90,,9994.10`;
      const dupFeeCsv = hdfcCsv([feeRow, feeRow], '\r\n');
      const res1 = await statementService.importCsv({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        csvText: dupFeeCsv
      });
      assert.equal(res1.idempotentReplay, false);
      assert.equal(res1.totalRows, 2);
      assert.equal(res1.ignored, 2);
      assert.equal(res1.lines.length, 2);
      const savedFeeRows = [...memPool.state.bank_statement_lines.values()].filter((r) => r.import_id === res1.importId);
      assert.equal(savedFeeRows.length, 2);
      assert.notEqual(savedFeeRows[0].source_hash, savedFeeRows[1].source_hash);

      // Exact same CSV re-uploaded -> idempotent batch replay, zero duplicate rows
      const res2 = await statementService.importCsv({
        merchantId: merchant.id,
        receivingAccountId: account.id,
        csvText: dupFeeCsv
      });
      assert.equal(res2.idempotentReplay, true);

      // 2. Direct 23505 on bank_statement_lines_receiving_account_id_source_hash_key maps to 409 DUPLICATE_STATEMENT_LINE
      const mapped = classifyPostgresError({
        code: '23505',
        constraint: 'bank_statement_lines_receiving_account_id_source_hash_key',
        message: 'duplicate key value violates unique constraint'
      });
      assert.equal(mapped.httpStatus, 409);
      assert.equal(mapped.code, 'DUPLICATE_STATEMENT_LINE');

      // 3. Bare \r (classic Mac CR) newlines parse cleanly
      const bareCrCsv = hdfcCsv([`${today},IMPS CREDIT REF 1,0,${today},,250.00,10244.10`], '\r');
      const parsedCr = parseStatementCsv(bareCrCsv);
      assert.equal(parsedCr.error, undefined);
      assert.equal(parsedCr.lines.length, 1);
      assert.equal(parsedCr.lines[0].amountPaise, 25000);

      // 4. UTF-8 BOM rejected strictly with MALFORMED_CSV_ENCODING
      const bomCsv = '\uFEFF' + hdfcCsv([`${today},UPI CREDIT,0,${today},,100.00,1000.00`]);
      assert.equal(parseStatementCsv(bomCsv).error, 'MALFORMED_CSV_ENCODING');

      // 5. rupeesToPaise rejects directional DR debit suffix and unsafe integers; Deposit "500.00 DR" & Withdrawal "500.00 CR" rejected
      assert.equal(rupeesToPaise('1000.00 DR'), null);
      assert.equal(rupeesToPaise('1000.00 CR'), 100000);
      assert.equal(rupeesToPaise('900719925474099.99'), null);
      const mismatchCsv = hdfcCsv([`${today},UPI-TEST,0,${today},,500.00 DR,10000.00`]);
      const parsedMismatch = parseStatementCsv(mismatchCsv);
      assert.equal(parsedMismatch.malformedRows[0].reason, 'DIRECTION_AMOUNT_MISMATCH');
      const debitMismatchCsv = hdfcCsv([`${today},FEE,0,${today},500.00 CR,,10000.00`]);
      assert.equal(parseStatementCsv(debitMismatchCsv).malformedRows[0].reason, 'DIRECTION_AMOUNT_MISMATCH');

      // 6. Legacy SQLite StatementReconciliation rejects malformedRows explicitly without partial import
      const legacyDb = new Database({ inMemory: true });
      runMigrations(legacyDb);
      const legacyEngine = new StatementReconciliation({
        db: legacyDb,
        sessionRepo: new PaymentSessionRepository(legacyDb)
      });
      const legacyOut = legacyEngine.importCsv({ receivingAccountId: 'acc_legacy_1', csvText: mismatchCsv });
      assert.equal(legacyOut.error, 'MALFORMED_CSV_ROWS');
      assert.equal(legacyOut.lines.length, 0);
      legacyDb.close();
    } finally {
      await pgDb.close();
    }
  });

  test('E: sanitizeClientPaymentView includes ISO createdAt string and STATUS_TOKEN_KEY_PREVIOUS supports zero-downtime rotation', () => {
    // 1. DTO parity with CreateOrderResponseV2 & PaymentStatusResponseV2
    const dt = new Date('2026-12-01T10:15:30.000Z');
    const view = sanitizeClientPaymentView({
      id: 'ord_p19_dto',
      merchantId: 'merch_1',
      merchantOrderId: 'HOSTEL-101',
      status: PaymentStatus.PENDING,
      amount: '5000.00',
      amountPaise: '500000',
      createdAt: dt,
      updatedAt: dt.toISOString(),
      expiresAt: dt.toISOString()
    });
    assert.equal(view.createdAt, '2026-12-01T10:15:30.000Z');
    assert.equal(typeof view.createdAt, 'string');

    // 2. STATUS_TOKEN_KEY_PREVIOUS zero-downtime rotation & retirement
    const envKeys = ['NODE_ENV', 'STATUS_TOKEN_KEY', 'STATUS_TOKEN_KEY_PREVIOUS', 'JWT_SECRET', 'ENCRYPTION_MASTER_KEY', 'ADMIN_API_TOKEN', 'OBSERVER_API_TOKEN', 'RATE_LIMIT_REDIS_REST_URL', 'RATE_LIMIT_REDIS_REST_TOKEN'];
    const backup = Object.fromEntries(envKeys.map((k) => [k, process.env[k]]));
    try {
      const keyOld = 'old_status_token_signing_key_0123456789abcdef0123456789';
      const keyNew = 'new_status_token_signing_key_fedcba9876543210fedcba9876';
      process.env.STATUS_TOKEN_KEY = keyOld;
      delete process.env.STATUS_TOKEN_KEY_PREVIOUS;
      clearSecretCacheForTests();

      const oldTok = issueOrderStatusToken({
        paymentOrderId: 'ord_rot_1',
        merchantId: 'merch_rot_1',
        studentId: 'stu_rot_1',
        ttlSeconds: 600
      });

      // Rotate primary key while keeping old key in STATUS_TOKEN_KEY_PREVIOUS
      process.env.STATUS_TOKEN_KEY = keyNew;
      process.env.STATUS_TOKEN_KEY_PREVIOUS = keyOld;
      clearSecretCacheForTests();

      const vOldDuringRot = verifyOrderStatusToken(oldTok, 'ord_rot_1', {
        expectedMerchantId: 'merch_rot_1',
        expectedStudentId: 'stu_rot_1'
      });
      assert.equal(vOldDuringRot.valid, true, 'In-flight token signed with STATUS_TOKEN_KEY_PREVIOUS must verify');

      // New token must be signed exclusively with current STATUS_TOKEN_KEY
      const newTok = issueOrderStatusToken({
        paymentOrderId: 'ord_rot_1',
        merchantId: 'merch_rot_1',
        studentId: 'stu_rot_1',
        ttlSeconds: 600
      });
      delete process.env.STATUS_TOKEN_KEY_PREVIOUS;
      clearSecretCacheForTests();

      assert.equal(
        verifyOrderStatusToken(newTok, 'ord_rot_1', {
          expectedMerchantId: 'merch_rot_1',
          expectedStudentId: 'stu_rot_1'
        }).valid,
        true
      );
      assert.equal(
        verifyOrderStatusToken(oldTok, 'ord_rot_1', {
          expectedMerchantId: 'merch_rot_1',
          expectedStudentId: 'stu_rot_1'
        }).reason,
        'INVALID_STATUS_TOKEN'
      );

      // Production secret validation rejects weak entries inside STATUS_TOKEN_KEY_PREVIOUS
      assert.throws(
        () =>
          validateProductionSecrets({
            env: {
              NODE_ENV: 'production',
              ENCRYPTION_MASTER_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
              JWT_SECRET: 'prod_jwt_secret_key_0123456789abcdef0123456789abcdef',
              ADMIN_API_TOKEN: 'prod_admin_token_0123456789abcdef0123456789abcdef',
              OBSERVER_API_TOKEN: 'prod_observer_token_0123456789abcdef0123456789abcdef',
              STATUS_TOKEN_KEY: keyNew,
              STATUS_TOKEN_KEY_PREVIOUS: 'too_short_key'
            }
          }),
        (err) =>
          err.code === 'INVALID_PRODUCTION_SECRETS' &&
          Array.isArray(err.validationErrors) &&
          err.validationErrors.some((e) => e.includes('STATUS_TOKEN_KEY_PREVIOUS'))
      );
    } finally {
      for (const k of envKeys) {
        if (backup[k] === undefined) delete process.env[k];
        else process.env[k] = backup[k];
      }
      clearSecretCacheForTests();
    }
  });
});
