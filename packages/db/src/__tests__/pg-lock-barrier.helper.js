/**
 * Test-only synchronization helpers for proving real PostgreSQL READ COMMITTED row-lock
 * contention deterministically without fixed sleeps or production code hooks.
 */

/**
 * Bounded promise barrier that fails clearly with a timeout error if never signaled.
 */
export function createDeferredBarrier(timeoutMs = 5000, label = 'PostgreSQL lock barrier') {
  let settled = false;
  let resolveFn;
  let rejectFn;
  const promise = new Promise((res, rej) => {
    resolveFn = res;
    rejectFn = rej;
  });

  const timer = setTimeout(() => {
    if (!settled) {
      settled = true;
      rejectFn(new Error(`Timed out after ${timeoutMs}ms waiting for ${label}`));
    }
  }, timeoutMs);
  timer.unref?.();

  return {
    promise,
    resolve(value) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolveFn(value);
      }
    },
    reject(err) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        rejectFn(err);
      }
    },
    cleanup() {
      clearTimeout(timer);
    }
  };
}

/**
 * Polls PostgreSQL system views (`pg_stat_activity`, `pg_blocking_pids`, `pg_locks`)
 * until a competing session (`blockedAppName`) is genuinely blocked on a Lock owned by
 * `blockingPid`, or throws once `timeoutMs` expires.
 */
export async function waitForPgRowLockWait(
  observerDb,
  {
    blockingPid,
    blockedAppName,
    relationName = 'payment_orders',
    timeoutMs = 5000,
    pollIntervalMs = 15
  }
) {
  if (!blockingPid || !blockedAppName) {
    throw new Error('blockingPid and blockedAppName are required to observe PostgreSQL lock wait');
  }

  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const row = await observerDb.queryOne(
      `SELECT
         blocked.pid AS blocked_pid,
         blocked.wait_event_type,
         blocked.wait_event,
         blocked.state,
         blocked.query,
         blocking.pid AS blocking_pid
       FROM pg_stat_activity blocked
       JOIN LATERAL unnest(pg_blocking_pids(blocked.pid)) AS blocking_pid ON TRUE
       JOIN pg_stat_activity blocking ON blocking.pid = blocking_pid
       WHERE blocked.pid <> blocking.pid
         AND blocking.pid = $1
         AND blocked.application_name = $2
         AND blocked.state = 'active'
         AND blocked.wait_event_type = 'Lock'
         AND blocked.query ILIKE ('%' || $3 || '%')
         AND blocked.query ILIKE '%FOR UPDATE%'
         AND EXISTS (
           SELECT 1
           FROM pg_locks bl
           WHERE bl.pid = blocked.pid
             AND NOT bl.granted
             AND (bl.relation = to_regclass($3) OR bl.locktype IN ('transactionid', 'tuple'))
         )
       LIMIT 1`,
      [blockingPid, blockedAppName, relationName]
    );

    if (row && Number(row.blocking_pid) === Number(blockingPid) && Number(row.blocked_pid) !== Number(blockingPid)) {
      return {
        blockedPid: Number(row.blocked_pid),
        blockingPid: Number(row.blocking_pid),
        waitEventType: row.wait_event_type,
        waitEvent: row.wait_event,
        state: row.state,
        query: row.query || ''
      };
    }

    await new Promise((r) => setTimeout(r, pollIntervalMs));
  }

  throw new Error(
    `Timed out after ${timeoutMs}ms waiting for PostgreSQL session "${blockedAppName}" to block on Lock owned by PID ${blockingPid}`
  );
}
