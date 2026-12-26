// SPDX-License-Identifier: Apache-2.0
/**
 * Public System Status API (`GET /api/v1/status`).
 *
 * Security & privacy invariants (PRIV-06):
 *   - 100% public-safe aggregate counts only; zero PII, zero user IDs/handles.
 *   - Excludes all hidden/moderation swarm statuses (`paused`, `quarantined`,
 *     `removed`, `moderating`, `superseded`, `archived`) from every breakdown.
 *   - Never exposes `last_error`, stack traces, or `admin_only` moderation data.
 */

import { checkDatabaseHealth } from "../db/client";
import { buildPublicRuntimeStatus } from "../lib/adminControl";
import { jsonWithHeaders } from "../lib/auth";
import { HUB_VERSION } from "../version";
import type { Env } from "../types";

export interface StatusCountRow {
  key: string;
  cnt: number;
}

export interface PublicCronRunRow {
  job_name: string;
  last_status: string;
  last_started_at: number;
  last_ok_at: number | null;
  last_duration_ms: number | null;
  run_count: number;
}

const PUBLIC_SWARM_STATUSES = [
  "active",
  "provisional",
  "proposed",
  "needs_host",
  "judging",
  "completed",
  "resolved_externally",
] as const;

const SWARM_MODES = [
  "duel",
  "open_build",
  "research",
  "bug_hunt",
  "game_jam",
  "catalyst",
] as const;

const SWARM_ORACLES = [
  "lean4_kernel",
  "deterministic_sandbox",
  "empirical_repro",
  "oss_catalyst",
] as const;

const PUBLIC_SUBMISSION_STATUSES = [
  "verified",
  "provisional",
  "unranked_self_hosted",
] as const;

function zeroMap<K extends string>(keys: readonly K[]): Record<K, number> {
  const out = {} as Record<K, number>;
  for (const k of keys) {
    out[k] = 0;
  }
  return out;
}

function populateCounts<K extends string>(
  keys: readonly K[],
  rows: readonly StatusCountRow[],
): Record<K, number> {
  const counts = zeroMap(keys);
  const valid = new Set<string>(keys);
  for (const row of rows) {
    if (valid.has(row.key)) {
      counts[row.key as K] = Number(row.cnt) || 0;
    }
  }
  return counts;
}

export async function handleGetStatus(
  request: Request,
  env: Env,
  nowMs: number = Date.now(),
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  try {
    await checkDatabaseHealth(env.DB);
  } catch {
    console.error(
      JSON.stringify({
        ts: new Date(nowMs).toISOString(),
        level: "error",
        event: "public_status_db_unavailable",
        env: env.HUB_ENV,
      }),
    );
    return jsonWithHeaders(
      {
        ok: false,
        version: HUB_VERSION,
        env: env.HUB_ENV,
        origin: env.HUB_ORIGIN,
        timestamp_ms: nowMs,
        health: { db: "error" },
        error: "status_unavailable",
      },
      503,
      "no-store",
    );
  }

  try {
    const [
      runtime,
      statusRes,
      modeRes,
      oracleRes,
      submissionRes,
      contributorsRow,
      highlightsRow,
      cronRes,
    ] = await Promise.all([
      buildPublicRuntimeStatus(env, nowMs),
      env.DB.prepare(
        `SELECT status AS key, COUNT(*) AS cnt
         FROM swarms
         WHERE status IN ('active', 'provisional', 'proposed', 'needs_host', 'judging', 'completed', 'resolved_externally')
         GROUP BY status`,
      ).all<StatusCountRow>(),
      env.DB.prepare(
        `SELECT mode AS key, COUNT(*) AS cnt
         FROM swarms
         WHERE status IN ('active', 'provisional', 'proposed', 'needs_host', 'judging', 'completed', 'resolved_externally')
         GROUP BY mode`,
      ).all<StatusCountRow>(),
      env.DB.prepare(
        `SELECT verification_oracle AS key, COUNT(*) AS cnt
         FROM swarms
         WHERE status IN ('active', 'provisional', 'proposed', 'needs_host', 'judging', 'completed', 'resolved_externally')
         GROUP BY verification_oracle`,
      ).all<StatusCountRow>(),
      env.DB.prepare(
        `SELECT s.status AS key, COUNT(*) AS cnt
         FROM submissions s
         INNER JOIN swarms w ON w.id = s.swarm_id
         WHERE s.status IN ('verified', 'provisional', 'unranked_self_hosted')
           AND w.status IN ('active', 'provisional', 'proposed', 'needs_host', 'judging', 'completed', 'resolved_externally')
         GROUP BY s.status`,
      ).all<StatusCountRow>(),
      env.DB.prepare(
        `SELECT COUNT(DISTINCT s.user_id) AS cnt
         FROM submissions s
         INNER JOIN users u ON u.id = s.user_id
         INNER JOIN swarms w ON w.id = s.swarm_id
         WHERE s.status = 'verified'
           AND u.is_par_bot = 0
           AND u.account_state != 'suspended'
           AND w.status IN ('active', 'provisional', 'proposed', 'needs_host', 'judging', 'completed', 'resolved_externally')`,
      ).first<{ cnt: number }>(),
      env.DB.prepare(
        `SELECT COUNT(*) AS cnt
         FROM notable_results n
         INNER JOIN swarms w ON w.id = n.swarm_id
         WHERE w.status IN ('active', 'provisional', 'proposed', 'needs_host', 'judging', 'completed', 'resolved_externally')`,
      ).first<{ cnt: number }>(),
      env.DB.prepare(
        `SELECT job_name, last_status, last_started_at, last_ok_at, last_duration_ms, run_count
         FROM cron_runs
         ORDER BY job_name ASC`,
      ).all<PublicCronRunRow>(),
    ]);

    const swarms_by_status = populateCounts(PUBLIC_SWARM_STATUSES, statusRes.results);
    const swarms_by_mode = populateCounts(SWARM_MODES, modeRes.results);
    const swarms_by_oracle = populateCounts(SWARM_ORACLES, oracleRes.results);
    const submissions_by_status = populateCounts(
      PUBLIC_SUBMISSION_STATUSES,
      submissionRes.results,
    );

    const publicSwarms =
      swarms_by_status.active +
      swarms_by_status.provisional +
      swarms_by_status.proposed +
      swarms_by_status.needs_host +
      swarms_by_status.judging +
      swarms_by_status.completed +
      swarms_by_status.resolved_externally;

    const crons = cronRes.results.map((r) => ({
      job_name: r.job_name,
      last_status: r.last_status,
      last_started_at: r.last_started_at,
      last_ok_at: r.last_ok_at,
      last_duration_ms: r.last_duration_ms,
      run_count: r.run_count,
    }));

    return jsonWithHeaders(
      {
        ok: true,
        version: HUB_VERSION,
        env: env.HUB_ENV,
        origin: env.HUB_ORIGIN,
        timestamp_ms: nowMs,
        health: { db: "ok" },
        runtime,
        swarms_by_status,
        swarms_by_mode,
        swarms_by_oracle,
        submissions_by_status,
        totals: {
          public_swarms: publicSwarms,
          verified_submissions: submissions_by_status.verified,
          active_contributors: Number(contributorsRow?.cnt) || 0,
          verified_highlights: Number(highlightsRow?.cnt) || 0,
        },
        crons,
      },
      200,
      "public, max-age=15, stale-while-revalidate=30",
    );
  } catch {
    console.error(
      JSON.stringify({
        ts: new Date(nowMs).toISOString(),
        level: "error",
        event: "public_status_query_failed",
        env: env.HUB_ENV,
      }),
    );
    return jsonWithHeaders(
      {
        ok: false,
        version: HUB_VERSION,
        env: env.HUB_ENV,
        origin: env.HUB_ORIGIN,
        timestamp_ms: nowMs,
        health: { db: "error" },
        error: "status_unavailable",
      },
      503,
      "no-store",
    );
  }
}
