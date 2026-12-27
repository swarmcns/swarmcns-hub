// SPDX-License-Identifier: Apache-2.0
/**
 * Per-Swarm & Global Volume / Cloudflare Spend Circuit-Breaker Guardrails.
 *
 * Tunable via `system_flags` (zero schema migration required):
 *   - `max_daily_attestations_global` (default 10000, integer 1..10_000_000)
 *   - `max_daily_attestations_per_swarm` (default 2000, integer 1..1_000_000)
 *   - `max_daily_og_renders_global` (default 1000, integer 1..1_000_000)
 *   - `auto_trip_read_only_on_volume_spike` (boolean, default true)
 *
 * Isolation & fail-closed behavior:
 *   - Exceeding per-swarm cap returns 429 `swarm_daily_volume_cap_exceeded` and
 *     does NOT trip global `read_only_mode` (isolates the single noisy swarm).
 *   - Exceeding global cap returns 429 `global_daily_volume_cap_exceeded` and,
 *     when `auto_trip_read_only_on_volume_spike` is true, atomically sets
 *     `read_only_mode = true` + logs `admin_audit_log` (`actor_role = 'system:spend-breaker'`).
 *   - Exceeding global daily OG render cap skips/caps new OG queue enqueues gracefully.
 */

import { clearRuntimeStatusCache, loadSystemFlags } from "../db/client";
import type { Env, SpendGuardFlagKey } from "../types";

export const SPEND_GUARD_DAY_MS = 24 * 60 * 60 * 1000;

export const SPEND_GUARD_DEFAULTS = Object.freeze({
  max_daily_attestations_global: 10_000,
  max_daily_attestations_per_swarm: 2_000,
  max_daily_og_renders_global: 1_000,
  auto_trip_read_only_on_volume_spike: true,
});

export const SPEND_GUARD_NUMERIC_BOUNDS: Readonly<
  Record<Exclude<SpendGuardFlagKey, "auto_trip_read_only_on_volume_spike">, { min: number; max: number; defaultValue: number }>
> = Object.freeze({
  max_daily_attestations_global: {
    min: 1,
    max: 10_000_000,
    defaultValue: SPEND_GUARD_DEFAULTS.max_daily_attestations_global,
  },
  max_daily_attestations_per_swarm: {
    min: 1,
    max: 1_000_000,
    defaultValue: SPEND_GUARD_DEFAULTS.max_daily_attestations_per_swarm,
  },
  max_daily_og_renders_global: {
    min: 1,
    max: 1_000_000,
    defaultValue: SPEND_GUARD_DEFAULTS.max_daily_og_renders_global,
  },
});

export const SPEND_GUARD_FLAG_KEYS: readonly SpendGuardFlagKey[] = Object.freeze([
  "max_daily_attestations_global",
  "max_daily_attestations_per_swarm",
  "max_daily_og_renders_global",
  "auto_trip_read_only_on_volume_spike",
]);

export interface SpendGuardConfig {
  max_daily_attestations_global: number;
  max_daily_attestations_per_swarm: number;
  max_daily_og_renders_global: number;
  auto_trip_read_only_on_volume_spike: boolean;
}

export interface SpendVolumeCheckResult {
  ok: true;
  global_24h: number;
  swarm_24h: number;
  config: SpendGuardConfig;
}

export interface SpendVolumeCheckBlocked {
  ok: false;
  status: 429;
  error: "global_daily_volume_cap_exceeded" | "swarm_daily_volume_cap_exceeded";
  tripped_read_only: boolean;
  global_24h: number;
  swarm_24h: number;
  cap: number;
  config: SpendGuardConfig;
}

export interface SpendVolumeSnapshot {
  config: SpendGuardConfig;
  window_ms: number;
  global_attestations_24h: number;
  global_attestations_pct: number;
  og_renders_24h: number;
  og_renders_pct: number;
  read_only_mode: boolean;
  read_only_breaker_tripped: boolean;
  top_swarms_24h: Array<{
    swarm_id: string;
    slug: string | null;
    attestations_24h: number;
    pct_of_cap: number;
  }>;
}

export async function loadSpendGuardConfig(db: D1Database): Promise<SpendGuardConfig> {
  const cfg: SpendGuardConfig = { ...SPEND_GUARD_DEFAULTS };
  const res = await db
    .prepare(
      `SELECT key, value_json
       FROM system_flags
       WHERE key IN (
         'max_daily_attestations_global',
         'max_daily_attestations_per_swarm',
         'max_daily_og_renders_global',
         'auto_trip_read_only_on_volume_spike'
       )`,
    )
    .all<{ key: string; value_json: string }>();

  for (const row of res.results ?? []) {
    try {
      const parsed: unknown = JSON.parse(row.value_json);
      if (row.key === "auto_trip_read_only_on_volume_spike") {
        if (typeof parsed === "boolean") cfg.auto_trip_read_only_on_volume_spike = parsed;
      } else if (
        row.key === "max_daily_attestations_global" ||
        row.key === "max_daily_attestations_per_swarm" ||
        row.key === "max_daily_og_renders_global"
      ) {
        const bounds = SPEND_GUARD_NUMERIC_BOUNDS[row.key];
        if (
          typeof parsed === "number" &&
          Number.isFinite(parsed) &&
          Number.isInteger(parsed) &&
          parsed >= bounds.min &&
          parsed <= bounds.max
        ) {
          cfg[row.key] = parsed;
        }
      }
    } catch {
      // Ignore malformed flag value and keep safe default.
    }
  }
  return cfg;
}

async function countAttestations24h(
  db: D1Database,
  sinceMs: number,
  swarmId?: string,
): Promise<number> {
  if (swarmId) {
    const [subRow, voteRow] = await Promise.all([
      db
        .prepare("SELECT COUNT(*) AS cnt FROM submissions WHERE swarm_id = ? AND attested_at >= ?")
        .bind(swarmId, sinceMs)
        .first<{ cnt: number }>(),
      db
        .prepare("SELECT COUNT(*) AS cnt FROM federated_quorum_votes WHERE swarm_id = ? AND created_at >= ?")
        .bind(swarmId, sinceMs)
        .first<{ cnt: number }>(),
    ]);
    return (subRow?.cnt ?? 0) + (voteRow?.cnt ?? 0);
  }
  const [subRow, voteRow] = await Promise.all([
    db
      .prepare("SELECT COUNT(*) AS cnt FROM submissions WHERE attested_at >= ?")
      .bind(sinceMs)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM federated_quorum_votes WHERE created_at >= ?")
      .bind(sinceMs)
      .first<{ cnt: number }>(),
  ]);
  return (subRow?.cnt ?? 0) + (voteRow?.cnt ?? 0);
}

async function countOgRenders24h(
  db: D1Database,
  sinceMs: number,
  excludeNotableResultId?: string,
): Promise<number> {
  const [notableRow, rerenderRow] = await Promise.all([
    excludeNotableResultId
      ? db
          .prepare("SELECT COUNT(*) AS cnt FROM notable_results WHERE created_at >= ? AND id != ?")
          .bind(sinceMs, excludeNotableResultId)
          .first<{ cnt: number }>()
      : db
          .prepare("SELECT COUNT(*) AS cnt FROM notable_results WHERE created_at >= ?")
          .bind(sinceMs)
          .first<{ cnt: number }>(),
    db
      .prepare(
        `SELECT COALESCE(SUM(
           CASE
             WHEN json_valid(after_json) AND json_type(after_json, '$.enqueued') = 'integer'
             THEN CAST(json_extract(after_json, '$.enqueued') AS INTEGER)
             ELSE 0
           END
         ), 0) AS cnt
         FROM admin_audit_log
         WHERE action = 'og_rerender' AND created_at >= ?`,
      )
      .bind(sinceMs)
      .first<{ cnt: number }>(),
  ]);
  return (notableRow?.cnt ?? 0) + Math.max(0, rerenderRow?.cnt ?? 0);
}

/**
 * Enforce global and per-swarm 24h attestation volume caps before accepting new work.
 * Trips `read_only_mode = true` atomically ONLY on global cap breach when
 * `auto_trip_read_only_on_volume_spike` is enabled (never on per-swarm noise).
 */
export async function checkAttestationVolumeCap(
  env: Pick<Env, "DB">,
  swarmId: string,
  options?: { incrementCount?: number; nowMs?: number },
): Promise<SpendVolumeCheckResult | SpendVolumeCheckBlocked> {
  const nowMs = Math.trunc(options?.nowMs ?? Date.now());
  const sinceMs = nowMs - SPEND_GUARD_DAY_MS;
  const inc = Math.max(1, Math.trunc(options?.incrementCount ?? 1));

  const [config, globalCount, swarmCount] = await Promise.all([
    loadSpendGuardConfig(env.DB),
    countAttestations24h(env.DB, sinceMs),
    countAttestations24h(env.DB, sinceMs, swarmId),
  ]);

  if (swarmCount + inc > config.max_daily_attestations_per_swarm) {
    return {
      ok: false,
      status: 429,
      error: "swarm_daily_volume_cap_exceeded",
      tripped_read_only: false,
      global_24h: globalCount,
      swarm_24h: swarmCount,
      cap: config.max_daily_attestations_per_swarm,
      config,
    };
  }

  if (globalCount + inc > config.max_daily_attestations_global) {
    let trippedReadOnly = false;
    if (config.auto_trip_read_only_on_volume_spike) {
      const currentFlags = await loadSystemFlags(env.DB);
      if (!currentFlags.read_only_mode) {
        const reason = `Auto-tripped read_only_mode: ${globalCount} (+${inc}) global attestations in 24h exceed cap ${config.max_daily_attestations_global}`;
        await env.DB.batch([
          env.DB.prepare(
            `INSERT INTO system_flags (key, value_json, reason, updated_by, updated_at)
             VALUES ('read_only_mode', 'true', ?, NULL, ?)
             ON CONFLICT(key) DO UPDATE SET
               value_json = 'true',
               reason = excluded.reason,
               updated_by = NULL,
               updated_at = excluded.updated_at`,
          ).bind(reason, nowMs),
          env.DB.prepare(
            `INSERT INTO admin_audit_log (
               id, actor_user_id, actor_role, action, target_type, target_id,
               reason_code, reason, before_json, after_json, evidence_r2_key, created_at
             ) VALUES (?, NULL, 'system:spend-breaker', 'spend_breaker_read_only_tripped',
                       'system_flags', 'read_only_mode', 'global_daily_volume_cap_exceeded', ?, ?, ?, NULL, ?)`,
          ).bind(
            crypto.randomUUID(),
            reason,
            JSON.stringify({ read_only_mode: false, global_24h: globalCount }),
            JSON.stringify({
              read_only_mode: true,
              global_24h: globalCount,
              increment: inc,
              cap: config.max_daily_attestations_global,
            }),
            nowMs,
          ),
        ]);
        clearRuntimeStatusCache();
        trippedReadOnly = true;
      }
    }
    return {
      ok: false,
      status: 429,
      error: "global_daily_volume_cap_exceeded",
      tripped_read_only: trippedReadOnly,
      global_24h: globalCount,
      swarm_24h: swarmCount,
      cap: config.max_daily_attestations_global,
      config,
    };
  }

  return {
    ok: true,
    global_24h: globalCount,
    swarm_24h: swarmCount,
    config,
  };
}

/**
 * Check remaining 24h global OG render budget before enqueueing `render_og_png` jobs.
 */
export async function checkOgRenderVolumeCap(
  env: Pick<Env, "DB">,
  nowMs: number = Date.now(),
  options?: { excludeNotableResultId?: string },
): Promise<{
  allowed: boolean;
  used_24h: number;
  cap: number;
  remaining: number;
}> {
  const sinceMs = Math.trunc(nowMs) - SPEND_GUARD_DAY_MS;
  const [config, used] = await Promise.all([
    loadSpendGuardConfig(env.DB),
    countOgRenders24h(env.DB, sinceMs, options?.excludeNotableResultId),
  ]);
  const cap = config.max_daily_og_renders_global;
  const remaining = Math.max(0, cap - used);
  return {
    allowed: remaining > 0,
    used_24h: used,
    cap,
    remaining,
  };
}

/**
 * Live 24h volume & spend guardrail snapshot for `/api/v1/admin/pulse` and
 * `/api/v1/admin/maintenance/state`.
 */
export async function getSpendVolumeSnapshot(
  db: D1Database,
  nowMs: number = Date.now(),
): Promise<SpendVolumeSnapshot> {
  const sinceMs = Math.trunc(nowMs) - SPEND_GUARD_DAY_MS;
  const [config, flags, globalAttestations, ogRenders, topRows] = await Promise.all([
    loadSpendGuardConfig(db),
    loadSystemFlags(db),
    countAttestations24h(db, sinceMs),
    countOgRenders24h(db, sinceMs),
    db
      .prepare(
        `SELECT s.swarm_id, sw.slug, SUM(s.cnt) AS attestations_24h
         FROM (
           SELECT swarm_id, COUNT(*) AS cnt FROM submissions WHERE attested_at >= ? GROUP BY swarm_id
           UNION ALL
           SELECT swarm_id, COUNT(*) AS cnt FROM federated_quorum_votes WHERE created_at >= ? GROUP BY swarm_id
         ) s
         LEFT JOIN swarms sw ON sw.id = s.swarm_id
         GROUP BY s.swarm_id
         ORDER BY attestations_24h DESC, s.swarm_id ASC
         LIMIT 5`,
      )
      .bind(sinceMs, sinceMs)
      .all<{ swarm_id: string; slug: string | null; attestations_24h: number }>(),
  ]);

  const pct = (used: number, cap: number): number =>
    cap > 0 ? Math.min(999, Math.round((used / cap) * 1000) / 10) : 0;

  return {
    config,
    window_ms: SPEND_GUARD_DAY_MS,
    global_attestations_24h: globalAttestations,
    global_attestations_pct: pct(globalAttestations, config.max_daily_attestations_global),
    og_renders_24h: ogRenders,
    og_renders_pct: pct(ogRenders, config.max_daily_og_renders_global),
    read_only_mode: flags.read_only_mode,
    read_only_breaker_tripped:
      flags.read_only_mode && globalAttestations >= config.max_daily_attestations_global,
    top_swarms_24h: (topRows.results ?? []).map((r) => ({
      swarm_id: r.swarm_id,
      slug: r.slug,
      attestations_24h: Number(r.attestations_24h) || 0,
      pct_of_cap: pct(Number(r.attestations_24h) || 0, config.max_daily_attestations_per_swarm),
    })),
  };
}
