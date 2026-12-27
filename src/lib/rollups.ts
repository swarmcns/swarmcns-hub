// SPDX-License-Identifier: Apache-2.0
/**
 * Keyset-paged materialized rollup builders & readers for `leaderboard_rollups`
 * and `rig_rollups` (eliminating the legacy 2,000-row scan cap).
 */

import { base64UrlDecode, base64UrlEncode, decodeUtf8Strict, encodeUtf8 } from "./crypto";
import { extractRigBadgesFromJson } from "./cred";
import type { Env } from "../types";

export type RollupName = "leaderboard_rollups" | "rig_rollups";
type RollupEnv = Pick<Env, "HUB_ENV"> & Partial<Pick<Env, "HUB_SYNC_QUEUE">>;

const ROLLUP_REFRESH_DEBOUNCE_MS = 30_000;
let lastRollupRefreshEnqueueMs = 0;
let inflightLeaderboardRebuild: Promise<RollupRefreshResult> | null = null;
let inflightRigRebuild: Promise<RollupRefreshResult> | null = null;
let lastKnownLeaderboardSum: { refreshedAt: number; sumDelta: number } | null = null;

export function clearRollupRefreshDebounceCache(): void {
  lastRollupRefreshEnqueueMs = 0;
  lastKnownLeaderboardSum = null;
}

/**
 * Mark one or both materialized rollups dirty in `rollup_watermarks` so the
 * next reader or scheduled tick refreshes them.
 */
export async function invalidateRollupWatermarks(
  db: D1Database,
  targets: readonly RollupName[] = ["leaderboard_rollups", "rig_rollups"],
): Promise<void> {
  const stmts: D1PreparedStatement[] = [];
  for (const name of targets) {
    stmts.push(
      db
        .prepare(
          `INSERT INTO rollup_watermarks (rollup_name, last_source_ts, source_row_count, refreshed_at)
           VALUES (?, 0, -1, 0)
           ON CONFLICT(rollup_name) DO UPDATE SET
             source_row_count = -1,
             refreshed_at = 0`,
        )
        .bind(name),
    );
  }
  if (stmts.length > 0) {
    await db.batch(stmts);
  }
  if (targets.includes("leaderboard_rollups")) {
    lastKnownLeaderboardSum = null;
  }
}

export async function enqueueRollupRefreshDebounced(
  env: RollupEnv | undefined,
  nowMs: number = Date.now(),
): Promise<boolean> {
  if (!env?.HUB_SYNC_QUEUE || typeof env.HUB_SYNC_QUEUE.send !== "function") {
    return false;
  }
  if (nowMs - lastRollupRefreshEnqueueMs < ROLLUP_REFRESH_DEBOUNCE_MS) {
    return false;
  }
  lastRollupRefreshEnqueueMs = nowMs;
  try {
    await env.HUB_SYNC_QUEUE.send({
      kind: "refresh_rollups",
      enqueued_at: Math.trunc(nowMs),
    });
    return true;
  } catch {
    lastRollupRefreshEnqueueMs = 0;
    return false;
  }
}

/**
 * Build a safe SQLite FTS5 MATCH expression from arbitrary search text.
 * Quotes every extracted Unicode alphanumeric token (grouping punctuation-joined
 * words such as `gamma-rig` or `owner/repo` as adjacent phrase prefixes) so
 * wildcards (`%`), quotes, and FTS5 operators (`AND`/`OR`/`NOT`/`NEAR`) never
 * cause syntax errors or full-table wildcard matches.
 * Returns `null` when no alphanumeric token exists.
 */
export function buildSafeFtsQuery(rawQuery: string): string | null {
  const normalized = rawQuery.normalize("NFKC").trim();
  if (normalized.length === 0) return null;
  const words = normalized.split(/\s+/).slice(0, 8);
  const clauses: string[] = [];
  for (const word of words) {
    const parts = word.match(/[\p{L}\p{N}]+/gu);
    if (!parts || parts.length === 0) continue;
    const phrase = parts.slice(0, 6).join(" ");
    clauses.push(`"${phrase}"*`);
  }
  if (clauses.length === 0) return null;
  return [...new Set(clauses)].join(" ");
}

export function encodeOpaqueCursor(payload: Record<string, unknown>): string {
  return base64UrlEncode(encodeUtf8(JSON.stringify(payload)));
}

export function decodeOpaqueCursor(raw: string): Record<string, unknown> | null {
  if (raw.length === 0 || raw.length > 512) return null;
  try {
    const parsed: unknown = JSON.parse(decodeUtf8Strict(base64UrlDecode(raw)));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

const KEYSET_PAGE_SIZE = 500;
const BATCH_CHUNK_SIZE = 250;
const ROLLUP_MAX_AGE_MS = 15 * 60 * 1000;

export interface RollupRefreshResult {
  rollup: "leaderboard_rollups" | "rig_rollups";
  source_rows_scanned: number;
  rollup_rows_written: number;
  last_source_ts: number;
  refreshed_at: number;
}

export interface AllRollupsRefreshResult {
  leaderboard: RollupRefreshResult;
  rigs: RollupRefreshResult;
}

export interface WatermarkRow {
  rollup_name: string;
  last_source_ts: number;
  source_row_count: number;
  refreshed_at: number;
}

interface CredLedgerSourceRow {
  id: string;
  user_id: string;
  submission_id: string | null;
  axis: string;
  delta: number;
  created_at: number;
  swarm_mode: string;
  swarm_oracle: string;
  weight_class: string | null;
}

interface RigSourceRow {
  id: string;
  user_id: string;
  rig_json: string;
  verified_cost_usd_micros: number | null;
  swarm_mode: string;
  swarm_oracle: string;
  weight_class: string;
  effective_ts: number;
}

export interface RigRollupEntry {
  rig: string;
  verified_solves: number;
  unique_users: number;
  median_cost_usd_micros: number | null;
  modes: string[];
}

export interface DomainRollupRow {
  user_id: string;
  github_id: number;
  handle: string;
  display_name: string | null;
  avatar_url: string | null;
  eligibility_tier: string;
  score: number;
  verified_count: number;
  duelist_cred: number;
  builder_cred: number;
  skeptic_cred: number;
  host_cred: number;
  total_cred: number;
  community_cred: number;
  rig_badges_json: string;
}

function computeMedian(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return sorted[mid] ?? null;
  }
  const low = sorted[mid - 1];
  const high = sorted[mid];
  if (low === undefined || high === undefined) return null;
  return Math.round((low + high) / 2);
}

async function execBatched(
  db: D1Database,
  statements: D1PreparedStatement[],
): Promise<void> {
  for (let i = 0; i < statements.length; i += BATCH_CHUNK_SIZE) {
    const chunk = statements.slice(i, i + BATCH_CHUNK_SIZE);
    if (chunk.length > 0) {
      await db.batch(chunk);
    }
  }
}

export function buildRigScopeKey(
  mode: string | null,
  oracle: string | null,
  weightClass: string | null,
): string {
  const parts: string[] = [];
  if (mode) parts.push(`m:${mode}`);
  if (oracle) parts.push(`o:${oracle}`);
  if (weightClass) parts.push(`w:${weightClass}`);
  return parts.length === 0 ? "all" : parts.join("|");
}

function expandRigScopeKeys(
  mode: string,
  oracle: string,
  weightClass: string,
): string[] {
  return [
    "all",
    `m:${mode}`,
    `o:${oracle}`,
    `w:${weightClass}`,
    `m:${mode}|o:${oracle}`,
    `m:${mode}|w:${weightClass}`,
    `o:${oracle}|w:${weightClass}`,
    `m:${mode}|o:${oracle}|w:${weightClass}`,
  ];
}

function matchingDomains(row: CredLedgerSourceRow): string[] {
  const domains: string[] = ["all"];
  if (row.swarm_mode === "duel") domains.push("duels");
  if (row.swarm_oracle === "lean4_kernel") domains.push("lean4");
  if (row.swarm_mode === "open_build" || row.swarm_mode === "catalyst") {
    domains.push("oss_catalyst");
  }
  if (row.axis === "skeptic" || row.swarm_mode === "bug_hunt") {
    domains.push("bug_hunts");
  }
  if (row.swarm_oracle === "empirical_repro") domains.push("empirical");
  return domains;
}

/**
 * Resolve a canonical materialized `board_key` when the filter tuple matches one
 * of the pre-materialized boards; returns `null` for multi-dimensional ad-hoc filters.
 */
export function resolveMaterializedDomainBoardKey(params: {
  domain: string | null;
  mode: string | null;
  oracle: string | null;
  weightClass: string | null;
  axis: string;
}): string | null {
  const { domain, mode, oracle, weightClass, axis } = params;
  const activeDims =
    (domain !== null ? 1 : 0) +
    (mode !== null ? 1 : 0) +
    (oracle !== null ? 1 : 0) +
    (weightClass !== null ? 1 : 0);

  if (activeDims === 0) {
    return `domain:all|axis:${axis}`;
  }
  if (activeDims === 1) {
    if (domain !== null) return `domain:${domain}|axis:${axis}`;
    if (mode !== null) return `mode:${mode}|axis:${axis}`;
    if (oracle !== null) return `oracle:${oracle}|axis:${axis}`;
    if (weightClass !== null) return `wc:${weightClass}|axis:${axis}`;
  }
  return null;
}

async function readWatermark(
  db: D1Database,
  rollupName: "leaderboard_rollups" | "rig_rollups",
): Promise<WatermarkRow | null> {
  return db
    .prepare(
      `SELECT rollup_name, last_source_ts, source_row_count, refreshed_at
       FROM rollup_watermarks
       WHERE rollup_name = ?`,
    )
    .bind(rollupName)
    .first<WatermarkRow>();
}

async function readLeaderboardSourceWatermark(
  db: D1Database,
): Promise<{ cnt: number; max_ts: number; sum_delta: number }> {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS cnt,
              COALESCE(MAX(MAX(c.created_at, u.updated_at, w.updated_at)), 0) AS max_ts,
              COALESCE(SUM(c.delta), 0) AS sum_delta
       FROM cred_ledger c
       INNER JOIN users u ON u.id = c.user_id
       INNER JOIN swarms w ON w.id = c.swarm_id
       WHERE c.bucket = 'ranked'
         AND c.settlement_state = 'settled'
         AND u.is_par_bot = 0
         AND u.account_state != 'suspended'
         AND w.status NOT IN ('moderating', 'quarantined', 'removed')`,
    )
    .first<{ cnt: number; max_ts: number; sum_delta: number }>();
  return {
    cnt: Number(row?.cnt) || 0,
    max_ts: Number(row?.max_ts) || 0,
    sum_delta: Number(row?.sum_delta) || 0,
  };
}

async function readRigSourceWatermark(
  db: D1Database,
): Promise<{ cnt: number; max_ts: number }> {
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS cnt,
              COALESCE(MAX(MAX(COALESCE(s.verified_at, s.attested_at), u.updated_at, w.updated_at)), 0) AS max_ts
       FROM submissions s
       INNER JOIN swarms w ON w.id = s.swarm_id
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.status = 'verified'
         AND s.passed = 1
         AND s.eval_trust IN ('ci_oidc_verified', 'federated_attested')
         AND u.account_state != 'suspended'
         AND u.is_par_bot = 0
         AND w.status NOT IN ('moderating', 'quarantined', 'removed')`,
    )
    .first<{ cnt: number; max_ts: number }>();
  return {
    cnt: Number(row?.cnt) || 0,
    max_ts: Number(row?.max_ts) || 0,
  };
}

/**
 * Keyset-paged full rebuild of `leaderboard_rollups` (zero row cap).
 */
export async function refreshLeaderboardRollups(
  db: D1Database,
  nowMs: number = Date.now(),
): Promise<RollupRefreshResult> {
  if (inflightLeaderboardRebuild) {
    return inflightLeaderboardRebuild;
  }
  const run = runRefreshLeaderboardRollups(db, nowMs).finally(() => {
    inflightLeaderboardRebuild = null;
  });
  inflightLeaderboardRebuild = run;
  return run;
}

async function runRefreshLeaderboardRollups(
  db: D1Database,
  nowMs: number,
): Promise<RollupRefreshResult> {
  const ts = Math.trunc(nowMs);
  const buckets = new Map<string, { score: number; subs: Set<string> }>();
  let cursorId = "";
  let scanned = 0;
  let lastSourceTs = 0;
  let sumDelta = 0;

  while (true) {
    const page = await db
      .prepare(
        `SELECT c.id, c.user_id, c.submission_id, c.axis, c.delta,
                MAX(c.created_at, u.updated_at, w.updated_at) AS created_at,
                w.mode AS swarm_mode, w.verification_oracle AS swarm_oracle,
                s.weight_class
         FROM cred_ledger c
         INNER JOIN users u ON u.id = c.user_id
         INNER JOIN swarms w ON w.id = c.swarm_id
         LEFT JOIN submissions s ON s.id = c.submission_id
         WHERE c.id > ?
           AND c.bucket = 'ranked'
           AND c.settlement_state = 'settled'
           AND u.is_par_bot = 0
           AND u.account_state != 'suspended'
           AND w.status NOT IN ('moderating', 'quarantined', 'removed')
         ORDER BY c.id ASC
         LIMIT ?`,
      )
      .bind(cursorId, KEYSET_PAGE_SIZE)
      .all<CredLedgerSourceRow>();

    if (page.results.length === 0) break;

    for (const row of page.results) {
      scanned += 1;
      cursorId = row.id;
      sumDelta += Number(row.delta) || 0;
      if (row.created_at > lastSourceTs) {
        lastSourceTs = row.created_at;
      }

      const axes = row.axis === "overall" ? ["overall"] : ["overall", row.axis];
      const boardPrefixes: string[] = [];
      for (const dom of matchingDomains(row)) {
        boardPrefixes.push(`domain:${dom}`);
      }
      boardPrefixes.push(`mode:${row.swarm_mode}`);
      boardPrefixes.push(`oracle:${row.swarm_oracle}`);
      if (row.weight_class) {
        boardPrefixes.push(`wc:${row.weight_class}`);
      }

      for (const prefix of boardPrefixes) {
        for (const ax of axes) {
          const mapKey = `${prefix}|axis:${ax}\0${row.user_id}`;
          let agg = buckets.get(mapKey);
          if (!agg) {
            agg = { score: 0, subs: new Set<string>() };
            buckets.set(mapKey, agg);
          }
          agg.score += Number(row.delta) || 0;
          if (row.submission_id) {
            agg.subs.add(row.submission_id);
          }
        }
      }
    }

    if (page.results.length < KEYSET_PAGE_SIZE) break;
  }

  const upsertStmts: D1PreparedStatement[] = [];
  for (const [mapKey, agg] of buckets.entries()) {
    const sep = mapKey.indexOf("\0");
    if (sep <= 0) continue;
    const boardKey = mapKey.slice(0, sep);
    const userId = mapKey.slice(sep + 1);
    upsertStmts.push(
      db
        .prepare(
          `INSERT INTO leaderboard_rollups (board_key, user_id, score, verified_count, updated_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(board_key, user_id) DO UPDATE SET
             score = excluded.score,
             verified_count = excluded.verified_count,
             updated_at = excluded.updated_at
           WHERE excluded.updated_at >= leaderboard_rollups.updated_at`,
        )
        .bind(boardKey, userId, agg.score, agg.subs.size, ts),
    );
  }

  await execBatched(db, upsertStmts);
  await db.batch([
    db
      .prepare(
        `DELETE FROM leaderboard_rollups
         WHERE updated_at < ?
           AND COALESCE((SELECT refreshed_at FROM rollup_watermarks WHERE rollup_name = 'leaderboard_rollups'), 0) <= ?`,
      )
      .bind(ts, ts),
    db
      .prepare(
        `INSERT INTO rollup_watermarks (rollup_name, last_source_ts, source_row_count, refreshed_at)
         VALUES ('leaderboard_rollups', ?, ?, ?)
         ON CONFLICT(rollup_name) DO UPDATE SET
           last_source_ts = excluded.last_source_ts,
           source_row_count = excluded.source_row_count,
           refreshed_at = excluded.refreshed_at
         WHERE excluded.refreshed_at >= rollup_watermarks.refreshed_at`,
      )
      .bind(lastSourceTs, scanned, ts),
  ]);
  lastKnownLeaderboardSum = { refreshedAt: ts, sumDelta };

  return {
    rollup: "leaderboard_rollups",
    source_rows_scanned: scanned,
    rollup_rows_written: upsertStmts.length,
    last_source_ts: lastSourceTs,
    refreshed_at: ts,
  };
}

/**
 * Keyset-paged full rebuild of `rig_rollups` across ALL verified submissions (zero 2,000-row cap).
 */
export async function refreshRigRollups(
  db: D1Database,
  nowMs: number = Date.now(),
): Promise<RollupRefreshResult> {
  if (inflightRigRebuild) {
    return inflightRigRebuild;
  }
  const run = runRefreshRigRollups(db, nowMs).finally(() => {
    inflightRigRebuild = null;
  });
  inflightRigRebuild = run;
  return run;
}

async function runRefreshRigRollups(
  db: D1Database,
  nowMs: number,
): Promise<RollupRefreshResult> {
  const ts = Math.trunc(nowMs);
  interface RigAgg {
    verifiedSolves: number;
    users: Set<string>;
    costs: number[];
    modeCounts: Map<string, number>;
  }
  const byScopeRig = new Map<string, RigAgg>();
  let cursorId = "";
  let scanned = 0;
  let lastSourceTs = 0;

  while (true) {
    const page = await db
      .prepare(
        `SELECT s.id, s.user_id, s.rig_json, s.verified_cost_usd_micros,
                w.mode AS swarm_mode, w.verification_oracle AS swarm_oracle,
                s.weight_class,
                MAX(COALESCE(s.verified_at, s.attested_at), u.updated_at, w.updated_at) AS effective_ts
         FROM submissions s
         INNER JOIN swarms w ON w.id = s.swarm_id
         INNER JOIN users u ON u.id = s.user_id
         WHERE s.id > ?
           AND s.status = 'verified'
           AND s.passed = 1
           AND s.eval_trust IN ('ci_oidc_verified', 'federated_attested')
           AND u.account_state != 'suspended'
           AND u.is_par_bot = 0
           AND w.status NOT IN ('moderating', 'quarantined', 'removed')
         ORDER BY s.id ASC
         LIMIT ?`,
      )
      .bind(cursorId, KEYSET_PAGE_SIZE)
      .all<RigSourceRow>();

    if (page.results.length === 0) break;

    for (const row of page.results) {
      scanned += 1;
      cursorId = row.id;
      if (row.effective_ts > lastSourceTs) {
        lastSourceTs = row.effective_ts;
      }

      const badges = extractRigBadgesFromJson(row.rig_json);
      if (badges.length === 0) continue;

      const scopes = expandRigScopeKeys(
        row.swarm_mode,
        row.swarm_oracle,
        row.weight_class,
      );

      for (const scopeKey of scopes) {
        for (const rig of badges) {
          const mapKey = `${scopeKey}\0${rig}`;
          let agg = byScopeRig.get(mapKey);
          if (!agg) {
            agg = {
              verifiedSolves: 0,
              users: new Set<string>(),
              costs: [],
              modeCounts: new Map<string, number>(),
            };
            byScopeRig.set(mapKey, agg);
          }
          agg.verifiedSolves += 1;
          agg.users.add(row.user_id);
          if (
            typeof row.verified_cost_usd_micros === "number" &&
            Number.isFinite(row.verified_cost_usd_micros) &&
            row.verified_cost_usd_micros >= 0
          ) {
            agg.costs.push(row.verified_cost_usd_micros);
          }
          agg.modeCounts.set(
            row.swarm_mode,
            (agg.modeCounts.get(row.swarm_mode) ?? 0) + 1,
          );
        }
      }
    }

    if (page.results.length < KEYSET_PAGE_SIZE) break;
  }

  const upsertStmts: D1PreparedStatement[] = [];
  for (const [mapKey, agg] of byScopeRig.entries()) {
    const sep = mapKey.indexOf("\0");
    if (sep <= 0) continue;
    const scopeKey = mapKey.slice(0, sep);
    const rig = mapKey.slice(sep + 1);
    const modes = [...agg.modeCounts.entries()]
      .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(([m]) => m);

    upsertStmts.push(
      db
        .prepare(
          `INSERT INTO rig_rollups (
             scope_key, rig, verified_solves, unique_users, median_cost_usd_micros, modes_json, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(scope_key, rig) DO UPDATE SET
             verified_solves = excluded.verified_solves,
             unique_users = excluded.unique_users,
             median_cost_usd_micros = excluded.median_cost_usd_micros,
             modes_json = excluded.modes_json,
             updated_at = excluded.updated_at
           WHERE excluded.updated_at >= rig_rollups.updated_at`,
        )
        .bind(
          scopeKey,
          rig,
          agg.verifiedSolves,
          agg.users.size,
          computeMedian(agg.costs),
          JSON.stringify(modes),
          ts,
        ),
    );
  }

  await execBatched(db, upsertStmts);
  await db.batch([
    db
      .prepare(
        `DELETE FROM rig_rollups
         WHERE updated_at < ?
           AND COALESCE((SELECT refreshed_at FROM rollup_watermarks WHERE rollup_name = 'rig_rollups'), 0) <= ?`,
      )
      .bind(ts, ts),
    db
      .prepare(
        `INSERT INTO rollup_watermarks (rollup_name, last_source_ts, source_row_count, refreshed_at)
         VALUES ('rig_rollups', ?, ?, ?)
         ON CONFLICT(rollup_name) DO UPDATE SET
           last_source_ts = excluded.last_source_ts,
           source_row_count = excluded.source_row_count,
           refreshed_at = excluded.refreshed_at
         WHERE excluded.refreshed_at >= rollup_watermarks.refreshed_at`,
      )
      .bind(lastSourceTs, scanned, ts),
  ]);

  return {
    rollup: "rig_rollups",
    source_rows_scanned: scanned,
    rollup_rows_written: upsertStmts.length,
    last_source_ts: lastSourceTs,
    refreshed_at: ts,
  };
}

export async function refreshAllRollups(
  db: D1Database,
  nowMs: number = Date.now(),
): Promise<AllRollupsRefreshResult> {
  const leaderboard = await refreshLeaderboardRollups(db, nowMs);
  const rigs = await refreshRigRollups(db, nowMs);
  return { leaderboard, rigs };
}

async function ensureRigRollupsFresh(
  db: D1Database,
  nowMs: number,
  env?: RollupEnv,
): Promise<void> {
  const [wm, src] = await Promise.all([
    readWatermark(db, "rig_rollups"),
    readRigSourceWatermark(db),
  ]);
  const isFresh =
    wm !== null &&
    wm.refreshed_at > 0 &&
    wm.source_row_count === src.cnt &&
    wm.last_source_ts === src.max_ts &&
    nowMs - wm.refreshed_at < ROLLUP_MAX_AGE_MS;
  if (isFresh) return;

  const canAsyncRefresh =
    wm !== null &&
    env !== undefined &&
    env.HUB_ENV !== "test" &&
    Boolean(env.HUB_SYNC_QUEUE && typeof env.HUB_SYNC_QUEUE.send === "function");
  if (canAsyncRefresh) {
    await enqueueRollupRefreshDebounced(env, nowMs);
    return;
  }
  await refreshRigRollups(db, nowMs);
}

async function ensureLeaderboardRollupsFresh(
  db: D1Database,
  nowMs: number,
  env?: RollupEnv,
): Promise<void> {
  const [wm, src] = await Promise.all([
    readWatermark(db, "leaderboard_rollups"),
    readLeaderboardSourceWatermark(db),
  ]);
  const sumMatches =
    lastKnownLeaderboardSum === null ||
    wm === null ||
    lastKnownLeaderboardSum.refreshedAt !== wm.refreshed_at ||
    lastKnownLeaderboardSum.sumDelta === src.sum_delta;
  const isFresh =
    wm !== null &&
    wm.refreshed_at > 0 &&
    wm.source_row_count === src.cnt &&
    wm.last_source_ts === src.max_ts &&
    sumMatches &&
    nowMs - wm.refreshed_at < ROLLUP_MAX_AGE_MS;
  if (isFresh) return;

  const canAsyncRefresh =
    wm !== null &&
    env !== undefined &&
    env.HUB_ENV !== "test" &&
    Boolean(env.HUB_SYNC_QUEUE && typeof env.HUB_SYNC_QUEUE.send === "function");
  if (canAsyncRefresh) {
    await enqueueRollupRefreshDebounced(env, nowMs);
    return;
  }
  await refreshLeaderboardRollups(db, nowMs);
}

function parseModesJson(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((m): m is string => typeof m === "string");
    }
  } catch {
    return [];
  }
  return [];
}

/**
 * Query materialized `rig_rollups` (auto-refreshing if stale vs watermark).
 * Supports keyset cursor `(verified_solves, median_cost_usd_micros, rig)` or bounded offset.
 */
export async function queryRigRollupsOrRefresh(
  db: D1Database,
  params: {
    mode: string | null;
    oracle: string | null;
    weightClass: string | null;
    qLower: string | null;
    limit: number;
    offset: number;
    cursor?: { verified_solves: number; median_cost_usd_micros: number | null; rig: string } | null;
    nowMs?: number;
    env?: RollupEnv;
  },
): Promise<{ entries: RigRollupEntry[]; total: number; has_more: boolean }> {
  const nowMs = params.nowMs ?? Date.now();
  await ensureRigRollupsFresh(db, nowMs, params.env);

  const scopeKey = buildRigScopeKey(params.mode, params.oracle, params.weightClass);
  const qLower = params.qLower;

  const countRow = await db
    .prepare(
      `SELECT COUNT(*) AS cnt
       FROM rig_rollups
       WHERE scope_key = ?
         AND (
           ? IS NULL
           OR instr(lower(rig), ?) > 0
           OR instr(lower(modes_json), ?) > 0
         )`,
    )
    .bind(scopeKey, qLower, qLower, qLower)
    .first<{ cnt: number }>();
  const total = Number(countRow?.cnt) || 0;

  interface RawRigRow {
    rig: string;
    verified_solves: number;
    unique_users: number;
    median_cost_usd_micros: number | null;
    modes_json: string;
  }

  let res: D1Result<RawRigRow>;
  if (params.cursor) {
    const curCostIsNull = params.cursor.median_cost_usd_micros === null ? 1 : 0;
    const curCostVal = params.cursor.median_cost_usd_micros ?? 0;
    res = await db
      .prepare(
        `SELECT rig, verified_solves, unique_users, median_cost_usd_micros, modes_json
         FROM rig_rollups
         WHERE scope_key = ?
           AND (
             ? IS NULL
             OR instr(lower(rig), ?) > 0
             OR instr(lower(modes_json), ?) > 0
           )
           AND (
             verified_solves < ?
             OR (
               verified_solves = ?
               AND (
                 (median_cost_usd_micros IS NULL) > ?
                 OR (
                   (median_cost_usd_micros IS NULL) = ?
                   AND (
                     (? = 0 AND median_cost_usd_micros > ?)
                     OR (COALESCE(median_cost_usd_micros, 0) = ? AND rig > ?)
                   )
                 )
               )
             )
           )
         ORDER BY verified_solves DESC,
                  (median_cost_usd_micros IS NULL) ASC,
                  median_cost_usd_micros ASC,
                  rig ASC
         LIMIT ?`,
      )
      .bind(
        scopeKey,
        qLower, qLower, qLower,
        params.cursor.verified_solves,
        params.cursor.verified_solves,
        curCostIsNull,
        curCostIsNull,
        curCostIsNull,
        curCostVal,
        curCostVal,
        params.cursor.rig,
        params.limit + 1,
      )
      .all<RawRigRow>();
  } else {
    res = await db
      .prepare(
        `SELECT rig, verified_solves, unique_users, median_cost_usd_micros, modes_json
         FROM rig_rollups
         WHERE scope_key = ?
           AND (
             ? IS NULL
             OR instr(lower(rig), ?) > 0
             OR instr(lower(modes_json), ?) > 0
           )
         ORDER BY verified_solves DESC,
                  (median_cost_usd_micros IS NULL) ASC,
                  median_cost_usd_micros ASC,
                  rig ASC
         LIMIT ? OFFSET ?`,
      )
      .bind(scopeKey, qLower, qLower, qLower, params.limit + 1, params.offset)
      .all<RawRigRow>();
  }

  const hasMore = res.results.length > params.limit;
  const sliced = hasMore ? res.results.slice(0, params.limit) : res.results;
  const entries: RigRollupEntry[] = sliced.map((r) => ({
    rig: r.rig,
    verified_solves: Number(r.verified_solves) || 0,
    unique_users: Number(r.unique_users) || 0,
    median_cost_usd_micros:
      r.median_cost_usd_micros === null ? null : Number(r.median_cost_usd_micros),
    modes: parseModesJson(r.modes_json),
  }));

  return { entries, total, has_more: hasMore };
}

/**
 * Query materialized `leaderboard_rollups` for domain/mode/oracle/weight_class boards
 * (auto-refreshing if stale vs watermark). Falls back to exact untruncated SQL aggregation
 * when multiple filter dimensions are combined simultaneously.
 */
export async function queryDomainRollupsOrRefresh(
  db: D1Database,
  params: {
    domain: string | null;
    mode: string | null;
    oracle: string | null;
    axis: string;
    weightClass: string | null;
    ftsQuery: string | null;
    limit: number;
    offset: number;
    cursor?: { score: number; verified_count: number; user_id: string } | null;
    nowMs?: number;
    env?: RollupEnv;
  },
): Promise<{ rows: DomainRollupRow[]; total: number; has_more: boolean }> {
  const nowMs = params.nowMs ?? Date.now();
  const boardKey = resolveMaterializedDomainBoardKey({
    domain: params.domain,
    mode: params.mode,
    oracle: params.oracle,
    weightClass: params.weightClass,
    axis: params.axis,
  });

  if (boardKey !== null) {
    await ensureLeaderboardRollupsFresh(db, nowMs, params.env);

    const countRow =
      params.ftsQuery !== null
        ? await db
            .prepare(
              `SELECT COUNT(*) AS cnt
               FROM leaderboard_rollups r
               INNER JOIN users u ON u.id = r.user_id
               INNER JOIN users_fts f ON f.rowid = u.rowid
               WHERE r.board_key = ?
                 AND u.is_par_bot = 0
                 AND u.account_state != 'suspended'
                 AND users_fts MATCH ?`,
            )
            .bind(boardKey, params.ftsQuery)
            .first<{ cnt: number }>()
        : await db
            .prepare(
              `SELECT COUNT(*) AS cnt
               FROM leaderboard_rollups r
               INNER JOIN users u ON u.id = r.user_id
               WHERE r.board_key = ?
                 AND u.is_par_bot = 0
                 AND u.account_state != 'suspended'`,
            )
            .bind(boardKey)
            .first<{ cnt: number }>();

    const total = Number(countRow?.cnt) || 0;
    let res: D1Result<DomainRollupRow>;

    if (params.cursor) {
      res =
        params.ftsQuery !== null
          ? await db
              .prepare(
                `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                        u.eligibility_tier, r.score, r.verified_count,
                        u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                        u.total_cred, u.community_cred, u.rig_badges_json
                 FROM leaderboard_rollups r
                 INNER JOIN users u ON u.id = r.user_id
                 INNER JOIN users_fts f ON f.rowid = u.rowid
                 WHERE r.board_key = ?
                   AND u.is_par_bot = 0
                   AND u.account_state != 'suspended'
                   AND users_fts MATCH ?
                   AND (
                     r.score < ?
                     OR (r.score = ? AND r.verified_count < ?)
                     OR (r.score = ? AND r.verified_count = ? AND r.user_id > ?)
                   )
                 ORDER BY r.score DESC, r.verified_count DESC, r.user_id ASC
                 LIMIT ?`,
              )
              .bind(
                boardKey,
                params.ftsQuery,
                params.cursor.score,
                params.cursor.score,
                params.cursor.verified_count,
                params.cursor.score,
                params.cursor.verified_count,
                params.cursor.user_id,
                params.limit + 1,
              )
              .all<DomainRollupRow>()
          : await db
              .prepare(
                `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                        u.eligibility_tier, r.score, r.verified_count,
                        u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                        u.total_cred, u.community_cred, u.rig_badges_json
                 FROM leaderboard_rollups r
                 INNER JOIN users u ON u.id = r.user_id
                 WHERE r.board_key = ?
                   AND u.is_par_bot = 0
                   AND u.account_state != 'suspended'
                   AND (
                     r.score < ?
                     OR (r.score = ? AND r.verified_count < ?)
                     OR (r.score = ? AND r.verified_count = ? AND r.user_id > ?)
                   )
                 ORDER BY r.score DESC, r.verified_count DESC, r.user_id ASC
                 LIMIT ?`,
              )
              .bind(
                boardKey,
                params.cursor.score,
                params.cursor.score,
                params.cursor.verified_count,
                params.cursor.score,
                params.cursor.verified_count,
                params.cursor.user_id,
                params.limit + 1,
              )
              .all<DomainRollupRow>();
    } else {
      res =
        params.ftsQuery !== null
          ? await db
              .prepare(
                `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                        u.eligibility_tier, r.score, r.verified_count,
                        u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                        u.total_cred, u.community_cred, u.rig_badges_json
                 FROM leaderboard_rollups r
                 INNER JOIN users u ON u.id = r.user_id
                 INNER JOIN users_fts f ON f.rowid = u.rowid
                 WHERE r.board_key = ?
                   AND u.is_par_bot = 0
                   AND u.account_state != 'suspended'
                   AND users_fts MATCH ?
                 ORDER BY r.score DESC, r.verified_count DESC, r.user_id ASC
                 LIMIT ? OFFSET ?`,
              )
              .bind(boardKey, params.ftsQuery, params.limit + 1, params.offset)
              .all<DomainRollupRow>()
          : await db
              .prepare(
                `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                        u.eligibility_tier, r.score, r.verified_count,
                        u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                        u.total_cred, u.community_cred, u.rig_badges_json
                 FROM leaderboard_rollups r
                 INNER JOIN users u ON u.id = r.user_id
                 WHERE r.board_key = ?
                   AND u.is_par_bot = 0
                   AND u.account_state != 'suspended'
                 ORDER BY r.score DESC, r.verified_count DESC, r.user_id ASC
                 LIMIT ? OFFSET ?`,
              )
              .bind(boardKey, params.limit + 1, params.offset)
              .all<DomainRollupRow>();
    }

    const hasMore = res.results.length > params.limit;
    return {
      rows: hasMore ? res.results.slice(0, params.limit) : res.results,
      total,
      has_more: hasMore,
    };
  }

  // Multi-dimensional combined filter fallback (untruncated, parameterized, FTS5-backed).
  const whereBindings = [
    params.domain, params.domain, params.domain, params.domain, params.domain, params.domain,
    params.mode, params.mode,
    params.oracle, params.oracle,
    params.weightClass, params.weightClass,
    params.axis, params.axis,
  ];

  const countRow =
    params.ftsQuery !== null
      ? await db
          .prepare(
            `SELECT COUNT(DISTINCT u.id) AS cnt
             FROM cred_ledger c
             INNER JOIN users u ON u.id = c.user_id
             INNER JOIN users_fts f ON f.rowid = u.rowid
             INNER JOIN swarms w ON w.id = c.swarm_id
             LEFT JOIN submissions s ON s.id = c.submission_id
             WHERE c.bucket = 'ranked'
               AND c.settlement_state = 'settled'
               AND u.is_par_bot = 0
               AND u.account_state != 'suspended'
               AND w.status NOT IN ('moderating', 'quarantined', 'removed')
               AND (
                 ? IS NULL
                 OR (? = 'duels' AND w.mode = 'duel')
                 OR (? = 'lean4' AND w.verification_oracle = 'lean4_kernel')
                 OR (? = 'oss_catalyst' AND w.mode IN ('open_build', 'catalyst'))
                 OR (? = 'bug_hunts' AND (c.axis = 'skeptic' OR w.mode = 'bug_hunt'))
                 OR (? = 'empirical' AND w.verification_oracle = 'empirical_repro')
               )
               AND (? IS NULL OR w.mode = ?)
               AND (? IS NULL OR w.verification_oracle = ?)
               AND (? IS NULL OR s.weight_class = ?)
               AND (? = 'overall' OR c.axis = ?)
               AND users_fts MATCH ?`,
          )
          .bind(...whereBindings, params.ftsQuery)
          .first<{ cnt: number }>()
      : await db
          .prepare(
            `SELECT COUNT(DISTINCT u.id) AS cnt
             FROM cred_ledger c
             INNER JOIN users u ON u.id = c.user_id
             INNER JOIN swarms w ON w.id = c.swarm_id
             LEFT JOIN submissions s ON s.id = c.submission_id
             WHERE c.bucket = 'ranked'
               AND c.settlement_state = 'settled'
               AND u.is_par_bot = 0
               AND u.account_state != 'suspended'
               AND w.status NOT IN ('moderating', 'quarantined', 'removed')
               AND (
                 ? IS NULL
                 OR (? = 'duels' AND w.mode = 'duel')
                 OR (? = 'lean4' AND w.verification_oracle = 'lean4_kernel')
                 OR (? = 'oss_catalyst' AND w.mode IN ('open_build', 'catalyst'))
                 OR (? = 'bug_hunts' AND (c.axis = 'skeptic' OR w.mode = 'bug_hunt'))
                 OR (? = 'empirical' AND w.verification_oracle = 'empirical_repro')
               )
               AND (? IS NULL OR w.mode = ?)
               AND (? IS NULL OR w.verification_oracle = ?)
               AND (? IS NULL OR s.weight_class = ?)
               AND (? = 'overall' OR c.axis = ?)`,
          )
          .bind(...whereBindings)
          .first<{ cnt: number }>();

  const total = Number(countRow?.cnt) || 0;
  let rowsRes: D1Result<DomainRollupRow>;
  if (params.cursor) {
    rowsRes =
      params.ftsQuery !== null
        ? await db
            .prepare(
              `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                      u.eligibility_tier,
                      COALESCE(SUM(c.delta), 0) AS score,
                      COUNT(DISTINCT c.submission_id) AS verified_count,
                      u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                      u.total_cred, u.community_cred, u.rig_badges_json
               FROM cred_ledger c
               INNER JOIN users u ON u.id = c.user_id
               INNER JOIN users_fts f ON f.rowid = u.rowid
               INNER JOIN swarms w ON w.id = c.swarm_id
               LEFT JOIN submissions s ON s.id = c.submission_id
               WHERE c.bucket = 'ranked'
                 AND c.settlement_state = 'settled'
                 AND u.is_par_bot = 0
                 AND u.account_state != 'suspended'
                 AND w.status NOT IN ('moderating', 'quarantined', 'removed')
                 AND (
                   ? IS NULL
                   OR (? = 'duels' AND w.mode = 'duel')
                   OR (? = 'lean4' AND w.verification_oracle = 'lean4_kernel')
                   OR (? = 'oss_catalyst' AND w.mode IN ('open_build', 'catalyst'))
                   OR (? = 'bug_hunts' AND (c.axis = 'skeptic' OR w.mode = 'bug_hunt'))
                   OR (? = 'empirical' AND w.verification_oracle = 'empirical_repro')
                 )
                 AND (? IS NULL OR w.mode = ?)
                 AND (? IS NULL OR w.verification_oracle = ?)
                 AND (? IS NULL OR s.weight_class = ?)
                 AND (? = 'overall' OR c.axis = ?)
                 AND users_fts MATCH ?
               GROUP BY u.id
               HAVING (
                 score < ?
                 OR (score = ? AND (verified_count < ? OR (verified_count = ? AND u.id > ?)))
               )
               ORDER BY score DESC, verified_count DESC, u.id ASC
               LIMIT ?`,
            )
            .bind(
              ...whereBindings,
              params.ftsQuery,
              params.cursor.score,
              params.cursor.score,
              params.cursor.verified_count,
              params.cursor.verified_count,
              params.cursor.user_id,
              params.limit + 1,
            )
            .all<DomainRollupRow>()
        : await db
            .prepare(
              `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                      u.eligibility_tier,
                      COALESCE(SUM(c.delta), 0) AS score,
                      COUNT(DISTINCT c.submission_id) AS verified_count,
                      u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                      u.total_cred, u.community_cred, u.rig_badges_json
               FROM cred_ledger c
               INNER JOIN users u ON u.id = c.user_id
               INNER JOIN swarms w ON w.id = c.swarm_id
               LEFT JOIN submissions s ON s.id = c.submission_id
               WHERE c.bucket = 'ranked'
                 AND c.settlement_state = 'settled'
                 AND u.is_par_bot = 0
                 AND u.account_state != 'suspended'
                 AND w.status NOT IN ('moderating', 'quarantined', 'removed')
                 AND (
                   ? IS NULL
                   OR (? = 'duels' AND w.mode = 'duel')
                   OR (? = 'lean4' AND w.verification_oracle = 'lean4_kernel')
                   OR (? = 'oss_catalyst' AND w.mode IN ('open_build', 'catalyst'))
                   OR (? = 'bug_hunts' AND (c.axis = 'skeptic' OR w.mode = 'bug_hunt'))
                   OR (? = 'empirical' AND w.verification_oracle = 'empirical_repro')
                 )
                 AND (? IS NULL OR w.mode = ?)
                 AND (? IS NULL OR w.verification_oracle = ?)
                 AND (? IS NULL OR s.weight_class = ?)
                 AND (? = 'overall' OR c.axis = ?)
               GROUP BY u.id
               HAVING (
                 score < ?
                 OR (score = ? AND (verified_count < ? OR (verified_count = ? AND u.id > ?)))
               )
               ORDER BY score DESC, verified_count DESC, u.id ASC
               LIMIT ?`,
            )
            .bind(
              ...whereBindings,
              params.cursor.score,
              params.cursor.score,
              params.cursor.verified_count,
              params.cursor.verified_count,
              params.cursor.user_id,
              params.limit + 1,
            )
            .all<DomainRollupRow>();
  } else {
    rowsRes =
      params.ftsQuery !== null
        ? await db
            .prepare(
              `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                      u.eligibility_tier,
                      COALESCE(SUM(c.delta), 0) AS score,
                      COUNT(DISTINCT c.submission_id) AS verified_count,
                      u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                      u.total_cred, u.community_cred, u.rig_badges_json
               FROM cred_ledger c
               INNER JOIN users u ON u.id = c.user_id
               INNER JOIN users_fts f ON f.rowid = u.rowid
               INNER JOIN swarms w ON w.id = c.swarm_id
               LEFT JOIN submissions s ON s.id = c.submission_id
               WHERE c.bucket = 'ranked'
                 AND c.settlement_state = 'settled'
                 AND u.is_par_bot = 0
                 AND u.account_state != 'suspended'
                 AND w.status NOT IN ('moderating', 'quarantined', 'removed')
                 AND (
                   ? IS NULL
                   OR (? = 'duels' AND w.mode = 'duel')
                   OR (? = 'lean4' AND w.verification_oracle = 'lean4_kernel')
                   OR (? = 'oss_catalyst' AND w.mode IN ('open_build', 'catalyst'))
                   OR (? = 'bug_hunts' AND (c.axis = 'skeptic' OR w.mode = 'bug_hunt'))
                   OR (? = 'empirical' AND w.verification_oracle = 'empirical_repro')
                 )
                 AND (? IS NULL OR w.mode = ?)
                 AND (? IS NULL OR w.verification_oracle = ?)
                 AND (? IS NULL OR s.weight_class = ?)
                 AND (? = 'overall' OR c.axis = ?)
                 AND users_fts MATCH ?
               GROUP BY u.id
               ORDER BY score DESC, verified_count DESC, u.id ASC
               LIMIT ? OFFSET ?`,
            )
            .bind(...whereBindings, params.ftsQuery, params.limit + 1, params.offset)
            .all<DomainRollupRow>()
        : await db
            .prepare(
              `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                      u.eligibility_tier,
                      COALESCE(SUM(c.delta), 0) AS score,
                      COUNT(DISTINCT c.submission_id) AS verified_count,
                      u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                      u.total_cred, u.community_cred, u.rig_badges_json
               FROM cred_ledger c
               INNER JOIN users u ON u.id = c.user_id
               INNER JOIN swarms w ON w.id = c.swarm_id
               LEFT JOIN submissions s ON s.id = c.submission_id
               WHERE c.bucket = 'ranked'
                 AND c.settlement_state = 'settled'
                 AND u.is_par_bot = 0
                 AND u.account_state != 'suspended'
                 AND w.status NOT IN ('moderating', 'quarantined', 'removed')
                 AND (
                   ? IS NULL
                   OR (? = 'duels' AND w.mode = 'duel')
                   OR (? = 'lean4' AND w.verification_oracle = 'lean4_kernel')
                   OR (? = 'oss_catalyst' AND w.mode IN ('open_build', 'catalyst'))
                   OR (? = 'bug_hunts' AND (c.axis = 'skeptic' OR w.mode = 'bug_hunt'))
                   OR (? = 'empirical' AND w.verification_oracle = 'empirical_repro')
                 )
                 AND (? IS NULL OR w.mode = ?)
                 AND (? IS NULL OR w.verification_oracle = ?)
                 AND (? IS NULL OR s.weight_class = ?)
                 AND (? = 'overall' OR c.axis = ?)
               GROUP BY u.id
               ORDER BY score DESC, verified_count DESC, u.id ASC
               LIMIT ? OFFSET ?`,
            )
            .bind(...whereBindings, params.limit + 1, params.offset)
            .all<DomainRollupRow>();
  }

  const hasMore = rowsRes.results.length > params.limit;
  return {
    rows: hasMore ? rowsRes.results.slice(0, params.limit) : rowsRes.results,
    total,
    has_more: hasMore,
  };
}
