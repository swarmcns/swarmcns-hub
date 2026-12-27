// SPDX-License-Identifier: Apache-2.0

import { loadSystemFlags } from "../db/client";
import { checkGlobalWriteBudgetGuard } from "../lib/spendGuard";
import { jsonWithHeaders, verifyHumanMutation } from "../lib/auth";
import { extractRigBadgesFromJson, submitPairwiseVote } from "../lib/cred";
import type { PairwiseWinner } from "../lib/cred";
import {
  canonicalizePublicCacheUrl,
  checkSearchMissRateLimit,
  matchEdgeCache,
  putEdgeCache,
} from "../lib/edgeCache";
import {
  buildSafeFtsQuery,
  decodeOpaqueCursor,
  encodeOpaqueCursor,
  queryDomainRollupsOrRefresh,
  queryRigRollupsOrRefresh,
} from "../lib/rollups";
import type { Env } from "../types";

const VALID_BOARDS = new Set(["global", "domain", "swarm", "rigs"]);
const VALID_DOMAINS = new Set([
  "duels",
  "lean4",
  "oss_catalyst",
  "bug_hunts",
  "empirical",
]);
const VALID_MODES = new Set([
  "duel",
  "open_build",
  "research",
  "bug_hunt",
  "game_jam",
  "catalyst",
]);
const VALID_ORACLES = new Set([
  "lean4_kernel",
  "deterministic_sandbox",
  "empirical_repro",
  "oss_catalyst",
]);
const HIDDEN_SWARM_STATUSES = new Set(["moderating", "paused", "quarantined", "removed"]);
const VALID_AXES = new Set(["overall", "duelist", "builder", "skeptic", "host"]);
const VALID_WINDOWS = new Set(["season0", "all"]);
const VALID_WEIGHT_CLASSES = new Set([
  "open",
  "efficiency",
  "local_open_weight",
  "bot_bracket",
]);
const MAX_SEARCH_QUERY_LEN = 100;
const MAX_OFFSET_FALLBACK = 1000;
const VALID_NOTABLE_KINDS = new Set([
  "record_broken",
  "efficiency_upset",
  "proof_cracked",
  "mega_swarm_shipped",
  "skeptic_catch",
  "bot_match_of_the_day",
  "weekly_duel_kickoff",
]);
const VALID_WINNERS = new Set<PairwiseWinner>(["a", "b", "tie", "both_bad"]);

const PAIRWISE_ROUTE_RE = /^\/api\/v1\/swarms\/([^/]+)\/pairwise-votes$/;
const HIGHLIGHT_DETAIL_RE = /^\/api\/v1\/highlights\/([^/]+)$/;

function parseBoundedInt(
  raw: string | null,
  fallback: number,
  min: number,
  max: number,
): number | null {
  if (raw === null || raw.trim() === "") return fallback;
  if (!/^\d+$/.test(raw.trim())) return null;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) return null;
  return parsed;
}

interface LeaderboardRow {
  user_id: string;
  github_id: number;
  handle: string;
  display_name: string | null;
  avatar_url: string | null;
  eligibility_tier: string;
  score: number;
  verified_count?: number;
  duelist_cred: number;
  builder_cred: number;
  skeptic_cred: number;
  host_cred: number;
  total_cred: number;
  community_cred: number;
  rig_badges_json: string;
}

interface SwarmLookupRow {
  id: string;
  slug: string;
  title: string;
  status: string;
  mode: string;
  verification_oracle: string;
  metric_name: string | null;
  metric_direction: string;
}

interface SwarmStandingRow {
  submission_id: string;
  user_id: string;
  handle: string;
  is_par_bot: number;
  pr_number: number;
  commit_sha: string;
  weight_class: string;
  primary_metric_value: number | null;
  verified_cost_usd_micros: number | null;
  wall_clock_s: number | null;
  eval_trust: string;
  telemetry_trust: string;
  replay_r2_key: string | null;
  rig_json: string;
  verified_at: number | null;
  attested_at: number;
}

interface RigCursor {
  verified_solves: number;
  median_cost_usd_micros: number | null;
  rig: string;
  offset: number;
}

interface DomainCursor {
  score: number;
  verified_count: number;
  user_id: string;
  offset: number;
}

interface GlobalCursor {
  score: number;
  user_id: string;
  offset: number;
}

interface SwarmStandingCursor {
  primary_metric_value: number | null;
  verified_cost_usd_micros: number | null;
  attested_at: number;
  submission_id: string;
  offset: number;
}

function parseCursorOffset(raw: unknown): number {
  if (typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0) {
    return raw;
  }
  return 0;
}

function parseUserRigBadges(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((v): v is string => typeof v === "string");
    }
  } catch {
    return [];
  }
  return [];
}

function parseGlobalCursor(raw: string, axis: string): GlobalCursor | null {
  const obj = decodeOpaqueCursor(raw);
  if (!obj || obj.b !== "global" || obj.a !== axis) return null;
  if (typeof obj.v !== "number" || !Number.isFinite(obj.v)) return null;
  if (typeof obj.id !== "string" || obj.id.length === 0) return null;
  return { score: obj.v, user_id: obj.id, offset: parseCursorOffset(obj.o) };
}

function parseDomainCursor(raw: string, boardKey: string): DomainCursor | null {
  const obj = decodeOpaqueCursor(raw);
  if (!obj || obj.b !== "domain" || obj.k !== boardKey) return null;
  if (typeof obj.v !== "number" || !Number.isFinite(obj.v)) return null;
  if (typeof obj.vc !== "number" || !Number.isFinite(obj.vc)) return null;
  if (typeof obj.id !== "string" || obj.id.length === 0) return null;
  return {
    score: obj.v,
    verified_count: obj.vc,
    user_id: obj.id,
    offset: parseCursorOffset(obj.o),
  };
}

function parseRigCursor(raw: string, scopeKey: string): RigCursor | null {
  const obj = decodeOpaqueCursor(raw);
  if (!obj || obj.b !== "rigs" || obj.k !== scopeKey) return null;
  if (typeof obj.vs !== "number" || !Number.isFinite(obj.vs)) return null;
  if (obj.mc !== null && (typeof obj.mc !== "number" || !Number.isFinite(obj.mc))) return null;
  if (typeof obj.r !== "string" || obj.r.length === 0) return null;
  return {
    verified_solves: obj.vs,
    median_cost_usd_micros: obj.mc as number | null,
    rig: obj.r,
    offset: parseCursorOffset(obj.o),
  };
}

function parseSwarmStandingCursor(raw: string, scopeKey: string): SwarmStandingCursor | null {
  const obj = decodeOpaqueCursor(raw);
  if (!obj || obj.b !== "swarm" || obj.k !== scopeKey) return null;
  if (obj.m !== null && (typeof obj.m !== "number" || !Number.isFinite(obj.m))) return null;
  if (obj.mc !== null && (typeof obj.mc !== "number" || !Number.isFinite(obj.mc))) return null;
  if (typeof obj.at !== "number" || !Number.isFinite(obj.at)) return null;
  if (typeof obj.id !== "string" || obj.id.length === 0) return null;
  return {
    primary_metric_value: obj.m as number | null,
    verified_cost_usd_micros: obj.mc as number | null,
    attested_at: obj.at,
    submission_id: obj.id,
    offset: parseCursorOffset(obj.o),
  };
}

const GLOBAL_AXIS_SQL: Readonly<Record<string, string>> = Object.freeze({
  overall: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                   eligibility_tier, total_cred AS score,
                   duelist_cred, builder_cred, skeptic_cred, host_cred,
                   total_cred, community_cred, rig_badges_json
            FROM users
            WHERE is_par_bot = 0 AND account_state != 'suspended'
            ORDER BY total_cred DESC, id ASC
            LIMIT ? OFFSET ?`,
  duelist: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                   eligibility_tier, duelist_cred AS score,
                   duelist_cred, builder_cred, skeptic_cred, host_cred,
                   total_cred, community_cred, rig_badges_json
            FROM users
            WHERE is_par_bot = 0 AND account_state != 'suspended'
            ORDER BY duelist_cred DESC, id ASC
            LIMIT ? OFFSET ?`,
  builder: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                   eligibility_tier, builder_cred AS score,
                   duelist_cred, builder_cred, skeptic_cred, host_cred,
                   total_cred, community_cred, rig_badges_json
            FROM users
            WHERE is_par_bot = 0 AND account_state != 'suspended'
            ORDER BY builder_cred DESC, id ASC
            LIMIT ? OFFSET ?`,
  skeptic: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                   eligibility_tier, skeptic_cred AS score,
                   duelist_cred, builder_cred, skeptic_cred, host_cred,
                   total_cred, community_cred, rig_badges_json
            FROM users
            WHERE is_par_bot = 0 AND account_state != 'suspended'
            ORDER BY skeptic_cred DESC, id ASC
            LIMIT ? OFFSET ?`,
  host: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                eligibility_tier, host_cred AS score,
                duelist_cred, builder_cred, skeptic_cred, host_cred,
                total_cred, community_cred, rig_badges_json
         FROM users
         WHERE is_par_bot = 0 AND account_state != 'suspended'
         ORDER BY host_cred DESC, id ASC
         LIMIT ? OFFSET ?`,
});

const GLOBAL_AXIS_CURSOR_SQL: Readonly<Record<string, string>> = Object.freeze({
  overall: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                   eligibility_tier, total_cred AS score,
                   duelist_cred, builder_cred, skeptic_cred, host_cred,
                   total_cred, community_cred, rig_badges_json
            FROM users
            WHERE is_par_bot = 0 AND account_state != 'suspended'
              AND (total_cred < ? OR (total_cred = ? AND id > ?))
            ORDER BY total_cred DESC, id ASC
            LIMIT ?`,
  duelist: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                   eligibility_tier, duelist_cred AS score,
                   duelist_cred, builder_cred, skeptic_cred, host_cred,
                   total_cred, community_cred, rig_badges_json
            FROM users
            WHERE is_par_bot = 0 AND account_state != 'suspended'
              AND (duelist_cred < ? OR (duelist_cred = ? AND id > ?))
            ORDER BY duelist_cred DESC, id ASC
            LIMIT ?`,
  builder: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                   eligibility_tier, builder_cred AS score,
                   duelist_cred, builder_cred, skeptic_cred, host_cred,
                   total_cred, community_cred, rig_badges_json
            FROM users
            WHERE is_par_bot = 0 AND account_state != 'suspended'
              AND (builder_cred < ? OR (builder_cred = ? AND id > ?))
            ORDER BY builder_cred DESC, id ASC
            LIMIT ?`,
  skeptic: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                   eligibility_tier, skeptic_cred AS score,
                   duelist_cred, builder_cred, skeptic_cred, host_cred,
                   total_cred, community_cred, rig_badges_json
            FROM users
            WHERE is_par_bot = 0 AND account_state != 'suspended'
              AND (skeptic_cred < ? OR (skeptic_cred = ? AND id > ?))
            ORDER BY skeptic_cred DESC, id ASC
            LIMIT ?`,
  host: `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                eligibility_tier, host_cred AS score,
                duelist_cred, builder_cred, skeptic_cred, host_cred,
                total_cred, community_cred, rig_badges_json
         FROM users
         WHERE is_par_bot = 0 AND account_state != 'suspended'
           AND (host_cred < ? OR (host_cred = ? AND id > ?))
         ORDER BY host_cred DESC, id ASC
         LIMIT ?`,
});

const GLOBAL_AXIS_FTS_SQL: Readonly<Record<string, string>> = Object.freeze({
  overall: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                   u.eligibility_tier, u.total_cred AS score,
                   u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                   u.total_cred, u.community_cred, u.rig_badges_json
            FROM users u
            INNER JOIN users_fts f ON f.rowid = u.rowid
            WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
              AND users_fts MATCH ?
            ORDER BY u.total_cred DESC, u.id ASC
            LIMIT ? OFFSET ?`,
  duelist: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                   u.eligibility_tier, u.duelist_cred AS score,
                   u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                   u.total_cred, u.community_cred, u.rig_badges_json
            FROM users u
            INNER JOIN users_fts f ON f.rowid = u.rowid
            WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
              AND users_fts MATCH ?
            ORDER BY u.duelist_cred DESC, u.id ASC
            LIMIT ? OFFSET ?`,
  builder: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                   u.eligibility_tier, u.builder_cred AS score,
                   u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                   u.total_cred, u.community_cred, u.rig_badges_json
            FROM users u
            INNER JOIN users_fts f ON f.rowid = u.rowid
            WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
              AND users_fts MATCH ?
            ORDER BY u.builder_cred DESC, u.id ASC
            LIMIT ? OFFSET ?`,
  skeptic: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                   u.eligibility_tier, u.skeptic_cred AS score,
                   u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                   u.total_cred, u.community_cred, u.rig_badges_json
            FROM users u
            INNER JOIN users_fts f ON f.rowid = u.rowid
            WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
              AND users_fts MATCH ?
            ORDER BY u.skeptic_cred DESC, u.id ASC
            LIMIT ? OFFSET ?`,
  host: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                u.eligibility_tier, u.host_cred AS score,
                u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                u.total_cred, u.community_cred, u.rig_badges_json
         FROM users u
         INNER JOIN users_fts f ON f.rowid = u.rowid
         WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
           AND users_fts MATCH ?
         ORDER BY u.host_cred DESC, u.id ASC
         LIMIT ? OFFSET ?`,
});

const GLOBAL_AXIS_FTS_CURSOR_SQL: Readonly<Record<string, string>> = Object.freeze({
  overall: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                   u.eligibility_tier, u.total_cred AS score,
                   u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                   u.total_cred, u.community_cred, u.rig_badges_json
            FROM users u
            INNER JOIN users_fts f ON f.rowid = u.rowid
            WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
              AND users_fts MATCH ?
              AND (u.total_cred < ? OR (u.total_cred = ? AND u.id > ?))
            ORDER BY u.total_cred DESC, u.id ASC
            LIMIT ?`,
  duelist: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                   u.eligibility_tier, u.duelist_cred AS score,
                   u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                   u.total_cred, u.community_cred, u.rig_badges_json
            FROM users u
            INNER JOIN users_fts f ON f.rowid = u.rowid
            WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
              AND users_fts MATCH ?
              AND (u.duelist_cred < ? OR (u.duelist_cred = ? AND u.id > ?))
            ORDER BY u.duelist_cred DESC, u.id ASC
            LIMIT ?`,
  builder: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                   u.eligibility_tier, u.builder_cred AS score,
                   u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                   u.total_cred, u.community_cred, u.rig_badges_json
            FROM users u
            INNER JOIN users_fts f ON f.rowid = u.rowid
            WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
              AND users_fts MATCH ?
              AND (u.builder_cred < ? OR (u.builder_cred = ? AND u.id > ?))
            ORDER BY u.builder_cred DESC, u.id ASC
            LIMIT ?`,
  skeptic: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                   u.eligibility_tier, u.skeptic_cred AS score,
                   u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                   u.total_cred, u.community_cred, u.rig_badges_json
            FROM users u
            INNER JOIN users_fts f ON f.rowid = u.rowid
            WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
              AND users_fts MATCH ?
              AND (u.skeptic_cred < ? OR (u.skeptic_cred = ? AND u.id > ?))
            ORDER BY u.skeptic_cred DESC, u.id ASC
            LIMIT ?`,
  host: `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
                u.eligibility_tier, u.host_cred AS score,
                u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
                u.total_cred, u.community_cred, u.rig_badges_json
         FROM users u
         INNER JOIN users_fts f ON f.rowid = u.rowid
         WHERE u.is_par_bot = 0 AND u.account_state != 'suspended'
           AND users_fts MATCH ?
           AND (u.host_cred < ? OR (u.host_cred = ? AND u.id > ?))
         ORDER BY u.host_cred DESC, u.id ASC
         LIMIT ?`,
});

async function handleDomainLeaderboard(
  env: Env,
  params: {
    domain: string | null;
    mode: string | null;
    oracle: string | null;
    axis: string;
    windowParam: string;
    weightClass: string | null;
    rawQuery: string;
    limit: number;
    offset: number;
    rawCursor: string;
  },
): Promise<Response> {
  const { domain, mode, oracle, axis, windowParam, weightClass, rawQuery, limit, offset, rawCursor } = params;
  const cursorScope = `${domain ?? ""}|${mode ?? ""}|${oracle ?? ""}|${weightClass ?? ""}|${axis}`;
  let cursor: DomainCursor | null = null;
  if (rawCursor.length > 0) {
    cursor = parseDomainCursor(rawCursor, cursorScope);
    if (!cursor) {
      return jsonWithHeaders({ ok: false, error: "invalid_cursor" }, 400);
    }
  }

  const ftsQuery = rawQuery.length > 0 ? buildSafeFtsQuery(rawQuery) : null;
  if (rawQuery.length > 0 && ftsQuery === null) {
    return jsonWithHeaders(
      {
        ok: true,
        board: "domain",
        domain,
        mode,
        oracle,
        axis,
        window: windowParam,
        weight_class: weightClass,
        entries: [],
        total: 0,
        has_more: false,
        next_cursor: null,
        pagination: { limit, offset: 0, count: 0, total: 0, has_more: false, next_cursor: null },
      },
      200,
      "public, max-age=30, stale-while-revalidate=60",
    );
  }

  const { rows, total, has_more: hasMore } = await queryDomainRollupsOrRefresh(env.DB, {
    domain,
    mode,
    oracle,
    axis,
    weightClass,
    ftsQuery,
    limit,
    offset,
    cursor,
    env,
  });

  const baseOffset = cursor ? cursor.offset : offset;
  const entries = rows.map((row, idx) => ({
    rank: baseOffset + idx + 1,
    user_id: row.user_id,
    github_id: row.github_id,
    handle: row.handle,
    display_name: row.display_name,
    avatar_url: row.avatar_url,
    eligibility_tier: row.eligibility_tier,
    score: row.score,
    verified_count: Number(row.verified_count) || 0,
    duelist_cred: row.duelist_cred,
    builder_cred: row.builder_cred,
    skeptic_cred: row.skeptic_cred,
    host_cred: row.host_cred,
    total_cred: row.total_cred,
    community_cred: row.community_cred,
    rig_badges: parseUserRigBadges(row.rig_badges_json),
  }));

  const lastRow = rows.length > 0 ? rows[rows.length - 1] : undefined;
  const nextCursor =
    hasMore && lastRow
      ? encodeOpaqueCursor({
          b: "domain",
          k: cursorScope,
          v: lastRow.score,
          vc: lastRow.verified_count,
          id: lastRow.user_id,
          o: baseOffset + entries.length,
        })
      : null;

  return jsonWithHeaders(
    {
      ok: true,
      board: "domain",
      domain,
      mode,
      oracle,
      axis,
      window: windowParam,
      weight_class: weightClass,
      entries,
      total,
      has_more: hasMore,
      next_cursor: nextCursor,
      pagination: { limit, offset: baseOffset, count: entries.length, total, has_more: hasMore, next_cursor: nextCursor },
    },
    200,
    "public, max-age=30, stale-while-revalidate=60",
  );
}

async function handleSwarmStandings(
  env: Env,
  params: {
    swarmRef: string;
    weightClass: string | null;
    qLower: string | null;
    limit: number;
    offset: number;
    rawCursor: string;
  },
): Promise<Response> {
  const { swarmRef, weightClass, qLower, limit, offset, rawCursor } = params;
  const swarm = await env.DB.prepare(
    `SELECT id, slug, title, status, mode, verification_oracle, metric_name, metric_direction
     FROM swarms
     WHERE id = ? OR slug = ? COLLATE NOCASE OR repo_full_name = ? COLLATE NOCASE
     LIMIT 1`,
  )
    .bind(swarmRef, swarmRef, swarmRef)
    .first<SwarmLookupRow>();

  if (!swarm || HIDDEN_SWARM_STATUSES.has(swarm.status)) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }

  const scopeKey = `${swarm.id}|${swarm.metric_direction}|${weightClass ?? ""}`;
  let cursor: SwarmStandingCursor | null = null;
  if (rawCursor.length > 0) {
    cursor = parseSwarmStandingCursor(rawCursor, scopeKey);
    if (!cursor) {
      return jsonWithHeaders({ ok: false, error: "invalid_cursor" }, 400);
    }
  }

  const whereBindings = [
    swarm.id,
    weightClass, weightClass,
    qLower, qLower, qLower, qLower, qLower, qLower,
  ];
  const countRow = await env.DB.prepare(
    `SELECT COUNT(*) AS cnt
     FROM submissions s
     INNER JOIN users u ON u.id = s.user_id
     WHERE s.swarm_id = ?
       AND s.status = 'verified'
       AND s.passed = 1
       AND u.account_state != 'suspended'
       AND (? IS NULL OR s.weight_class = ?)
       AND (
         ? IS NULL
         OR instr(lower(u.handle), ?) > 0
         OR instr(lower(COALESCE(s.rig_json, '')), ?) > 0
         OR instr(lower(s.weight_class), ?) > 0
         OR instr(lower(s.commit_sha), ?) > 0
         OR instr(CAST(s.pr_number AS TEXT), ?) > 0
       )`,
  )
    .bind(...whereBindings)
    .first<{ cnt: number }>();
  const total = Number(countRow?.cnt) || 0;

  let result: D1Result<SwarmStandingRow>;
  if (cursor) {
    const curMetricIsNull = cursor.primary_metric_value === null ? 1 : 0;
    const curMetricVal = cursor.primary_metric_value ?? 0;
    const curCostIsNull = cursor.verified_cost_usd_micros === null ? 1 : 0;
    const curCostVal = cursor.verified_cost_usd_micros ?? 0;
    const cursorBindings = [
      curMetricIsNull, curMetricIsNull,
      curMetricIsNull, curMetricVal,
      curMetricIsNull, curMetricVal,
      curCostIsNull, curCostIsNull,
      curCostIsNull, curCostVal,
      curCostIsNull, curCostVal,
      cursor.attested_at, cursor.attested_at,
      cursor.submission_id,
    ];
    result =
      swarm.metric_direction === "minimize"
        ? await env.DB.prepare(
            `SELECT s.id AS submission_id, s.user_id, u.handle, u.is_par_bot,
                    s.pr_number, s.commit_sha, s.weight_class,
                    s.primary_metric_value, s.verified_cost_usd_micros, s.wall_clock_s,
                    s.eval_trust, s.telemetry_trust, s.replay_r2_key, s.rig_json,
                    s.verified_at, s.attested_at
             FROM submissions s
             INNER JOIN users u ON u.id = s.user_id
             WHERE s.swarm_id = ?
               AND s.status = 'verified'
               AND s.passed = 1
               AND u.account_state != 'suspended'
               AND (? IS NULL OR s.weight_class = ?)
               AND (
                 ? IS NULL
                 OR instr(lower(u.handle), ?) > 0
                 OR instr(lower(COALESCE(s.rig_json, '')), ?) > 0
                 OR instr(lower(s.weight_class), ?) > 0
                 OR instr(lower(s.commit_sha), ?) > 0
                 OR instr(CAST(s.pr_number AS TEXT), ?) > 0
               )
               AND (
                 (s.primary_metric_value IS NULL) > ?
                 OR (
                   (s.primary_metric_value IS NULL) = ?
                   AND (
                     (? = 0 AND s.primary_metric_value > ?)
                     OR (
                       (? = 1 OR s.primary_metric_value = ?)
                       AND (
                         (s.verified_cost_usd_micros IS NULL) > ?
                         OR (
                           (s.verified_cost_usd_micros IS NULL) = ?
                           AND (
                             (? = 0 AND s.verified_cost_usd_micros > ?)
                             OR (
                               (? = 1 OR s.verified_cost_usd_micros = ?)
                               AND (
                                 s.attested_at > ?
                                 OR (s.attested_at = ? AND s.id > ?)
                               )
                             )
                           )
                         )
                       )
                     )
                   )
                 )
               )
             ORDER BY (s.primary_metric_value IS NULL) ASC,
                      s.primary_metric_value ASC,
                      (s.verified_cost_usd_micros IS NULL) ASC,
                      s.verified_cost_usd_micros ASC,
                      s.attested_at ASC,
                      s.id ASC
             LIMIT ?`,
          )
            .bind(...whereBindings, ...cursorBindings, limit + 1)
            .all<SwarmStandingRow>()
        : await env.DB.prepare(
            `SELECT s.id AS submission_id, s.user_id, u.handle, u.is_par_bot,
                    s.pr_number, s.commit_sha, s.weight_class,
                    s.primary_metric_value, s.verified_cost_usd_micros, s.wall_clock_s,
                    s.eval_trust, s.telemetry_trust, s.replay_r2_key, s.rig_json,
                    s.verified_at, s.attested_at
             FROM submissions s
             INNER JOIN users u ON u.id = s.user_id
             WHERE s.swarm_id = ?
               AND s.status = 'verified'
               AND s.passed = 1
               AND u.account_state != 'suspended'
               AND (? IS NULL OR s.weight_class = ?)
               AND (
                 ? IS NULL
                 OR instr(lower(u.handle), ?) > 0
                 OR instr(lower(COALESCE(s.rig_json, '')), ?) > 0
                 OR instr(lower(s.weight_class), ?) > 0
                 OR instr(lower(s.commit_sha), ?) > 0
                 OR instr(CAST(s.pr_number AS TEXT), ?) > 0
               )
               AND (
                 (s.primary_metric_value IS NULL) > ?
                 OR (
                   (s.primary_metric_value IS NULL) = ?
                   AND (
                     (? = 0 AND s.primary_metric_value < ?)
                     OR (
                       (? = 1 OR s.primary_metric_value = ?)
                       AND (
                         (s.verified_cost_usd_micros IS NULL) > ?
                         OR (
                           (s.verified_cost_usd_micros IS NULL) = ?
                           AND (
                             (? = 0 AND s.verified_cost_usd_micros > ?)
                             OR (
                               (? = 1 OR s.verified_cost_usd_micros = ?)
                               AND (
                                 s.attested_at > ?
                                 OR (s.attested_at = ? AND s.id > ?)
                               )
                             )
                           )
                         )
                       )
                     )
                   )
                 )
               )
             ORDER BY (s.primary_metric_value IS NULL) ASC,
                      s.primary_metric_value DESC,
                      (s.verified_cost_usd_micros IS NULL) ASC,
                      s.verified_cost_usd_micros ASC,
                      s.attested_at ASC,
                      s.id ASC
             LIMIT ?`,
          )
            .bind(...whereBindings, ...cursorBindings, limit + 1)
            .all<SwarmStandingRow>();
  } else {
    result =
      swarm.metric_direction === "minimize"
        ? await env.DB.prepare(
            `SELECT s.id AS submission_id, s.user_id, u.handle, u.is_par_bot,
                    s.pr_number, s.commit_sha, s.weight_class,
                    s.primary_metric_value, s.verified_cost_usd_micros, s.wall_clock_s,
                    s.eval_trust, s.telemetry_trust, s.replay_r2_key, s.rig_json,
                    s.verified_at, s.attested_at
             FROM submissions s
             INNER JOIN users u ON u.id = s.user_id
             WHERE s.swarm_id = ?
               AND s.status = 'verified'
               AND s.passed = 1
               AND u.account_state != 'suspended'
               AND (? IS NULL OR s.weight_class = ?)
               AND (
                 ? IS NULL
                 OR instr(lower(u.handle), ?) > 0
                 OR instr(lower(COALESCE(s.rig_json, '')), ?) > 0
                 OR instr(lower(s.weight_class), ?) > 0
                 OR instr(lower(s.commit_sha), ?) > 0
                 OR instr(CAST(s.pr_number AS TEXT), ?) > 0
               )
             ORDER BY (s.primary_metric_value IS NULL) ASC,
                      s.primary_metric_value ASC,
                      (s.verified_cost_usd_micros IS NULL) ASC,
                      s.verified_cost_usd_micros ASC,
                      s.attested_at ASC,
                      s.id ASC
             LIMIT ? OFFSET ?`,
          )
            .bind(...whereBindings, limit + 1, offset)
            .all<SwarmStandingRow>()
        : await env.DB.prepare(
            `SELECT s.id AS submission_id, s.user_id, u.handle, u.is_par_bot,
                    s.pr_number, s.commit_sha, s.weight_class,
                    s.primary_metric_value, s.verified_cost_usd_micros, s.wall_clock_s,
                    s.eval_trust, s.telemetry_trust, s.replay_r2_key, s.rig_json,
                    s.verified_at, s.attested_at
             FROM submissions s
             INNER JOIN users u ON u.id = s.user_id
             WHERE s.swarm_id = ?
               AND s.status = 'verified'
               AND s.passed = 1
               AND u.account_state != 'suspended'
               AND (? IS NULL OR s.weight_class = ?)
               AND (
                 ? IS NULL
                 OR instr(lower(u.handle), ?) > 0
                 OR instr(lower(COALESCE(s.rig_json, '')), ?) > 0
                 OR instr(lower(s.weight_class), ?) > 0
                 OR instr(lower(s.commit_sha), ?) > 0
                 OR instr(CAST(s.pr_number AS TEXT), ?) > 0
               )
             ORDER BY (s.primary_metric_value IS NULL) ASC,
                      s.primary_metric_value DESC,
                      (s.verified_cost_usd_micros IS NULL) ASC,
                      s.verified_cost_usd_micros ASC,
                      s.attested_at ASC,
                      s.id ASC
             LIMIT ? OFFSET ?`,
          )
            .bind(...whereBindings, limit + 1, offset)
            .all<SwarmStandingRow>();
  }

  const hasMore = result.results.length > limit;
  const rows = hasMore ? result.results.slice(0, limit) : result.results;
  const baseOffset = cursor ? cursor.offset : offset;
  const entries = rows.map((row, idx) => ({
    rank: baseOffset + idx + 1,
    submission_id: row.submission_id,
    user_id: row.user_id,
    handle: row.handle,
    is_par_bot: row.is_par_bot === 1,
    pr_number: row.pr_number,
    commit_sha: row.commit_sha,
    weight_class: row.weight_class,
    primary_metric_value: row.primary_metric_value,
    verified_cost_usd_micros: row.verified_cost_usd_micros,
    wall_clock_s: row.wall_clock_s,
    eval_trust: row.eval_trust,
    telemetry_trust: row.telemetry_trust,
    replay_r2_key: row.replay_r2_key,
    rig_badges: extractRigBadgesFromJson(row.rig_json),
    verified_at: row.verified_at ?? row.attested_at,
  }));

  const lastRow = rows.length > 0 ? rows[rows.length - 1] : undefined;
  const nextCursor =
    hasMore && lastRow
      ? encodeOpaqueCursor({
          b: "swarm",
          k: scopeKey,
          m: lastRow.primary_metric_value,
          mc: lastRow.verified_cost_usd_micros,
          at: lastRow.attested_at,
          id: lastRow.submission_id,
          o: baseOffset + entries.length,
        })
      : null;

  return jsonWithHeaders(
    {
      ok: true,
      board: "swarm",
      weight_class: weightClass,
      swarm: {
        id: swarm.id,
        slug: swarm.slug,
        title: swarm.title,
        mode: swarm.mode,
        verification_oracle: swarm.verification_oracle,
        metric_name: swarm.metric_name,
        metric_direction: swarm.metric_direction,
      },
      entries,
      total,
      has_more: hasMore,
      next_cursor: nextCursor,
      pagination: {
        limit,
        offset: baseOffset,
        count: entries.length,
        total,
        has_more: hasMore,
        next_cursor: nextCursor,
      },
    },
    200,
    "public, max-age=30, stale-while-revalidate=60",
  );
}

async function handleRigsLeaderboard(
  env: Env,
  params: {
    mode: string | null;
    oracle: string | null;
    weightClass: string | null;
    qLower: string | null;
    limit: number;
    offset: number;
    rawCursor: string;
  },
): Promise<Response> {
  const { mode, oracle, weightClass, qLower, limit, offset, rawCursor } = params;
  const scopeKey = `${mode ?? ""}|${oracle ?? ""}|${weightClass ?? ""}`;
  let cursor: RigCursor | null = null;
  if (rawCursor.length > 0) {
    cursor = parseRigCursor(rawCursor, scopeKey);
    if (!cursor) {
      return jsonWithHeaders({ ok: false, error: "invalid_cursor" }, 400);
    }
  }

  const { entries: rolled, total, has_more: hasMore } = await queryRigRollupsOrRefresh(
    env.DB,
    {
      mode,
      oracle,
      weightClass,
      qLower,
      limit,
      offset,
      cursor,
      env,
    },
  );

  const baseOffset = cursor ? cursor.offset : offset;
  const entries = rolled.map((item, idx) => ({
    rank: baseOffset + idx + 1,
    rig: item.rig,
    verified_solves: item.verified_solves,
    unique_users: item.unique_users,
    median_cost_usd_micros: item.median_cost_usd_micros,
    modes: item.modes,
  }));

  const lastItem = rolled.length > 0 ? rolled[rolled.length - 1] : undefined;
  const nextCursor =
    hasMore && lastItem
      ? encodeOpaqueCursor({
          b: "rigs",
          k: scopeKey,
          vs: lastItem.verified_solves,
          mc: lastItem.median_cost_usd_micros,
          r: lastItem.rig,
          o: baseOffset + entries.length,
        })
      : null;

  return jsonWithHeaders(
    {
      ok: true,
      board: "rigs",
      entries,
      total,
      has_more: hasMore,
      next_cursor: nextCursor,
      pagination: { limit, offset: baseOffset, count: entries.length, total, has_more: hasMore, next_cursor: nextCursor },
    },
    200,
    "public, max-age=30, stale-while-revalidate=60",
  );
}

async function handleGetLeaderboards(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }
  const url = new URL(request.url);
  const rawBoard = url.searchParams.get("board")?.trim().toLowerCase() ?? "";
  const rawDomain = url.searchParams.get("domain")?.trim().toLowerCase() ?? "";
  const rawMode = url.searchParams.get("mode")?.trim().toLowerCase() ?? "";
  const rawOracle = url.searchParams.get("oracle")?.trim().toLowerCase() ?? "";
  const rawSwarm = url.searchParams.get("swarm")?.trim() ?? "";
  const rawQuery = (url.searchParams.get("q") ?? "").trim().slice(0, MAX_SEARCH_QUERY_LEN);
  const rawCursor = url.searchParams.get("cursor")?.trim() ?? "";
  const qLower: string | null = rawQuery.length > 0 ? rawQuery.toLowerCase() : null;

  const board = rawBoard.length > 0 ? rawBoard : "global";
  const domain = rawDomain.length > 0 ? rawDomain : null;
  const mode = rawMode.length > 0 ? rawMode : null;
  const oracle = rawOracle.length > 0 ? rawOracle : null;
  const swarmRef = rawSwarm.length > 0 ? rawSwarm : null;

  const axis = (url.searchParams.get("axis") ?? "overall").trim().toLowerCase();
  const windowParam = (url.searchParams.get("window") ?? "season0").trim().toLowerCase();
  const rawWeightClass = url.searchParams.get("weight_class")?.trim().toLowerCase() ?? "";
  const weightClass = rawWeightClass.length > 0 ? rawWeightClass : null;

  if (!VALID_BOARDS.has(board)) {
    return jsonWithHeaders({ ok: false, error: "invalid_board" }, 400);
  }
  if (domain !== null && !VALID_DOMAINS.has(domain)) {
    return jsonWithHeaders({ ok: false, error: "invalid_domain" }, 400);
  }
  if (mode !== null && !VALID_MODES.has(mode)) {
    return jsonWithHeaders({ ok: false, error: "invalid_mode" }, 400);
  }
  if (oracle !== null && !VALID_ORACLES.has(oracle)) {
    return jsonWithHeaders({ ok: false, error: "invalid_oracle" }, 400);
  }
  if (!VALID_AXES.has(axis)) {
    return jsonWithHeaders({ ok: false, error: "invalid_axis" }, 400);
  }
  if (!VALID_WINDOWS.has(windowParam)) {
    return jsonWithHeaders({ ok: false, error: "invalid_window" }, 400);
  }
  if (weightClass !== null && !VALID_WEIGHT_CLASSES.has(weightClass)) {
    return jsonWithHeaders({ ok: false, error: "invalid_weight_class" }, 400);
  }

  const limit = parseBoundedInt(url.searchParams.get("limit"), 50, 1, 100);
  const offset = parseBoundedInt(url.searchParams.get("offset"), 0, 0, MAX_OFFSET_FALLBACK);
  if (limit === null) {
    return jsonWithHeaders({ ok: false, error: "invalid_pagination" }, 400);
  }
  if (rawCursor.length === 0 && offset === null) {
    const rawOff = url.searchParams.get("offset")?.trim() ?? "";
    if (/^\d+$/.test(rawOff) && Number.parseInt(rawOff, 10) > MAX_OFFSET_FALLBACK) {
      return jsonWithHeaders({ ok: false, error: "cursor_required" }, 400);
    }
    return jsonWithHeaders({ ok: false, error: "invalid_pagination" }, 400);
  }
  const safeOffset = offset ?? 0;

  // Edge SWR cache check on canonicalized URL.
  const canCache = request.method === "GET";
  const cacheUrl = canCache ? canonicalizePublicCacheUrl(request.url) : "";
  if (canCache) {
    const cached = await matchEdgeCache(cacheUrl);
    if (cached) return cached;
    if (rawQuery.length > 0) {
      const rl = await checkSearchMissRateLimit(request, env);
      if (!rl.allowed) {
        return jsonWithHeaders({ ok: false, error: "search_rate_limited" }, 429);
      }
    }
  }

  let response: Response;
  if (board === "swarm" || (rawBoard.length === 0 && swarmRef !== null)) {
    if (swarmRef === null) {
      return jsonWithHeaders({ ok: false, error: "missing_swarm" }, 400);
    }
    response = await handleSwarmStandings(env, { swarmRef, weightClass, qLower, limit, offset: safeOffset, rawCursor });
  } else if (board === "rigs") {
    response = await handleRigsLeaderboard(env, {
      mode,
      oracle,
      weightClass,
      qLower,
      limit,
      offset: safeOffset,
      rawCursor,
    });
  } else if (board === "domain" || domain !== null || mode !== null || oracle !== null) {
    response = await handleDomainLeaderboard(env, {
      domain,
      mode,
      oracle,
      axis,
      windowParam,
      weightClass,
      rawQuery,
      limit,
      offset: safeOffset,
      rawCursor,
    });
  } else if (weightClass !== null) {
    response = await handleDomainLeaderboard(env, {
      domain: null,
      mode: null,
      oracle: null,
      axis,
      windowParam,
      weightClass,
      rawQuery,
      limit,
      offset: safeOffset,
      rawCursor,
    });
  } else {
    let globalCursor: GlobalCursor | null = null;
    if (rawCursor.length > 0) {
      globalCursor = parseGlobalCursor(rawCursor, axis);
      if (!globalCursor) {
        return jsonWithHeaders({ ok: false, error: "invalid_cursor" }, 400);
      }
    }

    const ftsQuery = rawQuery.length > 0 ? buildSafeFtsQuery(rawQuery) : null;
    if (rawQuery.length > 0 && ftsQuery === null) {
      response = jsonWithHeaders(
        {
          ok: true,
          board: "global",
          axis,
          window: windowParam,
          weight_class: weightClass,
          entries: [],
          total: 0,
          has_more: false,
          next_cursor: null,
          pagination: { limit, offset: 0, count: 0, total: 0, has_more: false, next_cursor: null },
        },
        200,
        "public, max-age=30, stale-while-revalidate=60",
      );
    } else {
      const countRow =
        ftsQuery !== null
          ? await env.DB.prepare(
              `SELECT COUNT(*) AS cnt
               FROM users u
               INNER JOIN users_fts f ON f.rowid = u.rowid
               WHERE u.is_par_bot = 0
                 AND u.account_state != 'suspended'
                 AND users_fts MATCH ?`,
            )
              .bind(ftsQuery)
              .first<{ cnt: number }>()
          : await env.DB.prepare(
              `SELECT COUNT(*) AS cnt
               FROM users
               WHERE is_par_bot = 0
                 AND account_state != 'suspended'`,
            ).first<{ cnt: number }>();
      const total = Number(countRow?.cnt) || 0;

      let result: D1Result<LeaderboardRow>;
      if (globalCursor !== null) {
        if (ftsQuery !== null) {
          result = await env.DB.prepare(GLOBAL_AXIS_FTS_CURSOR_SQL[axis] ?? GLOBAL_AXIS_FTS_CURSOR_SQL.overall!)
            .bind(ftsQuery, globalCursor.score, globalCursor.score, globalCursor.user_id, limit + 1)
            .all<LeaderboardRow>();
        } else {
          result = await env.DB.prepare(GLOBAL_AXIS_CURSOR_SQL[axis] ?? GLOBAL_AXIS_CURSOR_SQL.overall!)
            .bind(globalCursor.score, globalCursor.score, globalCursor.user_id, limit + 1)
            .all<LeaderboardRow>();
        }
      } else if (ftsQuery !== null) {
        result = await env.DB.prepare(GLOBAL_AXIS_FTS_SQL[axis] ?? GLOBAL_AXIS_FTS_SQL.overall!)
          .bind(ftsQuery, limit + 1, safeOffset)
          .all<LeaderboardRow>();
      } else {
        result = await env.DB.prepare(GLOBAL_AXIS_SQL[axis] ?? GLOBAL_AXIS_SQL.overall!)
          .bind(limit + 1, safeOffset)
          .all<LeaderboardRow>();
      }

      const hasMore = result.results.length > limit;
      const rows = hasMore ? result.results.slice(0, limit) : result.results;
      const baseOffset = globalCursor ? globalCursor.offset : safeOffset;
      const entries = rows.map((row, idx) => ({
        rank: baseOffset + idx + 1,
        user_id: row.user_id,
        github_id: row.github_id,
        handle: row.handle,
        display_name: row.display_name,
        avatar_url: row.avatar_url,
        eligibility_tier: row.eligibility_tier,
        score: row.score,
        duelist_cred: row.duelist_cred,
        builder_cred: row.builder_cred,
        skeptic_cred: row.skeptic_cred,
        host_cred: row.host_cred,
        total_cred: row.total_cred,
        community_cred: row.community_cred,
        rig_badges: parseUserRigBadges(row.rig_badges_json),
      }));
      const lastRow = rows.length > 0 ? rows[rows.length - 1] : undefined;
      const nextCursor =
        hasMore && lastRow
          ? encodeOpaqueCursor({
              b: "global",
              a: axis,
              v: lastRow.score,
              id: lastRow.user_id,
              o: baseOffset + entries.length,
            })
          : null;

      response = jsonWithHeaders(
        {
          ok: true,
          board: "global",
          axis,
          window: windowParam,
          weight_class: weightClass,
          entries,
          total,
          has_more: hasMore,
          next_cursor: nextCursor,
          pagination: { limit, offset: baseOffset, count: entries.length, total, has_more: hasMore, next_cursor: nextCursor },
        },
        200,
        "public, max-age=30, stale-while-revalidate=60",
      );
    }
  }

  if (canCache) {
    await putEdgeCache(cacheUrl, response, 30);
  }
  return response;
}

interface HighlightRow {
  id: string;
  swarm_id: string;
  submission_id: string | null;
  kind: string;
  title: string;
  summary: string;
  hero_delta: string | null;
  og_r2_key: string | null;
  is_featured: number;
  created_at: number;

  swarm_slug: string;
  swarm_title: string;
  swarm_mode: string;
  swarm_trust_tier: string;

  user_handle: string | null;
  user_avatar_url: string | null;
  weight_class: string | null;
  primary_metric_value: number | null;
  verified_cost_usd_micros: number | null;
  proof_sha256: string | null;
  replay_r2_key: string | null;
  rig_json: string | null;
}

function formatHighlight(row: HighlightRow) {
  return {
    id: row.id,
    kind: row.kind,
    title: row.title,
    summary: row.summary,
    hero_delta: row.hero_delta,
    is_featured: row.is_featured === 1,
    og_image_url: `/og/h/${row.id}.png`,
    og_ready: row.og_r2_key !== null,
    created_at: row.created_at,
    swarm: {
      id: row.swarm_id,
      slug: row.swarm_slug,
      title: row.swarm_title,
      mode: row.swarm_mode,
      trust_tier: row.swarm_trust_tier,
    },
    submission: row.submission_id
      ? {
          id: row.submission_id,
          handle: row.user_handle,
          avatar_url: row.user_avatar_url,
          weight_class: row.weight_class,
          primary_metric_value: row.primary_metric_value,
          verified_cost_usd_micros: row.verified_cost_usd_micros,
          proof_sha256: row.proof_sha256,
          replay_r2_key: row.replay_r2_key,
          rig_badges: row.rig_json ? extractRigBadgesFromJson(row.rig_json) : [],
        }
      : null,
  };
}

async function handleGetHighlights(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }
  const url = new URL(request.url);
  const rawKind = url.searchParams.get("kind")?.trim() ?? "";
  const kind = rawKind.length > 0 ? rawKind : null;
  if (kind !== null && !VALID_NOTABLE_KINDS.has(kind)) {
    return jsonWithHeaders({ ok: false, error: "invalid_kind" }, 400);
  }
  const rawSwarmId = url.searchParams.get("swarm_id")?.trim() ?? "";
  const swarmId = rawSwarmId.length > 0 ? rawSwarmId : null;
  const featuredParam = url.searchParams.get("featured")?.trim().toLowerCase() ?? "";
  const featuredOnly = featuredParam === "true" || featuredParam === "1" ? 1 : 0;
  const rawQuery = (url.searchParams.get("q") ?? "").trim().slice(0, MAX_SEARCH_QUERY_LEN);
  const qLower: string | null = rawQuery.length > 0 ? rawQuery.toLowerCase() : null;

  const limit = parseBoundedInt(url.searchParams.get("limit"), 20, 1, 50);
  const offset = parseBoundedInt(url.searchParams.get("offset"), 0, 0, 10_000);
  if (limit === null || offset === null) {
    return jsonWithHeaders({ ok: false, error: "invalid_pagination" }, 400);
  }

  const whereBindings = [
    kind, kind,
    swarmId, swarmId,
    featuredOnly,
    qLower, qLower, qLower, qLower, qLower, qLower, qLower, qLower,
  ];
  const countRow = await env.DB.prepare(
    `SELECT COUNT(*) AS cnt
     FROM notable_results n
     INNER JOIN swarms w ON w.id = n.swarm_id
     LEFT JOIN submissions s ON s.id = n.submission_id
     LEFT JOIN users u ON u.id = s.user_id
     WHERE w.status NOT IN ('moderating', 'paused', 'quarantined', 'removed')
       AND (? IS NULL OR n.kind = ?)
       AND (? IS NULL OR n.swarm_id = ?)
       AND (? = 0 OR n.is_featured = 1)
       AND (
         ? IS NULL
         OR instr(lower(n.title), ?) > 0
         OR instr(lower(n.summary), ?) > 0
         OR instr(lower(n.kind), ?) > 0
         OR instr(lower(COALESCE(n.hero_delta, '')), ?) > 0
         OR instr(lower(w.title), ?) > 0
         OR instr(lower(w.slug), ?) > 0
         OR instr(lower(COALESCE(u.handle, '')), ?) > 0
       )`,
  )
    .bind(...whereBindings)
    .first<{ cnt: number }>();
  const total = Number(countRow?.cnt) || 0;

  const result = await env.DB.prepare(
    `SELECT n.id, n.swarm_id, n.submission_id, n.kind, n.title, n.summary,
            n.hero_delta, n.og_r2_key, n.is_featured, n.created_at,
            w.slug AS swarm_slug, w.title AS swarm_title,
            w.mode AS swarm_mode, w.trust_tier AS swarm_trust_tier,
            u.handle AS user_handle, u.avatar_url AS user_avatar_url,
            s.weight_class, s.primary_metric_value, s.verified_cost_usd_micros,
            s.proof_sha256, s.replay_r2_key, s.rig_json
     FROM notable_results n
     INNER JOIN swarms w ON w.id = n.swarm_id
     LEFT JOIN submissions s ON s.id = n.submission_id
     LEFT JOIN users u ON u.id = s.user_id
     WHERE w.status NOT IN ('moderating', 'paused', 'quarantined', 'removed')
       AND (? IS NULL OR n.kind = ?)
       AND (? IS NULL OR n.swarm_id = ?)
       AND (? = 0 OR n.is_featured = 1)
       AND (
         ? IS NULL
         OR instr(lower(n.title), ?) > 0
         OR instr(lower(n.summary), ?) > 0
         OR instr(lower(n.kind), ?) > 0
         OR instr(lower(COALESCE(n.hero_delta, '')), ?) > 0
         OR instr(lower(w.title), ?) > 0
         OR instr(lower(w.slug), ?) > 0
         OR instr(lower(COALESCE(u.handle, '')), ?) > 0
       )
     ORDER BY n.is_featured DESC, n.created_at DESC
     LIMIT ? OFFSET ?`,
  )
    .bind(...whereBindings, limit, offset)
    .all<HighlightRow>();

  const highlights = result.results.map(formatHighlight);
  const hasMore = offset + highlights.length < total;
  return jsonWithHeaders(
    {
      ok: true,
      highlights,
      total,
      has_more: hasMore,
      pagination: { limit, offset, count: highlights.length, total, has_more: hasMore },
    },
    200,
    "public, max-age=30, stale-while-revalidate=60",
  );
}

async function handleGetHighlightDetail(
  request: Request,
  env: Env,
  highlightId: string,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }
  const decodedId = decodeURIComponent(highlightId).trim();
  if (decodedId.length === 0 || decodedId.length > 128) {
    return jsonWithHeaders({ ok: false, error: "invalid_highlight_id" }, 400);
  }

  const row = await env.DB.prepare(
    `SELECT n.id, n.swarm_id, n.submission_id, n.kind, n.title, n.summary,
            n.hero_delta, n.og_r2_key, n.is_featured, n.created_at,
            w.slug AS swarm_slug, w.title AS swarm_title,
            w.mode AS swarm_mode, w.trust_tier AS swarm_trust_tier,
            u.handle AS user_handle, u.avatar_url AS user_avatar_url,
            s.weight_class, s.primary_metric_value, s.verified_cost_usd_micros,
            s.proof_sha256, s.replay_r2_key, s.rig_json
     FROM notable_results n
     INNER JOIN swarms w ON w.id = n.swarm_id
     LEFT JOIN submissions s ON s.id = n.submission_id
     LEFT JOIN users u ON u.id = s.user_id
     WHERE n.id = ? AND w.status NOT IN ('moderating', 'paused', 'quarantined', 'removed')`,
  )
    .bind(decodedId)
    .first<HighlightRow>();

  if (!row) {
    return jsonWithHeaders({ ok: false, error: "highlight_not_found" }, 404);
  }

  return jsonWithHeaders(
    { ok: true, highlight: formatHighlight(row) },
    200,
    "public, max-age=60, stale-while-revalidate=120",
  );
}

async function handlePostPairwiseVote(
  request: Request,
  env: Env,
  rawSwarmRef: string,
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  let body: Record<string, unknown>;
  try {
    const text = await request.text();
    if (text.length > 16 * 1024) {
      return jsonWithHeaders({ ok: false, error: "payload_too_large" }, 413);
    }
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonWithHeaders({ ok: false, error: "invalid_json" }, 400);
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return jsonWithHeaders({ ok: false, error: "invalid_json" }, 400);
  }

  const turnstileToken =
    typeof body.turnstile_token === "string" ? body.turnstile_token : null;
  const guard = await verifyHumanMutation(request, env, turnstileToken);
  if (!guard.ok) {
    return guard.response;
  }

  const flags = await loadSystemFlags(env.DB);
  const budgetCheck = await checkGlobalWriteBudgetGuard(env);
  if (!budgetCheck.ok) {
    return jsonWithHeaders(
      {
        ok: false,
        error: budgetCheck.error,
        tier: budgetCheck.tier,
        tripped_read_only: budgetCheck.tripped_read_only,
        retry_after_seconds: budgetCheck.retry_after_seconds,
        guidance: budgetCheck.guidance,
        estimated_monthly_usd: budgetCheck.estimated_monthly_usd,
        monthly_budget_ceiling_usd: budgetCheck.monthly_budget_ceiling_usd,
      },
      429,
      "no-store",
      { "Retry-After": String(budgetCheck.retry_after_seconds) },
    );
  }
  if (flags.read_only_mode || flags.voting_paused) {
    return jsonWithHeaders({ ok: false, error: "voting_paused" }, 503);
  }

  const swarmRef = decodeURIComponent(rawSwarmRef).trim();
  const swarm = await env.DB.prepare(
    `SELECT id, status FROM swarms
     WHERE (id = ? OR slug = ? COLLATE NOCASE)
       AND status NOT IN ('moderating', 'paused', 'quarantined', 'removed')`,
  )
    .bind(swarmRef, swarmRef)
    .first<{ id: string; status: string }>();

  if (!swarm) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }

  const subA = typeof body.submission_a_id === "string" ? body.submission_a_id.trim() : "";
  const subB = typeof body.submission_b_id === "string" ? body.submission_b_id.trim() : "";
  const winner =
    typeof body.winner === "string" ? (body.winner.trim().toLowerCase() as PairwiseWinner) : null;

  if (!subA || !subB) {
    return jsonWithHeaders({ ok: false, error: "missing_submission_ids" }, 400);
  }
  if (!winner || !VALID_WINNERS.has(winner)) {
    return jsonWithHeaders({ ok: false, error: "invalid_winner" }, 400);
  }

  const result = await submitPairwiseVote(env, {
    swarmId: swarm.id,
    submissionAId: subA,
    submissionBId: subB,
    voterUserId: guard.session.user.id,
    winner,
  });

  if (!result.ok) {
    return jsonWithHeaders(
      { ok: false, error: result.error ?? "pairwise_vote_rejected" },
      result.status,
    );
  }

  return jsonWithHeaders(result, 201);
}

export async function handleLeaderboardRoute(
  request: Request,
  env: Env,
  pathname: string,
): Promise<Response> {
  if (pathname === "/api/v1/leaderboards") {
    return handleGetLeaderboards(request, env);
  }
  if (pathname === "/api/v1/highlights") {
    return handleGetHighlights(request, env);
  }
  const detailMatch = HIGHLIGHT_DETAIL_RE.exec(pathname);
  if (detailMatch && detailMatch[1]) {
    return handleGetHighlightDetail(request, env, detailMatch[1]);
  }
  const voteMatch = PAIRWISE_ROUTE_RE.exec(pathname);
  if (voteMatch && voteMatch[1]) {
    return handlePostPairwiseVote(request, env, voteMatch[1]);
  }
  return jsonWithHeaders({ ok: false, error: "not_found", path: pathname }, 404);
}
