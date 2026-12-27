// SPDX-License-Identifier: Apache-2.0

import { loadSystemFlags } from "../db/client";
import { jsonWithHeaders, verifyHumanMutation } from "../lib/auth";
import { extractRigBadgesFromJson, submitPairwiseVote } from "../lib/cred";
import type { PairwiseWinner } from "../lib/cred";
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
const MAX_RIG_SCAN_ROWS = 2000;
const MAX_SEARCH_QUERY_LEN = 100;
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

interface RigScanRow {
  user_id: string;
  rig_json: string;
  verified_cost_usd_micros: number | null;
  swarm_mode: string;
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

async function handleDomainLeaderboard(
  env: Env,
  params: {
    domain: string | null;
    mode: string | null;
    oracle: string | null;
    axis: string;
    windowParam: string;
    weightClass: string | null;
    qLower: string | null;
    limit: number;
    offset: number;
  },
): Promise<Response> {
  const { domain, mode, oracle, axis, windowParam, weightClass, qLower, limit, offset } = params;
  const whereBindings = [
    domain, domain, domain, domain, domain, domain,
    mode, mode,
    oracle, oracle,
    weightClass, weightClass,
    axis, axis,
    qLower, qLower, qLower, qLower,
  ];
  const countRow = await env.DB.prepare(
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
       AND (? = 'overall' OR c.axis = ?)
       AND (
         ? IS NULL
         OR instr(lower(u.handle), ?) > 0
         OR instr(lower(COALESCE(u.display_name, '')), ?) > 0
         OR instr(lower(COALESCE(u.rig_badges_json, '')), ?) > 0
       )`,
  )
    .bind(...whereBindings)
    .first<{ cnt: number }>();
  const total = Number(countRow?.cnt) || 0;

  const result = await env.DB.prepare(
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
       AND (
         ? IS NULL
         OR instr(lower(u.handle), ?) > 0
         OR instr(lower(COALESCE(u.display_name, '')), ?) > 0
         OR instr(lower(COALESCE(u.rig_badges_json, '')), ?) > 0
       )
     GROUP BY u.id
     ORDER BY score DESC, verified_count DESC, u.id ASC
     LIMIT ? OFFSET ?`,
  )
    .bind(...whereBindings, limit, offset)
    .all<LeaderboardRow>();

  const entries = result.results.map((row, idx) => ({
    rank: offset + idx + 1,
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

  const hasMore = offset + entries.length < total;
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
      pagination: { limit, offset, count: entries.length, total, has_more: hasMore },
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
  },
): Promise<Response> {
  const { swarmRef, weightClass, qLower, limit, offset } = params;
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

  const result =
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
          .bind(...whereBindings, limit, offset)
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
          .bind(...whereBindings, limit, offset)
          .all<SwarmStandingRow>();

  const entries = result.results.map((row, idx) => ({
    rank: offset + idx + 1,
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

  const hasMore = offset + entries.length < total;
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
      pagination: { limit, offset, count: entries.length, total, has_more: hasMore },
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
  },
): Promise<Response> {
  const { mode, oracle, weightClass, qLower, limit, offset } = params;
  const result = await env.DB.prepare(
    `SELECT s.user_id, s.rig_json, s.verified_cost_usd_micros, w.mode AS swarm_mode
     FROM submissions s
     INNER JOIN swarms w ON w.id = s.swarm_id
     INNER JOIN users u ON u.id = s.user_id
     WHERE s.status = 'verified'
       AND s.eval_trust = 'ci_oidc_verified'
       AND u.account_state != 'suspended'
       AND u.is_par_bot = 0
       AND w.status NOT IN ('moderating', 'quarantined', 'removed')
       AND (? IS NULL OR w.mode = ?)
       AND (? IS NULL OR w.verification_oracle = ?)
       AND (? IS NULL OR s.weight_class = ?)
     ORDER BY COALESCE(s.verified_at, s.attested_at) DESC
     LIMIT ?`,
  )
    .bind(mode, mode, oracle, oracle, weightClass, weightClass, MAX_RIG_SCAN_ROWS)
    .all<RigScanRow>();

  interface RigAggregate {
    verifiedSolves: number;
    users: Set<string>;
    costs: number[];
    modeCounts: Map<string, number>;
  }

  const byRig = new Map<string, RigAggregate>();
  for (const row of result.results) {
    const badges = extractRigBadgesFromJson(row.rig_json);
    if (badges.length === 0) continue;
    for (const rig of badges) {
      let agg = byRig.get(rig);
      if (!agg) {
        agg = {
          verifiedSolves: 0,
          users: new Set<string>(),
          costs: [],
          modeCounts: new Map<string, number>(),
        };
        byRig.set(rig, agg);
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
      agg.modeCounts.set(row.swarm_mode, (agg.modeCounts.get(row.swarm_mode) ?? 0) + 1);
    }
  }

  const aggregated = [...byRig.entries()]
    .map(([rig, agg]) => {
      const modes = [...agg.modeCounts.entries()]
        .sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
        .map(([m]) => m);
      return {
        rig,
        verified_solves: agg.verifiedSolves,
        unique_users: agg.users.size,
        median_cost_usd_micros: computeMedian(agg.costs),
        modes,
      };
    })
    .filter((item) => {
      if (qLower === null) return true;
      if (item.rig.toLowerCase().includes(qLower)) return true;
      return item.modes.some((m) => m.toLowerCase().includes(qLower));
    });

  aggregated.sort((a, b) => {
    if (b.verified_solves !== a.verified_solves) {
      return b.verified_solves - a.verified_solves;
    }
    const costA = a.median_cost_usd_micros ?? Number.POSITIVE_INFINITY;
    const costB = b.median_cost_usd_micros ?? Number.POSITIVE_INFINITY;
    if (costA !== costB) {
      return costA - costB;
    }
    return a.rig < b.rig ? -1 : a.rig > b.rig ? 1 : 0;
  });

  const total = aggregated.length;
  const entries = aggregated.slice(offset, offset + limit).map((item, idx) => ({
    rank: offset + idx + 1,
    rig: item.rig,
    verified_solves: item.verified_solves,
    unique_users: item.unique_users,
    median_cost_usd_micros: item.median_cost_usd_micros,
    modes: item.modes,
  }));
  const hasMore = offset + entries.length < total;

  return jsonWithHeaders(
    {
      ok: true,
      board: "rigs",
      entries,
      total,
      has_more: hasMore,
      pagination: { limit, offset, count: entries.length, total, has_more: hasMore },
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
  const offset = parseBoundedInt(url.searchParams.get("offset"), 0, 0, 10_000);
  if (limit === null || offset === null) {
    return jsonWithHeaders({ ok: false, error: "invalid_pagination" }, 400);
  }

  if (board === "swarm" || (rawBoard.length === 0 && swarmRef !== null)) {
    if (swarmRef === null) {
      return jsonWithHeaders({ ok: false, error: "missing_swarm" }, 400);
    }
    return handleSwarmStandings(env, { swarmRef, weightClass, qLower, limit, offset });
  }

  if (board === "rigs") {
    return handleRigsLeaderboard(env, { mode, oracle, weightClass, qLower, limit, offset });
  }

  if (board === "domain" || domain !== null || mode !== null || oracle !== null) {
    return handleDomainLeaderboard(env, {
      domain,
      mode,
      oracle,
      axis,
      windowParam,
      weightClass,
      qLower,
      limit,
      offset,
    });
  }

  let rows: LeaderboardRow[];
  let total = 0;
  if (weightClass !== null) {
    const countRow = await env.DB.prepare(
      `SELECT COUNT(DISTINCT u.id) AS cnt
       FROM cred_ledger c
       INNER JOIN users u ON u.id = c.user_id
       INNER JOIN submissions s ON s.id = c.submission_id
       WHERE c.bucket = 'ranked'
         AND c.settlement_state = 'settled'
         AND (? = 'overall' OR c.axis = ?)
         AND s.weight_class = ?
         AND u.is_par_bot = 0
         AND u.account_state != 'suspended'
         AND (
           ? IS NULL
           OR instr(lower(u.handle), ?) > 0
           OR instr(lower(COALESCE(u.display_name, '')), ?) > 0
           OR instr(lower(COALESCE(u.rig_badges_json, '')), ?) > 0
         )`,
    )
      .bind(axis, axis, weightClass, qLower, qLower, qLower, qLower)
      .first<{ cnt: number }>();
    total = Number(countRow?.cnt) || 0;

    const result = await env.DB.prepare(
      `SELECT u.id AS user_id, u.github_id, u.handle, u.display_name, u.avatar_url,
              u.eligibility_tier,
              COALESCE(SUM(c.delta), 0) AS score,
              u.duelist_cred, u.builder_cred, u.skeptic_cred, u.host_cred,
              u.total_cred, u.community_cred, u.rig_badges_json
       FROM cred_ledger c
       INNER JOIN users u ON u.id = c.user_id
       INNER JOIN submissions s ON s.id = c.submission_id
       WHERE c.bucket = 'ranked'
         AND c.settlement_state = 'settled'
         AND (? = 'overall' OR c.axis = ?)
         AND s.weight_class = ?
         AND u.is_par_bot = 0
         AND u.account_state != 'suspended'
         AND (
           ? IS NULL
           OR instr(lower(u.handle), ?) > 0
           OR instr(lower(COALESCE(u.display_name, '')), ?) > 0
           OR instr(lower(COALESCE(u.rig_badges_json, '')), ?) > 0
         )
       GROUP BY u.id
       ORDER BY score DESC, u.id ASC
       LIMIT ? OFFSET ?`,
    )
      .bind(axis, axis, weightClass, qLower, qLower, qLower, qLower, limit, offset)
      .all<LeaderboardRow>();
    rows = result.results;
  } else {
    const countRow = await env.DB.prepare(
      `SELECT COUNT(*) AS cnt
       FROM users
       WHERE is_par_bot = 0
         AND account_state != 'suspended'
         AND (
           ? IS NULL
           OR instr(lower(handle), ?) > 0
           OR instr(lower(COALESCE(display_name, '')), ?) > 0
           OR instr(lower(COALESCE(rig_badges_json, '')), ?) > 0
         )`,
    )
      .bind(qLower, qLower, qLower, qLower)
      .first<{ cnt: number }>();
    total = Number(countRow?.cnt) || 0;

    if (axis === "duelist") {
      const result = await env.DB.prepare(
        `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                eligibility_tier, duelist_cred AS score,
                duelist_cred, builder_cred, skeptic_cred, host_cred,
                total_cred, community_cred, rig_badges_json
         FROM users
         WHERE is_par_bot = 0
           AND account_state != 'suspended'
           AND (
             ? IS NULL
             OR instr(lower(handle), ?) > 0
             OR instr(lower(COALESCE(display_name, '')), ?) > 0
             OR instr(lower(COALESCE(rig_badges_json, '')), ?) > 0
           )
         ORDER BY duelist_cred DESC, id ASC
         LIMIT ? OFFSET ?`,
      )
        .bind(qLower, qLower, qLower, qLower, limit, offset)
        .all<LeaderboardRow>();
      rows = result.results;
    } else if (axis === "builder") {
      const result = await env.DB.prepare(
        `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                eligibility_tier, builder_cred AS score,
                duelist_cred, builder_cred, skeptic_cred, host_cred,
                total_cred, community_cred, rig_badges_json
         FROM users
         WHERE is_par_bot = 0
           AND account_state != 'suspended'
           AND (
             ? IS NULL
             OR instr(lower(handle), ?) > 0
             OR instr(lower(COALESCE(display_name, '')), ?) > 0
             OR instr(lower(COALESCE(rig_badges_json, '')), ?) > 0
           )
         ORDER BY builder_cred DESC, id ASC
         LIMIT ? OFFSET ?`,
      )
        .bind(qLower, qLower, qLower, qLower, limit, offset)
        .all<LeaderboardRow>();
      rows = result.results;
    } else if (axis === "skeptic") {
      const result = await env.DB.prepare(
        `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                eligibility_tier, skeptic_cred AS score,
                duelist_cred, builder_cred, skeptic_cred, host_cred,
                total_cred, community_cred, rig_badges_json
         FROM users
         WHERE is_par_bot = 0
           AND account_state != 'suspended'
           AND (
             ? IS NULL
             OR instr(lower(handle), ?) > 0
             OR instr(lower(COALESCE(display_name, '')), ?) > 0
             OR instr(lower(COALESCE(rig_badges_json, '')), ?) > 0
           )
         ORDER BY skeptic_cred DESC, id ASC
         LIMIT ? OFFSET ?`,
      )
        .bind(qLower, qLower, qLower, qLower, limit, offset)
        .all<LeaderboardRow>();
      rows = result.results;
    } else if (axis === "host") {
      const result = await env.DB.prepare(
        `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                eligibility_tier, host_cred AS score,
                duelist_cred, builder_cred, skeptic_cred, host_cred,
                total_cred, community_cred, rig_badges_json
         FROM users
         WHERE is_par_bot = 0
           AND account_state != 'suspended'
           AND (
             ? IS NULL
             OR instr(lower(handle), ?) > 0
             OR instr(lower(COALESCE(display_name, '')), ?) > 0
             OR instr(lower(COALESCE(rig_badges_json, '')), ?) > 0
           )
         ORDER BY host_cred DESC, id ASC
         LIMIT ? OFFSET ?`,
      )
        .bind(qLower, qLower, qLower, qLower, limit, offset)
        .all<LeaderboardRow>();
      rows = result.results;
    } else {
      const result = await env.DB.prepare(
        `SELECT id AS user_id, github_id, handle, display_name, avatar_url,
                eligibility_tier, total_cred AS score,
                duelist_cred, builder_cred, skeptic_cred, host_cred,
                total_cred, community_cred, rig_badges_json
         FROM users
         WHERE is_par_bot = 0
           AND account_state != 'suspended'
           AND (
             ? IS NULL
             OR instr(lower(handle), ?) > 0
             OR instr(lower(COALESCE(display_name, '')), ?) > 0
             OR instr(lower(COALESCE(rig_badges_json, '')), ?) > 0
           )
         ORDER BY total_cred DESC, id ASC
         LIMIT ? OFFSET ?`,
      )
        .bind(qLower, qLower, qLower, qLower, limit, offset)
        .all<LeaderboardRow>();
      rows = result.results;
    }
  }

  const entries = rows.map((row, idx) => ({
    rank: offset + idx + 1,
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

  const hasMore = offset + entries.length < total;
  return jsonWithHeaders(
    {
      ok: true,
      board: "global",
      axis,
      window: windowParam,
      weight_class: weightClass,
      entries,
      total,
      has_more: hasMore,
      pagination: { limit, offset, count: entries.length, total, has_more: hasMore },
    },
    200,
    "public, max-age=30, stale-while-revalidate=60",
  );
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
     WHERE w.status NOT IN ('moderating', 'quarantined', 'removed')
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
     WHERE w.status NOT IN ('moderating', 'quarantined', 'removed')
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
     WHERE n.id = ? AND w.status NOT IN ('moderating', 'quarantined', 'removed')`,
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
