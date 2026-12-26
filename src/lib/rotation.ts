// SPDX-License-Identifier: Apache-2.0
/**
 * Biweekly Hero Rotation, 7-Check Readiness Validator & 4-Tier Fallback Ladder (`S3-04`).
 *
 * Zero GitHub write tokens required:
 *   - Tier 1: Verified Proposal Queue (community swarms passing all 7 readiness checks)
 *   - Tier 2: Pre-Committed Epoch Seed Packs (`E01`..`E26` in `hub-evaluator`)
 *   - Tier 3: Unsolved Continuous Frontier / Catalyst Spotlight
 *   - Tier 4: Evergreen `swarm-wars-ctf` anchor
 *
 * Operational guardrails:
 *   - Honors `system_flags.auto_rotation_paused`.
 *   - Enforces `T-48h` passive veto preview window before promoting a new cycle.
 *   - 15-minute `runHeroHealthGuard` fails over immediately if the active hero is
 *     paused, quarantined, removed, archived, or missing.
 */

import { loadSystemFlags } from "../db/client";
import type { Env } from "../types";
import { DAY_MS } from "./cred";

export const HOUR_MS = 60 * 60 * 1000;
export const BIWEEKLY_CYCLE_MS = 14 * DAY_MS;
export const VETO_PREVIEW_WINDOW_MS = 48 * HOUR_MS;
export const PAR_RUN_MAX_AGE_MS = 30 * DAY_MS;
export const SYNC_MAX_AGE_MS = 60 * DAY_MS;
export const FEATURE_COOLDOWN_MS = 90 * DAY_MS;
export const MIN_HERO_ELIGIBLE_VOTES = 25;
export const MIN_HERO_RANKED_VOTES = 5;
export const MAX_VOTE_BURST_RATIO_1H = 0.8;
export const HERO_SLOT = "hero";
export const EVERGREEN_HERO_SLUG = "swarm-wars-ctf";
export const EPOCH_ANCHOR_UTC_MS = Date.UTC(2026, 0, 5, 0, 0, 0, 0);

export interface EpochSeedPack {
  id: string;
  index: number;
  label: string;
  anchor_slug: string;
}

export const EPOCH_SEED_PACKS: readonly EpochSeedPack[] = Object.freeze(
  Array.from({ length: 26 }, (_v, idx) => {
    const num = idx + 1;
    const id = `E${String(num).padStart(2, "0")}`;
    return Object.freeze({
      id,
      index: num,
      label: `Season Seed Pack ${id}`,
      anchor_slug: EVERGREEN_HERO_SLUG,
    });
  }),
);

export type HeroFallbackTier = 1 | 2 | 3 | 4;

export interface HeroReadinessChecks {
  active_and_opt_in: boolean;
  clean_verified_scan_sha: boolean;
  eligible_trust_tier: boolean;
  live_green_par_run_30d: boolean;
  recently_synced_60d: boolean;
  eligible_votes_and_anti_burst: boolean;
  cooldown_and_veto_clear: boolean;
}

export interface HeroReadinessResult {
  ready: boolean;
  swarm_id: string;
  slug: string | null;
  checks: HeroReadinessChecks;
  failed_checks: Array<keyof HeroReadinessChecks>;
  details: {
    status: string | null;
    trust_tier: string | null;
    eligible_vote_count: number;
    ranked_eligible_vote_count: number;
    max_votes_in_1h: number;
    last_featured_at: number | null;
    synced_at: number | null;
  };
}

export interface HeroCandidateSelection {
  fallback_tier: HeroFallbackTier;
  swarm_id: string | null;
  slug: string | null;
  seed_pack_id: string | null;
  reason: string;
  readiness?: HeroReadinessResult;
}

export interface RotationScheduleRow {
  id: string;
  cycle_id: string;
  slot: string;
  swarm_id: string | null;
  fallback_tier: HeroFallbackTier;
  active_seed_pack_id: string | null;
  status: "scheduled" | "veto_preview" | "active" | "completed" | "vetoed";
  veto_preview_starts_at: number | null;
  starts_at: number;
  ends_at: number;
  vetoed_by: string | null;
  veto_reason: string | null;
  created_at: number;
  updated_at: number;
}

export interface BiweeklyRotationCronResult {
  ok: boolean;
  skipped_reason?: string;
  action: "none" | "bootstrapped_active" | "opened_veto_preview" | "promoted_active";
  cycle_id?: string;
  schedule?: RotationScheduleRow;
  candidate?: HeroCandidateSelection;
}

export interface HeroHealthGuardResult {
  ok: boolean;
  healthy: boolean;
  failover_triggered: boolean;
  previous_swarm_id?: string | null;
  previous_swarm_status?: string | null;
  replacement?: HeroCandidateSelection;
  schedule?: RotationScheduleRow;
}

const HEX_SCAN_SHA_RE = /^[0-9a-f]{7,40}$/i;

function isHubOptedIn(externalRefsJson: string | null | undefined): boolean {
  if (!externalRefsJson) return true;
  try {
    const parsed: unknown = JSON.parse(externalRefsJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return true;
    }
    const obj = parsed as Record<string, unknown>;
    if (obj.hub_opt_in === false) {
      return false;
    }
    return true;
  } catch {
    return true;
  }
}

export function getBiweeklyCycleWindow(nowMs: number = Date.now()): {
  cycleIndex: number;
  cycleId: string;
  startsAt: number;
  endsAt: number;
  nextCycleIndex: number;
  nextCycleId: string;
  nextStartsAt: number;
  nextEndsAt: number;
} {
  const cycleIndex = Math.max(0, Math.floor((nowMs - EPOCH_ANCHOR_UTC_MS) / BIWEEKLY_CYCLE_MS));
  const startsAt = EPOCH_ANCHOR_UTC_MS + cycleIndex * BIWEEKLY_CYCLE_MS;
  const endsAt = startsAt + BIWEEKLY_CYCLE_MS;
  const nextCycleIndex = cycleIndex + 1;
  return {
    cycleIndex,
    cycleId: `cycle-${String(cycleIndex).padStart(4, "0")}`,
    startsAt,
    endsAt,
    nextCycleIndex,
    nextCycleId: `cycle-${String(nextCycleIndex).padStart(4, "0")}`,
    nextStartsAt: endsAt,
    nextEndsAt: endsAt + BIWEEKLY_CYCLE_MS,
  };
}

export function getEpochSeedPackForCycle(cycleIndex: number): EpochSeedPack {
  const safeIdx = ((Math.trunc(cycleIndex) % EPOCH_SEED_PACKS.length) + EPOCH_SEED_PACKS.length) % EPOCH_SEED_PACKS.length;
  return EPOCH_SEED_PACKS[safeIdx]!;
}

interface SwarmReadinessRow {
  id: string;
  slug: string;
  repo_full_name: string | null;
  status: string;
  trust_tier: string;
  verified_scan_sha: string | null;
  external_refs_json: string;
  last_featured_at: number | null;
  synced_at: number | null;
}

/**
 * 7-check Hero Readiness validator for featured Hero promotion:
 *   1. `status = 'active'` & repo opt-in (`hub_opt_in !== false`)
 *   2. clean `verified_scan_sha`
 *   3. `trust_tier IN ('official', 'verified_oss')`
 *   4. live green `ci_oidc_verified` Par run within 30d
 *   5. `synced_at` within 60d
 *   6. `>= 25` eligible votes incl. `>= 5` `ranked_eligible` voters + anti-burst check
 *   7. 90d `last_featured_at` cooldown & 48h veto window clear
 */
export async function evaluateHeroReadiness(
  db: D1Database,
  swarmId: string,
  nowMs: number = Date.now(),
): Promise<HeroReadinessResult> {
  const swarm = await db
    .prepare(
      `SELECT id, slug, repo_full_name, status, trust_tier,
              verified_scan_sha, external_refs_json, last_featured_at, synced_at
       FROM swarms
       WHERE id = ?`,
    )
    .bind(swarmId)
    .first<SwarmReadinessRow>();

  if (!swarm) {
    const failed: HeroReadinessChecks = {
      active_and_opt_in: false,
      clean_verified_scan_sha: false,
      eligible_trust_tier: false,
      live_green_par_run_30d: false,
      recently_synced_60d: false,
      eligible_votes_and_anti_burst: false,
      cooldown_and_veto_clear: false,
    };
    return {
      ready: false,
      swarm_id: swarmId,
      slug: null,
      checks: failed,
      failed_checks: Object.keys(failed) as Array<keyof HeroReadinessChecks>,
      details: {
        status: null,
        trust_tier: null,
        eligible_vote_count: 0,
        ranked_eligible_vote_count: 0,
        max_votes_in_1h: 0,
        last_featured_at: null,
        synced_at: null,
      },
    };
  }

  // Check 1: active & opt-in with a real repository.
  const activeAndOptIn =
    swarm.status === "active" &&
    swarm.repo_full_name !== null &&
    swarm.repo_full_name.trim().length > 0 &&
    isHubOptedIn(swarm.external_refs_json);

  // Check 2: clean verified_scan_sha.
  const cleanVerifiedScanSha =
    swarm.verified_scan_sha !== null && HEX_SCAN_SHA_RE.test(swarm.verified_scan_sha.trim());

  // Check 3: trust tier.
  const eligibleTrustTier =
    swarm.trust_tier === "official" || swarm.trust_tier === "verified_oss";

  // Check 4: live green ci_oidc_verified Par run within 30d.
  const parCutoff = nowMs - PAR_RUN_MAX_AGE_MS;
  const parRunRow = await db
    .prepare(
      `SELECT COUNT(*) AS cnt
       FROM submissions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.swarm_id = ?
         AND u.is_par_bot = 1
         AND s.eval_trust = 'ci_oidc_verified'
         AND s.passed = 1
         AND s.status = 'verified'
         AND s.attested_at >= ?`,
    )
    .bind(swarm.id, parCutoff)
    .first<{ cnt: number }>();
  const liveGreenParRun30d = (parRunRow?.cnt ?? 0) >= 1;

  // Check 5: synced within 60d.
  const recentlySynced60d =
    swarm.synced_at !== null && swarm.synced_at >= nowMs - SYNC_MAX_AGE_MS;

  // Check 6: >=25 eligible votes incl. >=5 ranked_eligible + 1h anti-burst check.
  const [voteSummary, burstRow] = await Promise.all([
    db
      .prepare(
        `SELECT
           COUNT(*) AS eligible_cnt,
           SUM(CASE WHEN u.eligibility_tier = 'ranked_eligible' THEN 1 ELSE 0 END) AS ranked_cnt
         FROM swarm_votes sv
         INNER JOIN users u ON u.id = sv.user_id
         WHERE sv.swarm_id = ?
           AND u.eligibility_tier IN ('voter_eligible', 'ranked_eligible')`,
      )
      .bind(swarm.id)
      .first<{ eligible_cnt: number | null; ranked_cnt: number | null }>(),
    db
      .prepare(
        `SELECT MAX(bucket_cnt) AS max_1h
         FROM (
           SELECT COUNT(*) AS bucket_cnt
           FROM swarm_votes sv
           INNER JOIN users u ON u.id = sv.user_id
           WHERE sv.swarm_id = ?
             AND u.eligibility_tier IN ('voter_eligible', 'ranked_eligible')
           GROUP BY CAST(sv.created_at / 3600000 AS INTEGER)
         )`,
      )
      .bind(swarm.id)
      .first<{ max_1h: number | null }>(),
  ]);
  const eligibleVoteCount = voteSummary?.eligible_cnt ?? 0;
  const rankedVoteCount = voteSummary?.ranked_cnt ?? 0;
  const maxVotesIn1h = burstRow?.max_1h ?? 0;
  const burstFree =
    eligibleVoteCount > 0 && maxVotesIn1h / eligibleVoteCount < MAX_VOTE_BURST_RATIO_1H;
  const eligibleVotesAndAntiBurst =
    eligibleVoteCount >= MIN_HERO_ELIGIBLE_VOTES &&
    rankedVoteCount >= MIN_HERO_RANKED_VOTES &&
    burstFree;

  // Check 7: 90d cooldown & 48h veto window clear.
  const cooldownClear =
    swarm.last_featured_at === null || swarm.last_featured_at <= nowMs - FEATURE_COOLDOWN_MS;
  const vetoRow = await db
    .prepare(
      `SELECT COUNT(*) AS cnt
       FROM rotation_schedule
       WHERE swarm_id = ?
         AND status = 'vetoed'
         AND updated_at >= ?`,
    )
    .bind(swarm.id, nowMs - VETO_PREVIEW_WINDOW_MS)
    .first<{ cnt: number }>();
  const vetoClear = (vetoRow?.cnt ?? 0) === 0;
  const cooldownAndVetoClear = cooldownClear && vetoClear;

  const checks: HeroReadinessChecks = {
    active_and_opt_in: activeAndOptIn,
    clean_verified_scan_sha: cleanVerifiedScanSha,
    eligible_trust_tier: eligibleTrustTier,
    live_green_par_run_30d: liveGreenParRun30d,
    recently_synced_60d: recentlySynced60d,
    eligible_votes_and_anti_burst: eligibleVotesAndAntiBurst,
    cooldown_and_veto_clear: cooldownAndVetoClear,
  };

  const failedChecks = (Object.keys(checks) as Array<keyof HeroReadinessChecks>).filter(
    (k) => !checks[k],
  );

  return {
    ready: failedChecks.length === 0,
    swarm_id: swarm.id,
    slug: swarm.slug,
    checks,
    failed_checks: failedChecks,
    details: {
      status: swarm.status,
      trust_tier: swarm.trust_tier,
      eligible_vote_count: eligibleVoteCount,
      ranked_eligible_vote_count: rankedVoteCount,
      max_votes_in_1h: maxVotesIn1h,
      last_featured_at: swarm.last_featured_at,
      synced_at: swarm.synced_at,
    },
  };
}

export interface SelectHeroOptions {
  excludeSwarmIds?: readonly string[];
  allowTier2SeedPack?: boolean;
  cycleIndex?: number;
}

/**
 * 4-Tier Hero Fallback Ladder (zero GitHub write tokens):
 *   Tier 1: Verified Proposal Queue (passes all 7 Hero Readiness checks)
 *   Tier 2: Pre-Committed Epoch Seed Packs (`E01`..`E26`)
 *   Tier 3: Unsolved Continuous Frontier / Catalyst Spotlight
 *   Tier 4: Evergreen `swarm-wars-ctf` anchor
 */
export async function selectNextHeroCandidate(
  db: D1Database,
  nowMs: number = Date.now(),
  options: SelectHeroOptions = {},
): Promise<HeroCandidateSelection> {
  const excluded = new Set(options.excludeSwarmIds ?? []);
  const cycleIndex = options.cycleIndex ?? getBiweeklyCycleWindow(nowMs).cycleIndex;

  // Tier 1: Verified Proposal Queue (top active non-evergreen swarms passing all 7 checks).
  const tier1Candidates = await db
    .prepare(
      `SELECT id, slug
       FROM swarms
       WHERE status = 'active'
         AND slug != ?
         AND trust_tier IN ('official', 'verified_oss')
         AND vote_count >= ?
       ORDER BY vote_count DESC, created_at ASC
       LIMIT 20`,
    )
    .bind(EVERGREEN_HERO_SLUG, MIN_HERO_ELIGIBLE_VOTES)
    .all<{ id: string; slug: string }>();

  for (const cand of tier1Candidates.results) {
    if (excluded.has(cand.id)) continue;
    const readiness = await evaluateHeroReadiness(db, cand.id, nowMs);
    if (readiness.ready) {
      return {
        fallback_tier: 1,
        swarm_id: cand.id,
        slug: cand.slug,
        seed_pack_id: null,
        reason: "verified_proposal_queue",
        readiness,
      };
    }
  }

  // Tier 2: Pre-Committed Epoch Seed Packs (E01..E26).
  if (options.allowTier2SeedPack !== false) {
    const seedPack = getEpochSeedPackForCycle(cycleIndex);
    const botAnchor = await db
      .prepare(
        `SELECT id, slug
         FROM swarms
         WHERE status = 'active'
           AND (slug = ? OR (evaluator_kind = 'bot_tournament' AND trust_tier = 'official'))
         ORDER BY CASE WHEN slug = ? THEN 0 ELSE 1 END, created_at ASC
         LIMIT 5`,
      )
      .bind(seedPack.anchor_slug, seedPack.anchor_slug)
      .all<{ id: string; slug: string }>();

    for (const anchor of botAnchor.results) {
      if (excluded.has(anchor.id)) continue;
      const alreadyUsed = await db
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM rotation_schedule
           WHERE active_seed_pack_id = ? AND status IN ('active', 'completed')`,
        )
        .bind(seedPack.id)
        .first<{ cnt: number }>();
      if ((alreadyUsed?.cnt ?? 0) === 0) {
        return {
          fallback_tier: 2,
          swarm_id: anchor.id,
          slug: anchor.slug,
          seed_pack_id: seedPack.id,
          reason: `epoch_seed_pack_${seedPack.id}`,
        };
      }
    }
  }

  // Tier 3: Unsolved Continuous Frontier / Catalyst Spotlight.
  const tier3Candidates = await db
    .prepare(
      `SELECT id, slug
       FROM swarms
       WHERE status = 'active'
         AND (continuous_frontier = 1 OR mode = 'catalyst')
         AND trust_tier IN ('official', 'verified_oss')
       ORDER BY COALESCE(last_featured_at, 0) ASC, vote_count DESC, created_at ASC
       LIMIT 10`,
    )
    .all<{ id: string; slug: string }>();

  for (const cand of tier3Candidates.results) {
    if (excluded.has(cand.id)) continue;
    return {
      fallback_tier: 3,
      swarm_id: cand.id,
      slug: cand.slug,
      seed_pack_id: null,
      reason: "continuous_frontier_or_catalyst_spotlight",
    };
  }

  // Tier 4: Evergreen swarm-wars-ctf anchor.
  const evergreen = await db
    .prepare("SELECT id, slug FROM swarms WHERE slug = ? AND status = 'active'")
    .bind(EVERGREEN_HERO_SLUG)
    .first<{ id: string; slug: string }>();

  if (evergreen && !excluded.has(evergreen.id)) {
    return {
      fallback_tier: 4,
      swarm_id: evergreen.id,
      slug: evergreen.slug,
      seed_pack_id: null,
      reason: "evergreen_anchor",
    };
  }

  return {
    fallback_tier: 4,
    swarm_id: null,
    slug: EVERGREEN_HERO_SLUG,
    seed_pack_id: null,
    reason: "evergreen_anchor_unavailable",
  };
}

/**
 * Daily biweekly-rotation scheduler:
 *   - Honors `system_flags.auto_rotation_paused`.
 *   - Bootstraps an `active` hero schedule if none exists for the current cycle.
 *   - Opens a `T-48h` `veto_preview` row for the upcoming cycle.
 *   - Promotes `veto_preview -> active` once `nowMs >= starts_at`.
 */
export async function runBiweeklyRotationCron(
  env: Pick<Env, "DB">,
  nowMs: number = Date.now(),
): Promise<BiweeklyRotationCronResult> {
  const flags = await loadSystemFlags(env.DB);
  if (flags.auto_rotation_paused) {
    return { ok: true, action: "none", skipped_reason: "auto_rotation_paused" };
  }

  const window = getBiweeklyCycleWindow(nowMs);

  // 1. Promote any due veto_preview row whose starts_at has arrived.
  const duePreview = await env.DB.prepare(
    `SELECT id, cycle_id, slot, swarm_id, fallback_tier, active_seed_pack_id,
            status, veto_preview_starts_at, starts_at, ends_at, vetoed_by, veto_reason, created_at, updated_at
     FROM rotation_schedule
     WHERE slot = ? AND status = 'veto_preview' AND starts_at <= ?
     ORDER BY starts_at ASC
     LIMIT 1`,
  )
    .bind(HERO_SLOT, nowMs)
    .first<RotationScheduleRow>();

  if (duePreview) {
    const stmts: D1PreparedStatement[] = [
      env.DB.prepare(
        `UPDATE rotation_schedule
         SET status = 'completed', updated_at = ?
         WHERE slot = ? AND status = 'active' AND id != ?`,
      ).bind(nowMs, HERO_SLOT, duePreview.id),
      env.DB.prepare(
        `UPDATE rotation_schedule
         SET status = 'active', updated_at = ?
         WHERE id = ? AND status = 'veto_preview'`,
      ).bind(nowMs, duePreview.id),
    ];
    if (duePreview.swarm_id) {
      stmts.push(
        env.DB.prepare(
          `UPDATE swarms
           SET last_featured_at = ?,
               active_seed_pack_id = COALESCE(?, active_seed_pack_id),
               updated_at = ?
           WHERE id = ?`,
        ).bind(nowMs, duePreview.active_seed_pack_id, nowMs, duePreview.swarm_id),
      );
    }
    await env.DB.batch(stmts);
    return {
      ok: true,
      action: "promoted_active",
      cycle_id: duePreview.cycle_id,
      schedule: { ...duePreview, status: "active", updated_at: nowMs },
    };
  }

  // 2. Ensure current cycle has an active row on initial bootstrap.
  const existingCurrent = await env.DB.prepare(
    `SELECT id, cycle_id, slot, swarm_id, fallback_tier, active_seed_pack_id,
            status, veto_preview_starts_at, starts_at, ends_at, vetoed_by, veto_reason, created_at, updated_at
     FROM rotation_schedule
     WHERE cycle_id = ? AND slot = ?`,
  )
    .bind(window.cycleId, HERO_SLOT)
    .first<RotationScheduleRow>();

  if (!existingCurrent) {
    const candidate = await selectNextHeroCandidate(env.DB, nowMs, {
      cycleIndex: window.cycleIndex,
    });
    const id = crypto.randomUUID();
    const stmts: D1PreparedStatement[] = [
      env.DB.prepare(
        `UPDATE rotation_schedule
         SET status = 'completed', updated_at = ?
         WHERE slot = ? AND status = 'active'`,
      ).bind(nowMs, HERO_SLOT),
      env.DB.prepare(
        `INSERT OR IGNORE INTO rotation_schedule (
           id, cycle_id, slot, swarm_id, fallback_tier, active_seed_pack_id,
           status, veto_preview_starts_at, starts_at, ends_at, vetoed_by, veto_reason, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'active', NULL, ?, ?, NULL, NULL, ?, ?)`,
      ).bind(
        id,
        window.cycleId,
        HERO_SLOT,
        candidate.swarm_id,
        candidate.fallback_tier,
        candidate.seed_pack_id,
        window.startsAt,
        window.endsAt,
        nowMs,
        nowMs,
      ),
    ];
    if (candidate.swarm_id) {
      stmts.push(
        env.DB.prepare(
          `UPDATE swarms
           SET last_featured_at = ?,
               active_seed_pack_id = COALESCE(?, active_seed_pack_id),
               updated_at = ?
           WHERE id = ?`,
        ).bind(nowMs, candidate.seed_pack_id, nowMs, candidate.swarm_id),
      );
    }
    await env.DB.batch(stmts);
    return {
      ok: true,
      action: "bootstrapped_active",
      cycle_id: window.cycleId,
      candidate,
      schedule: {
        id,
        cycle_id: window.cycleId,
        slot: HERO_SLOT,
        swarm_id: candidate.swarm_id,
        fallback_tier: candidate.fallback_tier,
        active_seed_pack_id: candidate.seed_pack_id,
        status: "active",
        veto_preview_starts_at: null,
        starts_at: window.startsAt,
        ends_at: window.endsAt,
        vetoed_by: null,
        veto_reason: null,
        created_at: nowMs,
        updated_at: nowMs,
      },
    };
  }

  // 3. Open T-48h passive veto preview for the next cycle when within 48h.
  if (nowMs >= window.nextStartsAt - VETO_PREVIEW_WINDOW_MS) {
    const existingNext = await env.DB.prepare(
      `SELECT id FROM rotation_schedule WHERE cycle_id = ? AND slot = ?`,
    )
      .bind(window.nextCycleId, HERO_SLOT)
      .first<{ id: string }>();

    if (!existingNext) {
      const candidate = await selectNextHeroCandidate(env.DB, nowMs, {
        cycleIndex: window.nextCycleIndex,
      });
      const id = crypto.randomUUID();
      await env.DB.prepare(
        `INSERT OR IGNORE INTO rotation_schedule (
           id, cycle_id, slot, swarm_id, fallback_tier, active_seed_pack_id,
           status, veto_preview_starts_at, starts_at, ends_at, vetoed_by, veto_reason, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'veto_preview', ?, ?, ?, NULL, NULL, ?, ?)`,
      )
        .bind(
          id,
          window.nextCycleId,
          HERO_SLOT,
          candidate.swarm_id,
          candidate.fallback_tier,
          candidate.seed_pack_id,
          nowMs,
          window.nextStartsAt,
          window.nextEndsAt,
          nowMs,
          nowMs,
        )
        .run();

      return {
        ok: true,
        action: "opened_veto_preview",
        cycle_id: window.nextCycleId,
        candidate,
        schedule: {
          id,
          cycle_id: window.nextCycleId,
          slot: HERO_SLOT,
          swarm_id: candidate.swarm_id,
          fallback_tier: candidate.fallback_tier,
          active_seed_pack_id: candidate.seed_pack_id,
          status: "veto_preview",
          veto_preview_starts_at: nowMs,
          starts_at: window.nextStartsAt,
          ends_at: window.nextEndsAt,
          vetoed_by: null,
          veto_reason: null,
          created_at: nowMs,
          updated_at: nowMs,
        },
      };
    }
  }

  return { ok: true, action: "none", cycle_id: window.cycleId };
}

/**
 * 15-minute mid-cycle Hero Health Guard:
 * If the currently active hero swarm is paused, quarantined, removed, archived,
 * resolved_externally, or missing, immediately fail over via the 4-tier ladder.
 */
export async function runHeroHealthGuard(
  env: Pick<Env, "DB">,
  nowMs: number = Date.now(),
): Promise<HeroHealthGuardResult> {
  const active = await env.DB.prepare(
    `SELECT r.id, r.cycle_id, r.slot, r.swarm_id, r.fallback_tier, r.active_seed_pack_id,
            r.status, r.veto_preview_starts_at, r.starts_at, r.ends_at, r.vetoed_by, r.veto_reason,
            r.created_at, r.updated_at,
            s.status AS swarm_status
     FROM rotation_schedule r
     LEFT JOIN swarms s ON s.id = r.swarm_id
     WHERE r.slot = ? AND r.status = 'active'
     ORDER BY r.starts_at DESC
     LIMIT 1`,
  )
    .bind(HERO_SLOT)
    .first<RotationScheduleRow & { swarm_status: string | null }>();

  if (!active) {
    return { ok: true, healthy: true, failover_triggered: false };
  }

  if (active.swarm_id && active.swarm_status === "active") {
    return { ok: true, healthy: true, failover_triggered: false };
  }

  const unhealthyReason = active.swarm_status
    ? `health_guard_failover:${active.swarm_status}`
    : "health_guard_failover:missing_swarm";
  const excludeIds = active.swarm_id ? [active.swarm_id] : [];
  const window = getBiweeklyCycleWindow(nowMs);
  const replacement = await selectNextHeroCandidate(env.DB, nowMs, {
    excludeSwarmIds: excludeIds,
    cycleIndex: window.cycleIndex,
  });

  const failoverCycleId = `${active.cycle_id}-fb-${nowMs}`;
  const replacementId = crypto.randomUUID();
  const stmts: D1PreparedStatement[] = [
    env.DB.prepare(
      `UPDATE rotation_schedule
       SET status = 'completed', veto_reason = ?, updated_at = ?
       WHERE id = ? AND status = 'active'`,
    ).bind(unhealthyReason, nowMs, active.id),
    env.DB.prepare(
      `INSERT INTO rotation_schedule (
         id, cycle_id, slot, swarm_id, fallback_tier, active_seed_pack_id,
         status, veto_preview_starts_at, starts_at, ends_at, vetoed_by, veto_reason, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, 'active', NULL, ?, ?, NULL, NULL, ?, ?)`,
    ).bind(
      replacementId,
      failoverCycleId,
      HERO_SLOT,
      replacement.swarm_id,
      replacement.fallback_tier,
      replacement.seed_pack_id,
      nowMs,
      active.ends_at > nowMs ? active.ends_at : window.endsAt,
      nowMs,
      nowMs,
    ),
    env.DB.prepare(
      `INSERT INTO admin_audit_log (
         id, actor_user_id, actor_role, action, target_type, target_id,
         reason_code, reason, before_json, after_json, evidence_r2_key, created_at
       ) VALUES (?, NULL, 'system_health_guard', 'hero_health_guard_failover',
                 'rotation_schedule', ?, 'active_hero_unhealthy', ?, ?, ?, NULL, ?)`,
    ).bind(
      crypto.randomUUID(),
      active.id,
      unhealthyReason,
      JSON.stringify({ swarm_id: active.swarm_id, swarm_status: active.swarm_status }),
      JSON.stringify({
        replacement_swarm_id: replacement.swarm_id,
        fallback_tier: replacement.fallback_tier,
        seed_pack_id: replacement.seed_pack_id,
      }),
      nowMs,
    ),
  ];

  if (replacement.swarm_id) {
    stmts.push(
      env.DB.prepare(
        `UPDATE swarms
         SET last_featured_at = ?,
             active_seed_pack_id = COALESCE(?, active_seed_pack_id),
             updated_at = ?
         WHERE id = ?`,
      ).bind(nowMs, replacement.seed_pack_id, nowMs, replacement.swarm_id),
    );
  }

  await env.DB.batch(stmts);

  return {
    ok: true,
    healthy: false,
    failover_triggered: true,
    previous_swarm_id: active.swarm_id,
    previous_swarm_status: active.swarm_status,
    replacement,
    schedule: {
      id: replacementId,
      cycle_id: failoverCycleId,
      slot: HERO_SLOT,
      swarm_id: replacement.swarm_id,
      fallback_tier: replacement.fallback_tier,
      active_seed_pack_id: replacement.seed_pack_id,
      status: "active",
      veto_preview_starts_at: null,
      starts_at: nowMs,
      ends_at: active.ends_at > nowMs ? active.ends_at : window.endsAt,
      vetoed_by: null,
      veto_reason: null,
      created_at: nowMs,
      updated_at: nowMs,
    },
  };
}
