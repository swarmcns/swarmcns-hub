// SPDX-License-Identifier: Apache-2.0

import { readEffectiveSwarmCounters } from "./counters";
import { sha256Hex } from "./crypto";

export const DAY_MS = 24 * 60 * 60 * 1000;
export const WEEK_MS = 7 * DAY_MS;
export const MONTH_30D_MS = 30 * DAY_MS;

export type CredBucket = "ranked" | "community";
export type CredAxis = "duelist" | "builder" | "skeptic" | "host";
export type CredSettlementState = "settled" | "held_review" | "revoked";
export type TrustTier = "official" | "verified_oss" | "community" | "unranked";
export type BuilderCardTier = "small" | "complex" | "hard_proof";
export type PairwiseWinner = "a" | "b" | "tie" | "both_bad";

export const TRUST_TIER_CONFIG: Readonly<
  Record<TrustTier, { multiplier: number; bucket: CredBucket | null }>
> = Object.freeze({
  official: { multiplier: 1.0, bucket: "ranked" },
  verified_oss: { multiplier: 0.75, bucket: "ranked" },
  community: { multiplier: 0.25, bucket: "community" },
  unranked: { multiplier: 0.0, bucket: null },
});

export const CRED_POINTS = Object.freeze({
  DUELIST_HOLDOUT_PASS: 25,
  DUELIST_PODIUM_1ST: 100,
  DUELIST_PODIUM_2ND: 60,
  DUELIST_PODIUM_3RD: 35,
  DUELIST_EFFICIENCY_UPSET: 40,
  DUELIST_RECORD_TAKEOVER: 30,

  BUILDER_CARD_SMALL: 15,
  BUILDER_CARD_COMPLEX: 35,
  BUILDER_CARD_HARD_PROOF: 75,
  BUILDER_CROSS_MODEL_BONUS: 10,
  BUILDER_CLEAN_ZERO_REWORK_BONUS: 5,

  SKEPTIC_RUBBER_STAMP: 5,
  SKEPTIC_RUBBER_STAMP_REGRESSION_CLAWBACK: -15,
  SKEPTIC_DEFECT_CATCH: 45, // 9x rubber-stamp reward
  SKEPTIC_PROVISIONAL_REFUTATION: 75,
  SKEPTIC_EXTERNAL_SCOUT: 20,
  SKEPTIC_REGRESSION_TEST: 30,

  HOST_UNIQUE_CONTRIBUTOR: 10,
  HOST_CLEAN_SHIP_BONUS: 50,
});

export const CRED_GUARDRAILS = Object.freeze({
  MIN_SUBSTANTIVE_DIFF_LINES: 5,
  BUILDER_WEEKLY_FULL_RATE_CARDS: 5,
  BUILDER_WEEKLY_DIMINISHING_MULTIPLIER: 0.5,
  BUILDER_MONTHLY_REPO_CAP: 250,
  HOST_PER_SWARM_CAP: 100,
  HOST_CLEAN_SHIP_MIN_CONTRIBUTORS: 3,
  HOST_CLEAN_SHIP_MIN_VERIFIED_RATIO: 0.9,
  EFFICIENCY_UPSET_PAR_RATIO: 0.25,
  PODIUM_MIN_FULL_ENTRANTS: 5,
  COLLUSION_CONCENTRATION_LIMIT: 0.6,
  COLLUSION_MIN_DISTINCT_COUNTERPARTIES: 3,
  DEFAULT_SLOP_PENALTY: -15,
  SLOP_BASE_COOLDOWN_DAYS: 7,
  SLOP_SUSPEND_THRESHOLD_30D: 3,
  PAIRWISE_INITIAL_ELO: 1200,
  PAIRWISE_BASE_K: 32,
  MAX_RIG_BADGES: 12,
});

export interface CredLedgerEnv {
  DB: D1Database;
}

export interface SettleSubmissionOptions {
  nowMs?: number;
  builderCardTier?: BuilderCardTier;
  cleanZeroRework?: boolean;
  selfMerged?: boolean;
  parCostUsdMicros?: number | null;
  beatsParBot?: boolean;
  isRecordTakeover?: boolean;
  podiumPlace?: 1 | 2 | 3 | null;
  uniqueEntrants?: number;
  skepticUserId?: string | null;
  skepticAction?:
    | "rubber_stamp"
    | "defect_catch"
    | "provisional_refutation"
    | "external_scout"
    | "regression_test"
    | null;
  regressionPenalty?: boolean;
  counterpartyUserId?: string | null;
}

export interface SettledLedgerItem {
  id: string;
  user_id: string;
  bucket: CredBucket;
  axis: CredAxis;
  event_type: string;
  delta: number;
  settlement_state: CredSettlementState;
  idempotency_key: string;
  reason_code: string | null;
  inserted: boolean;
}

export interface SettleSubmissionResult {
  ok: boolean;
  submission_id: string;
  skipped_reason?: string;
  trust_tier: TrustTier;
  bucket: CredBucket | null;
  entries: SettledLedgerItem[];
  held_for_review: number;
  total_ranked_minted: number;
  total_community_minted: number;
}

export interface RecomputedUserBalances {
  user_id: string;
  duelist_cred: number;
  builder_cred: number;
  skeptic_cred: number;
  host_cred: number;
  total_cred: number;
  community_cred: number;
}

interface SubmissionJoinRow {
  id: string;
  swarm_id: string;
  user_id: string;
  eval_trust: string;
  runner_environment: string;
  verification_oracle: string;
  verdict: string;
  passed: number;
  primary_metric_value: number | null;
  verified_cost_usd_micros: number | null;
  substantive_diff_lines: number;
  cross_model_distinct: number;
  writer_model_family: string | null;
  auditor_model_family: string | null;
  skeptic_github_id: number | null;
  weight_class: string;
  rig_json: string;
  status: string;
  verified_at: number | null;
  attested_at: number;

  swarm_mode: string;
  swarm_status: string;
  swarm_trust_tier: TrustTier;
  swarm_creator_user_id: string | null;
  swarm_metric_direction: "maximize" | "minimize" | "pass_fail";
  swarm_continuous_frontier: number;
  swarm_external_refs_json: string;
  swarm_submission_count: number;
  swarm_verified_submission_count: number;
}

interface LedgerCandidate {
  userId: string;
  counterpartyUserId: string | null;
  swarmId: string | null;
  submissionId: string | null;
  bucket: CredBucket;
  axis: CredAxis;
  eventType: string;
  delta: number;
  idempotencyKey: string;
  reasonCode: string | null;
  actorUserId?: string | null;
}

interface PlannedLedgerEntry extends LedgerCandidate {
  id: string;
  settlementState: CredSettlementState;
  entryHash: string;
  createdAt: number;
}

const BADGE_SAFE_RE = /^[A-Za-z0-9][A-Za-z0-9._:/+-]{0,47}$/;

export function normalizeRigBadge(prefix: string, rawValue: unknown): string | null {
  if (typeof rawValue !== "string") return null;
  const cleaned = rawValue.trim().replace(/\s+/g, "-").slice(0, 36);
  if (cleaned.length === 0) return null;
  const badge = `${prefix}:${cleaned}`.toLowerCase();
  return BADGE_SAFE_RE.test(badge) ? badge : null;
}

/**
 * Derive receipt-attested rig badges strictly from verified submission rig_json.
 */
export function extractRigBadgesFromJson(rigJson: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rigJson);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return [];
  }
  const obj = parsed as Record<string, unknown>;
  const out = new Set<string>();

  const candidates: Array<[string, unknown]> = [
    ["ide", obj.ide],
    ["model", obj.model],
    ["family", obj.model_family],
    ["harness", obj.harness ?? obj.harness_source],
    ["runtime", obj.runtime],
    ["local", obj.local_model],
    ["hw", obj.hardware],
    ["os", obj.os],
  ];
  for (const [prefix, value] of candidates) {
    const badge = normalizeRigBadge(prefix, value);
    if (badge) {
      out.add(badge);
    }
  }
  if (Array.isArray(obj.models)) {
    for (const model of obj.models.slice(0, 4)) {
      const badge = normalizeRigBadge("model", model);
      if (badge) {
        out.add(badge);
      }
    }
  }
  if (Array.isArray(obj.tools)) {
    for (const tool of obj.tools.slice(0, 4)) {
      const badge = normalizeRigBadge("tool", tool);
      if (badge) {
        out.add(badge);
      }
    }
  }

  return [...out].sort().slice(0, CRED_GUARDRAILS.MAX_RIG_BADGES);
}

/**
 * Compute Bracket Podium Cred scaled by Trust Tier and min(1, uniqueEntrants / 5).
 */
export function computePodiumCred(
  place: 1 | 2 | 3,
  trustTier: TrustTier,
  uniqueEntrants: number,
): number {
  const tier = TRUST_TIER_CONFIG[trustTier];
  if (tier.multiplier <= 0 || uniqueEntrants <= 0) {
    return 0;
  }
  const base =
    place === 1
      ? CRED_POINTS.DUELIST_PODIUM_1ST
      : place === 2
        ? CRED_POINTS.DUELIST_PODIUM_2ND
        : CRED_POINTS.DUELIST_PODIUM_3RD;
  const entrantScale = Math.min(1, uniqueEntrants / CRED_GUARDRAILS.PODIUM_MIN_FULL_ENTRANTS);
  return Math.floor(base * tier.multiplier * entrantScale);
}

/**
 * Check whether writer and auditor model families are present and distinct.
 */
export function isIndependentCrossModel(
  writerFamily: string | null | undefined,
  auditorFamily: string | null | undefined,
): boolean {
  const w = typeof writerFamily === "string" ? writerFamily.trim().toLowerCase() : "";
  const a = typeof auditorFamily === "string" ? auditorFamily.trim().toLowerCase() : "";
  if (w.length === 0 || a.length === 0) {
    return false;
  }
  return w !== a;
}

export async function computeCredEntryHash(params: {
  idempotencyKey: string;
  userId: string;
  counterpartyUserId: string | null;
  swarmId: string | null;
  submissionId: string | null;
  bucket: CredBucket;
  axis: CredAxis;
  settlementState: CredSettlementState;
  eventType: string;
  delta: number;
  revokesEntryId: string | null;
  createdAt: number;
}): Promise<string> {
  const canonical = [
    "cns-cred-v1",
    params.idempotencyKey,
    params.userId,
    params.counterpartyUserId ?? "",
    params.swarmId ?? "",
    params.submissionId ?? "",
    params.bucket,
    params.axis,
    params.settlementState,
    params.eventType,
    String(params.delta),
    params.revokesEntryId ?? "",
    String(params.createdAt),
  ].join("|");
  return sha256Hex(canonical);
}

export function buildRecomputeUserBalanceStatement(
  db: D1Database,
  userId: string,
  nowMs: number,
): D1PreparedStatement {
  return db
    .prepare(
      `UPDATE users
       SET duelist_cred = COALESCE((
             SELECT SUM(delta) FROM cred_ledger
             WHERE user_id = ? AND bucket = 'ranked' AND axis = 'duelist' AND settlement_state = 'settled'
           ), 0),
           builder_cred = COALESCE((
             SELECT SUM(delta) FROM cred_ledger
             WHERE user_id = ? AND bucket = 'ranked' AND axis = 'builder' AND settlement_state = 'settled'
           ), 0),
           skeptic_cred = COALESCE((
             SELECT SUM(delta) FROM cred_ledger
             WHERE user_id = ? AND bucket = 'ranked' AND axis = 'skeptic' AND settlement_state = 'settled'
           ), 0),
           host_cred = COALESCE((
             SELECT SUM(delta) FROM cred_ledger
             WHERE user_id = ? AND bucket = 'ranked' AND axis = 'host' AND settlement_state = 'settled'
           ), 0),
           total_cred = COALESCE((
             SELECT SUM(delta) FROM cred_ledger
             WHERE user_id = ? AND bucket = 'ranked' AND settlement_state = 'settled'
           ), 0),
           community_cred = COALESCE((
             SELECT SUM(delta) FROM cred_ledger
             WHERE user_id = ? AND bucket = 'community' AND settlement_state = 'settled'
           ), 0),
           updated_at = ?
       WHERE id = ?`,
    )
    .bind(userId, userId, userId, userId, userId, userId, nowMs, userId);
}

export function buildPromoteRankedEligibleStatement(
  db: D1Database,
  userId: string,
  nowMs: number,
): D1PreparedStatement {
  return db
    .prepare(
      `UPDATE users
       SET eligibility_tier = 'ranked_eligible',
           updated_at = ?
       WHERE id = ?
         AND eligibility_tier IN ('probationary', 'voter_eligible')
         AND total_cred >= 1`,
    )
    .bind(nowMs, userId);
}

function buildInsertLedgerStatement(
  db: D1Database,
  entry: PlannedLedgerEntry,
  revokesEntryId: string | null = null,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT OR IGNORE INTO cred_ledger (
         id, user_id, counterparty_user_id, swarm_id, submission_id,
         bucket, axis, settlement_state, event_type, delta,
         idempotency_key, reason_code, revokes_entry_id, actor_user_id,
         entry_hash, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      entry.id,
      entry.userId,
      entry.counterpartyUserId,
      entry.swarmId,
      entry.submissionId,
      entry.bucket,
      entry.axis,
      entry.settlementState,
      entry.eventType,
      entry.delta,
      entry.idempotencyKey,
      entry.reasonCode,
      revokesEntryId,
      entry.actorUserId ?? null,
      entry.entryHash,
      entry.createdAt,
    );
}

/**
 * Read a user's persisted derived Cred balances in a single SELECT without correlated subqueries.
 */
export async function readUserCredBalances(
  db: D1Database,
  userId: string,
): Promise<RecomputedUserBalances> {
  const row = await db
    .prepare(
      `SELECT id, duelist_cred, builder_cred, skeptic_cred, host_cred, total_cred, community_cred
       FROM users WHERE id = ?`,
    )
    .bind(userId)
    .first<{
      id: string;
      duelist_cred: number;
      builder_cred: number;
      skeptic_cred: number;
      host_cred: number;
      total_cred: number;
      community_cred: number;
    }>();

  if (!row) {
    throw new Error(`User not found during Cred recomputation: ${userId}`);
  }

  return {
    user_id: row.id,
    duelist_cred: row.duelist_cred,
    builder_cred: row.builder_cred,
    skeptic_cred: row.skeptic_cred,
    host_cred: row.host_cred,
    total_cred: row.total_cred,
    community_cred: row.community_cred,
  };
}

/**
 * Atomically recompute and persist a user's derived Cred balances from the append-only ledger.
 */
export async function recomputeUserCredBalances(
  db: D1Database,
  userId: string,
  nowMs: number = Date.now(),
): Promise<RecomputedUserBalances> {
  await db.batch([
    buildRecomputeUserBalanceStatement(db, userId, nowMs),
    buildPromoteRankedEligibleStatement(db, userId, nowMs),
  ]);

  return readUserCredBalances(db, userId);
}

function parseParCostFromExternalRefs(externalRefsJson: string): number | null {
  try {
    const parsed: unknown = JSON.parse(externalRefsJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    const raw = (parsed as Record<string, unknown>).par_cost_usd_micros;
    if (typeof raw === "number" && Number.isFinite(raw) && raw > 0) {
      return raw;
    }
  } catch {
    return null;
  }
  return null;
}

export async function lookupParCostUsdMicros(
  db: D1Database,
  swarmId: string,
  weightClass: string,
  externalRefsJson: string,
): Promise<number | null> {
  const row = await db
    .prepare(
      `SELECT MIN(s.verified_cost_usd_micros) AS min_par_cost
       FROM submissions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.swarm_id = ?
         AND s.weight_class = ?
         AND s.status = 'verified'
         AND s.passed = 1
         AND u.is_par_bot = 1
         AND s.verified_cost_usd_micros IS NOT NULL
         AND s.verified_cost_usd_micros > 0`,
    )
    .bind(swarmId, weightClass)
    .first<{ min_par_cost: number | null }>();

  if (row && typeof row.min_par_cost === "number" && row.min_par_cost > 0) {
    return row.min_par_cost;
  }
  return parseParCostFromExternalRefs(externalRefsJson);
}

async function detectReciprocalCollusionHold(
  db: D1Database,
  params: {
    userId: string;
    counterpartyUserId: string | null;
    pendingDelta: number;
    nowMs: number;
  },
): Promise<boolean> {
  const { userId, counterpartyUserId, pendingDelta, nowMs } = params;
  if (!counterpartyUserId || counterpartyUserId === userId || pendingDelta <= 0) {
    return false;
  }
  const sinceMs = nowMs - MONTH_30D_MS;

  const userRows = await db
    .prepare(
      `SELECT counterparty_user_id, SUM(delta) AS total_delta
       FROM cred_ledger
       WHERE user_id = ?
         AND counterparty_user_id IS NOT NULL
         AND counterparty_user_id != user_id
         AND axis != 'host'
         AND delta > 0
         AND settlement_state IN ('settled', 'held_review')
         AND revokes_entry_id IS NULL
         AND created_at >= ?
       GROUP BY counterparty_user_id`,
    )
    .bind(userId, sinceMs)
    .all<{ counterparty_user_id: string; total_delta: number }>();

  const cpRows = await db
    .prepare(
      `SELECT counterparty_user_id, SUM(delta) AS total_delta
       FROM cred_ledger
       WHERE user_id = ?
         AND counterparty_user_id IS NOT NULL
         AND counterparty_user_id != user_id
         AND axis != 'host'
         AND delta > 0
         AND settlement_state IN ('settled', 'held_review')
         AND revokes_entry_id IS NULL
         AND created_at >= ?
       GROUP BY counterparty_user_id`,
    )
    .bind(counterpartyUserId, sinceMs)
    .all<{ counterparty_user_id: string; total_delta: number }>();

  const userTotals = new Map<string, number>();
  for (const r of userRows.results) {
    userTotals.set(r.counterparty_user_id, r.total_delta);
  }
  userTotals.set(
    counterpartyUserId,
    (userTotals.get(counterpartyUserId) ?? 0) + pendingDelta,
  );

  const cpTotals = new Map<string, number>();
  for (const r of cpRows.results) {
    cpTotals.set(r.counterparty_user_id, r.total_delta);
  }

  // Reciprocal check requires mutual activity between the two users in the 30d window.
  const reverseSum = cpTotals.get(userId) ?? 0;
  if (reverseSum <= 0) {
    return false;
  }

  let userTotalAll = 0;
  for (const val of userTotals.values()) {
    userTotalAll += val;
  }
  let cpTotalAll = 0;
  for (const val of cpTotals.values()) {
    cpTotalAll += val;
  }

  const forwardWithCp = userTotals.get(counterpartyUserId) ?? 0;
  const userConcentration = userTotalAll > 0 ? forwardWithCp / userTotalAll : 0;
  const cpConcentration = cpTotalAll > 0 ? reverseSum / cpTotalAll : 0;

  const userTightLoop =
    userTotals.size < CRED_GUARDRAILS.COLLUSION_MIN_DISTINCT_COUNTERPARTIES &&
    userConcentration > CRED_GUARDRAILS.COLLUSION_CONCENTRATION_LIMIT;
  const cpTightLoop =
    cpTotals.size < CRED_GUARDRAILS.COLLUSION_MIN_DISTINCT_COUNTERPARTIES &&
    cpConcentration > CRED_GUARDRAILS.COLLUSION_CONCENTRATION_LIMIT;

  return userTightLoop || cpTightLoop;
}

function resolveBuilderBasePoints(
  sub: SubmissionJoinRow,
  overrideTier?: BuilderCardTier,
): number {
  if (overrideTier === "hard_proof") return CRED_POINTS.BUILDER_CARD_HARD_PROOF;
  if (overrideTier === "complex") return CRED_POINTS.BUILDER_CARD_COMPLEX;
  if (overrideTier === "small") return CRED_POINTS.BUILDER_CARD_SMALL;
  if (sub.verification_oracle === "lean4_kernel") {
    return CRED_POINTS.BUILDER_CARD_HARD_PROOF;
  }
  if (sub.substantive_diff_lines >= 100) {
    return CRED_POINTS.BUILDER_CARD_COMPLEX;
  }
  return CRED_POINTS.BUILDER_CARD_SMALL;
}

async function computeRebuiltRigBadges(
  db: D1Database,
  userId: string,
  extraRigJson: string | null,
): Promise<string[]> {
  const rows = await db
    .prepare(
      `SELECT rig_json FROM submissions
       WHERE user_id = ? AND status = 'verified' AND eval_trust IN ('ci_oidc_verified', 'federated_attested')
       ORDER BY attested_at DESC
       LIMIT 50`,
    )
    .bind(userId)
    .all<{ rig_json: string }>();

  const merged = new Set<string>();
  if (extraRigJson) {
    for (const badge of extractRigBadgesFromJson(extraRigJson)) {
      merged.add(badge);
    }
  }
  for (const row of rows.results) {
    for (const badge of extractRigBadgesFromJson(row.rig_json)) {
      merged.add(badge);
    }
  }
  return [...merged].sort().slice(0, CRED_GUARDRAILS.MAX_RIG_BADGES);
}

/**
 * Settle 4-axis Cred for a verified submission atomically in DB.batch([...]).
 * Never mints Cred for provisional, unranked, refuted, or non-OIDC submissions.
 */
export async function settleSubmissionCred(
  env: CredLedgerEnv,
  submissionId: string,
  options: SettleSubmissionOptions = {},
): Promise<SettleSubmissionResult> {
  const nowMs = options.nowMs ?? Date.now();

  const sub = await env.DB.prepare(
    `SELECT s.id, s.swarm_id, s.user_id, s.eval_trust, s.runner_environment,
            s.verification_oracle, s.verdict, s.passed, s.primary_metric_value,
            s.verified_cost_usd_micros, s.substantive_diff_lines,
            s.cross_model_distinct, s.writer_model_family, s.auditor_model_family,
            s.skeptic_github_id, s.weight_class, s.rig_json, s.status,
            s.verified_at, s.attested_at,
            w.mode AS swarm_mode, w.status AS swarm_status,
            w.trust_tier AS swarm_trust_tier,
            w.creator_user_id AS swarm_creator_user_id,
            w.metric_direction AS swarm_metric_direction,
            w.continuous_frontier AS swarm_continuous_frontier,
            w.external_refs_json AS swarm_external_refs_json,
            w.submission_count AS swarm_submission_count,
            w.verified_submission_count AS swarm_verified_submission_count
     FROM submissions s
     INNER JOIN swarms w ON w.id = s.swarm_id
     WHERE s.id = ?`,
  )
    .bind(submissionId)
    .first<SubmissionJoinRow>();

  if (!sub) {
    return {
      ok: false,
      submission_id: submissionId,
      skipped_reason: "submission_not_found",
      trust_tier: "unranked",
      bucket: null,
      entries: [],
      held_for_review: 0,
      total_ranked_minted: 0,
      total_community_minted: 0,
    };
  }

  const tierCfg = TRUST_TIER_CONFIG[sub.swarm_trust_tier] ?? TRUST_TIER_CONFIG.unranked;
  if (sub.status !== "verified") {
    return {
      ok: true,
      submission_id: sub.id,
      skipped_reason: `status_${sub.status}`,
      trust_tier: sub.swarm_trust_tier,
      bucket: tierCfg.bucket,
      entries: [],
      held_for_review: 0,
      total_ranked_minted: 0,
      total_community_minted: 0,
    };
  }
  const isTrustedOidc =
    sub.eval_trust === "ci_oidc_verified" && sub.runner_environment === "github-hosted";
  const isTrustedFederated =
    sub.eval_trust === "federated_attested" && sub.runner_environment === "federated";
  if (!isTrustedOidc && !isTrustedFederated) {
    return {
      ok: true,
      submission_id: sub.id,
      skipped_reason: "untrusted_eval_or_runner",
      trust_tier: sub.swarm_trust_tier,
      bucket: tierCfg.bucket,
      entries: [],
      held_for_review: 0,
      total_ranked_minted: 0,
      total_community_minted: 0,
    };
  }
  if (sub.passed !== 1) {
    return {
      ok: true,
      submission_id: sub.id,
      skipped_reason: "submission_did_not_pass",
      trust_tier: sub.swarm_trust_tier,
      bucket: tierCfg.bucket,
      entries: [],
      held_for_review: 0,
      total_ranked_minted: 0,
      total_community_minted: 0,
    };
  }

  const updatedBadges = await computeRebuiltRigBadges(env.DB, sub.user_id, sub.rig_json);

  // Unranked swarms update receipt-attested rig badges only; 0 Cred minted.
  if (tierCfg.bucket === null || tierCfg.multiplier <= 0) {
    await env.DB.prepare("UPDATE users SET rig_badges_json = ?, updated_at = ? WHERE id = ?")
      .bind(JSON.stringify(updatedBadges), nowMs, sub.user_id)
      .run();
    return {
      ok: true,
      submission_id: sub.id,
      skipped_reason: "unranked_trust_tier",
      trust_tier: sub.swarm_trust_tier,
      bucket: null,
      entries: [],
      held_for_review: 0,
      total_ranked_minted: 0,
      total_community_minted: 0,
    };
  }

  const bucket: CredBucket = tierCfg.bucket;
  const authorIsCreator =
    sub.swarm_creator_user_id !== null && sub.swarm_creator_user_id === sub.user_id;
  const isSelfDealt = authorIsCreator || options.selfMerged === true;

  // Check if author is suspended from claiming verified_oss Cred due to slop circuit-breaker.
  const authorRow = await env.DB.prepare(
    "SELECT eligibility_tier, is_par_bot FROM users WHERE id = ?",
  )
    .bind(sub.user_id)
    .first<{ eligibility_tier: string; is_par_bot: number }>();

  if (!authorRow || authorRow.is_par_bot === 1) {
    return {
      ok: true,
      submission_id: sub.id,
      skipped_reason: authorRow ? "par_bot_excluded" : "author_not_found",
      trust_tier: sub.swarm_trust_tier,
      bucket,
      entries: [],
      held_for_review: 0,
      total_ranked_minted: 0,
      total_community_minted: 0,
    };
  }

  const authorSuspendedForVerifiedOss =
    authorRow.eligibility_tier === "suspended" && sub.swarm_trust_tier === "verified_oss";

  const candidates: LedgerCandidate[] = [];
  const defaultCounterparty =
    options.counterpartyUserId !== undefined
      ? options.counterpartyUserId
      : sub.swarm_creator_user_id && sub.swarm_creator_user_id !== sub.user_id
        ? sub.swarm_creator_user_id
        : null;

  // ---------------------------------------------------------------------------
  // 1. DUELIST axis
  // ---------------------------------------------------------------------------
  const isDuelMode = sub.swarm_mode === "duel" || sub.swarm_mode === "game_jam";
  if (isDuelMode && !authorSuspendedForVerifiedOss) {
    // Verified Holdout Pass (Official Duels only)
    if (sub.swarm_trust_tier === "official" && options.beatsParBot !== false) {
      candidates.push({
        userId: sub.user_id,
        counterpartyUserId: defaultCounterparty,
        swarmId: sub.swarm_id,
        submissionId: sub.id,
        bucket: "ranked",
        axis: "duelist",
        eventType: "duelist_holdout_pass",
        delta: CRED_POINTS.DUELIST_HOLDOUT_PASS,
        idempotencyKey: `cred:${sub.id}:duelist:holdout_pass`,
        reasonCode: "verified_holdout_pass",
      });
    }

    // Efficiency / Local Upset (<= 25% Par cost, one-time per Duel per user)
    if (sub.verified_cost_usd_micros !== null && sub.verified_cost_usd_micros > 0) {
      const parCost =
        options.parCostUsdMicros !== undefined
          ? options.parCostUsdMicros
          : await lookupParCostUsdMicros(
              env.DB,
              sub.swarm_id,
              sub.weight_class,
              sub.swarm_external_refs_json,
            );
      if (
        parCost !== null &&
        parCost > 0 &&
        sub.verified_cost_usd_micros <= parCost * CRED_GUARDRAILS.EFFICIENCY_UPSET_PAR_RATIO
      ) {
        const upsetDelta = Math.floor(CRED_POINTS.DUELIST_EFFICIENCY_UPSET * tierCfg.multiplier);
        if (upsetDelta > 0) {
          candidates.push({
            userId: sub.user_id,
            counterpartyUserId: defaultCounterparty,
            swarmId: sub.swarm_id,
            submissionId: sub.id,
            bucket,
            axis: "duelist",
            eventType: "duelist_efficiency_upset",
            delta: upsetDelta,
            idempotencyKey: `cred:${sub.swarm_id}:${sub.user_id}:duelist:efficiency_upset`,
            reasonCode: "efficiency_upset_le_25pct_par",
          });
        }
      }
    }

    // New #1 Record Takeover (one-time per submission)
    if (options.isRecordTakeover === true) {
      const takeoverDelta = Math.floor(CRED_POINTS.DUELIST_RECORD_TAKEOVER * tierCfg.multiplier);
      if (takeoverDelta > 0) {
        candidates.push({
          userId: sub.user_id,
          counterpartyUserId: defaultCounterparty,
          swarmId: sub.swarm_id,
          submissionId: sub.id,
          bucket,
          axis: "duelist",
          eventType: "duelist_record_takeover",
          delta: takeoverDelta,
          idempotencyKey: `cred:${sub.id}:duelist:record_takeover`,
          reasonCode: "new_number_one_record",
        });
      }
    }

    // Bracket Podium (1st / 2nd / 3rd scaled by tier and entrant count)
    if (options.podiumPlace && options.uniqueEntrants && options.uniqueEntrants > 0) {
      const podiumDelta = computePodiumCred(
        options.podiumPlace,
        sub.swarm_trust_tier,
        options.uniqueEntrants,
      );
      if (podiumDelta > 0) {
        candidates.push({
          userId: sub.user_id,
          counterpartyUserId: defaultCounterparty,
          swarmId: sub.swarm_id,
          submissionId: sub.id,
          bucket,
          axis: "duelist",
          eventType: `duelist_podium_${options.podiumPlace}`,
          delta: podiumDelta,
          idempotencyKey: `cred:${sub.swarm_id}:${sub.weight_class}:${sub.user_id}:duelist:podium_${options.podiumPlace}`,
          reasonCode: `bracket_podium_${options.podiumPlace}`,
        });
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 2. BUILDER axis (zero self-dealing, >=5 substantive lines, weekly/monthly caps)
  // ---------------------------------------------------------------------------
  const hasSubstantiveDiff =
    sub.substantive_diff_lines >= CRED_GUARDRAILS.MIN_SUBSTANTIVE_DIFF_LINES;

  if (!isSelfDealt && hasSubstantiveDiff && !authorSuspendedForVerifiedOss) {
    const weekAgoMs = nowMs - WEEK_MS;
    const monthAgoMs = nowMs - MONTH_30D_MS;

    const weeklyRow = await env.DB.prepare(
      `SELECT COUNT(DISTINCT submission_id) AS card_count
       FROM cred_ledger
       WHERE user_id = ?
         AND swarm_id = ?
         AND axis = 'builder'
         AND event_type = 'builder_card_merged'
         AND settlement_state IN ('settled', 'held_review')
         AND revokes_entry_id IS NULL
         AND created_at >= ?`,
    )
      .bind(sub.user_id, sub.swarm_id, weekAgoMs)
      .first<{ card_count: number }>();

    const monthlyRow = await env.DB.prepare(
      `SELECT COALESCE(SUM(delta), 0) AS total_delta
       FROM cred_ledger
       WHERE user_id = ?
         AND swarm_id = ?
         AND axis = 'builder'
         AND settlement_state IN ('settled', 'held_review')
         AND created_at >= ?`,
    )
      .bind(sub.user_id, sub.swarm_id, monthAgoMs)
      .first<{ total_delta: number }>();

    const cardsLast7d = weeklyRow?.card_count ?? 0;
    const earnedLast30d = monthlyRow?.total_delta ?? 0;
    let remainingMonthlyCap = Math.max(0, CRED_GUARDRAILS.BUILDER_MONTHLY_REPO_CAP - earnedLast30d);

    const diminishing =
      cardsLast7d >= CRED_GUARDRAILS.BUILDER_WEEKLY_FULL_RATE_CARDS
        ? CRED_GUARDRAILS.BUILDER_WEEKLY_DIMINISHING_MULTIPLIER
        : 1.0;

    const rawBase = resolveBuilderBasePoints(sub, options.builderCardTier);
    const scaledBase = Math.floor(rawBase * tierCfg.multiplier * diminishing);
    const clampedBase = Math.min(scaledBase, remainingMonthlyCap);
    remainingMonthlyCap -= clampedBase;

    if (clampedBase > 0) {
      candidates.push({
        userId: sub.user_id,
        counterpartyUserId: defaultCounterparty,
        swarmId: sub.swarm_id,
        submissionId: sub.id,
        bucket,
        axis: "builder",
        eventType: "builder_card_merged",
        delta: clampedBase,
        idempotencyKey: `cred:${sub.id}:builder:card_merged`,
        reasonCode:
          diminishing < 1
            ? "verified_card_diminishing_0_5x"
            : "verified_card_merged",
      });
    }

    // Independent Writer != Auditor bonus (+10)
    const crossModelValid =
      sub.cross_model_distinct === 1 &&
      isIndependentCrossModel(sub.writer_model_family, sub.auditor_model_family);
    if (crossModelValid && remainingMonthlyCap > 0) {
      const bonus = Math.min(
        Math.floor(CRED_POINTS.BUILDER_CROSS_MODEL_BONUS * tierCfg.multiplier * diminishing),
        remainingMonthlyCap,
      );
      if (bonus > 0) {
        remainingMonthlyCap -= bonus;
        candidates.push({
          userId: sub.user_id,
          counterpartyUserId: defaultCounterparty,
          swarmId: sub.swarm_id,
          submissionId: sub.id,
          bucket,
          axis: "builder",
          eventType: "builder_cross_model_bonus",
          delta: bonus,
          idempotencyKey: `cred:${sub.id}:builder:cross_model`,
          reasonCode: "writer_ne_auditor",
        });
      }
    }

    // Clean 0-rework receipt bonus (+5)
    if (options.cleanZeroRework === true && remainingMonthlyCap > 0) {
      const bonus = Math.min(
        Math.floor(CRED_POINTS.BUILDER_CLEAN_ZERO_REWORK_BONUS * tierCfg.multiplier * diminishing),
        remainingMonthlyCap,
      );
      if (bonus > 0) {
        remainingMonthlyCap -= bonus;
        candidates.push({
          userId: sub.user_id,
          counterpartyUserId: defaultCounterparty,
          swarmId: sub.swarm_id,
          submissionId: sub.id,
          bucket,
          axis: "builder",
          eventType: "builder_clean_receipt_bonus",
          delta: bonus,
          idempotencyKey: `cred:${sub.id}:builder:clean_receipt`,
          reasonCode: "clean_zero_rework",
        });
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 3. SKEPTIC axis (9x defect-catch multiplier; independent cross-model check)
  // ---------------------------------------------------------------------------
  let skepticUserId = options.skepticUserId ?? null;
  if (!skepticUserId && sub.skeptic_github_id !== null) {
    const skepticRow = await env.DB.prepare("SELECT id FROM users WHERE github_id = ?")
      .bind(sub.skeptic_github_id)
      .first<{ id: string }>();
    skepticUserId = skepticRow?.id ?? null;
  }

  const skepticAction = options.skepticAction ?? null;
  const crossModelOkForSkeptic =
    sub.cross_model_distinct === 1 &&
    isIndependentCrossModel(sub.writer_model_family, sub.auditor_model_family);

  if (
    skepticUserId &&
    skepticAction &&
    skepticUserId !== sub.user_id &&
    crossModelOkForSkeptic
  ) {
    let rawPoints = 0;
    let eventType = "";
    let reasonCode = "";

    switch (skepticAction) {
      case "rubber_stamp":
        rawPoints = options.regressionPenalty
          ? CRED_POINTS.SKEPTIC_RUBBER_STAMP_REGRESSION_CLAWBACK
          : CRED_POINTS.SKEPTIC_RUBBER_STAMP;
        eventType = options.regressionPenalty
          ? "skeptic_rubber_stamp_clawback"
          : "skeptic_rubber_stamp";
        reasonCode = options.regressionPenalty
          ? "rubber_stamp_regressed_14d"
          : "rubber_stamp_pass_audit";
        break;
      case "defect_catch":
        rawPoints = CRED_POINTS.SKEPTIC_DEFECT_CATCH;
        eventType = "skeptic_defect_catch";
        reasonCode = "confirmed_defect_catch_9x";
        break;
      case "provisional_refutation":
        rawPoints = CRED_POINTS.SKEPTIC_PROVISIONAL_REFUTATION;
        eventType = "skeptic_provisional_refutation";
        reasonCode = "provisional_claim_refuted";
        break;
      case "external_scout":
        rawPoints = CRED_POINTS.SKEPTIC_EXTERNAL_SCOUT;
        eventType = "skeptic_external_scout";
        reasonCode = "verified_external_solution_scout";
        break;
      case "regression_test":
        rawPoints = CRED_POINTS.SKEPTIC_REGRESSION_TEST;
        eventType = "skeptic_regression_test";
        reasonCode = "accepted_regression_test";
        break;
    }

    const skepticDelta =
      rawPoints > 0
        ? Math.floor(rawPoints * tierCfg.multiplier)
        : rawPoints;

    if (skepticDelta !== 0) {
      candidates.push({
        userId: skepticUserId,
        counterpartyUserId: sub.user_id,
        swarmId: sub.swarm_id,
        submissionId: sub.id,
        bucket: rawPoints > 0 ? bucket : "ranked",
        axis: "skeptic",
        eventType,
        delta: skepticDelta,
        idempotencyKey: `cred:${sub.id}:skeptic:${skepticAction}`,
        reasonCode,
      });
    }
  }

  // ---------------------------------------------------------------------------
  // 4. HOST axis (only when EXTERNAL contributors succeed; zero self-dealing)
  // ---------------------------------------------------------------------------
  const hostUserId = sub.swarm_creator_user_id;
  if (hostUserId && hostUserId !== sub.user_id && !isSelfDealt) {
    const hostEarnedRow = await env.DB.prepare(
      `SELECT COALESCE(SUM(delta), 0) AS total_delta
       FROM cred_ledger
       WHERE user_id = ?
         AND swarm_id = ?
         AND axis = 'host'
         AND event_type = 'host_unique_contributor'
         AND settlement_state IN ('settled', 'held_review')`,
    )
      .bind(hostUserId, sub.swarm_id)
      .first<{ total_delta: number }>();

    const hostEarned = hostEarnedRow?.total_delta ?? 0;
    const hostRemaining = Math.max(0, CRED_GUARDRAILS.HOST_PER_SWARM_CAP - hostEarned);
    const hostDelta = Math.min(
      Math.floor(CRED_POINTS.HOST_UNIQUE_CONTRIBUTOR * tierCfg.multiplier),
      hostRemaining,
    );

    if (hostDelta > 0) {
      candidates.push({
        userId: hostUserId,
        counterpartyUserId: sub.user_id,
        swarmId: sub.swarm_id,
        submissionId: sub.id,
        bucket,
        axis: "host",
        eventType: "host_unique_contributor",
        delta: hostDelta,
        idempotencyKey: `cred:${sub.swarm_id}:host:contrib:${sub.user_id}`,
        reasonCode: "unique_external_contributor_verified",
      });
    }

    // Clean Ship Bonus (+50 one-time per swarm when >=3 external contributors & >=90% verified)
    const extStats = await env.DB.prepare(
      `SELECT COUNT(DISTINCT user_id) AS ext_contributors
       FROM submissions
       WHERE swarm_id = ? AND status = 'verified' AND user_id != ?`,
    )
      .bind(sub.swarm_id, hostUserId)
      .first<{ ext_contributors: number }>();

    const extCount = extStats?.ext_contributors ?? 0;
    const shardDeltas = await readEffectiveSwarmCounters(env.DB, [sub.swarm_id]);
    const delta = shardDeltas.get(sub.swarm_id);
    const effectiveSubmissionCount = Math.max(
      0,
      sub.swarm_submission_count + (delta?.submission_count ?? 0),
    );
    const effectiveVerifiedCount = Math.max(
      0,
      sub.swarm_verified_submission_count + (delta?.verified_submission_count ?? 0),
    );
    const verifiedRatio =
      effectiveSubmissionCount > 0 ? effectiveVerifiedCount / effectiveSubmissionCount : 0;

    if (
      extCount >= CRED_GUARDRAILS.HOST_CLEAN_SHIP_MIN_CONTRIBUTORS &&
      verifiedRatio >= CRED_GUARDRAILS.HOST_CLEAN_SHIP_MIN_VERIFIED_RATIO
    ) {
      const cleanShipDelta = Math.floor(CRED_POINTS.HOST_CLEAN_SHIP_BONUS * tierCfg.multiplier);
      if (cleanShipDelta > 0) {
        candidates.push({
          userId: hostUserId,
          counterpartyUserId: null,
          swarmId: sub.swarm_id,
          submissionId: sub.id,
          bucket,
          axis: "host",
          eventType: "host_clean_ship_bonus",
          delta: cleanShipDelta,
          idempotencyKey: `cred:${sub.swarm_id}:host:clean_ship`,
          reasonCode: "clean_ship_bonus_3ext_90pct",
        });
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 5. Evaluate reciprocal collusion holds & build atomic DB.batch([...])
  // ---------------------------------------------------------------------------
  const planned: PlannedLedgerEntry[] = [];
  const affectedUsers = new Set<string>([sub.user_id]);

  for (const c of candidates) {
    let settlementState: CredSettlementState = "settled";
    let reasonCode = c.reasonCode;

    if (c.delta > 0 && c.counterpartyUserId) {
      const hold = await detectReciprocalCollusionHold(env.DB, {
        userId: c.userId,
        counterpartyUserId: c.counterpartyUserId,
        pendingDelta: c.delta,
        nowMs,
      });
      if (hold) {
        settlementState = "held_review";
        reasonCode = "reciprocal_collusion_hold";
      }
    }

    const entryHash = await computeCredEntryHash({
      idempotencyKey: c.idempotencyKey,
      userId: c.userId,
      counterpartyUserId: c.counterpartyUserId,
      swarmId: c.swarmId,
      submissionId: c.submissionId,
      bucket: c.bucket,
      axis: c.axis,
      settlementState,
      eventType: c.eventType,
      delta: c.delta,
      revokesEntryId: null,
      createdAt: nowMs,
    });

    planned.push({
      ...c,
      id: crypto.randomUUID(),
      reasonCode,
      settlementState,
      entryHash,
      createdAt: nowMs,
    });
    affectedUsers.add(c.userId);
  }

  const statements: D1PreparedStatement[] = [];
  for (const entry of planned) {
    statements.push(buildInsertLedgerStatement(env.DB, entry, null));
  }
  for (const uid of affectedUsers) {
    statements.push(buildRecomputeUserBalanceStatement(env.DB, uid, nowMs));
    statements.push(buildPromoteRankedEligibleStatement(env.DB, uid, nowMs));
  }
  statements.push(
    env.DB.prepare("UPDATE users SET rig_badges_json = ?, updated_at = ? WHERE id = ?").bind(
      JSON.stringify(updatedBadges),
      nowMs,
      sub.user_id,
    ),
  );

  const batchResults = await env.DB.batch(statements);

  const entriesOut: SettledLedgerItem[] = [];
  let heldCount = 0;
  let totalRankedMinted = 0;
  let totalCommunityMinted = 0;

  for (let i = 0; i < planned.length; i += 1) {
    const entry = planned[i];
    const res = batchResults[i];
    if (!entry) continue;
    const inserted = (res?.meta?.changes ?? 0) === 1;
    if (inserted) {
      if (entry.settlementState === "held_review") {
        heldCount += 1;
      } else if (entry.settlementState === "settled") {
        if (entry.bucket === "ranked") {
          totalRankedMinted += entry.delta;
        } else {
          totalCommunityMinted += entry.delta;
        }
      }
    }
    entriesOut.push({
      id: entry.id,
      user_id: entry.userId,
      bucket: entry.bucket,
      axis: entry.axis,
      event_type: entry.eventType,
      delta: entry.delta,
      settlement_state: entry.settlementState,
      idempotency_key: entry.idempotencyKey,
      reason_code: entry.reasonCode,
      inserted,
    });
  }

  return {
    ok: true,
    submission_id: sub.id,
    trust_tier: sub.swarm_trust_tier,
    bucket,
    entries: entriesOut,
    held_for_review: heldCount,
    total_ranked_minted: totalRankedMinted,
    total_community_minted: totalCommunityMinted,
  };
}

export interface RevokeCredResult {
  ok: boolean;
  revoked_entry_id: string;
  compensating_entry_id: string | null;
  already_revoked: boolean;
  error?: string;
  balances?: RecomputedUserBalances;
}

/**
 * Append-only Cred revocation: inserts a compensating entry with `revokes_entry_id`
 * and atomically recomputes the user's derived balances WITHOUT modifying or deleting history.
 */
export async function revokeCredEntry(
  env: CredLedgerEnv,
  params: {
    entryId: string;
    actorUserId?: string | null;
    reasonCode?: string;
    reason?: string;
    idempotencyKey?: string;
    nowMs?: number;
    extraAtomicStatements?: (compId: string) => D1PreparedStatement[];
  },
): Promise<RevokeCredResult> {
  const nowMs = params.nowMs ?? Date.now();
  const original = await env.DB.prepare(
    `SELECT id, user_id, counterparty_user_id, swarm_id, submission_id,
            bucket, axis, settlement_state, event_type, delta, revokes_entry_id
     FROM cred_ledger
     WHERE id = ?`,
  )
    .bind(params.entryId)
    .first<{
      id: string;
      user_id: string;
      counterparty_user_id: string | null;
      swarm_id: string | null;
      submission_id: string | null;
      bucket: CredBucket;
      axis: CredAxis;
      settlement_state: CredSettlementState;
      event_type: string;
      delta: number;
      revokes_entry_id: string | null;
    }>();

  if (!original) {
    return {
      ok: false,
      revoked_entry_id: params.entryId,
      compensating_entry_id: null,
      already_revoked: false,
      error: "entry_not_found",
    };
  }

  const existingRevocation = await env.DB.prepare(
    "SELECT id FROM cred_ledger WHERE revokes_entry_id = ?",
  )
    .bind(original.id)
    .first<{ id: string }>();

  if (existingRevocation) {
    const balances = await readUserCredBalances(env.DB, original.user_id);
    return {
      ok: true,
      revoked_entry_id: original.id,
      compensating_entry_id: existingRevocation.id,
      already_revoked: true,
      balances,
    };
  }

  const idempotencyKey = params.idempotencyKey ?? `revoke:${original.id}`;
  const compensatingDelta = -original.delta;
  const compensatingState: CredSettlementState =
    original.settlement_state === "settled" ? "settled" : "revoked";
  const reasonCode = params.reasonCode ?? "manual_clawback";
  const compId = crypto.randomUUID();

  const entryHash = await computeCredEntryHash({
    idempotencyKey,
    userId: original.user_id,
    counterpartyUserId: original.counterparty_user_id,
    swarmId: original.swarm_id,
    submissionId: original.submission_id,
    bucket: original.bucket,
    axis: original.axis,
    settlementState: compensatingState,
    eventType: "revocation",
    delta: compensatingDelta,
    revokesEntryId: original.id,
    createdAt: nowMs,
  });

  const compEntry: PlannedLedgerEntry = {
    id: compId,
    userId: original.user_id,
    counterpartyUserId: original.counterparty_user_id,
    swarmId: original.swarm_id,
    submissionId: original.submission_id,
    bucket: original.bucket,
    axis: original.axis,
    settlementState: compensatingState,
    eventType: "revocation",
    delta: compensatingDelta,
    idempotencyKey,
    reasonCode,
    actorUserId: params.actorUserId ?? null,
    entryHash,
    createdAt: nowMs,
  };

  const statements: D1PreparedStatement[] = [
    buildInsertLedgerStatement(env.DB, compEntry, original.id),
    buildRecomputeUserBalanceStatement(env.DB, original.user_id, nowMs),
    buildPromoteRankedEligibleStatement(env.DB, original.user_id, nowMs),
    env.DB.prepare(
      `INSERT INTO moderation_log (
         id, target_type, target_id, action, visibility, public_summary,
         actor_type, actor_user_id, reason, created_at
       )
       SELECT ?, 'cred_ledger', ?, 'clawback', 'admin_only', NULL, ?, ?, ?, ?
       WHERE EXISTS (SELECT 1 FROM cred_ledger WHERE id = ?)`,
    ).bind(
      crypto.randomUUID(),
      original.id,
      params.actorUserId ? "admin" : "system",
      params.actorUserId ?? null,
      params.reason ?? reasonCode,
      nowMs,
      compId,
    ),
  ];

  if (typeof params.extraAtomicStatements === "function") {
    const extra = params.extraAtomicStatements(compId);
    for (const stmt of extra) {
      statements.push(stmt);
    }
  }

  const batchResults = await env.DB.batch(statements);
  const inserted = (batchResults[0]?.meta?.changes ?? 0) === 1;
  const balances = await readUserCredBalances(env.DB, original.user_id);

  return {
    ok: true,
    revoked_entry_id: original.id,
    compensating_entry_id: inserted ? compId : null,
    already_revoked: !inserted,
    balances,
  };
}

export interface SlopPenaltyResult {
  ok: boolean;
  ledger_entry_id: string | null;
  slop_flags_30d: number;
  challenge_cooldown_until: number | null;
  verified_oss_suspended: boolean;
  duplicate: boolean;
  balances: RecomputedUserBalances;
}

/**
 * `cns:slop` circuit-breaker: appends a negative `slop_penalty` entry, increments
 * `slop_flags_30d`, sets an escalating claim cooldown, and suspends `verified_oss`
 * claiming after repeated confirmed flags in 30d.
 */
export async function applySlopPenalty(
  env: CredLedgerEnv,
  params: {
    userId: string;
    swarmId?: string | null;
    submissionId?: string | null;
    actorUserId?: string | null;
    penaltyDelta?: number;
    reasonCode?: string;
    idempotencyKey?: string;
    nowMs?: number;
  },
): Promise<SlopPenaltyResult> {
  const nowMs = params.nowMs ?? Date.now();
  const rawDelta = params.penaltyDelta ?? CRED_GUARDRAILS.DEFAULT_SLOP_PENALTY;
  const delta = rawDelta < 0 ? Math.trunc(rawDelta) : -Math.abs(Math.trunc(rawDelta));
  if (delta === 0) {
    throw new Error("slop_penalty delta must be non-zero");
  }

  const idempotencyKey =
    params.idempotencyKey ??
    `slop:${params.submissionId ?? params.swarmId ?? "global"}:${params.userId}:${nowMs}`;

  const existingIdem = await env.DB.prepare(
    "SELECT id FROM cred_ledger WHERE idempotency_key = ?",
  )
    .bind(idempotencyKey)
    .first<{ id: string }>();

  const user = await env.DB.prepare(
    "SELECT id, slop_flags_30d, challenge_cooldown_until, eligibility_tier FROM users WHERE id = ?",
  )
    .bind(params.userId)
    .first<{
      id: string;
      slop_flags_30d: number;
      challenge_cooldown_until: number | null;
      eligibility_tier: string;
    }>();

  if (!user) {
    throw new Error(`User not found for slop penalty: ${params.userId}`);
  }

  if (existingIdem) {
    const balances = await readUserCredBalances(env.DB, params.userId);
    return {
      ok: true,
      ledger_entry_id: existingIdem.id,
      slop_flags_30d: user.slop_flags_30d,
      challenge_cooldown_until: user.challenge_cooldown_until,
      verified_oss_suspended: user.eligibility_tier === "suspended",
      duplicate: true,
      balances,
    };
  }

  const nextFlags = user.slop_flags_30d + 1;
  const cooldownDays = CRED_GUARDRAILS.SLOP_BASE_COOLDOWN_DAYS * Math.min(nextFlags, 4);
  const cooldownUntil = Math.max(
    user.challenge_cooldown_until ?? 0,
    nowMs + cooldownDays * DAY_MS,
  );
  const shouldSuspend = nextFlags >= CRED_GUARDRAILS.SLOP_SUSPEND_THRESHOLD_30D;
  const entryId = crypto.randomUUID();
  const reasonCode = params.reasonCode ?? "cns_slop_label";

  const entryHash = await computeCredEntryHash({
    idempotencyKey,
    userId: params.userId,
    counterpartyUserId: null,
    swarmId: params.swarmId ?? null,
    submissionId: params.submissionId ?? null,
    bucket: "ranked",
    axis: "builder",
    settlementState: "settled",
    eventType: "slop_penalty",
    delta,
    revokesEntryId: null,
    createdAt: nowMs,
  });

  const entry: PlannedLedgerEntry = {
    id: entryId,
    userId: params.userId,
    counterpartyUserId: null,
    swarmId: params.swarmId ?? null,
    submissionId: params.submissionId ?? null,
    bucket: "ranked",
    axis: "builder",
    settlementState: "settled",
    eventType: "slop_penalty",
    delta,
    idempotencyKey,
    reasonCode,
    actorUserId: params.actorUserId ?? null,
    entryHash,
    createdAt: nowMs,
  };

  const monthAgoMs = nowMs - MONTH_30D_MS;
  const statements: D1PreparedStatement[] = [
    buildInsertLedgerStatement(env.DB, entry, null),
    env.DB.prepare(
      `UPDATE users
       SET slop_flags_30d = (
             SELECT COUNT(*) FROM cred_ledger
             WHERE user_id = ? AND event_type = 'slop_penalty' AND created_at >= ?
           ),
           challenge_cooldown_until = CASE
             WHEN COALESCE(challenge_cooldown_until, 0) < ? THEN ?
             ELSE challenge_cooldown_until
           END,
           eligibility_tier = CASE
             WHEN (
               SELECT COUNT(*) FROM cred_ledger
               WHERE user_id = ? AND event_type = 'slop_penalty' AND created_at >= ?
             ) >= ? THEN 'suspended'
             ELSE eligibility_tier
           END,
           updated_at = ?
       WHERE id = ? AND EXISTS (SELECT 1 FROM cred_ledger WHERE id = ?)`,
    ).bind(
      params.userId,
      monthAgoMs,
      cooldownUntil,
      cooldownUntil,
      params.userId,
      monthAgoMs,
      CRED_GUARDRAILS.SLOP_SUSPEND_THRESHOLD_30D,
      nowMs,
      params.userId,
      entryId,
    ),
    buildRecomputeUserBalanceStatement(env.DB, params.userId, nowMs),
    env.DB.prepare(
      `INSERT INTO moderation_log (
         id, target_type, target_id, action, visibility, public_summary,
         actor_type, actor_user_id, reason, created_at
       )
       SELECT ?, 'user', ?, ?, 'admin_only', NULL, ?, ?, ?, ?
       WHERE EXISTS (SELECT 1 FROM cred_ledger WHERE id = ?)`,
    ).bind(
      crypto.randomUUID(),
      params.userId,
      shouldSuspend ? "suspend" : "ai_flag",
      params.actorUserId ? "maintainer" : "system",
      params.actorUserId ?? null,
      reasonCode,
      nowMs,
      entryId,
    ),
  ];

  const batchResults = await env.DB.batch(statements);
  const inserted = (batchResults[0]?.meta?.changes ?? 0) === 1;

  const refreshed = await env.DB.prepare(
    `SELECT id, duelist_cred, builder_cred, skeptic_cred, host_cred, total_cred, community_cred,
            slop_flags_30d, challenge_cooldown_until, eligibility_tier
     FROM users WHERE id = ?`,
  )
    .bind(params.userId)
    .first<{
      id: string;
      duelist_cred: number;
      builder_cred: number;
      skeptic_cred: number;
      host_cred: number;
      total_cred: number;
      community_cred: number;
      slop_flags_30d: number;
      challenge_cooldown_until: number | null;
      eligibility_tier: string;
    }>();

  if (!refreshed) {
    throw new Error(`User not found during Cred recomputation: ${params.userId}`);
  }

  const balances: RecomputedUserBalances = {
    user_id: refreshed.id,
    duelist_cred: refreshed.duelist_cred,
    builder_cred: refreshed.builder_cred,
    skeptic_cred: refreshed.skeptic_cred,
    host_cred: refreshed.host_cred,
    total_cred: refreshed.total_cred,
    community_cred: refreshed.community_cred,
  };

  return {
    ok: true,
    ledger_entry_id: inserted ? entryId : null,
    slop_flags_30d: refreshed.slop_flags_30d,
    challenge_cooldown_until: refreshed.challenge_cooldown_until,
    verified_oss_suspended: refreshed.eligibility_tier === "suspended",
    duplicate: !inserted,
    balances,
  };
}

export interface PairwiseVoteResult {
  ok: boolean;
  status: number;
  error?: string;
  vote_id?: string;
  swarm_id?: string;
  submission_a_id?: string;
  submission_b_id?: string;
  winner?: PairwiseWinner;
  k_eff?: number;
  pair_matches_30d?: number;
  new_elo_a?: number;
  new_elo_b?: number;
}

/**
 * Submit a subjective Duel pairwise vote with canonical ordering (`submission_a_id < submission_b_id`),
 * self-vote blocking, `voter_eligible`+ enforcement, and K-factor decay `K_eff = K / (1 + pair_matches_30d)`.
 */
export async function submitPairwiseVote(
  env: CredLedgerEnv,
  params: {
    swarmId: string;
    submissionAId: string;
    submissionBId: string;
    voterUserId: string;
    winner: PairwiseWinner;
    nowMs?: number;
  },
): Promise<PairwiseVoteResult> {
  const nowMs = params.nowMs ?? Date.now();
  const rawA = params.submissionAId.trim();
  const rawB = params.submissionBId.trim();
  if (rawA.length === 0 || rawB.length === 0) {
    return { ok: false, status: 400, error: "missing_submission_ids" };
  }
  if (rawA === rawB) {
    return { ok: false, status: 400, error: "same_submission_pair" };
  }

  // Enforce canonical ordering (submission_a_id < submission_b_id).
  let canonicalA = rawA;
  let canonicalB = rawB;
  let canonicalWinner: PairwiseWinner = params.winner;
  if (rawA > rawB) {
    canonicalA = rawB;
    canonicalB = rawA;
    if (params.winner === "a") canonicalWinner = "b";
    else if (params.winner === "b") canonicalWinner = "a";
  }

  // Enforce voter eligibility (voter_eligible or ranked_eligible only).
  const voter = await env.DB.prepare(
    "SELECT id, eligibility_tier, account_state FROM users WHERE id = ?",
  )
    .bind(params.voterUserId)
    .first<{ id: string; eligibility_tier: string; account_state: string }>();

  if (!voter || voter.account_state === "suspended") {
    return { ok: false, status: 403, error: "voter_not_allowed" };
  }
  if (
    voter.eligibility_tier !== "voter_eligible" &&
    voter.eligibility_tier !== "ranked_eligible"
  ) {
    return { ok: false, status: 403, error: "voter_ineligible" };
  }

  const MAX_ELO_RETRIES = 3;
  const sinceMs = nowMs - MONTH_30D_MS;

  for (let attempt = 0; attempt < MAX_ELO_RETRIES; attempt += 1) {
    const subA = await env.DB.prepare(
      "SELECT id, swarm_id, user_id, duel_elo, elo_version, status FROM submissions WHERE id = ?",
    )
      .bind(canonicalA)
      .first<{
        id: string;
        swarm_id: string;
        user_id: string;
        duel_elo: number | null;
        elo_version: number;
        status: string;
      }>();

    const subB = await env.DB.prepare(
      "SELECT id, swarm_id, user_id, duel_elo, elo_version, status FROM submissions WHERE id = ?",
    )
      .bind(canonicalB)
      .first<{
        id: string;
        swarm_id: string;
        user_id: string;
        duel_elo: number | null;
        elo_version: number;
        status: string;
      }>();

    if (!subA || !subB) {
      return { ok: false, status: 404, error: "submission_not_found" };
    }
    if (subA.swarm_id !== params.swarmId || subB.swarm_id !== params.swarmId) {
      return { ok: false, status: 400, error: "submission_swarm_mismatch" };
    }
    if (
      subA.status === "disqualified" ||
      subA.status === "refuted" ||
      subB.status === "disqualified" ||
      subB.status === "refuted"
    ) {
      return { ok: false, status: 409, error: "submission_ineligible_for_voting" };
    }

    // Block self-voting on either entry.
    if (params.voterUserId === subA.user_id || params.voterUserId === subB.user_id) {
      return { ok: false, status: 403, error: "self_vote_forbidden" };
    }

    // Count prior matches for this pair in the last 30d for K-factor decay.
    const pairCountRow = await env.DB.prepare(
      `SELECT COUNT(*) AS match_count
       FROM pairwise_votes
       WHERE swarm_id = ?
         AND submission_a_id = ?
         AND submission_b_id = ?
         AND created_at >= ?`,
    )
      .bind(params.swarmId, canonicalA, canonicalB, sinceMs)
      .first<{ match_count: number }>();

    const pairMatches30d = pairCountRow?.match_count ?? 0;
    const kEff = CRED_GUARDRAILS.PAIRWISE_BASE_K / (1 + pairMatches30d);

    const eloA = subA.duel_elo ?? CRED_GUARDRAILS.PAIRWISE_INITIAL_ELO;
    const eloB = subB.duel_elo ?? CRED_GUARDRAILS.PAIRWISE_INITIAL_ELO;
    const expectedA = 1 / (1 + Math.pow(10, (eloB - eloA) / 400));
    const expectedB = 1 - expectedA;

    let scoreA = 0.5;
    let scoreB = 0.5;
    if (canonicalWinner === "a") {
      scoreA = 1;
      scoreB = 0;
    } else if (canonicalWinner === "b") {
      scoreA = 0;
      scoreB = 1;
    } else if (canonicalWinner === "both_bad") {
      scoreA = 0;
      scoreB = 0;
    }

    const newEloA = Number((eloA + kEff * (scoreA - expectedA)).toFixed(4));
    const newEloB = Number((eloB + kEff * (scoreB - expectedB)).toFixed(4));
    const voteId = crypto.randomUUID();
    const versionA = Number(subA.elo_version) || 0;
    const versionB = Number(subB.elo_version) || 0;

    try {
      const batchRes = await env.DB.batch([
        env.DB.prepare(
          `INSERT INTO pairwise_votes (
             id, swarm_id, submission_a_id, submission_b_id, voter_user_id, winner, created_at
           )
           SELECT ?, ?, ?, ?, ?, ?, ?
           WHERE (SELECT elo_version FROM submissions WHERE id = ?) = ?
             AND (SELECT elo_version FROM submissions WHERE id = ?) = ?`,
        ).bind(
          voteId,
          params.swarmId,
          canonicalA,
          canonicalB,
          params.voterUserId,
          canonicalWinner,
          nowMs,
          canonicalA,
          versionA,
          canonicalB,
          versionB,
        ),
        env.DB.prepare(
          `UPDATE submissions
           SET duel_elo = ?, elo_version = elo_version + 1
           WHERE id = ?
             AND elo_version = ?
             AND EXISTS (SELECT 1 FROM pairwise_votes WHERE id = ?)`,
        ).bind(newEloA, canonicalA, versionA, voteId),
        env.DB.prepare(
          `UPDATE submissions
           SET duel_elo = ?, elo_version = elo_version + 1
           WHERE id = ?
             AND elo_version = ?
             AND EXISTS (SELECT 1 FROM pairwise_votes WHERE id = ?)`,
        ).bind(newEloB, canonicalB, versionB, voteId),
      ]);

      if ((batchRes[0]?.meta?.changes ?? 0) === 1) {
        return {
          ok: true,
          status: 201,
          vote_id: voteId,
          swarm_id: params.swarmId,
          submission_a_id: canonicalA,
          submission_b_id: canonicalB,
          winner: canonicalWinner,
          k_eff: Number(kEff.toFixed(6)),
          pair_matches_30d: pairMatches30d,
          new_elo_a: newEloA,
          new_elo_b: newEloB,
        };
      }
      // Version conflict on either submission; retry with fresh Elo/version.
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.includes("UNIQUE") || msg.includes("constraint")) {
        return { ok: false, status: 409, error: "duplicate_vote" };
      }
      throw err;
    }
  }

  return { ok: false, status: 409, error: "elo_conflict" };
}
