// SPDX-License-Identifier: Apache-2.0
/**
 * Pull-based Admin & Steward Control Plane logic (`S2-06`).
 *
 * Security & privacy invariants:
 *   - Public Worker holds ZERO credentials into private `hub-ops`.
 *   - Every mutation requires valid RBAC + non-empty `reason_code` & `reason`,
 *     executes atomically via `env.DB.batch([...])`, and appends a private
 *     `admin_audit_log` entry recording `before_json` and `after_json`.
 *   - `moderation_log.visibility` defaults strictly to `'admin_only'` (PRIV-06).
 *   - `cred_ledger` is strictly append-only; derived balances are recomputed atomically.
 *   - Toggling `system_flags` clears the 15s runtime-status cache immediately.
 *   - Unreviewed escalation backlog > 20 automatically trips registrations + broadcasts pause.
 */

import { clearRuntimeStatusCache, getRuntimeStatus, loadSystemFlags } from "../db/client";
import type {
  AbuseTuningFlagKey,
  AdminFlagKey,
  BroadcastMode,
  EligibilityTier,
  Env,
  HubEnvName,
  RuntimeStatusResponse,
  SystemFlagKey,
  SystemFlags,
} from "../types";
import { canViewAbuseHolds, type AdminPrincipal, type StewardScope } from "./adminAuth";
import { coalesceCounterShards, enqueueCoalesceDebounced, pickCounterShard } from "./counters";
import {
  CRED_POINTS,
  DAY_MS,
  TRUST_TIER_CONFIG,
  type TrustTier,
  computeCredEntryHash,
  revokeCredEntry,
} from "./cred";
import { base64UrlDecode, base64UrlEncode, decodeUtf8Strict, encodeUtf8 } from "./crypto";
import { purgeHubEdgeCache } from "./edgeCache";
import { invalidateRollupWatermarks, refreshAllRollups } from "./rollups";
import {
  BUDGET_ALERT_CLAIM_PREFIX,
  SPEND_GUARD_FLAG_KEYS,
  SPEND_GUARD_NUMERIC_BOUNDS,
  type BudgetNumericFlagKey,
  type SpendGuardEnv,
  type SpendVolumeSnapshot,
  clearMonthlyBudgetCache,
  getMonthlyBudgetSnapshot,
  getSpendVolumeSnapshot,
  loadSpendGuardConfig,
  validateBudgetTierMonotonic,
} from "./spendGuard";

export const BACKLOG_CIRCUIT_BREAKER_THRESHOLD = 20;
export const FRIVOLOUS_CHALLENGE_PENALTY = -15;
export const FRIVOLOUS_COOLDOWN_DAYS = 14;
export const CRON_STALE_MS = 45 * 60 * 1000;
export const MAX_ESCALATION_LIMIT = 100;
export const DEFAULT_ESCALATION_LIMIT = 50;
export const MAINTENANCE_COOLDOWN_MS = 30_000;
export const MAINTENANCE_COOLDOWN_KEY = "manual_maintenance_cooldown";

export const SYSTEM_FLAG_KEYS: readonly SystemFlagKey[] = Object.freeze([
  "broadcast_mode",
  "broadcast_paused",
  "registrations_paused",
  "voting_paused",
  "auto_merge_paused",
  "ai_moderation_paused",
  "auto_rotation_paused",
  "read_only_mode",
]);

export const ABUSE_TUNING_FLAG_KEYS: readonly AbuseTuningFlagKey[] = Object.freeze([
  "abuse_quarantine_k",
  "abuse_hard_pause_multiplier",
  "abuse_steward_hold_min_watchers",
]);

export const ADMIN_FLAG_KEYS: readonly AdminFlagKey[] = Object.freeze([
  ...SYSTEM_FLAG_KEYS,
  ...ABUSE_TUNING_FLAG_KEYS,
  ...SPEND_GUARD_FLAG_KEYS,
]);

const ABUSE_TUNING_BOUNDS: Readonly<
  Record<AbuseTuningFlagKey, { min: number; max: number; integer: boolean; defaultValue: number }>
> = Object.freeze({
  abuse_quarantine_k: { min: 0.5, max: 100, integer: false, defaultValue: 2 },
  abuse_hard_pause_multiplier: { min: 1, max: 50, integer: false, defaultValue: 2 },
  abuse_steward_hold_min_watchers: { min: 0, max: 1_000_000, integer: true, defaultValue: 100 },
});

const ADMIN_FLAG_KEY_SET: ReadonlySet<string> = new Set(ADMIN_FLAG_KEYS);
const ABUSE_TUNING_KEY_SET: ReadonlySet<string> = new Set(ABUSE_TUNING_FLAG_KEYS);
const SPEND_NUMERIC_KEY_SET: ReadonlySet<string> = new Set([
  "max_daily_attestations_global",
  "max_daily_attestations_per_swarm",
  "max_daily_og_renders_global",
  "monthly_budget_ceiling_usd",
  "budget_alert_tier1_usd",
  "budget_alert_tier2_usd",
  "budget_alert_tier3_usd",
  "budget_alert_tier4_usd",
  "budget_soft_throttle_outlier_share_pct",
  "budget_soft_throttle_daily_cap",
  "budget_soft_throttle_retry_after_s",
  "budget_ceiling_retry_after_s",
]);
const SPEND_BOOLEAN_KEY_SET: ReadonlySet<string> = new Set([
  "auto_trip_read_only_on_volume_spike",
  "budget_alert_email_enabled",
  "budget_auto_read_only_at_ceiling",
]);
const BUDGET_TIER_KEY_SET: ReadonlySet<string> = new Set([
  "monthly_budget_ceiling_usd",
  "budget_alert_tier1_usd",
  "budget_alert_tier2_usd",
  "budget_alert_tier3_usd",
  "budget_alert_tier4_usd",
]);
const REASON_CODE_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{1,63}$/;

export type PulseHealth = "GREEN" | "AMBER" | "RED";

export type EscalationKind =
  | "quarantined_swarm"
  | "abuse_steward_hold"
  | "escalated_moderation"
  | "open_provisional_challenge"
  | "held_cred_review"
  | "pending_external_solution"
  | "awaiting_broadcast_approval"
  | "budget_threshold";

export interface EscalationItem {
  id: string;
  kind: EscalationKind;
  target_type: string;
  target_id: string;
  created_at: number;
  summary: string;
  metadata: Record<string, unknown>;
}

export interface EscalationsFeedResponse {
  ok: true;
  items: EscalationItem[];
  next_cursor: string | null;
  has_more: boolean;
  total_unreviewed: number;
  counts_by_kind: Record<EscalationKind, number>;
  backlog_threshold: number;
  backlog_warning: boolean;
  circuit_breaker: CircuitBreakerResult;
}

export interface CircuitBreakerResult {
  tripped: boolean;
  already_paused: boolean;
  unreviewed_count: number;
  threshold: number;
}

export interface PublicRuntimeStatusResponse extends RuntimeStatusResponse {
  auto_merge_paused: boolean;
  read_only_mode: boolean;
  registrations_paused: boolean;
  voting_paused: boolean;
  broadcast_paused: boolean;
  broadcast_mode: BroadcastMode;
  ai_moderation_paused: boolean;
  auto_rotation_paused: boolean;
}

export interface AdminMutationError {
  ok: false;
  status: number;
  error: string;
  detail?: string;
}

export interface AuditReason {
  reason_code: string;
  reason: string;
}

export function validateAuditReason(
  input: Record<string, unknown>,
): { ok: true; value: AuditReason } | AdminMutationError {
  const rawCode = typeof input.reason_code === "string" ? input.reason_code.trim() : "";
  const rawReason = typeof input.reason === "string" ? input.reason.trim() : "";

  if (!REASON_CODE_RE.test(rawCode) || rawReason.length < 3 || rawReason.length > 500) {
    return {
      ok: false,
      status: 400,
      error: "reason_code_and_reason_required",
    };
  }
  return {
    ok: true,
    value: { reason_code: rawCode, reason: rawReason },
  };
}

function buildAdminAuditStatement(
  db: D1Database,
  params: {
    principal: AdminPrincipal;
    action: string;
    targetType: string;
    targetId: string;
    reasonCode: string;
    reason: string;
    beforeObj: unknown;
    afterObj: unknown;
    evidenceR2Key?: string | null;
    nowMs: number;
  },
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO admin_audit_log (
         id, actor_user_id, actor_role, action, target_type, target_id,
         reason_code, reason, before_json, after_json, evidence_r2_key, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      crypto.randomUUID(),
      params.principal.actorUserId,
      params.principal.actorRole,
      params.action,
      params.targetType,
      params.targetId,
      params.reasonCode,
      params.reason,
      params.beforeObj !== undefined ? JSON.stringify(params.beforeObj) : null,
      params.afterObj !== undefined ? JSON.stringify(params.afterObj) : null,
      params.evidenceR2Key ?? null,
      params.nowMs,
    );
}

function buildRecomputeBalanceStatement(
  db: D1Database,
  userId: string,
  nowMs: number,
  promoteEligible: boolean,
): D1PreparedStatement {
  if (promoteEligible) {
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
             eligibility_tier = CASE
               WHEN eligibility_tier IN ('probationary', 'voter_eligible')
                 AND COALESCE((
                   SELECT SUM(delta) FROM cred_ledger
                   WHERE user_id = ? AND bucket = 'ranked' AND settlement_state = 'settled'
                 ), 0) >= 1
               THEN 'ranked_eligible'
               ELSE eligibility_tier
             END,
             updated_at = ?
         WHERE id = ?`,
      )
      .bind(userId, userId, userId, userId, userId, userId, userId, nowMs, userId);
  }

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

/**
 * Canonical public runtime-status payload exposing BOTH top-level flags and nested `flags: {...}`
 * so `actions/cns-hub-report/report.py` and web clients share one contract.
 */
export async function buildPublicRuntimeStatus(
  env: Pick<Env, "DB" | "HUB_ENV" | "HUB_ORIGIN" | "TURNSTILE_SITE_KEY" | "HUB_TURNSTILE_TEST_MODE">,
  nowMs: number = Date.now(),
): Promise<PublicRuntimeStatusResponse> {
  const status = await getRuntimeStatus(
    env.DB,
    env.HUB_ENV as HubEnvName,
    env.HUB_ORIGIN,
    nowMs,
  );
  return {
    ...status,
    auto_merge_paused: status.flags.auto_merge_paused,
    read_only_mode: status.flags.read_only_mode,
    registrations_paused: status.flags.registrations_paused,
    voting_paused: status.flags.voting_paused,
    broadcast_paused: status.flags.broadcast_paused,
    broadcast_mode: status.flags.broadcast_mode,
    ai_moderation_paused: status.flags.ai_moderation_paused,
    auto_rotation_paused: status.flags.auto_rotation_paused,
    flags: { ...status.flags },
    turnstile: {
      site_key: env.TURNSTILE_SITE_KEY?.trim() || null,
      test_mode: env.HUB_ENV !== "production" && env.HUB_TURNSTILE_TEST_MODE === "true",
    },
  };
}

function encodeEscalationCursor(createdAt: number, itemId: string): string {
  return base64UrlEncode(encodeUtf8(JSON.stringify({ t: createdAt, id: itemId })));
}

function decodeEscalationCursor(
  raw: string | null | undefined,
): { ok: true; cursor: { t: number; id: string } | null } | { ok: false } {
  if (!raw || raw.trim().length === 0) {
    return { ok: true, cursor: null };
  }
  try {
    const parsed: unknown = JSON.parse(decodeUtf8Strict(base64UrlDecode(raw.trim())));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false };
    }
    const obj = parsed as Record<string, unknown>;
    if (
      typeof obj.t !== "number" ||
      !Number.isFinite(obj.t) ||
      typeof obj.id !== "string" ||
      obj.id.length === 0
    ) {
      return { ok: false };
    }
    return { ok: true, cursor: { t: obj.t, id: obj.id } };
  } catch {
    return { ok: false };
  }
}

async function countUnreviewedEscalationsByKind(
  db: D1Database,
): Promise<Record<EscalationKind, number>> {
  const [quarantined, abuseHolds, escalatedMod, openChal, heldCred, pendingExt, awaitingBc] =
    await Promise.all([
      db
        .prepare("SELECT COUNT(*) AS cnt FROM swarms WHERE status = 'quarantined'")
        .first<{ cnt: number }>(),
      db
        .prepare("SELECT COUNT(*) AS cnt FROM abuse_steward_holds")
        .first<{ cnt: number }>(),
      db
        .prepare(
          `SELECT COUNT(*) AS cnt
           FROM moderation_log m
           LEFT JOIN swarms s ON m.target_type = 'swarm' AND s.id = m.target_id
           WHERE m.action = 'ai_flag'
             AND (
               m.public_summary LIKE 'ESCALATED_TO_STEWARD%'
               OR m.reason LIKE '%ESCALATED_TO_STEWARD%'
               OR (m.target_type = 'swarm' AND s.status = 'moderating')
             )
             AND NOT EXISTS (
               SELECT 1 FROM admin_audit_log a
               WHERE a.target_type = m.target_type
                 AND a.target_id = m.target_id
                 AND a.action LIKE 'moderate_swarm:%'
                 AND a.created_at >= m.created_at
             )`,
        )
        .first<{ cnt: number }>(),
      db
        .prepare(
          "SELECT COUNT(*) AS cnt FROM provisional_challenges WHERE status = 'open' AND challenge_tier = 'steward_triaged'",
        )
        .first<{ cnt: number }>(),
      db
        .prepare("SELECT COUNT(*) AS cnt FROM cred_ledger WHERE settlement_state = 'held_review'")
        .first<{ cnt: number }>(),
      db
        .prepare(
          "SELECT COUNT(*) AS cnt FROM external_solution_claims WHERE status IN ('pending', 'under_review')",
        )
        .first<{ cnt: number }>(),
      db
        .prepare("SELECT COUNT(*) AS cnt FROM broadcast_queue WHERE status = 'awaiting_approval'")
        .first<{ cnt: number }>(),
    ]);

  return {
    quarantined_swarm: quarantined?.cnt ?? 0,
    abuse_steward_hold: abuseHolds?.cnt ?? 0,
    escalated_moderation: escalatedMod?.cnt ?? 0,
    open_provisional_challenge: openChal?.cnt ?? 0,
    held_cred_review: heldCred?.cnt ?? 0,
    pending_external_solution: pendingExt?.cnt ?? 0,
    awaiting_broadcast_approval: awaitingBc?.cnt ?? 0,
    budget_threshold: 0,
  };
}

function sumModerationEscalationCounts(counts: Record<EscalationKind, number>): number {
  return (
    counts.quarantined_swarm +
    counts.abuse_steward_hold +
    counts.escalated_moderation +
    counts.open_provisional_challenge +
    counts.held_cred_review +
    counts.pending_external_solution +
    counts.awaiting_broadcast_approval
  );
}

function sumEscalationCounts(counts: Record<EscalationKind, number>): number {
  return sumModerationEscalationCounts(counts) + counts.budget_threshold;
}

/**
 * Automatic backlog circuit-breaker: whenever unreviewed escalations exceed 20,
 * atomically pause registrations and broadcasts, append `admin_audit_log`, and clear
 * the 15s runtime-status cache so edge consumers see the pause immediately.
 */
export async function checkAndTripBacklogCircuitBreaker(
  env: Pick<Env, "DB">,
  nowMs: number = Date.now(),
): Promise<CircuitBreakerResult> {
  const counts = await countUnreviewedEscalationsByKind(env.DB);
  const total = sumModerationEscalationCounts(counts);

  if (total <= BACKLOG_CIRCUIT_BREAKER_THRESHOLD) {
    return {
      tripped: false,
      already_paused: false,
      unreviewed_count: total,
      threshold: BACKLOG_CIRCUIT_BREAKER_THRESHOLD,
    };
  }

  const currentFlags = await loadSystemFlags(env.DB);
  if (currentFlags.registrations_paused && currentFlags.broadcast_paused) {
    return {
      tripped: true,
      already_paused: true,
      unreviewed_count: total,
      threshold: BACKLOG_CIRCUIT_BREAKER_THRESHOLD,
    };
  }

  const beforeState = {
    registrations_paused: currentFlags.registrations_paused,
    broadcast_paused: currentFlags.broadcast_paused,
  };
  const afterState = {
    registrations_paused: true,
    broadcast_paused: true,
    unreviewed_count: total,
    threshold: BACKLOG_CIRCUIT_BREAKER_THRESHOLD,
  };
  const reason = `Auto-paused registrations and broadcasts: ${total} unreviewed escalations exceed threshold ${BACKLOG_CIRCUIT_BREAKER_THRESHOLD}`;

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO system_flags (key, value_json, reason, updated_by, updated_at)
       VALUES ('registrations_paused', 'true', ?, NULL, ?)
       ON CONFLICT(key) DO UPDATE SET
         value_json = 'true',
         reason = excluded.reason,
         updated_by = NULL,
         updated_at = excluded.updated_at`,
    ).bind(reason, nowMs),
    env.DB.prepare(
      `INSERT INTO system_flags (key, value_json, reason, updated_by, updated_at)
       VALUES ('broadcast_paused', 'true', ?, NULL, ?)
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
       ) VALUES (?, NULL, 'system_circuit_breaker', 'backlog_circuit_breaker_tripped',
                 'system_flags', 'backlog_breaker', 'escalation_backlog_exceeded', ?, ?, ?, NULL, ?)`,
    ).bind(
      crypto.randomUUID(),
      reason,
      JSON.stringify(beforeState),
      JSON.stringify(afterState),
      nowMs,
    ),
  ]);

  clearRuntimeStatusCache();

  return {
    tripped: true,
    already_paused: false,
    unreviewed_count: total,
    threshold: BACKLOG_CIRCUIT_BREAKER_THRESHOLD,
  };
}

/**
 * Pull-based cursor-paginated feed of unreviewed escalations for private `hub-ops`.
 * Strictly read-only: NEVER mutates `system_flags` or trips the circuit-breaker on GET/HEAD.
 * Orders ascending by `(created_at, id)` so callers advance `next_cursor` monotonically.
 * Active `abuse_steward_holds` details are returned only to moderation stewards / `admin:full`;
 * other `ops:read` callers receive the redacted count in `counts_by_kind.abuse_steward_hold`.
 */
export async function getAdminEscalations(
  env: SpendGuardEnv,
  sinceCursor?: string | null,
  limit: number = DEFAULT_ESCALATION_LIMIT,
  nowMs: number = Date.now(),
  principal?: AdminPrincipal,
): Promise<EscalationsFeedResponse | AdminMutationError> {
  const decoded = decodeEscalationCursor(sinceCursor);
  if (!decoded.ok) {
    return { ok: false, status: 400, error: "invalid_cursor" };
  }
  const boundedLimit = Math.min(MAX_ESCALATION_LIMIT, Math.max(1, Math.trunc(limit)));
  const fetchCap = boundedLimit + 1;
  const includeHoldDetails = principal ? canViewAbuseHolds(principal) : true;

  const [counts, currentFlags, budgetSnapshot] = await Promise.all([
    countUnreviewedEscalationsByKind(env.DB),
    loadSystemFlags(env.DB),
    getMonthlyBudgetSnapshot(env, nowMs),
  ]);
  const hasBudgetAlert = budgetSnapshot.active_tier !== "none";
  counts.budget_threshold = hasBudgetAlert ? 1 : 0;
  const modUnreviewed = sumModerationEscalationCounts(counts);
  const totalUnreviewed = sumEscalationCounts(counts);
  const alreadyPaused = currentFlags.registrations_paused && currentFlags.broadcast_paused;
  const circuitBreaker: CircuitBreakerResult = {
    tripped: false,
    already_paused: alreadyPaused,
    unreviewed_count: modUnreviewed,
    threshold: BACKLOG_CIRCUIT_BREAKER_THRESHOLD,
  };

  const cursor = decoded.cursor;

  // Build exact composite keyset predicates so every table returns only items strictly > cursor.
  const cursorPrefix = cursor ? cursor.id.slice(0, cursor.id.indexOf(":") + 1) : "";
  const cursorRawId = cursor ? cursor.id.slice(cursor.id.indexOf(":") + 1) : "";
  const tableKeyset = (prefix: string): { minTs: number; eqTs: number; minId: string } => {
    if (!cursor) {
      return { minTs: -1, eqTs: -1, minId: "" };
    }
    if (prefix === cursorPrefix) {
      return { minTs: cursor.t, eqTs: cursor.t, minId: cursorRawId };
    }
    if (prefix > cursorPrefix) {
      return { minTs: cursor.t, eqTs: cursor.t, minId: "" };
    }
    return { minTs: cursor.t, eqTs: -1, minId: "" };
  };

  const kSwarm = tableKeyset("swarm:");
  const kHold = tableKeyset("hold:");
  const kMod = tableKeyset("mod:");
  const kChal = tableKeyset("chal:");
  const kCred = tableKeyset("cred:");
  const kExt = tableKeyset("ext:");
  const kBc = tableKeyset("bc:");

  const holdRowsPromise = includeHoldDetails
    ? env.DB.prepare(
        `SELECT h.swarm_id, h.distinct_eligible_reports, h.threshold, h.hard_pause_threshold,
                h.active_watchers, h.held_at, h.updated_at,
                s.slug, s.title, s.status AS swarm_status
         FROM abuse_steward_holds h
         INNER JOIN swarms s ON s.id = h.swarm_id
         WHERE (h.held_at > ? OR (h.held_at = ? AND h.swarm_id > ?))
         ORDER BY h.held_at ASC, h.swarm_id ASC
         LIMIT ?`,
      )
        .bind(kHold.minTs, kHold.eqTs, kHold.minId, fetchCap)
        .all<{
          swarm_id: string;
          distinct_eligible_reports: number;
          threshold: number;
          hard_pause_threshold: number;
          active_watchers: number;
          held_at: number;
          updated_at: number;
          slug: string;
          title: string;
          swarm_status: string;
        }>()
    : Promise.resolve({
        results: [] as Array<{
          swarm_id: string;
          distinct_eligible_reports: number;
          threshold: number;
          hard_pause_threshold: number;
          active_watchers: number;
          held_at: number;
          updated_at: number;
          slug: string;
          title: string;
          swarm_status: string;
        }>,
      });

  const [quarantinedRows, holdRows, modRows, chalRows, credRows, extRows, bcRows] = await Promise.all([
    env.DB.prepare(
      `SELECT id, slug, title, repo_full_name, mode, updated_at
       FROM swarms
       WHERE status = 'quarantined'
         AND (updated_at > ? OR (updated_at = ? AND id > ?))
       ORDER BY updated_at ASC, id ASC
       LIMIT ?`,
    )
      .bind(kSwarm.minTs, kSwarm.eqTs, kSwarm.minId, fetchCap)
      .all<{
        id: string;
        slug: string;
        title: string;
        repo_full_name: string | null;
        mode: string;
        updated_at: number;
      }>(),
    holdRowsPromise,
    env.DB.prepare(
      `SELECT m.id, m.target_type, m.target_id, m.action, m.public_summary, m.reason, m.created_at
       FROM moderation_log m
       LEFT JOIN swarms s ON m.target_type = 'swarm' AND s.id = m.target_id
       WHERE m.action = 'ai_flag'
         AND (m.created_at > ? OR (m.created_at = ? AND m.id > ?))
         AND (
           m.public_summary LIKE 'ESCALATED_TO_STEWARD%'
           OR m.reason LIKE '%ESCALATED_TO_STEWARD%'
           OR (m.target_type = 'swarm' AND s.status = 'moderating')
         )
         AND NOT EXISTS (
           SELECT 1 FROM admin_audit_log a
           WHERE a.target_type = m.target_type
             AND a.target_id = m.target_id
             AND a.action LIKE 'moderate_swarm:%'
             AND a.created_at >= m.created_at
         )
       ORDER BY m.created_at ASC, m.id ASC
       LIMIT ?`,
    )
      .bind(kMod.minTs, kMod.eqTs, kMod.minId, fetchCap)
      .all<{
        id: string;
        target_type: string;
        target_id: string;
        action: string;
        public_summary: string | null;
        reason: string | null;
        created_at: number;
      }>(),
    env.DB.prepare(
      `SELECT id, submission_id, swarm_id, challenger_user_id, claim_kind, window_expires_at, created_at
       FROM provisional_challenges
       WHERE status = 'open' AND challenge_tier = 'steward_triaged'
         AND (created_at > ? OR (created_at = ? AND id > ?))
       ORDER BY created_at ASC, id ASC
       LIMIT ?`,
    )
      .bind(kChal.minTs, kChal.eqTs, kChal.minId, fetchCap)
      .all<{
        id: string;
        submission_id: string;
        swarm_id: string;
        challenger_user_id: string;
        claim_kind: string;
        window_expires_at: number;
        created_at: number;
      }>(),
    env.DB.prepare(
      `SELECT id, user_id, counterparty_user_id, swarm_id, submission_id, bucket, axis, event_type, delta, reason_code, created_at
       FROM cred_ledger
       WHERE settlement_state = 'held_review'
         AND (created_at > ? OR (created_at = ? AND id > ?))
       ORDER BY created_at ASC, id ASC
       LIMIT ?`,
    )
      .bind(kCred.minTs, kCred.eqTs, kCred.minId, fetchCap)
      .all<{
        id: string;
        user_id: string;
        counterparty_user_id: string | null;
        swarm_id: string | null;
        submission_id: string | null;
        bucket: string;
        axis: string;
        event_type: string;
        delta: number;
        reason_code: string | null;
        created_at: number;
      }>(),
    env.DB.prepare(
      `SELECT id, swarm_id, reporter_user_id, citation_url, citation_source, status, summary, created_at
       FROM external_solution_claims
       WHERE status IN ('pending', 'under_review')
         AND (created_at > ? OR (created_at = ? AND id > ?))
       ORDER BY created_at ASC, id ASC
       LIMIT ?`,
    )
      .bind(kExt.minTs, kExt.eqTs, kExt.minId, fetchCap)
      .all<{
        id: string;
        swarm_id: string;
        reporter_user_id: string;
        citation_url: string;
        citation_source: string;
        status: string;
        summary: string;
        created_at: number;
      }>(),
    env.DB.prepare(
      `SELECT id, notable_result_id, channel, rendered_text, dedupe_key, created_at
       FROM broadcast_queue
       WHERE status = 'awaiting_approval'
         AND (created_at > ? OR (created_at = ? AND id > ?))
       ORDER BY created_at ASC, id ASC
       LIMIT ?`,
    )
      .bind(kBc.minTs, kBc.eqTs, kBc.minId, fetchCap)
      .all<{
        id: string;
        notable_result_id: string | null;
        channel: string;
        rendered_text: string;
        dedupe_key: string;
        created_at: number;
      }>(),
  ]);

  const allItems: EscalationItem[] = [];

  for (const r of quarantinedRows.results) {
    allItems.push({
      id: `swarm:${r.id}`,
      kind: "quarantined_swarm",
      target_type: "swarm",
      target_id: r.id,
      created_at: r.updated_at,
      summary: `Quarantined swarm: ${r.title} (${r.slug})`,
      metadata: { slug: r.slug, repo_full_name: r.repo_full_name, mode: r.mode },
    });
  }
  for (const r of holdRows.results) {
    allItems.push({
      id: `hold:${r.swarm_id}`,
      kind: "abuse_steward_hold",
      target_type: "abuse_steward_hold",
      target_id: r.swarm_id,
      created_at: r.held_at,
      summary: `Abuse steward hold: ${r.title} (${r.slug}) — ${r.distinct_eligible_reports}/${r.threshold} reports (hard pause at ${r.hard_pause_threshold})`,
      metadata: {
        slug: r.slug,
        swarm_status: r.swarm_status,
        distinct_eligible_reports: r.distinct_eligible_reports,
        threshold: r.threshold,
        hard_pause_threshold: r.hard_pause_threshold,
        active_watchers: r.active_watchers,
        updated_at: r.updated_at,
      },
    });
  }
  for (const r of modRows.results) {
    allItems.push({
      id: `mod:${r.id}`,
      kind: "escalated_moderation",
      target_type: r.target_type,
      target_id: r.target_id,
      created_at: r.created_at,
      summary: r.public_summary ?? r.reason ?? "Escalated moderation flag",
      metadata: { action: r.action, moderation_log_id: r.id },
    });
  }
  for (const r of chalRows.results) {
    allItems.push({
      id: `chal:${r.id}`,
      kind: "open_provisional_challenge",
      target_type: "provisional_challenge",
      target_id: r.id,
      created_at: r.created_at,
      summary: `Open Class B challenge (${r.claim_kind}) on submission ${r.submission_id}`,
      metadata: {
        submission_id: r.submission_id,
        swarm_id: r.swarm_id,
        challenger_user_id: r.challenger_user_id,
        claim_kind: r.claim_kind,
        window_expires_at: r.window_expires_at,
      },
    });
  }
  for (const r of credRows.results) {
    allItems.push({
      id: `cred:${r.id}`,
      kind: "held_cred_review",
      target_type: "cred_ledger",
      target_id: r.id,
      created_at: r.created_at,
      summary: `Held Cred (${r.delta} ${r.axis}/${r.bucket}) pending collusion review`,
      metadata: {
        user_id: r.user_id,
        counterparty_user_id: r.counterparty_user_id,
        swarm_id: r.swarm_id,
        submission_id: r.submission_id,
        event_type: r.event_type,
        delta: r.delta,
        reason_code: r.reason_code,
      },
    });
  }
  for (const r of extRows.results) {
    allItems.push({
      id: `ext:${r.id}`,
      kind: "pending_external_solution",
      target_type: "external_solution_claim",
      target_id: r.id,
      created_at: r.created_at,
      summary: `External solution claim (${r.citation_source}): ${r.summary.slice(0, 120)}`,
      metadata: {
        swarm_id: r.swarm_id,
        citation_source: r.citation_source,
        citation_url: r.citation_url,
        status: r.status,
      },
    });
  }
  for (const r of bcRows.results) {
    allItems.push({
      id: `bc:${r.id}`,
      kind: "awaiting_broadcast_approval",
      target_type: "broadcast_queue",
      target_id: r.id,
      created_at: r.created_at,
      summary: `Broadcast awaiting approval (${r.channel}): ${r.rendered_text.slice(0, 120)}`,
      metadata: {
        channel: r.channel,
        notable_result_id: r.notable_result_id,
        dedupe_key: r.dedupe_key,
      },
    });
  }
  if (hasBudgetAlert) {
    const budgetTargetId = `${budgetSnapshot.billing_window}:${budgetSnapshot.active_tier}`;
    allItems.push({
      id: `budget:${budgetTargetId}`,
      kind: "budget_threshold",
      target_type: "budget_guard",
      target_id: budgetTargetId,
      created_at: budgetSnapshot.tier_crossed_at_ms ?? Math.trunc(nowMs),
      summary: `Cloudflare budget alert (${budgetSnapshot.active_tier}, ${budgetSnapshot.severity}): $${budgetSnapshot.estimated_monthly_usd.toFixed(2)} / $${budgetSnapshot.monthly_budget_ceiling_usd.toFixed(2)} (${budgetSnapshot.ceiling_pct}%)`,
      metadata: {
        hub_ops_inbox: true,
        severity: budgetSnapshot.severity,
        tier: budgetSnapshot.active_tier,
        threshold_usd: budgetSnapshot.active_threshold_usd,
        estimated_monthly_usd: budgetSnapshot.estimated_monthly_usd,
        monthly_budget_ceiling_usd: budgetSnapshot.monthly_budget_ceiling_usd,
        ceiling_pct: budgetSnapshot.ceiling_pct,
        billing_window: budgetSnapshot.billing_window,
        guidance: budgetSnapshot.guidance,
        soft_throttle_active: budgetSnapshot.soft_throttle_active,
        ceiling_shedding_active: budgetSnapshot.ceiling_shedding_active,
        top_swarms_30d: budgetSnapshot.top_swarms_30d.slice(0, 5),
      },
    });
  }

  allItems.sort((a, b) => {
    if (a.created_at !== b.created_at) return a.created_at - b.created_at;
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });

  const filtered = cursor
    ? allItems.filter(
        (item) =>
          item.created_at > cursor.t ||
          (item.created_at === cursor.t && item.id > cursor.id),
      )
    : allItems;

  const hasMore = filtered.length > boundedLimit;
  const page = hasMore ? filtered.slice(0, boundedLimit) : filtered;
  const lastItem = page[page.length - 1];
  const nextCursor = hasMore && lastItem ? encodeEscalationCursor(lastItem.created_at, lastItem.id) : null;

  return {
    ok: true,
    items: page,
    next_cursor: nextCursor,
    has_more: hasMore,
    total_unreviewed: totalUnreviewed,
    counts_by_kind: counts,
    backlog_threshold: BACKLOG_CIRCUIT_BREAKER_THRESHOLD,
    backlog_warning: modUnreviewed > BACKLOG_CIRCUIT_BREAKER_THRESHOLD,
    circuit_breaker: circuitBreaker,
  };
}

export interface AdminPulseResponse {
  ok: true;
  generated_at_ms: number;
  overall: PulseHealth;
  quadrants: {
    edge_db_crons: {
      status: PulseHealth;
      db_ok: boolean;
      cron_error_count: number;
      cron_stale_count: number;
      crons: Array<{
        job_name: string;
        last_status: string;
        last_ok_at: number | null;
        last_error: string | null;
        stale: boolean;
      }>;
      flags: SystemFlags;
    };
    moderation_escalations: {
      status: PulseHealth;
      total_unreviewed: number;
      threshold: number;
      backlog_warning: boolean;
      circuit_breaker_active: boolean;
      counts_by_kind: Record<EscalationKind, number>;
    };
    cred_integrity: {
      status: PulseHealth;
      drift_count: number;
      drift_samples: Array<{
        user_id: string;
        handle: string;
        cached_ranked: number;
        ledger_ranked: number;
        cached_community: number;
        ledger_community: number;
      }>;
      held_review_count: number;
    };
    broadcasts_rotation: {
      status: PulseHealth;
      broadcast_mode: BroadcastMode;
      broadcast_paused: boolean;
      auto_rotation_paused: boolean;
      awaiting_approval_count: number;
      approved_count: number;
      leased_count: number;
      stale_lease_count: number;
      failed_count: number;
      active_rotations: number;
    };
  };
  volume_guardrails: SpendVolumeSnapshot;
}

function worstHealth(...statuses: PulseHealth[]): PulseHealth {
  if (statuses.includes("RED")) return "RED";
  if (statuses.includes("AMBER")) return "AMBER";
  return "GREEN";
}

/**
 * 10-second 4-quadrant GREEN/AMBER/RED health snapshot for `/api/v1/admin/pulse`.
 */
export async function getAdminPulse(
  env: SpendGuardEnv,
  nowMs: number = Date.now(),
): Promise<AdminPulseResponse> {
  let dbOk = true;
  try {
    const ping = await env.DB.prepare("SELECT 1 AS ok").first<{ ok: number }>();
    dbOk = ping?.ok === 1;
  } catch {
    dbOk = false;
  }

  const [flags, cronRows, counts, driftRows, bcStats, rotRow, volumeGuardrails] = await Promise.all([
    loadSystemFlags(env.DB),
    env.DB.prepare(
      `SELECT job_name, last_status, last_ok_at, last_error, updated_at
       FROM cron_runs
       ORDER BY job_name ASC`,
    ).all<{
      job_name: string;
      last_status: string;
      last_ok_at: number | null;
      last_error: string | null;
      updated_at: number;
    }>(),
    countUnreviewedEscalationsByKind(env.DB),
    env.DB.prepare(
      `SELECT u.id AS user_id,
              u.handle,
              u.total_cred AS cached_ranked,
              COALESCE(SUM(CASE WHEN l.bucket = 'ranked' AND l.settlement_state = 'settled' THEN l.delta ELSE 0 END), 0) AS ledger_ranked,
              u.community_cred AS cached_community,
              COALESCE(SUM(CASE WHEN l.bucket = 'community' AND l.settlement_state = 'settled' THEN l.delta ELSE 0 END), 0) AS ledger_community
       FROM users u
       LEFT JOIN cred_ledger l ON l.user_id = u.id
       GROUP BY u.id
       HAVING cached_ranked != ledger_ranked OR cached_community != ledger_community
       LIMIT 20`,
    ).all<{
      user_id: string;
      handle: string;
      cached_ranked: number;
      ledger_ranked: number;
      cached_community: number;
      ledger_community: number;
    }>(),
    env.DB.prepare(
      `SELECT
         SUM(CASE WHEN status = 'awaiting_approval' THEN 1 ELSE 0 END) AS awaiting_approval_count,
         SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) AS approved_count,
         SUM(CASE WHEN status = 'leased' THEN 1 ELSE 0 END) AS leased_count,
         SUM(CASE WHEN status = 'leased' AND leased_until IS NOT NULL AND leased_until < ? THEN 1 ELSE 0 END) AS stale_lease_count,
         SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_count
       FROM broadcast_queue`,
    )
      .bind(nowMs)
      .first<{
        awaiting_approval_count: number | null;
        approved_count: number | null;
        leased_count: number | null;
        stale_lease_count: number | null;
        failed_count: number | null;
      }>(),
    env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM rotation_schedule WHERE status IN ('active', 'veto_preview')",
    ).first<{ cnt: number }>(),
    getSpendVolumeSnapshot(env.DB, nowMs, { env }),
  ]);

  // Quadrant 1: Edge / DB / Crons
  let cronErrorCount = 0;
  let cronStaleCount = 0;
  const crons = cronRows.results.map((r) => {
    const isErr = r.last_status === "error";
    const isStale = r.last_ok_at !== null && nowMs - r.last_ok_at > CRON_STALE_MS;
    if (isErr) cronErrorCount += 1;
    if (isStale) cronStaleCount += 1;
    return {
      job_name: r.job_name,
      last_status: r.last_status,
      last_ok_at: r.last_ok_at,
      last_error: r.last_error,
      stale: isStale,
    };
  });
  const budgetTier = volumeGuardrails.monthly_budget.active_tier;
  const edgeStatus: PulseHealth =
    !dbOk || flags.read_only_mode || cronErrorCount > 0 || budgetTier === "tier_150" || budgetTier === "tier_200"
      ? "RED"
      : cronStaleCount > 0 ||
          flags.registrations_paused ||
          flags.auto_merge_paused ||
          budgetTier === "tier_50" ||
          budgetTier === "tier_100"
        ? "AMBER"
        : "GREEN";

  // Quadrant 2: Moderation & Escalations
  counts.budget_threshold = budgetTier !== "none" ? 1 : 0;
  const modUnreviewed = sumModerationEscalationCounts(counts);
  const totalUnreviewed = sumEscalationCounts(counts);
  const backlogWarning = modUnreviewed > BACKLOG_CIRCUIT_BREAKER_THRESHOLD;
  const circuitBreakerActive = flags.registrations_paused && flags.broadcast_paused && backlogWarning;
  const modStatus: PulseHealth = backlogWarning
    ? "RED"
    : modUnreviewed >= 10 ||
        counts.quarantined_swarm > 0 ||
        counts.abuse_steward_hold > 0 ||
        counts.held_cred_review > 0 ||
        counts.budget_threshold > 0
      ? "AMBER"
      : "GREEN";

  // Quadrant 3: Cred Integrity
  const driftCount = driftRows.results.length;
  const credStatus: PulseHealth =
    driftCount > 0 ? "RED" : counts.held_cred_review > 0 ? "AMBER" : "GREEN";

  // Quadrant 4: Broadcasts & Rotation
  const awaitingApprovalCount = bcStats?.awaiting_approval_count ?? 0;
  const approvedCount = bcStats?.approved_count ?? 0;
  const leasedCount = bcStats?.leased_count ?? 0;
  const staleLeaseCount = bcStats?.stale_lease_count ?? 0;
  const failedCount = bcStats?.failed_count ?? 0;
  const bcStatus: PulseHealth =
    failedCount > 0 || flags.broadcast_paused
      ? "RED"
      : staleLeaseCount > 0 || flags.auto_rotation_paused || awaitingApprovalCount > 5
        ? "AMBER"
        : "GREEN";

  return {
    ok: true,
    generated_at_ms: nowMs,
    overall: worstHealth(edgeStatus, modStatus, credStatus, bcStatus),
    quadrants: {
      edge_db_crons: {
        status: edgeStatus,
        db_ok: dbOk,
        cron_error_count: cronErrorCount,
        cron_stale_count: cronStaleCount,
        crons,
        flags,
      },
      moderation_escalations: {
        status: modStatus,
        total_unreviewed: totalUnreviewed,
        threshold: BACKLOG_CIRCUIT_BREAKER_THRESHOLD,
        backlog_warning: backlogWarning,
        circuit_breaker_active: circuitBreakerActive,
        counts_by_kind: counts,
      },
      cred_integrity: {
        status: credStatus,
        drift_count: driftCount,
        drift_samples: driftRows.results,
        held_review_count: counts.held_cred_review,
      },
      broadcasts_rotation: {
        status: bcStatus,
        broadcast_mode: flags.broadcast_mode,
        broadcast_paused: flags.broadcast_paused,
        auto_rotation_paused: flags.auto_rotation_paused,
        awaiting_approval_count: awaitingApprovalCount,
        approved_count: approvedCount,
        leased_count: leasedCount,
        stale_lease_count: staleLeaseCount,
        failed_count: failedCount,
        active_rotations: rotRow?.cnt ?? 0,
      },
    },
    volume_guardrails: volumeGuardrails,
  };
}

// ---------------------------------------------------------------------------
// Atomic DB.batch Admin Mutation Handlers
// ---------------------------------------------------------------------------

const VALID_SWARM_MOD_ACTIONS = new Set([
  "approve",
  "needs_edit",
  "quarantine",
  "remove",
  "restore",
  "promote_frontier",
]);

const OWNER_ONLY_SWARM_ACTIONS = new Set(["remove", "promote_frontier"]);

export async function moderateSwarm(
  env: Pick<Env, "DB"> & { HUB_ORIGIN?: string | undefined },
  principal: AdminPrincipal,
  swarmId: string,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<{ ok: true; swarm_id: string; action: string; status: string; editorial_lane: string; trust_tier: string; visibility: "public" | "admin_only" } | AdminMutationError> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  const action = typeof input.action === "string" ? input.action.trim() : "";
  if (!VALID_SWARM_MOD_ACTIONS.has(action)) {
    return { ok: false, status: 400, error: "invalid_moderation_action" };
  }

  if (OWNER_ONLY_SWARM_ACTIONS.has(action) && !principal.scopes.has("admin:full")) {
    return { ok: false, status: 403, error: "admin_full_required" };
  }

  const rawVis = input.visibility;
  let visibility: "public" | "admin_only" = "admin_only";
  if (rawVis !== undefined) {
    if (rawVis !== "public" && rawVis !== "admin_only") {
      return { ok: false, status: 400, error: "invalid_visibility" };
    }
    visibility = rawVis;
  }

  const publicSummary =
    visibility === "public"
      ? (typeof input.public_summary === "string" && input.public_summary.trim().length > 0
          ? input.public_summary.trim().slice(0, 300)
          : `Moderation action '${action}' applied.`)
      : null;

  const evidenceR2Key =
    typeof input.evidence_r2_key === "string" && input.evidence_r2_key.trim().length > 0
      ? input.evidence_r2_key.trim().slice(0, 256)
      : null;

  const swarm = await env.DB.prepare(
    "SELECT id, slug, repo_full_name, status, editorial_lane, trust_tier FROM swarms WHERE id = ?",
  )
    .bind(swarmId)
    .first<{
      id: string;
      slug: string;
      repo_full_name: string | null;
      status: string;
      editorial_lane: string;
      trust_tier: string;
    }>();

  if (!swarm) {
    return { ok: false, status: 404, error: "swarm_not_found" };
  }

  const hasRepo = swarm.repo_full_name !== null && swarm.repo_full_name.trim().length > 0;
  let nextStatus = swarm.status;
  let nextLane = swarm.editorial_lane;
  let nextTrustTier = swarm.trust_tier;

  if (action === "approve" || action === "restore") {
    nextStatus = hasRepo ? "active" : "needs_host";
  } else if (action === "needs_edit") {
    nextStatus = "moderating";
  } else if (action === "quarantine") {
    nextStatus = "quarantined";
  } else if (action === "remove") {
    nextStatus = "removed";
  } else if (action === "promote_frontier") {
    nextLane = "frontier_curated";
    nextTrustTier = "official";
    if (swarm.status === "proposed" || swarm.status === "moderating") {
      nextStatus = hasRepo ? "active" : "needs_host";
    }
  }

  const actorType = principal.scopes.has("admin:full") ? "admin" : "steward";
  const modLogAction = action;
  const beforeObj = {
    status: swarm.status,
    editorial_lane: swarm.editorial_lane,
    trust_tier: swarm.trust_tier,
  };
  const afterObj = {
    status: nextStatus,
    editorial_lane: nextLane,
    trust_tier: nextTrustTier,
    visibility,
  };

  await env.DB.batch([
    env.DB.prepare(
      `UPDATE swarms
       SET status = ?, editorial_lane = ?, trust_tier = ?, updated_at = ?
       WHERE id = ?`,
    ).bind(nextStatus, nextLane, nextTrustTier, nowMs, swarm.id),
    env.DB.prepare(
      `INSERT INTO moderation_log (
         id, target_type, target_id, action, visibility, public_summary,
         actor_type, actor_user_id, reason, evidence_r2_key, created_at
       ) VALUES (?, 'swarm', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(
      crypto.randomUUID(),
      swarm.id,
      modLogAction,
      visibility,
      publicSummary,
      actorType,
      principal.actorUserId,
      reasonCheck.value.reason,
      evidenceR2Key,
      nowMs,
    ),
    buildAdminAuditStatement(env.DB, {
      principal,
      action: `moderate_swarm:${action}`,
      targetType: "swarm",
      targetId: swarm.id,
      reasonCode: reasonCheck.value.reason_code,
      reason: reasonCheck.value.reason,
      beforeObj,
      afterObj,
      evidenceR2Key,
      nowMs,
    }),
  ]);

  await purgeHubEdgeCache(env as Env, {
    swarmId: swarm.id,
    slug: swarm.slug,
    ...(swarm.repo_full_name ? { repoFullName: swarm.repo_full_name } : {}),
  });
  await invalidateRollupWatermarks(env.DB);

  return {
    ok: true,
    swarm_id: swarm.id,
    action,
    status: nextStatus,
    editorial_lane: nextLane,
    trust_tier: nextTrustTier,
    visibility,
  };
}

export async function clawbackCred(
  env: Pick<Env, "DB"> & { HUB_ORIGIN?: string | undefined },
  principal: AdminPrincipal,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | {
      ok: true;
      revoked_entry_id: string;
      compensating_entry_id: string | null;
      already_revoked: boolean;
      balances: {
        user_id: string;
        duelist_cred: number;
        builder_cred: number;
        skeptic_cred: number;
        host_cred: number;
        total_cred: number;
        community_cred: number;
      };
    }
  | AdminMutationError
> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  const entryId = typeof input.entry_id === "string" ? input.entry_id.trim() : "";
  if (entryId.length === 0) {
    return { ok: false, status: 400, error: "entry_id_required" };
  }

  const original = await env.DB.prepare(
    `SELECT l.id, l.user_id, l.bucket, l.axis, l.delta, l.settlement_state, l.event_type,
            u.total_cred AS before_total_cred, u.community_cred AS before_community_cred
     FROM cred_ledger l
     INNER JOIN users u ON u.id = l.user_id
     WHERE l.id = ?`,
  )
    .bind(entryId)
    .first<{
      id: string;
      user_id: string;
      bucket: string;
      axis: string;
      delta: number;
      settlement_state: string;
      event_type: string;
      before_total_cred: number;
      before_community_cred: number;
    }>();

  if (!original) {
    return { ok: false, status: 404, error: "entry_not_found" };
  }

  const beforeJson = JSON.stringify({
    entry_id: original.id,
    user_id: original.user_id,
    bucket: original.bucket,
    axis: original.axis,
    delta: original.delta,
    settlement_state: original.settlement_state,
    total_cred: original.before_total_cred,
    community_cred: original.before_community_cred,
  });

  const revokeParams: Parameters<typeof revokeCredEntry>[1] = {
    entryId,
    actorUserId: principal.actorUserId,
    reasonCode: reasonCheck.value.reason_code,
    reason: reasonCheck.value.reason,
    nowMs,
    extraAtomicStatements: (compId: string) => [
      env.DB.prepare(
        `INSERT INTO admin_audit_log (
           id, actor_user_id, actor_role, action, target_type, target_id,
           reason_code, reason, before_json, after_json, evidence_r2_key, created_at
         )
         SELECT ?, ?, ?, 'cred_clawback', 'cred_ledger', ?, ?, ?, ?,
                json_object(
                  'compensating_entry_id', ?,
                  'total_cred', u.total_cred,
                  'community_cred', u.community_cred
                ),
                NULL, ?
         FROM users u
         WHERE u.id = ?
           AND EXISTS (SELECT 1 FROM cred_ledger WHERE id = ?)`,
      ).bind(
        crypto.randomUUID(),
        principal.actorUserId,
        principal.actorRole,
        entryId,
        reasonCheck.value.reason_code,
        reasonCheck.value.reason,
        beforeJson,
        compId,
        nowMs,
        original.user_id,
        compId,
      ),
    ],
  };
  if (typeof input.idempotency_key === "string" && input.idempotency_key.trim().length > 0) {
    revokeParams.idempotencyKey = input.idempotency_key.trim();
  }

  const res = await revokeCredEntry(env, revokeParams);
  if (!res.ok || !res.balances) {
    return { ok: false, status: 404, error: res.error ?? "clawback_failed" };
  }

  await purgeHubEdgeCache(env as Env);
  await invalidateRollupWatermarks(env.DB, ["leaderboard_rollups"]);

  return {
    ok: true,
    revoked_entry_id: res.revoked_entry_id,
    compensating_entry_id: res.compensating_entry_id,
    already_revoked: res.already_revoked,
    balances: res.balances,
  };
}

const VALID_USER_MOD_ACTIONS = new Set([
  "suspend",
  "restore",
  "set_eligibility_tier",
  "grant_steward_role",
  "revoke_steward_role",
]);

const VALID_ELIGIBILITY_TIERS: ReadonlySet<EligibilityTier> = new Set([
  "probationary",
  "voter_eligible",
  "ranked_eligible",
  "suspended",
]);

const VALID_STEWARD_SCOPES: ReadonlySet<StewardScope> = new Set([
  "domain_lean4",
  "domain_empirical",
  "editorial",
  "moderation",
]);

export async function moderateUser(
  env: Pick<Env, "DB"> & { HUB_ORIGIN?: string | undefined },
  principal: AdminPrincipal,
  userId: string,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | {
      ok: true;
      user_id: string;
      action: string;
      account_state: string;
      eligibility_tier: string;
      steward_scopes: string[];
    }
  | AdminMutationError
> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  const action = typeof input.action === "string" ? input.action.trim() : "";
  if (!VALID_USER_MOD_ACTIONS.has(action)) {
    return { ok: false, status: 400, error: "invalid_user_action" };
  }

  const user = await env.DB.prepare(
    "SELECT id, handle, account_state, eligibility_tier FROM users WHERE id = ?",
  )
    .bind(userId)
    .first<{
      id: string;
      handle: string;
      account_state: string;
      eligibility_tier: EligibilityTier;
    }>();

  if (!user) {
    return { ok: false, status: 404, error: "user_not_found" };
  }

  const existingRoles = await env.DB.prepare(
    "SELECT scope FROM steward_roles WHERE user_id = ? ORDER BY scope ASC",
  )
    .bind(user.id)
    .all<{ scope: string }>();
  const beforeScopes = existingRoles.results.map((r) => r.scope);

  let nextAccountState = user.account_state;
  let nextTier: EligibilityTier = user.eligibility_tier;
  const stmts: D1PreparedStatement[] = [];
  let nextScopes = [...beforeScopes];

  if (action === "suspend") {
    nextAccountState = "suspended";
    nextTier = "suspended";
    stmts.push(
      env.DB.prepare(
        "UPDATE users SET account_state = 'suspended', eligibility_tier = 'suspended', updated_at = ? WHERE id = ?",
      ).bind(nowMs, user.id),
      env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id),
      env.DB.prepare(
        `INSERT INTO moderation_log (
           id, target_type, target_id, action, visibility, public_summary,
           actor_type, actor_user_id, reason, evidence_r2_key, created_at
         ) VALUES (?, 'user', ?, 'suspend', 'admin_only', NULL, 'admin', ?, ?, NULL, ?)`,
      ).bind(crypto.randomUUID(), user.id, principal.actorUserId, reasonCheck.value.reason, nowMs),
    );
  } else if (action === "restore") {
    const requestedTier =
      typeof input.eligibility_tier === "string"
        ? (input.eligibility_tier.trim() as EligibilityTier)
        : "probationary";
    if (!VALID_ELIGIBILITY_TIERS.has(requestedTier) || requestedTier === "suspended") {
      return { ok: false, status: 400, error: "invalid_eligibility_tier" };
    }
    nextAccountState = "active";
    nextTier = requestedTier;
    stmts.push(
      env.DB.prepare(
        "UPDATE users SET account_state = 'active', eligibility_tier = ?, updated_at = ? WHERE id = ?",
      ).bind(nextTier, nowMs, user.id),
      env.DB.prepare(
        `INSERT INTO moderation_log (
           id, target_type, target_id, action, visibility, public_summary,
           actor_type, actor_user_id, reason, evidence_r2_key, created_at
         ) VALUES (?, 'user', ?, 'restore', 'admin_only', NULL, 'admin', ?, ?, NULL, ?)`,
      ).bind(crypto.randomUUID(), user.id, principal.actorUserId, reasonCheck.value.reason, nowMs),
    );
  } else if (action === "set_eligibility_tier") {
    const requestedTier =
      typeof input.eligibility_tier === "string"
        ? (input.eligibility_tier.trim() as EligibilityTier)
        : ("" as EligibilityTier);
    if (!VALID_ELIGIBILITY_TIERS.has(requestedTier)) {
      return { ok: false, status: 400, error: "invalid_eligibility_tier" };
    }
    nextTier = requestedTier;
    if (requestedTier === "suspended") {
      nextAccountState = "suspended";
      stmts.push(env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id));
    } else if (user.account_state === "suspended") {
      nextAccountState = "active";
    }
    stmts.push(
      env.DB.prepare(
        "UPDATE users SET eligibility_tier = ?, account_state = ?, updated_at = ? WHERE id = ?",
      ).bind(nextTier, nextAccountState, nowMs, user.id),
    );
  } else if (action === "grant_steward_role") {
    const scope = typeof input.steward_scope === "string" ? input.steward_scope.trim() : "";
    if (!VALID_STEWARD_SCOPES.has(scope as StewardScope)) {
      return { ok: false, status: 400, error: "invalid_steward_scope" };
    }
    if (!nextScopes.includes(scope)) {
      nextScopes = [...nextScopes, scope].sort();
    }
    stmts.push(
      env.DB.prepare(
        `INSERT OR IGNORE INTO steward_roles (user_id, scope, granted_by, created_at)
         VALUES (?, ?, ?, ?)`,
      ).bind(user.id, scope, principal.actorUserId, nowMs),
    );
  } else if (action === "revoke_steward_role") {
    const scope = typeof input.steward_scope === "string" ? input.steward_scope.trim() : "";
    if (!VALID_STEWARD_SCOPES.has(scope as StewardScope)) {
      return { ok: false, status: 400, error: "invalid_steward_scope" };
    }
    nextScopes = nextScopes.filter((s) => s !== scope);
    stmts.push(
      env.DB.prepare("DELETE FROM steward_roles WHERE user_id = ? AND scope = ?").bind(
        user.id,
        scope,
      ),
    );
  }

  stmts.push(
    buildAdminAuditStatement(env.DB, {
      principal,
      action: `moderate_user:${action}`,
      targetType: "user",
      targetId: user.id,
      reasonCode: reasonCheck.value.reason_code,
      reason: reasonCheck.value.reason,
      beforeObj: {
        account_state: user.account_state,
        eligibility_tier: user.eligibility_tier,
        steward_scopes: beforeScopes,
      },
      afterObj: {
        account_state: nextAccountState,
        eligibility_tier: nextTier,
        steward_scopes: nextScopes,
      },
      nowMs,
    }),
  );

  await env.DB.batch(stmts);
  await purgeHubEdgeCache(env as Env);
  await invalidateRollupWatermarks(env.DB);

  return {
    ok: true,
    user_id: user.id,
    action,
    account_state: nextAccountState,
    eligibility_tier: nextTier,
    steward_scopes: nextScopes,
  };
}

const VALID_CHALLENGE_RESOLUTIONS = new Set([
  "upheld_refuted",
  "dismissed_good_faith",
  "dismissed_frivolous",
]);

export async function resolveProvisionalChallenge(
  env: Pick<Env, "DB"> & {
    HUB_ORIGIN?: string | undefined;
    HUB_SYNC_QUEUE?: Env["HUB_SYNC_QUEUE"] | undefined;
  },
  principal: AdminPrincipal,
  challengeId: string,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | {
      ok: true;
      challenge_id: string;
      status: string;
      cred_delta: number;
      cooldown_until: number | null;
      submission_status: string;
    }
  | AdminMutationError
> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  const resolution = typeof input.resolution === "string" ? input.resolution.trim() : "";
  if (!VALID_CHALLENGE_RESOLUTIONS.has(resolution)) {
    return { ok: false, status: 400, error: "invalid_challenge_resolution" };
  }

  const notes =
    typeof input.resolution_notes === "string" && input.resolution_notes.trim().length > 0
      ? input.resolution_notes.trim().slice(0, 500)
      : reasonCheck.value.reason;

  const chal = await env.DB.prepare(
    `SELECT c.id, c.submission_id, c.swarm_id, c.challenger_user_id, c.challenge_tier,
            c.claim_kind, c.status, s.status AS submission_status,
            s.user_id AS submission_author_user_id,
            w.trust_tier AS swarm_trust_tier,
            u.challenge_cooldown_until AS before_cooldown_until
     FROM provisional_challenges c
     INNER JOIN submissions s ON s.id = c.submission_id
     INNER JOIN swarms w ON w.id = c.swarm_id
     INNER JOIN users u ON u.id = c.challenger_user_id
     WHERE c.id = ?`,
  )
    .bind(challengeId)
    .first<{
      id: string;
      submission_id: string;
      swarm_id: string;
      challenger_user_id: string;
      challenge_tier: string;
      claim_kind: string;
      status: string;
      submission_status: string;
      submission_author_user_id: string;
      swarm_trust_tier: TrustTier;
      before_cooldown_until: number | null;
    }>();

  if (!chal) {
    return { ok: false, status: 404, error: "challenge_not_found" };
  }
  if (chal.status !== "open") {
    return { ok: false, status: 409, error: "challenge_already_resolved" };
  }

  let credDelta = 0;
  let cooldownUntil: number | null = chal.before_cooldown_until;
  let nextSubmissionStatus = chal.submission_status;

  const stmts: D1PreparedStatement[] = [
    env.DB.prepare(
      `UPDATE provisional_challenges
       SET status = ?, resolution_notes = ?, resolved_by = ?, resolved_at = ?
       WHERE id = ? AND status = 'open'`,
    ).bind(resolution, notes, principal.actorUserId, nowMs, chal.id),
  ];

  const auditInsertSql = `INSERT INTO admin_audit_log (
    id, actor_user_id, actor_role, action, target_type, target_id,
    reason_code, reason, before_json, after_json, evidence_r2_key, created_at
  )
  SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?
  WHERE EXISTS (
    SELECT 1 FROM provisional_challenges WHERE id = ? AND status = ? AND resolved_at = ?
  )`;

  if (resolution === "upheld_refuted") {
    nextSubmissionStatus = "refuted";
    stmts.push(
      env.DB.prepare(
        `UPDATE submissions SET status = 'refuted', verified_at = NULL
         WHERE id = ?
           AND status IN ('provisional', 'verified', 'disputed')
           AND EXISTS (SELECT 1 FROM provisional_challenges WHERE id = ? AND status = 'upheld_refuted' AND resolved_at = ?)`,
      ).bind(chal.submission_id, chal.id, nowMs),
    );
    if (chal.submission_status === "verified") {
      // Guarded delta -1 shard increment runs iff UPDATE submissions above changed 1 row.
      const decShardId = pickCounterShard(chal.submission_id);
      stmts.push(
        env.DB.prepare(
          `INSERT INTO counter_shards (
             entity_type, entity_id, metric, shard_id, delta, updated_at
           )
           SELECT 'swarm', ?, 'verified_submission_count', ?, -1, ?
           WHERE changes() = 1
           ON CONFLICT(entity_type, entity_id, metric, shard_id) DO UPDATE SET
             delta = counter_shards.delta - 1,
             updated_at = excluded.updated_at`,
        ).bind(chal.swarm_id, decShardId, nowMs),
      );
    }
    const tierCfg = TRUST_TIER_CONFIG[chal.swarm_trust_tier] ?? TRUST_TIER_CONFIG.unranked;
    const isSelfDealing = chal.challenger_user_id === chal.submission_author_user_id;
    const scaledDelta =
      !isSelfDealing && tierCfg.bucket !== null && tierCfg.multiplier > 0
        ? Math.floor(CRED_POINTS.SKEPTIC_PROVISIONAL_REFUTATION * tierCfg.multiplier)
        : 0;
    if (!isSelfDealing && tierCfg.bucket !== null && scaledDelta > 0) {
      credDelta = scaledDelta;
      const idempotencyKey = `cred:chal:${chal.id}:upheld_refutation`;
      const entryHash = await computeCredEntryHash({
        idempotencyKey,
        userId: chal.challenger_user_id,
        counterpartyUserId: chal.submission_author_user_id,
        swarmId: chal.swarm_id,
        submissionId: chal.submission_id,
        bucket: tierCfg.bucket,
        axis: "skeptic",
        settlementState: "settled",
        eventType: "provisional_refutation",
        delta: credDelta,
        revokesEntryId: null,
        createdAt: nowMs,
      });
      stmts.push(
        env.DB.prepare(
          `INSERT OR IGNORE INTO cred_ledger (
             id, user_id, counterparty_user_id, swarm_id, submission_id,
             bucket, axis, settlement_state, event_type, delta,
             idempotency_key, reason_code, revokes_entry_id, actor_user_id,
             entry_hash, created_at
           )
           SELECT ?, ?, ?, ?, ?, ?, 'skeptic', 'settled', 'provisional_refutation', ?, ?, ?, NULL, ?, ?, ?
           WHERE EXISTS (SELECT 1 FROM provisional_challenges WHERE id = ? AND status = 'upheld_refuted' AND resolved_at = ?)`,
        ).bind(
          crypto.randomUUID(),
          chal.challenger_user_id,
          chal.submission_author_user_id,
          chal.swarm_id,
          chal.submission_id,
          tierCfg.bucket,
          credDelta,
          idempotencyKey,
          reasonCheck.value.reason_code,
          principal.actorUserId,
          entryHash,
          nowMs,
          chal.id,
          nowMs,
        ),
        buildRecomputeBalanceStatement(env.DB, chal.challenger_user_id, nowMs, true),
      );
    }
  } else if (resolution === "dismissed_frivolous") {
    credDelta = FRIVOLOUS_CHALLENGE_PENALTY; // -15
    const newCooldown = nowMs + FRIVOLOUS_COOLDOWN_DAYS * DAY_MS;
    cooldownUntil = Math.max(chal.before_cooldown_until ?? 0, newCooldown);
    const idempotencyKey = `chal:${chal.id}:frivolous_penalty`;
    const entryHash = await computeCredEntryHash({
      idempotencyKey,
      userId: chal.challenger_user_id,
      counterpartyUserId: null,
      swarmId: chal.swarm_id,
      submissionId: chal.submission_id,
      bucket: "ranked",
      axis: "skeptic",
      settlementState: "settled",
      eventType: "frivolous_challenge_penalty",
      delta: credDelta,
      revokesEntryId: null,
      createdAt: nowMs,
    });
    stmts.push(
      env.DB.prepare(
        `INSERT OR IGNORE INTO cred_ledger (
           id, user_id, counterparty_user_id, swarm_id, submission_id,
           bucket, axis, settlement_state, event_type, delta,
           idempotency_key, reason_code, revokes_entry_id, actor_user_id,
           entry_hash, created_at
         )
         SELECT ?, ?, NULL, ?, ?, 'ranked', 'skeptic', 'settled', 'frivolous_challenge_penalty', ?, ?, ?, NULL, ?, ?, ?
         WHERE EXISTS (SELECT 1 FROM provisional_challenges WHERE id = ? AND status = 'dismissed_frivolous' AND resolved_at = ?)`,
      ).bind(
        crypto.randomUUID(),
        chal.challenger_user_id,
        chal.swarm_id,
        chal.submission_id,
        credDelta,
        idempotencyKey,
        reasonCheck.value.reason_code,
        principal.actorUserId,
        entryHash,
        nowMs,
        chal.id,
        nowMs,
      ),
      env.DB.prepare(
        `UPDATE users
         SET challenge_cooldown_until = CASE
               WHEN COALESCE(challenge_cooldown_until, 0) < ? THEN ?
               ELSE challenge_cooldown_until
             END,
             updated_at = ?
         WHERE id = ?
           AND EXISTS (SELECT 1 FROM provisional_challenges WHERE id = ? AND status = 'dismissed_frivolous' AND resolved_at = ?)`,
      ).bind(newCooldown, newCooldown, nowMs, chal.challenger_user_id, chal.id, nowMs),
      buildRecomputeBalanceStatement(env.DB, chal.challenger_user_id, nowMs, false),
    );
  }

  stmts.push(
    env.DB.prepare(auditInsertSql).bind(
      crypto.randomUUID(),
      principal.actorUserId,
      principal.actorRole,
      `resolve_provisional_challenge:${resolution}`,
      "provisional_challenge",
      chal.id,
      reasonCheck.value.reason_code,
      reasonCheck.value.reason,
      JSON.stringify({
        status: chal.status,
        submission_status: chal.submission_status,
        challenge_cooldown_until: chal.before_cooldown_until,
      }),
      JSON.stringify({
        status: resolution,
        submission_status: nextSubmissionStatus,
        cred_delta: credDelta,
        challenge_cooldown_until: cooldownUntil,
      }),
      nowMs,
      chal.id,
      resolution,
      nowMs,
    ),
  );

  const batchResults = await env.DB.batch(stmts);
  if ((batchResults[0]?.meta?.changes ?? 0) !== 1) {
    return { ok: false, status: 409, error: "challenge_already_resolved" };
  }

  if (resolution === "upheld_refuted" && chal.submission_status === "verified" && env.HUB_SYNC_QUEUE) {
    await enqueueCoalesceDebounced(
      { HUB_SYNC_QUEUE: env.HUB_SYNC_QUEUE },
      chal.swarm_id,
      nowMs,
    );
  }
  await purgeHubEdgeCache(env as Env, { swarmId: chal.swarm_id });
  await invalidateRollupWatermarks(env.DB);

  return {
    ok: true,
    challenge_id: chal.id,
    status: resolution,
    cred_delta: credDelta,
    cooldown_until: cooldownUntil,
    submission_status: nextSubmissionStatus,
  };
}

const VALID_EXT_RESOLUTIONS = new Set(["verified", "rejected"]);

export async function resolveExternalSolution(
  env: Pick<Env, "DB"> & { HUB_ORIGIN?: string | undefined },
  principal: AdminPrincipal,
  claimId: string,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | {
      ok: true;
      claim_id: string;
      status: string;
      swarm_status: string;
      scout_cred_delta: number;
    }
  | AdminMutationError
> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  const resolution = typeof input.resolution === "string" ? input.resolution.trim() : "";
  if (!VALID_EXT_RESOLUTIONS.has(resolution)) {
    return { ok: false, status: 400, error: "invalid_external_solution_resolution" };
  }

  const forkedSwarmId =
    typeof input.forked_formalization_swarm_id === "string" &&
    input.forked_formalization_swarm_id.trim().length > 0
      ? input.forked_formalization_swarm_id.trim()
      : null;

  if (forkedSwarmId !== null) {
    const forkedSwarm = await env.DB.prepare("SELECT id FROM swarms WHERE id = ?")
      .bind(forkedSwarmId)
      .first<{ id: string }>();
    if (!forkedSwarm) {
      return { ok: false, status: 400, error: "forked_swarm_not_found" };
    }
  }

  const claim = await env.DB.prepare(
    `SELECT c.id, c.swarm_id, c.reporter_user_id, c.citation_url, c.citation_source,
            c.external_published_at, c.summary, c.status,
            s.status AS swarm_status,
            s.trust_tier AS swarm_trust_tier
     FROM external_solution_claims c
     INNER JOIN swarms s ON s.id = c.swarm_id
     WHERE c.id = ?`,
  )
    .bind(claimId)
    .first<{
      id: string;
      swarm_id: string;
      reporter_user_id: string;
      citation_url: string;
      citation_source: string;
      external_published_at: number | null;
      summary: string;
      status: string;
      swarm_status: string;
      swarm_trust_tier: TrustTier;
    }>();

  if (!claim) {
    return { ok: false, status: 404, error: "external_solution_claim_not_found" };
  }
  if (claim.status !== "pending" && claim.status !== "under_review") {
    return { ok: false, status: 409, error: "external_solution_already_resolved" };
  }

  let nextSwarmStatus = claim.swarm_status;
  let scoutCredDelta = 0;

  const stmts: D1PreparedStatement[] = [
    env.DB.prepare(
      `UPDATE external_solution_claims
       SET status = ?, verified_by = ?, forked_formalization_swarm_id = ?, resolved_at = ?
       WHERE id = ? AND status IN ('pending', 'under_review')`,
    ).bind(resolution, principal.actorUserId, forkedSwarmId, nowMs, claim.id),
  ];

  if (resolution === "verified") {
    nextSwarmStatus = "resolved_externally";
    const tierCfg = TRUST_TIER_CONFIG[claim.swarm_trust_tier] ?? TRUST_TIER_CONFIG.unranked;
    const scaledDelta =
      tierCfg.bucket !== null && tierCfg.multiplier > 0
        ? Math.floor(CRED_POINTS.SKEPTIC_EXTERNAL_SCOUT * tierCfg.multiplier)
        : 0;
    const externalResolutionJson = JSON.stringify({
      claim_id: claim.id,
      citation_url: claim.citation_url,
      citation_source: claim.citation_source,
      external_published_at: claim.external_published_at,
      summary: claim.summary.slice(0, 400),
      forked_formalization_swarm_id: forkedSwarmId,
      resolved_at: nowMs,
    });
    stmts.push(
      env.DB.prepare(
        `UPDATE swarms
         SET status = 'resolved_externally', external_resolution_json = ?, updated_at = ?
         WHERE id = ?
           AND EXISTS (SELECT 1 FROM external_solution_claims WHERE id = ? AND status = 'verified' AND resolved_at = ?)`,
      ).bind(externalResolutionJson, nowMs, claim.swarm_id, claim.id, nowMs),
    );
    if (tierCfg.bucket !== null && scaledDelta > 0) {
      scoutCredDelta = scaledDelta;
      const idempotencyKey = `cred:ext_claim:${claim.id}:scout`;
      const entryHash = await computeCredEntryHash({
        idempotencyKey,
        userId: claim.reporter_user_id,
        counterpartyUserId: null,
        swarmId: claim.swarm_id,
        submissionId: null,
        bucket: tierCfg.bucket,
        axis: "skeptic",
        settlementState: "settled",
        eventType: "external_scout",
        delta: scoutCredDelta,
        revokesEntryId: null,
        createdAt: nowMs,
      });

      stmts.push(
        env.DB.prepare(
          `INSERT OR IGNORE INTO cred_ledger (
             id, user_id, counterparty_user_id, swarm_id, submission_id,
             bucket, axis, settlement_state, event_type, delta,
             idempotency_key, reason_code, revokes_entry_id, actor_user_id,
             entry_hash, created_at
           )
           SELECT ?, ?, NULL, ?, NULL, ?, 'skeptic', 'settled', 'external_scout', ?, ?, ?, NULL, ?, ?, ?
           WHERE EXISTS (SELECT 1 FROM external_solution_claims WHERE id = ? AND status = 'verified' AND resolved_at = ?)`,
        ).bind(
          crypto.randomUUID(),
          claim.reporter_user_id,
          claim.swarm_id,
          tierCfg.bucket,
          scoutCredDelta,
          idempotencyKey,
          reasonCheck.value.reason_code,
          principal.actorUserId,
          entryHash,
          nowMs,
          claim.id,
          nowMs,
        ),
        buildRecomputeBalanceStatement(env.DB, claim.reporter_user_id, nowMs, true),
      );
    }
  }

  stmts.push(
    env.DB.prepare(
      `INSERT INTO admin_audit_log (
         id, actor_user_id, actor_role, action, target_type, target_id,
         reason_code, reason, before_json, after_json, evidence_r2_key, created_at
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?
       WHERE EXISTS (SELECT 1 FROM external_solution_claims WHERE id = ? AND status = ? AND resolved_at = ?)`,
    ).bind(
      crypto.randomUUID(),
      principal.actorUserId,
      principal.actorRole,
      `resolve_external_solution:${resolution}`,
      "external_solution_claim",
      claim.id,
      reasonCheck.value.reason_code,
      reasonCheck.value.reason,
      JSON.stringify({ status: claim.status, swarm_status: claim.swarm_status }),
      JSON.stringify({
        status: resolution,
        swarm_status: nextSwarmStatus,
        scout_cred_delta: scoutCredDelta,
        forked_formalization_swarm_id: forkedSwarmId,
      }),
      nowMs,
      claim.id,
      resolution,
      nowMs,
    ),
  );

  const batchResults = await env.DB.batch(stmts);
  if ((batchResults[0]?.meta?.changes ?? 0) !== 1) {
    return { ok: false, status: 409, error: "external_solution_already_resolved" };
  }

  await purgeHubEdgeCache(env as Env, { swarmId: claim.swarm_id });
  await invalidateRollupWatermarks(env.DB);

  return {
    ok: true,
    claim_id: claim.id,
    status: resolution,
    swarm_status: nextSwarmStatus,
    scout_cred_delta: scoutCredDelta,
  };
}

const VALID_ATTRIBUTION_STATUSES = new Set([
  "open",
  "attributed",
  "sponsor_marked_paid",
  "disputed_external",
]);

export async function verifySponsorBounty(
  env: Pick<Env, "DB">,
  principal: AdminPrincipal,
  bountyId: string,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | {
      ok: true;
      bounty_id: string;
      sponsor_verified_org: boolean;
      attribution_status: string;
    }
  | AdminMutationError
> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  const bounty = await env.DB.prepare(
    "SELECT id, swarm_id, sponsor_name, sponsor_verified_org, attribution_status FROM bounties WHERE id = ?",
  )
    .bind(bountyId)
    .first<{
      id: string;
      swarm_id: string;
      sponsor_name: string;
      sponsor_verified_org: number;
      attribution_status: string;
    }>();

  if (!bounty) {
    return { ok: false, status: 404, error: "bounty_not_found" };
  }

  let verified = bounty.sponsor_verified_org === 1;
  if (input.sponsor_verified_org !== undefined) {
    if (typeof input.sponsor_verified_org !== "boolean") {
      return { ok: false, status: 400, error: "invalid_sponsor_verified_org" };
    }
    verified = input.sponsor_verified_org;
  } else {
    verified = true;
  }

  let nextAttribution = bounty.attribution_status;
  if (input.attribution_status !== undefined) {
    if (
      typeof input.attribution_status !== "string" ||
      !VALID_ATTRIBUTION_STATUSES.has(input.attribution_status)
    ) {
      return { ok: false, status: 400, error: "invalid_attribution_status" };
    }
    nextAttribution = input.attribution_status;
  }

  await env.DB.batch([
    env.DB.prepare(
      `UPDATE bounties
       SET sponsor_verified_org = ?, attribution_status = ?, updated_at = ?
       WHERE id = ?`,
    ).bind(verified ? 1 : 0, nextAttribution, nowMs, bounty.id),
    buildAdminAuditStatement(env.DB, {
      principal,
      action: "verify_sponsor_bounty",
      targetType: "bounty",
      targetId: bounty.id,
      reasonCode: reasonCheck.value.reason_code,
      reason: reasonCheck.value.reason,
      beforeObj: {
        sponsor_verified_org: bounty.sponsor_verified_org === 1,
        attribution_status: bounty.attribution_status,
      },
      afterObj: {
        sponsor_verified_org: verified,
        attribution_status: nextAttribution,
      },
      nowMs,
    }),
  ]);

  return {
    ok: true,
    bounty_id: bounty.id,
    sponsor_verified_org: verified,
    attribution_status: nextAttribution,
  };
}

export async function decideBroadcast(
  env: Pick<Env, "DB">,
  principal: AdminPrincipal,
  broadcastId: string,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<{ ok: true; broadcast_id: string; status: "approved" | "rejected" } | AdminMutationError> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  const decision = typeof input.decision === "string" ? input.decision.trim() : "";
  if (decision !== "approved" && decision !== "rejected") {
    return { ok: false, status: 400, error: "invalid_broadcast_decision" };
  }

  const bc = await env.DB.prepare(
    "SELECT id, channel, status, approved_by FROM broadcast_queue WHERE id = ?",
  )
    .bind(broadcastId)
    .first<{
      id: string;
      channel: string;
      status: string;
      approved_by: string | null;
    }>();

  if (!bc) {
    return { ok: false, status: 404, error: "broadcast_not_found" };
  }
  if (bc.status !== "awaiting_approval") {
    return { ok: false, status: 409, error: "invalid_broadcast_state" };
  }

  const batchResults = await env.DB.batch([
    env.DB.prepare(
      `UPDATE broadcast_queue
       SET status = ?, approved_by = ?, leased_until = NULL
       WHERE id = ? AND status = 'awaiting_approval'`,
    ).bind(decision, principal.actorUserId, bc.id),
    env.DB.prepare(
      `INSERT INTO admin_audit_log (
         id, actor_user_id, actor_role, action, target_type, target_id,
         reason_code, reason, before_json, after_json, evidence_r2_key, created_at
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?
       WHERE EXISTS (SELECT 1 FROM broadcast_queue WHERE id = ? AND status = ?)`,
    ).bind(
      crypto.randomUUID(),
      principal.actorUserId,
      principal.actorRole,
      `broadcast_decision:${decision}`,
      "broadcast_queue",
      bc.id,
      reasonCheck.value.reason_code,
      reasonCheck.value.reason,
      JSON.stringify({ status: bc.status, approved_by: bc.approved_by }),
      JSON.stringify({ status: decision, approved_by: principal.actorUserId }),
      nowMs,
      bc.id,
      decision,
    ),
  ]);
  if ((batchResults[0]?.meta?.changes ?? 0) !== 1) {
    return { ok: false, status: 409, error: "invalid_broadcast_state" };
  }

  return {
    ok: true,
    broadcast_id: bc.id,
    status: decision,
  };
}

export async function listAdminFlags(env: Pick<Env, "DB">): Promise<{
  ok: true;
  flags: Record<string, boolean | number | BroadcastMode>;
  rows: Array<{
    key: string;
    value: boolean | number | BroadcastMode | string;
    value_json: string;
    reason: string | null;
    updated_by: string | null;
    updated_at: number;
  }>;
}> {
  const [publicFlags, spendConfig, rawRows] = await Promise.all([
    loadSystemFlags(env.DB),
    loadSpendGuardConfig(env.DB),
    env.DB.prepare(
      "SELECT key, value_json, reason, updated_by, updated_at FROM system_flags ORDER BY key ASC",
    ).all<{
      key: string;
      value_json: string;
      reason: string | null;
      updated_by: string | null;
      updated_at: number;
    }>(),
  ]);

  const flags: Record<string, boolean | number | BroadcastMode> = {
    ...publicFlags,
    abuse_quarantine_k: ABUSE_TUNING_BOUNDS.abuse_quarantine_k.defaultValue,
    abuse_hard_pause_multiplier: ABUSE_TUNING_BOUNDS.abuse_hard_pause_multiplier.defaultValue,
    abuse_steward_hold_min_watchers: ABUSE_TUNING_BOUNDS.abuse_steward_hold_min_watchers.defaultValue,
    ...spendConfig,
  };

  const rows = (rawRows.results ?? [])
    .filter((r) => !r.key.startsWith(BUDGET_ALERT_CLAIM_PREFIX))
    .map((r) => {
    let parsed: boolean | number | BroadcastMode | string = r.value_json;
    try {
      const v: unknown = JSON.parse(r.value_json);
      if (typeof v === "boolean" || typeof v === "number" || typeof v === "string") {
        parsed = v;
        if (ABUSE_TUNING_KEY_SET.has(r.key) && typeof v === "number" && Number.isFinite(v)) {
          flags[r.key] = v;
        }
      }
    } catch {
      parsed = r.value_json;
    }
    return {
      key: r.key,
      value: parsed,
      value_json: r.value_json,
      reason: r.reason,
      updated_by: r.updated_by,
      updated_at: r.updated_at,
    };
  });

  return { ok: true, flags, rows };
}

export async function setSystemFlag(
  env: Pick<Env, "DB">,
  principal: AdminPrincipal,
  key: string,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | {
      ok: true;
      key: AdminFlagKey;
      value: boolean | number | BroadcastMode;
      previous_value: boolean | number | BroadcastMode;
    }
  | AdminMutationError
> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  if (!ADMIN_FLAG_KEY_SET.has(key)) {
    return { ok: false, status: 400, error: "invalid_flag_key" };
  }
  const flagKey = key as AdminFlagKey;
  const rawValue = input.value;

  let nextValue: boolean | number | BroadcastMode;
  let previousValue: boolean | number | BroadcastMode;

  if (flagKey === "broadcast_mode") {
    if (rawValue !== "approval_required" && rawValue !== "auto_publish") {
      return { ok: false, status: 400, error: "invalid_flag_value" };
    }
    const currentFlags = await loadSystemFlags(env.DB);
    previousValue = currentFlags.broadcast_mode;
    nextValue = rawValue;
  } else if (ABUSE_TUNING_KEY_SET.has(flagKey)) {
    const tuningKey = flagKey as AbuseTuningFlagKey;
    const bounds = ABUSE_TUNING_BOUNDS[tuningKey];
    if (
      typeof rawValue !== "number" ||
      !Number.isFinite(rawValue) ||
      (bounds.integer && !Number.isInteger(rawValue)) ||
      rawValue < bounds.min ||
      rawValue > bounds.max
    ) {
      return { ok: false, status: 400, error: "invalid_flag_value" };
    }
    const existingRow = await env.DB.prepare(
      "SELECT value_json FROM system_flags WHERE key = ?",
    )
      .bind(tuningKey)
      .first<{ value_json: string }>();
    previousValue = bounds.defaultValue;
    if (existingRow) {
      try {
        const parsed: unknown = JSON.parse(existingRow.value_json);
        if (typeof parsed === "number" && Number.isFinite(parsed)) {
          previousValue = parsed;
        }
      } catch {
        previousValue = bounds.defaultValue;
      }
    }
    nextValue = rawValue;
  } else if (SPEND_NUMERIC_KEY_SET.has(flagKey)) {
    const spendKey = flagKey as BudgetNumericFlagKey;
    const bounds = SPEND_GUARD_NUMERIC_BOUNDS[spendKey];
    if (
      typeof rawValue !== "number" ||
      !Number.isFinite(rawValue) ||
      !Number.isInteger(rawValue) ||
      rawValue < bounds.min ||
      rawValue > bounds.max
    ) {
      return { ok: false, status: 400, error: "invalid_flag_value" };
    }
    const curCfg = await loadSpendGuardConfig(env.DB);
    if (BUDGET_TIER_KEY_SET.has(flagKey)) {
      const candidate = { ...curCfg, [spendKey]: rawValue };
      if (!validateBudgetTierMonotonic(candidate)) {
        return {
          ok: false,
          status: 400,
          error: "invalid_budget_tier_order",
          detail:
            "Budget alert tiers must satisfy tier1 <= tier2 <= tier3 <= tier4 <= monthly_budget_ceiling_usd",
        };
      }
    }
    previousValue = curCfg[spendKey];
    nextValue = rawValue;
  } else if (SPEND_BOOLEAN_KEY_SET.has(flagKey)) {
    if (typeof rawValue !== "boolean") {
      return { ok: false, status: 400, error: "invalid_flag_value" };
    }
    const boolKey = flagKey as
      | "auto_trip_read_only_on_volume_spike"
      | "budget_alert_email_enabled"
      | "budget_auto_read_only_at_ceiling";
    const curCfg = await loadSpendGuardConfig(env.DB);
    previousValue = curCfg[boolKey];
    nextValue = rawValue;
  } else {
    if (typeof rawValue !== "boolean") {
      return { ok: false, status: 400, error: "invalid_flag_value" };
    }
    const currentFlags = await loadSystemFlags(env.DB);
    previousValue = currentFlags[flagKey as Exclude<SystemFlagKey, "broadcast_mode">];
    nextValue = rawValue;
  }

  const valueJson = JSON.stringify(nextValue);

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO system_flags (key, value_json, reason, updated_by, updated_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET
         value_json = excluded.value_json,
         reason = excluded.reason,
         updated_by = excluded.updated_by,
         updated_at = excluded.updated_at`,
    ).bind(flagKey, valueJson, reasonCheck.value.reason, principal.actorUserId, nowMs),
    buildAdminAuditStatement(env.DB, {
      principal,
      action: `set_flag:${flagKey}`,
      targetType: "system_flags",
      targetId: flagKey,
      reasonCode: reasonCheck.value.reason_code,
      reason: reasonCheck.value.reason,
      beforeObj: { key: flagKey, value: previousValue },
      afterObj: { key: flagKey, value: nextValue },
      nowMs,
    }),
  ]);

  // Immediately invalidate isolate caches so runtime status and budget thresholds update.
  clearRuntimeStatusCache();
  clearMonthlyBudgetCache();

  return {
    ok: true,
    key: flagKey,
    value: nextValue,
    previous_value: previousValue,
  };
}

// ---------------------------------------------------------------------------
// Wave 1–3 Admin Control Plane Read & Maintenance Handlers
// ---------------------------------------------------------------------------

export async function listAbuseStewardHolds(env: Pick<Env, "DB">): Promise<{
  ok: true;
  holds: Array<{
    swarm_id: string;
    slug: string;
    title: string;
    swarm_status: string;
    mode: string;
    distinct_eligible_reports: number;
    threshold: number;
    hard_pause_threshold: number;
    active_watchers: number;
    held_at: number;
    updated_at: number;
  }>;
}> {
  const res = await env.DB.prepare(
    `SELECT h.swarm_id, s.slug, s.title, s.status AS swarm_status, s.mode,
            h.distinct_eligible_reports, h.threshold, h.hard_pause_threshold,
            h.active_watchers, h.held_at, h.updated_at
     FROM abuse_steward_holds h
     INNER JOIN swarms s ON s.id = h.swarm_id
     ORDER BY h.held_at ASC, h.swarm_id ASC
     LIMIT 200`,
  ).all<{
    swarm_id: string;
    slug: string;
    title: string;
    swarm_status: string;
    mode: string;
    distinct_eligible_reports: number;
    threshold: number;
    hard_pause_threshold: number;
    active_watchers: number;
    held_at: number;
    updated_at: number;
  }>();
  return { ok: true, holds: res.results ?? [] };
}

export async function resolveAbuseStewardHold(
  env: Pick<Env, "DB"> & { HUB_ORIGIN?: string | undefined },
  principal: AdminPrincipal,
  swarmId: string,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | { ok: true; swarm_id: string; action: "dismiss_hold" | "quarantine"; swarm_status: string }
  | AdminMutationError
> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  const action = typeof input.action === "string" ? input.action.trim() : "";
  if (action !== "dismiss_hold" && action !== "quarantine") {
    return { ok: false, status: 400, error: "invalid_hold_action" };
  }

  const hold = await env.DB.prepare(
    `SELECT h.swarm_id, h.distinct_eligible_reports, h.threshold, h.hard_pause_threshold,
            h.active_watchers, s.slug, s.repo_full_name, s.status AS swarm_status
     FROM abuse_steward_holds h
     INNER JOIN swarms s ON s.id = h.swarm_id
     WHERE h.swarm_id = ?`,
  )
    .bind(swarmId)
    .first<{
      swarm_id: string;
      distinct_eligible_reports: number;
      threshold: number;
      hard_pause_threshold: number;
      active_watchers: number;
      slug: string;
      repo_full_name: string | null;
      swarm_status: string;
    }>();

  if (!hold) {
    return { ok: false, status: 404, error: "steward_hold_not_found" };
  }

  const actorType = principal.scopes.has("admin:full") ? "admin" : "steward";
  const nextStatus = action === "quarantine" ? "quarantined" : hold.swarm_status;
  // Chain `WHERE changes() = 1` strictly from Statement 0 (DELETE) so concurrent racers
  // commit 0 duplicate audit or moderation_log rows.
  const stmts: D1PreparedStatement[] = [
    env.DB.prepare("DELETE FROM abuse_steward_holds WHERE swarm_id = ?").bind(swarmId),
    env.DB.prepare(
      `INSERT INTO admin_audit_log (
         id, actor_user_id, actor_role, action, target_type, target_id,
         reason_code, reason, before_json, after_json, evidence_r2_key, created_at
       )
       SELECT ?, ?, ?, ?, 'abuse_steward_hold', ?, ?, ?, ?, ?, NULL, ?
       WHERE changes() = 1`,
    ).bind(
      crypto.randomUUID(),
      principal.actorUserId,
      principal.actorRole,
      `resolve_abuse_steward_hold:${action}`,
      swarmId,
      reasonCheck.value.reason_code,
      reasonCheck.value.reason,
      JSON.stringify({
        held: true,
        swarm_status: hold.swarm_status,
        distinct_eligible_reports: hold.distinct_eligible_reports,
        threshold: hold.threshold,
        hard_pause_threshold: hold.hard_pause_threshold,
      }),
      JSON.stringify({ held: false, action, swarm_status: nextStatus }),
      nowMs,
    ),
  ];

  if (action === "quarantine") {
    stmts.push(
      env.DB.prepare(
        `UPDATE swarms SET status = 'quarantined', updated_at = ?
         WHERE id = ? AND changes() = 1`,
      ).bind(nowMs, swarmId),
      env.DB.prepare(
        `INSERT INTO moderation_log (
           id, target_type, target_id, action, visibility, public_summary,
           actor_type, actor_user_id, reason, evidence_r2_key, created_at
         )
         SELECT ?, 'swarm', ?, 'quarantine', 'admin_only', NULL, ?, ?, ?, NULL, ?
         WHERE changes() = 1`,
      ).bind(
        crypto.randomUUID(),
        swarmId,
        actorType,
        principal.actorUserId,
        reasonCheck.value.reason,
        nowMs,
      ),
    );
  } else {
    stmts.push(
      env.DB.prepare(
        `INSERT INTO moderation_log (
           id, target_type, target_id, action, visibility, public_summary,
           actor_type, actor_user_id, reason, evidence_r2_key, created_at
         )
         SELECT ?, 'swarm', ?, 'restore', 'admin_only', NULL, ?, ?, ?, NULL, ?
         WHERE changes() = 1`,
      ).bind(
        crypto.randomUUID(),
        swarmId,
        actorType,
        principal.actorUserId,
        reasonCheck.value.reason,
        nowMs,
      ),
    );
  }

  const batchResults = await env.DB.batch(stmts);
  if ((batchResults[0]?.meta?.changes ?? 0) !== 1) {
    return { ok: false, status: 409, error: "steward_hold_already_resolved" };
  }

  await purgeHubEdgeCache(env as Env, {
    swarmId,
    slug: hold.slug,
    ...(hold.repo_full_name ? { repoFullName: hold.repo_full_name } : {}),
  });
  await invalidateRollupWatermarks(env.DB);

  return {
    ok: true,
    swarm_id: swarmId,
    action,
    swarm_status: nextStatus,
  };
}

export async function getMaintenanceState(
  env: SpendGuardEnv,
  nowMs: number = Date.now(),
): Promise<{
  ok: true;
  watermarks: Array<{
    rollup_name: string;
    last_source_ts: number;
    source_row_count: number;
    refreshed_at: number;
  }>;
  counter_shards: {
    entity_count: number;
    shard_count: number;
    net_delta: number;
    abs_delta: number;
    sample_entities: Array<{
      entity_type: string;
      entity_id: string;
      metric: string;
      shard_count: number;
      net_delta: number;
    }>;
  };
  last_manual_maintenance_at: number | null;
  cooldown_ms: number;
  cooldown_remaining_ms: number;
  volume_guardrails: SpendVolumeSnapshot;
}> {
  const [wmRows, shardAgg, shardSamples, volumeGuardrails] = await Promise.all([
    env.DB.prepare(
      `SELECT rollup_name, last_source_ts, source_row_count, refreshed_at
       FROM rollup_watermarks
       ORDER BY rollup_name ASC`,
    ).all<{
      rollup_name: string;
      last_source_ts: number;
      source_row_count: number;
      refreshed_at: number;
    }>(),
    env.DB.prepare(
      `SELECT COUNT(DISTINCT entity_id) AS entity_count,
              COUNT(*) AS shard_count,
              COALESCE(SUM(delta), 0) AS net_delta,
              COALESCE(SUM(ABS(delta)), 0) AS abs_delta
       FROM counter_shards
       WHERE delta != 0`,
    ).first<{
      entity_count: number;
      shard_count: number;
      net_delta: number;
      abs_delta: number;
    }>(),
    env.DB.prepare(
      `SELECT entity_type, entity_id, metric,
              COUNT(*) AS shard_count,
              SUM(delta) AS net_delta
       FROM counter_shards
       WHERE delta != 0
       GROUP BY entity_type, entity_id, metric
       ORDER BY ABS(SUM(delta)) DESC, entity_id ASC
       LIMIT 20`,
    ).all<{
      entity_type: string;
      entity_id: string;
      metric: string;
      shard_count: number;
      net_delta: number;
    }>(),
    getSpendVolumeSnapshot(env.DB, nowMs, { env }),
  ]);

  let lastManualAt: number | null = null;
  const watermarks = (wmRows.results ?? []).filter((w) => {
    if (w.rollup_name === MAINTENANCE_COOLDOWN_KEY) {
      lastManualAt = w.refreshed_at;
      return false;
    }
    return true;
  });

  const cooldownRemainingMs =
    lastManualAt !== null
      ? Math.max(0, lastManualAt + MAINTENANCE_COOLDOWN_MS - nowMs)
      : 0;

  return {
    ok: true,
    watermarks,
    counter_shards: {
      entity_count: shardAgg?.entity_count ?? 0,
      shard_count: shardAgg?.shard_count ?? 0,
      net_delta: shardAgg?.net_delta ?? 0,
      abs_delta: shardAgg?.abs_delta ?? 0,
      sample_entities: shardSamples.results ?? [],
    },
    last_manual_maintenance_at: lastManualAt,
    cooldown_ms: MAINTENANCE_COOLDOWN_MS,
    cooldown_remaining_ms: cooldownRemainingMs,
    volume_guardrails: volumeGuardrails,
  };
}

export async function runManualMaintenance(
  env: Pick<Env, "DB" | "HUB_ORIGIN">,
  principal: AdminPrincipal,
  input: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | {
      ok: true;
      coalesce: Awaited<ReturnType<typeof coalesceCounterShards>>;
      rollups: Awaited<ReturnType<typeof refreshAllRollups>>;
      cooldown_ms: number;
      next_allowed_at: number;
    }
  | AdminMutationError
> {
  const reasonCheck = validateAuditReason(input);
  if (!reasonCheck.ok) return reasonCheck;

  const ts = Math.trunc(nowMs);
  const cutoff = ts - MAINTENANCE_COOLDOWN_MS;

  // Atomic 30s D1 cooldown mutex via rollup_watermarks so double-clicks cannot race.
  const lockRes = await env.DB.prepare(
    `INSERT INTO rollup_watermarks (rollup_name, last_source_ts, source_row_count, refreshed_at)
     VALUES (?, ?, 1, ?)
     ON CONFLICT(rollup_name) DO UPDATE SET
       last_source_ts = excluded.last_source_ts,
       source_row_count = rollup_watermarks.source_row_count + 1,
       refreshed_at = excluded.refreshed_at
     WHERE rollup_watermarks.refreshed_at <= ?`,
  )
    .bind(MAINTENANCE_COOLDOWN_KEY, ts, ts, cutoff)
    .run();

  if ((lockRes.meta?.changes ?? 0) !== 1) {
    const cur = await env.DB.prepare(
      "SELECT refreshed_at FROM rollup_watermarks WHERE rollup_name = ?",
    )
      .bind(MAINTENANCE_COOLDOWN_KEY)
      .first<{ refreshed_at: number }>();
    const retryAfterMs = Math.max(1000, (cur?.refreshed_at ?? ts) + MAINTENANCE_COOLDOWN_MS - ts);
    return {
      ok: false,
      status: 429,
      error: "maintenance_cooldown_active",
      detail: String(Math.ceil(retryAfterMs / 1000)),
    };
  }

  const coalesce = await coalesceCounterShards(env.DB, { nowMs: ts });
  const rollups = await refreshAllRollups(env.DB, ts);

  await buildAdminAuditStatement(env.DB, {
    principal,
    action: "maintenance:coalesce_and_refresh",
    targetType: "maintenance",
    targetId: "coalesce_and_refresh",
    reasonCode: reasonCheck.value.reason_code,
    reason: reasonCheck.value.reason,
    beforeObj: null,
    afterObj: {
      entities_processed: coalesce.entities_processed,
      shards_coalesced: coalesce.shards_coalesced,
      leaderboard_rows_written: rollups.leaderboard.rollup_rows_written,
      rig_rows_written: rollups.rigs.rollup_rows_written,
    },
    nowMs: ts,
  }).run();

  await purgeHubEdgeCache(env as Env);

  return {
    ok: true,
    coalesce,
    rollups,
    cooldown_ms: MAINTENANCE_COOLDOWN_MS,
    next_allowed_at: ts + MAINTENANCE_COOLDOWN_MS,
  };
}

export async function listAdminBatchHeats(
  env: Pick<Env, "DB">,
  filters: { swarmId?: string | null; slug?: string | null; limit?: number } = {},
): Promise<{
  ok: true;
  heats: Array<{
    heat_id: string;
    swarm_id: string;
    swarm_slug: string | null;
    swarm_title: string | null;
    epoch_pack_id: string;
    merkle_root: string;
    manifest_sha256: string;
    entry_count: number;
    runner_environment: string;
    run_id: number;
    run_attempt: number;
    r2_manifest_key: string;
    attested_at: number;
    linked_submission_count: number;
  }>;
}> {
  const swarmId = filters.swarmId?.trim() || null;
  const slug = filters.slug?.trim() || null;
  const boundedLimit = Math.min(200, Math.max(1, Math.trunc(filters.limit ?? 50)));

  const res = await env.DB.prepare(
    `SELECT bh.heat_id, bh.swarm_id, s.slug AS swarm_slug, s.title AS swarm_title,
            bh.epoch_pack_id, bh.merkle_root, bh.manifest_sha256, bh.entry_count,
            bh.runner_environment, bh.run_id, bh.run_attempt, bh.r2_manifest_key,
            bh.attested_at,
            (SELECT COUNT(*) FROM submissions sub WHERE sub.batch_heat_id = bh.heat_id) AS linked_submission_count
     FROM batch_heats bh
     LEFT JOIN swarms s ON s.id = bh.swarm_id
     WHERE (? IS NULL OR bh.swarm_id = ?)
       AND (? IS NULL OR s.slug = ? COLLATE NOCASE)
     ORDER BY bh.attested_at DESC, bh.heat_id ASC
     LIMIT ?`,
  )
    .bind(swarmId, swarmId, slug, slug, boundedLimit)
    .all<{
      heat_id: string;
      swarm_id: string;
      swarm_slug: string | null;
      swarm_title: string | null;
      epoch_pack_id: string;
      merkle_root: string;
      manifest_sha256: string;
      entry_count: number;
      runner_environment: string;
      run_id: number;
      run_attempt: number;
      r2_manifest_key: string;
      attested_at: number;
      linked_submission_count: number;
    }>();

  return { ok: true, heats: res.results ?? [] };
}

export async function getAdminBatchHeatDetail(
  env: Pick<Env, "DB" | "ARTIFACTS">,
  heatId: string,
): Promise<
  | {
      ok: true;
      heat: Record<string, unknown>;
      submissions: Array<Record<string, unknown>>;
      r2_manifest: {
        key: string;
        exists: boolean;
        size: number | null;
        etag: string | null;
        uploaded: string | null;
        content_type: string | null;
      };
    }
  | AdminMutationError
> {
  const heat = await env.DB.prepare(
    `SELECT bh.heat_id, bh.swarm_id, s.slug AS swarm_slug, s.title AS swarm_title,
            bh.epoch_pack_id, bh.merkle_root, bh.manifest_sha256, bh.entry_count,
            bh.runner_environment, bh.run_id, bh.run_attempt, bh.r2_manifest_key,
            bh.attested_at
     FROM batch_heats bh
     LEFT JOIN swarms s ON s.id = bh.swarm_id
     WHERE bh.heat_id = ?`,
  )
    .bind(heatId)
    .first<Record<string, unknown> & { r2_manifest_key: string }>();

  if (!heat) {
    return { ok: false, status: 404, error: "batch_heat_not_found" };
  }

  const subsRes = await env.DB.prepare(
    `SELECT sub.id, sub.user_id, u.handle, sub.pr_number, sub.commit_sha,
            sub.eval_trust, sub.verdict, sub.passed, sub.primary_metric_value,
            sub.weight_class, sub.status, sub.attested_at, sub.verified_at
     FROM submissions sub
     LEFT JOIN users u ON u.id = sub.user_id
     WHERE sub.batch_heat_id = ?
     ORDER BY sub.pr_number ASC, sub.id ASC
     LIMIT 200`,
  )
    .bind(heatId)
    .all<Record<string, unknown>>();

  let r2Manifest: {
    key: string;
    exists: boolean;
    size: number | null;
    etag: string | null;
    uploaded: string | null;
    content_type: string | null;
  } = {
    key: heat.r2_manifest_key,
    exists: false,
    size: null,
    etag: null,
    uploaded: null,
    content_type: null,
  };

  if (env.ARTIFACTS && typeof env.ARTIFACTS.head === "function") {
    try {
      const obj = await env.ARTIFACTS.head(heat.r2_manifest_key);
      if (obj) {
        r2Manifest = {
          key: heat.r2_manifest_key,
          exists: true,
          size: obj.size,
          etag: obj.httpEtag ?? obj.etag ?? null,
          uploaded: obj.uploaded ? obj.uploaded.toISOString() : null,
          content_type: obj.httpMetadata?.contentType ?? null,
        };
      }
    } catch {
      r2Manifest.exists = false;
    }
  }

  return {
    ok: true,
    heat,
    submissions: subsRes.results ?? [],
    r2_manifest: r2Manifest,
  };
}

export async function listAdminAuditLog(
  env: Pick<Env, "DB">,
  filters: {
    since?: string | null;
    limit?: number;
    action?: string | null;
    targetType?: string | null;
    targetId?: string | null;
    actorUserId?: string | null;
  } = {},
): Promise<
  | {
      ok: true;
      entries: Array<{
        id: string;
        actor_user_id: string | null;
        actor_handle: string | null;
        actor_role: string;
        action: string;
        target_type: string;
        target_id: string;
        reason_code: string;
        reason: string;
        before_json: string | null;
        after_json: string | null;
        evidence_r2_key: string | null;
        created_at: number;
      }>;
      next_cursor: string | null;
      has_more: boolean;
    }
  | AdminMutationError
> {
  const decoded = decodeEscalationCursor(filters.since);
  if (!decoded.ok) {
    return { ok: false, status: 400, error: "invalid_cursor" };
  }
  const boundedLimit = Math.min(200, Math.max(1, Math.trunc(filters.limit ?? 50)));
  const action = filters.action?.trim() || null;
  const targetType = filters.targetType?.trim() || null;
  const targetId = filters.targetId?.trim() || null;
  const actorUserId = filters.actorUserId?.trim() || null;
  const cur = decoded.cursor;

  const res = await env.DB.prepare(
    `SELECT a.id, a.actor_user_id, u.handle AS actor_handle, a.actor_role,
            a.action, a.target_type, a.target_id, a.reason_code, a.reason,
            a.before_json, a.after_json, a.evidence_r2_key, a.created_at
     FROM admin_audit_log a
     LEFT JOIN users u ON u.id = a.actor_user_id
     WHERE (? IS NULL OR a.action = ?)
       AND (? IS NULL OR a.target_type = ?)
       AND (? IS NULL OR a.target_id = ?)
       AND (? IS NULL OR a.actor_user_id = ?)
       AND (? IS NULL OR a.created_at < ? OR (a.created_at = ? AND a.id < ?))
     ORDER BY a.created_at DESC, a.id DESC
     LIMIT ?`,
  )
    .bind(
      action,
      action,
      targetType,
      targetType,
      targetId,
      targetId,
      actorUserId,
      actorUserId,
      cur ? cur.t : null,
      cur ? cur.t : 0,
      cur ? cur.t : 0,
      cur ? cur.id : "",
      boundedLimit + 1,
    )
    .all<{
      id: string;
      actor_user_id: string | null;
      actor_handle: string | null;
      actor_role: string;
      action: string;
      target_type: string;
      target_id: string;
      reason_code: string;
      reason: string;
      before_json: string | null;
      after_json: string | null;
      evidence_r2_key: string | null;
      created_at: number;
    }>();

  const rows = res.results ?? [];
  const hasMore = rows.length > boundedLimit;
  const page = hasMore ? rows.slice(0, boundedLimit) : rows;
  const last = page[page.length - 1];
  const nextCursor = hasMore && last ? encodeEscalationCursor(last.created_at, last.id) : null;

  return {
    ok: true,
    entries: page,
    next_cursor: nextCursor,
    has_more: hasMore,
  };
}

export async function listAdminStewards(env: Pick<Env, "DB">): Promise<{
  ok: true;
  stewards: Array<{
    user_id: string;
    github_id: number;
    handle: string;
    display_name: string | null;
    account_state: string;
    eligibility_tier: string;
    scopes: string[];
    grants: Array<{
      scope: string;
      granted_by: string | null;
      created_at: number;
    }>;
  }>;
}> {
  const res = await env.DB.prepare(
    `SELECT sr.user_id, sr.scope, sr.granted_by, sr.created_at,
            u.github_id, u.handle, u.display_name, u.account_state, u.eligibility_tier
     FROM steward_roles sr
     INNER JOIN users u ON u.id = sr.user_id
     ORDER BY u.handle ASC, sr.scope ASC
     LIMIT 500`,
  ).all<{
    user_id: string;
    scope: string;
    granted_by: string | null;
    created_at: number;
    github_id: number;
    handle: string;
    display_name: string | null;
    account_state: string;
    eligibility_tier: string;
  }>();

  const byUser = new Map<
    string,
    {
      user_id: string;
      github_id: number;
      handle: string;
      display_name: string | null;
      account_state: string;
      eligibility_tier: string;
      scopes: string[];
      grants: Array<{ scope: string; granted_by: string | null; created_at: number }>;
    }
  >();

  for (const r of res.results ?? []) {
    let entry = byUser.get(r.user_id);
    if (!entry) {
      entry = {
        user_id: r.user_id,
        github_id: r.github_id,
        handle: r.handle,
        display_name: r.display_name,
        account_state: r.account_state,
        eligibility_tier: r.eligibility_tier,
        scopes: [],
        grants: [],
      };
      byUser.set(r.user_id, entry);
    }
    entry.scopes.push(r.scope);
    entry.grants.push({
      scope: r.scope,
      granted_by: r.granted_by,
      created_at: r.created_at,
    });
  }

  return { ok: true, stewards: [...byUser.values()] };
}

export async function recordOgRerenderAudit(
  env: Pick<Env, "DB">,
  principal: AdminPrincipal,
  reason: AuditReason,
  ids: readonly string[],
  nowMs: number = Date.now(),
): Promise<void> {
  await buildAdminAuditStatement(env.DB, {
    principal,
    action: "og_rerender",
    targetType: "notable_results",
    targetId: "batch",
    reasonCode: reason.reason_code,
    reason: reason.reason,
    beforeObj: null,
    afterObj: { enqueued: ids.length, sample_ids: ids.slice(0, 10) },
    nowMs,
  }).run();
}
