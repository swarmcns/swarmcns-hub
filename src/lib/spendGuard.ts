// SPDX-License-Identifier: Apache-2.0
/**
 * Per-Swarm & Global Volume / Cloudflare Spend Circuit-Breaker Guardrails,
 * plus Progressive Monthly Budget Ceiling (`S5-08`).
 *
 * Tunable via `system_flags` (zero schema migration required):
 *   Daily 24h volume caps (Wave 4a):
 *   - `max_daily_attestations_global` (default 10000, integer 1..10_000_000)
 *   - `max_daily_attestations_per_swarm` (default 2000, integer 1..1_000_000)
 *   - `max_daily_og_renders_global` (default 1000, integer 1..1_000_000)
 *   - `auto_trip_read_only_on_volume_spike` (boolean, default true)
 *
 *   Monthly rolling 30d budget ladder (S5-08):
 *   - `monthly_budget_ceiling_usd` (default 200, integer 10..100_000)
 *   - `budget_alert_tier1_usd` (default 50, integer 1..100_000)
 *   - `budget_alert_tier2_usd` (default 100, integer 1..100_000)
 *   - `budget_alert_tier3_usd` (default 150, integer 1..100_000)
 *   - `budget_alert_tier4_usd` (default 200, integer 1..100_000)
 *   - `budget_soft_throttle_outlier_share_pct` (default 25, integer 5..100)
 *   - `budget_soft_throttle_daily_cap` (default 250, integer 10..100_000)
 *   - `budget_alert_email_enabled` (boolean, default false)
 *   - `budget_auto_read_only_at_ceiling` (boolean, default false)
 *
 * Invariants:
 *   - Strictly parameterized D1 queries only.
 *   - Monotonic tiers: tier1 <= tier2 <= tier3 <= tier4 <= monthly_budget_ceiling_usd.
 *   - Read-only snapshot functions NEVER mutate D1 or dispatch webhooks.
 *   - Outbound budget alert webhooks go exclusively through SSRF-pinned
 *     `sendBudgetAlertWebhook()` in `src/lib/hubFetch.ts`.
 */

import {
  clearRuntimeStatusCache,
  loadSystemFlags,
  registerRuntimeStatusCacheClearListener,
} from "../db/client";
import type { Env, SpendGuardFlagKey } from "../types";
import { sendBudgetAlertWebhook } from "./hubFetch";

export const SPEND_GUARD_DAY_MS = 24 * 60 * 60 * 1000;
export const SPEND_GUARD_MONTH_MS = 30 * SPEND_GUARD_DAY_MS;
export const MONTHLY_BUDGET_CACHE_TTL_MS = 30_000;
export const BUDGET_SOFT_THROTTLE_RETRY_AFTER_SECONDS = 300;
export const BUDGET_CEILING_RETRY_AFTER_SECONDS = 3600;
export const BUDGET_ALERT_CLAIM_PREFIX = "budget_alert_claim:";

export type BudgetAlertTier = "none" | "tier_50" | "tier_100" | "tier_150" | "tier_200";
export type BudgetAlertSeverity = "ok" | "urgent" | "critical";

export type BudgetNumericFlagKey = Exclude<
  SpendGuardFlagKey,
  | "auto_trip_read_only_on_volume_spike"
  | "budget_alert_email_enabled"
  | "budget_auto_read_only_at_ceiling"
>;

export type BudgetBooleanFlagKey =
  | "auto_trip_read_only_on_volume_spike"
  | "budget_alert_email_enabled"
  | "budget_auto_read_only_at_ceiling";

export const SPEND_GUARD_DEFAULTS = Object.freeze({
  max_daily_attestations_global: 10_000,
  max_daily_attestations_per_swarm: 2_000,
  max_daily_og_renders_global: 1_000,
  auto_trip_read_only_on_volume_spike: true,
  monthly_budget_ceiling_usd: 200,
  budget_alert_tier1_usd: 50,
  budget_alert_tier2_usd: 100,
  budget_alert_tier3_usd: 150,
  budget_alert_tier4_usd: 200,
  budget_soft_throttle_outlier_share_pct: 25,
  budget_soft_throttle_daily_cap: 250,
  budget_soft_throttle_retry_after_s: BUDGET_SOFT_THROTTLE_RETRY_AFTER_SECONDS,
  budget_ceiling_retry_after_s: BUDGET_CEILING_RETRY_AFTER_SECONDS,
  budget_alert_email_enabled: false,
  budget_auto_read_only_at_ceiling: false,
});

export const SPEND_GUARD_NUMERIC_BOUNDS: Readonly<
  Record<BudgetNumericFlagKey, { min: number; max: number; defaultValue: number }>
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
  monthly_budget_ceiling_usd: {
    min: 10,
    max: 100_000,
    defaultValue: SPEND_GUARD_DEFAULTS.monthly_budget_ceiling_usd,
  },
  budget_alert_tier1_usd: {
    min: 1,
    max: 100_000,
    defaultValue: SPEND_GUARD_DEFAULTS.budget_alert_tier1_usd,
  },
  budget_alert_tier2_usd: {
    min: 1,
    max: 100_000,
    defaultValue: SPEND_GUARD_DEFAULTS.budget_alert_tier2_usd,
  },
  budget_alert_tier3_usd: {
    min: 1,
    max: 100_000,
    defaultValue: SPEND_GUARD_DEFAULTS.budget_alert_tier3_usd,
  },
  budget_alert_tier4_usd: {
    min: 1,
    max: 100_000,
    defaultValue: SPEND_GUARD_DEFAULTS.budget_alert_tier4_usd,
  },
  budget_soft_throttle_outlier_share_pct: {
    min: 5,
    max: 100,
    defaultValue: SPEND_GUARD_DEFAULTS.budget_soft_throttle_outlier_share_pct,
  },
  budget_soft_throttle_daily_cap: {
    min: 10,
    max: 100_000,
    defaultValue: SPEND_GUARD_DEFAULTS.budget_soft_throttle_daily_cap,
  },
  budget_soft_throttle_retry_after_s: {
    min: 10,
    max: 86_400,
    defaultValue: SPEND_GUARD_DEFAULTS.budget_soft_throttle_retry_after_s,
  },
  budget_ceiling_retry_after_s: {
    min: 60,
    max: 86_400,
    defaultValue: SPEND_GUARD_DEFAULTS.budget_ceiling_retry_after_s,
  },
});

export const SPEND_GUARD_FLAG_KEYS: readonly SpendGuardFlagKey[] = Object.freeze([
  "max_daily_attestations_global",
  "max_daily_attestations_per_swarm",
  "max_daily_og_renders_global",
  "auto_trip_read_only_on_volume_spike",
  "monthly_budget_ceiling_usd",
  "budget_alert_tier1_usd",
  "budget_alert_tier2_usd",
  "budget_alert_tier3_usd",
  "budget_alert_tier4_usd",
  "budget_soft_throttle_outlier_share_pct",
  "budget_soft_throttle_daily_cap",
  "budget_soft_throttle_retry_after_s",
  "budget_ceiling_retry_after_s",
  "budget_alert_email_enabled",
  "budget_auto_read_only_at_ceiling",
]);

/**
 * Published Cloudflare Workers Paid plan baseline unit-rate defaults.
 * Used by `defaultCloudflareCostEstimator` when no custom `CostEstimatorSPI` is injected.
 */
export const CLOUDFLARE_UNIT_RATES_DEFAULT = Object.freeze({
  base_monthly_usd: 5.0,
  d1_rows_read_included: 25_000_000_000,
  d1_rows_read_per_million_usd: 0.001,
  d1_rows_written_included: 50_000_000,
  d1_rows_written_per_million_usd: 1.0,
  r2_class_a_ops_included: 1_000_000,
  r2_class_a_ops_per_million_usd: 4.5,
  r2_class_b_ops_included: 10_000_000,
  r2_class_b_ops_per_million_usd: 0.36,
  r2_storage_gb_included: 10,
  r2_storage_gb_month_usd: 0.015,
  queue_ops_included: 1_000_000,
  queue_ops_per_million_usd: 0.4,
  worker_requests_included: 10_000_000,
  worker_requests_per_million_usd: 0.3,
  og_render_unit_usd: 0.0005,
  // Conservative average resource amplification factors per tracked DB write event.
  d1_reads_per_write: 400,
  d1_writes_per_event: 12,
  r2_class_a_per_submission: 2,
  r2_class_b_per_write: 10,
  r2_kb_per_submission: 128,
  queue_ops_per_write: 6,
  worker_requests_per_write: 25,
});

export interface SpendGuardConfig {
  max_daily_attestations_global: number;
  max_daily_attestations_per_swarm: number;
  max_daily_og_renders_global: number;
  auto_trip_read_only_on_volume_spike: boolean;
  monthly_budget_ceiling_usd: number;
  budget_alert_tier1_usd: number;
  budget_alert_tier2_usd: number;
  budget_alert_tier3_usd: number;
  budget_alert_tier4_usd: number;
  budget_soft_throttle_outlier_share_pct: number;
  budget_soft_throttle_daily_cap: number;
  budget_soft_throttle_retry_after_s: number;
  budget_ceiling_retry_after_s: number;
  budget_alert_email_enabled: boolean;
  budget_auto_read_only_at_ceiling: boolean;
}

export interface MonthlyUsageMetrics {
  window_ms: number;
  window_start_ms?: number;
  submissions_30d: number;
  federated_votes_30d: number;
  batch_heats_30d: number;
  swarm_votes_30d: number;
  pairwise_votes_30d?: number;
  og_renders_30d: number;
  total_writes_30d: number;
  estimated_d1_reads_30d: number;
  estimated_d1_writes_30d: number;
  estimated_r2_class_a_ops_30d: number;
  estimated_r2_class_b_ops_30d: number;
  estimated_r2_storage_gb: number;
  estimated_queue_ops_30d: number;
  estimated_worker_requests_30d: number;
}

export interface MonthlyCostBreakdown {
  base_usd: number;
  d1_usd: number;
  r2_usd: number;
  queues_usd: number;
  workers_usd: number;
  og_renders_usd: number;
  total_usd: number;
}

export interface CostEstimate {
  source: string;
  usage: MonthlyUsageMetrics;
  breakdown: MonthlyCostBreakdown;
  estimated_monthly_usd: number;
}

/**
 * Open SPI seam for rolling monthly Cloudflare cost estimation.
 * Implementations can swap in Cloudflare Billing GraphQL metrics without changing
 * alert or enforcement callers.
 */
export interface CostEstimatorSPI {
  readonly id: string;
  estimate(
    db: D1Database,
    nowMs: number,
    usage: MonthlyUsageMetrics,
  ): Promise<CostEstimate> | CostEstimate;
}

export interface TopSwarm30dEntry {
  swarm_id: string;
  slug: string | null;
  writes_30d: number;
  writes_24h: number;
  share_pct: number;
  estimated_usd: number;
  is_outlier: boolean;
  soft_throttled: boolean;
}

export interface MonthlyBudgetSnapshot {
  billing_window: string;
  billing_window_start_ms: number;
  window_start_ms: number;
  window_ms: number;
  tier_crossed_at_ms: number | null;
  estimated_monthly_usd: number;
  monthly_budget_ceiling_usd: number;
  ceiling_pct: number;
  active_tier: BudgetAlertTier;
  active_threshold_usd: number | null;
  severity: BudgetAlertSeverity;
  hub_ops_inbox: boolean;
  guidance: string | null;
  estimator_source: string;
  usage: MonthlyUsageMetrics;
  breakdown: MonthlyCostBreakdown;
  tier_thresholds_usd: {
    tier_50: number;
    tier_100: number;
    tier_150: number;
    tier_200: number;
  };
  soft_throttle_active: boolean;
  ceiling_shedding_active: boolean;
  webhook_configured: boolean;
  top_swarms_30d: TopSwarm30dEntry[];
}

export interface SpendVolumeCheckResult {
  ok: true;
  global_24h: number;
  swarm_24h: number;
  config: SpendGuardConfig;
  budget?: MonthlyBudgetSnapshot;
}

export interface SpendVolumeCheckBlocked {
  ok: false;
  status: 429;
  error:
    | "global_daily_volume_cap_exceeded"
    | "swarm_daily_volume_cap_exceeded"
    | "budget_soft_throttle_outlier_swarm"
    | "monthly_budget_ceiling_reached";
  tripped_read_only: boolean;
  global_24h: number;
  swarm_24h: number;
  cap: number;
  config: SpendGuardConfig;
  tier?: BudgetAlertTier;
  retry_after_seconds?: number;
  guidance?: string;
  estimated_monthly_usd?: number;
  monthly_budget_ceiling_usd?: number;
}

export interface GlobalWriteBudgetAllowed {
  ok: true;
  budget: MonthlyBudgetSnapshot;
}

export interface GlobalWriteBudgetBlocked {
  ok: false;
  status: 429;
  error: "monthly_budget_ceiling_reached";
  tier: "tier_200";
  tripped_read_only: boolean;
  retry_after_seconds: number;
  guidance: string;
  estimated_monthly_usd: number;
  monthly_budget_ceiling_usd: number;
  budget: MonthlyBudgetSnapshot;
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
  monthly_budget: MonthlyBudgetSnapshot;
}

export interface BudgetAlertDispatchResult {
  attempted: boolean;
  sent: boolean;
  deduplicated: boolean;
  reason?: string;
  status_code?: number;
}

export type SpendGuardEnv = Pick<Env, "DB"> &
  Partial<
    Pick<
      Env,
      | "HUB_ENV"
      | "BUDGET_ALERT_WEBHOOK_URL"
      | "BUDGET_ALERT_WEBHOOK_TOKEN"
      | "BUDGET_ALERT_EMAIL_TO"
      | "BUDGET_ALERT_EMAIL_FROM"
    >
  >;

let testCostEstimatorOverride: CostEstimatorSPI | null = null;
let cachedMonthlyBudget: { expiresAtMs: number; key: string; snapshot: MonthlyBudgetSnapshot } | null = null;

export function clearMonthlyBudgetCache(): void {
  cachedMonthlyBudget = null;
}

registerRuntimeStatusCacheClearListener(clearMonthlyBudgetCache);

/**
 * Install or clear a deterministic `CostEstimatorSPI` override used ONLY when
 * `env.HUB_ENV === "test"`.
 */
export function setTestCostEstimator(estimator: CostEstimatorSPI | null): void {
  testCostEstimatorOverride = estimator;
}

function roundUsd(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 0;
  return Math.round(value * 100) / 100;
}

function roundUsd4(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 0;
  return Math.round(value * 10_000) / 10_000;
}

function billableOver(used: number, included: number): number {
  return Math.max(0, used - included);
}

/**
 * Default Cloudflare Workers Paid estimator derived from rolling 30-day D1 write activity.
 */
export const defaultCloudflareCostEstimator: CostEstimatorSPI = {
  id: "cloudflare-workers-paid-v1",
  estimate(_db: D1Database, _nowMs: number, usage: MonthlyUsageMetrics): CostEstimate {
    const r = CLOUDFLARE_UNIT_RATES_DEFAULT;
    const d1ReadUsd =
      (billableOver(usage.estimated_d1_reads_30d, r.d1_rows_read_included) / 1_000_000) *
      r.d1_rows_read_per_million_usd;
    const d1WriteUsd =
      (billableOver(usage.estimated_d1_writes_30d, r.d1_rows_written_included) / 1_000_000) *
      r.d1_rows_written_per_million_usd;
    const r2ClassAUsd =
      (billableOver(usage.estimated_r2_class_a_ops_30d, r.r2_class_a_ops_included) / 1_000_000) *
      r.r2_class_a_ops_per_million_usd;
    const r2ClassBUsd =
      (billableOver(usage.estimated_r2_class_b_ops_30d, r.r2_class_b_ops_included) / 1_000_000) *
      r.r2_class_b_ops_per_million_usd;
    const r2StorageUsd =
      billableOver(usage.estimated_r2_storage_gb, r.r2_storage_gb_included) *
      r.r2_storage_gb_month_usd;
    const queuesUsd =
      (billableOver(usage.estimated_queue_ops_30d, r.queue_ops_included) / 1_000_000) *
      r.queue_ops_per_million_usd;
    const workersUsd =
      (billableOver(usage.estimated_worker_requests_30d, r.worker_requests_included) / 1_000_000) *
      r.worker_requests_per_million_usd;
    const ogRendersUsd = Math.max(0, usage.og_renders_30d) * r.og_render_unit_usd;

    const breakdown: MonthlyCostBreakdown = {
      base_usd: roundUsd4(r.base_monthly_usd),
      d1_usd: roundUsd4(d1ReadUsd + d1WriteUsd),
      r2_usd: roundUsd4(r2ClassAUsd + r2ClassBUsd + r2StorageUsd),
      queues_usd: roundUsd4(queuesUsd),
      workers_usd: roundUsd4(workersUsd),
      og_renders_usd: roundUsd4(ogRendersUsd),
      total_usd: roundUsd(
        r.base_monthly_usd +
          d1ReadUsd +
          d1WriteUsd +
          r2ClassAUsd +
          r2ClassBUsd +
          r2StorageUsd +
          queuesUsd +
          workersUsd +
          ogRendersUsd,
      ),
    };

    return {
      source: "cloudflare-workers-paid-v1",
      usage,
      breakdown,
      estimated_monthly_usd: breakdown.total_usd,
    };
  },
};

function resolveCostEstimator(
  env: SpendGuardEnv,
  explicit?: CostEstimatorSPI,
): CostEstimatorSPI {
  if (explicit) return explicit;
  if (env.HUB_ENV === "test" && testCostEstimatorOverride !== null) {
    return testCostEstimatorOverride;
  }
  return defaultCloudflareCostEstimator;
}

/**
 * Validate strict monotonic order across budget alert tiers and monthly ceiling.
 */
export function validateBudgetTierMonotonic(
  config: Pick<
    SpendGuardConfig,
    | "monthly_budget_ceiling_usd"
    | "budget_alert_tier1_usd"
    | "budget_alert_tier2_usd"
    | "budget_alert_tier3_usd"
    | "budget_alert_tier4_usd"
  >,
): boolean {
  return (
    config.budget_alert_tier1_usd <= config.budget_alert_tier2_usd &&
    config.budget_alert_tier2_usd <= config.budget_alert_tier3_usd &&
    config.budget_alert_tier3_usd <= config.budget_alert_tier4_usd &&
    config.budget_alert_tier4_usd <= config.monthly_budget_ceiling_usd
  );
}

/**
 * Normalize budget alert tiers on read so manually edited DB rows never violate monotonicity.
 */
function normalizeBudgetTiers(cfg: SpendGuardConfig): SpendGuardConfig {
  const ceiling = Math.max(10, Math.trunc(cfg.monthly_budget_ceiling_usd));
  const tier4 = Math.min(ceiling, Math.max(1, Math.trunc(cfg.budget_alert_tier4_usd)));
  const tier3 = Math.min(tier4, Math.max(1, Math.trunc(cfg.budget_alert_tier3_usd)));
  const tier2 = Math.min(tier3, Math.max(1, Math.trunc(cfg.budget_alert_tier2_usd)));
  const tier1 = Math.min(tier2, Math.max(1, Math.trunc(cfg.budget_alert_tier1_usd)));
  return {
    ...cfg,
    monthly_budget_ceiling_usd: ceiling,
    budget_alert_tier1_usd: tier1,
    budget_alert_tier2_usd: tier2,
    budget_alert_tier3_usd: tier3,
    budget_alert_tier4_usd: tier4,
  };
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
         'auto_trip_read_only_on_volume_spike',
         'monthly_budget_ceiling_usd',
         'budget_alert_tier1_usd',
         'budget_alert_tier2_usd',
         'budget_alert_tier3_usd',
         'budget_alert_tier4_usd',
         'budget_soft_throttle_outlier_share_pct',
         'budget_soft_throttle_daily_cap',
         'budget_soft_throttle_retry_after_s',
         'budget_ceiling_retry_after_s',
         'budget_alert_email_enabled',
         'budget_auto_read_only_at_ceiling'
       )`,
    )
    .all<{ key: string; value_json: string }>();

  for (const row of res.results ?? []) {
    try {
      const parsed: unknown = JSON.parse(row.value_json);
      if (
        row.key === "auto_trip_read_only_on_volume_spike" ||
        row.key === "budget_alert_email_enabled" ||
        row.key === "budget_auto_read_only_at_ceiling"
      ) {
        if (typeof parsed === "boolean") {
          cfg[row.key] = parsed;
        }
      } else if (row.key in SPEND_GUARD_NUMERIC_BOUNDS) {
        const numKey = row.key as BudgetNumericFlagKey;
        const bounds = SPEND_GUARD_NUMERIC_BOUNDS[numKey];
        if (
          typeof parsed === "number" &&
          Number.isFinite(parsed) &&
          Number.isInteger(parsed) &&
          parsed >= bounds.min &&
          parsed <= bounds.max
        ) {
          cfg[numKey] = parsed;
        }
      }
    } catch {
      // Ignore malformed flag value and keep safe default.
    }
  }
  return normalizeBudgetTiers(cfg);
}

function getBillingWindowInfo(nowMs: number): { key: string; startMs: number } {
  const d = new Date(nowMs);
  const year = d.getUTCFullYear();
  const monthIdx = d.getUTCMonth();
  const key = `${year}-${String(monthIdx + 1).padStart(2, "0")}`;
  const startMs = Date.UTC(year, monthIdx, 1, 0, 0, 0, 0);
  return { key, startMs };
}

function classifyBudgetTier(
  estimatedUsd: number,
  cfg: SpendGuardConfig,
): {
  tier: BudgetAlertTier;
  thresholdUsd: number | null;
  severity: BudgetAlertSeverity;
  guidance: string | null;
} {
  if (estimatedUsd >= cfg.budget_alert_tier4_usd || estimatedUsd >= cfg.monthly_budget_ceiling_usd) {
    return {
      tier: "tier_200",
      thresholdUsd: cfg.budget_alert_tier4_usd,
      severity: "critical",
      guidance:
        "Monthly public Hub budget ceiling reached. All read endpoints remain 100% live; excess writes are gracefully paused until the next billing window. Self-host SwarmCNS Hub or upgrade to a dedicated tier for higher write throughput.",
    };
  }
  if (estimatedUsd >= cfg.budget_alert_tier3_usd) {
    return {
      tier: "tier_150",
      thresholdUsd: cfg.budget_alert_tier3_usd,
      severity: "critical",
      guidance:
        "Approaching monthly Hub budget ceiling. Polite per-swarm soft throttling is active for outlier high-volume swarms while normal active swarms continue uninterrupted. Review top swarms or raise the ceiling in /admin Flags.",
    };
  }
  if (estimatedUsd >= cfg.budget_alert_tier2_usd) {
    return {
      tier: "tier_100",
      thresholdUsd: cfg.budget_alert_tier2_usd,
      severity: "urgent",
      guidance:
        "Strong adoption growth signal: rolling 30d estimated spend crossed alert tier 2. Zero user disruption; verify Cloudflare plan headroom and review top swarms in /admin Pulse.",
    };
  }
  if (estimatedUsd >= cfg.budget_alert_tier1_usd) {
    return {
      tier: "tier_50",
      thresholdUsd: cfg.budget_alert_tier1_usd,
      severity: "urgent",
      guidance:
        "Growth opportunity alert: rolling 30d estimated spend crossed alert tier 1. Zero user disruption; monitor D1/R2/Queue trends and confirm Cloudflare plan limits.",
    };
  }
  return {
    tier: "none",
    thresholdUsd: null,
    severity: "ok",
    guidance: null,
  };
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

async function countOgRendersInWindow(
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

async function collectMonthlyUsageMetrics(
  db: D1Database,
  nowMs: number,
  windowStartMs: number,
): Promise<MonthlyUsageMetrics> {
  const sinceMs = Math.trunc(windowStartMs);
  const effectiveWindowMs = Math.max(0, Math.trunc(nowMs) - sinceMs);
  const [subRow, fedRow, heatRow, svRow, pwRow, ogRenders] = await Promise.all([
    db
      .prepare("SELECT COUNT(*) AS cnt FROM submissions WHERE attested_at >= ?")
      .bind(sinceMs)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM federated_quorum_votes WHERE created_at >= ?")
      .bind(sinceMs)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM batch_heats WHERE attested_at >= ?")
      .bind(sinceMs)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM swarm_votes WHERE created_at >= ?")
      .bind(sinceMs)
      .first<{ cnt: number }>(),
    db
      .prepare("SELECT COUNT(*) AS cnt FROM pairwise_votes WHERE created_at >= ?")
      .bind(sinceMs)
      .first<{ cnt: number }>(),
    countOgRendersInWindow(db, sinceMs),
  ]);

  const submissions30d = subRow?.cnt ?? 0;
  const federatedVotes30d = fedRow?.cnt ?? 0;
  const batchHeats30d = heatRow?.cnt ?? 0;
  const swarmVotes30d = svRow?.cnt ?? 0;
  const pairwiseVotes30d = pwRow?.cnt ?? 0;
  const totalWrites30d =
    submissions30d + federatedVotes30d + batchHeats30d + swarmVotes30d + pairwiseVotes30d;
  const r = CLOUDFLARE_UNIT_RATES_DEFAULT;

  return {
    window_ms: effectiveWindowMs,
    window_start_ms: sinceMs,
    submissions_30d: submissions30d,
    federated_votes_30d: federatedVotes30d,
    batch_heats_30d: batchHeats30d,
    swarm_votes_30d: swarmVotes30d,
    pairwise_votes_30d: pairwiseVotes30d,
    og_renders_30d: ogRenders,
    total_writes_30d: totalWrites30d,
    estimated_d1_reads_30d: totalWrites30d * r.d1_reads_per_write,
    estimated_d1_writes_30d: totalWrites30d * r.d1_writes_per_event,
    estimated_r2_class_a_ops_30d:
      (submissions30d + batchHeats30d) * r.r2_class_a_per_submission + ogRenders,
    estimated_r2_class_b_ops_30d: totalWrites30d * r.r2_class_b_per_write,
    estimated_r2_storage_gb:
      Math.round((((submissions30d + batchHeats30d) * r.r2_kb_per_submission) / (1024 * 1024)) * 10_000) /
      10_000,
    estimated_queue_ops_30d: totalWrites30d * r.queue_ops_per_write + ogRenders * 2,
    estimated_worker_requests_30d: totalWrites30d * r.worker_requests_per_write,
  };
}

async function queryTopSwarms30d(
  db: D1Database,
  nowMs: number,
  windowStartMs: number,
  config: SpendGuardConfig,
  totalWrites30d: number,
  estimatedMonthlyUsd: number,
  activeTier: BudgetAlertTier,
  limit: number = 10,
): Promise<TopSwarm30dEntry[]> {
  const sinceWindow = Math.trunc(windowStartMs);
  const since24h = Math.trunc(nowMs) - SPEND_GUARD_DAY_MS;
  const boundedLimit = Math.min(50, Math.max(1, Math.trunc(limit)));

  const res = await db
    .prepare(
      `SELECT m.swarm_id,
              sw.slug,
              SUM(m.w30) AS writes_30d,
              SUM(m.w24) AS writes_24h
       FROM (
         SELECT swarm_id,
                COUNT(*) AS w30,
                SUM(CASE WHEN attested_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM submissions
         WHERE attested_at >= ?
         GROUP BY swarm_id
         UNION ALL
         SELECT swarm_id,
                COUNT(*) AS w30,
                SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM federated_quorum_votes
         WHERE created_at >= ?
         GROUP BY swarm_id
         UNION ALL
         SELECT swarm_id,
                COUNT(*) AS w30,
                SUM(CASE WHEN attested_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM batch_heats
         WHERE attested_at >= ?
         GROUP BY swarm_id
         UNION ALL
         SELECT swarm_id,
                COUNT(*) AS w30,
                SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM swarm_votes
         WHERE created_at >= ?
         GROUP BY swarm_id
         UNION ALL
         SELECT swarm_id,
                COUNT(*) AS w30,
                SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM pairwise_votes
         WHERE created_at >= ?
         GROUP BY swarm_id
       ) m
       LEFT JOIN swarms sw ON sw.id = m.swarm_id
       GROUP BY m.swarm_id
       ORDER BY writes_30d DESC, m.swarm_id ASC
       LIMIT ?`,
    )
    .bind(
      since24h,
      sinceWindow,
      since24h,
      sinceWindow,
      since24h,
      sinceWindow,
      since24h,
      sinceWindow,
      since24h,
      sinceWindow,
      boundedLimit,
    )
    .all<{
      swarm_id: string;
      slug: string | null;
      writes_30d: number;
      writes_24h: number;
    }>();

  const denom = Math.max(
    totalWrites30d,
    (res.results ?? []).reduce((acc, r) => acc + (Number(r.writes_30d) || 0), 0),
  );

  return (res.results ?? []).map((r) => {
    const writes30d = Number(r.writes_30d) || 0;
    const writes24h = Number(r.writes_24h) || 0;
    const sharePct = denom > 0 ? Math.round((writes30d / denom) * 1000) / 10 : 0;
    const estUsd = denom > 0 ? roundUsd((writes30d / denom) * estimatedMonthlyUsd) : 0;
    const isOutlier =
      sharePct >= config.budget_soft_throttle_outlier_share_pct ||
      writes24h >= config.budget_soft_throttle_daily_cap;
    return {
      swarm_id: r.swarm_id,
      slug: r.slug,
      writes_30d: writes30d,
      writes_24h: writes24h,
      share_pct: sharePct,
      estimated_usd: estUsd,
      is_outlier: isOutlier,
      soft_throttled: activeTier === "tier_150" && isOutlier,
    };
  });
}

async function evaluateSwarmOutlierStatus(
  db: D1Database,
  swarmId: string,
  nowMs: number,
  windowStartMs: number,
  config: SpendGuardConfig,
  totalWrites30d: number,
  existingTop: readonly TopSwarm30dEntry[],
): Promise<{ is_outlier: boolean; writes_30d: number; writes_24h: number; share_pct: number }> {
  const cached = existingTop.find((s) => s.swarm_id === swarmId);
  if (cached) {
    return {
      is_outlier: cached.is_outlier,
      writes_30d: cached.writes_30d,
      writes_24h: cached.writes_24h,
      share_pct: cached.share_pct,
    };
  }
  const sinceWindow = Math.trunc(windowStartMs);
  const since24h = Math.trunc(nowMs) - SPEND_GUARD_DAY_MS;
  const [subRow, fedRow, heatRow, svRow, pwRow] = await Promise.all([
    db
      .prepare(
        `SELECT COUNT(*) AS w30,
                SUM(CASE WHEN attested_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM submissions WHERE swarm_id = ? AND attested_at >= ?`,
      )
      .bind(since24h, swarmId, sinceWindow)
      .first<{ w30: number; w24: number | null }>(),
    db
      .prepare(
        `SELECT COUNT(*) AS w30,
                SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM federated_quorum_votes WHERE swarm_id = ? AND created_at >= ?`,
      )
      .bind(since24h, swarmId, sinceWindow)
      .first<{ w30: number; w24: number | null }>(),
    db
      .prepare(
        `SELECT COUNT(*) AS w30,
                SUM(CASE WHEN attested_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM batch_heats WHERE swarm_id = ? AND attested_at >= ?`,
      )
      .bind(since24h, swarmId, sinceWindow)
      .first<{ w30: number; w24: number | null }>(),
    db
      .prepare(
        `SELECT COUNT(*) AS w30,
                SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM swarm_votes WHERE swarm_id = ? AND created_at >= ?`,
      )
      .bind(since24h, swarmId, sinceWindow)
      .first<{ w30: number; w24: number | null }>(),
    db
      .prepare(
        `SELECT COUNT(*) AS w30,
                SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS w24
         FROM pairwise_votes WHERE swarm_id = ? AND created_at >= ?`,
      )
      .bind(since24h, swarmId, sinceWindow)
      .first<{ w30: number; w24: number | null }>(),
  ]);
  const writes30d =
    (subRow?.w30 ?? 0) +
    (fedRow?.w30 ?? 0) +
    (heatRow?.w30 ?? 0) +
    (svRow?.w30 ?? 0) +
    (pwRow?.w30 ?? 0);
  const writes24h =
    (subRow?.w24 ?? 0) +
    (fedRow?.w24 ?? 0) +
    (heatRow?.w24 ?? 0) +
    (svRow?.w24 ?? 0) +
    (pwRow?.w24 ?? 0);
  const denom = Math.max(totalWrites30d, writes30d);
  const sharePct = denom > 0 ? Math.round((writes30d / denom) * 1000) / 10 : 0;
  const isOutlier =
    sharePct >= config.budget_soft_throttle_outlier_share_pct ||
    writes24h >= config.budget_soft_throttle_daily_cap;
  return { is_outlier: isOutlier, writes_30d: writes30d, writes_24h: writes24h, share_pct: sharePct };
}

async function resolveTierCrossedAtMs(
  db: D1Database,
  billingWindow: string,
  windowStartMs: number,
  activeTier: BudgetAlertTier,
  nowMs: number,
): Promise<number | null> {
  if (activeTier === "none") return null;
  const targetId = `${billingWindow}:${activeTier}`;
  const auditRow = await db
    .prepare(
      `SELECT MIN(created_at) AS ts
       FROM admin_audit_log
       WHERE target_type = 'budget_guard'
         AND target_id = ?
         AND action IN ('budget_alert_webhook_sent', 'budget_alert_crossed')`,
    )
    .bind(targetId)
    .first<{ ts: number | null }>();
  if (typeof auditRow?.ts === "number" && Number.isFinite(auditRow.ts)) {
    return auditRow.ts;
  }

  const [subMax, fedMax, heatMax, svMax, pwMax] = await Promise.all([
    db
      .prepare("SELECT MAX(attested_at) AS ts FROM submissions WHERE attested_at >= ?")
      .bind(windowStartMs)
      .first<{ ts: number | null }>(),
    db
      .prepare("SELECT MAX(created_at) AS ts FROM federated_quorum_votes WHERE created_at >= ?")
      .bind(windowStartMs)
      .first<{ ts: number | null }>(),
    db
      .prepare("SELECT MAX(attested_at) AS ts FROM batch_heats WHERE attested_at >= ?")
      .bind(windowStartMs)
      .first<{ ts: number | null }>(),
    db
      .prepare("SELECT MAX(created_at) AS ts FROM swarm_votes WHERE created_at >= ?")
      .bind(windowStartMs)
      .first<{ ts: number | null }>(),
    db
      .prepare("SELECT MAX(created_at) AS ts FROM pairwise_votes WHERE created_at >= ?")
      .bind(windowStartMs)
      .first<{ ts: number | null }>(),
  ]);
  const candidates = [subMax?.ts, fedMax?.ts, heatMax?.ts, svMax?.ts, pwMax?.ts].filter(
    (v): v is number => typeof v === "number" && Number.isFinite(v),
  );
  if (candidates.length > 0) {
    return Math.max(...candidates);
  }
  return Math.trunc(nowMs);
}

/**
 * Pure read-only UTC month-to-date Cloudflare budget snapshot (with 30s isolate
 * cache outside `HUB_ENV === "test"` to prevent write-path D1 scan amplification).
 * Safe to invoke from `GET /api/v1/admin/escalations`, `GET /api/v1/admin/pulse`,
 * and `GET /api/v1/admin/maintenance/state`.
 */
export async function getMonthlyBudgetSnapshot(
  env: SpendGuardEnv,
  nowMs: number = Date.now(),
  options?: { config?: SpendGuardConfig; costEstimator?: CostEstimatorSPI },
): Promise<MonthlyBudgetSnapshot> {
  const ts = Math.trunc(nowMs);
  const windowInfo = getBillingWindowInfo(ts);
  const useCache = env.HUB_ENV !== "test" && !options?.costEstimator;
  const cacheKey = `${windowInfo.key}:${Boolean(env.BUDGET_ALERT_WEBHOOK_URL?.trim())}`;
  if (useCache && cachedMonthlyBudget && cachedMonthlyBudget.key === cacheKey && ts < cachedMonthlyBudget.expiresAtMs) {
    return cachedMonthlyBudget.snapshot;
  }

  const config = options?.config ?? (await loadSpendGuardConfig(env.DB));
  const usage = await collectMonthlyUsageMetrics(env.DB, ts, windowInfo.startMs);
  const estimator = resolveCostEstimator(env, options?.costEstimator);
  const estimate = await estimator.estimate(env.DB, ts, usage);
  const estimatedUsd = roundUsd(estimate.estimated_monthly_usd);
  const tierInfo = classifyBudgetTier(estimatedUsd, config);
  const ceilingUsd = config.monthly_budget_ceiling_usd;
  const ceilingPct =
    ceilingUsd > 0 ? Math.min(999, Math.round((estimatedUsd / ceilingUsd) * 1000) / 10) : 0;
  const [topSwarms, tierCrossedAtMs] = await Promise.all([
    queryTopSwarms30d(
      env.DB,
      ts,
      windowInfo.startMs,
      config,
      usage.total_writes_30d,
      estimatedUsd,
      tierInfo.tier,
      10,
    ),
    resolveTierCrossedAtMs(env.DB, windowInfo.key, windowInfo.startMs, tierInfo.tier, ts),
  ]);

  const snapshot: MonthlyBudgetSnapshot = {
    billing_window: windowInfo.key,
    billing_window_start_ms: windowInfo.startMs,
    window_start_ms: windowInfo.startMs,
    window_ms: Math.max(0, ts - windowInfo.startMs),
    tier_crossed_at_ms: tierCrossedAtMs,
    estimated_monthly_usd: estimatedUsd,
    monthly_budget_ceiling_usd: ceilingUsd,
    ceiling_pct: ceilingPct,
    active_tier: tierInfo.tier,
    active_threshold_usd: tierInfo.thresholdUsd,
    severity: tierInfo.severity,
    hub_ops_inbox: tierInfo.tier !== "none",
    guidance: tierInfo.guidance,
    estimator_source: estimate.source,
    usage: estimate.usage,
    breakdown: estimate.breakdown,
    tier_thresholds_usd: {
      tier_50: config.budget_alert_tier1_usd,
      tier_100: config.budget_alert_tier2_usd,
      tier_150: config.budget_alert_tier3_usd,
      tier_200: config.budget_alert_tier4_usd,
    },
    soft_throttle_active: tierInfo.tier === "tier_150",
    ceiling_shedding_active: tierInfo.tier === "tier_200",
    webhook_configured: Boolean(env.BUDGET_ALERT_WEBHOOK_URL?.trim()),
    top_swarms_30d: topSwarms,
  };

  if (useCache) {
    cachedMonthlyBudget = {
      expiresAtMs: ts + MONTHLY_BUDGET_CACHE_TTL_MS,
      key: cacheKey,
      snapshot,
    };
  }
  return snapshot;
}

function buildBudgetWebhookPayload(
  webhookUrl: string,
  snapshot: MonthlyBudgetSnapshot,
  env: SpendGuardEnv,
): Record<string, unknown> {
  const subject = `[SwarmCNS Hub] Budget Alert ${snapshot.active_tier.toUpperCase()} ($${snapshot.estimated_monthly_usd.toFixed(2)} / $${snapshot.monthly_budget_ceiling_usd.toFixed(2)})`;
  const text = [
    subject,
    `Billing window: ${snapshot.billing_window}`,
    `Severity: ${snapshot.severity}`,
    `Estimated 30d spend: $${snapshot.estimated_monthly_usd.toFixed(2)} (${snapshot.ceiling_pct}% of $${snapshot.monthly_budget_ceiling_usd.toFixed(2)} ceiling)`,
    `Guidance: ${snapshot.guidance ?? "Monitor usage in /admin Pulse."}`,
  ].join("\n");

  let hostname = "";
  try {
    hostname = new URL(webhookUrl).hostname.toLowerCase();
  } catch {
    hostname = "";
  }

  const recipient = env.BUDGET_ALERT_EMAIL_TO?.trim() || "ops@swarmcns.ai";
  const sender = env.BUDGET_ALERT_EMAIL_FROM?.trim() || "alerts@swarmcns.ai";
  if (hostname === "api.resend.com") {
    return {
      from: sender,
      to: [recipient],
      subject,
      text,
      meta: {
        tier: snapshot.active_tier,
        severity: snapshot.severity,
        billing_window: snapshot.billing_window,
        estimated_monthly_usd: snapshot.estimated_monthly_usd,
        monthly_budget_ceiling_usd: snapshot.monthly_budget_ceiling_usd,
        hub_ops_inbox: true,
      },
    };
  }
  if (hostname === "api.postmarkapp.com") {
    return {
      From: sender,
      To: recipient,
      Subject: subject,
      TextBody: text,
      Tag: `budget-${snapshot.active_tier}`,
    };
  }
  return {
    text,
    tier: snapshot.active_tier,
    severity: snapshot.severity,
    billing_window: snapshot.billing_window,
    estimated_monthly_usd: snapshot.estimated_monthly_usd,
    monthly_budget_ceiling_usd: snapshot.monthly_budget_ceiling_usd,
    active_threshold_usd: snapshot.active_threshold_usd,
    hub_ops_inbox: true,
    guidance: snapshot.guidance,
    top_swarms_30d: snapshot.top_swarms_30d.slice(0, 5),
  };
}

/**
 * Dispatch a deduplicated optional email/webhook alert when a billing window crosses
 * a budget alert tier (`<= 1` send per `(billing_window, active_tier)`).
 * MUST only be called from write or cron paths — NEVER from GET/HEAD routes.
 */
export async function dispatchBudgetAlertWebhookIfNeeded(
  env: SpendGuardEnv,
  snapshot: MonthlyBudgetSnapshot,
  config: SpendGuardConfig,
  nowMs: number = Date.now(),
): Promise<BudgetAlertDispatchResult> {
  if (snapshot.active_tier === "none") {
    return { attempted: false, sent: false, deduplicated: false, reason: "below_tier1" };
  }
  if (!config.budget_alert_email_enabled) {
    return { attempted: false, sent: false, deduplicated: false, reason: "email_alerts_disabled" };
  }
  const webhookUrl = env.BUDGET_ALERT_WEBHOOK_URL?.trim() ?? "";
  if (!webhookUrl) {
    return { attempted: false, sent: false, deduplicated: false, reason: "webhook_unconfigured" };
  }

  const targetId = `${snapshot.billing_window}:${snapshot.active_tier}`;
  const dedupAuditId = `budget-alert:${targetId}`;
  const claimKey = `${BUDGET_ALERT_CLAIM_PREFIX}${targetId}`;
  const ts = Math.trunc(nowMs);

  // Atomically claim the dedup lock in `system_flags` BEFORE making any outbound call
  // so concurrent bursts can fire strictly <= 1 alert webhook per (billing_window, tier).
  const claimRes = await env.DB.prepare(
    `INSERT OR IGNORE INTO system_flags (key, value_json, reason, updated_by, updated_at)
     VALUES (?, ?, ?, NULL, ?)`,
  )
    .bind(
      claimKey,
      JSON.stringify({ status: "claiming", tier: snapshot.active_tier, ts }),
      `Budget alert webhook claim for ${targetId}`,
      ts,
    )
    .run();
  if ((claimRes.meta?.changes ?? 0) !== 1) {
    return {
      attempted: false,
      sent: false,
      deduplicated: true,
      reason: "already_claimed_or_sent_for_window_tier",
    };
  }

  const releaseClaim = async (): Promise<void> => {
    try {
      await env.DB.prepare("DELETE FROM system_flags WHERE key = ?").bind(claimKey).run();
    } catch {
      // Best-effort release; next attempt may wait until operator clears stale claim.
    }
  };

  const payload = buildBudgetWebhookPayload(webhookUrl, snapshot, env);
  let res: Response;
  try {
    res = await sendBudgetAlertWebhook(webhookUrl, payload, env);
  } catch (err) {
    await releaseClaim();
    const msg = err instanceof Error ? err.message : "webhook_dispatch_error";
    console.warn(
      JSON.stringify({
        event: "budget_alert_webhook_failed",
        tier: snapshot.active_tier,
        billing_window: snapshot.billing_window,
        error: msg,
      }),
    );
    return { attempted: true, sent: false, deduplicated: false, reason: msg };
  }

  if (!res.ok) {
    await releaseClaim();
    console.warn(
      JSON.stringify({
        event: "budget_alert_webhook_http_error",
        tier: snapshot.active_tier,
        billing_window: snapshot.billing_window,
        status: res.status,
      }),
    );
    return {
      attempted: true,
      sent: false,
      deduplicated: false,
      reason: `http_${res.status}`,
      status_code: res.status,
    };
  }

  await env.DB.batch([
    env.DB.prepare(
      `UPDATE system_flags
       SET value_json = ?, updated_at = ?
       WHERE key = ?`,
    ).bind(
      JSON.stringify({
        status: "sent",
        tier: snapshot.active_tier,
        status_code: res.status,
        ts,
      }),
      ts,
      claimKey,
    ),
    env.DB.prepare(
      `INSERT OR IGNORE INTO admin_audit_log (
         id, actor_user_id, actor_role, action, target_type, target_id,
         reason_code, reason, before_json, after_json, evidence_r2_key, created_at
       ) VALUES (?, NULL, 'system:budget-guard', 'budget_alert_webhook_sent',
                 'budget_guard', ?, ?, ?, NULL, ?, NULL, ?)`,
    ).bind(
      dedupAuditId,
      targetId,
      `budget_${snapshot.active_tier}`,
      `Dispatched ${snapshot.active_tier} budget alert webhook ($${snapshot.estimated_monthly_usd.toFixed(2)} / $${snapshot.monthly_budget_ceiling_usd.toFixed(2)})`,
      JSON.stringify({
        billing_window: snapshot.billing_window,
        tier: snapshot.active_tier,
        severity: snapshot.severity,
        estimated_monthly_usd: snapshot.estimated_monthly_usd,
        monthly_budget_ceiling_usd: snapshot.monthly_budget_ceiling_usd,
        status_code: res.status,
      }),
      ts,
    ),
  ]);
  clearMonthlyBudgetCache();

  return {
    attempted: true,
    sent: true,
    deduplicated: false,
    status_code: res.status,
  };
}

async function maybeTripReadOnlyAtCeiling(
  env: SpendGuardEnv,
  snapshot: MonthlyBudgetSnapshot,
  config: SpendGuardConfig,
  nowMs: number,
): Promise<boolean> {
  if (!config.budget_auto_read_only_at_ceiling || snapshot.active_tier !== "tier_200") {
    return false;
  }
  const currentFlags = await loadSystemFlags(env.DB);
  if (currentFlags.read_only_mode) {
    return false;
  }
  const reason = `Auto-tripped read_only_mode: estimated 30d spend $${snapshot.estimated_monthly_usd.toFixed(2)} reached ceiling $${snapshot.monthly_budget_ceiling_usd.toFixed(2)}`;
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
       ) VALUES (?, NULL, 'system:spend-breaker', 'budget_ceiling_read_only_tripped',
                 'system_flags', 'read_only_mode', 'monthly_budget_ceiling_reached', ?, ?, ?, NULL, ?)`,
    ).bind(
      crypto.randomUUID(),
      reason,
      JSON.stringify({ read_only_mode: false, estimated_monthly_usd: snapshot.estimated_monthly_usd }),
      JSON.stringify({
        read_only_mode: true,
        billing_window: snapshot.billing_window,
        tier: snapshot.active_tier,
        estimated_monthly_usd: snapshot.estimated_monthly_usd,
        monthly_budget_ceiling_usd: snapshot.monthly_budget_ceiling_usd,
      }),
      nowMs,
    ),
  ]);
  clearRuntimeStatusCache();
  return true;
}

/**
 * Cron/write-safe budget alert evaluator: computes rolling 30d spend, dispatches
 * deduplicated optional alert webhook, and optionally trips `read_only_mode` at ceiling.
 */
export async function evaluateAndDispatchBudgetAlerts(
  env: SpendGuardEnv,
  nowMs: number = Date.now(),
  options?: { costEstimator?: CostEstimatorSPI },
): Promise<{
  snapshot: MonthlyBudgetSnapshot;
  webhook: BudgetAlertDispatchResult;
  tripped_read_only: boolean;
}> {
  const ts = Math.trunc(nowMs);
  const config = await loadSpendGuardConfig(env.DB);
  const snapshot = await getMonthlyBudgetSnapshot(env, ts, {
    config,
    ...(options?.costEstimator ? { costEstimator: options.costEstimator } : {}),
  });
  const webhook = await dispatchBudgetAlertWebhookIfNeeded(env, snapshot, config, ts);
  const trippedReadOnly = await maybeTripReadOnlyAtCeiling(env, snapshot, config, ts);
  return { snapshot, webhook, tripped_read_only: trippedReadOnly };
}

/**
 * Enforce global monthly budget ceiling on non-attestation write routes
 * (e.g. swarm registration and voting). At tiers 1–3, allows normal writes and
 * dispatches deduplicated alert webhooks. At tier 4 (`tier_200`), sheds writes
 * with `429 Retry-After: 3600` and self-host/dedicated-tier guidance.
 */
export async function checkGlobalWriteBudgetGuard(
  env: SpendGuardEnv,
  options?: { nowMs?: number; costEstimator?: CostEstimatorSPI },
): Promise<GlobalWriteBudgetAllowed | GlobalWriteBudgetBlocked> {
  const ts = Math.trunc(options?.nowMs ?? Date.now());
  const config = await loadSpendGuardConfig(env.DB);
  const snapshot = await getMonthlyBudgetSnapshot(env, ts, {
    config,
    ...(options?.costEstimator ? { costEstimator: options.costEstimator } : {}),
  });

  if (snapshot.active_tier !== "none") {
    await dispatchBudgetAlertWebhookIfNeeded(env, snapshot, config, ts);
  }

  if (snapshot.active_tier === "tier_200") {
    const trippedReadOnly = await maybeTripReadOnlyAtCeiling(env, snapshot, config, ts);
    return {
      ok: false,
      status: 429,
      error: "monthly_budget_ceiling_reached",
      tier: "tier_200",
      tripped_read_only: trippedReadOnly,
      retry_after_seconds: config.budget_ceiling_retry_after_s,
      guidance:
        snapshot.guidance ??
        "Monthly public Hub budget ceiling reached. Reads remain available; self-host or upgrade to a dedicated tier for higher write throughput.",
      estimated_monthly_usd: snapshot.estimated_monthly_usd,
      monthly_budget_ceiling_usd: snapshot.monthly_budget_ceiling_usd,
      budget: snapshot,
    };
  }

  return { ok: true, budget: snapshot };
}

/**
 * When `read_only_mode` is already active, return the 429 budget-ceiling response
 * if and only if the monthly budget ceiling (`tier_200`) caused the pause, so
 * callers still receive `429 Retry-After` + self-host guidance instead of generic 503.
 */
export async function getActiveBudgetCeilingBlock(
  env: SpendGuardEnv,
  nowMs: number = Date.now(),
  options?: { costEstimator?: CostEstimatorSPI },
): Promise<GlobalWriteBudgetBlocked | null> {
  const ts = Math.trunc(nowMs);
  const config = await loadSpendGuardConfig(env.DB);
  if (!config.budget_auto_read_only_at_ceiling) {
    return null;
  }
  const snapshot = await getMonthlyBudgetSnapshot(env, ts, {
    config,
    ...(options?.costEstimator ? { costEstimator: options.costEstimator } : {}),
  });
  if (snapshot.active_tier !== "tier_200") {
    return null;
  }
  return {
    ok: false,
    status: 429,
    error: "monthly_budget_ceiling_reached",
    tier: "tier_200",
    tripped_read_only: false,
    retry_after_seconds: config.budget_ceiling_retry_after_s,
    guidance:
      snapshot.guidance ??
      "Monthly public Hub budget ceiling reached. Reads remain available; self-host or upgrade to a dedicated tier for higher write throughput.",
    estimated_monthly_usd: snapshot.estimated_monthly_usd,
    monthly_budget_ceiling_usd: snapshot.monthly_budget_ceiling_usd,
    budget: snapshot,
  };
}

/**
 * Enforce global and per-swarm 24h attestation volume caps AND rolling 30-day
 * progressive monthly budget guardrails before accepting new work.
 *
 * Order:
 *   1. Per-swarm 24h cap (isolates single noisy swarm without tripping global read_only_mode).
 *   2. Global 24h cap (optionally trips global read_only_mode).
 *   3. Rolling 30-day budget ladder:
 *      - `tier_50` / `tier_100`: allow smoothly + deduplicated email alert webhook.
 *      - `tier_150`: polite per-swarm 429 soft-throttle ONLY on outlier swarms.
 *      - `tier_200`: 429 excess-write shedding + optional atomic `read_only_mode`.
 */
export async function checkAttestationVolumeCap(
  env: SpendGuardEnv,
  swarmId: string,
  options?: { incrementCount?: number; nowMs?: number; costEstimator?: CostEstimatorSPI },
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

  // Rolling 30-day progressive budget ladder.
  const budget = await getMonthlyBudgetSnapshot(env, nowMs, {
    config,
    ...(options?.costEstimator ? { costEstimator: options.costEstimator } : {}),
  });

  if (budget.active_tier !== "none") {
    await dispatchBudgetAlertWebhookIfNeeded(env, budget, config, nowMs);
  }

  if (budget.active_tier === "tier_200") {
    const trippedReadOnly = await maybeTripReadOnlyAtCeiling(env, budget, config, nowMs);
    return {
      ok: false,
      status: 429,
      error: "monthly_budget_ceiling_reached",
      tripped_read_only: trippedReadOnly,
      global_24h: globalCount,
      swarm_24h: swarmCount,
      cap: budget.monthly_budget_ceiling_usd,
      config,
      tier: "tier_200",
      retry_after_seconds: config.budget_ceiling_retry_after_s,
      guidance:
        budget.guidance ??
        "Monthly public Hub budget ceiling reached. Reads remain available; self-host or upgrade to a dedicated tier.",
      estimated_monthly_usd: budget.estimated_monthly_usd,
      monthly_budget_ceiling_usd: budget.monthly_budget_ceiling_usd,
    };
  }

  if (budget.active_tier === "tier_150") {
    const outlier = await evaluateSwarmOutlierStatus(
      env.DB,
      swarmId,
      nowMs,
      budget.billing_window_start_ms,
      config,
      budget.usage.total_writes_30d,
      budget.top_swarms_30d,
    );
    if (outlier.is_outlier) {
      return {
        ok: false,
        status: 429,
        error: "budget_soft_throttle_outlier_swarm",
        tripped_read_only: false,
        global_24h: globalCount,
        swarm_24h: swarmCount,
        cap: config.budget_soft_throttle_daily_cap,
        config,
        tier: "tier_150",
        retry_after_seconds: config.budget_soft_throttle_retry_after_s,
        guidance: `Monthly Hub spend is in soft-throttle tier ($${budget.estimated_monthly_usd.toFixed(2)} / $${budget.monthly_budget_ceiling_usd.toFixed(2)}). This high-volume swarm (${outlier.share_pct}% 30d share, ${outlier.writes_24h} writes/24h) is politely throttled so normal active swarms continue smoothly. Please retry after backoff.`,
        estimated_monthly_usd: budget.estimated_monthly_usd,
        monthly_budget_ceiling_usd: budget.monthly_budget_ceiling_usd,
      };
    }
  }

  return {
    ok: true,
    global_24h: globalCount,
    swarm_24h: swarmCount,
    config,
    budget,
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
    countOgRendersInWindow(env.DB, sinceMs, options?.excludeNotableResultId),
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
 * Live 24h volume & rolling 30d monthly budget snapshot for `/api/v1/admin/pulse`
 * and `/api/v1/admin/maintenance/state`.
 */
export async function getSpendVolumeSnapshot(
  db: D1Database,
  nowMs: number = Date.now(),
  options?: { env?: SpendGuardEnv; costEstimator?: CostEstimatorSPI },
): Promise<SpendVolumeSnapshot> {
  const sinceMs = Math.trunc(nowMs) - SPEND_GUARD_DAY_MS;
  const guardEnv: SpendGuardEnv = options?.env ?? { DB: db };
  const [config, flags, globalAttestations, ogRenders, topRows] = await Promise.all([
    loadSpendGuardConfig(db),
    loadSystemFlags(db),
    countAttestations24h(db, sinceMs),
    countOgRendersInWindow(db, sinceMs),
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

  const monthlyBudget = await getMonthlyBudgetSnapshot(guardEnv, nowMs, {
    config,
    ...(options?.costEstimator ? { costEstimator: options.costEstimator } : {}),
  });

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
      flags.read_only_mode &&
      (globalAttestations >= config.max_daily_attestations_global ||
        (config.budget_auto_read_only_at_ceiling && monthlyBudget.active_tier === "tier_200")),
    top_swarms_24h: (topRows.results ?? []).map((r) => ({
      swarm_id: r.swarm_id,
      slug: r.slug,
      attestations_24h: Number(r.attestations_24h) || 0,
      pct_of_cap: pct(Number(r.attestations_24h) || 0, config.max_daily_attestations_per_swarm),
    })),
    monthly_budget: monthlyBudget,
  };
}
