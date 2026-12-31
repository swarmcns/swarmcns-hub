// SPDX-License-Identifier: Apache-2.0
/**
 * Public catalog, detail, registration, voting, abuse report, pause, and
 * non-custodial bounty routes under `/api/v1/swarms`.
 *
 * Security invariants:
 *   - Zero `LIKE '%...%'` full-table scans; every query uses static parameterized SQL.
 *   - Public detail routes strictly filter `moderation_log` to `visibility = 'public'`
 *     and NEVER return `actor_user_id`, `evidence_r2_key`, or private `reason`.
 *   - Hidden statuses (`paused`, `quarantined`, `removed`) return 404 on public routes.
 *   - All human mutations enforce Origin + Sec-Fetch-Site + Session + CSRF + Turnstile.
 */

import { loadSystemFlags } from "../db/client";
import { parseOwnerAdminGithubIds } from "../lib/adminAuth";
import { jsonWithHeaders, verifyHumanMutation } from "../lib/auth";
import {
  buildBountyPublicView,
  type BountyInput,
  type BountyRow,
  validateBountyInput,
} from "../lib/bounties";
import {
  applySwarmCounterOverlay,
  buildIncrementCounterShardStatement,
  enqueueCoalesceDebounced,
  readEffectiveSwarmCounters,
} from "../lib/counters";
import {
  canonicalizePublicCacheUrl,
  checkSearchMissRateLimit,
  matchEdgeCache,
  purgeHubEdgeCache,
  putEdgeCache,
} from "../lib/edgeCache";
import {
  buildSafeFtsQuery,
  decodeOpaqueCursor,
  encodeOpaqueCursor,
} from "../lib/rollups";
import {
  applyKillSwitch,
  checkStewardEscalationCooldown,
  enqueueLayerBRetry,
  handleAbuseReport,
  persistModerationVerdict,
  runLayerBClassifier,
  scanRepositoryLayerA,
  scanTextForHazards,
  STEWARD_ESCALATION_MAX_PER_WINDOW,
  STEWARD_ESCALATION_WINDOW_MS,
  verifyRepoManifest,
} from "../lib/moderation";
import {
  checkAttestationVolumeCap,
  checkGlobalWriteBudgetGuard,
  getActiveBudgetCeilingBlock,
} from "../lib/spendGuard";
import {
  type MicroSwarmRubric,
  type TopologyPreset,
  MicroSwarmMetaError,
  safeParseMicroSwarmRubricJson,
  safeParseMicroSwarmTelemetryJson,
  validateMicroSwarmRubric,
  validateTopologyPreset,
} from "../lib/microSwarmMeta";
import {
  LensValidationError,
  readBoundedLensRequestBody,
  serveCachedLensResponse,
  storeVerifiedLensSnapshot,
  validateHubLensBytes,
} from "../lib/missionLens";
import {
  AttestationError,
  enforceRepoVisibilityPolicy,
  verifyGitHubOidcJwt,
} from "../lib/oidc";
import type { Env, VerifiedOidcClaims } from "../types";

export const PROMOTION_VOTE_THRESHOLD = 25;
export const MAX_DAILY_VOTES = 10;
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_FORM_BODY_BYTES = 32 * 1024;

const PUBLIC_BROWSE_STATUSES = new Set([
  "active",
  "judging",
  "provisional",
  "proposed",
  "needs_host",
  "completed",
  "resolved_externally",
]);

const HIDDEN_STATUSES = new Set(["moderating", "paused", "quarantined", "removed"]);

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

const VALID_LANES = new Set(["frontier_curated", "community"]);

const VALID_WEIGHT_CLASSES = new Set([
  "open",
  "efficiency",
  "local_open_weight",
  "bot_bracket",
]);

const VALID_DIRECTIONS = new Set(["maximize", "minimize", "pass_fail"]);
const VALID_EVALUATOR_KINDS = new Set([
  "github_action",
  "pr_proof_only",
  "pairwise_jury",
  "bot_tournament",
]);
const VALID_AUTO_MERGE_MODES = new Set([
  "none",
  "pr_eval_only",
  "author_slot_dir",
  "lean_oracle",
  "skeptic_verified",
]);

const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,78}[a-z0-9]$/;
const REPO_FULL_RE = /^([A-Za-z0-9][A-Za-z0-9._-]{0,99})\/([A-Za-z0-9][A-Za-z0-9._-]{0,99})$/;

interface SwarmPublicRow {
  id: string;
  slug: string;
  repo_full_name: string | null;
  github_repo_id: number | null;
  default_branch: string;
  title: string;
  summary: string;
  mode: string;
  status: string;
  editorial_lane: string;
  verification_oracle: string;
  evaluator_kind: string;
  metric_name: string | null;
  metric_direction: string;
  auto_merge_mode: string;
  trust_tier: string;
  weight_classes_json: string;
  cns_min_version: string | null;
  verified_scan_sha: string | null;
  has_bounty: number;
  bounty_usd_cents: number;
  vote_count: number;
  ready_card_count: number;
  done_card_count: number;
  submission_count: number;
  verified_submission_count: number;
  github_stars: number;
  tags_json: string;
  duel_closes_at: number | null;
  creator_user_id: string | null;
  created_at: number;
  updated_at: number;
  synced_at: number | null;
  lens_kind: string | null;
  headline_value: string | null;
  headline_label: string | null;
  sparkline_json: string | null;
  gap_count: number;
  lens_updated_at: number | null;
  topology_preset: string | null;
  micro_swarm_rubric_json: string | null;
  micro_swarm_telemetry_json: string | null;
}

interface PublicModLogRow {
  id: string;
  target_type: string;
  target_id: string;
  action: string;
  visibility: string;
  public_summary: string | null;
  actor_type: string;
  created_at: number;
}

interface RecentSubmissionRow {
  id: string;
  user_id: string;
  handle: string;
  avatar_url: string | null;
  pr_number: number;
  commit_sha: string;
  eval_trust: string;
  telemetry_trust: string;
  verdict: string;
  passed: number;
  primary_metric_value: number | null;
  weight_class: string;
  status: string;
  replay_r2_key: string | null;
  attested_at: number;
  verified_at: number | null;
}

function safeParseStringArray(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((v): v is string => typeof v === "string").slice(0, 32);
  } catch {
    return [];
  }
}

function safeParseNumberArray(raw: string | null): number[] {
  if (!raw) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((v): v is number => typeof v === "number" && Number.isFinite(v))
      .slice(-64);
  } catch {
    return [];
  }
}

function toPublicSwarm(row: SwarmPublicRow): Record<string, unknown> {
  const sparkline = safeParseNumberArray(row.sparkline_json);
  const gapCount = typeof row.gap_count === "number" && Number.isFinite(row.gap_count) ? row.gap_count : 0;
  return {
    id: row.id,
    slug: row.slug,
    repo_full_name: row.repo_full_name,
    github_repo_id: row.github_repo_id,
    default_branch: row.default_branch,
    title: row.title,
    summary: row.summary,
    mode: row.mode,
    status: row.status,
    editorial_lane: row.editorial_lane,
    verification_oracle: row.verification_oracle,
    evaluator_kind: row.evaluator_kind,
    metric_name: row.metric_name,
    metric_direction: row.metric_direction,
    auto_merge_mode: row.auto_merge_mode,
    trust_tier: row.trust_tier,
    weight_classes: safeParseStringArray(row.weight_classes_json),
    cns_min_version: row.cns_min_version,
    verified_scan_sha: row.verified_scan_sha,
    has_bounty: row.has_bounty === 1,
    bounty_usd_cents: row.bounty_usd_cents,
    vote_count: row.vote_count,
    ready_card_count: row.ready_card_count,
    done_card_count: row.done_card_count,
    submission_count: row.submission_count,
    verified_submission_count: row.verified_submission_count,
    github_stars: row.github_stars,
    tags: safeParseStringArray(row.tags_json),
    duel_closes_at: row.duel_closes_at,
    created_at: row.created_at,
    updated_at: row.updated_at,
    synced_at: row.synced_at,
    lens_kind: row.lens_kind ?? null,
    headline_value: row.headline_value ?? null,
    headline_label: row.headline_label ?? null,
    sparkline,
    gap_count: gapCount,
    lens_updated_at: row.lens_updated_at ?? null,
    lens: row.lens_kind
      ? {
          lens_kind: row.lens_kind,
          headline_value: row.headline_value ?? "",
          headline_label: row.headline_label ?? "",
          sparkline,
          gap_count: gapCount,
          updated_at: row.lens_updated_at ?? null,
        }
      : null,
    topology_preset: row.topology_preset ?? null,
    micro_swarm_rubric: safeParseMicroSwarmRubricJson(row.micro_swarm_rubric_json),
    micro_swarm_telemetry: safeParseMicroSwarmTelemetryJson(row.micro_swarm_telemetry_json),
  };
}

function slugify(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 72);
}

async function readBoundedJsonObject(
  request: Request,
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; response: Response }> {
  const cl = request.headers.get("Content-Length");
  if (cl !== null && /^\d+$/.test(cl.trim()) && Number.parseInt(cl.trim(), 10) > MAX_FORM_BODY_BYTES) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "payload_too_large" }, 413),
    };
  }
  let text: string;
  try {
    text = await request.text();
  } catch {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_body" }, 400),
    };
  }
  if (text.length > MAX_FORM_BODY_BYTES) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "payload_too_large" }, 413),
    };
  }
  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        response: jsonWithHeaders({ ok: false, error: "expected_json_object" }, 400),
      };
    }
    return { ok: true, data: parsed as Record<string, unknown> };
  } catch {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_json" }, 400),
    };
  }
}

async function findSwarmByIdOrKey(
  db: D1Database,
  key: string,
): Promise<SwarmPublicRow | null> {
  return db
    .prepare(
      `SELECT id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
              mode, status, editorial_lane, verification_oracle, evaluator_kind,
              metric_name, metric_direction, auto_merge_mode, trust_tier,
              weight_classes_json, cns_min_version, verified_scan_sha, has_bounty,
              bounty_usd_cents, vote_count, ready_card_count, done_card_count,
              submission_count, verified_submission_count, github_stars, tags_json,
              duel_closes_at, creator_user_id, created_at, updated_at, synced_at,
              lens_kind, headline_value, headline_label, sparkline_json, gap_count, lens_updated_at,
              topology_preset, micro_swarm_rubric_json, micro_swarm_telemetry_json
       FROM swarms
       WHERE id = ? OR slug = ? COLLATE NOCASE OR repo_full_name = ? COLLATE NOCASE
       LIMIT 1`,
    )
    .bind(key, key, key)
    .first<SwarmPublicRow>();
}

const VALID_SWARM_SORTS = new Set([
  "popular",
  "votes",
  "bounty",
  "newest",
  "updated",
  "title",
  "mode",
  "oracle",
  "progress",
  "submissions",
  "stars",
]);

type SwarmSortSpec =
  | "popular:asc" | "popular:desc"
  | "bounty:asc" | "bounty:desc"
  | "newest:asc" | "newest:desc"
  | "updated:asc" | "updated:desc"
  | "title:asc" | "title:desc"
  | "mode:asc" | "mode:desc"
  | "oracle:asc" | "oracle:desc"
  | "progress:asc" | "progress:desc"
  | "submissions:asc" | "submissions:desc"
  | "stars:asc" | "stars:desc";

const SWARM_ASC_DEFAULT_SORTS = new Set(["title", "mode", "oracle"]);
const MAX_SEARCH_QUERY_LEN = 100;
const MAX_OFFSET_FALLBACK = 1000;

const SWARM_SELECT_COLS = `id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
  mode, status, editorial_lane, verification_oracle, evaluator_kind,
  metric_name, metric_direction, auto_merge_mode, trust_tier,
  weight_classes_json, cns_min_version, verified_scan_sha, has_bounty,
  bounty_usd_cents, vote_count, ready_card_count, done_card_count,
  submission_count, verified_submission_count, github_stars, tags_json,
  duel_closes_at, creator_user_id, created_at, updated_at, synced_at,
  lens_kind, headline_value, headline_label, sparkline_json, gap_count, lens_updated_at,
  topology_preset, micro_swarm_rubric_json, micro_swarm_telemetry_json`;

const SWARM_PUBLIC_FILTER_WHERE = `status IN ('active', 'judging', 'provisional', 'proposed', 'needs_host', 'completed', 'resolved_externally')
  AND (? IS NULL OR status = ?)
  AND (? IS NULL OR mode = ?)
  AND (? IS NULL OR verification_oracle = ?)
  AND (? IS NULL OR editorial_lane = ?)
  AND (? IS NULL OR has_bounty = ?)
  AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(swarms.weight_classes_json) WHERE value = ?))`;

const SWARM_FTS_SELECT_COLS = `s.id, s.slug, s.repo_full_name, s.github_repo_id, s.default_branch, s.title, s.summary,
  s.mode, s.status, s.editorial_lane, s.verification_oracle, s.evaluator_kind,
  s.metric_name, s.metric_direction, s.auto_merge_mode, s.trust_tier,
  s.weight_classes_json, s.cns_min_version, s.verified_scan_sha, s.has_bounty,
  s.bounty_usd_cents, s.vote_count, s.ready_card_count, s.done_card_count,
  s.submission_count, s.verified_submission_count, s.github_stars, s.tags_json,
  s.duel_closes_at, s.creator_user_id, s.created_at, s.updated_at, s.synced_at,
  s.lens_kind, s.headline_value, s.headline_label, s.sparkline_json, s.gap_count, s.lens_updated_at,
  s.topology_preset, s.micro_swarm_rubric_json, s.micro_swarm_telemetry_json`;

const SWARM_FTS_FILTER_WHERE = `s.status IN ('active', 'judging', 'provisional', 'proposed', 'needs_host', 'completed', 'resolved_externally')
  AND (? IS NULL OR s.status = ?)
  AND (? IS NULL OR s.mode = ?)
  AND (? IS NULL OR s.verification_oracle = ?)
  AND (? IS NULL OR s.editorial_lane = ?)
  AND (? IS NULL OR s.has_bounty = ?)
  AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(s.weight_classes_json) WHERE value = ?))
  AND swarms_fts MATCH ?`;

const SWARM_ORDER_CLAUSE_BY_SORT: Readonly<Record<SwarmSortSpec, string>> = Object.freeze({
  "popular:asc": "vote_count ASC, created_at DESC, id ASC",
  "popular:desc": "vote_count DESC, created_at DESC, id ASC",
  "newest:asc": "created_at ASC, id ASC",
  "newest:desc": "created_at DESC, id ASC",
  "updated:asc": "updated_at ASC, created_at DESC, id ASC",
  "updated:desc": "updated_at DESC, created_at DESC, id ASC",
  "submissions:asc": "submission_count ASC, created_at DESC, id ASC",
  "submissions:desc": "submission_count DESC, created_at DESC, id ASC",
  "stars:asc": "github_stars ASC, created_at DESC, id ASC",
  "stars:desc": "github_stars DESC, created_at DESC, id ASC",
  "title:asc": "lower(title) ASC, created_at DESC, id ASC",
  "title:desc": "lower(title) DESC, created_at DESC, id ASC",
  "mode:asc": "mode ASC, created_at DESC, id ASC",
  "mode:desc": "mode DESC, created_at DESC, id ASC",
  "oracle:asc": "verification_oracle ASC, created_at DESC, id ASC",
  "oracle:desc": "verification_oracle DESC, created_at DESC, id ASC",
  "bounty:asc": "has_bounty DESC, bounty_usd_cents ASC, vote_count DESC, created_at DESC, id ASC",
  "bounty:desc": "has_bounty DESC, bounty_usd_cents DESC, vote_count DESC, created_at DESC, id ASC",
  "progress:asc": "(CASE WHEN (done_card_count + ready_card_count) > 0 THEN 0 ELSE 1 END) ASC, (CASE WHEN (done_card_count + ready_card_count) > 0 THEN CAST(done_card_count AS REAL) / (done_card_count + ready_card_count) ELSE 0.0 END) ASC, ready_card_count DESC, vote_count DESC, created_at DESC, id ASC",
  "progress:desc": "(CASE WHEN (done_card_count + ready_card_count) > 0 THEN 0 ELSE 1 END) ASC, (CASE WHEN (done_card_count + ready_card_count) > 0 THEN CAST(done_card_count AS REAL) / (done_card_count + ready_card_count) ELSE 0.0 END) DESC, ready_card_count DESC, vote_count DESC, created_at DESC, id ASC",
});

const SWARM_FTS_ORDER_CLAUSE_BY_SORT: Readonly<Record<SwarmSortSpec, string>> = Object.freeze({
  "popular:asc": "s.vote_count ASC, s.created_at DESC, s.id ASC",
  "popular:desc": "s.vote_count DESC, s.created_at DESC, s.id ASC",
  "newest:asc": "s.created_at ASC, s.id ASC",
  "newest:desc": "s.created_at DESC, s.id ASC",
  "updated:asc": "s.updated_at ASC, s.created_at DESC, s.id ASC",
  "updated:desc": "s.updated_at DESC, s.created_at DESC, s.id ASC",
  "submissions:asc": "s.submission_count ASC, s.created_at DESC, s.id ASC",
  "submissions:desc": "s.submission_count DESC, s.created_at DESC, s.id ASC",
  "stars:asc": "s.github_stars ASC, s.created_at DESC, s.id ASC",
  "stars:desc": "s.github_stars DESC, s.created_at DESC, s.id ASC",
  "title:asc": "lower(s.title) ASC, s.created_at DESC, s.id ASC",
  "title:desc": "lower(s.title) DESC, s.created_at DESC, s.id ASC",
  "mode:asc": "s.mode ASC, s.created_at DESC, s.id ASC",
  "mode:desc": "s.mode DESC, s.created_at DESC, s.id ASC",
  "oracle:asc": "s.verification_oracle ASC, s.created_at DESC, s.id ASC",
  "oracle:desc": "s.verification_oracle DESC, s.created_at DESC, s.id ASC",
  "bounty:asc": "s.has_bounty DESC, s.bounty_usd_cents ASC, s.vote_count DESC, s.created_at DESC, s.id ASC",
  "bounty:desc": "s.has_bounty DESC, s.bounty_usd_cents DESC, s.vote_count DESC, s.created_at DESC, s.id ASC",
  "progress:asc": "(CASE WHEN (s.done_card_count + s.ready_card_count) > 0 THEN 0 ELSE 1 END) ASC, (CASE WHEN (s.done_card_count + s.ready_card_count) > 0 THEN CAST(s.done_card_count AS REAL) / (s.done_card_count + s.ready_card_count) ELSE 0.0 END) ASC, s.ready_card_count DESC, s.vote_count DESC, s.created_at DESC, s.id ASC",
  "progress:desc": "(CASE WHEN (s.done_card_count + s.ready_card_count) > 0 THEN 0 ELSE 1 END) ASC, (CASE WHEN (s.done_card_count + s.ready_card_count) > 0 THEN CAST(s.done_card_count AS REAL) / (s.done_card_count + s.ready_card_count) ELSE 0.0 END) DESC, s.ready_card_count DESC, s.vote_count DESC, s.created_at DESC, s.id ASC",
});

const SWARM_CURSOR_PRED_BY_SORT: Readonly<Record<SwarmSortSpec, string>> = Object.freeze({
  "popular:asc": "(vote_count > ? OR (vote_count = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "popular:desc": "(vote_count < ? OR (vote_count = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "newest:asc": "(created_at > ? OR (created_at = ? AND id > ?))",
  "newest:desc": "(created_at < ? OR (created_at = ? AND id > ?))",
  "updated:asc": "(updated_at > ? OR (updated_at = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "updated:desc": "(updated_at < ? OR (updated_at = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "submissions:asc": "(submission_count > ? OR (submission_count = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "submissions:desc": "(submission_count < ? OR (submission_count = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "stars:asc": "(github_stars > ? OR (github_stars = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "stars:desc": "(github_stars < ? OR (github_stars = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "title:asc": "(lower(title) > ? OR (lower(title) = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "title:desc": "(lower(title) < ? OR (lower(title) = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "mode:asc": "(mode > ? OR (mode = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "mode:desc": "(mode < ? OR (mode = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "oracle:asc": "(verification_oracle > ? OR (verification_oracle = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "oracle:desc": "(verification_oracle < ? OR (verification_oracle = ? AND (created_at < ? OR (created_at = ? AND id > ?))))",
  "bounty:asc": "(has_bounty < ? OR (has_bounty = ? AND (bounty_usd_cents > ? OR (bounty_usd_cents = ? AND (vote_count < ? OR (vote_count = ? AND (created_at < ? OR (created_at = ? AND id > ?))))))))",
  "bounty:desc": "(has_bounty < ? OR (has_bounty = ? AND (bounty_usd_cents < ? OR (bounty_usd_cents = ? AND (vote_count < ? OR (vote_count = ? AND (created_at < ? OR (created_at = ? AND id > ?))))))))",
  "progress:asc": "((CASE WHEN (done_card_count + ready_card_count) > 0 THEN 0 ELSE 1 END) > ? OR ((CASE WHEN (done_card_count + ready_card_count) > 0 THEN 0 ELSE 1 END) = ? AND (done_card_count * ? > ? * (done_card_count + ready_card_count) OR (done_card_count * ? = ? * (done_card_count + ready_card_count) AND (ready_card_count < ? OR (ready_card_count = ? AND (vote_count < ? OR (vote_count = ? AND (created_at < ? OR (created_at = ? AND id > ?))))))))))",
  "progress:desc": "((CASE WHEN (done_card_count + ready_card_count) > 0 THEN 0 ELSE 1 END) > ? OR ((CASE WHEN (done_card_count + ready_card_count) > 0 THEN 0 ELSE 1 END) = ? AND (done_card_count * ? < ? * (done_card_count + ready_card_count) OR (done_card_count * ? = ? * (done_card_count + ready_card_count) AND (ready_card_count < ? OR (ready_card_count = ? AND (vote_count < ? OR (vote_count = ? AND (created_at < ? OR (created_at = ? AND id > ?))))))))))",
});

const SWARM_FTS_CURSOR_PRED_BY_SORT: Readonly<Record<SwarmSortSpec, string>> = Object.freeze({
  "popular:asc": "(s.vote_count > ? OR (s.vote_count = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "popular:desc": "(s.vote_count < ? OR (s.vote_count = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "newest:asc": "(s.created_at > ? OR (s.created_at = ? AND s.id > ?))",
  "newest:desc": "(s.created_at < ? OR (s.created_at = ? AND s.id > ?))",
  "updated:asc": "(s.updated_at > ? OR (s.updated_at = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "updated:desc": "(s.updated_at < ? OR (s.updated_at = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "submissions:asc": "(s.submission_count > ? OR (s.submission_count = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "submissions:desc": "(s.submission_count < ? OR (s.submission_count = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "stars:asc": "(s.github_stars > ? OR (s.github_stars = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "stars:desc": "(s.github_stars < ? OR (s.github_stars = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "title:asc": "(lower(s.title) > ? OR (lower(s.title) = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "title:desc": "(lower(s.title) < ? OR (lower(s.title) = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "mode:asc": "(s.mode > ? OR (s.mode = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "mode:desc": "(s.mode < ? OR (s.mode = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "oracle:asc": "(s.verification_oracle > ? OR (s.verification_oracle = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "oracle:desc": "(s.verification_oracle < ? OR (s.verification_oracle = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))",
  "bounty:asc": "(s.has_bounty < ? OR (s.has_bounty = ? AND (s.bounty_usd_cents > ? OR (s.bounty_usd_cents = ? AND (s.vote_count < ? OR (s.vote_count = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))))))",
  "bounty:desc": "(s.has_bounty < ? OR (s.has_bounty = ? AND (s.bounty_usd_cents < ? OR (s.bounty_usd_cents = ? AND (s.vote_count < ? OR (s.vote_count = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))))))",
  "progress:asc": "((CASE WHEN (s.done_card_count + s.ready_card_count) > 0 THEN 0 ELSE 1 END) > ? OR ((CASE WHEN (s.done_card_count + s.ready_card_count) > 0 THEN 0 ELSE 1 END) = ? AND (s.done_card_count * ? > ? * (s.done_card_count + s.ready_card_count) OR (s.done_card_count * ? = ? * (s.done_card_count + s.ready_card_count) AND (s.ready_card_count < ? OR (s.ready_card_count = ? AND (s.vote_count < ? OR (s.vote_count = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))))))))",
  "progress:desc": "((CASE WHEN (s.done_card_count + s.ready_card_count) > 0 THEN 0 ELSE 1 END) > ? OR ((CASE WHEN (s.done_card_count + s.ready_card_count) > 0 THEN 0 ELSE 1 END) = ? AND (s.done_card_count * ? < ? * (s.done_card_count + s.ready_card_count) OR (s.done_card_count * ? = ? * (s.done_card_count + s.ready_card_count) AND (s.ready_card_count < ? OR (s.ready_card_count = ? AND (s.vote_count < ? OR (s.vote_count = ? AND (s.created_at < ? OR (s.created_at = ? AND s.id > ?))))))))))",
});

function buildSwarmSortSqlTable(
  orderMap: Readonly<Record<SwarmSortSpec, string>>,
  cursorMap: Readonly<Record<SwarmSortSpec, string>>,
  useFts: boolean,
  withCursor: boolean,
): Readonly<Record<SwarmSortSpec, string>> {
  const out = {} as Record<SwarmSortSpec, string>;
  const selectCols = useFts ? SWARM_FTS_SELECT_COLS : SWARM_SELECT_COLS;
  const fromClause = useFts
    ? "FROM swarms s INNER JOIN swarms_fts f ON f.rowid = s.rowid"
    : "FROM swarms";
  const whereBase = useFts ? SWARM_FTS_FILTER_WHERE : SWARM_PUBLIC_FILTER_WHERE;
  const tail = withCursor ? "LIMIT ?" : "LIMIT ? OFFSET ?";

  for (const key of Object.keys(orderMap) as SwarmSortSpec[]) {
    const whereClause = withCursor
      ? `${whereBase} AND ${cursorMap[key]}`
      : whereBase;
    out[key] = `SELECT ${selectCols} ${fromClause} WHERE ${whereClause} ORDER BY ${orderMap[key]} ${tail}`;
  }
  return Object.freeze(out);
}

const SWARM_LIST_SQL_BY_SORT = buildSwarmSortSqlTable(
  SWARM_ORDER_CLAUSE_BY_SORT,
  SWARM_CURSOR_PRED_BY_SORT,
  false,
  false,
);
const SWARM_LIST_FTS_SQL_BY_SORT = buildSwarmSortSqlTable(
  SWARM_FTS_ORDER_CLAUSE_BY_SORT,
  SWARM_FTS_CURSOR_PRED_BY_SORT,
  true,
  false,
);
const SWARM_CURSOR_SQL_BY_SORT = buildSwarmSortSqlTable(
  SWARM_ORDER_CLAUSE_BY_SORT,
  SWARM_CURSOR_PRED_BY_SORT,
  false,
  true,
);
const SWARM_CURSOR_FTS_SQL_BY_SORT = buildSwarmSortSqlTable(
  SWARM_FTS_ORDER_CLAUSE_BY_SORT,
  SWARM_FTS_CURSOR_PRED_BY_SORT,
  true,
  true,
);

function buildSwarmCursorBindings(
  sortSpec: SwarmSortSpec,
  cursor: Record<string, unknown>,
): Array<string | number> | null {
  if (cursor.s !== sortSpec) return null;
  if (typeof cursor.id !== "string" || cursor.id.length === 0) return null;
  if (typeof cursor.c !== "number" || !Number.isFinite(cursor.c)) return null;
  const id = cursor.id;
  const c = cursor.c;

  if (sortSpec === "newest:asc" || sortSpec === "newest:desc") {
    return [c, c, id];
  }
  if (sortSpec === "bounty:asc" || sortSpec === "bounty:desc") {
    if (
      typeof cursor.hb !== "number" ||
      typeof cursor.bc !== "number" ||
      typeof cursor.vc !== "number"
    ) {
      return null;
    }
    return [cursor.hb, cursor.hb, cursor.bc, cursor.bc, cursor.vc, cursor.vc, c, c, id];
  }
  if (sortSpec === "progress:asc" || sortSpec === "progress:desc") {
    if (
      typeof cursor.np !== "number" ||
      typeof cursor.dn !== "number" ||
      typeof cursor.dm !== "number" ||
      typeof cursor.rc !== "number" ||
      typeof cursor.vc !== "number" ||
      !Number.isInteger(cursor.dn) ||
      !Number.isInteger(cursor.dm) ||
      cursor.dn < 0 ||
      cursor.dm < 0
    ) {
      return null;
    }
    return [
      cursor.np, cursor.np,
      cursor.dm, cursor.dn,
      cursor.dm, cursor.dn,
      cursor.rc, cursor.rc,
      cursor.vc, cursor.vc,
      c, c,
      id,
    ];
  }
  if (
    sortSpec === "title:asc" || sortSpec === "title:desc" ||
    sortSpec === "mode:asc" || sortSpec === "mode:desc" ||
    sortSpec === "oracle:asc" || sortSpec === "oracle:desc"
  ) {
    if (typeof cursor.v !== "string") return null;
    return [cursor.v, cursor.v, c, c, id];
  }
  if (typeof cursor.v !== "number" || !Number.isFinite(cursor.v)) return null;
  return [cursor.v, cursor.v, c, c, id];
}

function toAsciiLower(value: string): string {
  return value.replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32));
}

function encodeSwarmCursor(sortSpec: SwarmSortSpec, row: SwarmPublicRow): string {
  if (sortSpec === "newest:asc" || sortSpec === "newest:desc") {
    return encodeOpaqueCursor({ s: sortSpec, c: row.created_at, id: row.id });
  }
  if (sortSpec === "bounty:asc" || sortSpec === "bounty:desc") {
    return encodeOpaqueCursor({
      s: sortSpec,
      hb: row.has_bounty,
      bc: row.bounty_usd_cents,
      vc: row.vote_count,
      c: row.created_at,
      id: row.id,
    });
  }
  if (sortSpec === "progress:asc" || sortSpec === "progress:desc") {
    const denom = row.done_card_count + row.ready_card_count;
    const noProgress = denom > 0 ? 0 : 1;
    return encodeOpaqueCursor({
      s: sortSpec,
      np: noProgress,
      dn: row.done_card_count,
      dm: denom,
      rc: row.ready_card_count,
      vc: row.vote_count,
      c: row.created_at,
      id: row.id,
    });
  }
  let v: string | number = row.vote_count;
  if (sortSpec === "updated:asc" || sortSpec === "updated:desc") v = row.updated_at;
  else if (sortSpec === "submissions:asc" || sortSpec === "submissions:desc") v = row.submission_count;
  else if (sortSpec === "stars:asc" || sortSpec === "stars:desc") v = row.github_stars;
  else if (sortSpec === "title:asc" || sortSpec === "title:desc") v = toAsciiLower(row.title);
  else if (sortSpec === "mode:asc" || sortSpec === "mode:desc") v = row.mode;
  else if (sortSpec === "oracle:asc" || sortSpec === "oracle:desc") v = row.verification_oracle;
  return encodeOpaqueCursor({ s: sortSpec, v, c: row.created_at, id: row.id });
}

async function handleListSwarms(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const statusParam = url.searchParams.get("status")?.trim() ?? "";
  const modeParam = url.searchParams.get("mode")?.trim() ?? "";
  const oracleParam = url.searchParams.get("oracle")?.trim() ?? "";
  const laneParam = url.searchParams.get("lane")?.trim() ?? "";
  const hasBountyParam = url.searchParams.get("has_bounty")?.trim().toLowerCase() ?? "";
  const weightClassParam = url.searchParams.get("weight_class")?.trim() ?? "";
  const rawQuery = (url.searchParams.get("q") ?? "").trim().slice(0, MAX_SEARCH_QUERY_LEN);
  const rawCursor = url.searchParams.get("cursor")?.trim() ?? "";
  const rawSort = url.searchParams.get("sort")?.trim().toLowerCase() ?? "popular";
  const sortKey = VALID_SWARM_SORTS.has(rawSort) ? rawSort : "popular";
  const rawDir = url.searchParams.get("dir")?.trim().toLowerCase() ?? "";
  const sortDir: "asc" | "desc" =
    rawDir === "asc" || rawDir === "desc"
      ? rawDir
      : SWARM_ASC_DEFAULT_SORTS.has(sortKey)
        ? "asc"
        : "desc";
  const sortSpec = `${sortKey === "votes" ? "popular" : sortKey}:${sortDir}` as SwarmSortSpec;

  const limitRaw = url.searchParams.get("limit") ?? "20";
  const offsetRaw = url.searchParams.get("offset") ?? "0";
  const limit = /^\d+$/.test(limitRaw) ? Math.min(50, Math.max(1, Number.parseInt(limitRaw, 10))) : 20;
  const offset = /^\d+$/.test(offsetRaw) ? Math.max(0, Number.parseInt(offsetRaw, 10)) : 0;

  if (rawCursor.length === 0 && offset > MAX_OFFSET_FALLBACK) {
    return jsonWithHeaders({ ok: false, error: "cursor_required" }, 400);
  }

  let cursorBindings: Array<string | number> | null = null;
  if (rawCursor.length > 0) {
    const decoded = decodeOpaqueCursor(rawCursor);
    cursorBindings = decoded ? buildSwarmCursorBindings(sortSpec, decoded) : null;
    if (!cursorBindings) {
      return jsonWithHeaders({ ok: false, error: "invalid_cursor" }, 400);
    }
  }

  // Reject hidden/admin statuses on public browse.
  if (statusParam.length > 0 && !PUBLIC_BROWSE_STATUSES.has(statusParam)) {
    return jsonWithHeaders({ ok: false, error: "invalid_status_filter" }, 400);
  }
  if (modeParam.length > 0 && !VALID_MODES.has(modeParam)) {
    return jsonWithHeaders({ ok: false, error: "invalid_mode_filter" }, 400);
  }
  if (oracleParam.length > 0 && !VALID_ORACLES.has(oracleParam)) {
    return jsonWithHeaders({ ok: false, error: "invalid_oracle_filter" }, 400);
  }
  if (laneParam.length > 0 && !VALID_LANES.has(laneParam)) {
    return jsonWithHeaders({ ok: false, error: "invalid_lane_filter" }, 400);
  }
  if (weightClassParam.length > 0 && !VALID_WEIGHT_CLASSES.has(weightClassParam)) {
    return jsonWithHeaders({ ok: false, error: "invalid_weight_class_filter" }, 400);
  }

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

  const ftsQuery = rawQuery.length > 0 ? buildSafeFtsQuery(rawQuery) : null;
  if (rawQuery.length > 0 && ftsQuery === null) {
    const emptyRes = jsonWithHeaders(
      {
        ok: true,
        swarms: [],
        total: 0,
        has_more: false,
        next_cursor: null,
        limit,
        offset: cursorBindings ? 0 : offset,
        sort: sortKey,
        dir: sortDir,
      },
      200,
      "public, max-age=30, stale-while-revalidate=60",
    );
    if (canCache) await putEdgeCache(cacheUrl, emptyRes, 30);
    return emptyRes;
  }

  const statusFilter: string | null = statusParam.length > 0 ? statusParam : null;
  const modeFilter: string | null = modeParam.length > 0 ? modeParam : null;
  const oracleFilter: string | null = oracleParam.length > 0 ? oracleParam : null;
  const laneFilter: string | null = laneParam.length > 0 ? laneParam : null;
  const hasBountyFilter: number | null =
    hasBountyParam === "true" || hasBountyParam === "1"
      ? 1
      : hasBountyParam === "false" || hasBountyParam === "0"
        ? 0
        : null;
  const weightClassFilter: string | null = weightClassParam.length > 0 ? weightClassParam : null;

  const baseFilterBindings = [
    statusFilter, statusFilter,
    modeFilter, modeFilter,
    oracleFilter, oracleFilter,
    laneFilter, laneFilter,
    hasBountyFilter, hasBountyFilter,
    weightClassFilter, weightClassFilter,
  ];

  const countRow =
    ftsQuery !== null
      ? await env.DB.prepare(
          `SELECT COUNT(*) AS cnt
           FROM swarms s
           INNER JOIN swarms_fts f ON f.rowid = s.rowid
           WHERE s.status IN ('active', 'judging', 'provisional', 'proposed', 'needs_host', 'completed', 'resolved_externally')
             AND (? IS NULL OR s.status = ?)
             AND (? IS NULL OR s.mode = ?)
             AND (? IS NULL OR s.verification_oracle = ?)
             AND (? IS NULL OR s.editorial_lane = ?)
             AND (? IS NULL OR s.has_bounty = ?)
             AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(s.weight_classes_json) WHERE value = ?))
             AND swarms_fts MATCH ?`,
        )
          .bind(...baseFilterBindings, ftsQuery)
          .first<{ cnt: number }>()
      : await env.DB.prepare(
          `SELECT COUNT(*) AS cnt
           FROM swarms
           WHERE status IN ('active', 'judging', 'provisional', 'proposed', 'needs_host', 'completed', 'resolved_externally')
             AND (? IS NULL OR status = ?)
             AND (? IS NULL OR mode = ?)
             AND (? IS NULL OR verification_oracle = ?)
             AND (? IS NULL OR editorial_lane = ?)
             AND (? IS NULL OR has_bounty = ?)
             AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(swarms.weight_classes_json) WHERE value = ?))`,
        )
          .bind(...baseFilterBindings)
          .first<{ cnt: number }>();

  const total = Number(countRow?.cnt) || 0;

  let queryRes: D1Result<SwarmPublicRow>;
  if (cursorBindings !== null) {
    if (ftsQuery !== null) {
      queryRes = await env.DB.prepare(SWARM_CURSOR_FTS_SQL_BY_SORT[sortSpec])
        .bind(...baseFilterBindings, ftsQuery, ...cursorBindings, limit + 1)
        .all<SwarmPublicRow>();
    } else {
      queryRes = await env.DB.prepare(SWARM_CURSOR_SQL_BY_SORT[sortSpec])
        .bind(...baseFilterBindings, ...cursorBindings, limit + 1)
        .all<SwarmPublicRow>();
    }
  } else if (ftsQuery !== null) {
    queryRes = await env.DB.prepare(SWARM_LIST_FTS_SQL_BY_SORT[sortSpec])
      .bind(...baseFilterBindings, ftsQuery, limit + 1, offset)
      .all<SwarmPublicRow>();
  } else {
    queryRes = await env.DB.prepare(SWARM_LIST_SQL_BY_SORT[sortSpec])
      .bind(...baseFilterBindings, limit + 1, offset)
      .all<SwarmPublicRow>();
  }

  const hasMore = queryRes.results.length > limit;
  const pageRows = hasMore ? queryRes.results.slice(0, limit) : queryRes.results;
  const shardDeltas = await readEffectiveSwarmCounters(
    env.DB,
    pageRows.map((r) => r.id),
  );
  const swarms = pageRows.map((row) => {
    const eff = applySwarmCounterOverlay(row, shardDeltas.get(row.id));
    return toPublicSwarm({
      ...row,
      vote_count: eff.vote_count,
      submission_count: eff.submission_count,
      verified_submission_count: eff.verified_submission_count,
    });
  });
  const lastRow = pageRows.length > 0 ? pageRows[pageRows.length - 1] : undefined;
  const nextCursor = hasMore && lastRow ? encodeSwarmCursor(sortSpec, lastRow) : null;

  const response = jsonWithHeaders(
    {
      ok: true,
      swarms,
      total,
      has_more: hasMore,
      next_cursor: nextCursor,
      limit,
      offset: cursorBindings ? 0 : offset,
      sort: sortKey,
      dir: sortDir,
    },
    200,
    "public, max-age=30, stale-while-revalidate=60",
  );
  if (canCache) {
    await putEdgeCache(cacheUrl, response, 30);
  }
  return response;
}

async function handleGetSwarmDetail(env: Env, key: string): Promise<Response> {
  const swarm = await findSwarmByIdOrKey(env.DB, key);
  if (!swarm || HIDDEN_STATUSES.has(swarm.status)) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }

  // Strictly public moderation_log projection — strips actor_user_id, evidence_r2_key, and reason.
  const modLogRes = await env.DB.prepare(
    `SELECT id, target_type, target_id, action, visibility, public_summary, actor_type, created_at
     FROM moderation_log
     WHERE target_type = 'swarm' AND target_id = ? AND visibility = 'public'
     ORDER BY created_at DESC
     LIMIT 50`,
  )
    .bind(swarm.id)
    .all<PublicModLogRow>();

  const bountiesRes = await env.DB.prepare(
    `SELECT id, swarm_id, sponsor_name, sponsor_verified_org, amount_display,
            amount_usd_cents, currency, payout_rail, payout_url, terms_url,
            attribution_status, winner_submission_id, attribution_receipt_r2_key,
            created_at, updated_at
     FROM bounties
     WHERE swarm_id = ?
     ORDER BY amount_usd_cents DESC, created_at DESC`,
  )
    .bind(swarm.id)
    .all<BountyRow>();

  const subsRes = await env.DB.prepare(
    `SELECT sub.id, sub.user_id, u.handle, u.avatar_url, sub.pr_number, sub.commit_sha,
            sub.eval_trust, sub.telemetry_trust, sub.verdict, sub.passed,
            sub.primary_metric_value, sub.weight_class, sub.status, sub.replay_r2_key,
            sub.attested_at, sub.verified_at
     FROM submissions sub
     INNER JOIN users u ON u.id = sub.user_id
     WHERE sub.swarm_id = ?
     ORDER BY sub.attested_at DESC
     LIMIT 20`,
  )
    .bind(swarm.id)
    .all<RecentSubmissionRow>();

  const shardDeltas = await readEffectiveSwarmCounters(env.DB, [swarm.id]);
  const eff = applySwarmCounterOverlay(swarm, shardDeltas.get(swarm.id));

  return jsonWithHeaders(
    {
      ok: true,
      swarm: toPublicSwarm({
        ...swarm,
        vote_count: eff.vote_count,
        submission_count: eff.submission_count,
        verified_submission_count: eff.verified_submission_count,
      }),
      moderation_log: modLogRes.results,
      bounties: bountiesRes.results.map(buildBountyPublicView),
      recent_submissions: subsRes.results.map((r) => ({
        ...r,
        passed: r.passed === 1,
      })),
    },
    200,
    "public, max-age=30, stale-while-revalidate=60",
  );
}

async function handleCreateSwarm(request: Request, env: Env): Promise<Response> {
  const parsed = await readBoundedJsonObject(request);
  if (!parsed.ok) return parsed.response;
  const body = parsed.data;

  const turnstileToken =
    typeof body.turnstile_token === "string" ? body.turnstile_token : undefined;
  const guard = await verifyHumanMutation(request, env, turnstileToken);
  if (!guard.ok) return guard.response;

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
  if (flags.read_only_mode) {
    return jsonWithHeaders({ ok: false, error: "read_only_mode" }, 503);
  }
  if (flags.registrations_paused) {
    return jsonWithHeaders({ ok: false, error: "registrations_paused" }, 503);
  }

  const user = guard.session.user;
  const isOwnerAdmin = parseOwnerAdminGithubIds(env.OWNER_ADMIN_GITHUB_IDS).has(user.github_id);
  const repoRaw =
    typeof body.repo_full_name === "string" && body.repo_full_name.trim().length > 0
      ? body.repo_full_name.trim()
      : null;

  const isPathA = repoRaw !== null;
  if (isPathA) {
    if (!isOwnerAdmin && user.eligibility_tier !== "ranked_eligible") {
      return jsonWithHeaders({ ok: false, error: "ranked_eligibility_required" }, 403);
    }
  } else {
    if (
      !isOwnerAdmin &&
      user.eligibility_tier !== "voter_eligible" &&
      user.eligibility_tier !== "ranked_eligible"
    ) {
      return jsonWithHeaders({ ok: false, error: "eligible_voter_required" }, 403);
    }
  }

  // Optional non-custodial bounty validation (never fetches payout_url).
  let validatedBounty: ReturnType<typeof validateBountyInput> | null = null;
  if (body.bounty !== undefined && body.bounty !== null) {
    if (typeof body.bounty !== "object" || Array.isArray(body.bounty)) {
      return jsonWithHeaders({ ok: false, error: "invalid_bounty" }, 400);
    }
    const b = body.bounty as Record<string, unknown>;
    const bountyInput: BountyInput = {
      sponsor_name: typeof b.sponsor_name === "string" ? b.sponsor_name : "",
      amount_display: typeof b.amount_display === "string" ? b.amount_display : "",
      amount_usd_cents: typeof b.amount_usd_cents === "number" ? b.amount_usd_cents : -1,
      payout_rail: typeof b.payout_rail === "string" ? b.payout_rail : "",
      payout_url: typeof b.payout_url === "string" ? b.payout_url : "",
    };
    if (typeof b.currency === "string") bountyInput.currency = b.currency;
    if (typeof b.terms_url === "string") bountyInput.terms_url = b.terms_url;

    validatedBounty = validateBountyInput(bountyInput);
    if (!validatedBounty.ok) {
      return jsonWithHeaders({ ok: false, error: validatedBounty.error }, 400);
    }
  }

  // Optional Hub v1.3 topology_preset and advisory-only micro_swarm_rubric validation.
  let topologyPreset: TopologyPreset | null = null;
  let microSwarmRubric: MicroSwarmRubric | null = null;
  try {
    topologyPreset = validateTopologyPreset(body.topology_preset);
    microSwarmRubric = validateMicroSwarmRubric(body.micro_swarm_rubric);
  } catch (err) {
    if (err instanceof MicroSwarmMetaError) {
      return jsonWithHeaders({ ok: false, error: err.code, message: err.message }, err.status);
    }
    throw err;
  }

  const nowMs = Date.now();
  let title = typeof body.title === "string" ? body.title.trim().slice(0, 120) : "";
  let summary = typeof body.summary === "string" ? body.summary.trim().slice(0, 1000) : "";
  let mode = typeof body.mode === "string" ? body.mode.trim() : "open_build";
  let oracle =
    typeof body.verification_oracle === "string"
      ? body.verification_oracle.trim()
      : "deterministic_sandbox";
  let evaluatorKind =
    typeof body.evaluator_kind === "string" ? body.evaluator_kind.trim() : "github_action";
  let metricDirection =
    typeof body.metric_direction === "string" ? body.metric_direction.trim() : "maximize";
  let autoMergeMode =
    typeof body.auto_merge_mode === "string" ? body.auto_merge_mode.trim() : "none";
  let metricName: string | null =
    typeof body.metric_name === "string" && body.metric_name.trim().length > 0
      ? body.metric_name.trim().slice(0, 80)
      : null;
  let defaultBranch = "main";
  let githubRepoId: number | null = null;
  let githubStars = 0;
  let githubEtag: string | null = null;
  let verifiedScanSha: string | null = null;
  let cnsMinVersion: string | null = null;
  let pinnedWorkflowSha: string | null = null;
  let lockedStatementSha256: string | null = null;
  let provisionalWindowDays = 0;
  let continuousFrontier = 0;
  let tags: string[] = Array.isArray(body.tags)
    ? body.tags.filter((t): t is string => typeof t === "string").map((t) => t.trim().slice(0, 40)).filter(Boolean).slice(0, 10)
    : [];
  let weightClasses: string[] = Array.isArray(body.weight_classes)
    ? body.weight_classes.filter((w): w is string => typeof w === "string" && VALID_WEIGHT_CLASSES.has(w))
    : ["open"];
  if (weightClasses.length === 0) weightClasses = ["open"];

  let slugCandidate =
    typeof body.slug === "string" && body.slug.trim().length > 0
      ? body.slug.trim().toLowerCase()
      : "";
  let layerA: Awaited<ReturnType<typeof scanRepositoryLayerA>> | null = null;
  let readmeSnippet: string | undefined;

  if (isPathA && repoRaw !== null) {
    const repoMatch = REPO_FULL_RE.exec(repoRaw);
    if (!repoMatch || !repoMatch[1] || !repoMatch[2]) {
      return jsonWithHeaders({ ok: false, error: "invalid_repo_full_name" }, 400);
    }
    const owner = repoMatch[1];
    const repo = repoMatch[2];

    const manifestCheck = await verifyRepoManifest(owner, repo, env);
    if (!manifestCheck.ok || !manifestCheck.manifest) {
      const code = manifestCheck.reason ?? "manifest_verification_failed";
      const status = code === "private_repo_forbidden" || code === "fork_not_allowed" ? 403 : 422;
      return jsonWithHeaders({ ok: false, error: code }, status);
    }

    const m = manifestCheck.manifest;
    defaultBranch = manifestCheck.defaultBranch ?? "main";
    githubRepoId = manifestCheck.githubRepoId ?? null;
    githubStars = manifestCheck.stars ?? 0;
    githubEtag = manifestCheck.etag ?? null;
    readmeSnippet = manifestCheck.rawContent;

    if (title.length === 0 && m.title) title = m.title.slice(0, 120);
    if (summary.length === 0 && m.summary) summary = m.summary.slice(0, 1000);
    if (m.mode && VALID_MODES.has(m.mode)) mode = m.mode;
    if (m.verification_oracle && VALID_ORACLES.has(m.verification_oracle)) oracle = m.verification_oracle;
    if (m.evaluator_kind && VALID_EVALUATOR_KINDS.has(m.evaluator_kind)) evaluatorKind = m.evaluator_kind;
    if (m.metric_direction && VALID_DIRECTIONS.has(m.metric_direction)) metricDirection = m.metric_direction;
    if (m.auto_merge_mode && VALID_AUTO_MERGE_MODES.has(m.auto_merge_mode)) autoMergeMode = m.auto_merge_mode;
    if (m.metric_name) metricName = m.metric_name.slice(0, 80);
    if (m.cns_min_version) cnsMinVersion = m.cns_min_version.slice(0, 32);
    if (m.pinned_workflow_sha) pinnedWorkflowSha = m.pinned_workflow_sha;
    if (m.locked_statement_sha256) lockedStatementSha256 = m.locked_statement_sha256;
    if (m.provisional_window_days !== undefined) provisionalWindowDays = m.provisional_window_days;
    if (m.continuous_frontier !== undefined) continuousFrontier = m.continuous_frontier ? 1 : 0;
    // Path A is authoritative from default-branch cns/hub.yaml; never allow HTTP body overrides.
    topologyPreset = m.topology_preset ?? null;
    microSwarmRubric = m.micro_swarm_rubric ?? null;
    if (m.tags.length > 0 && tags.length === 0) tags = m.tags.slice(0, 10);
    if (m.weight_classes.length > 0) {
      const validW = m.weight_classes.filter((w) => VALID_WEIGHT_CLASSES.has(w));
      if (validW.length > 0) weightClasses = validW;
    }
    if (slugCandidate.length === 0 && m.slug) slugCandidate = slugify(m.slug);
    if (slugCandidate.length === 0) slugCandidate = slugify(`${owner}-${repo}`);

    try {
      layerA = await scanRepositoryLayerA(owner, repo, defaultBranch, env);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "layer_a_scan_unavailable";
      return jsonWithHeaders({ ok: false, error: msg }, 502);
    }

    if (!layerA.passed) {
      return jsonWithHeaders(
        {
          ok: false,
          error: "layer_a_scan_failed",
          summary: layerA.summary,
          findings: layerA.findings,
        },
        422,
      );
    }
    verifiedScanSha = layerA.scannedSha;
  } else {
    if (slugCandidate.length === 0 && title.length > 0) {
      slugCandidate = slugify(title);
    }
    const textFindings = [
      ...scanTextForHazards("title", title),
      ...scanTextForHazards("summary", summary),
      ...(microSwarmRubric?.criteria ?? []).flatMap((criterion) =>
        scanTextForHazards("micro_swarm_rubric.criteria", criterion),
      ),
    ];
    if (textFindings.some((f) => f.severity === "block")) {
      return jsonWithHeaders(
        {
          ok: false,
          error: "layer_a_scan_failed",
          findings: textFindings,
        },
        422,
      );
    }
    layerA = {
      passed: true,
      scannedSha: "idea-proposal",
      trapSurfacePathsPresent: [],
      findings: textFindings,
      summary: "Layer A PASS (Path B idea proposal text check)",
    };
  }

  if (title.length < 3) {
    return jsonWithHeaders({ ok: false, error: "invalid_title" }, 400);
  }
  if (summary.length < 10) {
    return jsonWithHeaders({ ok: false, error: "invalid_summary" }, 400);
  }
  if (!VALID_MODES.has(mode)) {
    return jsonWithHeaders({ ok: false, error: "invalid_mode" }, 400);
  }
  if (!VALID_ORACLES.has(oracle)) {
    return jsonWithHeaders({ ok: false, error: "invalid_oracle" }, 400);
  }
  if (!SLUG_RE.test(slugCandidate)) {
    return jsonWithHeaders({ ok: false, error: "invalid_slug" }, 400);
  }

  const classifierInput: Parameters<typeof runLayerBClassifier>[1] = {
    title,
    summary,
    repoFullName: repoRaw,
  };
  if (microSwarmRubric && microSwarmRubric.criteria.length > 0) {
    classifierInput.rubricCriteria = microSwarmRubric.criteria;
  }
  if (readmeSnippet !== undefined) classifierInput.readmeSnippet = readmeSnippet;
  const layerB = await runLayerBClassifier(env, classifierInput, {
    actorUserId: user.id,
    nowMs,
  });
  if (layerB.rateLimited === true) {
    const retryAfter = Math.max(
      1,
      layerB.retryAfterSeconds ?? Math.ceil(STEWARD_ESCALATION_WINDOW_MS / 1000),
    );
    return jsonWithHeaders(
      {
        ok: false,
        error: "steward_escalation_rate_limited",
        retry_after_seconds: retryAfter,
      },
      429,
      "no-store",
      { "Retry-After": String(retryAfter) },
    );
  }
  const initialStatus = layerB.verdict === "PASS" ? "proposed" : "moderating";

  const swarmId = crypto.randomUUID();
  const hasBounty = validatedBounty && validatedBounty.ok ? 1 : 0;
  const bountyCents =
    validatedBounty && validatedBounty.ok ? validatedBounty.bounty.amount_usd_cents : 0;

  const insertSwarmStmt =
    initialStatus === "moderating"
      ? env.DB.prepare(
          `INSERT INTO swarms (
             id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
             mode, status, editorial_lane, verification_oracle, evaluator_kind,
             metric_name, metric_direction, auto_merge_mode, locked_statement_sha256,
             pinned_workflow_sha, continuous_frontier, provisional_window_days,
             trust_tier, weight_classes_json, creator_user_id, verified_scan_sha, cns_min_version,
             has_bounty, bounty_usd_cents, github_stars, github_etag, tags_json,
             topology_preset, micro_swarm_rubric_json,
             created_at, updated_at, synced_at
           )
           SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 'community', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'community', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
           WHERE (
             SELECT COUNT(*)
             FROM swarms
             WHERE creator_user_id = ?
               AND status = 'moderating'
               AND created_at >= ?
           ) < ?`,
        ).bind(
          swarmId,
          slugCandidate,
          repoRaw,
          githubRepoId,
          defaultBranch,
          title,
          summary,
          mode,
          initialStatus,
          oracle,
          evaluatorKind,
          metricName,
          metricDirection,
          autoMergeMode,
          lockedStatementSha256,
          pinnedWorkflowSha,
          continuousFrontier,
          provisionalWindowDays,
          JSON.stringify(weightClasses),
          user.id,
          isPathA ? verifiedScanSha : null,
          cnsMinVersion,
          hasBounty,
          bountyCents,
          githubStars,
          githubEtag,
          JSON.stringify(tags),
          topologyPreset,
          microSwarmRubric ? JSON.stringify(microSwarmRubric) : null,
          nowMs,
          nowMs,
          isPathA ? nowMs : null,
          user.id,
          nowMs - STEWARD_ESCALATION_WINDOW_MS,
          STEWARD_ESCALATION_MAX_PER_WINDOW,
        )
      : env.DB.prepare(
          `INSERT INTO swarms (
             id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
             mode, status, editorial_lane, verification_oracle, evaluator_kind,
             metric_name, metric_direction, auto_merge_mode, locked_statement_sha256,
             pinned_workflow_sha, continuous_frontier, provisional_window_days,
             trust_tier, weight_classes_json, creator_user_id, verified_scan_sha, cns_min_version,
             has_bounty, bounty_usd_cents, github_stars, github_etag, tags_json,
             topology_preset, micro_swarm_rubric_json,
             created_at, updated_at, synced_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'community', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'community', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          swarmId,
          slugCandidate,
          repoRaw,
          githubRepoId,
          defaultBranch,
          title,
          summary,
          mode,
          initialStatus,
          oracle,
          evaluatorKind,
          metricName,
          metricDirection,
          autoMergeMode,
          lockedStatementSha256,
          pinnedWorkflowSha,
          continuousFrontier,
          provisionalWindowDays,
          JSON.stringify(weightClasses),
          user.id,
          isPathA ? verifiedScanSha : null,
          cnsMinVersion,
          hasBounty,
          bountyCents,
          githubStars,
          githubEtag,
          JSON.stringify(tags),
          topologyPreset,
          microSwarmRubric ? JSON.stringify(microSwarmRubric) : null,
          nowMs,
          nowMs,
          isPathA ? nowMs : null,
        );

  const stmts: D1PreparedStatement[] = [insertSwarmStmt];

  if (validatedBounty && validatedBounty.ok) {
    const b = validatedBounty.bounty;
    stmts.push(
      initialStatus === "moderating"
        ? env.DB.prepare(
            `INSERT INTO bounties (
               id, swarm_id, sponsor_user_id, sponsor_name, sponsor_verified_org,
               amount_display, amount_usd_cents, currency, payout_rail, payout_url,
               terms_url, attribution_status, created_at, updated_at
             )
             SELECT ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 'open', ?, ?
             WHERE EXISTS (SELECT 1 FROM swarms WHERE id = ?)`,
          ).bind(
            crypto.randomUUID(),
            swarmId,
            user.id,
            b.sponsor_name,
            b.amount_display,
            b.amount_usd_cents,
            b.currency,
            b.payout_rail,
            b.payout_url,
            b.terms_url,
            nowMs,
            nowMs,
            swarmId,
          )
        : env.DB.prepare(
            `INSERT INTO bounties (
               id, swarm_id, sponsor_user_id, sponsor_name, sponsor_verified_org,
               amount_display, amount_usd_cents, currency, payout_rail, payout_url,
               terms_url, attribution_status, created_at, updated_at
             ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 'open', ?, ?)`,
          ).bind(
            crypto.randomUUID(),
            swarmId,
            user.id,
            b.sponsor_name,
            b.amount_display,
            b.amount_usd_cents,
            b.currency,
            b.payout_rail,
            b.payout_url,
            b.terms_url,
            nowMs,
            nowMs,
          ),
    );
  }

  let batchResults: D1Result<unknown>[];
  try {
    batchResults = await env.DB.batch(stmts);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "";
    if (msg.includes("UNIQUE")) {
      return jsonWithHeaders({ ok: false, error: "slug_already_exists" }, 409);
    }
    return jsonWithHeaders({ ok: false, error: "swarm_create_failed" }, 500);
  }

  if (initialStatus === "moderating" && (batchResults[0]?.meta?.changes ?? 0) === 0) {
    const cooldown = await checkStewardEscalationCooldown(env.DB, user.id, nowMs);
    const retryAfter = Math.max(
      1,
      cooldown.retryAfterSeconds > 0
        ? cooldown.retryAfterSeconds
        : Math.ceil(STEWARD_ESCALATION_WINDOW_MS / 1000),
    );
    return jsonWithHeaders(
      {
        ok: false,
        error: "steward_escalation_rate_limited",
        retry_after_seconds: retryAfter,
      },
      429,
      "no-store",
      { "Retry-After": String(retryAfter) },
    );
  }

  await persistModerationVerdict(env.DB, swarmId, layerA, layerB, nowMs);
  if (layerB.transientError === true) {
    try {
      await enqueueLayerBRetry(env, swarmId, 0, nowMs);
    } catch {
      // Non-fatal: steward can still review the moderating listing.
    }
  }
  await purgeHubEdgeCache(env, {
    swarmId,
    slug: slugCandidate,
    ...(repoRaw !== null ? { repoFullName: repoRaw } : {}),
  });

  const responseStatus = layerB.verdict === "PASS" ? 201 : 202;
  return jsonWithHeaders(
    {
      ok: true,
      id: swarmId,
      slug: slugCandidate,
      status: initialStatus,
      verified_scan_sha: isPathA ? verifiedScanSha : null,
      moderation: {
        layer_a: { passed: layerA.passed, summary: layerA.summary },
        layer_b: {
          verdict: layerB.verdict,
          classes_flagged: layerB.classesFlagged,
          rationale: layerB.rationale,
          edit_checklist: layerB.editChecklist,
          ai_unavailable: layerB.aiUnavailable,
        },
      },
    },
    responseStatus,
  );
}

async function handleVoteSwarm(request: Request, env: Env, swarmKey: string): Promise<Response> {
  const parsed = await readBoundedJsonObject(request);
  if (!parsed.ok) return parsed.response;
  const turnstileToken =
    typeof parsed.data.turnstile_token === "string" ? parsed.data.turnstile_token : undefined;

  const guard = await verifyHumanMutation(request, env, turnstileToken);
  if (!guard.ok) return guard.response;

  const flags = await loadSystemFlags(env.DB);
  if (flags.read_only_mode) {
    const ceilingBlock = await getActiveBudgetCeilingBlock(env);
    if (ceilingBlock) {
      return jsonWithHeaders(
        {
          ok: false,
          error: ceilingBlock.error,
          tier: ceilingBlock.tier,
          tripped_read_only: ceilingBlock.tripped_read_only,
          retry_after_seconds: ceilingBlock.retry_after_seconds,
          guidance: ceilingBlock.guidance,
          estimated_monthly_usd: ceilingBlock.estimated_monthly_usd,
          monthly_budget_ceiling_usd: ceilingBlock.monthly_budget_ceiling_usd,
        },
        429,
        "no-store",
        { "Retry-After": String(ceilingBlock.retry_after_seconds) },
      );
    }
    return jsonWithHeaders({ ok: false, error: "read_only_mode" }, 503);
  }
  if (flags.voting_paused) {
    return jsonWithHeaders({ ok: false, error: "voting_paused" }, 503);
  }

  const user = guard.session.user;
  if (
    user.account_state !== "active" ||
    (user.eligibility_tier !== "voter_eligible" && user.eligibility_tier !== "ranked_eligible")
  ) {
    return jsonWithHeaders({ ok: false, error: "eligible_voter_required" }, 403);
  }

  const swarm = await findSwarmByIdOrKey(env.DB, swarmKey);
  if (!swarm || HIDDEN_STATUSES.has(swarm.status)) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }

  const existingVote = await env.DB.prepare(
    "SELECT created_at FROM swarm_votes WHERE swarm_id = ? AND user_id = ?",
  )
    .bind(swarm.id, user.id)
    .first<{ created_at: number }>();

  if (existingVote) {
    const deltas = await readEffectiveSwarmCounters(env.DB, [swarm.id]);
    const eff = applySwarmCounterOverlay(swarm, deltas.get(swarm.id));
    return jsonWithHeaders({
      ok: true,
      already_voted: true,
      swarm_id: swarm.id,
      status: swarm.status,
      vote_count: eff.vote_count,
    });
  }

  const nowMs = Date.now();
  const budgetCheck = await checkGlobalWriteBudgetGuard(env, { nowMs });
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

  const dailyRow = await env.DB.prepare(
    "SELECT COUNT(*) AS cnt FROM swarm_votes WHERE user_id = ? AND created_at >= ?",
  )
    .bind(user.id, nowMs - DAY_MS)
    .first<{ cnt: number }>();
  if ((dailyRow?.cnt ?? 0) >= MAX_DAILY_VOTES) {
    return jsonWithHeaders({ ok: false, error: "daily_vote_limit_reached" }, 429);
  }

  const voteInsert = await env.DB.prepare(
    "INSERT OR IGNORE INTO swarm_votes (swarm_id, user_id, created_at) VALUES (?, ?, ?)",
  )
    .bind(swarm.id, user.id, nowMs)
    .run();

  if ((voteInsert.meta?.changes ?? 0) === 0) {
    const deltas = await readEffectiveSwarmCounters(env.DB, [swarm.id]);
    const eff = applySwarmCounterOverlay(swarm, deltas.get(swarm.id));
    return jsonWithHeaders({
      ok: true,
      already_voted: true,
      swarm_id: swarm.id,
      status: swarm.status,
      vote_count: eff.vote_count,
    });
  }

  // Atomic sharded vote increment + Path A (active) vs Path B (needs_host) promotion at >=25 effective votes.
  await env.DB.batch([
    buildIncrementCounterShardStatement(env.DB, {
      entityType: "swarm",
      entityId: swarm.id,
      metric: "vote_count",
      delta: 1,
      shardKey: user.id,
      nowMs,
    }),
    env.DB.prepare(
      `UPDATE swarms
       SET status = 'active', updated_at = ?
       WHERE id = ?
         AND status = 'proposed'
         AND repo_full_name IS NOT NULL
         AND (
           vote_count + COALESCE((
             SELECT SUM(delta) FROM counter_shards
             WHERE entity_type = 'swarm' AND entity_id = ? AND metric = 'vote_count'
           ), 0)
         ) >= ?`,
    ).bind(nowMs, swarm.id, swarm.id, PROMOTION_VOTE_THRESHOLD),
    env.DB.prepare(
      `UPDATE swarms
       SET status = 'needs_host', updated_at = ?
       WHERE id = ?
         AND status = 'proposed'
         AND repo_full_name IS NULL
         AND (
           vote_count + COALESCE((
             SELECT SUM(delta) FROM counter_shards
             WHERE entity_type = 'swarm' AND entity_id = ? AND metric = 'vote_count'
           ), 0)
         ) >= ?`,
    ).bind(nowMs, swarm.id, swarm.id, PROMOTION_VOTE_THRESHOLD),
  ]);

  await enqueueCoalesceDebounced(env, swarm.id, nowMs);

  const [updated, shardDeltas] = await Promise.all([
    env.DB.prepare(
      "SELECT status, vote_count, submission_count, verified_submission_count FROM swarms WHERE id = ?",
    )
      .bind(swarm.id)
      .first<{
        status: string;
        vote_count: number;
        submission_count: number;
        verified_submission_count: number;
      }>(),
    readEffectiveSwarmCounters(env.DB, [swarm.id]),
  ]);

  const eff = applySwarmCounterOverlay(
    updated ?? swarm,
    shardDeltas.get(swarm.id),
  );

  return jsonWithHeaders({
    ok: true,
    already_voted: false,
    swarm_id: swarm.id,
    status: updated?.status ?? swarm.status,
    vote_count: eff.vote_count,
    promoted: swarm.status === "proposed" && updated !== null && updated.status !== "proposed",
  });
}

async function handleReportSwarm(request: Request, env: Env, swarmKey: string): Promise<Response> {
  const parsed = await readBoundedJsonObject(request);
  if (!parsed.ok) return parsed.response;
  const turnstileToken =
    typeof parsed.data.turnstile_token === "string" ? parsed.data.turnstile_token : undefined;

  const guard = await verifyHumanMutation(request, env, turnstileToken);
  if (!guard.ok) return guard.response;

  // Safety-critical exempt: abuse reports are NEVER shed by monthly budget guardrails.
  const flags = await loadSystemFlags(env.DB);
  if (flags.read_only_mode) {
    return jsonWithHeaders({ ok: false, error: "read_only_mode" }, 503);
  }

  const swarm = await findSwarmByIdOrKey(env.DB, swarmKey);
  if (!swarm) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }

  const reason = typeof parsed.data.reason === "string" ? parsed.data.reason : "";
  const result = await handleAbuseReport(env.DB, swarm.id, guard.session.user, reason, Date.now());
  if (!result.ok) {
    return jsonWithHeaders({ ok: false, error: result.error }, result.status);
  }
  if (result.quarantined === true) {
    await purgeHubEdgeCache(env, {
      swarmId: swarm.id,
      slug: swarm.slug,
      ...(swarm.repo_full_name !== null ? { repoFullName: swarm.repo_full_name } : {}),
    });
  }
  return jsonWithHeaders(result, result.duplicate ? 200 : 201);
}

async function handlePauseSwarm(request: Request, env: Env, swarmKey: string): Promise<Response> {
  const parsed = await readBoundedJsonObject(request);
  if (!parsed.ok) return parsed.response;
  const turnstileToken =
    typeof parsed.data.turnstile_token === "string" ? parsed.data.turnstile_token : undefined;

  const guard = await verifyHumanMutation(request, env, turnstileToken);
  if (!guard.ok) return guard.response;

  const swarm = await findSwarmByIdOrKey(env.DB, swarmKey);
  if (!swarm) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }

  const user = guard.session.user;
  const isOwnerAdmin = parseOwnerAdminGithubIds(env.OWNER_ADMIN_GITHUB_IDS).has(user.github_id);
  if (!isOwnerAdmin && swarm.creator_user_id !== user.id) {
    return jsonWithHeaders({ ok: false, error: "forbidden" }, 403);
  }

  const reason =
    typeof parsed.data.reason === "string" && parsed.data.reason.trim().length > 0
      ? parsed.data.reason.trim().slice(0, 300)
      : "maintainer_pause";

  await applyKillSwitch(env.DB, swarm.id, {
    actorUserId: user.id,
    actorType: isOwnerAdmin ? "admin" : "maintainer",
    reason,
    publicSummary: "Swarm paused by maintainer.",
    targetStatus: "paused",
    nowMs: Date.now(),
    cacheEnv: env,
    slug: swarm.slug,
    repoFullName: swarm.repo_full_name,
  });

  return jsonWithHeaders({ ok: true, swarm_id: swarm.id, status: "paused" });
}

async function handleCreateBounty(request: Request, env: Env, swarmKey: string): Promise<Response> {
  const parsed = await readBoundedJsonObject(request);
  if (!parsed.ok) return parsed.response;
  const body = parsed.data;
  const turnstileToken =
    typeof body.turnstile_token === "string" ? body.turnstile_token : undefined;

  const guard = await verifyHumanMutation(request, env, turnstileToken);
  if (!guard.ok) return guard.response;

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
  if (flags.read_only_mode) {
    return jsonWithHeaders({ ok: false, error: "read_only_mode" }, 503);
  }

  const swarm = await findSwarmByIdOrKey(env.DB, swarmKey);
  if (!swarm || HIDDEN_STATUSES.has(swarm.status)) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }

  const user = guard.session.user;
  const isOwnerAdmin = parseOwnerAdminGithubIds(env.OWNER_ADMIN_GITHUB_IDS).has(user.github_id);
  if (!isOwnerAdmin && user.eligibility_tier !== "ranked_eligible") {
    return jsonWithHeaders({ ok: false, error: "ranked_eligibility_required" }, 403);
  }

  const bountyInput: BountyInput = {
    sponsor_name: typeof body.sponsor_name === "string" ? body.sponsor_name : "",
    amount_display: typeof body.amount_display === "string" ? body.amount_display : "",
    amount_usd_cents: typeof body.amount_usd_cents === "number" ? body.amount_usd_cents : -1,
    payout_rail: typeof body.payout_rail === "string" ? body.payout_rail : "",
    payout_url: typeof body.payout_url === "string" ? body.payout_url : "",
  };
  if (typeof body.currency === "string") bountyInput.currency = body.currency;
  if (typeof body.terms_url === "string") bountyInput.terms_url = body.terms_url;

  const validated = validateBountyInput(bountyInput);
  if (!validated.ok) {
    return jsonWithHeaders({ ok: false, error: validated.error }, 400);
  }

  const b = validated.bounty;
  const bountyId = crypto.randomUUID();
  const nowMs = Date.now();

  await env.DB.batch([
    env.DB.prepare(
      `INSERT INTO bounties (
         id, swarm_id, sponsor_user_id, sponsor_name, sponsor_verified_org,
         amount_display, amount_usd_cents, currency, payout_rail, payout_url,
         terms_url, attribution_status, created_at, updated_at
       ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 'open', ?, ?)`,
    ).bind(
      bountyId,
      swarm.id,
      user.id,
      b.sponsor_name,
      b.amount_display,
      b.amount_usd_cents,
      b.currency,
      b.payout_rail,
      b.payout_url,
      b.terms_url,
      nowMs,
      nowMs,
    ),
    env.DB.prepare(
      `UPDATE swarms
       SET has_bounty = 1,
           bounty_usd_cents = (SELECT COALESCE(SUM(amount_usd_cents), 0) FROM bounties WHERE swarm_id = ?),
           updated_at = ?
       WHERE id = ?`,
    ).bind(swarm.id, nowMs, swarm.id),
  ]);

  return jsonWithHeaders({ ok: true, id: bountyId, swarm_id: swarm.id, bounty: b }, 201);
}

async function handleGetSwarmLens(
  request: Request,
  env: Env,
  key: string,
): Promise<Response> {
  let swarm: SwarmPublicRow | null;
  try {
    swarm = await findSwarmByIdOrKey(env.DB, key);
  } catch (err) {
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "error",
        event: "lens_swarm_lookup_failed",
        key,
        error: err instanceof Error ? err.message : "db_unavailable",
      }),
    );
    return jsonWithHeaders({ ok: false, error: "lens_storage_unavailable" }, 503);
  }
  if (!swarm || HIDDEN_STATUSES.has(swarm.status)) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }
  return serveCachedLensResponse(request, env, swarm.slug);
}

const HEX40_LENS_RE = /^[0-9a-f]{40}$/i;
const LENS_DELIVERY_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export async function handlePostSwarmLens(
  request: Request,
  env: Env,
  key: string,
): Promise<Response> {
  try {
    const nowMs = Date.now();
    const flags = await loadSystemFlags(env.DB);
    if (flags.read_only_mode) {
      const ceilingBlock = await getActiveBudgetCeilingBlock(env, nowMs);
      if (ceilingBlock) {
        return jsonWithHeaders(
          {
            ok: false,
            error: ceilingBlock.error,
            tier: ceilingBlock.tier,
            tripped_read_only: ceilingBlock.tripped_read_only,
            retry_after_seconds: ceilingBlock.retry_after_seconds,
            guidance: ceilingBlock.guidance,
            estimated_monthly_usd: ceilingBlock.estimated_monthly_usd,
            monthly_budget_ceiling_usd: ceilingBlock.monthly_budget_ceiling_usd,
          },
          429,
          "no-store",
          { "Retry-After": String(ceilingBlock.retry_after_seconds) },
        );
      }
      return jsonWithHeaders({ ok: false, error: "read_only_mode" }, 503);
    }

    const ipKey = request.headers.get("CF-Connecting-IP")?.trim() || "unknown";
    const hasRateLimiter = Boolean(env.RATE_LIMITER && typeof env.RATE_LIMITER.limit === "function");

    const authHeader = request.headers.get("Authorization")?.trim() ?? "";
    const bearerMatch = /^Bearer\s+(\S+)$/i.exec(authHeader);
    const bearerToken = bearerMatch?.[1] ?? null;
    if (!bearerToken) {
      if (hasRateLimiter) {
        const rl = await env.RATE_LIMITER.limit({ key: `lens:unauth:${ipKey}` });
        if (!rl.success) {
          return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
        }
      }
      return jsonWithHeaders({ ok: false, error: "missing_oidc_token" }, 401);
    }

    let oidc: VerifiedOidcClaims;
    try {
      oidc = await verifyGitHubOidcJwt(bearerToken, env, nowMs);
    } catch (authErr) {
      if (authErr instanceof AttestationError && authErr.status === 401 && hasRateLimiter) {
        const rl = await env.RATE_LIMITER.limit({ key: `lens:unauth:${ipKey}` });
        if (!rl.success) {
          return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
        }
      }
      throw authErr;
    }

    enforceRepoVisibilityPolicy(oidc, env);
    if ((oidc.runner_environment ?? "").trim().toLowerCase() !== "github-hosted") {
      throw new AttestationError(
        403,
        "self_hosted_runner_forbidden",
        "Only github-hosted runners may update public Mission Lenses",
      );
    }

    if (hasRateLimiter) {
      const rl = await env.RATE_LIMITER.limit({ key: `lens:${oidc.repository_id}` });
      if (!rl.success) {
        return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
      }
    }

    const rawBytes = await readBoundedLensRequestBody(request);
    const validated = await validateHubLensBytes(rawBytes);

    const swarmRow = await env.DB.prepare(
      `SELECT id, slug, repo_full_name, github_repo_id, default_branch, status, pinned_workflow_sha
       FROM swarms
       WHERE id = ? OR slug = ? COLLATE NOCASE OR repo_full_name = ? COLLATE NOCASE
       LIMIT 1`,
    )
      .bind(key, key, key)
      .first<{
        id: string;
        slug: string;
        repo_full_name: string | null;
        github_repo_id: number | null;
        default_branch: string | null;
        status: string;
        pinned_workflow_sha: string | null;
      }>();

    if (!swarmRow || HIDDEN_STATUSES.has(swarmRow.status)) {
      return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
    }
    if (
      swarmRow.github_repo_id !== null &&
      swarmRow.github_repo_id !== oidc.repository_id
    ) {
      return jsonWithHeaders({ ok: false, error: "repo_id_mismatch" }, 403);
    }
    if (
      swarmRow.github_repo_id === null &&
      (swarmRow.repo_full_name?.toLowerCase() ?? "") !== oidc.repository.toLowerCase()
    ) {
      return jsonWithHeaders({ ok: false, error: "repo_id_mismatch" }, 403);
    }
    const defaultBranch = (swarmRow.default_branch ?? "").trim();
    if (!defaultBranch || oidc.ref !== `refs/heads/${defaultBranch}`) {
      return jsonWithHeaders({ ok: false, error: "ref_not_default_branch" }, 403);
    }
    if (
      !swarmRow.pinned_workflow_sha ||
      !HEX40_LENS_RE.test(swarmRow.pinned_workflow_sha) ||
      swarmRow.pinned_workflow_sha.toLowerCase() !== oidc.job_workflow_sha.toLowerCase()
    ) {
      return jsonWithHeaders({ ok: false, error: "unpinned_workflow_sha" }, 403);
    }

    const deliveryKey = `oidc-lens:${oidc.jti}`;
    const existingDelivery = await env.DB.prepare(
      "SELECT delivery_key FROM webhook_deliveries WHERE delivery_key = ?",
    )
      .bind(deliveryKey)
      .first<{ delivery_key: string }>();
    if (existingDelivery) {
      return jsonWithHeaders({ ok: true, status: "idempotent_replay", jti: oidc.jti }, 200);
    }

    const volCheck = await checkAttestationVolumeCap(env, swarmRow.id, {
      incrementCount: 1,
      nowMs,
    });
    if (!volCheck.ok) {
      const retryHeaders =
        volCheck.retry_after_seconds !== undefined
          ? { "Retry-After": String(volCheck.retry_after_seconds) }
          : undefined;
      return jsonWithHeaders(
        {
          ok: false,
          error: volCheck.error,
          tripped_read_only: volCheck.tripped_read_only,
          cap: volCheck.cap,
          ...(volCheck.tier ? { tier: volCheck.tier } : {}),
          ...(volCheck.retry_after_seconds !== undefined
            ? { retry_after_seconds: volCheck.retry_after_seconds }
            : {}),
          ...(volCheck.guidance ? { guidance: volCheck.guidance } : {}),
          ...(volCheck.estimated_monthly_usd !== undefined
            ? { estimated_monthly_usd: volCheck.estimated_monthly_usd }
            : {}),
          ...(volCheck.monthly_budget_ceiling_usd !== undefined
            ? { monthly_budget_ceiling_usd: volCheck.monthly_budget_ceiling_usd }
            : {}),
        },
        429,
        "no-store",
        retryHeaders,
      );
    }

    await env.DB.prepare(
      `INSERT INTO webhook_deliveries (
         delivery_key, source, repo_full_name, status, http_status, received_at, expires_at
       ) VALUES (?, 'oidc', ?, 'accepted', 201, ?, ?)`,
    )
      .bind(deliveryKey, oidc.repository, nowMs, nowMs + LENS_DELIVERY_TTL_MS)
      .run();

    let stored;
    try {
      stored = await storeVerifiedLensSnapshot(env, {
        swarmId: swarmRow.id,
        swarmSlug: swarmRow.slug,
        validated,
        nowMs,
        oidcJti: oidc.jti,
        writeHistory: true,
      });
    } catch (storeErr) {
      await env.DB.prepare("DELETE FROM webhook_deliveries WHERE delivery_key = ?")
        .bind(deliveryKey)
        .run()
        .catch(() => undefined);
      throw storeErr;
    }

    await purgeHubEdgeCache(env, {
      swarmId: swarmRow.id,
      slug: swarmRow.slug,
      ...(swarmRow.repo_full_name ? { repoFullName: swarmRow.repo_full_name } : {}),
    });

    return jsonWithHeaders(
      {
        ok: true,
        swarm_id: swarmRow.id,
        slug: swarmRow.slug,
        r2_key: stored.r2Key,
        history_r2_key: stored.historyR2Key,
        sha256: stored.sha256,
        lens_kind: stored.meta.lens_kind,
        headline_value: stored.meta.headline_value,
        headline_label: stored.meta.headline_label,
        gap_count: stored.meta.gap_count,
        updated_at: nowMs,
      },
      201,
    );
  } catch (err) {
    if (err instanceof AttestationError) {
      return jsonWithHeaders({ ok: false, error: err.code, message: err.message }, err.status);
    }
    if (err instanceof LensValidationError) {
      return jsonWithHeaders({ ok: false, error: err.code, message: err.message }, err.status);
    }
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "error",
        event: "lens_upload_failed",
        key,
        error: err instanceof Error ? err.message : "unknown_lens_error",
      }),
    );
    return jsonWithHeaders({ ok: false, error: "lens_storage_unavailable" }, 503);
  }
}

async function handleGetSwarmStatus(env: Env, key: string): Promise<Response> {
  const swarm = await findSwarmByIdOrKey(env.DB, key);
  if (!swarm || HIDDEN_STATUSES.has(swarm.status)) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }
  const shardDeltas = await readEffectiveSwarmCounters(env.DB, [swarm.id]);
  const eff = applySwarmCounterOverlay(swarm, shardDeltas.get(swarm.id));
  const publicSwarm = toPublicSwarm({
    ...swarm,
    vote_count: eff.vote_count,
    submission_count: eff.submission_count,
    verified_submission_count: eff.verified_submission_count,
  });
  return jsonWithHeaders(
    {
      ok: true,
      id: swarm.id,
      slug: swarm.slug,
      repo_full_name: swarm.repo_full_name,
      status: swarm.status,
      mode: swarm.mode,
      trust_tier: swarm.trust_tier,
      verification_oracle: swarm.verification_oracle,
      evaluator_kind: swarm.evaluator_kind,
      auto_merge_mode: swarm.auto_merge_mode,
      submission_count: eff.submission_count,
      verified_submission_count: eff.verified_submission_count,
      vote_count: eff.vote_count,
      ready_card_count: swarm.ready_card_count,
      done_card_count: swarm.done_card_count,
      has_bounty: swarm.has_bounty === 1,
      bounty_usd_cents: swarm.bounty_usd_cents,
      verified_scan_sha: swarm.verified_scan_sha,
      duel_closes_at: swarm.duel_closes_at,
      topology_preset: publicSwarm.topology_preset,
      micro_swarm_rubric: publicSwarm.micro_swarm_rubric,
      micro_swarm_telemetry: publicSwarm.micro_swarm_telemetry,
      updated_at: swarm.updated_at,
      synced_at: swarm.synced_at,
      swarm: publicSwarm,
    },
    200,
    "public, max-age=15, stale-while-revalidate=30",
  );
}

function decodeSegment(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

export async function handleSwarmsRoute(
  request: Request,
  env: Env,
  pathname: string,
): Promise<Response> {
  if (pathname === "/api/v1/swarms") {
    if (request.method === "GET" || request.method === "HEAD") {
      return handleListSwarms(request, env);
    }
    if (request.method === "POST") {
      return handleCreateSwarm(request, env);
    }
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  const prefix = "/api/v1/swarms/";
  if (!pathname.startsWith(prefix)) {
    return jsonWithHeaders({ ok: false, error: "not_found" }, 404);
  }
  const rest = pathname.slice(prefix.length).replace(/\/+$/, "");
  if (rest.length === 0) {
    return jsonWithHeaders({ ok: false, error: "not_found" }, 404);
  }
  const segments = rest.split("/").map(decodeSegment);

  if (segments.length === 3 && segments[0] && segments[1] && segments[2] === "status") {
    if (request.method === "GET" || request.method === "HEAD") {
      return handleGetSwarmStatus(env, `${segments[0]}/${segments[1]}`);
    }
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  if (segments.length === 3 && segments[0] && segments[1] && segments[2] === "lens") {
    if (request.method === "GET" || request.method === "HEAD") {
      return handleGetSwarmLens(request, env, `${segments[0]}/${segments[1]}`);
    }
    if (request.method === "POST") {
      return handlePostSwarmLens(request, env, `${segments[0]}/${segments[1]}`);
    }
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  if (segments.length === 2 && segments[0] && segments[1]) {
    const id = segments[0];
    const action = segments[1];
    if (action === "status") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
      }
      return handleGetSwarmStatus(env, id);
    }
    if (action === "lens") {
      if (request.method === "GET" || request.method === "HEAD") {
        return handleGetSwarmLens(request, env, id);
      }
      if (request.method === "POST") {
        return handlePostSwarmLens(request, env, id);
      }
      return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
    }
    if (action === "votes") {
      if (request.method !== "POST") {
        return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
      }
      return handleVoteSwarm(request, env, id);
    }
    if (action === "report") {
      if (request.method !== "POST") {
        return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
      }
      return handleReportSwarm(request, env, id);
    }
    if (action === "pause") {
      if (request.method !== "POST") {
        return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
      }
      return handlePauseSwarm(request, env, id);
    }
    if (action === "bounties") {
      if (request.method !== "POST") {
        return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
      }
      return handleCreateBounty(request, env, id);
    }

    // Otherwise treat as GET /api/v1/swarms/:owner/:repo
    if (request.method === "GET" || request.method === "HEAD") {
      return handleGetSwarmDetail(env, `${id}/${action}`);
    }
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  if (segments.length === 1 && segments[0]) {
    if (request.method === "GET" || request.method === "HEAD") {
      return handleGetSwarmDetail(env, segments[0]);
    }
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  return jsonWithHeaders({ ok: false, error: "not_found" }, 404);
}
