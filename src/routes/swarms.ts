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
import { jsonWithHeaders, verifyHumanMutation } from "../lib/auth";
import {
  buildBountyPublicView,
  type BountyInput,
  type BountyRow,
  validateBountyInput,
} from "../lib/bounties";
import {
  applyKillSwitch,
  checkStewardEscalationCooldown,
  handleAbuseReport,
  persistModerationVerdict,
  runLayerBClassifier,
  scanRepositoryLayerA,
  scanTextForHazards,
  STEWARD_ESCALATION_MAX_PER_WINDOW,
  STEWARD_ESCALATION_WINDOW_MS,
  verifyRepoManifest,
} from "../lib/moderation";
import type { Env } from "../types";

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

function toPublicSwarm(row: SwarmPublicRow): Record<string, unknown> {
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
              duel_closes_at, creator_user_id, created_at, updated_at, synced_at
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

const SWARM_ASC_DEFAULT_SORTS = new Set(["title", "mode", "oracle"]);
const MAX_SEARCH_QUERY_LEN = 100;

async function handleListSwarms(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  const statusParam = url.searchParams.get("status")?.trim() ?? "";
  const modeParam = url.searchParams.get("mode")?.trim() ?? "";
  const oracleParam = url.searchParams.get("oracle")?.trim() ?? "";
  const laneParam = url.searchParams.get("lane")?.trim() ?? "";
  const hasBountyParam = url.searchParams.get("has_bounty")?.trim().toLowerCase() ?? "";
  const weightClassParam = url.searchParams.get("weight_class")?.trim() ?? "";
  const rawQuery = (url.searchParams.get("q") ?? "").trim().slice(0, MAX_SEARCH_QUERY_LEN);
  const rawSort = url.searchParams.get("sort")?.trim().toLowerCase() ?? "popular";
  const sortKey = VALID_SWARM_SORTS.has(rawSort) ? rawSort : "popular";
  const rawDir = url.searchParams.get("dir")?.trim().toLowerCase() ?? "";
  const sortDir: "asc" | "desc" =
    rawDir === "asc" || rawDir === "desc"
      ? rawDir
      : SWARM_ASC_DEFAULT_SORTS.has(sortKey)
        ? "asc"
        : "desc";
  const sortSpec = `${sortKey === "votes" ? "popular" : sortKey}:${sortDir}`;

  const limitRaw = url.searchParams.get("limit") ?? "20";
  const offsetRaw = url.searchParams.get("offset") ?? "0";
  const limit = /^\d+$/.test(limitRaw) ? Math.min(50, Math.max(1, Number.parseInt(limitRaw, 10))) : 20;
  const offset = /^\d+$/.test(offsetRaw) ? Math.max(0, Number.parseInt(offsetRaw, 10)) : 0;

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
  const qLower: string | null = rawQuery.length > 0 ? rawQuery.toLowerCase() : null;

  const filterBindings = [
    statusFilter, statusFilter,
    modeFilter, modeFilter,
    oracleFilter, oracleFilter,
    laneFilter, laneFilter,
    hasBountyFilter, hasBountyFilter,
    weightClassFilter, weightClassFilter,
    qLower, qLower, qLower, qLower, qLower, qLower,
  ];

  const countRow = await env.DB.prepare(
    `SELECT COUNT(*) AS cnt
     FROM swarms
     WHERE status IN ('active', 'judging', 'provisional', 'proposed', 'needs_host', 'completed', 'resolved_externally')
       AND (? IS NULL OR status = ?)
       AND (? IS NULL OR mode = ?)
       AND (? IS NULL OR verification_oracle = ?)
       AND (? IS NULL OR editorial_lane = ?)
       AND (? IS NULL OR has_bounty = ?)
       AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(swarms.weight_classes_json) WHERE value = ?))
       AND (
         ? IS NULL
         OR instr(lower(title), ?) > 0
         OR instr(lower(summary), ?) > 0
         OR instr(lower(slug), ?) > 0
         OR instr(lower(COALESCE(repo_full_name, '')), ?) > 0
         OR instr(lower(COALESCE(tags_json, '')), ?) > 0
       )`,
  )
    .bind(...filterBindings)
    .first<{ cnt: number }>();

  const total = Number(countRow?.cnt) || 0;

  const sortBindings = Array.from({ length: 23 }, () => sortSpec);
  const queryRes = await env.DB.prepare(
    `SELECT id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
            mode, status, editorial_lane, verification_oracle, evaluator_kind,
            metric_name, metric_direction, auto_merge_mode, trust_tier,
            weight_classes_json, cns_min_version, verified_scan_sha, has_bounty,
            bounty_usd_cents, vote_count, ready_card_count, done_card_count,
            submission_count, verified_submission_count, github_stars, tags_json,
            duel_closes_at, creator_user_id, created_at, updated_at, synced_at
     FROM swarms
     WHERE status IN ('active', 'judging', 'provisional', 'proposed', 'needs_host', 'completed', 'resolved_externally')
       AND (? IS NULL OR status = ?)
       AND (? IS NULL OR mode = ?)
       AND (? IS NULL OR verification_oracle = ?)
       AND (? IS NULL OR editorial_lane = ?)
       AND (? IS NULL OR has_bounty = ?)
       AND (? IS NULL OR EXISTS (SELECT 1 FROM json_each(swarms.weight_classes_json) WHERE value = ?))
       AND (
         ? IS NULL
         OR instr(lower(title), ?) > 0
         OR instr(lower(summary), ?) > 0
         OR instr(lower(slug), ?) > 0
         OR instr(lower(COALESCE(repo_full_name, '')), ?) > 0
         OR instr(lower(COALESCE(tags_json, '')), ?) > 0
       )
     ORDER BY
       CASE WHEN ? IN ('bounty:asc', 'bounty:desc') THEN has_bounty END DESC,
       CASE WHEN ? = 'bounty:desc' THEN bounty_usd_cents END DESC,
       CASE WHEN ? = 'bounty:asc' THEN bounty_usd_cents END ASC,
       CASE WHEN ? = 'title:asc' THEN lower(title) END ASC,
       CASE WHEN ? = 'title:desc' THEN lower(title) END DESC,
       CASE WHEN ? = 'mode:asc' THEN mode END ASC,
       CASE WHEN ? = 'mode:desc' THEN mode END DESC,
       CASE WHEN ? = 'oracle:asc' THEN verification_oracle END ASC,
       CASE WHEN ? = 'oracle:desc' THEN verification_oracle END DESC,
       CASE WHEN ? IN ('progress:asc', 'progress:desc') THEN (CASE WHEN (done_card_count + ready_card_count) > 0 THEN 0 ELSE 1 END) END ASC,
       CASE WHEN ? = 'progress:asc' THEN (CASE WHEN (done_card_count + ready_card_count) > 0 THEN CAST(done_card_count AS REAL) / (done_card_count + ready_card_count) ELSE 0.0 END) END ASC,
       CASE WHEN ? = 'progress:desc' THEN (CASE WHEN (done_card_count + ready_card_count) > 0 THEN CAST(done_card_count AS REAL) / (done_card_count + ready_card_count) ELSE 0.0 END) END DESC,
       CASE WHEN ? IN ('progress:asc', 'progress:desc') THEN ready_card_count END DESC,
       CASE WHEN ? = 'submissions:asc' THEN submission_count END ASC,
       CASE WHEN ? = 'submissions:desc' THEN submission_count END DESC,
       CASE WHEN ? = 'stars:asc' THEN github_stars END ASC,
       CASE WHEN ? = 'stars:desc' THEN github_stars END DESC,
       CASE WHEN ? = 'popular:asc' THEN vote_count END ASC,
       CASE WHEN ? = 'popular:desc' THEN vote_count END DESC,
       CASE WHEN ? = 'newest:asc' THEN created_at END ASC,
       CASE WHEN ? = 'newest:desc' THEN created_at END DESC,
       CASE WHEN ? = 'updated:asc' THEN updated_at END ASC,
       CASE WHEN ? = 'updated:desc' THEN updated_at END DESC,
       vote_count DESC,
       created_at DESC,
       id ASC
     LIMIT ? OFFSET ?`,
  )
    .bind(...filterBindings, ...sortBindings, limit, offset)
    .all<SwarmPublicRow>();

  const swarms = queryRes.results.map(toPublicSwarm);
  return jsonWithHeaders(
    {
      ok: true,
      swarms,
      total,
      has_more: offset + swarms.length < total,
      limit,
      offset,
      sort: sortKey,
      dir: sortDir,
    },
    200,
    "public, max-age=30, stale-while-revalidate=60",
  );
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

  return jsonWithHeaders(
    {
      ok: true,
      swarm: toPublicSwarm(swarm),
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
  if (flags.read_only_mode) {
    return jsonWithHeaders({ ok: false, error: "read_only_mode" }, 503);
  }
  if (flags.registrations_paused) {
    return jsonWithHeaders({ ok: false, error: "registrations_paused" }, 503);
  }

  const user = guard.session.user;
  const repoRaw =
    typeof body.repo_full_name === "string" && body.repo_full_name.trim().length > 0
      ? body.repo_full_name.trim()
      : null;

  const isPathA = repoRaw !== null;
  if (isPathA) {
    if (!user.is_admin && user.eligibility_tier !== "ranked_eligible") {
      return jsonWithHeaders({ ok: false, error: "ranked_eligibility_required" }, 403);
    }
  } else {
    if (
      !user.is_admin &&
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
             created_at, updated_at, synced_at
           )
           SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 'community', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'community', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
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
             created_at, updated_at, synced_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'community', ?, ?, ?, ?, ?, ?, ?, ?, ?, 'community', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
    return jsonWithHeaders({
      ok: true,
      already_voted: true,
      swarm_id: swarm.id,
      status: swarm.status,
      vote_count: swarm.vote_count,
    });
  }

  const nowMs = Date.now();
  const dailyRow = await env.DB.prepare(
    "SELECT COUNT(*) AS cnt FROM swarm_votes WHERE user_id = ? AND created_at >= ?",
  )
    .bind(user.id, nowMs - DAY_MS)
    .first<{ cnt: number }>();
  if ((dailyRow?.cnt ?? 0) >= MAX_DAILY_VOTES) {
    return jsonWithHeaders({ ok: false, error: "daily_vote_limit_reached" }, 429);
  }

  // Atomic vote insert + count recompute + Path A (active) vs Path B (needs_host) promotion at >=25 votes.
  await env.DB.batch([
    env.DB.prepare(
      "INSERT OR IGNORE INTO swarm_votes (swarm_id, user_id, created_at) VALUES (?, ?, ?)",
    ).bind(swarm.id, user.id, nowMs),
    env.DB.prepare(
      "UPDATE swarms SET vote_count = (SELECT COUNT(*) FROM swarm_votes WHERE swarm_id = ?), updated_at = ? WHERE id = ?",
    ).bind(swarm.id, nowMs, swarm.id),
    env.DB.prepare(
      `UPDATE swarms
       SET status = 'active', updated_at = ?
       WHERE id = ?
         AND status = 'proposed'
         AND repo_full_name IS NOT NULL
         AND (SELECT COUNT(*) FROM swarm_votes WHERE swarm_id = ?) >= ?`,
    ).bind(nowMs, swarm.id, swarm.id, PROMOTION_VOTE_THRESHOLD),
    env.DB.prepare(
      `UPDATE swarms
       SET status = 'needs_host', updated_at = ?
       WHERE id = ?
         AND status = 'proposed'
         AND repo_full_name IS NULL
         AND (SELECT COUNT(*) FROM swarm_votes WHERE swarm_id = ?) >= ?`,
    ).bind(nowMs, swarm.id, swarm.id, PROMOTION_VOTE_THRESHOLD),
  ]);

  const updated = await env.DB.prepare(
    "SELECT status, vote_count FROM swarms WHERE id = ?",
  )
    .bind(swarm.id)
    .first<{ status: string; vote_count: number }>();

  return jsonWithHeaders({
    ok: true,
    already_voted: false,
    swarm_id: swarm.id,
    status: updated?.status ?? swarm.status,
    vote_count: updated?.vote_count ?? swarm.vote_count + 1,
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
  if (!user.is_admin && swarm.creator_user_id !== user.id) {
    return jsonWithHeaders({ ok: false, error: "forbidden" }, 403);
  }

  const reason =
    typeof parsed.data.reason === "string" && parsed.data.reason.trim().length > 0
      ? parsed.data.reason.trim().slice(0, 300)
      : "maintainer_pause";

  await applyKillSwitch(env.DB, swarm.id, {
    actorUserId: user.id,
    actorType: user.is_admin ? "admin" : "maintainer",
    reason,
    publicSummary: "Swarm paused by maintainer.",
    targetStatus: "paused",
    nowMs: Date.now(),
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
  if (flags.read_only_mode) {
    return jsonWithHeaders({ ok: false, error: "read_only_mode" }, 503);
  }

  const swarm = await findSwarmByIdOrKey(env.DB, swarmKey);
  if (!swarm || HIDDEN_STATUSES.has(swarm.status)) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }

  const user = guard.session.user;
  if (!user.is_admin && user.eligibility_tier !== "ranked_eligible") {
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

async function handleGetSwarmStatus(env: Env, key: string): Promise<Response> {
  const swarm = await findSwarmByIdOrKey(env.DB, key);
  if (!swarm || HIDDEN_STATUSES.has(swarm.status)) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }
  const publicSwarm = toPublicSwarm(swarm);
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
      submission_count: swarm.submission_count,
      verified_submission_count: swarm.verified_submission_count,
      vote_count: swarm.vote_count,
      ready_card_count: swarm.ready_card_count,
      done_card_count: swarm.done_card_count,
      has_bounty: swarm.has_bounty === 1,
      bounty_usd_cents: swarm.bounty_usd_cents,
      verified_scan_sha: swarm.verified_scan_sha,
      duel_closes_at: swarm.duel_closes_at,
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

  if (segments.length === 2 && segments[0] && segments[1]) {
    const id = segments[0];
    const action = segments[1];
    if (action === "status") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
      }
      return handleGetSwarmStatus(env, id);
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
