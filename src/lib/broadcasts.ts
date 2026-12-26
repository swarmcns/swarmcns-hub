// SPDX-License-Identifier: Apache-2.0
/**
 * Zero-LLM Deterministic Broadcast Engine & Lease Queue (`S3-04`).
 *
 * Security & anti-spam invariants:
 *   - Pure TypeScript closed-set templates: interpolates ONLY audited `swarm_title`,
 *     `gh/<handle>` (never `@mentions`, `display_name`, PR titles, or untrusted summaries),
 *     numeric metrics, closed-enum Rig labels, and allowlisted Hub URLs.
 *   - Strict pre-publish validator rejects `@mentions`, `$CASHTAG` tokens, external non-Hub
 *     URLs, BiDi/invisible Unicode/control chars, and `> 280` code points on `x_grokbot`.
 *   - Enqueues ONLY `official` / `frontier_curated` + `verified` submissions (never
 *     `provisional`) with `unique_entrants >= 3` OR a verified Par-Bot upset.
 *   - Honors `system_flags.broadcast_mode` (default `"approval_required"` ->
 *     `awaiting_approval`; `"auto_publish"` -> `approved`) and `broadcast_paused`.
 *   - Hard rate caps: `<= 1` daily highlight / 24h, `<= 1` weekly digest / 7d, zero posts
 *     on quiet days/weeks. Overflow rows are recorded as `skipped_rate_cap`.
 *   - Atomic `lease` (`DB.batch` with 10m TTL) -> `ack` (`published | failed`) lifecycle
 *     plus 15m expired-lease recovery.
 */

import { loadSystemFlags } from "../db/client";
import type { Env } from "../types";
import { DAY_MS } from "./cred";

export type BroadcastChannel =
  | "atom_feed"
  | "x_grokbot"
  | "updates_digest"
  | "github_discussion";

export type BroadcastStatus =
  | "awaiting_approval"
  | "approved"
  | "leased"
  | "published"
  | "rejected"
  | "skipped_rate_cap"
  | "failed";

export type BroadcastAckOutcome = "published" | "failed";

export const VALID_BROADCAST_CHANNELS: ReadonlySet<BroadcastChannel> = Object.freeze(
  new Set<BroadcastChannel>([
    "atom_feed",
    "x_grokbot",
    "updates_digest",
    "github_discussion",
  ]),
);

export const VALID_BROADCAST_STATUSES: ReadonlySet<BroadcastStatus> = Object.freeze(
  new Set<BroadcastStatus>([
    "awaiting_approval",
    "approved",
    "leased",
    "published",
    "rejected",
    "skipped_rate_cap",
    "failed",
  ]),
);

export const DEFAULT_BROADCAST_LEASE_MS = 600_000; // 10 minutes
export const MIN_BROADCAST_LEASE_MS = 30_000;
export const MAX_BROADCAST_LEASE_MS = 3_600_000;
export const X_MAX_POST_LENGTH = 280;
export const DAILY_HIGHLIGHT_CAP = 1;
export const WEEKLY_DIGEST_CAP = 1;
export const MIN_UNIQUE_ENTRANTS_FOR_BROADCAST = 3;
export const DEFAULT_HUB_ORIGIN = "https://hub.swarmcns.ai";

/**
 * Closed-enum Rig labels rendered in public broadcast packets.
 * Untrusted arbitrary IDE/model strings are never interpolated directly.
 */
export const RIG_LABELS = Object.freeze({
  antigravity: "Antigravity",
  claude_code: "Claude Code",
  codex: "Codex",
  cursor: "Cursor",
  gemini_cli: "Gemini CLI",
  opencode: "OpenCode",
  cli_only: "CLI",
  ollama: "Local Ollama",
  unknown: "Verified Rig",
} as const);

export type RigLabelKey = keyof typeof RIG_LABELS;

export interface BroadcastQueueRow {
  id: string;
  notable_result_id: string | null;
  channel: BroadcastChannel;
  status: BroadcastStatus;
  rendered_text: string;
  og_image_url: string | null;
  replay_url: string | null;
  receipt_url: string | null;
  dedupe_key: string;
  leased_until: number | null;
  approved_by: string | null;
  external_post_id: string | null;
  external_url: string | null;
  published_at: number | null;
  created_at: number;
}

export interface BroadcastValidationResult {
  ok: boolean;
  error?: string;
}

export interface EnqueueBroadcastResult {
  ok: boolean;
  notable_result_id: string;
  enqueued: boolean;
  status?: BroadcastStatus;
  broadcast?: BroadcastQueueRow;
  skipped_reason?: string;
  error?: string;
}

export interface LeaseBroadcastResult {
  ok: boolean;
  leased: boolean;
  paused?: boolean;
  item: BroadcastQueueRow | null;
  error?: string;
}

export interface AckBroadcastResult {
  ok: boolean;
  statusCode: number;
  item?: BroadcastQueueRow;
  error?: string;
}

export interface WeeklyDigestResult {
  ok: boolean;
  week_key: string;
  highlight_count: number;
  created: boolean;
  skipped_reason?: string;
  entries: BroadcastQueueRow[];
}

// Control chars (except \n), BiDi overrides, zero-width chars, and Unicode Tag block (U+E0000..U+E007F).
const FORBIDDEN_CHARS_RE =
  /[\u0000-\u0009\u000B-\u001F\u007F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]|\p{Cf}/u;

// Reject any @mention (GitHub handles MUST be formatted as `gh/<handle>`).
const MENTION_RE = /(?:^|[\s([{"'.,:;!?/\\-])@[A-Za-z0-9_]/;

// Reject $CASHTAG spam tokens (letters after `$`), while permitting USD prices like `$0.29` / `$5`.
const CASHTAG_RE = /(?:^|[\s([{"'.,:;!?])\$[A-Za-z][A-Za-z0-9_]{0,15}\b/;

// Extract http/https URLs for strict allowlist origin validation.
const URL_RE = /https?:\/\/[^\s)>\]"'`,]+/gi;

// Catch scheme-less www.* external links.
const BARE_WWW_RE = /(?:^|[\s([{"'])www\.[A-Za-z0-9-]+\.[A-Za-z]{2,}/i;

const SAFE_HANDLE_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
const SAFE_EXTERNAL_ID_RE = /^[A-Za-z0-9_.:/-]{1,128}$/;

function resolveHubOrigin(rawOrigin?: string): string {
  const candidate = (rawOrigin ?? "").trim();
  if (!candidate) return DEFAULT_HUB_ORIGIN;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.origin;
    }
  } catch {
    // Fall through to canonical default origin.
  }
  return DEFAULT_HUB_ORIGIN;
}

function getAllowedOrigins(hubOrigin?: string): Set<string> {
  const origins = new Set<string>([DEFAULT_HUB_ORIGIN]);
  const resolved = resolveHubOrigin(hubOrigin);
  origins.add(resolved);
  return origins;
}

export function isAllowlistedHubUrl(rawUrl: string, hubOrigin?: string): boolean {
  if (!rawUrl || FORBIDDEN_CHARS_RE.test(rawUrl)) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return false;
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return false;
  }
  const allowed = getAllowedOrigins(hubOrigin);
  return allowed.has(parsed.origin);
}

export function codePointLength(value: string): number {
  let count = 0;
  for (const _ch of value) {
    count += 1;
  }
  return count;
}

function truncateCodePoints(value: string, maxLen: number): string {
  if (maxLen <= 0) return "";
  const chars: string[] = [];
  for (const ch of value) {
    chars.push(ch);
  }
  if (chars.length <= maxLen) return value;
  if (maxLen <= 3) return chars.slice(0, maxLen).join("");
  return `${chars.slice(0, maxLen - 3).join("").trimEnd()}...`;
}

/**
 * Resolve a closed-enum Rig label from stored `rig_json` without interpolating raw user strings.
 */
export function resolveRigLabel(rigJson: string | null | undefined): string {
  if (!rigJson) return RIG_LABELS.unknown;
  try {
    const parsed: unknown = JSON.parse(rigJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return RIG_LABELS.unknown;
    }
    const obj = parsed as Record<string, unknown>;
    const rawIde = typeof obj.ide === "string" ? obj.ide.trim().toLowerCase() : "";
    const normalized = rawIde.replace(/[\s-]+/g, "_");
    if (normalized === "antigravity") return RIG_LABELS.antigravity;
    if (normalized === "claude_code" || normalized === "claudecode") return RIG_LABELS.claude_code;
    if (normalized === "codex") return RIG_LABELS.codex;
    if (normalized === "cursor") return RIG_LABELS.cursor;
    if (normalized === "gemini_cli" || normalized === "gemini") return RIG_LABELS.gemini_cli;
    if (normalized === "opencode" || normalized === "open_code") return RIG_LABELS.opencode;
    if (normalized === "cli" || normalized === "cli_only") return RIG_LABELS.cli_only;
    if (normalized === "ollama" || normalized === "local_ollama") return RIG_LABELS.ollama;
    return RIG_LABELS.unknown;
  } catch {
    return RIG_LABELS.unknown;
  }
}

/**
 * Strict pre-publish validator for any outbound broadcast text.
 * Blocks `@mentions`, `$CASHTAG`s, external non-Hub URLs, BiDi/control chars,
 * and `> 280` code points for `x_grokbot`.
 */
export function validateBroadcastText(
  text: string,
  channel: BroadcastChannel,
  hubOrigin?: string,
): BroadcastValidationResult {
  if (!text || text.trim().length === 0) {
    return { ok: false, error: "empty_broadcast_text" };
  }
  if (FORBIDDEN_CHARS_RE.test(text)) {
    return { ok: false, error: "forbidden_control_or_bidi_char" };
  }
  if (MENTION_RE.test(text)) {
    return { ok: false, error: "mention_not_allowed" };
  }
  if (CASHTAG_RE.test(text)) {
    return { ok: false, error: "cashtag_not_allowed" };
  }
  if (BARE_WWW_RE.test(text)) {
    return { ok: false, error: "external_url_not_allowed" };
  }

  const urlMatches = text.match(URL_RE) ?? [];
  for (const rawUrl of urlMatches) {
    const cleaned = rawUrl.replace(/[.,;!?]+$/, "");
    if (!isAllowlistedHubUrl(cleaned, hubOrigin)) {
      return { ok: false, error: "external_url_not_allowed" };
    }
  }

  if (channel === "x_grokbot" && codePointLength(text) > X_MAX_POST_LENGTH) {
    return { ok: false, error: "x_post_too_long" };
  }

  return { ok: true };
}

export function validateBroadcastUrls(
  urls: { og_image_url?: string | null; replay_url?: string | null; receipt_url?: string | null },
  hubOrigin?: string,
): BroadcastValidationResult {
  for (const candidate of [urls.og_image_url, urls.replay_url, urls.receipt_url]) {
    if (candidate !== undefined && candidate !== null && candidate !== "") {
      if (!isAllowlistedHubUrl(candidate, hubOrigin)) {
        return { ok: false, error: "external_url_not_allowed" };
      }
    }
  }
  return { ok: true };
}

function validateAuditedField(value: string, fieldName: string): BroadcastValidationResult {
  if (FORBIDDEN_CHARS_RE.test(value)) {
    return { ok: false, error: `unsafe_${fieldName}_control_char` };
  }
  if (MENTION_RE.test(value)) {
    return { ok: false, error: `unsafe_${fieldName}_mention` };
  }
  if (CASHTAG_RE.test(value)) {
    return { ok: false, error: `unsafe_${fieldName}_cashtag` };
  }
  if (BARE_WWW_RE.test(value) || URL_RE.test(value)) {
    // Reset stateful global regex lastIndex.
    URL_RE.lastIndex = 0;
    return { ok: false, error: `unsafe_${fieldName}_url` };
  }
  URL_RE.lastIndex = 0;
  return { ok: true };
}

function formatMetricNumber(value: number | null): string | null {
  if (value === null || !Number.isFinite(value)) return null;
  if (Number.isInteger(value)) return String(value);
  return Number(value.toFixed(2)).toString();
}

function formatUsdFromMicros(micros: number | null): string | null {
  if (micros === null || !Number.isFinite(micros) || micros < 0) return null;
  const usd = micros / 1_000_000;
  if (usd < 0.01 && usd > 0) return `$${usd.toFixed(4)}`;
  return `$${usd.toFixed(2)}`;
}

export interface DeterministicTemplateInput {
  kind:
    | "record_broken"
    | "efficiency_upset"
    | "proof_cracked"
    | "mega_swarm_shipped"
    | "skeptic_catch"
    | "bot_match_of_the_day"
    | "weekly_duel_kickoff";
  swarmTitle: string;
  githubHandle: string;
  rigLabel: string;
  primaryMetricValue: number | null;
  verifiedCostUsdMicros: number | null;
  uniqueEntrants: number;
  highlightUrl: string;
  channel: BroadcastChannel;
  hubOrigin?: string;
}

/**
 * Pure TypeScript deterministic broadcast template renderer (ZERO LLM calls).
 * Rejects any unsafe character, `@mention`, `$CASHTAG`, or external URL in inputs.
 */
export function renderDeterministicBroadcastText(
  input: DeterministicTemplateInput,
): { ok: true; text: string } | { ok: false; error: string } {
  const titleCheck = validateAuditedField(input.swarmTitle, "swarm_title");
  if (!titleCheck.ok) {
    return { ok: false, error: titleCheck.error ?? "unsafe_swarm_title" };
  }
  const cleanTitle = input.swarmTitle.replace(/\s+/g, " ").trim();
  if (!cleanTitle) {
    return { ok: false, error: "empty_swarm_title" };
  }
  const cleanHandle = input.githubHandle.trim();
  if (!SAFE_HANDLE_RE.test(cleanHandle)) {
    return { ok: false, error: "invalid_github_handle" };
  }
  if (!isAllowlistedHubUrl(input.highlightUrl, input.hubOrigin)) {
    return { ok: false, error: "external_url_not_allowed" };
  }

  const metricStr = formatMetricNumber(input.primaryMetricValue);
  const costStr = formatUsdFromMicros(input.verifiedCostUsdMicros);
  const rigLabel = Object.values(RIG_LABELS).includes(input.rigLabel as (typeof RIG_LABELS)[RigLabelKey])
    ? input.rigLabel
    : RIG_LABELS.unknown;

  const buildText = (title: string): string => {
    const actor = `gh/${cleanHandle}`;
    const entrantsNote = `${Math.max(1, Math.trunc(input.uniqueEntrants))} verified`;
    switch (input.kind) {
      case "efficiency_upset": {
        const stats = costStr ? ` at ${costStr}` : metricStr ? ` (score ${metricStr})` : "";
        return `Verified efficiency upset on ${title}: ${actor} (${rigLabel}) cleared holdout${stats}. ${entrantsNote}. ${input.highlightUrl}`;
      }
      case "record_broken": {
        const stats = metricStr ? ` with score ${metricStr}` : "";
        return `New verified #1 record on ${title}: ${actor} (${rigLabel})${stats}. ${entrantsNote}. ${input.highlightUrl}`;
      }
      case "proof_cracked":
        return `Lean 4 kernel proof verified on ${title} by ${actor} (${rigLabel}). ${entrantsNote}. ${input.highlightUrl}`;
      case "mega_swarm_shipped":
        return `Swarm milestone shipped on ${title} with ${entrantsNote} solvers. Latest by ${actor}. ${input.highlightUrl}`;
      case "skeptic_catch":
        return `Verified Skeptic catch on ${title} via ${actor} (${rigLabel}). ${input.highlightUrl}`;
      case "bot_match_of_the_day": {
        const stats = metricStr ? ` (score ${metricStr})` : "";
        return `Verified bot match highlight on ${title}: ${actor} (${rigLabel})${stats}. ${input.highlightUrl}`;
      }
      case "weekly_duel_kickoff":
        return `New Swarm Duel live: ${title}. ${entrantsNote}. ${input.highlightUrl}`;
    }
  };

  let rendered = buildText(cleanTitle);
  if (input.channel === "x_grokbot" && codePointLength(rendered) > X_MAX_POST_LENGTH) {
    const overflow = codePointLength(rendered) - X_MAX_POST_LENGTH;
    const maxTitleLen = Math.max(12, codePointLength(cleanTitle) - overflow);
    rendered = buildText(truncateCodePoints(cleanTitle, maxTitleLen));
  }

  const check = validateBroadcastText(rendered, input.channel, input.hubOrigin);
  if (!check.ok) {
    return { ok: false, error: check.error ?? "broadcast_validation_failed" };
  }
  return { ok: true, text: rendered };
}

interface NotableBroadcastContext {
  notable_id: string;
  notable_kind: DeterministicTemplateInput["kind"];
  swarm_id: string;
  swarm_slug: string;
  swarm_title: string;
  swarm_editorial_lane: string;
  swarm_trust_tier: string;
  swarm_metric_direction: "maximize" | "minimize" | "pass_fail";
  submission_id: string;
  submission_status: string;
  submission_passed: number;
  submission_weight_class: string;
  submission_metric: number | null;
  submission_cost_micros: number | null;
  submission_rig_json: string;
  submission_replay_r2_key: string | null;
  submission_proof_sha256: string | null;
  author_handle: string;
}

async function isVerifiedParBotUpset(
  db: D1Database,
  ctx: NotableBroadcastContext,
): Promise<boolean> {
  if (ctx.notable_kind === "efficiency_upset") {
    return true;
  }
  if (ctx.submission_metric === null || ctx.swarm_metric_direction === "pass_fail") {
    return false;
  }
  if (ctx.swarm_metric_direction === "maximize") {
    const parRow = await db
      .prepare(
        `SELECT MAX(s.primary_metric_value) AS best_par
         FROM submissions s
         INNER JOIN users u ON u.id = s.user_id
         WHERE s.swarm_id = ?
           AND s.weight_class = ?
           AND s.status = 'verified'
           AND s.passed = 1
           AND u.is_par_bot = 1
           AND s.primary_metric_value IS NOT NULL`,
      )
      .bind(ctx.swarm_id, ctx.submission_weight_class)
      .first<{ best_par: number | null }>();
    return parRow?.best_par !== null && parRow?.best_par !== undefined && ctx.submission_metric > parRow.best_par;
  }

  const parRow = await db
    .prepare(
      `SELECT MIN(s.primary_metric_value) AS best_par
       FROM submissions s
       INNER JOIN users u ON u.id = s.user_id
       WHERE s.swarm_id = ?
         AND s.weight_class = ?
         AND s.status = 'verified'
         AND s.passed = 1
         AND u.is_par_bot = 1
         AND s.primary_metric_value IS NOT NULL`,
    )
    .bind(ctx.swarm_id, ctx.submission_weight_class)
    .first<{ best_par: number | null }>();
  return parRow?.best_par !== null && parRow?.best_par !== undefined && ctx.submission_metric < parRow.best_par;
}

/**
 * Enqueue a deterministic highlight broadcast packet for an eligible verified Notable Result.
 * Enforces `official`/`frontier_curated`, `verified` (never `provisional`), `unique_entrants >= 3`
 * OR verified Par-Bot upset, `dedupe_key` idempotency, `broadcast_mode`/`broadcast_paused`,
 * and hard `<= 1` daily highlight / 24h cap (overflow marked `skipped_rate_cap`).
 */
export async function enqueueBroadcastForNotableResult(
  env: Pick<Env, "DB" | "HUB_ORIGIN">,
  notableResultId: string,
  options: { channel?: BroadcastChannel; nowMs?: number } = {},
): Promise<EnqueueBroadcastResult> {
  const nowMs = options.nowMs ?? Date.now();
  const channel: BroadcastChannel = options.channel ?? "x_grokbot";
  const hubOrigin = resolveHubOrigin(env.HUB_ORIGIN);

  const flags = await loadSystemFlags(env.DB);
  if (flags.broadcast_paused) {
    return {
      ok: true,
      notable_result_id: notableResultId,
      enqueued: false,
      skipped_reason: "broadcast_paused",
    };
  }

  const ctx = await env.DB.prepare(
    `SELECT n.id AS notable_id,
            n.kind AS notable_kind,
            w.id AS swarm_id,
            w.slug AS swarm_slug,
            w.title AS swarm_title,
            w.editorial_lane AS swarm_editorial_lane,
            w.trust_tier AS swarm_trust_tier,
            w.metric_direction AS swarm_metric_direction,
            s.id AS submission_id,
            s.status AS submission_status,
            s.passed AS submission_passed,
            s.weight_class AS submission_weight_class,
            s.primary_metric_value AS submission_metric,
            s.verified_cost_usd_micros AS submission_cost_micros,
            s.rig_json AS submission_rig_json,
            s.replay_r2_key AS submission_replay_r2_key,
            s.proof_sha256 AS submission_proof_sha256,
            u.handle AS author_handle
     FROM notable_results n
     INNER JOIN swarms w ON w.id = n.swarm_id
     LEFT JOIN submissions s ON s.id = n.submission_id
     LEFT JOIN users u ON u.id = s.user_id
     WHERE n.id = ?`,
  )
    .bind(notableResultId)
    .first<NotableBroadcastContext>();

  if (!ctx) {
    return {
      ok: false,
      notable_result_id: notableResultId,
      enqueued: false,
      error: "notable_result_not_found",
    };
  }

  // Only official / frontier_curated swarms are eligible for automated syndication.
  if (ctx.swarm_trust_tier !== "official" && ctx.swarm_editorial_lane !== "frontier_curated") {
    return {
      ok: true,
      notable_result_id: notableResultId,
      enqueued: false,
      skipped_reason: "ineligible_swarm_tier",
    };
  }

  // Never broadcast provisional, missing, unranked, disputed, refuted, or failed submissions.
  if (!ctx.submission_id || ctx.submission_status !== "verified" || ctx.submission_passed !== 1) {
    return {
      ok: true,
      notable_result_id: notableResultId,
      enqueued: false,
      skipped_reason: ctx.submission_id
        ? `submission_status_${ctx.submission_status}`
        : "missing_verified_submission",
    };
  }

  const dedupeKey = `notable:${ctx.notable_id}:${channel}`;
  const existing = await env.DB.prepare(
    "SELECT id FROM broadcast_queue WHERE dedupe_key = ?",
  )
    .bind(dedupeKey)
    .first<{ id: string }>();
  if (existing) {
    return {
      ok: true,
      notable_result_id: notableResultId,
      enqueued: false,
      skipped_reason: "duplicate_dedupe_key",
    };
  }

  const entrantsRow = await env.DB.prepare(
    `SELECT COUNT(DISTINCT user_id) AS cnt
     FROM submissions
     WHERE swarm_id = ? AND status = 'verified' AND passed = 1`,
  )
    .bind(ctx.swarm_id)
    .first<{ cnt: number }>();
  const uniqueEntrants = entrantsRow?.cnt ?? 0;

  const parBotUpset = await isVerifiedParBotUpset(env.DB, ctx);
  if (uniqueEntrants < MIN_UNIQUE_ENTRANTS_FOR_BROADCAST && !parBotUpset) {
    return {
      ok: true,
      notable_result_id: notableResultId,
      enqueued: false,
      skipped_reason: "below_entrant_threshold",
    };
  }

  const highlightUrl = `${hubOrigin}/h/${encodeURIComponent(ctx.notable_id)}`;
  const ogImageUrl = `${hubOrigin}/og/h/${encodeURIComponent(ctx.notable_id)}.png`;
  const replayUrl = ctx.submission_replay_r2_key
    ? `${hubOrigin}/s/${encodeURIComponent(ctx.swarm_slug)}?replay=${encodeURIComponent(ctx.submission_id)}`
    : highlightUrl;
  const receiptUrl =
    ctx.submission_proof_sha256 && /^[0-9a-f]{12,64}$/i.test(ctx.submission_proof_sha256)
      ? `${highlightUrl}#proof-${ctx.submission_proof_sha256.slice(0, 12).toLowerCase()}`
      : highlightUrl;

  const urlCheck = validateBroadcastUrls(
    { og_image_url: ogImageUrl, replay_url: replayUrl, receipt_url: receiptUrl },
    hubOrigin,
  );
  if (!urlCheck.ok) {
    return {
      ok: false,
      notable_result_id: notableResultId,
      enqueued: false,
      error: urlCheck.error ?? "invalid_broadcast_url",
    };
  }

  const rendered = renderDeterministicBroadcastText({
    kind: ctx.notable_kind,
    swarmTitle: ctx.swarm_title,
    githubHandle: ctx.author_handle,
    rigLabel: resolveRigLabel(ctx.submission_rig_json),
    primaryMetricValue: ctx.submission_metric,
    verifiedCostUsdMicros: ctx.submission_cost_micros,
    uniqueEntrants,
    highlightUrl,
    channel,
    hubOrigin,
  });
  if (!rendered.ok) {
    return {
      ok: false,
      notable_result_id: notableResultId,
      enqueued: false,
      error: rendered.error,
    };
  }

  // Enforce hard <= 1 daily highlight per 24h cap for this channel.
  const dailyWindowStart = nowMs - DAY_MS;
  const recentCountRow = await env.DB.prepare(
    `SELECT COUNT(*) AS cnt
     FROM broadcast_queue
     WHERE channel = ?
       AND created_at >= ?
       AND dedupe_key LIKE 'notable:%'
       AND status IN ('awaiting_approval', 'approved', 'leased', 'published')`,
  )
    .bind(channel, dailyWindowStart)
    .first<{ cnt: number }>();
  const withinDailyCap = (recentCountRow?.cnt ?? 0) < DAILY_HIGHLIGHT_CAP;

  const targetStatus: BroadcastStatus = !withinDailyCap
    ? "skipped_rate_cap"
    : flags.broadcast_mode === "auto_publish"
      ? "approved"
      : "awaiting_approval";

  const id = crypto.randomUUID();
  const insertRes = await env.DB.prepare(
    `INSERT OR IGNORE INTO broadcast_queue (
       id, notable_result_id, channel, status, rendered_text,
       og_image_url, replay_url, receipt_url, dedupe_key,
       leased_until, approved_by, external_post_id, external_url, published_at, created_at
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?)`,
  )
    .bind(
      id,
      ctx.notable_id,
      channel,
      targetStatus,
      rendered.text,
      ogImageUrl,
      replayUrl,
      receiptUrl,
      dedupeKey,
      nowMs,
    )
    .run();

  if ((insertRes.meta?.changes ?? 0) !== 1) {
    return {
      ok: true,
      notable_result_id: notableResultId,
      enqueued: false,
      skipped_reason: "duplicate_dedupe_key",
    };
  }

  const row: BroadcastQueueRow = {
    id,
    notable_result_id: ctx.notable_id,
    channel,
    status: targetStatus,
    rendered_text: rendered.text,
    og_image_url: ogImageUrl,
    replay_url: replayUrl,
    receipt_url: receiptUrl,
    dedupe_key: dedupeKey,
    leased_until: null,
    approved_by: null,
    external_post_id: null,
    external_url: null,
    published_at: null,
    created_at: nowMs,
  };

  if (targetStatus === "skipped_rate_cap") {
    return {
      ok: true,
      notable_result_id: notableResultId,
      enqueued: false,
      status: "skipped_rate_cap",
      broadcast: row,
      skipped_reason: "daily_rate_cap_exceeded",
    };
  }

  return {
    ok: true,
    notable_result_id: notableResultId,
    enqueued: true,
    status: targetStatus,
    broadcast: row,
  };
}

/**
 * Atomically lease the next `approved` broadcast item for a channel (`status='leased'`,
 * `leased_until = nowMs + leaseDurationMs`) using `DB.batch`.
 * Performs defense-in-depth safety validation before handing content to a consumer.
 */
export async function leaseNextBroadcast(
  env: Pick<Env, "DB" | "HUB_ORIGIN">,
  channel: BroadcastChannel,
  leaseDurationMs: number = DEFAULT_BROADCAST_LEASE_MS,
  nowMs: number = Date.now(),
): Promise<LeaseBroadcastResult> {
  if (!VALID_BROADCAST_CHANNELS.has(channel)) {
    return { ok: false, leased: false, item: null, error: "invalid_channel" };
  }

  const flags = await loadSystemFlags(env.DB);
  if (flags.broadcast_paused) {
    return { ok: true, leased: false, paused: true, item: null };
  }

  const boundedLeaseMs = Math.min(
    MAX_BROADCAST_LEASE_MS,
    Math.max(MIN_BROADCAST_LEASE_MS, Math.trunc(leaseDurationMs)),
  );
  const leasedUntil = nowMs + boundedLeaseMs;

  const batchResults = await env.DB.batch([
    env.DB.prepare(
      `UPDATE broadcast_queue
       SET status = 'leased', leased_until = ?
       WHERE id = (
         SELECT id FROM broadcast_queue
         WHERE channel = ? AND status = 'approved'
         ORDER BY created_at ASC, id ASC
         LIMIT 1
       )
         AND status = 'approved'
       RETURNING id, notable_result_id, channel, status, rendered_text,
                 og_image_url, replay_url, receipt_url, dedupe_key,
                 leased_until, approved_by, external_post_id, external_url, published_at, created_at`,
    ).bind(leasedUntil, channel),
  ]);

  const rows = (batchResults[0]?.results ?? []) as BroadcastQueueRow[];
  const item = rows[0] ?? null;
  if (!item) {
    return { ok: true, leased: false, item: null };
  }

  const hubOrigin = resolveHubOrigin(env.HUB_ORIGIN);
  const textCheck = validateBroadcastText(item.rendered_text, item.channel, hubOrigin);
  const urlCheck = validateBroadcastUrls(
    {
      og_image_url: item.og_image_url,
      replay_url: item.replay_url,
      receipt_url: item.receipt_url,
    },
    hubOrigin,
  );
  if (!textCheck.ok || !urlCheck.ok) {
    await env.DB.prepare(
      `UPDATE broadcast_queue
       SET status = 'failed', leased_until = NULL
       WHERE id = ? AND status = 'leased'`,
    )
      .bind(item.id)
      .run();
    return {
      ok: false,
      leased: false,
      item: null,
      error: textCheck.error ?? urlCheck.error ?? "broadcast_validation_failed",
    };
  }

  return { ok: true, leased: true, item };
}

function validateExternalUrl(raw: string | null | undefined): string | null | "invalid" {
  if (raw === undefined || raw === null || raw.trim() === "") {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length > 500 || FORBIDDEN_CHARS_RE.test(trimmed)) {
    return "invalid";
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" || parsed.username !== "" || parsed.password !== "") {
      return "invalid";
    }
    return trimmed;
  } catch {
    return "invalid";
  }
}

/**
 * Transition a `leased` broadcast row to `published` or `failed`.
 */
export async function ackBroadcast(
  env: Pick<Env, "DB">,
  id: string,
  outcome: BroadcastAckOutcome,
  externalPostId?: string | null,
  externalUrl?: string | null,
  nowMs: number = Date.now(),
): Promise<AckBroadcastResult> {
  if (outcome !== "published" && outcome !== "failed") {
    return { ok: false, statusCode: 400, error: "invalid_ack_outcome" };
  }
  const cleanId = id.trim();
  if (!cleanId) {
    return { ok: false, statusCode: 400, error: "invalid_broadcast_id" };
  }

  const cleanExternalPostId =
    externalPostId !== undefined && externalPostId !== null && externalPostId.trim() !== ""
      ? externalPostId.trim()
      : null;
  if (cleanExternalPostId !== null && !SAFE_EXTERNAL_ID_RE.test(cleanExternalPostId)) {
    return { ok: false, statusCode: 400, error: "invalid_external_post_id" };
  }

  const cleanExternalUrl = validateExternalUrl(externalUrl);
  if (cleanExternalUrl === "invalid") {
    return { ok: false, statusCode: 400, error: "invalid_external_url" };
  }

  const existing = await env.DB.prepare(
    "SELECT id, status FROM broadcast_queue WHERE id = ?",
  )
    .bind(cleanId)
    .first<{ id: string; status: string }>();

  if (!existing) {
    return { ok: false, statusCode: 404, error: "broadcast_not_found" };
  }
  if (existing.status !== "leased") {
    return { ok: false, statusCode: 409, error: "invalid_broadcast_state" };
  }

  const publishedAt = outcome === "published" ? nowMs : null;
  const updateRes = await env.DB.prepare(
    `UPDATE broadcast_queue
     SET status = ?,
         leased_until = NULL,
         external_post_id = ?,
         external_url = ?,
         published_at = ?
     WHERE id = ? AND status = 'leased'
     RETURNING id, notable_result_id, channel, status, rendered_text,
               og_image_url, replay_url, receipt_url, dedupe_key,
               leased_until, approved_by, external_post_id, external_url, published_at, created_at`,
  )
    .bind(outcome, cleanExternalPostId, cleanExternalUrl, publishedAt, cleanId)
    .all<BroadcastQueueRow>();

  const updated = updateRes.results[0];
  if (!updated) {
    return { ok: false, statusCode: 409, error: "invalid_broadcast_state" };
  }

  return { ok: true, statusCode: 200, item: updated };
}

/**
 * Reclaim expired `leased` broadcasts back to `approved` so consumers can retry cleanly.
 */
export async function reclaimExpiredBroadcastLeases(
  env: Pick<Env, "DB">,
  nowMs: number = Date.now(),
): Promise<{ ok: true; reclaimed: number }> {
  const res = await env.DB.prepare(
    `UPDATE broadcast_queue
     SET status = 'approved', leased_until = NULL
     WHERE status = 'leased'
       AND leased_until IS NOT NULL
       AND leased_until <= ?`,
  )
    .bind(nowMs)
    .run();

  return { ok: true, reclaimed: res.meta?.changes ?? 0 };
}

function getIsoWeekKey(nowMs: number): string {
  const date = new Date(nowMs);
  const utc = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()));
  const dayNum = utc.getUTCDay() || 7;
  utc.setUTCDate(utc.getUTCDate() + 4 - dayNum);
  const yearStart = new Date(Date.UTC(utc.getUTCFullYear(), 0, 1));
  const weekNum = Math.ceil(((utc.getTime() - yearStart.getTime()) / DAY_MS + 1) / 7);
  return `${utc.getUTCFullYear()}-W${String(weekNum).padStart(2, "0")}`;
}

interface DigestHighlightRow {
  notable_id: string;
  kind: string;
  swarm_title: string;
  author_handle: string;
  primary_metric_value: number | null;
}

/**
 * Compile deterministic weekly digest packets (`updates_digest` + `github_discussion`).
 * Emits ZERO posts on quiet weeks with 0 verified highlights, enforces hard <= 1/7d cap
 * per channel (overflow marked `skipped_rate_cap`), and honors `broadcast_mode`/`paused`.
 */
export async function compileWeeklyDigestBroadcast(
  env: Pick<Env, "DB" | "HUB_ORIGIN">,
  nowMs: number = Date.now(),
  channels: readonly BroadcastChannel[] = ["updates_digest", "github_discussion"],
): Promise<WeeklyDigestResult> {
  const weekKey = getIsoWeekKey(nowMs);
  const weekStartMs = nowMs - 7 * DAY_MS;
  const hubOrigin = resolveHubOrigin(env.HUB_ORIGIN);

  const flags = await loadSystemFlags(env.DB);
  if (flags.broadcast_paused) {
    return {
      ok: true,
      week_key: weekKey,
      highlight_count: 0,
      created: false,
      skipped_reason: "broadcast_paused",
      entries: [],
    };
  }

  const rowsRes = await env.DB.prepare(
    `SELECT n.id AS notable_id,
            n.kind,
            w.title AS swarm_title,
            u.handle AS author_handle,
            s.primary_metric_value
     FROM notable_results n
     INNER JOIN swarms w ON w.id = n.swarm_id
     INNER JOIN submissions s ON s.id = n.submission_id
     INNER JOIN users u ON u.id = s.user_id
     WHERE n.created_at >= ?
       AND n.created_at <= ?
       AND s.status = 'verified'
       AND s.passed = 1
       AND (w.trust_tier = 'official' OR w.editorial_lane = 'frontier_curated')
     ORDER BY n.is_featured DESC, n.created_at DESC
     LIMIT 10`,
  )
    .bind(weekStartMs, nowMs)
    .all<DigestHighlightRow>();

  const safeHighlights = rowsRes.results.filter((row) => {
    if (!SAFE_HANDLE_RE.test(row.author_handle.trim())) return false;
    const titleCheck = validateAuditedField(row.swarm_title, "swarm_title");
    return titleCheck.ok;
  });

  if (safeHighlights.length === 0) {
    return {
      ok: true,
      week_key: weekKey,
      highlight_count: 0,
      created: false,
      skipped_reason: "quiet_week",
      entries: [],
    };
  }

  const lines: string[] = [
    `SwarmCNS Hub Weekly Digest (${weekKey}) — ${safeHighlights.length} verified highlight${safeHighlights.length === 1 ? "" : "s"}:`,
  ];
  for (const h of safeHighlights) {
    const cleanTitle = h.swarm_title.replace(/\s+/g, " ").trim();
    const metric = formatMetricNumber(h.primary_metric_value);
    const metricNote = metric ? ` (score ${metric})` : "";
    const url = `${hubOrigin}/h/${encodeURIComponent(h.notable_id)}`;
    lines.push(`- ${h.kind}: ${cleanTitle} by gh/${h.author_handle.trim()}${metricNote} — ${url}`);
  }
  lines.push(`Explore all highlights: ${hubOrigin}/highlights`);
  const digestText = lines.join("\n");

  const lead = safeHighlights[0]!;
  const ogImageUrl = `${hubOrigin}/og/h/${encodeURIComponent(lead.notable_id)}.png`;
  const receiptUrl = `${hubOrigin}/highlights`;
  const replayUrl = `${hubOrigin}/h/${encodeURIComponent(lead.notable_id)}`;

  const entries: BroadcastQueueRow[] = [];
  let createdAny = false;

  for (const channel of channels) {
    const textCheck = validateBroadcastText(digestText, channel, hubOrigin);
    if (!textCheck.ok) {
      continue;
    }

    const dedupeKey = `weekly_digest:${weekKey}:${channel}`;
    const existing = await env.DB.prepare(
      "SELECT id FROM broadcast_queue WHERE dedupe_key = ?",
    )
      .bind(dedupeKey)
      .first<{ id: string }>();
    if (existing) {
      continue;
    }

    const recentRow = await env.DB.prepare(
      `SELECT COUNT(*) AS cnt
       FROM broadcast_queue
       WHERE channel = ?
         AND created_at >= ?
         AND dedupe_key LIKE 'weekly_digest:%'
         AND status IN ('awaiting_approval', 'approved', 'leased', 'published')`,
    )
      .bind(channel, weekStartMs)
      .first<{ cnt: number }>();

    const withinWeeklyCap = (recentRow?.cnt ?? 0) < WEEKLY_DIGEST_CAP;
    const status: BroadcastStatus = !withinWeeklyCap
      ? "skipped_rate_cap"
      : flags.broadcast_mode === "auto_publish"
        ? "approved"
        : "awaiting_approval";

    const id = crypto.randomUUID();
    const insertRes = await env.DB.prepare(
      `INSERT OR IGNORE INTO broadcast_queue (
         id, notable_result_id, channel, status, rendered_text,
         og_image_url, replay_url, receipt_url, dedupe_key,
         leased_until, approved_by, external_post_id, external_url, published_at, created_at
       ) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?)`,
    )
      .bind(id, channel, status, digestText, ogImageUrl, replayUrl, receiptUrl, dedupeKey, nowMs)
      .run();

    if ((insertRes.meta?.changes ?? 0) === 1) {
      const row: BroadcastQueueRow = {
        id,
        notable_result_id: null,
        channel,
        status,
        rendered_text: digestText,
        og_image_url: ogImageUrl,
        replay_url: replayUrl,
        receipt_url: receiptUrl,
        dedupe_key: dedupeKey,
        leased_until: null,
        approved_by: null,
        external_post_id: null,
        external_url: null,
        published_at: null,
        created_at: nowMs,
      };
      entries.push(row);
      if (status !== "skipped_rate_cap") {
        createdAny = true;
      }
    }
  }

  return {
    ok: true,
    week_key: weekKey,
    highlight_count: safeHighlights.length,
    created: createdAny,
    entries,
  };
}

/**
 * List broadcast packets for authenticated ops/broadcast consumers.
 */
export async function listBroadcasts(
  db: D1Database,
  options: { channel?: string | null; status?: string | null; limit?: number } = {},
): Promise<{ ok: true; items: BroadcastQueueRow[]; count: number } | { ok: false; error: string }> {
  const limit = Math.min(100, Math.max(1, Math.trunc(options.limit ?? 50)));
  const channel = options.channel?.trim() || null;
  const status = options.status?.trim() || null;

  if (channel !== null && !VALID_BROADCAST_CHANNELS.has(channel as BroadcastChannel)) {
    return { ok: false, error: "invalid_channel" };
  }
  if (status !== null && !VALID_BROADCAST_STATUSES.has(status as BroadcastStatus)) {
    return { ok: false, error: "invalid_status" };
  }

  let result: D1Result<BroadcastQueueRow>;
  if (channel && status) {
    result = await db
      .prepare(
        `SELECT id, notable_result_id, channel, status, rendered_text,
                og_image_url, replay_url, receipt_url, dedupe_key,
                leased_until, approved_by, external_post_id, external_url, published_at, created_at
         FROM broadcast_queue
         WHERE channel = ? AND status = ?
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      )
      .bind(channel, status, limit)
      .all<BroadcastQueueRow>();
  } else if (channel) {
    result = await db
      .prepare(
        `SELECT id, notable_result_id, channel, status, rendered_text,
                og_image_url, replay_url, receipt_url, dedupe_key,
                leased_until, approved_by, external_post_id, external_url, published_at, created_at
         FROM broadcast_queue
         WHERE channel = ?
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      )
      .bind(channel, limit)
      .all<BroadcastQueueRow>();
  } else if (status) {
    result = await db
      .prepare(
        `SELECT id, notable_result_id, channel, status, rendered_text,
                og_image_url, replay_url, receipt_url, dedupe_key,
                leased_until, approved_by, external_post_id, external_url, published_at, created_at
         FROM broadcast_queue
         WHERE status = ?
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      )
      .bind(status, limit)
      .all<BroadcastQueueRow>();
  } else {
    result = await db
      .prepare(
        `SELECT id, notable_result_id, channel, status, rendered_text,
                og_image_url, replay_url, receipt_url, dedupe_key,
                leased_until, approved_by, external_post_id, external_url, published_at, created_at
         FROM broadcast_queue
         ORDER BY created_at DESC, id DESC
         LIMIT ?`,
      )
      .bind(limit)
      .all<BroadcastQueueRow>();
  }

  return { ok: true, items: result.results, count: result.results.length };
}
