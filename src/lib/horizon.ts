// SPDX-License-Identifier: Apache-2.0
/**
 * External-Solution Radar ("Solved Elsewhere") & Horizon Watcher Cron.
 *
 * Queries only allowlisted metadata hosts via `hubFetch`:
 *   - `api.github.com` (`teorth/erdosproblems`)
 *   - `export.arxiv.org` (metadata only; raw preprints NEVER auto-close Frontier swarms)
 *   - `api.crossref.org` (peer-reviewed `journal-article` DOIs provide Tier-1 corroboration)
 *
 * Preserves all prior partial-progress Cred, honors `external_published_at` cutoff,
 * awards +20 Scout Cred (tier-scaled) on verified confirmation, transitions swarms to
 * `resolved_externally`, and generates a safe 1-click GitHub template-generator URL
 * (never autonomous org repo creation).
 */

import type { Env } from "../types";
import {
  CRED_POINTS,
  DAY_MS,
  TRUST_TIER_CONFIG,
  computeCredEntryHash,
  recomputeUserCredBalances,
  type TrustTier,
} from "./cred";
import { base64Decode, decodeUtf8Strict } from "./crypto";
import { hubFetch, readResponseJsonBounded } from "./hubFetch";

export const ALLOWED_CITATION_HOSTS: ReadonlySet<string> = Object.freeze(
  new Set<string>([
    "arxiv.org",
    "www.arxiv.org",
    "export.arxiv.org",
    "doi.org",
    "dx.doi.org",
    "github.com",
    "www.github.com",
  ]),
);

export const GITHUB_TEMPLATE_OWNER = "swarmcns";
export const GITHUB_TEMPLATE_NAME = "lean4-formalization-template";
export const EXTERNAL_REVIEW_WINDOW_DAYS = 7;

const CROSSREF_API_BASE = "https://api.crossref.org/works/";
const ARXIV_QUERY_BASE = "https://export.arxiv.org/api/query";
const ERDOS_PROBLEMS_API_URL =
  "https://api.github.com/repos/teorth/erdosproblems/contents/data/problems.yaml";

const DOI_RE = /^10\.\d{4,9}\/\S+$/i;
const ARXIV_ID_RE = /^(\d{4}\.\d{4,5}(?:v\d+)?|[a-z-]+(?:\.[A-Z]{2})?\/\d{7}(?:v\d+)?)$/;
const GITHUB_REPO_PATH_RE = /^\/([A-Za-z0-9][A-Za-z0-9._-]{0,99})\/([A-Za-z0-9][A-Za-z0-9._-]{0,99})(?:\/.*)?$/;

export type CitationSource =
  | "arxiv"
  | "crossref_doi"
  | "teorth_erdos"
  | "github_proof"
  | "journal";

export interface ValidatedCitation {
  ok: true;
  normalized_url: string;
  source: CitationSource;
  arxiv_id?: string;
  doi?: string;
  erdos_number?: number;
}

export interface InvalidCitation {
  ok: false;
  error: string;
  message: string;
}

export interface Tier1VerificationResult {
  tier1_corroborated: boolean;
  resolved_source: CitationSource;
  external_published_at: number | null;
  reason: string;
  metadata_title?: string;
}

export interface SubmitExternalClaimResult {
  ok: boolean;
  status: number;
  error?: string;
  message?: string;
  claim_id?: string;
  claim_status?: "pending" | "under_review" | "verified" | "rejected";
  swarm_status?: string;
  tier1_corroborated?: boolean;
  scout_cred_awarded?: number;
  external_published_at?: number | null;
  formalization_template_url?: string;
  reason?: string;
}

export interface HorizonCronResult {
  ok: true;
  checked_claims: number;
  confirmed_claims: number;
  checked_erdos_swarms: number;
  detected_erdos_solved: number;
  errors: Array<{ ref: string; message: string }>;
}

/**
 * Pure helper honoring the `external_published_at` independent-discovery cutoff.
 */
export function isEligibleBeforeExternalCutoff(
  attestedAtMs: number,
  externalPublishedAtMs: number | null | undefined,
): boolean {
  if (externalPublishedAtMs === null || externalPublishedAtMs === undefined) {
    return true;
  }
  return attestedAtMs <= externalPublishedAtMs;
}

/**
 * Build a safe 1-click GitHub template-generator URL for spawning a Lean 4
 * Formalization Swarm. Never performs autonomous org repo creation.
 */
export function buildFormalizationTemplateUrl(params: {
  swarmSlug: string;
  swarmTitle: string;
  citationUrl: string;
}): string {
  const safeNameBase = params.swarmSlug
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 72);
  const repoName = `${safeNameBase || "frontier-proof"}-lean4`;

  const cleanTitle = params.swarmTitle.replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 120);
  const cleanCitation = params.citationUrl.replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, 120);
  const description = `Lean 4 formalization swarm for ${cleanTitle} (${cleanCitation})`.slice(0, 200);

  const url = new URL("https://github.com/new");
  url.searchParams.set("template_owner", GITHUB_TEMPLATE_OWNER);
  url.searchParams.set("template_name", GITHUB_TEMPLATE_NAME);
  url.searchParams.set("name", repoName);
  url.searchParams.set("description", description);
  url.searchParams.set("visibility", "public");
  return url.toString();
}

/**
 * Validate and classify an external citation URL against the strict allowlist
 * (`arxiv.org`, `doi.org`, `github.com`).
 */
export function validateCitationUrl(rawUrl: string): ValidatedCitation | InvalidCitation {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: "invalid_citation_url", message: "Citation URL is invalid" };
  }

  if (parsed.protocol !== "https:") {
    return { ok: false, error: "insecure_citation_url", message: "Citation URL must use HTTPS" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return {
      ok: false,
      error: "embedded_credentials",
      message: "Citation URL must not embed credentials",
    };
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return {
      ok: false,
      error: "forbidden_port",
      message: "Citation URL must use default HTTPS port 443",
    };
  }

  const host = parsed.hostname.toLowerCase();
  if (!ALLOWED_CITATION_HOSTS.has(host)) {
    return {
      ok: false,
      error: "citation_host_not_allowlisted",
      message: `Citation host is not allowlisted: ${host}`,
    };
  }

  if (host === "arxiv.org" || host === "www.arxiv.org" || host === "export.arxiv.org") {
    const m = /^\/(?:abs|pdf)\/(.+?)(?:\.pdf)?\/?$/.exec(parsed.pathname);
    const idCandidate = m?.[1]?.trim() ?? "";
    if (!ARXIV_ID_RE.test(idCandidate)) {
      return {
        ok: false,
        error: "invalid_arxiv_url",
        message: "arXiv URL must point to /abs/<id> or /pdf/<id>",
      };
    }
    return {
      ok: true,
      normalized_url: `https://arxiv.org/abs/${idCandidate}`,
      source: "arxiv",
      arxiv_id: idCandidate,
    };
  }

  if (host === "doi.org" || host === "dx.doi.org") {
    const doiCandidate = decodeURIComponent(parsed.pathname.replace(/^\/+/, "")).trim();
    if (!DOI_RE.test(doiCandidate)) {
      return {
        ok: false,
        error: "invalid_doi_url",
        message: "DOI URL must contain a valid 10.<registrant>/<suffix> identifier",
      };
    }
    return {
      ok: true,
      normalized_url: `https://doi.org/${doiCandidate}`,
      source: "crossref_doi",
      doi: doiCandidate,
    };
  }

  // github.com
  const ghMatch = GITHUB_REPO_PATH_RE.exec(parsed.pathname);
  if (!ghMatch || !ghMatch[1] || !ghMatch[2]) {
    return {
      ok: false,
      error: "invalid_github_citation_url",
      message: "GitHub citation URL must include /owner/repo",
    };
  }
  const owner = ghMatch[1].toLowerCase();
  const repo = ghMatch[2].toLowerCase();
  if (owner === "teorth" && repo === "erdosproblems") {
    const erdosMatch = /(?:problems\/|#)(\d+)/i.exec(parsed.pathname + parsed.hash);
    const result: ValidatedCitation = {
      ok: true,
      normalized_url: parsed.toString(),
      source: "teorth_erdos",
    };
    if (erdosMatch && erdosMatch[1]) {
      const num = Number.parseInt(erdosMatch[1], 10);
      if (Number.isSafeInteger(num) && num > 0) {
        result.erdos_number = num;
      }
    }
    return result;
  }

  return {
    ok: true,
    normalized_url: parsed.toString(),
    source: "github_proof",
  };
}

function parseCrossrefDateMs(msg: Record<string, unknown>): number | null {
  for (const key of ["published-print", "published-online", "published", "issued", "created"]) {
    const field = msg[key];
    if (!field || typeof field !== "object" || Array.isArray(field)) continue;
    const obj = field as Record<string, unknown>;
    if (Array.isArray(obj["date-parts"]) && Array.isArray(obj["date-parts"][0])) {
      const parts = obj["date-parts"][0] as unknown[];
      const year = typeof parts[0] === "number" ? parts[0] : null;
      const month = typeof parts[1] === "number" ? parts[1] : 1;
      const day = typeof parts[2] === "number" ? parts[2] : 1;
      if (year !== null && year >= 1900 && year <= 2200) {
        return Date.UTC(year, Math.max(0, month - 1), Math.max(1, day));
      }
    }
    if (typeof obj["date-time"] === "string") {
      const ms = Date.parse(obj["date-time"]);
      if (Number.isFinite(ms)) return ms;
    }
  }
  return null;
}

function parseErdosProblemSolved(yamlText: string, problemNumber: number): {
  found: boolean;
  solved: boolean;
  state: string | null;
} {
  const lines = yamlText.split(/\r?\n/);
  let inTarget = false;
  let found = false;
  let state: string | null = null;

  for (const line of lines) {
    const numMatch = /^\s*-?\s*number:\s*["']?(\d+)["']?\s*$/.exec(line);
    if (numMatch && numMatch[1]) {
      const num = Number.parseInt(numMatch[1], 10);
      if (inTarget) {
        break;
      }
      if (num === problemNumber) {
        inTarget = true;
        found = true;
      }
      continue;
    }
    if (inTarget) {
      const stateMatch = /^\s*state:\s*["']?([a-zA-Z_ -]+)["']?\s*$/.exec(line);
      if (stateMatch && stateMatch[1]) {
        state = stateMatch[1].trim().toLowerCase();
        break;
      }
    }
  }

  const solved =
    state === "proved" ||
    state === "solved" ||
    state === "disproved" ||
    state === "proved (lean)" ||
    state === "disproved (lean)";

  return { found, solved, state };
}

function extractErdosNumberFromRefs(externalRefsJson: string): number | null {
  try {
    const parsed: unknown = JSON.parse(externalRefsJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const raw = (parsed as Record<string, unknown>).erdos_number;
    if (typeof raw === "number" && Number.isSafeInteger(raw) && raw > 0) return raw;
    if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
      const n = Number.parseInt(raw.trim(), 10);
      if (Number.isSafeInteger(n) && n > 0) return n;
    }
  } catch {
    return null;
  }
  return null;
}

async function fetchErdosProblemsYaml(env: Pick<Env, "HUB_ENV">): Promise<string | null> {
  const res = await hubFetch(
    ERDOS_PROBLEMS_API_URL,
    {
      method: "GET",
      headers: {
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
      },
    },
    env,
    { maxBytes: 2 * 1024 * 1024 },
  );
  if (!res.ok) return null;
  const contentType = res.headers.get("Content-Type")?.toLowerCase() ?? "";
  if (contentType.includes("json")) {
    const data = await readResponseJsonBounded<{ content?: string; encoding?: string }>(
      res,
      2 * 1024 * 1024,
    );
    if (typeof data.content === "string" && (data.encoding === "base64" || !data.encoding)) {
      return decodeUtf8Strict(base64Decode(data.content));
    }
    return null;
  }
  return res.text();
}

/**
 * Verify a citation against allowlisted metadata APIs and enforce Tier-1
 * corroboration. Raw arXiv preprints NEVER return `tier1_corroborated: true`.
 */
export async function verifyExternalCitationTier1(
  env: Pick<Env, "HUB_ENV">,
  citation: ValidatedCitation,
  options: { erdosNumberHint?: number | null; erdosYamlCache?: string | null } = {},
): Promise<Tier1VerificationResult> {
  if (citation.source === "arxiv" && citation.arxiv_id) {
    let publishedMs: number | null = null;
    let title: string | undefined;
    try {
      const res = await hubFetch(
        `${ARXIV_QUERY_BASE}?id_list=${encodeURIComponent(citation.arxiv_id)}`,
        { method: "GET", headers: { Accept: "application/atom+xml" } },
        env,
        { maxBytes: 128 * 1024 },
      );
      if (res.ok) {
        const xml = await res.text();
        const pubMatch = /<published>([^<]+)<\/published>/i.exec(xml);
        if (pubMatch && pubMatch[1]) {
          const ms = Date.parse(pubMatch[1].trim());
          if (Number.isFinite(ms)) publishedMs = ms;
        }
        const titleMatch = /<entry>[\s\S]*?<title>([\s\S]*?)<\/title>/i.exec(xml);
        if (titleMatch && titleMatch[1]) {
          title = titleMatch[1].replace(/\s+/g, " ").trim().slice(0, 200);
        }
      }
    } catch {
      // Metadata fetch failure still leaves raw arXiv strictly uncorroborated.
    }
    const result: Tier1VerificationResult = {
      tier1_corroborated: false,
      resolved_source: "arxiv",
      external_published_at: publishedMs,
      reason: "raw_arxiv_requires_tier1_corroboration",
    };
    if (title !== undefined) result.metadata_title = title;
    return result;
  }

  if (citation.source === "crossref_doi" && citation.doi) {
    try {
      const res = await hubFetch(
        `${CROSSREF_API_BASE}${encodeURIComponent(citation.doi)}`,
        { method: "GET", headers: { Accept: "application/json" } },
        env,
        { maxBytes: 256 * 1024 },
      );
      if (!res.ok) {
        return {
          tier1_corroborated: false,
          resolved_source: "crossref_doi",
          external_published_at: null,
          reason: `crossref_lookup_http_${res.status}`,
        };
      }
      const data = await readResponseJsonBounded<{ message?: Record<string, unknown> }>(
        res,
        256 * 1024,
      );
      const msg = data.message;
      if (!msg || typeof msg !== "object") {
        return {
          tier1_corroborated: false,
          resolved_source: "crossref_doi",
          external_published_at: null,
          reason: "crossref_missing_message",
        };
      }
      const publishedMs = parseCrossrefDateMs(msg);
      const workType = typeof msg.type === "string" ? msg.type.toLowerCase() : "";
      const titleArr = Array.isArray(msg.title) ? msg.title : [];
      const title =
        typeof titleArr[0] === "string" ? titleArr[0].trim().slice(0, 200) : undefined;

      if (workType === "journal-article") {
        const result: Tier1VerificationResult = {
          tier1_corroborated: true,
          resolved_source: "journal",
          external_published_at: publishedMs,
          reason: "crossref_peer_reviewed_journal_article",
        };
        if (title !== undefined) result.metadata_title = title;
        return result;
      }

      const result: Tier1VerificationResult = {
        tier1_corroborated: false,
        resolved_source: "crossref_doi",
        external_published_at: publishedMs,
        reason: `crossref_type_not_peer_reviewed:${workType || "unknown"}`,
      };
      if (title !== undefined) result.metadata_title = title;
      return result;
    } catch {
      return {
        tier1_corroborated: false,
        resolved_source: "crossref_doi",
        external_published_at: null,
        reason: "crossref_lookup_unavailable",
      };
    }
  }

  if (citation.source === "teorth_erdos") {
    const problemNumber = citation.erdos_number ?? options.erdosNumberHint ?? null;
    if (!problemNumber) {
      return {
        tier1_corroborated: false,
        resolved_source: "teorth_erdos",
        external_published_at: null,
        reason: "erdos_problem_number_missing",
      };
    }
    try {
      const yamlText =
        options.erdosYamlCache !== undefined
          ? options.erdosYamlCache
          : await fetchErdosProblemsYaml(env);
      if (!yamlText) {
        return {
          tier1_corroborated: false,
          resolved_source: "teorth_erdos",
          external_published_at: null,
          reason: "erdos_registry_unavailable",
        };
      }
      const parsed = parseErdosProblemSolved(yamlText, problemNumber);
      if (parsed.found && parsed.solved) {
        return {
          tier1_corroborated: true,
          resolved_source: "teorth_erdos",
          external_published_at: null,
          reason: `teorth_erdos_status:${parsed.state}`,
        };
      }
      return {
        tier1_corroborated: false,
        resolved_source: "teorth_erdos",
        external_published_at: null,
        reason: parsed.found
          ? `teorth_erdos_not_solved:${parsed.state ?? "unknown"}`
          : "teorth_erdos_problem_not_found",
      };
    } catch {
      return {
        tier1_corroborated: false,
        resolved_source: "teorth_erdos",
        external_published_at: null,
        reason: "erdos_registry_unavailable",
      };
    }
  }

  return {
    tier1_corroborated: false,
    resolved_source: "github_proof",
    external_published_at: null,
    reason: "steward_confirmation_required",
  };
}

function buildRecomputeUserBalanceStmt(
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

/**
 * Submit an external-solution ("Solved Elsewhere") claim for a swarm.
 * Tier-1 corroborated claims immediately resolve the swarm to `resolved_externally`,
 * preserve all prior partial-progress Cred, and award +20 Scout Cred (tier-scaled).
 * Raw arXiv preprints enter `under_review` and NEVER auto-close Frontier swarms.
 */
export async function submitExternalSolutionClaim(
  env: Env,
  params: {
    swarmIdOrSlug: string;
    reporterUserId: string;
    citationUrl: string;
    summary: string;
    externalPublishedAt?: number | null;
    nowMs?: number;
  },
): Promise<SubmitExternalClaimResult> {
  const nowMs = params.nowMs ?? Date.now();
  const validated = validateCitationUrl(params.citationUrl);
  if (!validated.ok) {
    return { ok: false, status: 400, error: validated.error, message: validated.message };
  }

  const summary = params.summary.trim();
  if (summary.length < 10 || summary.length > 2000) {
    return {
      ok: false,
      status: 400,
      error: "invalid_summary",
      message: "External solution summary must be between 10 and 2000 characters",
    };
  }

  const swarm = await env.DB.prepare(
    `SELECT id, slug, title, status, trust_tier, external_refs_json
     FROM swarms
     WHERE id = ? OR slug = ? COLLATE NOCASE
     LIMIT 1`,
  )
    .bind(params.swarmIdOrSlug, params.swarmIdOrSlug)
    .first<{
      id: string;
      slug: string;
      title: string;
      status: string;
      trust_tier: TrustTier;
      external_refs_json: string;
    }>();

  if (!swarm || swarm.status === "quarantined" || swarm.status === "removed") {
    return { ok: false, status: 404, error: "swarm_not_found" };
  }
  if (swarm.status === "resolved_externally") {
    return {
      ok: false,
      status: 409,
      error: "swarm_already_resolved_externally",
      message: "Swarm has already been resolved by a verified external solution",
    };
  }

  const existing = await env.DB.prepare(
    `SELECT id FROM external_solution_claims
     WHERE swarm_id = ? AND citation_url = ? AND status IN ('pending', 'under_review', 'verified')
     LIMIT 1`,
  )
    .bind(swarm.id, validated.normalized_url)
    .first<{ id: string }>();

  if (existing) {
    return { ok: false, status: 409, error: "duplicate_external_claim" };
  }

  const erdosHint = extractErdosNumberFromRefs(swarm.external_refs_json);
  const check = await verifyExternalCitationTier1(env, validated, { erdosNumberHint: erdosHint });
  const publishedAtMs = check.external_published_at ?? params.externalPublishedAt ?? null;

  const templateUrl = buildFormalizationTemplateUrl({
    swarmSlug: swarm.slug,
    swarmTitle: swarm.title,
    citationUrl: validated.normalized_url,
  });

  const claimId = crypto.randomUUID();

  if (!check.tier1_corroborated) {
    await env.DB.prepare(
      `INSERT INTO external_solution_claims (
         id, swarm_id, reporter_user_id, citation_url, citation_source,
         external_published_at, summary, status, verified_by,
         forked_formalization_swarm_id, created_at, resolved_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 'under_review', NULL, NULL, ?, NULL)`,
    )
      .bind(
        claimId,
        swarm.id,
        params.reporterUserId,
        validated.normalized_url,
        check.resolved_source,
        publishedAtMs,
        summary,
        nowMs,
      )
      .run();

    return {
      ok: true,
      status: 201,
      claim_id: claimId,
      claim_status: "under_review",
      swarm_status: swarm.status,
      tier1_corroborated: false,
      scout_cred_awarded: 0,
      external_published_at: publishedAtMs,
      formalization_template_url: templateUrl,
      reason: check.reason,
    };
  }

  // Tier-1 corroborated: atomically verify claim, transition swarm -> resolved_externally,
  // preserve ALL prior partial-progress Cred, and award +20 Scout Cred (tier-scaled).
  const tierCfg = TRUST_TIER_CONFIG[swarm.trust_tier] ?? TRUST_TIER_CONFIG.unranked;
  const scoutDelta =
    tierCfg.bucket !== null && tierCfg.multiplier > 0
      ? Math.floor(CRED_POINTS.SKEPTIC_EXTERNAL_SCOUT * tierCfg.multiplier)
      : 0;
  const resolutionJson = JSON.stringify({
    claim_id: claimId,
    citation_url: validated.normalized_url,
    citation_source: check.resolved_source,
    external_published_at: publishedAtMs,
    corroboration_reason: check.reason,
    metadata_title: check.metadata_title ?? null,
    formalization_template_url: templateUrl,
    resolved_at: nowMs,
  });

  const statements: D1PreparedStatement[] = [
    env.DB.prepare(
      `INSERT INTO external_solution_claims (
         id, swarm_id, reporter_user_id, citation_url, citation_source,
         external_published_at, summary, status, verified_by,
         forked_formalization_swarm_id, created_at, resolved_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, 'verified', NULL, NULL, ?, ?)`,
    ).bind(
      claimId,
      swarm.id,
      params.reporterUserId,
      validated.normalized_url,
      check.resolved_source,
      publishedAtMs,
      summary,
      nowMs,
      nowMs,
    ),
    env.DB.prepare(
      `UPDATE swarms
       SET status = 'resolved_externally',
           external_resolution_json = ?,
           updated_at = ?
       WHERE id = ? AND status != 'resolved_externally'`,
    ).bind(resolutionJson, nowMs, swarm.id),
    env.DB.prepare(
      `INSERT INTO moderation_log (
         id, target_type, target_id, action, visibility, public_summary,
         actor_type, actor_user_id, reason, created_at
       ) VALUES (?, 'swarm', ?, 'promote_frontier', 'public', ?, 'system', NULL, ?, ?)`,
    ).bind(
      crypto.randomUUID(),
      swarm.id,
      `Swarm marked resolved_externally via Tier-1 citation (${check.resolved_source}).`,
      check.reason,
      nowMs,
    ),
  ];

  if (tierCfg.bucket !== null && scoutDelta > 0) {
    const idempotencyKey = `cred:ext_claim:${claimId}:scout`;
    const entryHash = await computeCredEntryHash({
      idempotencyKey,
      userId: params.reporterUserId,
      counterpartyUserId: null,
      swarmId: swarm.id,
      submissionId: null,
      bucket: tierCfg.bucket,
      axis: "skeptic",
      settlementState: "settled",
      eventType: "skeptic_external_scout",
      delta: scoutDelta,
      revokesEntryId: null,
      createdAt: nowMs,
    });
    statements.push(
      env.DB.prepare(
        `INSERT OR IGNORE INTO cred_ledger (
           id, user_id, counterparty_user_id, swarm_id, submission_id,
           bucket, axis, settlement_state, event_type, delta,
           idempotency_key, reason_code, revokes_entry_id, actor_user_id,
           entry_hash, created_at
         ) VALUES (?, ?, NULL, ?, NULL, ?, 'skeptic', 'settled', 'skeptic_external_scout', ?, ?, 'verified_external_solution_scout', NULL, NULL, ?, ?)`,
      ).bind(
        crypto.randomUUID(),
        params.reporterUserId,
        swarm.id,
        tierCfg.bucket,
        scoutDelta,
        idempotencyKey,
        entryHash,
        nowMs,
      ),
      buildRecomputeUserBalanceStmt(env.DB, params.reporterUserId, nowMs),
    );
  }

  await env.DB.batch(statements);

  return {
    ok: true,
    status: 201,
    claim_id: claimId,
    claim_status: "verified",
    swarm_status: "resolved_externally",
    tier1_corroborated: true,
    scout_cred_awarded: scoutDelta,
    external_published_at: publishedAtMs,
    formalization_template_url: templateUrl,
    reason: check.reason,
  };
}

/**
 * Steward confirmation of a pending/under_review external solution claim
 * (e.g. after the 7d `external_claim_under_review` banner).
 * Preserves all prior partial-progress Cred and awards +20 Scout Cred.
 */
export async function confirmExternalSolutionClaim(
  env: Env,
  params: {
    claimId: string;
    verifierUserId: string;
    nowMs?: number;
  },
): Promise<SubmitExternalClaimResult> {
  const nowMs = params.nowMs ?? Date.now();
  const row = await env.DB.prepare(
    `SELECT c.id, c.swarm_id, c.reporter_user_id, c.citation_url, c.citation_source,
            c.external_published_at, c.status,
            w.slug AS swarm_slug, w.title AS swarm_title, w.trust_tier AS swarm_trust_tier
     FROM external_solution_claims c
     INNER JOIN swarms w ON w.id = c.swarm_id
     WHERE c.id = ?`,
  )
    .bind(params.claimId)
    .first<{
      id: string;
      swarm_id: string;
      reporter_user_id: string;
      citation_url: string;
      citation_source: CitationSource;
      external_published_at: number | null;
      status: string;
      swarm_slug: string;
      swarm_title: string;
      swarm_trust_tier: TrustTier;
    }>();

  if (!row) {
    return { ok: false, status: 404, error: "claim_not_found" };
  }
  if (row.status === "verified") {
    return { ok: false, status: 409, error: "claim_already_verified" };
  }
  if (row.status === "rejected") {
    return { ok: false, status: 409, error: "claim_already_rejected" };
  }

  const templateUrl = buildFormalizationTemplateUrl({
    swarmSlug: row.swarm_slug,
    swarmTitle: row.swarm_title,
    citationUrl: row.citation_url,
  });

  const tierCfg = TRUST_TIER_CONFIG[row.swarm_trust_tier] ?? TRUST_TIER_CONFIG.unranked;
  const scoutDelta =
    tierCfg.bucket !== null && tierCfg.multiplier > 0
      ? Math.floor(CRED_POINTS.SKEPTIC_EXTERNAL_SCOUT * tierCfg.multiplier)
      : 0;

  const resolutionJson = JSON.stringify({
    claim_id: row.id,
    citation_url: row.citation_url,
    citation_source: row.citation_source,
    external_published_at: row.external_published_at,
    corroboration_reason: "steward_confirmed",
    verified_by: params.verifierUserId,
    formalization_template_url: templateUrl,
    resolved_at: nowMs,
  });

  const statements: D1PreparedStatement[] = [
    env.DB.prepare(
      `UPDATE external_solution_claims
       SET status = 'verified',
           verified_by = ?,
           resolved_at = ?
       WHERE id = ? AND status IN ('pending', 'under_review')`,
    ).bind(params.verifierUserId, nowMs, row.id),
    env.DB.prepare(
      `UPDATE swarms
       SET status = 'resolved_externally',
           external_resolution_json = ?,
           updated_at = ?
       WHERE id = ?`,
    ).bind(resolutionJson, nowMs, row.swarm_id),
  ];

  if (tierCfg.bucket !== null && scoutDelta > 0) {
    const idempotencyKey = `cred:ext_claim:${row.id}:scout`;
    const entryHash = await computeCredEntryHash({
      idempotencyKey,
      userId: row.reporter_user_id,
      counterpartyUserId: null,
      swarmId: row.swarm_id,
      submissionId: null,
      bucket: tierCfg.bucket,
      axis: "skeptic",
      settlementState: "settled",
      eventType: "skeptic_external_scout",
      delta: scoutDelta,
      revokesEntryId: null,
      createdAt: nowMs,
    });
    statements.push(
      env.DB.prepare(
        `INSERT OR IGNORE INTO cred_ledger (
           id, user_id, counterparty_user_id, swarm_id, submission_id,
           bucket, axis, settlement_state, event_type, delta,
           idempotency_key, reason_code, revokes_entry_id, actor_user_id,
           entry_hash, created_at
         ) VALUES (?, ?, NULL, ?, NULL, ?, 'skeptic', 'settled', 'skeptic_external_scout', ?, ?, 'verified_external_solution_scout', NULL, ?, ?, ?)`,
      ).bind(
        crypto.randomUUID(),
        row.reporter_user_id,
        row.swarm_id,
        tierCfg.bucket,
        scoutDelta,
        idempotencyKey,
        params.verifierUserId,
        entryHash,
        nowMs,
      ),
      buildRecomputeUserBalanceStmt(env.DB, row.reporter_user_id, nowMs),
    );
  }

  await env.DB.batch(statements);
  if (scoutDelta > 0) {
    await recomputeUserCredBalances(env.DB, row.reporter_user_id, nowMs);
  }

  return {
    ok: true,
    status: 200,
    claim_id: row.id,
    claim_status: "verified",
    swarm_status: "resolved_externally",
    tier1_corroborated: true,
    scout_cred_awarded: scoutDelta,
    external_published_at: row.external_published_at,
    formalization_template_url: templateUrl,
    reason: "steward_confirmed",
  };
}

/**
 * Weekly Horizon Watcher Cron.
 * Re-checks pending/under_review Tier-1 claims (`crossref_doi`, `teorth_erdos`) and
 * scans active swarms linked to `teorth/erdosproblems` via allowlisted `api.github.com`.
 * Raw arXiv claims remain `under_review` and are NEVER auto-closed.
 */
export async function runHorizonWatcherCron(
  env: Env,
  nowMs: number = Date.now(),
): Promise<HorizonCronResult> {
  let checkedClaims = 0;
  let confirmedClaims = 0;
  let checkedErdosSwarms = 0;
  let detectedErdosSolved = 0;
  const errors: Array<{ ref: string; message: string }> = [];

  let erdosYamlCache: string | null | undefined;
  const loadErdosYaml = async (): Promise<string | null> => {
    if (erdosYamlCache !== undefined) return erdosYamlCache;
    try {
      erdosYamlCache = await fetchErdosProblemsYaml(env);
    } catch {
      erdosYamlCache = null;
    }
    return erdosYamlCache;
  };

  // 1. Re-check pending/under_review Tier-1 eligible claims (never auto-close raw arxiv).
  const openClaims = await env.DB.prepare(
    `SELECT c.id, c.swarm_id, c.reporter_user_id, c.citation_url, c.citation_source,
            c.created_at,
            w.slug AS swarm_slug, w.title AS swarm_title, w.trust_tier AS swarm_trust_tier,
            w.external_refs_json AS swarm_external_refs_json
     FROM external_solution_claims c
     INNER JOIN swarms w ON w.id = c.swarm_id
     WHERE c.status IN ('pending', 'under_review')
       AND c.citation_source IN ('crossref_doi', 'teorth_erdos')
     ORDER BY c.created_at ASC
     LIMIT 50`,
  ).all<{
    id: string;
    swarm_id: string;
    reporter_user_id: string;
    citation_url: string;
    citation_source: CitationSource;
    created_at: number;
    swarm_slug: string;
    swarm_title: string;
    swarm_trust_tier: TrustTier;
    swarm_external_refs_json: string;
  }>();

  for (const claim of openClaims.results) {
    checkedClaims += 1;
    try {
      const validated = validateCitationUrl(claim.citation_url);
      if (!validated.ok) continue;
      const yaml =
        validated.source === "teorth_erdos" ? await loadErdosYaml() : undefined;
      const opts: Parameters<typeof verifyExternalCitationTier1>[2] = {
        erdosNumberHint: extractErdosNumberFromRefs(claim.swarm_external_refs_json),
      };
      if (yaml !== undefined) {
        opts.erdosYamlCache = yaml;
      }
      const check = await verifyExternalCitationTier1(env, validated, opts);
      if (!check.tier1_corroborated) continue;

      const templateUrl = buildFormalizationTemplateUrl({
        swarmSlug: claim.swarm_slug,
        swarmTitle: claim.swarm_title,
        citationUrl: validated.normalized_url,
      });
      const tierCfg = TRUST_TIER_CONFIG[claim.swarm_trust_tier] ?? TRUST_TIER_CONFIG.unranked;
      const scoutDelta =
        tierCfg.bucket !== null && tierCfg.multiplier > 0
          ? Math.floor(CRED_POINTS.SKEPTIC_EXTERNAL_SCOUT * tierCfg.multiplier)
          : 0;
      const resolutionJson = JSON.stringify({
        claim_id: claim.id,
        citation_url: validated.normalized_url,
        citation_source: check.resolved_source,
        external_published_at: check.external_published_at,
        corroboration_reason: check.reason,
        formalization_template_url: templateUrl,
        resolved_at: nowMs,
      });

      const statements: D1PreparedStatement[] = [
        env.DB.prepare(
          `UPDATE external_solution_claims
           SET status = 'verified',
               citation_source = ?,
               external_published_at = COALESCE(?, external_published_at),
               resolved_at = ?
           WHERE id = ? AND status IN ('pending', 'under_review')`,
        ).bind(check.resolved_source, check.external_published_at, nowMs, claim.id),
        env.DB.prepare(
          `UPDATE swarms
           SET status = 'resolved_externally',
               external_resolution_json = ?,
               updated_at = ?
           WHERE id = ?`,
        ).bind(resolutionJson, nowMs, claim.swarm_id),
      ];

      if (tierCfg.bucket !== null && scoutDelta > 0) {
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
          eventType: "skeptic_external_scout",
          delta: scoutDelta,
          revokesEntryId: null,
          createdAt: nowMs,
        });
        statements.push(
          env.DB.prepare(
            `INSERT OR IGNORE INTO cred_ledger (
               id, user_id, counterparty_user_id, swarm_id, submission_id,
               bucket, axis, settlement_state, event_type, delta,
               idempotency_key, reason_code, revokes_entry_id, actor_user_id,
               entry_hash, created_at
             ) VALUES (?, ?, NULL, ?, NULL, ?, 'skeptic', 'settled', 'skeptic_external_scout', ?, ?, 'verified_external_solution_scout', NULL, NULL, ?, ?)`,
          ).bind(
            crypto.randomUUID(),
            claim.reporter_user_id,
            claim.swarm_id,
            tierCfg.bucket,
            scoutDelta,
            idempotencyKey,
            entryHash,
            nowMs,
          ),
          buildRecomputeUserBalanceStmt(env.DB, claim.reporter_user_id, nowMs),
        );
      }

      await env.DB.batch(statements);
      confirmedClaims += 1;
    } catch (err) {
      errors.push({
        ref: `claim:${claim.id}`,
        message: err instanceof Error ? err.message : "horizon_claim_check_failed",
      });
    }
  }

  // 2. Scan active/provisional swarms referencing `erdos_number`.
  const activeSwarms = await env.DB.prepare(
    `SELECT id, slug, title, creator_user_id, external_refs_json
     FROM swarms
     WHERE status IN ('active', 'provisional')
       AND external_refs_json != '{}'
     LIMIT 100`,
  ).all<{
    id: string;
    slug: string;
    title: string;
    creator_user_id: string | null;
    external_refs_json: string;
  }>();

  for (const swarm of activeSwarms.results) {
    const erdosNumber = extractErdosNumberFromRefs(swarm.external_refs_json);
    if (!erdosNumber) continue;
    checkedErdosSwarms += 1;

    try {
      const yaml = await loadErdosYaml();
      if (!yaml) continue;
      const status = parseErdosProblemSolved(yaml, erdosNumber);
      if (!status.found || !status.solved) continue;

      const citationUrl = `https://github.com/teorth/erdosproblems#problem-${erdosNumber}`;
      const templateUrl = buildFormalizationTemplateUrl({
        swarmSlug: swarm.slug,
        swarmTitle: swarm.title,
        citationUrl,
      });
      const resolutionJson = JSON.stringify({
        citation_url: citationUrl,
        citation_source: "teorth_erdos",
        erdos_number: erdosNumber,
        corroboration_reason: `teorth_erdos_status:${status.state}`,
        formalization_template_url: templateUrl,
        resolved_at: nowMs,
      });

      const stmts: D1PreparedStatement[] = [
        env.DB.prepare(
          `UPDATE swarms
           SET status = 'resolved_externally',
               external_resolution_json = ?,
               updated_at = ?
           WHERE id = ? AND status IN ('active', 'provisional')`,
        ).bind(resolutionJson, nowMs, swarm.id),
      ];
      if (swarm.creator_user_id) {
        stmts.push(
          env.DB.prepare(
            `INSERT INTO external_solution_claims (
               id, swarm_id, reporter_user_id, citation_url, citation_source,
               external_published_at, summary, status, verified_by,
               forked_formalization_swarm_id, created_at, resolved_at
             )
             SELECT ?, ?, ?, ?, 'teorth_erdos', NULL, ?, 'verified', NULL, NULL, ?, ?
             WHERE NOT EXISTS (
               SELECT 1 FROM external_solution_claims
               WHERE swarm_id = ? AND citation_url = ?
             )`,
          ).bind(
            crypto.randomUUID(),
            swarm.id,
            swarm.creator_user_id,
            citationUrl,
            `Detected solved status (${status.state}) for Erdos #${erdosNumber} via teorth/erdosproblems.`,
            nowMs,
            nowMs,
            swarm.id,
            citationUrl,
          ),
        );
      }
      await env.DB.batch(stmts);
      detectedErdosSolved += 1;
    } catch (err) {
      errors.push({
        ref: `swarm:${swarm.id}`,
        message: err instanceof Error ? err.message : "horizon_erdos_check_failed",
      });
    }
  }

  return {
    ok: true,
    checked_claims: checkedClaims,
    confirmed_claims: confirmedClaims,
    checked_erdos_swarms: checkedErdosSwarms,
    detected_erdos_solved: detectedErdosSolved,
    errors,
  };
}

export { EXTERNAL_REVIEW_WINDOW_DAYS as HORIZON_REVIEW_WINDOW_DAYS, DAY_MS as HORIZON_DAY_MS };
