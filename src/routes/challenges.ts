// SPDX-License-Identifier: Apache-2.0
/**
 * Provisional challenges & External-Solution Radar ("Solved Elsewhere") HTTP routes.
 *
 * Routes:
 *   - POST /api/v1/submissions/:id/challenges
 *   - GET  /api/v1/submissions/:id/challenges
 *   - POST /api/v1/swarms/:id/external-claims
 *   - GET  /api/v1/swarms/:id/external-claims
 */

import { loadSystemFlags } from "../db/client";
import { jsonWithHeaders, verifyHumanMutation } from "../lib/auth";
import { checkGlobalWriteBudgetGuard } from "../lib/spendGuard";
import {
  buildFormalizationTemplateUrl,
  submitExternalSolutionClaim,
} from "../lib/horizon";
import {
  CLASS_A_CLAIM_KINDS,
  CLASS_B_CLAIM_KINDS,
  fileProvisionalChallenge,
  type ChallengeClaimKind,
  type FileChallengeInput,
} from "../lib/provisional";
import type { Env } from "../types";

const MAX_FORM_BODY_BYTES = 32 * 1024;
const CHALLENGES_ROUTE_RE = /^\/api\/v1\/submissions\/([^/]+)\/challenges$/;
const EXTERNAL_CLAIMS_ROUTE_RE = /^\/api\/v1\/swarms\/([^/]+)\/external-claims$/;

const HIDDEN_SWARM_STATUSES = new Set(["moderating", "paused", "quarantined", "removed"]);

async function readBoundedJsonObject(
  request: Request,
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; response: Response }> {
  const cl = request.headers.get("Content-Length");
  if (
    cl !== null &&
    /^\d+$/.test(cl.trim()) &&
    Number.parseInt(cl.trim(), 10) > MAX_FORM_BODY_BYTES
  ) {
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

function isValidClaimKind(raw: string): raw is ChallengeClaimKind {
  return (
    CLASS_A_CLAIM_KINDS.has(raw as ChallengeClaimKind) ||
    CLASS_B_CLAIM_KINDS.has(raw as ChallengeClaimKind)
  );
}

async function handleGetSubmissionChallenges(
  env: Env,
  submissionId: string,
): Promise<Response> {
  const sub = await env.DB.prepare(
    `SELECT id, swarm_id, status, provisional_expires_at, provisional_extensions_count, verified_at
     FROM submissions
     WHERE id = ?`,
  )
    .bind(submissionId)
    .first<{
      id: string;
      swarm_id: string;
      status: string;
      provisional_expires_at: number | null;
      provisional_extensions_count: number;
      verified_at: number | null;
    }>();

  if (!sub) {
    return jsonWithHeaders({ ok: false, error: "submission_not_found" }, 404);
  }

  const rows = await env.DB.prepare(
    `SELECT c.id, c.submission_id, c.swarm_id, u.handle AS challenger_handle,
            c.challenge_tier, c.claim_kind, c.ci_verification_run_id,
            c.status, c.resolution_notes, c.window_expires_at,
            c.created_at, c.resolved_at
     FROM provisional_challenges c
     INNER JOIN users u ON u.id = c.challenger_user_id
     WHERE c.submission_id = ?
     ORDER BY c.created_at DESC
     LIMIT 100`,
  )
    .bind(submissionId)
    .all<{
      id: string;
      submission_id: string;
      swarm_id: string;
      challenger_handle: string;
      challenge_tier: string;
      claim_kind: string;
      ci_verification_run_id: number | null;
      status: string;
      resolution_notes: string | null;
      window_expires_at: number;
      created_at: number;
      resolved_at: number | null;
    }>();

  return jsonWithHeaders(
    {
      ok: true,
      submission: sub,
      challenges: rows.results,
    },
    200,
    "public, max-age=15, stale-while-revalidate=30",
  );
}

async function handlePostSubmissionChallenge(
  request: Request,
  env: Env,
  submissionId: string,
): Promise<Response> {
  const body = await readBoundedJsonObject(request);
  if (!body.ok) return body.response;

  const turnstileToken =
    typeof body.data.turnstile_token === "string" ? body.data.turnstile_token : undefined;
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

  const rawKind = typeof body.data.claim_kind === "string" ? body.data.claim_kind.trim() : "";
  if (!isValidClaimKind(rawKind)) {
    return jsonWithHeaders(
      { ok: false, error: "invalid_claim_kind", message: "Unsupported claim_kind" },
      400,
    );
  }

  const runId =
    typeof body.data.ci_verification_run_id === "number"
      ? body.data.ci_verification_run_id
      : undefined;
  const evidenceR2Key =
    typeof body.data.evidence_r2_key === "string" ? body.data.evidence_r2_key : undefined;
  const notes = typeof body.data.notes === "string" ? body.data.notes : undefined;

  const challengeInput: FileChallengeInput = {
    submissionId,
    challengerUserId: guard.session.user.id,
    claimKind: rawKind,
  };
  if (runId !== undefined) challengeInput.ciVerificationRunId = runId;
  if (evidenceR2Key !== undefined) challengeInput.evidenceR2Key = evidenceR2Key;
  if (notes !== undefined) challengeInput.notes = notes;

  const result = await fileProvisionalChallenge(env, challengeInput);
  return jsonWithHeaders(result, result.status);
}

async function handleGetExternalClaims(
  env: Env,
  swarmIdOrSlug: string,
): Promise<Response> {
  const swarm = await env.DB.prepare(
    `SELECT id, slug, title, status, external_resolution_json
     FROM swarms
     WHERE id = ? OR slug = ? COLLATE NOCASE
     LIMIT 1`,
  )
    .bind(swarmIdOrSlug, swarmIdOrSlug)
    .first<{
      id: string;
      slug: string;
      title: string;
      status: string;
      external_resolution_json: string | null;
    }>();

  if (!swarm || HIDDEN_SWARM_STATUSES.has(swarm.status)) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }

  const rows = await env.DB.prepare(
    `SELECT c.id, c.swarm_id, u.handle AS reporter_handle,
            c.citation_url, c.citation_source, c.external_published_at,
            c.summary, c.status, c.forked_formalization_swarm_id,
            c.created_at, c.resolved_at
     FROM external_solution_claims c
     INNER JOIN users u ON u.id = c.reporter_user_id
     WHERE c.swarm_id = ?
     ORDER BY c.created_at DESC
     LIMIT 100`,
  )
    .bind(swarm.id)
    .all<{
      id: string;
      swarm_id: string;
      reporter_handle: string;
      citation_url: string;
      citation_source: string;
      external_published_at: number | null;
      summary: string;
      status: string;
      forked_formalization_swarm_id: string | null;
      created_at: number;
      resolved_at: number | null;
    }>();

  let externalResolution: unknown = null;
  if (swarm.external_resolution_json) {
    try {
      externalResolution = JSON.parse(swarm.external_resolution_json);
    } catch {
      externalResolution = null;
    }
  }

  const claims = rows.results.map((c) => ({
    ...c,
    formalization_template_url: buildFormalizationTemplateUrl({
      swarmSlug: swarm.slug,
      swarmTitle: swarm.title,
      citationUrl: c.citation_url,
    }),
  }));

  return jsonWithHeaders(
    {
      ok: true,
      swarm: {
        id: swarm.id,
        slug: swarm.slug,
        title: swarm.title,
        status: swarm.status,
        external_resolution: externalResolution,
      },
      claims,
    },
    200,
    "public, max-age=15, stale-while-revalidate=30",
  );
}

async function handlePostExternalClaim(
  request: Request,
  env: Env,
  swarmIdOrSlug: string,
): Promise<Response> {
  const body = await readBoundedJsonObject(request);
  if (!body.ok) return body.response;

  const turnstileToken =
    typeof body.data.turnstile_token === "string" ? body.data.turnstile_token : undefined;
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

  const citationUrl =
    typeof body.data.citation_url === "string" ? body.data.citation_url : "";
  const summary = typeof body.data.summary === "string" ? body.data.summary : "";
  const externalPublishedAt =
    typeof body.data.external_published_at === "number" &&
    Number.isFinite(body.data.external_published_at)
      ? Math.trunc(body.data.external_published_at)
      : undefined;

  const submitInput: Parameters<typeof submitExternalSolutionClaim>[1] = {
    swarmIdOrSlug,
    reporterUserId: guard.session.user.id,
    citationUrl,
    summary,
  };
  if (externalPublishedAt !== undefined) {
    submitInput.externalPublishedAt = externalPublishedAt;
  }

  const result = await submitExternalSolutionClaim(env, submitInput);
  return jsonWithHeaders(result, result.status);
}

function safeDecodePathParam(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

/**
 * Dispatch provisional challenge and external-solution claim routes.
 * Returns `null` when `pathname` does not match so callers can fall through.
 */
export async function handleChallengesRoute(
  request: Request,
  env: Env,
  pathname: string,
): Promise<Response | null> {
  const chalMatch = CHALLENGES_ROUTE_RE.exec(pathname);
  if (chalMatch && chalMatch[1]) {
    const submissionId = safeDecodePathParam(chalMatch[1]);
    if (submissionId === null) {
      return jsonWithHeaders({ ok: false, error: "invalid_path_param" }, 400);
    }
    if (request.method === "GET" || request.method === "HEAD") {
      return handleGetSubmissionChallenges(env, submissionId);
    }
    if (request.method === "POST") {
      return handlePostSubmissionChallenge(request, env, submissionId);
    }
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  const extMatch = EXTERNAL_CLAIMS_ROUTE_RE.exec(pathname);
  if (extMatch && extMatch[1]) {
    const swarmIdOrSlug = safeDecodePathParam(extMatch[1]);
    if (swarmIdOrSlug === null) {
      return jsonWithHeaders({ ok: false, error: "invalid_path_param" }, 400);
    }
    if (request.method === "GET" || request.method === "HEAD") {
      return handleGetExternalClaims(env, swarmIdOrSlug);
    }
    if (request.method === "POST") {
      return handlePostExternalClaim(request, env, swarmIdOrSlug);
    }
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  return null;
}
