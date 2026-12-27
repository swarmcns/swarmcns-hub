// SPDX-License-Identifier: Apache-2.0
/**
 * Anti-griefing 7-day `Provisional -> Verified` falsification window engine.
 *
 * Class A (`machine_verifiable`):
 *   axiom_smuggle | statement_mismatch | vacuous_proof | counterexample | repro_failure
 *   Requires a server-verified `hub-evaluator` refutation run receipt via `hubFetch`.
 *   Non-reproducing claims are rejected immediately with HTTP 422 and zero window stall.
 *   Confirmed refutations immediately flip `submissions.status = 'refuted'` and award
 *   +75 Skeptic Cred (tier-scaled) atomically in the ledger.
 *
 * Class B (`steward_triaged`):
 *   data_leakage
 *   Requires `ranked_eligible` + `total_cred >= 25`, max 2 open Hub-wide per challenger,
 *   respects `challenge_cooldown_until`, hard +7d max extension (14d total cap), and
 *   blocks new Class B challenges during an active extension.
 *
 * Atomic graduation Cron (`runProvisionalGraduationCron`):
 *   Graduates expired provisional submissions only when zero `open` or `upheld_refuted`
 *   challenges exist, records `grad:<submission_id>` idempotency marker, settles Cred,
 *   and triggers `detectAndRecordNotableResults`.
 */

import type { Env, HubQueueMessage } from "../types";
import { enqueueCoalesceDebounced, pickCounterShard } from "./counters";
import {
  CRED_POINTS,
  DAY_MS,
  TRUST_TIER_CONFIG,
  buildPromoteRankedEligibleStatement,
  buildRecomputeUserBalanceStatement,
  computeCredEntryHash,
  settleSubmissionCred,
  type TrustTier,
} from "./cred";
import { getCachedGitHubAppToken } from "./githubAppAuth";
import { hubFetch, readResponseJsonBounded } from "./hubFetch";
import { detectAndRecordNotableResults } from "./notable";

export const DEFAULT_PROVISIONAL_WINDOW_DAYS = 7;
export const MAX_PROVISIONAL_EXTENSION_DAYS = 7;
export const MAX_TOTAL_PROVISIONAL_DAYS = 14;
export const MAX_PROVISIONAL_EXTENSIONS_COUNT = 1;
export const CLASS_B_MIN_CRED = 25;
export const CLASS_B_MAX_OPEN_HUB_WIDE = 2;
export const CLASS_B_FRIVOLOUS_PENALTY = -15;
export const CLASS_B_FRIVOLOUS_COOLDOWN_DAYS = 14;
export const PROVISIONAL_INLINE_FINALIZE_LIMIT = 25;

export type ChallengeTier = "machine_verifiable" | "steward_triaged";
export type ChallengeClaimKind =
  | "axiom_smuggle"
  | "statement_mismatch"
  | "vacuous_proof"
  | "data_leakage"
  | "counterexample"
  | "repro_failure";
export type ChallengeStatus =
  | "open"
  | "upheld_refuted"
  | "dismissed_good_faith"
  | "dismissed_frivolous";

export const CLASS_A_CLAIM_KINDS: ReadonlySet<ChallengeClaimKind> = Object.freeze(
  new Set<ChallengeClaimKind>([
    "axiom_smuggle",
    "statement_mismatch",
    "vacuous_proof",
    "counterexample",
    "repro_failure",
  ]),
);

export const CLASS_B_CLAIM_KINDS: ReadonlySet<ChallengeClaimKind> = Object.freeze(
  new Set<ChallengeClaimKind>(["data_leakage"]),
);

const GITHUB_API_BASE = "https://api.github.com";
const EVALUATOR_REPO = "swarmcns/hub-evaluator";
const GRAD_MARKER_TTL_MS = 365 * DAY_MS;

export interface FileChallengeInput {
  submissionId: string;
  challengerUserId: string;
  claimKind: ChallengeClaimKind;
  ciVerificationRunId?: number | null;
  evidenceR2Key?: string | null;
  notes?: string | null;
  nowMs?: number;
}

export interface ChallengeRecord {
  id: string;
  submission_id: string;
  swarm_id: string;
  challenger_user_id: string;
  challenge_tier: ChallengeTier;
  claim_kind: ChallengeClaimKind;
  ci_verification_run_id: number | null;
  evidence_r2_key: string | null;
  status: ChallengeStatus;
  resolution_notes: string | null;
  window_expires_at: number;
  created_at: number;
  resolved_at: number | null;
}

export interface FileChallengeResult {
  ok: boolean;
  status: number;
  error?: string;
  message?: string;
  challenge?: ChallengeRecord;
  submission_status?: string;
  provisional_expires_at?: number;
  provisional_extensions_count?: number;
  skeptic_cred_awarded?: number;
}

export interface ResolveChallengeResult {
  ok: boolean;
  status: number;
  error?: string;
  challenge_id?: string;
  resolution_status?: Exclude<ChallengeStatus, "open">;
  submission_status?: string;
  skeptic_cred_delta?: number;
}

export interface GraduationCronResult {
  ok: true;
  scanned: number;
  graduated_ids: string[];
  blocked_or_skipped_ids: string[];
  errors: Array<{ submission_id: string; message: string }>;
}

interface SubmissionChallengeRow {
  id: string;
  swarm_id: string;
  user_id: string;
  repo_full_name: string;
  commit_sha: string;
  run_id: number;
  triggering_run_id: number | null;
  status: string;
  provisional_expires_at: number | null;
  provisional_extensions_count: number;
  attested_at: number;
  swarm_trust_tier: TrustTier;
  swarm_external_refs_json: string;
}

interface ChallengerRow {
  id: string;
  account_state: string;
  eligibility_tier: string;
  total_cred: number;
  challenge_cooldown_until: number | null;
}

interface GitHubActionRunSummary {
  id?: number;
  status?: string;
  conclusion?: string | null;
  head_sha?: string;
  path?: string;
  repository?: {
    full_name?: string;
  };
}

const DISALLOWED_REFUTATION_WORKFLOW_PATHS: ReadonlySet<string> = Object.freeze(
  new Set<string>([
    ".github/workflows/cns-hub-eval.yml",
    ".github/workflows/cns-hub-report.yml",
  ]),
);

function getConfiguredStage1WorkflowPath(externalRefsJson: string): string | null {
  try {
    const parsed: unknown = JSON.parse(externalRefsJson);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const val = (parsed as Record<string, unknown>).stage1_workflow_path;
      if (typeof val === "string" && val.trim().startsWith(".github/workflows/")) {
        return val.trim().toLowerCase();
      }
    }
  } catch {
    return null;
  }
  return null;
}

export function classifyClaimKind(claimKind: ChallengeClaimKind): ChallengeTier {
  return CLASS_A_CLAIM_KINDS.has(claimKind) ? "machine_verifiable" : "steward_triaged";
}

/**
 * Verify a Class A `hub-evaluator` refutation run receipt server-side via `hubFetch`.
 * Never trusts client-supplied booleans; non-reproducing runs fail closed.
 * Authenticates using the cached GitHub App installation token (falling back to
 * `GITHUB_SYNC_TOKEN`) to avoid the unauthenticated 60 req/hr/IP GitHub rate cliff.
 */
async function verifyRefutationRunReceipt(
  env: Pick<Env, "HUB_ENV" | "GITHUB_APP_ID" | "GITHUB_APP_PRIVATE_KEY" | "GITHUB_SYNC_TOKEN">,
  params: {
    repoFullName: string;
    commitSha: string;
    runId: number;
    externalRefsJson?: string;
  },
): Promise<{ reproduced: boolean; error?: string; message?: string }> {
  const candidateRepos = [params.repoFullName];
  if (params.repoFullName.toLowerCase() !== EVALUATOR_REPO) {
    candidateRepos.push(EVALUATOR_REPO);
  }
  const configuredStage1Path = params.externalRefsJson
    ? getConfiguredStage1WorkflowPath(params.externalRefsJson)
    : null;

  for (const repo of candidateRepos) {
    const headers = new Headers({
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    });
    let authToken = "";
    try {
      authToken =
        (await getCachedGitHubAppToken(env, {
          repoFullName: repo,
          allowFallbackFirstInstallation: true,
        })) ?? "";
    } catch (err) {
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "error",
          event: "provisional_github_app_token_failed",
          repo,
          error: err instanceof Error ? err.message : "unknown_error",
        }),
      );
    }
    if (authToken.length === 0) {
      authToken = env.GITHUB_SYNC_TOKEN?.trim() ?? "";
    }
    if (authToken.length > 0) {
      headers.set("Authorization", `Bearer ${authToken}`);
    }

    const url = `${GITHUB_API_BASE}/repos/${repo}/actions/runs/${params.runId}`;
    let res: Response;
    try {
      res = await hubFetch(
        url,
        {
          method: "GET",
          headers,
        },
        env,
        { maxBytes: 128 * 1024 },
      );
    } catch {
      return {
        reproduced: false,
        error: "refutation_verification_unavailable",
        message: "Unable to verify refutation run receipt with GitHub API",
      };
    }

    if (res.status === 404) {
      continue;
    }
    if (!res.ok) {
      return {
        reproduced: false,
        error: "refutation_run_lookup_failed",
        message: `GitHub Actions run lookup returned HTTP ${res.status}`,
      };
    }

    let data: GitHubActionRunSummary;
    try {
      data = await readResponseJsonBounded<GitHubActionRunSummary>(res, 128 * 1024);
    } catch {
      return {
        reproduced: false,
        error: "refutation_run_invalid",
        message: "Refutation run response JSON was invalid",
      };
    }

    if (data.id !== params.runId) {
      return {
        reproduced: false,
        error: "refutation_run_id_mismatch",
        message: "Returned GitHub Actions run ID does not match requested run",
      };
    }

    const returnedRepo = data.repository?.full_name?.toLowerCase();
    if (
      returnedRepo &&
      returnedRepo !== params.repoFullName.toLowerCase() &&
      returnedRepo !== EVALUATOR_REPO
    ) {
      return {
        reproduced: false,
        error: "refutation_repo_mismatch",
        message: "Refutation run does not belong to submission repo or hub-evaluator",
      };
    }

    if (data.status !== "completed" || data.conclusion !== "success") {
      return {
        reproduced: false,
        error: "refutation_not_reproduced",
        message: "Refutation run did not complete successfully (conclusion must be success)",
      };
    }

    if (
      typeof data.head_sha !== "string" ||
      data.head_sha.trim().length === 0 ||
      data.head_sha.trim().toLowerCase() !== params.commitSha.toLowerCase()
    ) {
      return {
        reproduced: false,
        error: "refutation_sha_mismatch",
        message: "Refutation run head_sha does not match submission commit_sha",
      };
    }

    if (typeof data.path === "string" && data.path.trim().length > 0) {
      const normalizedPath = (data.path.trim().toLowerCase().split("@", 1)[0] ?? "").trim();
      if (
        DISALLOWED_REFUTATION_WORKFLOW_PATHS.has(normalizedPath) ||
        (configuredStage1Path !== null && normalizedPath === configuredStage1Path)
      ) {
        return {
          reproduced: false,
          error: "refutation_workflow_disallowed",
          message: "Refutation receipt cannot reference a standard Stage 1/2 evaluation workflow",
        };
      }
    }

    return { reproduced: true };
  }

  return {
    reproduced: false,
    error: "refutation_not_reproduced",
    message: "Refutation run receipt was not found or could not be reproduced",
  };
}

/**
 * File a Class A (`machine_verifiable`) or Class B (`steward_triaged`) challenge
 * against a `provisional` submission.
 */
export async function fileProvisionalChallenge(
  env: Env,
  input: FileChallengeInput,
): Promise<FileChallengeResult> {
  const nowMs = input.nowMs ?? Date.now();
  const isClassA = CLASS_A_CLAIM_KINDS.has(input.claimKind);
  const isClassB = CLASS_B_CLAIM_KINDS.has(input.claimKind);
  if (!isClassA && !isClassB) {
    return {
      ok: false,
      status: 400,
      error: "invalid_claim_kind",
      message: "Unsupported provisional challenge claim_kind",
    };
  }

  const tier = classifyClaimKind(input.claimKind);

  const sub = await env.DB.prepare(
    `SELECT s.id, s.swarm_id, s.user_id, s.repo_full_name, s.commit_sha,
            s.run_id, s.triggering_run_id, s.status,
            s.provisional_expires_at, s.provisional_extensions_count, s.attested_at,
            w.trust_tier AS swarm_trust_tier,
            w.external_refs_json AS swarm_external_refs_json
     FROM submissions s
     INNER JOIN swarms w ON w.id = s.swarm_id
     WHERE s.id = ?`,
  )
    .bind(input.submissionId)
    .first<SubmissionChallengeRow>();

  if (!sub) {
    return { ok: false, status: 404, error: "submission_not_found" };
  }
  if (sub.status !== "provisional") {
    return {
      ok: false,
      status: 409,
      error: "submission_not_provisional",
      message: `Challenges are only allowed while status is provisional (got ${sub.status})`,
    };
  }

  const currentExpiresAt =
    sub.provisional_expires_at ?? sub.attested_at + DEFAULT_PROVISIONAL_WINDOW_DAYS * DAY_MS;
  if (nowMs >= currentExpiresAt) {
    return {
      ok: false,
      status: 409,
      error: "provisional_window_expired",
      message: "Submission provisional window has already expired",
    };
  }

  const challenger = await env.DB.prepare(
    `SELECT id, account_state, eligibility_tier, total_cred, challenge_cooldown_until
     FROM users
     WHERE id = ?`,
  )
    .bind(input.challengerUserId)
    .first<ChallengerRow>();

  if (!challenger || challenger.account_state === "suspended") {
    return { ok: false, status: 403, error: "challenger_not_allowed" };
  }

  const sanitizedEvidenceKey =
    typeof input.evidenceR2Key === "string" && input.evidenceR2Key.trim().length > 0
      ? input.evidenceR2Key.trim().slice(0, 256)
      : null;
  const sanitizedNotes =
    typeof input.notes === "string" && input.notes.trim().length > 0
      ? input.notes.trim().slice(0, 1000)
      : null;

  // ---------------------------------------------------------------------------
  // Class A (`machine_verifiable`) — instant verify or instant 422 reject
  // ---------------------------------------------------------------------------
  if (tier === "machine_verifiable") {
    const runId = input.ciVerificationRunId ?? null;
    if (typeof runId !== "number" || !Number.isSafeInteger(runId) || runId <= 0) {
      return {
        ok: false,
        status: 422,
        error: "missing_refutation_run_id",
        message: "Class A challenges require a positive integer ci_verification_run_id receipt",
      };
    }

    if (runId === sub.run_id || runId === sub.triggering_run_id) {
      return {
        ok: false,
        status: 422,
        error: "refutation_run_reuses_submission_run",
        message: "Refutation run ID cannot reuse the submission's own Stage 1 or Stage 2 run",
      };
    }

    const reusedRun = await env.DB.prepare(
      `SELECT 1 AS found FROM submissions
       WHERE swarm_id = ? AND (run_id = ? OR triggering_run_id = ?)
       LIMIT 1`,
    )
      .bind(sub.swarm_id, runId, runId)
      .first<{ found: number }>();
    if (reusedRun) {
      return {
        ok: false,
        status: 422,
        error: "refutation_run_reuses_submission_run",
        message: "Refutation run ID cannot reuse an existing submission evaluation run",
      };
    }

    const verification = await verifyRefutationRunReceipt(env, {
      repoFullName: sub.repo_full_name,
      commitSha: sub.commit_sha,
      runId,
      externalRefsJson: sub.swarm_external_refs_json,
    });
    if (!verification.reproduced) {
      const result: FileChallengeResult = {
        ok: false,
        status: 422,
        error: verification.error ?? "refutation_not_reproduced",
      };
      if (verification.message !== undefined) {
        result.message = verification.message;
      }
      return result;
    }

    const challengeId = crypto.randomUUID();
    const tierCfg = TRUST_TIER_CONFIG[sub.swarm_trust_tier] ?? TRUST_TIER_CONFIG.unranked;
    const canAwardCred =
      challenger.id !== sub.user_id && tierCfg.bucket !== null && tierCfg.multiplier > 0;
    const refutationDelta = canAwardCred
      ? Math.floor(CRED_POINTS.SKEPTIC_PROVISIONAL_REFUTATION * tierCfg.multiplier)
      : 0;
    const bucket = tierCfg.bucket ?? "ranked";

    const statements: D1PreparedStatement[] = [
      env.DB.prepare(
        `INSERT INTO provisional_challenges (
           id, submission_id, swarm_id, challenger_user_id, challenge_tier,
           claim_kind, ci_verification_run_id, evidence_r2_key, status,
           resolution_notes, resolved_by, window_expires_at, created_at, resolved_at
         ) VALUES (?, ?, ?, ?, 'machine_verifiable', ?, ?, ?, 'upheld_refuted', ?, NULL, ?, ?, ?)`,
      ).bind(
        challengeId,
        sub.id,
        sub.swarm_id,
        challenger.id,
        input.claimKind,
        runId,
        sanitizedEvidenceKey,
        sanitizedNotes ?? `Verified refutation run ${runId}`,
        currentExpiresAt,
        nowMs,
        nowMs,
      ),
      env.DB.prepare(
        `UPDATE submissions
         SET status = 'refuted'
         WHERE id = ? AND status = 'provisional'`,
      ).bind(sub.id),
      env.DB.prepare(
        `INSERT INTO moderation_log (
           id, target_type, target_id, action, visibility, public_summary,
           actor_type, actor_user_id, reason, created_at
         ) VALUES (?, 'submission', ?, 'ai_flag', 'public', ?, 'system', NULL, ?, ?)`,
      ).bind(
        crypto.randomUUID(),
        sub.id,
        `Class A refutation upheld (${input.claimKind}, run ${runId}).`,
        input.claimKind,
        nowMs,
      ),
    ];

    if (canAwardCred && refutationDelta > 0) {
      const idempotencyKey = `cred:chal:${sub.id}:${challenger.id}:${input.claimKind}:refutation`;
      const entryId = crypto.randomUUID();
      const entryHash = await computeCredEntryHash({
        idempotencyKey,
        userId: challenger.id,
        counterpartyUserId: sub.user_id,
        swarmId: sub.swarm_id,
        submissionId: sub.id,
        bucket,
        axis: "skeptic",
        settlementState: "settled",
        eventType: "skeptic_provisional_refutation",
        delta: refutationDelta,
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
           ) VALUES (?, ?, ?, ?, ?, ?, 'skeptic', 'settled', 'skeptic_provisional_refutation', ?, ?, 'provisional_claim_refuted', NULL, NULL, ?, ?)`,
        ).bind(
          entryId,
          challenger.id,
          sub.user_id,
          sub.swarm_id,
          sub.id,
          bucket,
          refutationDelta,
          idempotencyKey,
          entryHash,
          nowMs,
        ),
        buildRecomputeUserBalanceStatement(env.DB, challenger.id, nowMs),
        buildPromoteRankedEligibleStatement(env.DB, challenger.id, nowMs),
      );
    }

    try {
      await env.DB.batch(statements);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.includes("UNIQUE") || msg.includes("constraint")) {
        return { ok: false, status: 409, error: "duplicate_challenge" };
      }
      throw err;
    }

    return {
      ok: true,
      status: 201,
      submission_status: "refuted",
      skeptic_cred_awarded: refutationDelta,
      challenge: {
        id: challengeId,
        submission_id: sub.id,
        swarm_id: sub.swarm_id,
        challenger_user_id: challenger.id,
        challenge_tier: "machine_verifiable",
        claim_kind: input.claimKind,
        ci_verification_run_id: runId,
        evidence_r2_key: sanitizedEvidenceKey,
        status: "upheld_refuted",
        resolution_notes: sanitizedNotes ?? `Verified refutation run ${runId}`,
        window_expires_at: currentExpiresAt,
        created_at: nowMs,
        resolved_at: nowMs,
      },
    };
  }

  // ---------------------------------------------------------------------------
  // Class B (`steward_triaged`) — anti-griefing eligibility + hard 14d cap
  // ---------------------------------------------------------------------------
  if (challenger.eligibility_tier !== "ranked_eligible") {
    return {
      ok: false,
      status: 403,
      error: "challenger_not_ranked_eligible",
      message: "Class B challenges require ranked_eligible status",
    };
  }
  if (challenger.total_cred < CLASS_B_MIN_CRED) {
    return {
      ok: false,
      status: 403,
      error: "insufficient_cred_for_challenge",
      message: `Class B challenges require at least ${CLASS_B_MIN_CRED} total Cred`,
    };
  }
  if (
    challenger.challenge_cooldown_until !== null &&
    challenger.challenge_cooldown_until > nowMs
  ) {
    return {
      ok: false,
      status: 429,
      error: "challenge_cooldown_active",
      message: "Challenger is currently in a frivolous-challenge cooldown window",
    };
  }
  if (sub.provisional_extensions_count >= MAX_PROVISIONAL_EXTENSIONS_COUNT) {
    return {
      ok: false,
      status: 409,
      error: "extension_blocks_new_challenges",
      message: "New Class B challenges are blocked during the provisional extension window",
    };
  }

  const openCountRow = await env.DB.prepare(
    `SELECT COUNT(*) AS open_count
     FROM provisional_challenges
     WHERE challenger_user_id = ?
       AND challenge_tier = 'steward_triaged'
       AND status = 'open'`,
  )
    .bind(challenger.id)
    .first<{ open_count: number }>();

  if ((openCountRow?.open_count ?? 0) >= CLASS_B_MAX_OPEN_HUB_WIDE) {
    return {
      ok: false,
      status: 429,
      error: "max_open_challenges_reached",
      message: `Maximum ${CLASS_B_MAX_OPEN_HUB_WIDE} open Class B challenges Hub-wide reached`,
    };
  }

  const maxAllowedExpiresAt = sub.attested_at + MAX_TOTAL_PROVISIONAL_DAYS * DAY_MS;
  const extendedExpiresAt = Math.min(
    currentExpiresAt + MAX_PROVISIONAL_EXTENSION_DAYS * DAY_MS,
    maxAllowedExpiresAt,
  );
  if (extendedExpiresAt <= currentExpiresAt) {
    return {
      ok: false,
      status: 409,
      error: "max_provisional_window_reached",
      message: `Submission has already reached the ${MAX_TOTAL_PROVISIONAL_DAYS}-day maximum provisional window`,
    };
  }

  const challengeId = crypto.randomUUID();
  let batchResults: D1Result<unknown>[];
  try {
    batchResults = await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO provisional_challenges (
           id, submission_id, swarm_id, challenger_user_id, challenge_tier,
           claim_kind, ci_verification_run_id, evidence_r2_key, status,
           resolution_notes, resolved_by, window_expires_at, created_at, resolved_at
         )
         SELECT ?, ?, ?, ?, 'steward_triaged', ?, NULL, ?, 'open', ?, NULL, ?, ?, NULL
         WHERE EXISTS (
           SELECT 1 FROM submissions
           WHERE id = ?
             AND status = 'provisional'
             AND provisional_extensions_count < ?
         )
         AND (
           SELECT COUNT(*) FROM provisional_challenges
           WHERE challenger_user_id = ?
             AND challenge_tier = 'steward_triaged'
             AND status = 'open'
         ) < ?`,
      ).bind(
        challengeId,
        sub.id,
        sub.swarm_id,
        challenger.id,
        input.claimKind,
        sanitizedEvidenceKey,
        sanitizedNotes,
        extendedExpiresAt,
        nowMs,
        sub.id,
        MAX_PROVISIONAL_EXTENSIONS_COUNT,
        challenger.id,
        CLASS_B_MAX_OPEN_HUB_WIDE,
      ),
      env.DB.prepare(
        `UPDATE submissions
         SET provisional_expires_at = ?,
             provisional_extensions_count = provisional_extensions_count + 1
         WHERE id = ?
           AND status = 'provisional'
           AND provisional_extensions_count < ?
           AND EXISTS (SELECT 1 FROM provisional_challenges WHERE id = ?)`,
      ).bind(extendedExpiresAt, sub.id, MAX_PROVISIONAL_EXTENSIONS_COUNT, challengeId),
    ]);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "";
    if (msg.includes("UNIQUE") || msg.includes("constraint")) {
      return { ok: false, status: 409, error: "duplicate_challenge" };
    }
    throw err;
  }

  if ((batchResults[0]?.meta?.changes ?? 0) !== 1) {
    const latestSub = await env.DB.prepare(
      "SELECT provisional_extensions_count FROM submissions WHERE id = ?",
    )
      .bind(sub.id)
      .first<{ provisional_extensions_count: number }>();
    if ((latestSub?.provisional_extensions_count ?? 0) >= MAX_PROVISIONAL_EXTENSIONS_COUNT) {
      return { ok: false, status: 409, error: "extension_blocks_new_challenges" };
    }
    return { ok: false, status: 429, error: "max_open_challenges_reached" };
  }

  return {
    ok: true,
    status: 201,
    submission_status: "provisional",
    provisional_expires_at: extendedExpiresAt,
    provisional_extensions_count: sub.provisional_extensions_count + 1,
    challenge: {
      id: challengeId,
      submission_id: sub.id,
      swarm_id: sub.swarm_id,
      challenger_user_id: challenger.id,
      challenge_tier: "steward_triaged",
      claim_kind: input.claimKind,
      ci_verification_run_id: null,
      evidence_r2_key: sanitizedEvidenceKey,
      status: "open",
      resolution_notes: sanitizedNotes,
      window_expires_at: extendedExpiresAt,
      created_at: nowMs,
      resolved_at: null,
    },
  };
}

/**
 * Resolve an open provisional challenge as a steward/admin.
 * - `upheld_refuted`: flips submission to `refuted` and awards +75 (tier-scaled) Skeptic Cred.
 * - `dismissed_frivolous`: deducts -15 Skeptic Cred and sets 14d challenge cooldown.
 * - `dismissed_good_faith`: closes cleanly with zero penalty.
 */
export async function resolveProvisionalChallenge(
  env: Env,
  params: {
    challengeId: string;
    resolutionStatus: Exclude<ChallengeStatus, "open">;
    resolverUserId: string;
    resolutionNotes?: string | null;
    nowMs?: number;
  },
): Promise<ResolveChallengeResult> {
  const nowMs = params.nowMs ?? Date.now();
  const row = await env.DB.prepare(
    `SELECT c.id, c.submission_id, c.swarm_id, c.challenger_user_id, c.claim_kind, c.status,
            s.user_id AS author_user_id, s.status AS submission_status,
            w.trust_tier AS swarm_trust_tier
     FROM provisional_challenges c
     INNER JOIN submissions s ON s.id = c.submission_id
     INNER JOIN swarms w ON w.id = c.swarm_id
     WHERE c.id = ?`,
  )
    .bind(params.challengeId)
    .first<{
      id: string;
      submission_id: string;
      swarm_id: string;
      challenger_user_id: string;
      claim_kind: string;
      status: string;
      author_user_id: string;
      submission_status: string;
      swarm_trust_tier: TrustTier;
    }>();

  if (!row) {
    return { ok: false, status: 404, error: "challenge_not_found" };
  }
  if (row.status !== "open") {
    return { ok: false, status: 409, error: "challenge_already_resolved" };
  }

  const notes =
    typeof params.resolutionNotes === "string" && params.resolutionNotes.trim().length > 0
      ? params.resolutionNotes.trim().slice(0, 1000)
      : null;

  const statements: D1PreparedStatement[] = [
    env.DB.prepare(
      `UPDATE provisional_challenges
       SET status = ?,
           resolution_notes = ?,
           resolved_by = ?,
           resolved_at = ?
       WHERE id = ? AND status = 'open'`,
    ).bind(params.resolutionStatus, notes, params.resolverUserId, nowMs, row.id),
  ];

  let nextSubmissionStatus = row.submission_status;
  let skepticDelta = 0;

  if (params.resolutionStatus === "upheld_refuted") {
    nextSubmissionStatus = "refuted";
    statements.push(
      env.DB.prepare(
        `UPDATE submissions
         SET status = 'refuted', verified_at = NULL
         WHERE id = ?
           AND status IN ('provisional', 'verified', 'disputed')
           AND EXISTS (
             SELECT 1 FROM provisional_challenges
             WHERE id = ? AND status = 'upheld_refuted' AND resolved_at = ?
           )`,
      ).bind(row.submission_id, row.id, nowMs),
    );
    if (row.submission_status === "verified") {
      const decShardId = pickCounterShard(row.submission_id);
      statements.push(
        env.DB.prepare(
          `INSERT INTO counter_shards (
             entity_type, entity_id, metric, shard_id, delta, updated_at
           )
           SELECT 'swarm', ?, 'verified_submission_count', ?, -1, ?
           WHERE changes() = 1
           ON CONFLICT(entity_type, entity_id, metric, shard_id) DO UPDATE SET
             delta = counter_shards.delta - 1,
             updated_at = excluded.updated_at`,
        ).bind(row.swarm_id, decShardId, nowMs),
      );
    }
    const tierCfg = TRUST_TIER_CONFIG[row.swarm_trust_tier] ?? TRUST_TIER_CONFIG.unranked;
    if (
      row.challenger_user_id !== row.author_user_id &&
      tierCfg.bucket !== null &&
      tierCfg.multiplier > 0
    ) {
      skepticDelta = Math.floor(CRED_POINTS.SKEPTIC_PROVISIONAL_REFUTATION * tierCfg.multiplier);
      if (skepticDelta > 0) {
        const idempotencyKey = `cred:chal:${row.id}:upheld_refutation`;
        const entryHash = await computeCredEntryHash({
          idempotencyKey,
          userId: row.challenger_user_id,
          counterpartyUserId: row.author_user_id,
          swarmId: row.swarm_id,
          submissionId: row.submission_id,
          bucket: tierCfg.bucket,
          axis: "skeptic",
          settlementState: "settled",
          eventType: "skeptic_provisional_refutation",
          delta: skepticDelta,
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
             ) VALUES (?, ?, ?, ?, ?, ?, 'skeptic', 'settled', 'skeptic_provisional_refutation', ?, ?, 'provisional_claim_refuted', NULL, ?, ?, ?)`,
          ).bind(
            crypto.randomUUID(),
            row.challenger_user_id,
            row.author_user_id,
            row.swarm_id,
            row.submission_id,
            tierCfg.bucket,
            skepticDelta,
            idempotencyKey,
            params.resolverUserId,
            entryHash,
            nowMs,
          ),
          buildRecomputeUserBalanceStatement(env.DB, row.challenger_user_id, nowMs),
          buildPromoteRankedEligibleStatement(env.DB, row.challenger_user_id, nowMs),
        );
      }
    }
  } else if (params.resolutionStatus === "dismissed_frivolous") {
    skepticDelta = CLASS_B_FRIVOLOUS_PENALTY;
    const cooldownUntil = nowMs + CLASS_B_FRIVOLOUS_COOLDOWN_DAYS * DAY_MS;
    const idempotencyKey = `cred:chal:${row.id}:frivolous_penalty`;
    const entryHash = await computeCredEntryHash({
      idempotencyKey,
      userId: row.challenger_user_id,
      counterpartyUserId: row.author_user_id,
      swarmId: row.swarm_id,
      submissionId: row.submission_id,
      bucket: "ranked",
      axis: "skeptic",
      settlementState: "settled",
      eventType: "skeptic_frivolous_challenge_penalty",
      delta: skepticDelta,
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
         ) VALUES (?, ?, ?, ?, ?, 'ranked', 'skeptic', 'settled', 'skeptic_frivolous_challenge_penalty', ?, ?, 'bad_faith_frivolous', NULL, ?, ?, ?)`,
      ).bind(
        crypto.randomUUID(),
        row.challenger_user_id,
        row.author_user_id,
        row.swarm_id,
        row.submission_id,
        skepticDelta,
        idempotencyKey,
        params.resolverUserId,
        entryHash,
        nowMs,
      ),
      env.DB.prepare(
        `UPDATE users
         SET challenge_cooldown_until = CASE
           WHEN COALESCE(challenge_cooldown_until, 0) < ? THEN ?
           ELSE challenge_cooldown_until
         END,
         updated_at = ?
         WHERE id = ?`,
      ).bind(cooldownUntil, cooldownUntil, nowMs, row.challenger_user_id),
      buildRecomputeUserBalanceStatement(env.DB, row.challenger_user_id, nowMs),
    );
  }

  await env.DB.batch(statements);
  if (
    params.resolutionStatus === "upheld_refuted" &&
    row.submission_status === "verified" &&
    env.HUB_SYNC_QUEUE
  ) {
    await enqueueCoalesceDebounced(env, row.swarm_id, nowMs);
  }

  return {
    ok: true,
    status: 200,
    challenge_id: row.id,
    resolution_status: params.resolutionStatus,
    submission_status: nextSubmissionStatus,
    skeptic_cred_delta: skepticDelta,
  };
}

/**
 * Settle Cred and detect/record Notable Results for a freshly graduated submission.
 * Invoked inline for small batches (<= `PROVISIONAL_INLINE_FINALIZE_LIMIT`) and by
 * the `graduate_submission` queue consumer for large spikes.
 */
export async function finalizeGraduatedSubmission(
  env: Pick<Env, "DB" | "HUB_SYNC_QUEUE"> & {
    HUB_OG_QUEUE?: Queue<HubQueueMessage> | undefined;
    HUB_ORIGIN?: string | undefined;
  },
  submissionId: string,
  nowMs: number = Date.now(),
): Promise<{ ok: true; submission_id: string }> {
  await settleSubmissionCred(env, submissionId, { nowMs });
  await detectAndRecordNotableResults(env, submissionId, { nowMs });
  await env.DB.prepare(
    `UPDATE webhook_deliveries
     SET status = 'graduated'
     WHERE delivery_key = ?
       AND source = 'provisional_graduation'`,
  )
    .bind(`grad:${submissionId}`)
    .run();
  return { ok: true, submission_id: submissionId };
}

/**
 * Atomic 15-minute `Provisional -> Verified` graduation Cron.
 *
 * Sweeps any previously stranded `'pending_finalize'` `grad:*` markers first,
 * then uses a single atomic `DB.batch` (conditional submission update,
 * `grad:<id>` `'pending_finalize'` marker, and guarded sharded
 * `verified_submission_count` `+1` increment). Small batches (<= 25) settle
 * Cred and Notable Results inline; larger batches fan out `graduate_submission`
 * messages onto `HUB_SYNC_QUEUE`.
 */
export async function runProvisionalGraduationCron(
  env: Pick<Env, "DB" | "HUB_SYNC_QUEUE"> & {
    HUB_OG_QUEUE?: Queue<HubQueueMessage> | undefined;
    HUB_ORIGIN?: string | undefined;
  },
  nowMs: number = Date.now(),
): Promise<GraduationCronResult> {
  const strandedRes = await env.DB.prepare(
    `SELECT delivery_key
     FROM webhook_deliveries
     WHERE source = 'provisional_graduation'
       AND status = 'pending_finalize'
     ORDER BY received_at ASC
     LIMIT 100`,
  ).all<{ delivery_key: string }>();

  const pendingFinalizeMap = new Map<string, { id: string; swarm_id: string }>();
  const strandedIds: string[] = [];
  for (const row of strandedRes.results ?? []) {
    if (row.delivery_key.startsWith("grad:")) {
      const subId = row.delivery_key.slice("grad:".length).trim();
      if (subId.length > 0) strandedIds.push(subId);
    }
  }
  if (strandedIds.length > 0) {
    const strandedSubs = await env.DB.prepare(
      `SELECT id, swarm_id
       FROM submissions
       WHERE id IN (SELECT value FROM json_each(?))
         AND status = 'verified'
         AND passed = 1`,
    )
      .bind(JSON.stringify(strandedIds))
      .all<{ id: string; swarm_id: string }>();
    for (const s of strandedSubs.results ?? []) {
      pendingFinalizeMap.set(s.id, { id: s.id, swarm_id: s.swarm_id });
    }
  }

  const candidates = await env.DB.prepare(
    `SELECT id, swarm_id, repo_full_name
     FROM submissions
     WHERE status = 'provisional'
       AND provisional_expires_at IS NOT NULL
       AND provisional_expires_at <= ?
     ORDER BY provisional_expires_at ASC
     LIMIT 100`,
  )
    .bind(nowMs)
    .all<{ id: string; swarm_id: string; repo_full_name: string }>();

  const rows = candidates.results;
  const graduatedIds: string[] = [];
  const blockedOrSkippedIds: string[] = [];
  const errors: Array<{ submission_id: string; message: string }> = [];

  if (rows.length > 0) {
    // Phase 1: Single atomic DB.batch per batch with conditional update +
    // pending_finalize grad:<id> marker + guarded counter_shards +1 increment.
    const phase1Statements: D1PreparedStatement[] = [];
    for (const sub of rows) {
      const gradKey = `grad:${sub.id}`;
      const shardId = pickCounterShard(sub.id);
      phase1Statements.push(
        env.DB.prepare(
          `UPDATE submissions
           SET status = 'verified',
               verified_at = ?
           WHERE id = ?
             AND status = 'provisional'
             AND passed = 1
             AND provisional_expires_at <= ?
             AND NOT EXISTS (
               SELECT 1 FROM provisional_challenges
               WHERE submission_id = submissions.id
                 AND status IN ('open', 'upheld_refuted')
             )`,
        ).bind(nowMs, sub.id, nowMs),
        env.DB.prepare(
          `INSERT OR IGNORE INTO webhook_deliveries (
             delivery_key, source, repo_full_name, status, http_status, received_at, expires_at
           )
           SELECT ?, 'provisional_graduation', ?, 'pending_finalize', 200, ?, ?
           WHERE changes() = 1`,
        ).bind(gradKey, sub.repo_full_name, nowMs, nowMs + GRAD_MARKER_TTL_MS),
        env.DB.prepare(
          `INSERT INTO counter_shards (
             entity_type, entity_id, metric, shard_id, delta, updated_at
           )
           SELECT 'swarm', ?, 'verified_submission_count', ?, 1, ?
           WHERE changes() = 1
           ON CONFLICT(entity_type, entity_id, metric, shard_id) DO UPDATE SET
             delta = counter_shards.delta + 1,
             updated_at = excluded.updated_at`,
        ).bind(sub.swarm_id, shardId, nowMs),
      );
    }

    const phase1Results = await env.DB.batch(phase1Statements);
    const touchedSwarmIds = new Set<string>();

    for (let i = 0; i < rows.length; i += 1) {
      const sub = rows[i];
      if (!sub) continue;
      const gradChanges = phase1Results[i * 3]?.meta?.changes ?? 0;
      const markerChanges = phase1Results[i * 3 + 1]?.meta?.changes ?? 0;
      if (gradChanges !== 1) {
        blockedOrSkippedIds.push(sub.id);
        continue;
      }
      pendingFinalizeMap.set(sub.id, { id: sub.id, swarm_id: sub.swarm_id });
      if (markerChanges === 1) {
        touchedSwarmIds.add(sub.swarm_id);
      }
    }

    for (const swarmId of touchedSwarmIds) {
      await enqueueCoalesceDebounced(env, swarmId, nowMs);
    }
  }

  const toFinalize = [...pendingFinalizeMap.values()];
  if (toFinalize.length === 0) {
    return {
      ok: true,
      scanned: rows.length,
      graduated_ids: [],
      blocked_or_skipped_ids: blockedOrSkippedIds,
      errors: [],
    };
  }

  // Phase 2: Inline finalize for small batches, queue fan-out for large spikes.
  const canFanOut =
    toFinalize.length > PROVISIONAL_INLINE_FINALIZE_LIMIT &&
    Boolean(env.HUB_SYNC_QUEUE && typeof env.HUB_SYNC_QUEUE.send === "function");

  for (const sub of toFinalize) {
    try {
      if (canFanOut) {
        await env.HUB_SYNC_QUEUE.send({
          kind: "graduate_submission",
          submission_id: sub.id,
          swarm_id: sub.swarm_id,
          enqueued_at: nowMs,
        });
      } else {
        await finalizeGraduatedSubmission(env, sub.id, nowMs);
      }
      graduatedIds.push(sub.id);
    } catch (err) {
      errors.push({
        submission_id: sub.id,
        message: err instanceof Error ? err.message : "graduation_error",
      });
    }
  }

  return {
    ok: true,
    scanned: rows.length,
    graduated_ids: graduatedIds,
    blocked_or_skipped_ids: blockedOrSkippedIds,
    errors,
  };
}
