// SPDX-License-Identifier: Apache-2.0

import type { Env, VerifiedOidcClaims } from "../types";
import { getRuntimeStatus } from "../db/client";
import { jsonWithHeaders, upsertOrClaimGitHubUser } from "../lib/auth";
import { purgeHubEdgeCache } from "../lib/edgeCache";
import {
  canonicalJsonBytes,
  verifyBatchHeatEnvelope,
} from "../lib/batchHeat";
import {
  buildIncrementCounterShardStatement,
  enqueueCoalesceDebounced,
} from "../lib/counters";
import { enqueueRollupRefreshDebounced } from "../lib/rollups";
import { settleSubmissionCred } from "../lib/cred";
import {
  base64Decode,
  decodeUtf8Strict,
  encodeUtf8,
  sha256Hex,
  toArrayBuffer,
} from "../lib/crypto";
import { getCachedGitHubAppToken } from "../lib/githubAppAuth";
import { hubFetch, readResponseJsonBounded } from "../lib/hubFetch";
import { detectAndRecordNotableResults } from "../lib/notable";
import {
  type VerificationOracle,
  checkEmpiricalRateCap,
  verifyOracleSubmission,
} from "../lib/oracles";
import {
  AttestationError,
  enforceRepoVisibilityPolicy,
  readBoundedAttestationBody,
  verifyGitHubOidcJwt,
} from "../lib/oidc";
import {
  checkAttestationVolumeCap,
  getActiveBudgetCeilingBlock,
} from "../lib/spendGuard";
import {
  LensValidationError,
  type ValidatedLensSnapshot,
  storeVerifiedLensSnapshot,
  validateHubLensPayload,
} from "../lib/missionLens";
import {
  type MicroSwarmTelemetry,
  MicroSwarmMetaError,
  validateMicroSwarmTelemetry,
} from "../lib/microSwarmMeta";

const GITHUB_API_BASE = "https://api.github.com";
const WEBHOOK_DELIVERY_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const HEX40_RE = /^[0-9a-f]{40}$/i;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const MAX_PR_FILES_PAGES = 3;
const MAX_REPLAY_BYTES = 512 * 1024;
const MAX_REPLAY_DEPTH = 8;

const DEFAULT_PROTECTED_PREFIXES = [
  ".github/",
  "cns/",
  "eos/",
  "evaluator/",
  "holdout/",
  "par_bots/",
] as const;

const VALID_WEIGHT_CLASSES = new Set([
  "open",
  "efficiency",
  "local_open_weight",
  "bot_bracket",
]);
const VALID_ORACLES = new Set([
  "lean4_kernel",
  "deterministic_sandbox",
  "empirical_repro",
  "oss_catalyst",
]);
const VALID_TELEMETRY_TRUST = new Set([
  "runner_metered",
  "no_net_sandbox_attested",
  "self_reported_local",
  "none",
]);

interface SwarmLookupRow {
  id: string;
  slug: string;
  repo_full_name: string | null;
  github_repo_id: number | null;
  default_branch: string;
  status: string;
  verification_oracle: string;
  evaluator_kind: string;
  metric_direction: "maximize" | "minimize" | "pass_fail";
  locked_statement_sha256: string | null;
  pinned_workflow_sha: string | null;
  provisional_window_days: number;
  external_refs_json: string;
}

interface ExistingSubmissionRow {
  id: string;
  status: string;
  proof_sha256: string | null;
  verdict: string;
  passed: number;
  primary_metric_value: number | null;
}

interface AttestationEnvelope {
  schema_version: 1;
  swarm_slug: string;
  repo_full_name: string;
  github_repo_id: number;
  default_branch: string;
  pr_number: number;
  head_sha: string;
  workflow_run_id: number;
  run_attempt: number;
  triggering_run_id: number;
  triggering_workflow_path: string;
  runner_environment: string;
  proof: {
    verdict: string;
    passed: boolean;
    blast_radius_lines: number;
    cross_model_distinct: boolean;
    writer_model_family: string | null;
    auditor_model_family: string | null;
    signed_commits_verified: boolean;
    base_policy_weakening_detected: boolean;
    acceptance_tampered: boolean;
  };
  eval: {
    verification_oracle: string | null;
    primary_metric_value: number | null;
    verified_cost_usd_micros: number | null;
    wall_clock_s: number | null;
    telemetry_trust: string;
    weight_class: string;
    lean_audit_json: string | null;
    oracle_audit_json: string | null;
    replay_r2_key: string | null;
    replay_sha256: string | null;
    eval_mode: string | null;
    ranked_eligible: boolean | null;
  } | null;
  eval_mode: string | null;
  ranked_eligible: boolean | null;
  replay_bytes: Uint8Array | null;
  rig_json: string;
  weight_class: string;
}

interface GitHubRunResponse {
  id?: number;
  status?: string;
  conclusion?: string | null;
  event?: string;
  head_branch?: string;
  head_sha?: string;
  path?: string;
  runner_environment?: string;
}

interface GitHubPrResponse {
  number?: number;
  state?: string;
  base?: { ref?: string };
  head?: { sha?: string };
  user?: {
    id?: number;
    login?: string;
    avatar_url?: string | null;
  };
}

interface GitHubPrFileEntry {
  filename?: string;
  previous_filename?: string;
}

interface GitHubAttestationsResponse {
  attestations?: Array<{
    bundle?: {
      dsseEnvelope?: {
        payloadType?: string;
        payload?: string;
      };
    };
  }>;
}

function isSafeRepoPath(rawPath: string): string {
  const normalized = rawPath.replace(/\\/g, "/").trim();
  if (
    normalized.length === 0 ||
    normalized.startsWith("/") ||
    /[\x00-\x1f\x7f]/.test(normalized)
  ) {
    throw new AttestationError(403, "protected_path_modified", `Invalid PR path: ${rawPath}`);
  }
  for (const seg of normalized.split("/")) {
    if (seg === "..") {
      throw new AttestationError(403, "protected_path_modified", `Path traversal in PR: ${rawPath}`);
    }
  }
  return normalized.replace(/^\.\//, "");
}

function isProtectedPath(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  for (const prefix of DEFAULT_PROTECTED_PREFIXES) {
    if (lower.startsWith(prefix) || lower === prefix.slice(0, -1)) {
      return true;
    }
  }
  return false;
}

function parsePositiveIntStrict(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    throw new AttestationError(400, "invalid_envelope", `Expected positive integer for ${field}`);
  }
  return value;
}

function parseNonEmptyStr(value: unknown, field: string, maxLen: number): string {
  if (typeof value !== "string") {
    throw new AttestationError(400, "invalid_envelope", `Missing string field ${field}`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new AttestationError(400, "invalid_envelope", `Invalid string field ${field}`);
  }
  return trimmed;
}

function validateReplayNumericLeaves(value: unknown, depth: number): boolean {
  if (depth > MAX_REPLAY_DEPTH) return false;
  if (typeof value === "number" && Number.isInteger(value) && Number.isSafeInteger(value)) {
    return true;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      if (!validateReplayNumericLeaves(value[i], depth + 1)) return false;
    }
    return true;
  }
  if (value && typeof value === "object") {
    const keys = Object.keys(value);
    for (let j = 0; j < keys.length; j += 1) {
      const k = keys[j];
      if (k === undefined) return false;
      if (!validateReplayNumericLeaves((value as Record<string, unknown>)[k], depth + 1)) {
        return false;
      }
    }
    return true;
  }
  return false;
}

function validateAndSerializeReplay(rawReplay: unknown): Uint8Array {
  if (!rawReplay || typeof rawReplay !== "object" || Array.isArray(rawReplay)) {
    throw new AttestationError(
      422,
      "invalid_replay_payload",
      "Replay payload must be a JSON object",
    );
  }
  if (!validateReplayNumericLeaves(rawReplay, 0)) {
    throw new AttestationError(
      422,
      "invalid_replay_payload",
      "Replay payload rejected: non-integer leaf value or excessive nesting",
    );
  }
  const doc = rawReplay as Record<string, unknown>;
  if (!Array.isArray(doc.grid) || doc.grid.length !== 2) {
    throw new AttestationError(
      422,
      "invalid_replay_payload",
      "Replay payload missing valid grid dimensions",
    );
  }
  if (!Array.isArray(doc.frames) || doc.frames.length < 1) {
    throw new AttestationError(
      422,
      "invalid_replay_payload",
      "Replay payload must contain at least one frame",
    );
  }
  if (!Array.isArray(doc.bases) || doc.bases.length !== 2) {
    throw new AttestationError(
      422,
      "invalid_replay_payload",
      "Replay payload missing valid base coordinates",
    );
  }
  const serialized = JSON.stringify(rawReplay);
  const bytes = encodeUtf8(serialized);
  if (bytes.byteLength > MAX_REPLAY_BYTES) {
    throw new AttestationError(
      422,
      "invalid_replay_payload",
      `Replay payload exceeds ${MAX_REPLAY_BYTES} bytes limit`,
    );
  }
  return bytes;
}

/**
 * Enforce anti-spoofing weight-class rules (DECISION D-20261226-04):
 * - PR author text (`requestedWeightClass`) can NEVER self-promote into
 *   `bot_bracket`, `efficiency`, or `local_open_weight`.
 * - `bot_bracket` requires `swarm.evaluator_kind === 'bot_tournament'` AND
 *   CI evaluator `eval.weight_class === 'bot_bracket'`.
 * - `efficiency` requires CI `telemetry_trust === 'runner_metered'` AND
 *   non-null `verified_cost_usd_micros`.
 * - `local_open_weight` requires CI `telemetry_trust === 'no_net_sandbox_attested'`.
 * - Any unverified or spoofed claim is downgraded fail-closed to `'open'`.
 */
export function resolveVerifiedWeightClass(params: {
  requestedWeightClass: string;
  evalWeightClass: string | null;
  telemetryTrust: string;
  verifiedCostMicros: number | null;
  swarmEvaluatorKind: string;
}): string {
  const {
    requestedWeightClass,
    evalWeightClass,
    telemetryTrust,
    verifiedCostMicros,
    swarmEvaluatorKind,
  } = params;

  if (swarmEvaluatorKind === "bot_tournament" && evalWeightClass === "bot_bracket") {
    return "bot_bracket";
  }

  const candidate =
    evalWeightClass && VALID_WEIGHT_CLASSES.has(evalWeightClass)
      ? evalWeightClass
      : VALID_WEIGHT_CLASSES.has(requestedWeightClass)
        ? requestedWeightClass
        : "open";

  if (candidate === "efficiency") {
    return telemetryTrust === "runner_metered" && verifiedCostMicros !== null
      ? "efficiency"
      : "open";
  }
  if (candidate === "local_open_weight") {
    return telemetryTrust === "no_net_sandbox_attested" ? "local_open_weight" : "open";
  }
  return "open";
}

function parseEnvelope(rawBytes: Uint8Array): AttestationEnvelope {
  let parsed: unknown;
  try {
    parsed = JSON.parse(decodeUtf8Strict(rawBytes));
  } catch {
    throw new AttestationError(400, "invalid_json", "Attestation body must be valid UTF-8 JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new AttestationError(400, "invalid_envelope", "Attestation body must be a JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.schema_version !== 1) {
    throw new AttestationError(400, "invalid_envelope", "Unsupported schema_version (expected 1)");
  }

  const swarmSlug = parseNonEmptyStr(obj.swarm_slug, "swarm_slug", 200);
  const repoFullName = parseNonEmptyStr(obj.repo_full_name, "repo_full_name", 200);
  const githubRepoId = parsePositiveIntStrict(obj.github_repo_id, "github_repo_id");
  const defaultBranch = parseNonEmptyStr(obj.default_branch, "default_branch", 128);
  const prNumber = parsePositiveIntStrict(obj.pr_number, "pr_number");
  const headSha = parseNonEmptyStr(obj.head_sha, "head_sha", 64).toLowerCase();
  if (!HEX40_RE.test(headSha)) {
    throw new AttestationError(400, "invalid_envelope", "head_sha must be a 40-char hex SHA");
  }
  const workflowRunId = parsePositiveIntStrict(obj.workflow_run_id, "workflow_run_id");
  const runAttempt = parsePositiveIntStrict(obj.run_attempt, "run_attempt");
  const triggeringRunId = parsePositiveIntStrict(obj.triggering_run_id, "triggering_run_id");
  if (workflowRunId === triggeringRunId) {
    throw new AttestationError(
      400,
      "run_id_matches_triggering",
      "Stage 2 workflow_run_id must differ from Stage 1 triggering_run_id",
    );
  }
  const triggeringWorkflowPath = parseNonEmptyStr(
    obj.triggering_workflow_path,
    "triggering_workflow_path",
    200,
  );
  if (!triggeringWorkflowPath.startsWith(".github/workflows/")) {
    throw new AttestationError(
      400,
      "invalid_envelope",
      "triggering_workflow_path must reside under .github/workflows/",
    );
  }
  const runnerEnvironment =
    typeof obj.runner_environment === "string"
      ? obj.runner_environment.trim().toLowerCase().slice(0, 48)
      : "github-hosted";

  if (!obj.proof || typeof obj.proof !== "object" || Array.isArray(obj.proof)) {
    throw new AttestationError(400, "invalid_envelope", "Missing proof object");
  }
  const proofObj = obj.proof as Record<string, unknown>;
  const verdict = parseNonEmptyStr(proofObj.verdict, "proof.verdict", 80);
  const passed = proofObj.passed === true;
  const blastRadiusLines =
    typeof proofObj.blast_radius_lines === "number" &&
    Number.isSafeInteger(proofObj.blast_radius_lines) &&
    proofObj.blast_radius_lines >= 0
      ? proofObj.blast_radius_lines
      : 0;
  const writerFamily =
    typeof proofObj.writer_model_family === "string" &&
    proofObj.writer_model_family.trim().length > 0
      ? proofObj.writer_model_family.trim().slice(0, 64)
      : null;
  const auditorFamily =
    typeof proofObj.auditor_model_family === "string" &&
    proofObj.auditor_model_family.trim().length > 0
      ? proofObj.auditor_model_family.trim().slice(0, 64)
      : null;

  const topEvalMode =
    typeof obj.eval_mode === "string" && obj.eval_mode.trim().length > 0
      ? obj.eval_mode.trim().toLowerCase()
      : null;
  const topRankedEligible =
    typeof obj.ranked_eligible === "boolean" ? obj.ranked_eligible : null;

  let evalOut: AttestationEnvelope["eval"] = null;
  if (obj.eval !== null && obj.eval !== undefined) {
    if (typeof obj.eval !== "object" || Array.isArray(obj.eval)) {
      throw new AttestationError(400, "invalid_envelope", "Invalid eval object");
    }
    const evalObj = obj.eval as Record<string, unknown>;
    const evalMode =
      typeof evalObj.eval_mode === "string" && evalObj.eval_mode.trim().length > 0
        ? evalObj.eval_mode.trim().toLowerCase()
        : null;
    const evalRankedEligible =
      typeof evalObj.ranked_eligible === "boolean" ? evalObj.ranked_eligible : null;
    if (
      evalMode === "fast_gate" ||
      evalRankedEligible === false ||
      topEvalMode === "fast_gate" ||
      topRankedEligible === false
    ) {
      throw new AttestationError(
        422,
        "fast_gate_not_ranked_eligible",
        "fast_gate smoke evaluations are not eligible for ranked attestation",
      );
    }
    const rawOracle =
      typeof evalObj.verification_oracle === "string"
        ? evalObj.verification_oracle.trim()
        : null;
    const verificationOracle =
      rawOracle !== null && VALID_ORACLES.has(rawOracle) ? rawOracle : null;
    const rawMetric = evalObj.metric_value ?? evalObj.primary_metric_value;
    const primaryMetricValue =
      typeof rawMetric === "number" && Number.isFinite(rawMetric) ? rawMetric : null;
    const rawCost = evalObj.verified_cost_usd_micros;
    const verifiedCostUsdMicros =
      typeof rawCost === "number" && Number.isSafeInteger(rawCost) && rawCost >= 0
        ? rawCost
        : null;
    const rawWall = evalObj.wall_clock_s;
    const wallClockS =
      typeof rawWall === "number" && Number.isFinite(rawWall) && rawWall >= 0
        ? rawWall
        : null;
    const rawTel =
      typeof evalObj.telemetry_trust === "string" ? evalObj.telemetry_trust.trim() : "none";
    const telemetryTrust = VALID_TELEMETRY_TRUST.has(rawTel) ? rawTel : "none";
    const rawWc =
      typeof evalObj.weight_class === "string" ? evalObj.weight_class.trim() : "open";
    const weightClass = VALID_WEIGHT_CLASSES.has(rawWc) ? rawWc : "open";
    const leanAuditJson =
      evalObj.lean_audit && typeof evalObj.lean_audit === "object"
        ? JSON.stringify(evalObj.lean_audit).slice(0, 8192)
        : null;
    const rawOracleAudit =
      evalObj.oracle_audit ?? evalObj.empirical_audit ?? evalObj.sandbox_audit ?? evalObj.audit;
    const oracleAuditJson =
      rawOracleAudit && typeof rawOracleAudit === "object" && !Array.isArray(rawOracleAudit)
        ? JSON.stringify(rawOracleAudit).slice(0, 8192)
        : leanAuditJson;
    let replaySha256: string | null = null;
    if (evalObj.replay_sha256 !== undefined && evalObj.replay_sha256 !== null) {
      if (typeof evalObj.replay_sha256 !== "string" || !HEX64_RE.test(evalObj.replay_sha256.trim())) {
        throw new AttestationError(
          422,
          "invalid_replay_payload",
          "eval.replay_sha256 must be a 64-char hex SHA-256 digest",
        );
      }
      replaySha256 = evalObj.replay_sha256.trim().toLowerCase();
    }
    evalOut = {
      verification_oracle: verificationOracle,
      primary_metric_value: primaryMetricValue,
      verified_cost_usd_micros: verifiedCostUsdMicros,
      wall_clock_s: wallClockS,
      telemetry_trust: telemetryTrust,
      weight_class: weightClass,
      lean_audit_json: leanAuditJson,
      oracle_audit_json: oracleAuditJson,
      replay_r2_key: null,
      replay_sha256: replaySha256,
      eval_mode: evalMode,
      ranked_eligible: evalRankedEligible,
    };
  } else if (topEvalMode === "fast_gate" || topRankedEligible === false) {
    throw new AttestationError(
      422,
      "fast_gate_not_ranked_eligible",
      "fast_gate smoke evaluations are not eligible for ranked attestation",
    );
  }

  let replayBytes: Uint8Array | null = null;
  if (obj.replay !== undefined && obj.replay !== null) {
    replayBytes = validateAndSerializeReplay(obj.replay);
  }

  const subMeta =
    obj.submission_meta && typeof obj.submission_meta === "object" && !Array.isArray(obj.submission_meta)
      ? (obj.submission_meta as Record<string, unknown>)
      : null;
  const metaWc =
    subMeta && typeof subMeta.weight_class === "string" ? subMeta.weight_class.trim() : "";
  const weightClass = VALID_WEIGHT_CLASSES.has(metaWc)
    ? metaWc
    : evalOut?.weight_class ?? "open";

  const rigJson =
    obj.rig_json && typeof obj.rig_json === "object" && !Array.isArray(obj.rig_json)
      ? JSON.stringify(obj.rig_json).slice(0, 2048)
      : "{}";

  return {
    schema_version: 1,
    swarm_slug: swarmSlug,
    repo_full_name: repoFullName,
    github_repo_id: githubRepoId,
    default_branch: defaultBranch,
    pr_number: prNumber,
    head_sha: headSha,
    workflow_run_id: workflowRunId,
    run_attempt: runAttempt,
    triggering_run_id: triggeringRunId,
    triggering_workflow_path: triggeringWorkflowPath,
    runner_environment: runnerEnvironment,
    proof: {
      verdict,
      passed,
      blast_radius_lines: blastRadiusLines,
      cross_model_distinct: proofObj.cross_model_distinct === true,
      writer_model_family: writerFamily,
      auditor_model_family: auditorFamily,
      signed_commits_verified: proofObj.signed_commits_verified === true,
      base_policy_weakening_detected: proofObj.base_policy_weakening_detected === true,
      acceptance_tampered: proofObj.acceptance_tampered === true,
    },
    eval: evalOut,
    eval_mode: evalOut?.eval_mode ?? topEvalMode,
    ranked_eligible: evalOut?.ranked_eligible ?? topRankedEligible,
    replay_bytes: replayBytes,
    rig_json: rigJson,
    weight_class: weightClass,
  };
}

function peekPrNumber(rawBytes: Uint8Array): number | null {
  try {
    const parsed: unknown = JSON.parse(decodeUtf8Strict(rawBytes));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const rawPr = (parsed as Record<string, unknown>).pr_number;
    if (typeof rawPr === "number" && Number.isSafeInteger(rawPr) && rawPr > 0) {
      return rawPr;
    }
  } catch {
    return null;
  }
  return null;
}

async function resolveGitHubReaderHeaders(
  repoFullName: string,
  env: Env,
  nowMs: number,
): Promise<Headers> {
  const headers = new Headers({
    Accept: "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
  });

  const appId = env.GITHUB_APP_ID?.trim() ?? "";
  const privateKeyPem = env.GITHUB_APP_PRIVATE_KEY?.trim() ?? "";

  if (appId.length === 0 || privateKeyPem.length === 0) {
    if (env.HUB_ENV === "test") {
      return headers;
    }
    throw new AttestationError(
      503,
      "github_reader_unconfigured",
      "GitHub App reader credentials are not configured",
    );
  }

  let token: string | null;
  try {
    token = await getCachedGitHubAppToken(env, {
      repoFullName,
      nowMs,
      allowFallbackFirstInstallation: false,
    });
  } catch {
    throw new AttestationError(502, "github_app_token_error", "Failed to mint GitHub App token");
  }
  if (!token) {
    throw new AttestationError(
      502,
      "github_app_token_error",
      "Failed to locate GitHub App installation or mint access token",
    );
  }

  headers.set("Authorization", `Bearer ${token}`);
  return headers;
}

async function fetchGitHubJson<T>(
  url: string,
  headers: Headers,
  env: Env,
  errorCode: string,
  maxBytes: number = 512 * 1024,
): Promise<{ status: number; data: T; headers: Headers }> {
  let res: Response;
  try {
    res = await hubFetch(url, { method: "GET", headers }, env, { maxBytes });
  } catch {
    throw new AttestationError(502, errorCode, "GitHub API cross-check request failed");
  }
  if (!res.ok) {
    throw new AttestationError(
      res.status === 404 ? 403 : 502,
      errorCode,
      `GitHub API returned HTTP ${res.status}`,
    );
  }
  let data: T;
  try {
    data = await readResponseJsonBounded<T>(res, maxBytes);
  } catch {
    throw new AttestationError(502, errorCode, "Invalid JSON from GitHub API");
  }
  return { status: res.status, data, headers: res.headers };
}

function getBatchPinnedWorkflowSha(externalRefsJson: string, fallback: string | null): string | null {
  try {
    const parsed: unknown = JSON.parse(externalRefsJson);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const val = (parsed as Record<string, unknown>).batch_pinned_workflow_sha;
      if (typeof val === "string" && HEX40_RE.test(val.trim())) {
        return val.trim().toLowerCase();
      }
    }
  } catch {
    // Fall back to swarm.pinned_workflow_sha.
  }
  return fallback && HEX40_RE.test(fallback.trim()) ? fallback.trim().toLowerCase() : null;
}

const VALID_BATCH_STAGE2_EVENTS: ReadonlySet<string> = new Set([
  "workflow_run",
  "schedule",
  "workflow_dispatch",
]);

function getExpectedStage1WorkflowPath(externalRefsJson: string): string | null {
  try {
    const parsed: unknown = JSON.parse(externalRefsJson);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const val = (parsed as Record<string, unknown>).stage1_workflow_path;
      if (typeof val === "string" && val.trim().startsWith(".github/workflows/")) {
        return val.trim();
      }
    }
  } catch {
    return null;
  }
  return null;
}

function parseLinkNext(linkHeader: string | null): string | null {
  if (!linkHeader) return null;
  for (const segment of linkHeader.split(",")) {
    const match = /^\s*<([^>]+)>\s*;\s*rel=["']?next["']?\s*$/i.exec(segment);
    if (match && match[1]) {
      return match[1];
    }
  }
  return null;
}

/**
 * Verify a DSSE in-toto provenance bundle returned by GitHub Artifact Attestations API
 * (`GET /repos/{owner}/{repo}/attestations/sha256:{digest}`).
 */
function verifyDsseProvenanceBundle(
  resp: GitHubAttestationsResponse,
  expected: {
    bodySha256: string;
    oidcRunId: number;
    headSha: string;
    stage2Sha?: string;
    jobWorkflowSha: string;
  },
): void {
  const list = resp.attestations;
  if (!Array.isArray(list) || list.length === 0) {
    throw new AttestationError(
      403,
      "attestation_bundle_missing",
      "No GitHub Artifact Attestation bundle found for payload SHA-256",
    );
  }

  for (const entry of list) {
    const dsse = entry?.bundle?.dsseEnvelope;
    if (!dsse || typeof dsse.payload !== "string" || dsse.payload.length === 0) {
      continue;
    }

    let statement: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(decodeUtf8Strict(base64Decode(dsse.payload)));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        continue;
      }
      statement = parsed as Record<string, unknown>;
    } catch {
      continue;
    }

    // 1. Confirm subject digest matches exact SHA-256 of POST body.
    const subjects = Array.isArray(statement.subject) ? statement.subject : [];
    const subjectMatched = subjects.some((sub) => {
      if (!sub || typeof sub !== "object") return false;
      const digest = (sub as { digest?: { sha256?: unknown } }).digest;
      return (
        typeof digest?.sha256 === "string" &&
        HEX64_RE.test(digest.sha256) &&
        digest.sha256.toLowerCase() === expected.bodySha256.toLowerCase()
      );
    });
    if (!subjectMatched) {
      continue;
    }

    const predicate =
      statement.predicate && typeof statement.predicate === "object"
        ? (statement.predicate as Record<string, unknown>)
        : {};
    const buildDef =
      predicate.buildDefinition && typeof predicate.buildDefinition === "object"
        ? (predicate.buildDefinition as Record<string, unknown>)
        : {};
    const internalParams =
      buildDef.internalParameters && typeof buildDef.internalParameters === "object"
        ? (buildDef.internalParameters as Record<string, unknown>)
        : {};
    const ghInternal =
      internalParams.github && typeof internalParams.github === "object"
        ? (internalParams.github as Record<string, unknown>)
        : {};
    const runDetails =
      predicate.runDetails && typeof predicate.runDetails === "object"
        ? (predicate.runDetails as Record<string, unknown>)
        : {};
    const metadata =
      runDetails.metadata && typeof runDetails.metadata === "object"
        ? (runDetails.metadata as Record<string, unknown>)
        : {};
    const builder =
      runDetails.builder && typeof runDetails.builder === "object"
        ? (runDetails.builder as Record<string, unknown>)
        : {};
    const resolvedDeps = Array.isArray(buildDef.resolvedDependencies)
      ? buildDef.resolvedDependencies
      : [];

    // 2. Match Stage 2 run_id.
    let bundleRunId: number | null = null;
    const rawInternalRunId = ghInternal.run_id;
    if (typeof rawInternalRunId === "number" && Number.isSafeInteger(rawInternalRunId)) {
      bundleRunId = rawInternalRunId;
    } else if (typeof rawInternalRunId === "string" && /^\d+$/.test(rawInternalRunId.trim())) {
      bundleRunId = Number.parseInt(rawInternalRunId.trim(), 10);
    } else if (typeof metadata.invocationId === "string") {
      const m = /\/actions\/runs\/(\d+)(?:\/attempts\/\d+)?/.exec(metadata.invocationId);
      if (m && m[1]) {
        bundleRunId = Number.parseInt(m[1], 10);
      }
    }
    if (bundleRunId !== expected.oidcRunId) {
      continue;
    }

    // 3. Match Stage 2 default_branch commit SHA (real GitHub workflow_run SLSA provenance)
    //    or evaluated PR head_sha (which is also cryptographically bound inside subject.digest.sha256).
    const candidateHeadShas = new Set<string>();
    if (typeof ghInternal.sha === "string" && HEX40_RE.test(ghInternal.sha)) {
      candidateHeadShas.add(ghInternal.sha.toLowerCase());
    }
    if (typeof ghInternal.head_sha === "string" && HEX40_RE.test(ghInternal.head_sha)) {
      candidateHeadShas.add(ghInternal.head_sha.toLowerCase());
    }
    for (const dep of resolvedDeps) {
      if (!dep || typeof dep !== "object") continue;
      const dig = (dep as { digest?: { gitCommit?: unknown } }).digest;
      if (typeof dig?.gitCommit === "string" && HEX40_RE.test(dig.gitCommit)) {
        candidateHeadShas.add(dig.gitCommit.toLowerCase());
      }
    }
    const matchesPrHead = candidateHeadShas.has(expected.headSha.toLowerCase());
    const matchesStage2Head =
      typeof expected.stage2Sha === "string" &&
      HEX40_RE.test(expected.stage2Sha) &&
      candidateHeadShas.has(expected.stage2Sha.toLowerCase());
    if (!matchesPrHead && !matchesStage2Head) {
      continue;
    }

    // 4. Match pinned job_workflow_sha.
    const candidateWfShas = new Set<string>();
    if (
      typeof ghInternal.job_workflow_sha === "string" &&
      HEX40_RE.test(ghInternal.job_workflow_sha)
    ) {
      candidateWfShas.add(ghInternal.job_workflow_sha.toLowerCase());
    }
    if (typeof builder.id === "string") {
      const m = /@([0-9a-f]{40})$/i.exec(builder.id);
      if (m && m[1]) {
        candidateWfShas.add(m[1].toLowerCase());
      }
    }
    for (const dep of resolvedDeps) {
      if (!dep || typeof dep !== "object") continue;
      const depObj = dep as { uri?: unknown; digest?: { gitCommit?: unknown } };
      if (
        typeof depObj.uri === "string" &&
        depObj.uri.includes(".github/workflows/") &&
        typeof depObj.digest?.gitCommit === "string" &&
        HEX40_RE.test(depObj.digest.gitCommit)
      ) {
        candidateWfShas.add(depObj.digest.gitCommit.toLowerCase());
      }
    }
    if (!candidateWfShas.has(expected.jobWorkflowSha.toLowerCase())) {
      continue;
    }

    return;
  }

  throw new AttestationError(
    403,
    "attestation_bundle_mismatch",
    "GitHub Artifact Attestation DSSE bundle does not match body SHA-256, run_id, head_sha, or job_workflow_sha",
  );
}

function isConflictingSubmission(
  existing: ExistingSubmissionRow,
  bodySha256: string,
  envelope: AttestationEnvelope,
): boolean {
  if (existing.proof_sha256 && existing.proof_sha256.toLowerCase() !== bodySha256.toLowerCase()) {
    return true;
  }
  if (existing.verdict !== envelope.proof.verdict) {
    return true;
  }
  if (existing.passed !== (envelope.proof.passed ? 1 : 0)) {
    return true;
  }
  const incomingMetric = envelope.eval?.primary_metric_value ?? null;
  if (existing.primary_metric_value !== incomingMetric) {
    return true;
  }
  return false;
}

export async function handlePostAttestation(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  try {
    const nowMs = Date.now();
    const runtimeStatus = await getRuntimeStatus(env.DB, env.HUB_ENV, env.HUB_ORIGIN, nowMs);
    if (runtimeStatus.flags.read_only_mode) {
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
      return jsonWithHeaders(
        { ok: false, error: "read_only_mode", message: "Hub is temporarily in read-only mode" },
        503,
      );
    }
    const ipKey = request.headers.get("CF-Connecting-IP")?.trim() || "unknown";
    const hasRateLimiter = Boolean(env.RATE_LIMITER && typeof env.RATE_LIMITER.limit === "function");

    // 1. Extract Bearer OIDC JWT and verify RS256 signature BEFORE reading/decompressing
    //    the body or charging any `(repository_id, pr_number)` bucket, preventing spoofed-JWT
    //    victim-PR 429 DoS, rate-limit bypass, and pre-auth gzip amplification.
    const authHeader = request.headers.get("Authorization")?.trim() ?? "";
    const bearerMatch = /^Bearer\s+(\S+)$/i.exec(authHeader);
    const bearerToken = bearerMatch?.[1] ?? null;
    if (!bearerToken) {
      if (hasRateLimiter) {
        const rl = await env.RATE_LIMITER.limit({ key: `attest:unauth:${ipKey}` });
        if (!rl.success) {
          return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
        }
      }
      throw new AttestationError(401, "missing_oidc_token", "Missing Bearer OIDC JWT");
    }

    let oidc: VerifiedOidcClaims;
    try {
      oidc = await verifyGitHubOidcJwt(bearerToken, env, nowMs);
    } catch (authErr) {
      if (authErr instanceof AttestationError && authErr.status === 401 && hasRateLimiter) {
        const rl = await env.RATE_LIMITER.limit({ key: `attest:unauth:${ipKey}` });
        if (!rl.success) {
          return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
        }
      }
      throw authErr;
    }

    // 2. Enforce repository visibility policy (public in prod; staging opt-in org allowlist).
    enforceRepoVisibilityPolicy(oidc, env);

    // 3. Read bounded body (<=256 KiB gz / <=768 KiB raw) and rate-limit strictly on
    //    cryptographically verified `(repository_id, pr_number)` so GitHub Actions runners
    //    sharing Azure NAT egress IPs never collide across repos/PRs.
    const { rawBytes } = await readBoundedAttestationBody(request);
    if (hasRateLimiter) {
      const prNumber = peekPrNumber(rawBytes);
      const rl = await env.RATE_LIMITER.limit({
        key: `attest:${oidc.repository_id}:${prNumber ?? "malformed"}`,
      });
      if (!rl.success) {
        return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
      }
    }

    const bodySha256 = await sha256Hex(rawBytes);
    const envelope = parseEnvelope(rawBytes);

    // 3a. Optional Tier-1 Declarative Mission Lens snapshot (cns.hub.lens.v1, <=512 KiB)
    //     and optional read-only micro_swarm_telemetry (advisory_only: true, 0 Cred).
    let validatedLens: ValidatedLensSnapshot | null = null;
    let validatedMicroSwarmTelemetry: MicroSwarmTelemetry | null = null;
    try {
      const parsedRaw = JSON.parse(decodeUtf8Strict(rawBytes)) as Record<string, unknown>;
      if (parsedRaw.lens !== undefined && parsedRaw.lens !== null) {
        validatedLens = await validateHubLensPayload(parsedRaw.lens);
      }
      if (parsedRaw.micro_swarm_telemetry !== undefined && parsedRaw.micro_swarm_telemetry !== null) {
        validatedMicroSwarmTelemetry = validateMicroSwarmTelemetry(
          parsedRaw.micro_swarm_telemetry,
          { defaultUpdatedAtMs: nowMs },
        );
      }
    } catch (lensErr) {
      if (lensErr instanceof LensValidationError) {
        throw new AttestationError(lensErr.status, lensErr.code, lensErr.message);
      }
      if (lensErr instanceof MicroSwarmMetaError) {
        throw new AttestationError(lensErr.status, lensErr.code, lensErr.message);
      }
      throw new AttestationError(422, "invalid_lens_payload", "Invalid mission lens snapshot");
    }

    // 3b. Verify optional replay SHA-256 digest matches eval.replay_sha256 when provided.
    let replaySha256: string | null = null;
    if (envelope.replay_bytes !== null) {
      replaySha256 = await sha256Hex(envelope.replay_bytes);
      const expectedReplaySha = envelope.eval?.replay_sha256 ?? null;
      if (expectedReplaySha !== null && expectedReplaySha !== replaySha256.toLowerCase()) {
        throw new AttestationError(
          422,
          "invalid_replay_payload",
          "Replay payload SHA-256 does not match eval.replay_sha256",
        );
      }
    }

    // 3c. Reject tampered proofs or base policy weakening immediately.
    if (envelope.proof.base_policy_weakening_detected || envelope.proof.acceptance_tampered) {
      throw new AttestationError(
        422,
        "proof_tampered",
        "Attestation rejected: base policy weakening or acceptance test tampering detected",
      );
    }

    // 4. Bind OIDC token claims strictly to envelope payload fields.
    if (oidc.repository.toLowerCase() !== envelope.repo_full_name.toLowerCase()) {
      throw new AttestationError(403, "repo_mismatch", "OIDC repository claim mismatch");
    }
    if (oidc.repository_id !== envelope.github_repo_id) {
      throw new AttestationError(403, "repo_id_mismatch", "OIDC repository_id claim mismatch");
    }
    if (oidc.run_id !== envelope.workflow_run_id) {
      throw new AttestationError(403, "run_id_mismatch", "OIDC run_id claim mismatch");
    }
    if (oidc.run_attempt !== envelope.run_attempt) {
      throw new AttestationError(403, "run_attempt_mismatch", "OIDC run_attempt claim mismatch");
    }

    // 5. Look up registered swarm & enforce immutable repo_id + pinned workflow SHA.
    // Match slug (owner-repo or slug), repo_full_name (owner/repo), or immutable github_repo_id.
    const swarm = await env.DB.prepare(
      `SELECT id, slug, repo_full_name, github_repo_id, default_branch, status,
              verification_oracle, evaluator_kind, metric_direction, locked_statement_sha256, pinned_workflow_sha,
              provisional_window_days, external_refs_json
       FROM swarms
       WHERE slug = ? COLLATE NOCASE
          OR repo_full_name = ? COLLATE NOCASE
          OR github_repo_id = ?
       ORDER BY
         CASE
           WHEN slug = ? COLLATE NOCASE THEN 0
           WHEN repo_full_name = ? COLLATE NOCASE THEN 1
           ELSE 2
         END
       LIMIT 1`,
    )
      .bind(
        envelope.swarm_slug,
        envelope.repo_full_name,
        oidc.repository_id,
        envelope.swarm_slug,
        envelope.repo_full_name,
      )
      .first<SwarmLookupRow>();

    if (!swarm) {
      throw new AttestationError(404, "swarm_not_found", "Swarm is not registered on Hub");
    }
    if (
      swarm.status === "moderating" ||
      swarm.status === "paused" ||
      swarm.status === "quarantined" ||
      swarm.status === "removed"
    ) {
      throw new AttestationError(403, "swarm_unavailable", "Swarm is not accepting attestations");
    }
    if (swarm.github_repo_id !== null && swarm.github_repo_id !== oidc.repository_id) {
      throw new AttestationError(
        403,
        "repo_id_mismatch",
        "Attestation repository_id does not match registered swarm github_repo_id",
      );
    }
    if (
      !swarm.pinned_workflow_sha ||
      !HEX40_RE.test(swarm.pinned_workflow_sha) ||
      swarm.pinned_workflow_sha.toLowerCase() !== oidc.job_workflow_sha.toLowerCase()
    ) {
      throw new AttestationError(
        403,
        "unpinned_workflow_sha",
        "OIDC job_workflow_sha does not match swarm pinned_workflow_sha",
      );
    }

    // 6. Fast replay/conflict pre-check before spending GitHub API quota.
    const deliveryKey = `oidc:${oidc.jti}`;
    const existingDelivery = await env.DB.prepare(
      "SELECT delivery_key FROM webhook_deliveries WHERE delivery_key = ?",
    )
      .bind(deliveryKey)
      .first<{ delivery_key: string }>();
    if (existingDelivery) {
      return jsonWithHeaders(
        { ok: true, status: "idempotent_replay", jti: oidc.jti },
        200,
      );
    }

    const existingSub = await env.DB.prepare(
      `SELECT id, status, proof_sha256, verdict, passed, primary_metric_value
       FROM submissions
       WHERE swarm_id = ? AND github_repo_id = ? AND run_id = ? AND run_attempt = ? AND commit_sha = ?`,
    )
      .bind(swarm.id, oidc.repository_id, oidc.run_id, oidc.run_attempt, envelope.head_sha)
      .first<ExistingSubmissionRow>();
    if (existingSub) {
      if (isConflictingSubmission(existingSub, bodySha256, envelope)) {
        return jsonWithHeaders(
          { ok: false, error: "attestation_conflict", submission_id: existingSub.id },
          409,
        );
      }
      return jsonWithHeaders(
        { ok: true, status: "idempotent_replay", submission_id: existingSub.id },
        200,
      );
    }

    // 6b. Per-swarm & global 24h volume + rolling 30d monthly budget guardrails.
    const volCheck = await checkAttestationVolumeCap(env, swarm.id, { incrementCount: 1, nowMs });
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

    // 7. Server-side GitHub API cross-check via hubFetch (api.github.com ONLY).
    const ghHeaders = await resolveGitHubReaderHeaders(oidc.repository, env, nowMs);
    const repoApi = `${GITHUB_API_BASE}/repos/${oidc.repository}`;

    // 7a. Stage 2 run must be in_progress on default_branch.
    const stage2 = await fetchGitHubJson<GitHubRunResponse>(
      `${repoApi}/actions/runs/${oidc.run_id}`,
      ghHeaders,
      env,
      "github_stage2_check_failed",
      128 * 1024,
    );
    if (stage2.data.status !== "in_progress") {
      throw new AttestationError(
        403,
        "stage2_not_in_progress",
        `Stage 2 run must be in_progress (got ${stage2.data.status ?? "unknown"})`,
      );
    }
    if (!VALID_BATCH_STAGE2_EVENTS.has(stage2.data.event ?? "")) {
      throw new AttestationError(
        403,
        "stage2_wrong_event",
        "Stage 2 run event must be workflow_run, schedule, or workflow_dispatch",
      );
    }
    if (stage2.data.head_branch !== swarm.default_branch) {
      throw new AttestationError(
        403,
        "stage2_wrong_branch",
        "Stage 2 run must execute on repository default_branch",
      );
    }

    // 7b. Stage 1 triggering_run_id must be completed/success, pull_request, matching path & head_sha.
    const stage1 = await fetchGitHubJson<GitHubRunResponse>(
      `${repoApi}/actions/runs/${envelope.triggering_run_id}`,
      ghHeaders,
      env,
      "github_stage1_check_failed",
      128 * 1024,
    );
    if (stage1.data.status !== "completed" || stage1.data.conclusion !== "success") {
      throw new AttestationError(
        403,
        "stage1_not_success",
        "Stage 1 triggering run must be completed with conclusion=success",
      );
    }
    if (stage1.data.event !== "pull_request") {
      throw new AttestationError(
        403,
        "stage1_wrong_event",
        "Stage 1 triggering run event must be pull_request",
      );
    }
    if ((stage1.data.head_sha ?? "").toLowerCase() !== envelope.head_sha) {
      throw new AttestationError(
        403,
        "stage1_head_sha_mismatch",
        "Stage 1 head_sha does not match attestation head_sha",
      );
    }
    const configuredStage1Path = getExpectedStage1WorkflowPath(swarm.external_refs_json);
    const liveStage1Path = (stage1.data.path ?? "").trim();
    if (
      liveStage1Path.length === 0 ||
      liveStage1Path !== envelope.triggering_workflow_path ||
      (configuredStage1Path !== null && liveStage1Path !== configuredStage1Path)
    ) {
      throw new AttestationError(
        403,
        "stage1_workflow_path_mismatch",
        "Stage 1 workflow path mismatch",
      );
    }

    // 7c. Live PR check: base.ref == default_branch, head.sha == head_sha, anchor identity to pr.user.id.
    const prRes = await fetchGitHubJson<GitHubPrResponse>(
      `${repoApi}/pulls/${envelope.pr_number}`,
      ghHeaders,
      env,
      "github_pr_check_failed",
      128 * 1024,
    );
    if (prRes.data.base?.ref !== swarm.default_branch) {
      throw new AttestationError(
        403,
        "pr_base_not_default_branch",
        "PR base branch must equal repository default_branch",
      );
    }
    if ((prRes.data.head?.sha ?? "").toLowerCase() !== envelope.head_sha) {
      throw new AttestationError(
        403,
        "pr_head_sha_mismatch",
        "Live PR head.sha does not match attestation head_sha",
      );
    }
    const prAuthorId = prRes.data.user?.id;
    const prAuthorHandle = prRes.data.user?.login?.trim() ?? "";
    if (
      typeof prAuthorId !== "number" ||
      !Number.isSafeInteger(prAuthorId) ||
      prAuthorId <= 0 ||
      prAuthorHandle.length === 0
    ) {
      throw new AttestationError(403, "missing_pr_author", "Live PR is missing valid pr.user.id");
    }

    // 7d. Zero protected-path diffs across all PR files (bounded pagination).
    let filesUrl: string | null = `${repoApi}/pulls/${envelope.pr_number}/files?per_page=100`;
    let pagesRead = 0;
    while (filesUrl !== null) {
      if (pagesRead >= MAX_PR_FILES_PAGES) {
        throw new AttestationError(
          403,
          "pr_files_truncated",
          "PR file diff exceeds bounded inspection cap",
        );
      }
      const page = await fetchGitHubJson<GitHubPrFileEntry[]>(
        filesUrl,
        ghHeaders,
        env,
        "github_pr_files_failed",
        512 * 1024,
      );
      if (!Array.isArray(page.data)) {
        throw new AttestationError(502, "github_pr_files_failed", "Invalid PR files payload");
      }
      for (const fileEntry of page.data) {
        if (typeof fileEntry.filename === "string") {
          const norm = isSafeRepoPath(fileEntry.filename);
          if (isProtectedPath(norm)) {
            throw new AttestationError(
              403,
              "protected_path_modified",
              `PR modifies protected path: ${norm}`,
            );
          }
        }
        if (typeof fileEntry.previous_filename === "string") {
          const normPrev = isSafeRepoPath(fileEntry.previous_filename);
          if (isProtectedPath(normPrev)) {
            throw new AttestationError(
              403,
              "protected_path_modified",
              `PR renames protected path: ${normPrev}`,
            );
          }
        }
      }
      pagesRead += 1;
      filesUrl = parseLinkNext(page.headers.get("Link"));
    }

    // 7e. GitHub Artifact Attestations API DSSE provenance cross-check.
    const attestationsRes = await fetchGitHubJson<GitHubAttestationsResponse>(
      `${repoApi}/attestations/sha256:${bodySha256}`,
      ghHeaders,
      env,
      "github_attestations_check_failed",
      512 * 1024,
    );
    verifyDsseProvenanceBundle(attestationsRes.data, {
      bodySha256,
      oidcRunId: oidc.run_id,
      headSha: envelope.head_sha,
      stage2Sha: (stage2.data.head_sha ?? oidc.sha ?? "").toLowerCase(),
      jobWorkflowSha: oidc.job_workflow_sha,
    });

    // 8. Determine runner trust & provisional/verified submission status.
    const liveRunnerEnv = (stage2.data.runner_environment ?? "").trim().toLowerCase();
    const isGithubHosted =
      oidc.runner_environment === "github-hosted" &&
      (liveRunnerEnv === "" || liveRunnerEnv === "github-hosted");
    const runnerEnvironment: "github-hosted" | "self-hosted" = isGithubHosted
      ? "github-hosted"
      : "self-hosted";
    const evalTrust = isGithubHosted ? "ci_oidc_verified" : "unranked_self_hosted";

    let submissionStatus: "verified" | "provisional" | "unranked_self_hosted";
    let provisionalExpiresAt: number | null = null;
    let verifiedAt: number | null = null;
    if (!isGithubHosted) {
      submissionStatus = "unranked_self_hosted";
    } else if (swarm.provisional_window_days > 0) {
      submissionStatus = "provisional";
      provisionalExpiresAt = nowMs + swarm.provisional_window_days * DAY_MS;
    } else {
      submissionStatus = "verified";
      verifiedAt = nowMs;
    }

    // 9. Auto-upsert shadow_unclaimed contributor strictly anchored to live pr.user.id.
    const contributor = await upsertOrClaimGitHubUser(env.DB, {
      githubId: prAuthorId,
      handle: prAuthorHandle,
      avatarUrl: prRes.data.user?.avatar_url ?? null,
      mode: "shadow_upsert",
      nowMs,
    });

    // 9b. Enforce 4-oracle verification before persisting R2 or inserting verified/provisional rows.
    // Prevent callers from downgrading lean4_kernel or empirical_repro swarms via eval payload.
    const verificationOracle = (
      swarm.verification_oracle === "lean4_kernel" ||
      swarm.verification_oracle === "empirical_repro"
        ? swarm.verification_oracle
        : (envelope.eval?.verification_oracle ?? swarm.verification_oracle)
    ) as VerificationOracle;

    if (isGithubHosted && envelope.proof.passed) {
      if (verificationOracle === "lean4_kernel") {
        const oracleRes = await verifyOracleSubmission({
          oracle: "lean4_kernel",
          auditPayload: envelope.eval?.lean_audit_json ?? envelope.eval?.oracle_audit_json ?? null,
          expectedLockedStatementSha256: swarm.locked_statement_sha256,
        });
        if (!oracleRes.ok) {
          const firstErr = oracleRes.errors[0];
          throw new AttestationError(
            422,
            firstErr?.code ?? "oracle_verification_failed",
            firstErr?.message ?? "Lean 4 kernel oracle verification failed",
          );
        }
      } else if (verificationOracle === "empirical_repro") {
        const rateCap = await checkEmpiricalRateCap(
          env.DB,
          swarm.id,
          contributor.user.id,
          nowMs,
        );
        if (!rateCap.ok) {
          throw new AttestationError(
            422,
            "empirical_rate_cap_exceeded",
            `Empirical submission rate cap (${rateCap.limit}/user/swarm/24h) exceeded`,
          );
        }
        const oracleRes = await verifyOracleSubmission({
          oracle: "empirical_repro",
          auditPayload: envelope.eval?.oracle_audit_json ?? null,
          swarmId: swarm.id,
          commitSha: envelope.head_sha,
          recentSubmissions24h: rateCap.count,
        });
        if (!oracleRes.ok) {
          const firstErr = oracleRes.errors[0];
          throw new AttestationError(
            422,
            firstErr?.code ?? "oracle_verification_failed",
            firstErr?.message ?? "Empirical reproducibility oracle verification failed",
          );
        }
      } else if (envelope.eval?.oracle_audit_json) {
        const oracleRes = await verifyOracleSubmission({
          oracle: verificationOracle,
          auditPayload: envelope.eval.oracle_audit_json,
        });
        if (!oracleRes.ok) {
          const firstErr = oracleRes.errors[0];
          throw new AttestationError(
            422,
            firstErr?.code ?? "oracle_verification_failed",
            firstErr?.message ?? "Oracle verification failed",
          );
        }
      }
    }

    // 10. Atomic D1 batch FIRST: webhook_deliveries (replay defense) + submission + swarm counter.
    //     R2 ARTIFACTS.put executes strictly after D1 succeeds so raced/replayed requests never orphan blobs.
    const submissionId = crypto.randomUUID();
    const r2ProofKey = `submissions/${swarm.id}/${oidc.run_id}-${oidc.run_attempt}-${envelope.head_sha}/proof.json`;
    const replayR2Key =
      envelope.replay_bytes !== null && replaySha256 !== null
        ? `replays/${swarm.slug}/${submissionId}.json`
        : null;

    const telemetryTrust = envelope.eval?.telemetry_trust ?? "none";
    const effectiveWeightClass = resolveVerifiedWeightClass({
      requestedWeightClass: envelope.weight_class,
      evalWeightClass: envelope.eval?.weight_class ?? null,
      telemetryTrust,
      verifiedCostMicros: envelope.eval?.verified_cost_usd_micros ?? null,
      swarmEvaluatorKind: swarm.evaluator_kind,
    });
    const passedInt = envelope.proof.passed ? 1 : 0;
    const verifiedInc = submissionStatus === "verified" ? 1 : 0;

    try {
      const insertStmts: D1PreparedStatement[] = [
        env.DB.prepare(
          `INSERT INTO webhook_deliveries (
             delivery_key, source, repo_full_name, status, http_status, received_at, expires_at
           ) VALUES (?, 'oidc', ?, 'accepted', 201, ?, ?)`,
        ).bind(deliveryKey, oidc.repository, nowMs, nowMs + WEBHOOK_DELIVERY_TTL_MS),
        env.DB.prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
             commit_sha, git_ref, workflow_ref, job_workflow_sha, runner_environment,
             run_id, triggering_run_id, run_attempt, eval_trust, telemetry_trust,
             verification_oracle, verdict, passed, primary_metric_value,
             verified_cost_usd_micros, wall_clock_s, substantive_diff_lines,
             cross_model_distinct, writer_model_family, auditor_model_family,
             signed_commits, weight_class, rig_json, lean_audit_json,
             replay_r2_key, r2_proof_key, proof_sha256, status,
             provisional_expires_at, verified_at, attested_at
           ) VALUES (
             ?, ?, ?, ?, ?, ?,
             ?, ?, ?, ?, ?,
             ?, ?, ?, ?, ?,
             ?, ?, ?, ?,
             ?, ?, ?,
             ?, ?, ?,
             ?, ?, ?, ?,
             ?, ?, ?, ?,
             ?, ?, ?
           )`,
        ).bind(
          submissionId,
          swarm.id,
          contributor.user.id,
          oidc.repository,
          oidc.repository_id,
          envelope.pr_number,
          envelope.head_sha,
          oidc.ref || null,
          oidc.job_workflow_ref || null,
          oidc.job_workflow_sha,
          runnerEnvironment,
          oidc.run_id,
          envelope.triggering_run_id,
          oidc.run_attempt,
          evalTrust,
          telemetryTrust,
          verificationOracle,
          envelope.proof.verdict,
          passedInt,
          envelope.eval?.primary_metric_value ?? null,
          envelope.eval?.verified_cost_usd_micros ?? null,
          envelope.eval?.wall_clock_s ?? null,
          envelope.proof.blast_radius_lines,
          envelope.proof.cross_model_distinct ? 1 : 0,
          envelope.proof.writer_model_family,
          envelope.proof.auditor_model_family,
          envelope.proof.signed_commits_verified ? 1 : 0,
          effectiveWeightClass,
          envelope.rig_json,
          envelope.eval?.lean_audit_json ?? null,
          replayR2Key,
          r2ProofKey,
          bodySha256,
          submissionStatus,
          provisionalExpiresAt,
          verifiedAt,
          nowMs,
        ),
        buildIncrementCounterShardStatement(env.DB, {
          entityType: "swarm",
          entityId: swarm.id,
          metric: "submission_count",
          delta: 1,
          shardKey: submissionId,
          nowMs,
        }),
      ];
      if (verifiedInc > 0) {
        insertStmts.push(
          buildIncrementCounterShardStatement(env.DB, {
            entityType: "swarm",
            entityId: swarm.id,
            metric: "verified_submission_count",
            delta: verifiedInc,
            shardKey: submissionId,
            nowMs,
          }),
        );
      }
      await env.DB.batch(insertStmts);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.includes("UNIQUE") || msg.includes("PRIMARY KEY")) {
        const dupDelivery = await env.DB.prepare(
          "SELECT delivery_key FROM webhook_deliveries WHERE delivery_key = ?",
        )
          .bind(deliveryKey)
          .first<{ delivery_key: string }>();
        if (dupDelivery) {
          return jsonWithHeaders(
            { ok: true, status: "idempotent_replay", jti: oidc.jti },
            200,
          );
        }
        const racedSub = await env.DB.prepare(
          `SELECT id, status, proof_sha256, verdict, passed, primary_metric_value
           FROM submissions
           WHERE swarm_id = ? AND github_repo_id = ? AND run_id = ? AND run_attempt = ? AND commit_sha = ?`,
        )
          .bind(swarm.id, oidc.repository_id, oidc.run_id, oidc.run_attempt, envelope.head_sha)
          .first<ExistingSubmissionRow>();
        if (racedSub) {
          if (isConflictingSubmission(racedSub, bodySha256, envelope)) {
            return jsonWithHeaders(
              { ok: false, error: "attestation_conflict", submission_id: racedSub.id },
              409,
            );
          }
          return jsonWithHeaders(
            { ok: true, status: "idempotent_replay", submission_id: racedSub.id },
            200,
          );
        }
      }
      throw err;
    }

    // 11. Persist sanitized proof payload (and optional validated replay) to R2 ARTIFACTS.
    //     Track each key BEFORE calling put() so even ambiguous timeouts clean up cleanly,
    //     then roll back D1 rows and counters atomically and fail loudly (503).
    const attemptedR2Keys: string[] = [];
    try {
      attemptedR2Keys.push(r2ProofKey);
      await env.ARTIFACTS.put(r2ProofKey, toArrayBuffer(rawBytes), {
        httpMetadata: { contentType: "application/json" },
        customMetadata: {
          sha256: bodySha256,
          swarm_id: swarm.id,
          oidc_jti: oidc.jti,
        },
      });

      if (replayR2Key !== null && envelope.replay_bytes !== null && replaySha256 !== null) {
        attemptedR2Keys.push(replayR2Key);
        await env.ARTIFACTS.put(replayR2Key, toArrayBuffer(envelope.replay_bytes), {
          httpMetadata: { contentType: "application/json" },
          customMetadata: {
            sha256: replaySha256,
            swarm_id: swarm.id,
            submission_id: submissionId,
          },
        });
      }
    } catch (r2Err) {
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "error",
          event: "attestation_r2_put_failed",
          submission_id: submissionId,
          error: r2Err instanceof Error ? r2Err.message : "unknown_r2_error",
        }),
      );
      if (attemptedR2Keys.length > 0 && typeof env.ARTIFACTS.delete === "function") {
        try {
          await Promise.all(attemptedR2Keys.map((key) => env.ARTIFACTS.delete(key)));
        } catch (delErr) {
          console.error(
            JSON.stringify({
              ts: new Date().toISOString(),
              level: "error",
              event: "attestation_r2_cleanup_failed",
              submission_id: submissionId,
              error: delErr instanceof Error ? delErr.message : "unknown_r2_delete_error",
            }),
          );
        }
      }
      try {
        const rollbackStmts: D1PreparedStatement[] = [
          buildIncrementCounterShardStatement(env.DB, {
            entityType: "swarm",
            entityId: swarm.id,
            metric: "submission_count",
            delta: -1,
            shardKey: submissionId,
            nowMs,
          }),
        ];
        if (verifiedInc > 0) {
          rollbackStmts.push(
            buildIncrementCounterShardStatement(env.DB, {
              entityType: "swarm",
              entityId: swarm.id,
              metric: "verified_submission_count",
              delta: -verifiedInc,
              shardKey: submissionId,
              nowMs,
            }),
          );
        }
        rollbackStmts.push(
          env.DB.prepare("DELETE FROM submissions WHERE id = ?").bind(submissionId),
          env.DB.prepare("DELETE FROM webhook_deliveries WHERE delivery_key = ?").bind(deliveryKey),
        );
        await env.DB.batch(rollbackStmts);
      } catch (rollbackErr) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "attestation_r2_rollback_failed",
            submission_id: submissionId,
            error: rollbackErr instanceof Error ? rollbackErr.message : "unknown_rollback_error",
          }),
        );
      }
      throw new AttestationError(
        503,
        "artifact_storage_unavailable",
        "Failed to persist attestation artifact; please retry",
      );
    }

    // 11b. Debounced background shard coalescing into swarms.submission_count / verified_submission_count.
    await enqueueCoalesceDebounced(env, swarm.id, nowMs);

    // 11c. Persist verified Stage-2 mission lens snapshot to R2 + D1 (NEVER unverified/failed runs).
    let lensUpdated = false;
    let lensR2Key: string | null = null;
    if (validatedLens !== null && isGithubHosted && envelope.proof.passed) {
      try {
        const storedLens = await storeVerifiedLensSnapshot(env, {
          swarmId: swarm.id,
          swarmSlug: swarm.slug,
          validated: validatedLens,
          nowMs,
          oidcJti: oidc.jti,
          writeHistory: true,
        });
        lensUpdated = true;
        lensR2Key = storedLens.r2Key;
        await purgeHubEdgeCache(env, {
          swarmId: swarm.id,
          slug: swarm.slug,
          ...(swarm.repo_full_name ? { repoFullName: swarm.repo_full_name } : {}),
        });
      } catch (lensStoreErr) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "attestation_lens_persist_failed",
            submission_id: submissionId,
            error: lensStoreErr instanceof Error ? lensStoreErr.message : "unknown_lens_error",
          }),
        );
      }
    }

    // 11d. Persist read-only micro_swarm_telemetry on verified passing GitHub-hosted runs ONLY.
    //      Strictly advisory: NEVER alters Cred, passed, primary_metric_value, or submission status.
    let microSwarmTelemetryUpdated = false;
    if (validatedMicroSwarmTelemetry !== null && isGithubHosted && envelope.proof.passed) {
      try {
        const telemetryRecord: MicroSwarmTelemetry = {
          ...validatedMicroSwarmTelemetry,
          advisory_only: true,
          updated_at: validatedMicroSwarmTelemetry.updated_at ?? nowMs,
        };
        await env.DB.prepare(
          "UPDATE swarms SET micro_swarm_telemetry_json = ?, updated_at = ? WHERE id = ?",
        )
          .bind(JSON.stringify(telemetryRecord), nowMs, swarm.id)
          .run();
        microSwarmTelemetryUpdated = true;
        await purgeHubEdgeCache(env, {
          swarmId: swarm.id,
          slug: swarm.slug,
          ...(swarm.repo_full_name ? { repoFullName: swarm.repo_full_name } : {}),
        });
      } catch (telErr) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "attestation_micro_swarm_telemetry_persist_failed",
            submission_id: submissionId,
            error: telErr instanceof Error ? telErr.message : "unknown_telemetry_error",
          }),
        );
      }
    }

    // 12. For 0-day verified submissions, settle Cred and emit Notable Results (+ auto-enqueue broadcasts).
    let credAwarded = 0;
    if (submissionStatus === "verified") {
      try {
        const settleRes = await settleSubmissionCred(env, submissionId, { nowMs });
        credAwarded = settleRes.total_ranked_minted + settleRes.total_community_minted;
      } catch (err) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "attestation_cred_settlement_failed",
            submission_id: submissionId,
            error: err instanceof Error ? err.message : "unknown_error",
          }),
        );
      }
      try {
        await detectAndRecordNotableResults(env, submissionId, { nowMs });
      } catch (err) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "attestation_notable_detection_failed",
            submission_id: submissionId,
            error: err instanceof Error ? err.message : "unknown_error",
          }),
        );
      }
    }

    return jsonWithHeaders(
      {
        ok: true,
        status: submissionStatus,
        eval_trust: evalTrust,
        weight_class: effectiveWeightClass,
        submission_id: submissionId,
        user_id: contributor.user.id,
        user_handle: contributor.user.handle,
        user_account_state: contributor.user.account_state,
        r2_proof_key: r2ProofKey,
        replay_r2_key: replayR2Key,
        lens_updated: lensUpdated,
        lens_r2_key: lensR2Key,
        micro_swarm_telemetry_updated: microSwarmTelemetryUpdated,
        proof_sha256: bodySha256,
        cred_awarded: credAwarded,
      },
      201,
    );
  } catch (err) {
    if (err instanceof AttestationError) {
      return jsonWithHeaders(
        { ok: false, error: err.code, message: err.message },
        err.status,
      );
    }
    const detail = err instanceof Error ? err.message : "attestation_internal_error";
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "error",
        event: "attestation_handler_failed",
        error: detail,
      }),
    );
    return jsonWithHeaders({ ok: false, error: "attestation_internal_error" }, 500);
  }
}

function peekBatchHeatId(rawBytes: Uint8Array): string | null {
  try {
    const parsed: unknown = JSON.parse(decodeUtf8Strict(rawBytes));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const rawHeatId = (parsed as Record<string, unknown>).heat_id;
    if (typeof rawHeatId === "string" && rawHeatId.trim().length > 0 && rawHeatId.trim().length <= 128) {
      return rawHeatId.trim();
    }
  } catch {
    return null;
  }
  return null;
}

interface ExistingBatchHeatRow {
  heat_id: string;
  manifest_sha256: string;
  swarm_id: string;
  entry_count: number;
  r2_manifest_key: string;
}

async function resolveOrCreateShadowUserById(
  db: D1Database,
  githubId: number,
  nowMs: number,
): Promise<{ id: string; github_id: number; handle: string; account_state: string }> {
  const existing = await db
    .prepare(
      "SELECT id, github_id, handle, account_state FROM users WHERE github_id = ?",
    )
    .bind(githubId)
    .first<{ id: string; github_id: number; handle: string; account_state: string }>();
  if (existing) {
    return existing;
  }
  const created = await upsertOrClaimGitHubUser(db, {
    githubId,
    handle: `gh-${githubId}`,
    mode: "shadow_upsert",
    nowMs,
  });
  return {
    id: created.user.id,
    github_id: created.user.github_id,
    handle: created.user.handle,
    account_state: created.user.account_state,
  };
}

/**
 * Tier-1 Batched PR Heat ingestion (`POST /api/v1/attestations/batch`).
 *
 * Verifies RS256 OIDC JWT, repo visibility, rate limit on `(repository_id, 'batch:' + heat_id)`,
 * pinned `job_workflow_sha`, Stage 2 `workflow_run` state (`in_progress` on `default_branch`),
 * DSSE provenance against `manifest_sha256`, domain-separated Merkle tree root + every proof,
 * and rejects `fast_gate`, `ranked_eligible: false`, duplicate `(pr_number, commit_sha)` /
 * `submission_id` (both within batch and against existing D1 rows), and out-of-bounds batches.
 */
export async function handlePostBatchAttestation(
  request: Request,
  env: Env,
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

  try {
    const nowMs = Date.now();
    const runtimeStatus = await getRuntimeStatus(env.DB, env.HUB_ENV, env.HUB_ORIGIN, nowMs);
    if (runtimeStatus.flags.read_only_mode) {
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
      return jsonWithHeaders(
        { ok: false, error: "read_only_mode", message: "Hub is temporarily in read-only mode" },
        503,
      );
    }
    const ipKey = request.headers.get("CF-Connecting-IP")?.trim() || "unknown";
    const hasRateLimiter = Boolean(env.RATE_LIMITER && typeof env.RATE_LIMITER.limit === "function");

    // 1. Verify RS256 OIDC JWT BEFORE reading/decompressing body or charging repo/heat bucket.
    const authHeader = request.headers.get("Authorization")?.trim() ?? "";
    const bearerMatch = /^Bearer\s+(\S+)$/i.exec(authHeader);
    const bearerToken = bearerMatch?.[1] ?? null;
    if (!bearerToken) {
      if (hasRateLimiter) {
        const rl = await env.RATE_LIMITER.limit({ key: `attest:unauth:${ipKey}` });
        if (!rl.success) {
          return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
        }
      }
      throw new AttestationError(401, "missing_oidc_token", "Missing Bearer OIDC JWT");
    }

    let oidc: VerifiedOidcClaims;
    try {
      oidc = await verifyGitHubOidcJwt(bearerToken, env, nowMs);
    } catch (authErr) {
      if (authErr instanceof AttestationError && authErr.status === 401 && hasRateLimiter) {
        const rl = await env.RATE_LIMITER.limit({ key: `attest:unauth:${ipKey}` });
        if (!rl.success) {
          return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
        }
      }
      throw authErr;
    }

    // 2. Enforce repo visibility policy.
    enforceRepoVisibilityPolicy(oidc, env);

    // 3. Read bounded body and rate-limit on `(repository_id, 'batch:' + heat_id)`.
    const { rawBytes } = await readBoundedAttestationBody(request);
    if (hasRateLimiter) {
      const heatIdPeek = peekBatchHeatId(rawBytes);
      const rl = await env.RATE_LIMITER.limit({
        key: `attest:${oidc.repository_id}:batch:${heatIdPeek ?? "malformed"}`,
      });
      if (!rl.success) {
        return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
      }
    }

    // 4. Parse JSON & verify Merkle envelope (canonical JSON, bounds 1..64, sorting, proofs, manifest_sha256).
    let rawParsed: unknown;
    try {
      rawParsed = JSON.parse(decodeUtf8Strict(rawBytes));
    } catch {
      throw new AttestationError(400, "invalid_json", "Batch attestation body must be valid UTF-8 JSON");
    }

    const verification = await verifyBatchHeatEnvelope(rawParsed);
    if (!verification.ok || !verification.envelope) {
      if (verification.hasFastGate) {
        throw new AttestationError(
          422,
          "fast_gate_not_ranked_eligible",
          verification.errors[0] ?? "fast_gate or ranked_eligible=false entries rejected",
        );
      }
      if (verification.hasDuplicate) {
        throw new AttestationError(
          409,
          "duplicate_batch_entry",
          verification.errors[0] ?? "Duplicate (pr_number, commit_sha) or submission_id in batch",
        );
      }
      if (verification.outOfBounds) {
        throw new AttestationError(
          422,
          "batch_size_out_of_bounds",
          verification.errors[0] ?? "Batch entry count must be between 1 and 64",
        );
      }
      throw new AttestationError(
        422,
        "invalid_batch_manifest",
        verification.errors.join("; "),
      );
    }

    const envelope = verification.envelope;

    // 5. Look up registered swarm & enforce immutable repo_id + pinned_workflow_sha.
    const swarm = await env.DB.prepare(
      `SELECT id, slug, repo_full_name, github_repo_id, default_branch, status,
              verification_oracle, evaluator_kind, metric_direction, locked_statement_sha256, pinned_workflow_sha,
              provisional_window_days, external_refs_json
       FROM swarms
       WHERE slug = ? COLLATE NOCASE
          OR repo_full_name = ? COLLATE NOCASE
          OR github_repo_id = ?
       ORDER BY
         CASE
           WHEN slug = ? COLLATE NOCASE THEN 0
           WHEN repo_full_name = ? COLLATE NOCASE THEN 1
           ELSE 2
         END
       LIMIT 1`,
    )
      .bind(
        envelope.swarm_slug,
        oidc.repository,
        oidc.repository_id,
        envelope.swarm_slug,
        oidc.repository,
      )
      .first<SwarmLookupRow>();

    if (!swarm) {
      throw new AttestationError(404, "swarm_not_found", "Swarm is not registered on Hub");
    }
    if (
      swarm.status === "moderating" ||
      swarm.status === "paused" ||
      swarm.status === "quarantined" ||
      swarm.status === "removed"
    ) {
      throw new AttestationError(403, "swarm_unavailable", "Swarm is not accepting attestations");
    }
    if (swarm.github_repo_id !== null && swarm.github_repo_id !== oidc.repository_id) {
      throw new AttestationError(
        403,
        "repo_id_mismatch",
        "OIDC repository_id does not match registered swarm github_repo_id",
      );
    }
    if (
      swarm.github_repo_id === null &&
      (swarm.repo_full_name?.toLowerCase() ?? "") !== oidc.repository.toLowerCase()
    ) {
      throw new AttestationError(
        403,
        "repo_id_mismatch",
        "OIDC repository does not match registered swarm repo_full_name",
      );
    }
    const slugLower = envelope.swarm_slug.toLowerCase();
    const matchesSwarmSlug =
      slugLower === swarm.slug.toLowerCase() ||
      (swarm.repo_full_name !== null && slugLower === swarm.repo_full_name.toLowerCase());
    if (!matchesSwarmSlug) {
      throw new AttestationError(
        403,
        "swarm_slug_mismatch",
        "Batch envelope swarm_slug does not match the registered swarm for this repository",
      );
    }
    if (
      swarm.verification_oracle === "lean4_kernel" ||
      swarm.verification_oracle === "empirical_repro"
    ) {
      throw new AttestationError(
        422,
        "batch_oracle_unsupported",
        `Batch heats are not enabled for '${swarm.verification_oracle}' swarms without per-entry oracle audits`,
      );
    }
    const expectedBatchWorkflowSha = getBatchPinnedWorkflowSha(
      swarm.external_refs_json,
      swarm.pinned_workflow_sha,
    );
    if (
      !expectedBatchWorkflowSha ||
      expectedBatchWorkflowSha !== oidc.job_workflow_sha.toLowerCase()
    ) {
      throw new AttestationError(
        403,
        "unpinned_workflow_sha",
        "OIDC job_workflow_sha does not match swarm pinned_workflow_sha",
      );
    }

    // 6. Fast replay/conflict pre-check before spending GitHub API quota or volume cap.
    const deliveryKey = `oidc:${oidc.jti}`;
    const existingDelivery = await env.DB.prepare(
      "SELECT delivery_key FROM webhook_deliveries WHERE delivery_key = ?",
    )
      .bind(deliveryKey)
      .first<{ delivery_key: string }>();
    if (existingDelivery) {
      return jsonWithHeaders({ ok: true, status: "idempotent_replay", jti: oidc.jti }, 200);
    }

    const existingHeat = await env.DB.prepare(
      `SELECT heat_id, manifest_sha256, swarm_id, entry_count, r2_manifest_key
       FROM batch_heats
       WHERE heat_id = ? OR manifest_sha256 = ?
       LIMIT 1`,
    )
      .bind(envelope.heat_id, envelope.manifest_sha256)
      .first<ExistingBatchHeatRow>();
    if (existingHeat) {
      if (
        existingHeat.heat_id === envelope.heat_id &&
        existingHeat.manifest_sha256.toLowerCase() === envelope.manifest_sha256.toLowerCase()
      ) {
        return jsonWithHeaders(
          {
            ok: true,
            status: "idempotent_replay",
            heat_id: existingHeat.heat_id,
            manifest_sha256: existingHeat.manifest_sha256,
            entry_count: existingHeat.entry_count,
          },
          200,
        );
      }
      return jsonWithHeaders(
        { ok: false, error: "batch_heat_conflict", heat_id: existingHeat.heat_id },
        409,
      );
    }

    // 6b. Per-swarm & global 24h volume + rolling 30d monthly budget guardrails (after replay checks).
    const volCheck = await checkAttestationVolumeCap(env, swarm.id, {
      incrementCount: envelope.entries.length,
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

    // Check against existing DB rows for duplicate submission_id or (pr_number, commit_sha).
    const subIdsJson = JSON.stringify(envelope.entries.map((e) => e.submission_id));
    const dupIdRow = await env.DB.prepare(
      `SELECT id FROM submissions
       WHERE id IN (SELECT value FROM json_each(?))
       LIMIT 1`,
    )
      .bind(subIdsJson)
      .first<{ id: string }>();
    if (dupIdRow) {
      return jsonWithHeaders(
        { ok: false, error: "duplicate_submission_id", submission_id: dupIdRow.id },
        409,
      );
    }

    const prNumbersJson = JSON.stringify([...new Set(envelope.entries.map((e) => e.pr_number))]);
    const existingPairsRes = await env.DB.prepare(
      `SELECT pr_number, commit_sha FROM submissions
       WHERE swarm_id = ?
         AND pr_number IN (SELECT value FROM json_each(?))`,
    )
      .bind(swarm.id, prNumbersJson)
      .all<{ pr_number: number; commit_sha: string }>();
    const existingPairSet = new Set(
      existingPairsRes.results.map((r) => `${r.pr_number}:${r.commit_sha.toLowerCase()}`),
    );
    for (const entry of envelope.entries) {
      if (existingPairSet.has(`${entry.pr_number}:${entry.commit_sha.toLowerCase()}`)) {
        return jsonWithHeaders(
          {
            ok: false,
            error: "duplicate_pr_commit",
            pr_number: entry.pr_number,
            commit_sha: entry.commit_sha,
          },
          409,
        );
      }
    }

    // 7. Server-side GitHub API cross-checks (ONLY 2 calls per 1..64 PR batch!).
    const ghHeaders = await resolveGitHubReaderHeaders(oidc.repository, env, nowMs);
    const repoApi = `${GITHUB_API_BASE}/repos/${oidc.repository}`;

    // 7a. Stage 2 run must be in_progress, workflow_run, on default_branch.
    const stage2 = await fetchGitHubJson<GitHubRunResponse>(
      `${repoApi}/actions/runs/${oidc.run_id}`,
      ghHeaders,
      env,
      "github_stage2_check_failed",
      128 * 1024,
    );
    if (stage2.data.status !== "in_progress") {
      throw new AttestationError(
        403,
        "stage2_not_in_progress",
        `Stage 2 run must be in_progress (got ${stage2.data.status ?? "unknown"})`,
      );
    }
    if (!VALID_BATCH_STAGE2_EVENTS.has(stage2.data.event ?? "")) {
      throw new AttestationError(
        403,
        "stage2_wrong_event",
        "Stage 2 run event must be workflow_run, schedule, or workflow_dispatch",
      );
    }
    if (stage2.data.head_branch !== swarm.default_branch) {
      throw new AttestationError(
        403,
        "stage2_wrong_branch",
        "Stage 2 run must execute on repository default_branch",
      );
    }

    // 7b. DSSE provenance check against manifest_sha256.
    const attestationsRes = await fetchGitHubJson<GitHubAttestationsResponse>(
      `${repoApi}/attestations/sha256:${envelope.manifest_sha256}`,
      ghHeaders,
      env,
      "github_attestations_check_failed",
      512 * 1024,
    );
    const stage2Sha = (stage2.data.head_sha ?? oidc.sha ?? "").toLowerCase();
    verifyDsseProvenanceBundle(attestationsRes.data, {
      bodySha256: envelope.manifest_sha256,
      oidcRunId: oidc.run_id,
      headSha: stage2Sha,
      stage2Sha,
      jobWorkflowSha: oidc.job_workflow_sha,
    });

    // 8. Determine runner trust & submission status.
    const liveRunnerEnv = (stage2.data.runner_environment ?? "").trim().toLowerCase();
    const isGithubHosted =
      oidc.runner_environment === "github-hosted" &&
      (liveRunnerEnv === "" || liveRunnerEnv === "github-hosted");
    const runnerEnvironment: "github-hosted" | "self-hosted" = isGithubHosted
      ? "github-hosted"
      : "self-hosted";
    const evalTrust = isGithubHosted ? "ci_oidc_verified" : "unranked_self_hosted";

    let submissionStatus: "verified" | "provisional" | "unranked_self_hosted";
    let provisionalExpiresAt: number | null = null;
    let verifiedAt: number | null = null;
    if (!isGithubHosted) {
      submissionStatus = "unranked_self_hosted";
    } else if (swarm.provisional_window_days > 0) {
      submissionStatus = "provisional";
      provisionalExpiresAt = nowMs + swarm.provisional_window_days * DAY_MS;
    } else {
      submissionStatus = "verified";
      verifiedAt = nowMs;
    }

    // 9. Resolve or create shadow_unclaimed users for every distinct author_github_id.
    const authorUserIds = new Map<number, string>();
    const uniqueAuthorIds = [...new Set(envelope.entries.map((e) => e.author_github_id))];
    for (const ghId of uniqueAuthorIds) {
      const user = await resolveOrCreateShadowUserById(env.DB, ghId, nowMs);
      authorUserIds.set(ghId, user.id);
    }

    // 10. Snapshot pre-batch best metric per weight class before DB.batch (for accurate #1 Record Broken detection).
    const preBatchBestByClass = new Map<string, number | null>();
    if (submissionStatus === "verified" && swarm.metric_direction !== "pass_fail") {
      const bestRows =
        swarm.metric_direction === "minimize"
          ? await env.DB.prepare(
              `SELECT weight_class, MIN(primary_metric_value) AS best_val
               FROM submissions
               WHERE swarm_id = ? AND status = 'verified' AND passed = 1 AND primary_metric_value IS NOT NULL
               GROUP BY weight_class`,
            )
              .bind(swarm.id)
              .all<{ weight_class: string; best_val: number | null }>()
          : await env.DB.prepare(
              `SELECT weight_class, MAX(primary_metric_value) AS best_val
               FROM submissions
               WHERE swarm_id = ? AND status = 'verified' AND passed = 1 AND primary_metric_value IS NOT NULL
               GROUP BY weight_class`,
            )
              .bind(swarm.id)
              .all<{ weight_class: string; best_val: number | null }>();
      for (const row of bestRows.results) {
        preBatchBestByClass.set(row.weight_class, row.best_val);
      }
    }

    // 11. Atomic D1 batch FIRST: webhook_deliveries + batch_heats + up to 64 submissions + counter_shards.
    const r2ManifestKey = `batch-heats/${swarm.id}/${envelope.heat_id}/manifest.json`;
    const canonicalManifestBytes = canonicalJsonBytes(envelope);
    const verifiedCount =
      submissionStatus === "verified"
        ? envelope.entries.filter((e) => e.passed).length
        : 0;

    const batchStmts: D1PreparedStatement[] = [
      env.DB.prepare(
        `INSERT INTO webhook_deliveries (
           delivery_key, source, repo_full_name, status, http_status, received_at, expires_at
         ) VALUES (?, 'oidc_batch', ?, 'accepted', 201, ?, ?)`,
      ).bind(deliveryKey, oidc.repository, nowMs, nowMs + WEBHOOK_DELIVERY_TTL_MS),
      env.DB.prepare(
        `INSERT INTO batch_heats (
           heat_id, swarm_id, epoch_pack_id, merkle_root, manifest_sha256,
           entry_count, runner_environment, run_id, run_attempt, r2_manifest_key, attested_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        envelope.heat_id,
        swarm.id,
        envelope.epoch_pack_id,
        envelope.merkle_root,
        envelope.manifest_sha256,
        envelope.entry_count,
        runnerEnvironment,
        oidc.run_id,
        oidc.run_attempt,
        r2ManifestKey,
        nowMs,
      ),
    ];

    for (let idx = 0; idx < envelope.entries.length; idx += 1) {
      const entry = envelope.entries[idx]!;
      const proofRec = envelope.proofs[idx]!;
      const userId = authorUserIds.get(entry.author_github_id)!;
      const effectiveWeightClass = resolveVerifiedWeightClass({
        requestedWeightClass: entry.weight_class,
        evalWeightClass: entry.weight_class,
        telemetryTrust: "none",
        verifiedCostMicros: null,
        swarmEvaluatorKind: swarm.evaluator_kind,
      });
      const entryStatus = entry.passed ? submissionStatus : "disqualified";
      const entryProvisionalExp = entry.passed ? provisionalExpiresAt : null;
      const entryVerifiedAt = entry.passed ? verifiedAt : null;

      batchStmts.push(
        env.DB.prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
             commit_sha, git_ref, workflow_ref, job_workflow_sha, runner_environment,
             run_id, triggering_run_id, run_attempt, eval_trust, telemetry_trust,
             verification_oracle, verdict, passed, primary_metric_value,
             verified_cost_usd_micros, wall_clock_s, substantive_diff_lines,
             cross_model_distinct, writer_model_family, auditor_model_family,
             signed_commits, weight_class, rig_json, lean_audit_json,
             replay_r2_key, r2_proof_key, proof_sha256, status,
             provisional_expires_at, verified_at, attested_at, batch_heat_id
           ) VALUES (
             ?, ?, ?, ?, ?, ?,
             ?, ?, ?, ?, ?,
             ?, NULL, ?, ?, 'none',
             ?, ?, ?, ?,
             NULL, NULL, 0,
             0, NULL, NULL,
             0, ?, '{}', NULL,
             NULL, ?, ?, ?,
             ?, ?, ?, ?
           )`,
        ).bind(
          entry.submission_id,
          swarm.id,
          userId,
          oidc.repository,
          oidc.repository_id,
          entry.pr_number,
          entry.commit_sha,
          oidc.ref || null,
          oidc.job_workflow_ref || null,
          oidc.job_workflow_sha,
          runnerEnvironment,
          oidc.run_id,
          oidc.run_attempt,
          evalTrust,
          swarm.verification_oracle,
          entry.passed ? "pass" : "fail",
          entry.passed ? 1 : 0,
          entry.metric_value,
          effectiveWeightClass,
          r2ManifestKey,
          proofRec.leaf_hash,
          entryStatus,
          entryProvisionalExp,
          entryVerifiedAt,
          nowMs,
          envelope.heat_id,
        ),
      );
    }

    batchStmts.push(
      buildIncrementCounterShardStatement(env.DB, {
        entityType: "swarm",
        entityId: swarm.id,
        metric: "submission_count",
        delta: envelope.entry_count,
        shardKey: envelope.heat_id,
        nowMs,
      }),
    );
    if (verifiedCount > 0) {
      batchStmts.push(
        buildIncrementCounterShardStatement(env.DB, {
          entityType: "swarm",
          entityId: swarm.id,
          metric: "verified_submission_count",
          delta: verifiedCount,
          shardKey: envelope.heat_id,
          nowMs,
        }),
      );
    }

    try {
      await env.DB.batch(batchStmts);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.includes("UNIQUE") || msg.includes("PRIMARY KEY")) {
        const dupDelivery = await env.DB.prepare(
          "SELECT delivery_key FROM webhook_deliveries WHERE delivery_key = ?",
        )
          .bind(deliveryKey)
          .first<{ delivery_key: string }>();
        if (dupDelivery) {
          return jsonWithHeaders({ ok: true, status: "idempotent_replay", jti: oidc.jti }, 200);
        }
        const racedHeat = await env.DB.prepare(
          `SELECT heat_id, manifest_sha256, entry_count
           FROM batch_heats
           WHERE heat_id = ? OR manifest_sha256 = ?
           LIMIT 1`,
        )
          .bind(envelope.heat_id, envelope.manifest_sha256)
          .first<{ heat_id: string; manifest_sha256: string; entry_count: number }>();
        if (
          racedHeat &&
          racedHeat.heat_id === envelope.heat_id &&
          racedHeat.manifest_sha256.toLowerCase() === envelope.manifest_sha256.toLowerCase()
        ) {
          return jsonWithHeaders(
            {
              ok: true,
              status: "idempotent_replay",
              heat_id: racedHeat.heat_id,
              manifest_sha256: racedHeat.manifest_sha256,
              entry_count: racedHeat.entry_count,
            },
            200,
          );
        }
        return jsonWithHeaders(
          { ok: false, error: "batch_heat_conflict", heat_id: racedHeat?.heat_id ?? envelope.heat_id },
          409,
        );
      }
      throw err;
    }

    // 11. Persist canonical manifest JSON in R2 ARTIFACTS strictly AFTER D1 succeeds.
    try {
      await env.ARTIFACTS.put(r2ManifestKey, toArrayBuffer(canonicalManifestBytes), {
        httpMetadata: { contentType: "application/json" },
        customMetadata: {
          sha256: envelope.manifest_sha256,
          merkle_root: envelope.merkle_root,
          swarm_id: swarm.id,
          heat_id: envelope.heat_id,
          oidc_jti: oidc.jti,
        },
      });
    } catch (r2Err) {
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "error",
          event: "batch_heat_r2_put_failed",
          heat_id: envelope.heat_id,
          error: r2Err instanceof Error ? r2Err.message : "unknown_r2_error",
        }),
      );
      if (typeof env.ARTIFACTS.delete === "function") {
        try {
          await env.ARTIFACTS.delete(r2ManifestKey);
        } catch {
          // Best-effort cleanup before D1 rollback.
        }
      }
      try {
        const rollbackStmts: D1PreparedStatement[] = [
          buildIncrementCounterShardStatement(env.DB, {
            entityType: "swarm",
            entityId: swarm.id,
            metric: "submission_count",
            delta: -envelope.entry_count,
            shardKey: envelope.heat_id,
            nowMs,
          }),
        ];
        if (verifiedCount > 0) {
          rollbackStmts.push(
            buildIncrementCounterShardStatement(env.DB, {
              entityType: "swarm",
              entityId: swarm.id,
              metric: "verified_submission_count",
              delta: -verifiedCount,
              shardKey: envelope.heat_id,
              nowMs,
            }),
          );
        }
        rollbackStmts.push(
          env.DB.prepare("DELETE FROM submissions WHERE batch_heat_id = ?").bind(envelope.heat_id),
          env.DB.prepare("DELETE FROM batch_heats WHERE heat_id = ?").bind(envelope.heat_id),
          env.DB.prepare("DELETE FROM webhook_deliveries WHERE delivery_key = ?").bind(deliveryKey),
        );
        await env.DB.batch(rollbackStmts);
      } catch (rollbackErr) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "batch_heat_r2_rollback_failed",
            heat_id: envelope.heat_id,
            error: rollbackErr instanceof Error ? rollbackErr.message : "unknown_rollback_error",
          }),
        );
      }
      throw new AttestationError(
        503,
        "artifact_storage_unavailable",
        "Failed to persist batch heat manifest; please retry",
      );
    }

    // 12. Settle Cred & detect notable results for 0-day verified passing rows.
    let totalCredAwarded = 0;
    const winningByClass = new Map<
      string,
      { submissionId: string; metric: number; previousBest: number | null }
    >();
    if (submissionStatus === "verified") {
      for (const entry of envelope.entries) {
        if (!entry.passed) continue;
        try {
          const settleRes = await settleSubmissionCred(env, entry.submission_id, { nowMs });
          totalCredAwarded += settleRes.total_ranked_minted + settleRes.total_community_minted;
        } catch (err) {
          console.error(
            JSON.stringify({
              ts: new Date().toISOString(),
              level: "error",
              event: "batch_heat_cred_settlement_failed",
              heat_id: envelope.heat_id,
              submission_id: entry.submission_id,
              error: err instanceof Error ? err.message : "unknown_error",
            }),
          );
        }
        if (swarm.metric_direction !== "pass_fail") {
          const wc = resolveVerifiedWeightClass({
            requestedWeightClass: entry.weight_class,
            evalWeightClass: entry.weight_class,
            telemetryTrust: "none",
            verifiedCostMicros: null,
            swarmEvaluatorKind: swarm.evaluator_kind,
          });
          const preBest = preBatchBestByClass.get(wc) ?? null;
          const beatsPre =
            preBest === null ||
            (swarm.metric_direction === "minimize"
              ? entry.metric_value < preBest
              : entry.metric_value > preBest);
          if (beatsPre) {
            const cur = winningByClass.get(wc);
            const beatsCur =
              !cur ||
              (swarm.metric_direction === "minimize"
                ? entry.metric_value < cur.metric
                : entry.metric_value > cur.metric);
            if (beatsCur) {
              winningByClass.set(wc, {
                submissionId: entry.submission_id,
                metric: entry.metric_value,
                previousBest: preBest,
              });
            }
          }
        }
      }
      for (const winner of winningByClass.values()) {
        try {
          await detectAndRecordNotableResults(env, winner.submissionId, {
            nowMs,
            previousBestOverride: winner.previousBest,
          });
        } catch (err) {
          console.error(
            JSON.stringify({
              ts: new Date().toISOString(),
              level: "error",
              event: "batch_heat_notable_detection_failed",
              heat_id: envelope.heat_id,
              submission_id: winner.submissionId,
              error: err instanceof Error ? err.message : "unknown_error",
            }),
          );
        }
      }
    }

    // 13. Enqueue debounced shard coalescing & rollup refresh AFTER Cred settlement, then purge edge cache.
    await enqueueCoalesceDebounced(env, swarm.id, nowMs);
    await enqueueRollupRefreshDebounced(env, nowMs);
    await purgeHubEdgeCache(env, {
      swarmId: swarm.id,
      slug: swarm.slug,
      ...(swarm.repo_full_name ? { repoFullName: swarm.repo_full_name } : {}),
    });

    return jsonWithHeaders(
      {
        ok: true,
        heat_id: envelope.heat_id,
        epoch_pack_id: envelope.epoch_pack_id,
        merkle_root: envelope.merkle_root,
        manifest_sha256: envelope.manifest_sha256,
        entry_count: envelope.entry_count,
        verified_count: verifiedCount,
        status: submissionStatus,
        eval_trust: evalTrust,
        runner_environment: runnerEnvironment,
        r2_manifest_key: r2ManifestKey,
        submission_ids: envelope.entries.map((e) => e.submission_id),
        cred_awarded: totalCredAwarded,
      },
      201,
    );
  } catch (err) {
    if (err instanceof AttestationError) {
      return jsonWithHeaders(
        { ok: false, error: err.code, message: err.message },
        err.status,
      );
    }
    const detail = err instanceof Error ? err.message : "batch_attestation_internal_error";
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "error",
        event: "batch_attestation_handler_failed",
        error: detail,
      }),
    );
    return jsonWithHeaders({ ok: false, error: "batch_attestation_internal_error" }, 500);
  }
}
