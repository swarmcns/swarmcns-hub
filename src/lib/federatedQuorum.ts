// SPDX-License-Identifier: Apache-2.0
/**
 * Tier-2 Federated 2-of-3 Quorum verification, operator management, and atomic promotion.
 *
 * Implements `CnsFederatedQuorum` invariants:
 *   - Shared submission digest:
 *       SHA-256(canonicalJson({author_github_id, commit_sha, eval_sha256, pr_number, swarm_slug, weight_class}))
 *   - Exact signing input:
 *       UTF-8("cns-hub-federated-vote:v1:" + canonicalJson(votePayload))
 *   - Distinct active operators only (`PRIMARY KEY (submission_digest, operator_id)`).
 *   - Web Crypto signature verification supporting `Ed25519`, `ES256`, and `RS256` JWKs.
 *   - Metric agreement tolerance: abs(a - b) <= max(1e-9, 1e-6 * max(|a|, |b|)).
 *   - Promote to ranked `submissions` (`eval_trust='federated_attested'`,
 *     `runner_environment='federated'`) ONLY at 2-of-3 agreeing `pass` votes.
 *   - 2-of-3 `fail` -> `rejected`; 3-way disagreement -> `quorum_conflict`.
 *   - Monotonic terminal states (`quorum_promoted`, `rejected`, `quorum_conflict`).
 */

import type { Env } from "../types";
import { getRuntimeStatus } from "../db/client";
import type { AdminPrincipal } from "./adminAuth";
import { validateAuditReason } from "./adminControl";
import { jsonWithHeaders, upsertOrClaimGitHubUser } from "./auth";
import { canonicalJsonBytes, canonicalJsonString, normalizeFiniteMetric } from "./batchHeat";
import { purgeHubEdgeCache } from "./edgeCache";
import {
  buildIncrementCounterShardStatement,
  enqueueCoalesceDebounced,
} from "./counters";
import { settleSubmissionCred } from "./cred";
import {
  base64UrlDecode,
  bytesToHex,
  constantTimeEqual,
  encodeUtf8,
  sha256Bytes,
  sha256Hex,
  toArrayBuffer,
} from "./crypto";
import { detectAndRecordNotableResults } from "./notable";
import { enqueueRollupRefreshDebounced } from "./rollups";
import {
  checkAttestationVolumeCap,
  getActiveBudgetCeilingBlock,
} from "./spendGuard";

export const FEDERATED_VOTE_SCHEMA_VERSION = 1;
export const FEDERATED_SIGNING_PREFIX = "cns-hub-federated-vote:v1:";
export const QUORUM_THRESHOLD = 2;
export const QUORUM_TOTAL_SLOTS = 3;

const DAY_MS = 24 * 60 * 60 * 1000;
const HEX40_RE = /^[0-9a-f]{40}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const OPERATOR_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/;
const POOL_KIND_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$/;
const SWARM_SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)?$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const MAX_FEDERATED_BODY_BYTES = 64 * 1024;

export type FederatedKeyAlg = "Ed25519" | "ES256" | "RS256";
export type FederatedOperatorStatus = "active" | "suspended" | "revoked";
export type FederatedVerdict = "pass" | "fail";
export type FederatedQuorumState =
  | "pending"
  | "quorum_promoted"
  | "quorum_conflict"
  | "rejected";

const VALID_KEY_ALGS: ReadonlySet<string> = new Set(["Ed25519", "ES256", "RS256"]);
const VALID_FEDERATED_WEIGHT_CLASSES: ReadonlySet<string> = new Set([
  "open",
  "bot_bracket",
]);
const PRIVATE_JWK_FIELDS = new Set(["d", "p", "q", "dp", "dq", "qi", "oth", "k"]);

export interface FederatedSubmissionDigestInput {
  author_github_id: number;
  commit_sha: string;
  eval_sha256: string;
  pr_number: number;
  swarm_slug: string;
  weight_class: string;
}

export interface FederatedVotePayload {
  attestation_sha256: string;
  author_github_id: number;
  commit_sha: string;
  eval_sha256: string;
  eval_trust: string;
  metric_value: number | null;
  operator_id: string;
  pr_number: number;
  schema_version: 1;
  submission_digest: string;
  swarm_slug: string;
  verdict: FederatedVerdict;
  weight_class: string;
}

export interface FederatedOperatorRow {
  operator_id: string;
  display_name: string;
  public_key_jwk_json: string;
  key_alg: FederatedKeyAlg;
  key_fingerprint_sha256: string;
  runner_pool_kind: string;
  status: FederatedOperatorStatus;
  created_by: string | null;
  created_at: number;
  revoked_at: number | null;
  updated_at: number;
}

export interface FederatedVoteRow {
  submission_digest: string;
  operator_id: string;
  swarm_id: string;
  pr_number: number;
  commit_sha: string;
  author_github_id: number;
  verdict: FederatedVerdict;
  metric_value: number | null;
  attestation_sha256: string;
  signature_b64url: string;
  quorum_state: FederatedQuorumState;
  promoted_submission_id: string | null;
  created_at: number;
  updated_at: number;
}

interface SwarmLookupRow {
  id: string;
  slug: string;
  repo_full_name: string | null;
  github_repo_id: number | null;
  default_branch: string;
  status: string;
  verification_oracle: string;
  evaluator_kind: string;
  provisional_window_days: number;
}

export interface QuorumVoteSummary {
  operator_id: string;
  verdict: FederatedVerdict;
  metric_value: number | null;
}

export interface QuorumEvaluation {
  state: FederatedQuorumState;
  promotedMetricValue: number | null;
  passCount: number;
  failCount: number;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Compute exact shared `submission_digest`:
 * SHA-256(canonicalJson({author_github_id, commit_sha, eval_sha256, pr_number, swarm_slug, weight_class}))
 */
export async function computeSubmissionDigest(
  input: FederatedSubmissionDigestInput,
): Promise<string> {
  const canonical = canonicalJsonBytes({
    author_github_id: input.author_github_id,
    commit_sha: input.commit_sha,
    eval_sha256: input.eval_sha256,
    pr_number: input.pr_number,
    swarm_slug: input.swarm_slug,
    weight_class: input.weight_class,
  });
  return bytesToHex(await sha256Bytes(canonical));
}

/**
 * Build exact federated vote signing input bytes:
 * UTF-8("cns-hub-federated-vote:v1:" + canonicalJson(votePayload))
 */
export function buildFederatedSigningInput(votePayload: FederatedVotePayload): Uint8Array {
  const canonicalPayload = canonicalJsonString({
    attestation_sha256: votePayload.attestation_sha256,
    author_github_id: votePayload.author_github_id,
    commit_sha: votePayload.commit_sha,
    eval_sha256: votePayload.eval_sha256,
    eval_trust: votePayload.eval_trust,
    metric_value: votePayload.metric_value,
    operator_id: votePayload.operator_id,
    pr_number: votePayload.pr_number,
    schema_version: votePayload.schema_version,
    submission_digest: votePayload.submission_digest,
    swarm_slug: votePayload.swarm_slug,
    verdict: votePayload.verdict,
    weight_class: votePayload.weight_class,
  });
  return encodeUtf8(FEDERATED_SIGNING_PREFIX + canonicalPayload);
}

/**
 * Metric tolerance comparison: abs(a - b) <= max(1e-9, 1e-6 * max(|a|, |b|)).
 */
export function metricsAgree(a: number | null, b: number | null): boolean {
  if (a === null && b === null) return true;
  if (a === null || b === null) return false;
  if (!Number.isFinite(a) || !Number.isFinite(b)) return false;
  const tol = Math.max(1e-9, 1e-6 * Math.max(Math.abs(a), Math.abs(b)));
  return Math.abs(a - b) <= tol;
}

function median(values: readonly number[]): number {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return sorted[mid]!;
  }
  return (sorted[mid - 1]! + sorted[mid]!) / 2;
}

/**
 * Pure CnsFederatedQuorum state evaluator over distinct active operator votes.
 */
export function evaluateFederatedQuorum(
  votes: readonly QuorumVoteSummary[],
  existingTerminalState?: FederatedQuorumState | null,
): QuorumEvaluation {
  const distinctByOp = new Map<string, QuorumVoteSummary>();
  for (const v of votes) {
    distinctByOp.set(v.operator_id, v);
  }
  const uniqueVotes = [...distinctByOp.values()];
  const passVotes = uniqueVotes.filter((v) => v.verdict === "pass");
  const failVotes = uniqueVotes.filter((v) => v.verdict === "fail");

  // Monotonic terminal state guard.
  if (
    existingTerminalState === "quorum_promoted" ||
    existingTerminalState === "rejected" ||
    existingTerminalState === "quorum_conflict"
  ) {
    return {
      state: existingTerminalState,
      promotedMetricValue: null,
      passCount: passVotes.length,
      failCount: failVotes.length,
    };
  }

  // 2-of-3 pass quorum requires two distinct operators agreeing within metric tolerance.
  // When 3 pass votes exist and all agree pairwise, use the median (matches quorum.py).
  if (passVotes.length >= QUORUM_THRESHOLD) {
    const agreeing = new Set<number>();
    for (let i = 0; i < passVotes.length; i += 1) {
      for (let j = i + 1; j < passVotes.length; j += 1) {
        if (metricsAgree(passVotes[i]!.metric_value, passVotes[j]!.metric_value)) {
          agreeing.add(i);
          agreeing.add(j);
        }
      }
    }
    if (agreeing.size >= QUORUM_THRESHOLD) {
      const agreedValues = [...agreeing].map((idx) => passVotes[idx]!.metric_value);
      const numericValues = agreedValues.filter((v): v is number => v !== null);
      const rep = numericValues.length === 0 ? null : median(numericValues);
      return {
        state: "quorum_promoted",
        promotedMetricValue: rep,
        passCount: passVotes.length,
        failCount: failVotes.length,
      };
    }
  }

  // 2-of-3 fail quorum -> rejected.
  if (failVotes.length >= QUORUM_THRESHOLD) {
    return {
      state: "rejected",
      promotedMetricValue: null,
      passCount: passVotes.length,
      failCount: failVotes.length,
    };
  }

  // 3 distinct operators with neither pass nor fail quorum -> quorum_conflict.
  if (uniqueVotes.length >= QUORUM_TOTAL_SLOTS) {
    return {
      state: "quorum_conflict",
      promotedMetricValue: null,
      passCount: passVotes.length,
      failCount: failVotes.length,
    };
  }

  return {
    state: "pending",
    promotedMetricValue: null,
    passCount: passVotes.length,
    failCount: failVotes.length,
  };
}

/**
 * Validate a public-only JWK and import it as a Web Crypto verification key.
 */
export async function importFederatedPublicKey(
  jwk: JsonWebKey,
  keyAlg: FederatedKeyAlg,
): Promise<CryptoKey> {
  for (const key of Object.keys(jwk)) {
    if (PRIVATE_JWK_FIELDS.has(key)) {
      throw new Error(`Private JWK field '${key}' is forbidden in federated_operators`);
    }
  }
  if (keyAlg === "Ed25519") {
    if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string") {
      throw new Error("Ed25519 JWK requires kty='OKP', crv='Ed25519', and x");
    }
    if (jwk.alg !== undefined && jwk.alg !== "Ed25519" && jwk.alg !== "EdDSA") {
      throw new Error("Ed25519 JWK alg must be 'Ed25519', 'EdDSA', or omitted");
    }
    // Strip optional `alg` so Node 22 (`alg: "Ed25519"`) and workerd (`alg: "EdDSA"`/omitted) interoperate.
    const cleanJwk: JsonWebKey = { kty: "OKP", crv: "Ed25519", x: jwk.x };
    return crypto.subtle.importKey("jwk", cleanJwk, { name: "Ed25519" }, false, ["verify"]);
  }
  if (keyAlg === "ES256") {
    if (
      jwk.kty !== "EC" ||
      jwk.crv !== "P-256" ||
      typeof jwk.x !== "string" ||
      typeof jwk.y !== "string"
    ) {
      throw new Error("ES256 JWK requires kty='EC', crv='P-256', x, and y");
    }
    if (jwk.alg !== undefined && jwk.alg !== "ES256") {
      throw new Error("ES256 JWK alg must be 'ES256' or omitted");
    }
    const cleanJwk: JsonWebKey = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
    return crypto.subtle.importKey(
      "jwk",
      cleanJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
  }
  if (keyAlg === "RS256") {
    if (jwk.kty !== "RSA" || typeof jwk.n !== "string" || typeof jwk.e !== "string") {
      throw new Error("RS256 JWK requires kty='RSA', n, and e");
    }
    if (jwk.alg !== undefined && jwk.alg !== "RS256") {
      throw new Error("RS256 JWK alg must be 'RS256' or omitted");
    }
    const cleanJwk: JsonWebKey = { kty: "RSA", n: jwk.n, e: jwk.e };
    return crypto.subtle.importKey(
      "jwk",
      cleanJwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
  }
  throw new Error(`Unsupported key_alg: ${String(keyAlg)}`);
}

export async function verifyFederatedVoteSignature(
  operator: Pick<FederatedOperatorRow, "public_key_jwk_json" | "key_alg">,
  votePayload: FederatedVotePayload,
  signatureB64Url: string,
): Promise<boolean> {
  if (!B64URL_RE.test(signatureB64Url) || signatureB64Url.length < 16 || signatureB64Url.length > 2048) {
    return false;
  }
  let jwk: JsonWebKey;
  let sigBytes: Uint8Array;
  try {
    jwk = JSON.parse(operator.public_key_jwk_json) as JsonWebKey;
    sigBytes = base64UrlDecode(signatureB64Url);
  } catch {
    return false;
  }

  let key: CryptoKey;
  try {
    key = await importFederatedPublicKey(jwk, operator.key_alg);
  } catch {
    return false;
  }

  const signingInput = buildFederatedSigningInput(votePayload);
  try {
    if (operator.key_alg === "Ed25519") {
      return await crypto.subtle.verify(
        { name: "Ed25519" },
        key,
        toArrayBuffer(sigBytes),
        toArrayBuffer(signingInput),
      );
    }
    if (operator.key_alg === "ES256") {
      return await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        key,
        toArrayBuffer(sigBytes),
        toArrayBuffer(signingInput),
      );
    }
    return await crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      key,
      toArrayBuffer(sigBytes),
      toArrayBuffer(signingInput),
    );
  } catch {
    return false;
  }
}

function deterministicRunIdFromDigest(digestHex: string): number {
  const prefix = digestHex.slice(0, 12);
  const parsed = Number.parseInt(prefix, 16);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    return 1;
  }
  return parsed;
}

async function resolveOrCreateShadowUserByGithubId(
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

function parseOperatorPublicView(row: FederatedOperatorRow, includeInternal: boolean = false) {
  const base: {
    operator_id: string;
    display_name: string;
    key_alg: FederatedKeyAlg;
    key_fingerprint_sha256: string;
    runner_pool_kind: string;
    status: FederatedOperatorStatus;
    created_at: number;
    revoked_at: number | null;
    updated_at: number;
    created_by?: string | null;
    public_key_jwk_json?: string;
  } = {
    operator_id: row.operator_id,
    display_name: row.display_name,
    key_alg: row.key_alg,
    key_fingerprint_sha256: row.key_fingerprint_sha256,
    runner_pool_kind: row.runner_pool_kind,
    status: row.status,
    created_at: row.created_at,
    revoked_at: row.revoked_at,
    updated_at: row.updated_at,
  };
  if (includeInternal) {
    base.created_by = row.created_by;
    base.public_key_jwk_json = row.public_key_jwk_json;
  }
  return base;
}

// ---------------------------------------------------------------------------
// Admin Endpoints
// ---------------------------------------------------------------------------

export async function listFederatedOperators(
  env: Env,
  options?: { includeInternal?: boolean },
): Promise<{
  ok: true;
  operators: ReturnType<typeof parseOperatorPublicView>[];
  masked: boolean;
}> {
  const includeInternal = options?.includeInternal === true;
  const res = await env.DB.prepare(
    `SELECT operator_id, display_name, public_key_jwk_json, key_alg,
            key_fingerprint_sha256, runner_pool_kind, status,
            created_by, created_at, revoked_at, updated_at
     FROM federated_operators
     ORDER BY status ASC, operator_id ASC
     LIMIT 200`,
  ).all<FederatedOperatorRow>();
  return {
    ok: true,
    operators: res.results.map((row) => parseOperatorPublicView(row, includeInternal)),
    masked: !includeInternal,
  };
}

export async function registerFederatedOperator(
  env: Env,
  principal: AdminPrincipal,
  body: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | { ok: true; operator: ReturnType<typeof parseOperatorPublicView> }
  | { ok: false; status: number; error: string }
> {
  const reasonCheck = validateAuditReason(body);
  if (!reasonCheck.ok) {
    return { ok: false, status: reasonCheck.status, error: reasonCheck.error };
  }

  const operatorId =
    typeof body.operator_id === "string" ? body.operator_id.trim() : "";
  if (!OPERATOR_ID_RE.test(operatorId)) {
    return { ok: false, status: 400, error: "invalid_operator_id" };
  }

  const displayName =
    typeof body.display_name === "string" ? body.display_name.trim() : "";
  if (displayName.length === 0 || displayName.length > 120) {
    return { ok: false, status: 400, error: "invalid_display_name" };
  }

  const keyAlgRaw = typeof body.key_alg === "string" ? body.key_alg.trim() : "";
  if (!VALID_KEY_ALGS.has(keyAlgRaw)) {
    return { ok: false, status: 400, error: "invalid_key_alg" };
  }
  const keyAlg = keyAlgRaw as FederatedKeyAlg;

  const runnerPoolKind =
    typeof body.runner_pool_kind === "string" ? body.runner_pool_kind.trim() : "";
  if (!POOL_KIND_RE.test(runnerPoolKind)) {
    return { ok: false, status: 400, error: "invalid_runner_pool_kind" };
  }

  const rawJwk = body.public_key_jwk ?? body.public_key_jwk_json;
  let jwkObj: JsonWebKey;
  if (typeof rawJwk === "string") {
    try {
      const parsed: unknown = JSON.parse(rawJwk);
      if (!isPlainObject(parsed)) {
        return { ok: false, status: 400, error: "invalid_public_key_jwk" };
      }
      jwkObj = parsed as unknown as JsonWebKey;
    } catch {
      return { ok: false, status: 400, error: "invalid_public_key_jwk" };
    }
  } else if (isPlainObject(rawJwk)) {
    jwkObj = rawJwk as unknown as JsonWebKey;
  } else {
    return { ok: false, status: 400, error: "invalid_public_key_jwk" };
  }

  try {
    await importFederatedPublicKey(jwkObj, keyAlg);
  } catch {
    return { ok: false, status: 400, error: "invalid_public_key_jwk" };
  }

  // RFC 7638 canonical public-key thumbprint (matches Python jwk_fingerprint_sha256).
  const rfc7638Members =
    keyAlg === "Ed25519"
      ? { crv: jwkObj.crv, kty: jwkObj.kty, x: jwkObj.x }
      : keyAlg === "ES256"
        ? { crv: jwkObj.crv, kty: jwkObj.kty, x: jwkObj.x, y: jwkObj.y }
        : { e: jwkObj.e, kty: jwkObj.kty, n: jwkObj.n };
  const jwkCanonical = canonicalJsonString(rfc7638Members);
  const fingerprint = await sha256Hex(jwkCanonical);
  const auditId = crypto.randomUUID();
  const ts = Math.trunc(nowMs);

  const dupActiveKey = await env.DB.prepare(
    `SELECT operator_id FROM federated_operators
     WHERE key_fingerprint_sha256 = ? AND status != 'revoked'
     LIMIT 1`,
  )
    .bind(fingerprint)
    .first<{ operator_id: string }>();
  if (dupActiveKey) {
    return { ok: false, status: 409, error: "duplicate_operator_key" };
  }

  const afterObj = {
    operator_id: operatorId,
    display_name: displayName,
    key_alg: keyAlg,
    key_fingerprint_sha256: fingerprint,
    runner_pool_kind: runnerPoolKind,
    status: "active",
  };

  try {
    await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO federated_operators (
           operator_id, display_name, public_key_jwk_json, key_alg,
           key_fingerprint_sha256, runner_pool_kind, status,
           created_by, created_at, revoked_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, NULL, ?)`,
      ).bind(
        operatorId,
        displayName,
        jwkCanonical,
        keyAlg,
        fingerprint,
        runnerPoolKind,
        principal.actorUserId,
        ts,
        ts,
      ),
      env.DB.prepare(
        `INSERT INTO admin_audit_log (
           id, actor_user_id, actor_role, action, target_type, target_id,
           reason_code, reason, before_json, after_json, created_at
         ) VALUES (?, ?, ?, 'federated_operator_register', 'federated_operator', ?, ?, ?, NULL, ?, ?)`,
      ).bind(
        auditId,
        principal.actorUserId,
        principal.actorRole,
        operatorId,
        reasonCheck.value.reason_code,
        reasonCheck.value.reason,
        JSON.stringify(afterObj),
        ts,
      ),
    ]);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "";
    if (msg.includes("idx_fed_ops_key_fp_active") || msg.includes("key_fingerprint_sha256")) {
      return { ok: false, status: 409, error: "duplicate_operator_key" };
    }
    if (msg.includes("UNIQUE") || msg.includes("PRIMARY KEY")) {
      return { ok: false, status: 409, error: "operator_already_exists" };
    }
    throw err;
  }

  return {
    ok: true,
    operator: {
      operator_id: operatorId,
      display_name: displayName,
      key_alg: keyAlg,
      key_fingerprint_sha256: fingerprint,
      runner_pool_kind: runnerPoolKind,
      status: "active",
      created_by: principal.actorUserId,
      public_key_jwk_json: jwkCanonical,
      created_at: ts,
      revoked_at: null,
      updated_at: ts,
    },
  };
}

export async function revokeFederatedOperator(
  env: Env,
  principal: AdminPrincipal,
  operatorId: string,
  body: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | { ok: true; operator: ReturnType<typeof parseOperatorPublicView> }
  | { ok: false; status: number; error: string }
> {
  const reasonCheck = validateAuditReason(body);
  if (!reasonCheck.ok) {
    return { ok: false, status: reasonCheck.status, error: reasonCheck.error };
  }
  const cleanId = operatorId.trim();
  if (!OPERATOR_ID_RE.test(cleanId)) {
    return { ok: false, status: 400, error: "invalid_operator_id" };
  }

  const existing = await env.DB.prepare(
    `SELECT operator_id, display_name, public_key_jwk_json, key_alg,
            key_fingerprint_sha256, runner_pool_kind, status,
            created_by, created_at, revoked_at, updated_at
     FROM federated_operators WHERE operator_id = ?`,
  )
    .bind(cleanId)
    .first<FederatedOperatorRow>();

  if (!existing) {
    return { ok: false, status: 404, error: "operator_not_found" };
  }

  const ts = Math.trunc(nowMs);
  const revokedAt = existing.revoked_at ?? ts;
  const auditId = crypto.randomUUID();
  const beforeJson = JSON.stringify({
    operator_id: existing.operator_id,
    status: existing.status,
    revoked_at: existing.revoked_at,
  });
  const afterJson = JSON.stringify({
    operator_id: existing.operator_id,
    status: "revoked",
    revoked_at: revokedAt,
  });

  await env.DB.batch([
    env.DB.prepare(
      `UPDATE federated_operators
       SET status = 'revoked', revoked_at = ?, updated_at = ?
       WHERE operator_id = ?`,
    ).bind(revokedAt, ts, cleanId),
    env.DB.prepare(
      `INSERT INTO admin_audit_log (
         id, actor_user_id, actor_role, action, target_type, target_id,
         reason_code, reason, before_json, after_json, created_at
       ) VALUES (?, ?, ?, 'federated_operator_revoke', 'federated_operator', ?, ?, ?, ?, ?, ?)`,
    ).bind(
      auditId,
      principal.actorUserId,
      principal.actorRole,
      cleanId,
      reasonCheck.value.reason_code,
      reasonCheck.value.reason,
      beforeJson,
      afterJson,
      ts,
    ),
  ]);

  return {
    ok: true,
    operator: {
      ...parseOperatorPublicView(existing, true),
      status: "revoked",
      revoked_at: revokedAt,
      updated_at: ts,
    },
  };
}

const VALID_QUORUM_STATES = new Set<FederatedQuorumState>([
  "pending",
  "quorum_promoted",
  "quorum_conflict",
  "rejected",
]);

export interface AdminQuorumVoteDetail {
  operator_id: string;
  operator_display_name: string | null;
  operator_status: string | null;
  verdict: FederatedVerdict;
  metric_value: number | null;
  attestation_sha256: string;
  quorum_state: FederatedQuorumState;
  created_at: number;
  updated_at: number;
}

export interface AdminQuorumGroup {
  submission_digest: string;
  swarm_id: string;
  swarm_slug: string | null;
  pr_number: number;
  commit_sha: string;
  author_github_id: number;
  quorum_state: FederatedQuorumState;
  promoted_submission_id: string | null;
  vote_count: number;
  pass_count: number;
  fail_count: number;
  inactive_operator_vote_count: number;
  updated_at: number;
  votes: AdminQuorumVoteDetail[];
}

/**
 * Admin diagnostic view of federated quorum digests.
 * Unlike the public endpoint, uses LEFT JOIN on `federated_operators` with NO
 * `fo.status = 'active'` filter so votes from suspended/revoked operators remain visible.
 */
export async function listAdminFederatedQuorums(
  env: Pick<Env, "DB">,
  filters: {
    state?: string | null;
    swarmId?: string | null;
    digest?: string | null;
    limit?: number;
  } = {},
): Promise<
  | { ok: true; quorums: AdminQuorumGroup[]; total_digests: number }
  | { ok: false; status: number; error: string }
> {
  const stateFilter = filters.state?.trim() || null;
  if (stateFilter !== null && !VALID_QUORUM_STATES.has(stateFilter as FederatedQuorumState)) {
    return { ok: false, status: 400, error: "invalid_quorum_state" };
  }
  const digestFilter = filters.digest?.trim().toLowerCase() || null;
  if (digestFilter !== null && !HEX64_RE.test(digestFilter)) {
    return { ok: false, status: 400, error: "invalid_submission_digest" };
  }
  const swarmIdFilter = filters.swarmId?.trim() || null;
  const boundedLimit = Math.min(200, Math.max(1, Math.trunc(filters.limit ?? 50)));

  const digestRows = await env.DB.prepare(
    `SELECT submission_digest, MAX(updated_at) AS max_updated
     FROM federated_quorum_votes
     WHERE (? IS NULL OR quorum_state = ?)
       AND (? IS NULL OR swarm_id = ?)
       AND (? IS NULL OR submission_digest = ?)
     GROUP BY submission_digest
     ORDER BY max_updated DESC, submission_digest ASC
     LIMIT ?`,
  )
    .bind(
      stateFilter,
      stateFilter,
      swarmIdFilter,
      swarmIdFilter,
      digestFilter,
      digestFilter,
      boundedLimit,
    )
    .all<{ submission_digest: string; max_updated: number }>();

  const digests = digestRows.results.map((r) => r.submission_digest);
  if (digests.length === 0) {
    return { ok: true, quorums: [], total_digests: 0 };
  }

  const voteRows = await env.DB.prepare(
    `SELECT v.submission_digest, v.operator_id, v.swarm_id, v.pr_number, v.commit_sha,
            v.author_github_id, v.verdict, v.metric_value, v.attestation_sha256,
            v.quorum_state, v.promoted_submission_id, v.created_at, v.updated_at,
            fo.display_name AS operator_display_name,
            fo.status AS operator_status,
            s.slug AS swarm_slug
     FROM federated_quorum_votes v
     LEFT JOIN federated_operators fo ON fo.operator_id = v.operator_id
     LEFT JOIN swarms s ON s.id = v.swarm_id
     WHERE v.submission_digest IN (SELECT value FROM json_each(?))
     ORDER BY v.updated_at DESC, v.submission_digest ASC, v.created_at ASC, v.operator_id ASC`,
  )
    .bind(JSON.stringify(digests))
    .all<{
      submission_digest: string;
      operator_id: string;
      swarm_id: string;
      pr_number: number;
      commit_sha: string;
      author_github_id: number;
      verdict: FederatedVerdict;
      metric_value: number | null;
      attestation_sha256: string;
      quorum_state: FederatedQuorumState;
      promoted_submission_id: string | null;
      created_at: number;
      updated_at: number;
      operator_display_name: string | null;
      operator_status: string | null;
      swarm_slug: string | null;
    }>();

  const grouped = new Map<string, AdminQuorumGroup>();
  for (const d of digests) {
    grouped.set(d, {
      submission_digest: d,
      swarm_id: "",
      swarm_slug: null,
      pr_number: 0,
      commit_sha: "",
      author_github_id: 0,
      quorum_state: "pending",
      promoted_submission_id: null,
      vote_count: 0,
      pass_count: 0,
      fail_count: 0,
      inactive_operator_vote_count: 0,
      updated_at: 0,
      votes: [],
    });
  }

  for (const row of voteRows.results) {
    const grp = grouped.get(row.submission_digest);
    if (!grp) continue;
    if (grp.vote_count === 0) {
      grp.swarm_id = row.swarm_id;
      grp.swarm_slug = row.swarm_slug;
      grp.pr_number = row.pr_number;
      grp.commit_sha = row.commit_sha;
      grp.author_github_id = row.author_github_id;
    }
    grp.vote_count += 1;
    if (row.verdict === "pass") grp.pass_count += 1;
    else grp.fail_count += 1;
    if (row.operator_status !== "active") grp.inactive_operator_vote_count += 1;
    if (row.updated_at > grp.updated_at) grp.updated_at = row.updated_at;
    if (
      row.quorum_state === "quorum_promoted" ||
      row.quorum_state === "rejected" ||
      row.quorum_state === "quorum_conflict"
    ) {
      grp.quorum_state = row.quorum_state;
    }
    if (row.promoted_submission_id) {
      grp.promoted_submission_id = row.promoted_submission_id;
    }
    grp.votes.push({
      operator_id: row.operator_id,
      operator_display_name: row.operator_display_name,
      operator_status: row.operator_status,
      verdict: row.verdict,
      metric_value: row.metric_value,
      attestation_sha256: row.attestation_sha256,
      quorum_state: row.quorum_state,
      created_at: row.created_at,
      updated_at: row.updated_at,
    });
  }

  const quorums = digests
    .map((d) => grouped.get(d)!)
    .filter((g) => g.vote_count > 0);

  return {
    ok: true,
    quorums,
    total_digests: quorums.length,
  };
}

/**
 * Admin resolution for disputed/pending federated quorums.
 * Enforces CAS (`expected_state` + `expected_vote_count`) and STRICTLY prohibits
 * manual bypass to `quorum_promoted` (only `ack_conflict` or `reject` are allowed).
 */
export async function resolveFederatedQuorumConflict(
  env: Pick<Env, "DB">,
  principal: AdminPrincipal,
  rawDigest: string,
  body: Record<string, unknown>,
  nowMs: number = Date.now(),
): Promise<
  | {
      ok: true;
      submission_digest: string;
      action: "ack_conflict" | "reject";
      previous_state: FederatedQuorumState;
      quorum_state: FederatedQuorumState;
      vote_count: number;
    }
  | { ok: false; status: number; error: string }
> {
  const reasonCheck = validateAuditReason(body);
  if (!reasonCheck.ok) {
    return { ok: false, status: reasonCheck.status, error: reasonCheck.error };
  }

  const digest = rawDigest.trim().toLowerCase();
  if (!HEX64_RE.test(digest)) {
    return { ok: false, status: 400, error: "invalid_submission_digest" };
  }

  const action = typeof body.action === "string" ? body.action.trim() : "";
  if (action !== "ack_conflict" && action !== "reject") {
    return { ok: false, status: 400, error: "invalid_quorum_action" };
  }

  const expectedState =
    typeof body.expected_state === "string" ? body.expected_state.trim() : "";
  if (!VALID_QUORUM_STATES.has(expectedState as FederatedQuorumState)) {
    return { ok: false, status: 400, error: "expected_state_required" };
  }

  const expectedVoteCount = body.expected_vote_count;
  if (
    typeof expectedVoteCount !== "number" ||
    !Number.isInteger(expectedVoteCount) ||
    expectedVoteCount < 1
  ) {
    return { ok: false, status: 400, error: "expected_vote_count_required" };
  }

  const currentRes = await env.DB.prepare(
    `SELECT operator_id, quorum_state, promoted_submission_id
     FROM federated_quorum_votes
     WHERE submission_digest = ?`,
  )
    .bind(digest)
    .all<{
      operator_id: string;
      quorum_state: FederatedQuorumState;
      promoted_submission_id: string | null;
    }>();

  if (currentRes.results.length === 0) {
    return { ok: false, status: 404, error: "quorum_not_found" };
  }

  const currentCount = currentRes.results.length;
  const terminalRow = currentRes.results.find(
    (r) =>
      r.quorum_state === "quorum_promoted" ||
      r.quorum_state === "rejected" ||
      r.quorum_state === "quorum_conflict",
  );
  const currentState: FederatedQuorumState = terminalRow?.quorum_state ?? "pending";

  if (currentState === "quorum_promoted") {
    return { ok: false, status: 409, error: "quorum_already_promoted" };
  }

  if (currentState !== expectedState || currentCount !== expectedVoteCount) {
    return { ok: false, status: 409, error: "quorum_cas_mismatch" };
  }

  if (action === "ack_conflict" && currentState !== "quorum_conflict") {
    return { ok: false, status: 409, error: "quorum_not_in_conflict" };
  }

  const ts = Math.trunc(nowMs);
  const auditId = crypto.randomUUID();
  const nextState: FederatedQuorumState = action === "reject" ? "rejected" : currentState;

  if (action === "reject") {
    const batchRes = await env.DB.batch([
      env.DB.prepare(
        `UPDATE federated_quorum_votes
         SET quorum_state = 'rejected', updated_at = ?
         WHERE submission_digest = ?
           AND (SELECT COUNT(*) FROM federated_quorum_votes WHERE submission_digest = ?) = ?
           AND NOT EXISTS (
             SELECT 1 FROM federated_quorum_votes
             WHERE submission_digest = ? AND quorum_state = 'quorum_promoted'
           )
           AND EXISTS (
             SELECT 1 FROM federated_quorum_votes
             WHERE submission_digest = ? AND quorum_state = ?
           )`,
      ).bind(ts, digest, digest, expectedVoteCount, digest, digest, expectedState),
      env.DB.prepare(
        `INSERT INTO admin_audit_log (
           id, actor_user_id, actor_role, action, target_type, target_id,
           reason_code, reason, before_json, after_json, created_at
         )
         SELECT ?, ?, ?, 'federated_quorum_reject', 'federated_quorum', ?, ?, ?, ?, ?, ?
         WHERE changes() = ?`,
      ).bind(
        auditId,
        principal.actorUserId,
        principal.actorRole,
        digest,
        reasonCheck.value.reason_code,
        reasonCheck.value.reason,
        JSON.stringify({ quorum_state: currentState, vote_count: currentCount }),
        JSON.stringify({ quorum_state: "rejected", vote_count: currentCount }),
        ts,
        expectedVoteCount,
      ),
    ]);
    if ((batchRes[0]?.meta?.changes ?? 0) !== expectedVoteCount) {
      return { ok: false, status: 409, error: "quorum_cas_mismatch" };
    }
  } else {
    const batchRes = await env.DB.batch([
      env.DB.prepare(
        `INSERT INTO admin_audit_log (
           id, actor_user_id, actor_role, action, target_type, target_id,
           reason_code, reason, before_json, after_json, created_at
         )
         SELECT ?, ?, ?, 'federated_quorum_ack_conflict', 'federated_quorum', ?, ?, ?, ?, ?, ?
         WHERE (SELECT COUNT(*) FROM federated_quorum_votes WHERE submission_digest = ?) = ?
           AND EXISTS (
             SELECT 1 FROM federated_quorum_votes
             WHERE submission_digest = ? AND quorum_state = 'quorum_conflict'
           )`,
      ).bind(
        auditId,
        principal.actorUserId,
        principal.actorRole,
        digest,
        reasonCheck.value.reason_code,
        reasonCheck.value.reason,
        JSON.stringify({ quorum_state: currentState, vote_count: currentCount }),
        JSON.stringify({ quorum_state: currentState, vote_count: currentCount, acknowledged: true }),
        ts,
        digest,
        expectedVoteCount,
        digest,
      ),
    ]);
    if ((batchRes[0]?.meta?.changes ?? 0) !== 1) {
      return { ok: false, status: 409, error: "quorum_cas_mismatch" };
    }
  }

  return {
    ok: true,
    submission_digest: digest,
    action,
    previous_state: currentState,
    quorum_state: nextState,
    vote_count: currentCount,
  };
}

// ---------------------------------------------------------------------------
// Public Federated Vote & Quorum Endpoints
// ---------------------------------------------------------------------------

export async function handlePostFederatedAttestation(
  request: Request,
  env: Env,
): Promise<Response> {
  if (request.method !== "POST") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }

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
  const chargeUnauthLimit = async (): Promise<Response | null> => {
    if (!hasRateLimiter) return null;
    const rl = await env.RATE_LIMITER.limit({ key: `fed-attest:unauth:${ipKey}` });
    return rl.success ? null : jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
  };

  let rawText: string;
  try {
    rawText = await request.text();
  } catch {
    const blocked = await chargeUnauthLimit();
    return blocked ?? jsonWithHeaders({ ok: false, error: "invalid_body" }, 400);
  }
  if (rawText.length === 0 || rawText.length > MAX_FEDERATED_BODY_BYTES) {
    const blocked = await chargeUnauthLimit();
    return blocked ?? jsonWithHeaders({ ok: false, error: "invalid_body_size" }, 413);
  }

  let body: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(rawText);
    if (!isPlainObject(parsed)) {
      const blocked = await chargeUnauthLimit();
      return blocked ?? jsonWithHeaders({ ok: false, error: "expected_json_object" }, 400);
    }
    body = parsed;
  } catch {
    const blocked = await chargeUnauthLimit();
    return blocked ?? jsonWithHeaders({ ok: false, error: "invalid_json" }, 400);
  }

  // Reject fast_gate, ranked_eligible: false, and unranked_local immediately.
  if (body.ranked_eligible === false) {
    return jsonWithHeaders(
      { ok: false, error: "unranked_not_eligible", message: "ranked_eligible=false rejected" },
      422,
    );
  }
  if (typeof body.eval_mode === "string" && body.eval_mode.trim().toLowerCase() === "fast_gate") {
    return jsonWithHeaders(
      { ok: false, error: "fast_gate_not_ranked_eligible", message: "fast_gate rejected" },
      422,
    );
  }

  const voteRaw = isPlainObject(body.vote) ? body.vote : body;
  const sigRaw =
    typeof body.signature_b64url === "string"
      ? body.signature_b64url.trim()
      : typeof body.signature === "string"
        ? body.signature.trim()
        : "";
  if (!sigRaw) {
    return jsonWithHeaders({ ok: false, error: "missing_signature" }, 400);
  }

  if (voteRaw.eval_trust === "unranked_local" || body.eval_trust === "unranked_local") {
    return jsonWithHeaders(
      { ok: false, error: "unranked_local_rejected", message: "unranked_local votes are rejected" },
      422,
    );
  }
  if (
    typeof voteRaw.eval_mode === "string" &&
    voteRaw.eval_mode.trim().toLowerCase() === "fast_gate"
  ) {
    return jsonWithHeaders(
      { ok: false, error: "fast_gate_not_ranked_eligible", message: "fast_gate rejected" },
      422,
    );
  }
  if (voteRaw.ranked_eligible === false) {
    return jsonWithHeaders(
      { ok: false, error: "unranked_not_eligible", message: "ranked_eligible=false rejected" },
      422,
    );
  }

  // Parse & validate exact 13-field vote payload.
  if (voteRaw.schema_version !== FEDERATED_VOTE_SCHEMA_VERSION) {
    return jsonWithHeaders({ ok: false, error: "invalid_schema_version" }, 400);
  }
  const operatorId =
    typeof voteRaw.operator_id === "string" ? voteRaw.operator_id.trim() : "";
  if (!OPERATOR_ID_RE.test(operatorId)) {
    return jsonWithHeaders({ ok: false, error: "invalid_operator_id" }, 400);
  }
  const swarmSlug =
    typeof voteRaw.swarm_slug === "string" ? voteRaw.swarm_slug.trim() : "";
  if (
    swarmSlug.length === 0 ||
    swarmSlug.length > 128 ||
    swarmSlug.includes("..") ||
    !SWARM_SLUG_RE.test(swarmSlug)
  ) {
    return jsonWithHeaders({ ok: false, error: "invalid_swarm_slug" }, 400);
  }
  const prNumber = voteRaw.pr_number;
  if (typeof prNumber !== "number" || !Number.isSafeInteger(prNumber) || prNumber < 1) {
    return jsonWithHeaders({ ok: false, error: "invalid_pr_number" }, 400);
  }
  const authorGithubId = voteRaw.author_github_id;
  if (
    typeof authorGithubId !== "number" ||
    !Number.isSafeInteger(authorGithubId) ||
    authorGithubId < 1
  ) {
    return jsonWithHeaders({ ok: false, error: "invalid_author_github_id" }, 400);
  }
  const commitSha =
    typeof voteRaw.commit_sha === "string" ? voteRaw.commit_sha.trim().toLowerCase() : "";
  if (!HEX40_RE.test(commitSha)) {
    return jsonWithHeaders({ ok: false, error: "invalid_commit_sha" }, 400);
  }
  const evalSha256 =
    typeof voteRaw.eval_sha256 === "string" ? voteRaw.eval_sha256.trim().toLowerCase() : "";
  if (!HEX64_RE.test(evalSha256)) {
    return jsonWithHeaders({ ok: false, error: "invalid_eval_sha256" }, 400);
  }
  const attestationSha256 =
    typeof voteRaw.attestation_sha256 === "string"
      ? voteRaw.attestation_sha256.trim().toLowerCase()
      : "";
  if (!HEX64_RE.test(attestationSha256)) {
    return jsonWithHeaders({ ok: false, error: "invalid_attestation_sha256" }, 400);
  }
  const claimedDigest =
    typeof voteRaw.submission_digest === "string"
      ? voteRaw.submission_digest.trim().toLowerCase()
      : "";
  if (!HEX64_RE.test(claimedDigest)) {
    return jsonWithHeaders({ ok: false, error: "invalid_submission_digest" }, 400);
  }
  const evalTrust =
    typeof voteRaw.eval_trust === "string" ? voteRaw.eval_trust.trim() : "";
  if (evalTrust !== "federated_attested") {
    return jsonWithHeaders({ ok: false, error: "invalid_eval_trust" }, 422);
  }
  const verdictRaw =
    typeof voteRaw.verdict === "string" ? voteRaw.verdict.trim().toLowerCase() : "";
  if (verdictRaw !== "pass" && verdictRaw !== "fail") {
    return jsonWithHeaders({ ok: false, error: "invalid_verdict" }, 400);
  }
  const verdict = verdictRaw as FederatedVerdict;
  const weightClass =
    typeof voteRaw.weight_class === "string" ? voteRaw.weight_class.trim() : "open";
  if (!VALID_FEDERATED_WEIGHT_CLASSES.has(weightClass)) {
    return jsonWithHeaders(
      {
        ok: false,
        error: "unsupported_federated_weight_class",
        message: "Federated quorum receipts support weight_class 'open' or 'bot_bracket' only",
      },
      422,
    );
  }

  let metricValue: number | null = null;
  if (voteRaw.metric_value !== null && voteRaw.metric_value !== undefined) {
    try {
      metricValue = normalizeFiniteMetric(voteRaw.metric_value);
    } catch {
      return jsonWithHeaders({ ok: false, error: "invalid_metric_value" }, 400);
    }
  }

  // Recompute exact shared submission_digest.
  const expectedDigest = await computeSubmissionDigest({
    author_github_id: authorGithubId,
    commit_sha: commitSha,
    eval_sha256: evalSha256,
    pr_number: prNumber,
    swarm_slug: swarmSlug,
    weight_class: weightClass,
  });
  if (!constantTimeEqual(expectedDigest, claimedDigest)) {
    return jsonWithHeaders(
      { ok: false, error: "submission_digest_mismatch", expected_digest: expectedDigest },
      422,
    );
  }

  const votePayload: FederatedVotePayload = {
    attestation_sha256: attestationSha256,
    author_github_id: authorGithubId,
    commit_sha: commitSha,
    eval_sha256: evalSha256,
    eval_trust: evalTrust,
    metric_value: metricValue,
    operator_id: operatorId,
    pr_number: prNumber,
    schema_version: 1,
    submission_digest: expectedDigest,
    swarm_slug: swarmSlug,
    verdict,
    weight_class: weightClass,
  };

  // Look up operator and reject unknown / suspended / revoked.
  const operator = await env.DB.prepare(
    `SELECT operator_id, display_name, public_key_jwk_json, key_alg,
            key_fingerprint_sha256, runner_pool_kind, status,
            created_by, created_at, revoked_at, updated_at
     FROM federated_operators
     WHERE operator_id = ?`,
  )
    .bind(operatorId)
    .first<FederatedOperatorRow>();

  if (!operator) {
    const blocked = await chargeUnauthLimit();
    return blocked ?? jsonWithHeaders({ ok: false, error: "unknown_operator" }, 403);
  }
  if (operator.status !== "active") {
    const blocked = await chargeUnauthLimit();
    return (
      blocked ??
      jsonWithHeaders({ ok: false, error: "operator_not_active", status: operator.status }, 403)
    );
  }

  // Verify Web Crypto signature (Ed25519 / ES256 / RS256).
  const sigValid = await verifyFederatedVoteSignature(operator, votePayload, sigRaw);
  if (!sigValid) {
    const blocked = await chargeUnauthLimit();
    return blocked ?? jsonWithHeaders({ ok: false, error: "invalid_signature" }, 401);
  }

  // Charge per-operator rate-limit bucket strictly after cryptographic signature verification.
  if (hasRateLimiter) {
    const rl = await env.RATE_LIMITER.limit({ key: `fed-attest:op:${operatorId}` });
    if (!rl.success) {
      return jsonWithHeaders({ ok: false, error: "rate_limited" }, 429);
    }
  }

  // Look up swarm.
  const swarm = await env.DB.prepare(
    `SELECT id, slug, repo_full_name, github_repo_id, default_branch, status,
            verification_oracle, evaluator_kind, provisional_window_days
     FROM swarms
     WHERE slug = ? COLLATE NOCASE OR repo_full_name = ? COLLATE NOCASE
     LIMIT 1`,
  )
    .bind(swarmSlug, swarmSlug)
    .first<SwarmLookupRow>();

  if (!swarm) {
    return jsonWithHeaders({ ok: false, error: "swarm_not_found" }, 404);
  }
  if (
    swarm.status === "moderating" ||
    swarm.status === "paused" ||
    swarm.status === "quarantined" ||
    swarm.status === "removed"
  ) {
    return jsonWithHeaders({ ok: false, error: "swarm_unavailable" }, 403);
  }

  // Load existing votes for this submission_digest (active operators only for quorum eval).
  const existingVotesRes = await env.DB.prepare(
    `SELECT v.submission_digest, v.operator_id, v.swarm_id, v.pr_number, v.commit_sha,
            v.author_github_id, v.verdict, v.metric_value, v.attestation_sha256,
            v.signature_b64url, v.quorum_state, v.promoted_submission_id,
            v.created_at, v.updated_at
     FROM federated_quorum_votes v
     INNER JOIN federated_operators o ON o.operator_id = v.operator_id
     WHERE v.submission_digest = ?
       AND o.status = 'active'
     ORDER BY v.created_at ASC, v.operator_id ASC`,
  )
    .bind(expectedDigest)
    .all<FederatedVoteRow>();

  const existingVotes = existingVotesRes.results;

  // Check duplicate/conflict for this operator (even if prior row existed).
  const priorSameOp = await env.DB.prepare(
    `SELECT submission_digest, operator_id, verdict, metric_value, attestation_sha256,
            quorum_state, promoted_submission_id
     FROM federated_quorum_votes
     WHERE submission_digest = ? AND operator_id = ?`,
  )
    .bind(expectedDigest, operatorId)
    .first<{
      submission_digest: string;
      operator_id: string;
      verdict: FederatedVerdict;
      metric_value: number | null;
      attestation_sha256: string;
      quorum_state: FederatedQuorumState;
      promoted_submission_id: string | null;
    }>();

  if (priorSameOp) {
    const identical =
      priorSameOp.verdict === verdict &&
      priorSameOp.attestation_sha256 === attestationSha256 &&
      priorSameOp.metric_value === metricValue;
    if (identical) {
      return jsonWithHeaders(
        {
          ok: true,
          status: "idempotent_replay",
          submission_digest: expectedDigest,
          quorum_state: priorSameOp.quorum_state,
          promoted_submission_id: priorSameOp.promoted_submission_id,
        },
        200,
      );
    }
    return jsonWithHeaders(
      { ok: false, error: "operator_vote_conflict", submission_digest: expectedDigest },
      409,
    );
  }

  // Per-swarm & global 24h volume + rolling 30d monthly budget guardrails (after status & replay checks).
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

  // Detect any already-reached terminal state (monotonic across all votes).
  const allPriorStates = await env.DB.prepare(
    `SELECT quorum_state, promoted_submission_id
     FROM federated_quorum_votes
     WHERE submission_digest = ?
       AND quorum_state IN ('quorum_promoted', 'rejected', 'quorum_conflict')
     LIMIT 1`,
  )
    .bind(expectedDigest)
    .first<{ quorum_state: FederatedQuorumState; promoted_submission_id: string | null }>();

  const existingTerminal = allPriorStates?.quorum_state ?? null;
  const existingPromotedId = allPriorStates?.promoted_submission_id ?? null;

  if (existingVotes.length >= QUORUM_TOTAL_SLOTS) {
    return jsonWithHeaders(
      {
        ok: false,
        error: "quorum_slots_full",
        submission_digest: expectedDigest,
        quorum_state: existingTerminal ?? "quorum_conflict",
      },
      409,
    );
  }

  const candidateVotes: QuorumVoteSummary[] = [
    ...existingVotes.map((v) => ({
      operator_id: v.operator_id,
      verdict: v.verdict,
      metric_value: v.metric_value,
    })),
    { operator_id: operatorId, verdict, metric_value: metricValue },
  ];

  const evaluation = evaluateFederatedQuorum(candidateVotes, existingTerminal);
  const ts = Math.trunc(nowMs);
  const shouldPromoteNow =
    existingTerminal === null && evaluation.state === "quorum_promoted";

  let promotedSubmissionId: string | null = existingPromotedId;
  let promotedStatus: "verified" | "provisional" | null = null;
  let proofR2Key: string | null = null;
  let credAwarded = 0;

  if (shouldPromoteNow) {
    // Never shadow a gold ci_oidc_verified (or existing) submission for the same (swarm, pr, commit).
    const existingSub = await env.DB.prepare(
      `SELECT id, eval_trust FROM submissions
       WHERE swarm_id = ? AND pr_number = ? AND commit_sha = ?
       LIMIT 1`,
    )
      .bind(swarm.id, prNumber, commitSha)
      .first<{ id: string; eval_trust: string }>();
    if (existingSub) {
      return jsonWithHeaders(
        {
          ok: false,
          error: "duplicate_pr_commit",
          existing_submission_id: existingSub.id,
          existing_eval_trust: existingSub.eval_trust,
        },
        409,
      );
    }
    const contributor = await resolveOrCreateShadowUserByGithubId(env.DB, authorGithubId, ts);
    const submissionId = crypto.randomUUID();
    promotedSubmissionId = submissionId;
    const isProvisional = swarm.provisional_window_days > 0;
    promotedStatus = isProvisional ? "provisional" : "verified";
    const provisionalExpiresAt = isProvisional
      ? ts + swarm.provisional_window_days * DAY_MS
      : null;
    const verifiedAt = isProvisional ? null : ts;
    proofR2Key = `federated/${swarm.id}/${expectedDigest}/quorum.json`;
    const runId = deterministicRunIdFromDigest(expectedDigest);
    const effectiveWeightClass =
      swarm.evaluator_kind === "bot_tournament" && weightClass === "bot_bracket"
        ? "bot_bracket"
        : "open";
    const verifiedInc = promotedStatus === "verified" ? 1 : 0;

    const stmts: D1PreparedStatement[] = [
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
           ?, NULL, NULL, NULL, 'federated',
           ?, NULL, 1, 'federated_attested', 'none',
           ?, 'pass', 1, ?,
           NULL, NULL, 0,
           0, NULL, NULL,
           0, ?, '{}', NULL,
           NULL, ?, ?, ?,
           ?, ?, ?
         )`,
      ).bind(
        submissionId,
        swarm.id,
        contributor.id,
        swarm.repo_full_name ?? swarm.slug,
        swarm.github_repo_id ?? 0,
        prNumber,
        commitSha,
        runId,
        swarm.verification_oracle,
        evaluation.promotedMetricValue,
        effectiveWeightClass,
        proofR2Key,
        expectedDigest,
        promotedStatus,
        provisionalExpiresAt,
        verifiedAt,
        ts,
      ),
      env.DB.prepare(
        `INSERT INTO federated_quorum_votes (
           submission_digest, operator_id, swarm_id, pr_number, commit_sha,
           author_github_id, verdict, metric_value, attestation_sha256,
           signature_b64url, quorum_state, promoted_submission_id,
           created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'quorum_promoted', ?, ?, ?)`,
      ).bind(
        expectedDigest,
        operatorId,
        swarm.id,
        prNumber,
        commitSha,
        authorGithubId,
        verdict,
        metricValue,
        attestationSha256,
        sigRaw,
        submissionId,
        ts,
        ts,
      ),
      env.DB.prepare(
        `UPDATE federated_quorum_votes
         SET quorum_state = 'quorum_promoted', promoted_submission_id = ?, updated_at = ?
         WHERE submission_digest = ?`,
      ).bind(submissionId, ts, expectedDigest),
      buildIncrementCounterShardStatement(env.DB, {
        entityType: "swarm",
        entityId: swarm.id,
        metric: "submission_count",
        delta: 1,
        shardKey: submissionId,
        nowMs: ts,
      }),
    ];
    if (verifiedInc > 0) {
      stmts.push(
        buildIncrementCounterShardStatement(env.DB, {
          entityType: "swarm",
          entityId: swarm.id,
          metric: "verified_submission_count",
          delta: verifiedInc,
          shardKey: submissionId,
          nowMs: ts,
        }),
      );
    }

    try {
      await env.DB.batch(stmts);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.includes("UNIQUE") || msg.includes("PRIMARY KEY")) {
        // Re-query in case a concurrent vote promoted/terminated this digest first; record late vote under terminal state.
        const racedTerminal = await env.DB.prepare(
          `SELECT quorum_state, promoted_submission_id
           FROM federated_quorum_votes
           WHERE submission_digest = ?
             AND quorum_state IN ('quorum_promoted', 'rejected', 'quorum_conflict')
           LIMIT 1`,
        )
          .bind(expectedDigest)
          .first<{ quorum_state: FederatedQuorumState; promoted_submission_id: string | null }>();
        if (racedTerminal) {
          await env.DB.prepare(
            `INSERT OR IGNORE INTO federated_quorum_votes (
               submission_digest, operator_id, swarm_id, pr_number, commit_sha,
               author_github_id, verdict, metric_value, attestation_sha256,
               signature_b64url, quorum_state, promoted_submission_id,
               created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
            .bind(
              expectedDigest,
              operatorId,
              swarm.id,
              prNumber,
              commitSha,
              authorGithubId,
              verdict,
              metricValue,
              attestationSha256,
              sigRaw,
              racedTerminal.quorum_state,
              racedTerminal.promoted_submission_id,
              ts,
              ts,
            )
            .run();
          return jsonWithHeaders(
            {
              ok: true,
              submission_digest: expectedDigest,
              operator_id: operatorId,
              quorum_state: racedTerminal.quorum_state,
              promoted_submission_id: racedTerminal.promoted_submission_id,
              eval_trust: null,
              status: "recorded_after_terminal",
            },
            200,
          );
        }
        return jsonWithHeaders(
          { ok: false, error: "quorum_race_conflict", submission_digest: expectedDigest },
          409,
        );
      }
      throw err;
    }

    // Store federated quorum evidence bundle in R2 ARTIFACTS strictly after D1 succeeds.
    const quorumBundle = {
      schema_version: 1,
      kind: "federated_quorum_promotion",
      submission_digest: expectedDigest,
      swarm_id: swarm.id,
      swarm_slug: swarm.slug,
      promoted_submission_id: submissionId,
      promoted_metric_value: evaluation.promotedMetricValue,
      votes: [
        ...existingVotes.map((v) => ({
          operator_id: v.operator_id,
          verdict: v.verdict,
          metric_value: v.metric_value,
          attestation_sha256: v.attestation_sha256,
          signature_b64url: v.signature_b64url,
        })),
        {
          operator_id: operatorId,
          verdict,
          metric_value: metricValue,
          attestation_sha256: attestationSha256,
          signature_b64url: sigRaw,
        },
      ],
      promoted_at: ts,
    };
    try {
      await env.ARTIFACTS.put(proofR2Key, JSON.stringify(quorumBundle), {
        httpMetadata: { contentType: "application/json" },
        customMetadata: {
          sha256: expectedDigest,
          swarm_id: swarm.id,
          submission_id: submissionId,
        },
      });
    } catch (r2Err) {
      console.error(
        JSON.stringify({
          ts: new Date().toISOString(),
          level: "error",
          event: "federated_quorum_r2_put_failed",
          submission_digest: expectedDigest,
          submission_id: submissionId,
          error: r2Err instanceof Error ? r2Err.message : "unknown_r2_error",
        }),
      );
      if (typeof env.ARTIFACTS.delete === "function") {
        try {
          await env.ARTIFACTS.delete(proofR2Key);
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
            delta: -1,
            shardKey: submissionId,
            nowMs: ts,
          }),
          env.DB.prepare(
            `UPDATE federated_quorum_votes
             SET quorum_state = 'pending', promoted_submission_id = NULL, updated_at = ?
             WHERE submission_digest = ?`,
          ).bind(ts, expectedDigest),
          env.DB.prepare(
            "DELETE FROM federated_quorum_votes WHERE submission_digest = ? AND operator_id = ?",
          ).bind(expectedDigest, operatorId),
          env.DB.prepare("DELETE FROM submissions WHERE id = ?").bind(submissionId),
        ];
        if (verifiedInc > 0) {
          rollbackStmts.unshift(
            buildIncrementCounterShardStatement(env.DB, {
              entityType: "swarm",
              entityId: swarm.id,
              metric: "verified_submission_count",
              delta: -verifiedInc,
              shardKey: submissionId,
              nowMs: ts,
            }),
          );
        }
        await env.DB.batch(rollbackStmts);
      } catch (rollbackErr) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "federated_quorum_r2_rollback_failed",
            submission_digest: expectedDigest,
            submission_id: submissionId,
            error: rollbackErr instanceof Error ? rollbackErr.message : "unknown_rollback_error",
          }),
        );
      }
      return jsonWithHeaders({ ok: false, error: "artifact_storage_unavailable" }, 503);
    }

    if (promotedStatus === "verified") {
      try {
        const settleRes = await settleSubmissionCred(env, submissionId, { nowMs: ts });
        credAwarded = settleRes.total_ranked_minted + settleRes.total_community_minted;
      } catch (err) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "federated_cred_settlement_failed",
            submission_id: submissionId,
            error: err instanceof Error ? err.message : "unknown_error",
          }),
        );
      }
      try {
        await detectAndRecordNotableResults(env, submissionId, { nowMs: ts });
      } catch (err) {
        console.error(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: "error",
            event: "federated_notable_detection_failed",
            submission_id: submissionId,
            error: err instanceof Error ? err.message : "unknown_error",
          }),
        );
      }
    }

    await enqueueCoalesceDebounced(env, swarm.id, ts);
    await enqueueRollupRefreshDebounced(env, ts);
    await purgeHubEdgeCache(env, {
      swarmId: swarm.id,
      slug: swarm.slug,
      ...(swarm.repo_full_name ? { repoFullName: swarm.repo_full_name } : {}),
    });
  } else {
    const newState: FederatedQuorumState = evaluation.state;
    const stmts: D1PreparedStatement[] = [
      env.DB.prepare(
        `INSERT INTO federated_quorum_votes (
           submission_digest, operator_id, swarm_id, pr_number, commit_sha,
           author_github_id, verdict, metric_value, attestation_sha256,
           signature_b64url, quorum_state, promoted_submission_id,
           created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        expectedDigest,
        operatorId,
        swarm.id,
        prNumber,
        commitSha,
        authorGithubId,
        verdict,
        metricValue,
        attestationSha256,
        sigRaw,
        newState,
        existingPromotedId,
        ts,
        ts,
      ),
    ];
    if (
      existingTerminal === null &&
      (newState === "rejected" || newState === "quorum_conflict")
    ) {
      stmts.push(
        env.DB.prepare(
          `UPDATE federated_quorum_votes
           SET quorum_state = ?, updated_at = ?
           WHERE submission_digest = ?`,
        ).bind(newState, ts, expectedDigest),
      );
    }
    try {
      await env.DB.batch(stmts);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg.includes("UNIQUE") || msg.includes("PRIMARY KEY")) {
        return jsonWithHeaders(
          { ok: false, error: "operator_vote_conflict", submission_digest: expectedDigest },
          409,
        );
      }
      throw err;
    }
  }

  return jsonWithHeaders(
    {
      ok: true,
      submission_digest: expectedDigest,
      operator_id: operatorId,
      quorum_state: evaluation.state,
      promoted_submission_id: promotedSubmissionId,
      promoted_status: promotedStatus,
      eval_trust: shouldPromoteNow ? "federated_attested" : null,
      vote_count: candidateVotes.length,
      pass_count: evaluation.passCount,
      fail_count: evaluation.failCount,
      proof_r2_key: proofR2Key,
      cred_awarded: credAwarded,
    },
    shouldPromoteNow ? 201 : 202,
  );
}

export async function handleGetFederatedQuorum(
  request: Request,
  env: Env,
  rawDigest: string,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }
  const digest = rawDigest.trim().toLowerCase();
  if (!HEX64_RE.test(digest)) {
    return jsonWithHeaders({ ok: false, error: "invalid_submission_digest" }, 400);
  }

  const res = await env.DB.prepare(
    `SELECT v.submission_digest, v.operator_id, v.swarm_id, v.pr_number, v.commit_sha,
            v.author_github_id, v.verdict, v.metric_value, v.attestation_sha256,
            v.quorum_state, v.promoted_submission_id, v.created_at, v.updated_at
     FROM federated_quorum_votes v
     INNER JOIN federated_operators fo ON fo.operator_id = v.operator_id
     WHERE v.submission_digest = ?
       AND fo.status = 'active'
     ORDER BY v.created_at ASC, v.operator_id ASC`,
  )
    .bind(digest)
    .all<Omit<FederatedVoteRow, "signature_b64url">>();

  if (res.results.length === 0) {
    return jsonWithHeaders({ ok: false, error: "quorum_not_found" }, 404);
  }

  const votes = res.results;
  const terminal = votes.find(
    (v) =>
      v.quorum_state === "quorum_promoted" ||
      v.quorum_state === "rejected" ||
      v.quorum_state === "quorum_conflict",
  );
  const first = votes[0]!;
  const passCount = votes.filter((v) => v.verdict === "pass").length;
  const failCount = votes.filter((v) => v.verdict === "fail").length;

  return jsonWithHeaders(
    {
      ok: true,
      submission_digest: digest,
      swarm_id: first.swarm_id,
      pr_number: first.pr_number,
      commit_sha: first.commit_sha,
      author_github_id: first.author_github_id,
      quorum_state: terminal?.quorum_state ?? first.quorum_state,
      promoted_submission_id: terminal?.promoted_submission_id ?? null,
      vote_count: votes.length,
      pass_count: passCount,
      fail_count: failCount,
      votes: votes.map((v) => ({
        operator_id: v.operator_id,
        verdict: v.verdict,
        metric_value: v.metric_value,
        attestation_sha256: v.attestation_sha256,
        quorum_state: v.quorum_state,
        created_at: v.created_at,
        updated_at: v.updated_at,
      })),
    },
    200,
    "public, max-age=15, stale-while-revalidate=30",
  );
}
