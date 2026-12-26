// SPDX-License-Identifier: Apache-2.0
/**
 * 4-Oracle mechanical verification engine and Two-Lane Editorial Desk helper.
 *
 * Oracles:
 *   1. `lean4_kernel`: VerifyHarness defeq, lean4checker, metaprogramming ban,
 *      locked statement SHA-256, mandatory non-vacuity witness, and strict
 *      3-axiom allowlist (`propext`, `Classical.choice`, `Quot.sound`).
 *   2. `empirical_repro`: blind HMAC-SHA256 CI re-seeding (K >= 3), LCB floor,
 *      3/user/swarm/24h cap, compute profile, label-shuffle canary, and blinded
 *      2-family Skeptic panel.
 *   3. `deterministic_sandbox`: OSI/Fair-Source license, no-net conformance suite,
 *      and independent cross-model Skeptic approval.
 *   4. `oss_catalyst`: OSI/Fair-Source license, conformance suite,
 *      `Verified by SwarmCNS`, and independent cross-model Skeptic approval.
 */

import { DAY_MS, isIndependentCrossModel } from "./cred";
import { constantTimeEqual, hmacSha256Hex } from "./crypto";

export type VerificationOracle =
  | "lean4_kernel"
  | "deterministic_sandbox"
  | "empirical_repro"
  | "oss_catalyst";

export type EditorialLane = "frontier_curated" | "community";

export type EmpiricalComputeProfile =
  | "cpu_micro"
  | "cpu_standard"
  | "external_artifact_eval";

export const ALLOWED_LEAN_AXIOMS = Object.freeze([
  "propext",
  "Classical.choice",
  "Quot.sound",
] as const);

export const ALLOWED_LEAN_AXIOM_SET: ReadonlySet<string> = Object.freeze(
  new Set<string>(ALLOWED_LEAN_AXIOMS),
);

export const FORBIDDEN_LEAN_AXIOMS = Object.freeze([
  "sorryAx",
  "Lean.ofReduceBool",
  "Lean.trustCompiler",
] as const);

export const EMPIRICAL_COMPUTE_PROFILES: ReadonlySet<EmpiricalComputeProfile> = Object.freeze(
  new Set<EmpiricalComputeProfile>(["cpu_micro", "cpu_standard", "external_artifact_eval"]),
);

export const EMPIRICAL_MIN_RESEED_COUNT = 3;
export const EMPIRICAL_MAX_SUBMISSIONS_PER_24H = 3;
export const EMPIRICAL_MAX_ARTIFACT_MIB = 500;
export const EMPIRICAL_MIN_SKEPTIC_FAMILIES = 2;

export const ALLOWED_OSS_LICENSES: ReadonlySet<string> = Object.freeze(
  new Set<string>([
    "apache-2.0",
    "mit",
    "bsd-2-clause",
    "bsd-3-clause",
    "isc",
    "mpl-2.0",
    "lgpl-2.1-only",
    "lgpl-2.1-or-later",
    "lgpl-3.0-only",
    "lgpl-3.0-or-later",
    "gpl-2.0-only",
    "gpl-2.0-or-later",
    "gpl-3.0-only",
    "gpl-3.0-or-later",
    "agpl-3.0-only",
    "agpl-3.0-or-later",
    "bsl-1.1",
    "fsl-1.1-apache-2.0",
    "fsl-1.1-mit",
    "cc0-1.0",
    "unlicense",
    "zlib",
    "0bsd",
    "eupl-1.2",
    "epl-2.0",
  ]),
);

const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const NEAR_DUP_JACCARD_THRESHOLD = 0.75;

export interface OracleValidationError {
  code: string;
  message: string;
}

export interface Lean4AuditResult {
  ok: boolean;
  oracle: "lean4_kernel";
  errors: OracleValidationError[];
  normalized_axioms: string[];
  locked_statement_sha256: string | null;
}

export interface BlindSeedEntry {
  idx: number;
  digest: string;
}

export interface EmpiricalReproResult {
  ok: boolean;
  oracle: "empirical_repro";
  errors: OracleValidationError[];
  compute_profile: EmpiricalComputeProfile | null;
  blind_reseed_count: number;
  lcb_score: number | null;
  distinct_skeptic_families: string[];
}

export interface SandboxOrCatalystResult {
  ok: boolean;
  oracle: "deterministic_sandbox" | "oss_catalyst";
  errors: OracleValidationError[];
  license: string | null;
}

export type OracleVerificationResult =
  | Lean4AuditResult
  | EmpiricalReproResult
  | SandboxOrCatalystResult;

export interface EmpiricalRateCapResult {
  ok: boolean;
  count: number;
  limit: number;
  retry_after_ms: number;
}

export interface EditorialProposalInput {
  slug: string;
  title: string;
  summary: string;
  mode: "duel" | "open_build" | "research" | "bug_hunt" | "game_jam" | "catalyst";
  editorial_lane: EditorialLane;
  verification_oracle: VerificationOracle;
  repo_full_name?: string | null;
  license?: string | null;
  metric_name?: string | null;
  metric_direction?: "maximize" | "minimize" | "pass_fail" | null;
  locked_statement_sha256?: string | null;
  non_vacuity_witness_present?: boolean;
  non_vacuity_witness_sha256?: string | null;
  compute_profile?: string | null;
  lcb_floor?: number | null;
  has_holdout?: boolean;
  conformance_suite_ref?: string | null;
  has_conformance_suite?: boolean;
  provisional_window_days?: number;
  is_curator_approved?: boolean;
}

export interface EditorialDuplicateMatch {
  swarm_id: string;
  slug: string;
  title: string;
  reason:
    | "exact_slug"
    | "exact_repo"
    | "exact_locked_statement_sha256"
    | "exact_title"
    | "near_duplicate_title";
  similarity: number;
}

export interface EditorialEvaluationResult {
  ok: boolean;
  lane: EditorialLane;
  oracle: VerificationOracle;
  duplicate_matches: EditorialDuplicateMatch[];
  missing_requirements: string[];
  errors: OracleValidationError[];
  recommended_status: "active" | "proposed" | "needs_host" | "rejected";
  provisional_window_days: number;
}

function parseJsonObject(
  input: string | Record<string, unknown> | null | undefined,
): { ok: true; value: Record<string, unknown> } | { ok: false; error: OracleValidationError } {
  if (input === null || input === undefined) {
    return {
      ok: false,
      error: { code: "missing_audit_payload", message: "Oracle audit payload is missing" },
    };
  }
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (trimmed.length === 0) {
      return {
        ok: false,
        error: { code: "empty_audit_payload", message: "Oracle audit JSON is empty" },
      };
    }
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return {
          ok: false,
          error: { code: "invalid_audit_json", message: "Oracle audit JSON must be an object" },
        };
      }
      return { ok: true, value: parsed as Record<string, unknown> };
    } catch {
      return {
        ok: false,
        error: { code: "malformed_audit_json", message: "Oracle audit JSON could not be parsed" },
      };
    }
  }
  if (typeof input !== "object" || Array.isArray(input)) {
    return {
      ok: false,
      error: { code: "invalid_audit_payload", message: "Oracle audit payload must be an object" },
    };
  }
  return { ok: true, value: input };
}

function normalizeSha256(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const cleaned = raw.trim().toLowerCase();
  return SHA256_HEX_RE.test(cleaned) ? cleaned : null;
}

export function isAllowedOssLicense(raw: string | null | undefined): boolean {
  if (typeof raw !== "string") return false;
  return ALLOWED_OSS_LICENSES.has(raw.trim().toLowerCase());
}

/**
 * Strictly validate a `lean4_kernel` audit payload against the swarm's locked
 * statement SHA-256 and the 3-axiom allowlist.
 */
export function validateLean4KernelAudit(
  leanAuditJson: string | Record<string, unknown> | null | undefined,
  expectedLockedStatementSha256: string | null | undefined,
): Lean4AuditResult {
  const errors: OracleValidationError[] = [];
  const parsed = parseJsonObject(leanAuditJson);
  if (!parsed.ok) {
    return {
      ok: false,
      oracle: "lean4_kernel",
      errors: [parsed.error],
      normalized_axioms: [],
      locked_statement_sha256: null,
    };
  }
  const obj = parsed.value;

  if (obj.verify_harness_defeq_ok !== true) {
    errors.push({
      code: "verify_harness_defeq_failed",
      message: "VerifyHarness.lean definitional equality check did not pass",
    });
  }
  if (obj.lean4checker_ok !== true) {
    errors.push({
      code: "lean4checker_failed",
      message: "lean4checker --fresh kernel verification did not pass",
    });
  }
  if (obj.metaprog_clean !== true) {
    errors.push({
      code: "metaprog_check_failed",
      message: "Static metaprogramming ban check did not pass",
    });
  }
  if (Array.isArray(obj.metaprog_findings) && obj.metaprog_findings.length > 0) {
    errors.push({
      code: "metaprog_findings_present",
      message: `Disallowed metaprogramming findings present (${obj.metaprog_findings.length})`,
    });
  }
  if (obj.non_vacuity_linked !== true) {
    errors.push({
      code: "non_vacuity_missing",
      message: "Submission lacks a machine-checked NonVacuityWitness link",
    });
  }

  const expectedSha = normalizeSha256(expectedLockedStatementSha256);
  const actualSha = normalizeSha256(obj.locked_statement_sha256);
  if (!expectedSha) {
    errors.push({
      code: "swarm_locked_sha_missing",
      message: "Swarm is missing a valid 64-hex locked_statement_sha256",
    });
  } else if (!actualSha) {
    errors.push({
      code: "audit_locked_sha_missing",
      message: "Audit payload is missing a valid 64-hex locked_statement_sha256",
    });
  } else if (!constantTimeEqual(actualSha, expectedSha)) {
    errors.push({
      code: "locked_statement_sha_mismatch",
      message: "Audit locked_statement_sha256 does not match registered swarm lock",
    });
  }

  const normalizedAxioms: string[] = [];
  if (!Array.isArray(obj.axioms)) {
    errors.push({
      code: "missing_axioms_list",
      message: "Audit payload must include an axioms array",
    });
  } else {
    const seen = new Set<string>();
    for (const rawAxiom of obj.axioms) {
      if (typeof rawAxiom !== "string" || rawAxiom.trim().length === 0) {
        errors.push({
          code: "invalid_axiom_entry",
          message: "Axioms array entries must be non-empty strings",
        });
        continue;
      }
      const axiom = rawAxiom.trim();
      if (seen.has(axiom)) continue;
      seen.add(axiom);
      normalizedAxioms.push(axiom);

      if (axiom === "sorryAx" || axiom === "sorry") {
        errors.push({
          code: "forbidden_axiom_sorry",
          message: `Forbidden axiom rejected: ${axiom}`,
        });
      } else if (axiom === "Lean.ofReduceBool" || axiom === "Lean.trustCompiler") {
        errors.push({
          code: "forbidden_axiom_native_decide",
          message: `Forbidden native_decide compiler axiom rejected: ${axiom}`,
        });
      } else if (!ALLOWED_LEAN_AXIOM_SET.has(axiom)) {
        errors.push({
          code: "custom_axiom_rejected",
          message: `Custom or disallowed axiom rejected: ${axiom}`,
        });
      }
    }
  }

  return {
    ok: errors.length === 0,
    oracle: "lean4_kernel",
    errors,
    normalized_axioms: normalizedAxioms,
    locked_statement_sha256: actualSha,
  };
}

/**
 * Deterministic blind CI re-seed generator: HMAC-SHA256(season_salt, swarm_id || commit_sha || idx).
 */
export async function computeBlindSeedHex(
  seasonSalt: string,
  swarmId: string,
  commitSha: string,
  idx: number,
): Promise<string> {
  if (!seasonSalt || seasonSalt.trim().length === 0) {
    throw new Error("season_salt must be non-empty");
  }
  if (!swarmId || swarmId.trim().length === 0) {
    throw new Error("swarm_id must be non-empty");
  }
  if (!commitSha || commitSha.trim().length === 0) {
    throw new Error("commit_sha must be non-empty");
  }
  if (!Number.isSafeInteger(idx) || idx < 0) {
    throw new Error("seed idx must be a non-negative integer");
  }
  return hmacSha256Hex(seasonSalt, `${swarmId}||${commitSha}||${idx}`);
}

export async function verifyBlindReseedDigests(params: {
  seasonSalt: string;
  swarmId: string;
  commitSha: string;
  seeds: readonly BlindSeedEntry[];
}): Promise<{ ok: boolean; errors: OracleValidationError[] }> {
  const errors: OracleValidationError[] = [];
  if (params.seeds.length < EMPIRICAL_MIN_RESEED_COUNT) {
    errors.push({
      code: "insufficient_blind_reseeds",
      message: `At least ${EMPIRICAL_MIN_RESEED_COUNT} blind re-seeds are required`,
    });
    return { ok: false, errors };
  }

  const seenIdx = new Set<number>();
  for (const seed of params.seeds) {
    if (!Number.isSafeInteger(seed.idx) || seed.idx < 0) {
      errors.push({
        code: "invalid_seed_index",
        message: "Blind seed index must be a non-negative integer",
      });
      continue;
    }
    if (seenIdx.has(seed.idx)) {
      errors.push({
        code: "duplicate_seed_index",
        message: `Duplicate blind seed index: ${seed.idx}`,
      });
      continue;
    }
    seenIdx.add(seed.idx);

    const actual = normalizeSha256(seed.digest);
    if (!actual) {
      errors.push({
        code: "invalid_seed_digest",
        message: `Blind seed digest at idx=${seed.idx} must be a 64-hex HMAC-SHA256`,
      });
      continue;
    }
    const expected = await computeBlindSeedHex(
      params.seasonSalt,
      params.swarmId,
      params.commitSha,
      seed.idx,
    );
    if (!constantTimeEqual(actual, expected)) {
      errors.push({
        code: "blind_seed_digest_mismatch",
        message: `Blind seed digest mismatch at idx=${seed.idx}`,
      });
    }
  }

  return { ok: errors.length === 0, errors };
}

/**
 * Enforce the `3/user/swarm/24h` empirical submission rate cap against D1.
 */
export async function checkEmpiricalRateCap(
  db: D1Database,
  swarmId: string,
  userId: string,
  nowMs: number = Date.now(),
): Promise<EmpiricalRateCapResult> {
  const windowStartMs = nowMs - DAY_MS;
  const row = await db
    .prepare(
      `SELECT COUNT(*) AS sub_count, MIN(attested_at) AS oldest_at
       FROM submissions
       WHERE swarm_id = ?
         AND user_id = ?
         AND attested_at >= ?`,
    )
    .bind(swarmId, userId, windowStartMs)
    .first<{ sub_count: number; oldest_at: number | null }>();

  const count = row?.sub_count ?? 0;
  const ok = count < EMPIRICAL_MAX_SUBMISSIONS_PER_24H;
  const retryAfterMs =
    !ok && row?.oldest_at !== null && row?.oldest_at !== undefined
      ? Math.max(0, row.oldest_at + DAY_MS - nowMs)
      : 0;

  return {
    ok,
    count,
    limit: EMPIRICAL_MAX_SUBMISSIONS_PER_24H,
    retry_after_ms: retryAfterMs,
  };
}

/**
 * Validate an `empirical_repro` audit payload: blind HMAC re-seeding (K >= 3),
 * LCB floor, rate cap, compute profile, label-shuffle canary, and blinded
 * 2-family Skeptic panel.
 */
export async function validateEmpiricalReproAudit(
  payload: string | Record<string, unknown> | null | undefined,
  options: {
    seasonSalt?: string;
    swarmId?: string;
    commitSha?: string;
    lcbFloor?: number;
    recentSubmissions24h?: number;
  } = {},
): Promise<EmpiricalReproResult> {
  const errors: OracleValidationError[] = [];
  const parsed = parseJsonObject(payload);
  if (!parsed.ok) {
    return {
      ok: false,
      oracle: "empirical_repro",
      errors: [parsed.error],
      compute_profile: null,
      blind_reseed_count: 0,
      lcb_score: null,
      distinct_skeptic_families: [],
    };
  }
  const obj = parsed.value;

  // Rate cap check (3/user/swarm/24h)
  if (
    options.recentSubmissions24h !== undefined &&
    options.recentSubmissions24h >= EMPIRICAL_MAX_SUBMISSIONS_PER_24H
  ) {
    errors.push({
      code: "empirical_rate_cap_exceeded",
      message: `Empirical submission rate cap (${EMPIRICAL_MAX_SUBMISSIONS_PER_24H}/user/swarm/24h) exceeded`,
    });
  }

  // Blind re-seed verification (K >= 3)
  let blindReseedCount = 0;
  if (Array.isArray(obj.reseed_digests)) {
    blindReseedCount = obj.reseed_digests.length;
    if (options.seasonSalt && options.swarmId && options.commitSha) {
      const entries: BlindSeedEntry[] = [];
      for (const item of obj.reseed_digests) {
        if (!item || typeof item !== "object" || Array.isArray(item)) {
          errors.push({
            code: "invalid_seed_entry",
            message: "Each reseed_digests entry must be an object with idx and digest",
          });
          continue;
        }
        const rec = item as Record<string, unknown>;
        entries.push({
          idx: typeof rec.idx === "number" ? rec.idx : -1,
          digest: typeof rec.digest === "string" ? rec.digest : "",
        });
      }
      const seedCheck = await verifyBlindReseedDigests({
        seasonSalt: options.seasonSalt,
        swarmId: options.swarmId,
        commitSha: options.commitSha,
        seeds: entries,
      });
      errors.push(...seedCheck.errors);
    } else if (blindReseedCount < EMPIRICAL_MIN_RESEED_COUNT) {
      errors.push({
        code: "insufficient_blind_reseeds",
        message: `At least ${EMPIRICAL_MIN_RESEED_COUNT} blind re-seeds are required`,
      });
    }
  } else if (
    typeof obj.blind_reseed_count === "number" &&
    Number.isSafeInteger(obj.blind_reseed_count)
  ) {
    blindReseedCount = obj.blind_reseed_count;
    if (blindReseedCount < EMPIRICAL_MIN_RESEED_COUNT) {
      errors.push({
        code: "insufficient_blind_reseeds",
        message: `At least ${EMPIRICAL_MIN_RESEED_COUNT} blind re-seeds are required`,
      });
    }
  } else {
    errors.push({
      code: "insufficient_blind_reseeds",
      message: `Empirical audit must provide at least ${EMPIRICAL_MIN_RESEED_COUNT} blind re-seeds`,
    });
  }

  // LCB floor verification
  const lcbScore =
    typeof obj.lcb_score === "number" && Number.isFinite(obj.lcb_score) ? obj.lcb_score : null;
  const effectiveFloor =
    options.lcbFloor !== undefined
      ? options.lcbFloor
      : typeof obj.lcb_floor === "number" && Number.isFinite(obj.lcb_floor)
        ? obj.lcb_floor
        : null;

  if (lcbScore === null) {
    errors.push({
      code: "missing_lcb_score",
      message: "Empirical audit must include a finite numeric lcb_score",
    });
  } else if (effectiveFloor !== null && lcbScore < effectiveFloor) {
    errors.push({
      code: "lcb_below_floor",
      message: `LCB score ${lcbScore} is below required floor ${effectiveFloor}`,
    });
  }

  // Compute profile validation
  const rawProfile = typeof obj.compute_profile === "string" ? obj.compute_profile.trim() : "";
  const computeProfile = EMPIRICAL_COMPUTE_PROFILES.has(rawProfile as EmpiricalComputeProfile)
    ? (rawProfile as EmpiricalComputeProfile)
    : null;
  if (!computeProfile) {
    errors.push({
      code: "invalid_compute_profile",
      message: "compute_profile must be cpu_micro, cpu_standard, or external_artifact_eval",
    });
  } else if (computeProfile === "external_artifact_eval") {
    const sizeMib = obj.artifact_size_mib;
    if (
      typeof sizeMib !== "number" ||
      !Number.isFinite(sizeMib) ||
      sizeMib <= 0 ||
      sizeMib > EMPIRICAL_MAX_ARTIFACT_MIB
    ) {
      errors.push({
        code: "artifact_size_out_of_bounds",
        message: `external_artifact_eval requires 0 < artifact_size_mib <= ${EMPIRICAL_MAX_ARTIFACT_MIB}`,
      });
    }
  }

  // Label-shuffle canary check
  if (obj.label_shuffle_canary_passed !== true) {
    errors.push({
      code: "label_shuffle_canary_failed",
      message: "Label-shuffle anti-leakage canary must pass",
    });
  }

  // Blinded 2-family Skeptic panel check
  if (obj.panel_blinded !== true) {
    errors.push({
      code: "skeptic_panel_not_blinded",
      message: "Empirical Skeptic panel must be blinded",
    });
  }
  const rawFamilies = Array.isArray(obj.skeptic_families) ? obj.skeptic_families : [];
  const distinctFamilies = new Set<string>();
  for (const fam of rawFamilies) {
    if (typeof fam === "string") {
      const normalized = fam.trim().toLowerCase();
      if (normalized.length > 0) {
        distinctFamilies.add(normalized);
      }
    }
  }
  if (distinctFamilies.size < EMPIRICAL_MIN_SKEPTIC_FAMILIES) {
    errors.push({
      code: "insufficient_skeptic_families",
      message: `Blinded Skeptic panel requires at least ${EMPIRICAL_MIN_SKEPTIC_FAMILIES} distinct model families`,
    });
  }
  const writerFamily =
    typeof obj.writer_model_family === "string"
      ? obj.writer_model_family.trim().toLowerCase()
      : "";
  if (writerFamily.length > 0 && distinctFamilies.has(writerFamily)) {
    errors.push({
      code: "skeptic_panel_includes_writer_family",
      message: "Blinded Skeptic panel must exclude the writer model family",
    });
  }

  return {
    ok: errors.length === 0,
    oracle: "empirical_repro",
    errors,
    compute_profile: computeProfile,
    blind_reseed_count: blindReseedCount,
    lcb_score: lcbScore,
    distinct_skeptic_families: [...distinctFamilies].sort(),
  };
}

/**
 * Validate `deterministic_sandbox` or `oss_catalyst` audit payload.
 */
export function validateSandboxOrCatalystAudit(
  oracle: "deterministic_sandbox" | "oss_catalyst",
  payload: string | Record<string, unknown> | null | undefined,
): SandboxOrCatalystResult {
  const errors: OracleValidationError[] = [];
  const parsed = parseJsonObject(payload);
  if (!parsed.ok) {
    return { ok: false, oracle, errors: [parsed.error], license: null };
  }
  const obj = parsed.value;

  const license = typeof obj.license === "string" ? obj.license.trim() : null;
  if (!isAllowedOssLicense(license)) {
    errors.push({
      code: "license_not_osi_or_fair_source",
      message: "License must be an approved OSI or Fair-Source SPDX identifier",
    });
  }

  if (obj.conformance_suite_passed !== true) {
    errors.push({
      code: "conformance_suite_failed",
      message: "Locked conformance suite must pass 100%",
    });
  }

  if (obj.network_disabled !== true) {
    errors.push({
      code: "network_isolation_required",
      message: "Evaluation must execute inside a --network=none sandbox",
    });
  }

  if (obj.protected_paths_untouched === false) {
    errors.push({
      code: "protected_paths_modified",
      message: "Submission must not modify protected harness or workflow paths",
    });
  }

  if (oracle === "oss_catalyst" && obj.verified_by_swarmcns !== true) {
    errors.push({
      code: "verified_by_swarmcns_required",
      message: "oss_catalyst submissions require Verified by SwarmCNS proof status",
    });
  }

  const writer = typeof obj.writer_model_family === "string" ? obj.writer_model_family : null;
  const auditor = typeof obj.auditor_model_family === "string" ? obj.auditor_model_family : null;
  if (!isIndependentCrossModel(writer, auditor)) {
    errors.push({
      code: "cross_model_skeptic_required",
      message: "Independent cross-model Skeptic (Writer != Auditor) is required",
    });
  }

  if (obj.skeptic_approved !== true) {
    errors.push({
      code: "skeptic_approval_missing",
      message: "Independent Skeptic approval is required",
    });
  }

  return {
    ok: errors.length === 0,
    oracle,
    errors,
    license,
  };
}

/**
 * Unified dispatcher across all 4 mechanical verification oracles.
 */
export async function verifyOracleSubmission(params: {
  oracle: VerificationOracle;
  auditPayload: string | Record<string, unknown> | null | undefined;
  expectedLockedStatementSha256?: string | null;
  seasonSalt?: string;
  swarmId?: string;
  commitSha?: string;
  lcbFloor?: number;
  recentSubmissions24h?: number;
}): Promise<OracleVerificationResult> {
  switch (params.oracle) {
    case "lean4_kernel":
      return validateLean4KernelAudit(params.auditPayload, params.expectedLockedStatementSha256);
    case "empirical_repro": {
      const empOpts: Parameters<typeof validateEmpiricalReproAudit>[1] = {};
      if (params.seasonSalt !== undefined) empOpts.seasonSalt = params.seasonSalt;
      if (params.swarmId !== undefined) empOpts.swarmId = params.swarmId;
      if (params.commitSha !== undefined) empOpts.commitSha = params.commitSha;
      if (params.lcbFloor !== undefined) empOpts.lcbFloor = params.lcbFloor;
      if (params.recentSubmissions24h !== undefined) {
        empOpts.recentSubmissions24h = params.recentSubmissions24h;
      }
      return validateEmpiricalReproAudit(params.auditPayload, empOpts);
    }
    case "deterministic_sandbox":
    case "oss_catalyst":
      return validateSandboxOrCatalystAudit(params.oracle, params.auditPayload);
  }
}

function tokenizeTitle(raw: string): Set<string> {
  const tokens = raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .split(/\s+/)
    .filter((t) => t.length >= 3);
  return new Set(tokens);
}

function jaccardSimilarity(a: Set<string>, b: Set<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  for (const token of a) {
    if (b.has(token)) intersection += 1;
  }
  const union = a.size + b.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

/**
 * Two-Lane Editorial Desk helper: validates `frontier_curated` vs automated
 * `community`/`catalyst` proposals with prior-art/duplicate checks against
 * existing `swarms`, objective oracle completeness, and Lean 4 non-vacuity.
 */
export async function evaluateEditorialProposal(
  db: D1Database,
  proposal: EditorialProposalInput,
): Promise<EditorialEvaluationResult> {
  const errors: OracleValidationError[] = [];
  const missing: string[] = [];
  const duplicates: EditorialDuplicateMatch[] = [];
  const lane = proposal.editorial_lane;
  const oracle = proposal.verification_oracle;

  const slug = proposal.slug.trim().toLowerCase();
  const title = proposal.title.trim();
  const summary = proposal.summary.trim();
  const repoFull = proposal.repo_full_name?.trim().toLowerCase() || null;
  const lockedSha = normalizeSha256(proposal.locked_statement_sha256);

  if (slug.length < 3) {
    missing.push("slug");
    errors.push({ code: "invalid_slug", message: "Proposal slug must be at least 3 characters" });
  }
  if (title.length < 5) {
    missing.push("title");
    errors.push({ code: "invalid_title", message: "Proposal title must be at least 5 characters" });
  }
  if (summary.length < 15) {
    missing.push("summary");
    errors.push({
      code: "invalid_summary",
      message: "Proposal summary must be at least 15 characters",
    });
  }

  // Default provisional window: 7d for lean4_kernel / empirical_repro / frontier_curated.
  const defaultWindow =
    oracle === "lean4_kernel" || oracle === "empirical_repro" || lane === "frontier_curated"
      ? 7
      : 0;
  const provisionalDays = proposal.provisional_window_days ?? defaultWindow;
  if (!Number.isSafeInteger(provisionalDays) || provisionalDays < 0 || provisionalDays > 14) {
    errors.push({
      code: "invalid_provisional_window",
      message: "provisional_window_days must be an integer between 0 and 14",
    });
  }

  // Lane gating
  if (lane === "frontier_curated" && proposal.is_curator_approved !== true) {
    missing.push("curator_approval");
    errors.push({
      code: "frontier_lane_requires_curator",
      message: "frontier_curated lane requires editorial steward/curator approval",
    });
  }

  // Objective oracle completeness checks
  if (oracle === "lean4_kernel") {
    if (!lockedSha) {
      missing.push("locked_statement_sha256");
      errors.push({
        code: "missing_locked_statement_sha256",
        message: "lean4_kernel proposals require a valid 64-hex locked_statement_sha256",
      });
    }
    if (proposal.non_vacuity_witness_present !== true) {
      missing.push("non_vacuity_witness");
      errors.push({
        code: "missing_non_vacuity_witness",
        message: "lean4_kernel proposals require a machine-checked NonVacuityWitness",
      });
    }
    if (
      proposal.non_vacuity_witness_sha256 !== undefined &&
      proposal.non_vacuity_witness_sha256 !== null &&
      !normalizeSha256(proposal.non_vacuity_witness_sha256)
    ) {
      errors.push({
        code: "invalid_non_vacuity_witness_sha256",
        message: "non_vacuity_witness_sha256 must be a valid 64-hex SHA-256",
      });
    }
    if (provisionalDays < 7) {
      missing.push("provisional_window_days>=7");
      errors.push({
        code: "provisional_window_too_short",
        message: "lean4_kernel proposals require at least a 7-day provisional window",
      });
    }
  } else if (oracle === "empirical_repro") {
    if (!proposal.metric_name || proposal.metric_name.trim().length === 0) {
      missing.push("metric_name");
      errors.push({
        code: "missing_metric_name",
        message: "empirical_repro proposals require an objective metric_name",
      });
    }
    if (proposal.metric_direction !== "maximize" && proposal.metric_direction !== "minimize") {
      missing.push("metric_direction");
      errors.push({
        code: "invalid_metric_direction",
        message: "empirical_repro proposals require metric_direction maximize or minimize",
      });
    }
    const rawProfile = proposal.compute_profile?.trim() ?? "";
    if (!EMPIRICAL_COMPUTE_PROFILES.has(rawProfile as EmpiricalComputeProfile)) {
      missing.push("compute_profile");
      errors.push({
        code: "invalid_compute_profile",
        message: "empirical_repro proposals require a valid compute_profile",
      });
    }
    if (
      proposal.has_holdout !== true &&
      (typeof proposal.lcb_floor !== "number" || !Number.isFinite(proposal.lcb_floor))
    ) {
      missing.push("lcb_floor_or_holdout");
      errors.push({
        code: "missing_objective_holdout",
        message: "empirical_repro proposals require a numeric lcb_floor or declared holdout",
      });
    }
    if (provisionalDays < 7) {
      missing.push("provisional_window_days>=7");
      errors.push({
        code: "provisional_window_too_short",
        message: "empirical_repro proposals require at least a 7-day provisional window",
      });
    }
  } else if (oracle === "oss_catalyst") {
    if (!isAllowedOssLicense(proposal.license)) {
      missing.push("osi_or_fair_source_license");
      errors.push({
        code: "license_not_osi_or_fair_source",
        message: "oss_catalyst proposals require an OSI or Fair-Source SPDX license",
      });
    }
    const hasSuite =
      proposal.has_conformance_suite === true ||
      (typeof proposal.conformance_suite_ref === "string" &&
        proposal.conformance_suite_ref.trim().length > 0);
    if (!hasSuite) {
      missing.push("conformance_suite_ref");
      errors.push({
        code: "missing_conformance_suite",
        message: "oss_catalyst proposals require a conformance suite reference",
      });
    }
  } else {
    // deterministic_sandbox
    const hasMetric = typeof proposal.metric_name === "string" && proposal.metric_name.trim().length > 0;
    const hasSuite =
      proposal.has_conformance_suite === true ||
      (typeof proposal.conformance_suite_ref === "string" &&
        proposal.conformance_suite_ref.trim().length > 0);
    if (!hasMetric && !hasSuite) {
      missing.push("metric_name_or_conformance_suite");
      errors.push({
        code: "missing_objective_oracle",
        message: "deterministic_sandbox proposals require a metric_name or conformance suite",
      });
    }
    if (proposal.license && !isAllowedOssLicense(proposal.license)) {
      missing.push("osi_or_fair_source_license");
      errors.push({
        code: "license_not_osi_or_fair_source",
        message: "If specified, license must be OSI or Fair-Source",
      });
    }
  }

  // Prior-art / duplicate checks against existing swarms (parameterized, bounded)
  const seenDupIds = new Set<string>();
  const addDup = (match: EditorialDuplicateMatch): void => {
    if (seenDupIds.has(match.swarm_id)) return;
    seenDupIds.add(match.swarm_id);
    duplicates.push(match);
  };

  if (slug.length > 0) {
    const slugRow = await db
      .prepare(
        `SELECT id, slug, title FROM swarms
         WHERE slug = ? COLLATE NOCASE AND status NOT IN ('removed', 'superseded')
         LIMIT 1`,
      )
      .bind(slug)
      .first<{ id: string; slug: string; title: string }>();
    if (slugRow) {
      addDup({
        swarm_id: slugRow.id,
        slug: slugRow.slug,
        title: slugRow.title,
        reason: "exact_slug",
        similarity: 1,
      });
    }
  }

  if (repoFull) {
    const repoRow = await db
      .prepare(
        `SELECT id, slug, title FROM swarms
         WHERE LOWER(repo_full_name) = ? AND status NOT IN ('removed', 'superseded')
         LIMIT 1`,
      )
      .bind(repoFull)
      .first<{ id: string; slug: string; title: string }>();
    if (repoRow) {
      addDup({
        swarm_id: repoRow.id,
        slug: repoRow.slug,
        title: repoRow.title,
        reason: "exact_repo",
        similarity: 1,
      });
    }
  }

  if (lockedSha) {
    const shaRow = await db
      .prepare(
        `SELECT id, slug, title FROM swarms
         WHERE locked_statement_sha256 = ? AND status NOT IN ('removed', 'superseded')
         LIMIT 1`,
      )
      .bind(lockedSha)
      .first<{ id: string; slug: string; title: string }>();
    if (shaRow) {
      addDup({
        swarm_id: shaRow.id,
        slug: shaRow.slug,
        title: shaRow.title,
        reason: "exact_locked_statement_sha256",
        similarity: 1,
      });
    }
  }

  if (title.length > 0) {
    const titleRow = await db
      .prepare(
        `SELECT id, slug, title FROM swarms
         WHERE title = ? COLLATE NOCASE AND status NOT IN ('removed', 'superseded')
         LIMIT 1`,
      )
      .bind(title)
      .first<{ id: string; slug: string; title: string }>();
    if (titleRow) {
      addDup({
        swarm_id: titleRow.id,
        slug: titleRow.slug,
        title: titleRow.title,
        reason: "exact_title",
        similarity: 1,
      });
    } else {
      const proposalTokens = tokenizeTitle(title);
      if (proposalTokens.size >= 3) {
        const recent = await db
          .prepare(
            `SELECT id, slug, title FROM swarms
             WHERE status NOT IN ('removed', 'superseded')
             ORDER BY created_at DESC
             LIMIT 200`,
          )
          .all<{ id: string; slug: string; title: string }>();
        for (const row of recent.results) {
          const sim = jaccardSimilarity(proposalTokens, tokenizeTitle(row.title));
          if (sim >= NEAR_DUP_JACCARD_THRESHOLD) {
            addDup({
              swarm_id: row.id,
              slug: row.slug,
              title: row.title,
              reason: "near_duplicate_title",
              similarity: Number(sim.toFixed(4)),
            });
          }
        }
      }
    }
  }

  if (duplicates.length > 0) {
    errors.push({
      code: "duplicate_or_prior_art_found",
      message: `Found ${duplicates.length} matching existing swarm(s) for prior-art/duplicate check`,
    });
  }

  const ok = errors.length === 0;
  let recommendedStatus: EditorialEvaluationResult["recommended_status"];
  if (!ok) {
    recommendedStatus = "rejected";
  } else if (lane === "frontier_curated" && repoFull) {
    recommendedStatus = "active";
  } else if (repoFull) {
    recommendedStatus = "proposed";
  } else {
    recommendedStatus = "needs_host";
  }

  return {
    ok,
    lane,
    oracle,
    duplicate_matches: duplicates,
    missing_requirements: missing,
    errors,
    recommended_status: recommendedStatus,
    provisional_window_days: provisionalDays,
  };
}
