// SPDX-License-Identifier: Apache-2.0
/**
 * Strict, prototype-pollution-safe validators and parsers for Hub v1.3
 * declarative `topology_preset`, advisory `micro_swarm_rubric`, and read-only
 * Stage-2 `micro_swarm_telemetry` metadata.
 *
 * All micro-swarm rubric and telemetry fields are strictly advisory-only
 * (`advisory_only: true`, zero Cred effect).
 */

export const TOPOLOGY_PRESETS = [
  "peer_to_peer_groups",
  "hierarchical",
  "debate",
  "relay",
  "custom",
] as const;

export type TopologyPreset = (typeof TOPOLOGY_PRESETS)[number];

export const VALID_TOPOLOGY_PRESETS: ReadonlySet<string> = Object.freeze(
  new Set<string>(TOPOLOGY_PRESETS),
);

export const MICRO_SWARM_PRIMITIVES = ["duel_par", "rubric_judge"] as const;

export type MicroSwarmPrimitive = (typeof MICRO_SWARM_PRIMITIVES)[number];

export const VALID_MICRO_SWARM_PRIMITIVES: ReadonlySet<string> = Object.freeze(
  new Set<string>(MICRO_SWARM_PRIMITIVES),
);

export const MAX_RUBRIC_CRITERIA = 16;
export const MAX_RUBRIC_CRITERION_LEN = 120;
export const DEFAULT_MAX_USD_PER_BURST = 0.25;
export const MAX_USD_PER_BURST_CAP = 5;

const FORBIDDEN_KEYS: ReadonlySet<string> = Object.freeze(
  new Set<string>(["__proto__", "constructor", "prototype"]),
);

const ALLOWED_RUBRIC_KEYS: ReadonlySet<string> = Object.freeze(
  new Set<string>(["primitive", "criteria", "max_usd_per_burst", "advisory_only"]),
);

const ALLOWED_TELEMETRY_KEYS: ReadonlySet<string> = Object.freeze(
  new Set<string>([
    "primitive",
    "prefix_cache_hit_pct",
    "affinity_stickiness_pct",
    "prompt_tokens_saved",
    "failover_count",
    "burst_runs",
    "advisory_only",
    "updated_at",
  ]),
);

const CONTROL_AND_BIDI_RE = /[\u0000-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069\u061C\u{E0000}-\u{E007F}]/u;

export interface MicroSwarmRubric {
  primitive: MicroSwarmPrimitive;
  criteria: string[];
  max_usd_per_burst: number;
  advisory_only: true;
}

export interface MicroSwarmTelemetry {
  primitive: MicroSwarmPrimitive;
  prefix_cache_hit_pct: number | null;
  affinity_stickiness_pct: number | null;
  prompt_tokens_saved: number;
  failover_count: number;
  burst_runs: number;
  advisory_only: true;
  updated_at: number | null;
}

export class MicroSwarmMetaError extends Error {
  readonly status: 400 | 422;
  readonly code: string;

  constructor(status: 400 | 422, code: string, message: string) {
    super(message);
    this.name = "MicroSwarmMetaError";
    this.status = status;
    this.code = code;
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  errorCode: string,
  label: string,
): void {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new MicroSwarmMetaError(
        422,
        errorCode,
        `Forbidden key '${key}' in ${label}`,
      );
    }
    if (!allowed.has(key)) {
      throw new MicroSwarmMetaError(
        422,
        errorCode,
        `Unknown key '${key}' in ${label}`,
      );
    }
  }
}

function parsePct(value: unknown, field: string, errorCode: string): number | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 100) {
    throw new MicroSwarmMetaError(
      422,
      errorCode,
      `${field} must be a finite number between 0 and 100`,
    );
  }
  return Math.round(value * 100) / 100;
}

function parseNonNegInt(value: unknown, field: string, errorCode: string): number {
  if (value === undefined || value === null) return 0;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new MicroSwarmMetaError(
      422,
      errorCode,
      `${field} must be a non-negative integer`,
    );
  }
  return value;
}

function parseUpdatedAt(value: unknown, defaultMs?: number): number | null {
  if (value === undefined || value === null) {
    return defaultMs !== undefined ? defaultMs : null;
  }
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) {
    return value;
  }
  if (typeof value === "string" && value.trim().length > 0 && value.trim().length <= 64) {
    const parsed = Date.parse(value.trim());
    if (Number.isFinite(parsed) && parsed >= 0) {
      return parsed;
    }
  }
  throw new MicroSwarmMetaError(
    422,
    "invalid_micro_swarm_telemetry",
    "micro_swarm_telemetry.updated_at must be a non-negative epoch ms integer or valid ISO timestamp",
  );
}

export function validateTopologyPreset(raw: unknown): TopologyPreset | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") {
    throw new MicroSwarmMetaError(
      422,
      "invalid_topology_preset",
      "topology_preset must be a string",
    );
  }
  const normalized = raw.trim();
  if (!VALID_TOPOLOGY_PRESETS.has(normalized)) {
    throw new MicroSwarmMetaError(
      422,
      "invalid_topology_preset",
      `topology_preset must be one of: ${TOPOLOGY_PRESETS.join(", ")}`,
    );
  }
  return normalized as TopologyPreset;
}

export function validateMicroSwarmRubric(raw: unknown): MicroSwarmRubric | null {
  if (raw === undefined || raw === null) return null;
  if (!isPlainRecord(raw)) {
    throw new MicroSwarmMetaError(
      422,
      "invalid_micro_swarm_rubric",
      "micro_swarm_rubric must be an object",
    );
  }
  assertAllowedKeys(raw, ALLOWED_RUBRIC_KEYS, "invalid_micro_swarm_rubric", "micro_swarm_rubric");

  if (raw.advisory_only !== undefined && raw.advisory_only !== true) {
    throw new MicroSwarmMetaError(
      422,
      "invalid_micro_swarm_rubric",
      "micro_swarm_rubric.advisory_only must be true",
    );
  }

  let primitive: MicroSwarmPrimitive = "rubric_judge";
  if (raw.primitive !== undefined && raw.primitive !== null) {
    if (typeof raw.primitive !== "string" || !VALID_MICRO_SWARM_PRIMITIVES.has(raw.primitive.trim())) {
      throw new MicroSwarmMetaError(
        422,
        "invalid_micro_swarm_rubric",
        `micro_swarm_rubric.primitive must be one of: ${MICRO_SWARM_PRIMITIVES.join(", ")}`,
      );
    }
    primitive = raw.primitive.trim() as MicroSwarmPrimitive;
  }

  let maxUsd = DEFAULT_MAX_USD_PER_BURST;
  if (raw.max_usd_per_burst !== undefined && raw.max_usd_per_burst !== null) {
    if (
      typeof raw.max_usd_per_burst !== "number" ||
      !Number.isFinite(raw.max_usd_per_burst) ||
      raw.max_usd_per_burst < 0 ||
      raw.max_usd_per_burst > MAX_USD_PER_BURST_CAP
    ) {
      throw new MicroSwarmMetaError(
        422,
        "invalid_micro_swarm_rubric",
        `micro_swarm_rubric.max_usd_per_burst must be a finite number between 0 and ${MAX_USD_PER_BURST_CAP}`,
      );
    }
    maxUsd = raw.max_usd_per_burst;
  }

  const criteria: string[] = [];
  if (raw.criteria !== undefined && raw.criteria !== null) {
    if (!Array.isArray(raw.criteria)) {
      throw new MicroSwarmMetaError(
        422,
        "invalid_micro_swarm_rubric",
        "micro_swarm_rubric.criteria must be an array of strings",
      );
    }
    if (raw.criteria.length > MAX_RUBRIC_CRITERIA) {
      throw new MicroSwarmMetaError(
        422,
        "invalid_micro_swarm_rubric",
        `micro_swarm_rubric.criteria may contain at most ${MAX_RUBRIC_CRITERIA} items`,
      );
    }
    const seen = new Set<string>();
    for (const item of raw.criteria) {
      if (typeof item !== "string") {
        throw new MicroSwarmMetaError(
          422,
          "invalid_micro_swarm_rubric",
          "micro_swarm_rubric.criteria entries must be strings",
        );
      }
      const trimmed = item.trim();
      if (trimmed.length < 1 || trimmed.length > MAX_RUBRIC_CRITERION_LEN) {
        throw new MicroSwarmMetaError(
          422,
          "invalid_micro_swarm_rubric",
          `micro_swarm_rubric.criteria entries must be 1..${MAX_RUBRIC_CRITERION_LEN} characters`,
        );
      }
      if (CONTROL_AND_BIDI_RE.test(trimmed)) {
        throw new MicroSwarmMetaError(
          422,
          "invalid_micro_swarm_rubric",
          "micro_swarm_rubric.criteria entries must not contain control, C1, BiDi, or Unicode tag characters",
        );
      }
      if (seen.has(trimmed)) {
        throw new MicroSwarmMetaError(
          422,
          "invalid_micro_swarm_rubric",
          "micro_swarm_rubric.criteria entries must be unique",
        );
      }
      seen.add(trimmed);
      criteria.push(trimmed);
    }
  }

  return {
    primitive,
    criteria,
    max_usd_per_burst: maxUsd,
    advisory_only: true,
  };
}

export function validateMicroSwarmTelemetry(
  raw: unknown,
  options?: { defaultUpdatedAtMs?: number },
): MicroSwarmTelemetry | null {
  if (raw === undefined || raw === null) return null;
  if (!isPlainRecord(raw)) {
    throw new MicroSwarmMetaError(
      422,
      "invalid_micro_swarm_telemetry",
      "micro_swarm_telemetry must be an object",
    );
  }
  assertAllowedKeys(
    raw,
    ALLOWED_TELEMETRY_KEYS,
    "invalid_micro_swarm_telemetry",
    "micro_swarm_telemetry",
  );

  if (raw.advisory_only !== undefined && raw.advisory_only !== true) {
    throw new MicroSwarmMetaError(
      422,
      "invalid_micro_swarm_telemetry",
      "micro_swarm_telemetry.advisory_only must be true",
    );
  }

  let primitive: MicroSwarmPrimitive = "rubric_judge";
  if (raw.primitive !== undefined && raw.primitive !== null) {
    if (typeof raw.primitive !== "string" || !VALID_MICRO_SWARM_PRIMITIVES.has(raw.primitive.trim())) {
      throw new MicroSwarmMetaError(
        422,
        "invalid_micro_swarm_telemetry",
        `micro_swarm_telemetry.primitive must be one of: ${MICRO_SWARM_PRIMITIVES.join(", ")}`,
      );
    }
    primitive = raw.primitive.trim() as MicroSwarmPrimitive;
  }

  const prefixCacheHitPct = parsePct(
    raw.prefix_cache_hit_pct,
    "micro_swarm_telemetry.prefix_cache_hit_pct",
    "invalid_micro_swarm_telemetry",
  );
  const affinityStickinessPct = parsePct(
    raw.affinity_stickiness_pct,
    "micro_swarm_telemetry.affinity_stickiness_pct",
    "invalid_micro_swarm_telemetry",
  );
  const promptTokensSaved = parseNonNegInt(
    raw.prompt_tokens_saved,
    "micro_swarm_telemetry.prompt_tokens_saved",
    "invalid_micro_swarm_telemetry",
  );
  const failoverCount = parseNonNegInt(
    raw.failover_count,
    "micro_swarm_telemetry.failover_count",
    "invalid_micro_swarm_telemetry",
  );
  const burstRuns = parseNonNegInt(
    raw.burst_runs,
    "micro_swarm_telemetry.burst_runs",
    "invalid_micro_swarm_telemetry",
  );
  const updatedAt = parseUpdatedAt(raw.updated_at, options?.defaultUpdatedAtMs);

  return {
    primitive,
    prefix_cache_hit_pct: prefixCacheHitPct,
    affinity_stickiness_pct: affinityStickinessPct,
    prompt_tokens_saved: promptTokensSaved,
    failover_count: failoverCount,
    burst_runs: burstRuns,
    advisory_only: true,
    updated_at: updatedAt,
  };
}

export function safeParseMicroSwarmRubricJson(raw: string | null): MicroSwarmRubric | null {
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return validateMicroSwarmRubric(parsed);
  } catch {
    return null;
  }
}

export function safeParseMicroSwarmTelemetryJson(raw: string | null): MicroSwarmTelemetry | null {
  if (!raw) return null;
  try {
    const parsed: unknown = JSON.parse(raw);
    return validateMicroSwarmTelemetry(parsed);
  } catch {
    return null;
  }
}
