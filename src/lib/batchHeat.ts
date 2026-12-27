// SPDX-License-Identifier: Apache-2.0
/**
 * Tier-1 batched PR heat canonical JSON, domain-separated Merkle tree, and
 * envelope verification matching `hub-evaluator/runners/batch_heat/manifest.py`
 * byte-for-byte.
 *
 * Merkle construction (second-preimage resistant):
 *   - Leaf hash:     SHA-256(0x00 || canonical_leaf_json_bytes)
 *   - Internal node: SHA-256(0x01 || left_digest_32b || right_digest_32b)
 *   - Odd-node rule: promotion (NO self-duplication) to prevent [A,B,C] vs [A,B,C,C] collisions.
 *   - Leaf order:    strictly sorted by (pr_number, commit_sha, submission_id).
 *   - Batch bounds:  1 <= entry_count <= 64.
 */

import { bytesToHex, constantTimeEqual, encodeUtf8, sha256Bytes } from "./crypto";

export const BATCH_HEAT_SCHEMA_VERSION = 1;
export const BATCH_HEAT_KIND = "batch_heat_attestation";
export const MIN_HEAT_BATCH_SIZE = 1;
export const MAX_HEAT_BATCH_SIZE = 64;
export const LEAF_DOMAIN_PREFIX = 0x00;
export const NODE_DOMAIN_PREFIX = 0x01;

export const VALID_EVAL_MODES: ReadonlySet<string> = new Set(["fast_gate", "full_bracket"]);
export const VALID_WEIGHT_CLASSES: ReadonlySet<string> = new Set([
  "open",
  "efficiency",
  "local_open_weight",
  "bot_bracket",
]);

const SHA1_HEX_RE = /^[0-9a-f]{40}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SAFE_TOKEN_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const SWARM_SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\/[A-Za-z0-9][A-Za-z0-9._-]*)?$/;

const ENTRY_KEYS = [
  "pr_number",
  "commit_sha",
  "author_github_id",
  "submission_id",
  "eval_sha256",
  "metric_value",
  "passed",
  "weight_class",
  "eval_mode",
  "replay_sha256",
] as const;

const ENTRY_KEY_SET: ReadonlySet<string> = new Set(ENTRY_KEYS);
const REQUIRED_ENTRY_KEYS: readonly string[] = ENTRY_KEYS.filter((k) => k !== "replay_sha256");

const REQUIRED_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  "schema_version",
  "kind",
  "swarm_slug",
  "heat_id",
  "epoch_pack_id",
  "merkle_root",
  "manifest_sha256",
  "entry_count",
  "entries",
  "proofs",
]);

const EXPECTED_PROOF_KEYS: ReadonlySet<string> = new Set([
  "index",
  "pr_number",
  "commit_sha",
  "submission_id",
  "leaf_hash",
  "proof",
]);

export class BatchHeatError extends Error {
  public readonly code: string;

  constructor(message: string, code: string = "invalid_batch_heat") {
    super(message);
    this.name = "BatchHeatError";
    this.code = code;
  }
}

export interface BatchHeatEntry {
  pr_number: number;
  commit_sha: string;
  author_github_id: number;
  submission_id: string;
  eval_sha256: string;
  metric_value: number;
  passed: boolean;
  weight_class: string;
  eval_mode: "fast_gate" | "full_bracket";
  replay_sha256: string | null;
}

export interface MerkleProofStep {
  position: "left" | "right";
  hash: string;
}

export interface BatchHeatProofRecord {
  index: number;
  pr_number: number;
  commit_sha: string;
  submission_id: string;
  leaf_hash: string;
  proof: MerkleProofStep[];
}

export interface BatchHeatEnvelope {
  schema_version: 1;
  kind: typeof BATCH_HEAT_KIND;
  swarm_slug: string;
  heat_id: string;
  epoch_pack_id: string;
  merkle_root: string;
  manifest_sha256: string;
  entry_count: number;
  entries: BatchHeatEntry[];
  proofs: BatchHeatProofRecord[];
}

export interface BatchHeatVerificationResult {
  ok: boolean;
  errors: string[];
  envelope?: BatchHeatEnvelope;
  hasFastGate?: boolean;
  hasDuplicate?: boolean;
  outOfBounds?: boolean;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Compare two strings lexicographically by Unicode code point, matching Python's `str` ordering.
 */
function compareCodePoints(a: string, b: string): number {
  let ia = 0;
  let ib = 0;
  while (ia < a.length && ib < b.length) {
    const ca = a.codePointAt(ia)!;
    const cb = b.codePointAt(ib)!;
    if (ca !== cb) return ca < cb ? -1 : 1;
    ia += ca > 0xffff ? 2 : 1;
    ib += cb > 0xffff ? 2 : 1;
  }
  if (ia < a.length) return 1;
  if (ib < b.length) return -1;
  return 0;
}

/**
 * Escape a JS string identically to Python `json.dumps(..., ensure_ascii=True)`.
 */
function escapeAsciiJsonString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += "\\\\";
    } else if (code === 0x08) {
      out += "\\b";
    } else if (code === 0x0c) {
      out += "\\f";
    } else if (code === 0x0a) {
      out += "\\n";
    } else if (code === 0x0d) {
      out += "\\r";
    } else if (code === 0x09) {
      out += "\\t";
    } else if (code < 0x20 || code >= 0x7f) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += value[i];
    }
  }
  out += '"';
  return out;
}

function normalizeCanonicalNumber(value: number): string {
  if (!Number.isFinite(value)) {
    throw new BatchHeatError("Non-finite number (NaN/Infinity) is not allowed in canonical JSON");
  }
  if (Object.is(value, -0) || value === 0) {
    return "0";
  }
  return JSON.stringify(value);
}

/**
 * Serialize any JSON value deterministically as compact ASCII-escaped canonical JSON,
 * matching Python: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)`.
 */
export function canonicalJsonString(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return normalizeCanonicalNumber(value);
  if (typeof value === "string") return escapeAsciiJsonString(value);
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      parts.push(canonicalJsonString(value[i]));
    }
    return `[${parts.join(",")}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort(compareCodePoints);
    const parts: string[] = [];
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i]!;
      const v = value[k];
      if (v === undefined) continue;
      parts.push(`${escapeAsciiJsonString(k)}:${canonicalJsonString(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new BatchHeatError(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export function canonicalJsonBytes(value: unknown): Uint8Array {
  return encodeUtf8(canonicalJsonString(value));
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function requirePositiveInt(value: unknown, fieldName: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new BatchHeatError(`${fieldName} must be a positive integer`);
  }
  return value;
}

function requireHex(
  value: unknown,
  fieldName: string,
  pattern: RegExp,
  length: number,
): string {
  if (typeof value !== "string") {
    throw new BatchHeatError(`${fieldName} must be a ${length}-char lowercase hex string`);
  }
  const norm = value.trim().toLowerCase();
  if (!pattern.test(norm)) {
    throw new BatchHeatError(`${fieldName} must be a ${length}-char lowercase hex string`);
  }
  return norm;
}

function requireToken(value: unknown, fieldName: string, maxLen: number = 128): string {
  if (typeof value !== "string") {
    throw new BatchHeatError(`${fieldName} must be a non-empty string`);
  }
  const norm = value.trim();
  if (norm.length === 0 || norm.length > maxLen || !SAFE_TOKEN_RE.test(norm)) {
    throw new BatchHeatError(`${fieldName} contains invalid characters or exceeds ${maxLen} chars`);
  }
  return norm;
}

function requireSwarmSlug(value: unknown): string {
  if (typeof value !== "string") {
    throw new BatchHeatError("swarm_slug must be a non-empty string");
  }
  const norm = value.trim();
  if (norm.length === 0 || norm.length > 128 || norm.includes("..") || !SWARM_SLUG_RE.test(norm)) {
    throw new BatchHeatError("swarm_slug must match owner/repo without '..' or invalid characters");
  }
  return norm;
}

export function normalizeFiniteMetric(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new BatchHeatError("metric_value must be a finite number (no NaN/Inf)");
  }
  if (Object.is(value, -0) || value === 0) {
    return 0;
  }
  return value;
}

export function normalizeBatchHeatEntry(raw: unknown): BatchHeatEntry {
  if (!isPlainObject(raw)) {
    throw new BatchHeatError("entry must be a JSON object");
  }
  const keys = Object.keys(raw);
  const extra = keys.filter((k) => !ENTRY_KEY_SET.has(k)).sort();
  if (extra.length > 0) {
    throw new BatchHeatError(`entry contains unexpected keys: ${extra.join(", ")}`);
  }
  const missing = REQUIRED_ENTRY_KEYS.filter((k) => !(k in raw)).sort();
  if (missing.length > 0) {
    throw new BatchHeatError(`entry is missing required keys: ${missing.join(", ")}`);
  }

  const evalModeRaw = typeof raw.eval_mode === "string" ? raw.eval_mode.trim() : "";
  if (!VALID_EVAL_MODES.has(evalModeRaw)) {
    throw new BatchHeatError(
      `eval_mode must be one of fast_gate, full_bracket (got ${JSON.stringify(raw.eval_mode)})`,
    );
  }
  if (typeof raw.passed !== "boolean") {
    throw new BatchHeatError("passed must be a boolean");
  }

  let replaySha256: string | null = null;
  if (raw.replay_sha256 === null || raw.replay_sha256 === undefined) {
    replaySha256 = null;
  } else if (typeof raw.replay_sha256 === "string" && raw.replay_sha256.trim().length === 0) {
    replaySha256 = null;
  } else {
    replaySha256 = requireHex(raw.replay_sha256, "replay_sha256", SHA256_HEX_RE, 64);
  }

  const weightClass = requireToken(raw.weight_class, "weight_class", 64);
  if (!VALID_WEIGHT_CLASSES.has(weightClass)) {
    throw new BatchHeatError(
      `weight_class must be one of open, efficiency, local_open_weight, bot_bracket (got '${weightClass}')`,
    );
  }

  return {
    pr_number: requirePositiveInt(raw.pr_number, "pr_number"),
    commit_sha: requireHex(raw.commit_sha, "commit_sha", SHA1_HEX_RE, 40),
    author_github_id: requirePositiveInt(raw.author_github_id, "author_github_id"),
    submission_id: requireToken(raw.submission_id, "submission_id", 128),
    eval_sha256: requireHex(raw.eval_sha256, "eval_sha256", SHA256_HEX_RE, 64),
    metric_value: normalizeFiniteMetric(raw.metric_value),
    passed: raw.passed,
    weight_class: weightClass,
    eval_mode: evalModeRaw as "fast_gate" | "full_bracket",
    replay_sha256: replaySha256,
  };
}

function entryIsCanonical(raw: Record<string, unknown>, normalized: BatchHeatEntry): boolean {
  const rawKeys = Object.keys(raw);
  if (rawKeys.length !== ENTRY_KEYS.length) return false;
  for (const key of ENTRY_KEYS) {
    if (!(key in raw)) return false;
  }
  if (raw.pr_number !== normalized.pr_number) return false;
  if (raw.commit_sha !== normalized.commit_sha) return false;
  if (raw.author_github_id !== normalized.author_github_id) return false;
  if (raw.submission_id !== normalized.submission_id) return false;
  if (raw.eval_sha256 !== normalized.eval_sha256) return false;
  if (Object.is(raw.metric_value, -0) || raw.metric_value !== normalized.metric_value) return false;
  if (raw.passed !== normalized.passed) return false;
  if (raw.weight_class !== normalized.weight_class) return false;
  if (raw.eval_mode !== normalized.eval_mode) return false;
  if (raw.replay_sha256 !== normalized.replay_sha256) return false;
  return true;
}

function compareEntrySortKey(a: BatchHeatEntry, b: BatchHeatEntry): number {
  if (a.pr_number !== b.pr_number) return a.pr_number < b.pr_number ? -1 : 1;
  const commitCmp = compareCodePoints(a.commit_sha, b.commit_sha);
  if (commitCmp !== 0) return commitCmp;
  return compareCodePoints(a.submission_id, b.submission_id);
}

/**
 * Compute domain-separated leaf digest: SHA-256(0x00 || canonical_leaf_json_bytes).
 */
export async function hashLeaf(entry: BatchHeatEntry | Record<string, unknown>): Promise<string> {
  const payloadBytes = canonicalJsonBytes(entry);
  const input = new Uint8Array(1 + payloadBytes.length);
  input[0] = LEAF_DOMAIN_PREFIX;
  input.set(payloadBytes, 1);
  return bytesToHex(await sha256Bytes(input));
}

/**
 * Compute domain-separated internal node digest: SHA-256(0x01 || left_32b || right_32b).
 */
export async function hashNode(leftHex: string, rightHex: string): Promise<string> {
  const leftNorm = requireHex(leftHex, "left_hash", SHA256_HEX_RE, 64);
  const rightNorm = requireHex(rightHex, "right_hash", SHA256_HEX_RE, 64);
  const input = new Uint8Array(1 + 32 + 32);
  input[0] = NODE_DOMAIN_PREFIX;
  input.set(hexToBytes(leftNorm), 1);
  input.set(hexToBytes(rightNorm), 33);
  return bytesToHex(await sha256Bytes(input));
}

/**
 * Build a binary Merkle tree with odd-node promotion (NO self-duplication).
 */
export async function computeMerkleTree(
  leafHashes: readonly string[],
): Promise<{ merkleRoot: string; proofs: MerkleProofStep[][] }> {
  if (leafHashes.length === 0) {
    throw new BatchHeatError("Cannot build Merkle tree from empty leaf list");
  }

  let level = leafHashes.map((h, idx) =>
    requireHex(h, `leaf_hashes[${idx}]`, SHA256_HEX_RE, 64),
  );
  const proofs: MerkleProofStep[][] = Array.from({ length: level.length }, () => []);
  let groups: number[][] = level.map((_, idx) => [idx]);

  while (level.length > 1) {
    const nextLevel: string[] = [];
    const nextGroups: number[][] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        const leftH = level[i]!;
        const rightH = level[i + 1]!;
        for (const leafIdx of groups[i]!) {
          proofs[leafIdx]!.push({ position: "right", hash: rightH });
        }
        for (const leafIdx of groups[i + 1]!) {
          proofs[leafIdx]!.push({ position: "left", hash: leftH });
        }
        nextLevel.push(await hashNode(leftH, rightH));
        nextGroups.push([...groups[i]!, ...groups[i + 1]!]);
      } else {
        // Odd trailing node promoted unchanged (prevents [A,B,C] vs [A,B,C,C] collision).
        nextLevel.push(level[i]!);
        nextGroups.push(groups[i]!);
      }
    }
    level = nextLevel;
    groups = nextGroups;
  }

  return { merkleRoot: level[0]!, proofs };
}

/**
 * Verify a domain-separated Merkle inclusion proof in constant time.
 */
export async function verifyMerkleProof(
  leafHashHex: string,
  proof: unknown,
  expectedRootHex: string,
): Promise<boolean> {
  let current: string;
  let expected: string;
  try {
    current = requireHex(leafHashHex, "leaf_hash_hex", SHA256_HEX_RE, 64);
    expected = requireHex(expectedRootHex, "expected_root_hex", SHA256_HEX_RE, 64);
  } catch {
    return false;
  }

  if (!Array.isArray(proof)) {
    return false;
  }

  for (const step of proof) {
    if (!isPlainObject(step)) return false;
    const keys = Object.keys(step);
    if (keys.length !== 2 || !("position" in step) || !("hash" in step)) {
      return false;
    }
    const position = step.position;
    if (position !== "left" && position !== "right") {
      return false;
    }
    let siblingNorm: string;
    try {
      siblingNorm = requireHex(step.hash, "sibling_hash", SHA256_HEX_RE, 64);
    } catch {
      return false;
    }
    current =
      position === "left"
        ? await hashNode(siblingNorm, current)
        : await hashNode(current, siblingNorm);
  }

  return constantTimeEqual(current, expected);
}

export async function computeManifestSha256(params: {
  swarmSlug: string;
  heatId: string;
  epochPackId: string;
  merkleRoot: string;
  entries: readonly BatchHeatEntry[];
}): Promise<string> {
  const manifestCore = {
    schema_version: BATCH_HEAT_SCHEMA_VERSION,
    kind: BATCH_HEAT_KIND,
    swarm_slug: params.swarmSlug,
    heat_id: params.heatId,
    epoch_pack_id: params.epochPackId,
    merkle_root: params.merkleRoot,
    entry_count: params.entries.length,
    entries: params.entries,
  };
  return bytesToHex(await sha256Bytes(canonicalJsonBytes(manifestCore)));
}

/**
 * Build a deterministic Tier-1 batch heat Merkle envelope (mirrors `manifest.py`).
 */
export async function buildBatchHeatEnvelope(params: {
  swarm_slug: string;
  heat_id: string;
  epoch_pack_id: string;
  entries: readonly unknown[];
  min_batch_size?: number;
  max_batch_size?: number;
}): Promise<BatchHeatEnvelope> {
  const swarmSlug = requireSwarmSlug(params.swarm_slug);
  const heatId = requireToken(params.heat_id, "heat_id", 128);
  const epochPackId = requireToken(params.epoch_pack_id, "epoch_pack_id", 64);
  const minSize = params.min_batch_size ?? MIN_HEAT_BATCH_SIZE;
  const maxSize = params.max_batch_size ?? MAX_HEAT_BATCH_SIZE;

  if (minSize < MIN_HEAT_BATCH_SIZE || maxSize > MAX_HEAT_BATCH_SIZE || minSize > maxSize) {
    throw new BatchHeatError(
      `batch size bounds must satisfy ${MIN_HEAT_BATCH_SIZE} <= min <= max <= ${MAX_HEAT_BATCH_SIZE}`,
      "batch_size_out_of_bounds",
    );
  }
  if (!Array.isArray(params.entries)) {
    throw new BatchHeatError("entries must be an array");
  }
  if (params.entries.length < minSize || params.entries.length > maxSize) {
    throw new BatchHeatError(
      `entry count ${params.entries.length} outside allowed bounds [${minSize}, ${maxSize}]`,
      "batch_size_out_of_bounds",
    );
  }

  const normalized: BatchHeatEntry[] = [];
  const seenPrCommit = new Set<string>();
  const seenSubmissionIds = new Set<string>();

  for (const raw of params.entries) {
    const entry = normalizeBatchHeatEntry(raw);
    if (entry.eval_mode !== "full_bracket") {
      throw new BatchHeatError(
        `batch heat envelopes require eval_mode='full_bracket', got '${entry.eval_mode}'`,
        "fast_gate_not_ranked_eligible",
      );
    }
    const dedupeKey = `${entry.pr_number}:${entry.commit_sha}`;
    if (seenPrCommit.has(dedupeKey)) {
      throw new BatchHeatError(
        `duplicate (pr_number, commit_sha) entry: (${entry.pr_number}, ${entry.commit_sha})`,
        "duplicate_batch_entry",
      );
    }
    if (seenSubmissionIds.has(entry.submission_id)) {
      throw new BatchHeatError(
        `duplicate submission_id entry: '${entry.submission_id}'`,
        "duplicate_batch_entry",
      );
    }
    seenPrCommit.add(dedupeKey);
    seenSubmissionIds.add(entry.submission_id);
    normalized.push(entry);
  }

  normalized.sort(compareEntrySortKey);

  const leafHashes = await Promise.all(normalized.map((entry) => hashLeaf(entry)));
  const { merkleRoot, proofs: rawProofs } = await computeMerkleTree(leafHashes);
  const manifestSha256 = await computeManifestSha256({
    swarmSlug,
    heatId,
    epochPackId,
    merkleRoot,
    entries: normalized,
  });

  const proofRecords: BatchHeatProofRecord[] = normalized.map((entry, idx) => ({
    index: idx,
    pr_number: entry.pr_number,
    commit_sha: entry.commit_sha,
    submission_id: entry.submission_id,
    leaf_hash: leafHashes[idx]!,
    proof: rawProofs[idx]!,
  }));

  return {
    schema_version: BATCH_HEAT_SCHEMA_VERSION,
    kind: BATCH_HEAT_KIND,
    swarm_slug: swarmSlug,
    heat_id: heatId,
    epoch_pack_id: epochPackId,
    merkle_root: merkleRoot,
    manifest_sha256: manifestSha256,
    entry_count: normalized.length,
    entries: normalized,
    proofs: proofRecords,
  };
}

/**
 * Verify schema, canonical entry form, strict sort order, uniqueness, Merkle root,
 * manifest SHA-256 digest, and every per-entry inclusion proof.
 */
export async function verifyBatchHeatEnvelope(
  envelope: unknown,
): Promise<BatchHeatVerificationResult> {
  const errors: string[] = [];
  let hasFastGate = false;
  let hasDuplicate = false;
  let outOfBounds = false;

  if (!isPlainObject(envelope)) {
    return { ok: false, errors: ["envelope must be a JSON object"] };
  }

  if (envelope.ranked_eligible === false) {
    hasFastGate = true;
    errors.push("ranked_eligible=false envelopes are not eligible for ranked batch attestation");
  }
  if (typeof envelope.eval_mode === "string" && envelope.eval_mode.trim() === "fast_gate") {
    hasFastGate = true;
    errors.push("fast_gate envelopes are not eligible for ranked batch attestation");
  }

  const keys = Object.keys(envelope);
  const missing = [...REQUIRED_ENVELOPE_KEYS].filter((k) => !(k in envelope)).sort();
  if (missing.length > 0) {
    errors.push(`missing required keys: ${missing.join(", ")}`);
  }
  const extra = keys.filter((k) => !REQUIRED_ENVELOPE_KEYS.has(k)).sort();
  if (extra.length > 0) {
    errors.push(`unexpected keys: ${extra.join(", ")}`);
  }
  if (errors.length > 0) {
    return { ok: false, errors, hasFastGate, hasDuplicate, outOfBounds };
  }

  if (envelope.schema_version !== BATCH_HEAT_SCHEMA_VERSION) {
    errors.push(`schema_version must be ${BATCH_HEAT_SCHEMA_VERSION}`);
  }
  if (envelope.kind !== BATCH_HEAT_KIND) {
    errors.push(`kind must be '${BATCH_HEAT_KIND}'`);
  }

  let swarmSlug = "";
  let heatId = "";
  let epochPackId = "";
  let claimedRoot = "";
  let claimedManifest = "";
  try {
    swarmSlug = requireSwarmSlug(envelope.swarm_slug);
  } catch (err) {
    errors.push(err instanceof Error ? err.message : "invalid swarm_slug");
  }
  try {
    heatId = requireToken(envelope.heat_id, "heat_id", 128);
  } catch (err) {
    errors.push(err instanceof Error ? err.message : "invalid heat_id");
  }
  try {
    epochPackId = requireToken(envelope.epoch_pack_id, "epoch_pack_id", 64);
  } catch (err) {
    errors.push(err instanceof Error ? err.message : "invalid epoch_pack_id");
  }
  try {
    claimedRoot = requireHex(envelope.merkle_root, "merkle_root", SHA256_HEX_RE, 64);
  } catch (err) {
    errors.push(err instanceof Error ? err.message : "invalid merkle_root");
  }
  try {
    claimedManifest = requireHex(
      envelope.manifest_sha256,
      "manifest_sha256",
      SHA256_HEX_RE,
      64,
    );
  } catch (err) {
    errors.push(err instanceof Error ? err.message : "invalid manifest_sha256");
  }

  const entryCount = envelope.entry_count;
  const rawEntries = envelope.entries;
  const rawProofs = envelope.proofs;

  if (typeof entryCount !== "number" || !Number.isSafeInteger(entryCount)) {
    errors.push("entry_count must be an integer");
    return { ok: false, errors, hasFastGate, hasDuplicate, outOfBounds };
  }
  if (!Array.isArray(rawEntries) || !Array.isArray(rawProofs)) {
    errors.push("entries and proofs must be JSON arrays");
    return { ok: false, errors, hasFastGate, hasDuplicate, outOfBounds };
  }
  if (entryCount !== rawEntries.length || entryCount !== rawProofs.length) {
    errors.push(
      `entry_count mismatch (entry_count=${entryCount}, entries=${rawEntries.length}, proofs=${rawProofs.length})`,
    );
    return { ok: false, errors, hasFastGate, hasDuplicate, outOfBounds };
  }
  if (entryCount < MIN_HEAT_BATCH_SIZE || entryCount > MAX_HEAT_BATCH_SIZE) {
    outOfBounds = true;
    errors.push(
      `entry_count ${entryCount} outside allowed bounds [${MIN_HEAT_BATCH_SIZE}, ${MAX_HEAT_BATCH_SIZE}]`,
    );
    return { ok: false, errors, hasFastGate, hasDuplicate, outOfBounds };
  }

  const parsedEntries: BatchHeatEntry[] = [];
  const seenPrCommit = new Set<string>();
  const seenSubmissionIds = new Set<string>();
  let prevEntry: BatchHeatEntry | null = null;

  for (let idx = 0; idx < rawEntries.length; idx += 1) {
    const rawEntry = rawEntries[idx];
    let entry: BatchHeatEntry;
    try {
      entry = normalizeBatchHeatEntry(rawEntry);
    } catch (err) {
      errors.push(`entries[${idx}]: ${err instanceof Error ? err.message : "invalid entry"}`);
      continue;
    }
    if (!entryIsCanonical(rawEntry as Record<string, unknown>, entry)) {
      errors.push(`entries[${idx}]: entry is not in canonical form`);
    }
    if (entry.eval_mode !== "full_bracket") {
      hasFastGate = true;
      errors.push(
        `entries[${idx}]: ranked batch heat envelope requires eval_mode='full_bracket', got '${entry.eval_mode}'`,
      );
    }
    const dedupeKey = `${entry.pr_number}:${entry.commit_sha}`;
    if (seenPrCommit.has(dedupeKey)) {
      hasDuplicate = true;
      errors.push(`entries[${idx}]: duplicate (pr_number, commit_sha): (${entry.pr_number}, ${entry.commit_sha})`);
    }
    if (seenSubmissionIds.has(entry.submission_id)) {
      hasDuplicate = true;
      errors.push(`entries[${idx}]: duplicate submission_id: '${entry.submission_id}'`);
    }
    seenPrCommit.add(dedupeKey);
    seenSubmissionIds.add(entry.submission_id);

    if (prevEntry !== null && compareEntrySortKey(entry, prevEntry) <= 0) {
      errors.push(
        `entries[${idx}]: entries must be strictly sorted by (pr_number, commit_sha, submission_id)`,
      );
    }
    prevEntry = entry;
    parsedEntries.push(entry);
  }

  if (errors.length > 0) {
    return { ok: false, errors, hasFastGate, hasDuplicate, outOfBounds };
  }

  const leafHashes = await Promise.all(parsedEntries.map((e) => hashLeaf(e)));
  const { merkleRoot: computedRoot, proofs: computedProofs } =
    await computeMerkleTree(leafHashes);

  if (!constantTimeEqual(computedRoot, claimedRoot)) {
    errors.push(`merkle_root mismatch (expected ${computedRoot}, got ${claimedRoot})`);
  }

  const computedManifest = await computeManifestSha256({
    swarmSlug,
    heatId,
    epochPackId,
    merkleRoot: claimedRoot,
    entries: parsedEntries,
  });
  if (!constantTimeEqual(computedManifest, claimedManifest)) {
    errors.push(`manifest_sha256 mismatch (expected ${computedManifest}, got ${claimedManifest})`);
  }

  const validatedProofs: BatchHeatProofRecord[] = [];
  for (let idx = 0; idx < parsedEntries.length; idx += 1) {
    const entry = parsedEntries[idx]!;
    const proofRec = rawProofs[idx];
    if (!isPlainObject(proofRec)) {
      errors.push(`proofs[${idx}]: invalid proof record schema`);
      continue;
    }
    const proofKeys = Object.keys(proofRec);
    if (
      proofKeys.length !== EXPECTED_PROOF_KEYS.size ||
      proofKeys.some((k) => !EXPECTED_PROOF_KEYS.has(k))
    ) {
      errors.push(`proofs[${idx}]: invalid proof record schema`);
      continue;
    }
    if (proofRec.index !== idx) {
      errors.push(`proofs[${idx}]: index mismatch`);
    }
    if (proofRec.pr_number !== entry.pr_number || proofRec.commit_sha !== entry.commit_sha) {
      errors.push(`proofs[${idx}]: pr_number/commit_sha mismatch`);
    }
    if (proofRec.submission_id !== entry.submission_id) {
      errors.push(`proofs[${idx}]: submission_id mismatch`);
    }
    if (
      typeof proofRec.leaf_hash !== "string" ||
      !constantTimeEqual(proofRec.leaf_hash, leafHashes[idx]!)
    ) {
      errors.push(`proofs[${idx}]: leaf_hash mismatch`);
    }

    const expectedSteps = computedProofs[idx]!;
    const recSteps = proofRec.proof;
    let stepsMatch = Array.isArray(recSteps) && recSteps.length === expectedSteps.length;
    if (stepsMatch && Array.isArray(recSteps)) {
      for (let s = 0; s < expectedSteps.length; s += 1) {
        const rs = recSteps[s];
        const es = expectedSteps[s]!;
        if (
          !isPlainObject(rs) ||
          Object.keys(rs).length !== 2 ||
          rs.position !== es.position ||
          rs.hash !== es.hash
        ) {
          stepsMatch = false;
          break;
        }
      }
    }
    if (!stepsMatch) {
      errors.push(`proofs[${idx}]: proof path does not match canonical Merkle tree`);
    } else if (!(await verifyMerkleProof(proofRec.leaf_hash as string, recSteps, claimedRoot))) {
      errors.push(`proofs[${idx}]: merkle proof verification failed`);
    } else {
      validatedProofs.push({
        index: idx,
        pr_number: entry.pr_number,
        commit_sha: entry.commit_sha,
        submission_id: entry.submission_id,
        leaf_hash: leafHashes[idx]!,
        proof: expectedSteps,
      });
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors, hasFastGate, hasDuplicate, outOfBounds };
  }

  return {
    ok: true,
    errors: [],
    envelope: {
      schema_version: BATCH_HEAT_SCHEMA_VERSION,
      kind: BATCH_HEAT_KIND,
      swarm_slug: swarmSlug,
      heat_id: heatId,
      epoch_pack_id: epochPackId,
      merkle_root: claimedRoot,
      manifest_sha256: claimedManifest,
      entry_count: parsedEntries.length,
      entries: parsedEntries,
      proofs: validatedProofs,
    },
  };
}
