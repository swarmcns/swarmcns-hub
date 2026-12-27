// SPDX-License-Identifier: Apache-2.0
/**
 * SwarmCNS Hub Live Mission Lens (`cns.hub.lens.v1`) validator, R2 storage,
 * and edge-cached read endpoint.
 *
 * Security invariants:
 *   - Strict Tier-1 Declarative ONLY: rejects `sandboxed_iframe`, any HTML/SVG/
 *     script/iframe/object/embed markup, `javascript:`/`vbscript:`/`data:` schemes,
 *     inline `on*=` attributes, BiDi/control chars, and forbidden scope/code keys.
 *   - Hard raw JSON cap: `<= 512 KiB` (`<= 256 KiB` gzipped for uploads).
 *   - Parameterized D1 queries only (zero interpolation in `.prepare()`).
 *   - Zero outbound `fetch()` calls.
 *   - Fail closed: 404 when missing or hidden, 503 when D1/R2 unavailable.
 */

import type { Env } from "../types";
import { encodeUtf8, decodeUtf8Strict, sha256Hex, toArrayBuffer } from "./crypto";
import { jsonWithHeaders } from "./auth";

export const LENS_SCHEMA_VERSION = "cns.hub.lens.v1";
export const MAX_LENS_RAW_BYTES = 512 * 1024;
export const MAX_LENS_GZIP_BYTES = 256 * 1024;
export const MAX_D1_SPARKLINE_POINTS = 64;
export const MAX_LENS_SPARKLINE_POINTS = 256;
export const MAX_LENS_URL_CHARS = 512;
export const LENS_CACHE_CONTROL = "public, max-age=60, stale-while-revalidate=300";

export const VALID_LENS_KINDS = new Set([
  "lean-proof",
  "experiments-search",
  "reasoning-dialectic",
  "frontier",
  "custom-declarative",
] as const);

export type HubLensKind =
  | "lean-proof"
  | "experiments-search"
  | "reasoning-dialectic"
  | "frontier"
  | "custom-declarative";

export const VALID_LENS_FRONTIER_MODES = new Set(["problem_solving", "delivery"]);

export const VALID_LENS_HEADLINE_METRICS = new Set([
  "lemmas_proved",
  "best_metric",
  "resolved_questions",
  "solved_count",
  "cards_done",
  "acceptance_rate",
]);

export const VALID_LENS_BLOCK_TYPES = new Set([
  "kpi_strip",
  "frontier_sparkline",
  "depth_histogram",
  "solution_tree",
  "trajectory_plot",
  "epistemic_feed",
  "gap_ledger",
  "key_value_table",
]);

export const VALID_LENS_EPISTEMIC_MARKS = new Set([
  "kernel",
  "roundtrip",
  "agreement",
  "claim",
]);

export const VALID_LENS_NODE_STATES = new Set([
  "solved",
  "testing",
  "ready",
  "stuck",
  "backtracked",
  "blocked",
]);

export const VALID_LENS_TRAJECTORY_STATUSES = new Set([
  "keep",
  "beam_keep",
  "discard",
  "backtracked",
  "solved",
  "testing",
  "ready",
  "stuck",
  "blocked",
]);

export const VALID_LENS_FEED_ACTS = new Set([
  "question",
  "finding",
  "lemma",
  "refutation",
  "synthesis",
  "stuck",
  "plan",
  "answer",
  "decision",
  "claim",
]);

export const VALID_LENS_FEED_STANCES = new Set(["supports", "disputes"]);

const LENS_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const SAFE_SLUG_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;

const FORBIDDEN_LENS_KEYS = new Set([
  "html",
  "iframe",
  "script",
  "js",
  "code",
  "srcdoc",
  "sandboxed_iframe",
  "scope_id",
  "visible_scopes",
  "viewer_clearance_hash",
  "control_arms",
]);

const FORBIDDEN_MARKUP_RE =
  /(<\s*\/?\s*(?:script|style|iframe|object|embed|svg|img|link|meta|base|form)\b|\b(?:javascript|vbscript|data)\s*:|\bon[a-z]{2,24}\s*=)/i;

const BIDI_CTRL_RE =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;

export class LensValidationError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(code: string, message: string, status = 422) {
    super(message);
    this.name = "LensValidationError";
    this.code = code;
    this.status = status;
  }
}

export interface LensSummaryMetadata {
  lens_kind: HubLensKind;
  headline_value: string;
  headline_label: string;
  sparkline_json: string;
  gap_count: number;
}

export interface ValidatedLensSnapshot {
  snapshot: Record<string, unknown>;
  canonicalBytes: Uint8Array;
  sha256: string;
  meta: LensSummaryMetadata;
}

export function isSafeLensUrl(raw: string): boolean {
  const s = raw.trim();
  if (s.length === 0) return true;
  if (s.length > MAX_LENS_URL_CHARS) return false;
  if (BIDI_CTRL_RE.test(s) || /[\r\n\t]/.test(s)) return false;
  if (s.startsWith("#") || s.startsWith("/")) {
    return !s.startsWith("//");
  }
  if (s.startsWith("./") || s.startsWith("../")) {
    return true;
  }
  try {
    const parsed = new URL(s);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return false;
    }
    if (parsed.username !== "" || parsed.password !== "") {
      return false;
    }
    return parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

export function lensR2KeyForSlug(slug: string): string {
  const parts = slug
    .trim()
    .toLowerCase()
    .split("/")
    .filter((p) => p.length > 0);
  if (parts.length === 0 || parts.length > 2) {
    throw new LensValidationError("invalid_swarm_slug", "Invalid swarm slug for lens storage", 400);
  }
  for (const part of parts) {
    if (part.includes("..") || !SAFE_SLUG_SEGMENT_RE.test(part)) {
      throw new LensValidationError("invalid_swarm_slug", "Unsafe swarm slug segment for lens storage", 400);
    }
  }
  return `lenses/${parts.join("/")}/latest.json`;
}

export function lensHistoryR2KeyForSlug(slug: string, timestampMs: number, sha256: string): string {
  const base = lensR2KeyForSlug(slug).replace(/\/latest\.json$/, "");
  const shortSha = sha256.toLowerCase().slice(0, 12);
  return `${base}/history/${Math.floor(timestampMs)}-${shortSha}.json`;
}

function assertCleanValue(value: unknown, pathLabel: string, depth: number): void {
  if (depth > 16) {
    throw new LensValidationError("invalid_lens_payload", `Excessive nesting at ${pathLabel}`);
  }
  if (typeof value === "string") {
    if (BIDI_CTRL_RE.test(value)) {
      throw new LensValidationError(
        "invalid_lens_payload",
        `Forbidden BiDi or control character at ${pathLabel}`,
      );
    }
    if (FORBIDDEN_MARKUP_RE.test(value)) {
      throw new LensValidationError(
        "invalid_lens_payload",
        `Forbidden HTML/script/iframe markup at ${pathLabel}`,
      );
    }
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new LensValidationError("invalid_lens_payload", `Non-finite number at ${pathLabel}`);
    }
    return;
  }
  if (typeof value === "boolean" || value === null) {
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertCleanValue(value[i], `${pathLabel}[${i}]`, depth + 1);
    }
    return;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    for (const [k, v] of Object.entries(obj)) {
      if (FORBIDDEN_LENS_KEYS.has(k)) {
        throw new LensValidationError(
          "invalid_lens_payload",
          `Forbidden key '${k}' in Tier-1 Declarative lens snapshot at ${pathLabel}`,
        );
      }
      if (k === "kind" && v === "sandboxed_iframe") {
        throw new LensValidationError(
          "invalid_lens_payload",
          "Tier-2 sandboxed_iframe lenses are forbidden on public Hub",
        );
      }
      if (k === "href" && typeof v === "string" && !isSafeLensUrl(v)) {
        throw new LensValidationError(
          "invalid_lens_payload",
          `Unsafe href URL at ${pathLabel}.href`,
        );
      }
      assertCleanValue(v, `${pathLabel}.${k}`, depth + 1);
    }
    return;
  }
  throw new LensValidationError("invalid_lens_payload", `Unsupported value type at ${pathLabel}`);
}

export function extractLensMetadata(snapshot: Record<string, unknown>): LensSummaryMetadata {
  const lensKind = snapshot.lens_kind as HubLensKind;
  const headlineValue = String(snapshot.headline_value ?? "").slice(0, 64);
  const headlineLabel = String(snapshot.headline_label ?? "").slice(0, 80);
  const gapCount = Math.max(0, Math.floor(Number(snapshot.gap_count) || 0));
  const rawSpark = Array.isArray(snapshot.sparkline) ? snapshot.sparkline : [];
  const numericSpark = rawSpark
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v))
    .slice(-MAX_D1_SPARKLINE_POINTS);
  return {
    lens_kind: lensKind,
    headline_value: headlineValue,
    headline_label: headlineLabel,
    sparkline_json: JSON.stringify(numericSpark),
    gap_count: gapCount,
  };
}

/**
 * Strictly validate a parsed `cns.hub.lens.v1` JSON payload (Tier-1 Declarative ONLY, `<= 512 KiB`).
 */
export async function validateHubLensPayload(rawInput: unknown): Promise<ValidatedLensSnapshot> {
  if (!rawInput || typeof rawInput !== "object" || Array.isArray(rawInput)) {
    throw new LensValidationError("invalid_lens_payload", "Lens snapshot must be a JSON object");
  }
  const obj = rawInput as Record<string, unknown>;

  if (obj.schema_version !== LENS_SCHEMA_VERSION) {
    throw new LensValidationError(
      "invalid_lens_payload",
      `schema_version must be '${LENS_SCHEMA_VERSION}'`,
    );
  }

  const lensId = typeof obj.lens_id === "string" ? obj.lens_id : "";
  if (!lensId || lensId.includes("..") || !LENS_ID_RE.test(lensId)) {
    throw new LensValidationError("invalid_lens_payload", `Invalid lens_id: '${lensId}'`);
  }

  if (typeof obj.lens_kind !== "string" || !VALID_LENS_KINDS.has(obj.lens_kind as HubLensKind)) {
    throw new LensValidationError("invalid_lens_payload", "Invalid lens_kind");
  }

  if (
    typeof obj.frontier_mode !== "string" ||
    !VALID_LENS_FRONTIER_MODES.has(obj.frontier_mode)
  ) {
    throw new LensValidationError("invalid_lens_payload", "Invalid frontier_mode");
  }

  if (
    typeof obj.headline_metric !== "string" ||
    !VALID_LENS_HEADLINE_METRICS.has(obj.headline_metric)
  ) {
    throw new LensValidationError("invalid_lens_payload", "Invalid headline_metric");
  }

  for (const field of ["headline_label", "headline_value", "generated_at"] as const) {
    if (typeof obj[field] !== "string") {
      throw new LensValidationError("invalid_lens_payload", `${field} must be a string`);
    }
  }
  if ((obj.headline_label as string).length > 120) {
    throw new LensValidationError("invalid_lens_payload", "headline_label exceeds max length");
  }
  if ((obj.headline_value as string).length > 64) {
    throw new LensValidationError("invalid_lens_payload", "headline_value exceeds max length");
  }

  if (typeof obj.truncated !== "boolean") {
    throw new LensValidationError("invalid_lens_payload", "truncated must be a boolean");
  }

  if (
    typeof obj.gap_count !== "number" ||
    !Number.isSafeInteger(obj.gap_count) ||
    obj.gap_count < 0
  ) {
    throw new LensValidationError("invalid_lens_payload", "gap_count must be a non-negative integer");
  }

  if (!Array.isArray(obj.sparkline) || obj.sparkline.length > MAX_LENS_SPARKLINE_POINTS) {
    throw new LensValidationError(
      "invalid_lens_payload",
      `sparkline must be an array of at most ${MAX_LENS_SPARKLINE_POINTS} finite numbers`,
    );
  }
  for (let i = 0; i < obj.sparkline.length; i += 1) {
    const v = obj.sparkline[i];
    if (typeof v !== "number" || !Number.isFinite(v)) {
      throw new LensValidationError("invalid_lens_payload", `sparkline[${i}] must be a finite number`);
    }
  }

  if (
    !obj.epistemic_counts ||
    typeof obj.epistemic_counts !== "object" ||
    Array.isArray(obj.epistemic_counts)
  ) {
    throw new LensValidationError("invalid_lens_payload", "epistemic_counts must be an object");
  }
  const ep = obj.epistemic_counts as Record<string, unknown>;
  for (const mk of VALID_LENS_EPISTEMIC_MARKS) {
    const mv = ep[mk];
    if (typeof mv !== "number" || !Number.isSafeInteger(mv) || mv < 0) {
      throw new LensValidationError(
        "invalid_lens_payload",
        `epistemic_counts.${mk} must be a non-negative integer`,
      );
    }
  }

  if (!Array.isArray(obj.blocks)) {
    throw new LensValidationError("invalid_lens_payload", "blocks must be an array");
  }
  for (let bIdx = 0; bIdx < obj.blocks.length; bIdx += 1) {
    const block = obj.blocks[bIdx];
    if (!block || typeof block !== "object" || Array.isArray(block)) {
      throw new LensValidationError("invalid_lens_payload", `blocks[${bIdx}] must be an object`);
    }
    const bObj = block as Record<string, unknown>;
    const bType = bObj.type;
    if (typeof bType !== "string" || !VALID_LENS_BLOCK_TYPES.has(bType)) {
      throw new LensValidationError(
        "invalid_lens_payload",
        `blocks[${bIdx}].type is not an allowed Tier-1 Declarative primitive`,
      );
    }

    if (bType === "solution_tree" && Array.isArray(bObj.nodes)) {
      for (let j = 0; j < bObj.nodes.length; j += 1) {
        const node = bObj.nodes[j] as Record<string, unknown> | null;
        if (!node || typeof node !== "object") {
          throw new LensValidationError("invalid_lens_payload", `blocks[${bIdx}].nodes[${j}] invalid`);
        }
        if (typeof node.state !== "string" || !VALID_LENS_NODE_STATES.has(node.state)) {
          throw new LensValidationError("invalid_lens_payload", `blocks[${bIdx}].nodes[${j}].state invalid`);
        }
        if (
          typeof node.epistemic_mark !== "string" ||
          !VALID_LENS_EPISTEMIC_MARKS.has(node.epistemic_mark)
        ) {
          throw new LensValidationError(
            "invalid_lens_payload",
            `blocks[${bIdx}].nodes[${j}].epistemic_mark invalid`,
          );
        }
      }
    } else if (bType === "trajectory_plot" && Array.isArray(bObj.points)) {
      for (let j = 0; j < bObj.points.length; j += 1) {
        const pt = bObj.points[j] as Record<string, unknown> | null;
        if (!pt || typeof pt !== "object") {
          throw new LensValidationError("invalid_lens_payload", `blocks[${bIdx}].points[${j}] invalid`);
        }
        if (typeof pt.status !== "string" || !VALID_LENS_TRAJECTORY_STATUSES.has(pt.status)) {
          throw new LensValidationError("invalid_lens_payload", `blocks[${bIdx}].points[${j}].status invalid`);
        }
        if (
          typeof pt.epistemic_mark !== "string" ||
          !VALID_LENS_EPISTEMIC_MARKS.has(pt.epistemic_mark)
        ) {
          throw new LensValidationError(
            "invalid_lens_payload",
            `blocks[${bIdx}].points[${j}].epistemic_mark invalid`,
          );
        }
      }
    } else if (bType === "epistemic_feed" && Array.isArray(bObj.entries)) {
      for (let j = 0; j < bObj.entries.length; j += 1) {
        const ent = bObj.entries[j] as Record<string, unknown> | null;
        if (!ent || typeof ent !== "object") {
          throw new LensValidationError("invalid_lens_payload", `blocks[${bIdx}].entries[${j}] invalid`);
        }
        if (typeof ent.act !== "string" || !VALID_LENS_FEED_ACTS.has(ent.act)) {
          throw new LensValidationError("invalid_lens_payload", `blocks[${bIdx}].entries[${j}].act invalid`);
        }
        if (
          typeof ent.epistemic_mark !== "string" ||
          !VALID_LENS_EPISTEMIC_MARKS.has(ent.epistemic_mark)
        ) {
          throw new LensValidationError(
            "invalid_lens_payload",
            `blocks[${bIdx}].entries[${j}].epistemic_mark invalid`,
          );
        }
        if (
          ent.stance !== undefined &&
          (typeof ent.stance !== "string" || !VALID_LENS_FEED_STANCES.has(ent.stance))
        ) {
          throw new LensValidationError(
            "invalid_lens_payload",
            `blocks[${bIdx}].entries[${j}].stance invalid`,
          );
        }
      }
    } else if (bType === "gap_ledger" && Array.isArray(bObj.gaps)) {
      for (let j = 0; j < bObj.gaps.length; j += 1) {
        const gap = bObj.gaps[j] as Record<string, unknown> | null;
        if (!gap || typeof gap !== "object") {
          throw new LensValidationError("invalid_lens_payload", `blocks[${bIdx}].gaps[${j}] invalid`);
        }
        if (
          typeof gap.epistemic_mark !== "string" ||
          !VALID_LENS_EPISTEMIC_MARKS.has(gap.epistemic_mark)
        ) {
          throw new LensValidationError(
            "invalid_lens_payload",
            `blocks[${bIdx}].gaps[${j}].epistemic_mark invalid`,
          );
        }
      }
    }
  }

  assertCleanValue(obj, "$", 0);

  const serialized = JSON.stringify(obj);
  const canonicalBytes = encodeUtf8(serialized);
  if (canonicalBytes.byteLength > MAX_LENS_RAW_BYTES) {
    throw new LensValidationError(
      "lens_too_large",
      `Lens snapshot exceeds ${MAX_LENS_RAW_BYTES} bytes limit`,
      413,
    );
  }
  const sha256 = await sha256Hex(canonicalBytes);
  return {
    snapshot: obj,
    canonicalBytes,
    sha256,
    meta: extractLensMetadata(obj),
  };
}

export async function validateHubLensBytes(rawBytes: Uint8Array): Promise<ValidatedLensSnapshot> {
  if (rawBytes.byteLength > MAX_LENS_RAW_BYTES) {
    throw new LensValidationError(
      "lens_too_large",
      `Lens snapshot exceeds ${MAX_LENS_RAW_BYTES} bytes limit`,
      413,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decodeUtf8Strict(rawBytes));
  } catch {
    throw new LensValidationError("invalid_lens_payload", "Lens body must be valid UTF-8 JSON", 400);
  }
  return validateHubLensPayload(parsed);
}

/**
 * Read a bounded gzipped or plain JSON lens request body (`<= 256 KiB` gz, `<= 512 KiB` raw).
 */
export async function readBoundedLensRequestBody(request: Request): Promise<Uint8Array> {
  const clHeader = request.headers.get("Content-Length");
  const encoding = (request.headers.get("Content-Encoding") ?? "").trim().toLowerCase();
  const isGzip = encoding === "gzip";
  if (encoding !== "" && encoding !== "identity" && !isGzip) {
    throw new LensValidationError(
      "unsupported_content_encoding",
      `Unsupported Content-Encoding: ${encoding}`,
      415,
    );
  }
  const wireCap = isGzip ? MAX_LENS_GZIP_BYTES : MAX_LENS_RAW_BYTES;
  if (clHeader !== null && /^\d+$/.test(clHeader.trim())) {
    const declared = Number.parseInt(clHeader.trim(), 10);
    if (declared > wireCap) {
      throw new LensValidationError(
        "lens_too_large",
        `Lens upload exceeds ${wireCap} bytes limit`,
        413,
      );
    }
  }
  const body = request.body;
  if (!body) {
    throw new LensValidationError("empty_body", "Missing lens snapshot payload", 400);
  }

  const reader = body.getReader();
  const wireChunks: Uint8Array[] = [];
  let wireTotal = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      wireTotal += value.byteLength;
      if (wireTotal > wireCap) {
        await reader.cancel().catch(() => undefined);
        throw new LensValidationError(
          "lens_too_large",
          `Lens upload exceeds ${wireCap} bytes limit`,
          413,
        );
      }
      wireChunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const wireBytes = new Uint8Array(wireTotal);
  let off = 0;
  for (const ch of wireChunks) {
    wireBytes.set(ch, off);
    off += ch.byteLength;
  }

  if (!isGzip) {
    return wireBytes;
  }

  const stream = new Blob([toArrayBuffer(wireBytes)])
    .stream()
    .pipeThrough(new DecompressionStream("gzip"));
  const decReader = stream.getReader();
  const outChunks: Uint8Array[] = [];
  let outTotal = 0;
  try {
    while (true) {
      const { value, done } = await decReader.read();
      if (done) break;
      if (!value) continue;
      outTotal += value.byteLength;
      if (outTotal > MAX_LENS_RAW_BYTES) {
        await decReader.cancel().catch(() => undefined);
        throw new LensValidationError(
          "lens_too_large",
          `Decompressed lens snapshot exceeds ${MAX_LENS_RAW_BYTES} bytes limit`,
          413,
        );
      }
      outChunks.push(value);
    }
  } catch (err) {
    if (err instanceof LensValidationError) throw err;
    throw new LensValidationError("invalid_gzip", "Failed to decompress gzipped lens snapshot", 400);
  } finally {
    decReader.releaseLock();
  }
  const rawBytes = new Uint8Array(outTotal);
  let outOff = 0;
  for (const ch of outChunks) {
    rawBytes.set(ch, outOff);
    outOff += ch.byteLength;
  }
  return rawBytes;
}

/**
 * Persist a validated `cns.hub.lens.v1` snapshot into R2 and update D1 swarm metadata.
 */
export async function storeVerifiedLensSnapshot(
  env: Env,
  params: {
    swarmId: string;
    swarmSlug: string;
    validated: ValidatedLensSnapshot;
    nowMs: number;
    oidcJti: string;
    writeHistory?: boolean;
  },
): Promise<{ r2Key: string; historyR2Key: string | null; sha256: string; meta: LensSummaryMetadata }> {
  const r2Key = lensR2KeyForSlug(params.swarmSlug);
  const { validated, nowMs, oidcJti, swarmId } = params;
  const { meta, sha256, canonicalBytes } = validated;

  await env.ARTIFACTS.put(r2Key, toArrayBuffer(canonicalBytes), {
    httpMetadata: { contentType: "application/json; charset=utf-8" },
    customMetadata: {
      sha256,
      swarm_id: swarmId,
      lens_kind: meta.lens_kind,
      oidc_jti: oidcJti,
    },
  });

  let historyR2Key: string | null = null;
  if (params.writeHistory) {
    historyR2Key = lensHistoryR2KeyForSlug(params.swarmSlug, nowMs, sha256);
    await env.ARTIFACTS.put(historyR2Key, toArrayBuffer(canonicalBytes), {
      httpMetadata: { contentType: "application/json; charset=utf-8" },
      customMetadata: {
        sha256,
        swarm_id: swarmId,
        lens_kind: meta.lens_kind,
        oidc_jti: oidcJti,
      },
    });
  }

  await env.DB.prepare(
    `UPDATE swarms
     SET lens_kind = ?,
         headline_value = ?,
         headline_label = ?,
         sparkline_json = ?,
         gap_count = ?,
         lens_updated_at = ?,
         updated_at = ?
     WHERE id = ?`,
  )
    .bind(
      meta.lens_kind,
      meta.headline_value,
      meta.headline_label,
      meta.sparkline_json,
      meta.gap_count,
      nowMs,
      nowMs,
      swarmId,
    )
    .run();

  return { r2Key, historyR2Key, sha256, meta };
}

function normalizeEtag(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('W/"') || trimmed.startsWith('"')) {
    return trimmed;
  }
  return `"${trimmed}"`;
}

export function etagMatchesIfNoneMatch(ifNoneMatch: string | null, etag: string): boolean {
  if (!ifNoneMatch) return false;
  const candidate = etag.replace(/^W\//, "");
  for (const rawPart of ifNoneMatch.split(",")) {
    const part = rawPart.trim();
    if (part === "*") return true;
    if (part.replace(/^W\//, "") === candidate) return true;
  }
  return false;
}

/**
 * Edge-cached `GET /api/v1/swarms/:slug/lens` served directly from R2 with ETag/304.
 * Fails closed: 404 if swarm hidden or lens absent; 503 if D1/R2 unavailable.
 */
export async function serveCachedLensResponse(
  request: Request,
  env: Env,
  slug: string,
): Promise<Response> {
  let key: string;
  try {
    key = lensR2KeyForSlug(slug);
  } catch {
    return jsonWithHeaders({ ok: false, error: "invalid_swarm_slug" }, 400);
  }

  let obj: R2ObjectBody | null;
  try {
    obj = await env.ARTIFACTS.get(key);
  } catch (err) {
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "error",
        event: "lens_r2_get_failed",
        slug,
        error: err instanceof Error ? err.message : "r2_unavailable",
      }),
    );
    return jsonWithHeaders({ ok: false, error: "lens_storage_unavailable" }, 503);
  }

  if (!obj) {
    return jsonWithHeaders({ ok: false, error: "lens_not_found" }, 404);
  }

  const shaMeta = obj.customMetadata?.sha256;
  const etag = normalizeEtag(
    shaMeta && shaMeta.length >= 12 ? `sha256-${shaMeta}` : obj.httpEtag || obj.etag || "lens-v1",
  );
  const baseHeaders = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": LENS_CACHE_CONTROL,
    ETag: etag,
    "X-Content-Type-Options": "nosniff",
  });

  if (etagMatchesIfNoneMatch(request.headers.get("If-None-Match"), etag)) {
    return new Response(null, { status: 304, headers: baseHeaders });
  }

  if (request.method === "HEAD") {
    return new Response(null, { status: 200, headers: baseHeaders });
  }

  return new Response(obj.body, { status: 200, headers: baseHeaders });
}
