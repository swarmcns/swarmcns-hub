// SPDX-License-Identifier: Apache-2.0

import type { Env, VerifiedOidcClaims } from "../types";
import { base64UrlDecode, decodeUtf8Strict, encodeUtf8, toArrayBuffer } from "./crypto";
import { hubFetch, readResponseJsonBounded } from "./hubFetch";

export const GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com";
export const GITHUB_OIDC_JWKS_URL = "https://token.actions.githubusercontent.com/.well-known/jwks";

export const OIDC_MAX_IAT_AGE_SECONDS = 300;
export const OIDC_CLOCK_SKEW_SECONDS = 30;
export const OIDC_JWKS_CACHE_TTL_MS = 60 * 60 * 1000;
export const OIDC_JWKS_MIN_REFRESH_INTERVAL_MS = 60 * 1000;
export const OIDC_JWKS_REFRESH_FLOOR_MS = 2_000;
export const OIDC_UNKNOWN_KID_CACHE_TTL_MS = 60 * 1000;
export const OIDC_UNKNOWN_KID_CACHE_MAX_ENTRIES = 256;

export const MAX_ATTESTATION_GZIP_BYTES = 256 * 1024;
export const MAX_ATTESTATION_RAW_BYTES = 768 * 1024;

const JWKS_FETCHED_AT_HEADER = "X-Jwks-Fetched-At";

const HEX40_RE = /^[0-9a-f]{40}$/i;
const REPO_FULL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

export class AttestationError extends Error {
  public readonly status: number;
  public readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "AttestationError";
    this.status = status;
    this.code = code;
  }
}

interface CachedJwks {
  fetchedAtMs: number;
  keys: JsonWebKeyWithMeta[];
}

interface JsonWebKeyWithMeta extends JsonWebKey {
  kid?: string;
  alg?: string;
  use?: string;
}

export interface PrecheckedOidcClaims {
  kid: string;
  iss: string;
  aud: string;
  exp: number;
  iat: number;
  repository_id: number;
  run_id: number;
}

let jwksCache: CachedJwks | null = null;
let jwksInFlight: Promise<CachedJwks> | null = null;
let jwksCacheGeneration = 0;
let lastMissRefreshMs = 0;
const unknownKidCache = new Map<string, number>();

function getEdgeCache(): Cache | null {
  if (typeof caches === "undefined") {
    return null;
  }
  const cacheStorage = caches as unknown as { default?: Cache };
  const edgeCache = cacheStorage.default;
  if (!edgeCache || typeof edgeCache.match !== "function" || typeof edgeCache.put !== "function") {
    return null;
  }
  return edgeCache;
}

function getJwksEdgeCacheRequest(): Request {
  return new Request(GITHUB_OIDC_JWKS_URL, { method: "GET" });
}

function isUnknownKidCached(kid: string, nowMs: number): boolean {
  const cachedAt = unknownKidCache.get(kid);
  if (cachedAt === undefined) {
    return false;
  }
  if (nowMs - cachedAt < OIDC_UNKNOWN_KID_CACHE_TTL_MS) {
    // Refresh insertion order for bounded LRU eviction.
    unknownKidCache.delete(kid);
    unknownKidCache.set(kid, cachedAt);
    return true;
  }
  unknownKidCache.delete(kid);
  return false;
}

function recordUnknownKid(kid: string, nowMs: number): void {
  if (unknownKidCache.has(kid)) {
    unknownKidCache.delete(kid);
  }
  while (unknownKidCache.size >= OIDC_UNKNOWN_KID_CACHE_MAX_ENTRIES) {
    const oldestKey = unknownKidCache.keys().next().value;
    if (oldestKey === undefined) break;
    unknownKidCache.delete(oldestKey);
  }
  unknownKidCache.set(kid, nowMs);
}

function getKeysetFingerprint(keys: readonly JsonWebKeyWithMeta[]): string {
  return keys
    .map((k) => (k && typeof k.kid === "string" ? k.kid : ""))
    .filter((kid) => kid.length > 0)
    .sort()
    .join(",");
}

export function clearJwksCache(): void {
  jwksCache = null;
  jwksInFlight = null;
  jwksCacheGeneration += 1;
  lastMissRefreshMs = 0;
  unknownKidCache.clear();
  const edgeCache = getEdgeCache();
  if (edgeCache && typeof edgeCache.delete === "function") {
    try {
      void Promise.resolve(edgeCache.delete(getJwksEdgeCacheRequest())).catch(() => {});
    } catch {
      // Ignore cache delete errors in unit/mock environments.
    }
  }
}

function parsePositiveSafeInt(value: unknown, field: string): number {
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw new AttestationError(401, "invalid_oidc_claim", `Invalid ${field} claim`);
    }
    return value;
  }
  if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    const parsed = Number.parseInt(value.trim(), 10);
    if (Number.isSafeInteger(parsed) && parsed > 0) {
      return parsed;
    }
  }
  throw new AttestationError(401, "invalid_oidc_claim", `Invalid ${field} claim`);
}

function parseFiniteInt(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new AttestationError(401, "invalid_oidc_claim", `Invalid ${field} claim`);
  }
  return value;
}

function parseNonEmptyString(value: unknown, field: string, maxLen: number): string {
  if (typeof value !== "string") {
    throw new AttestationError(401, "invalid_oidc_claim", `Missing ${field} claim`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new AttestationError(401, "invalid_oidc_claim", `Invalid ${field} claim`);
  }
  return trimmed;
}

async function fetchJwks(env: Pick<Env, "HUB_ENV">): Promise<JsonWebKeyWithMeta[]> {
  let res: Response;
  try {
    res = await hubFetch(
      GITHUB_OIDC_JWKS_URL,
      {
        method: "GET",
        headers: { Accept: "application/json" },
      },
      env,
      { maxBytes: 128 * 1024 },
    );
  } catch {
    throw new AttestationError(503, "jwks_fetch_failed", "Failed to retrieve OIDC JWKS");
  }
  if (!res.ok) {
    throw new AttestationError(503, "jwks_fetch_failed", `OIDC JWKS HTTP ${res.status}`);
  }
  let body: unknown;
  try {
    body = await readResponseJsonBounded(res, 128 * 1024);
  } catch {
    throw new AttestationError(503, "jwks_invalid", "Invalid OIDC JWKS payload");
  }
  if (!body || typeof body !== "object" || !Array.isArray((body as { keys?: unknown }).keys)) {
    throw new AttestationError(503, "jwks_invalid", "OIDC JWKS missing keys array");
  }
  return (body as { keys: JsonWebKeyWithMeta[] }).keys;
}

async function readJwksFromEdgeCache(nowMs: number): Promise<CachedJwks | null> {
  const edgeCache = getEdgeCache();
  if (!edgeCache) {
    return null;
  }
  try {
    const cachedRes = await edgeCache.match(getJwksEdgeCacheRequest());
    if (!cachedRes || !cachedRes.ok) {
      return null;
    }
    const fetchedHeader = cachedRes.headers.get(JWKS_FETCHED_AT_HEADER);
    const parsedFetchedAt =
      fetchedHeader !== null && /^\d+$/.test(fetchedHeader.trim())
        ? Number.parseInt(fetchedHeader.trim(), 10)
        : NaN;
    const fetchedAtMs = Number.isSafeInteger(parsedFetchedAt) ? parsedFetchedAt : nowMs;
    if (nowMs - fetchedAtMs >= OIDC_JWKS_CACHE_TTL_MS) {
      return null;
    }
    const body = await readResponseJsonBounded<{ keys?: unknown }>(cachedRes, 128 * 1024);
    if (!body || typeof body !== "object" || !Array.isArray(body.keys)) {
      return null;
    }
    return {
      fetchedAtMs,
      keys: body.keys as JsonWebKeyWithMeta[],
    };
  } catch {
    return null;
  }
}

async function writeJwksToEdgeCache(entry: CachedJwks): Promise<void> {
  const edgeCache = getEdgeCache();
  if (!edgeCache) {
    return;
  }
  const ttlSeconds = Math.max(1, Math.floor(OIDC_JWKS_CACHE_TTL_MS / 1000));
  const response = new Response(JSON.stringify({ keys: entry.keys }), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": `public, max-age=${ttlSeconds}`,
      [JWKS_FETCHED_AT_HEADER]: String(entry.fetchedAtMs),
    },
  });
  try {
    await edgeCache.put(getJwksEdgeCacheRequest(), response);
  } catch {
    // Edge cache write failure must not break OIDC verification.
  }
}

function fetchJwksSingleFlight(
  env: Pick<Env, "HUB_ENV">,
  nowMs: number,
): Promise<CachedJwks> {
  if (jwksInFlight) {
    return jwksInFlight;
  }
  const generation = jwksCacheGeneration;
  let flight: Promise<CachedJwks> | null = null;
  const promise = (async (): Promise<CachedJwks> => {
    try {
      const keys = await fetchJwks(env);
      const entry: CachedJwks = { fetchedAtMs: nowMs, keys };
      if (generation === jwksCacheGeneration) {
        jwksCache = entry;
        await writeJwksToEdgeCache(entry);
      }
      return entry;
    } finally {
      if (flight !== null && jwksInFlight === flight) {
        jwksInFlight = null;
      }
    }
  })();
  flight = promise;
  jwksInFlight = promise;
  return promise;
}

async function resolveSigningKeyByKid(
  kid: string,
  env: Pick<Env, "HUB_ENV">,
  nowMs: number,
): Promise<JsonWebKeyWithMeta> {
  const findKey = (keys: readonly JsonWebKeyWithMeta[]): JsonWebKeyWithMeta | undefined =>
    keys.find(
      (k) =>
        k &&
        typeof k === "object" &&
        k.kid === kid &&
        k.kty === "RSA" &&
        (k.alg === undefined || k.alg === "RS256") &&
        (k.use === undefined || k.use === "sig"),
    );

  const l1Warm = jwksCache !== null && nowMs - jwksCache.fetchedAtMs < OIDC_JWKS_CACHE_TTL_MS;
  if (l1Warm && jwksCache) {
    const cachedKey = findKey(jwksCache.keys);
    if (cachedKey) {
      return cachedKey;
    }
  }

  // Short-circuit confirmed-unknown kids immediately (60s TTL, max 256 LRU).
  if (isUnknownKidCached(kid, nowMs)) {
    throw new AttestationError(401, "unknown_oidc_kid", "Unknown OIDC signing key");
  }

  // L2 shared Cloudflare edge cache check (cross-isolate rotation hits cache with 0 upstream calls).
  const edgeEntry = await readJwksFromEdgeCache(nowMs);
  if (edgeEntry) {
    if (!l1Warm || (jwksCache && edgeEntry.fetchedAtMs > jwksCache.fetchedAtMs)) {
      jwksCache = edgeEntry;
    }
    const edgeKey = findKey(edgeEntry.keys);
    if (edgeKey) {
      return edgeKey;
    }
  }

  const warmBeforeRefresh =
    jwksCache !== null && nowMs - jwksCache.fetchedAtMs < OIDC_JWKS_CACHE_TTL_MS;
  const prevFingerprint = jwksCache ? getKeysetFingerprint(jwksCache.keys) : "";

  if (
    warmBeforeRefresh &&
    lastMissRefreshMs > 0 &&
    nowMs - lastMissRefreshMs < OIDC_JWKS_REFRESH_FLOOR_MS
  ) {
    throw new AttestationError(401, "unknown_oidc_kid", "Unknown OIDC signing key");
  }

  const fresh = await fetchJwksSingleFlight(env, nowMs);
  const keysetChanged =
    warmBeforeRefresh && getKeysetFingerprint(fresh.keys) !== prevFingerprint;
  if (keysetChanged) {
    // Reset refresh floor immediately when origin rotates or changes its keyset.
    lastMissRefreshMs = 0;
  }

  const matched = findKey(fresh.keys);
  if (!matched) {
    recordUnknownKid(kid, nowMs);
    if (warmBeforeRefresh && !keysetChanged) {
      lastMissRefreshMs = nowMs;
    }
    throw new AttestationError(401, "unknown_oidc_kid", "Unknown OIDC signing key");
  }

  unknownKidCache.delete(kid);
  return matched;
}

function decodeJwtJsonPart(part: string, label: string): Record<string, unknown> {
  let decoded: string;
  try {
    decoded = decodeUtf8Strict(base64UrlDecode(part));
  } catch {
    throw new AttestationError(401, "malformed_oidc_jwt", `Invalid base64url in JWT ${label}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    throw new AttestationError(401, "malformed_oidc_jwt", `Invalid JSON in JWT ${label}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new AttestationError(401, "malformed_oidc_jwt", `JWT ${label} must be an object`);
  }
  return parsed as Record<string, unknown>;
}

function parseJwtEnvelopeAndBaseClaims(
  token: string,
  env: Pick<Env, "HUB_ORIGIN">,
  nowMs: number,
): {
  headerB64: string;
  payloadB64: string;
  sigB64: string;
  claims: Record<string, unknown>;
  prechecked: PrecheckedOidcClaims;
} {
  const cleaned = token.trim();
  if (cleaned.length === 0 || cleaned.length > 16_384 || /\s/.test(cleaned)) {
    throw new AttestationError(401, "malformed_oidc_jwt", "Malformed bearer token");
  }
  const parts = cleaned.split(".");
  if (parts.length !== 3) {
    throw new AttestationError(401, "malformed_oidc_jwt", "JWT must contain 3 segments");
  }
  const [headerB64, payloadB64, sigB64] = parts;
  if (!headerB64 || !payloadB64) {
    throw new AttestationError(401, "malformed_oidc_jwt", "JWT contains empty header or payload");
  }

  const header = decodeJwtJsonPart(headerB64, "header");
  if (header.alg !== "RS256") {
    throw new AttestationError(401, "invalid_oidc_alg", "Only RS256 OIDC JWTs are accepted");
  }
  if (!sigB64) {
    throw new AttestationError(401, "malformed_oidc_jwt", "JWT is missing signature segment");
  }
  const kid = parseNonEmptyString(header.kid, "kid", 128);

  const claims = decodeJwtJsonPart(payloadB64, "payload");
  const iss = parseNonEmptyString(claims.iss, "iss", 256);
  if (iss !== GITHUB_OIDC_ISSUER) {
    throw new AttestationError(401, "invalid_oidc_iss", "OIDC issuer mismatch");
  }

  let expectedAud: string;
  try {
    expectedAud = new URL(env.HUB_ORIGIN).origin;
  } catch {
    throw new AttestationError(500, "invalid_hub_origin", "Invalid HUB_ORIGIN configuration");
  }
  let aud: string;
  if (typeof claims.aud === "string") {
    aud = claims.aud.trim();
  } else if (
    Array.isArray(claims.aud) &&
    claims.aud.length === 1 &&
    typeof claims.aud[0] === "string"
  ) {
    aud = claims.aud[0].trim();
  } else {
    throw new AttestationError(401, "invalid_oidc_aud", "OIDC audience missing or invalid");
  }
  if (aud !== expectedAud) {
    throw new AttestationError(401, "invalid_oidc_aud", "OIDC audience mismatch");
  }

  const nowSec = Math.floor(nowMs / 1000);
  const exp = parseFiniteInt(claims.exp, "exp");
  if (exp <= nowSec) {
    throw new AttestationError(401, "oidc_token_expired", "OIDC token has expired");
  }

  if (claims.nbf !== undefined && claims.nbf !== null) {
    const nbf = parseFiniteInt(claims.nbf, "nbf");
    if (nbf > nowSec + OIDC_CLOCK_SKEW_SECONDS) {
      throw new AttestationError(401, "oidc_token_not_yet_valid", "OIDC token is not yet valid");
    }
  }

  const iat = parseFiniteInt(claims.iat, "iat");
  if (iat > nowSec + OIDC_CLOCK_SKEW_SECONDS) {
    throw new AttestationError(401, "oidc_iat_future", "OIDC iat is in the future");
  }
  if (nowSec - iat > OIDC_MAX_IAT_AGE_SECONDS) {
    throw new AttestationError(401, "oidc_iat_stale", "OIDC token age exceeds 300 seconds");
  }

  const repositoryId = parsePositiveSafeInt(claims.repository_id, "repository_id");
  const runId = parsePositiveSafeInt(claims.run_id, "run_id");

  return {
    headerB64,
    payloadB64,
    sigB64,
    claims,
    prechecked: {
      kid,
      iss,
      aud,
      exp,
      iat,
      repository_id: repositoryId,
      run_id: runId,
    },
  };
}

/**
 * Lightweight structural pre-check for a GitHub Actions OIDC JWT.
 * Validates header (`alg === "RS256"`, valid `kid`) and base claims (`iss`, `aud`,
 * `exp`, `nbf`, `iat`, `repository_id`, `run_id`) before JWKS lookup or rate-limit keying.
 *
 * SECURITY: Returned claims are UNTRUSTED until full RS256 verification succeeds via
 * `verifyGitHubOidcJwt()`.
 */
export function precheckGitHubOidcJwt(
  token: string,
  env: Pick<Env, "HUB_ORIGIN">,
  nowMs: number = Date.now(),
): PrecheckedOidcClaims {
  return parseJwtEnvelopeAndBaseClaims(token, env, nowMs).prechecked;
}

/**
 * Verify a GitHub Actions RS256 OIDC JWT strictly via Web Crypto.
 * Rejects `alg: none`, `HS256`, `ES256`, missing `kid`, bad `iss`/`aud`, expired `exp`,
 * future `nbf`, and stale `iat` (`now - iat > 300s`).
 */
export async function verifyGitHubOidcJwt(
  token: string,
  env: Pick<Env, "HUB_ENV" | "HUB_ORIGIN">,
  nowMs: number = Date.now(),
): Promise<VerifiedOidcClaims> {
  const { headerB64, payloadB64, sigB64, claims, prechecked } =
    parseJwtEnvelopeAndBaseClaims(token, env, nowMs);

  const jwk = await resolveSigningKeyByKid(prechecked.kid, env, nowMs);
  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
  } catch {
    throw new AttestationError(401, "invalid_oidc_jwk", "Failed to import OIDC RSA public key");
  }

  let sigBytes: Uint8Array;
  try {
    sigBytes = base64UrlDecode(sigB64);
  } catch {
    throw new AttestationError(401, "malformed_oidc_jwt", "Invalid JWT signature encoding");
  }

  const signingInput = encodeUtf8(`${headerB64}.${payloadB64}`);
  const signatureOk = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    toArrayBuffer(sigBytes),
    toArrayBuffer(signingInput),
  );
  if (!signatureOk) {
    throw new AttestationError(401, "invalid_oidc_signature", "OIDC JWT signature verification failed");
  }

  const nbf: number | null =
    claims.nbf !== undefined && claims.nbf !== null
      ? parseFiniteInt(claims.nbf, "nbf")
      : null;

  const jti = parseNonEmptyString(claims.jti, "jti", 256);
  const repository = parseNonEmptyString(claims.repository, "repository", 200);
  if (!REPO_FULL_NAME_RE.test(repository)) {
    throw new AttestationError(401, "invalid_oidc_claim", "Invalid repository claim format");
  }
  const repositoryOwner = parseNonEmptyString(claims.repository_owner, "repository_owner", 100);
  const visibilityRaw = parseNonEmptyString(
    claims.repository_visibility,
    "repository_visibility",
    32,
  ).toLowerCase();
  if (visibilityRaw !== "public" && visibilityRaw !== "private" && visibilityRaw !== "internal") {
    throw new AttestationError(401, "invalid_oidc_claim", "Invalid repository_visibility claim");
  }

  const runAttempt =
    claims.run_attempt !== undefined && claims.run_attempt !== null
      ? parsePositiveSafeInt(claims.run_attempt, "run_attempt")
      : 1;

  const sha = parseNonEmptyString(claims.sha, "sha", 64).toLowerCase();
  if (!HEX40_RE.test(sha)) {
    throw new AttestationError(401, "invalid_oidc_claim", "Invalid sha claim");
  }
  const ref = typeof claims.ref === "string" ? claims.ref.trim() : "";
  const jobWorkflowRef =
    typeof claims.job_workflow_ref === "string" ? claims.job_workflow_ref.trim() : "";
  const jobWorkflowSha = parseNonEmptyString(
    claims.job_workflow_sha,
    "job_workflow_sha",
    64,
  ).toLowerCase();
  if (!HEX40_RE.test(jobWorkflowSha)) {
    throw new AttestationError(
      401,
      "unpinned_workflow_sha",
      "OIDC job_workflow_sha must be a pinned 40-char commit SHA",
    );
  }
  const runnerEnvironment =
    typeof claims.runner_environment === "string"
      ? claims.runner_environment.trim().toLowerCase()
      : "";

  return {
    iss: prechecked.iss,
    aud: prechecked.aud,
    jti,
    exp: prechecked.exp,
    nbf,
    iat: prechecked.iat,
    repository,
    repository_id: prechecked.repository_id,
    repository_owner: repositoryOwner,
    repository_visibility: visibilityRaw,
    run_id: prechecked.run_id,
    run_attempt: runAttempt,
    sha,
    ref,
    job_workflow_ref: jobWorkflowRef,
    job_workflow_sha: jobWorkflowSha,
    runner_environment: runnerEnvironment,
  };
}

function concatChunks(chunks: readonly Uint8Array[], totalBytes: number): Uint8Array {
  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

async function readStreamBounded(
  stream: ReadableStream<Uint8Array>,
  maxBytes: number,
  errorCode: string,
  errorMessage: string,
): Promise<Uint8Array> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const chunk = await reader.read();
    if (chunk.done) {
      break;
    }
    total += chunk.value.byteLength;
    if (total > maxBytes) {
      await reader.cancel(errorCode);
      throw new AttestationError(413, errorCode, errorMessage);
    }
    chunks.push(chunk.value);
  }

  return concatChunks(chunks, total);
}

/**
 * Read a JSON or gzip-encoded attestation request body with strict streaming caps:
 *   - Compressed wire body: `<= 256 KiB`
 *   - Decompressed JSON body: `<= 768 KiB`
 * Aborts immediately mid-stream to neutralize gzip bombs without buffering unbounded memory.
 */
export async function readBoundedAttestationBody(request: Request): Promise<{
  rawBytes: Uint8Array;
  wireBytes: number;
  wasGzipped: boolean;
}> {
  const encHeader = (request.headers.get("Content-Encoding") ?? "").trim().toLowerCase();
  if (encHeader !== "" && encHeader !== "identity" && encHeader !== "gzip") {
    throw new AttestationError(
      415,
      "unsupported_content_encoding",
      `Unsupported Content-Encoding: ${encHeader}`,
    );
  }
  const isGzip = encHeader === "gzip";
  const maxWireBytes = isGzip ? MAX_ATTESTATION_GZIP_BYTES : MAX_ATTESTATION_RAW_BYTES;

  const clHeader = request.headers.get("Content-Length");
  if (clHeader !== null && /^\d+$/.test(clHeader.trim())) {
    const declared = Number.parseInt(clHeader.trim(), 10);
    if (Number.isFinite(declared) && declared > maxWireBytes) {
      throw new AttestationError(
        413,
        "payload_too_large",
        `Request payload exceeds ${maxWireBytes} byte limit`,
      );
    }
  }

  if (request.body === null) {
    throw new AttestationError(400, "empty_body", "Attestation body is required");
  }

  const wireBuffer = await readStreamBounded(
    request.body,
    maxWireBytes,
    "payload_too_large",
    `Request payload exceeds ${maxWireBytes} byte limit`,
  );
  if (wireBuffer.byteLength === 0) {
    throw new AttestationError(400, "empty_body", "Attestation body is empty");
  }

  if (!isGzip) {
    return {
      rawBytes: wireBuffer,
      wireBytes: wireBuffer.byteLength,
      wasGzipped: false,
    };
  }

  let decompressedBytes: Uint8Array;
  try {
    const gzStream = new Blob([toArrayBuffer(wireBuffer)]).stream().pipeThrough(
      new DecompressionStream("gzip"),
    );
    decompressedBytes = await readStreamBounded(
      gzStream,
      MAX_ATTESTATION_RAW_BYTES,
      "decompressed_payload_too_large",
      `Decompressed attestation body exceeds ${MAX_ATTESTATION_RAW_BYTES} bytes`,
    );
  } catch (err) {
    if (err instanceof AttestationError) {
      throw err;
    }
    throw new AttestationError(400, "invalid_gzip", "Invalid gzip-compressed payload");
  }

  if (decompressedBytes.byteLength === 0) {
    throw new AttestationError(400, "empty_body", "Decompressed attestation body is empty");
  }

  return {
    rawBytes: decompressedBytes,
    wireBytes: wireBuffer.byteLength,
    wasGzipped: true,
  };
}

function getAllowedPrivateOrgs(raw: string | undefined): Set<string> {
  const out = new Set<string>();
  if (!raw) return out;
  for (const item of raw.split(",")) {
    const cleaned = item.trim().toLowerCase();
    if (cleaned.length > 0) {
      out.add(cleaned);
    }
  }
  return out;
}

/**
 * Enforce repository visibility policy for GitHub OIDC callers.
 * Production accepts public repos only; staging accepts private/internal repos
 * strictly when `HUB_ALLOW_PRIVATE_REPOS === "true"` AND the owner org appears
 * in `HUB_ALLOWED_ORGS`.
 */
export function enforceRepoVisibilityPolicy(
  claims: Pick<VerifiedOidcClaims, "repository_visibility" | "repository_owner">,
  env: Pick<Env, "HUB_ENV" | "HUB_ALLOW_PRIVATE_REPOS" | "HUB_ALLOWED_ORGS">,
): void {
  if (claims.repository_visibility === "public") {
    return;
  }
  const allowPrivate =
    env.HUB_ENV === "staging" && env.HUB_ALLOW_PRIVATE_REPOS === "true";
  if (allowPrivate) {
    const allowedOrgs = getAllowedPrivateOrgs(env.HUB_ALLOWED_ORGS);
    if (allowedOrgs.has(claims.repository_owner.toLowerCase())) {
      return;
    }
  }
  throw new AttestationError(
    403,
    "private_repo_forbidden",
    "Private or internal repositories are not allowed in this environment",
  );
}
