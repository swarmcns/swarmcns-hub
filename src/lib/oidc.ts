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

export const MAX_ATTESTATION_GZIP_BYTES = 256 * 1024;
export const MAX_ATTESTATION_RAW_BYTES = 768 * 1024;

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

let jwksCache: CachedJwks | null = null;
let lastForcedRefreshMs = 0;

export function clearJwksCache(): void {
  jwksCache = null;
  lastForcedRefreshMs = 0;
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

  if (jwksCache && nowMs - jwksCache.fetchedAtMs < OIDC_JWKS_CACHE_TTL_MS) {
    const cachedKey = findKey(jwksCache.keys);
    if (cachedKey) {
      return cachedKey;
    }
    // Rate-limit forced JWKS refreshes to at most once per 60s.
    if (nowMs - lastForcedRefreshMs < OIDC_JWKS_MIN_REFRESH_INTERVAL_MS) {
      throw new AttestationError(401, "unknown_oidc_kid", "Unknown OIDC signing key");
    }
    lastForcedRefreshMs = nowMs;
  }

  const keys = await fetchJwks(env);
  jwksCache = { fetchedAtMs: nowMs, keys };
  const matched = findKey(keys);
  if (!matched) {
    throw new AttestationError(401, "unknown_oidc_kid", "Unknown OIDC signing key");
  }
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

  const jwk = await resolveSigningKeyByKid(kid, env, nowMs);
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

  let nbf: number | null = null;
  if (claims.nbf !== undefined && claims.nbf !== null) {
    nbf = parseFiniteInt(claims.nbf, "nbf");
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

  const jti = parseNonEmptyString(claims.jti, "jti", 256);
  const repository = parseNonEmptyString(claims.repository, "repository", 200);
  if (!REPO_FULL_NAME_RE.test(repository)) {
    throw new AttestationError(401, "invalid_oidc_claim", "Invalid repository claim format");
  }
  const repositoryId = parsePositiveSafeInt(claims.repository_id, "repository_id");
  const repositoryOwner = parseNonEmptyString(claims.repository_owner, "repository_owner", 100);
  const visibilityRaw = parseNonEmptyString(
    claims.repository_visibility,
    "repository_visibility",
    32,
  ).toLowerCase();
  if (visibilityRaw !== "public" && visibilityRaw !== "private" && visibilityRaw !== "internal") {
    throw new AttestationError(401, "invalid_oidc_claim", "Invalid repository_visibility claim");
  }

  const runId = parsePositiveSafeInt(claims.run_id, "run_id");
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
    iss,
    aud,
    jti,
    exp,
    nbf,
    iat,
    repository,
    repository_id: repositoryId,
    repository_owner: repositoryOwner,
    repository_visibility: visibilityRaw,
    run_id: runId,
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
