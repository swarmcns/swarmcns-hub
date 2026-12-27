// SPDX-License-Identifier: Apache-2.0
/**
 * 2-Tier Admin & Steward RBAC authentication and HMAC-SHA256 request signing.
 *
 * Trust anchors:
 *   1. `OWNER_ADMIN_GITHUB_IDS` (env comma-separated numeric GitHub IDs) -> `admin:full`
 *   2. `steward_roles` D1 table (`domain_lean4 | domain_empirical | editorial | moderation`)
 *      -> `ops:read` + `steward:moderate` scoped to granted steward domains
 *   3. `HUB_OPS_ADMIN_HMAC_KEY` request-signed service tokens -> `ops:read | steward:moderate | admin:full`
 *      Canonical payload: `METHOD\nPATH\nTS\nNONCE\nSHA256(BODY)`
 *      Enforces `|now - ts| <= 60s`, constant-time signature comparison, and atomic
 *      D1 `webhook_deliveries` (`adm:<nonce>`) replay protection.
 *   4. `GROKBOT_BROADCAST_TOKEN` -> `broadcast:consume` (lease/ack only)
 *
 * Fails closed on any missing secret, invalid header, expired timestamp, replayed nonce,
 * missing CSRF token (for cookie-authenticated mutations), or insufficient scope.
 */

import type { Env } from "../types";
import { getAuthenticatedSession, jsonWithHeaders } from "./auth";
import { constantTimeEqual, hmacSha256Hex, sha256Hex } from "./crypto";

export type AdminScope =
  | "ops:read"
  | "steward:moderate"
  | "admin:full"
  | "broadcast:consume";

export type StewardScope =
  | "domain_lean4"
  | "domain_empirical"
  | "editorial"
  | "moderation";

export type AdminAuthMethod =
  | "hmac"
  | "broadcast_token"
  | "owner_session"
  | "steward_session";

export interface AdminPrincipal {
  method: AdminAuthMethod;
  scopes: ReadonlySet<AdminScope>;
  stewardScopes: ReadonlySet<StewardScope>;
  actorUserId: string | null;
  actorGithubId: number | null;
  actorHandle: string | null;
  actorRole: string;
}

export interface AuthenticateAdminOptions {
  requiredScope: AdminScope;
  requiredStewardScopes?: readonly StewardScope[];
  allowBroadcastToken?: boolean;
  nowMs?: number;
}

export type AdminAuthResult =
  | { ok: true; principal: AdminPrincipal }
  | { ok: false; response: Response };

export const ADMIN_HEADER_SCOPE = "X-Hub-Ops-Scope";
export const ADMIN_HEADER_TIMESTAMP = "X-Hub-Ops-Timestamp";
export const ADMIN_HEADER_NONCE = "X-Hub-Ops-Nonce";
export const ADMIN_HEADER_SIGNATURE = "X-Hub-Ops-Signature";
export const BROADCAST_HEADER_TOKEN = "X-Grokbot-Broadcast-Token";

export const ADMIN_HMAC_MAX_SKEW_SECONDS = 60;
export const ADMIN_NONCE_TTL_MS = 5 * 60 * 1000;

const VALID_HMAC_SCOPES: ReadonlySet<AdminScope> = new Set<AdminScope>([
  "ops:read",
  "steward:moderate",
  "admin:full",
]);

const VALID_STEWARD_SCOPES: ReadonlySet<StewardScope> = new Set<StewardScope>([
  "domain_lean4",
  "domain_empirical",
  "editorial",
  "moderation",
]);

const ADMIN_NONCE_RE = /^[A-Za-z0-9_.:-]{8,128}$/;
const HEX_64_RE = /^[0-9a-f]{64}$/;
const UNIX_SECONDS_RE = /^\d{1,12}$/;

export function parseOwnerAdminGithubIds(raw: string | undefined): Set<number> {
  const out = new Set<number>();
  if (!raw) return out;
  for (const part of raw.split(",")) {
    const cleaned = part.trim();
    if (/^\d+$/.test(cleaned)) {
      const id = Number.parseInt(cleaned, 10);
      if (Number.isSafeInteger(id) && id > 0) {
        out.add(id);
      }
    }
  }
  return out;
}

function expandScopes(baseScope: AdminScope): Set<AdminScope> {
  if (baseScope === "admin:full") {
    return new Set<AdminScope>(["ops:read", "steward:moderate", "admin:full"]);
  }
  if (baseScope === "steward:moderate") {
    return new Set<AdminScope>(["ops:read", "steward:moderate"]);
  }
  return new Set<AdminScope>([baseScope]);
}

export function principalHasScope(principal: AdminPrincipal, required: AdminScope): boolean {
  if (principal.scopes.has(required)) {
    return true;
  }
  if (required === "ops:read") {
    return principal.scopes.has("steward:moderate") || principal.scopes.has("admin:full");
  }
  if (required === "steward:moderate") {
    return principal.scopes.has("admin:full");
  }
  if (required === "broadcast:consume") {
    return principal.scopes.has("admin:full");
  }
  return false;
}

/**
 * Returns true iff the principal may view full `abuse_steward_holds` details
 * (owner `admin:full`, moderation steward session, or `steward:moderate` / `admin:full` HMAC).
 * Domain stewards without `moderation` and `ops:read`-only callers get redacted counts only.
 */
export function canViewAbuseHolds(principal: AdminPrincipal): boolean {
  if (principal.scopes.has("admin:full")) {
    return true;
  }
  if (principal.method === "steward_session") {
    return principal.stewardScopes.has("moderation");
  }
  if (principal.method === "hmac") {
    return principal.scopes.has("steward:moderate");
  }
  return false;
}

export async function buildAdminHmacCanonicalString(params: {
  method: string;
  pathname: string;
  timestampSeconds: string;
  nonce: string;
  rawBody: string | Uint8Array;
}): Promise<string> {
  const bodyHash = await sha256Hex(params.rawBody);
  return [
    params.method.toUpperCase(),
    params.pathname,
    params.timestampSeconds,
    params.nonce,
    bodyHash,
  ].join("\n");
}

export async function computeAdminHmacSignature(params: {
  secret: string;
  method: string;
  pathname: string;
  timestampSeconds: string | number;
  nonce: string;
  rawBody: string | Uint8Array;
}): Promise<string> {
  const canonical = await buildAdminHmacCanonicalString({
    method: params.method,
    pathname: params.pathname,
    timestampSeconds: String(params.timestampSeconds),
    nonce: params.nonce,
    rawBody: params.rawBody,
  });
  return hmacSha256Hex(params.secret, canonical);
}

function hasAnyHmacHeader(headers: Headers): boolean {
  return (
    headers.has(ADMIN_HEADER_SCOPE) ||
    headers.has(ADMIN_HEADER_TIMESTAMP) ||
    headers.has(ADMIN_HEADER_NONCE) ||
    headers.has(ADMIN_HEADER_SIGNATURE)
  );
}

function extractBroadcastToken(headers: Headers): string | null {
  const direct = headers.get(BROADCAST_HEADER_TOKEN)?.trim();
  if (direct && direct.length > 0) {
    return direct;
  }
  const authHeader = headers.get("Authorization")?.trim();
  if (authHeader && authHeader.toLowerCase().startsWith("bearer ")) {
    const token = authHeader.slice(7).trim();
    if (token.length > 0) {
      return token;
    }
  }
  return null;
}

function authorizePrincipal(
  principal: AdminPrincipal,
  options: AuthenticateAdminOptions,
): AdminAuthResult {
  if (!principalHasScope(principal, options.requiredScope)) {
    return {
      ok: false,
      response: jsonWithHeaders(
        { ok: false, error: "insufficient_scope", required_scope: options.requiredScope },
        403,
      ),
    };
  }

  // Only restrict by steward domain when authenticating as a human steward session
  // (Owner `admin:full` and HMAC `steward:moderate` / `admin:full` service tokens hold full domain access).
  if (
    principal.method === "steward_session" &&
    options.requiredStewardScopes &&
    options.requiredStewardScopes.length > 0
  ) {
    const hasMatch = options.requiredStewardScopes.some((s) =>
      principal.stewardScopes.has(s),
    );
    if (!hasMatch) {
      return {
        ok: false,
        response: jsonWithHeaders(
          {
            ok: false,
            error: "steward_scope_required",
            required_steward_scopes: options.requiredStewardScopes,
          },
          403,
        ),
      };
    }
  }

  return { ok: true, principal };
}

/**
 * Verify request-signed HMAC-SHA256 admin credentials against `HUB_OPS_ADMIN_HMAC_KEY`
 * and atomically consume `adm:<nonce>` in D1 `webhook_deliveries`.
 *
 * Signature is verified BEFORE writing the nonce row so unauthenticated requests
 * cannot exhaust D1 write quota.
 */
export async function verifyAdminHmacRequest(
  request: Request,
  env: Pick<Env, "DB" | "HUB_OPS_ADMIN_HMAC_KEY">,
  rawBody: string | Uint8Array,
  nowMs: number = Date.now(),
): Promise<AdminAuthResult> {
  const secret = env.HUB_OPS_ADMIN_HMAC_KEY?.trim() ?? "";
  if (secret.length < 16) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "admin_hmac_unconfigured" }, 503),
    };
  }

  const scopeHeader = request.headers.get(ADMIN_HEADER_SCOPE)?.trim() ?? "";
  const tsHeader = request.headers.get(ADMIN_HEADER_TIMESTAMP)?.trim() ?? "";
  const nonceHeader = request.headers.get(ADMIN_HEADER_NONCE)?.trim() ?? "";
  const sigHeader = request.headers.get(ADMIN_HEADER_SIGNATURE)?.trim().toLowerCase() ?? "";

  if (!scopeHeader || !tsHeader || !nonceHeader || !sigHeader) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "missing_hmac_headers" }, 401),
    };
  }

  if (!VALID_HMAC_SCOPES.has(scopeHeader as AdminScope)) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_hmac_scope" }, 403),
    };
  }

  if (!UNIX_SECONDS_RE.test(tsHeader)) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_hmac_timestamp" }, 401),
    };
  }
  const tsSeconds = Number.parseInt(tsHeader, 10);
  const nowSeconds = Math.floor(nowMs / 1000);
  if (
    !Number.isSafeInteger(tsSeconds) ||
    Math.abs(nowSeconds - tsSeconds) > ADMIN_HMAC_MAX_SKEW_SECONDS
  ) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "hmac_timestamp_out_of_range" }, 401),
    };
  }

  if (!ADMIN_NONCE_RE.test(nonceHeader)) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_hmac_nonce" }, 401),
    };
  }

  if (!HEX_64_RE.test(sigHeader)) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_hmac_signature" }, 401),
    };
  }

  const pathname = new URL(request.url).pathname;
  const expectedSig = await computeAdminHmacSignature({
    secret,
    method: request.method,
    pathname,
    timestampSeconds: tsHeader,
    nonce: nonceHeader,
    rawBody,
  });

  if (!constantTimeEqual(sigHeader, expectedSig)) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_hmac_signature" }, 401),
    };
  }

  const deliveryKey = `adm:${nonceHeader}`;
  const insertResult = await env.DB.prepare(
    `INSERT OR IGNORE INTO webhook_deliveries (
       delivery_key, source, repo_full_name, status, http_status, received_at, expires_at
     ) VALUES (?, 'admin_hmac', NULL, 'consumed', 200, ?, ?)`,
  )
    .bind(deliveryKey, nowMs, nowMs + ADMIN_NONCE_TTL_MS)
    .run();

  if ((insertResult.meta?.changes ?? 0) !== 1) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "hmac_nonce_replayed" }, 401),
    };
  }

  const scope = scopeHeader as AdminScope;
  return {
    ok: true,
    principal: {
      method: "hmac",
      scopes: expandScopes(scope),
      stewardScopes: new Set<StewardScope>(),
      actorUserId: null,
      actorGithubId: null,
      actorHandle: null,
      actorRole: `hmac:${scope}`,
    },
  };
}

function verifyBroadcastTokenRequest(
  token: string,
  env: Pick<Env, "GROKBOT_BROADCAST_TOKEN">,
): AdminAuthResult {
  const expected = env.GROKBOT_BROADCAST_TOKEN?.trim() ?? "";
  if (expected.length < 16) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "broadcast_token_unconfigured" }, 503),
    };
  }
  if (!constantTimeEqual(token, expected)) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_broadcast_token" }, 401),
    };
  }
  return {
    ok: true,
    principal: {
      method: "broadcast_token",
      scopes: new Set<AdminScope>(["broadcast:consume"]),
      stewardScopes: new Set<StewardScope>(),
      actorUserId: null,
      actorGithubId: null,
      actorHandle: null,
      actorRole: "broadcast_token",
    },
  };
}

async function verifySessionCsrfForMutation(
  request: Request,
  env: Pick<Env, "HUB_ORIGIN">,
  csrfSecretHash: string,
): Promise<Response | null> {
  if (request.method === "GET" || request.method === "HEAD") {
    return null;
  }

  let expectedOrigin: string;
  try {
    expectedOrigin = new URL(env.HUB_ORIGIN).origin;
  } catch {
    return jsonWithHeaders({ ok: false, error: "invalid_hub_origin" }, 500);
  }

  const originHeader = request.headers.get("Origin")?.trim() ?? "";
  if (originHeader.length === 0 || originHeader !== expectedOrigin) {
    return jsonWithHeaders({ ok: false, error: "origin_mismatch" }, 403);
  }

  const secFetchSite = request.headers.get("Sec-Fetch-Site")?.trim().toLowerCase() ?? "";
  if (secFetchSite !== "same-origin") {
    return jsonWithHeaders({ ok: false, error: "cross_site_request" }, 403);
  }

  const csrfHeader = request.headers.get("X-Hub-CSRF")?.trim() ?? "";
  if (csrfHeader.length === 0) {
    return jsonWithHeaders({ ok: false, error: "missing_csrf_token" }, 403);
  }
  const providedHash = await sha256Hex(csrfHeader);
  if (!constantTimeEqual(providedHash, csrfSecretHash)) {
    return jsonWithHeaders({ ok: false, error: "invalid_csrf_token" }, 403);
  }

  return null;
}

/**
 * Authenticate and authorize an Admin/Steward/Ops/Broadcast request.
 * Never falls through to another auth mechanism if explicit HMAC or broadcast headers fail.
 */
export async function authenticateAdminRequest(
  request: Request,
  env: Pick<
    Env,
    | "DB"
    | "HUB_ORIGIN"
    | "OWNER_ADMIN_GITHUB_IDS"
    | "HUB_OPS_ADMIN_HMAC_KEY"
    | "GROKBOT_BROADCAST_TOKEN"
  >,
  rawBody: string | Uint8Array,
  options: AuthenticateAdminOptions,
): Promise<AdminAuthResult> {
  const nowMs = options.nowMs ?? Date.now();

  // 1. Explicit HMAC request signing (service-to-service from hub-ops).
  if (hasAnyHmacHeader(request.headers)) {
    const hmacRes = await verifyAdminHmacRequest(request, env, rawBody, nowMs);
    if (!hmacRes.ok) {
      return hmacRes;
    }
    return authorizePrincipal(hmacRes.principal, options);
  }

  // 2. Explicit broadcast consumer token (only allowed on broadcast:consume routes).
  //    Fail closed whenever X-Grokbot-Broadcast-Token or Authorization is supplied —
  //    never silently fall through to cookie auth.
  const hasAuthHeader = request.headers.has("Authorization");
  const hasBroadcastHeader = request.headers.has(BROADCAST_HEADER_TOKEN);
  const broadcastToken = extractBroadcastToken(request.headers);
  if (hasBroadcastHeader || hasAuthHeader) {
    if (options.allowBroadcastToken) {
      if (broadcastToken === null) {
        return {
          ok: false,
          response: jsonWithHeaders({ ok: false, error: "invalid_broadcast_token" }, 401),
        };
      }
      const tokenCheck = verifyBroadcastTokenRequest(broadcastToken, env);
      if (!tokenCheck.ok) return tokenCheck;
      return authorizePrincipal(tokenCheck.principal, options);
    }
    if (hasBroadcastHeader) {
      if (broadcastToken === null) {
        return {
          ok: false,
          response: jsonWithHeaders({ ok: false, error: "invalid_broadcast_token" }, 401),
        };
      }
      const tokenCheck = verifyBroadcastTokenRequest(broadcastToken, env);
      if (!tokenCheck.ok) return tokenCheck;
      return authorizePrincipal(tokenCheck.principal, options);
    }
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "bearer_auth_not_allowed" }, 401),
    };
  }

  // 3. Human session cookie anchored strictly to OWNER_ADMIN_GITHUB_IDS or steward_roles.
  const auth = await getAuthenticatedSession(request, env, nowMs);
  if (!auth) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "unauthorized" }, 401),
    };
  }

  const csrfBlock = await verifySessionCsrfForMutation(
    request,
    env,
    auth.session.csrfSecretHash,
  );
  if (csrfBlock) {
    return { ok: false, response: csrfBlock };
  }

  const user = auth.session.user;
  const ownerIds = parseOwnerAdminGithubIds(env.OWNER_ADMIN_GITHUB_IDS);
  if (ownerIds.has(user.github_id)) {
    return authorizePrincipal(
      {
        method: "owner_session",
        scopes: expandScopes("admin:full"),
        stewardScopes: new Set<StewardScope>(),
        actorUserId: user.id,
        actorGithubId: user.github_id,
        actorHandle: user.handle,
        actorRole: "owner_admin",
      },
      options,
    );
  }

  // Look up scoped steward roles from D1.
  const roleRows = await env.DB.prepare(
    "SELECT scope FROM steward_roles WHERE user_id = ? ORDER BY scope ASC",
  )
    .bind(user.id)
    .all<{ scope: string }>();

  const stewardScopes = new Set<StewardScope>();
  for (const row of roleRows.results) {
    if (VALID_STEWARD_SCOPES.has(row.scope as StewardScope)) {
      stewardScopes.add(row.scope as StewardScope);
    }
  }

  if (stewardScopes.size === 0) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "admin_or_steward_required" }, 403),
    };
  }

  const sortedScopes = [...stewardScopes].sort();
  return authorizePrincipal(
    {
      method: "steward_session",
      scopes: expandScopes("steward:moderate"),
      stewardScopes,
      actorUserId: user.id,
      actorGithubId: user.github_id,
      actorHandle: user.handle,
      actorRole: `steward:${sortedScopes.join(",")}`,
    },
    options,
  );
}
