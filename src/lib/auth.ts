// SPDX-License-Identifier: Apache-2.0

import type {
  AccountState,
  AuthenticatedSession,
  AuthenticatedUser,
  EligibilityTier,
  Env,
} from "../types";
import {
  base64UrlDecode,
  base64UrlEncode,
  constantTimeEqual,
  decodeUtf8Strict,
  encodeUtf8,
  hmacSha256Hex,
  randomBytesBase64Url,
  sha256Bytes,
  sha256Hex,
  toArrayBuffer,
} from "./crypto";
import { exchangeGitHubOAuthCode, hubFetch, readResponseJsonBounded } from "./hubFetch";

export const SESSION_COOKIE_NAME = "__Host-cns_hub_sid";
export const OAUTH_PKCE_COOKIE_NAME = "__Host-cns_oauth_pkce";
export const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
export const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
export const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;
export const OAUTH_STATE_TTL_SECONDS = 10 * 60;
const SESSION_TOUCH_INTERVAL_MS = 5 * 60 * 1000;

const GITHUB_OAUTH_AUTHORIZE_URL = "https://github.com/login/oauth/authorize";
const GITHUB_USER_API_URL = "https://api.github.com/user";
const TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const TURNSTILE_TEST_PASS_TOKENS = new Set([
  "1x00000000000000000000AA",
  "XXXX.DUMMY.TOKEN.XXXX",
]);

export const BASE_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
});

export function generateCspNonce(): string {
  return randomBytesBase64Url(16);
}

export function buildCspHeader(nonce: string): string {
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(nonce)) {
    throw new Error("Invalid CSP nonce format");
  }
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' https://challenges.cloudflare.com`,
    "style-src 'self'",
    "img-src 'self' https://avatars.githubusercontent.com",
    "connect-src 'self' https://challenges.cloudflare.com",
    "font-src 'self'",
    "frame-src https://challenges.cloudflare.com",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ].join("; ");
}

export function applySecurityHeaders(headers: Headers, nonce?: string): Headers {
  for (const [k, v] of Object.entries(BASE_SECURITY_HEADERS)) {
    if (!headers.has(k)) {
      headers.set(k, v);
    }
  }
  if (nonce !== undefined) {
    headers.set("Content-Security-Policy", buildCspHeader(nonce));
  }
  return headers;
}

export function jsonWithHeaders(
  body: unknown,
  status: number = 200,
  cacheControl: string = "no-store",
  extraHeaders?: HeadersInit,
): Response {
  const headers = applySecurityHeaders(new Headers(extraHeaders));
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", cacheControl);
  return new Response(JSON.stringify(body), { status, headers });
}

export async function computePkceChallenge(codeVerifier: string): Promise<string> {
  if (codeVerifier.length < 43 || codeVerifier.length > 128) {
    throw new Error("PKCE code_verifier must be 43-128 characters");
  }
  return base64UrlEncode(await sha256Bytes(encodeUtf8(codeVerifier)));
}

export async function generatePkcePair(): Promise<{
  codeVerifier: string;
  codeChallenge: string;
}> {
  const codeVerifier = randomBytesBase64Url(32);
  const codeChallenge = await computePkceChallenge(codeVerifier);
  return { codeVerifier, codeChallenge };
}

export function parseCookies(cookieHeader: string | null): Map<string, string> {
  const map = new Map<string, string>();
  if (!cookieHeader) {
    return map;
  }
  for (const part of cookieHeader.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (name.length > 0 && !map.has(name)) {
      map.set(name, val);
    }
  }
  return map;
}

export function formatHostCookie(name: string, value: string, maxAgeSeconds: number): string {
  return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${Math.max(0, Math.floor(maxAgeSeconds))}`;
}

export function sanitizeReturnTo(raw: string | null): string {
  if (!raw) return "/";
  const trimmed = raw.trim();
  if (
    !trimmed.startsWith("/") ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("/\\") ||
    /[\x00-\x1f\x7f]/.test(trimmed)
  ) {
    return "/";
  }
  return trimmed;
}

function getOwnerAdminIds(raw: string | undefined): Set<number> {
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

function requireSessionSigningKey(env: Pick<Env, "SESSION_SIGNING_KEY">): string {
  const key = env.SESSION_SIGNING_KEY?.trim();
  if (!key || key.length < 16) {
    throw new Error("SESSION_SIGNING_KEY is missing or too short");
  }
  return key;
}

async function derivePkceAesKey(signingKey: string): Promise<CryptoKey> {
  const digest = await sha256Bytes(encodeUtf8(`cns-hub-oauth-pkce-v1:${signingKey}`));
  return crypto.subtle.importKey(
    "raw",
    toArrayBuffer(digest),
    { name: "AES-GCM" },
    false,
    ["encrypt", "decrypt"],
  );
}

interface OAuthPkceCookiePayload {
  state: string;
  code_verifier: string;
  return_to: string;
  exp: number;
}

export async function sealOAuthPkceCookie(
  payload: OAuthPkceCookiePayload,
  signingKey: string,
): Promise<string> {
  const key = await derivePkceAesKey(signingKey);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const plaintext = encodeUtf8(JSON.stringify(payload));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(plaintext),
  );
  return `${base64UrlEncode(iv)}.${base64UrlEncode(new Uint8Array(ciphertext))}`;
}

export async function openOAuthPkceCookie(
  rawCookie: string,
  signingKey: string,
): Promise<OAuthPkceCookiePayload | null> {
  const parts = rawCookie.split(".");
  if (parts.length !== 2) return null;
  const [ivB64, ctB64] = parts;
  if (!ivB64 || !ctB64) return null;
  try {
    const iv = base64UrlDecode(ivB64);
    if (iv.length !== 12) return null;
    const ct = base64UrlDecode(ctB64);
    const key = await derivePkceAesKey(signingKey);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv) },
      key,
      toArrayBuffer(ct),
    );
    const parsed: unknown = JSON.parse(decodeUtf8Strict(new Uint8Array(plaintext)));
    if (!parsed || typeof parsed !== "object") return null;
    const obj = parsed as Record<string, unknown>;
    if (
      typeof obj.state !== "string" ||
      typeof obj.code_verifier !== "string" ||
      typeof obj.return_to !== "string" ||
      typeof obj.exp !== "number" ||
      !Number.isFinite(obj.exp)
    ) {
      return null;
    }
    return {
      state: obj.state,
      code_verifier: obj.code_verifier,
      return_to: sanitizeReturnTo(obj.return_to),
      exp: obj.exp,
    };
  } catch {
    return null;
  }
}

export function sanitizeHandleBase(rawHandle: string, githubId: number): string {
  const cleaned = rawHandle
    .trim()
    .replace(/[^A-Za-z0-9-]/g, "")
    .replace(/^-+|-+$/g, "")
    .slice(0, 39);
  return cleaned.length > 0 ? cleaned : `gh-${githubId}`;
}

function buildSuffixedHandle(base: string, githubId: number, attempt: number): string {
  const suffix = attempt === 0 ? `-gh${githubId}` : `-gh${githubId}-${attempt}`;
  const trimmed = base.slice(0, Math.max(1, 39 - suffix.length)).replace(/-+$/g, "");
  return `${trimmed}${suffix}`;
}

async function resolveCollisionSafeHandle(
  db: D1Database,
  desiredHandle: string,
  githubId: number,
  excludeUserId: string | null,
): Promise<{ handle: string; collisionResolved: boolean }> {
  const base = sanitizeHandleBase(desiredHandle, githubId);
  const existing = await db
    .prepare("SELECT id, github_id FROM users WHERE handle = ? COLLATE NOCASE")
    .bind(base)
    .first<{ id: string; github_id: number }>();

  if (!existing || existing.github_id === githubId || existing.id === excludeUserId) {
    return { handle: base, collisionResolved: false };
  }

  for (let attempt = 0; attempt < 8; attempt += 1) {
    const candidate = buildSuffixedHandle(base, githubId, attempt);
    const conflict = await db
      .prepare("SELECT id, github_id FROM users WHERE handle = ? COLLATE NOCASE")
      .bind(candidate)
      .first<{ id: string; github_id: number }>();
    if (!conflict || conflict.github_id === githubId || conflict.id === excludeUserId) {
      return { handle: candidate, collisionResolved: true };
    }
  }

  return {
    handle: `gh-${githubId}-${randomBytesBase64Url(4).replace(/[^A-Za-z0-9]/g, "").slice(0, 6)}`,
    collisionResolved: true,
  };
}

function parseIsoToMs(raw: string | null | undefined): number | null {
  if (!raw) return null;
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) ? parsed : null;
}

function sanitizeAvatarUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "https:" && parsed.hostname === "avatars.githubusercontent.com") {
      return parsed.toString();
    }
  } catch {
    return null;
  }
  return null;
}

interface UserRow {
  id: string;
  github_id: number;
  handle: string;
  display_name: string | null;
  avatar_url: string | null;
  account_state: AccountState;
  eligibility_tier: EligibilityTier;
  is_admin: number;
  total_cred: number;
  community_cred: number;
  claimed_at: number | null;
}

function toAuthenticatedUser(row: UserRow): AuthenticatedUser {
  return {
    id: row.id,
    github_id: row.github_id,
    handle: row.handle,
    display_name: row.display_name,
    avatar_url: row.avatar_url,
    account_state: row.account_state,
    eligibility_tier: row.eligibility_tier,
    is_admin: row.is_admin === 1,
    total_cred: row.total_cred,
    community_cred: row.community_cred,
    claimed_at: row.claimed_at,
  };
}

export interface UpsertGitHubUserResult {
  user: AuthenticatedUser;
  created: boolean;
  claimedShadow: boolean;
  handleCollisionResolved: boolean;
}

/**
 * Anchor identity strictly to immutable `github_id`.
 * - `shadow_upsert`: creates `shadow_unclaimed` row if missing (used by OIDC PR ingestion).
 * - `oauth_claim`: claims `shadow_unclaimed -> active` (setting `claimed_at`), or refreshes active user.
 * Rename collisions are resolved safely without modifying or stealing any other user's row.
 */
export async function upsertOrClaimGitHubUser(
  db: D1Database,
  params: {
    githubId: number;
    handle: string;
    displayName?: string | null;
    avatarUrl?: string | null;
    githubCreatedAtMs?: number | null;
    mode: "shadow_upsert" | "oauth_claim";
    ownerAdminGithubIds?: string;
    nowMs?: number;
  },
): Promise<UpsertGitHubUserResult> {
  if (!Number.isSafeInteger(params.githubId) || params.githubId <= 0) {
    throw new Error("Invalid github_id");
  }
  const nowMs = params.nowMs ?? Date.now();
  const safeAvatar = sanitizeAvatarUrl(params.avatarUrl);
  const displayName =
    typeof params.displayName === "string" && params.displayName.trim().length > 0
      ? params.displayName.trim().slice(0, 80)
      : null;
  const adminIds = getOwnerAdminIds(params.ownerAdminGithubIds);
  const isOwnerAdmin = adminIds.has(params.githubId);

  const existing = await db
    .prepare(
      `SELECT id, github_id, handle, display_name, avatar_url, account_state,
              eligibility_tier, is_admin, total_cred, community_cred, claimed_at
       FROM users WHERE github_id = ?`,
    )
    .bind(params.githubId)
    .first<UserRow>();

  if (existing) {
    const resolved = await resolveCollisionSafeHandle(
      db,
      params.handle,
      params.githubId,
      existing.id,
    );

    if (params.mode === "oauth_claim") {
      if (existing.account_state === "suspended") {
        throw new Error("account_suspended");
      }
      const claimedShadow = existing.account_state === "shadow_unclaimed";
      const nextClaimedAt = existing.claimed_at ?? nowMs;
      const nextAdmin = isOwnerAdmin ? 1 : 0;

      await db
        .prepare(
          `UPDATE users
           SET handle = ?,
               display_name = COALESCE(?, display_name),
               avatar_url = COALESCE(?, avatar_url),
               github_created_at = COALESCE(?, github_created_at),
               account_state = 'active',
               claimed_at = ?,
               is_admin = ?,
               updated_at = ?
           WHERE id = ? AND account_state != 'suspended'`,
        )
        .bind(
          resolved.handle,
          displayName,
          safeAvatar,
          params.githubCreatedAtMs ?? null,
          nextClaimedAt,
          nextAdmin,
          nowMs,
          existing.id,
        )
        .run();

      const updated = await db
        .prepare(
          `SELECT id, github_id, handle, display_name, avatar_url, account_state,
                  eligibility_tier, is_admin, total_cred, community_cred, claimed_at
           FROM users WHERE id = ?`,
        )
        .bind(existing.id)
        .first<UserRow>();
      if (!updated) {
        throw new Error("Failed to reload user after claim");
      }
      return {
        user: toAuthenticatedUser(updated),
        created: false,
        claimedShadow,
        handleCollisionResolved: resolved.collisionResolved,
      };
    }

    // shadow_upsert on existing user: preserve account_state and claimed_at.
    if (safeAvatar !== null && existing.avatar_url === null) {
      await db
        .prepare("UPDATE users SET avatar_url = ?, updated_at = ? WHERE id = ?")
        .bind(safeAvatar, nowMs, existing.id)
        .run();
      return {
        user: toAuthenticatedUser({ ...existing, avatar_url: safeAvatar }),
        created: false,
        claimedShadow: false,
        handleCollisionResolved: false,
      };
    }
    return {
      user: toAuthenticatedUser(existing),
      created: false,
      claimedShadow: false,
      handleCollisionResolved: false,
    };
  }

  // Missing row: insert new user (handle rename-collision safe).
  const userId = crypto.randomUUID();
  const resolved = await resolveCollisionSafeHandle(db, params.handle, params.githubId, null);
  const accountState: AccountState = params.mode === "oauth_claim" ? "active" : "shadow_unclaimed";
  const claimedAt: number | null = params.mode === "oauth_claim" ? nowMs : null;

  try {
    await db
      .prepare(
        `INSERT INTO users (
           id, github_id, handle, display_name, avatar_url, github_created_at,
           account_state, claimed_at, eligibility_tier, is_admin, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'probationary', ?, ?, ?)`,
      )
      .bind(
        userId,
        params.githubId,
        resolved.handle,
        displayName,
        safeAvatar,
        params.githubCreatedAtMs ?? null,
        accountState,
        claimedAt,
        isOwnerAdmin ? 1 : 0,
        nowMs,
        nowMs,
      )
      .run();
  } catch (err) {
    // Handle concurrent insert race on github_id or handle.
    const msg = err instanceof Error ? err.message : "";
    if (msg.includes("UNIQUE")) {
      const raced = await db
        .prepare(
          `SELECT id, github_id, handle, display_name, avatar_url, account_state,
                  eligibility_tier, is_admin, total_cred, community_cred, claimed_at
           FROM users WHERE github_id = ?`,
        )
        .bind(params.githubId)
        .first<UserRow>();
      if (raced) {
        return {
          user: toAuthenticatedUser(raced),
          created: false,
          claimedShadow: false,
          handleCollisionResolved: resolved.collisionResolved,
        };
      }
      // Retry once with deterministic github_id suffix on concurrent handle race.
      const fallbackHandle = buildSuffixedHandle(
        sanitizeHandleBase(params.handle, params.githubId),
        params.githubId,
        0,
      );
      await db
        .prepare(
          `INSERT INTO users (
             id, github_id, handle, display_name, avatar_url, github_created_at,
             account_state, claimed_at, eligibility_tier, is_admin, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'probationary', ?, ?, ?)`,
        )
        .bind(
          userId,
          params.githubId,
          fallbackHandle,
          displayName,
          safeAvatar,
          params.githubCreatedAtMs ?? null,
          accountState,
          claimedAt,
          isOwnerAdmin ? 1 : 0,
          nowMs,
          nowMs,
        )
        .run();
      return {
        user: {
          id: userId,
          github_id: params.githubId,
          handle: fallbackHandle,
          display_name: displayName,
          avatar_url: safeAvatar,
          account_state: accountState,
          eligibility_tier: "probationary",
          is_admin: isOwnerAdmin,
          total_cred: 0,
          community_cred: 0,
          claimed_at: claimedAt,
        },
        created: true,
        claimedShadow: false,
        handleCollisionResolved: true,
      };
    }
    throw err;
  }

  return {
    user: {
      id: userId,
      github_id: params.githubId,
      handle: resolved.handle,
      display_name: displayName,
      avatar_url: safeAvatar,
      account_state: accountState,
      eligibility_tier: "probationary",
      is_admin: isOwnerAdmin,
      total_cred: 0,
      community_cred: 0,
      claimed_at: claimedAt,
    },
    created: true,
    claimedShadow: false,
    handleCollisionResolved: resolved.collisionResolved,
  };
}

export async function deriveCsrfToken(sessionId: string, signingKey: string): Promise<string> {
  return hmacSha256Hex(signingKey, `cns-hub-csrf-v1:${sessionId}`);
}

export async function createSession(
  db: D1Database,
  userId: string,
  signingKey: string,
  nowMs: number = Date.now(),
): Promise<{
  sessionId: string;
  csrfToken: string;
  expiresAt: number;
  cookieHeader: string;
}> {
  const sessionId = randomBytesBase64Url(32);
  const tokenHash = await sha256Hex(sessionId);
  const csrfToken = await deriveCsrfToken(sessionId, signingKey);
  const csrfSecretHash = await sha256Hex(csrfToken);
  const expiresAt = nowMs + SESSION_TTL_MS;

  await db
    .prepare(
      `INSERT INTO sessions (token_hash, user_id, csrf_secret_hash, created_at, last_seen_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    )
    .bind(tokenHash, userId, csrfSecretHash, nowMs, nowMs, expiresAt)
    .run();

  return {
    sessionId,
    csrfToken,
    expiresAt,
    cookieHeader: formatHostCookie(SESSION_COOKIE_NAME, sessionId, SESSION_TTL_SECONDS),
  };
}

interface SessionJoinRow extends UserRow {
  token_hash: string;
  csrf_secret_hash: string;
  last_seen_at: number;
  expires_at: number;
}

export async function getAuthenticatedSession(
  request: Request,
  env: Pick<Env, "DB" | "OWNER_ADMIN_GITHUB_IDS">,
  nowMs: number = Date.now(),
): Promise<{ session: AuthenticatedSession; sessionId: string } | null> {
  const cookies = parseCookies(request.headers.get("Cookie"));
  const sessionId = cookies.get(SESSION_COOKIE_NAME);
  if (!sessionId || sessionId.length < 32 || sessionId.length > 128) {
    return null;
  }
  const tokenHash = await sha256Hex(sessionId);

  const row = await env.DB.prepare(
    `SELECT s.token_hash, s.csrf_secret_hash, s.last_seen_at, s.expires_at,
            u.id, u.github_id, u.handle, u.display_name, u.avatar_url,
            u.account_state, u.eligibility_tier, u.is_admin,
            u.total_cred, u.community_cred, u.claimed_at
     FROM sessions s
     INNER JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ? AND u.account_state != 'suspended'`,
  )
    .bind(tokenHash, nowMs)
    .first<SessionJoinRow>();

  if (!row) {
    return null;
  }

  if (nowMs - row.last_seen_at >= SESSION_TOUCH_INTERVAL_MS) {
    await env.DB.prepare("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?")
      .bind(nowMs, tokenHash)
      .run();
  }

  const ownerIds = getOwnerAdminIds(env.OWNER_ADMIN_GITHUB_IDS);
  return {
    sessionId,
    session: {
      tokenHash: row.token_hash,
      csrfSecretHash: row.csrf_secret_hash,
      expiresAt: row.expires_at,
      user: {
        ...toAuthenticatedUser(row),
        is_admin: ownerIds.has(row.github_id),
      },
    },
  };
}

export async function checkStagingGate(
  request: Request,
  env: Pick<Env, "HUB_STAGING_GATE_REQUIRED" | "STAGING_GATE_KEY">,
  pathname: string,
): Promise<Response | null> {
  if (env.HUB_STAGING_GATE_REQUIRED !== "true") {
    return null;
  }
  if (pathname === "/api/v1/health") {
    return null;
  }

  const providedKey = request.headers.get("X-Hub-Staging-Key")?.trim() ?? "";
  const expectedKey = env.STAGING_GATE_KEY?.trim() ?? "";
  if (
    expectedKey.length > 0 &&
    providedKey.length > 0 &&
    constantTimeEqual(providedKey, expectedKey)
  ) {
    return null;
  }

  return jsonWithHeaders({ ok: false, error: "staging_gate_required" }, 403);
}

export async function verifyTurnstileToken(
  token: string,
  env: Pick<Env, "HUB_ENV" | "HUB_TURNSTILE_TEST_MODE" | "TURNSTILE_SECRET_KEY">,
  remoteIp?: string | null,
): Promise<{ ok: true } | { ok: false; error: string; status: number }> {
  const cleaned = token.trim();
  if (cleaned.length === 0 || cleaned.length > 4096) {
    return { ok: false, error: "turnstile_required", status: 403 };
  }

  const allowTestMode =
    env.HUB_ENV !== "production" && env.HUB_TURNSTILE_TEST_MODE === "true";
  const secret = env.TURNSTILE_SECRET_KEY?.trim() ?? "";

  if (secret.length === 0) {
    if (allowTestMode) {
      if (TURNSTILE_TEST_PASS_TOKENS.has(cleaned)) {
        return { ok: true };
      }
      return { ok: false, error: "turnstile_failed", status: 403 };
    }
    return { ok: false, error: "turnstile_unconfigured", status: 503 };
  }

  const form = new URLSearchParams();
  form.set("secret", secret);
  form.set("response", cleaned);
  if (remoteIp && remoteIp.trim().length > 0) {
    form.set("remoteip", remoteIp.trim());
  }

  let res: Response;
  try {
    res = await hubFetch(
      TURNSTILE_SITEVERIFY_URL,
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
      },
      env,
      { maxBytes: 16 * 1024 },
    );
  } catch {
    return { ok: false, error: "turnstile_unavailable", status: 503 };
  }

  if (!res.ok) {
    return { ok: false, error: "turnstile_failed", status: 403 };
  }

  let body: { success?: unknown };
  try {
    body = await readResponseJsonBounded<{ success?: unknown }>(res, 16 * 1024);
  } catch {
    return { ok: false, error: "turnstile_invalid_response", status: 503 };
  }

  if (body.success !== true) {
    return { ok: false, error: "turnstile_failed", status: 403 };
  }
  return { ok: true };
}

export async function verifyAuthenticatedCsrf(
  request: Request,
  env: Pick<Env, "DB" | "HUB_ORIGIN" | "OWNER_ADMIN_GITHUB_IDS">,
): Promise<
  | { ok: true; session: AuthenticatedSession; sessionId: string }
  | { ok: false; response: Response }
> {
  // 1. Exact Origin match
  let expectedOrigin: string;
  try {
    expectedOrigin = new URL(env.HUB_ORIGIN).origin;
  } catch {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_hub_origin" }, 500),
    };
  }
  const originHeader = request.headers.get("Origin")?.trim() ?? "";
  if (originHeader.length === 0 || originHeader !== expectedOrigin) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "origin_mismatch" }, 403),
    };
  }

  // 2. Strict Sec-Fetch-Site check
  const secFetchSite = request.headers.get("Sec-Fetch-Site")?.trim().toLowerCase() ?? "";
  if (secFetchSite !== "same-origin") {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "cross_site_request" }, 403),
    };
  }

  // 3. Authenticated D1 session
  const auth = await getAuthenticatedSession(request, env);
  if (!auth) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "unauthorized" }, 401),
    };
  }

  // 4. Constant-time X-Hub-CSRF vs stored csrf_secret_hash
  const csrfHeader = request.headers.get("X-Hub-CSRF")?.trim() ?? "";
  if (csrfHeader.length === 0) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "missing_csrf_token" }, 403),
    };
  }
  const providedHash = await sha256Hex(csrfHeader);
  if (!constantTimeEqual(providedHash, auth.session.csrfSecretHash)) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: "invalid_csrf_token" }, 403),
    };
  }

  return { ok: true, session: auth.session, sessionId: auth.sessionId };
}

export async function verifyHumanMutation(
  request: Request,
  env: Pick<
    Env,
    | "DB"
    | "HUB_ENV"
    | "HUB_ORIGIN"
    | "HUB_TURNSTILE_TEST_MODE"
    | "TURNSTILE_SECRET_KEY"
    | "OWNER_ADMIN_GITHUB_IDS"
  >,
  turnstileToken?: string | null,
): Promise<
  | { ok: true; session: AuthenticatedSession; sessionId: string }
  | { ok: false; response: Response }
> {
  const csrfGuard = await verifyAuthenticatedCsrf(request, env);
  if (!csrfGuard.ok) {
    return csrfGuard;
  }

  // 5. Turnstile siteverify
  const effectiveTurnstile =
    (turnstileToken ?? request.headers.get("X-Turnstile-Token") ?? "").trim();
  const tsCheck = await verifyTurnstileToken(
    effectiveTurnstile,
    env,
    request.headers.get("CF-Connecting-IP"),
  );
  if (!tsCheck.ok) {
    return {
      ok: false,
      response: jsonWithHeaders({ ok: false, error: tsCheck.error }, tsCheck.status),
    };
  }

  return csrfGuard;
}

export async function handleGitHubOAuthStart(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }
  const clientId = env.GITHUB_OAUTH_CLIENT_ID?.trim();
  if (!clientId) {
    return jsonWithHeaders({ ok: false, error: "oauth_unconfigured" }, 503);
  }
  let signingKey: string;
  try {
    signingKey = requireSessionSigningKey(env);
  } catch {
    return jsonWithHeaders({ ok: false, error: "oauth_unconfigured" }, 503);
  }

  const reqUrl = new URL(request.url);
  const returnTo = sanitizeReturnTo(reqUrl.searchParams.get("return_to"));
  const state = randomBytesBase64Url(32);
  const { codeVerifier, codeChallenge } = await generatePkcePair();
  const nowMs = Date.now();
  const stateHash = await sha256Hex(state);

  await env.DB.prepare(
    `INSERT INTO webhook_deliveries (delivery_key, source, repo_full_name, status, http_status, received_at, expires_at)
     VALUES (?, 'oauth_pkce', NULL, 'pending', NULL, ?, ?)`,
  )
    .bind(`oauth_state:${stateHash}`, nowMs, nowMs + OAUTH_STATE_TTL_MS)
    .run();

  const sealed = await sealOAuthPkceCookie(
    {
      state,
      code_verifier: codeVerifier,
      return_to: returnTo,
      exp: nowMs + OAUTH_STATE_TTL_MS,
    },
    signingKey,
  );

  const hubOrigin = new URL(env.HUB_ORIGIN).origin;
  const authUrl = new URL(GITHUB_OAUTH_AUTHORIZE_URL);
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", `${hubOrigin}/auth/github/callback`);
  authUrl.searchParams.set("scope", "read:user");
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge", codeChallenge);
  authUrl.searchParams.set("code_challenge_method", "S256");

  const headers = applySecurityHeaders(new Headers());
  headers.set("Location", authUrl.toString());
  headers.set("Cache-Control", "no-store");
  headers.append(
    "Set-Cookie",
    formatHostCookie(OAUTH_PKCE_COOKIE_NAME, sealed, OAUTH_STATE_TTL_SECONDS),
  );
  return new Response(null, { status: 302, headers });
}

interface GitHubTokenResponse {
  access_token?: string;
  error?: string;
  scope?: string;
}

interface GitHubUserResponse {
  id?: number;
  login?: string;
  name?: string | null;
  avatar_url?: string | null;
  created_at?: string | null;
}

export async function handleGitHubOAuthCallback(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }
  const clientId = env.GITHUB_OAUTH_CLIENT_ID?.trim();
  const clientSecret = env.GITHUB_OAUTH_CLIENT_SECRET?.trim();
  if (!clientId || !clientSecret) {
    return jsonWithHeaders({ ok: false, error: "oauth_unconfigured" }, 503);
  }
  let signingKey: string;
  try {
    signingKey = requireSessionSigningKey(env);
  } catch {
    return jsonWithHeaders({ ok: false, error: "oauth_unconfigured" }, 503);
  }

  const reqUrl = new URL(request.url);
  const code = reqUrl.searchParams.get("code")?.trim() ?? "";
  const state = reqUrl.searchParams.get("state")?.trim() ?? "";
  if (code.length === 0 || state.length === 0) {
    return jsonWithHeaders({ ok: false, error: "missing_oauth_params" }, 400);
  }

  const cookies = parseCookies(request.headers.get("Cookie"));
  const sealedCookie = cookies.get(OAUTH_PKCE_COOKIE_NAME);
  if (!sealedCookie) {
    return jsonWithHeaders({ ok: false, error: "missing_oauth_cookie" }, 400);
  }
  const pkce = await openOAuthPkceCookie(sealedCookie, signingKey);
  const nowMs = Date.now();
  if (!pkce || pkce.exp <= nowMs || !constantTimeEqual(pkce.state, state)) {
    return jsonWithHeaders({ ok: false, error: "invalid_oauth_state" }, 400);
  }

  // Atomic single-use state consumption in D1 (defeats callback replay).
  const stateHash = await sha256Hex(state);
  const consumeResult = await env.DB.prepare(
    `UPDATE webhook_deliveries
     SET status = 'consumed', http_status = 200
     WHERE delivery_key = ? AND source = 'oauth_pkce' AND status = 'pending' AND expires_at > ?`,
  )
    .bind(`oauth_state:${stateHash}`, nowMs)
    .run();
  if ((consumeResult.meta?.changes ?? 0) !== 1) {
    return jsonWithHeaders({ ok: false, error: "replayed_or_expired_oauth_state" }, 400);
  }

  const hubOrigin = new URL(env.HUB_ORIGIN).origin;
  const tokenParams = new URLSearchParams();
  tokenParams.set("client_id", clientId);
  tokenParams.set("client_secret", clientSecret);
  tokenParams.set("code", code);
  tokenParams.set("redirect_uri", `${hubOrigin}/auth/github/callback`);
  tokenParams.set("code_verifier", pkce.code_verifier);

  let tokenRes: Response;
  try {
    tokenRes = await exchangeGitHubOAuthCode(tokenParams, env);
  } catch {
    return jsonWithHeaders({ ok: false, error: "oauth_exchange_unavailable" }, 502);
  }
  if (!tokenRes.ok) {
    return jsonWithHeaders({ ok: false, error: "oauth_exchange_failed" }, 502);
  }

  let tokenData: GitHubTokenResponse;
  try {
    tokenData = await readResponseJsonBounded<GitHubTokenResponse>(tokenRes, 64 * 1024);
  } catch {
    return jsonWithHeaders({ ok: false, error: "oauth_exchange_invalid" }, 502);
  }
  const accessToken = tokenData.access_token?.trim();
  if (!accessToken) {
    return jsonWithHeaders({ ok: false, error: "oauth_token_missing" }, 401);
  }

  let userRes: Response;
  try {
    userRes = await hubFetch(
      GITHUB_USER_API_URL,
      {
        method: "GET",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          Accept: "application/vnd.github+json",
          "X-GitHub-Api-Version": "2022-11-28",
        },
      },
      env,
      { maxBytes: 128 * 1024 },
    );
  } catch {
    return jsonWithHeaders({ ok: false, error: "github_user_fetch_failed" }, 502);
  }
  if (!userRes.ok) {
    return jsonWithHeaders({ ok: false, error: "github_user_fetch_failed" }, 502);
  }

  let ghUser: GitHubUserResponse;
  try {
    ghUser = await readResponseJsonBounded<GitHubUserResponse>(userRes, 128 * 1024);
  } catch {
    return jsonWithHeaders({ ok: false, error: "github_user_invalid" }, 502);
  }
  if (
    typeof ghUser.id !== "number" ||
    !Number.isSafeInteger(ghUser.id) ||
    ghUser.id <= 0 ||
    typeof ghUser.login !== "string" ||
    ghUser.login.trim().length === 0
  ) {
    return jsonWithHeaders({ ok: false, error: "github_user_invalid" }, 502);
  }

  let upserted: UpsertGitHubUserResult;
  try {
    const params: Parameters<typeof upsertOrClaimGitHubUser>[1] = {
      githubId: ghUser.id,
      handle: ghUser.login,
      displayName: ghUser.name ?? null,
      avatarUrl: ghUser.avatar_url ?? null,
      githubCreatedAtMs: parseIsoToMs(ghUser.created_at),
      mode: "oauth_claim",
      nowMs,
    };
    if (env.OWNER_ADMIN_GITHUB_IDS !== undefined) {
      params.ownerAdminGithubIds = env.OWNER_ADMIN_GITHUB_IDS;
    }
    upserted = await upsertOrClaimGitHubUser(env.DB, params);
  } catch (err) {
    if (err instanceof Error && err.message === "account_suspended") {
      return jsonWithHeaders({ ok: false, error: "account_suspended" }, 403);
    }
    return jsonWithHeaders({ ok: false, error: "user_upsert_failed" }, 500);
  }

  const session = await createSession(env.DB, upserted.user.id, signingKey, nowMs);
  const headers = applySecurityHeaders(new Headers());
  headers.set("Location", pkce.return_to);
  headers.set("Cache-Control", "no-store");
  headers.append("Set-Cookie", session.cookieHeader);
  headers.append("Set-Cookie", formatHostCookie(OAUTH_PKCE_COOKIE_NAME, "", 0));
  return new Response(null, { status: 302, headers });
}

export async function handleAuthLogout(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }
  // Logout enforces Origin + Sec-Fetch-Site + Session + CSRF without requiring Turnstile.
  const guard = await verifyAuthenticatedCsrf(request, env);
  if (!guard.ok) {
    return guard.response;
  }

  await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?")
    .bind(guard.session.tokenHash)
    .run();

  const headers = new Headers();
  headers.append("Set-Cookie", formatHostCookie(SESSION_COOKIE_NAME, "", 0));
  return jsonWithHeaders({ ok: true }, 200, "no-store", headers);
}

const VALID_AUTH_STEWARD_SCOPES = new Set([
  "domain_lean4",
  "domain_empirical",
  "editorial",
  "moderation",
]);

export async function handleAuthMe(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonWithHeaders({ ok: false, error: "method_not_allowed" }, 405);
  }
  let signingKey: string;
  try {
    signingKey = requireSessionSigningKey(env);
  } catch {
    return jsonWithHeaders({ ok: false, error: "auth_unconfigured" }, 503);
  }

  const auth = await getAuthenticatedSession(request, env);
  if (!auth) {
    return jsonWithHeaders({ ok: false, authenticated: false, error: "unauthorized" }, 401);
  }

  const user = auth.session.user;
  const ownerIds = getOwnerAdminIds(env.OWNER_ADMIN_GITHUB_IDS);
  const isOwnerAdmin = ownerIds.has(user.github_id);

  const roleRows = await env.DB.prepare(
    "SELECT scope FROM steward_roles WHERE user_id = ? ORDER BY scope ASC",
  )
    .bind(user.id)
    .all<{ scope: string }>();

  const stewardScopes: string[] = [];
  for (const row of roleRows.results ?? []) {
    if (VALID_AUTH_STEWARD_SCOPES.has(row.scope)) {
      stewardScopes.push(row.scope);
    }
  }

  const adminScopes: string[] = isOwnerAdmin
    ? ["ops:read", "steward:moderate", "admin:full"]
    : stewardScopes.length > 0
      ? ["ops:read", "steward:moderate"]
      : [];

  const csrfToken = await deriveCsrfToken(auth.sessionId, signingKey);
  return jsonWithHeaders(
    {
      ok: true,
      authenticated: true,
      user: {
        ...user,
        is_admin: isOwnerAdmin,
      },
      authz: {
        is_owner_admin: isOwnerAdmin,
        admin_scopes: adminScopes,
        steward_scopes: stewardScopes,
      },
      csrf_token: csrfToken,
    },
    200,
    "no-store",
  );
}
