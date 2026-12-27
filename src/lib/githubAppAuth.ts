// SPDX-License-Identifier: Apache-2.0
/**
 * Shared GitHub App RS256 JWT minting, installation lookup, and cached
 * installation access token exchange.
 *
 * All outbound HTTP calls route exclusively through allowlisted `hubFetch`.
 */

import type { Env } from "../types";
import { base64Decode, base64UrlEncode, encodeUtf8, toArrayBuffer } from "./crypto";
import { hubFetch, readResponseJsonBounded } from "./hubFetch";

const GITHUB_API_BASE = "https://api.github.com";
const OWNER_REPO_SEG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

export const INSTALLATION_ID_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
export const INSTALLATION_TOKEN_DEFAULT_TTL_MS = 50 * 60 * 1000;
export const INSTALLATION_TOKEN_EXPIRY_SAFETY_MS = 10 * 60 * 1000;
export const MAX_GITHUB_APP_CACHE_ENTRIES = 512;

export type GitHubAppAuthEnv = Pick<Env, "HUB_ENV" | "GITHUB_APP_ID" | "GITHUB_APP_PRIVATE_KEY">;

export interface GitHubAppTokenOptions {
  repoFullName?: string;
  nowMs?: number;
  allowFallbackFirstInstallation?: boolean;
}

interface CachedInstallationId {
  installationId: number;
  expiresAtMs: number;
}

interface CachedInstallationToken {
  token: string;
  expiresAtMs: number;
}

const installationIdCache = new Map<string, CachedInstallationId>();
const installationTokenCache = new Map<string, CachedInstallationToken>();
const inflightInstallationIds = new Map<string, Promise<number | null>>();
const inflightTokens = new Map<string, Promise<string | null>>();

/**
 * Clear all isolate-local GitHub App installation ID and access token caches.
 * Intended for unit/integration test isolation.
 */
export function clearGitHubAppTokenCache(): void {
  installationIdCache.clear();
  installationTokenCache.clear();
  inflightInstallationIds.clear();
  inflightTokens.clear();
}

/**
 * Evict cached installation ID and access token entries for an app (or a specific
 * repository within that app) — e.g. after receiving a 401/403/404 from GitHub.
 */
export function invalidateGitHubAppTokenCache(
  env: Pick<Env, "GITHUB_APP_ID">,
  repoFullName?: string,
): void {
  const appId = env.GITHUB_APP_ID?.trim() ?? "";
  if (appId.length === 0) return;

  const prefix = `${appId}:`;
  if (repoFullName && repoFullName.trim().length > 0) {
    const repoKey = `${prefix}${repoFullName.trim().toLowerCase()}`;
    const cached = installationIdCache.get(repoKey);
    installationIdCache.delete(repoKey);
    if (cached) {
      installationTokenCache.delete(`${prefix}${cached.installationId}`);
    }
    return;
  }

  for (const key of [...installationIdCache.keys()]) {
    if (key.startsWith(prefix)) {
      installationIdCache.delete(key);
    }
  }
  for (const key of [...installationTokenCache.keys()]) {
    if (key.startsWith(prefix)) {
      installationTokenCache.delete(key);
    }
  }
}

function evictInstallationIdAndToken(appId: string, installationId: number): void {
  const prefix = `${appId}:`;
  installationTokenCache.delete(`${prefix}${installationId}`);
  for (const [key, entry] of [...installationIdCache.entries()]) {
    if (key.startsWith(prefix) && entry.installationId === installationId) {
      installationIdCache.delete(key);
    }
  }
}

function setBoundedEntry<K, V>(map: Map<K, V>, key: K, value: V, maxEntries: number): void {
  if (map.has(key)) {
    map.delete(key);
  }
  map.set(key, value);
  while (map.size > maxEntries) {
    const oldest = map.keys().next().value;
    if (oldest === undefined) break;
    map.delete(oldest);
  }
}

function getFreshEntry<K, V extends { expiresAtMs: number }>(
  map: Map<K, V>,
  key: K,
  nowMs: number,
): V | null {
  const entry = map.get(key);
  if (!entry) return null;
  if (nowMs >= entry.expiresAtMs) {
    map.delete(key);
    return null;
  }
  // Refresh LRU recency.
  map.delete(key);
  map.set(key, entry);
  return entry;
}

function isValidRepoFullName(repoFullName: string): boolean {
  const parts = repoFullName.trim().split("/");
  if (parts.length !== 2) return false;
  const owner = parts[0] ?? "";
  const repo = parts[1] ?? "";
  return OWNER_REPO_SEG_RE.test(owner) && OWNER_REPO_SEG_RE.test(repo);
}

function pemToPkcs8Bytes(pem: string): Uint8Array {
  const cleaned = pem
    .replace(/-----BEGIN [A-Z ]+-----/g, "")
    .replace(/-----END [A-Z ]+-----/g, "")
    .replace(/\s+/g, "");
  return base64Decode(cleaned);
}

async function mintAppJwt(appId: string, privateKeyPem: string, nowMs: number): Promise<string> {
  const nowSec = Math.floor(nowMs / 1000);
  const jwtHeader = base64UrlEncode(encodeUtf8(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const jwtPayload = base64UrlEncode(
    encodeUtf8(JSON.stringify({ iat: nowSec - 60, exp: nowSec + 540, iss: appId })),
  );
  const signingInput = `${jwtHeader}.${jwtPayload}`;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    toArrayBuffer(pemToPkcs8Bytes(privateKeyPem)),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    toArrayBuffer(encodeUtf8(signingInput)),
  );
  return `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
}

function computeTokenExpiresAtMs(expiresAtIso: unknown, nowMs: number): number {
  const defaultExpiry = nowMs + INSTALLATION_TOKEN_DEFAULT_TTL_MS;
  if (typeof expiresAtIso === "string" && expiresAtIso.trim().length > 0) {
    const parsedMs = Date.parse(expiresAtIso.trim());
    if (Number.isFinite(parsedMs)) {
      return Math.min(defaultExpiry, parsedMs - INSTALLATION_TOKEN_EXPIRY_SAFETY_MS);
    }
  }
  return defaultExpiry;
}

async function lookupRepoInstallationId(
  env: GitHubAppAuthEnv,
  appId: string,
  trimmedRepo: string,
  nowMs: number,
  getAppJwt: () => Promise<string>,
): Promise<number | null> {
  const repoCacheKey = `${appId}:${trimmedRepo.toLowerCase()}`;
  const cached = getFreshEntry(installationIdCache, repoCacheKey, nowMs);
  if (cached) {
    return cached.installationId;
  }

  const existingInflight = inflightInstallationIds.get(repoCacheKey);
  if (existingInflight) {
    return existingInflight;
  }

  const lookupPromise = (async (): Promise<number | null> => {
    try {
      const appJwt = await getAppJwt();
      const repoInstallRes = await hubFetch(
        `${GITHUB_API_BASE}/repos/${trimmedRepo}/installation`,
        {
          method: "GET",
          headers: {
            Authorization: `Bearer ${appJwt}`,
            Accept: "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
          },
        },
        env,
        { maxBytes: 64 * 1024 },
      );
      if (!repoInstallRes.ok) {
        return null;
      }
      const installData = await readResponseJsonBounded<{ id?: number }>(
        repoInstallRes,
        64 * 1024,
      );
      if (typeof installData.id !== "number" || !Number.isSafeInteger(installData.id)) {
        return null;
      }
      // Cache under repo-specific key ONLY when `/repos/{repo}/installation` succeeded.
      setBoundedEntry(
        installationIdCache,
        repoCacheKey,
        {
          installationId: installData.id,
          expiresAtMs: nowMs + INSTALLATION_ID_CACHE_TTL_MS,
        },
        MAX_GITHUB_APP_CACHE_ENTRIES,
      );
      return installData.id;
    } finally {
      inflightInstallationIds.delete(repoCacheKey);
    }
  })();

  inflightInstallationIds.set(repoCacheKey, lookupPromise);
  return lookupPromise;
}

async function lookupDefaultInstallationId(
  env: GitHubAppAuthEnv,
  appId: string,
  nowMs: number,
  getAppJwt: () => Promise<string>,
): Promise<number | null> {
  const defaultCacheKey = `${appId}:__default__`;
  const cached = getFreshEntry(installationIdCache, defaultCacheKey, nowMs);
  if (cached) {
    return cached.installationId;
  }

  const existingInflight = inflightInstallationIds.get(defaultCacheKey);
  if (existingInflight) {
    return existingInflight;
  }

  const lookupPromise = (async (): Promise<number | null> => {
    try {
      const appJwt = await getAppJwt();
      const listRes = await hubFetch(
        `${GITHUB_API_BASE}/app/installations?per_page=1`,
        {
          method: "GET",
          headers: {
            Authorization: `Bearer ${appJwt}`,
            Accept: "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
          },
        },
        env,
        { maxBytes: 64 * 1024 },
      );
      if (!listRes.ok) {
        return null;
      }
      const listData = await readResponseJsonBounded<Array<{ id?: number }>>(listRes, 64 * 1024);
      const firstId = Array.isArray(listData) ? listData[0]?.id : undefined;
      if (typeof firstId !== "number" || !Number.isSafeInteger(firstId)) {
        return null;
      }
      // Cache `/app/installations?per_page=1` strictly under `__default__`.
      setBoundedEntry(
        installationIdCache,
        defaultCacheKey,
        {
          installationId: firstId,
          expiresAtMs: nowMs + INSTALLATION_ID_CACHE_TTL_MS,
        },
        MAX_GITHUB_APP_CACHE_ENTRIES,
      );
      return firstId;
    } finally {
      inflightInstallationIds.delete(defaultCacheKey);
    }
  })();

  inflightInstallationIds.set(defaultCacheKey, lookupPromise);
  return lookupPromise;
}

/**
 * Retrieve a cached GitHub App installation access token or mint a new one via
 * RS256 App JWT exchange, using isolate-local bounded LRU caches and single-flight
 * deduplication for concurrent lookups/mints.
 *
 * Cache policy:
 *   - Repo installation IDs: cached under `appId:repoFullName.toLowerCase()` ONLY when
 *     `/repos/{repo}/installation` succeeds (24h TTL, max 512 entries).
 *   - Fallback installation IDs: cached strictly under `appId:__default__` and consulted
 *     ONLY when `allowFallbackFirstInstallation === true`.
 *   - Installation tokens: keyed by `appId:installationId`, ~50m TTL clamped to
 *     `expires_at - 10m`, max 512 entries. Evicted on 401/403/404 from `/access_tokens`.
 */
export async function getCachedGitHubAppToken(
  env: GitHubAppAuthEnv,
  options: GitHubAppTokenOptions = {},
): Promise<string | null> {
  const appId = env.GITHUB_APP_ID?.trim() ?? "";
  const privateKeyPem = env.GITHUB_APP_PRIVATE_KEY?.trim() ?? "";
  if (appId.length === 0 || privateKeyPem.length === 0) {
    return null;
  }

  const nowMs = options.nowMs ?? Date.now();
  const allowFallbackFirstInstallation = options.allowFallbackFirstInstallation ?? true;

  let cachedJwtPromise: Promise<string> | null = null;
  const getAppJwt = (): Promise<string> => {
    if (cachedJwtPromise === null) {
      cachedJwtPromise = mintAppJwt(appId, privateKeyPem, nowMs);
    }
    return cachedJwtPromise;
  };

  const trimmedRepo = options.repoFullName?.trim() ?? "";
  const hasValidRepo = trimmedRepo.length > 0 && isValidRepoFullName(trimmedRepo);

  let installationId: number | null = null;
  if (hasValidRepo) {
    installationId = await lookupRepoInstallationId(env, appId, trimmedRepo, nowMs, getAppJwt);
  }
  if (installationId === null && allowFallbackFirstInstallation) {
    installationId = await lookupDefaultInstallationId(env, appId, nowMs, getAppJwt);
  }
  if (installationId === null) {
    return null;
  }

  const tokenCacheKey = `${appId}:${installationId}`;
  const cachedToken = getFreshEntry(installationTokenCache, tokenCacheKey, nowMs);
  if (cachedToken) {
    return cachedToken.token;
  }

  const existingInflightToken = inflightTokens.get(tokenCacheKey);
  if (existingInflightToken) {
    return existingInflightToken;
  }

  const mintPromise = (async (): Promise<string | null> => {
    try {
      const appJwt = await getAppJwt();
      const tokRes = await hubFetch(
        `${GITHUB_API_BASE}/app/installations/${installationId}/access_tokens`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${appJwt}`,
            Accept: "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
          },
        },
        env,
        { maxBytes: 64 * 1024 },
      );
      if (!tokRes.ok) {
        if (tokRes.status === 401 || tokRes.status === 403 || tokRes.status === 404) {
          evictInstallationIdAndToken(appId, installationId);
        }
        return null;
      }
      const tokData = await readResponseJsonBounded<{ token?: string; expires_at?: string }>(
        tokRes,
        64 * 1024,
      );
      const minted = typeof tokData.token === "string" ? tokData.token.trim() : "";
      if (minted.length === 0) {
        return null;
      }

      const expiresAtMs = computeTokenExpiresAtMs(tokData.expires_at, nowMs);
      if (expiresAtMs > nowMs) {
        setBoundedEntry(
          installationTokenCache,
          tokenCacheKey,
          { token: minted, expiresAtMs },
          MAX_GITHUB_APP_CACHE_ENTRIES,
        );
      }
      return minted;
    } finally {
      inflightTokens.delete(tokenCacheKey);
    }
  })();

  inflightTokens.set(tokenCacheKey, mintPromise);
  return mintPromise;
}
