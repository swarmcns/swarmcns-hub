// SPDX-License-Identifier: Apache-2.0
/**
 * Edge SWR cache helpers (`caches.default`) with canonicalized sorted query keys,
 * targeted mutation purges, and separate loose IP rate limiting for `?q=` cache misses.
 */

import type { Env } from "../types";

export const DEFAULT_EDGE_CACHE_TTL_SECONDS = 30;
const MAX_TRACKED_CACHE_KEYS = 500;
const MAX_CACHE_SEARCH_LEN = 100;

const ALLOWED_CACHE_PARAMS_BY_PATH: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  "/api/v1/swarms": new Set([
    "status",
    "mode",
    "oracle",
    "lane",
    "has_bounty",
    "weight_class",
    "q",
    "sort",
    "dir",
    "limit",
    "offset",
    "cursor",
  ]),
  "/api/v1/leaderboards": new Set([
    "board",
    "domain",
    "mode",
    "oracle",
    "swarm",
    "axis",
    "window",
    "weight_class",
    "q",
    "limit",
    "offset",
    "cursor",
  ]),
});

const LOWERCASE_ENUM_PARAMS = new Set([
  "sort",
  "dir",
  "board",
  "domain",
  "axis",
  "window",
  "weight_class",
  "has_bounty",
  "mode",
  "oracle",
  "status",
  "lane",
]);

const trackedEdgeCacheKeys = new Set<string>();

function getDefaultEdgeCache(): Cache | null {
  if (typeof caches === "undefined") {
    return null;
  }
  const maybeDefault = (caches as unknown as { default?: Cache }).default;
  return maybeDefault ?? null;
}

function trackCacheKey(cacheUrl: string): void {
  if (trackedEdgeCacheKeys.has(cacheUrl)) {
    return;
  }
  if (trackedEdgeCacheKeys.size >= MAX_TRACKED_CACHE_KEYS) {
    const oldest = trackedEdgeCacheKeys.values().next().value;
    if (oldest !== undefined) {
      trackedEdgeCacheKeys.delete(oldest);
    }
  }
  trackedEdgeCacheKeys.add(cacheUrl);
}

export function clearTrackedEdgeCacheKeys(): void {
  trackedEdgeCacheKeys.clear();
}

/**
 * Canonicalize a public GET URL by trimming trailing slashes, allowlisting only
 * recognized query parameters per route, lowercasing enum values, clamping `q`,
 * and sorting non-empty query parameters lexicographically by `(key, value)`.
 */
export function canonicalizePublicCacheUrl(rawUrl: string): string {
  const url = new URL(rawUrl);
  if (url.pathname.length > 1 && url.pathname.endsWith("/")) {
    url.pathname = url.pathname.replace(/\/+$/, "");
  }
  url.hash = "";

  const allowlist = ALLOWED_CACHE_PARAMS_BY_PATH[url.pathname];
  const entries: Array<[string, string]> = [];
  for (const [k, v] of url.searchParams.entries()) {
    const key = k.trim().toLowerCase();
    if (key.length === 0) continue;
    if (allowlist && !allowlist.has(key)) continue;

    let val = v.trim();
    if (val.length === 0) continue;
    if (key === "q") {
      val = val.slice(0, MAX_CACHE_SEARCH_LEN);
    } else if (LOWERCASE_ENUM_PARAMS.has(key)) {
      val = val.toLowerCase();
    }
    entries.push([key, val]);
  }
  entries.sort((a, b) => {
    if (a[0] !== b[0]) return a[0] < b[0] ? -1 : 1;
    return a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0;
  });

  const canonicalParams = new URLSearchParams();
  for (const [k, v] of entries) {
    canonicalParams.append(k, v);
  }
  url.search = canonicalParams.toString();
  return url.toString();
}

/**
 * Look up a canonical cache URL in `caches.default`. Returns `null` when unavailable
 * (e.g., Node/Vitest environments without Cloudflare Cache API).
 */
export async function matchEdgeCache(cacheUrl: string): Promise<Response | null> {
  const cache = getDefaultEdgeCache();
  if (!cache) return null;
  try {
    const hit = await cache.match(cacheUrl);
    if (!hit) return null;
    const headers = new Headers(hit.headers);
    headers.set("X-Hub-Edge-Cache", "HIT");
    return new Response(hit.body, {
      status: hit.status,
      statusText: hit.statusText,
      headers,
    });
  } catch {
    return null;
  }
}

/**
 * Store a cacheable 200 GET response in `caches.default` with SWR Cache-Control headers.
 */
export async function putEdgeCache(
  cacheUrl: string,
  response: Response,
  ttlSeconds: number = DEFAULT_EDGE_CACHE_TTL_SECONDS,
): Promise<void> {
  if (response.status !== 200) return;
  const cacheControl = response.headers.get("Cache-Control") ?? "";
  if (cacheControl.toLowerCase().includes("no-store")) return;

  const cache = getDefaultEdgeCache();
  if (!cache) return;

  try {
    const ttl = Math.max(1, Math.min(300, Math.trunc(ttlSeconds)));
    const cloned = response.clone();
    const headers = new Headers(cloned.headers);
    if (!headers.has("Cache-Control")) {
      headers.set("Cache-Control", `public, max-age=${ttl}, stale-while-revalidate=${ttl * 2}`);
    }
    headers.set("X-Hub-Edge-Cache", "MISS");
    const toStore = new Response(cloned.body, {
      status: cloned.status,
      statusText: cloned.statusText,
      headers,
    });
    await cache.put(cacheUrl, toStore);
    trackCacheKey(cacheUrl);
  } catch {
    // Non-fatal: cache write failure must not break public reads.
  }
}

/**
 * Enforce a separate loose IP bucket (`search_miss:<ip>`) on uncached `?q=` queries.
 */
export async function checkSearchMissRateLimit(
  request: Request,
  env: Pick<Env, "RATE_LIMITER"> & { SEARCH_RATE_LIMITER?: { limit(options: { key: string }): Promise<{ success: boolean }> } },
): Promise<{ allowed: boolean }> {
  const limiter = env.SEARCH_RATE_LIMITER ?? env.RATE_LIMITER;
  if (!limiter || typeof limiter.limit !== "function") {
    return { allowed: true };
  }
  const ip = request.headers.get("CF-Connecting-IP")?.trim() || "unknown";
  const res = await limiter.limit({ key: `search_miss:${ip}` });
  return { allowed: res.success };
}

/**
 * Purge canonical catalog/leaderboard/detail/status edge cache keys and any tracked
 * query-string variants after swarm registration, pause, kill-switch, or webhook changes.
 */
export async function purgeHubEdgeCache(
  env: Pick<Env, "HUB_ORIGIN">,
  hints?: { swarmId?: string; slug?: string; repoFullName?: string },
): Promise<void> {
  const cache = getDefaultEdgeCache();
  const origin = env.HUB_ORIGIN?.trim().replace(/\/+$/, "") || "";
  const keysToDelete = new Set<string>();

  if (origin.length > 0) {
    keysToDelete.add(`${origin}/api/v1/swarms`);
    keysToDelete.add(`${origin}/api/v1/leaderboards`);
    keysToDelete.add(`${origin}/api/v1/leaderboards?board=global`);
    keysToDelete.add(`${origin}/api/v1/leaderboards?board=rigs`);
    if (hints?.swarmId) {
      const id = encodeURIComponent(hints.swarmId);
      keysToDelete.add(`${origin}/api/v1/swarms/${id}`);
      keysToDelete.add(`${origin}/api/v1/swarms/${id}/status`);
    }
    if (hints?.slug) {
      const slug = encodeURIComponent(hints.slug);
      keysToDelete.add(`${origin}/api/v1/swarms/${slug}`);
      keysToDelete.add(`${origin}/api/v1/swarms/${slug}/status`);
    }
    if (hints?.repoFullName) {
      const parts = hints.repoFullName.split("/").map((seg) => encodeURIComponent(seg));
      if (parts.length === 2 && parts[0] && parts[1]) {
        keysToDelete.add(`${origin}/api/v1/swarms/${parts[0]}/${parts[1]}`);
        keysToDelete.add(`${origin}/api/v1/swarms/${parts[0]}/${parts[1]}/status`);
      }
    }
  }

  for (const tracked of trackedEdgeCacheKeys) {
    try {
      const u = new URL(tracked);
      const p = u.pathname;
      const matchesHint =
        (hints?.swarmId && p.includes(encodeURIComponent(hints.swarmId))) ||
        (hints?.slug && p.includes(encodeURIComponent(hints.slug))) ||
        (hints?.repoFullName && p.toLowerCase().includes(hints.repoFullName.toLowerCase()));
      if (
        p === "/api/v1/swarms" ||
        p === "/api/v1/leaderboards" ||
        matchesHint
      ) {
        keysToDelete.add(tracked);
        trackedEdgeCacheKeys.delete(tracked);
      }
    } catch {
      trackedEdgeCacheKeys.delete(tracked);
    }
  }

  if (!cache || keysToDelete.size === 0) {
    return;
  }

  await Promise.all(
    [...keysToDelete].map(async (key) => {
      try {
        await cache.delete(key);
      } catch {
        // Ignore individual cache delete errors.
      }
    }),
  );
}
