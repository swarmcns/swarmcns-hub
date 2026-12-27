// SPDX-License-Identifier: Apache-2.0
/**
 * Streaming Cloudflare HTMLRewriter for social OpenGraph metadata on:
 *   - /s/:slug     (Swarm Detail)
 *   - /h/:id       (Notable Result / Highlight)
 *   - /@:handle    (Permanent Contributor Profile)
 *
 * Security invariants:
 *   - Parameterized D1 queries only (zero interpolation in `.prepare()`).
 *   - Strips ASCII control characters and BiDi overrides from all DB text.
 *   - Escapes every attribute value (`&`, `<`, `>`, `"`, `'`) before emitting
 *     `<meta>` tags via HTMLRewriter.
 *   - Never leaks metadata from paused, quarantined, removed, or suspended records.
 *   - Attaches fresh per-request CSP nonce header and 60s edge cache headers.
 */

import { applySecurityHeaders, generateCspNonce } from "./auth";
import type { Env } from "../types";

export interface OgMetadata {
  title: string;
  description: string;
  imageUrl: string;
  canonicalUrl: string;
  ogType: "website" | "article" | "profile";
}

const SLUG_ROUTE_RE = /^\/s\/([^/]+(?:\/[^/]+)?)\/?$/;
const HIGHLIGHT_ROUTE_RE = /^\/h\/([^/]+)\/?$/;
const PROFILE_ROUTE_RE = /^\/@([^/]+)\/?$/;
const HANDLE_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const CONTROL_AND_BIDI_RE = /[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]/g;

export const OG_CACHE_CONTROL = "public, max-age=60, stale-while-revalidate=120";
const OG_CACHE_TTL_MS = 60_000;

interface CachedOgEntry {
  meta: OgMetadata;
  expiresAt: number;
}

const ogMetaCache = new Map<string, CachedOgEntry>();

/**
 * Check whether a request pathname should stream through HTMLRewriter for OG tags.
 */
export function isOgRewritePath(pathname: string): boolean {
  return (
    SLUG_ROUTE_RE.test(pathname) ||
    HIGHLIGHT_ROUTE_RE.test(pathname) ||
    PROFILE_ROUTE_RE.test(pathname)
  );
}

/**
 * Remove control/BiDi characters, collapse whitespace, and cap length.
 */
export function sanitizeMetaText(raw: string | null | undefined, maxLen: number): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw.replace(CONTROL_AND_BIDI_RE, " ").replace(/\s+/g, " ").trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
}

/**
 * Strictly escape XML/HTML attribute values for safe injection inside double quotes.
 */
export function escapeHtmlAttr(raw: string): string {
  return raw
    .replace(CONTROL_AND_BIDI_RE, " ")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function defaultOgMetadata(origin: string, pathname: string): OgMetadata {
  return {
    title: "SwarmCNS™ Hub — Open Swarm Registry & Duels Arena",
    description:
      "Join Git-verified AI agent swarms or race head-to-head in Swarm Duels — any IDE, zero vendor lock-in.",
    imageUrl: `${origin}/og/default.png`,
    canonicalUrl: `${origin}${pathname}`,
    ogType: "website",
  };
}

function safeDecodeSegment(raw: string): string | null {
  try {
    const decoded = decodeURIComponent(raw).trim();
    return decoded.length > 0 && decoded.length <= 128 ? decoded : null;
  } catch {
    return null;
  }
}

interface SwarmOgRow {
  id: string;
  slug: string;
  title: string;
  summary: string;
  mode: string;
  status: string;
  verification_oracle: string;
  has_bounty: number;
  bounty_usd_cents: number;
}

interface HighlightOgRow {
  id: string;
  title: string;
  summary: string;
  hero_delta: string | null;
  og_r2_key: string | null;
  swarm_title: string;
}

interface ProfileOgRow {
  handle: string;
  display_name: string | null;
  total_cred: number;
  duelist_cred: number;
  builder_cred: number;
  skeptic_cred: number;
  host_cred: number;
}

function formatUsdCents(cents: number): string {
  if (!Number.isFinite(cents) || cents <= 0) return "$0";
  const dollars = cents / 100;
  return Number.isInteger(dollars) ? `$${dollars}` : `$${dollars.toFixed(2)}`;
}

export async function resolveOgMetadata(
  db: D1Database,
  origin: string,
  pathname: string,
): Promise<OgMetadata> {
  const fallback = defaultOgMetadata(origin, pathname);

  const swarmMatch = SLUG_ROUTE_RE.exec(pathname);
  if (swarmMatch && swarmMatch[1]) {
    const slug = safeDecodeSegment(swarmMatch[1]);
    if (!slug) return fallback;
    const row = await db
      .prepare(
        `SELECT id, slug, title, summary, mode, status, verification_oracle,
                has_bounty, bounty_usd_cents
         FROM swarms
         WHERE (slug = ? COLLATE NOCASE OR repo_full_name = ? COLLATE NOCASE)
           AND status NOT IN ('moderating', 'paused', 'quarantined', 'removed')
         LIMIT 1`,
      )
      .bind(slug, slug)
      .first<SwarmOgRow>();
    if (!row) return fallback;

    const latestHighlight = await db
      .prepare(
        `SELECT id
         FROM notable_results
         WHERE swarm_id = ?
           AND og_r2_key IS NOT NULL
         ORDER BY is_featured DESC, created_at DESC
         LIMIT 1`,
      )
      .bind(row.id)
      .first<{ id: string }>();

    const bountyPrefix =
      row.has_bounty === 1 && row.bounty_usd_cents > 0
        ? `[${formatUsdCents(row.bounty_usd_cents)} Sponsor Bounty] `
        : "";
    const imageUrl = latestHighlight
      ? `${origin}/og/h/${encodeURIComponent(latestHighlight.id)}.png`
      : `${origin}/og/default.png`;

    return {
      title: `${sanitizeMetaText(row.title, 90)} — SwarmCNS™ Hub`,
      description: sanitizeMetaText(
        `${bountyPrefix}${row.summary}`,
        220,
      ),
      imageUrl,
      canonicalUrl: `${origin}/s/${encodeURIComponent(row.slug)}`,
      ogType: "article",
    };
  }

  const hlMatch = HIGHLIGHT_ROUTE_RE.exec(pathname);
  if (hlMatch && hlMatch[1]) {
    const id = safeDecodeSegment(hlMatch[1]);
    if (!id) return fallback;
    const row = await db
      .prepare(
        `SELECT n.id, n.title, n.summary, n.hero_delta, n.og_r2_key, w.title AS swarm_title
         FROM notable_results n
         INNER JOIN swarms w ON w.id = n.swarm_id
         WHERE n.id = ?
           AND w.status NOT IN ('moderating', 'paused', 'quarantined', 'removed')
         LIMIT 1`,
      )
      .bind(id)
      .first<HighlightOgRow>();
    if (!row) return fallback;

    const deltaPrefix = row.hero_delta ? `${sanitizeMetaText(row.hero_delta, 60)} · ` : "";
    return {
      title: `${sanitizeMetaText(row.title, 90)} — SwarmCNS™ Hub`,
      description: sanitizeMetaText(`${deltaPrefix}${row.summary}`, 220),
      imageUrl: `${origin}/og/h/${encodeURIComponent(row.id)}.png`,
      canonicalUrl: `${origin}/h/${encodeURIComponent(row.id)}`,
      ogType: "article",
    };
  }

  const profileMatch = PROFILE_ROUTE_RE.exec(pathname);
  if (profileMatch && profileMatch[1]) {
    const rawHandle = safeDecodeSegment(profileMatch[1]);
    if (!rawHandle || !HANDLE_RE.test(rawHandle)) return fallback;
    const row = await db
      .prepare(
        `SELECT handle, display_name, total_cred, duelist_cred, builder_cred,
                skeptic_cred, host_cred
         FROM users
         WHERE handle = ? COLLATE NOCASE
           AND account_state != 'suspended'
         LIMIT 1`,
      )
      .bind(rawHandle)
      .first<ProfileOgRow>();
    if (!row) return fallback;

    const namePrefix = row.display_name ? `${sanitizeMetaText(row.display_name, 50)} · ` : "";
    return {
      title: `@${sanitizeMetaText(row.handle, 39)} (${row.total_cred} Cred) — SwarmCNS™ Hub`,
      description: sanitizeMetaText(
        `${namePrefix}Ranked Cred: Duelist ${row.duelist_cred} · Builder ${row.builder_cred} · Skeptic ${row.skeptic_cred} · Host ${row.host_cred}`,
        220,
      ),
      imageUrl: `${origin}/og/default.png`,
      canonicalUrl: `${origin}/@${encodeURIComponent(row.handle)}`,
      ogType: "profile",
    };
  }

  return fallback;
}

function buildMetaTagsHtml(meta: OgMetadata): string {
  const tags = [
    `<meta name="description" content="${escapeHtmlAttr(meta.description)}" />`,
    `<meta property="og:type" content="${escapeHtmlAttr(meta.ogType)}" />`,
    `<meta property="og:site_name" content="SwarmCNS™ Hub" />`,
    `<meta property="og:title" content="${escapeHtmlAttr(meta.title)}" />`,
    `<meta property="og:description" content="${escapeHtmlAttr(meta.description)}" />`,
    `<meta property="og:image" content="${escapeHtmlAttr(meta.imageUrl)}" />`,
    `<meta property="og:url" content="${escapeHtmlAttr(meta.canonicalUrl)}" />`,
    `<meta name="twitter:card" content="summary_large_image" />`,
    `<meta name="twitter:title" content="${escapeHtmlAttr(meta.title)}" />`,
    `<meta name="twitter:description" content="${escapeHtmlAttr(meta.description)}" />`,
    `<meta name="twitter:image" content="${escapeHtmlAttr(meta.imageUrl)}" />`,
  ];
  return `\n    ${tags.join("\n    ")}\n  `;
}

/**
 * Resolve OG metadata with a bounded in-isolate TTL cache (skipped in test env
 * so dynamic D1 mutations are always reflected immediately).
 */
async function getOgMetadataCached(
  env: Env,
  origin: string,
  pathname: string,
): Promise<OgMetadata> {
  const useCache = env.HUB_ENV !== "test";
  const cacheKey = `${origin}${pathname}`;
  const nowMs = Date.now();
  if (useCache) {
    const hit = ogMetaCache.get(cacheKey);
    if (hit && hit.expiresAt > nowMs) {
      return hit.meta;
    }
  }
  const meta = await resolveOgMetadata(env.DB, origin, pathname);
  if (useCache) {
    if (ogMetaCache.size > 512) {
      ogMetaCache.clear();
    }
    ogMetaCache.set(cacheKey, { meta, expiresAt: nowMs + OG_CACHE_TTL_MS });
  }
  return meta;
}

/**
 * Rewrite the SPA `/index.html` stream with entity-specific OpenGraph tags and
 * attach a fresh per-request CSP nonce header + 60s public Cache-Control.
 */
export async function handleOgRewriteRequest(
  request: Request,
  env: Env,
  url: URL,
): Promise<Response> {
  const origin = env.HUB_ORIGIN ? env.HUB_ORIGIN.replace(/\/+$/, "") : url.origin;
  let meta: OgMetadata;
  try {
    meta = await getOgMetadataCached(env, origin, url.pathname);
  } catch (err) {
    console.error(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: "error",
        event: "og_metadata_lookup_failed",
        path: url.pathname,
        error: err instanceof Error ? err.message : "unknown_error",
      }),
    );
    meta = defaultOgMetadata(origin, url.pathname);
  }

  // Request `/` (never `/index.html`, which Workers Static Assets redirects to `/`).
  const assetReq = new Request(new URL("/", url.origin).toString(), {
    method: "GET",
    headers: { Accept: "text/html" },
  });
  const assetRes = await env.ASSETS.fetch(assetReq);
  const nonce = generateCspNonce();
  const headers = applySecurityHeaders(new Headers(assetRes.headers), nonce);
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Cache-Control", OG_CACHE_CONTROL);
  headers.delete("Content-Length");
  headers.delete("ETag");

  const metaHtml = buildMetaTagsHtml(meta);
  const escapedTitle = meta.title;

  const rewritten = new HTMLRewriter()
    .on("title", {
      element(el) {
        el.setInnerContent(escapedTitle, { html: false });
      },
    })
    .on(
      'meta[name="description"], meta[property^="og:"], meta[name^="twitter:"]',
      {
        element(el) {
          el.remove();
        },
      },
    )
    .on("head", {
      element(el) {
        el.onEndTag((end) => {
          end.before(metaHtml, { html: true });
        });
      },
    })
    .transform(
      new Response(request.method === "HEAD" ? null : assetRes.body, {
        status: assetRes.status,
        statusText: assetRes.statusText,
        headers,
      }),
    );

  return rewritten;
}
