// SPDX-License-Identifier: Apache-2.0
/**
 * Public media, embeddable badge, and RFC 4287 Atom 1.0 feed routes:
 *   - GET /og/h/:id.png       -> R2 immutable PNG read, fallback to DEFAULT_OG_PNG_BYTES
 *   - GET /og/default.png     -> pre-baked default 1200x630 Navy & Coral Hub OG PNG
 *   - GET /u/:handle/badge.svg?theme=auto|dark|light -> embeddable GitHub README SVG badge
 *   - GET /feed.atom          -> RFC 4287 Atom 1.0 feed of verified Notable Results
 *   - GET /feed/weekly.atom   -> RFC 4287 Atom 1.0 feed of last 7 days verified highlights
 *
 * Security invariants:
 *   - Zero synchronous WASM execution on hot HTTP requests.
 *   - Parameterized D1 queries only.
 *   - 100% `escapeXml()` on every dynamic string across SVG and Atom XML.
 *   - Strictly excludes `provisional`, `refuted`, `disputed`, `disqualified`,
 *     `unranked_self_hosted`, `paused`, `quarantined`, `removed`, and `suspended` records.
 */

import {
  DEFAULT_OG_PNG_BYTES,
  escapeXml,
  isValidNotableId,
  OG_DEFAULT_CACHE_CONTROL,
  OG_FALLBACK_CACHE_CONTROL,
  OG_IMMUTABLE_CACHE_CONTROL,
  ogR2KeyForHighlight,
  sanitizeXmlText,
} from "../lib/ogRenderer";
import type { Env } from "../types";

export type BadgeTheme = "auto" | "dark" | "light";

const OG_HIGHLIGHT_PNG_RE = /^\/og\/h\/([^/]+)\.png$/;
const USER_BADGE_SVG_RE = /^\/u\/([^/]+)\/badge\.svg$/;
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;

export const BADGE_CACHE_CONTROL = "public, max-age=300, stale-while-revalidate=600";
export const ATOM_CACHE_CONTROL = "public, max-age=300, stale-while-revalidate=600";
const SVG_CSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

export interface UserBadgeData {
  handle: string;
  totalCred: number;
  duelistCred: number;
  builderCred: number;
  skepticCred: number;
  hostCred: number;
  communityCred: number;
  rigBadges: string[];
  theme: BadgeTheme;
}

export interface AtomFeedEntryData {
  id: string;
  kind: string;
  title: string;
  summary: string;
  heroDelta: string | null;
  swarmSlug: string;
  swarmTitle: string;
  handle: string | null;
  proofSha256: string | null;
  createdAtMs: number;
}

export function isMediaRoute(pathname: string): boolean {
  return (
    pathname === "/og/default.png" ||
    OG_HIGHLIGHT_PNG_RE.test(pathname) ||
    USER_BADGE_SVG_RE.test(pathname) ||
    pathname === "/feed.atom" ||
    pathname === "/feed/weekly.atom"
  );
}

export function parseBadgeTheme(raw: string | null): BadgeTheme {
  const normalized = (raw ?? "auto").trim().toLowerCase();
  if (normalized === "dark" || normalized === "light" || normalized === "auto") {
    return normalized;
  }
  return "auto";
}

function safeDecodeSegment(raw: string): string | null {
  try {
    const decoded = decodeURIComponent(raw).trim();
    if (decoded.length === 0 || decoded.length > 128) return null;
    if (decoded.includes("/") || decoded.includes("\\") || decoded.includes("\0")) return null;
    return decoded;
  } catch {
    return null;
  }
}

function getOrigin(env: Env, url: URL): string {
  const raw = env.HUB_ORIGIN ? env.HUB_ORIGIN.trim() : url.origin;
  return raw.replace(/\/+$/, "");
}

/**
 * Render an embeddable GitHub README SVG badge displaying 4-axis Cred and
 * receipt-attested Rig badges with `auto`, `dark`, or `light` theming.
 * 100% `escapeXml()` sanitized.
 */
export function buildUserBadgeSvg(data: UserBadgeData): string {
  const safeHandle = `gh/${sanitizeXmlText(data.handle, 39) || "unknown"}`;
  const axesSummary = `D ${data.duelistCred} · B ${data.builderCred} · S ${data.skepticCred} · H ${data.hostCred}`;
  const commSuffix = data.communityCred > 0 ? ` (+${data.communityCred} Comm)` : "";

  const cleanRigs = data.rigBadges
    .map((r) => sanitizeXmlText(r, 18))
    .filter((r) => r.length > 0);
  const shownRigs = cleanRigs.slice(0, 4);
  const extraRigCount = Math.max(0, cleanRigs.length - shownRigs.length);

  const rigLabels = extraRigCount > 0 ? [...shownRigs, `+${extraRigCount}`] : shownRigs;
  const pillSpecs: Array<{ label: string; x: number; width: number }> = [];
  let cursorX = 18;
  const badgeWidth = 468;
  for (const label of rigLabels) {
    const width = Math.min(132, Math.max(54, label.length * 7 + 20));
    if (cursorX + width > badgeWidth - 18) break;
    pillSpecs.push({ label, x: cursorX, width });
    cursorX += width + 8;
  }

  const hasRigs = pillSpecs.length > 0;
  const badgeHeight = hasRigs ? 132 : 98;

  const paletteStyle =
    data.theme === "dark"
      ? `.bg{fill:#0F1B2D}.border{stroke:#2D466A}.panel{fill:#182942}.title{fill:#F8FAFC}.muted{fill:#94A3B8}.pill{fill:#182942;stroke:#2F4C75}.pillText{fill:#E2E8F0}`
      : data.theme === "light"
        ? `.bg{fill:#FFFFFF}.border{stroke:#CBD5E1}.panel{fill:#F4F6FA}.title{fill:#0F1B2D}.muted{fill:#475569}.pill{fill:#F1F5F9;stroke:#CBD5E1}.pillText{fill:#1E293B}`
        : `.bg{fill:#FFFFFF}.border{stroke:#CBD5E1}.panel{fill:#F4F6FA}.title{fill:#0F1B2D}.muted{fill:#475569}.pill{fill:#F1F5F9;stroke:#CBD5E1}.pillText{fill:#1E293B}` +
          `@media (prefers-color-scheme:dark){.bg{fill:#0F1B2D}.border{stroke:#2D466A}.panel{fill:#182942}.title{fill:#F8FAFC}.muted{fill:#94A3B8}.pill{fill:#182942;stroke:#2F4C75}.pillText{fill:#E2E8F0}}`;

  const rigSvg = pillSpecs
    .map(
      (p) =>
        `<rect class="pill" x="${p.x}" y="92" width="${p.width}" height="24" rx="6" stroke-width="1"/>` +
        `<text class="pillText" x="${p.x + Math.round(p.width / 2)}" y="108" text-anchor="middle" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="600">${escapeXml(p.label)}</text>`,
    )
    .join("");

  const ariaLabel = `SwarmCNS Hub badge for ${safeHandle}: ${data.totalCred} Cred (${axesSummary}${commSuffix})`;

  return `<?xml version="1.0" encoding="utf-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="${badgeWidth}" height="${badgeHeight}" viewBox="0 0 ${badgeWidth} ${badgeHeight}" role="img" aria-label="${escapeXml(ariaLabel)}">
  <title>${escapeXml(ariaLabel)}</title>
  <style>${paletteStyle}.accent{fill:#E2553F}</style>
  <rect class="bg border" x="0.75" y="0.75" width="${badgeWidth - 1.5}" height="${badgeHeight - 1.5}" rx="12" stroke-width="1.5"/>
  <rect class="accent" x="0.75" y="0.75" width="${badgeWidth - 1.5}" height="4" rx="2"/>
  <rect class="accent" x="18" y="18" width="28" height="28" rx="7"/>
  <path d="M25 32 L30 37 L39 27" fill="none" stroke="#FFFFFF" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
  <text class="muted" x="56" y="29" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif" font-size="11" font-weight="700" letter-spacing="0.6">SWARMCNS HUB</text>
  <text class="title" x="56" y="45" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="14" font-weight="700">${escapeXml(safeHandle)}</text>
  <rect class="panel" x="326" y="16" width="124" height="36" rx="8"/>
  <text class="accent" x="388" y="34" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif" font-size="16" font-weight="800">${escapeXml(data.totalCred)} Cred</text>
  <text class="muted" x="388" y="47" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif" font-size="9" font-weight="600">RANKED 4-AXIS</text>
  <text class="muted" x="18" y="75" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="12" font-weight="600">${escapeXml(`${axesSummary}${commSuffix}`)}</text>
  ${rigSvg}
</svg>`;
}

/**
 * Build an RFC 4287 Atom 1.0 XML feed for verified Notable Results.
 * 100% `escapeXml()` sanitized (including CDATA terminator neutralization).
 */
export function buildAtomFeedXml(params: {
  origin: string;
  selfPath: string;
  title: string;
  subtitle: string;
  updatedMs: number;
  entries: AtomFeedEntryData[];
}): string {
  const origin = params.origin.replace(/\/+$/, "");
  const selfUrl = `${origin}${params.selfPath}`;
  const updatedIso = new Date(params.updatedMs).toISOString();

  const entryXml = params.entries.map((entry) => {
    const encodedId = encodeURIComponent(entry.id);
    const encodedSlug = encodeURIComponent(entry.swarmSlug);
    const permalink = `${origin}/h/${encodedId}`;
    const swarmUrl = `${origin}/s/${encodedSlug}`;
    const ogImageUrl = `${origin}/og/h/${encodedId}.png`;
    const entryUpdated = new Date(entry.createdAtMs).toISOString();
    const deltaPart = entry.heroDelta ? `${sanitizeXmlText(entry.heroDelta, 80)} — ` : "";
    const receiptPart = entry.proofSha256
      ? ` Receipt SHA-256: ${sanitizeXmlText(entry.proofSha256, 64)}.`
      : "";
    const handlePart = entry.handle ? ` by gh/${sanitizeXmlText(entry.handle, 39)}` : "";
    const summaryText = `${deltaPart}${sanitizeXmlText(entry.summary, 280)}${receiptPart}`;
    const contentText = `${entry.title}${handlePart} on ${entry.swarmTitle} (${swarmUrl}). ${summaryText} Permalink: ${permalink}`;
    const authorXml = entry.handle
      ? `\n    <author><name>gh/${escapeXml(sanitizeXmlText(entry.handle, 39))}</name></author>`
      : "";

    return `  <entry>
    <id>${escapeXml(permalink)}</id>
    <title>${escapeXml(sanitizeXmlText(entry.title, 180))}</title>
    <link rel="alternate" type="text/html" href="${escapeXml(permalink)}" />
    <link rel="enclosure" type="image/png" href="${escapeXml(ogImageUrl)}" />
    <updated>${escapeXml(entryUpdated)}</updated>${authorXml}
    <category term="${escapeXml(sanitizeXmlText(entry.kind, 48))}" />
    <summary type="text">${escapeXml(summaryText)}</summary>
    <content type="text">${escapeXml(contentText)}</content>
  </entry>`;
  });

  return `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${escapeXml(selfUrl)}</id>
  <title>${escapeXml(params.title)}</title>
  <subtitle>${escapeXml(params.subtitle)}</subtitle>
  <link rel="self" type="application/atom+xml" href="${escapeXml(selfUrl)}" />
  <link rel="alternate" type="text/html" href="${escapeXml(`${origin}/highlights`)}" />
  <updated>${escapeXml(updatedIso)}</updated>
  <generator>SwarmCNS Hub</generator>
${entryXml.join("\n")}
</feed>`;
}

function pngResponse(
  bytes: Uint8Array | ReadableStream | null,
  cacheControl: string,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    "Content-Type": "image/png",
    "Cache-Control": cacheControl,
    "X-Content-Type-Options": "nosniff",
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  return new Response(bytes, { status: 200, headers });
}

async function handleDefaultOgPng(request: Request): Promise<Response> {
  return pngResponse(
    request.method === "HEAD" ? null : DEFAULT_OG_PNG_BYTES,
    OG_DEFAULT_CACHE_CONTROL,
  );
}

async function handleHighlightOgPng(
  request: Request,
  env: Env,
  rawId: string,
): Promise<Response> {
  const decodedId = safeDecodeSegment(rawId);
  if (!decodedId || !isValidNotableId(decodedId)) {
    return new Response(
      JSON.stringify({ ok: false, error: "invalid_highlight_id" }),
      {
        status: 400,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      },
    );
  }

  const key = ogR2KeyForHighlight(decodedId);
  const obj = await env.ARTIFACTS.get(key);
  if (!obj) {
    return pngResponse(
      request.method === "HEAD" ? null : DEFAULT_OG_PNG_BYTES,
      OG_FALLBACK_CACHE_CONTROL,
      { "X-Hub-Og-Fallback": "default" },
    );
  }

  const extra: Record<string, string> = {};
  if (obj.httpEtag) {
    extra.ETag = obj.httpEtag;
  }
  return pngResponse(
    request.method === "HEAD" ? null : obj.body,
    OG_IMMUTABLE_CACHE_CONTROL,
    extra,
  );
}

interface UserBadgeRow {
  handle: string;
  duelist_cred: number;
  builder_cred: number;
  skeptic_cred: number;
  host_cred: number;
  total_cred: number;
  community_cred: number;
  rig_badges_json: string;
}

async function handleUserBadgeSvg(
  request: Request,
  env: Env,
  url: URL,
  rawHandle: string,
): Promise<Response> {
  const handle = safeDecodeSegment(rawHandle);
  if (!handle) {
    return new Response("Not Found", {
      status: 404,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  const user = await env.DB.prepare(
    `SELECT handle, duelist_cred, builder_cred, skeptic_cred, host_cred,
            total_cred, community_cred, rig_badges_json
     FROM users
     WHERE handle = ? COLLATE NOCASE
       AND account_state != 'suspended'
     LIMIT 1`,
  )
    .bind(handle)
    .first<UserBadgeRow>();

  if (!user) {
    return new Response("Not Found", {
      status: 404,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  let rigBadges: string[] = [];
  try {
    const parsed: unknown = JSON.parse(user.rig_badges_json);
    if (Array.isArray(parsed)) {
      rigBadges = parsed.filter((v): v is string => typeof v === "string");
    }
  } catch {
    rigBadges = [];
  }

  const theme = parseBadgeTheme(url.searchParams.get("theme"));
  const svg = buildUserBadgeSvg({
    handle: user.handle,
    totalCred: user.total_cred,
    duelistCred: user.duelist_cred,
    builderCred: user.builder_cred,
    skepticCred: user.skeptic_cred,
    hostCred: user.host_cred,
    communityCred: user.community_cred,
    rigBadges,
    theme,
  });

  return new Response(request.method === "HEAD" ? null : svg, {
    status: 200,
    headers: {
      "Content-Type": "image/svg+xml; charset=utf-8",
      "Cache-Control": BADGE_CACHE_CONTROL,
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": SVG_CSP,
    },
  });
}

interface AtomFeedRow {
  id: string;
  kind: string;
  title: string;
  summary: string;
  hero_delta: string | null;
  created_at: number;
  swarm_slug: string;
  swarm_title: string;
  handle: string | null;
  proof_sha256: string | null;
}

async function handleAtomFeed(
  request: Request,
  env: Env,
  url: URL,
  weekly: boolean,
): Promise<Response> {
  const nowMs = Date.now();
  const minCreatedAt = weekly ? nowMs - WEEK_MS : 0;

  const result = await env.DB.prepare(
    `SELECT n.id, n.kind, n.title, n.summary, n.hero_delta, n.created_at,
            w.slug AS swarm_slug, w.title AS swarm_title,
            u.handle, s.proof_sha256
     FROM notable_results n
     INNER JOIN swarms w ON w.id = n.swarm_id
     LEFT JOIN submissions s ON s.id = n.submission_id
     LEFT JOIN users u ON u.id = s.user_id
     WHERE w.status NOT IN ('moderating', 'paused', 'quarantined', 'removed')
       AND (n.submission_id IS NULL OR s.status = 'verified')
       AND (u.id IS NULL OR u.account_state != 'suspended')
       AND n.created_at >= ?
     ORDER BY n.created_at DESC
     LIMIT 50`,
  )
    .bind(minCreatedAt)
    .all<AtomFeedRow>();

  const entries: AtomFeedEntryData[] = result.results.map((row) => ({
    id: row.id,
    kind: row.kind,
    title: row.title,
    summary: row.summary,
    heroDelta: row.hero_delta,
    swarmSlug: row.swarm_slug,
    swarmTitle: row.swarm_title,
    handle: row.handle,
    proofSha256: row.proof_sha256,
    createdAtMs: row.created_at,
  }));

  const updatedMs = entries.length > 0 ? Math.max(...entries.map((e) => e.createdAtMs)) : nowMs;
  const xml = buildAtomFeedXml({
    origin: getOrigin(env, url),
    selfPath: weekly ? "/feed/weekly.atom" : "/feed.atom",
    title: weekly
      ? "SwarmCNS™ Hub — Weekly Verified Highlights"
      : "SwarmCNS™ Hub — Verified Highlights",
    subtitle: "Git-verified AI agent swarm breakthroughs, Par upsets, and proof completions.",
    updatedMs,
    entries,
  });

  return new Response(request.method === "HEAD" ? null : xml, {
    status: 200,
    headers: {
      "Content-Type": "application/atom+xml; charset=utf-8",
      "Cache-Control": ATOM_CACHE_CONTROL,
      "X-Content-Type-Options": "nosniff",
    },
  });
}

const REPLAY_CACHE_CONTROL = "public, max-age=300";

interface ReplayLookupRow {
  replay_r2_key: string | null;
}

/**
 * Serve a verified integer-only match replay JSON blob from R2 (`GET /api/v1/replays/:submissionId`).
 * Strictly excludes refuted/disqualified submissions and paused/quarantined/removed swarms.
 */
export async function handleGetReplay(
  request: Request,
  env: Env,
  rawSubmissionId: string,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(
      JSON.stringify({ ok: false, error: "method_not_allowed" }),
      {
        status: 405,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      },
    );
  }

  const submissionId = safeDecodeSegment(rawSubmissionId);
  if (!submissionId) {
    return new Response(
      JSON.stringify({ ok: false, error: "replay_not_found" }),
      {
        status: 404,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      },
    );
  }

  const row = await env.DB.prepare(
    `SELECT sub.replay_r2_key
     FROM submissions sub
     INNER JOIN swarms sw ON sw.id = sub.swarm_id
     WHERE sub.id = ?
       AND sub.status NOT IN ('refuted', 'disqualified')
       AND sw.status NOT IN ('moderating', 'paused', 'quarantined', 'removed')
       AND sub.replay_r2_key IS NOT NULL
     LIMIT 1`,
  )
    .bind(submissionId)
    .first<ReplayLookupRow>();

  if (!row || !row.replay_r2_key) {
    return new Response(
      JSON.stringify({ ok: false, error: "replay_not_found" }),
      {
        status: 404,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      },
    );
  }

  const obj = await env.ARTIFACTS.get(row.replay_r2_key);
  if (!obj) {
    return new Response(
      JSON.stringify({ ok: false, error: "replay_not_found" }),
      {
        status: 404,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      },
    );
  }

  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": REPLAY_CACHE_CONTROL,
    "X-Content-Type-Options": "nosniff",
  });
  if (obj.httpEtag) {
    headers.set("ETag", obj.httpEtag);
  }
  return new Response(request.method === "HEAD" ? null : obj.body, {
    status: 200,
    headers,
  });
}

/**
 * Route dispatcher for /og/default.png, /og/h/:id.png, /u/:handle/badge.svg,
 * /feed.atom, and /feed/weekly.atom.
 */
export async function handleMediaRequest(
  request: Request,
  env: Env,
  url: URL,
): Promise<Response> {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(
      JSON.stringify({ ok: false, error: "method_not_allowed" }),
      {
        status: 405,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      },
    );
  }

  const pathname = url.pathname;
  if (pathname === "/og/default.png") {
    return handleDefaultOgPng(request);
  }

  const ogMatch = OG_HIGHLIGHT_PNG_RE.exec(pathname);
  if (ogMatch && ogMatch[1]) {
    return handleHighlightOgPng(request, env, ogMatch[1]);
  }

  const badgeMatch = USER_BADGE_SVG_RE.exec(pathname);
  if (badgeMatch && badgeMatch[1]) {
    return handleUserBadgeSvg(request, env, url, badgeMatch[1]);
  }

  if (pathname === "/feed.atom") {
    return handleAtomFeed(request, env, url, false);
  }
  if (pathname === "/feed/weekly.atom") {
    return handleAtomFeed(request, env, url, true);
  }

  return new Response(
    JSON.stringify({ ok: false, error: "not_found", path: pathname }),
    {
      status: 404,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    },
  );
}
