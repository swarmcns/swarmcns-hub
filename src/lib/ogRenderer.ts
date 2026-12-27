// SPDX-License-Identifier: Apache-2.0
/**
 * Viral Highlights OpenGraph SVG/PNG renderer and async R2 caching pipeline.
 *
 * Security & performance invariants:
 *   - Pure TypeScript XML-escaped SVG templates (zero Satori WASM, zero external
 *     image/font network fetches, zero <script>/<foreignObject>/on*=).
 *   - `escapeXml()` strips ASCII control chars, XML-invalid chars, and Unicode
 *     BiDi overrides/isolates, and escapes &, <, >, ", ' (neutralizing ]]> too).
 *   - `renderSvgToPng()` runs strictly inside the `HUB_OG_QUEUE` (or fallback
 *     `HUB_SYNC_QUEUE`) consumer via `@cf-wasm/resvg` (`Resvg.async`), never
 *     synchronously on hot HTTP GET paths.
 *   - Hot `GET /og/h/:id.png` cache misses return pre-baked `DEFAULT_OG_PNG_BYTES`
 *     (real 1200x630 Navy & Coral PNG, zero WASM invocation).
 */

import { Resvg, initResvg, type InitInput } from "@cf-wasm/resvg/others";
import { sha256Hex } from "./crypto";
import { extractRigBadgesFromJson } from "./cred";
import { getEmbeddedOgFontBuffers } from "./ogFonts";

export const OG_WIDTH = 1200;
export const OG_HEIGHT = 630;
export const OG_RENDER_VERSION = 2;
export const OG_IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable";
export const OG_FALLBACK_CACHE_CONTROL = "public, max-age=60, stale-while-revalidate=120";
export const OG_DEFAULT_CACHE_CONTROL = "public, max-age=86400, stale-while-revalidate=604800";

const PNG_MAGIC = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const NOTABLE_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
const HEX_SHA256_RE = /^[a-fA-F0-9]{12,64}$/;
// Strips C0 control chars (keeping tab/LF/CR only if normalized below), DEL,
// Unicode BiDi overrides/isolates/marks, and XML 1.0 non-characters.
const CONTROL_AND_BIDI_RE =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ufffe\uffff]/g;

const KIND_LABELS: Readonly<Record<string, string>> = Object.freeze({
  record_broken: "RECORD BROKEN",
  efficiency_upset: "EFFICIENCY UPSET",
  proof_cracked: "PROOF CRACKED",
  mega_swarm_shipped: "MEGA-SWARM SHIPPED",
  skeptic_catch: "SKEPTIC CATCH",
  bot_match_of_the_day: "BOT MATCH OF THE DAY",
  weekly_duel_kickoff: "WEEKLY DUEL KICKOFF",
});

export interface HighlightOgData {
  id: string;
  kind: string;
  title: string;
  summary: string;
  heroDelta: string | null;
  swarmTitle: string;
  swarmSlug: string;
  handle: string | null;
  proofSha256: string | null;
  rigBadges: string[];
  origin?: string;
}

export interface RenderPngOptions {
  width?: number;
  fontBuffers?: Uint8Array[];
}

export interface OgRenderEnv {
  DB: D1Database;
  ARTIFACTS: R2Bucket;
  HUB_ORIGIN?: string;
}

export interface OgQueueRenderResult {
  ok: boolean;
  skippedReason?: string;
  key?: string;
  bytes?: number;
  width?: number;
  height?: number;
  error?: string;
}

/**
 * Strip control, XML-invalid, and BiDi characters and strictly escape XML 1.0
 * special characters (&, <, >, ", ', and CDATA terminator ]]>).
 */
export function escapeXml(raw: unknown): string {
  const input = typeof raw === "string" ? raw : raw === null || raw === undefined ? "" : String(raw);
  return input
    .replace(CONTROL_AND_BIDI_RE, " ")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Clean control/BiDi characters, collapse whitespace, and cap length.
 */
export function sanitizeXmlText(raw: string | null | undefined, maxLen: number): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    .replace(CONTROL_AND_BIDI_RE, " ")
    .replace(/[\t\r\n]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
}

/**
 * Validate a notable_results ID so R2 keys can never traverse paths.
 */
export function isValidNotableId(id: string): boolean {
  return NOTABLE_ID_RE.test(id) && !id.includes("..");
}

export function ogR2KeyForHighlight(notableResultId: string): string {
  return `og/h/${notableResultId}.png`;
}

function wrapLines(text: string, maxCharsPerLine: number, maxLines: number): string[] {
  const words = text.split(/\s+/).filter((w) => w.length > 0);
  if (words.length === 0) return [];
  const lines: string[] = [];
  let current = "";

  for (const word of words) {
    const candidate = current.length === 0 ? word : `${current} ${word}`;
    if (candidate.length <= maxCharsPerLine) {
      current = candidate;
      continue;
    }
    if (current.length > 0) {
      lines.push(current);
      if (lines.length === maxLines) {
        const last = lines[maxLines - 1] ?? "";
        lines[maxLines - 1] =
          last.length >= maxCharsPerLine ? `${last.slice(0, maxCharsPerLine - 1)}…` : `${last}…`;
        return lines;
      }
      current = word.length > maxCharsPerLine ? `${word.slice(0, maxCharsPerLine - 1)}…` : word;
    } else {
      lines.push(`${word.slice(0, maxCharsPerLine - 1)}…`);
      if (lines.length === maxLines) return lines;
      current = "";
    }
  }
  if (current.length > 0 && lines.length < maxLines) {
    lines.push(current);
  }
  return lines;
}

function formatShortSha(raw: string | null): string {
  if (!raw) return "SHA-256: ATTESTED";
  const cleaned = raw.trim();
  if (HEX_SHA256_RE.test(cleaned)) {
    return `SHA-256: ${cleaned.slice(0, 12).toLowerCase()}`;
  }
  return "SHA-256: VERIFIED";
}

function displayHost(origin?: string): string {
  if (!origin) return "hub.swarmcns.ai";
  try {
    return new URL(origin).host || "hub.swarmcns.ai";
  } catch {
    return "hub.swarmcns.ai";
  }
}

/**
 * Build a 1200x630 Navy (#0F1B2D) & Coral (#E2553F) pure-SVG Highlight card.
 * All dynamic fields pass through `escapeXml()`; zero external references.
 */
export function buildHighlightOgSvg(data: HighlightOgData): string {
  const kindLabel = KIND_LABELS[data.kind] ?? "HIGHLIGHT";
  const shaLabel = formatShortSha(data.proofSha256);
  const heroDelta = sanitizeXmlText(data.heroDelta ?? data.title, 44) || "Verified Result";
  const swarmTitle = sanitizeXmlText(data.swarmTitle, 72) || "SwarmCNS Hub";
  const swarmLines = wrapLines(swarmTitle, 38, 2);
  const summaryLine = sanitizeXmlText(data.summary || data.title, 92);
  const handleText = data.handle ? `gh/${sanitizeXmlText(data.handle, 39)}` : "gh/verified";
  const hostText = displayHost(data.origin);

  const safeRigs = data.rigBadges
    .map((r) => sanitizeXmlText(r, 20))
    .filter((r) => r.length > 0)
    .slice(0, 4);

  const rigPills: string[] = [];
  let rigX = 108;
  for (const rig of safeRigs) {
    const pillWidth = Math.min(220, Math.max(96, rig.length * 10 + 36));
    if (rigX + pillWidth > 790) break;
    rigPills.push(
      `<rect x="${rigX}" y="468" width="${pillWidth}" height="42" rx="10" fill="#182942" stroke="#2F4C75" stroke-width="1.5"/>` +
        `<text x="${rigX + Math.round(pillWidth / 2)}" y="495" text-anchor="middle" font-family="Droid Sans Mono, monospace" font-size="16" font-weight="600" fill="#E2E8F0">${escapeXml(rig)}</text>`,
    );
    rigX += pillWidth + 14;
  }

  if (rigPills.length === 0) {
    rigPills.push(
      `<rect x="108" y="468" width="184" height="42" rx="10" fill="#182942" stroke="#2F4C75" stroke-width="1.5"/>` +
        `<text x="200" y="495" text-anchor="middle" font-family="Droid Sans Mono, monospace" font-size="16" font-weight="600" fill="#E2E8F0">OIDC Attested</text>`,
    );
  }

  const swarmLineSvg = swarmLines
    .map((line, idx) => {
      const y = 326 + idx * 42;
      return `<text x="108" y="${y}" font-family="Open Sans, sans-serif" font-size="34" font-weight="700" fill="#F8FAFC">${escapeXml(line)}</text>`;
    })
    .join("\n  ");

  const summaryY = swarmLines.length > 1 ? 420 : 386;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${OG_WIDTH}" height="${OG_HEIGHT}" viewBox="0 0 ${OG_WIDTH} ${OG_HEIGHT}" role="img" aria-label="${escapeXml(heroDelta)}">
  <defs>
    <linearGradient id="hubBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0F1B2D"/>
      <stop offset="65%" stop-color="#13233A"/>
      <stop offset="100%" stop-color="#1B2E4B"/>
    </linearGradient>
    <linearGradient id="hubBar" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#E2553F"/>
      <stop offset="100%" stop-color="#F2856D"/>
    </linearGradient>
  </defs>
  <rect width="${OG_WIDTH}" height="${OG_HEIGHT}" fill="url(#hubBg)"/>
  <rect x="0" y="0" width="${OG_WIDTH}" height="10" fill="url(#hubBar)"/>
  <g stroke="#243B5A" stroke-width="1" opacity="0.4">
    <line x1="0" y1="158" x2="${OG_WIDTH}" y2="158"/>
    <line x1="0" y1="315" x2="${OG_WIDTH}" y2="315"/>
    <line x1="0" y1="472" x2="${OG_WIDTH}" y2="472"/>
    <line x1="200" y1="0" x2="200" y2="${OG_HEIGHT}"/>
    <line x1="400" y1="0" x2="400" y2="${OG_HEIGHT}"/>
    <line x1="600" y1="0" x2="600" y2="${OG_HEIGHT}"/>
    <line x1="800" y1="0" x2="800" y2="${OG_HEIGHT}"/>
    <line x1="1000" y1="0" x2="1000" y2="${OG_HEIGHT}"/>
  </g>
  <rect x="64" y="56" width="1072" height="518" rx="20" fill="#0D1726" fill-opacity="0.88" stroke="#2D466A" stroke-width="2"/>
  <rect x="108" y="102" width="52" height="52" rx="12" fill="#E2553F"/>
  <path d="M122 128 L131 137 L147 119" fill="none" stroke="#FFFFFF" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/>
  <rect x="176" y="108" width="228" height="40" rx="20" fill="#E2553F" fill-opacity="0.2" stroke="#E2553F" stroke-width="1.5"/>
  <text x="290" y="134" text-anchor="middle" font-family="Open Sans, sans-serif" font-size="16" font-weight="700" fill="#FF927F" letter-spacing="1.4">VERIFIED RESULT</text>
  <rect x="420" y="108" width="256" height="40" rx="20" fill="#182942" stroke="#2F4C75" stroke-width="1.5"/>
  <text x="548" y="134" text-anchor="middle" font-family="Open Sans, sans-serif" font-size="14" font-weight="700" fill="#CBD5E1" letter-spacing="1.1">${escapeXml(kindLabel)}</text>
  <rect x="814" y="108" width="278" height="40" rx="10" fill="#0F1B2D" stroke="#2F4C75" stroke-width="1.5"/>
  <text x="953" y="134" text-anchor="middle" font-family="Droid Sans Mono, monospace" font-size="16" font-weight="600" fill="#94A3B8">${escapeXml(shaLabel)}</text>
  <text x="108" y="252" font-family="Open Sans, sans-serif" font-size="56" font-weight="700" fill="#E2553F">${escapeXml(heroDelta)}</text>
  ${swarmLineSvg}
  <text x="108" y="${summaryY}" font-family="Open Sans, sans-serif" font-size="22" fill="#94A3B8">${escapeXml(summaryLine)}</text>
  <line x1="108" y1="444" x2="1092" y2="444" stroke="#1E3352" stroke-width="1.5"/>
  ${rigPills.join("\n  ")}
  <text x="1092" y="492" text-anchor="end" font-family="Droid Sans Mono, monospace" font-size="22" font-weight="700" fill="#F8FAFC">${escapeXml(handleText)}</text>
  <text x="1092" y="534" text-anchor="end" font-family="Droid Sans Mono, monospace" font-size="16" fill="#64748B">${escapeXml(hostText)}</text>
  <text x="108" y="534" font-family="Open Sans, sans-serif" font-size="16" font-weight="700" fill="#64748B">SwarmCNS™ Hub</text>
</svg>`;
}

/**
 * Default Hub OG SVG card (matches the pre-baked `DEFAULT_OG_PNG_BYTES`).
 */
export function buildDefaultOgSvg(): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${OG_WIDTH}" height="${OG_HEIGHT}" viewBox="0 0 ${OG_WIDTH} ${OG_HEIGHT}">
  <rect width="${OG_WIDTH}" height="${OG_HEIGHT}" fill="#0F1B2D"/>
  <rect x="0" y="0" width="${OG_WIDTH}" height="10" fill="#E2553F"/>
  <rect x="64" y="64" width="1072" height="502" rx="18" fill="#13233A" stroke="#2D466A" stroke-width="2"/>
  <rect x="108" y="112" width="68" height="68" rx="14" fill="#E2553F"/>
  <path d="M126 146 L138 158 L160 134" fill="none" stroke="#FFFFFF" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
  <rect x="196" y="126" width="220" height="40" rx="20" fill="#1E3352" stroke="#E2553F" stroke-width="2"/>
  <text x="306" y="152" text-anchor="middle" font-family="Open Sans, sans-serif" font-size="16" font-weight="700" fill="#FF927F">SWARMCNS HUB</text>
  <text x="108" y="270" font-family="Open Sans, sans-serif" font-size="52" font-weight="700" fill="#F8FAFC">Open Swarm Registry</text>
  <text x="108" y="334" font-family="Open Sans, sans-serif" font-size="44" font-weight="700" fill="#E2553F">&amp; Duels Arena</text>
  <text x="108" y="400" font-family="Open Sans, sans-serif" font-size="22" fill="#CBD5E1">Git-verified AI agent swarms, blind holdout Duels, and attested Rigs.</text>
  <text x="1092" y="492" text-anchor="end" font-family="Droid Sans Mono, monospace" font-size="20" font-weight="700" fill="#94A3B8">hub.swarmcns.ai</text>
</svg>`;
}

/**
 * Initialize `@cf-wasm/resvg` once (idempotent). Calling this with the
 * platform's compiled WASM module is safe across workerd, Miniflare, and Node.
 */
export async function configureResvgWasm(input: InitInput): Promise<void> {
  if (!initResvg.initialized) {
    await initResvg(input);
    return;
  }
  await initResvg.ensure();
}

/**
 * Verify PNG 8-byte magic header (`89 50 4E 47 0D 0A 1A 0A`).
 */
export function hasPngMagic(bytes: Uint8Array): boolean {
  if (bytes.byteLength < PNG_MAGIC.byteLength) return false;
  for (let i = 0; i < PNG_MAGIC.byteLength; i += 1) {
    if (bytes[i] !== PNG_MAGIC[i]) return false;
  }
  return true;
}

/**
 * Parse PNG magic header and IHDR chunk width/height (returns null if invalid).
 */
export function readPngDimensions(bytes: Uint8Array): { width: number; height: number } | null {
  if (!hasPngMagic(bytes) || bytes.byteLength < 24) return null;
  // IHDR chunk type bytes at offset 12..15 ('I','H','D','R')
  if (
    bytes[12] !== 0x49 ||
    bytes[13] !== 0x48 ||
    bytes[14] !== 0x44 ||
    bytes[15] !== 0x52
  ) {
    return null;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const width = view.getUint32(16, false);
  const height = view.getUint32(20, false);
  if (width === 0 || height === 0) return null;
  return { width, height };
}

/**
 * Rasterize an SVG document to a PNG `Uint8Array` via `@cf-wasm/resvg` async API.
 * Must only be invoked inside queue consumers / offline jobs — never hot GET paths.
 */
export async function renderSvgToPng(
  svg: string,
  options: RenderPngOptions = {},
): Promise<Uint8Array> {
  await initResvg.ensure();
  const targetWidth = options.width ?? OG_WIDTH;
  const fontBuffers =
    options.fontBuffers && options.fontBuffers.length > 0
      ? options.fontBuffers
      : getEmbeddedOgFontBuffers();

  const resvg = await Resvg.async(svg, {
    fitTo: { mode: "width", value: targetWidth },
    font: {
      loadSystemFonts: false,
      fontBuffers,
      defaultFontFamily: "Open Sans",
      sansSerifFamily: "Open Sans",
      monospaceFamily: "Droid Sans Mono",
    },
  });
  let rendered: ReturnType<Resvg["render"]> | null = null;
  try {
    rendered = resvg.render();
    const rawPng = rendered.asPng();
    const copy = new Uint8Array(rawPng.byteLength);
    copy.set(rawPng);
    if (!hasPngMagic(copy)) {
      throw new Error("resvg produced invalid PNG output (magic byte mismatch)");
    }
    return copy;
  } finally {
    if (rendered !== null) {
      rendered.free();
    }
    resvg.free();
  }
}

function decodeBase64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// Pre-baked 1200x630 Navy (#0F1B2D) & Coral (#E2553F) fallback PNG generated via @cf-wasm/resvg.
// Zero runtime WASM invocation on hot GET /og/h/:id.png cache misses or /og/default.png.
const DEFAULT_OG_PNG_BASE64 =
  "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";

/**
 * Pre-baked valid 1200x630 PNG bytes served directly on hot GET misses
 * and `GET /og/default.png` (zero runtime WASM execution).
 */
export const DEFAULT_OG_PNG_BYTES: Uint8Array = decodeBase64ToBytes(DEFAULT_OG_PNG_BASE64);

interface NotableRenderRow {
  id: string;
  swarm_id: string;
  submission_id: string | null;
  kind: string;
  title: string;
  summary: string;
  hero_delta: string | null;

  swarm_slug: string;
  swarm_title: string;
  swarm_status: string;

  sub_status: string | null;
  proof_sha256: string | null;
  rig_json: string | null;

  user_handle: string | null;
  user_account_state: string | null;
}

/**
 * Queue consumer handler for `body.kind === "render_og_png"`.
 * Renders a verified `notable_results` row to 1200x630 PNG via `@cf-wasm/resvg`,
 * writes immutably to R2 `ARTIFACTS` at `og/h/<id>.png`, and updates `og_r2_key`.
 */
export async function processRenderOgQueueJob(
  env: OgRenderEnv,
  notableResultId: string,
  options: RenderPngOptions = {},
): Promise<OgQueueRenderResult> {
  if (!isValidNotableId(notableResultId)) {
    return { ok: false, skippedReason: "invalid_id" };
  }

  const row = await env.DB.prepare(
    `SELECT n.id, n.swarm_id, n.submission_id, n.kind, n.title, n.summary, n.hero_delta,
            w.slug AS swarm_slug, w.title AS swarm_title, w.status AS swarm_status,
            s.status AS sub_status, s.proof_sha256, s.rig_json,
            u.handle AS user_handle, u.account_state AS user_account_state
     FROM notable_results n
     INNER JOIN swarms w ON w.id = n.swarm_id
     LEFT JOIN submissions s ON s.id = n.submission_id
     LEFT JOIN users u ON u.id = s.user_id
     WHERE n.id = ?
     LIMIT 1`,
  )
    .bind(notableResultId)
    .first<NotableRenderRow>();

  if (!row) {
    return { ok: false, skippedReason: "not_found" };
  }
  if (row.swarm_status === "quarantined" || row.swarm_status === "removed") {
    return { ok: false, skippedReason: "swarm_unavailable" };
  }
  if (row.submission_id !== null && row.sub_status !== "verified") {
    return { ok: false, skippedReason: "submission_not_verified" };
  }
  if (row.user_account_state === "suspended") {
    return { ok: false, skippedReason: "user_suspended" };
  }

  const rigBadges = row.rig_json ? extractRigBadgesFromJson(row.rig_json) : [];
  const svg = buildHighlightOgSvg({
    id: row.id,
    kind: row.kind,
    title: row.title,
    summary: row.summary,
    heroDelta: row.hero_delta,
    swarmTitle: row.swarm_title,
    swarmSlug: row.swarm_slug,
    handle: row.user_handle,
    proofSha256: row.proof_sha256,
    rigBadges,
    ...(env.HUB_ORIGIN ? { origin: env.HUB_ORIGIN } : {}),
  });

  const pngBytes = await renderSvgToPng(svg, options);
  const dims = readPngDimensions(pngBytes);
  const pngSha256 = await sha256Hex(pngBytes);
  const r2Key = ogR2KeyForHighlight(row.id);

  await env.ARTIFACTS.put(r2Key, pngBytes, {
    httpMetadata: {
      contentType: "image/png",
      cacheControl: OG_IMMUTABLE_CACHE_CONTROL,
    },
    customMetadata: {
      notable_result_id: row.id,
      swarm_id: row.swarm_id,
      png_sha256: pngSha256,
      width: String(dims?.width ?? OG_WIDTH),
      height: String(dims?.height ?? OG_HEIGHT),
    },
  });

  await env.DB.prepare("UPDATE notable_results SET og_r2_key = ? WHERE id = ?")
    .bind(r2Key, row.id)
    .run();

  return {
    ok: true,
    key: r2Key,
    bytes: pngBytes.byteLength,
    width: dims?.width ?? OG_WIDTH,
    height: dims?.height ?? OG_HEIGHT,
  };
}
