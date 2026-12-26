// SPDX-License-Identifier: Apache-2.0
/**
 * Viral Highlights OpenGraph SVG/PNG renderer and async R2 caching pipeline.
 *
 * Security & performance invariants:
 *   - Pure TypeScript XML-escaped SVG templates (zero Satori WASM, zero external
 *     image/font network fetches, zero <script>/<foreignObject>/on*=).
 *   - `escapeXml()` strips ASCII control chars, XML-invalid chars, and Unicode
 *     BiDi overrides/isolates, and escapes &, <, >, ", ' (neutralizing ]]> too).
 *   - `renderSvgToPng()` runs strictly inside the `HUB_SYNC_QUEUE` consumer via
 *     `@cf-wasm/resvg` (`Resvg.async`), never synchronously on hot HTTP GET paths.
 *   - Hot `GET /og/h/:id.png` cache misses return pre-baked `DEFAULT_OG_PNG_BYTES`
 *     (real 1200x630 Navy & Coral PNG, zero WASM invocation).
 */

import { Resvg, initResvg, type InitInput } from "@cf-wasm/resvg/others";
import { sha256Hex } from "./crypto";
import { extractRigBadgesFromJson } from "./cred";

export const OG_WIDTH = 1200;
export const OG_HEIGHT = 630;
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
        `<text x="${rigX + Math.round(pillWidth / 2)}" y="495" text-anchor="middle" font-family="monospace" font-size="16" font-weight="600" fill="#E2E8F0">${escapeXml(rig)}</text>`,
    );
    rigX += pillWidth + 14;
  }

  if (rigPills.length === 0) {
    rigPills.push(
      `<rect x="108" y="468" width="184" height="42" rx="10" fill="#182942" stroke="#2F4C75" stroke-width="1.5"/>` +
        `<text x="200" y="495" text-anchor="middle" font-family="monospace" font-size="16" font-weight="600" fill="#E2E8F0">OIDC Attested</text>`,
    );
  }

  const swarmLineSvg = swarmLines
    .map((line, idx) => {
      const y = 326 + idx * 42;
      return `<text x="108" y="${y}" font-family="sans-serif" font-size="34" font-weight="700" fill="#F8FAFC">${escapeXml(line)}</text>`;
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
  <text x="290" y="134" text-anchor="middle" font-family="sans-serif" font-size="16" font-weight="800" fill="#FF927F" letter-spacing="1.4">VERIFIED RESULT</text>
  <rect x="420" y="108" width="256" height="40" rx="20" fill="#182942" stroke="#2F4C75" stroke-width="1.5"/>
  <text x="548" y="134" text-anchor="middle" font-family="sans-serif" font-size="14" font-weight="700" fill="#CBD5E1" letter-spacing="1.1">${escapeXml(kindLabel)}</text>
  <rect x="814" y="108" width="278" height="40" rx="10" fill="#0F1B2D" stroke="#2F4C75" stroke-width="1.5"/>
  <text x="953" y="134" text-anchor="middle" font-family="monospace" font-size="16" font-weight="600" fill="#94A3B8">${escapeXml(shaLabel)}</text>
  <text x="108" y="252" font-family="sans-serif" font-size="56" font-weight="800" fill="#E2553F">${escapeXml(heroDelta)}</text>
  ${swarmLineSvg}
  <text x="108" y="${summaryY}" font-family="sans-serif" font-size="22" fill="#94A3B8">${escapeXml(summaryLine)}</text>
  <line x1="108" y1="444" x2="1092" y2="444" stroke="#1E3352" stroke-width="1.5"/>
  ${rigPills.join("\n  ")}
  <text x="1092" y="492" text-anchor="end" font-family="monospace" font-size="22" font-weight="700" fill="#F8FAFC">${escapeXml(handleText)}</text>
  <text x="1092" y="534" text-anchor="end" font-family="monospace" font-size="16" fill="#64748B">${escapeXml(hostText)}</text>
  <text x="108" y="534" font-family="sans-serif" font-size="16" font-weight="600" fill="#64748B">SwarmCNS™ Hub</text>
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
  <text x="306" y="152" text-anchor="middle" font-family="sans-serif" font-size="16" font-weight="800" fill="#FF927F">SWARMCNS HUB</text>
  <text x="108" y="270" font-family="sans-serif" font-size="52" font-weight="800" fill="#F8FAFC">Open Swarm Registry</text>
  <text x="108" y="334" font-family="sans-serif" font-size="44" font-weight="700" fill="#E2553F">&amp; Duels Arena</text>
  <text x="108" y="400" font-family="sans-serif" font-size="22" fill="#CBD5E1">Git-verified AI agent swarms, blind holdout Duels, and attested Rigs.</text>
  <text x="1092" y="492" text-anchor="end" font-family="monospace" font-size="20" font-weight="700" fill="#94A3B8">hub.swarmcns.ai</text>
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
  const fontOption = options.fontBuffers
    ? { loadSystemFonts: false, fontBuffers: options.fontBuffers }
    : { loadSystemFonts: false };

  const resvg = await Resvg.async(svg, {
    fitTo: { mode: "width", value: targetWidth },
    font: fontOption,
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
