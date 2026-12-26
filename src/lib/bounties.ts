// SPDX-License-Identifier: Apache-2.0
/**
 * Non-custodial bounty validator and immutable R2 Attribution Receipt writer.
 *
 * Security invariants:
 *   - Hub NEVER holds funds, escrow, crypto keys, or tax/KYC PII.
 *   - NEVER fetches `payout_url` or `terms_url`.
 *   - Rejects non-HTTPS, credentials, IP literals, URL shorteners, and raw crypto wallets.
 */

import type { Env } from "../types";

export const NON_CUSTODIAL_DISCLAIMER =
  "Non-custodial bounty: SwarmCNS Hub never holds funds, escrow, crypto keys, or tax/KYC details. Payouts are arranged directly between the sponsor and contributor on the external rail linked below.";

export type PayoutRail =
  | "github_sponsors"
  | "polar"
  | "algora"
  | "opencollective"
  | "issuehunt"
  | "direct_verified_org";

export const ALLOWED_PAYOUT_RAILS: ReadonlySet<PayoutRail> = Object.freeze(
  new Set<PayoutRail>([
    "github_sponsors",
    "polar",
    "algora",
    "opencollective",
    "issuehunt",
    "direct_verified_org",
  ]),
);

const BLOCKED_SHORTENER_HOSTS: ReadonlySet<string> = Object.freeze(
  new Set<string>([
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "lnkd.in",
    "youtu.be",
    "bl.ink",
    "short.io",
    "t.ly",
    "s.id",
    "v.gd",
  ]),
);

const CRYPTO_URI_SCHEME_RE = /^(?:bitcoin|ethereum|solana|litecoin|monero|usdt|usdc):/i;
const ETH_ADDRESS_RE = /\b0x[0-9a-fA-F]{40}\b/;
const BTC_BECH32_RE = /\bbc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,62}\b/i;
const BTC_LEGACY_RE = /(?:^|[\s:/?&=#])[13][a-km-zA-HJ-NP-Z1-9]{25,34}(?:$|[\s:/?&=#])/;
const SOL_ADDRESS_RE = /(?:^|[\s:/?&=#])[1-9A-HJ-NP-Za-km-z]{32,44}(?:$|[\s:/?&=#])/;

const GITHUB_SPONSORS_PATH_RE = /^\/sponsors\/[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\/.*)?$/;

function isIpLiteralHostname(hostname: string): boolean {
  if (hostname.includes("[") || hostname.includes("]") || hostname.includes(":")) {
    return true;
  }
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
    return true;
  }
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*$/i.test(hostname)) {
    return true;
  }
  return false;
}

function isDisallowedLocalDomain(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    !hostname.includes(".")
  );
}

/**
 * Detect raw cryptocurrency wallet addresses or payment URIs.
 */
export function containsCryptoWalletString(value: string): boolean {
  const trimmed = value.trim();
  if (CRYPTO_URI_SCHEME_RE.test(trimmed)) return true;
  if (ETH_ADDRESS_RE.test(trimmed)) return true;
  if (BTC_BECH32_RE.test(trimmed)) return true;
  if (BTC_LEGACY_RE.test(trimmed)) return true;
  // Require non-path-word mixed-case/digit entropy check for Solana-length base58 strings
  // so long lowercase English slugs are not falsely flagged.
  const match = SOL_ADDRESS_RE.exec(trimmed);
  if (match) {
    const candidate = match[0].replace(/^[\s:/?&=#]+|[\s:/?&=#]+$/g, "");
    const hasLower = /[a-z]/.test(candidate);
    const hasUpper = /[A-Z]/.test(candidate);
    const hasDigit = /\d/.test(candidate);
    if (candidate.length >= 32 && hasLower && hasUpper && hasDigit) {
      return true;
    }
  }
  return false;
}

function validateSafeHttpsUrl(rawUrl: string): { ok: true; url: URL } | { ok: false; error: string } {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || trimmed.length > 512) {
    return { ok: false, error: "invalid_bounty_url" };
  }
  if (containsCryptoWalletString(trimmed)) {
    return { ok: false, error: "crypto_wallet_forbidden" };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "invalid_bounty_url" };
  }

  if (parsed.protocol !== "https:") {
    return { ok: false, error: "bounty_url_must_be_https" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, error: "bounty_url_embedded_credentials" };
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return { ok: false, error: "bounty_url_forbidden_port" };
  }

  const host = parsed.hostname.toLowerCase();
  if (host.length === 0 || host.endsWith(".")) {
    return { ok: false, error: "invalid_bounty_host" };
  }
  if (isIpLiteralHostname(host)) {
    return { ok: false, error: "bounty_url_ip_literal_blocked" };
  }
  if (isDisallowedLocalDomain(host)) {
    return { ok: false, error: "bounty_url_local_host_blocked" };
  }
  if (BLOCKED_SHORTENER_HOSTS.has(host)) {
    return { ok: false, error: "bounty_url_shortener_blocked" };
  }

  return { ok: true, url: parsed };
}

export interface BountyInput {
  sponsor_name: string;
  amount_display: string;
  amount_usd_cents: number;
  currency?: string;
  payout_rail: string;
  payout_url: string;
  terms_url?: string | null;
}

export interface ValidatedBounty {
  sponsor_name: string;
  amount_display: string;
  amount_usd_cents: number;
  currency: string;
  payout_rail: PayoutRail;
  payout_url: string;
  terms_url: string | null;
  sponsor_verified_org: 0;
  pending_org_verification: boolean;
  disclaimer: string;
}

export function validateBountyInput(
  input: BountyInput,
): { ok: true; bounty: ValidatedBounty } | { ok: false; error: string } {
  const sponsorName = input.sponsor_name.trim();
  if (sponsorName.length < 2 || sponsorName.length > 100) {
    return { ok: false, error: "invalid_sponsor_name" };
  }
  if (containsCryptoWalletString(sponsorName)) {
    return { ok: false, error: "crypto_wallet_forbidden" };
  }

  const amountDisplay = input.amount_display.trim();
  if (amountDisplay.length < 1 || amountDisplay.length > 40) {
    return { ok: false, error: "invalid_amount_display" };
  }
  if (containsCryptoWalletString(amountDisplay)) {
    return { ok: false, error: "crypto_wallet_forbidden" };
  }

  if (
    typeof input.amount_usd_cents !== "number" ||
    !Number.isSafeInteger(input.amount_usd_cents) ||
    input.amount_usd_cents < 0 ||
    input.amount_usd_cents > 100_000_000_00
  ) {
    return { ok: false, error: "invalid_amount_usd_cents" };
  }

  const currency = (input.currency ?? "USD").trim().toUpperCase();
  if (!/^[A-Z]{3}$/.test(currency)) {
    return { ok: false, error: "invalid_currency" };
  }

  if (!ALLOWED_PAYOUT_RAILS.has(input.payout_rail as PayoutRail)) {
    return { ok: false, error: "unsupported_payout_rail" };
  }
  const rail = input.payout_rail as PayoutRail;

  const urlCheck = validateSafeHttpsUrl(input.payout_url);
  if (!urlCheck.ok) {
    return urlCheck;
  }
  const parsed = urlCheck.url;
  const host = parsed.hostname.toLowerCase();
  const pathname = parsed.pathname;
  let pendingOrgVerification = false;

  switch (rail) {
    case "github_sponsors":
      if (host !== "github.com" || !GITHUB_SPONSORS_PATH_RE.test(pathname)) {
        return { ok: false, error: "payout_url_rail_mismatch" };
      }
      break;
    case "polar":
      if (host !== "polar.sh" || pathname.length < 2) {
        return { ok: false, error: "payout_url_rail_mismatch" };
      }
      break;
    case "algora":
      if (host !== "console.algora.io" || pathname.length < 2) {
        return { ok: false, error: "payout_url_rail_mismatch" };
      }
      break;
    case "opencollective":
      if (host !== "opencollective.com" || pathname.length < 2) {
        return { ok: false, error: "payout_url_rail_mismatch" };
      }
      break;
    case "issuehunt":
      if (host !== "issuehunt.io" || pathname.length < 2) {
        return { ok: false, error: "payout_url_rail_mismatch" };
      }
      break;
    case "direct_verified_org":
      pendingOrgVerification = true;
      break;
  }

  let safeTermsUrl: string | null = null;
  if (input.terms_url !== undefined && input.terms_url !== null && input.terms_url.trim().length > 0) {
    const termsCheck = validateSafeHttpsUrl(input.terms_url);
    if (!termsCheck.ok) {
      return { ok: false, error: `terms_${termsCheck.error}` };
    }
    safeTermsUrl = termsCheck.url.toString();
  }

  return {
    ok: true,
    bounty: {
      sponsor_name: sponsorName,
      amount_display: amountDisplay,
      amount_usd_cents: input.amount_usd_cents,
      currency,
      payout_rail: rail,
      payout_url: parsed.toString(),
      terms_url: safeTermsUrl,
      sponsor_verified_org: 0,
      pending_org_verification: pendingOrgVerification,
      disclaimer: NON_CUSTODIAL_DISCLAIMER,
    },
  };
}

export interface BountyRow {
  id: string;
  swarm_id: string;
  sponsor_name: string;
  sponsor_verified_org: number;
  amount_display: string;
  amount_usd_cents: number;
  currency: string;
  payout_rail: PayoutRail;
  payout_url: string;
  terms_url: string | null;
  attribution_status: string;
  winner_submission_id: string | null;
  attribution_receipt_r2_key: string | null;
  created_at: number;
  updated_at: number;
}

export interface BountyPublicView extends Omit<BountyRow, "sponsor_verified_org"> {
  sponsor_verified_org: boolean;
  disclaimer: string;
}

export function buildBountyPublicView(row: BountyRow): BountyPublicView {
  return {
    id: row.id,
    swarm_id: row.swarm_id,
    sponsor_name: row.sponsor_name,
    sponsor_verified_org: row.sponsor_verified_org === 1,
    amount_display: row.amount_display,
    amount_usd_cents: row.amount_usd_cents,
    currency: row.currency,
    payout_rail: row.payout_rail,
    payout_url: row.payout_url,
    terms_url: row.terms_url,
    attribution_status: row.attribution_status,
    winner_submission_id: row.winner_submission_id,
    attribution_receipt_r2_key: row.attribution_receipt_r2_key,
    created_at: row.created_at,
    updated_at: row.updated_at,
    disclaimer: NON_CUSTODIAL_DISCLAIMER,
  };
}

export interface AttributionReceipt {
  schema_version: 1;
  non_custodial_disclaimer: string;
  bounty_id: string;
  swarm_id: string;
  swarm_slug: string;
  sponsor_name: string;
  payout_rail: PayoutRail;
  payout_url: string;
  amount_display: string;
  amount_usd_cents: number;
  currency: string;
  winner_submission_id: string;
  winner_github_id: number;
  winner_handle: string;
  commit_sha: string;
  proof_sha256: string | null;
  attributed_at_ms: number;
}

/**
 * Write an immutable non-custodial Attribution Receipt JSON to R2 (`ARTIFACTS`)
 * and atomically mark the bounty `attributed` in D1. Requires a `verified` submission.
 */
export async function recordBountyAttributionReceipt(
  env: Pick<Env, "DB" | "ARTIFACTS">,
  params: {
    bountyId: string;
    winnerSubmissionId: string;
    nowMs?: number;
  },
): Promise<{ ok: true; r2Key: string; receipt: AttributionReceipt } | { ok: false; status: number; error: string }> {
  const nowMs = params.nowMs ?? Date.now();

  const bounty = await env.DB.prepare(
    `SELECT b.id, b.swarm_id, b.sponsor_name, b.amount_display, b.amount_usd_cents,
            b.currency, b.payout_rail, b.payout_url, b.attribution_status,
            s.slug AS swarm_slug
     FROM bounties b
     INNER JOIN swarms s ON s.id = b.swarm_id
     WHERE b.id = ?`,
  )
    .bind(params.bountyId)
    .first<{
      id: string;
      swarm_id: string;
      sponsor_name: string;
      amount_display: string;
      amount_usd_cents: number;
      currency: string;
      payout_rail: PayoutRail;
      payout_url: string;
      attribution_status: string;
      swarm_slug: string;
    }>();

  if (!bounty) {
    return { ok: false, status: 404, error: "bounty_not_found" };
  }
  if (bounty.attribution_status !== "open") {
    return { ok: false, status: 409, error: "bounty_already_attributed" };
  }

  const submission = await env.DB.prepare(
    `SELECT sub.id, sub.swarm_id, sub.status, sub.commit_sha, sub.proof_sha256,
            u.github_id, u.handle
     FROM submissions sub
     INNER JOIN users u ON u.id = sub.user_id
     WHERE sub.id = ?`,
  )
    .bind(params.winnerSubmissionId)
    .first<{
      id: string;
      swarm_id: string;
      status: string;
      commit_sha: string;
      proof_sha256: string | null;
      github_id: number;
      handle: string;
    }>();

  if (!submission) {
    return { ok: false, status: 404, error: "submission_not_found" };
  }
  if (submission.swarm_id !== bounty.swarm_id) {
    return { ok: false, status: 400, error: "submission_swarm_mismatch" };
  }
  if (submission.status !== "verified") {
    return { ok: false, status: 409, error: "submission_not_verified" };
  }

  const receipt: AttributionReceipt = {
    schema_version: 1,
    non_custodial_disclaimer: NON_CUSTODIAL_DISCLAIMER,
    bounty_id: bounty.id,
    swarm_id: bounty.swarm_id,
    swarm_slug: bounty.swarm_slug,
    sponsor_name: bounty.sponsor_name,
    payout_rail: bounty.payout_rail,
    payout_url: bounty.payout_url,
    amount_display: bounty.amount_display,
    amount_usd_cents: bounty.amount_usd_cents,
    currency: bounty.currency,
    winner_submission_id: submission.id,
    winner_github_id: submission.github_id,
    winner_handle: submission.handle,
    commit_sha: submission.commit_sha,
    proof_sha256: submission.proof_sha256,
    attributed_at_ms: nowMs,
  };

  const r2Key = `receipts/bounties/${bounty.id}/${submission.id}.json`;
  const payload = JSON.stringify(receipt, null, 2);

  await env.ARTIFACTS.put(r2Key, payload, {
    httpMetadata: {
      contentType: "application/json; charset=utf-8",
      cacheControl: "public, max-age=31536000, immutable",
    },
  });

  const updateRes = await env.DB.prepare(
    `UPDATE bounties
     SET attribution_status = 'attributed',
         winner_submission_id = ?,
         attribution_receipt_r2_key = ?,
         updated_at = ?
     WHERE id = ? AND attribution_status = 'open'`,
  )
    .bind(submission.id, r2Key, nowMs, bounty.id)
    .run();

  if ((updateRes.meta?.changes ?? 0) !== 1) {
    return { ok: false, status: 409, error: "bounty_already_attributed" };
  }

  return { ok: true, r2Key, receipt };
}
