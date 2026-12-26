// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { clearRuntimeStatusCache } from "../src/db/client";
import {
  ADMIN_HEADER_NONCE,
  ADMIN_HEADER_SCOPE,
  ADMIN_HEADER_SIGNATURE,
  ADMIN_HEADER_TIMESTAMP,
  BROADCAST_HEADER_TOKEN,
  computeAdminHmacSignature,
} from "../src/lib/adminAuth";
import {
  DEFAULT_BROADCAST_LEASE_MS,
  ackBroadcast,
  compileWeeklyDigestBroadcast,
  enqueueBroadcastForNotableResult,
  leaseNextBroadcast,
  reclaimExpiredBroadcastLeases,
  renderDeterministicBroadcastText,
  resolveRigLabel,
  validateBroadcastText,
  type BroadcastQueueRow,
} from "../src/lib/broadcasts";
import { DAY_MS } from "../src/lib/cred";
import {
  EPOCH_SEED_PACKS,
  EVERGREEN_HERO_SLUG,
  FEATURE_COOLDOWN_MS,
  HOUR_MS,
  VETO_PREVIEW_WINDOW_MS,
  evaluateHeroReadiness,
  getBiweeklyCycleWindow,
  runBiweeklyRotationCron,
  runHeroHealthGuard,
  selectNextHeroCandidate,
} from "../src/lib/rotation";
import { handleBroadcastsRoute } from "../src/routes/broadcasts";
import type { Env, HubQueueMessage } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const MIGRATION_PATH = path.join(REPO_ROOT, "migrations", "0001_init.sql");

const HUB_ORIGIN = "https://hub.swarmcns.ai";
const SIGNING_KEY = "test-session-signing-key-32-bytes-minimum!!";
const HMAC_KEY = "test-hub-ops-admin-hmac-key-32-bytes!!";
const BROADCAST_TOKEN = "test-grokbot-broadcast-token-32-bytes!!";

function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = "";
  let inTriggerBody = false;

  for (const rawLine of sql.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith("--") || trimmed.length === 0) continue;
    current += rawLine + "\n";
    if (/^BEGIN\b/i.test(trimmed)) {
      inTriggerBody = true;
      continue;
    }
    if (inTriggerBody) {
      if (/^END\s*;/i.test(trimmed)) {
        inTriggerBody = false;
        statements.push(current.trim());
        current = "";
      }
      continue;
    }
    if (trimmed.endsWith(";")) {
      statements.push(current.trim());
      current = "";
    }
  }
  if (current.trim().length > 0) statements.push(current.trim());
  return statements;
}

async function makeSignedRequest(params: {
  method: "GET" | "POST";
  pathname: string;
  query?: string;
  body?: unknown;
  scope: string;
  nowMs?: number;
}): Promise<Request> {
  const rawBody = params.body !== undefined ? JSON.stringify(params.body) : "";
  const ts = String(Math.floor((params.nowMs ?? Date.now()) / 1000));
  const nonce = `nonce-${crypto.randomUUID()}`;
  const sig = await computeAdminHmacSignature({
    secret: HMAC_KEY,
    method: params.method,
    pathname: params.pathname,
    timestampSeconds: ts,
    nonce,
    rawBody,
  });
  const headers = new Headers({
    [ADMIN_HEADER_SCOPE]: params.scope,
    [ADMIN_HEADER_TIMESTAMP]: ts,
    [ADMIN_HEADER_NONCE]: nonce,
    [ADMIN_HEADER_SIGNATURE]: sig,
  });
  if (params.method !== "GET") {
    headers.set("Content-Type", "application/json");
  }
  return new Request(`${HUB_ORIGIN}${params.pathname}${params.query ?? ""}`, {
    method: params.method,
    headers,
    body: params.method !== "GET" ? rawBody : undefined,
  });
}

describe("S3-04 Broadcast Engine, Syndication Routes & Biweekly Hero Rotation", () => {
  let mf: Miniflare;
  let db: D1Database;
  let env: Env;
  const migrationStatements = splitSqlStatements(fs.readFileSync(MIGRATION_PATH, "utf8"));

  async function seedUser(params: {
    id: string;
    githubId: number;
    handle: string;
    tier?: string;
    isParBot?: number;
    displayName?: string;
  }): Promise<void> {
    const now = Date.now();
    await db
      .prepare(
        `INSERT INTO users (
           id, github_id, handle, display_name, account_state,
           eligibility_tier, is_par_bot, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)`,
      )
      .bind(
        params.id,
        params.githubId,
        params.handle,
        params.displayName ?? `@evil $SCAM https://evil.example`,
        params.tier ?? "ranked_eligible",
        params.isParBot ?? 0,
        now,
        now,
      )
      .run();
  }

  async function seedSwarm(params: {
    id: string;
    slug: string;
    title?: string;
    mode?: string;
    status?: string;
    editorialLane?: string;
    trustTier?: string;
    evaluatorKind?: string;
    continuousFrontier?: number;
    repoFullName?: string | null;
    verifiedScanSha?: string | null;
    voteCount?: number;
    lastFeaturedAt?: number | null;
    syncedAt?: number | null;
    externalRefsJson?: string;
    metricDirection?: "maximize" | "minimize" | "pass_fail";
  }): Promise<void> {
    const now = Date.now();
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, title, summary, mode, status,
           editorial_lane, verification_oracle, evaluator_kind, metric_direction,
           continuous_frontier, trust_tier, external_refs_json, verified_scan_sha,
           vote_count, last_featured_at, synced_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'Untrusted summary @spam $BTC https://bad.example',
                   ?, ?, ?, 'deterministic_sandbox', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        params.id,
        params.slug,
        params.repoFullName === undefined ? `swarmcns/${params.slug}` : params.repoFullName,
        params.title ?? `Swarm ${params.slug}`,
        params.mode ?? "duel",
        params.status ?? "active",
        params.editorialLane ?? "frontier_curated",
        params.evaluatorKind ?? "github_action",
        params.metricDirection ?? "maximize",
        params.continuousFrontier ?? 0,
        params.trustTier ?? "official",
        params.externalRefsJson ?? "{}",
        params.verifiedScanSha === undefined
          ? "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
          : params.verifiedScanSha,
        params.voteCount ?? 0,
        params.lastFeaturedAt ?? null,
        params.syncedAt === undefined ? now : params.syncedAt,
        now,
        now,
      )
      .run();
  }

  async function seedSubmission(params: {
    id: string;
    swarmId: string;
    userId: string;
    runId: number;
    status?: string;
    passed?: number;
    metric?: number | null;
    costMicros?: number | null;
    rigJson?: string;
    evalTrust?: string;
    replayKey?: string | null;
    proofSha?: string | null;
    attestedAt?: number;
  }): Promise<void> {
    const now = params.attestedAt ?? Date.now();
    await db
      .prepare(
        `INSERT INTO submissions (
           id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
           commit_sha, runner_environment, run_id, run_attempt, eval_trust,
           verdict, passed, primary_metric_value, verified_cost_usd_micros,
           rig_json, replay_r2_key, proof_sha256, status, attested_at
         ) VALUES (?, ?, ?, 'swarmcns/test', 10, 1,
                   'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'github-hosted',
                   ?, 1, ?, 'pass', ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        params.id,
        params.swarmId,
        params.userId,
        params.runId,
        params.evalTrust ?? "ci_oidc_verified",
        params.passed ?? 1,
        params.metric === undefined ? 95 : params.metric,
        params.costMicros === undefined ? 290_000 : params.costMicros,
        params.rigJson ?? JSON.stringify({ ide: "antigravity" }),
        params.replayKey === undefined ? "replays/r1.json" : params.replayKey,
        params.proofSha === undefined
          ? "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
          : params.proofSha,
        params.status ?? "verified",
        now,
      )
      .run();
  }

  async function seedNotable(params: {
    id: string;
    swarmId: string;
    submissionId: string;
    kind?: string;
    createdAt?: number;
  }): Promise<void> {
    await db
      .prepare(
        `INSERT INTO notable_results (
           id, swarm_id, submission_id, kind, title, summary, hero_delta, is_featured, created_at
         ) VALUES (?, ?, ?, ?, 'Untrusted title @foo', 'Untrusted summary $TOKEN https://evil.example', '+10', 1, ?)`,
      )
      .bind(
        params.id,
        params.swarmId,
        params.submissionId,
        params.kind ?? "record_broken",
        params.createdAt ?? Date.now(),
      )
      .run();
  }

  beforeAll(async () => {
    mf = new Miniflare({
      modules: true,
      script: "export default { async fetch() { return new Response('ok'); } }",
      compatibilityDate: "2025-06-01",
      d1Databases: { DB: "s304-broadcast-test-db" },
      r2Buckets: { ARTIFACTS: "s304-broadcast-test-r2" },
    });
    db = await mf.getD1Database("DB");
    const artifacts = (await mf.getR2Bucket("ARTIFACTS")) as unknown as R2Bucket;
    env = {
      ASSETS: { fetch: async () => new Response("ok") } as unknown as Fetcher,
      DB: db,
      ARTIFACTS: artifacts,
      HUB_SYNC_QUEUE: {
        async send(_body: HubQueueMessage): Promise<void> {},
        async sendBatch(): Promise<void> {},
      } as unknown as Queue<HubQueueMessage>,
      AI: { async run() { return {}; } } as unknown as Ai,
      RATE_LIMITER: { async limit() { return { success: true }; } },
      HUB_ENV: "test",
      HUB_ORIGIN,
      HUB_ALLOW_PRIVATE_REPOS: "false",
      HUB_TURNSTILE_TEST_MODE: "true",
      HUB_STAGING_GATE_REQUIRED: "false",
      SESSION_SIGNING_KEY: SIGNING_KEY,
      OWNER_ADMIN_GITHUB_IDS: "1001",
      HUB_OPS_ADMIN_HMAC_KEY: HMAC_KEY,
      GROKBOT_BROADCAST_TOKEN: BROADCAST_TOKEN,
    };
  });

  afterAll(async () => {
    await mf.dispose();
  });

  beforeEach(async () => {
    clearRuntimeStatusCache();
    const dropTables = [
      "admin_audit_log",
      "steward_roles",
      "rotation_schedule",
      "cron_runs",
      "system_flags",
      "provisional_challenges",
      "external_solution_claims",
      "broadcast_queue",
      "tournament_matches",
      "webhook_deliveries",
      "bounties",
      "moderation_log",
      "pairwise_votes",
      "notable_results",
      "cred_ledger",
      "submissions",
      "swarm_votes",
      "swarms",
      "sessions",
      "users",
    ];
    await db.prepare("PRAGMA foreign_keys = OFF").run();
    for (const t of dropTables) {
      await db.prepare(`DROP TABLE IF EXISTS ${t}`).run();
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();
    for (const stmt of migrationStatements) {
      await db.prepare(stmt).run();
    }
  });

  it("renders zero-LLM deterministic templates with gh/<handle> and rejects @mentions, cashtags, external URLs, BiDi chars, and >280 chars", () => {
    const valid = renderDeterministicBroadcastText({
      kind: "efficiency_upset",
      swarmTitle: "Streaming JSON Repair",
      githubHandle: "alice-dev",
      rigLabel: resolveRigLabel(JSON.stringify({ ide: "claude_code", custom: "@evil" })),
      primaryMetricValue: 98.5,
      verifiedCostUsdMicros: 290_000,
      uniqueEntrants: 4,
      highlightUrl: `${HUB_ORIGIN}/h/n-1`,
      channel: "x_grokbot",
      hubOrigin: HUB_ORIGIN,
    });
    expect(valid.ok).toBe(true);
    if (valid.ok) {
      expect(valid.text).toContain("gh/alice-dev");
      expect(valid.text).toContain("Claude Code");
      expect(valid.text).toContain("$0.29");
      expect(valid.text).toContain(`${HUB_ORIGIN}/h/n-1`);
      expect(valid.text).not.toContain("@");
      expect(valid.text).not.toContain("evil");
    }

    // Strict validator rejections.
    expect(validateBroadcastText("Congrats @alice on win!", "x_grokbot", HUB_ORIGIN).ok).toBe(false);
    expect(validateBroadcastText("Buy $SOL now!", "x_grokbot", HUB_ORIGIN).ok).toBe(false);
    expect(validateBroadcastText("Check https://evil.example/win", "x_grokbot", HUB_ORIGIN).ok).toBe(false);
    expect(validateBroadcastText("Check www.evil.example/win", "x_grokbot", HUB_ORIGIN).ok).toBe(false);
    expect(validateBroadcastText("BiDi \u202Eattack", "x_grokbot", HUB_ORIGIN).ok).toBe(false);
    expect(validateBroadcastText("Tag \u{E0001}hidden", "x_grokbot", HUB_ORIGIN).ok).toBe(false);
    expect(validateBroadcastText("a".repeat(281), "x_grokbot", HUB_ORIGIN).ok).toBe(false);

    // Unsafe title rejected before interpolation.
    expect(
      renderDeterministicBroadcastText({
        kind: "record_broken",
        swarmTitle: "Attack @victim $MEME",
        githubHandle: "alice",
        rigLabel: "CLI",
        primaryMetricValue: 10,
        verifiedCostUsdMicros: null,
        uniqueEntrants: 3,
        highlightUrl: `${HUB_ORIGIN}/h/n-1`,
        channel: "x_grokbot",
        hubOrigin: HUB_ORIGIN,
      }).ok,
    ).toBe(false);
  });

  it("enforces eligibility, awaiting_approval default, dedupe_key idempotency, <=1/day cap, and zero quiet-week digests", async () => {
    const nowMs = Date.UTC(2026, 11, 20, 12, 0, 0);

    // Quiet week emits ZERO digest posts.
    const quietDigest = await compileWeeklyDigestBroadcast(env, nowMs);
    expect(quietDigest.created).toBe(false);
    expect(quietDigest.skipped_reason).toBe("quiet_week");
    expect(quietDigest.entries.length).toBe(0);

    await seedUser({ id: "u-par", githubId: 10, handle: "par-bot", isParBot: 1 });
    await seedUser({ id: "u-1", githubId: 11, handle: "alice" });
    await seedUser({ id: "u-2", githubId: 12, handle: "bob" });
    await seedUser({ id: "u-3", githubId: 13, handle: "carol" });
    await seedSwarm({ id: "sw-off", slug: "json-repair", title: "JSON Repair", trustTier: "official" });
    await seedSwarm({
      id: "sw-comm",
      slug: "comm-only",
      title: "Community Swarm",
      trustTier: "community",
      editorialLane: "community",
    });

    // Provisional submission MUST be skipped.
    await seedSubmission({ id: "sub-prov", swarmId: "sw-off", userId: "u-1", runId: 1, status: "provisional" });
    await seedNotable({ id: "n-prov", swarmId: "sw-off", submissionId: "sub-prov", createdAt: nowMs });
    const provRes = await enqueueBroadcastForNotableResult(env, "n-prov", { nowMs });
    expect(provRes.enqueued).toBe(false);
    expect(provRes.skipped_reason).toBe("submission_status_provisional");

    // Community-tier swarm MUST be skipped.
    await seedSubmission({ id: "sub-comm", swarmId: "sw-comm", userId: "u-1", runId: 2, status: "verified" });
    await seedNotable({ id: "n-comm", swarmId: "sw-comm", submissionId: "sub-comm", createdAt: nowMs });
    const commRes = await enqueueBroadcastForNotableResult(env, "n-comm", { nowMs });
    expect(commRes.enqueued).toBe(false);
    expect(commRes.skipped_reason).toBe("ineligible_swarm_tier");

    // Verified official submission with 3 unique entrants enqueues as awaiting_approval by default (Days 0-30).
    await seedSubmission({ id: "sub-1", swarmId: "sw-off", userId: "u-1", runId: 11, status: "verified", metric: 90 });
    await seedSubmission({ id: "sub-2", swarmId: "sw-off", userId: "u-2", runId: 12, status: "verified", metric: 92 });
    await seedSubmission({ id: "sub-3", swarmId: "sw-off", userId: "u-3", runId: 13, status: "verified", metric: 96 });
    await seedNotable({ id: "n-1", swarmId: "sw-off", submissionId: "sub-1", createdAt: nowMs });
    await seedNotable({ id: "n-2", swarmId: "sw-off", submissionId: "sub-2", createdAt: nowMs + 1000 });

    const first = await enqueueBroadcastForNotableResult(env, "n-1", { nowMs });
    expect(first.enqueued).toBe(true);
    expect(first.status).toBe("awaiting_approval");
    expect(first.broadcast?.rendered_text).toContain("gh/alice");
    expect(first.broadcast?.rendered_text).not.toContain("@evil");
    expect(first.broadcast?.rendered_text).not.toContain("$SCAM");
    expect(first.broadcast?.rendered_text).not.toContain("evil.example");
    expect(first.broadcast?.og_image_url).toBe(`${HUB_ORIGIN}/og/h/n-1.png`);
    expect(first.broadcast?.receipt_url).toContain("#proof-0123456789ab");

    // Duplicate dedupe_key is idempotent.
    const dup = await enqueueBroadcastForNotableResult(env, "n-1", { nowMs: nowMs + 500 });
    expect(dup.enqueued).toBe(false);
    expect(dup.skipped_reason).toBe("duplicate_dedupe_key");

    // Second highlight within 24h hits hard daily cap -> skipped_rate_cap.
    const capped = await enqueueBroadcastForNotableResult(env, "n-2", { nowMs: nowMs + 1000 });
    expect(capped.enqueued).toBe(false);
    expect(capped.status).toBe("skipped_rate_cap");
    expect(capped.skipped_reason).toBe("daily_rate_cap_exceeded");

    // Weekly digest emits 1 post per digest channel, then skips duplicate within 7d.
    const digest1 = await compileWeeklyDigestBroadcast(env, nowMs);
    expect(digest1.created).toBe(true);
    expect(digest1.entries.length).toBe(2);
    expect(digest1.entries[0]?.rendered_text).toContain("gh/");
    expect(digest1.entries[0]?.status).toBe("awaiting_approval");

    const digest2 = await compileWeeklyDigestBroadcast(env, nowMs + DAY_MS);
    expect(digest2.created).toBe(false);
  });

  it("supports atomic lease/ack HTTP routes, auth scopes, and 10m expired-lease recovery", async () => {
    const nowMs = Date.UTC(2026, 11, 20, 12, 0, 0);
    await db
      .prepare("UPDATE system_flags SET value_json = '\"auto_publish\"' WHERE key = 'broadcast_mode'")
      .run();

    await seedUser({ id: "u-par", githubId: 20, handle: "par-bot", isParBot: 1 });
    await seedUser({ id: "u-alice", githubId: 21, handle: "alice" });
    await seedSwarm({ id: "sw-1", slug: "swarm-wars-ctf", title: "Swarm Wars", trustTier: "official" });
    await seedSubmission({ id: "sub-par", swarmId: "sw-1", userId: "u-par", runId: 1, metric: 50 });
    await seedSubmission({ id: "sub-a", swarmId: "sw-1", userId: "u-alice", runId: 2, metric: 85 });
    await seedNotable({ id: "n-upset", swarmId: "sw-1", submissionId: "sub-a", kind: "record_broken", createdAt: nowMs });

    // Even with <3 entrants, verified Par-Bot upset is eligible!
    const enq = await enqueueBroadcastForNotableResult(env, "n-upset", { nowMs });
    expect(enq.enqueued).toBe(true);
    expect(enq.status).toBe("approved");

    // Unauthenticated GET fails 401.
    expect(
      (await handleBroadcastsRoute(new Request(`${HUB_ORIGIN}/api/v1/broadcasts`), env, "/api/v1/broadcasts", nowMs))
        ?.status,
    ).toBe(401);

    // ops:read HMAC can list GET /api/v1/broadcasts, cannot lease (403).
    const listReq = await makeSignedRequest({
      method: "GET",
      pathname: "/api/v1/broadcasts",
      query: "?channel=x_grokbot",
      scope: "ops:read",
      nowMs,
    });
    const listRes = await handleBroadcastsRoute(listReq, env, "/api/v1/broadcasts", nowMs);
    expect(listRes?.status).toBe(200);
    const listJson = (await listRes?.json()) as { items: BroadcastQueueRow[] };
    expect(listJson.items.length).toBe(1);

    const denyLeaseReq = await makeSignedRequest({
      method: "POST",
      pathname: "/api/v1/broadcasts/lease",
      body: { channel: "x_grokbot" },
      scope: "ops:read",
      nowMs,
    });
    expect(
      (await handleBroadcastsRoute(denyLeaseReq, env, "/api/v1/broadcasts/lease", nowMs))?.status,
    ).toBe(403);

    // GROKBOT_BROADCAST_TOKEN leases atomically with 10m TTL.
    const leaseReq = new Request(`${HUB_ORIGIN}/api/v1/broadcasts/lease`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [BROADCAST_HEADER_TOKEN]: BROADCAST_TOKEN,
      },
      body: JSON.stringify({ channel: "x_grokbot", lease_duration_ms: DEFAULT_BROADCAST_LEASE_MS }),
    });
    const leaseRes = await handleBroadcastsRoute(leaseReq, env, "/api/v1/broadcasts/lease", nowMs);
    expect(leaseRes?.status).toBe(200);
    const leaseJson = (await leaseRes?.json()) as { leased: boolean; item: BroadcastQueueRow };
    expect(leaseJson.leased).toBe(true);
    expect(leaseJson.item.status).toBe("leased");
    expect(leaseJson.item.leased_until).toBe(nowMs + DEFAULT_BROADCAST_LEASE_MS);

    // Second concurrent lease returns empty.
    const secondLease = await leaseNextBroadcast(env, "x_grokbot", DEFAULT_BROADCAST_LEASE_MS, nowMs + 1000);
    expect(secondLease.leased).toBe(false);

    // After 10m expiry, reclaim flips row back to approved.
    const reclaimed = await reclaimExpiredBroadcastLeases(env, nowMs + DEFAULT_BROADCAST_LEASE_MS + 1);
    expect(reclaimed.reclaimed).toBe(1);

    const reLeased = await leaseNextBroadcast(env, "x_grokbot", DEFAULT_BROADCAST_LEASE_MS, nowMs + DEFAULT_BROADCAST_LEASE_MS + 2);
    expect(reLeased.leased).toBe(true);

    // Ack transitions leased -> published.
    const ackReq = new Request(`${HUB_ORIGIN}/api/v1/broadcasts/${reLeased.item?.id}/ack`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [BROADCAST_HEADER_TOKEN]: BROADCAST_TOKEN,
      },
      body: JSON.stringify({
        outcome: "published",
        external_post_id: "1890000000000000001",
        external_url: "https://x.com/swarmcns/status/1890000000000000001",
      }),
    });
    const ackRes = await handleBroadcastsRoute(
      ackReq,
      env,
      `/api/v1/broadcasts/${reLeased.item?.id}/ack`,
      nowMs + DEFAULT_BROADCAST_LEASE_MS + 5,
    );
    expect(ackRes?.status).toBe(200);
    const ackJson = (await ackRes?.json()) as { item: BroadcastQueueRow };
    expect(ackJson.item.status).toBe("published");
    expect(ackJson.item.external_post_id).toBe("1890000000000000001");

    // Duplicate ack fails 409.
    const dupAck = await ackBroadcast(env, reLeased.item!.id, "published", "123", null, nowMs);
    expect(dupAck.ok).toBe(false);
    expect(dupAck.statusCode).toBe(409);
  });

  it("enforces all 7 Hero Readiness checks, 4-Tier Fallback Ladder (E01..E26), T-48h veto preview, and 15m health guard failover", async () => {
    expect(EPOCH_SEED_PACKS.length).toBe(26);
    expect(EPOCH_SEED_PACKS[0]?.id).toBe("E01");
    expect(EPOCH_SEED_PACKS[25]?.id).toBe("E26");

    const nowMs = Date.UTC(2026, 11, 20, 12, 0, 0);
    const cycle = getBiweeklyCycleWindow(nowMs);

    // Seed Par bot + 25 eligible voters (6 ranked_eligible, 19 voter_eligible) spread across 3 hours.
    await seedUser({ id: "u-par", githubId: 100, handle: "par-bot", isParBot: 1 });
    for (let i = 0; i < 25; i += 1) {
      await seedUser({
        id: `v-${i}`,
        githubId: 200 + i,
        handle: `voter-${i}`,
        tier: i < 6 ? "ranked_eligible" : "voter_eligible",
      });
    }

    // Tier 1 candidate passing all 7 checks.
    await seedSwarm({
      id: "sw-t1",
      slug: "community-hero",
      trustTier: "verified_oss",
      editorialLane: "community",
      voteCount: 25,
      syncedAt: nowMs - 2 * DAY_MS,
      lastFeaturedAt: nowMs - FEATURE_COOLDOWN_MS - DAY_MS,
    });
    await seedSubmission({
      id: "sub-t1-par",
      swarmId: "sw-t1",
      userId: "u-par",
      runId: 1,
      evalTrust: "ci_oidc_verified",
      status: "verified",
      attestedAt: nowMs - 5 * DAY_MS,
    });
    for (let i = 0; i < 25; i += 1) {
      const hourOffset = i % 3;
      await db
        .prepare("INSERT INTO swarm_votes (swarm_id, user_id, created_at) VALUES ('sw-t1', ?, ?)")
        .bind(`v-${i}`, nowMs - 10 * HOUR_MS + hourOffset * HOUR_MS)
        .run();
    }

    // Tier 2/4 evergreen anchor + Tier 3 continuous frontier.
    await seedSwarm({
      id: "sw-ctf",
      slug: EVERGREEN_HERO_SLUG,
      trustTier: "official",
      evaluatorKind: "bot_tournament",
      voteCount: 10,
    });
    await seedSwarm({
      id: "sw-front",
      slug: "lean4-frontier",
      mode: "research",
      continuousFrontier: 1,
      trustTier: "official",
      voteCount: 15,
    });

    const ready = await evaluateHeroReadiness(db, "sw-t1", nowMs);
    expect(ready.ready).toBe(true);
    expect(ready.failed_checks).toEqual([]);

    // Ladder selects Tier 1 when ready.
    const pick1 = await selectNextHeroCandidate(db, nowMs, { cycleIndex: cycle.cycleIndex });
    expect(pick1.fallback_tier).toBe(1);
    expect(pick1.swarm_id).toBe("sw-t1");

    // Put sw-t1 on 90d cooldown -> readiness fails check 7, ladder falls to Tier 2 (E01..E26).
    await db
      .prepare("UPDATE swarms SET last_featured_at = ? WHERE id = 'sw-t1'")
      .bind(nowMs - 10 * DAY_MS)
      .run();
    const cooled = await evaluateHeroReadiness(db, "sw-t1", nowMs);
    expect(cooled.ready).toBe(false);
    expect(cooled.checks.cooldown_and_veto_clear).toBe(false);

    const pick2 = await selectNextHeroCandidate(db, nowMs, { cycleIndex: 0 });
    expect(pick2.fallback_tier).toBe(2);
    expect(pick2.seed_pack_id).toBe("E01");
    expect(pick2.swarm_id).toBe("sw-ctf");

    // Disable Tier 2 seed packs -> ladder falls to Tier 3 continuous frontier.
    const pick3 = await selectNextHeroCandidate(db, nowMs, {
      excludeSwarmIds: ["sw-t1"],
      allowTier2SeedPack: false,
    });
    expect(pick3.fallback_tier).toBe(3);
    expect(pick3.swarm_id).toBe("sw-front");

    // Exclude Tier 3 -> ladder falls to Tier 4 evergreen anchor.
    const pick4 = await selectNextHeroCandidate(db, nowMs, {
      excludeSwarmIds: ["sw-t1", "sw-front"],
      allowTier2SeedPack: false,
    });
    expect(pick4.fallback_tier).toBe(4);
    expect(pick4.swarm_id).toBe("sw-ctf");

    // Bootstrap active cycle + T-48h veto preview + promotion + mid-cycle health guard failover.
    await db.prepare("UPDATE swarms SET last_featured_at = NULL WHERE id = 'sw-t1'").run();
    const boot = await runBiweeklyRotationCron(env, nowMs);
    expect(boot.action).toBe("bootstrapped_active");
    expect(boot.schedule?.swarm_id).toBe("sw-t1");

    const preview = await runBiweeklyRotationCron(env, cycle.nextStartsAt - VETO_PREVIEW_WINDOW_MS + 1000);
    expect(preview.action).toBe("opened_veto_preview");
    expect(preview.schedule?.status).toBe("veto_preview");

    // Pause active hero mid-cycle -> 15m health guard immediately fails over.
    await db.prepare("UPDATE swarms SET status = 'quarantined' WHERE id = 'sw-t1'").run();
    const guard = await runHeroHealthGuard(env, nowMs + 15 * 60 * 1000);
    expect(guard.healthy).toBe(false);
    expect(guard.failover_triggered).toBe(true);
    expect(guard.previous_swarm_id).toBe("sw-t1");
    expect(guard.replacement?.swarm_id).not.toBe("sw-t1");
  });
});
