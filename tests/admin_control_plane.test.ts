// SPDX-License-Identifier: Apache-2.0

import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { loadAllMigrationSql, splitSqlStatements } from "./helpers/migrations";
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
  BACKLOG_CIRCUIT_BREAKER_THRESHOLD,
  FRIVOLOUS_COOLDOWN_DAYS,
  buildPublicRuntimeStatus,
  checkAndTripBacklogCircuitBreaker,
} from "../src/lib/adminControl";
import { SESSION_COOKIE_NAME, createSession } from "../src/lib/auth";
import { DAY_MS } from "../src/lib/cred";
import { handleAdminRoute } from "../src/routes/admin";
import { handleSwarmsRoute } from "../src/routes/swarms";
import type { Env, HubQueueMessage } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const HUB_ORIGIN = "http://127.0.0.1:8787";
const SIGNING_KEY = "test-session-signing-key-32-bytes-minimum!!";
const HMAC_KEY = "test-hub-ops-admin-hmac-key-32-bytes!!";
const BROADCAST_TOKEN = "test-grokbot-broadcast-token-32-bytes!!";
const OWNER_GITHUB_ID = 1001;
const STEWARD_GITHUB_ID = 2002;
const REGULAR_GITHUB_ID = 3003;

async function makeSignedAdminRequest(params: {
  method: "GET" | "POST" | "PUT";
  pathname: string;
  query?: string;
  body?: unknown;
  scope: string;
  nonce?: string;
  timestampSeconds?: number;
  secret?: string;
}): Promise<Request> {
  const rawBody = params.body !== undefined ? JSON.stringify(params.body) : "";
  const ts = String(params.timestampSeconds ?? Math.floor(Date.now() / 1000));
  const nonce = params.nonce ?? `nonce-${crypto.randomUUID()}`;
  const sig = await computeAdminHmacSignature({
    secret: params.secret ?? HMAC_KEY,
    method: params.method,
    pathname: params.pathname,
    timestampSeconds: ts,
    nonce,
    rawBody,
  });
  const url = `${HUB_ORIGIN}${params.pathname}${params.query ?? ""}`;
  const headers = new Headers({
    [ADMIN_HEADER_SCOPE]: params.scope,
    [ADMIN_HEADER_TIMESTAMP]: ts,
    [ADMIN_HEADER_NONCE]: nonce,
    [ADMIN_HEADER_SIGNATURE]: sig,
  });
  if (params.method !== "GET") {
    headers.set("Content-Type", "application/json");
  }
  const init: RequestInit = { method: params.method, headers };
  if (params.method !== "GET") {
    init.body = rawBody;
  }
  return new Request(url, init);
}

function makeSessionRequest(params: {
  method: "GET" | "POST" | "PUT";
  pathname: string;
  sessionId: string;
  csrfToken: string;
  body?: unknown;
}): Request {
  const headers = new Headers({
    Cookie: `${SESSION_COOKIE_NAME}=${params.sessionId}`,
  });
  if (params.method !== "GET") {
    headers.set("Content-Type", "application/json");
    headers.set("Origin", HUB_ORIGIN);
    headers.set("Sec-Fetch-Site", "same-origin");
    headers.set("X-Hub-CSRF", params.csrfToken);
  }
  const init: RequestInit = { method: params.method, headers };
  if (params.method !== "GET") {
    init.body = JSON.stringify(params.body ?? {});
  }
  return new Request(`${HUB_ORIGIN}${params.pathname}`, init);
}

describe("S2-06 Admin & Steward Control Plane", () => {
  let mf: Miniflare;
  let db: D1Database;
  let artifacts: R2Bucket;
  let env: Env;
  const migrationStatements = splitSqlStatements(loadAllMigrationSql(REPO_ROOT));

  async function seedUser(params: {
    id: string;
    githubId: number;
    handle: string;
    tier?: string;
    isAdmin?: number;
    totalCred?: number;
  }): Promise<void> {
    const now = Date.now();
    await db
      .prepare(
        `INSERT INTO users (
           id, github_id, handle, account_state, eligibility_tier, is_admin,
           total_cred, skeptic_cred, created_at, updated_at
         ) VALUES (?, ?, ?, 'active', ?, ?, ?, 0, ?, ?)`,
      )
      .bind(
        params.id,
        params.githubId,
        params.handle,
        params.tier ?? "ranked_eligible",
        params.isAdmin ?? 0,
        params.totalCred ?? 0,
        now,
        now,
      )
      .run();
  }

  async function seedSwarm(params: {
    id: string;
    slug: string;
    status?: string;
    repo?: string | null;
    trustTier?: "official" | "verified_oss" | "community" | "unranked";
    updatedAt?: number;
  }): Promise<void> {
    const ts = params.updatedAt ?? Date.now();
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, title, summary, mode, status,
           editorial_lane, verification_oracle, trust_tier, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'Summary for testing admin controls', 'duel', ?, 'community', 'lean4_kernel', ?, ?, ?)`,
      )
      .bind(
        params.id,
        params.slug,
        params.repo === undefined ? `owner/${params.slug}` : params.repo,
        `Swarm ${params.slug}`,
        params.status ?? "active",
        params.trustTier ?? "community",
        ts,
        ts,
      )
      .run();
  }

  async function seedSubmission(params: {
    id: string;
    swarmId: string;
    userId: string;
    status?: string;
    runId?: number;
  }): Promise<void> {
    const now = Date.now();
    await db
      .prepare(
        `INSERT INTO submissions (
           id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
           commit_sha, runner_environment, run_id, run_attempt, eval_trust,
           verdict, passed, status, attested_at
         ) VALUES (?, ?, ?, 'owner/repo', 42, 7, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                   'github-hosted', ?, 1, 'ci_oidc_verified', 'pass', 1, ?, ?)`,
      )
      .bind(params.id, params.swarmId, params.userId, params.runId ?? 100, params.status ?? "provisional", now)
      .run();
  }

  beforeAll(async () => {
    mf = new Miniflare({
      modules: true,
      script: "export default { async fetch() { return new Response('ok'); } }",
      compatibilityDate: "2025-06-01",
      d1Databases: { DB: "s206-admin-test-db" },
      r2Buckets: { ARTIFACTS: "s206-admin-test-r2" },
    });
    db = await mf.getD1Database("DB");
    artifacts = (await mf.getR2Bucket("ARTIFACTS")) as unknown as R2Bucket;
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
      OWNER_ADMIN_GITHUB_IDS: String(OWNER_GITHUB_ID),
      HUB_OPS_ADMIN_HMAC_KEY: HMAC_KEY,
      GROKBOT_BROADCAST_TOKEN: BROADCAST_TOKEN,
    };
  });

  afterAll(async () => {
    await mf.dispose();
  });

  beforeEach(async () => {
    clearRuntimeStatusCache();
    const dropTriggers = [
      "trg_swarms_fts_ai",
      "trg_swarms_fts_ad",
      "trg_swarms_fts_au",
      "trg_users_fts_ai",
      "trg_users_fts_ad",
      "trg_users_fts_au",
    ];
    const dropTables = [
      "swarms_fts",
      "users_fts",
      "abuse_steward_holds",
      "rollup_watermarks",
      "rig_rollups",
      "leaderboard_rollups",
      "counter_shards",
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
    for (const trg of dropTriggers) {
      await db.prepare(`DROP TRIGGER IF EXISTS ${trg}`).run();
    }
    for (const t of dropTables) {
      await db.prepare(`DROP TABLE IF EXISTS ${t}`).run();
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();
    for (const stmt of migrationStatements) {
      await db.prepare(stmt).run();
    }
  });

  it("enforces HMAC request signing (<=60s skew, D1 adm:<nonce> replay guard, scope checks)", async () => {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);

    // Valid ops:read succeeds on pulse.
    const validReq = await makeSignedAdminRequest({
      method: "GET",
      pathname: "/api/v1/admin/pulse",
      scope: "ops:read",
      nonce: "replay-check-nonce-01",
      timestampSeconds: nowSec,
    });
    const okRes = await handleAdminRoute(validReq, env, "/api/v1/admin/pulse", nowMs);
    expect(okRes.status).toBe(200);

    // Replayed nonce fails closed 401.
    const replayReq = await makeSignedAdminRequest({
      method: "GET",
      pathname: "/api/v1/admin/pulse",
      scope: "ops:read",
      nonce: "replay-check-nonce-01",
      timestampSeconds: nowSec,
    });
    const replayRes = await handleAdminRoute(replayReq, env, "/api/v1/admin/pulse", nowMs);
    expect(replayRes.status).toBe(401);
    expect(((await replayRes.json()) as { error: string }).error).toBe("hmac_nonce_replayed");

    // Stale timestamp (>60s) fails closed 401.
    const staleReq = await makeSignedAdminRequest({
      method: "GET",
      pathname: "/api/v1/admin/pulse",
      scope: "ops:read",
      timestampSeconds: nowSec - 61,
    });
    const staleRes = await handleAdminRoute(staleReq, env, "/api/v1/admin/pulse", nowMs);
    expect(staleRes.status).toBe(401);
    expect(((await staleRes.json()) as { error: string }).error).toBe("hmac_timestamp_out_of_range");

    // Invalid signature fails closed 401.
    const badSigReq = await makeSignedAdminRequest({
      method: "GET",
      pathname: "/api/v1/admin/pulse",
      scope: "ops:read",
      secret: "wrong-hmac-secret-key-must-fail-closed!!",
    });
    const badSigRes = await handleAdminRoute(badSigReq, env, "/api/v1/admin/pulse", nowMs);
    expect(badSigRes.status).toBe(401);

    // ops:read cannot call admin:full flag kill-switch (403).
    const lowScopeReq = await makeSignedAdminRequest({
      method: "POST",
      pathname: "/api/v1/admin/flags/auto_merge_paused",
      scope: "ops:read",
      body: { value: true, reason_code: "incident", reason: "Testing RBAC" },
    });
    const lowScopeRes = await handleAdminRoute(
      lowScopeReq,
      env,
      "/api/v1/admin/flags/auto_merge_paused",
      nowMs,
    );
    expect(lowScopeRes.status).toBe(403);

    // GROKBOT_BROADCAST_TOKEN cannot access admin routes (403).
    const bcReq = new Request(`${HUB_ORIGIN}/api/v1/admin/pulse`, {
      method: "GET",
      headers: { [BROADCAST_HEADER_TOKEN]: BROADCAST_TOKEN },
    });
    const bcRes = await handleAdminRoute(bcReq, env, "/api/v1/admin/pulse", nowMs);
    expect(bcRes.status).toBe(403);
  });

  it("enforces Owner vs Steward vs Regular user 401/403 RBAC", async () => {
    await seedUser({ id: "u-owner", githubId: OWNER_GITHUB_ID, handle: "owner", isAdmin: 1 });
    await seedUser({ id: "u-steward", githubId: STEWARD_GITHUB_ID, handle: "steward" });
    await seedUser({ id: "u-user", githubId: REGULAR_GITHUB_ID, handle: "regular" });
    await seedSwarm({ id: "sw-1", slug: "alpha-swarm", status: "moderating" });

    await db
      .prepare(
        "INSERT INTO steward_roles (user_id, scope, granted_by, created_at) VALUES ('u-steward', 'moderation', 'u-owner', ?)",
      )
      .bind(Date.now())
      .run();

    const ownerSess = await createSession(db, "u-owner", SIGNING_KEY);
    const stewardSess = await createSession(db, "u-steward", SIGNING_KEY);
    const userSess = await createSession(db, "u-user", SIGNING_KEY);

    // Unauthenticated -> 401.
    const anonRes = await handleAdminRoute(
      new Request(`${HUB_ORIGIN}/api/v1/admin/pulse`),
      env,
      "/api/v1/admin/pulse",
    );
    expect(anonRes.status).toBe(401);

    // Regular user -> 403.
    const regRes = await handleAdminRoute(
      makeSessionRequest({
        method: "GET",
        pathname: "/api/v1/admin/pulse",
        sessionId: userSess.sessionId,
        csrfToken: userSess.csrfToken,
      }),
      env,
      "/api/v1/admin/pulse",
    );
    expect(regRes.status).toBe(403);

    // Steward can moderate (quarantine), cannot remove or toggle flags (403).
    const stModRes = await handleAdminRoute(
      makeSessionRequest({
        method: "POST",
        pathname: "/api/v1/admin/swarms/sw-1/moderate",
        sessionId: stewardSess.sessionId,
        csrfToken: stewardSess.csrfToken,
        body: {
          action: "quarantine",
          visibility: "admin_only",
          reason_code: "policy_check",
          reason: "Pending manual inspection",
        },
      }),
      env,
      "/api/v1/admin/swarms/sw-1/moderate",
    );
    expect(stModRes.status).toBe(200);

    const stFlagRes = await handleAdminRoute(
      makeSessionRequest({
        method: "POST",
        pathname: "/api/v1/admin/flags/auto_merge_paused",
        sessionId: stewardSess.sessionId,
        csrfToken: stewardSess.csrfToken,
        body: { value: true, reason_code: "pause", reason: "Steward should be denied" },
      }),
      env,
      "/api/v1/admin/flags/auto_merge_paused",
    );
    expect(stFlagRes.status).toBe(403);

    // Owner can remove and toggle kill-switches.
    const ownerRemoveRes = await handleAdminRoute(
      makeSessionRequest({
        method: "POST",
        pathname: "/api/v1/admin/swarms/sw-1/moderate",
        sessionId: ownerSess.sessionId,
        csrfToken: ownerSess.csrfToken,
        body: {
          action: "remove",
          visibility: "public",
          public_summary: "Removed by moderation team.",
          reason_code: "terms_violation",
          reason: "Confirmed policy violation",
        },
      }),
      env,
      "/api/v1/admin/swarms/sw-1/moderate",
    );
    expect(ownerRemoveRes.status).toBe(200);
  });

  it("paginates /api/v1/admin/escalations, reports 4-quadrant /pulse, and trips >20 backlog circuit-breaker", async () => {
    const nowMs = Date.now();
    await seedUser({ id: "u-owner", githubId: OWNER_GITHUB_ID, handle: "owner", isAdmin: 1 });
    await seedSwarm({ id: "sw-base", slug: "base-swarm", status: "active", updatedAt: nowMs - 5000 });

    // Seed 22 awaiting_approval broadcasts to cross >20 threshold.
    for (let i = 0; i < BACKLOG_CIRCUIT_BREAKER_THRESHOLD + 2; i += 1) {
      await db
        .prepare(
          `INSERT INTO broadcast_queue (id, channel, status, rendered_text, dedupe_key, created_at)
           VALUES (?, 'x_grokbot', 'awaiting_approval', ?, ?, ?)`,
        )
        .bind(`bc-${String(i).padStart(2, "0")}`, `Post ${i}`, `dedupe-${i}`, nowMs - 1000 + i)
        .run();
    }

    // First page with limit=10.
    const page1Req = await makeSignedAdminRequest({
      method: "GET",
      pathname: "/api/v1/admin/escalations",
      query: "?limit=10",
      scope: "ops:read",
    });
    const page1Res = await handleAdminRoute(page1Req, env, "/api/v1/admin/escalations", nowMs);
    expect(page1Res.status).toBe(200);
    const page1 = (await page1Res.json()) as {
      items: Array<{ id: string }>;
      next_cursor: string | null;
      has_more: boolean;
      total_unreviewed: number;
      backlog_warning: boolean;
      circuit_breaker: { tripped: boolean };
    };
    expect(page1.items.length).toBe(10);
    expect(page1.has_more).toBe(true);
    expect(page1.next_cursor).toBeTruthy();
    expect(page1.total_unreviewed).toBe(22);
    expect(page1.backlog_warning).toBe(true);
    // GET /api/v1/admin/escalations is strictly read-only and must NOT trip the circuit-breaker.
    expect(page1.circuit_breaker.tripped).toBe(false);
    expect(page1.circuit_breaker.already_paused).toBe(false);

    const rtBefore = await buildPublicRuntimeStatus(env, nowMs);
    expect(rtBefore.registrations_paused).toBe(false);
    expect(rtBefore.broadcast_paused).toBe(false);

    // Explicitly invoking the circuit-breaker (cron/mutation hook) pauses both flags atomically.
    const firstTrip = await checkAndTripBacklogCircuitBreaker(env, nowMs);
    expect(firstTrip.tripped).toBe(true);
    expect(firstTrip.already_paused).toBe(false);

    const rt = await buildPublicRuntimeStatus(env, nowMs);
    expect(rt.registrations_paused).toBe(true);
    expect(rt.broadcast_paused).toBe(true);
    expect(rt.flags.registrations_paused).toBe(true);
    expect(rt.flags.broadcast_paused).toBe(true);

    // Calling circuit-breaker again is idempotent (no duplicate audit row).
    const secondTrip = await checkAndTripBacklogCircuitBreaker(env, nowMs + 10);
    expect(secondTrip.already_paused).toBe(true);

    // Advance cursor for page 2.
    const page2Req = await makeSignedAdminRequest({
      method: "GET",
      pathname: "/api/v1/admin/escalations",
      query: `?limit=10&since=${encodeURIComponent(page1.next_cursor ?? "")}`,
      scope: "ops:read",
    });
    const page2Res = await handleAdminRoute(page2Req, env, "/api/v1/admin/escalations", nowMs);
    const page2 = (await page2Res.json()) as { items: Array<{ id: string }> };
    expect(page2.items.length).toBe(10);
    expect(page2.items[0]?.id).not.toBe(page1.items[0]?.id);

    // Pulse reflects RED on moderation_escalations and broadcasts_rotation.
    const pulseReq = await makeSignedAdminRequest({
      method: "GET",
      pathname: "/api/v1/admin/pulse",
      scope: "ops:read",
    });
    const pulseRes = await handleAdminRoute(pulseReq, env, "/api/v1/admin/pulse", nowMs);
    const pulse = (await pulseRes.json()) as {
      overall: string;
      quadrants: {
        edge_db_crons: { status: string };
        moderation_escalations: { status: string };
        cred_integrity: { status: string; drift_count: number };
        broadcasts_rotation: { status: string };
      };
    };
    expect(pulse.overall).toBe("RED");
    expect(pulse.quadrants.moderation_escalations.status).toBe("RED");
    expect(pulse.quadrants.cred_integrity.status).toBe("GREEN");
    expect(pulse.quadrants.cred_integrity.drift_count).toBe(0);
    expect(pulse.quadrants.broadcasts_rotation.status).toBe("RED");
  });

  it("handles dismissed_frivolous (-15 Cred + 14d cooldown), upheld_refuted (+75), external solutions (+20), clawback, bounty, broadcast & runtime-status flag sync", async () => {
    const nowMs = Date.now();
    await seedUser({ id: "u-chal", githubId: 4001, handle: "challenger", totalCred: 0 });
    await seedUser({ id: "u-author", githubId: 4002, handle: "author", totalCred: 0 });
    await seedSwarm({ id: "sw-a", slug: "lean-proof-a", status: "active", trustTier: "official" });
    await seedSwarm({ id: "sw-b", slug: "lean-proof-b", status: "active", trustTier: "official" });
    await seedSubmission({ id: "sub-1", swarmId: "sw-a", userId: "u-author" });
    await seedSubmission({ id: "sub-2", swarmId: "sw-b", userId: "u-author" });

    // Missing reason_code / reason fails 400 on every mutation.
    const noReasonReq = await makeSignedAdminRequest({
      method: "POST",
      pathname: "/api/v1/admin/flags/auto_merge_paused",
      scope: "admin:full",
      body: { value: true },
    });
    expect(
      (await handleAdminRoute(noReasonReq, env, "/api/v1/admin/flags/auto_merge_paused", nowMs))
        .status,
    ).toBe(400);

    // Seed two open Class B provisional challenges.
    await db
      .prepare(
        `INSERT INTO provisional_challenges (
           id, submission_id, swarm_id, challenger_user_id, challenge_tier, claim_kind, status, window_expires_at, created_at
         ) VALUES ('ch-friv', 'sub-1', 'sw-a', 'u-chal', 'steward_triaged', 'counterexample', 'open', ?, ?)`,
      )
      .bind(nowMs + 7 * DAY_MS, nowMs)
      .run();
    await db
      .prepare(
        `INSERT INTO provisional_challenges (
           id, submission_id, swarm_id, challenger_user_id, challenge_tier, claim_kind, status, window_expires_at, created_at
         ) VALUES ('ch-up', 'sub-2', 'sw-b', 'u-chal', 'steward_triaged', 'axiom_smuggle', 'open', ?, ?)`,
      )
      .bind(nowMs + 7 * DAY_MS, nowMs)
      .run();

    // 1. dismissed_frivolous -> -15 Skeptic Cred + 14d cooldown.
    const frivReq = await makeSignedAdminRequest({
      method: "POST",
      pathname: "/api/v1/admin/provisional-challenges/ch-friv/resolve",
      scope: "steward:moderate",
      body: {
        resolution: "dismissed_frivolous",
        reason_code: "no_evidence",
        reason: "Challenge had no reproducible argument",
      },
    });
    const frivRes = await handleAdminRoute(
      frivReq,
      env,
      "/api/v1/admin/provisional-challenges/ch-friv/resolve",
      nowMs,
    );
    expect(frivRes.status).toBe(200);
    const chalUserAfterFriv = await db
      .prepare("SELECT total_cred, skeptic_cred, challenge_cooldown_until FROM users WHERE id = 'u-chal'")
      .first<{ total_cred: number; skeptic_cred: number; challenge_cooldown_until: number }>();
    expect(chalUserAfterFriv?.total_cred).toBe(-15);
    expect(chalUserAfterFriv?.skeptic_cred).toBe(-15);
    expect(chalUserAfterFriv?.challenge_cooldown_until).toBe(nowMs + FRIVOLOUS_COOLDOWN_DAYS * DAY_MS);

    // 2. upheld_refuted -> submission='refuted' + +75 Skeptic Cred (net +60).
    const upReq = await makeSignedAdminRequest({
      method: "POST",
      pathname: "/api/v1/admin/provisional-challenges/ch-up/resolve",
      scope: "steward:moderate",
      body: {
        resolution: "upheld_refuted",
        reason_code: "axiom_detected",
        reason: "Confirmed smuggled axiom",
      },
    });
    expect(
      (
        await handleAdminRoute(
          upReq,
          env,
          "/api/v1/admin/provisional-challenges/ch-up/resolve",
          nowMs,
        )
      ).status,
    ).toBe(200);
    const sub2 = await db
      .prepare("SELECT status FROM submissions WHERE id = 'sub-2'")
      .first<{ status: string }>();
    expect(sub2?.status).toBe("refuted");

    // 3. External solution verified -> swarm='resolved_externally' + +20 Scout Cred (net +80).
    await db
      .prepare(
        `INSERT INTO external_solution_claims (
           id, swarm_id, reporter_user_id, citation_url, citation_source, summary, status, created_at
         ) VALUES ('ext-1', 'sw-a', 'u-chal', 'https://arxiv.org/abs/2501.00001', 'arxiv', 'Published proof', 'pending', ?)`,
      )
      .bind(nowMs)
      .run();
    const extReq = await makeSignedAdminRequest({
      method: "POST",
      pathname: "/api/v1/admin/external-solutions/ext-1/resolve",
      scope: "steward:moderate",
      body: {
        resolution: "verified",
        reason_code: "tier1_verified",
        reason: "Confirmed external publication",
      },
    });
    expect(
      (await handleAdminRoute(extReq, env, "/api/v1/admin/external-solutions/ext-1/resolve", nowMs))
        .status,
    ).toBe(200);
    const swA = await db
      .prepare("SELECT status FROM swarms WHERE id = 'sw-a'")
      .first<{ status: string }>();
    expect(swA?.status).toBe("resolved_externally");

    // 4. Clawback the +75 entry -> net +5 (and confirm canonical idempotency key).
    const refutationEntry = await db
      .prepare("SELECT id, idempotency_key, bucket FROM cred_ledger WHERE event_type = 'provisional_refutation'")
      .first<{ id: string; idempotency_key: string; bucket: string }>();
    expect(refutationEntry).toBeTruthy();
    expect(refutationEntry?.idempotency_key).toBe("cred:chal:ch-up:upheld_refutation");
    expect(refutationEntry?.bucket).toBe("ranked");
    const clawReq = await makeSignedAdminRequest({
      method: "POST",
      pathname: "/api/v1/admin/cred/clawback",
      scope: "admin:full",
      body: {
        entry_id: refutationEntry?.id,
        reason_code: "audit_reversal",
        reason: "Reversed after appeal",
      },
    });
    const clawRes = await handleAdminRoute(clawReq, env, "/api/v1/admin/cred/clawback", nowMs);
    expect(clawRes.status).toBe(200);
    const chalUserFinal = await db
      .prepare("SELECT total_cred FROM users WHERE id = 'u-chal'")
      .first<{ total_cred: number }>();
    expect(chalUserFinal?.total_cred).toBe(5);

    // 5. Verify sponsor bounty & approve broadcast.
    await db
      .prepare(
        `INSERT INTO bounties (
           id, swarm_id, sponsor_name, sponsor_verified_org, amount_display, amount_usd_cents,
           payout_rail, payout_url, attribution_status, created_at, updated_at
         ) VALUES ('b-1', 'sw-b', 'Acme OSS', 0, '$500', 50000, 'github_sponsors',
                   'https://github.com/sponsors/acme', 'open', ?, ?)`,
      )
      .bind(nowMs, nowMs)
      .run();
    const bReq = await makeSignedAdminRequest({
      method: "POST",
      pathname: "/api/v1/admin/bounties/b-1/verify-sponsor",
      scope: "admin:full",
      body: {
        sponsor_verified_org: true,
        reason_code: "org_verified",
        reason: "Verified DNS ownership",
      },
    });
    expect(
      (await handleAdminRoute(bReq, env, "/api/v1/admin/bounties/b-1/verify-sponsor", nowMs)).status,
    ).toBe(200);

    await db
      .prepare(
        `INSERT INTO broadcast_queue (id, channel, status, rendered_text, dedupe_key, created_at)
         VALUES ('bc-app', 'x_grokbot', 'awaiting_approval', 'Verified highlight', 'dk-app', ?)`,
      )
      .bind(nowMs)
      .run();
    const bcReq = await makeSignedAdminRequest({
      method: "POST",
      pathname: "/api/v1/admin/broadcasts/bc-app/decision",
      scope: "steward:moderate",
      body: { decision: "approved", reason_code: "lgtm", reason: "Looks accurate" },
    });
    expect(
      (await handleAdminRoute(bcReq, env, "/api/v1/admin/broadcasts/bc-app/decision", nowMs)).status,
    ).toBe(200);

    // Verify trust-tier bucket isolation & self-dealing guard on admin resolutions.
    await seedUser({ id: "u-iso-author", githubId: 4010, handle: "isoauthor", totalCred: 0 });
    await seedUser({ id: "u-iso-chal", githubId: 4011, handle: "isochal", totalCred: 0 });
    await seedSwarm({ id: "sw-comm", slug: "comm-iso", status: "active", trustTier: "community" });
    await seedSwarm({ id: "sw-unr", slug: "unr-iso", status: "active", trustTier: "unranked" });
    await seedSubmission({ id: "sub-comm", swarmId: "sw-comm", userId: "u-iso-author", runId: 101 });
    await seedSubmission({ id: "sub-unr", swarmId: "sw-unr", userId: "u-iso-author", runId: 102 });
    await seedSubmission({ id: "sub-self", swarmId: "sw-a", userId: "u-iso-chal", runId: 103 });

    await db
      .prepare(
        `INSERT INTO provisional_challenges (
           id, submission_id, swarm_id, challenger_user_id, challenge_tier, claim_kind, status, window_expires_at, created_at
         ) VALUES
           ('ch-comm', 'sub-comm', 'sw-comm', 'u-iso-chal', 'steward_triaged', 'axiom_smuggle', 'open', ?, ?),
           ('ch-unr', 'sub-unr', 'sw-unr', 'u-iso-chal', 'steward_triaged', 'axiom_smuggle', 'open', ?, ?),
           ('ch-self', 'sub-self', 'sw-a', 'u-iso-chal', 'steward_triaged', 'axiom_smuggle', 'open', ?, ?)`,
      )
      .bind(nowMs + DAY_MS, nowMs, nowMs + DAY_MS, nowMs, nowMs + DAY_MS, nowMs)
      .run();

    for (const cid of ["ch-comm", "ch-unr", "ch-self"]) {
      const req = await makeSignedAdminRequest({
        method: "POST",
        pathname: `/api/v1/admin/provisional-challenges/${cid}/resolve`,
        scope: "steward:moderate",
        body: { resolution: "upheld_refuted", reason_code: "verified_refute", reason: "Refuted" },
      });
      expect(
        (await handleAdminRoute(req, env, `/api/v1/admin/provisional-challenges/${cid}/resolve`, nowMs)).status,
      ).toBe(200);
    }

    await db
      .prepare(
        `INSERT INTO external_solution_claims (
           id, swarm_id, reporter_user_id, citation_url, citation_source, summary, status, created_at
         ) VALUES
           ('ext-comm', 'sw-comm', 'u-iso-chal', 'https://arxiv.org/abs/2501.00002', 'arxiv', 'Community', 'pending', ?),
           ('ext-unr', 'sw-unr', 'u-iso-chal', 'https://arxiv.org/abs/2501.00003', 'arxiv', 'Unranked', 'pending', ?)`,
      )
      .bind(nowMs, nowMs)
      .run();

    for (const eid of ["ext-comm", "ext-unr"]) {
      const req = await makeSignedAdminRequest({
        method: "POST",
        pathname: `/api/v1/admin/external-solutions/${eid}/resolve`,
        scope: "steward:moderate",
        body: { resolution: "verified", reason_code: "tier1_verified", reason: "Verified" },
      });
      expect(
        (await handleAdminRoute(req, env, `/api/v1/admin/external-solutions/${eid}/resolve`, nowMs)).status,
      ).toBe(200);
    }

    const isoBalances = await db
      .prepare("SELECT total_cred, community_cred FROM users WHERE id = 'u-iso-chal'")
      .first<{ total_cred: number; community_cred: number }>();
    // community: floor(75 * 0.25) + floor(20 * 0.25) = 18 + 5 = 23; unranked & self-dealing = 0.
    expect(isoBalances?.total_cred).toBe(0);
    expect(isoBalances?.community_cred).toBe(23);

    // 6. Toggle system_flags.auto_merge_paused=true -> reflected immediately top-level & nested.
    const flagReq = await makeSignedAdminRequest({
      method: "POST",
      pathname: "/api/v1/admin/flags/auto_merge_paused",
      scope: "admin:full",
      body: { value: true, reason_code: "maintenance", reason: "Pausing auto-merge" },
    });
    expect(
      (await handleAdminRoute(flagReq, env, "/api/v1/admin/flags/auto_merge_paused", nowMs)).status,
    ).toBe(200);

    const rt = await buildPublicRuntimeStatus(env, nowMs);
    expect(rt.auto_merge_paused).toBe(true);
    expect(rt.flags.auto_merge_paused).toBe(true);

    // Verify private admin_audit_log recorded every mutation.
    const auditCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM admin_audit_log")
      .first<{ cnt: number }>();
    expect(auditCount?.cnt).toBe(12);
  });

  it("enforces PRIV-06 moderation_log split on public /api/v1/swarms/:slug (zero actor_user_id or evidence_r2_key leaks)", async () => {
    const nowMs = Date.now();
    await seedUser({ id: "u-reporter", githubId: 5001, handle: "secret-reporter" });
    await seedSwarm({ id: "sw-pub", slug: "public-test-swarm", status: "active" });

    // Seed one public row and one private abuse_report row with sensitive reporter/evidence fields.
    await db
      .prepare(
        `INSERT INTO moderation_log (
           id, target_type, target_id, action, visibility, public_summary,
           actor_type, actor_user_id, reason, evidence_r2_key, created_at
         ) VALUES
           ('ml-pub', 'swarm', 'sw-pub', 'approve', 'public', 'Listing passed review.', 'admin', 'u-reporter', 'internal-note-secret', 'private/evidence-pub.json', ?),
           ('ml-priv', 'swarm', 'sw-pub', 'abuse_report', 'admin_only', NULL, 'user', 'u-reporter', 'reporter-private-allegation', 'private/abuse-evidence.json', ?)`,
      )
      .bind(nowMs - 100, nowMs)
      .run();

    const detailRes = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms/public-test-swarm`),
      env,
      "/api/v1/swarms/public-test-swarm",
    );
    expect(detailRes.status).toBe(200);
    const bodyText = await detailRes.text();
    const payload = JSON.parse(bodyText) as {
      moderation_log: Array<Record<string, unknown>>;
    };

    expect(payload.moderation_log.length).toBe(1);
    expect(payload.moderation_log[0]?.id).toBe("ml-pub");
    expect(payload.moderation_log[0]?.visibility).toBe("public");
    expect(payload.moderation_log[0]?.public_summary).toBe("Listing passed review.");
    expect(payload.moderation_log[0]).not.toHaveProperty("actor_user_id");
    expect(payload.moderation_log[0]).not.toHaveProperty("evidence_r2_key");
    expect(payload.moderation_log[0]).not.toHaveProperty("reason");
    expect(bodyText).not.toContain("abuse_report");
    expect(bodyText).not.toContain("u-reporter");
    expect(bodyText).not.toContain("private/abuse-evidence.json");
    expect(bodyText).not.toContain("internal-note-secret");
  });
});
