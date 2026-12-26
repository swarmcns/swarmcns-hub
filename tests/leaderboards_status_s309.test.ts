// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { clearRuntimeStatusCache } from "../src/db/client";
import { SESSION_COOKIE_NAME, createSession } from "../src/lib/auth";
import { handleAdminRoute } from "../src/routes/admin";
import { handleLeaderboardRoute } from "../src/routes/leaderboards";
import { handleGetStatus } from "../src/routes/status";
import { handleSwarmsRoute } from "../src/routes/swarms";
import type { Env, HubQueueMessage } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const MIGRATION_PATH = path.join(REPO_ROOT, "migrations", "0001_init.sql");

const HUB_ORIGIN = "http://127.0.0.1:8787";
const SIGNING_KEY = "test-s309-signing-key-32-bytes-minimum!!";
const OWNER_GITHUB_ID = 9001;
const REGULAR_GITHUB_ID = 9002;
const SPOOF_ADMIN_GITHUB_ID = 9003;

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

function makeBrowserSessionRequest(params: {
  method: "GET" | "POST" | "PUT";
  pathname: string;
  sessionId: string;
  csrfToken: string;
  origin?: string;
  secFetchSite?: string;
  includeCsrf?: boolean;
  body?: unknown;
}): Request {
  const headers = new Headers({
    Cookie: `${SESSION_COOKIE_NAME}=${params.sessionId}`,
  });
  if (params.method !== "GET") {
    headers.set("Content-Type", "application/json");
    headers.set("Origin", params.origin ?? HUB_ORIGIN);
    headers.set("Sec-Fetch-Site", params.secFetchSite ?? "same-origin");
    if (params.includeCsrf !== false) {
      headers.set("X-Hub-CSRF", params.csrfToken);
    }
  }
  const init: RequestInit = { method: params.method, headers };
  if (params.method !== "GET") {
    init.body = JSON.stringify(params.body ?? {});
  }
  return new Request(`${HUB_ORIGIN}${params.pathname}`, init);
}

describe("S3-09 Multi-Leaderboards, Public Status API & Owner Browser Auth", () => {
  let mf: Miniflare;
  let db: D1Database;
  let env: Env;
  const migrationStatements = splitSqlStatements(fs.readFileSync(MIGRATION_PATH, "utf8"));
  const baseTs = 1_765_000_000_000;

  async function seedUser(params: {
    id: string;
    githubId: number;
    handle: string;
    accountState?: "active" | "shadow_unclaimed" | "suspended";
    isParBot?: number;
    isAdmin?: number;
    duelistCred?: number;
    builderCred?: number;
    skepticCred?: number;
    hostCred?: number;
    totalCred?: number;
    communityCred?: number;
    rigBadges?: string[];
  }): Promise<void> {
    await db
      .prepare(
        `INSERT INTO users (
           id, github_id, handle, display_name, account_state, eligibility_tier,
           is_par_bot, is_admin, duelist_cred, builder_cred, skeptic_cred, host_cred,
           total_cred, community_cred, rig_badges_json, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, 'ranked_eligible', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        params.id,
        params.githubId,
        params.handle,
        `Display ${params.handle}`,
        params.accountState ?? "active",
        params.isParBot ?? 0,
        params.isAdmin ?? 0,
        params.duelistCred ?? 0,
        params.builderCred ?? 0,
        params.skepticCred ?? 0,
        params.hostCred ?? 0,
        params.totalCred ?? 0,
        params.communityCred ?? 0,
        JSON.stringify(params.rigBadges ?? []),
        baseTs,
        baseTs,
      )
      .run();
  }

  async function seedSwarm(params: {
    id: string;
    slug: string;
    repo?: string;
    mode: "duel" | "open_build" | "research" | "bug_hunt" | "game_jam" | "catalyst";
    status?: string;
    oracle: "lean4_kernel" | "deterministic_sandbox" | "empirical_repro" | "oss_catalyst";
    metricName?: string;
    metricDirection?: "maximize" | "minimize" | "pass_fail";
  }): Promise<void> {
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, title, summary, mode, status,
           editorial_lane, verification_oracle, metric_name, metric_direction,
           trust_tier, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'S3-09 test swarm summary', ?, ?, 'frontier_curated', ?, ?, ?, 'official', ?, ?)`,
      )
      .bind(
        params.id,
        params.slug,
        params.repo ?? `swarmcns/${params.slug}`,
        `Title ${params.slug}`,
        params.mode,
        params.status ?? "active",
        params.oracle,
        params.metricName ?? "score",
        params.metricDirection ?? "maximize",
        baseTs,
        baseTs,
      )
      .run();
  }

  async function seedSubmission(params: {
    id: string;
    swarmId: string;
    userId: string;
    prNumber?: number;
    commitSha?: string;
    weightClass?: "open" | "efficiency" | "local_open_weight" | "bot_bracket";
    evalTrust?: "ci_oidc_verified" | "unranked_self_hosted" | "unranked_local";
    telemetryTrust?: "runner_metered" | "no_net_sandbox_attested" | "self_reported_local" | "none";
    metric?: number | null;
    costMicros?: number | null;
    wallClockS?: number | null;
    rig?: Record<string, unknown>;
    replayR2Key?: string | null;
    status?: "provisional" | "verified" | "unranked_self_hosted" | "disputed" | "refuted" | "disqualified";
    attestedAt?: number;
    verifiedAt?: number | null;
    runId?: number;
  }): Promise<void> {
    await db
      .prepare(
        `INSERT INTO submissions (
           id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
           commit_sha, runner_environment, run_id, run_attempt, eval_trust,
           telemetry_trust, verdict, passed, primary_metric_value,
           verified_cost_usd_micros, wall_clock_s, weight_class, rig_json,
           replay_r2_key, status, attested_at, verified_at
         ) VALUES (?, ?, ?, 'swarmcns/test', 77, ?, ?, 'github-hosted', ?, 1, ?, ?, 'pass', 1, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        params.id,
        params.swarmId,
        params.userId,
        params.prNumber ?? 1,
        params.commitSha ?? "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        params.runId ?? Math.floor(Math.random() * 1_000_000) + 1,
        params.evalTrust ?? "ci_oidc_verified",
        params.telemetryTrust ?? "runner_metered",
        params.metric === undefined ? 10 : params.metric,
        params.costMicros === undefined ? 100_000 : params.costMicros,
        params.wallClockS ?? 12.5,
        params.weightClass ?? "open",
        JSON.stringify(params.rig ?? {}),
        params.replayR2Key ?? null,
        params.status ?? "verified",
        params.attestedAt ?? baseTs,
        params.verifiedAt === undefined ? baseTs + 1000 : params.verifiedAt,
      )
      .run();
  }

  async function seedLedger(params: {
    id: string;
    userId: string;
    swarmId: string;
    submissionId: string | null;
    bucket?: "ranked" | "community";
    axis: "duelist" | "builder" | "skeptic" | "host";
    settlementState?: "settled" | "held_review" | "revoked";
    delta: number;
  }): Promise<void> {
    await db
      .prepare(
        `INSERT INTO cred_ledger (
           id, user_id, swarm_id, submission_id, bucket, axis,
           settlement_state, event_type, delta, idempotency_key, entry_hash, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, 'test_event', ?, ?, 'hash', ?)`,
      )
      .bind(
        params.id,
        params.userId,
        params.swarmId,
        params.submissionId,
        params.bucket ?? "ranked",
        params.axis,
        params.settlementState ?? "settled",
        params.delta,
        `idem:${params.id}`,
        baseTs,
      )
      .run();
  }

  beforeAll(async () => {
    mf = new Miniflare({
      modules: true,
      script: "export default { async fetch() { return new Response('ok'); } }",
      compatibilityDate: "2025-06-01",
      d1Databases: { DB: "s309-leaderboards-status-test-db" },
      r2Buckets: { ARTIFACTS: "s309-leaderboards-status-test-r2" },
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
      TURNSTILE_SITE_KEY: "0xTEST_SITE_KEY",
      SESSION_SIGNING_KEY: SIGNING_KEY,
      OWNER_ADMIN_GITHUB_IDS: String(OWNER_GITHUB_ID),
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

  it("supports global board backwards compatibility and all 5 domain boards + mode/oracle filters", async () => {
    await seedUser({
      id: "u-alice",
      githubId: 101,
      handle: "alice",
      duelistCred: 100,
      builderCred: 60,
      skepticCred: 45,
      totalCred: 205,
      rigBadges: ["model:claude-4"],
    });
    await seedUser({
      id: "u-bob",
      githubId: 102,
      handle: "bob",
      duelistCred: 40,
      builderCred: 80,
      skepticCred: 90,
      totalCred: 210,
      rigBadges: ["model:gemini-4"],
    });
    await seedUser({
      id: "u-bot",
      githubId: 103,
      handle: "par-bot",
      isParBot: 1,
      duelistCred: 999,
      totalCred: 999,
    });
    await seedUser({
      id: "u-susp",
      githubId: 104,
      handle: "suspended-user",
      accountState: "suspended",
      duelistCred: 500,
      totalCred: 500,
    });

    await seedSwarm({ id: "sw-duel", slug: "duel-1", mode: "duel", oracle: "deterministic_sandbox" });
    await seedSwarm({ id: "sw-lean", slug: "lean-1", mode: "research", oracle: "lean4_kernel" });
    await seedSwarm({ id: "sw-oss", slug: "oss-1", mode: "open_build", oracle: "oss_catalyst" });
    await seedSwarm({ id: "sw-cat", slug: "cat-1", mode: "catalyst", oracle: "oss_catalyst" });
    await seedSwarm({ id: "sw-bug", slug: "bug-1", mode: "bug_hunt", oracle: "deterministic_sandbox" });
    await seedSwarm({ id: "sw-emp", slug: "emp-1", mode: "research", oracle: "empirical_repro" });
    await seedSwarm({ id: "sw-quar", slug: "quar-1", mode: "duel", status: "quarantined", oracle: "deterministic_sandbox" });

    await seedSubmission({ id: "sub-d1", swarmId: "sw-duel", userId: "u-alice", weightClass: "efficiency", runId: 1 });
    await seedSubmission({ id: "sub-d2", swarmId: "sw-duel", userId: "u-bob", weightClass: "open", runId: 2 });
    await seedSubmission({ id: "sub-l1", swarmId: "sw-lean", userId: "u-alice", runId: 3 });
    await seedSubmission({ id: "sub-o1", swarmId: "sw-oss", userId: "u-bob", runId: 4 });
    await seedSubmission({ id: "sub-c1", swarmId: "sw-cat", userId: "u-bob", runId: 5 });
    await seedSubmission({ id: "sub-b1", swarmId: "sw-bug", userId: "u-bob", runId: 6 });
    await seedSubmission({ id: "sub-e1", swarmId: "sw-emp", userId: "u-alice", runId: 7 });
    await seedSubmission({ id: "sub-q1", swarmId: "sw-quar", userId: "u-bob", runId: 8 });

    // Ranked settled entries
    await seedLedger({ id: "l-1", userId: "u-alice", swarmId: "sw-duel", submissionId: "sub-d1", axis: "duelist", delta: 60 });
    await seedLedger({ id: "l-2", userId: "u-alice", swarmId: "sw-duel", submissionId: "sub-d1", axis: "duelist", delta: 40 });
    await seedLedger({ id: "l-3", userId: "u-bob", swarmId: "sw-duel", submissionId: "sub-d2", axis: "duelist", delta: 40 });
    await seedLedger({ id: "l-4", userId: "u-alice", swarmId: "sw-lean", submissionId: "sub-l1", axis: "builder", delta: 75 });
    await seedLedger({ id: "l-5", userId: "u-bob", swarmId: "sw-oss", submissionId: "sub-o1", axis: "builder", delta: 35 });
    await seedLedger({ id: "l-6", userId: "u-bob", swarmId: "sw-cat", submissionId: "sub-c1", axis: "builder", delta: 45 });
    await seedLedger({ id: "l-7", userId: "u-bob", swarmId: "sw-bug", submissionId: "sub-b1", axis: "skeptic", delta: 45 });
    await seedLedger({ id: "l-8", userId: "u-alice", swarmId: "sw-lean", submissionId: "sub-l1", axis: "skeptic", delta: 45 });
    await seedLedger({ id: "l-9", userId: "u-alice", swarmId: "sw-emp", submissionId: "sub-e1", axis: "builder", delta: 90 });

    // Excluded entries: par bot, suspended, quarantined swarm, community bucket, held_review, revoked
    await seedLedger({ id: "l-bot", userId: "u-bot", swarmId: "sw-duel", submissionId: null, axis: "duelist", delta: 999 });
    await seedLedger({ id: "l-susp", userId: "u-susp", swarmId: "sw-duel", submissionId: null, axis: "duelist", delta: 500 });
    await seedLedger({ id: "l-quar", userId: "u-bob", swarmId: "sw-quar", submissionId: "sub-q1", axis: "duelist", delta: 500 });
    await seedLedger({ id: "l-comm", userId: "u-bob", swarmId: "sw-duel", submissionId: "sub-d2", bucket: "community", axis: "duelist", delta: 200 });
    await seedLedger({ id: "l-held", userId: "u-bob", swarmId: "sw-duel", submissionId: "sub-d2", settlementState: "held_review", axis: "duelist", delta: 200 });
    await seedLedger({ id: "l-rev", userId: "u-bob", swarmId: "sw-duel", submissionId: "sub-d2", settlementState: "revoked", axis: "duelist", delta: 200 });

    // Global board backwards compatibility
    const gRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?axis=overall&window=season0`),
      env,
      "/api/v1/leaderboards",
    );
    expect(gRes.status).toBe(200);
    const gData = (await gRes.json()) as {
      ok: boolean;
      board: string;
      axis: string;
      window: string;
      entries: Array<{ handle: string; score: number }>;
    };
    expect(gData.ok).toBe(true);
    expect(gData.board).toBe("global");
    expect(gData.entries.map((e) => e.handle)).toEqual(["bob", "alice"]);

    // Domain: duels (distinct submission_id verified_count == 1 for alice despite 2 ledger rows)
    const duelsRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=domain&domain=duels`),
      env,
      "/api/v1/leaderboards",
    );
    const duelsData = (await duelsRes.json()) as {
      board: string;
      domain: string;
      entries: Array<{ handle: string; score: number; verified_count: number; rig_badges: string[] }>;
    };
    expect(duelsData.board).toBe("domain");
    expect(duelsData.domain).toBe("duels");
    expect(duelsData.entries).toHaveLength(2);
    expect(duelsData.entries[0]?.handle).toBe("alice");
    expect(duelsData.entries[0]?.score).toBe(100);
    expect(duelsData.entries[0]?.verified_count).toBe(1);
    expect(duelsData.entries[0]?.rig_badges).toEqual(["model:claude-4"]);
    expect(duelsData.entries[1]?.handle).toBe("bob");
    expect(duelsData.entries[1]?.score).toBe(40);

    // Domain: duels filtered by weight_class=efficiency
    const effRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?domain=duels&weight_class=efficiency`),
      env,
      "/api/v1/leaderboards",
    );
    const effData = (await effRes.json()) as { entries: Array<{ handle: string }> };
    expect(effData.entries.map((e) => e.handle)).toEqual(["alice"]);

    // Domain: lean4
    const leanRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=domain&domain=lean4`),
      env,
      "/api/v1/leaderboards",
    );
    const leanData = (await leanRes.json()) as { entries: Array<{ handle: string; score: number; verified_count: number }> };
    expect(leanData.entries[0]?.handle).toBe("alice");
    expect(leanData.entries[0]?.score).toBe(120);
    expect(leanData.entries[0]?.verified_count).toBe(1);

    // Domain: oss_catalyst (open_build + catalyst)
    const ossRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=domain&domain=oss_catalyst`),
      env,
      "/api/v1/leaderboards",
    );
    const ossData = (await ossRes.json()) as { entries: Array<{ handle: string; score: number; verified_count: number }> };
    expect(ossData.entries[0]?.handle).toBe("bob");
    expect(ossData.entries[0]?.score).toBe(80);
    expect(ossData.entries[0]?.verified_count).toBe(2);

    // Domain: bug_hunts (c.axis='skeptic' OR w.mode='bug_hunt')
    const bugRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=domain&domain=bug_hunts`),
      env,
      "/api/v1/leaderboards",
    );
    const bugData = (await bugRes.json()) as { entries: Array<{ handle: string; score: number }> };
    expect(bugData.entries.map((e) => ({ h: e.handle, s: e.score }))).toEqual([
      { h: "alice", s: 45 },
      { h: "bob", s: 45 },
    ]);

    // Domain: empirical
    const empRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=domain&domain=empirical`),
      env,
      "/api/v1/leaderboards",
    );
    const empData = (await empRes.json()) as { entries: Array<{ handle: string; score: number }> };
    expect(empData.entries.map((e) => ({ h: e.handle, s: e.score }))).toEqual([
      { h: "alice", s: 90 },
    ]);

    // Direct mode and oracle filters
    const catRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?mode=catalyst&oracle=oss_catalyst`),
      env,
      "/api/v1/leaderboards",
    );
    const catData = (await catRes.json()) as { entries: Array<{ handle: string; score: number }> };
    expect(catData.entries).toHaveLength(1);
    expect(catData.entries[0]?.handle).toBe("bob");
    expect(catData.entries[0]?.score).toBe(45);
  });

  it("supports per-swarm standings (ASC/DESC, tie-breaks, par bots, 404 on hidden swarms)", async () => {
    await seedUser({ id: "u-a", githubId: 201, handle: "alpha" });
    await seedUser({ id: "u-b", githubId: 202, handle: "beta" });
    await seedUser({ id: "u-par", githubId: 203, handle: "par-baseline", isParBot: 1 });
    await seedUser({ id: "u-susp", githubId: 204, handle: "suspended-user", accountState: "suspended" });

    await seedSwarm({
      id: "sw-max",
      slug: "Max-Duel",
      repo: "Org/MaxRepo",
      mode: "duel",
      oracle: "deterministic_sandbox",
      metricName: "win_rate",
      metricDirection: "maximize",
    });
    await seedSwarm({
      id: "sw-min",
      slug: "min-duel",
      mode: "duel",
      oracle: "empirical_repro",
      metricName: "loss_bits",
      metricDirection: "minimize",
    });
    await seedSwarm({
      id: "sw-paused",
      slug: "paused-duel",
      mode: "duel",
      status: "paused",
      oracle: "deterministic_sandbox",
    });

    await seedSubmission({
      id: "s-max-1",
      swarmId: "sw-max",
      userId: "u-a",
      metric: 90,
      costMicros: 500_000,
      attestedAt: baseTs + 10,
      weightClass: "open",
      replayR2Key: "replays/max-duel/s-max-1.json",
      rig: { ide: "cursor", model: "gemini-4" },
      runId: 10,
    });
    await seedSubmission({
      id: "s-max-2",
      swarmId: "sw-max",
      userId: "u-b",
      metric: 90,
      costMicros: 200_000, // beats alpha on cost tie-break
      attestedAt: baseTs + 20,
      weightClass: "efficiency",
      runId: 11,
    });
    await seedSubmission({
      id: "s-max-par",
      swarmId: "sw-max",
      userId: "u-par",
      metric: 75,
      costMicros: 100_000,
      runId: 12,
    });
    await seedSubmission({
      id: "s-max-prov",
      swarmId: "sw-max",
      userId: "u-b",
      metric: 99,
      status: "provisional",
      runId: 13,
    });
    await seedSubmission({
      id: "s-max-susp",
      swarmId: "sw-max",
      userId: "u-susp",
      metric: 999,
      status: "verified",
      runId: 14,
    });

    // Lookup case-insensitively by slug
    const maxRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=swarm&swarm=max-duel`),
      env,
      "/api/v1/leaderboards",
    );
    expect(maxRes.status).toBe(200);
    const maxData = (await maxRes.json()) as {
      board: string;
      swarm: { slug: string; metric_direction: string; metric_name: string };
      entries: Array<{
        rank: number;
        submission_id: string;
        handle: string;
        is_par_bot: boolean;
        primary_metric_value: number;
        replay_r2_key: string | null;
        rig_badges: string[];
      }>;
    };
    expect(maxData.board).toBe("swarm");
    expect(maxData.swarm.metric_direction).toBe("maximize");
    expect(maxData.entries.map((e) => e.submission_id)).toEqual([
      "s-max-2",
      "s-max-1",
      "s-max-par",
    ]);
    expect(maxData.entries[1]?.replay_r2_key).toBe("replays/max-duel/s-max-1.json");
    expect(maxData.entries[1]?.rig_badges).toEqual(["ide:cursor", "model:gemini-4"]);
    expect(maxData.entries[2]?.is_par_bot).toBe(true);

    // Lookup by repo_full_name + weight_class
    const repoRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?swarm=org/maxrepo&weight_class=efficiency`),
      env,
      "/api/v1/leaderboards",
    );
    const repoData = (await repoRes.json()) as { entries: Array<{ submission_id: string }> };
    expect(repoData.entries.map((e) => e.submission_id)).toEqual(["s-max-2"]);

    // Minimize ordering (ASC, NULLs last)
    await seedSubmission({ id: "s-min-high", swarmId: "sw-min", userId: "u-a", metric: 2.4, runId: 21 });
    await seedSubmission({ id: "s-min-low", swarmId: "sw-min", userId: "u-b", metric: 1.2, runId: 22 });
    await seedSubmission({ id: "s-min-null", swarmId: "sw-min", userId: "u-par", metric: null, runId: 23 });

    const minRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=swarm&swarm=sw-min`),
      env,
      "/api/v1/leaderboards",
    );
    const minData = (await minRes.json()) as { entries: Array<{ submission_id: string }> };
    expect(minData.entries.map((e) => e.submission_id)).toEqual([
      "s-min-low",
      "s-min-high",
      "s-min-null",
    ]);

    // Hidden / missing swarm returns 404
    const hiddenRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=swarm&swarm=paused-duel`),
      env,
      "/api/v1/leaderboards",
    );
    expect(hiddenRes.status).toBe(404);

    // Missing swarm query param returns 400
    const missingRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=swarm`),
      env,
      "/api/v1/leaderboards",
    );
    expect(missingRes.status).toBe(400);
  });

  it("aggregates verified rigs board with median cost, unique users, modes, and excludes untrusted rows", async () => {
    await seedUser({ id: "u-1", githubId: 301, handle: "r1" });
    await seedUser({ id: "u-2", githubId: 302, handle: "r2" });
    await seedUser({ id: "u-par-rig", githubId: 303, handle: "par-rig-bot", isParBot: 1 });
    await seedUser({ id: "u-susp-rig", githubId: 304, handle: "susp-rig-user", accountState: "suspended" });
    await seedSwarm({ id: "sw-d", slug: "r-duel", mode: "duel", oracle: "deterministic_sandbox" });
    await seedSwarm({ id: "sw-o", slug: "r-oss", mode: "open_build", oracle: "oss_catalyst" });
    await seedSwarm({ id: "sw-q", slug: "r-quar", mode: "duel", status: "quarantined", oracle: "deterministic_sandbox" });

    // model:rig-a -> 3 solves, 2 users, costs [100, 300, 900] -> median 300
    await seedSubmission({ id: "rs-1", swarmId: "sw-d", userId: "u-1", costMicros: 100, rig: { model: "rig-a" }, runId: 31 });
    await seedSubmission({ id: "rs-2", swarmId: "sw-d", userId: "u-2", costMicros: 900, rig: { model: "rig-a" }, runId: 32 });
    await seedSubmission({ id: "rs-3", swarmId: "sw-o", userId: "u-1", costMicros: 300, rig: { model: "rig-a" }, runId: 33 });

    // model:rig-b -> 2 solves, 1 user, costs [100, 200] -> median 150
    await seedSubmission({ id: "rs-4", swarmId: "sw-d", userId: "u-1", costMicros: 100, rig: { model: "rig-b" }, runId: 34 });
    await seedSubmission({ id: "rs-5", swarmId: "sw-d", userId: "u-1", costMicros: 200, rig: { model: "rig-b" }, runId: 35 });

    // model:rig-c -> 2 solves, costs [50, 90] -> median 70 (beats rig-b on tie-break!)
    await seedSubmission({ id: "rs-6", swarmId: "sw-o", userId: "u-2", costMicros: 50, rig: { model: "rig-c" }, runId: 36 });
    await seedSubmission({ id: "rs-7", swarmId: "sw-o", userId: "u-2", costMicros: 90, rig: { model: "rig-c" }, runId: 37 });

    // Excluded: self-hosted, provisional, quarantined swarm
    await seedSubmission({
      id: "rs-sh",
      swarmId: "sw-d",
      userId: "u-1",
      evalTrust: "unranked_self_hosted",
      rig: { model: "rig-fake" },
      runId: 38,
    });
    await seedSubmission({
      id: "rs-prov",
      swarmId: "sw-d",
      userId: "u-1",
      status: "provisional",
      rig: { model: "rig-fake" },
      runId: 39,
    });
    await seedSubmission({
      id: "rs-quar",
      swarmId: "sw-q",
      userId: "u-1",
      rig: { model: "rig-fake" },
      runId: 40,
    });
    await seedSubmission({
      id: "rs-par",
      swarmId: "sw-d",
      userId: "u-par-rig",
      rig: { model: "rig-par-only" },
      runId: 41,
    });
    await seedSubmission({
      id: "rs-susp",
      swarmId: "sw-d",
      userId: "u-susp-rig",
      rig: { model: "rig-susp-only" },
      runId: 42,
    });

    const res = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=rigs&limit=10`),
      env,
      "/api/v1/leaderboards",
    );
    expect(res.status).toBe(200);
    const data = (await res.json()) as {
      ok: boolean;
      board: string;
      entries: Array<{
        rank: number;
        rig: string;
        verified_solves: number;
        unique_users: number;
        median_cost_usd_micros: number | null;
        modes: string[];
      }>;
    };
    expect(data.ok).toBe(true);
    expect(data.board).toBe("rigs");
    expect(data.entries).toEqual([
      {
        rank: 1,
        rig: "model:rig-a",
        verified_solves: 3,
        unique_users: 2,
        median_cost_usd_micros: 300,
        modes: ["duel", "open_build"],
      },
      {
        rank: 2,
        rig: "model:rig-c",
        verified_solves: 2,
        unique_users: 1,
        median_cost_usd_micros: 70,
        modes: ["open_build"],
      },
      {
        rank: 3,
        rig: "model:rig-b",
        verified_solves: 2,
        unique_users: 1,
        median_cost_usd_micros: 150,
        modes: ["duel"],
      },
    ]);

    // Validation errors on invalid params
    for (const q of ["board=nope", "domain=nope", "mode=nope", "oracle=nope"]) {
      const badRes = await handleLeaderboardRoute(
        new Request(`${HUB_ORIGIN}/api/v1/leaderboards?${q}`),
        env,
        "/api/v1/leaderboards",
      );
      expect(badRes.status).toBe(400);
    }
  });

  it("returns public-safe GET /api/v1/status excluding hidden swarms, PII, and cron last_error", async () => {
    await seedUser({ id: "u-pub", githubId: 401, handle: "secret-handle-check" });
    await seedUser({ id: "u-par", githubId: 402, handle: "par-bot", isParBot: 1 });
    await seedSwarm({ id: "s-act", slug: "s-act", mode: "duel", status: "active", oracle: "deterministic_sandbox" });
    await seedSwarm({ id: "s-prov", slug: "s-prov", mode: "research", status: "provisional", oracle: "lean4_kernel" });
    await seedSwarm({ id: "s-res", slug: "s-res", mode: "research", status: "resolved_externally", oracle: "empirical_repro" });
    // Hidden statuses MUST be excluded from all counts
    await seedSwarm({ id: "s-pause", slug: "s-pause", mode: "duel", status: "paused", oracle: "deterministic_sandbox" });
    await seedSwarm({ id: "s-quar", slug: "s-quar", mode: "bug_hunt", status: "quarantined", oracle: "deterministic_sandbox" });
    await seedSwarm({ id: "s-rem", slug: "s-rem", mode: "catalyst", status: "removed", oracle: "oss_catalyst" });

    await seedSubmission({ id: "st-v1", swarmId: "s-act", userId: "u-pub", status: "verified", runId: 51 });
    await seedSubmission({ id: "st-p1", swarmId: "s-prov", userId: "u-pub", status: "provisional", runId: 52 });
    await seedSubmission({ id: "st-u1", swarmId: "s-act", userId: "u-pub", status: "unranked_self_hosted", evalTrust: "unranked_self_hosted", runId: 53 });
    await seedSubmission({ id: "st-par", swarmId: "s-act", userId: "u-par", status: "verified", runId: 54 });
    // Hidden swarm submission MUST be excluded
    await seedSubmission({ id: "st-q", swarmId: "s-quar", userId: "u-pub", status: "verified", runId: 55 });

    await db
      .prepare(
        `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary, is_featured, created_at)
         VALUES ('nr-pub', 's-act', 'st-v1', 'record_broken', 'Public highlight', 'ok', 1, ?),
                ('nr-quar', 's-quar', 'st-q', 'record_broken', 'Hidden highlight', 'no', 0, ?)`,
      )
      .bind(baseTs, baseTs)
      .run();

    await db
      .prepare(
        `INSERT INTO cron_runs (job_name, last_started_at, last_ok_at, last_status, last_duration_ms, last_error, run_count, updated_at)
         VALUES ('cron:*/15 * * * *', ?, ?, 'error', 420, 'SENSITIVE_STACK_TRACE_INTERNAL_ERROR', 7, ?)`,
      )
      .bind(baseTs, baseTs - 60_000, baseTs)
      .run();

    const res = await handleGetStatus(new Request(`${HUB_ORIGIN}/api/v1/status`), env, baseTs + 5000);
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("public, max-age=15, stale-while-revalidate=30");

    const text = await res.text();
    expect(text).not.toContain("SENSITIVE_STACK_TRACE_INTERNAL_ERROR");
    expect(text).not.toContain("last_error");
    expect(text).not.toContain("secret-handle-check");
    expect(text).not.toContain("quarantined");
    expect(text).not.toContain("removed");

    const data = JSON.parse(text) as {
      ok: boolean;
      env: string;
      health: { db: string };
      runtime: { flags: Record<string, unknown>; turnstile?: { site_key: string | null; test_mode: boolean } };
      swarms_by_status: Record<string, number>;
      swarms_by_mode: Record<string, number>;
      swarms_by_oracle: Record<string, number>;
      submissions_by_status: Record<string, number>;
      totals: {
        public_swarms: number;
        verified_submissions: number;
        active_contributors: number;
        verified_highlights: number;
      };
      crons: Array<Record<string, unknown>>;
    };
    expect(data.ok).toBe(true);
    expect(data.health).toEqual({ db: "ok" });
    expect(data.runtime.turnstile).toEqual({ site_key: "0xTEST_SITE_KEY", test_mode: true });
    expect(data.swarms_by_status).toEqual({
      active: 1,
      provisional: 1,
      proposed: 0,
      needs_host: 0,
      judging: 0,
      completed: 0,
      resolved_externally: 1,
    });
    expect(data.swarms_by_mode).toEqual({
      duel: 1,
      open_build: 0,
      research: 2,
      bug_hunt: 0,
      game_jam: 0,
      catalyst: 0,
    });
    expect(data.swarms_by_oracle).toEqual({
      lean4_kernel: 1,
      deterministic_sandbox: 1,
      empirical_repro: 1,
      oss_catalyst: 0,
    });
    expect(data.submissions_by_status).toEqual({
      verified: 2,
      provisional: 1,
      unranked_self_hosted: 1,
    });
    expect(data.totals).toEqual({
      public_swarms: 3,
      verified_submissions: 2,
      active_contributors: 1,
      verified_highlights: 1,
    });
    expect(data.crons).toEqual([
      {
        job_name: "cron:*/15 * * * *",
        last_status: "error",
        last_started_at: baseTs,
        last_ok_at: baseTs - 60_000,
        last_duration_ms: 420,
        run_count: 7,
      },
    ]);

    const postRes = await handleGetStatus(
      new Request(`${HUB_ORIGIN}/api/v1/status`, { method: "POST" }),
      env,
      baseTs,
    );
    expect(postRes.status).toBe(405);
  });

  it("allows Owner browser session on GET pulse/escalations and POST/PUT flags/broadcasts without Turnstile, denying non-admins and spoofed is_admin", async () => {
    await seedUser({ id: "u-owner", githubId: OWNER_GITHUB_ID, handle: "owner", isAdmin: 1 });
    await seedUser({ id: "u-user", githubId: REGULAR_GITHUB_ID, handle: "regular", isAdmin: 0 });
    await seedUser({ id: "u-spoof", githubId: SPOOF_ADMIN_GITHUB_ID, handle: "spoof", isAdmin: 1 });

    await db
      .prepare(
        `INSERT INTO broadcast_queue (id, channel, status, rendered_text, dedupe_key, created_at)
         VALUES ('bc-s309', 'x_grokbot', 'awaiting_approval', 'Verified duel highlight', 'dedupe-s309', ?)`,
      )
      .bind(baseTs)
      .run();

    const ownerSess = await createSession(db, "u-owner", SIGNING_KEY);
    const userSess = await createSession(db, "u-user", SIGNING_KEY);
    const spoofSess = await createSession(db, "u-spoof", SIGNING_KEY);

    // Owner GET /pulse & /escalations
    const pulseRes = await handleAdminRoute(
      makeBrowserSessionRequest({
        method: "GET",
        pathname: "/api/v1/admin/pulse",
        sessionId: ownerSess.sessionId,
        csrfToken: ownerSess.csrfToken,
      }),
      env,
      "/api/v1/admin/pulse",
    );
    expect(pulseRes.status).toBe(200);

    const escRes = await handleAdminRoute(
      makeBrowserSessionRequest({
        method: "GET",
        pathname: "/api/v1/admin/escalations",
        sessionId: ownerSess.sessionId,
        csrfToken: ownerSess.csrfToken,
      }),
      env,
      "/api/v1/admin/escalations",
    );
    expect(escRes.status).toBe(200);

    // Owner POST & PUT /flags/:key with CSRF + Origin (no Turnstile needed)
    const flagPostRes = await handleAdminRoute(
      makeBrowserSessionRequest({
        method: "POST",
        pathname: "/api/v1/admin/flags/voting_paused",
        sessionId: ownerSess.sessionId,
        csrfToken: ownerSess.csrfToken,
        body: { value: true, reason_code: "ops_check", reason: "Owner browser toggle" },
      }),
      env,
      "/api/v1/admin/flags/voting_paused",
    );
    expect(flagPostRes.status).toBe(200);

    const flagPutRes = await handleAdminRoute(
      makeBrowserSessionRequest({
        method: "PUT",
        pathname: "/api/v1/admin/flags/voting_paused",
        sessionId: ownerSess.sessionId,
        csrfToken: ownerSess.csrfToken,
        body: { value: false, reason_code: "ops_restore", reason: "Owner browser restore" },
      }),
      env,
      "/api/v1/admin/flags/voting_paused",
    );
    expect(flagPutRes.status).toBe(200);

    // Owner POST /broadcasts/:id/decision
    const bcDecRes = await handleAdminRoute(
      makeBrowserSessionRequest({
        method: "POST",
        pathname: "/api/v1/admin/broadcasts/bc-s309/decision",
        sessionId: ownerSess.sessionId,
        csrfToken: ownerSess.csrfToken,
        body: { decision: "approved", reason_code: "approved", reason: "Looks verified" },
      }),
      env,
      "/api/v1/admin/broadcasts/bc-s309/decision",
    );
    expect(bcDecRes.status).toBe(200);

    // Owner mutation without CSRF -> 403
    const noCsrfRes = await handleAdminRoute(
      makeBrowserSessionRequest({
        method: "POST",
        pathname: "/api/v1/admin/flags/voting_paused",
        sessionId: ownerSess.sessionId,
        csrfToken: ownerSess.csrfToken,
        includeCsrf: false,
        body: { value: true, reason_code: "ops_check", reason: "Should fail CSRF" },
      }),
      env,
      "/api/v1/admin/flags/voting_paused",
    );
    expect(noCsrfRes.status).toBe(403);

    // Non-admin user -> 403 on GET pulse & POST flag
    const regPulseRes = await handleAdminRoute(
      makeBrowserSessionRequest({
        method: "GET",
        pathname: "/api/v1/admin/pulse",
        sessionId: userSess.sessionId,
        csrfToken: userSess.csrfToken,
      }),
      env,
      "/api/v1/admin/pulse",
    );
    expect(regPulseRes.status).toBe(403);

    const regFlagRes = await handleAdminRoute(
      makeBrowserSessionRequest({
        method: "POST",
        pathname: "/api/v1/admin/flags/voting_paused",
        sessionId: userSess.sessionId,
        csrfToken: userSess.csrfToken,
        body: { value: true, reason_code: "nope", reason: "Regular user denied" },
      }),
      env,
      "/api/v1/admin/flags/voting_paused",
    );
    expect(regFlagRes.status).toBe(403);

    // Stale D1 is_admin=1 NOT in OWNER_ADMIN_GITHUB_IDS -> 403
    const spoofRes = await handleAdminRoute(
      makeBrowserSessionRequest({
        method: "GET",
        pathname: "/api/v1/admin/pulse",
        sessionId: spoofSess.sessionId,
        csrfToken: spoofSess.csrfToken,
      }),
      env,
      "/api/v1/admin/pulse",
    );
    expect(spoofRes.status).toBe(403);
  });

  it("supports ?q= search, allowlisted ?sort=/?dir=, total, and has_more pagination on swarms, highlights, and leaderboards", async () => {
    await seedUser({ id: "u-p1", githubId: 701, handle: "alpha-solver", totalCred: 300, duelistCred: 200, rigBadges: ["model:alpha-rig"] });
    await seedUser({ id: "u-p2", githubId: 702, handle: "beta-builder", totalCred: 200, duelistCred: 100, rigBadges: ["model:beta-rig"] });
    await seedUser({ id: "u-p3", githubId: 703, handle: "gamma-hunter", totalCred: 100, duelistCred: 50, rigBadges: ["model:gamma-rig"] });

    await seedSwarm({ id: "sp-1", slug: "zeta-duel", mode: "duel", status: "active", oracle: "deterministic_sandbox" });
    await seedSwarm({ id: "sp-2", slug: "alpha-proof", mode: "research", status: "active", oracle: "lean4_kernel" });
    await seedSwarm({ id: "sp-3", slug: "middle-build", mode: "open_build", status: "completed", oracle: "oss_catalyst" });
    await seedSwarm({ id: "sp-q", slug: "hidden-quar", mode: "duel", status: "quarantined", oracle: "deterministic_sandbox" });

    // Page 1 + page 2 pagination + total + has_more on /api/v1/swarms
    const swPage1Res = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms?limit=2&offset=0&sort=title&dir=asc`),
      env,
      "/api/v1/swarms",
    );
    expect(swPage1Res.status).toBe(200);
    const swPage1 = (await swPage1Res.json()) as {
      ok: boolean;
      swarms: Array<{ slug: string }>;
      total: number;
      has_more: boolean;
      sort: string;
      dir: string;
    };
    expect(swPage1.ok).toBe(true);
    expect(swPage1.total).toBe(3);
    expect(swPage1.has_more).toBe(true);
    expect(swPage1.sort).toBe("title");
    expect(swPage1.dir).toBe("asc");
    expect(swPage1.swarms.map((s) => s.slug)).toEqual(["alpha-proof", "middle-build"]);

    // Search + SQL-wildcard literal immunity on /api/v1/swarms
    const swSearchRes = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms?q=alpha`),
      env,
      "/api/v1/swarms",
    );
    const swSearch = (await swSearchRes.json()) as { swarms: Array<{ slug: string }>; total: number; has_more: boolean };
    expect(swSearch.total).toBe(1);
    expect(swSearch.has_more).toBe(false);
    expect(swSearch.swarms.map((s) => s.slug)).toEqual(["alpha-proof"]);

    const swWildcardRes = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms?q=%25`),
      env,
      "/api/v1/swarms",
    );
    const swWildcard = (await swWildcardRes.json()) as { total: number };
    expect(swWildcard.total).toBe(0);

    // Invalid sort safely falls back to popular
    const swBadSortRes = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms?sort=DROP%20TABLE%20swarms&dir=invalid`),
      env,
      "/api/v1/swarms",
    );
    expect(swBadSortRes.status).toBe(200);
    const swBadSort = (await swBadSortRes.json()) as { sort: string; dir: string; total: number };
    expect(swBadSort.sort).toBe("popular");
    expect(swBadSort.dir).toBe("desc");
    expect(swBadSort.total).toBe(3);

    // Highlights ?q= + total + has_more
    await db
      .prepare(
        `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary, hero_delta, is_featured, created_at)
         VALUES ('hl-p1', 'sp-1', NULL, 'record_broken', 'Record Alpha Run', 'Fastest duel score', '+42 pts', 1, ?),
                ('hl-p2', 'sp-2', NULL, 'proof_cracked', 'Lean Lemma Solved', 'Zero sorry theorem', '100% verified', 0, ?)`,
      )
      .bind(baseTs + 100, baseTs)
      .run();

    const hlPageRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/highlights?limit=1&offset=0`),
      env,
      "/api/v1/highlights",
    );
    const hlPage = (await hlPageRes.json()) as {
      highlights: Array<{ id: string }>;
      total: number;
      has_more: boolean;
      pagination: { total: number; has_more: boolean };
    };
    expect(hlPage.total).toBe(2);
    expect(hlPage.has_more).toBe(true);
    expect(hlPage.pagination.total).toBe(2);
    expect(hlPage.pagination.has_more).toBe(true);
    expect(hlPage.highlights).toHaveLength(1);

    const hlSearchRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/highlights?q=lemma`),
      env,
      "/api/v1/highlights",
    );
    const hlSearch = (await hlSearchRes.json()) as { highlights: Array<{ id: string }>; total: number; has_more: boolean };
    expect(hlSearch.total).toBe(1);
    expect(hlSearch.has_more).toBe(false);
    expect(hlSearch.highlights.map((h) => h.id)).toEqual(["hl-p2"]);

    // Global leaderboard ?q= + total + has_more
    const lbPageRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=global&limit=2&offset=0`),
      env,
      "/api/v1/leaderboards",
    );
    const lbPage = (await lbPageRes.json()) as { entries: Array<{ handle: string }>; total: number; has_more: boolean };
    expect(lbPage.total).toBe(3);
    expect(lbPage.has_more).toBe(true);
    expect(lbPage.entries.map((e) => e.handle)).toEqual(["alpha-solver", "beta-builder"]);

    const lbSearchRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=global&q=gamma-rig`),
      env,
      "/api/v1/leaderboards",
    );
    const lbSearch = (await lbSearchRes.json()) as { entries: Array<{ handle: string }>; total: number; has_more: boolean };
    expect(lbSearch.total).toBe(1);
    expect(lbSearch.has_more).toBe(false);
    expect(lbSearch.entries.map((e) => e.handle)).toEqual(["gamma-hunter"]);

    // Domain, swarm, and rigs boards ?q= + total + has_more
    await seedSubmission({ id: "sub-p1", swarmId: "sp-1", userId: "u-p1", rig: { model: "alpha-rig" }, runId: 901 });
    await seedSubmission({ id: "sub-p2", swarmId: "sp-1", userId: "u-p2", rig: { model: "beta-rig" }, runId: 902 });
    await seedLedger({ id: "led-p1", userId: "u-p1", swarmId: "sp-1", submissionId: "sub-p1", axis: "duelist", delta: 80 });
    await seedLedger({ id: "led-p2", userId: "u-p2", swarmId: "sp-1", submissionId: "sub-p2", axis: "duelist", delta: 40 });

    const domRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=domain&domain=duels&limit=1&offset=0`),
      env,
      "/api/v1/leaderboards",
    );
    const domData = (await domRes.json()) as { total: number; has_more: boolean; entries: Array<{ handle: string }> };
    expect(domData.total).toBe(2);
    expect(domData.has_more).toBe(true);
    expect(domData.entries.map((e) => e.handle)).toEqual(["alpha-solver"]);

    const swBoardRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=swarm&swarm=zeta-duel&q=beta`),
      env,
      "/api/v1/leaderboards",
    );
    const swBoardData = (await swBoardRes.json()) as { total: number; has_more: boolean; entries: Array<{ handle: string }> };
    expect(swBoardData.total).toBe(1);
    expect(swBoardData.has_more).toBe(false);
    expect(swBoardData.entries.map((e) => e.handle)).toEqual(["beta-builder"]);

    const rigsRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=rigs&q=beta-rig`),
      env,
      "/api/v1/leaderboards",
    );
    const rigsData = (await rigsRes.json()) as { total: number; has_more: boolean; entries: Array<{ rig: string }> };
    expect(rigsData.total).toBe(1);
    expect(rigsData.has_more).toBe(false);
    expect(rigsData.entries.map((e) => e.rig)).toEqual(["model:beta-rig"]);
  });
});
