// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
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
  computeAdminHmacSignature,
} from "../src/lib/adminAuth";
import { checkAndTripBacklogCircuitBreaker } from "../src/lib/adminControl";
import {
  SESSION_COOKIE_NAME,
  createSession,
} from "../src/lib/auth";
import {
  ALLOWED_BUDGET_ALERT_HOSTS,
  ALLOWED_HUB_HOSTS,
  HubFetchError,
  sendBudgetAlertWebhook,
  setTestHubFetch,
  validateBudgetAlertWebhookUrl,
} from "../src/lib/hubFetch";
import {
  BUDGET_ALERT_CLAIM_PREFIX,
  BUDGET_CEILING_RETRY_AFTER_SECONDS,
  BUDGET_SOFT_THROTTLE_RETRY_AFTER_SECONDS,
  SPEND_GUARD_DAY_MS,
  checkAttestationVolumeCap,
  checkGlobalWriteBudgetGuard,
  clearMonthlyBudgetCache,
  defaultCloudflareCostEstimator,
  evaluateAndDispatchBudgetAlerts,
  getMonthlyBudgetSnapshot,
  loadSpendGuardConfig,
  setTestCostEstimator,
  type CostEstimatorSPI,
} from "../src/lib/spendGuard";
import { handlePostFederatedAttestation } from "../src/lib/federatedQuorum";
import { handleAdminRoute } from "../src/routes/admin";
import {
  handlePostAttestation,
  handlePostBatchAttestation,
} from "../src/routes/attestations";
import { handleChallengesRoute } from "../src/routes/challenges";
import { handleLeaderboardRoute } from "../src/routes/leaderboards";
import { handleGetStatus } from "../src/routes/status";
import { handleSwarmsRoute } from "../src/routes/swarms";
import type { Env, HubQueueMessage } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const HUB_ORIGIN = "http://127.0.0.1:8787";
const SIGNING_KEY = "s508-test-session-signing-key-32-bytes!!";
const HMAC_KEY = "s508-test-hub-ops-admin-hmac-key-32-bytes!!";
const OWNER_GH_ID = 9501;
const USER_GH_ID = 9502;
const FIXED_NOW_MS = Date.UTC(2026, 11, 27, 12, 0, 0); // 2026-12-27T12:00:00Z

async function makeHmacReq(params: {
  method: "GET" | "POST" | "PUT";
  pathname: string;
  query?: string;
  scope: "ops:read" | "steward:moderate" | "admin:full";
  body?: unknown;
  nowMs?: number;
}): Promise<Request> {
  const rawBody = params.body !== undefined ? JSON.stringify(params.body) : "";
  const ts = String(Math.floor((params.nowMs ?? FIXED_NOW_MS) / 1000));
  const nonce = `s508-${crypto.randomUUID()}`;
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
  if (params.method !== "GET") headers.set("Content-Type", "application/json");
  return new Request(`${HUB_ORIGIN}${params.pathname}${params.query ?? ""}`, {
    method: params.method,
    headers,
    ...(params.method !== "GET" ? { body: rawBody } : {}),
  });
}

function makeSessionPostReq(
  pathname: string,
  sessionId: string,
  csrfToken: string,
  body: Record<string, unknown>,
): Request {
  return new Request(`${HUB_ORIGIN}${pathname}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: `${SESSION_COOKIE_NAME}=${sessionId}`,
      Origin: HUB_ORIGIN,
      "Sec-Fetch-Site": "same-origin",
      "X-Hub-CSRF": csrfToken,
    },
    body: JSON.stringify(body),
  });
}

function fixedUsdEstimator(totalUsd: number, id = "test-fixed-estimator"): CostEstimatorSPI {
  return {
    id,
    estimate(_db, _nowMs, usage) {
      return {
        source: id,
        usage,
        breakdown: {
          base_usd: 5,
          d1_usd: Math.max(0, totalUsd - 5) * 0.5,
          r2_usd: Math.max(0, totalUsd - 5) * 0.25,
          queues_usd: Math.max(0, totalUsd - 5) * 0.15,
          workers_usd: Math.max(0, totalUsd - 5) * 0.1,
          og_renders_usd: 0,
          total_usd: totalUsd,
        },
        estimated_monthly_usd: totalUsd,
      };
    },
  };
}

describe("S5-08 Monthly Cloudflare Budget Ceiling, Alert Ladder & Soft-Then-Hard Guards", () => {
  let mf: Miniflare;
  let db: D1Database;
  let env: Env;
  const migrationStatements = splitSqlStatements(loadAllMigrationSql(REPO_ROOT));

  async function seedUser(id: string, githubId: number, handle: string, tier = "ranked_eligible") {
    await db
      .prepare(
        `INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, is_admin, created_at, updated_at)
         VALUES (?, ?, ?, 'active', ?, 0, ?, ?)`,
      )
      .bind(id, githubId, handle, tier, FIXED_NOW_MS, FIXED_NOW_MS)
      .run();
  }

  async function seedSwarm(id: string, slug: string, status = "active") {
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, title, summary, mode, status,
           editorial_lane, verification_oracle, trust_tier, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'S5-08 test swarm', 'duel', ?, 'community', 'lean4_kernel', 'community', ?, ?)`,
      )
      .bind(id, slug, `owner/${slug}`, `Swarm ${slug}`, status, FIXED_NOW_MS, FIXED_NOW_MS)
      .run();
  }

  async function seedSubmission(id: string, swarmId: string, prNum: number, attestedAt: number) {
    const sha = prNum.toString(16).padStart(40, "0");
    await db
      .prepare(
        `INSERT INTO submissions (
           id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
           commit_sha, runner_environment, run_id, run_attempt, eval_trust,
           verdict, passed, status, attested_at
         ) VALUES (?, ?, 'u-user', 'owner/repo', 1, ?, ?, 'github-hosted', ?, 1, 'ci_oidc_verified', 'pass', 1, 'verified', ?)`,
      )
      .bind(id, swarmId, prNum, sha, 1000 + prNum, attestedAt)
      .run();
  }

  async function setFlag(key: string, value: unknown) {
    await db
      .prepare(
        `INSERT INTO system_flags (key, value_json, reason, updated_by, updated_at)
         VALUES (?, ?, 'test', NULL, ?)
         ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at`,
      )
      .bind(key, JSON.stringify(value), FIXED_NOW_MS)
      .run();
    clearRuntimeStatusCache();
  }

  beforeAll(async () => {
    mf = new Miniflare({
      modules: true,
      script: "export default { async fetch() { return new Response('ok'); } }",
      compatibilityDate: "2025-06-01",
      d1Databases: { DB: "s508-budget-guards-db" },
      r2Buckets: { ARTIFACTS: "s508-budget-guards-r2" },
    });
    db = await mf.getD1Database("DB");
    const artifacts = (await mf.getR2Bucket("ARTIFACTS")) as unknown as R2Bucket;
    env = {
      ASSETS: { fetch: async () => new Response("ok") } as unknown as Fetcher,
      DB: db,
      ARTIFACTS: artifacts,
      HUB_SYNC_QUEUE: {
        send: async () => {},
        sendBatch: async () => {},
      } as unknown as Queue<HubQueueMessage>,
      AI: {} as Ai,
      RATE_LIMITER: { limit: async () => ({ success: true }) },
      HUB_ENV: "test",
      HUB_ORIGIN,
      HUB_ALLOW_PRIVATE_REPOS: "false",
      HUB_TURNSTILE_TEST_MODE: "true",
      HUB_STAGING_GATE_REQUIRED: "false",
      SESSION_SIGNING_KEY: SIGNING_KEY,
      OWNER_ADMIN_GITHUB_IDS: String(OWNER_GH_ID),
      HUB_OPS_ADMIN_HMAC_KEY: HMAC_KEY,
      BUDGET_ALERT_WEBHOOK_URL: "https://api.resend.com/emails",
      BUDGET_ALERT_WEBHOOK_TOKEN: "re_secret_test_token",
      BUDGET_ALERT_EMAIL_TO: "ops@example.com",
    };
  });

  beforeEach(async () => {
    setTestCostEstimator(null);
    setTestHubFetch(null);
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
      "federated_quorum_votes",
      "federated_operators",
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
      "batch_heats",
      "swarm_votes",
      "swarms",
      "sessions",
      "users",
    ];
    await db.prepare("PRAGMA foreign_keys = OFF").run();
    for (const trg of dropTriggers) {
      await db.prepare(`DROP TRIGGER IF EXISTS ${trg}`).run();
    }
    for (const tbl of dropTables) {
      await db.prepare(`DROP TABLE IF EXISTS ${tbl}`).run();
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();
    for (const stmt of migrationStatements) {
      await db.prepare(stmt).run();
    }
  });

  afterAll(async () => {
    setTestCostEstimator(null);
    setTestHubFetch(null);
    await mf.dispose();
  });

  it("keeps ALLOWED_HUB_HOSTS frozen at 5 and pins budget alert webhook SSRF allowlist", async () => {
    expect(ALLOWED_HUB_HOSTS.size).toBe(5);
    expect([...ALLOWED_BUDGET_ALERT_HOSTS].sort()).toEqual([
      "api.postmarkapp.com",
      "api.resend.com",
      "hooks.slack.com",
    ]);

    for (const host of ALLOWED_BUDGET_ALERT_HOSTS) {
      expect(validateBudgetAlertWebhookUrl(`https://${host}/notify`).hostname).toBe(host);
    }

    const blocked = [
      "http://api.resend.com/emails",
      "https://api.github.com/repos",
      "https://evil.example/hook",
      "https://user:pass@hooks.slack.com/services/T/B/X",
      "https://hooks.slack.com:8443/services/T/B/X",
      "https://127.0.0.1/hook",
      "https://[::1]/hook",
    ];
    for (const bad of blocked) {
      expect(() => validateBudgetAlertWebhookUrl(bad)).toThrow(HubFetchError);
    }

    setTestHubFetch(async () => new Response("", { status: 302, headers: { Location: "https://evil.example" } }));
    await expect(
      sendBudgetAlertWebhook("https://hooks.slack.com/services/T/B/X", { text: "test" }, env),
    ).rejects.toThrow(HubFetchError);
  });

  it("validates configurable system_flags bounds, monotonic tier order, and read normalization", async () => {
    const flagsRes = await handleAdminRoute(
      await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/flags", scope: "ops:read" }),
      env,
      "/api/v1/admin/flags",
      FIXED_NOW_MS,
    );
    const flagsBody = (await flagsRes.json()) as { flags: Record<string, unknown> };
    expect(flagsBody.flags.monthly_budget_ceiling_usd).toBe(200);
    expect(flagsBody.flags.budget_alert_tier1_usd).toBe(50);
    expect(flagsBody.flags.budget_alert_tier2_usd).toBe(100);
    expect(flagsBody.flags.budget_alert_tier3_usd).toBe(150);
    expect(flagsBody.flags.budget_alert_tier4_usd).toBe(200);
    expect(flagsBody.flags.budget_soft_throttle_outlier_share_pct).toBe(25);
    expect(flagsBody.flags.budget_soft_throttle_daily_cap).toBe(250);
    expect(flagsBody.flags.budget_alert_email_enabled).toBe(false);
    expect(flagsBody.flags.budget_auto_read_only_at_ceiling).toBe(false);

    // Reject out-of-bounds values.
    const badBounds = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/flags/monthly_budget_ceiling_usd",
        scope: "admin:full",
        body: { value: 5, reason_code: "policy_update", reason: "Too low ceiling" },
      }),
      env,
      "/api/v1/admin/flags/monthly_budget_ceiling_usd",
      FIXED_NOW_MS,
    );
    expect(badBounds.status).toBe(400);

    // Reject non-monotonic tier update (tier1 > tier2).
    const badOrder = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/flags/budget_alert_tier1_usd",
        scope: "admin:full",
        body: { value: 120, reason_code: "policy_update", reason: "Invalid tier order" },
      }),
      env,
      "/api/v1/admin/flags/budget_alert_tier1_usd",
      FIXED_NOW_MS,
    );
    expect(badOrder.status).toBe(400);
    const badOrderJson = (await badOrder.json()) as { error: string; detail?: string };
    expect(badOrderJson.error).toBe("invalid_budget_tier_order");
    expect(badOrderJson.detail).toContain("tier1 <= tier2");

    // Safe read normalization if DB contains manually inverted values.
    await setFlag("monthly_budget_ceiling_usd", 120);
    await setFlag("budget_alert_tier4_usd", 250);
    await setFlag("budget_alert_tier3_usd", 180);
    const normalized = await loadSpendGuardConfig(db);
    expect(normalized.monthly_budget_ceiling_usd).toBe(120);
    expect(normalized.budget_alert_tier4_usd).toBe(120);
    expect(normalized.budget_alert_tier3_usd).toBe(120);
  });

  it("estimates Cloudflare Workers Paid baseline cost and scales cleanly at high volume", () => {
    const low = defaultCloudflareCostEstimator.estimate(db, FIXED_NOW_MS, {
      window_ms: 30 * SPEND_GUARD_DAY_MS,
      submissions_30d: 100,
      federated_votes_30d: 20,
      batch_heats_30d: 5,
      swarm_votes_30d: 50,
      og_renders_30d: 10,
      total_writes_30d: 175,
      estimated_d1_reads_30d: 70_000,
      estimated_d1_writes_30d: 2_100,
      estimated_r2_class_a_ops_30d: 220,
      estimated_r2_class_b_ops_30d: 1_750,
      estimated_r2_storage_gb: 0.01,
      estimated_queue_ops_30d: 1_070,
      estimated_worker_requests_30d: 4_375,
    });
    expect(low.estimated_monthly_usd).toBeCloseTo(5.01, 2);

    const high = defaultCloudflareCostEstimator.estimate(db, FIXED_NOW_MS, {
      window_ms: 30 * SPEND_GUARD_DAY_MS,
      submissions_30d: 10_000_000,
      federated_votes_30d: 1_000_000,
      batch_heats_30d: 100_000,
      swarm_votes_30d: 500_000,
      og_renders_30d: 50_000,
      total_writes_30d: 11_600_000,
      estimated_d1_reads_30d: 4_640_000_000,
      estimated_d1_writes_30d: 139_200_000,
      estimated_r2_class_a_ops_30d: 20_250_000,
      estimated_r2_class_b_ops_30d: 116_000_000,
      estimated_r2_storage_gb: 1200,
      estimated_queue_ops_30d: 69_700_000,
      estimated_worker_requests_30d: 290_000_000,
    });
    expect(high.estimated_monthly_usd).toBeGreaterThan(200);
    expect(high.breakdown.d1_usd).toBeGreaterThan(0);
    expect(high.breakdown.r2_usd).toBeGreaterThan(0);
    expect(high.breakdown.queues_usd).toBeGreaterThan(0);
    expect(high.breakdown.workers_usd).toBeGreaterThan(0);
  });

  it("handles tier_50 and tier_100 with zero user disruption, urgent Inbox escalation, and deduplicated webhook", async () => {
    await seedUser("u-user", USER_GH_ID, "builder");
    await seedSwarm("sw-alpha", "alpha-swarm");
    await seedSubmission("sub-1", "sw-alpha", 1, FIXED_NOW_MS - 1000);
    await setFlag("budget_alert_email_enabled", true);

    const sentPayloads: Array<{ url: string; auth: string | null; body: Record<string, unknown> }> = [];
    setTestHubFetch(async (input, init) => {
      const headers = new Headers(init?.headers);
      sentPayloads.push({
        url: String(input),
        auth: headers.get("Authorization"),
        body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
      });
      return new Response(JSON.stringify({ id: "email-ok-1" }), { status: 200 });
    });

    // Tier 50: allows writes, sends webhook exactly once.
    setTestCostEstimator(fixedUsdEstimator(65));
    const check1 = await checkAttestationVolumeCap(env, "sw-alpha", { nowMs: FIXED_NOW_MS });
    expect(check1.ok).toBe(true);
    const check2 = await checkAttestationVolumeCap(env, "sw-alpha", { nowMs: FIXED_NOW_MS });
    expect(check2.ok).toBe(true);
    expect(sentPayloads.length).toBe(1);
    expect(sentPayloads[0]?.url).toBe("https://api.resend.com/emails");
    expect(sentPayloads[0]?.auth).toBe("Bearer re_secret_test_token");
    expect(String(sentPayloads[0]?.body.subject)).toContain("TIER_50");

    // Escalation surfaces urgent budget_threshold with hub_ops_inbox: true.
    const escRes = await handleAdminRoute(
      await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/escalations", scope: "ops:read" }),
      env,
      "/api/v1/admin/escalations",
      FIXED_NOW_MS,
    );
    const escBody = (await escRes.json()) as {
      counts_by_kind: { budget_threshold: number };
      items: Array<{ kind: string; metadata: { hub_ops_inbox: boolean; tier: string; severity: string } }>;
    };
    expect(escBody.counts_by_kind.budget_threshold).toBe(1);
    const bItem = escBody.items.find((i) => i.kind === "budget_threshold");
    expect(bItem?.metadata.hub_ops_inbox).toBe(true);
    expect(bItem?.metadata.tier).toBe("tier_50");
    expect(bItem?.metadata.severity).toBe("urgent");

    // Tier 100: sends a second alert (new tier), still allows all writes.
    setTestCostEstimator(fixedUsdEstimator(112));
    const check3 = await checkAttestationVolumeCap(env, "sw-alpha", { nowMs: FIXED_NOW_MS });
    expect(check3.ok).toBe(true);
    expect(sentPayloads.length).toBe(2);
    expect(String(sentPayloads[1]?.body.subject)).toContain("TIER_100");

    // Retry & new billing-window behavior: if webhook returns 500, no sent marker is recorded so next tick retries.
    // Advance to next UTC billing window instead of deleting append-only admin_audit_log rows.
    const nextMonthMs = Date.UTC(2027, 0, 5, 12, 0, 0);
    setTestCostEstimator(fixedUsdEstimator(115));
    await setFlag("budget_alert_tier2_usd", 110);
    let callCount = 0;
    setTestHubFetch(async () => {
      callCount += 1;
      if (callCount === 1) return new Response("fail", { status: 500 });
      return new Response("{}", { status: 200 });
    });
    const rFail = await evaluateAndDispatchBudgetAlerts(env, nextMonthMs);
    expect(rFail.webhook.attempted).toBe(true);
    expect(rFail.webhook.sent).toBe(false);
    const rRetry = await evaluateAndDispatchBudgetAlerts(env, nextMonthMs);
    expect(rRetry.webhook.sent).toBe(true);
    expect(callCount).toBe(2);
  });

  it("at tier_150 soft-throttles ONLY outlier noisy swarms while normal active swarms continue smoothly", async () => {
    await seedUser("u-user", USER_GH_ID, "builder");
    await seedSwarm("sw-outlier", "outlier-swarm");
    await seedSwarm("sw-normal", "normal-swarm");

    // Seed 9 writes for outlier (90% share) and 1 write for normal (10% share).
    for (let i = 0; i < 9; i += 1) {
      await seedSubmission(`sub-out-${i}`, "sw-outlier", i + 1, FIXED_NOW_MS - 1000 * (i + 1));
    }
    await seedSubmission("sub-norm-0", "sw-normal", 100, FIXED_NOW_MS - 500);

    await setFlag("budget_soft_throttle_outlier_share_pct", 25);
    await setFlag("budget_soft_throttle_daily_cap", 250);
    setTestCostEstimator(fixedUsdEstimator(165));

    const outlierRes = await checkAttestationVolumeCap(env, "sw-outlier", { nowMs: FIXED_NOW_MS });
    expect(outlierRes.ok).toBe(false);
    if (!outlierRes.ok) {
      expect(outlierRes.status).toBe(429);
      expect(outlierRes.error).toBe("budget_soft_throttle_outlier_swarm");
      expect(outlierRes.tier).toBe("tier_150");
      expect(outlierRes.retry_after_seconds).toBe(BUDGET_SOFT_THROTTLE_RETRY_AFTER_SECONDS);
      expect(outlierRes.tripped_read_only).toBe(false);
    }

    const normalRes = await checkAttestationVolumeCap(env, "sw-normal", { nowMs: FIXED_NOW_MS });
    expect(normalRes.ok).toBe(true);

    // Pulse reports outlier & soft_throttled badges accurately.
    const pulse = (await (
      await handleAdminRoute(
        await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/pulse", scope: "ops:read" }),
        env,
        "/api/v1/admin/pulse",
        FIXED_NOW_MS,
      )
    ).json()) as {
      quadrants: { edge_db_crons: { status: string } };
      volume_guardrails: {
        monthly_budget: {
          active_tier: string;
          soft_throttle_active: boolean;
          webhook_configured: boolean;
          top_swarms_30d: Array<{ slug: string; share_pct: number; is_outlier: boolean; soft_throttled: boolean }>;
        };
      };
    };
    expect(pulse.quadrants.edge_db_crons.status).toBe("RED");
    expect(pulse.volume_guardrails.monthly_budget.active_tier).toBe("tier_150");
    expect(pulse.volume_guardrails.monthly_budget.soft_throttle_active).toBe(true);
    expect(pulse.volume_guardrails.monthly_budget.webhook_configured).toBe(true);
    expect(JSON.stringify(pulse)).not.toContain("re_secret_test_token");
    expect(JSON.stringify(pulse)).not.toContain("api.resend.com");
    const topOut = pulse.volume_guardrails.monthly_budget.top_swarms_30d.find((s) => s.slug === "outlier-swarm");
    const topNorm = pulse.volume_guardrails.monthly_budget.top_swarms_30d.find((s) => s.slug === "normal-swarm");
    expect(topOut?.is_outlier).toBe(true);
    expect(topOut?.soft_throttled).toBe(true);
    expect(topNorm?.is_outlier).toBe(false);
    expect(topNorm?.soft_throttled).toBe(false);
  });

  it("at tier_200 sheds writes across attestations/swarms/votes with 429 Retry-After, keeps 100% reads live, and supports auto read_only_mode", async () => {
    await seedUser("u-owner", OWNER_GH_ID, "owner");
    await seedUser("u-user", USER_GH_ID, "builder");
    await seedSwarm("sw-1", "swarm-one");
    const session = await createSession(db, "u-owner", SIGNING_KEY, FIXED_NOW_MS);

    setTestCostEstimator(fixedUsdEstimator(215));

    // Attestation guard sheds with 429 Retry-After 3600 + self-host guidance.
    const attBlocked = await checkAttestationVolumeCap(env, "sw-1", { nowMs: FIXED_NOW_MS });
    expect(attBlocked.ok).toBe(false);
    if (!attBlocked.ok) {
      expect(attBlocked.error).toBe("monthly_budget_ceiling_reached");
      expect(attBlocked.tier).toBe("tier_200");
      expect(attBlocked.retry_after_seconds).toBe(BUDGET_CEILING_RETRY_AFTER_SECONDS);
      expect(attBlocked.guidance).toContain("Self-host");
      expect(attBlocked.tripped_read_only).toBe(false);
    }

    // Swarm registration route sheds with 429 + Retry-After header.
    const regRes = await handleSwarmsRoute(
      makeSessionPostReq("/api/v1/swarms", session.sessionId, session.csrfToken, {
        title: "Blocked Swarm",
        summary: "Should be shed at ceiling",
        mode: "open_build",
        turnstile_token: "1x00000000000000000000AA",
      }),
      env,
      "/api/v1/swarms",
    );
    expect(regRes.status).toBe(429);
    expect(regRes.headers.get("Retry-After")).toBe(String(BUDGET_CEILING_RETRY_AFTER_SECONDS));
    const regBody = (await regRes.json()) as { error: string; guidance: string };
    expect(regBody.error).toBe("monthly_budget_ceiling_reached");
    expect(regBody.guidance).toContain("Self-host");

    // Vote route sheds with 429 + Retry-After header.
    const voteRes = await handleSwarmsRoute(
      makeSessionPostReq("/api/v1/swarms/swarm-one/votes", session.sessionId, session.csrfToken, {
        turnstile_token: "1x00000000000000000000AA",
      }),
      env,
      "/api/v1/swarms/swarm-one/votes",
    );
    expect(voteRes.status).toBe(429);
    expect(voteRes.headers.get("Retry-After")).toBe(String(BUDGET_CEILING_RETRY_AFTER_SECONDS));

    // ALL read endpoints remain 100% live!
    const listRes = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms`),
      env,
      "/api/v1/swarms",
    );
    expect(listRes.status).toBe(200);
    const detailRes = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms/swarm-one`),
      env,
      "/api/v1/swarms/swarm-one",
    );
    expect(detailRes.status).toBe(200);
    const statusRes = await handleGetStatus(new Request(`${HUB_ORIGIN}/api/v1/status`), env);
    expect(statusRes.status).toBe(200);

    // Optional atomic read_only_mode when budget_auto_read_only_at_ceiling = true.
    await setFlag("budget_auto_read_only_at_ceiling", true);
    const ceilTrip = await checkGlobalWriteBudgetGuard(env, { nowMs: FIXED_NOW_MS });
    expect(ceilTrip.ok).toBe(false);
    if (!ceilTrip.ok) {
      expect(ceilTrip.tripped_read_only).toBe(true);
    }
    const roFlag = await db
      .prepare("SELECT value_json FROM system_flags WHERE key = 'read_only_mode'")
      .first<{ value_json: string }>();
    expect(roFlag?.value_json).toBe("true");
    const tripAudit = await db
      .prepare("SELECT actor_role FROM admin_audit_log WHERE action = 'budget_ceiling_read_only_tripped'")
      .first<{ actor_role: string }>();
    expect(tripAudit?.actor_role).toBe("system:spend-breaker");
  });

  it("keeps GET /api/v1/admin/escalations strictly read-only and never trips moderation backlog breaker on budget alerts", async () => {
    await setFlag("budget_alert_email_enabled", true);
    await setFlag("budget_auto_read_only_at_ceiling", true);
    setTestCostEstimator(fixedUsdEstimator(250));

    let webhookCalls = 0;
    setTestHubFetch(async () => {
      webhookCalls += 1;
      return new Response("{}", { status: 200 });
    });

    // Seed exactly 20 quarantined swarms (at threshold, NOT over).
    for (let i = 0; i < 20; i += 1) {
      await seedSwarm(`sw-q-${i}`, `quar-swarm-${i}`, "quarantined");
    }

    const escRes = await handleAdminRoute(
      await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/escalations", scope: "ops:read" }),
      env,
      "/api/v1/admin/escalations",
      FIXED_NOW_MS,
    );
    expect(escRes.status).toBe(200);
    const escBody = (await escRes.json()) as {
      backlog_warning: boolean;
      counts_by_kind: { quarantined_swarm: number; budget_threshold: number };
    };
    expect(escBody.counts_by_kind.quarantined_swarm).toBe(20);
    expect(escBody.counts_by_kind.budget_threshold).toBe(1);
    expect(escBody.backlog_warning).toBe(false);

    // Zero side effects inside GET /escalations!
    expect(webhookCalls).toBe(0);
    const roRow = await db
      .prepare("SELECT value_json FROM system_flags WHERE key = 'read_only_mode'")
      .first<{ value_json: string }>();
    expect(roRow?.value_json).toBe("false");
    const auditCnt = await db
      .prepare("SELECT COUNT(*) AS cnt FROM admin_audit_log")
      .first<{ cnt: number }>();
    expect(auditCnt?.cnt).toBe(0);

    // Moderation backlog circuit breaker ignores budget_threshold so growth alerts never pause registrations.
    const breaker = await checkAndTripBacklogCircuitBreaker(env, FIXED_NOW_MS);
    expect(breaker.tripped).toBe(false);
  });

  it("exposes monthly_budget in maintenance state and renders Admin Pulse/Flags controls with zero HTML sinks", async () => {
    setTestCostEstimator(fixedUsdEstimator(75));
    const maint = (await (
      await handleAdminRoute(
        await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/maintenance/state", scope: "ops:read" }),
        env,
        "/api/v1/admin/maintenance/state",
        FIXED_NOW_MS,
      )
    ).json()) as {
      volume_guardrails: {
        monthly_budget: {
          estimated_monthly_usd: number;
          active_tier: string;
          estimator_source: string;
        };
      };
    };
    expect(maint.volume_guardrails.monthly_budget.estimated_monthly_usd).toBe(75);
    expect(maint.volume_guardrails.monthly_budget.active_tier).toBe("tier_50");
    expect(maint.volume_guardrails.monthly_budget.estimator_source).toBe("test-fixed-estimator");

    const appJs = fs.readFileSync(path.join(REPO_ROOT, "public", "app.js"), "utf8");
    expect(appJs).toContain("Monthly Cloudflare Budget Meter (30d)");
    expect(appJs).toContain("Monthly Cloudflare Budget Ceiling & Alert Ladder");
    expect(appJs).toContain("top_swarms_30d");
    expect(appJs).toContain("monthly_budget_ceiling_usd");
    expect(appJs).toContain("budget_alert_email_enabled");
    expect(appJs).toContain("budget_auto_read_only_at_ceiling");
    expect(appJs).not.toMatch(/\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(|setAttribute\(\s*["']style["']/);
    expect(appJs).not.toMatch(/\.style\./);

    // Confirm zero snapshot error for direct helper
    const snap = await getMonthlyBudgetSnapshot(env, FIXED_NOW_MS);
    expect(snap.active_tier).toBe("tier_50");
  });

  it("delivers mid-month budget_threshold alerts to incremental ?since=<cursor> pollers", async () => {
    await seedUser("u-user", USER_GH_ID, "builder");
    await seedSwarm("sw-mid", "mid-month-swarm");
    // Cursor from day 2 of December 2026 (strictly after billing_window_start_ms Dec 1 00:00Z).
    const day2Ms = Date.UTC(2026, 11, 2, 12, 0, 0);
    const day15Ms = Date.UTC(2026, 11, 15, 18, 0, 0);
    await seedSubmission("sub-day15", "sw-mid", 15, day15Ms);

    // First poll on day 2 with spend below tier_50 returns a cursor anchored at day2Ms.
    setTestCostEstimator(fixedUsdEstimator(10));
    const cursorToken = Buffer.from(JSON.stringify({ t: day2Ms, id: "swarm:zzz" })).toString("base64url");

    // Mid-month spike on day 15 crosses tier_50.
    setTestCostEstimator(fixedUsdEstimator(62));
    const escRes = await handleAdminRoute(
      await makeHmacReq({
        method: "GET",
        pathname: "/api/v1/admin/escalations",
        query: `?since=${encodeURIComponent(cursorToken)}&limit=50`,
        scope: "ops:read",
        nowMs: day15Ms + 1000,
      }),
      env,
      "/api/v1/admin/escalations",
      day15Ms + 1000,
    );
    expect(escRes.status).toBe(200);
    const escBody = (await escRes.json()) as {
      items: Array<{ kind: string; created_at: number; metadata: { tier: string } }>;
    };
    const bItem = escBody.items.find((i) => i.kind === "budget_threshold");
    expect(bItem).toBeDefined();
    expect(bItem?.metadata.tier).toBe("tier_50");
    expect(bItem?.created_at).toBe(day15Ms);
  });

  it("deduplicates concurrent Promise.all webhook bursts atomically via system_flags claim lock", async () => {
    await setFlag("budget_alert_email_enabled", true);
    setTestCostEstimator(fixedUsdEstimator(68));

    let calls = 0;
    setTestHubFetch(async () => {
      calls += 1;
      await new Promise((r) => setTimeout(r, 25));
      return new Response(JSON.stringify({ id: "concurrent-1" }), { status: 200 });
    });

    const results = await Promise.all([
      evaluateAndDispatchBudgetAlerts(env, FIXED_NOW_MS),
      evaluateAndDispatchBudgetAlerts(env, FIXED_NOW_MS),
      evaluateAndDispatchBudgetAlerts(env, FIXED_NOW_MS),
      evaluateAndDispatchBudgetAlerts(env, FIXED_NOW_MS),
    ]);
    expect(calls).toBe(1);
    expect(results.filter((r) => r.webhook.sent).length).toBe(1);
    expect(results.filter((r) => r.webhook.deduplicated).length).toBe(3);

    // Internal claim key is hidden from GET /api/v1/admin/flags rows.
    const flagsRes = await handleAdminRoute(
      await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/flags", scope: "ops:read" }),
      env,
      "/api/v1/admin/flags",
      FIXED_NOW_MS,
    );
    const flagsBody = (await flagsRes.json()) as { rows: Array<{ key: string }> };
    expect(flagsBody.rows.some((r) => r.key.startsWith(BUDGET_ALERT_CLAIM_PREFIX))).toBe(false);
    clearMonthlyBudgetCache();
  });

  it("resets usage cleanly on Day-1 UTC calendar month rollover and attributes swarm_votes + pairwise_votes", async () => {
    await seedUser("u-user", USER_GH_ID, "builder");
    await seedUser("u-voter", 9599, "voter", "voter_eligible");
    await seedSwarm("sw-vote-flood", "vote-flood");
    await seedSwarm("sw-quiet-month", "quiet-month");

    // Dec 31 writes (previous UTC month).
    const dec31 = Date.UTC(2026, 11, 31, 23, 55, 0);
    const jan1 = Date.UTC(2027, 0, 1, 0, 5, 0);
    await seedSubmission("sub-dec31", "sw-vote-flood", 1, dec31);

    // Jan 1 snapshot sees 0 writes from December.
    const janSnap = await getMonthlyBudgetSnapshot(env, jan1);
    expect(janSnap.billing_window).toBe("2027-01");
    expect(janSnap.usage.total_writes_30d).toBe(0);
    expect(janSnap.top_swarms_30d.length).toBe(0);

    // Seed swarm_votes + pairwise_votes inside Jan 1 window -> attributed in top_swarms_30d.
    await db
      .prepare("INSERT INTO swarm_votes (swarm_id, user_id, created_at) VALUES ('sw-vote-flood', 'u-voter', ?)")
      .bind(jan1 - 1000)
      .run();
    await seedSubmission("sub-jan-a", "sw-vote-flood", 2, jan1 - 500);
    await seedSubmission("sub-jan-b", "sw-vote-flood", 3, jan1 - 400);
    await db
      .prepare(
        `INSERT INTO pairwise_votes (id, swarm_id, submission_a_id, submission_b_id, voter_user_id, winner, created_at)
         VALUES ('pw-1', 'sw-vote-flood', 'sub-jan-a', 'sub-jan-b', 'u-voter', 'a', ?)`,
      )
      .bind(jan1 - 300)
      .run();

    const janAfterVotes = await getMonthlyBudgetSnapshot(env, jan1);
    expect(janAfterVotes.usage.total_writes_30d).toBe(4);
    expect(janAfterVotes.usage.swarm_votes_30d).toBe(1);
    expect(janAfterVotes.usage.pairwise_votes_30d).toBe(1);
    const vf = janAfterVotes.top_swarms_30d.find((s) => s.slug === "vote-flood");
    expect(vf?.writes_30d).toBe(4);
    expect(vf?.share_pct).toBe(100);
  });

  it("sheds bounties, challenges, external-claims, pairwise-votes, and attestations with 429 Retry-After even when auto read_only_mode is active", async () => {
    await seedUser("u-owner", OWNER_GH_ID, "owner");
    await seedUser("u-user", USER_GH_ID, "builder");
    await seedSwarm("sw-shed", "shed-swarm");
    await seedSubmission("sub-shed-1", "sw-shed", 1, FIXED_NOW_MS - 1000);
    const session = await createSession(db, "u-owner", SIGNING_KEY, FIXED_NOW_MS);

    // Custom configurable Retry-After + auto read_only_mode already tripped.
    await setFlag("budget_ceiling_retry_after_s", 1800);
    await setFlag("budget_auto_read_only_at_ceiling", true);
    await setFlag("read_only_mode", true);
    setTestCostEstimator(fixedUsdEstimator(240));

    // 1. POST /api/v1/swarms/:id/bounties
    const bountyRes = await handleSwarmsRoute(
      makeSessionPostReq("/api/v1/swarms/shed-swarm/bounties", session.sessionId, session.csrfToken, {
        sponsor_name: "Acme",
        amount_display: "$100",
        amount_usd_cents: 10000,
        payout_rail: "github_sponsors",
        payout_url: "https://github.com/sponsors/acme",
        turnstile_token: "1x00000000000000000000AA",
      }),
      env,
      "/api/v1/swarms/shed-swarm/bounties",
    );
    expect(bountyRes.status).toBe(429);
    expect(bountyRes.headers.get("Retry-After")).toBe("1800");

    // 2. POST /api/v1/submissions/:id/challenges
    const chalRes = await handleChallengesRoute(
      makeSessionPostReq("/api/v1/submissions/sub-shed-1/challenges", session.sessionId, session.csrfToken, {
        claim_kind: "reproducibility_failure",
        notes: "Test",
        turnstile_token: "1x00000000000000000000AA",
      }),
      env,
      "/api/v1/submissions/sub-shed-1/challenges",
    );
    expect(chalRes?.status).toBe(429);
    expect(chalRes?.headers.get("Retry-After")).toBe("1800");

    // 3. POST /api/v1/swarms/:id/external-claims
    const extRes = await handleChallengesRoute(
      makeSessionPostReq("/api/v1/swarms/shed-swarm/external-claims", session.sessionId, session.csrfToken, {
        citation_url: "https://arxiv.org/abs/2501.00001",
        summary: "Solved externally",
        turnstile_token: "1x00000000000000000000AA",
      }),
      env,
      "/api/v1/swarms/shed-swarm/external-claims",
    );
    expect(extRes?.status).toBe(429);
    expect(extRes?.headers.get("Retry-After")).toBe("1800");

    // 4. POST /api/v1/swarms/:id/pairwise-votes
    const pwRes = await handleLeaderboardRoute(
      makeSessionPostReq("/api/v1/swarms/shed-swarm/pairwise-votes", session.sessionId, session.csrfToken, {
        submission_a_id: "sub-shed-1",
        submission_b_id: "sub-shed-2",
        winner: "a",
        turnstile_token: "1x00000000000000000000AA",
      }),
      env,
      "/api/v1/swarms/shed-swarm/pairwise-votes",
    );
    expect(pwRes?.status).toBe(429);
    expect(pwRes?.headers.get("Retry-After")).toBe("1800");

    // 5. POST /api/v1/attestations, /batch, and /federated return 429 Retry-After even with read_only_mode=true
    const attRes = await handlePostAttestation(
      new Request(`${HUB_ORIGIN}/api/v1/attestations`, { method: "POST" }),
      env,
    );
    expect(attRes.status).toBe(429);
    expect(attRes.headers.get("Retry-After")).toBe("1800");

    const batchRes = await handlePostBatchAttestation(
      new Request(`${HUB_ORIGIN}/api/v1/attestations/batch`, { method: "POST" }),
      env,
    );
    expect(batchRes.status).toBe(429);
    expect(batchRes.headers.get("Retry-After")).toBe("1800");

    const fedRes = await handlePostFederatedAttestation(
      new Request(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST" }),
      env,
    );
    expect(fedRes.status).toBe(429);
    expect(fedRes.headers.get("Retry-After")).toBe("1800");
  });

  it("formats Postmark and Slack webhook payloads with configurable BUDGET_ALERT_EMAIL_FROM", async () => {
    await setFlag("budget_alert_email_enabled", true);
    setTestCostEstimator(fixedUsdEstimator(80));
    const captured: Array<{ url: string; token: string | null; body: Record<string, unknown> }> = [];
    setTestHubFetch(async (input, init) => {
      const h = new Headers(init?.headers);
      captured.push({
        url: String(input),
        token: h.get("X-Postmark-Server-Token") ?? h.get("Authorization"),
        body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
      });
      return new Response("{}", { status: 200 });
    });

    // Postmark payload in Jan 2027
    const pmEnv: Env = {
      ...env,
      BUDGET_ALERT_WEBHOOK_URL: "https://api.postmarkapp.com/email",
      BUDGET_ALERT_WEBHOOK_TOKEN: "pm_test_token",
      BUDGET_ALERT_EMAIL_FROM: "budget@custom.example",
    };
    const pmRes = await evaluateAndDispatchBudgetAlerts(pmEnv, Date.UTC(2027, 0, 5, 0, 0, 0));
    expect(pmRes.webhook.sent).toBe(true);
    expect(captured[0]?.token).toBe("pm_test_token");
    expect(captured[0]?.body.From).toBe("budget@custom.example");
    expect(captured[0]?.body.Tag).toBe("budget-tier_50");

    // Slack payload in Feb 2027
    const slEnv: Env = {
      ...env,
      BUDGET_ALERT_WEBHOOK_URL: "https://hooks.slack.com/services/T1/B1/X1",
      BUDGET_ALERT_WEBHOOK_TOKEN: undefined,
    };
    const slRes = await evaluateAndDispatchBudgetAlerts(slEnv, Date.UTC(2027, 1, 5, 0, 0, 0));
    expect(slRes.webhook.sent).toBe(true);
    expect(String(captured[1]?.body.text)).toContain("TIER_50");
    expect(captured[1]?.body.hub_ops_inbox).toBe(true);
  });
});
