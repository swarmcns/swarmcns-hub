// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createSession } from "../src/lib/auth";
import {
  CRED_GUARDRAILS,
  CRED_POINTS,
  DAY_MS,
  applySlopPenalty,
  computePodiumCred,
  recomputeUserCredBalances,
  revokeCredEntry,
  settleSubmissionCred,
  submitPairwiseVote,
} from "../src/lib/cred";
import { detectAndRecordNotableResults } from "../src/lib/notable";
import { handleLeaderboardRoute } from "../src/routes/leaderboards";
import { handleUsersRoute } from "../src/routes/users";
import type { Env, HubQueueMessage } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const MIGRATION_PATH = path.join(REPO_ROOT, "migrations", "0001_init.sql");
const HUB_ORIGIN = "http://127.0.0.1:8787";
const SIGNING_KEY = "test-cred-signing-key-32-bytes-minimum!!";

function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let current = "";
  let inTriggerBody = false;

  for (const rawLine of sql.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith("--") || trimmed.length === 0) {
      continue;
    }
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
  if (current.trim().length > 0) {
    statements.push(current.trim());
  }
  return statements;
}

async function resetDb(db: D1Database): Promise<void> {
  const tables = [
    "rotation_schedule",
    "cron_runs",
    "steward_roles",
    "admin_audit_log",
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
  await db.exec("PRAGMA foreign_keys = OFF;");
  await db.exec("DROP TRIGGER IF EXISTS trg_cred_ledger_no_delete;");
  await db.exec("DROP TRIGGER IF EXISTS trg_admin_audit_log_no_delete;");
  for (const t of tables) {
    await db.exec(`DELETE FROM ${t};`);
  }
  await db
    .prepare(
      "CREATE TRIGGER IF NOT EXISTS trg_cred_ledger_no_delete BEFORE DELETE ON cred_ledger BEGIN SELECT RAISE(ABORT, 'cred_ledger is append-only; use a revokes_entry_id compensating entry'); END;",
    )
    .run();
  await db
    .prepare(
      "CREATE TRIGGER IF NOT EXISTS trg_admin_audit_log_no_delete BEFORE DELETE ON admin_audit_log BEGIN SELECT RAISE(ABORT, 'admin_audit_log is append-only'); END;",
    )
    .run();
  await db.exec("PRAGMA foreign_keys = ON;");
  await db
    .prepare("UPDATE system_flags SET value_json = 'false' WHERE key IN ('voting_paused', 'read_only_mode')")
    .run();
}

async function assertLedgerInvariants(db: D1Database, userId: string): Promise<void> {
  const user = await db
    .prepare(
      `SELECT duelist_cred, builder_cred, skeptic_cred, host_cred, total_cred, community_cred
       FROM users WHERE id = ?`,
    )
    .bind(userId)
    .first<{
      duelist_cred: number;
      builder_cred: number;
      skeptic_cred: number;
      host_cred: number;
      total_cred: number;
      community_cred: number;
    }>();
  expect(user).not.toBeNull();
  if (!user) return;

  const ranked = await db
    .prepare(
      `SELECT COALESCE(SUM(delta), 0) AS sum_delta
       FROM cred_ledger
       WHERE user_id = ? AND bucket = 'ranked' AND settlement_state = 'settled'`,
    )
    .bind(userId)
    .first<{ sum_delta: number }>();
  const community = await db
    .prepare(
      `SELECT COALESCE(SUM(delta), 0) AS sum_delta
       FROM cred_ledger
       WHERE user_id = ? AND bucket = 'community' AND settlement_state = 'settled'`,
    )
    .bind(userId)
    .first<{ sum_delta: number }>();

  expect(user.total_cred).toBe(ranked?.sum_delta ?? 0);
  expect(user.community_cred).toBe(community?.sum_delta ?? 0);
  expect(user.duelist_cred + user.builder_cred + user.skeptic_cred + user.host_cred).toBe(
    user.total_cred,
  );
}

async function seedUser(
  db: D1Database,
  params: {
    id: string;
    githubId: number;
    handle: string;
    tier?: "probationary" | "voter_eligible" | "ranked_eligible" | "suspended";
    isParBot?: number;
  },
): Promise<void> {
  const now = 1_760_000_000_000;
  await db
    .prepare(
      `INSERT INTO users (
         id, github_id, handle, account_state, eligibility_tier, is_par_bot,
         created_at, updated_at
       ) VALUES (?, ?, ?, 'active', ?, ?, ?, ?)`,
    )
    .bind(
      params.id,
      params.githubId,
      params.handle,
      params.tier ?? "ranked_eligible",
      params.isParBot ?? 0,
      now,
      now,
    )
    .run();
}

async function seedSwarm(
  db: D1Database,
  params: {
    id: string;
    slug: string;
    mode?: "duel" | "open_build" | "research" | "bug_hunt" | "game_jam" | "catalyst";
    status?: string;
    trustTier?: "official" | "verified_oss" | "community" | "unranked";
    creatorUserId?: string | null;
    metricDirection?: "maximize" | "minimize" | "pass_fail";
    evaluatorKind?: "github_action" | "pr_proof_only" | "pairwise_jury" | "bot_tournament";
    externalRefsJson?: string;
    submissionCount?: number;
    verifiedSubmissionCount?: number;
  },
): Promise<void> {
  const now = 1_760_000_000_000;
  await db
    .prepare(
      `INSERT INTO swarms (
         id, slug, repo_full_name, github_repo_id, title, summary, mode, status,
         trust_tier, creator_user_id, metric_name, metric_direction, evaluator_kind,
         external_refs_json, submission_count, verified_submission_count,
         created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'score', ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      params.id,
      params.slug,
      `org/${params.slug}`,
      900001,
      `Swarm ${params.slug}`,
      "Test swarm summary",
      params.mode ?? "duel",
      params.status ?? "active",
      params.trustTier ?? "official",
      params.creatorUserId ?? null,
      params.metricDirection ?? "maximize",
      params.evaluatorKind ?? "github_action",
      params.externalRefsJson ?? "{}",
      params.submissionCount ?? 1,
      params.verifiedSubmissionCount ?? 1,
      now,
      now,
    )
    .run();
}

async function seedSubmission(
  db: D1Database,
  params: {
    id: string;
    swarmId: string;
    userId: string;
    runId: number;
    status?: "provisional" | "verified" | "unranked_self_hosted" | "disputed" | "refuted" | "disqualified";
    evalTrust?: "ci_oidc_verified" | "unranked_self_hosted" | "unranked_local";
    runnerEnv?: "github-hosted" | "self-hosted";
    oracle?: "lean4_kernel" | "deterministic_sandbox" | "empirical_repro" | "oss_catalyst";
    passed?: number;
    metric?: number | null;
    costMicros?: number | null;
    diffLines?: number;
    crossModelDistinct?: number;
    writerFamily?: string | null;
    auditorFamily?: string | null;
    skepticGithubId?: number | null;
    weightClass?: "open" | "efficiency" | "local_open_weight" | "bot_bracket";
    rigJson?: string;
    replayKey?: string | null;
    attestedAt?: number;
  },
): Promise<void> {
  const ts = params.attestedAt ?? 1_760_000_000_000;
  await db
    .prepare(
      `INSERT INTO submissions (
         id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
         commit_sha, runner_environment, run_id, run_attempt, eval_trust,
         telemetry_trust, verification_oracle, verdict, passed,
         primary_metric_value, verified_cost_usd_micros, substantive_diff_lines,
         cross_model_distinct, writer_model_family, auditor_model_family,
         skeptic_github_id, weight_class, rig_json, replay_r2_key, status,
         verified_at, attested_at
       ) VALUES (?, ?, ?, 'org/repo', 900001, ?, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                 ?, ?, 1, ?, 'runner_metered', ?, 'pass_verified', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      params.id,
      params.swarmId,
      params.userId,
      params.runId,
      params.runnerEnv ?? "github-hosted",
      params.runId,
      params.evalTrust ?? "ci_oidc_verified",
      params.oracle ?? "deterministic_sandbox",
      params.passed ?? 1,
      params.metric ?? 90,
      params.costMicros ?? 500_000,
      params.diffLines ?? 40,
      params.crossModelDistinct ?? 1,
      params.writerFamily === undefined ? "gemini" : params.writerFamily,
      params.auditorFamily === undefined ? "claude" : params.auditorFamily,
      params.skepticGithubId ?? null,
      params.weightClass ?? "open",
      params.rigJson ?? '{"ide":"vscode","models":["gemini-4"],"harness_source":"cns-cli"}',
      params.replayKey ?? null,
      params.status ?? "verified",
      params.status === "provisional" ? null : ts,
      ts,
    )
    .run();
}

describe("S2-04 4-Axis Cred Ledger, Anti-Cheat, Pairwise Elo & Notable Results (real Miniflare)", () => {
  let mf: Miniflare;
  let db: D1Database;
  let sentQueueMessages: HubQueueMessage[];
  let env: Env;

  beforeAll(async () => {
    mf = new Miniflare({
      modules: true,
      script: "export default { async fetch() { return new Response('ok'); } }",
      d1Databases: { DB: "cred-engine-test-db" },
    });
    db = await mf.getD1Database("DB");
    const sql = fs.readFileSync(MIGRATION_PATH, "utf8");
    for (const stmt of splitSqlStatements(sql)) {
      await db.prepare(stmt).run();
    }
  });

  afterAll(async () => {
    await mf.dispose();
  });

  beforeEach(async () => {
    await resetDb(db);
    sentQueueMessages = [];
    env = {
      ASSETS: { fetch: async () => new Response("ok") } as unknown as Fetcher,
      DB: db,
      ARTIFACTS: {} as R2Bucket,
      HUB_SYNC_QUEUE: {
        send: async (msg: HubQueueMessage) => {
          sentQueueMessages.push(msg);
        },
        sendBatch: async (msgs: Iterable<{ body: HubQueueMessage }>) => {
          for (const m of msgs) sentQueueMessages.push(m.body);
        },
      } as unknown as Queue<HubQueueMessage>,
      AI: {} as Ai,
      RATE_LIMITER: { limit: async () => ({ success: true }) },
      HUB_ENV: "test",
      HUB_ORIGIN,
      HUB_ALLOW_PRIVATE_REPOS: "false",
      HUB_TURNSTILE_TEST_MODE: "true",
      HUB_STAGING_GATE_REQUIRED: "false",
      SESSION_SIGNING_KEY: SIGNING_KEY,
    };
  });

  it("enforces concurrent duplicate settlement idempotency & bucketed SUM invariants", async () => {
    const now = 1_760_000_000_000;
    await seedUser(db, { id: "host-1", githubId: 1001, handle: "host1" });
    await seedUser(db, { id: "alice", githubId: 1002, handle: "alice" });
    await seedUser(db, { id: "bob-skeptic", githubId: 1003, handle: "bobskeptic" });
    await seedSwarm(db, {
      id: "sw-off",
      slug: "official-duel",
      mode: "duel",
      trustTier: "official",
      creatorUserId: "host-1",
      externalRefsJson: JSON.stringify({ par_cost_usd_micros: 2_000_000 }),
    });
    await seedSubmission(db, {
      id: "sub-1",
      swarmId: "sw-off",
      userId: "alice",
      runId: 101,
      costMicros: 400_000, // 20% of Par => efficiency upset (+40)
      diffLines: 50, // small (+15)
      skepticGithubId: 1003,
    });

    const [r1, r2, r3] = await Promise.all([
      settleSubmissionCred(env, "sub-1", {
        nowMs: now,
        cleanZeroRework: true,
        isRecordTakeover: true,
        skepticAction: "defect_catch",
      }),
      settleSubmissionCred(env, "sub-1", {
        nowMs: now,
        cleanZeroRework: true,
        isRecordTakeover: true,
        skepticAction: "defect_catch",
      }),
      settleSubmissionCred(env, "sub-1", {
        nowMs: now,
        cleanZeroRework: true,
        isRecordTakeover: true,
        skepticAction: "defect_catch",
      }),
    ]);

    const totalInserted = [...r1.entries, ...r2.entries, ...r3.entries].filter((e) => e.inserted);
    expect(totalInserted.length).toBe(8); // holdout+upset+takeover + base+cross+clean + skeptic + host

    const alice = await recomputeUserCredBalances(db, "alice", now);
    expect(alice.duelist_cred).toBe(
      CRED_POINTS.DUELIST_HOLDOUT_PASS +
        CRED_POINTS.DUELIST_EFFICIENCY_UPSET +
        CRED_POINTS.DUELIST_RECORD_TAKEOVER,
    );
    expect(alice.builder_cred).toBe(
      CRED_POINTS.BUILDER_CARD_SMALL +
        CRED_POINTS.BUILDER_CROSS_MODEL_BONUS +
        CRED_POINTS.BUILDER_CLEAN_ZERO_REWORK_BONUS,
    );
    expect(alice.total_cred).toBe(125);
    expect(alice.community_cred).toBe(0);

    const bob = await recomputeUserCredBalances(db, "bob-skeptic", now);
    expect(bob.skeptic_cred).toBe(CRED_POINTS.SKEPTIC_DEFECT_CATCH); // +45 (9x rubber-stamp)

    const host = await recomputeUserCredBalances(db, "host-1", now);
    expect(host.host_cred).toBe(CRED_POINTS.HOST_UNIQUE_CONTRIBUTOR);

    await assertLedgerInvariants(db, "alice");
    await assertLedgerInvariants(db, "bob-skeptic");
    await assertLedgerInvariants(db, "host-1");

    // Community tier goes strictly into separate community_cred bucket
    await seedSwarm(db, {
      id: "sw-comm",
      slug: "comm-build",
      mode: "open_build",
      trustTier: "community",
      creatorUserId: "host-1",
    });
    await seedSubmission(db, {
      id: "sub-comm",
      swarmId: "sw-comm",
      userId: "alice",
      runId: 102,
      diffLines: 120, // complex (+35 * 0.25 = 8)
    });
    await settleSubmissionCred(env, "sub-comm", { nowMs: now });
    const aliceAfterComm = await recomputeUserCredBalances(db, "alice", now);
    expect(aliceAfterComm.total_cred).toBe(125);
    expect(aliceAfterComm.community_cred).toBeGreaterThan(0);
    await assertLedgerInvariants(db, "alice");

    // Verify receipt-attested rig_badges_json updated strictly from verified submissions
    const userRow = await db
      .prepare("SELECT rig_badges_json FROM users WHERE id = 'alice'")
      .first<{ rig_badges_json: string }>();
    const badges = JSON.parse(userRow?.rig_badges_json ?? "[]") as string[];
    expect(badges).toContain("ide:vscode");
    expect(badges).toContain("model:gemini-4");
    expect(badges).toContain("harness:cns-cli");
  });

  it("blocks self-dealing, <5-line trivial diffs, and same-model or self-audit Skeptics", async () => {
    const now = 1_760_000_000_000;
    await seedUser(db, { id: "creator", githubId: 2001, handle: "creator" });
    await seedUser(db, { id: "contrib", githubId: 2002, handle: "contrib" });
    await seedSwarm(db, {
      id: "sw-oss",
      slug: "oss-build",
      mode: "open_build",
      trustTier: "verified_oss",
      creatorUserId: "creator",
    });

    // Self-owned PR -> 0 Builder, 0 Host
    await seedSubmission(db, { id: "sub-self", swarmId: "sw-oss", userId: "creator", runId: 201, diffLines: 80 });
    await settleSubmissionCred(env, "sub-self", { nowMs: now, skepticUserId: "creator", skepticAction: "defect_catch" });
    expect((await recomputeUserCredBalances(db, "creator", now)).total_cred).toBe(0);

    // Trivial <5-line diff -> 0 Builder
    await seedSubmission(db, { id: "sub-tiny", swarmId: "sw-oss", userId: "contrib", runId: 202, diffLines: 4 });
    const tinyRes = await settleSubmissionCred(env, "sub-tiny", { nowMs: now, cleanZeroRework: true });
    expect(tinyRes.entries.filter((e) => e.axis === "builder").length).toBe(0);

    // Same-model Skeptic -> 0 Skeptic
    await seedUser(db, { id: "same-sk", githubId: 2003, handle: "samesk" });
    await seedSubmission(db, {
      id: "sub-same-model",
      swarmId: "sw-oss",
      userId: "contrib",
      runId: 203,
      diffLines: 30,
      crossModelDistinct: 0,
      writerFamily: "gemini",
      auditorFamily: "gemini",
    });
    const sameRes = await settleSubmissionCred(env, "sub-same-model", {
      nowMs: now,
      skepticUserId: "same-sk",
      skepticAction: "defect_catch",
    });
    expect(sameRes.entries.filter((e) => e.axis === "skeptic").length).toBe(0);
    expect(computePodiumCred(1, "unranked", 10)).toBe(0);
    expect(computePodiumCred(1, "verified_oss", 5)).toBe(75);
  });

  it("rewards 9x Skeptic defect catch vs rubber stamp, refutation (+75), and scout (+20)", async () => {
    const now = 1_760_000_000_000;
    await seedUser(db, { id: "author", githubId: 3001, handle: "author" });
    await seedUser(db, { id: "sk-stamp", githubId: 3002, handle: "skstamp" });
    await seedUser(db, { id: "sk-catch", githubId: 3003, handle: "skcatch" });
    await seedUser(db, { id: "sk-refute", githubId: 3004, handle: "skrefute" });
    await seedUser(db, { id: "sk-scout", githubId: 3005, handle: "skscout" });
    await seedSwarm(db, { id: "sw-sk", slug: "sk-swarm", mode: "research", trustTier: "official" });

    for (const [subId, runId, skId, action] of [
      ["s-st", 301, "sk-stamp", "rubber_stamp"],
      ["s-ct", 302, "sk-catch", "defect_catch"],
      ["s-rf", 303, "sk-refute", "provisional_refutation"],
      ["s-sc", 304, "sk-scout", "external_scout"],
    ] as const) {
      await seedSubmission(db, { id: subId, swarmId: "sw-sk", userId: "author", runId });
      await settleSubmissionCred(env, subId, { nowMs: now, skepticUserId: skId, skepticAction: action });
    }

    const stamp = await recomputeUserCredBalances(db, "sk-stamp", now);
    const catchBal = await recomputeUserCredBalances(db, "sk-catch", now);
    const refute = await recomputeUserCredBalances(db, "sk-refute", now);
    const scout = await recomputeUserCredBalances(db, "sk-scout", now);

    expect(stamp.skeptic_cred).toBe(5);
    expect(catchBal.skeptic_cred).toBe(45);
    expect(catchBal.skeptic_cred).toBe(stamp.skeptic_cred * 9);
    expect(refute.skeptic_cred).toBe(75);
    expect(scout.skeptic_cred).toBe(20);
  });

  it("holds >60% reciprocal collusion in held_review and caps weekly/monthly Builder Cred", async () => {
    const now = 1_760_000_000_000;
    await seedUser(db, { id: "pair-a", githubId: 4001, handle: "paira" });
    await seedUser(db, { id: "pair-b", githubId: 4002, handle: "pairb" });
    await seedSwarm(db, { id: "sw-ab", slug: "ab-swarm", mode: "open_build", trustTier: "official", creatorUserId: "pair-a" });
    await seedSwarm(db, { id: "sw-ba", slug: "ba-swarm", mode: "open_build", trustTier: "official", creatorUserId: "pair-b" });

    // Direction 1: B builds on A's swarm (one-way => settled)
    await seedSubmission(db, { id: "sub-ab-1", swarmId: "sw-ab", userId: "pair-b", runId: 401, diffLines: 30 });
    const res1 = await settleSubmissionCred(env, "sub-ab-1", { nowMs: now });
    expect(res1.held_for_review).toBe(0);

    // Direction 2: A builds on B's swarm (reciprocal loop, 100% concentration, <3 counterparties => held_review!)
    await seedSubmission(db, { id: "sub-ba-1", swarmId: "sw-ba", userId: "pair-a", runId: 402, diffLines: 30 });
    const res2 = await settleSubmissionCred(env, "sub-ba-1", { nowMs: now });
    expect(res2.held_for_review).toBeGreaterThan(0);
    const heldRows = await db
      .prepare("SELECT settlement_state FROM cred_ledger WHERE submission_id = 'sub-ba-1' AND user_id = 'pair-a'")
      .all<{ settlement_state: string }>();
    expect(heldRows.results.every((r) => r.settlement_state === "held_review")).toBe(true);
    await assertLedgerInvariants(db, "pair-a");

    // Weekly diminishing (0.5x after 5 cards) & monthly 250 cap
    await seedUser(db, { id: "grinder", githubId: 4003, handle: "grinder" });
    await seedSwarm(db, { id: "sw-cap", slug: "cap-swarm", mode: "open_build", trustTier: "official" });
    for (let i = 1; i <= 10; i += 1) {
      await seedSubmission(db, {
        id: `cap-sub-${i}`,
        swarmId: "sw-cap",
        userId: "grinder",
        runId: 410 + i,
        oracle: "lean4_kernel",
        diffLines: 100,
        crossModelDistinct: 0,
      });
      await settleSubmissionCred(env, `cap-sub-${i}`, { nowMs: now + i * 1000, builderCardTier: "hard_proof" });
    }
    const grinder = await recomputeUserCredBalances(db, "grinder", now + 20_000);
    expect(grinder.builder_cred).toBeLessThanOrEqual(CRED_GUARDRAILS.BUILDER_MONTHLY_REPO_CAP);
    expect(grinder.builder_cred).toBe(CRED_GUARDRAILS.BUILDER_MONTHLY_REPO_CAP);
    await assertLedgerInvariants(db, "grinder");
  });

  it("enforces cns:slop circuit-breaker and append-only revokes_entry_id clawbacks", async () => {
    const now = 1_760_000_000_000;
    await seedUser(db, { id: "sloppy", githubId: 5001, handle: "sloppy" });
    await seedSwarm(db, { id: "sw-sl", slug: "sl-swarm", mode: "open_build", trustTier: "official" });
    await seedSubmission(db, { id: "sub-sl", swarmId: "sw-sl", userId: "sloppy", runId: 501, diffLines: 50 });
    const settled = await settleSubmissionCred(env, "sub-sl", { nowMs: now });
    const baseEntry = settled.entries.find((e) => e.event_type === "builder_card_merged");
    expect(baseEntry).toBeDefined();

    // Append-only revocation leaves historical row untouched & SQLite trigger blocks DELETE
    const rev = await revokeCredEntry(env, { entryId: baseEntry!.id, reasonCode: "reverted_pr", nowMs: now + 1000 });
    expect(rev.ok).toBe(true);
    expect(rev.already_revoked).toBe(false);
    await assertLedgerInvariants(db, "sloppy");
    await expect(db.prepare("DELETE FROM cred_ledger WHERE id = ?").bind(baseEntry!.id).run()).rejects.toThrow(/append-only/i);

    const rev2 = await revokeCredEntry(env, { entryId: baseEntry!.id, nowMs: now + 2000 });
    expect(rev2.already_revoked).toBe(true);

    // 3 cns:slop flags -> negative slop_penalty, cooldown set, verified_oss suspended
    const p1 = await applySlopPenalty(env, { userId: "sloppy", idempotencyKey: "slop:1", nowMs: now + 3000 });
    expect(p1.slop_flags_30d).toBe(1);
    expect(p1.verified_oss_suspended).toBe(false);
    const p1Dup = await applySlopPenalty(env, { userId: "sloppy", idempotencyKey: "slop:1", nowMs: now + 3000 });
    expect(p1Dup.duplicate).toBe(true);
    expect(p1Dup.slop_flags_30d).toBe(1);

    await applySlopPenalty(env, { userId: "sloppy", idempotencyKey: "slop:2", nowMs: now + 4000 });
    const p3 = await applySlopPenalty(env, { userId: "sloppy", idempotencyKey: "slop:3", nowMs: now + 5000 });
    expect(p3.slop_flags_30d).toBe(3);
    expect(p3.verified_oss_suspended).toBe(true);
    expect((p3.challenge_cooldown_until ?? 0) > now + 7 * DAY_MS).toBe(true);
    await assertLedgerInvariants(db, "sloppy");
  });

  it("enforces pairwise_votes canonical a < b, self-vote block, eligibility & K-factor decay", async () => {
    const now = 1_760_000_000_000;
    await seedUser(db, { id: "u-a", githubId: 6001, handle: "usera" });
    await seedUser(db, { id: "u-b", githubId: 6002, handle: "userb" });
    await seedUser(db, { id: "voter-1", githubId: 6003, handle: "voter1", tier: "voter_eligible" });
    await seedUser(db, { id: "voter-2", githubId: 6004, handle: "voter2", tier: "voter_eligible" });
    await seedUser(db, { id: "prob", githubId: 6005, handle: "prob", tier: "probationary" });
    await seedSwarm(db, { id: "sw-jam", slug: "game-jam", mode: "game_jam", evaluatorKind: "pairwise_jury" });
    await seedSubmission(db, { id: "sub-aaa", swarmId: "sw-jam", userId: "u-a", runId: 601 });
    await seedSubmission(db, { id: "sub-zzz", swarmId: "sw-jam", userId: "u-b", runId: 602 });

    // Self-vote blocked
    const selfVote = await submitPairwiseVote(env, {
      swarmId: "sw-jam",
      submissionAId: "sub-aaa",
      submissionBId: "sub-zzz",
      voterUserId: "u-a",
      winner: "a",
      nowMs: now,
    });
    expect(selfVote.ok).toBe(false);
    expect(selfVote.status).toBe(403);

    // Probationary voter blocked
    const probVote = await submitPairwiseVote(env, {
      swarmId: "sw-jam",
      submissionAId: "sub-aaa",
      submissionBId: "sub-zzz",
      voterUserId: "prob",
      winner: "a",
      nowMs: now,
    });
    expect(probVote.ok).toBe(false);
    expect(probVote.error).toBe("voter_ineligible");

    // Reversed order canonicalized: sub-zzz / sub-aaa + winner 'a' => stored as sub-aaa / sub-zzz + winner 'b'
    const v1 = await submitPairwiseVote(env, {
      swarmId: "sw-jam",
      submissionAId: "sub-zzz",
      submissionBId: "sub-aaa",
      voterUserId: "voter-1",
      winner: "a",
      nowMs: now,
    });
    expect(v1.ok).toBe(true);
    expect(v1.submission_a_id).toBe("sub-aaa");
    expect(v1.submission_b_id).toBe("sub-zzz");
    expect(v1.winner).toBe("b");
    expect(v1.k_eff).toBe(32);

    // Duplicate vote rejected
    const dup = await submitPairwiseVote(env, {
      swarmId: "sw-jam",
      submissionAId: "sub-aaa",
      submissionBId: "sub-zzz",
      voterUserId: "voter-1",
      winner: "b",
      nowMs: now + 1000,
    });
    expect(dup.ok).toBe(false);
    expect(dup.status).toBe(409);

    // Second voter gets decayed K_eff = 32 / (1 + 1) = 16
    const v2 = await submitPairwiseVote(env, {
      swarmId: "sw-jam",
      submissionAId: "sub-aaa",
      submissionBId: "sub-zzz",
      voterUserId: "voter-2",
      winner: "a",
      nowMs: now + 2000,
    });
    expect(v2.ok).toBe(true);
    expect(v2.pair_matches_30d).toBe(1);
    expect(v2.k_eff).toBe(16);
  });

  it("fires Notable Results on #1 takeover & <=25% Par upset while staying silent on provisional", async () => {
    const now = 1_760_000_000_000;
    await seedUser(db, { id: "par-bot", githubId: 7000, handle: "parbot", isParBot: 1 });
    await seedUser(db, { id: "challenger", githubId: 7001, handle: "challenger" });
    await seedSwarm(db, {
      id: "sw-notable",
      slug: "notable-duel",
      mode: "duel",
      evaluatorKind: "bot_tournament",
      metricDirection: "maximize",
    });
    await seedSubmission(db, {
      id: "sub-par",
      swarmId: "sw-notable",
      userId: "par-bot",
      runId: 700,
      metric: 70,
      costMicros: 4_000_000,
      weightClass: "efficiency",
    });
    await seedSubmission(db, {
      id: "sub-prov",
      swarmId: "sw-notable",
      userId: "challenger",
      runId: 701,
      status: "provisional",
      metric: 99,
      costMicros: 200_000,
      weightClass: "efficiency",
    });

    // Must stay silent on provisional
    const provRes = await detectAndRecordNotableResults(env, "sub-prov", { nowMs: now });
    expect(provRes.recorded.length).toBe(0);
    expect(sentQueueMessages.length).toBe(0);

    // Verified #1 takeover + 5% Par efficiency upset + bot match highlight
    await seedSubmission(db, {
      id: "sub-hero",
      swarmId: "sw-notable",
      userId: "challenger",
      runId: 702,
      status: "verified",
      metric: 95,
      costMicros: 500_000, // 12.5% of $4.00 Par
      weightClass: "efficiency",
      replayKey: "replays/702.json",
    });
    const heroRes = await detectAndRecordNotableResults(env, "sub-hero", { nowMs: now });
    const kinds = heroRes.recorded.map((r) => r.kind);
    expect(kinds).toContain("record_broken");
    expect(kinds).toContain("efficiency_upset");
    expect(kinds).toContain("bot_match_of_the_day");
    expect(sentQueueMessages.length).toBe(heroRes.recorded.length);
    expect(sentQueueMessages.every((m) => m.kind === "render_og_png")).toBe(true);

    // Idempotent second call creates 0 duplicates
    const heroDup = await detectAndRecordNotableResults(env, "sub-hero", { nowMs: now });
    expect(heroDup.recorded.length).toBe(0);

    // Public routes: leaderboards, highlights, user profile, pairwise-votes HTTP guard
    await settleSubmissionCred(env, "sub-hero", { nowMs: now, isRecordTakeover: true });

    const lbRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?axis=overall&window=season0`),
      env,
      "/api/v1/leaderboards",
    );
    expect(lbRes.status).toBe(200);
    const lbData = (await lbRes.json()) as { ok: boolean; entries: Array<{ handle: string; total_cred: number }> };
    expect(lbData.ok).toBe(true);
    expect(lbData.entries[0]?.handle).toBe("challenger");

    const hlRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/highlights?featured=true`),
      env,
      "/api/v1/highlights",
    );
    expect(hlRes.status).toBe(200);
    const hlData = (await hlRes.json()) as { highlights: Array<{ id: string }> };
    expect(hlData.highlights.length).toBeGreaterThanOrEqual(2);

    // Auto-enqueue into broadcast_queue fires on eligible official notable results (unique_entrants >= 3).
    await seedUser(db, { id: "entrant-a", githubId: 9101, handle: "entrantA" });
    await seedUser(db, { id: "entrant-b", githubId: 9102, handle: "entrantB" });
    await seedUser(db, { id: "entrant-c", githubId: 9103, handle: "entrantC" });
    await seedSwarm(db, { id: "sw-bc-auto", slug: "bc-auto", mode: "duel", trustTier: "official", metricDirection: "maximize" });
    await seedSubmission(db, { id: "sub-bc-1", swarmId: "sw-bc-auto", userId: "entrant-a", runId: 901, status: "verified", metric: 10 });
    await seedSubmission(db, { id: "sub-bc-2", swarmId: "sw-bc-auto", userId: "entrant-b", runId: 902, status: "verified", metric: 20 });
    await seedSubmission(db, { id: "sub-bc-3", swarmId: "sw-bc-auto", userId: "entrant-c", runId: 903, status: "verified", metric: 30 });
    await detectAndRecordNotableResults(env, "sub-bc-3", { nowMs: now });
    const queuedRow = await db
      .prepare("SELECT status, channel FROM broadcast_queue LIMIT 1")
      .first<{ status: string; channel: string }>();
    expect(queuedRow).not.toBeNull();
    expect(queuedRow?.channel).toBe("x_grokbot");

    const detailRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/highlights/${hlData.highlights[0]!.id}`),
      env,
      `/api/v1/highlights/${hlData.highlights[0]!.id}`,
    );
    expect(detailRes.status).toBe(200);

    const userRes = await handleUsersRoute(
      new Request(`${HUB_ORIGIN}/api/v1/users/challenger`),
      env,
      "/api/v1/users/challenger",
    );
    expect(userRes.status).toBe(200);
    const userData = (await userRes.json()) as { user: { handle: string; community_cred: number }; recent_submissions: unknown[] };
    expect(userData.user.handle).toBe("challenger");
    expect(userData.recent_submissions.length).toBe(1);

    // Authenticated POST /api/v1/swarms/:id/pairwise-votes requires CSRF + Turnstile
    await seedUser(db, { id: "http-voter", githubId: 7009, handle: "httpvoter", tier: "voter_eligible" });
    const session = await createSession(db, "http-voter", SIGNING_KEY, Date.now());
    const unauthVote = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms/notable-duel/pairwise-votes`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: HUB_ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({
          submission_a_id: "sub-par",
          submission_b_id: "sub-hero",
          winner: "b",
          turnstile_token: "1x00000000000000000000AA",
        }),
      }),
      env,
      "/api/v1/swarms/notable-duel/pairwise-votes",
    );
    expect(unauthVote.status).toBe(401);

    const okVote = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms/notable-duel/pairwise-votes`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: HUB_ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: `__Host-cns_hub_sid=${session.sessionId}`,
          "X-Hub-CSRF": session.csrfToken,
        },
        body: JSON.stringify({
          submission_a_id: "sub-par",
          submission_b_id: "sub-hero",
          winner: "b",
          turnstile_token: "1x00000000000000000000AA",
        }),
      }),
      env,
      "/api/v1/swarms/notable-duel/pairwise-votes",
    );
    expect(okVote.status).toBe(201);
  });
});
