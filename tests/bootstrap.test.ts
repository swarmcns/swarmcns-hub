// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { purgeExpiredOperationalRows } from "../src/db/client";
import { scanSourceText } from "../scripts/lint-invariants.mjs";
import { bundleWorkerWithWasm } from "./helpers/bundleWorker";
import { applyAllMigrations } from "./helpers/migrations";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(REPO_ROOT, "public");

const EXPECTED_TABLES = [
  "users",
  "sessions",
  "swarms",
  "swarm_votes",
  "submissions",
  "cred_ledger",
  "notable_results",
  "pairwise_votes",
  "moderation_log",
  "bounties",
  "webhook_deliveries",
  "tournament_matches",
  "broadcast_queue",
  "external_solution_claims",
  "provisional_challenges",
  "system_flags",
  "admin_audit_log",
  "steward_roles",
  "rotation_schedule",
  "cron_runs",
  // Wave 2 hyperscale tables & FTS5 virtual tables (migrations/0003_wave2_hyperscale_counters_fts5.sql)
  "counter_shards",
  "leaderboard_rollups",
  "rig_rollups",
  "rollup_watermarks",
  "abuse_steward_holds",
  "swarms_fts",
  "users_fts",
  // Wave 3 batched heats & federated quorum tables (migrations/0004_wave3_batch_heats_and_quorum.sql)
  "batch_heats",
  "federated_operators",
  "federated_quorum_votes",
];

const COMPOSITE_INDEX_CHECKS: Array<{ index: string; sql: string }> = [
  {
    index: "idx_swarms_status_popular",
    sql: "SELECT id FROM swarms WHERE status = 'active' ORDER BY vote_count DESC, created_at DESC LIMIT 20",
  },
  {
    index: "idx_swarms_status_mode_pop",
    sql: "SELECT id FROM swarms WHERE status = 'active' AND mode = 'duel' ORDER BY vote_count DESC LIMIT 20",
  },
  {
    index: "idx_swarms_oracle_lane",
    sql: "SELECT id FROM swarms WHERE status = 'active' AND verification_oracle = 'lean4_kernel' AND editorial_lane = 'frontier_curated' ORDER BY vote_count DESC LIMIT 20",
  },
  {
    index: "idx_swarms_status_bounty",
    sql: "SELECT id FROM swarms WHERE status = 'active' AND has_bounty = 1 ORDER BY bounty_usd_cents DESC, vote_count DESC LIMIT 20",
  },
  {
    index: "idx_swarms_cron_sync",
    sql: "SELECT id FROM swarms WHERE status = 'active' ORDER BY synced_at ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_total",
    sql: "SELECT id FROM users WHERE eligibility_tier = 'ranked_eligible' ORDER BY total_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_sub_swarm_bracket_desc",
    sql: "SELECT id FROM submissions WHERE swarm_id = 'sw1' AND weight_class = 'open' AND status = 'verified' ORDER BY primary_metric_value DESC LIMIT 50",
  },
  {
    index: "idx_sub_swarm_bracket_asc",
    sql: "SELECT id FROM submissions WHERE swarm_id = 'sw1' AND weight_class = 'efficiency' AND status = 'verified' ORDER BY primary_metric_value ASC LIMIT 50",
  },
  {
    index: "idx_sub_provisional_exp",
    sql: "SELECT id FROM submissions WHERE status = 'provisional' ORDER BY provisional_expires_at ASC LIMIT 50",
  },
  {
    index: "idx_cred_user_recent",
    sql: "SELECT id FROM cred_ledger WHERE user_id = 'u1' ORDER BY created_at DESC LIMIT 50",
  },
  {
    index: "idx_cred_collusion",
    sql: "SELECT id FROM cred_ledger WHERE user_id = 'u1' AND counterparty_user_id = 'u2' ORDER BY created_at DESC LIMIT 50",
  },
  {
    index: "idx_notable_featured",
    sql: "SELECT id FROM notable_results ORDER BY is_featured DESC, created_at DESC LIMIT 20",
  },
  {
    index: "idx_matches_swarm_round",
    sql: "SELECT id FROM tournament_matches WHERE swarm_id = 'sw1' AND epoch_pack_id = 'E01' ORDER BY round_number DESC LIMIT 50",
  },
  {
    index: "idx_broadcast_status_chan",
    sql: "SELECT id FROM broadcast_queue WHERE channel = 'x_grokbot' AND status = 'approved' ORDER BY created_at ASC LIMIT 10",
  },
  {
    index: "idx_ext_claims_swarm",
    sql: "SELECT id FROM external_solution_claims WHERE swarm_id = 'sw1' AND status = 'pending'",
  },
  {
    index: "idx_prov_chal_sub",
    sql: "SELECT id FROM provisional_challenges WHERE submission_id = 'sub1' AND status = 'open'",
  },
  // Wave 1 composite covering indexes (migrations/0002_wave1_indexes_and_uniqueness.sql)
  {
    index: "idx_cred_user_bucket_state_axis",
    sql: "SELECT axis, SUM(delta) FROM cred_ledger WHERE user_id = 'u1' AND bucket = 'ranked' AND settlement_state = 'settled' GROUP BY axis",
  },
  {
    index: "idx_cred_user_swarm_axis_created",
    sql: "SELECT id FROM cred_ledger WHERE user_id = 'u1' AND swarm_id = 'sw1' AND axis = 'duelist' ORDER BY created_at DESC LIMIT 50",
  },
  {
    index: "idx_sub_swarm_status_user",
    sql: "SELECT user_id FROM submissions WHERE swarm_id = 'sw1' AND status = 'verified' ORDER BY user_id ASC LIMIT 50",
  },
  {
    index: "idx_sub_user_status",
    sql: "SELECT id FROM submissions WHERE user_id = 'u1' AND status = 'verified' LIMIT 50",
  },
  {
    index: "idx_swarm_votes_user_created",
    sql: "SELECT swarm_id FROM swarm_votes WHERE user_id = 'u1' ORDER BY created_at DESC LIMIT 50",
  },
  {
    index: "idx_swarms_creator_status_created",
    sql: "SELECT id FROM swarms WHERE creator_user_id = 'u1' AND status = 'moderating' AND created_at >= 1000 ORDER BY created_at DESC LIMIT 20",
  },
  // Wave 2 per-axis global leaderboard indexes (migrations/0003_wave2_hyperscale_counters_fts5.sql)
  {
    index: "idx_users_lb_overall",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state = 'active' ORDER BY total_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_duelist",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state = 'active' ORDER BY duelist_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_builder",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state = 'active' ORDER BY builder_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_skeptic",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state = 'active' ORDER BY skeptic_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_host",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state = 'active' ORDER BY host_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_nonsusp_overall",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state != 'suspended' ORDER BY total_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_nonsusp_duelist",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state != 'suspended' ORDER BY duelist_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_nonsusp_builder",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state != 'suspended' ORDER BY builder_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_nonsusp_skeptic",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state != 'suspended' ORDER BY skeptic_cred DESC, id ASC LIMIT 50",
  },
  {
    index: "idx_users_lb_nonsusp_host",
    sql: "SELECT id FROM users WHERE is_par_bot = 0 AND account_state != 'suspended' ORDER BY host_cred DESC, id ASC LIMIT 50",
  },
  // Wave 3 batched heats & federated quorum indexes (migrations/0004_wave3_batch_heats_and_quorum.sql)
  {
    index: "idx_batch_heats_swarm_attested",
    sql: "SELECT heat_id FROM batch_heats WHERE swarm_id = 'sw1' ORDER BY attested_at DESC LIMIT 20",
  },
  {
    index: "idx_batch_heats_swarm_epoch",
    sql: "SELECT heat_id FROM batch_heats WHERE swarm_id = 'sw1' AND epoch_pack_id = 'E01' ORDER BY attested_at DESC LIMIT 20",
  },
  {
    index: "idx_batch_heats_merkle",
    sql: "SELECT heat_id FROM batch_heats WHERE merkle_root = 'abc'",
  },
  {
    index: "idx_fed_ops_status",
    sql: "SELECT operator_id FROM federated_operators WHERE status = 'active' ORDER BY operator_id ASC LIMIT 50",
  },
  {
    index: "idx_fed_quorum_digest_state",
    sql: "SELECT operator_id, verdict FROM federated_quorum_votes WHERE submission_digest = 'abc' AND quorum_state = 'pending'",
  },
  {
    index: "idx_fed_quorum_swarm_created",
    sql: "SELECT submission_digest FROM federated_quorum_votes WHERE swarm_id = 'sw1' ORDER BY created_at DESC LIMIT 50",
  },
  {
    index: "idx_fed_quorum_operator_created",
    sql: "SELECT submission_digest FROM federated_quorum_votes WHERE operator_id = 'op1' ORDER BY created_at DESC LIMIT 50",
  },
  {
    index: "idx_fed_quorum_attestation",
    sql: "SELECT submission_digest FROM federated_quorum_votes WHERE attestation_sha256 = 'abc'",
  },
  {
    index: "idx_sub_batch_heat",
    sql: "SELECT id FROM submissions WHERE batch_heat_id = 'heat-1'",
  },
  {
    index: "idx_sub_swarm_pr_commit",
    sql: "SELECT id FROM submissions WHERE swarm_id = 'sw1' AND pr_number = 1 AND commit_sha = 'abc'",
  },
];

describe("swarmcns-hub bootstrap (real Miniflare D1 + R2)", () => {
  let mf: Miniflare;
  let db: D1Database;
  let r2: R2Bucket;

  beforeAll(async () => {
    const bundled = await bundleWorkerWithWasm(REPO_ROOT);

    mf = new Miniflare({
      modules: bundled.modules,
      modulesRoot: bundled.modulesRoot,
      compatibilityDate: "2026-07-08",
      bindings: {
        HUB_ENV: "test",
        HUB_ORIGIN: "http://127.0.0.1:8787",
        HUB_ALLOW_PRIVATE_REPOS: "false",
        HUB_TURNSTILE_TEST_MODE: "true",
        HUB_STAGING_GATE_REQUIRED: "false",
      },
      d1Databases: {
        DB: "swarmcns-hub-test-db",
      },
      r2Buckets: {
        ARTIFACTS: "swarmcns-hub-test-artifacts",
      },
      queueProducers: {
        HUB_SYNC_QUEUE: "swarmcns-hub-sync-test",
      },
      assets: {
        directory: PUBLIC_DIR,
        binding: "ASSETS",
        routerConfig: {
          has_user_worker: true,
          invoke_user_worker_ahead_of_assets: false,
          static_routing: {
            user_worker: [
              "/api/*",
              "/auth/*",
              "/og/*",
              "/u/*/badge.svg",
              "/feed.atom",
              "/h/*",
              "/s/*",
              "/@*",
            ],
          },
        },
        assetConfig: {
          not_found_handling: "single-page-application",
        },
      },
    });

    db = await mf.getD1Database("DB");
    r2 = await mf.getR2Bucket("ARTIFACTS");

    const applied = await applyAllMigrations(db, REPO_ROOT);
    expect(applied).toContain("0001_init.sql");
    expect(applied).toContain("0002_wave1_indexes_and_uniqueness.sql");
    expect(applied).toContain("0003_wave2_hyperscale_counters_fts5.sql");
    expect(applied).toContain("0004_wave3_batch_heats_and_quorum.sql");
  });

  afterAll(async () => {
    if (mf) {
      await mf.dispose();
    }
  });

  it("creates all physical SQLite tables (including Wave 2 & FTS5) and seeds default system_flags", async () => {
    const tables = await db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC")
      .all<{ name: string }>();
    const names = tables.results.map((r) => r.name);
    for (const expected of EXPECTED_TABLES) {
      expect(names).toContain(expected);
    }

    const flagRow = await db
      .prepare("SELECT value_json FROM system_flags WHERE key = ?")
      .bind("broadcast_mode")
      .first<{ value_json: string }>();
    expect(flagRow).not.toBeNull();
    expect(JSON.parse(flagRow!.value_json)).toBe("approval_required");
  });

  it("enforces foreign keys, CHECK constraints, UNIQUE constraints, and append-only triggers", async () => {
    // Foreign key violation: session for missing user
    await expect(
      db
        .prepare("INSERT INTO sessions (token_hash, user_id, csrf_secret_hash, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, 1, 1, 2)")
        .bind("tok-orphan", "missing-user", "csrf-1")
        .run(),
    ).rejects.toThrow();

    // Valid user with shadow_unclaimed default
    await db
      .prepare("INSERT INTO users (id, github_id, handle, created_at, updated_at) VALUES (?, ?, ?, 1, 1)")
      .bind("u1", 1001, "AliceDev")
      .run();
    const userRow = await db
      .prepare("SELECT account_state FROM users WHERE id = ?")
      .bind("u1")
      .first<{ account_state: string }>();
    expect(userRow?.account_state).toBe("shadow_unclaimed");

    // CHECK violation on moderation_log.visibility
    await expect(
      db
        .prepare("INSERT INTO moderation_log (id, target_type, target_id, action, visibility, actor_type, created_at) VALUES (?, 'swarm', 's1', 'approve', 'invalid_vis', 'system', 1)")
        .bind("ml-bad")
        .run(),
    ).rejects.toThrow();

    // Default visibility must be admin_only (PRIV-06 fail-closed)
    await db
      .prepare("INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, created_at) VALUES (?, 'swarm', 's1', 'abuse_report', 'user', 1)")
      .bind("ml-default")
      .run();
    const modRow = await db
      .prepare("SELECT visibility FROM moderation_log WHERE id = ?")
      .bind("ml-default")
      .first<{ visibility: string }>();
    expect(modRow?.visibility).toBe("admin_only");

    // Append-only trigger blocks DELETE on cred_ledger
    await db
      .prepare("INSERT INTO cred_ledger (id, user_id, bucket, axis, event_type, delta, idempotency_key, entry_hash, created_at) VALUES (?, 'u1', 'ranked', 'builder', 'verified_pr_merge', 15, 'idem-1', 'hash-1', 1)")
      .bind("cl-1")
      .run();
    await expect(
      db.prepare("DELETE FROM cred_ledger WHERE id = ?").bind("cl-1").run(),
    ).rejects.toThrow(/append-only/i);
  });

  it("uses every required composite index in EXPLAIN QUERY PLAN", async () => {
    const idxRows = await db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'")
      .all<{ name: string }>();
    const idxNames = idxRows.results.map((r) => r.name);

    for (const check of COMPOSITE_INDEX_CHECKS) {
      expect(idxNames, `Missing index definition: ${check.index}`).toContain(check.index);

      const plan = await db.prepare(`EXPLAIN QUERY PLAN ${check.sql}`).all<{ detail: string }>();
      const details = plan.results.map((r) => r.detail).join(" | ");
      expect(details, `Expected index search without temp sort for: ${check.sql}`).not.toContain("TEMP B-TREE");
      expect(details, `Expected index plan (not bare table scan) for: ${check.sql}`).toMatch(/USING (?:COVERING )?INDEX/);

      // SQLite may reverse-scan either index of the symmetric ASC/DESC pair on submissions.
      const acceptable =
        check.index === "idx_sub_swarm_bracket_desc" || check.index === "idx_sub_swarm_bracket_asc"
          ? ["idx_sub_swarm_bracket_desc", "idx_sub_swarm_bracket_asc"]
          : [check.index];
      expect(
        acceptable.some((name) => details.includes(name)),
        `Expected one of ${acceptable.join(", ")} in plan for: ${check.sql} (got: ${details})`,
      ).toBe(true);

      // Also verify the exact named index serves the query with zero temp B-tree sort.
      const forcedSql = check.sql.replace(/\bFROM\s+(\w+)\b/, `FROM $1 INDEXED BY ${check.index}`);
      const forcedPlan = await db.prepare(`EXPLAIN QUERY PLAN ${forcedSql}`).all<{ detail: string }>();
      const forcedDetails = forcedPlan.results.map((r) => r.detail).join(" | ");
      expect(forcedDetails, `Expected ${check.index} in forced plan for: ${forcedSql}`).toContain(check.index);
      expect(forcedDetails, `Unexpected TEMP B-TREE with ${check.index}: ${forcedSql}`).not.toContain("TEMP B-TREE");
    }

    expect(idxNames, "Missing partial unique index: idx_modlog_abuse_report_unique").toContain(
      "idx_modlog_abuse_report_unique",
    );
  });

  it("enforces idx_modlog_abuse_report_unique only for non-null abuse_report actors", async () => {
    await db.batch([
      db
        .prepare("INSERT OR IGNORE INTO users (id, github_id, handle, created_at, updated_at) VALUES (?, ?, ?, 1, 1)")
        .bind("u-mod-1", 2001, "ModActorOne"),
      db
        .prepare("INSERT OR IGNORE INTO users (id, github_id, handle, created_at, updated_at) VALUES (?, ?, ?, 1, 1)")
        .bind("u-mod-2", 2002, "ModActorTwo"),
    ]);

    // First abuse_report by u-mod-1 on sw-uniq-1 succeeds
    await db
      .prepare(
        "INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, actor_user_id, created_at) VALUES (?, 'swarm', 'sw-uniq-1', 'abuse_report', 'user', ?, 1)",
      )
      .bind("ml-ar-1", "u-mod-1")
      .run();

    // Duplicate abuse_report by same actor on same target is rejected
    await expect(
      db
        .prepare(
          "INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, actor_user_id, created_at) VALUES (?, 'swarm', 'sw-uniq-1', 'abuse_report', 'user', ?, 2)",
        )
        .bind("ml-ar-dup", "u-mod-1")
        .run(),
    ).rejects.toThrow(/UNIQUE/i);

    // Different actor on same target succeeds
    await db
      .prepare(
        "INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, actor_user_id, created_at) VALUES (?, 'swarm', 'sw-uniq-1', 'abuse_report', 'user', ?, 3)",
      )
      .bind("ml-ar-2", "u-mod-2")
      .run();

    // Multiple NULL actor_user_id abuse_report rows are allowed
    await db
      .prepare(
        "INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, actor_user_id, created_at) VALUES (?, 'swarm', 'sw-uniq-1', 'abuse_report', 'system', NULL, 4)",
      )
      .bind("ml-ar-null-1")
      .run();
    await db
      .prepare(
        "INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, actor_user_id, created_at) VALUES (?, 'swarm', 'sw-uniq-1', 'abuse_report', 'system', NULL, 5)",
      )
      .bind("ml-ar-null-2")
      .run();

    // Multiple non-abuse_report actions by the same actor on the same target are allowed
    await db.batch([
      db
        .prepare(
          "INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, actor_user_id, created_at) VALUES (?, 'swarm', 'sw-uniq-1', 'approve', 'steward', ?, 6)",
        )
        .bind("ml-ap-1", "u-mod-1"),
      db
        .prepare(
          "INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, actor_user_id, created_at) VALUES (?, 'swarm', 'sw-uniq-1', 'approve', 'steward', ?, 7)",
        )
        .bind("ml-ap-2", "u-mod-1"),
      db
        .prepare(
          "INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, actor_user_id, created_at) VALUES (?, 'swarm', 'sw-uniq-1', 'ai_flag', 'system', ?, 8)",
        )
        .bind("ml-ai-1", "u-mod-1"),
      db
        .prepare(
          "INSERT INTO moderation_log (id, target_type, target_id, action, actor_type, actor_user_id, created_at) VALUES (?, 'swarm', 'sw-uniq-1', 'ai_flag', 'system', ?, 9)",
        )
        .bind("ml-ai-2", "u-mod-1"),
    ]);
  });

  it("purges expired sessions and webhook_deliveries in bounded batches while preserving unexpired rows", async () => {
    const nowMs = 1_700_000_000_000;
    await db
      .prepare("INSERT OR IGNORE INTO users (id, github_id, handle, created_at, updated_at) VALUES (?, ?, ?, 1, 1)")
      .bind("u-purge-1", 3001, "PurgeUser")
      .run();

    await db.batch([
      db
        .prepare(
          "INSERT INTO sessions (token_hash, user_id, csrf_secret_hash, created_at, last_seen_at, expires_at) VALUES (?, 'u-purge-1', 'c1', 1, 1, ?)",
        )
        .bind("s-exp-1", nowMs - 2_000),
      db
        .prepare(
          "INSERT INTO sessions (token_hash, user_id, csrf_secret_hash, created_at, last_seen_at, expires_at) VALUES (?, 'u-purge-1', 'c2', 1, 1, ?)",
        )
        .bind("s-exp-2", nowMs - 1_000),
      db
        .prepare(
          "INSERT INTO sessions (token_hash, user_id, csrf_secret_hash, created_at, last_seen_at, expires_at) VALUES (?, 'u-purge-1', 'c3', 1, 1, ?)",
        )
        .bind("s-exp-boundary", nowMs),
      db
        .prepare(
          "INSERT INTO sessions (token_hash, user_id, csrf_secret_hash, created_at, last_seen_at, expires_at) VALUES (?, 'u-purge-1', 'c4', 1, 1, ?)",
        )
        .bind("s-live-1", nowMs + 60_000),
      db
        .prepare(
          "INSERT INTO webhook_deliveries (delivery_key, source, status, received_at, expires_at) VALUES (?, 'oidc', 'ok', 1, ?)",
        )
        .bind("wh-exp-1", nowMs - 2_000),
      db
        .prepare(
          "INSERT INTO webhook_deliveries (delivery_key, source, status, received_at, expires_at) VALUES (?, 'oidc', 'ok', 1, ?)",
        )
        .bind("wh-exp-2", nowMs - 1_000),
      db
        .prepare(
          "INSERT INTO webhook_deliveries (delivery_key, source, status, received_at, expires_at) VALUES (?, 'github', 'ok', 1, ?)",
        )
        .bind("wh-exp-boundary", nowMs),
      db
        .prepare(
          "INSERT INTO webhook_deliveries (delivery_key, source, status, received_at, expires_at) VALUES (?, 'github', 'ok', 1, ?)",
        )
        .bind("wh-live-1", nowMs + 60_000),
    ]);

    const firstBatch = await purgeExpiredOperationalRows(db, nowMs, { batchLimit: 2 });
    expect(firstBatch).toEqual({
      expired_sessions_deleted: 2,
      expired_webhook_deliveries_deleted: 2,
    });

    const secondBatch = await purgeExpiredOperationalRows(db, nowMs, { batchLimit: 10 });
    expect(secondBatch).toEqual({
      expired_sessions_deleted: 1,
      expired_webhook_deliveries_deleted: 1,
    });

    const remainingSessions = await db
      .prepare("SELECT token_hash FROM sessions ORDER BY token_hash ASC")
      .all<{ token_hash: string }>();
    expect(remainingSessions.results.map((r) => r.token_hash)).toEqual(["s-live-1"]);

    const remainingWebhooks = await db
      .prepare("SELECT delivery_key FROM webhook_deliveries ORDER BY delivery_key ASC")
      .all<{ delivery_key: string }>();
    expect(remainingWebhooks.results.map((r) => r.delivery_key)).toEqual(["wh-live-1"]);

    await expect(purgeExpiredOperationalRows(db, nowMs, { batchLimit: 0 })).rejects.toThrow(/batchLimit/i);
  });

  it("stores and reads artifacts in real local R2", async () => {
    const key = "smoke/bootstrap.json";
    const payload = JSON.stringify({ ok: true, source: "miniflare-r2" });
    await r2.put(key, payload, { httpMetadata: { contentType: "application/json" } });
    const obj = await r2.get(key);
    expect(obj).not.toBeNull();
    expect(await obj!.text()).toBe(payload);
  });

  it("serves /api/v1/health, /api/v1/runtime-status, 404 JSON, and ASSETS fallback", async () => {
    const healthRes = await mf.dispatchFetch("http://127.0.0.1:8787/api/v1/health");
    expect(healthRes.status).toBe(200);
    const health = (await healthRes.json()) as { ok: boolean; db: string; env: string; service: string };
    expect(health.ok).toBe(true);
    expect(health.service).toBe("swarmcns-hub");
    expect(health.db).toBe("ok");
    expect(health.env).toBe("test");

    const statusRes = await mf.dispatchFetch("http://127.0.0.1:8787/api/v1/runtime-status");
    expect(statusRes.status).toBe(200);
    const status = (await statusRes.json()) as { ok: boolean; flags: { broadcast_mode: string; auto_merge_paused: boolean } };
    expect(status.ok).toBe(true);
    expect(status.flags.broadcast_mode).toBe("approval_required");
    expect(status.flags.auto_merge_paused).toBe(false);

    const missingApi = await mf.dispatchFetch("http://127.0.0.1:8787/api/v1/does-not-exist");
    expect(missingApi.status).toBe(404);

    const homeRes = await mf.dispatchFetch("http://127.0.0.1:8787/");
    expect(homeRes.status).toBe(200);
    const html = await homeRes.text();
    expect(html).toContain("SwarmCNS");
  });

  it("lint-invariants rejects forbidden patterns and accepts valid Worker code", () => {
    const sqlTemplate = scanSourceText("src/bad.ts", "db.prepare(`SELECT * FROM users WHERE id = '${id}'`);");
    expect(sqlTemplate.some((v) => v.rule === "no-sql-interpolation")).toBe(true);

    const sqlConcat = scanSourceText("src/bad.ts", 'db.prepare("SELECT * FROM users WHERE id = " + id);');
    expect(sqlConcat.some((v) => v.rule === "no-sql-interpolation")).toBe(true);

    const badFetch = scanSourceText("src/bad.ts", 'export async function run() { return fetch("https://evil.example"); }');
    expect(badFetch.some((v) => v.rule === "no-unallowlisted-fetch")).toBe(true);

    const goodHubFetch = scanSourceText("src/lib/hubFetch.ts", 'export async function run(u: string) { return fetch(u); }');
    expect(goodHubFetch).toHaveLength(0);

    const goodAssetsAndHandler = scanSourceText(
      "src/good.ts",
      'export default { async fetch(req: Request, env: { ASSETS: Fetcher; DB: D1Database }) { await env.DB.prepare("SELECT 1 WHERE id = ?").bind(1).first(); return env.ASSETS.fetch(req); } };',
    );
    expect(goodAssetsAndHandler).toHaveLength(0);

    const badSinks = scanSourceText(
      "src/ui.ts",
      "el.innerHTML = x; el.outerHTML = y; document.write(z); const p = { dangerouslySetInnerHTML: {} };",
    );
    expect(badSinks.filter((v) => v.rule === "no-dom-html-sink").length).toBeGreaterThanOrEqual(4);

    const badHtml = scanSourceText("public/bad.html", '<button onclick="alert(1)">x</button><script>alert(1)</script>');
    expect(badHtml.filter((v) => v.rule === "no-inline-script").length).toBe(2);

    const goodHtml = scanSourceText("public/good.html", '<script src="/app.js" defer></script><p>one=two</p>');
    expect(goodHtml).toHaveLength(0);

    const cliOut = execFileSync(process.execPath, [path.join(REPO_ROOT, "scripts", "lint-invariants.mjs")], {
      encoding: "utf8",
    });
    expect(cliOut).toContain("PASS");
  });
});
