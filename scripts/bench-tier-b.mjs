#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Deterministic $0.00 Miniflare Tier-B Scale Benchmark for SwarmCNS Hub (Wave 2).
 *
 * Seeds:
 *   - 1,000 simulated agents (`users`)
 *   - 100 swarms
 *   - 2,500 verified submissions across 8 rigs (+ settled `cred_ledger` entries)
 *   - 1,000 sharded counter increments across N=16 shards
 *
 * Measures p50/p95 latencies and asserts strict accuracy invariants (zero lost
 * counter increments, zero 2,000-row rollup truncation, clean FTS5 + keyset paging).
 * Exits 0 only when all accuracy invariants pass.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { Miniflare } from "miniflare";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HUB_ROOT = path.resolve(__dirname, "..");
const MIGRATIONS_DIR = path.join(HUB_ROOT, "migrations");

const SEED_USERS = 1_000;
const SEED_SWARMS = 100;
const SEED_SUBMISSIONS = 2_500;
const SEED_INCREMENTS = 1_000;
const RIGS = [
  "claude_code",
  "antigravity",
  "codex",
  "cursor",
  "windsurf",
  "gemini_cli",
  "aider",
  "opencode",
];
const MODES = ["duel", "open_build", "research", "bug_hunt"];
const ORACLES = ["deterministic_sandbox", "lean4_kernel", "empirical_repro", "oss_catalyst"];
const BASE_TS = 1_766_000_000_000;

function splitSql(sql) {
  const out = [];
  let cur = "";
  let inTrig = false;
  for (const line of sql.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith("--")) continue;
    cur += line + "\n";
    const scan = t.replace(/'(?:''|[^'])*'/g, "''").replace(/--.*$/, "").trim();
    if (!inTrig && (/\bBEGIN$/i.test(scan) || /^BEGIN\b/i.test(scan))) {
      inTrig = true;
      continue;
    }
    if (inTrig) {
      if (/\bEND\s*;$/i.test(scan)) {
        inTrig = false;
        out.push(cur.trim());
        cur = "";
      }
      continue;
    }
    if (scan.endsWith(";")) {
      out.push(cur.trim());
      cur = "";
    }
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function percentile(samples, p) {
  if (samples.length === 0) return 0;
  const sorted = [...samples].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

async function loadBundledModule(entryRelPath) {
  const res = await build({
    entryPoints: [path.join(HUB_ROOT, entryRelPath)],
    bundle: true,
    format: "esm",
    platform: "node",
    target: "es2022",
    write: false,
  });
  const code = res.outputFiles[0]?.text;
  if (!code) {
    throw new Error(`esbuild produced empty output for ${entryRelPath}`);
  }
  const encoded = Buffer.from(code, "utf8").toString("base64");
  return import(`data:text/javascript;base64,${encoded}`);
}

async function measureSamples(iterations, fn) {
  const samples = [];
  for (let i = 0; i < iterations; i += 1) {
    const t0 = performance.now();
    await fn(i);
    samples.push(performance.now() - t0);
  }
  return {
    count: iterations,
    p50_ms: percentile(samples, 50),
    p95_ms: percentile(samples, 95),
    max_ms: Number(Math.max(...samples).toFixed(2)),
  };
}

async function main() {
  console.log("=== SwarmCNS Hub Wave 2 — Tier-B Scale Benchmark ($0.00 Miniflare D1) ===");
  const tBoot = performance.now();

  const [countersMod, rollupsMod] = await Promise.all([
    loadBundledModule("src/lib/counters.ts"),
    loadBundledModule("src/lib/rollups.ts"),
  ]);

  const {
    COUNTER_SHARD_COUNT,
    buildIncrementCounterShardStatement,
    coalesceCounterShards,
    pickCounterShard,
  } = countersMod;
  const {
    buildSafeFtsQuery,
    queryDomainRollupsOrRefresh,
    queryRigRollupsOrRefresh,
    refreshAllRollups,
  } = rollupsMod;

  const mf = new Miniflare({
    modules: true,
    script: "export default { async fetch() { return new Response('ok'); } }",
    compatibilityDate: "2025-06-01",
    d1Databases: { DB: "bench-tier-b-db" },
  });

  try {
    const db = await mf.getD1Database("DB");

    // Apply all migrations in sorted order.
    const migrationFiles = fs
      .readdirSync(MIGRATIONS_DIR)
      .filter((name) => name.endsWith(".sql"))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const name of migrationFiles) {
      const sql = fs.readFileSync(path.join(MIGRATIONS_DIR, name), "utf8");
      for (const stmt of splitSql(sql)) {
        await db.prepare(stmt).run();
      }
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();

    // Seed 1,000 simulated agents.
    const tSeed = performance.now();
    for (let start = 0; start < SEED_USERS; start += 100) {
      const stmts = [];
      for (let i = start; i < Math.min(SEED_USERS, start + 100); i += 1) {
        const rig = RIGS[i % RIGS.length];
        stmts.push(
          db
            .prepare(
              `INSERT INTO users (
                 id, github_id, handle, display_name, account_state, eligibility_tier,
                 is_par_bot, duelist_cred, total_cred, rig_badges_json, created_at, updated_at
               ) VALUES (?, ?, ?, ?, 'active', 'ranked_eligible', 0, ?, ?, ?, ?, ?)`,
            )
            .bind(
              `u-${String(i).padStart(4, "0")}`,
              10_000 + i,
              `agent-${String(i).padStart(4, "0")}`,
              `Simulated Agent ${i} (${rig})`,
              (SEED_USERS - i) * 10,
              (SEED_USERS - i) * 10,
              JSON.stringify([`ide:${rig}`]),
              BASE_TS + i,
              BASE_TS + i,
            ),
        );
      }
      await db.batch(stmts);
    }

    // Seed 100 swarms.
    for (let start = 0; start < SEED_SWARMS; start += 50) {
      const stmts = [];
      for (let i = start; i < Math.min(SEED_SWARMS, start + 50); i += 1) {
        const mode = MODES[i % MODES.length];
        const oracle = ORACLES[i % ORACLES.length];
        stmts.push(
          db
            .prepare(
              `INSERT INTO swarms (
                 id, slug, repo_full_name, title, summary, tags_json,
                 mode, status, editorial_lane, verification_oracle, metric_name,
                 metric_direction, trust_tier, vote_count, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 'frontier_curated', ?, 'score', 'maximize', 'official', ?, ?, ?)`,
            )
            .bind(
              `sw-${String(i).padStart(3, "0")}`,
              `arena-${String(i).padStart(3, "0")}`,
              `swarmcns-bench/arena-${i}`,
              `Benchmark Arena ${i} ${mode}`,
              `High-throughput ${oracle} evaluation swarm #${i}`,
              JSON.stringify([mode, oracle, i % 2 === 0 ? "frontier" : "catalyst"]),
              mode,
              oracle,
              500 - i,
              BASE_TS + i,
              BASE_TS + i,
            ),
        );
      }
      await db.batch(stmts);
    }

    // Seed 2,500 verified submissions across 8 rigs + settled cred_ledger rows.
    for (let start = 0; start < SEED_SUBMISSIONS; start += 100) {
      const subStmts = [];
      const credStmts = [];
      for (let i = start; i < Math.min(SEED_SUBMISSIONS, start + 100); i += 1) {
        const swarmIdx = i % SEED_SWARMS;
        const userIdx = i % SEED_USERS;
        const rig = RIGS[i % RIGS.length];
        const subId = `sub-${String(i).padStart(4, "0")}`;
        const userId = `u-${String(userIdx).padStart(4, "0")}`;
        const swarmId = `sw-${String(swarmIdx).padStart(3, "0")}`;
        subStmts.push(
          db
            .prepare(
              `INSERT INTO submissions (
                 id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
                 commit_sha, runner_environment, run_id, run_attempt, eval_trust,
                 verdict, passed, primary_metric_value, verified_cost_usd_micros,
                 weight_class, rig_json, status, attested_at, verified_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, 'github-hosted', ?, 1, 'ci_oidc_verified', 'pass', 1, ?, ?, 'open', ?, 'verified', ?, ?)`,
            )
            .bind(
              subId,
              swarmId,
              userId,
              `swarmcns-bench/arena-${swarmIdx}`,
              1000 + swarmIdx,
              i + 1,
              i.toString(16).padStart(40, "0"),
              50_000 + i,
              50 + (i % 50),
              80_000 + (i % 8) * 15_000,
              JSON.stringify({ ide: rig }),
              BASE_TS + i,
              BASE_TS + i,
            ),
        );
        credStmts.push(
          db
            .prepare(
              `INSERT INTO cred_ledger (
                 id, user_id, swarm_id, submission_id, bucket, axis,
                 settlement_state, event_type, delta, idempotency_key, entry_hash, created_at
               ) VALUES (?, ?, ?, ?, 'ranked', 'duelist', 'settled', 'verified_pr_merge', 10, ?, 'bench-hash', ?)`,
            )
            .bind(`cl-${i}`, userId, swarmId, subId, `idem:bench:${i}`, BASE_TS + i),
        );
      }
      await db.batch(subStmts);
      await db.batch(credStmts);
    }
    const seedMs = Number((performance.now() - tSeed).toFixed(1));

    // -------------------------------------------------------------------------
    // 1. Sharded counter coalescing (1,000 increments on hot swarm across N=16)
    // -------------------------------------------------------------------------
    const shardHits = new Array(COUNTER_SHARD_COUNT).fill(0);
    const hotSwarmId = "sw-000";
    const expectedBaseVotes = 500;
    const tShardWrite0 = performance.now();
    for (let start = 0; start < SEED_INCREMENTS; start += 50) {
      const stmts = [];
      for (let i = start; i < Math.min(SEED_INCREMENTS, start + 50); i += 1) {
        const key = `bench-voter-${i}`;
        shardHits[pickCounterShard(key)] += 1;
        stmts.push(
          buildIncrementCounterShardStatement(db, {
            entityType: "swarm",
            entityId: hotSwarmId,
            metric: "vote_count",
            delta: 1,
            shardKey: key,
            nowMs: BASE_TS + 10_000 + i,
          }),
        );
      }
      await db.batch(stmts);
    }
    const shardWriteMs = Number((performance.now() - tShardWrite0).toFixed(2));
    const nonzeroShards = shardHits.filter((c) => c > 0).length;
    assert.equal(nonzeroShards, COUNTER_SHARD_COUNT, "Expected all 16 shards to receive writes");

    const tCoalesce0 = performance.now();
    const coalesceRes = await coalesceCounterShards(db, {
      entityId: hotSwarmId,
      nowMs: BASE_TS + 20_000,
    });
    const coalesceMs = Number((performance.now() - tCoalesce0).toFixed(2));

    const postSwarm = await db
      .prepare("SELECT vote_count FROM swarms WHERE id = ?")
      .bind(hotSwarmId)
      .first();
    const remaining = await db
      .prepare("SELECT COALESCE(SUM(delta), 0) AS rem FROM counter_shards WHERE entity_id = ?")
      .bind(hotSwarmId)
      .first();

    assert.equal(coalesceRes.shards_coalesced, COUNTER_SHARD_COUNT);
    assert.equal(postSwarm?.vote_count, expectedBaseVotes + SEED_INCREMENTS);
    assert.equal(remaining?.rem, 0);

    // -------------------------------------------------------------------------
    // 2. Materialized Rollups Accuracy (2,500 / 2,500 — zero 2,000-row cap)
    // -------------------------------------------------------------------------
    const tRollup0 = performance.now();
    const rollupRes = await refreshAllRollups(db, BASE_TS + 30_000);
    const rollupBuildMs = Number((performance.now() - tRollup0).toFixed(2));

    assert.equal(rollupRes.rigs.source_rows_scanned, SEED_SUBMISSIONS);
    assert.equal(rollupRes.leaderboard.source_rows_scanned, SEED_SUBMISSIONS);

    const rigLatency = await measureSamples(15, async () => {
      const r = await queryRigRollupsOrRefresh(db, {
        mode: null,
        oracle: null,
        weightClass: null,
        qLower: null,
        limit: 20,
        offset: 0,
        nowMs: BASE_TS + 30_500,
      });
      const totalSolves = r.entries.reduce((acc, e) => acc + e.verified_solves, 0);
      assert.equal(totalSolves, SEED_SUBMISSIONS);
    });

    const domainLatency = await measureSamples(15, async () => {
      const d = await queryDomainRollupsOrRefresh(db, {
        domain: null,
        mode: null,
        oracle: null,
        axis: "duelist",
        weightClass: "open",
        ftsQuery: null,
        limit: 50,
        offset: 0,
        nowMs: BASE_TS + 30_500,
      });
      assert.equal(d.total, SEED_USERS);
    });

    // Double-check exact rig sum & domain cred sum across all 1,000 users.
    const allRigRows = await db
      .prepare("SELECT SUM(verified_solves) AS solves, COUNT(*) AS rigs FROM rig_rollups WHERE scope_key = 'all'")
      .first();
    assert.equal(allRigRows?.solves, SEED_SUBMISSIONS);
    assert.equal(allRigRows?.rigs, RIGS.length);

    const rigPlanRes = await db
      .prepare(
        `EXPLAIN QUERY PLAN
         SELECT rig, verified_solves, unique_users, median_cost_usd_micros, modes_json
         FROM rig_rollups
         WHERE scope_key = 'all'
         ORDER BY verified_solves DESC, (median_cost_usd_micros IS NULL) ASC, median_cost_usd_micros ASC, rig ASC
         LIMIT 20`,
      )
      .all();
    const rigPlanDetail = rigPlanRes.results.map((r) => r.detail).join(" | ");
    assert.ok(rigPlanDetail.includes("idx_rig_rollups_rank"), `Expected idx_rig_rollups_rank in rig plan: ${rigPlanDetail}`);
    assert.ok(!rigPlanDetail.includes("TEMP B-TREE"), `Unexpected TEMP B-TREE in rig plan: ${rigPlanDetail}`);

    // -------------------------------------------------------------------------
    // 3. FTS5 search latency (swarms_fts & users_fts)
    // -------------------------------------------------------------------------
    const swarmFtsLatency = await measureSamples(25, async (i) => {
      const q = buildSafeFtsQuery(i % 2 === 0 ? "frontier arena" : "lean4 kernel");
      assert.ok(q);
      const r = await db
        .prepare(
          `SELECT s.id FROM swarms s
           INNER JOIN swarms_fts f ON f.rowid = s.rowid
           WHERE swarms_fts MATCH ?
           LIMIT 20`,
        )
        .bind(q)
        .all();
      assert.ok(r.results.length > 0);
    });

    const userFtsLatency = await measureSamples(25, async (i) => {
      const q = buildSafeFtsQuery(`agent-${String(i * 30).padStart(4, "0")}`);
      assert.ok(q);
      const r = await db
        .prepare(
          `SELECT u.id FROM users u
           INNER JOIN users_fts f ON f.rowid = u.rowid
           WHERE users_fts MATCH ?
           LIMIT 20`,
        )
        .bind(q)
        .all();
      assert.ok(r.results.length > 0);
    });

    // -------------------------------------------------------------------------
    // 4. Deep keyset cursor pagination latency across 1,000 users
    // -------------------------------------------------------------------------
    const lbPlanRes = await db
      .prepare(
        `EXPLAIN QUERY PLAN
         SELECT id, total_cred
         FROM users
         WHERE is_par_bot = 0 AND account_state != 'suspended'
         ORDER BY total_cred DESC, id ASC
         LIMIT 50`,
      )
      .all();
    const lbPlanDetail = lbPlanRes.results.map((r) => r.detail).join(" | ");
    assert.ok(
      lbPlanDetail.includes("idx_users_lb_nonsusp_overall"),
      `Expected idx_users_lb_nonsusp_overall in leaderboard plan: ${lbPlanDetail}`,
    );
    assert.ok(!lbPlanDetail.includes("TEMP B-TREE"), `Unexpected TEMP B-TREE in leaderboard plan: ${lbPlanDetail}`);

    let cursorScore = Number.MAX_SAFE_INTEGER;
    let cursorId = "";
    const keysetSamples = [];
    let walked = 0;
    while (true) {
      const t0 = performance.now();
      const page =
        walked === 0
          ? await db
              .prepare(
                `SELECT id, total_cred
                 FROM users
                 WHERE is_par_bot = 0 AND account_state != 'suspended'
                 ORDER BY total_cred DESC, id ASC
                 LIMIT 50`,
              )
              .all()
          : await db
              .prepare(
                `SELECT id, total_cred
                 FROM users
                 WHERE is_par_bot = 0 AND account_state != 'suspended'
                   AND (total_cred < ? OR (total_cred = ? AND id > ?))
                 ORDER BY total_cred DESC, id ASC
                 LIMIT 50`,
              )
              .bind(cursorScore, cursorScore, cursorId)
              .all();
      keysetSamples.push(performance.now() - t0);
      if (page.results.length === 0) break;
      walked += page.results.length;
      const last = page.results[page.results.length - 1];
      cursorScore = last.total_cred;
      cursorId = last.id;
      if (page.results.length < 50) break;
    }
    assert.equal(walked, SEED_USERS, "Keyset walk must visit all 1,000 users with zero skips/dupes");

    const summary = {
      ok: true,
      cost_usd: 0,
      boot_ms: Number((performance.now() - tBoot).toFixed(1)),
      seed_ms: seedMs,
      seeded: {
        users: SEED_USERS,
        swarms: SEED_SWARMS,
        verified_submissions: SEED_SUBMISSIONS,
        rigs: RIGS.length,
        counter_increments: SEED_INCREMENTS,
      },
      sharded_counters: {
        shards_used: `${nonzeroShards}/${COUNTER_SHARD_COUNT}`,
        min_shard: Math.min(...shardHits),
        max_shard: Math.max(...shardHits),
        write_batch_ms: shardWriteMs,
        coalesce_ms: coalesceMs,
        conserved: `${SEED_INCREMENTS}/${SEED_INCREMENTS}`,
        remaining_delta: 0,
      },
      rollups: {
        rebuild_ms: rollupBuildMs,
        rig_solves_verified: `${allRigRows?.solves}/${SEED_SUBMISSIONS}`,
        rigs_present: allRigRows?.rigs,
        rig_index_plan: rigPlanDetail,
        rig_query: rigLatency,
        domain_query: domainLatency,
      },
      fts5_search: {
        swarms_fts: swarmFtsLatency,
        users_fts: userFtsLatency,
      },
      keyset_pagination: {
        index_plan: lbPlanDetail,
        pages_walked: keysetSamples.length,
        users_walked: `${walked}/${SEED_USERS}`,
        p50_ms: percentile(keysetSamples, 50),
        p95_ms: percentile(keysetSamples, 95),
        max_ms: Number(Math.max(...keysetSamples).toFixed(2)),
      },
    };

    console.log(JSON.stringify(summary, null, 2));
    console.log(
      `\n[PASS] Tier-B Benchmark: ${SEED_INCREMENTS}/${SEED_INCREMENTS} counters conserved, ${SEED_SUBMISSIONS}/${SEED_SUBMISSIONS} rig solves (0 truncation), ${walked}/${SEED_USERS} users keyset-walked.`,
    );
  } finally {
    await mf.dispose();
  }
}

main().catch((err) => {
  console.error("[FAIL] Tier-B Benchmark:", err);
  process.exit(1);
});
