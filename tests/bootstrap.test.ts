// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { scanSourceText } from "../scripts/lint-invariants.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const MIGRATION_PATH = path.join(REPO_ROOT, "migrations", "0001_init.sql");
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
];

/**
 * Split SQL migration text into top-level executable statements while keeping
 * `CREATE TRIGGER ... BEGIN ... END;` blocks intact.
 */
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

describe("swarmcns-hub bootstrap (real Miniflare D1 + R2)", () => {
  let mf: Miniflare;
  let db: D1Database;
  let r2: R2Bucket;

  beforeAll(async () => {
    const bundled = await build({
      entryPoints: [path.join(REPO_ROOT, "src", "index.ts")],
      bundle: true,
      format: "esm",
      platform: "browser",
      target: "es2022",
      write: false,
    });
    const script = bundled.outputFiles[0]?.text;
    if (!script) {
      throw new Error("esbuild produced empty Worker bundle");
    }

    mf = new Miniflare({
      modules: true,
      script,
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

    const migrationSql = fs.readFileSync(MIGRATION_PATH, "utf8");
    for (const stmt of splitSqlStatements(migrationSql)) {
      await db.prepare(stmt).run();
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();
  });

  afterAll(async () => {
    if (mf) {
      await mf.dispose();
    }
  });

  it("creates all 20 physical SQLite tables and seeds default system_flags", async () => {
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
