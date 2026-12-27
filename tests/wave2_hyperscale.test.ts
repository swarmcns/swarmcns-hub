// SPDX-License-Identifier: Apache-2.0

import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare, Response as MfResponse } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { SESSION_COOKIE_NAME, createSession } from "../src/lib/auth";
import {
  COUNTER_SHARD_COUNT,
  buildIncrementCounterShardStatement,
  clearCoalesceDebounceCache,
  coalesceCounterShards,
  pickCounterShard,
  readEffectiveSwarmCounters,
} from "../src/lib/counters";
import { settleSubmissionCred, submitPairwiseVote } from "../src/lib/cred";
import {
  canonicalizePublicCacheUrl,
  checkSearchMissRateLimit,
  clearTrackedEdgeCacheKeys,
  matchEdgeCache,
  purgeHubEdgeCache,
  putEdgeCache,
} from "../src/lib/edgeCache";
import { clearGitHubAppTokenCache } from "../src/lib/githubAppAuth";
import { hmacSha256Hex } from "../src/lib/crypto";
import { setTestHubFetch } from "../src/lib/hubFetch";
import {
  LAYER_B_MAX_RETRIES,
  applyKillSwitch,
  computeAbuseThresholds,
  handleAbuseReport,
  retryLayerBModeration,
} from "../src/lib/moderation";
import { detectAndRecordNotableResults } from "../src/lib/notable";
import { clearJwksCache } from "../src/lib/oidc";
import {
  PROVISIONAL_INLINE_FINALIZE_LIMIT,
  finalizeGraduatedSubmission,
  resolveProvisionalChallenge,
  runProvisionalGraduationCron,
} from "../src/lib/provisional";
import {
  buildSafeFtsQuery,
  queryDomainRollupsOrRefresh,
  queryRigRollupsOrRefresh,
  refreshAllRollups,
} from "../src/lib/rollups";
import {
  GRAPHQL_BATCH_SIZE,
  SYNC_FANOUT_MAX_REPOS_PER_TICK,
  processSyncQueueBody,
  runPagedRepoSyncFanout,
} from "../src/lib/sync";
import { handlePostAttestation } from "../src/routes/attestations";
import { handleLeaderboardRoute } from "../src/routes/leaderboards";
import { handleSwarmsRoute } from "../src/routes/swarms";
import { handleGitHubWebhook } from "../src/routes/webhooks";
import type { Env, HubQueueMessage } from "../src/types";
import { loadAllMigrationSql, splitSqlStatements } from "./helpers/migrations";

vi.mock("@cf-wasm/resvg/workerd", () => ({
  resvgWasmModule: {},
}));

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const HUB_ORIGIN = "http://127.0.0.1:8787";
const SIGNING_KEY = "test-wave2-session-signing-key-32-bytes!!";
const WEBHOOK_SECRET = "test-wave2-github-webhook-secret-32-bytes!";
const BASE_TS = 1_766_000_000_000;

function b64url(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64url");
}

function sha256Hex(input: Buffer | string): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function makeInMemoryCacheApi(): {
  cache: Cache;
  store: Map<string, Response>;
  deleted: string[];
  restore: () => void;
} {
  const store = new Map<string, Response>();
  const deleted: string[] = [];
  const prevDescriptor = Object.getOwnPropertyDescriptor(globalThis, "caches");
  const cache = {
    async match(req: RequestInfo | URL): Promise<Response | undefined> {
      const key = typeof req === "string" ? req : req instanceof URL ? req.toString() : req.url;
      const hit = store.get(key);
      return hit ? hit.clone() : undefined;
    },
    async put(req: RequestInfo | URL, res: Response): Promise<void> {
      const key = typeof req === "string" ? req : req instanceof URL ? req.toString() : req.url;
      store.set(key, res.clone());
    },
    async delete(req: RequestInfo | URL): Promise<boolean> {
      const key = typeof req === "string" ? req : req instanceof URL ? req.toString() : req.url;
      deleted.push(key);
      return store.delete(key);
    },
  } as unknown as Cache;

  Object.defineProperty(globalThis, "caches", {
    configurable: true,
    writable: true,
    value: { default: cache },
  });

  return {
    cache,
    store,
    deleted,
    restore: () => {
      if (prevDescriptor) {
        Object.defineProperty(globalThis, "caches", prevDescriptor);
      } else {
        delete (globalThis as { caches?: unknown }).caches;
      }
    },
  };
}

describe("Wave 2 Hyperscale Architecture (real Miniflare D1 + R2)", () => {
  let mf: Miniflare;
  let db: D1Database;
  let r2: R2Bucket;
  let env: Env;
  let syncSent: Array<{ body: HubQueueMessage; opts?: { delaySeconds?: number } | undefined }>;
  let ogSent: Array<{ body: HubQueueMessage; opts?: { delaySeconds?: number } | undefined }>;
  let searchRateKeys: string[];
  let defaultRateKeys: string[];
  const migrationStatements = splitSqlStatements(loadAllMigrationSql(REPO_ROOT));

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

  async function seedUser(params: {
    id: string;
    githubId: number;
    handle: string;
    displayName?: string;
    accountState?: "active" | "shadow_unclaimed" | "suspended";
    tier?: "new_account" | "voter_eligible" | "ranked_eligible";
    totalCred?: number;
    duelistCred?: number;
    rigBadges?: string[];
  }): Promise<void> {
    await db
      .prepare(
        `INSERT INTO users (
           id, github_id, handle, display_name, account_state, eligibility_tier,
           is_par_bot, duelist_cred, total_cred, rig_badges_json, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`,
      )
      .bind(
        params.id,
        params.githubId,
        params.handle,
        params.displayName ?? `Display ${params.handle}`,
        params.accountState ?? "active",
        params.tier ?? "ranked_eligible",
        params.duelistCred ?? 0,
        params.totalCred ?? 0,
        JSON.stringify(params.rigBadges ?? []),
        BASE_TS,
        BASE_TS,
      )
      .run();
  }

  async function seedSwarm(params: {
    id: string;
    slug: string;
    repo?: string;
    title?: string;
    summary?: string;
    tags?: string[];
    mode?: "duel" | "open_build" | "research" | "bug_hunt" | "game_jam" | "catalyst";
    status?: string;
    oracle?: "lean4_kernel" | "deterministic_sandbox" | "empirical_repro" | "oss_catalyst";
    githubStars?: number;
    voteCount?: number;
    submissionCount?: number;
    verifiedSubmissionCount?: number;
    verifiedScanSha?: string | null;
    defaultBranch?: string;
    syncedAt?: number;
    createdAt?: number;
    provisionalDays?: number;
  }): Promise<void> {
    const ts = params.createdAt ?? BASE_TS;
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, default_branch, title, summary, tags_json,
           mode, status, editorial_lane, verification_oracle, metric_name,
           metric_direction, trust_tier, github_stars, vote_count, submission_count,
           verified_submission_count, verified_scan_sha, provisional_window_days,
           synced_at, created_at, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'frontier_curated', ?, 'score', 'maximize', 'official', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        params.id,
        params.slug,
        params.repo ?? `swarmcns/${params.id}`,
        params.defaultBranch ?? "main",
        params.title ?? `Swarm ${params.id}`,
        params.summary ?? `Summary for ${params.id}`,
        JSON.stringify(params.tags ?? []),
        params.mode ?? "duel",
        params.status ?? "active",
        params.oracle ?? "deterministic_sandbox",
        params.githubStars ?? 0,
        params.voteCount ?? 0,
        params.submissionCount ?? 0,
        params.verifiedSubmissionCount ?? 0,
        params.verifiedScanSha ?? null,
        params.provisionalDays ?? 0,
        params.syncedAt ?? ts,
        ts,
        ts,
      )
      .run();
  }

  beforeAll(async () => {
    mf = new Miniflare({
      modules: true,
      script: "export default { async fetch() { return new Response('ok'); } }",
      compatibilityDate: "2025-06-01",
      d1Databases: { DB: "wave2-hyperscale-test-db" },
      r2Buckets: { ARTIFACTS: "wave2-hyperscale-test-r2" },
    });
    db = await mf.getD1Database("DB");
    r2 = (await mf.getR2Bucket("ARTIFACTS")) as unknown as R2Bucket;
  });

  afterAll(async () => {
    setTestHubFetch(null);
    await mf.dispose();
  });

  beforeEach(async () => {
    setTestHubFetch(null);
    clearJwksCache();
    clearGitHubAppTokenCache();
    clearCoalesceDebounceCache();
    clearTrackedEdgeCacheKeys();
    syncSent = [];
    ogSent = [];
    searchRateKeys = [];
    defaultRateKeys = [];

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

    env = {
      ASSETS: { fetch: async () => new Response("ok") } as unknown as Fetcher,
      DB: db,
      ARTIFACTS: r2,
      HUB_SYNC_QUEUE: {
        async send(body: HubQueueMessage, opts?: { delaySeconds?: number }): Promise<void> {
          syncSent.push({ body, opts });
        },
        async sendBatch(): Promise<void> {},
      } as unknown as Queue<HubQueueMessage>,
      HUB_OG_QUEUE: {
        async send(body: HubQueueMessage, opts?: { delaySeconds?: number }): Promise<void> {
          ogSent.push({ body, opts });
        },
        async sendBatch(): Promise<void> {},
      } as unknown as Queue<HubQueueMessage>,
      AI: {
        async run() {
          return {
            response: JSON.stringify({
              verdict: "PASS",
              classes_flagged: [],
              rationale: "Safe benchmark proposal.",
              edit_checklist: [],
            }),
          };
        },
      } as unknown as Ai,
      RATE_LIMITER: {
        async limit(options: { key: string }) {
          defaultRateKeys.push(options.key);
          return { success: true };
        },
      },
      SEARCH_RATE_LIMITER: {
        async limit(options: { key: string }) {
          searchRateKeys.push(options.key);
          return { success: true };
        },
      },
      HUB_ENV: "test",
      HUB_ORIGIN,
      HUB_ALLOW_PRIVATE_REPOS: "false",
      HUB_TURNSTILE_TEST_MODE: "true",
      HUB_STAGING_GATE_REQUIRED: "false",
      SESSION_SIGNING_KEY: SIGNING_KEY,
      GITHUB_WEBHOOK_SECRET: WEBHOOK_SECRET,
      GITHUB_SYNC_TOKEN: "ghp_test_sync_token",
    };
  });

  it("conserves N=16 counter_shards deltas under concurrent writes mid-coalesce and rolls back shards on R2 put failure", async () => {
    await seedSwarm({ id: "sw-shard", slug: "sw-shard" });

    // Distribute 64 increments across shards [0..15]
    const seenShards = new Set<number>();
    const stmts: D1PreparedStatement[] = [];
    for (let i = 0; i < 64; i += 1) {
      const key = `writer-key-${i}`;
      seenShards.add(pickCounterShard(key));
      stmts.push(
        buildIncrementCounterShardStatement(db, {
          entityType: "swarm",
          entityId: "sw-shard",
          metric: "vote_count",
          delta: 1,
          shardKey: key,
          nowMs: BASE_TS + i,
        }),
      );
    }
    expect(seenShards.size).toBeGreaterThanOrEqual(8);
    expect(seenShards.size).toBeLessThanOrEqual(COUNTER_SHARD_COUNT);
    await db.batch(stmts);

    // Simulate concurrent write arriving mid-coalesce by wrapping db.batch to inject +5 right before coalesce commits.
    const originalBatch = db.batch.bind(db);
    let injected = false;
    const racingDb = {
      prepare: db.prepare.bind(db),
      async batch(batchStmts: D1PreparedStatement[]) {
        if (!injected) {
          injected = true;
          await buildIncrementCounterShardStatement(db, {
            entityType: "swarm",
            entityId: "sw-shard",
            metric: "vote_count",
            delta: 5,
            shardKey: "writer-key-0",
            nowMs: BASE_TS + 999,
          }).run();
        }
        return originalBatch(batchStmts);
      },
    } as unknown as D1Database;

    const firstPass = await coalesceCounterShards(racingDb, { entityId: "sw-shard", nowMs: BASE_TS + 1000 });
    expect(firstPass.applied_deltas[0]?.delta).toBe(64);

    // Effective total (base 64 + remaining shard delta 5) must equal exactly 69 — zero lost increments!
    const midSwarm = await db
      .prepare("SELECT vote_count FROM swarms WHERE id = 'sw-shard'")
      .first<{ vote_count: number }>();
    const midDeltas = await readEffectiveSwarmCounters(db, ["sw-shard"]);
    expect(midSwarm?.vote_count).toBe(64);
    expect(midDeltas.get("sw-shard")?.vote_count).toBe(5);

    const secondPass = await coalesceCounterShards(db, { entityId: "sw-shard", nowMs: BASE_TS + 1001 });
    expect(secondPass.applied_deltas[0]?.delta).toBe(5);
    const finalSwarm = await db
      .prepare("SELECT vote_count FROM swarms WHERE id = 'sw-shard'")
      .first<{ vote_count: number }>();
    expect(finalSwarm?.vote_count).toBe(69);

    // Real handlePostAttestation R2 put failure must roll back counter_shards (-1) cleanly.
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const jwk = { ...publicKey.export({ format: "jwk" }), kid: "w2-r2-fail", alg: "RS256", use: "sig" };
    const workflowSha = "c".repeat(40);
    const headSha = "d".repeat(40);
    const baseSha = "3".repeat(40);
    const stage1Wf = ".github/workflows/cns-hub-eval.yml";
    const stage2Wf = ".github/workflows/cns-hub-report.yml";
    const repoFull = "swarmcns-arena/r2-rollback";
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
           mode, status, verification_oracle, pinned_workflow_sha, provisional_window_days,
           trust_tier, external_refs_json, created_at, updated_at
         ) VALUES ('sw-r2-fail', ?, ?, 88001, 'main', 'R2 Rollback', 'Tests R2 put failure shard rollback',
                   'duel', 'active', 'deterministic_sandbox', ?, 0, 'community', ?, ?, ?)`,
      )
      .bind(repoFull, repoFull, workflowSha, JSON.stringify({ stage1_workflow_path: stage1Wf }), BASE_TS, BASE_TS)
      .run();

    const envelope = {
      schema_version: 1,
      swarm_slug: repoFull,
      repo_full_name: repoFull,
      github_repo_id: 88001,
      default_branch: "main",
      pr_number: 12,
      pr_author_id: 77701,
      pr_author_handle: "r2-rollback-user",
      head_sha: headSha,
      base_sha: baseSha,
      workflow_run_id: 5002,
      run_attempt: 1,
      triggering_run_id: 5001,
      triggering_workflow_path: stage1Wf,
      runner_environment: "github-hosted",
      auto_merge_mode: "author_slot_dir",
      proof: {
        verdict: "pass_verified",
        passed: true,
        blast_radius_lines: 12,
        cross_model_distinct: true,
        writer_model_family: "gemini",
        auditor_model_family: "claude",
        signed_commits_verified: true,
        base_policy_weakening_detected: false,
        acceptance_tampered: false,
      },
      eval: {
        verification_oracle: "deterministic_sandbox",
        metric_value: 88.5,
        verified_cost_usd_micros: 12000,
        wall_clock_s: 3.1,
        telemetry_trust: "no_net_sandbox_attested",
        weight_class: "bot_bracket",
      },
      rig_json: {
        ide: "vscode",
        models: ["gemini-4"],
        harness_source: "cns-cli",
      },
      submission_meta: {
        telemetry_opt_in: true,
        weight_class: "bot_bracket",
      },
    };
    const rawEnvelope = JSON.stringify(envelope);
    const bodySha = sha256Hex(rawEnvelope);
    const statement = {
      _type: "https://in-toto.io/Statement/v1",
      subject: [{ name: "cns-hub-attestation.json", digest: { sha256: bodySha } }],
      predicateType: "https://slsa.dev/provenance/v1",
      predicate: {
        buildDefinition: {
          externalParameters: {
            workflow: {
              ref: "refs/heads/main",
              repository: `https://github.com/${repoFull}`,
              path: stage2Wf,
              inputs: {
                run_id: "5002",
                sha: headSha,
                job_workflow_sha: workflowSha,
              },
            },
          },
          resolvedDependencies: [
            {
              uri: `git+https://github.com/${repoFull}@${headSha}`,
              digest: { gitCommit: headSha },
            },
          ],
        },
        runDetails: {
          builder: { id: `https://github.com/${repoFull}/${stage2Wf}@${workflowSha}` },
          metadata: { invocationId: `https://github.com/${repoFull}/actions/runs/5002/attempts/1` },
        },
      },
    };
    const dssePayload = Buffer.from(JSON.stringify(statement), "utf8").toString("base64");

    const nowSec = Math.floor(Date.now() / 1000);
    const claims = {
      iss: "https://token.actions.githubusercontent.com",
      aud: HUB_ORIGIN,
      sub: `repo:${repoFull}:ref:refs/heads/main`,
      iat: nowSec - 5,
      nbf: nowSec - 5,
      exp: nowSec + 300,
      jti: "jti-r2-fail-1",
      repository: repoFull,
      repository_id: "88001",
      repository_owner: repoFull.split("/")[0],
      repository_visibility: "public",
      run_id: "5002",
      run_attempt: "1",
      sha: headSha,
      ref: "refs/heads/main",
      runner_environment: "github-hosted",
      job_workflow_ref: `${repoFull}/${stage2Wf}@refs/heads/main`,
      job_workflow_sha: workflowSha,
      event_name: "workflow_run",
    };
    const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "w2-r2-fail" }));
    const payload = b64url(JSON.stringify(claims));
    const sig = crypto.sign("RSA-SHA256", Buffer.from(`${header}.${payload}`), privateKey).toString("base64url");
    const jwt = `${header}.${payload}.${sig}`;

    setTestHubFetch(async (url) => {
      if (url.includes("token.actions.githubusercontent.com/.well-known/jwks")) {
        return new MfResponse(JSON.stringify({ keys: [jwk] }), { status: 200, headers: { "Content-Type": "application/json" } });
      }
      if (url.includes("/actions/runs/5002")) {
        return new MfResponse(
          JSON.stringify({
            id: 5002,
            status: "in_progress",
            conclusion: null,
            event: "workflow_run",
            head_branch: "main",
            head_sha: headSha,
            path: stage2Wf,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/actions/runs/5001")) {
        return new MfResponse(
          JSON.stringify({
            id: 5001,
            status: "completed",
            conclusion: "success",
            event: "pull_request",
            head_branch: "main",
            head_sha: headSha,
            path: stage1Wf,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/pulls/12/files")) {
        return new MfResponse(JSON.stringify([{ filename: "bots/u77701/bot.py" }]), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/pulls/12")) {
        return new MfResponse(
          JSON.stringify({
            number: 12,
            base: { ref: "main" },
            head: { sha: headSha },
            user: { id: 77701, login: "r2-rollback-user" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/attestations/sha256:")) {
        return new MfResponse(
          JSON.stringify({
            attestations: [
              {
                bundle: {
                  dsseEnvelope: {
                    payloadType: "application/vnd.in-toto+json",
                    payload: dssePayload,
                    signatures: [{ sig: Buffer.from("wave2-r2-fail-sig").toString("base64") }],
                  },
                },
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new MfResponse("unexpected", { status: 404 });
    });

    const failingR2 = {
      async put() {
        throw new Error("simulated_r2_write_failure");
      },
      async get() {
        return null;
      },
      async delete() {},
    } as unknown as R2Bucket;

    const failEnv: Env = { ...env, ARTIFACTS: failingR2 };
    const attRes = await handlePostAttestation(
      new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${jwt}`,
          "Content-Type": "application/json",
        },
        body: rawEnvelope,
      }),
      failEnv,
    );
    expect(attRes.status).toBe(503);

    const subCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM submissions WHERE swarm_id = 'sw-r2-fail'")
      .first<{ cnt: number }>();
    expect(subCount?.cnt).toBe(0);

    await coalesceCounterShards(db, { entityId: "sw-r2-fail", nowMs: BASE_TS + 2000 });
    const afterRollback = await db
      .prepare("SELECT submission_count, verified_submission_count FROM swarms WHERE id = 'sw-r2-fail'")
      .first<{ submission_count: number; verified_submission_count: number }>();
    expect(afterRollback?.submission_count).toBe(0);
    expect(afterRollback?.verified_submission_count).toBe(0);
  });

  it("handles swarms_fts and users_fts search safely with hostile punctuation and FTS5 operators", async () => {
    await seedSwarm({
      id: "sw-fts-1",
      slug: "gamma-repair",
      title: "Gamma JSON Repair Arena",
      summary: "Benchmarking structured parsing under noise",
      tags: ["json", "repair"],
    });
    await seedSwarm({
      id: "sw-fts-2",
      slug: "lean-prime",
      title: "Lean 4 Prime Gap Kernel",
      summary: "Formal proofs checked by kernel",
      tags: ["lean4", "math"],
    });
    await seedUser({
      id: "u-fts-1",
      githubId: 501,
      handle: "alpha-builder",
      displayName: "Alpha Builder",
      totalCred: 300,
      rigBadges: ["model:gemini-4"],
    });

    const hostileQueries = [
      '"OR"',
      "AND",
      "-x",
      "foo:bar",
      "a*",
      "'",
      "()",
      '"""gamma OR lean"""',
      "NEAR/3",
    ];

    for (const q of hostileQueries) {
      // Must never throw or return 500
      const swarmRes = await handleSwarmsRoute(
        new Request(`${HUB_ORIGIN}/api/v1/swarms?q=${encodeURIComponent(q)}`),
        env,
        "/api/v1/swarms",
      );
      expect(swarmRes.status, `swarms query=${q}`).toBe(200);

      const lbRes = await handleLeaderboardRoute(
        new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=global&q=${encodeURIComponent(q)}`),
        env,
        "/api/v1/leaderboards",
      );
      expect(lbRes.status, `leaderboards query=${q}`).toBe(200);
    }

    // Pure punctuation yields null FTS query (empty result, zero SQL error)
    expect(buildSafeFtsQuery("() ' * : -")).toBeNull();

    // Real prefix/phrase matches work via FTS5
    const hitSwarmRes = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms?q=gamma-repair`),
      env,
      "/api/v1/swarms",
    );
    const hitSwarmJson = (await hitSwarmRes.json()) as { swarms: Array<{ id: string }> };
    expect(hitSwarmJson.swarms.map((s) => s.id)).toEqual(["sw-fts-1"]);

    const hitUserRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=global&q=alpha-builder`),
      env,
      "/api/v1/leaderboards",
    );
    const hitUserJson = (await hitUserRes.json()) as { entries: Array<{ user_id: string }> };
    expect(hitUserJson.entries.map((u) => u.user_id)).toEqual(["u-fts-1"]);
  });

  it("supports opaque keyset cursor/next_cursor pagination and rejects offset > 1000 with 400 cursor_required", async () => {
    const swarmStmts: D1PreparedStatement[] = [];
    const userStmts: D1PreparedStatement[] = [];
    for (let i = 0; i < 7; i += 1) {
      swarmStmts.push(
        db
          .prepare(
            `INSERT INTO swarms (
               id, slug, repo_full_name, title, summary, mode, status,
               editorial_lane, verification_oracle, metric_name, metric_direction,
               trust_tier, vote_count, created_at, updated_at
             ) VALUES (?, ?, ?, ?, 'cursor test', 'duel', 'active', 'frontier_curated', 'deterministic_sandbox', 'score', 'maximize', 'official', ?, ?, ?)`,
          )
          .bind(`sw-cur-${i}`, `sw-cur-${i}`, `org/cur-${i}`, `Cursor ${i}`, 100 - i, BASE_TS + i, BASE_TS + i),
      );
      userStmts.push(
        db
          .prepare(
            `INSERT INTO users (
               id, github_id, handle, account_state, eligibility_tier,
               is_par_bot, total_cred, created_at, updated_at
             ) VALUES (?, ?, ?, 'active', 'ranked_eligible', 0, ?, ?, ?)`,
          )
          .bind(`u-cur-${i}`, 600 + i, `cur-user-${i}`, 1000 - i * 10, BASE_TS + i, BASE_TS + i),
      );
    }
    await db.batch([...swarmStmts, ...userStmts]);

    // Walk all 7 swarms via next_cursor (limit=3 -> 3 + 3 + 1)
    const seenSwarms: string[] = [];
    let swarmCursor: string | null = null;
    for (let page = 0; page < 4; page += 1) {
      const qs = swarmCursor ? `limit=3&cursor=${encodeURIComponent(swarmCursor)}` : "limit=3";
      const res = await handleSwarmsRoute(new Request(`${HUB_ORIGIN}/api/v1/swarms?${qs}`), env, "/api/v1/swarms");
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        swarms: Array<{ id: string }>;
        has_more: boolean;
        next_cursor: string | null;
      };
      seenSwarms.push(...body.swarms.map((s) => s.id));
      swarmCursor = body.next_cursor;
      if (!body.has_more) break;
    }
    expect(seenSwarms).toEqual([
      "sw-cur-0",
      "sw-cur-1",
      "sw-cur-2",
      "sw-cur-3",
      "sw-cur-4",
      "sw-cur-5",
      "sw-cur-6",
    ]);

    // Walk all 7 users via next_cursor (limit=3 -> 3 + 3 + 1)
    const seenUsers: string[] = [];
    let lbCursor: string | null = null;
    for (let page = 0; page < 4; page += 1) {
      const qs = lbCursor
        ? `board=global&limit=3&cursor=${encodeURIComponent(lbCursor)}`
        : "board=global&limit=3";
      const res = await handleLeaderboardRoute(
        new Request(`${HUB_ORIGIN}/api/v1/leaderboards?${qs}`),
        env,
        "/api/v1/leaderboards",
      );
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        entries: Array<{ user_id: string }>;
        has_more: boolean;
        next_cursor: string | null;
      };
      seenUsers.push(...body.entries.map((u) => u.user_id));
      lbCursor = body.next_cursor;
      if (!body.has_more) break;
    }
    expect(seenUsers).toEqual([
      "u-cur-0",
      "u-cur-1",
      "u-cur-2",
      "u-cur-3",
      "u-cur-4",
      "u-cur-5",
      "u-cur-6",
    ]);

    // Deep offset > 1000 rejected with 400 cursor_required
    const deepSwarms = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms?offset=1001`),
      env,
      "/api/v1/swarms",
    );
    expect(deepSwarms.status).toBe(400);
    expect(((await deepSwarms.json()) as { error: string }).error).toBe("cursor_required");

    const deepLb = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=global&offset=1001`),
      env,
      "/api/v1/leaderboards",
    );
    expect(deepLb.status).toBe(400);
    expect(((await deepLb.json()) as { error: string }).error).toBe("cursor_required");

    // Malformed cursor -> 400 invalid_cursor
    const badSwarmCursor = await handleSwarmsRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms?cursor=not-valid-base64!!!`),
      env,
      "/api/v1/swarms",
    );
    expect(badSwarmCursor.status).toBe(400);
    expect(((await badSwarmCursor.json()) as { error: string }).error).toBe("invalid_cursor");
  });

  it("materializes leaderboard_rollups and rig_rollups accurately with 2,100 verified submissions (zero 2,000-row truncation)", async () => {
    await seedSwarm({ id: "sw-scale", slug: "sw-scale", mode: "duel", oracle: "deterministic_sandbox" });
    const userStmts: D1PreparedStatement[] = [];
    for (let u = 0; u < 10; u += 1) {
      userStmts.push(
        db
          .prepare(
            `INSERT INTO users (
               id, github_id, handle, account_state, eligibility_tier, is_par_bot,
               created_at, updated_at
             ) VALUES (?, ?, ?, 'active', 'ranked_eligible', 0, ?, ?)`,
          )
          .bind(`u-sc-${u}`, 2000 + u, `scale-user-${u}`, BASE_TS, BASE_TS),
      );
    }
    await db.batch(userStmts);

    const totalSubs = 2100;
    const chunkSize = 100;
    const rigs = ["claude_code", "antigravity", "codex"];
    for (let start = 0; start < totalSubs; start += chunkSize) {
      const subStmts: D1PreparedStatement[] = [];
      const credStmts: D1PreparedStatement[] = [];
      for (let i = start; i < Math.min(totalSubs, start + chunkSize); i += 1) {
        const uid = `u-sc-${i % 10}`;
        const rig = rigs[i % rigs.length]!;
        const subId = `sub-sc-${String(i).padStart(4, "0")}`;
        subStmts.push(
          db
            .prepare(
              `INSERT INTO submissions (
                 id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
                 commit_sha, runner_environment, run_id, run_attempt, eval_trust,
                 verdict, passed, primary_metric_value, verified_cost_usd_micros,
                 weight_class, rig_json, status, attested_at, verified_at
               ) VALUES (?, 'sw-scale', ?, 'swarmcns/sw-scale', 1, ?, ?, 'github-hosted', ?, 1, 'ci_oidc_verified', 'pass', 1, ?, ?, 'open', ?, 'verified', ?, ?)`,
            )
            .bind(
              subId,
              uid,
              i + 1,
              i.toString(16).padStart(40, "0"),
              10000 + i,
              50 + (i % 50),
              100_000 + (i % 5) * 10_000,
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
               ) VALUES (?, ?, 'sw-scale', ?, 'ranked', 'duelist', 'settled', 'verified_pr_merge', 10, ?, 'h', ?)`,
            )
            .bind(`cl-sc-${i}`, uid, subId, `idem:sc:${i}`, BASE_TS + i),
        );
      }
      await db.batch(subStmts);
      await db.batch(credStmts);
    }

    const refresh = await refreshAllRollups(db, BASE_TS + 10_000);
    expect(refresh.rigs.source_rows_scanned).toBe(2100);
    expect(refresh.leaderboard.source_rows_scanned).toBe(2100);

    const rigRes = await queryRigRollupsOrRefresh(db, {
      mode: null,
      oracle: null,
      weightClass: null,
      qLower: null,
      limit: 10,
      offset: 0,
      nowMs: BASE_TS + 10_500,
    });
    const totalSolves = rigRes.entries.reduce((acc, e) => acc + e.verified_solves, 0);
    expect(totalSolves).toBe(2100);
    expect(rigRes.entries.every((e) => e.verified_solves === 700)).toBe(true);

    const domRes = await queryDomainRollupsOrRefresh(db, {
      domain: null,
      mode: "duel",
      oracle: null,
      axis: "duelist",
      weightClass: null,
      ftsQuery: null,
      limit: 20,
      offset: 0,
      nowMs: BASE_TS + 10_500,
    });
    expect(domRes.total).toBe(10);
    const totalVerified = domRes.rows.reduce((acc, r) => acc + r.verified_count, 0);
    const totalScore = domRes.rows.reduce((acc, r) => acc + r.score, 0);
    expect(totalVerified).toBe(2100);
    expect(totalScore).toBe(21_000);
  });

  it("enforces optimistic elo_version lock in submitPairwiseVote (retries on conflict, 409 elo_conflict when exhausted with zero orphan votes)", async () => {
    await seedSwarm({ id: "sw-elo", slug: "sw-elo" });
    await seedUser({ id: "u-a", githubId: 101, handle: "author-a" });
    await seedUser({ id: "u-b", githubId: 102, handle: "author-b" });
    await seedUser({ id: "u-voter", githubId: 103, handle: "judge-voter", tier: "voter_eligible" });
    await db.batch([
      db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
             runner_environment, run_id, run_attempt, eval_trust, verdict, passed, status,
             duel_elo, elo_version, attested_at
           ) VALUES ('sub-a', 'sw-elo', 'u-a', 'org/elo', 1, 1, '1111111111111111111111111111111111111111',
                     'github-hosted', 1, 1, 'ci_oidc_verified', 'pass', 1, 'verified', 1500, 0, ?)`,
        )
        .bind(BASE_TS),
      db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
             runner_environment, run_id, run_attempt, eval_trust, verdict, passed, status,
             duel_elo, elo_version, attested_at
           ) VALUES ('sub-b', 'sw-elo', 'u-b', 'org/elo', 1, 2, '2222222222222222222222222222222222222222',
                     'github-hosted', 2, 1, 'ci_oidc_verified', 'pass', 1, 'verified', 1500, 0, ?)`,
        )
        .bind(BASE_TS),
    ]);

    // 1. Single conflict triggers automatic retry and succeeds with elo_version incremented.
    const realBatch = db.batch.bind(db);
    let bumpedOnce = false;
    const retryDb = {
      prepare: db.prepare.bind(db),
      async batch(stmts: D1PreparedStatement[]) {
        if (!bumpedOnce) {
          bumpedOnce = true;
          await db.prepare("UPDATE submissions SET elo_version = elo_version + 1 WHERE id = 'sub-a'").run();
        }
        return realBatch(stmts);
      },
    } as unknown as D1Database;

    const retryRes = await submitPairwiseVote(
      { DB: retryDb, HUB_SYNC_QUEUE: env.HUB_SYNC_QUEUE },
      {
        swarmId: "sw-elo",
        submissionAId: "sub-a",
        submissionBId: "sub-b",
        voterUserId: "u-voter",
        winner: "a",
        nowMs: BASE_TS + 100,
      },
    );
    expect(retryRes.ok).toBe(true);
    expect(retryRes.status).toBe(201);
    const versions = await db
      .prepare("SELECT id, elo_version FROM submissions WHERE id IN ('sub-a', 'sub-b') ORDER BY id ASC")
      .all<{ id: string; elo_version: number }>();
    expect(versions.results).toEqual([
      { id: "sub-a", elo_version: 2 },
      { id: "sub-b", elo_version: 1 },
    ]);

    // 2. Persistent conflict across all 3 attempts returns 409 elo_conflict and leaves zero orphaned pairwise_votes.
    await seedUser({ id: "u-voter-2", githubId: 104, handle: "judge-voter-2", tier: "voter_eligible" });
    const conflictDb = {
      prepare: db.prepare.bind(db),
      async batch(stmts: D1PreparedStatement[]) {
        await db.prepare("UPDATE submissions SET elo_version = elo_version + 1 WHERE id = 'sub-b'").run();
        return realBatch(stmts);
      },
    } as unknown as D1Database;

    const conflictRes = await submitPairwiseVote(
      { DB: conflictDb, HUB_SYNC_QUEUE: env.HUB_SYNC_QUEUE },
      {
        swarmId: "sw-elo",
        submissionAId: "sub-a",
        submissionBId: "sub-b",
        voterUserId: "u-voter-2",
        winner: "b",
        nowMs: BASE_TS + 200,
      },
    );
    expect(conflictRes.ok).toBe(false);
    expect(conflictRes.status).toBe(409);
    expect(conflictRes.error).toBe("elo_conflict");

    const orphanCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM pairwise_votes WHERE voter_user_id = 'u-voter-2'")
      .first<{ cnt: number }>();
    expect(orphanCount?.cnt).toBe(0);
  });

  it("canonicalizes edge SWR cache keys, rate-limits ?q= misses on SEARCH_RATE_LIMITER, and purges on POST /api/v1/swarms & applyKillSwitch", async () => {
    const mockCache = makeInMemoryCacheApi();
    try {
      const u1 = canonicalizePublicCacheUrl(`${HUB_ORIGIN}/api/v1/swarms/?sort=popular&mode=duel&empty=`);
      const u2 = canonicalizePublicCacheUrl(`${HUB_ORIGIN}/api/v1/swarms?mode=duel&sort=popular`);
      expect(u1).toBe(u2);

      await seedSwarm({ id: "sw-cache", slug: "sw-cache", title: "Edge Cached Swarm" });

      // First GET populates SWR cache and hits SEARCH_RATE_LIMITER on ?q= miss.
      const res1 = await handleSwarmsRoute(
        new Request(`${HUB_ORIGIN}/api/v1/swarms?q=edge&sort=popular`, {
          headers: { "CF-Connecting-IP": "198.51.100.42" },
        }),
        env,
        "/api/v1/swarms",
      );
      expect(res1.status).toBe(200);
      expect(searchRateKeys).toEqual(["search_miss:198.51.100.42"]);
      expect(defaultRateKeys).toEqual([]);

      // Second GET with reordered query params returns X-Hub-Edge-Cache: HIT without burning rate limiter.
      const res2 = await handleSwarmsRoute(
        new Request(`${HUB_ORIGIN}/api/v1/swarms?sort=popular&q=edge`, {
          headers: { "CF-Connecting-IP": "198.51.100.42" },
        }),
        env,
        "/api/v1/swarms",
      );
      expect(res2.status).toBe(200);
      expect(res2.headers.get("X-Hub-Edge-Cache")).toBe("HIT");
      expect(searchRateKeys).toHaveLength(1);

      // Direct checkSearchMissRateLimit uses SEARCH_RATE_LIMITER bucket cleanly.
      const rlCheck = await checkSearchMissRateLimit(
        new Request(`${HUB_ORIGIN}/api/v1/swarms?q=test`, {
          headers: { "CF-Connecting-IP": "203.0.113.7" },
        }),
        env,
      );
      expect(rlCheck.allowed).toBe(true);
      expect(searchRateKeys).toContain("search_miss:203.0.113.7");

      // applyKillSwitch purges swarm detail + catalog keys immediately.
      const detailKey = `${HUB_ORIGIN}/api/v1/swarms/sw-cache`;
      await putEdgeCache(detailKey, new Response(JSON.stringify({ ok: true }), { status: 200 }), 60);
      expect(await matchEdgeCache(detailKey)).not.toBeNull();
      await applyKillSwitch(db, "sw-cache", {
        actorUserId: null,
        actorType: "system",
        reason: "test_kill_switch",
        publicSummary: "Hidden for test",
        nowMs: BASE_TS + 100,
        cacheEnv: env,
        slug: "sw-cache",
        repoFullName: "swarmcns/sw-cache",
      });
      expect(await matchEdgeCache(detailKey)).toBeNull();
      expect(mockCache.deleted).toContain(`${HUB_ORIGIN}/api/v1/swarms`);

      // POST /api/v1/swarms (Path B proposal) also triggers targeted purgeHubEdgeCache.
      await putEdgeCache(`${HUB_ORIGIN}/api/v1/swarms`, new Response(JSON.stringify({ stale: true }), { status: 200 }), 60);
      await seedUser({ id: "u-creator", githubId: 9911, handle: "creator-purge", tier: "ranked_eligible" });
      const sess = await createSession(db, "u-creator", SIGNING_KEY, Date.now());

      const createRes = await handleSwarmsRoute(
        new Request(`${HUB_ORIGIN}/api/v1/swarms`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: HUB_ORIGIN,
            "Sec-Fetch-Site": "same-origin",
            Cookie: `${SESSION_COOKIE_NAME}=${sess.sessionId}`,
            "X-Hub-CSRF": sess.csrfToken,
          },
          body: JSON.stringify({
            title: "Purged Edge Proposal",
            summary: "Clean community benchmark proposal triggering edge cache purge.",
            mode: "open_build",
            verification_oracle: "oss_catalyst",
            metric_name: "merged_prs",
            metric_direction: "maximize",
            turnstile_token: "1x00000000000000000000AA",
          }),
        }),
        env,
        "/api/v1/swarms",
      );
      expect(createRes.status).toBe(201);
      expect(await matchEdgeCache(`${HUB_ORIGIN}/api/v1/swarms`)).toBeNull();
      await purgeHubEdgeCache(env, { swarmId: "sw-cache" });
    } finally {
      mockCache.restore();
    }
  });

  it("routes render_og_png messages to HUB_OG_QUEUE when bound and falls back to HUB_SYNC_QUEUE when absent", async () => {
    await seedUser({ id: "u-og", githubId: 401, handle: "og-hero" });
    await seedSwarm({ id: "sw-og", slug: "sw-og", mode: "duel", oracle: "deterministic_sandbox" });
    await db
      .prepare(
        `INSERT INTO submissions (
           id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
           runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
           primary_metric_value, verified_cost_usd_micros, weight_class, rig_json,
           status, attested_at, verified_at
         ) VALUES ('sub-og-1', 'sw-og', 'u-og', 'org/og', 1, 1, '3333333333333333333333333333333333333333',
                   'github-hosted', 10, 1, 'ci_oidc_verified', 'pass', 1, 99.5, 120000, 'open', '{"ide":"antigravity"}',
                   'verified', ?, ?)`,
      )
      .bind(BASE_TS, BASE_TS)
      .run();

    // 1. With HUB_OG_QUEUE bound -> render_og_png lands strictly on HUB_OG_QUEUE.
    await detectAndRecordNotableResults(env, "sub-og-1", { nowMs: BASE_TS });
    expect(ogSent.some((m) => m.body.kind === "render_og_png")).toBe(true);
    expect(syncSent.some((m) => m.body.kind === "render_og_png")).toBe(false);

    // 2. Without HUB_OG_QUEUE -> falls back cleanly to HUB_SYNC_QUEUE.
    ogSent = [];
    syncSent = [];
    await db
      .prepare(
        `INSERT INTO submissions (
           id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
           runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
           primary_metric_value, verified_cost_usd_micros, weight_class, rig_json,
           status, attested_at, verified_at
         ) VALUES ('sub-og-2', 'sw-og', 'u-og', 'org/og', 1, 2, '4444444444444444444444444444444444444444',
                   'github-hosted', 11, 1, 'ci_oidc_verified', 'pass', 1, 150.0, 90000, 'open', '{"ide":"antigravity"}',
                   'verified', ?, ?)`,
      )
      .bind(BASE_TS + 1000, BASE_TS + 1000)
      .run();

    const { HUB_OG_QUEUE: _omitted, ...fallbackEnv } = env;
    await detectAndRecordNotableResults(fallbackEnv as Env, "sub-og-2", { nowMs: BASE_TS + 1000 });
    expect(ogSent).toHaveLength(0);
    expect(syncSent.some((m) => m.body.kind === "render_og_png")).toBe(true);
  });

  it("verifies HMAC-signed POST /api/v1/webhooks/github (503 unset, 401 bad sig, ping, replay gh:<id>, non-default branch, kill-switch purge, SHA drift)", async () => {
    const signWebhook = async (rawBody: string, event: string, deliveryId: string, secret = WEBHOOK_SECRET) => {
      const hex = await hmacSha256Hex(secret, rawBody);
      return new Request(`${HUB_ORIGIN}/api/v1/webhooks/github`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": event,
          "X-GitHub-Delivery": deliveryId,
          "X-Hub-Signature-256": `sha256=${hex}`,
        },
        body: rawBody,
      });
    };

    // 1. Unset secret -> 503
    const unsetEnv = { ...env };
    delete unsetEnv.GITHUB_WEBHOOK_SECRET;
    const unsetRes = await handleGitHubWebhook(await signWebhook("{}", "ping", "del-unset"), unsetEnv);
    expect(unsetRes.status).toBe(503);

    // 2. Bad signature -> 401
    const badSigRes = await handleGitHubWebhook(
      await signWebhook('{"zen":"hi"}', "ping", "del-bad", "wrong-secret"),
      env,
    );
    expect(badSigRes.status).toBe(401);

    // 3. Valid ping -> 200 ok + replay duplicate -> 200 duplicate: true
    const pingReq = await signWebhook(JSON.stringify({ zen: "Keep it simple." }), "ping", "del-ping-1");
    const pingRes = await handleGitHubWebhook(pingReq, env, BASE_TS);
    expect(pingRes.status).toBe(200);
    expect(((await pingRes.json()) as { event: string }).event).toBe("ping");

    const replayReq = await signWebhook(JSON.stringify({ zen: "Keep it simple." }), "ping", "del-ping-1");
    const replayRes = await handleGitHubWebhook(replayReq, env, BASE_TS + 1);
    expect(replayRes.status).toBe(200);
    expect(((await replayRes.json()) as { duplicate: boolean }).duplicate).toBe(true);

    // 4. Non-default branch push ignored cleanly
    await seedSwarm({
      id: "sw-wh",
      slug: "org-wh/repo",
      repo: "org-wh/repo",
      defaultBranch: "main",
      verifiedScanSha: "1".repeat(40),
    });
    const branchPush = JSON.stringify({
      ref: "refs/heads/feature-x",
      after: "2".repeat(40),
      repository: { full_name: "org-wh/repo", default_branch: "main" },
    });
    const branchRes = await handleGitHubWebhook(await signWebhook(branchPush, "push", "del-branch-1"), env, BASE_TS);
    expect(branchRes.status).toBe(200);
    expect(((await branchRes.json()) as { ignored: string }).ignored).toBe("non_default_branch");
    expect(syncSent).toHaveLength(0);

    // 5. Default-branch SHA drift enqueues moderate_listing
    const driftPush = JSON.stringify({
      ref: "refs/heads/main",
      after: "2".repeat(40),
      repository: { full_name: "org-wh/repo", default_branch: "main" },
      commits: [{ modified: ["src/bot.py"] }],
    });
    const driftRes = await handleGitHubWebhook(await signWebhook(driftPush, "push", "del-drift-1"), env, BASE_TS);
    expect(driftRes.status).toBe(200);
    expect(((await driftRes.json()) as { re_scan_enqueued: number }).re_scan_enqueued).toBe(1);
    expect(syncSent[0]?.body.kind).toBe("moderate_listing");
    expect(syncSent[0]?.body.swarm_id).toBe("sw-wh");

    // 6. hub_opt_in: false kill-switch + edge cache purge
    const mockCache = makeInMemoryCacheApi();
    try {
      const detailKey = `${HUB_ORIGIN}/api/v1/swarms/sw-wh`;
      await putEdgeCache(detailKey, new Response(JSON.stringify({ ok: true }), { status: 200 }), 60);
      setTestHubFetch(async (url) => {
        if (url.includes("/repos/org-wh/repo/contents/cns/hub.yaml")) {
          const yaml = "hub_opt_in: false\ntitle: Opt Out\nsummary: Opted out\nmode: duel\n";
          return new MfResponse(
            JSON.stringify({ type: "file", content: Buffer.from(yaml).toString("base64"), encoding: "base64", sha: "x" }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new MfResponse(
          JSON.stringify({ id: 99, full_name: "org-wh/repo", private: false, archived: false, default_branch: "main", stargazers_count: 1 }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      });

      const killPush = JSON.stringify({
        ref: "refs/heads/main",
        after: "3".repeat(40),
        repository: { full_name: "org-wh/repo", default_branch: "main" },
        commits: [{ modified: ["cns/hub.yaml"] }],
      });
      const killRes = await handleGitHubWebhook(await signWebhook(killPush, "push", "del-kill-1"), env, BASE_TS + 10);
      expect(killRes.status).toBe(200);
      expect(((await killRes.json()) as { kill_switched: number }).kill_switched).toBe(1);

      const row = await db.prepare("SELECT status FROM swarms WHERE id = 'sw-wh'").first<{ status: string }>();
      expect(row?.status).toBe("paused");
      expect(await matchEdgeCache(detailKey)).toBeNull();
    } finally {
      mockCache.restore();
    }
  });

  it("fans out up to 500 stale repos/tick in 50-repo sync_repo_batch messages and processes sync_repo_batch", async () => {
    const totalRepos = 520;
    for (let start = 0; start < totalRepos; start += 100) {
      const stmts: D1PreparedStatement[] = [];
      for (let i = start; i < Math.min(totalRepos, start + 100); i += 1) {
        stmts.push(
          db
            .prepare(
              `INSERT INTO swarms (
                 id, slug, repo_full_name, title, summary, mode, status,
                 editorial_lane, verification_oracle, metric_name, metric_direction,
                 trust_tier, synced_at, created_at, updated_at
               ) VALUES (?, ?, ?, ?, 'fanout test', 'duel', 'active', 'frontier_curated', 'deterministic_sandbox', 'score', 'maximize', 'official', ?, ?, ?)`,
            )
            .bind(`sw-fo-${String(i).padStart(3, "0")}`, `sw-fo-${i}`, `fanorg/repo-${i}`, `Repo ${i}`, BASE_TS + i, BASE_TS, BASE_TS),
        );
      }
      await db.batch(stmts);
    }

    const fanout = await runPagedRepoSyncFanout(env, { nowMs: BASE_TS + 5000 });
    expect(fanout.scanned).toBe(SYNC_FANOUT_MAX_REPOS_PER_TICK);
    expect(fanout.swarmIdsEnqueued).toBe(500);
    expect(fanout.batchesEnqueued).toBe(500 / GRAPHQL_BATCH_SIZE);
    expect(syncSent).toHaveLength(10);
    expect(syncSent.every((m) => m.body.kind === "sync_repo_batch")).toBe(true);
    expect(syncSent.every((m) => (m.body.swarm_ids?.length ?? 0) === GRAPHQL_BATCH_SIZE)).toBe(true);

    // Process one sync_repo_batch message through mock GraphQL endpoint.
    const firstBatch = syncSent[0]!.body;
    let graphqlCalls = 0;
    setTestHubFetch(async (url) => {
      if (url === "https://api.github.com/graphql") {
        graphqlCalls += 1;
        const data: Record<string, unknown> = {};
        for (let i = 0; i < GRAPHQL_BATCH_SIZE; i += 1) {
          data[`r${i}`] = {
            stargazerCount: 42,
            isPrivate: false,
            isArchived: false,
            isFork: false,
            defaultBranchRef: { name: "main", target: { oid: "a".repeat(40) } },
            hubYaml: { oid: "b".repeat(40), text: "hub_opt_in: true\n" },
          };
        }
        return new MfResponse(JSON.stringify({ data }), {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "X-RateLimit-Remaining": "4900",
            "X-RateLimit-Limit": "5000",
          },
        });
      }
      return new MfResponse("unexpected", { status: 404 });
    });

    const proc = await processSyncQueueBody(firstBatch, env, {
      githubToken: "ghp_batch_test",
      nowMs: BASE_TS + 9000,
    });
    expect(proc.action).toBe("ack");
    expect(graphqlCalls).toBe(1);

    const syncedIds = firstBatch.swarm_ids ?? [];
    expect(syncedIds).toHaveLength(GRAPHQL_BATCH_SIZE);
    const postSync = await db
      .prepare(
        `SELECT id, status, github_stars, synced_at
         FROM swarms
         WHERE id IN (SELECT value FROM json_each(?))`,
      )
      .bind(JSON.stringify(syncedIds))
      .all<{ id: string; status: string; github_stars: number; synced_at: number }>();
    expect(postSync.results).toHaveLength(GRAPHQL_BATCH_SIZE);
    expect(postSync.results.every((r) => r.status === "active")).toBe(true);
    expect(postSync.results.every((r) => r.github_stars === 42)).toBe(true);
    expect(postSync.results.every((r) => r.synced_at === BASE_TS + 9000)).toBe(true);
  });

  it("enforces tiered abuse thresholds (small swarm quarantines at 3; watched swarm enters steward hold at 6 and hard-pauses at 12)", async () => {
    // Pure math check
    expect(computeAbuseThresholds(10)).toMatchObject({ threshold: 3, hardPauseThreshold: 6, useStewardHold: false });
    expect(computeAbuseThresholds(1000)).toMatchObject({ threshold: 6, hardPauseThreshold: 12, useStewardHold: true });

    // Seed 12 eligible voters
    const voters: Array<{ id: string; eligibility_tier: "voter_eligible"; account_state: "active" }> = [];
    for (let i = 0; i < 12; i += 1) {
      const id = `u-ab-${i}`;
      await seedUser({ id, githubId: 3000 + i, handle: `reporter-${i}`, tier: "voter_eligible" });
      voters.push({ id, eligibility_tier: "voter_eligible", account_state: "active" });
    }

    // 1. Small swarm (5 stars -> threshold 3) quarantines immediately on 3rd distinct eligible report.
    await seedSwarm({ id: "sw-small", slug: "sw-small", githubStars: 5 });
    for (let i = 0; i < 2; i += 1) {
      const r = await handleAbuseReport(db, "sw-small", voters[i]!, "spam report", BASE_TS + i);
      expect(r.ok && r.quarantined).toBe(false);
    }
    const small3 = await handleAbuseReport(db, "sw-small", voters[2]!, "spam report", BASE_TS + 2);
    expect(small3.ok && small3.quarantined).toBe(true);
    expect(small3.ok && small3.steward_hold).toBe(false);

    // 2. Watched swarm (1000 stars -> threshold 6, hard pause 12) enters steward hold at 6, stays visible, hard-pauses at 12.
    await seedSwarm({ id: "sw-watched", slug: "sw-watched", githubStars: 1000 });
    for (let i = 0; i < 5; i += 1) {
      const r = await handleAbuseReport(db, "sw-watched", voters[i]!, "concern", BASE_TS + i);
      expect(r.ok && r.steward_hold).toBe(false);
      expect(r.ok && r.quarantined).toBe(false);
    }
    const w6 = await handleAbuseReport(db, "sw-watched", voters[5]!, "concern", BASE_TS + 5);
    expect(w6.ok && w6.steward_hold).toBe(true);
    expect(w6.ok && w6.quarantined).toBe(false);
    expect(w6.ok && w6.threshold).toBe(6);
    expect(w6.ok && w6.hard_pause_threshold).toBe(12);

    const statusAt6 = await db.prepare("SELECT status FROM swarms WHERE id = 'sw-watched'").first<{ status: string }>();
    expect(statusAt6?.status).toBe("active");
    const holdRow = await db
      .prepare("SELECT distinct_eligible_reports, threshold, hard_pause_threshold FROM abuse_steward_holds WHERE swarm_id = 'sw-watched'")
      .first<{ distinct_eligible_reports: number; threshold: number; hard_pause_threshold: number }>();
    expect(holdRow).toEqual({ distinct_eligible_reports: 6, threshold: 6, hard_pause_threshold: 12 });

    for (let i = 6; i < 11; i += 1) {
      const r = await handleAbuseReport(db, "sw-watched", voters[i]!, "concern", BASE_TS + i);
      expect(r.ok && r.steward_hold).toBe(true);
      expect(r.ok && r.quarantined).toBe(false);
    }
    const aiFlags = await db
      .prepare("SELECT COUNT(*) AS cnt FROM moderation_log WHERE target_id = 'sw-watched' AND action = 'ai_flag'")
      .first<{ cnt: number }>();
    expect(aiFlags?.cnt).toBe(1);

    const w12 = await handleAbuseReport(db, "sw-watched", voters[11]!, "concern", BASE_TS + 11);
    expect(w12.ok && w12.quarantined).toBe(true);
    const statusAt12 = await db.prepare("SELECT status FROM swarms WHERE id = 'sw-watched'").first<{ status: string }>();
    expect(statusAt12?.status).toBe("quarantined");

    // 3. system_flags config override is respected dynamically.
    await db
      .prepare("UPDATE system_flags SET value_json = '3' WHERE key IN ('abuse_quarantine_k', 'abuse_hard_pause_multiplier')")
      .run();
    await seedSwarm({ id: "sw-cfg", slug: "sw-cfg", githubStars: 1000 });
    const cfgRes = await handleAbuseReport(db, "sw-cfg", voters[0]!, "config check", BASE_TS + 50);
    expect(cfgRes.ok && cfgRes.threshold).toBe(9);
    expect(cfgRes.ok && cfgRes.hard_pause_threshold).toBe(27);
  });

  it("retries transient Layer-B AI timeouts with bounded retries before steward escalation", async () => {
    await seedSwarm({ id: "sw-lb", slug: "sw-lb", status: "active" });
    const timeoutEnv: Env = {
      ...env,
      AI: {
        async run() {
          throw new Error("workers_ai_timeout");
        },
      } as unknown as Ai,
    };

    // Attempt 1 < LAYER_B_MAX_RETRIES -> requeues retry_layer_b with delaySeconds.
    const r1 = await retryLayerBModeration(timeoutEnv, "sw-lb", 1, BASE_TS);
    expect(r1.action).toBe("requeued");
    expect(r1.attempt).toBe(2);
    expect(syncSent).toHaveLength(1);
    expect(syncSent[0]?.body.kind).toBe("retry_layer_b");
    expect(syncSent[0]?.body.attempt).toBe(2);
    expect(syncSent[0]?.opts?.delaySeconds).toBeGreaterThan(0);

    // Attempt == LAYER_B_MAX_RETRIES -> stops retrying and escalates to steward (`moderating`).
    const rFinal = await retryLayerBModeration(timeoutEnv, "sw-lb", LAYER_B_MAX_RETRIES, BASE_TS + 1000);
    expect(rFinal.action).toBe("ack");
    expect(rFinal.escalated).toBe(true);
    expect(rFinal.verdict).toBe("ESCALATED_TO_STEWARD");
    expect(syncSent).toHaveLength(1);

    const swarmRow = await db.prepare("SELECT status FROM swarms WHERE id = 'sw-lb'").first<{ status: string }>();
    expect(swarmRow?.status).toBe("moderating");
  });

  it("batch-graduates >25 expired provisional submissions onto HUB_SYNC_QUEUE and finalizes Cred idempotently", async () => {
    await seedSwarm({ id: "sw-grad", slug: "sw-grad", provisionalDays: 7 });
    const count = PROVISIONAL_INLINE_FINALIZE_LIMIT + 5; // 30
    const userStmts: D1PreparedStatement[] = [];
    const subStmts: D1PreparedStatement[] = [];
    for (let i = 0; i < count; i += 1) {
      userStmts.push(
        db
          .prepare(
            `INSERT INTO users (
               id, github_id, handle, account_state, eligibility_tier, is_par_bot, created_at, updated_at
             ) VALUES (?, ?, ?, 'active', 'ranked_eligible', 0, ?, ?)`,
          )
          .bind(`u-gr-${i}`, 7000 + i, `grad-user-${i}`, BASE_TS, BASE_TS),
      );
      subStmts.push(
        db
          .prepare(
            `INSERT INTO submissions (
               id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
               runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
               primary_metric_value, weight_class, rig_json, status, provisional_expires_at, attested_at
             ) VALUES (?, 'sw-grad', ?, 'swarmcns/sw-grad', 1, ?, ?, 'github-hosted', ?, 1, 'ci_oidc_verified', 'pass', 1, ?, 'open', '{"ide":"codex"}', 'provisional', ?, ?)`,
          )
          .bind(
            `sub-gr-${i}`,
            `u-gr-${i}`,
            i + 1,
            (i + 100).toString(16).padStart(40, "0"),
            9000 + i,
            80 + i,
            BASE_TS - 1000,
            BASE_TS - 10_000,
          ),
      );
    }
    await db.batch(userStmts);
    await db.batch(subStmts);

    const cronRes = await runProvisionalGraduationCron(env, BASE_TS);
    expect(cronRes.scanned).toBe(30);
    expect(cronRes.graduated_ids).toHaveLength(30);
    expect(cronRes.errors).toHaveLength(0);

    const gradMsgs = syncSent.filter((m) => m.body.kind === "graduate_submission");
    expect(gradMsgs).toHaveLength(30);

    // Sharded verified_submission_count holds all 30.
    await coalesceCounterShards(db, { entityId: "sw-grad", nowMs: BASE_TS + 100 });
    const swarmRow = await db
      .prepare("SELECT verified_submission_count FROM swarms WHERE id = 'sw-grad'")
      .first<{ verified_submission_count: number }>();
    expect(swarmRow?.verified_submission_count).toBe(30);

    // Calling finalizeGraduatedSubmission twice is strictly idempotent for Cred ledger.
    await finalizeGraduatedSubmission(env, "sub-gr-0", BASE_TS + 200);
    const credAfterFirst = await db
      .prepare("SELECT SUM(delta) AS total, COUNT(*) AS cnt FROM cred_ledger WHERE submission_id = 'sub-gr-0'")
      .first<{ total: number; cnt: number }>();
    expect(credAfterFirst?.cnt).toBeGreaterThan(0);

    await finalizeGraduatedSubmission(env, "sub-gr-0", BASE_TS + 300);
    const credAfterSecond = await db
      .prepare("SELECT SUM(delta) AS total, COUNT(*) AS cnt FROM cred_ledger WHERE submission_id = 'sub-gr-0'")
      .first<{ total: number; cnt: number }>();
    expect(credAfterSecond).toEqual(credAfterFirst);
  });

  // ---------------------------------------------------------------------------
  // Polish Round Regression Tests (P2-17)
  // ---------------------------------------------------------------------------

  it("rejects eval_mode: fast_gate and ranked_eligible: false with 422 fast_gate_not_ranked_eligible", async () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const jwk = { ...publicKey.export({ format: "jwk" }), kid: "w2-fastgate", alg: "RS256", use: "sig" };
    const repoFull = "swarmcns-arena/fast-gate-block";
    const headSha = "e".repeat(40);
    const wfSha = "f".repeat(40);

    setTestHubFetch(async (url) => {
      if (url.includes("token.actions.githubusercontent.com/.well-known/jwks")) {
        return new MfResponse(JSON.stringify({ keys: [jwk] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new MfResponse("unexpected", { status: 404 });
    });

    const makeJwt = (jti: string) => {
      const nowSec = Math.floor(Date.now() / 1000);
      const claims = {
        iss: "https://token.actions.githubusercontent.com",
        aud: HUB_ORIGIN,
        sub: `repo:${repoFull}:ref:refs/heads/main`,
        iat: nowSec - 5,
        nbf: nowSec - 5,
        exp: nowSec + 300,
        jti,
        repository: repoFull,
        repository_id: "88099",
        repository_owner: repoFull.split("/")[0],
        repository_visibility: "public",
        run_id: "6002",
        run_attempt: "1",
        sha: headSha,
        ref: "refs/heads/main",
        runner_environment: "github-hosted",
        job_workflow_ref: `${repoFull}/.github/workflows/cns-hub-report.yml@refs/heads/main`,
        job_workflow_sha: wfSha,
        event_name: "workflow_run",
      };
      const h = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "w2-fastgate" }));
      const p = b64url(JSON.stringify(claims));
      const s = crypto.sign("RSA-SHA256", Buffer.from(`${h}.${p}`), privateKey).toString("base64url");
      return `${h}.${p}.${s}`;
    };

    const baseEnvelope = {
      schema_version: 1,
      swarm_slug: repoFull,
      repo_full_name: repoFull,
      github_repo_id: 88099,
      default_branch: "main",
      pr_number: 1,
      pr_author_id: 1234,
      pr_author_handle: "smoke-runner",
      head_sha: headSha,
      base_sha: "3".repeat(40),
      workflow_run_id: 6002,
      run_attempt: 1,
      triggering_run_id: 6001,
      triggering_workflow_path: ".github/workflows/cns-hub-eval.yml",
      runner_environment: "github-hosted",
      auto_merge_mode: "author_slot_dir",
      proof: {
        verdict: "pass_verified",
        passed: true,
        blast_radius_lines: 10,
        cross_model_distinct: true,
        writer_model_family: "gemini",
        auditor_model_family: "claude",
        signed_commits_verified: true,
        base_policy_weakening_detected: false,
        acceptance_tampered: false,
      },
      eval: {
        verification_oracle: "deterministic_sandbox",
        metric_value: 1,
        verified_cost_usd_micros: 0,
        wall_clock_s: 1,
        telemetry_trust: "no_net_sandbox_attested",
        weight_class: "open",
      },
      rig_json: { ide: "vscode" },
    };

    const resFast = await handlePostAttestation(
      new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
        method: "POST",
        headers: { Authorization: `Bearer ${makeJwt("jti-fg-1")}`, "Content-Type": "application/json" },
        body: JSON.stringify({ ...baseEnvelope, eval: { ...baseEnvelope.eval, eval_mode: "fast_gate" } }),
      }),
      env,
    );
    expect(resFast.status).toBe(422);
    expect(((await resFast.json()) as { error: string }).error).toBe("fast_gate_not_ranked_eligible");

    const resUnranked = await handlePostAttestation(
      new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
        method: "POST",
        headers: { Authorization: `Bearer ${makeJwt("jti-fg-2")}`, "Content-Type": "application/json" },
        body: JSON.stringify({ ...baseEnvelope, ranked_eligible: false }),
      }),
      env,
    );
    expect(resUnranked.status).toBe(422);
    expect(((await resUnranked.json()) as { error: string }).error).toBe("fast_gate_not_ranked_eligible");
  });

  it("canonicalizes edge cache URLs by stripping unknown ?cb= params and lowercasing enum values", () => {
    const u1 = canonicalizePublicCacheUrl(`${HUB_ORIGIN}/api/v1/swarms?sort=POPULAR&mode=DUEL&cb=random123&evil=1`);
    const u2 = canonicalizePublicCacheUrl(`${HUB_ORIGIN}/api/v1/swarms?mode=duel&sort=popular`);
    expect(u1).toBe(u2);
    expect(u1).not.toContain("cb=");
    expect(u1).not.toContain("evil=");

    const l1 = canonicalizePublicCacheUrl(`${HUB_ORIGIN}/api/v1/leaderboards?board=DOMAIN&axis=DUELIST&junk=xyz`);
    const l2 = canonicalizePublicCacheUrl(`${HUB_ORIGIN}/api/v1/leaderboards?axis=duelist&board=domain`);
    expect(l1).toBe(l2);
    expect(l1).not.toContain("junk=");
  });

  it("handles Unicode title cursors, exact integer progress cursors, and all sort specs on GET /api/v1/swarms", async () => {
    const rows = [
      { id: "sw-t-1", title: "apple", done: 1, ready: 3, votes: 50, bounty: 100, stars: 10, subs: 5, mode: "duel", oracle: "deterministic_sandbox" },
      { id: "sw-t-2", title: "Zebra", done: 1, ready: 1, votes: 40, bounty: 200, stars: 20, subs: 4, mode: "open_build", oracle: "oss_catalyst" },
      { id: "sw-t-3", title: "Éclair", done: 2, ready: 1, votes: 30, bounty: 0, stars: 30, subs: 3, mode: "research", oracle: "lean4_kernel" },
      { id: "sw-t-4", title: "beta", done: 0, ready: 0, votes: 20, bounty: 50, stars: 5, subs: 2, mode: "bug_hunt", oracle: "empirical_repro" },
      { id: "sw-t-5", title: "Gamma", done: 3, ready: 1, votes: 10, bounty: 300, stars: 15, subs: 1, mode: "catalyst", oracle: "oss_catalyst" },
    ];
    for (let i = 0; i < rows.length; i += 1) {
      const r = rows[i]!;
      await db
        .prepare(
          `INSERT INTO swarms (
             id, slug, repo_full_name, title, summary, mode, status, editorial_lane,
             verification_oracle, metric_name, metric_direction, trust_tier,
             done_card_count, ready_card_count, vote_count, bounty_usd_cents,
             github_stars, submission_count, created_at, updated_at
           ) VALUES (?, ?, ?, ?, 'sort test', ?, 'active', 'frontier_curated', ?, 'score', 'maximize', 'official', ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          r.id,
          r.id,
          `org/${r.id}`,
          r.title,
          r.mode,
          r.oracle,
          r.done,
          r.ready,
          r.votes,
          r.bounty,
          r.stars,
          r.subs,
          BASE_TS + i * 100,
          BASE_TS + (rows.length - i) * 100,
        )
        .run();
    }

    const walkAll = async (sort: string, dir: "asc" | "desc"): Promise<string[]> => {
      const seen: string[] = [];
      let cursor: string | null = null;
      for (let page = 0; page < 6; page += 1) {
        const qs = cursor
          ? `sort=${sort}&dir=${dir}&limit=2&cursor=${encodeURIComponent(cursor)}`
          : `sort=${sort}&dir=${dir}&limit=2`;
        const res = await handleSwarmsRoute(new Request(`${HUB_ORIGIN}/api/v1/swarms?${qs}`), env, "/api/v1/swarms");
        expect(res.status, `sort=${sort}&dir=${dir}`).toBe(200);
        const body = (await res.json()) as { swarms: Array<{ id: string }>; has_more: boolean; next_cursor: string | null };
        seen.push(...body.swarms.map((s) => s.id));
        cursor = body.next_cursor;
        if (!body.has_more) break;
      }
      return seen;
    };

    // Unicode title:asc and title:desc visit every row exactly once without skipping or looping.
    const titleAsc = await walkAll("title", "asc");
    const titleDesc = await walkAll("title", "desc");
    expect(titleAsc).toHaveLength(5);
    expect(new Set(titleAsc).size).toBe(5);
    expect(titleDesc).toEqual([...titleAsc].reverse());

    // Exact integer cross-multiplication progress:asc & progress:desc (including 0/0 NULL ratio).
    const progDesc = await walkAll("progress", "desc");
    const progAsc = await walkAll("progress", "asc");
    expect(progDesc).toHaveLength(5);
    expect(new Set(progDesc).size).toBe(5);
    expect(progAsc).toHaveLength(5);
    expect(new Set(progAsc).size).toBe(5);

    // Smoke-walk every remaining sort spec.
    for (const sort of ["popular", "newest", "updated", "submissions", "stars", "mode", "oracle", "bounty"]) {
      const walked = await walkAll(sort, "desc");
      expect(walked, `sort=${sort}`).toHaveLength(5);
      expect(new Set(walked).size, `unique sort=${sort}`).toBe(5);
    }
  });

  it("supports board=swarm & multi-dim board=domain cursors, continuous rank, suspended rollup filtering, and paused highlight exclusion", async () => {
    await seedSwarm({ id: "sw-lb2", slug: "sw-lb2", mode: "duel", oracle: "deterministic_sandbox" });
    await seedSwarm({ id: "sw-paused-hl", slug: "sw-paused-hl", status: "paused" });

    for (let i = 0; i < 5; i += 1) {
      await seedUser({
        id: `u-lb2-${i}`,
        githubId: 8000 + i,
        handle: `lb2-user-${i}`,
        totalCred: 500 - i * 50,
        duelistCred: 500 - i * 50,
      });
      await db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
             runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
             primary_metric_value, verified_cost_usd_micros, weight_class, rig_json,
             status, attested_at, verified_at
           ) VALUES (?, 'sw-lb2', ?, 'swarmcns/sw-lb2', 1, ?, ?, 'github-hosted', ?, 1, 'ci_oidc_verified', 'pass', 1, ?, ?, 'open', '{"ide":"codex"}', 'verified', ?, ?)`,
        )
        .bind(
          `sub-lb2-${i}`,
          `u-lb2-${i}`,
          i + 1,
          (i + 50).toString(16).padStart(40, "0"),
          7000 + i,
          100 - i * 10,
          i === 2 ? null : 50_000 + i * 1000,
          BASE_TS + i,
          BASE_TS + i,
        )
        .run();
      await db
        .prepare(
          `INSERT INTO cred_ledger (
             id, user_id, swarm_id, submission_id, bucket, axis,
             settlement_state, event_type, delta, idempotency_key, entry_hash, created_at
           ) VALUES (?, ?, 'sw-lb2', ?, 'ranked', 'duelist', 'settled', 'verified_pr_merge', ?, ?, 'h', ?)`,
        )
        .bind(`cl-lb2-${i}`, `u-lb2-${i}`, `sub-lb2-${i}`, 50 - i * 5, `idem:lb2:${i}`, BASE_TS + i)
        .run();
    }

    // 1. Warm leaderboards_rollups, then suspend u-lb2-0 — suspended user must NOT appear!
    await refreshAllRollups(db, BASE_TS + 1000);
    await db.prepare("UPDATE users SET account_state = 'suspended' WHERE id = 'u-lb2-0'").run();

    // Multi-dim board=domain&domain=duels&weight_class=open cursor pagination + continuous rank.
    const domIds: string[] = [];
    const domRanks: number[] = [];
    let domCursor: string | null = null;
    for (let page = 0; page < 4; page += 1) {
      const qs = domCursor
        ? `board=domain&domain=duels&weight_class=open&limit=2&cursor=${encodeURIComponent(domCursor)}`
        : "board=domain&domain=duels&weight_class=open&limit=2";
      const res = await handleLeaderboardRoute(
        new Request(`${HUB_ORIGIN}/api/v1/leaderboards?${qs}`),
        env,
        "/api/v1/leaderboards",
      );
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        entries: Array<{ user_id: string; rank: number }>;
        has_more: boolean;
        next_cursor: string | null;
      };
      domIds.push(...body.entries.map((e) => e.user_id));
      domRanks.push(...body.entries.map((e) => e.rank));
      domCursor = body.next_cursor;
      if (!body.has_more) break;
    }
    expect(domIds).toEqual(["u-lb2-1", "u-lb2-2", "u-lb2-3", "u-lb2-4"]);
    expect(domRanks).toEqual([1, 2, 3, 4]);

    // 2. board=swarm cursor pagination + continuous rank + 400 invalid_cursor.
    const badSwarmCur = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/leaderboards?board=swarm&swarm=sw-lb2&cursor=bad!!!`),
      env,
      "/api/v1/leaderboards",
    );
    expect(badSwarmCur.status).toBe(400);
    expect(((await badSwarmCur.json()) as { error: string }).error).toBe("invalid_cursor");

    const swIds: string[] = [];
    const swRanks: number[] = [];
    let swCursor: string | null = null;
    for (let page = 0; page < 4; page += 1) {
      const qs = swCursor
        ? `board=swarm&swarm=sw-lb2&limit=2&cursor=${encodeURIComponent(swCursor)}`
        : "board=swarm&swarm=sw-lb2&limit=2";
      const res = await handleLeaderboardRoute(
        new Request(`${HUB_ORIGIN}/api/v1/leaderboards?${qs}`),
        env,
        "/api/v1/leaderboards",
      );
      expect(res.status).toBe(200);
      const body = (await res.json()) as {
        entries: Array<{ submission_id: string; rank: number }>;
        has_more: boolean;
        next_cursor: string | null;
      };
      swIds.push(...body.entries.map((e) => e.submission_id));
      swRanks.push(...body.entries.map((e) => e.rank));
      swCursor = body.next_cursor;
      if (!body.has_more) break;
    }
    expect(swIds).toEqual(["sub-lb2-1", "sub-lb2-2", "sub-lb2-3", "sub-lb2-4"]);
    expect(swRanks).toEqual([1, 2, 3, 4]);

    // 3. 'paused' swarm excluded from GET /api/v1/highlights and GET /api/v1/highlights/:id.
    await db.batch([
      db
        .prepare(
          "INSERT INTO notable_results (id, swarm_id, kind, title, summary, is_featured, created_at) VALUES ('hl-active', 'sw-lb2', 'record_broken', 'Active Highlight', 'visible', 1, ?)",
        )
        .bind(BASE_TS),
      db
        .prepare(
          "INSERT INTO notable_results (id, swarm_id, kind, title, summary, is_featured, created_at) VALUES ('hl-paused', 'sw-paused-hl', 'record_broken', 'Paused Highlight', 'hidden', 1, ?)",
        )
        .bind(BASE_TS + 1),
    ]);
    const hlListRes = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/highlights`),
      env,
      "/api/v1/highlights",
    );
    expect(hlListRes.status).toBe(200);
    const hlList = (await hlListRes.json()) as { highlights: Array<{ id: string }> };
    expect(hlList.highlights.map((h) => h.id)).toEqual(["hl-active"]);

    const hlPausedDetail = await handleLeaderboardRoute(
      new Request(`${HUB_ORIGIN}/api/v1/highlights/hl-paused`),
      env,
      "/api/v1/highlights/hl-paused",
    );
    expect(hlPausedDetail.status).toBe(404);
  });

  it("checks manifest on forced webhook pushes and rolls back 'processing' delivery on transient error", async () => {
    const signWebhook = async (rawBody: string, deliveryId: string) => {
      const hex = await hmacSha256Hex(WEBHOOK_SECRET, rawBody);
      return new Request(`${HUB_ORIGIN}/api/v1/webhooks/github`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-GitHub-Event": "push",
          "X-GitHub-Delivery": deliveryId,
          "X-Hub-Signature-256": `sha256=${hex}`,
        },
        body: rawBody,
      });
    };

    await seedSwarm({
      id: "sw-wh-force",
      slug: "org-wf/repo",
      repo: "org-wf/repo",
      defaultBranch: "main",
      verifiedScanSha: "1".repeat(40),
    });

    // 1. forced: true push without cns/hub.yaml in commits[] still runs verifyRepoManifest -> kill-switch!
    setTestHubFetch(async (url) => {
      if (url.includes("/contents/cns/hub.yaml")) {
        const yaml = "hub_opt_in: false\ntitle: Forced Off\nsummary: off\nmode: duel\n";
        return new MfResponse(
          JSON.stringify({ type: "file", content: Buffer.from(yaml).toString("base64"), encoding: "base64", sha: "z" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new MfResponse(
        JSON.stringify({ id: 901, full_name: "org-wf/repo", private: false, archived: false, default_branch: "main", stargazers_count: 2 }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const forcePayload = JSON.stringify({
      ref: "refs/heads/main",
      forced: true,
      after: "2".repeat(40),
      repository: { full_name: "org-wf/repo", default_branch: "main" },
      commits: [{ modified: ["README.md"] }],
    });
    const forceRes = await handleGitHubWebhook(await signWebhook(forcePayload, "del-force-1"), env, BASE_TS);
    expect(forceRes.status).toBe(200);
    expect(((await forceRes.json()) as { kill_switched: number }).kill_switched).toBe(1);
    const afterForce = await db.prepare("SELECT status FROM swarms WHERE id = 'sw-wh-force'").first<{ status: string }>();
    expect(afterForce?.status).toBe("paused");

    // 2. Transient error deletes 'processing' delivery row so retry succeeds (not swallowed as duplicate).
    await seedSwarm({
      id: "sw-wh-retry",
      slug: "org-wr/repo",
      repo: "org-wr/repo",
      defaultBranch: "main",
      verifiedScanSha: "1".repeat(40),
    });
    let failOnce = true;
    const flakyQueue = {
      async send(body: HubQueueMessage) {
        if (failOnce) {
          failOnce = false;
          throw new Error("transient_queue_blip");
        }
        syncSent.push({ body });
      },
      async sendBatch() {},
    } as unknown as Queue<HubQueueMessage>;
    const flakyEnv: Env = { ...env, HUB_SYNC_QUEUE: flakyQueue };

    const retryPayload = JSON.stringify({
      ref: "refs/heads/main",
      after: "3".repeat(40),
      repository: { full_name: "org-wr/repo", default_branch: "main" },
      commits: [{ modified: ["src/a.py"] }],
    });
    await expect(handleGitHubWebhook(await signWebhook(retryPayload, "del-retry-1"), flakyEnv, BASE_TS)).rejects.toThrow(
      /transient_queue_blip/,
    );
    const delRow = await db
      .prepare("SELECT delivery_key FROM webhook_deliveries WHERE delivery_key = 'gh:del-retry-1'")
      .first();
    expect(delRow).toBeNull();

    const retryRes = await handleGitHubWebhook(await signWebhook(retryPayload, "del-retry-1"), flakyEnv, BASE_TS + 10);
    expect(retryRes.status).toBe(200);
    const retryBody = (await retryRes.json()) as { duplicate?: boolean; re_scan_enqueued?: number };
    expect(retryBody.duplicate).toBeUndefined();
    expect(retryBody.re_scan_enqueued).toBe(1);
  });

  it("preserves the 25-vote gate on retryLayerBModeration PASS and hides active swarms on NEEDS_EDIT", async () => {
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, title, summary, mode, status, editorial_lane,
           verification_oracle, metric_name, metric_direction, trust_tier,
           vote_count, verified_scan_sha, created_at, updated_at
         ) VALUES ('sw-gate', 'sw-gate', 'org/gate', 'Low Vote Swarm', 'summary', 'duel', 'moderating', 'community',
                   'deterministic_sandbox', 'score', 'maximize', 'community', 5, NULL, ?, ?)`,
      )
      .bind(BASE_TS, BASE_TS)
      .run();

    const passRes = await retryLayerBModeration(env, "sw-gate", 1, BASE_TS + 10);
    expect(passRes.action).toBe("ack");
    expect(passRes.verdict).toBe("PASS");
    const gatedRow = await db.prepare("SELECT status FROM swarms WHERE id = 'sw-gate'").first<{ status: string }>();
    expect(gatedRow?.status).toBe("proposed");

    // NEEDS_EDIT on active swarm hides it to moderating and clears verified_scan_sha.
    await seedSwarm({
      id: "sw-hide",
      slug: "sw-hide",
      status: "active",
      verifiedScanSha: "a".repeat(40),
    });
    const needsEditEnv: Env = {
      ...env,
      AI: {
        async run() {
          return {
            response: JSON.stringify({
              verdict: "NEEDS_EDIT",
              classes_flagged: [],
              rationale: "Needs clearer description.",
              edit_checklist: ["Clarify metric"],
            }),
          };
        },
      } as unknown as Ai,
    };
    const hideRes = await retryLayerBModeration(needsEditEnv, "sw-hide", 1, BASE_TS + 20);
    expect(hideRes.action).toBe("ack");
    expect(hideRes.verdict).toBe("NEEDS_EDIT");
    const hiddenRow = await db
      .prepare("SELECT status, verified_scan_sha FROM swarms WHERE id = 'sw-hide'")
      .first<{ status: string; verified_scan_sha: string | null }>();
    expect(hiddenRow).toEqual({ status: "moderating", verified_scan_sha: null });
  });

  it("sweeps stranded pending_finalize graduations inline (<=25) and decrements verified_submission_count on refuting a verified submission", async () => {
    await seedSwarm({ id: "sw-inline-grad", slug: "sw-inline-grad", provisionalDays: 7 });
    await seedUser({ id: "u-ig-author", githubId: 9101, handle: "ig-author" });
    await seedUser({ id: "u-ig-chal", githubId: 9102, handle: "ig-challenger" });

    await db.batch([
      db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
             runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
             primary_metric_value, weight_class, rig_json, status, provisional_expires_at, attested_at
           ) VALUES ('sub-ig-1', 'sw-inline-grad', 'u-ig-author', 'org/ig', 1, 1, '7777777777777777777777777777777777777777',
                     'github-hosted', 91, 1, 'ci_oidc_verified', 'pass', 1, 95, 'open', '{"ide":"codex"}', 'provisional', ?, ?)`,
        )
        .bind(BASE_TS - 500, BASE_TS - 10_000),
      db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
             runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
             primary_metric_value, weight_class, rig_json, status, attested_at, verified_at
           ) VALUES ('sub-ig-stranded', 'sw-inline-grad', 'u-ig-author', 'org/ig', 1, 2, '8888888888888888888888888888888888888888',
                     'github-hosted', 92, 1, 'ci_oidc_verified', 'pass', 1, 96, 'open', '{"ide":"codex"}', 'verified', ?, ?)`,
        )
        .bind(BASE_TS - 5000, BASE_TS - 100),
      db
        .prepare(
          `INSERT INTO webhook_deliveries (
             delivery_key, source, repo_full_name, status, http_status, received_at, expires_at
           ) VALUES ('grad:sub-ig-stranded', 'provisional_graduation', 'org/ig', 'pending_finalize', 200, ?, ?)`,
        )
        .bind(BASE_TS - 100, BASE_TS + 1_000_000),
    ]);

    const res = await runProvisionalGraduationCron(env, BASE_TS);
    expect(res.graduated_ids).toContain("sub-ig-1");
    expect(res.graduated_ids).toContain("sub-ig-stranded");

    const markerStatus = await db
      .prepare("SELECT status FROM webhook_deliveries WHERE delivery_key = 'grad:sub-ig-stranded'")
      .first<{ status: string }>();
    expect(markerStatus?.status).toBe("graduated");

    await coalesceCounterShards(db, { entityId: "sw-inline-grad", nowMs: BASE_TS + 10 });
    const afterGrad = await db
      .prepare("SELECT verified_submission_count FROM swarms WHERE id = 'sw-inline-grad'")
      .first<{ verified_submission_count: number }>();
    expect(afterGrad?.verified_submission_count).toBe(1);

    // Refuting a verified submission emits -1 verified_submission_count shard delta.
    await db
      .prepare(
        `INSERT INTO provisional_challenges (
           id, submission_id, swarm_id, challenger_user_id, challenge_tier, claim_kind,
           status, window_expires_at, created_at
         ) VALUES ('chal-ver-1', 'sub-ig-1', 'sw-inline-grad', 'u-ig-chal', 'steward_triaged',
                   'data_leakage', 'open', ?, ?)`,
      )
      .bind(BASE_TS + 10_000, BASE_TS + 20)
      .run();

    const refRes = await resolveProvisionalChallenge(env, {
      challengeId: "chal-ver-1",
      resolutionStatus: "upheld_refuted",
      resolverUserId: "u-ig-chal",
      resolutionNotes: "Confirmed leak",
      nowMs: BASE_TS + 30,
    });
    expect(refRes.ok).toBe(true);
    await coalesceCounterShards(db, { entityId: "sw-inline-grad", nowMs: BASE_TS + 40 });
    const afterRefute = await db
      .prepare("SELECT verified_submission_count FROM swarms WHERE id = 'sw-inline-grad'")
      .first<{ verified_submission_count: number }>();
    expect(afterRefute?.verified_submission_count).toBe(0);
  });

  it("isolates a throwing message inside worker.queue without aborting sibling Wave 2 messages", async () => {
    await seedSwarm({ id: "sw-q-iso", slug: "sw-q-iso" });
    await buildIncrementCounterShardStatement(db, {
      entityType: "swarm",
      entityId: "sw-q-iso",
      metric: "vote_count",
      delta: 7,
      shardKey: "k1",
      nowMs: BASE_TS,
    }).run();

    // Force a real thrown exception on msg-bad (github_sync), verifying msg-good still runs and acks.
    setTestHubFetch(async () => {
      throw new Error("simulated_sync_boom");
    });

    const outcomes: Array<{ id: string; action: "ack" | "retry" }> = [];
    const batch = {
      queue: "swarmcns-hub-sync",
      messages: [
        {
          id: "msg-bad",
          body: { kind: "github_sync", swarm_id: "sw-q-iso", enqueued_at: BASE_TS } as HubQueueMessage,
          ack: () => outcomes.push({ id: "msg-bad", action: "ack" }),
          retry: () => outcomes.push({ id: "msg-bad", action: "retry" }),
        },
        {
          id: "msg-good",
          body: { kind: "coalesce_counters", swarm_id: "sw-q-iso", enqueued_at: BASE_TS } as HubQueueMessage,
          ack: () => outcomes.push({ id: "msg-good", action: "ack" }),
          retry: () => outcomes.push({ id: "msg-good", action: "retry" }),
        },
      ],
    } as unknown as MessageBatch<HubQueueMessage>;

    await worker.queue!(batch, env, { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext);
    expect(outcomes).toEqual([
      { id: "msg-bad", action: "retry" },
      { id: "msg-good", action: "ack" },
    ]);

    const swarmRow = await db.prepare("SELECT vote_count FROM swarms WHERE id = 'sw-q-iso'").first<{ vote_count: number }>();
    expect(swarmRow?.vote_count).toBe(7);
  });

  it("awards host_clean_ship_bonus when submission_count and verified_submission_count sit uncoalesced in counter_shards", async () => {
    await seedUser({ id: "u-host-cs", githubId: 9100, handle: "host-cs" });
    await seedUser({ id: "u-ext-1", githubId: 9101, handle: "ext-1" });
    await seedUser({ id: "u-ext-2", githubId: 9102, handle: "ext-2" });
    await seedUser({ id: "u-ext-3", githubId: 9103, handle: "ext-3" });
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, title, summary, mode, status,
           editorial_lane, verification_oracle, metric_name, metric_direction,
           trust_tier, creator_user_id, submission_count, verified_submission_count,
           created_at, updated_at
         ) VALUES ('sw-cs-sharded', 'sw-cs-sharded', 'org/cs-sharded', 'Sharded Clean Ship',
                   'Verifies host_clean_ship_bonus before coalesce', 'duel', 'active',
                   'frontier_curated', 'deterministic_sandbox', 'score', 'maximize',
                   'official', 'u-host-cs', 0, 0, ?, ?)`,
      )
      .bind(BASE_TS, BASE_TS)
      .run();

    for (let i = 1; i <= 3; i += 1) {
      const subId = `sub-cs-${i}`;
      await db.batch([
        db
          .prepare(
            `INSERT INTO submissions (
               id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
               runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
               primary_metric_value, weight_class, rig_json, status, attested_at, verified_at
             ) VALUES (?, 'sw-cs-sharded', ?, 'org/cs-sharded', 99, ?, ?, 'github-hosted', ?, 1,
                       'ci_oidc_verified', 'pass', 1, ?, 'open', '{}', 'verified', ?, ?)`,
          )
          .bind(subId, `u-ext-${i}`, i, String(i).repeat(40), 9100 + i, 50 + i, BASE_TS + i, BASE_TS + i),
        buildIncrementCounterShardStatement(db, {
          entityType: "swarm",
          entityId: "sw-cs-sharded",
          metric: "submission_count",
          delta: 1,
          shardKey: subId,
          nowMs: BASE_TS + i,
        }),
        buildIncrementCounterShardStatement(db, {
          entityType: "swarm",
          entityId: "sw-cs-sharded",
          metric: "verified_submission_count",
          delta: 1,
          shardKey: subId,
          nowMs: BASE_TS + i,
        }),
      ]);
    }

    // Do NOT call coalesceCounterShards yet — raw swarms columns are still 0/0!
    const settle = await settleSubmissionCred(env, "sub-cs-3", { nowMs: BASE_TS + 100 });
    expect(settle.ok).toBe(true);

    const bonusRow = await db
      .prepare(
        `SELECT event_type, delta
         FROM cred_ledger
         WHERE idempotency_key = 'cred:sw-cs-sharded:host:clean_ship'`,
      )
      .first<{ event_type: string; delta: number }>();
    expect(bonusRow?.event_type).toBe("host_clean_ship_bonus");
    expect(bonusRow?.delta).toBe(50);
  });
});
