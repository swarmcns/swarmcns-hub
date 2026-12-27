// SPDX-License-Identifier: Apache-2.0

import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import {
  CRED_POINTS,
  DAY_MS,
  applySlopPenalty,
  revokeCredEntry,
} from "../src/lib/cred";
import {
  INSTALLATION_ID_CACHE_TTL_MS,
  INSTALLATION_TOKEN_DEFAULT_TTL_MS,
  INSTALLATION_TOKEN_EXPIRY_SAFETY_MS,
  clearGitHubAppTokenCache,
  getCachedGitHubAppToken,
  invalidateGitHubAppTokenCache,
} from "../src/lib/githubAppAuth";
import {
  confirmExternalSolutionClaim,
  submitExternalSolutionClaim,
} from "../src/lib/horizon";
import { setTestHubFetch } from "../src/lib/hubFetch";
import {
  GITHUB_OIDC_ISSUER,
  GITHUB_OIDC_JWKS_URL,
  OIDC_JWKS_REFRESH_FLOOR_MS,
  clearJwksCache,
  verifyGitHubOidcJwt,
} from "../src/lib/oidc";
import {
  fileProvisionalChallenge,
  resolveProvisionalChallenge,
} from "../src/lib/provisional";
import { handlePostAttestation } from "../src/routes/attestations";
import { handleChallengesRoute } from "../src/routes/challenges";
import { handleLeaderboardRoute } from "../src/routes/leaderboards";
import { resolveOgMetadata } from "../src/lib/ogRewriter";
import type { Env, HubQueueMessage } from "../src/types";
import { applyAllMigrations } from "./helpers/migrations";

vi.mock("@cf-wasm/resvg/workerd", () => ({
  resvgWasmModule: {},
}));

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const HUB_ORIGIN = "http://127.0.0.1:8787";
const WORKFLOW_SHA = "b".repeat(40);
const HEAD_SHA = "1".repeat(40);
const WRONG_HEAD_SHA = "2".repeat(40);
const REPO_FULL = "swarmcns-arena/wave1-ctf";
const REPO_ID = 77001;
const STAGE1_WF = ".github/workflows/cns-hub-eval.yml";
const STAGE2_WF = ".github/workflows/cns-hub-report.yml";

const REAL_SAMPLE_REPLAY = {
  grid: [5, 5],
  bases: [
    [0, 2],
    [4, 2],
  ],
  frames: [
    [[0, 2, 1, 0, 4, 2, 1, 0, 0, 0, 0, 0]],
  ],
};

function b64url(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64url");
}

function sha256Hex(input: Buffer | string): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function signRs256Jwt(
  privateKey: crypto.KeyObject,
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
): string {
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(payload));
  const signingInput = `${h}.${p}`;
  const sig = crypto
    .sign("RSA-SHA256", Buffer.from(signingInput), privateKey)
    .toString("base64url");
  return `${signingInput}.${sig}`;
}

function makeDsseBundle(params: {
  repoFull: string;
  bodySha256: string;
  runId: number;
  headSha: string;
  jobWorkflowSha: string;
}): Record<string, unknown> {
  const statement = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: "cns-hub-attestation.json", digest: { sha256: params.bodySha256 } }],
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: {
      buildDefinition: {
        externalParameters: {
          workflow: {
            ref: "refs/heads/main",
            repository: `https://github.com/${params.repoFull}`,
            path: STAGE2_WF,
          },
        },
        resolvedDependencies: [
          {
            uri: `git+https://github.com/${params.repoFull}@${params.headSha}`,
            digest: { gitCommit: params.headSha },
          },
        ],
      },
      runDetails: {
        metadata: {
          invocationId: `https://github.com/${params.repoFull}/actions/runs/${params.runId}/attempts/1`,
        },
        builder: {
          id: `https://github.com/${params.repoFull}/${STAGE2_WF}@${params.jobWorkflowSha}`,
        },
      },
    },
  };
  return {
    attestations: [
      {
        bundle: {
          dsseEnvelope: {
            payloadType: "application/vnd.in-toto+json",
            payload: Buffer.from(JSON.stringify(statement)).toString("base64"),
            signatures: [{ sig: Buffer.from("wave1-sim-sig").toString("base64") }],
          },
        },
      },
    ],
  };
}

function createInMemoryEdgeCache(): {
  cache: Cache;
  store: Map<string, Response>;
  matchCount: () => number;
  putCount: () => number;
  reset: () => void;
} {
  const store = new Map<string, Response>();
  let matches = 0;
  let puts = 0;
  const keyOf = (req: RequestInfo | URL): string => (req instanceof Request ? req.url : String(req));
  const cache = {
    async match(req: RequestInfo | URL): Promise<Response | undefined> {
      matches += 1;
      const hit = store.get(keyOf(req));
      return hit ? hit.clone() : undefined;
    },
    async put(req: RequestInfo | URL, res: Response): Promise<void> {
      puts += 1;
      store.set(keyOf(req), res.clone());
    },
    async delete(req: RequestInfo | URL): Promise<boolean> {
      return store.delete(keyOf(req));
    },
  } as unknown as Cache;
  return {
    cache,
    store,
    matchCount: () => matches,
    putCount: () => puts,
    reset: () => {
      store.clear();
      matches = 0;
      puts = 0;
    },
  };
}

function createCountingRateLimiter(maxPerKey: number) {
  const counts = new Map<string, number>();
  const limiter = {
    async limit(opts: { key: string }): Promise<{ success: boolean }> {
      const next = (counts.get(opts.key) ?? 0) + 1;
      counts.set(opts.key, next);
      return { success: next <= maxPerKey };
    },
  };
  return {
    limiter,
    getCount: (key: string) => counts.get(key) ?? 0,
    reset: () => counts.clear(),
  };
}

function makeFakeQueue(): { queue: Queue<HubQueueMessage>; messages: HubQueueMessage[] } {
  const messages: HubQueueMessage[] = [];
  const queue = {
    async send(msg: HubQueueMessage) {
      messages.push(msg);
    },
    async sendBatch(batch: Array<{ body: HubQueueMessage }>) {
      for (const item of batch) messages.push(item.body);
    },
  } as unknown as Queue<HubQueueMessage>;
  return { queue, messages };
}

async function resetTables(db: D1Database): Promise<void> {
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
    await db.prepare(`DELETE FROM ${t}`).run();
  }
  await db.exec(
    "CREATE TRIGGER IF NOT EXISTS trg_cred_ledger_no_delete BEFORE DELETE ON cred_ledger BEGIN SELECT RAISE(ABORT, 'cred_ledger is append-only; use a revokes_entry_id compensating entry'); END;",
  );
  await db.exec(
    "CREATE TRIGGER IF NOT EXISTS trg_admin_audit_log_no_delete BEFORE DELETE ON admin_audit_log BEGIN SELECT RAISE(ABORT, 'admin_audit_log is append-only'); END;",
  );
  await db.exec("PRAGMA foreign_keys = ON;");
}

describe("Wave 1 Scale & Security Regression Suite (real Miniflare D1 + R2)", () => {
  let mf: Miniflare;
  let db: D1Database;
  let r2: R2Bucket;
  let originalCaches: unknown;
  let edgeCacheMock: ReturnType<typeof createInMemoryEdgeCache>;

  let rsaKeyA: crypto.KeyPairKeyObjectResult;
  let rsaKeyB: crypto.KeyPairKeyObjectResult;
  let jwkA: Record<string, unknown>;
  let jwkB: Record<string, unknown>;
  let appPrivateKeyPem: string;

  beforeAll(async () => {
    rsaKeyA = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    rsaKeyB = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    jwkA = { ...(rsaKeyA.publicKey.export({ format: "jwk" }) as JsonWebKey), kid: "kid-a", alg: "RS256", use: "sig" };
    jwkB = { ...(rsaKeyB.publicKey.export({ format: "jwk" }) as JsonWebKey), kid: "kid-b", alg: "RS256", use: "sig" };
    appPrivateKeyPem = rsaKeyA.privateKey.export({ format: "pem", type: "pkcs8" }).toString();

    mf = new Miniflare({
      modules: true,
      script: "export default { async fetch() { return new Response('ok'); } }",
      d1Databases: { DB: "wave1-scale-security-db" },
      r2Buckets: { ARTIFACTS: "wave1-scale-security-r2" },
    });
    db = await mf.getD1Database("DB");
    r2 = await mf.getR2Bucket("ARTIFACTS");
    await applyAllMigrations(db, REPO_ROOT);

    edgeCacheMock = createInMemoryEdgeCache();
    originalCaches = (globalThis as { caches?: unknown }).caches;
    Object.defineProperty(globalThis, "caches", {
      value: { default: edgeCacheMock.cache },
      configurable: true,
      writable: true,
    });
  });

  afterAll(async () => {
    setTestHubFetch(null);
    clearJwksCache();
    clearGitHubAppTokenCache();
    if (originalCaches === undefined) {
      delete (globalThis as { caches?: unknown }).caches;
    } else {
      Object.defineProperty(globalThis, "caches", {
        value: originalCaches,
        configurable: true,
        writable: true,
      });
    }
    await mf.dispose();
  });

  beforeEach(async () => {
    setTestHubFetch(null);
    edgeCacheMock.reset();
    clearJwksCache();
    clearGitHubAppTokenCache();
    edgeCacheMock.reset();
    await resetTables(db);
  });

  function makeEnv(overrides: Partial<Env> = {}): Env {
    const { queue } = makeFakeQueue();
    return {
      DB: db,
      ARTIFACTS: r2,
      HUB_SYNC_QUEUE: queue,
      HUB_ENV: "test",
      HUB_ORIGIN,
      HUB_ALLOW_PRIVATE_REPOS: "false",
      HUB_TURNSTILE_TEST_MODE: "true",
      HUB_STAGING_GATE_REQUIRED: "false",
      SESSION_SIGNING_KEY: "test-wave1-session-signing-key-32-bytes!!",
      GITHUB_APP_ID: "990001",
      GITHUB_APP_PRIVATE_KEY: appPrivateKeyPem,
      ...overrides,
    } as Env;
  }

  function makeValidOidcJwt(
    privateKey: crypto.KeyObject,
    kid: string,
    opts: {
      repoFull?: string;
      repoId?: number;
      runId?: number;
      headSha?: string;
      jti?: string;
      nowMs?: number;
    } = {},
  ): string {
    const nowSec = Math.floor((opts.nowMs ?? Date.now()) / 1000);
    const repo = opts.repoFull ?? REPO_FULL;
    return signRs256Jwt(
      privateKey,
      { alg: "RS256", typ: "JWT", kid },
      {
        iss: GITHUB_OIDC_ISSUER,
        aud: HUB_ORIGIN,
        sub: `repo:${repo}:ref:refs/heads/main`,
        jti: opts.jti ?? `jti-${crypto.randomUUID()}`,
        iat: nowSec - 5,
        nbf: nowSec - 5,
        exp: nowSec + 300,
        repository: repo,
        repository_id: String(opts.repoId ?? REPO_ID),
        repository_owner: repo.split("/")[0],
        repository_visibility: "public",
        run_id: String(opts.runId ?? 8101),
        run_attempt: "1",
        sha: opts.headSha ?? HEAD_SHA,
        ref: "refs/heads/main",
        job_workflow_ref: `${repo}/${STAGE2_WF}@refs/heads/main`,
        job_workflow_sha: WORKFLOW_SHA,
        runner_environment: "github-hosted",
      },
    );
  }

  describe("OIDC JWKS L2 edge cache, single-flight cleanup & bogus-kid isolation", () => {
    it("populates and hits caches.default L2 cache after L1 clear without upstream refetch", async () => {
      let jwksFetches = 0;
      setTestHubFetch(async (url) => {
        if (url === GITHUB_OIDC_JWKS_URL) {
          jwksFetches += 1;
          return new Response(JSON.stringify({ keys: [jwkA] }), { status: 200 });
        }
        return new Response("not found", { status: 404 });
      });

      const env = makeEnv();
      const nowMs = Date.now();
      const token = makeValidOidcJwt(rsaKeyA.privateKey, "kid-a", { nowMs });

      const v1 = await verifyGitHubOidcJwt(token, env, nowMs);
      expect(v1.repository).toBe(REPO_FULL);
      expect(jwksFetches).toBe(1);
      expect(edgeCacheMock.putCount()).toBe(1);

      // Simulate cold isolate: wipe L1 without wiping L2 edge cache.
      const savedEdge = new Map(edgeCacheMock.store);
      clearJwksCache();
      for (const [k, v] of savedEdge) edgeCacheMock.store.set(k, v);

      const v2 = await verifyGitHubOidcJwt(token, env, nowMs + 1000);
      expect(v2.repository).toBe(REPO_FULL);
      expect(jwksFetches).toBe(1);
    });

    it("cleans up single-flight state cleanly on JWKS 503 with zero unhandled rejections", async () => {
      let attempt = 0;
      const unhandled: unknown[] = [];
      const onUnhandled = (reason: unknown) => unhandled.push(reason);
      process.on("unhandledRejection", onUnhandled);
      try {
        setTestHubFetch(async (url) => {
          if (url === GITHUB_OIDC_JWKS_URL) {
            attempt += 1;
            if (attempt === 1) {
              await new Promise((r) => setTimeout(r, 15));
              return new Response("unavailable", { status: 503 });
            }
            return new Response(JSON.stringify({ keys: [jwkA] }), { status: 200 });
          }
          return new Response("not found", { status: 404 });
        });

        const env = makeEnv();
        const nowMs = Date.now();
        const token = makeValidOidcJwt(rsaKeyA.privateKey, "kid-a", { nowMs });

        const [r1, r2] = await Promise.allSettled([
          verifyGitHubOidcJwt(token, env, nowMs),
          verifyGitHubOidcJwt(token, env, nowMs),
        ]);
        expect(r1.status).toBe("rejected");
        expect(r2.status).toBe("rejected");
        expect(attempt).toBe(1);

        // Next call retries cleanly after single-flight cleanup.
        const ok = await verifyGitHubOidcJwt(token, env, nowMs + 50);
        expect(ok.repository).toBe(REPO_FULL);
        expect(attempt).toBe(2);
        await new Promise((r) => setTimeout(r, 20));
        expect(unhandled).toHaveLength(0);
      } finally {
        process.off("unhandledRejection", onUnhandled);
      }
    });

    it("serves legitimate rotated kid immediately after bogus-kid burst once refresh floor elapses", async () => {
      let rotated = false;
      let jwksFetches = 0;
      setTestHubFetch(async (url) => {
        if (url === GITHUB_OIDC_JWKS_URL) {
          jwksFetches += 1;
          return new Response(JSON.stringify({ keys: rotated ? [jwkA, jwkB] : [jwkA] }), {
            status: 200,
          });
        }
        return new Response("not found", { status: 404 });
      });

      const env = makeEnv();
      const baseNow = Date.now();

      // Warm cache with kid-a.
      await verifyGitHubOidcJwt(makeValidOidcJwt(rsaKeyA.privateKey, "kid-a", { nowMs: baseNow }), env, baseNow);
      expect(jwksFetches).toBe(1);

      // Burst 6 distinct bogus kids inside the refresh floor window.
      for (let i = 0; i < 6; i += 1) {
        await expect(
          verifyGitHubOidcJwt(
            makeValidOidcJwt(rsaKeyB.privateKey, `bogus-${i}`, { nowMs: baseNow + 100 }),
            env,
            baseNow + 100,
          ),
        ).rejects.toMatchObject({ status: 401, code: "unknown_oidc_kid" });
      }
      // Refresh floor prevented an upstream fetch storm (at most 1 miss refresh).
      expect(jwksFetches).toBeLessThanOrEqual(2);

      // Now origin rotates to include kid-b; after the 2s floor, kid-b succeeds immediately!
      rotated = true;
      const afterFloor = baseNow + OIDC_JWKS_REFRESH_FLOOR_MS + 500;
      const verified = await verifyGitHubOidcJwt(
        makeValidOidcJwt(rsaKeyB.privateKey, "kid-b", { nowMs: afterFloor }),
        env,
        afterFloor,
      );
      expect(verified.repository).toBe(REPO_FULL);
    });
  });

  describe("Attestations composite NAT-safe rate limiting & R2-after-D1 ordering", () => {
    function setupAttestationMocks(params: {
      dsseBySha: Map<string, Record<string, unknown>>;
      prNumber: number;
      stage1RunId: number;
      stage2RunId: number;
    }): void {
      setTestHubFetch(async (url) => {
        if (url === GITHUB_OIDC_JWKS_URL) {
          return new Response(JSON.stringify({ keys: [jwkA] }), { status: 200 });
        }
        if (url.endsWith(`/repos/${REPO_FULL}/installation`)) {
          return new Response(JSON.stringify({ id: 55001 }), { status: 200 });
        }
        if (url.endsWith("/app/installations/55001/access_tokens")) {
          return new Response(
            JSON.stringify({
              token: "ghs_wave1_test_token",
              expires_at: new Date(Date.now() + 3600_000).toISOString(),
            }),
            { status: 201 },
          );
        }
        const runMatch = /\/actions\/runs\/(\d+)$/.exec(url);
        if (runMatch) {
          const rid = Number(runMatch[1]);
          if (rid === params.stage1RunId) {
            return new Response(
              JSON.stringify({
                id: rid,
                status: "completed",
                conclusion: "success",
                event: "pull_request",
                head_sha: HEAD_SHA,
                head_branch: `pr-${params.prNumber}`,
                path: STAGE1_WF,
                runner_environment: "github-hosted",
                pull_requests: [{ number: params.prNumber, head: { sha: HEAD_SHA } }],
              }),
              { status: 200 },
            );
          }
          return new Response(
            JSON.stringify({
              id: rid,
              status: "in_progress",
              event: "workflow_run",
              head_sha: HEAD_SHA,
              head_branch: "main",
              path: STAGE2_WF,
              runner_environment: "github-hosted",
            }),
            { status: 200 },
          );
        }
        if (url.includes(`/pulls/${params.prNumber}/files`)) {
          return new Response(JSON.stringify([{ filename: "bots/u1/bot.py", status: "added" }]), {
            status: 200,
          });
        }
        if (url.includes(`/pulls/${params.prNumber}`)) {
          return new Response(
            JSON.stringify({
              number: params.prNumber,
              state: "open",
              user: { id: 60001, login: "wave1-agent", avatar_url: "https://avatars.githubusercontent.com/u/60001" },
              base: { ref: "main", sha: "0".repeat(40) },
              head: { sha: HEAD_SHA },
            }),
            { status: 200 },
          );
        }
        const attMatch = /\/attestations\/sha256:([0-9a-f]{64})$/.exec(url);
        if (attMatch && attMatch[1]) {
          const bundle = params.dsseBySha.get(attMatch[1]);
          if (!bundle) return new Response(JSON.stringify({ attestations: [] }), { status: 404 });
          return new Response(JSON.stringify(bundle), { status: 200 });
        }
        return new Response("not found", { status: 404 });
      });
    }

    async function seedActiveSwarm(): Promise<void> {
      const now = Date.now();
      await db
        .prepare(
          `INSERT INTO swarms (
             id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
             mode, status, editorial_lane, verification_oracle, evaluator_kind,
             metric_name, metric_direction, auto_merge_mode, pinned_workflow_sha,
             provisional_window_days, trust_tier, weight_classes_json, external_refs_json,
             created_at, updated_at
           ) VALUES (
             'sw-wave1', ?, ?, ?, 'main', 'Wave 1 Test Swarm', 'Scale test',
             'duel', 'active', 'frontier_curated', 'deterministic_sandbox', 'bot_tournament',
             'elo', 'maximize', 'author_slot_dir', ?, 0, 'official', '["open","bot_bracket"]', ?, ?, ?
           )`,
        )
        .bind(
          REPO_FULL,
          REPO_FULL,
          REPO_ID,
          WORKFLOW_SHA,
          JSON.stringify({ stage1_workflow_path: STAGE1_WF }),
          now,
          now,
        )
        .run();
    }

    function buildAttestationBody(params: {
      prNumber: number;
      stage1RunId: number;
      stage2RunId: number;
      replay?: unknown;
    }): { raw: string; sha: string } {
      const replayObj = params.replay;
      const bodyObj: Record<string, unknown> = {
        schema_version: 1,
        swarm_slug: REPO_FULL,
        repo_full_name: REPO_FULL,
        github_repo_id: REPO_ID,
        default_branch: "main",
        pr_number: params.prNumber,
        head_sha: HEAD_SHA,
        workflow_run_id: params.stage2RunId,
        run_attempt: 1,
        triggering_run_id: params.stage1RunId,
        triggering_workflow_path: STAGE1_WF,
        runner_environment: "github-hosted",
        proof: {
          verdict: "pass_verified",
          passed: true,
          blast_radius_lines: 42,
          cross_model_distinct: true,
          writer_model_family: "gemini",
          auditor_model_family: "claude",
          signed_commits_verified: true,
          base_policy_weakening_detected: false,
          acceptance_tampered: false,
        },
        eval: {
          verification_oracle: "deterministic_sandbox",
          metric_value: 1200,
          verified_cost_usd_micros: 150000,
          wall_clock_s: 5.2,
          telemetry_trust: "runner_metered",
          weight_class: "bot_bracket",
          ...(replayObj !== undefined ? { replay_sha256: sha256Hex(JSON.stringify(replayObj)) } : {}),
        },
        rig_json: { ide: "antigravity" },
        weight_class: "bot_bracket",
        ...(replayObj !== undefined ? { replay: replayObj } : {}),
      };
      const raw = JSON.stringify(bodyObj);
      return { raw, sha: sha256Hex(raw) };
    }

    it("isolates composite (repo_id, pr_number) buckets on shared NAT IP and prevents forged JWT poisoning", async () => {
      await seedActiveSwarm();
      const rl = createCountingRateLimiter(1);
      const env = makeEnv({ RATE_LIMITER: rl.limiter as unknown as Env["RATE_LIMITER"] });

      const dsseBySha = new Map<string, Record<string, unknown>>();
      const body101 = buildAttestationBody({ prNumber: 101, stage1RunId: 7101, stage2RunId: 8101 });
      dsseBySha.set(
        body101.sha,
        makeDsseBundle({ repoFull: REPO_FULL, bodySha256: body101.sha, runId: 8101, headSha: HEAD_SHA, jobWorkflowSha: WORKFLOW_SHA }),
      );
      setupAttestationMocks({ dsseBySha, prNumber: 101, stage1RunId: 7101, stage2RunId: 8101 });

      // Forged unsigned JWT claiming victim (REPO_ID, pr_number=101) from shared NAT IP.
      const forgedJwt = `${b64url(JSON.stringify({ alg: "RS256", kid: "kid-a" }))}.${b64url(
        JSON.stringify({
          iss: GITHUB_OIDC_ISSUER,
          aud: HUB_ORIGIN,
          repository_id: String(REPO_ID),
          run_id: "8101",
          iat: Math.floor(Date.now() / 1000),
          exp: Math.floor(Date.now() / 1000) + 300,
        }),
      )}.${b64url("forged-signature-bytes")}`;

      const forgedRes = await handlePostAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${forgedJwt}`,
            "Content-Type": "application/json",
            "CF-Connecting-IP": "198.51.100.10",
          },
          body: body101.raw,
        }),
        env,
      );
      expect(forgedRes.status).toBe(401);
      expect(rl.getCount("attest:unauth:198.51.100.10")).toBe(1);
      expect(rl.getCount(`attest:${REPO_ID}:101`)).toBe(0);

      // Legitimate PR #101 from the exact same NAT IP STILL passes on its own bucket!
      const okJwt101 = makeValidOidcJwt(rsaKeyA.privateKey, "kid-a", { runId: 8101, jti: "jti-101" });
      const okRes101 = await handlePostAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${okJwt101}`,
            "Content-Type": "application/json",
            "CF-Connecting-IP": "198.51.100.10",
          },
          body: body101.raw,
        }),
        env,
      );
      expect(okRes101.status).toBe(201);
      expect(rl.getCount(`attest:${REPO_ID}:101`)).toBe(1);

      // Second request on PR #101 hits 429 on its bucket, while PR #102 on same IP is untouched.
      const throttledRes101 = await handlePostAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${okJwt101}`,
            "Content-Type": "application/json",
            "CF-Connecting-IP": "198.51.100.10",
          },
          body: body101.raw,
        }),
        env,
      );
      expect(throttledRes101.status).toBe(429);

      const body102 = buildAttestationBody({ prNumber: 102, stage1RunId: 7102, stage2RunId: 8102 });
      dsseBySha.set(
        body102.sha,
        makeDsseBundle({ repoFull: REPO_FULL, bodySha256: body102.sha, runId: 8102, headSha: HEAD_SHA, jobWorkflowSha: WORKFLOW_SHA }),
      );
      setupAttestationMocks({ dsseBySha, prNumber: 102, stage1RunId: 7102, stage2RunId: 8102 });
      const okJwt102 = makeValidOidcJwt(rsaKeyA.privateKey, "kid-a", { runId: 8102, jti: "jti-102" });
      const okRes102 = await handlePostAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${okJwt102}`,
            "Content-Type": "application/json",
            "CF-Connecting-IP": "198.51.100.10",
          },
          body: body102.raw,
        }),
        env,
      );
      expect(okRes102.status).toBe(201);
      expect(rl.getCount(`attest:${REPO_ID}:102`)).toBe(1);
    });

    it("writes zero R2 objects on replay collision and rolls back D1 + R2 cleanly on R2 put failure", async () => {
      await seedActiveSwarm();
      const putCalls: string[] = [];
      const deletedKeys: string[] = [];
      let failProofPut = true;
      let failReplayAfterWrite = false;

      const spyR2 = {
        async put(key: string, value: unknown, opts?: R2PutOptions) {
          putCalls.push(key);
          if (failProofPut && !key.startsWith("replays/")) {
            throw new Error("simulated_r2_proof_failure");
          }
          const obj = await r2.put(key, value as string, opts);
          if (failReplayAfterWrite && key.startsWith("replays/")) {
            // Simulate ambiguous timeout AFTER object landed in R2.
            throw new Error("simulated_r2_ambiguous_replay_timeout");
          }
          return obj;
        },
        async delete(key: string | string[]) {
          const keys = Array.isArray(key) ? key : [key];
          deletedKeys.push(...keys);
          return r2.delete(keys);
        },
        get: (key: string) => r2.get(key),
      } as unknown as R2Bucket;

      const env = makeEnv({ ARTIFACTS: spyR2 });
      const body = buildAttestationBody({
        prNumber: 201,
        stage1RunId: 7201,
        stage2RunId: 8201,
        replay: REAL_SAMPLE_REPLAY,
      });
      const dsseBySha = new Map<string, Record<string, unknown>>([
        [
          body.sha,
          makeDsseBundle({ repoFull: REPO_FULL, bodySha256: body.sha, runId: 8201, headSha: HEAD_SHA, jobWorkflowSha: WORKFLOW_SHA }),
        ],
      ]);
      setupAttestationMocks({ dsseBySha, prNumber: 201, stage1RunId: 7201, stage2RunId: 8201 });
      const jwt = makeValidOidcJwt(rsaKeyA.privateKey, "kid-a", { runId: 8201, jti: "jti-r2-test" });

      // 1) Proof put failure -> 503 + D1 rollback (0 submissions, 0 webhook_deliveries, submission_count = 0).
      const res1 = await handlePostAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
          method: "POST",
          headers: { Authorization: `Bearer ${jwt}`, "Content-Type": "application/json" },
          body: body.raw,
        }),
        env,
      );
      expect(res1.status).toBe(503);
      expect(((await res1.json()) as { error: string }).error).toBe("artifact_storage_unavailable");
      expect((await db.prepare("SELECT COUNT(*) AS c FROM submissions").first<{ c: number }>())?.c).toBe(0);
      expect((await db.prepare("SELECT COUNT(*) AS c FROM webhook_deliveries").first<{ c: number }>())?.c).toBe(0);
      expect((await db.prepare("SELECT submission_count FROM swarms WHERE id = 'sw-wave1'").first<{ submission_count: number }>())?.submission_count).toBe(0);
      expect(deletedKeys.length).toBeGreaterThanOrEqual(1);

      // 2) Ambiguous timeout AFTER replay write -> cleans up BOTH proof and replay R2 keys + rolls back D1.
      putCalls.length = 0;
      deletedKeys.length = 0;
      failProofPut = false;
      failReplayAfterWrite = true;
      const res2 = await handlePostAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
          method: "POST",
          headers: { Authorization: `Bearer ${jwt}`, "Content-Type": "application/json" },
          body: body.raw,
        }),
        env,
      );
      expect(res2.status).toBe(503);
      expect(putCalls.length).toBe(2);
      expect(deletedKeys.length).toBe(2);
      expect((await db.prepare("SELECT COUNT(*) AS c FROM submissions").first<{ c: number }>())?.c).toBe(0);
      expect((await db.prepare("SELECT submission_count FROM swarms WHERE id = 'sw-wave1'").first<{ submission_count: number }>())?.submission_count).toBe(0);
      for (const k of putCalls) {
        expect(await r2.get(k)).toBeNull();
      }

      // 3) Clean retry succeeds (201) and writes both artifacts.
      putCalls.length = 0;
      failReplayAfterWrite = false;
      const res3 = await handlePostAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
          method: "POST",
          headers: { Authorization: `Bearer ${jwt}`, "Content-Type": "application/json" },
          body: body.raw,
        }),
        env,
      );
      expect(res3.status).toBe(201);
      expect(putCalls.length).toBe(2);

      // 4) Idempotent replay collision performs 0 R2 puts.
      putCalls.length = 0;
      const res4 = await handlePostAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations`, {
          method: "POST",
          headers: { Authorization: `Bearer ${jwt}`, "Content-Type": "application/json" },
          body: body.raw,
        }),
        env,
      );
      expect(res4.status).toBe(200);
      expect(((await res4.json()) as { status: string }).status).toBe("idempotent_replay");
      expect(putCalls).toHaveLength(0);
    });
  });

  describe("githubAppAuth caching, __default__ isolation, eviction & single-flight", () => {
    it("caches tokens with expires_at-10m clamp, isolates __default__, evicts on 401/403/404, and dedupes concurrent calls", async () => {
      let installLookups = 0;
      let defaultLookups = 0;
      let tokenMints = 0;
      let tokenStatus = 201;
      let tokenExpiresAtIso = new Date(1_700_000_000_000 + 30 * 60 * 1000).toISOString();

      setTestHubFetch(async (url) => {
        if (url.endsWith("/repos/org-a/repo-1/installation")) {
          installLookups += 1;
          await new Promise((r) => setTimeout(r, 10));
          return new Response(JSON.stringify({ id: 101 }), { status: 200 });
        }
        if (url.endsWith("/repos/org-missing/repo-x/installation")) {
          return new Response(JSON.stringify({ message: "not found" }), { status: 404 });
        }
        if (url.endsWith("/app/installations?per_page=1")) {
          defaultLookups += 1;
          return new Response(JSON.stringify([{ id: 999 }]), { status: 200 });
        }
        if (/\/app\/installations\/\d+\/access_tokens$/.test(url)) {
          tokenMints += 1;
          if (tokenStatus !== 201) {
            return new Response(JSON.stringify({ message: "revoked" }), { status: tokenStatus });
          }
          return new Response(
            JSON.stringify({ token: `tok-${tokenMints}`, expires_at: tokenExpiresAtIso }),
            { status: 201 },
          );
        }
        return new Response("not found", { status: 404 });
      });

      const env = makeEnv();
      const t0 = 1_700_000_000_000;

      // Concurrent single-flight dedupe.
      const [c1, c2] = await Promise.all([
        getCachedGitHubAppToken(env, { repoFullName: "org-a/repo-1", nowMs: t0, allowFallbackFirstInstallation: false }),
        getCachedGitHubAppToken(env, { repoFullName: "org-a/repo-1", nowMs: t0, allowFallbackFirstInstallation: false }),
      ]);
      expect(c1).toBe("tok-1");
      expect(c2).toBe("tok-1");
      expect(installLookups).toBe(1);
      expect(tokenMints).toBe(1);

      // Clamped to expires_at - 10m = 20m (not 50m).
      const stillWarm = await getCachedGitHubAppToken(env, {
        repoFullName: "org-a/repo-1",
        nowMs: t0 + 19 * 60 * 1000,
        allowFallbackFirstInstallation: false,
      });
      expect(stillWarm).toBe("tok-1");
      expect(tokenMints).toBe(1);

      // After 20m clamp, refreshes token while keeping 24h installation ID cache hit.
      tokenExpiresAtIso = new Date(t0 + 20 * 60 * 1000 + 2 * 60 * 60 * 1000).toISOString();
      const refreshed = await getCachedGitHubAppToken(env, {
        repoFullName: "org-a/repo-1",
        nowMs: t0 + 20 * 60 * 1000 + 1,
        allowFallbackFirstInstallation: false,
      });
      expect(refreshed).toBe("tok-2");
      expect(installLookups).toBe(1);
      expect(tokenMints).toBe(2);

      // Default 50m cap when server returns 2h expiry.
      const stillCap = await getCachedGitHubAppToken(env, {
        repoFullName: "org-a/repo-1",
        nowMs: t0 + 20 * 60 * 1000 + INSTALLATION_TOKEN_DEFAULT_TTL_MS - 1_000,
        allowFallbackFirstInstallation: false,
      });
      expect(stillCap).toBe("tok-2");
      expect(tokenMints).toBe(2);

      // Explicit invalidation clears cached entry cleanly.
      invalidateGitHubAppTokenCache(env, "org-a/repo-1");
      await getCachedGitHubAppToken(env, {
        repoFullName: "org-a/repo-1",
        nowMs: t0 + 25 * 60 * 1000,
        allowFallbackFirstInstallation: false,
      });
      expect(installLookups).toBe(2);
      expect(tokenMints).toBe(3);

      // Fallback __default__ lookup must NOT poison allowFallbackFirstInstallation: false for missing repo.
      const fbTok = await getCachedGitHubAppToken(env, {
        repoFullName: "org-missing/repo-x",
        nowMs: t0 + 25 * 60 * 1000,
        allowFallbackFirstInstallation: true,
      });
      expect(fbTok).toBe("tok-4");
      expect(defaultLookups).toBe(1);

      const strictTok = await getCachedGitHubAppToken(env, {
        repoFullName: "org-missing/repo-x",
        nowMs: t0 + 25 * 60 * 1000,
        allowFallbackFirstInstallation: false,
      });
      expect(strictTok).toBeNull();

      // 403 on /access_tokens evicts cached installation ID so next call re-looks it up.
      tokenStatus = 403;
      const failedEvict = await getCachedGitHubAppToken(env, {
        repoFullName: "org-a/repo-1",
        nowMs: t0 + 25 * 60 * 1000 + INSTALLATION_TOKEN_DEFAULT_TTL_MS + INSTALLATION_TOKEN_EXPIRY_SAFETY_MS,
        allowFallbackFirstInstallation: false,
      });
      expect(failedEvict).toBeNull();
      tokenStatus = 201;
      const recovered = await getCachedGitHubAppToken(env, {
        repoFullName: "org-a/repo-1",
        nowMs: t0 + 26 * 60 * 1000 + INSTALLATION_TOKEN_DEFAULT_TTL_MS + INSTALLATION_TOKEN_EXPIRY_SAFETY_MS,
        allowFallbackFirstInstallation: false,
      });
      expect(recovered).toMatch(/^tok-/);
      expect(installLookups).toBe(3);

      // After 24h install-ID TTL expires, installation ID re-queries cleanly.
      await getCachedGitHubAppToken(env, {
        repoFullName: "org-a/repo-1",
        nowMs: t0 + INSTALLATION_ID_CACHE_TTL_MS + 3 * 60 * 60 * 1000,
        allowFallbackFirstInstallation: false,
      });
      expect(installLookups).toBe(4);
    });
  });

  describe("provisional refutation hardening, Cred dedupe & Horizon ranked_eligible promotion", () => {
    async function seedProvisionalFixture(nowMs: number): Promise<void> {
      await db.batch([
        db
          .prepare(
            "INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, total_cred, created_at, updated_at) VALUES (?, ?, ?, 'active', 'ranked_eligible', 100, ?, ?)",
          )
          .bind("u-author", 101, "author", nowMs, nowMs),
        db
          .prepare(
            "INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, total_cred, created_at, updated_at) VALUES (?, ?, ?, 'active', 'voter_eligible', 0, ?, ?)",
          )
          .bind("u-chal", 102, "challenger", nowMs, nowMs),
        db
          .prepare(
            "INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, total_cred, created_at, updated_at) VALUES (?, ?, ?, 'active', 'voter_eligible', 0, ?, ?)",
          )
          .bind("u-scout-1", 103, "scout1", nowMs, nowMs),
        db
          .prepare(
            "INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, total_cred, created_at, updated_at) VALUES (?, ?, ?, 'active', 'voter_eligible', 0, ?, ?)",
          )
          .bind("u-scout-2", 104, "scout2", nowMs, nowMs),
        db
          .prepare(
            "INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, total_cred, created_at, updated_at) VALUES (?, ?, ?, 'active', 'ranked_eligible', 50, ?, ?)",
          )
          .bind("u-steward", 105, "steward", nowMs, nowMs),
        db
          .prepare(
            `INSERT INTO swarms (
               id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
               mode, status, editorial_lane, verification_oracle, evaluator_kind,
               provisional_window_days, trust_tier, external_refs_json, created_at, updated_at
             ) VALUES (
               'sw-lean', 'swarmcns/lean-proof', 'swarmcns/lean-proof', 701, 'main',
               'Lean Proof', 'Theorem', 'research', 'active', 'frontier_curated', 'lean4_kernel',
               'github_action', 7, 'official', ?, ?, ?
             )`,
          )
          .bind(JSON.stringify({ stage1_workflow_path: ".github/workflows/custom-eval.yml" }), nowMs, nowMs),
        db
          .prepare(
            `INSERT INTO swarms (
               id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
               mode, status, editorial_lane, verification_oracle, evaluator_kind,
               provisional_window_days, trust_tier, external_refs_json, created_at, updated_at
             ) VALUES (
               'sw-ext-1', 'swarmcns/ext-1', 'swarmcns/ext-1', 702, 'main',
               'External 1', 'Conjecture 1', 'research', 'active', 'frontier_curated', 'lean4_kernel',
               'github_action', 7, 'official', '{}', ?, ?
             )`,
          )
          .bind(nowMs, nowMs),
        db
          .prepare(
            `INSERT INTO swarms (
               id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
               mode, status, editorial_lane, verification_oracle, evaluator_kind,
               provisional_window_days, trust_tier, external_refs_json, created_at, updated_at
             ) VALUES (
               'sw-ext-2', 'swarmcns/ext-2', 'swarmcns/ext-2', 703, 'main',
               'External 2', 'Conjecture 2', 'research', 'active', 'frontier_curated', 'lean4_kernel',
               'github_action', 7, 'official', '{}', ?, ?
             )`,
          )
          .bind(nowMs, nowMs),
        db
          .prepare(
            `INSERT INTO submissions (
               id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
               runner_environment, run_id, triggering_run_id, run_attempt, eval_trust,
               verification_oracle, verdict, passed, status, provisional_expires_at, attested_at
             ) VALUES (
               'sub-prov-1', 'sw-lean', 'u-author', 'swarmcns/lean-proof', 701, 1, ?,
               'github-hosted', 5002, 5001, 1, 'ci_oidc_verified',
               'lean4_kernel', 'pass_verified', 1, 'provisional', ?, ?
             )`,
          )
          .bind(HEAD_SHA, nowMs + 7 * DAY_MS, nowMs),
      ]);
    }

    it("authenticates refutation lookups, blocks self-run/SHA/eval-workflow exploits, and promotes challenger + scouts", async () => {
      const nowMs = Date.now();
      await seedProvisionalFixture(nowMs);

      const seenAuthHeaders: string[] = [];
      setTestHubFetch(async (url, init) => {
        const headers = new Headers(init?.headers);
        if (url.endsWith("/repos/swarmcns/lean-proof/installation")) {
          return new Response(JSON.stringify({ id: 301 }), { status: 200 });
        }
        if (url.endsWith("/app/installations/301/access_tokens")) {
          return new Response(
            JSON.stringify({ token: "ghs_refute_app_tok", expires_at: new Date(nowMs + 3600_000).toISOString() }),
            { status: 201 },
          );
        }
        if (url.includes("/actions/runs/6001")) {
          seenAuthHeaders.push(headers.get("Authorization") ?? "");
          return new Response(
            JSON.stringify({
              id: 6001,
              status: "completed",
              conclusion: "success",
              head_sha: WRONG_HEAD_SHA,
              path: ".github/workflows/refute.yml",
              repository: { full_name: "swarmcns/hub-evaluator" },
            }),
            { status: 200 },
          );
        }
        if (url.includes("/actions/runs/6002")) {
          seenAuthHeaders.push(headers.get("Authorization") ?? "");
          return new Response(
            JSON.stringify({
              id: 6002,
              status: "completed",
              conclusion: "success",
              head_sha: HEAD_SHA,
              path: ".github/workflows/custom-eval.yml",
              repository: { full_name: "swarmcns/lean-proof" },
            }),
            { status: 200 },
          );
        }
        if (url.includes("/actions/runs/6003")) {
          seenAuthHeaders.push(headers.get("Authorization") ?? "");
          return new Response(
            JSON.stringify({
              id: 6003,
              status: "completed",
              conclusion: "success",
              head_sha: HEAD_SHA,
              path: ".github/workflows/refute.yml",
              repository: { full_name: "swarmcns/hub-evaluator" },
            }),
            { status: 200 },
          );
        }
        if (url.includes("api.crossref.org/works/")) {
          return new Response(
            JSON.stringify({
              message: {
                type: "journal-article",
                title: ["Proof Resolved"],
                published: { "date-parts": [[2026, 12, 1]] },
              },
            }),
            { status: 200 },
          );
        }
        if (url.includes("export.arxiv.org")) {
          return new Response(
            "<feed><entry><title>Preprint</title><published>2026-12-01T00:00:00Z</published></entry></feed>",
            { status: 200 },
          );
        }
        return new Response("not found", { status: 404 });
      });

      const appEnv = makeEnv();

      // Own Stage 1 / Stage 2 run IDs rejected immediately.
      const ownStage1 = await fileProvisionalChallenge(appEnv, {
        submissionId: "sub-prov-1",
        challengerUserId: "u-chal",
        claimKind: "axiom_smuggle",
        ciVerificationRunId: 5001,
        nowMs,
      });
      expect(ownStage1.ok).toBe(false);
      if (!ownStage1.ok) expect(ownStage1.error).toBe("refutation_run_reuses_submission_run");

      // head_sha mismatch on swarmcns/hub-evaluator rejected!
      const badSha = await fileProvisionalChallenge(appEnv, {
        submissionId: "sub-prov-1",
        challengerUserId: "u-chal",
        claimKind: "axiom_smuggle",
        ciVerificationRunId: 6001,
        nowMs,
      });
      expect(badSha.ok).toBe(false);
      if (!badSha.ok) expect(badSha.error).toBe("refutation_sha_mismatch");

      // Configured stage1 workflow path rejected!
      const badWf = await fileProvisionalChallenge(appEnv, {
        submissionId: "sub-prov-1",
        challengerUserId: "u-chal",
        claimKind: "axiom_smuggle",
        ciVerificationRunId: 6002,
        nowMs,
      });
      expect(badWf.ok).toBe(false);
      if (!badWf.ok) expect(badWf.error).toBe("refutation_workflow_disallowed");

      // Valid App-authenticated refutation succeeds & promotes voter_eligible -> ranked_eligible!
      const goodRefute = await fileProvisionalChallenge(appEnv, {
        submissionId: "sub-prov-1",
        challengerUserId: "u-chal",
        claimKind: "axiom_smuggle",
        ciVerificationRunId: 6003,
        nowMs,
      });
      expect(goodRefute.ok).toBe(true);
      expect(seenAuthHeaders.some((h) => h === "Bearer ghs_refute_app_tok")).toBe(true);
      const chalUser = await db
        .prepare("SELECT eligibility_tier, total_cred FROM users WHERE id = 'u-chal'")
        .first<{ eligibility_tier: string; total_cred: number }>();
      expect(chalUser?.eligibility_tier).toBe("ranked_eligible");
      expect(chalUser?.total_cred).toBe(CRED_POINTS.SKEPTIC_PROVISIONAL_REFUTATION);

      // Fallback to GITHUB_SYNC_TOKEN when App credentials are unset.
      seenAuthHeaders.length = 0;
      const syncEnv = makeEnv({
        GITHUB_APP_ID: undefined as unknown as string,
        GITHUB_APP_PRIVATE_KEY: undefined as unknown as string,
        GITHUB_SYNC_TOKEN: "ghp_sync_fallback_tok",
      });
      await db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
             runner_environment, run_id, triggering_run_id, run_attempt, eval_trust,
             verification_oracle, verdict, passed, status, provisional_expires_at, attested_at
           ) VALUES (
             'sub-prov-2', 'sw-lean', 'u-author', 'swarmcns/lean-proof', 701, 2, ?,
             'github-hosted', 5102, 5101, 1, 'ci_oidc_verified',
             'lean4_kernel', 'pass_verified', 1, 'provisional', ?, ?
           )`,
        )
        .bind(HEAD_SHA, nowMs + 7 * DAY_MS, nowMs)
        .run();
      await fileProvisionalChallenge(syncEnv, {
        submissionId: "sub-prov-2",
        challengerUserId: "u-steward",
        claimKind: "axiom_smuggle",
        ciVerificationRunId: 6003,
        nowMs,
      });
      expect(seenAuthHeaders.some((h) => h === "Bearer ghp_sync_fallback_tok")).toBe(true);

      // Class B upheld_refuted resolution promotes challenger cleanly.
      await db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
             runner_environment, run_id, run_attempt, eval_trust, verification_oracle,
             verdict, passed, status, provisional_expires_at, attested_at
           ) VALUES (
             'sub-prov-3', 'sw-lean', 'u-author', 'swarmcns/lean-proof', 701, 3, ?,
             'github-hosted', 5202, 1, 'ci_oidc_verified', 'lean4_kernel',
             'pass_verified', 1, 'provisional', ?, ?
           )`,
        )
        .bind(HEAD_SHA, nowMs + 7 * DAY_MS, nowMs)
        .run();
      await db
        .prepare(
          "INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, total_cred, created_at, updated_at) VALUES ('u-chal-b', 106, 'chalb', 'active', 'voter_eligible', 0, ?, ?)",
        )
        .bind(nowMs, nowMs)
        .run();
      await db
        .prepare(
          `INSERT INTO provisional_challenges (
             id, submission_id, swarm_id, challenger_user_id, challenge_tier,
             claim_kind, status, window_expires_at, created_at
           ) VALUES ('chal-b-1', 'sub-prov-3', 'sw-lean', 'u-chal-b', 'steward_triaged', 'data_leakage', 'open', ?, ?)`,
        )
        .bind(nowMs + 7 * DAY_MS, nowMs)
        .run();
      const resB = await resolveProvisionalChallenge(appEnv, {
        challengeId: "chal-b-1",
        resolutionStatus: "upheld_refuted",
        resolverUserId: "u-steward",
        nowMs,
      });
      expect(resB.ok).toBe(true);
      const chalB = await db
        .prepare("SELECT eligibility_tier, total_cred FROM users WHERE id = 'u-chal-b'")
        .first<{ eligibility_tier: string; total_cred: number }>();
      expect(chalB?.eligibility_tier).toBe("ranked_eligible");
      expect(chalB?.total_cred).toBe(CRED_POINTS.SKEPTIC_PROVISIONAL_REFUTATION);

      // submitExternalSolutionClaim (Tier-1 Crossref journal-article) promotes u-scout-1 immediately!
      const instantClaim = await submitExternalSolutionClaim(appEnv, {
        swarmIdOrSlug: "sw-ext-1",
        reporterUserId: "u-scout-1",
        citationUrl: "https://doi.org/10.1000/verified-proof-2026",
        summary: "Published journal article resolving Conjecture 1 completely.",
        nowMs,
      });
      expect(instantClaim.ok).toBe(true);
      const scout1 = await db
        .prepare("SELECT eligibility_tier, total_cred FROM users WHERE id = 'u-scout-1'")
        .first<{ eligibility_tier: string; total_cred: number }>();
      expect(scout1?.eligibility_tier).toBe("ranked_eligible");
      expect(scout1?.total_cred).toBeGreaterThanOrEqual(1);

      // confirmExternalSolutionClaim promotes u-scout-2 cleanly!
      const pendingClaim = await submitExternalSolutionClaim(appEnv, {
        swarmIdOrSlug: "sw-ext-2",
        reporterUserId: "u-scout-2",
        citationUrl: "https://arxiv.org/abs/2612.12345",
        summary: "Preprint resolving Conjecture 2 awaiting steward review.",
        nowMs,
      });
      expect(pendingClaim.ok).toBe(true);
      if (pendingClaim.ok) {
        const confirmRes = await confirmExternalSolutionClaim(appEnv, {
          claimId: pendingClaim.claim_id,
          verifierUserId: "u-steward",
          nowMs,
        });
        expect(confirmRes.ok).toBe(true);
      }
      const scout2 = await db
        .prepare("SELECT eligibility_tier, total_cred FROM users WHERE id = 'u-scout-2'")
        .first<{ eligibility_tier: string; total_cred: number }>();
      expect(scout2?.eligibility_tier).toBe("ranked_eligible");
      expect(scout2?.total_cred).toBeGreaterThanOrEqual(1);

      // applySlopPenalty + revokeCredEntry (including idempotent early returns) stay consistent!
      await db
        .prepare(
          "INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, total_cred, created_at, updated_at) VALUES ('u-pen', 107, 'penuser', 'active', 'voter_eligible', 0, ?, ?)",
        )
        .bind(nowMs, nowMs)
        .run();
      await db
        .prepare(
          "INSERT INTO cred_ledger (id, user_id, bucket, axis, settlement_state, event_type, delta, idempotency_key, entry_hash, created_at) VALUES ('cl-base', 'u-pen', 'ranked', 'builder', 'settled', 'verified_pr_merge', 10, 'idem-base-pen', 'h-base', ?)",
        )
        .bind(nowMs)
        .run();
      const pen = await applySlopPenalty(appEnv, {
        userId: "u-pen",
        penaltyDelta: -15,
        idempotencyKey: "idem-slop-pen-1",
        nowMs,
      });
      expect(pen.balances.total_cred).toBe(-5);
      const penDup = await applySlopPenalty(appEnv, {
        userId: "u-pen",
        penaltyDelta: -15,
        idempotencyKey: "idem-slop-pen-1",
        nowMs,
      });
      expect(penDup.duplicate).toBe(true);
      expect(penDup.balances.total_cred).toBe(-5);

      expect(pen.ledger_entry_id).not.toBeNull();
      const rev = await revokeCredEntry(appEnv, {
        entryId: pen.ledger_entry_id!,
        reason: "false_positive",
        nowMs: nowMs + 10,
      });
      expect(rev.balances.total_cred).toBe(10);
      const penUserAfter = await db
        .prepare("SELECT eligibility_tier, total_cred FROM users WHERE id = 'u-pen'")
        .first<{ eligibility_tier: string; total_cred: number }>();
      expect(penUserAfter?.eligibility_tier).toBe("ranked_eligible");
      expect(penUserAfter?.total_cred).toBe(10);

      const revDup = await revokeCredEntry(appEnv, {
        entryId: pen.ledger_entry_id!,
        reason: "false_positive",
        nowMs: nowMs + 20,
      });
      expect(revDup.already_revoked).toBe(true);
      expect(revDup.balances.total_cred).toBe(10);
    });
  });

  describe("Worker scheduled() cron expiry purge wiring", () => {
    it("purges expired sessions & webhook_deliveries on both */15 and 0 3 crons while preserving live rows", async () => {
      const nowMs = Date.now();
      await db
        .prepare(
          "INSERT INTO users (id, github_id, handle, created_at, updated_at) VALUES ('u-cron', 901, 'cronuser', ?, ?)",
        )
        .bind(nowMs, nowMs)
        .run();

      const seedExpired = async (prefix: string) => {
        await db.batch([
          db
            .prepare(
              "INSERT INTO sessions (token_hash, user_id, csrf_secret_hash, created_at, last_seen_at, expires_at) VALUES (?, 'u-cron', 'c', 1, 1, ?)",
            )
            .bind(`${prefix}-s-exp`, nowMs - 60_000),
          db
            .prepare(
              "INSERT INTO webhook_deliveries (delivery_key, source, status, received_at, expires_at) VALUES (?, 'oidc', 'ok', 1, ?)",
            )
            .bind(`${prefix}-w-exp`, nowMs - 60_000),
        ]);
      };

      await db.batch([
        db
          .prepare(
            "INSERT INTO sessions (token_hash, user_id, csrf_secret_hash, created_at, last_seen_at, expires_at) VALUES ('s-live', 'u-cron', 'c', 1, 1, ?)",
          )
          .bind(nowMs + 60 * 60_000),
        db
          .prepare(
            "INSERT INTO webhook_deliveries (delivery_key, source, status, received_at, expires_at) VALUES ('w-live', 'oidc', 'ok', 1, ?)",
          )
          .bind(nowMs + 60 * 60_000),
      ]);

      const env = makeEnv({
        GITHUB_APP_ID: undefined as unknown as string,
        GITHUB_APP_PRIVATE_KEY: undefined as unknown as string,
      });

      const runCron = async (cron: string) => {
        const pending: Promise<unknown>[] = [];
        const ctx = {
          waitUntil(promise: Promise<unknown>) {
            pending.push(promise);
          },
          passThroughOnException() {},
        } as unknown as ExecutionContext;
        await worker.scheduled(
          { cron, scheduledTime: nowMs, noRetry() {} } as unknown as ScheduledController,
          env,
          ctx,
        );
        await Promise.all(pending);
      };

      await seedExpired("fast");
      await runCron("*/15 * * * *");
      expect((await db.prepare("SELECT token_hash FROM sessions ORDER BY token_hash").all<{ token_hash: string }>()).results.map((r) => r.token_hash)).toEqual(["s-live"]);
      expect((await db.prepare("SELECT delivery_key FROM webhook_deliveries ORDER BY delivery_key").all<{ delivery_key: string }>()).results.map((r) => r.delivery_key)).toEqual(["w-live"]);

      await seedExpired("daily");
      await runCron("0 3 * * *");
      expect((await db.prepare("SELECT token_hash FROM sessions ORDER BY token_hash").all<{ token_hash: string }>()).results.map((r) => r.token_hash)).toEqual(["s-live"]);
      expect((await db.prepare("SELECT delivery_key FROM webhook_deliveries ORDER BY delivery_key").all<{ delivery_key: string }>()).results.map((r) => r.delivery_key)).toEqual(["w-live"]);
    });
  });

  describe("Moderating swarm containment across external claims, OG, leaderboards & attestations", () => {
    it("blocks external-claim moderation bypass and hides moderating swarms across sibling public surfaces", async () => {
      const nowMs = Date.now();
      await db.batch([
        db
          .prepare(
            "INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, created_at, updated_at) VALUES ('u-mod-test', 9901, 'modtester', 'active', 'ranked_eligible', ?, ?)",
          )
          .bind(nowMs, nowMs),
        db
          .prepare(
            `INSERT INTO swarms (
               id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
               mode, status, verification_oracle, evaluator_kind, pinned_workflow_sha,
               trust_tier, created_at, updated_at
             ) VALUES ('sw-mod-hold', 'held-moderating-swarm', 'acme/held', 99101, 'main',
                       'Secret Flagged Title', 'Flagged summary pending steward review.',
                       'research', 'moderating', 'deterministic_sandbox', 'github_action', ?,
                       'official', ?, ?)`,
          )
          .bind(WORKFLOW_SHA, nowMs, nowMs),
      ]);

      const appEnv = makeEnv();

      // 1. External solution claim cannot transition a moderating swarm to public resolved_externally
      const claimRes = await submitExternalSolutionClaim(appEnv, {
        swarmIdOrSlug: "held-moderating-swarm",
        reporterUserId: "u-mod-test",
        citationUrl: "https://doi.org/10.1000/test-doi",
        summary: "Attempted bypass on moderating listing",
        nowMs,
      });
      expect(claimRes.ok).toBe(false);
      expect(claimRes.status).toBe(404);
      const swarmRow = await db
        .prepare("SELECT status FROM swarms WHERE id = 'sw-mod-hold'")
        .first<{ status: string }>();
      expect(swarmRow?.status).toBe("moderating");

      // 2. Public SSR OG metadata falls back to default (does not leak flagged title/summary)
      const ogMeta = await resolveOgMetadata(
        db,
        HUB_ORIGIN,
        "/s/held-moderating-swarm",
      );
      expect(ogMeta.title).not.toContain("Secret Flagged Title");
      expect(ogMeta.description).not.toContain("Flagged summary pending steward review.");

      // 3. Public external-claims GET & per-swarm leaderboard return 404
      const extGet = await handleChallengesRoute(
        new Request(`${HUB_ORIGIN}/api/v1/swarms/held-moderating-swarm/external-claims`, {
          method: "GET",
        }),
        appEnv,
        "/api/v1/swarms/held-moderating-swarm/external-claims",
      );
      expect(extGet?.status).toBe(404);

      const lbGet = await handleLeaderboardRoute(
        new Request(
          `${HUB_ORIGIN}/api/v1/leaderboards?board=swarm&swarm=held-moderating-swarm`,
          { method: "GET" },
        ),
        appEnv,
        "/api/v1/leaderboards",
      );
      expect(lbGet?.status).toBe(404);
    });
  });
});
