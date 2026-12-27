// SPDX-License-Identifier: Apache-2.0

import "@cf-wasm/resvg/node";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import * as dbClient from "../src/db/client";
import * as oidcMod from "../src/lib/oidc";
import * as spendGuard from "../src/lib/spendGuard";
import { handlePostSwarmLens } from "../src/routes/swarms";
import type { VerifiedOidcClaims } from "../src/types";
import { scanRepository } from "../scripts/lint-invariants.mjs";
import {
  isSafeLensUrl,
  lensR2KeyForSlug,
  MAX_LENS_RAW_BYTES,
  readBoundedLensRequestBody,
  serveCachedLensResponse,
  storeVerifiedLensSnapshot,
  validateHubLensBytes,
  validateHubLensPayload,
} from "../src/lib/missionLens";
import { encodeUtf8 } from "../src/lib/crypto";
import type { Env } from "../src/types";
import { bundleWorkerWithWasm } from "./helpers/bundleWorker";
import { applyAllMigrations } from "./helpers/migrations";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(REPO_ROOT, "public");

function buildSampleLens(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: "cns.hub.lens.v1",
    generated_at: "2026-12-27T12:00:00Z",
    lens_id: "lean-proof",
    lens_kind: "lean-proof",
    frontier_mode: "problem_solving",
    headline_metric: "lemmas_proved",
    headline_label: "Kernel-Verified Lemmas",
    headline_value: "142/200",
    sparkline: [12, 48, 96, 142],
    gap_count: 3,
    counts: {
      total: 200,
      solved: 142,
      testing: 5,
      ready: 50,
      stuck: 3,
      backtracked: 0,
      blocked: 0,
    },
    epistemic_counts: {
      kernel: 142,
      roundtrip: 0,
      agreement: 0,
      claim: 58,
    },
    truncated: false,
    blocks: [
      {
        type: "kpi_strip",
        title: "Frontier KPIs",
        items: [{ label: "Proved", value: "142/200", tone: "solved" }],
      },
      {
        type: "frontier_sparkline",
        tracks: [
          {
            label: "Main",
            points: [12, 48, 96, 142],
            href: "https://github.com/swarmcns/demo-lean",
          },
        ],
      },
      {
        type: "depth_histogram",
        bins: [{ depth: 0, solved: 10, ready: 2, stuck: 0 }],
      },
      {
        type: "solution_tree",
        nodes: [
          {
            node_id: "lem-1",
            title: "Base Lemma",
            depth: 0,
            state: "solved",
            epistemic_mark: "kernel",
          },
        ],
        edges: [],
      },
      {
        type: "trajectory_plot",
        points: [{ value: 142, status: "keep", epistemic_mark: "kernel" }],
      },
      {
        type: "epistemic_feed",
        entries: [
          {
            act: "lemma",
            stance: "supports",
            epistemic_mark: "kernel",
            title: "Closed base case",
          },
        ],
      },
      {
        type: "gap_ledger",
        gaps: [{ node_id: "g1", title: "Hard tail case", epistemic_mark: "claim" }],
      },
      {
        type: "key_value_table",
        columns: ["Key", "Value"],
        rows: [{ key: "mode", value: "lean-proof" }],
      },
    ],
    ...overrides,
  };
}

describe("EPIC_067_LNS/S3-03 Live Mission Lenses (static & validator unit tests)", () => {
  it("enforces zero DOM sinks and wires cns-lens-widget.js in public assets", () => {
    const scan = scanRepository(REPO_ROOT);
    expect(scan.violations).toEqual([]);

    const widgetPath = path.join(PUBLIC_DIR, "cns-lens-widget.js");
    expect(fs.existsSync(widgetPath)).toBe(true);
    const widgetSrc = fs.readFileSync(widgetPath, "utf8");
    expect(widgetSrc).toContain("CnsLensWidget");

    const indexHtml = fs.readFileSync(path.join(PUBLIC_DIR, "index.html"), "utf8");
    expect(indexHtml).toContain('<script src="/cns-lens-widget.js" defer></script>');

    const appJs = fs.readFileSync(path.join(PUBLIC_DIR, "app.js"), "utf8");
    expect(appJs).toContain("buildFrontierMicroStrip");
    expect(appJs).toContain("Live Mission");
    expect(appJs).toContain("cns hub join ");
    expect(appJs).toContain("CnsLensWidget.render");
  });

  it("strictly validates Tier-1 Declarative cns.hub.lens.v1 and rejects unsafe payloads", async () => {
    const valid = await validateHubLensPayload(buildSampleLens());
    expect(valid.meta.lens_kind).toBe("lean-proof");
    expect(valid.meta.headline_value).toBe("142/200");
    expect(valid.meta.gap_count).toBe(3);
    expect(JSON.parse(valid.meta.sparkline_json)).toEqual([12, 48, 96, 142]);
    expect(valid.sha256).toHaveLength(64);

    expect(lensR2KeyForSlug("Erdos-Lens-Demo")).toBe("lenses/erdos-lens-demo/latest.json");
    expect(() => lensR2KeyForSlug("../escape")).toThrow();

    expect(isSafeLensUrl("https://github.com/swarmcns/demo")).toBe(true);
    expect(isSafeLensUrl("/s/demo")).toBe(true);
    expect(isSafeLensUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeLensUrl("data:text/html,<h1>x</h1>")).toBe(false);
    expect(isSafeLensUrl("//evil.example/x")).toBe(false);

    // Reject wrong schema version
    await expect(
      validateHubLensPayload(buildSampleLens({ schema_version: "cns.hub.lens.v99" })),
    ).rejects.toThrow(/schema_version/);

    // Reject Tier-2 sandboxed_iframe
    await expect(
      validateHubLensPayload(buildSampleLens({ kind: "sandboxed_iframe" })),
    ).rejects.toThrow(/sandboxed_iframe/);

    // Reject forbidden keys
    for (const forbidden of ["html", "iframe", "script", "srcdoc", "scope_id", "control_arms"]) {
      await expect(
        validateHubLensPayload(buildSampleLens({ [forbidden]: "bad" })),
      ).rejects.toThrow();
    }

    // Reject HTML / script / event handler strings
    for (const badStr of [
      "<iframe src='https://evil.example'></iframe>",
      "<script>alert(1)</script>",
      "javascript:alert(1)",
      "onerror=alert(1)",
      "Safe\u202eHidden",
    ]) {
      await expect(
        validateHubLensPayload(buildSampleLens({ headline_label: badStr })),
      ).rejects.toThrow();
    }

    // Reject unknown block type
    await expect(
      validateHubLensPayload(buildSampleLens({ blocks: [{ type: "custom_iframe" }] })),
    ).rejects.toThrow();

    // Reject oversize > 512 KiB
    const huge = JSON.stringify(
      buildSampleLens({ extra: "x".repeat(MAX_LENS_RAW_BYTES + 100) }),
    );
    await expect(validateHubLensBytes(encodeUtf8(huge))).rejects.toThrow(/524288/);

    // Reject Content-Length > 512 KiB before reading body
    const oversizeReq = new Request("https://hub.swarmcns.ai/api/v1/swarms/demo/lens", {
      method: "POST",
      headers: { "Content-Length": String(MAX_LENS_RAW_BYTES + 5) },
      body: "{}",
    });
    await expect(readBoundedLensRequestBody(oversizeReq)).rejects.toThrow(/limit/);
  });

  it("fails closed 503 when R2 is unavailable in serveCachedLensResponse", async () => {
    const brokenR2Env = {
      ARTIFACTS: {
        get: async () => {
          throw new Error("r2_offline");
        },
      },
    } as unknown as Env;
    const errRes = await serveCachedLensResponse(
      new Request("https://hub.swarmcns.ai/api/v1/swarms/erdos-lens-demo/lens"),
      brokenR2Env,
      "erdos-lens-demo",
    );
    expect(errRes.status).toBe(503);
    const errJson = (await errRes.json()) as { error: string };
    expect(errJson.error).toBe("lens_storage_unavailable");
  });

  describe("handlePostSwarmLens OIDC trust-boundary & spend/rate guards", () => {
    const PINNED_SHA = "a".repeat(40);
    const baseClaims = (overrides: Partial<VerifiedOidcClaims> = {}): VerifiedOidcClaims => ({
      iss: "https://token.actions.githubusercontent.com",
      aud: "https://hub.swarmcns.ai",
      sub: "repo:swarmcns/demo-lean:ref:refs/heads/main",
      jti: "jti-lens-r2-1",
      iat: 1_700_000_000,
      exp: 1_700_000_300,
      repository: "swarmcns/demo-lean",
      repository_id: 4242,
      repository_owner: "swarmcns",
      repository_owner_id: 1001,
      repository_visibility: "public",
      ref: "refs/heads/main",
      sha: "b".repeat(40),
      workflow_ref: "swarmcns/demo-lean/.github/workflows/cns-hub.yml@refs/heads/main",
      job_workflow_ref: "swarmcns/demo-lean/.github/workflows/cns-hub.yml@refs/heads/main",
      job_workflow_sha: PINNED_SHA,
      run_id: 777,
      run_attempt: 1,
      runner_environment: "github-hosted",
      ...overrides,
    });

    interface FakeSwarmRow {
      id: string;
      slug: string;
      repo_full_name: string | null;
      github_repo_id: number | null;
      default_branch: string | null;
      status: string;
      pinned_workflow_sha: string | null;
    }

    function makeMockEnv(options: {
      swarmRow?: FakeSwarmRow | null;
      rateLimitResult?: (key: string) => boolean;
      envOverrides?: Partial<Env>;
      r2PutSpy?: ReturnType<typeof vi.fn>;
    } = {}): Env {
      const swarmRow: FakeSwarmRow | null =
        options.swarmRow === undefined
          ? {
              id: "sw-1",
              slug: "demo-lean",
              repo_full_name: "swarmcns/demo-lean",
              github_repo_id: 4242,
              default_branch: "main",
              status: "active",
              pinned_workflow_sha: PINNED_SHA,
            }
          : options.swarmRow;
      const r2Put = options.r2PutSpy ?? vi.fn(async () => undefined);
      const db = {
        prepare: (sql: string) => ({
          bind: (..._args: unknown[]) => ({
            first: async () => {
              if (sql.includes("FROM swarms")) return swarmRow;
              if (sql.includes("FROM webhook_deliveries")) return null;
              return null;
            },
            run: async () => ({ success: true, meta: { changes: 1 } }),
          }),
        }),
        batch: async () => [],
      } as unknown as D1Database;
      return {
        DB: db,
        ARTIFACTS: { put: r2Put } as unknown as R2Bucket,
        RATE_LIMITER: {
          limit: async ({ key }: { key: string }) => ({
            success: options.rateLimitResult ? options.rateLimitResult(key) : true,
          }),
        },
        HUB_ENV: "production",
        HUB_ALLOW_PRIVATE_REPOS: "false",
        ...options.envOverrides,
      } as unknown as Env;
    }

    function makeLensReq(headers: Record<string, string> = {}): Request {
      return new Request("https://hub.swarmcns.ai/api/v1/swarms/demo-lean/lens", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer fake.oidc.jwt",
          "CF-Connecting-IP": "198.51.100.7",
          ...headers,
        },
        body: JSON.stringify(buildSampleLens()),
      });
    }

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it("rejects self-hosted runners with 403 self_hosted_runner_forbidden", async () => {
      vi.spyOn(dbClient, "loadSystemFlags").mockResolvedValue({
        read_only_mode: false,
      } as Awaited<ReturnType<typeof dbClient.loadSystemFlags>>);
      vi.spyOn(oidcMod, "verifyGitHubOidcJwt").mockResolvedValue(
        baseClaims({ runner_environment: "self-hosted" }),
      );
      const r2Put = vi.fn(async () => undefined);
      const res = await handlePostSwarmLens(makeLensReq(), makeMockEnv({ r2PutSpy: r2Put }), "demo-lean");
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe("self_hosted_runner_forbidden");
      expect(r2Put).not.toHaveBeenCalled();
    });

    it("rejects non-default branch / PR OIDC refs with 403 ref_not_default_branch", async () => {
      vi.spyOn(dbClient, "loadSystemFlags").mockResolvedValue({
        read_only_mode: false,
      } as Awaited<ReturnType<typeof dbClient.loadSystemFlags>>);
      vi.spyOn(oidcMod, "verifyGitHubOidcJwt").mockResolvedValue(
        baseClaims({ ref: "refs/pull/99/merge" }),
      );
      const r2Put = vi.fn(async () => undefined);
      const res = await handlePostSwarmLens(makeLensReq(), makeMockEnv({ r2PutSpy: r2Put }), "demo-lean");
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe("ref_not_default_branch");
      expect(r2Put).not.toHaveBeenCalled();
    });

    it("enforces staging HUB_ALLOWED_ORGS allowlist for private repositories", async () => {
      vi.spyOn(dbClient, "loadSystemFlags").mockResolvedValue({
        read_only_mode: false,
      } as Awaited<ReturnType<typeof dbClient.loadSystemFlags>>);
      vi.spyOn(oidcMod, "verifyGitHubOidcJwt").mockResolvedValue(
        baseClaims({ repository_visibility: "private", repository_owner: "evil-org", repository: "evil-org/demo-lean" }),
      );
      const env = makeMockEnv({
        envOverrides: {
          HUB_ENV: "staging",
          HUB_ALLOW_PRIVATE_REPOS: "true",
          HUB_ALLOWED_ORGS: "swarmcns,trusted-lab",
        },
      });
      const res = await handlePostSwarmLens(makeLensReq(), env, "demo-lean");
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe("private_repo_forbidden");

      expect(() =>
        oidcMod.enforceRepoVisibilityPolicy(
          { repository_visibility: "private", repository_owner: "Trusted-Lab" },
          {
            HUB_ENV: "staging",
            HUB_ALLOW_PRIVATE_REPOS: "true",
            HUB_ALLOWED_ORGS: "swarmcns,trusted-lab",
          },
        ),
      ).not.toThrow();
    });

    it("enforces case-insensitive repo_full_name match when github_repo_id is null", async () => {
      vi.spyOn(dbClient, "loadSystemFlags").mockResolvedValue({
        read_only_mode: false,
      } as Awaited<ReturnType<typeof dbClient.loadSystemFlags>>);
      vi.spyOn(oidcMod, "verifyGitHubOidcJwt").mockResolvedValue(
        baseClaims({ repository: "attacker/demo-lean" }),
      );
      const res = await handlePostSwarmLens(
        makeLensReq(),
        makeMockEnv({
          swarmRow: {
            id: "sw-null-id",
            slug: "demo-lean",
            repo_full_name: "SwarmCNS/Demo-Lean",
            github_repo_id: null,
            default_branch: "main",
            status: "active",
            pinned_workflow_sha: PINNED_SHA,
          },
        }),
        "demo-lean",
      );
      expect(res.status).toBe(403);
      expect(((await res.json()) as { error: string }).error).toBe("repo_id_mismatch");

      vi.spyOn(oidcMod, "verifyGitHubOidcJwt").mockResolvedValue(
        baseClaims({ repository: "swarmcns/demo-lean" }),
      );
      vi.spyOn(spendGuard, "checkAttestationVolumeCap").mockResolvedValue({
        ok: false,
        status: 429,
        error: "swarm_daily_volume_cap_exceeded",
        tripped_read_only: false,
        global_24h: 100,
        swarm_24h: 100,
        cap: 100,
        config: {} as never,
      });
      const matchRes = await handlePostSwarmLens(
        makeLensReq(),
        makeMockEnv({
          swarmRow: {
            id: "sw-null-id",
            slug: "demo-lean",
            repo_full_name: "SwarmCNS/Demo-Lean",
            github_repo_id: null,
            default_branch: "main",
            status: "active",
            pinned_workflow_sha: PINNED_SHA,
          },
        }),
        "demo-lean",
      );
      expect(matchRes.status).toBe(429);
      expect(((await matchRes.json()) as { error: string }).error).toBe("swarm_daily_volume_cap_exceeded");
    });

    it("enforces RATE_LIMITER pre-auth and post-auth, budget ceiling 429, and volume cap before writes", async () => {
      vi.spyOn(dbClient, "loadSystemFlags").mockResolvedValue({
        read_only_mode: true,
      } as Awaited<ReturnType<typeof dbClient.loadSystemFlags>>);
      vi.spyOn(spendGuard, "getActiveBudgetCeilingBlock").mockResolvedValue({
        ok: false,
        status: 429,
        error: "monthly_budget_ceiling_reached",
        tier: "tier_200",
        tripped_read_only: false,
        retry_after_seconds: 3600,
        guidance: "Self-host or upgrade",
        estimated_monthly_usd: 20,
        monthly_budget_ceiling_usd: 10,
        budget: {} as never,
      });
      const ceilingRes = await handlePostSwarmLens(makeLensReq(), makeMockEnv(), "demo-lean");
      expect(ceilingRes.status).toBe(429);
      expect(ceilingRes.headers.get("Retry-After")).toBe("3600");
      expect(((await ceilingRes.json()) as { error: string }).error).toBe("monthly_budget_ceiling_reached");

      vi.spyOn(spendGuard, "getActiveBudgetCeilingBlock").mockResolvedValue(null);
      const roRes = await handlePostSwarmLens(makeLensReq(), makeMockEnv(), "demo-lean");
      expect(roRes.status).toBe(503);

      vi.spyOn(dbClient, "loadSystemFlags").mockResolvedValue({
        read_only_mode: false,
      } as Awaited<ReturnType<typeof dbClient.loadSystemFlags>>);
      const seenKeys: string[] = [];
      const unauthRlRes = await handlePostSwarmLens(
        makeLensReq({ Authorization: "" }),
        makeMockEnv({
          rateLimitResult: (key) => {
            seenKeys.push(key);
            return false;
          },
        }),
        "demo-lean",
      );
      expect(unauthRlRes.status).toBe(429);
      expect(seenKeys).toEqual(["lens:unauth:198.51.100.7"]);

      vi.spyOn(oidcMod, "verifyGitHubOidcJwt").mockResolvedValue(baseClaims());
      const postSeen: string[] = [];
      const postRlRes = await handlePostSwarmLens(
        makeLensReq(),
        makeMockEnv({
          rateLimitResult: (key) => {
            postSeen.push(key);
            return key !== "lens:4242";
          },
        }),
        "demo-lean",
      );
      expect(postRlRes.status).toBe(429);
      expect(postSeen).toEqual(["lens:4242"]);

      const r2Put = vi.fn(async () => undefined);
      vi.spyOn(spendGuard, "checkAttestationVolumeCap").mockResolvedValue({
        ok: false,
        status: 429,
        error: "budget_soft_throttle_outlier_swarm",
        tripped_read_only: false,
        global_24h: 500,
        swarm_24h: 400,
        cap: 50,
        retry_after_seconds: 900,
        tier: "tier_150",
        guidance: "Back off",
        config: {} as never,
      });
      const volRes = await handlePostSwarmLens(makeLensReq(), makeMockEnv({ r2PutSpy: r2Put }), "demo-lean");
      expect(volRes.status).toBe(429);
      expect(volRes.headers.get("Retry-After")).toBe("900");
      expect(r2Put).not.toHaveBeenCalled();
    });
  });
});

describe("EPIC_067_LNS/S3-03 Live Mission Lenses (Miniflare E2E: R2, D1, ETag)", () => {
  let mf: Miniflare;
  let db: D1Database;
  let r2: R2Bucket;
  const NOW_MS = Date.now();

  beforeAll(async () => {
    const bundled = await bundleWorkerWithWasm(REPO_ROOT);
    mf = new Miniflare({
      modules: bundled.modules,
      modulesRoot: bundled.modulesRoot,
      compatibilityDate: "2026-07-08",
      bindings: {
        HUB_ENV: "test",
        HUB_ORIGIN: "https://hub.swarmcns.ai",
        HUB_ALLOW_PRIVATE_REPOS: "false",
        HUB_TURNSTILE_TEST_MODE: "true",
        HUB_STAGING_GATE_REQUIRED: "false",
      },
      d1Databases: {
        DB: "swarmcns-hub-lens-test-db",
      },
      r2Buckets: {
        ARTIFACTS: "swarmcns-hub-lens-test-artifacts",
      },
      queueProducers: {
        HUB_SYNC_QUEUE: "swarmcns-hub-lens-sync-test",
      },
      assets: {
        directory: PUBLIC_DIR,
        binding: "ASSETS",
        routerConfig: {
          has_user_worker: true,
          invoke_user_worker_ahead_of_assets: false,
          static_routing: {
            user_worker: ["/api/*", "/s/*"],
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
    expect(applied).toContain("0005_mission_lenses.sql");

    await db.batch([
      db
        .prepare(
          `INSERT INTO swarms (
             id, slug, repo_full_name, github_repo_id, title, summary,
             mode, status, verification_oracle, evaluator_kind, pinned_workflow_sha,
             created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          "sw-lens-1",
          "erdos-lens-demo",
          "swarmcns/erdos-lens-demo",
          99001,
          "Erdos Lean Proof Race",
          "Live Lean 4 theorem-proving swarm with mission lens.",
          "research",
          "active",
          "lean4_kernel",
          "pr_proof_only",
          "a".repeat(40),
          NOW_MS,
          NOW_MS,
        ),
      db
        .prepare(
          `INSERT INTO swarms (
             id, slug, repo_full_name, github_repo_id, title, summary,
             mode, status, verification_oracle, evaluator_kind,
             created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          "sw-lens-hidden",
          "paused-lens-demo",
          "swarmcns/paused-lens-demo",
          99002,
          "Paused Swarm",
          "Should remain hidden on /lens route.",
          "open_build",
          "paused",
          "deterministic_sandbox",
          "github_action",
          NOW_MS,
          NOW_MS,
        ),
    ]);
  });

  afterAll(async () => {
    await mf.dispose();
  });

  it("serves 404 before upload, 200/ETag/304 after store, hides paused swarms, and fails closed 503 on R2 error", async () => {
    // 404 when no lens exists yet
    const missRes = await mf.dispatchFetch(
      "https://hub.swarmcns.ai/api/v1/swarms/erdos-lens-demo/lens",
    );
    expect(missRes.status).toBe(404);

    // 401 when attempting unauthenticated POST
    const unauthPost = await mf.dispatchFetch(
      "https://hub.swarmcns.ai/api/v1/swarms/erdos-lens-demo/lens",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(buildSampleLens()),
      },
    );
    expect(unauthPost.status).toBe(401);

    // Store validated lens snapshot into R2 + update D1
    const validated = await validateHubLensPayload(buildSampleLens());
    const fakeEnv = { DB: db, ARTIFACTS: r2 } as unknown as Env;
    const stored = await storeVerifiedLensSnapshot(fakeEnv, {
      swarmId: "sw-lens-1",
      swarmSlug: "erdos-lens-demo",
      validated,
      nowMs: NOW_MS,
      oidcJti: "jti-lens-test-1",
      writeHistory: true,
    });
    expect(stored.r2Key).toBe("lenses/erdos-lens-demo/latest.json");
    expect(stored.historyR2Key).toMatch(/^lenses\/erdos-lens-demo\/history\/\d+-[0-9a-f]{12}\.json$/);

    // GET returns 200 + ETag + Cache-Control
    const okRes = await mf.dispatchFetch(
      "https://hub.swarmcns.ai/api/v1/swarms/erdos-lens-demo/lens",
    );
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get("Content-Type")).toContain("application/json");
    expect(okRes.headers.get("Cache-Control")).toContain("max-age=60");
    expect(okRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const etag = okRes.headers.get("ETag");
    expect(etag).toBeTruthy();
    const lensBody = (await okRes.json()) as Record<string, unknown>;
    expect(lensBody.lens_kind).toBe("lean-proof");
    expect(lensBody.headline_value).toBe("142/200");

    // Conditional GET returns 304 Not Modified
    const notModRes = await mf.dispatchFetch(
      "https://hub.swarmcns.ai/api/v1/swarms/erdos-lens-demo/lens",
      { headers: { "If-None-Match": etag! } },
    );
    expect(notModRes.status).toBe(304);
    expect(notModRes.headers.get("ETag")).toBe(etag);

    // HEAD returns 200 with empty body
    const headRes = await mf.dispatchFetch(
      "https://hub.swarmcns.ai/api/v1/swarms/erdos-lens-demo/lens",
      { method: "HEAD" },
    );
    expect(headRes.status).toBe(200);
    expect(await headRes.text()).toBe("");

    // Paused swarm stays hidden (404)
    await r2.put("lenses/paused-lens-demo/latest.json", validated.canonicalBytes);
    const hiddenRes = await mf.dispatchFetch(
      "https://hub.swarmcns.ai/api/v1/swarms/paused-lens-demo/lens",
    );
    expect(hiddenRes.status).toBe(404);

    // Explore (/) list & Swarm detail (/s/:slug) expose compact lens metadata
    const listRes = await mf.dispatchFetch("https://hub.swarmcns.ai/api/v1/swarms");
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { swarms: Array<Record<string, unknown>> };
    const found = listJson.swarms.find((s) => s.slug === "erdos-lens-demo");
    expect(found).toBeDefined();
    expect(found!.lens_kind).toBe("lean-proof");
    expect(found!.headline_value).toBe("142/200");
    expect(found!.gap_count).toBe(3);
    expect(found!.sparkline).toEqual([12, 48, 96, 142]);
    expect((found!.lens as Record<string, unknown>).lens_kind).toBe("lean-proof");

    const detailRes = await mf.dispatchFetch(
      "https://hub.swarmcns.ai/api/v1/swarms/erdos-lens-demo",
    );
    expect(detailRes.status).toBe(200);
    const detailJson = (await detailRes.json()) as { swarm: Record<string, unknown> };
    expect(detailJson.swarm.lens_kind).toBe("lean-proof");
    expect((detailJson.swarm.lens as Record<string, unknown>).headline_label).toBe(
      "Kernel-Verified Lemmas",
    );

    // Fail loudly with 503 when R2 is unavailable
    const brokenR2Env = {
      ARTIFACTS: {
        get: async () => {
          throw new Error("r2_offline");
        },
      },
    } as unknown as Env;
    const errRes = await serveCachedLensResponse(
      new Request("https://hub.swarmcns.ai/api/v1/swarms/erdos-lens-demo/lens"),
      brokenR2Env,
      "erdos-lens-demo",
    );
    expect(errRes.status).toBe(503);
    const errJson = (await errRes.json()) as { error: string };
    expect(errJson.error).toBe("lens_storage_unavailable");
  });
});
