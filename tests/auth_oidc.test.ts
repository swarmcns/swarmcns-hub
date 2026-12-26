// SPDX-License-Identifier: Apache-2.0

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import { Miniflare, Response as MfResponse } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { bundleWorkerWithWasm, type BundledWorkerWithWasm } from "./helpers/bundleWorker";
import {
  buildCspHeader,
  computePkceChallenge,
  generateCspNonce,
  generatePkcePair,
  openOAuthPkceCookie,
  sanitizeReturnTo,
  sealOAuthPkceCookie,
  upsertOrClaimGitHubUser,
} from "../src/lib/auth";
import {
  ALLOWED_HUB_HOSTS,
  HubFetchError,
  hubFetch,
  setTestHubFetch,
  validateHubFetchUrl,
} from "../src/lib/hubFetch";
import { resolveVerifiedWeightClass } from "../src/routes/attestations";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const MIGRATION_PATH = path.join(REPO_ROOT, "migrations", "0001_init.sql");
const PUBLIC_DIR = path.join(REPO_ROOT, "public");

const HUB_ORIGIN = "http://127.0.0.1:8787";
const OIDC_ISSUER = "https://token.actions.githubusercontent.com";
const OIDC_KID = "test-rsa-key-1";
const SIGNING_KEY = "test-session-signing-key-32-bytes-minimum!!";
const STAGING_KEY = "test-staging-gate-secret-key-1234";
const PINNED_WF_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ALT_WF_SHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const HEAD_SHA = "1111111111111111111111111111111111111111";
const WRONG_HEAD_SHA = "2222222222222222222222222222222222222222";
const STAGE1_WF_PATH = ".github/workflows/cns-hub-eval.yml";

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

function b64url(input: Buffer | string): string {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function sha256Hex(input: Buffer | string): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function extractCookieValue(setCookies: string[], name: string): string | null {
  for (const header of setCookies) {
    const first = header.split(";")[0] ?? "";
    const eq = first.indexOf("=");
    if (eq > 0 && first.slice(0, eq).trim() === name) {
      return first.slice(eq + 1).trim();
    }
  }
  return null;
}

function getSetCookies(res: { headers: { getSetCookie?: () => string[]; get: (k: string) => string | null } }): string[] {
  if (typeof res.headers.getSetCookie === "function") {
    return res.headers.getSetCookie();
  }
  const single = res.headers.get("set-cookie");
  return single ? [single] : [];
}

interface MockState {
  stage2Status: string;
  stage2Event: string;
  stage2Branch: string;
  stage2RunnerEnv: string;
  stage2HeadSha?: string;
  stage1Status: string;
  stage1Conclusion: string;
  stage1Event: string;
  stage1Path: string;
  stage1HeadSha: string;
  prBaseRef: string;
  prHeadSha: string;
  prAuthorId: number;
  prAuthorLogin: string;
  prFiles: Array<{ filename: string; previous_filename?: string }>;
  dsseOverrideSha?: string;
  dsseOverrideRunId?: number;
  dsseOverrideHeadSha?: string;
  dsseOverrideWfSha?: string;
  dsseMissing: boolean;
  oauthToken: string;
  oauthUser: { id: number; login: string; name: string; avatar_url: string; created_at: string };
  turnstileSuccess: boolean;
}

function defaultMockState(): MockState {
  return {
    stage2Status: "in_progress",
    stage2Event: "workflow_run",
    stage2Branch: "main",
    stage2RunnerEnv: "github-hosted",
    stage1Status: "completed",
    stage1Conclusion: "success",
    stage1Event: "pull_request",
    stage1Path: STAGE1_WF_PATH,
    stage1HeadSha: HEAD_SHA,
    prBaseRef: "main",
    prHeadSha: HEAD_SHA,
    prAuthorId: 42001,
    prAuthorLogin: "ShadowHero",
    prFiles: [{ filename: "bots/u42001/bot.py" }],
    dsseMissing: false,
    oauthToken: "gho_test_access_token",
    oauthUser: {
      id: 42001,
      login: "ShadowHero",
      name: "Shadow Hero",
      avatar_url: "https://avatars.githubusercontent.com/u/42001?v=4",
      created_at: "2024-01-10T00:00:00Z",
    },
    turnstileSuccess: true,
  };
}

function makeEnvelope(overrides?: Record<string, unknown>): Record<string, unknown> {
  return {
    schema_version: 1,
    swarm_slug: "swarmcns-arena/swarm-wars-ctf",
    repo_full_name: "swarmcns-arena/swarm-wars-ctf",
    github_repo_id: 900001,
    default_branch: "main",
    pr_number: 17,
    pr_author_id: 42001,
    pr_author_handle: "ShadowHero",
    head_sha: HEAD_SHA,
    base_sha: "3333333333333333333333333333333333333333",
    workflow_run_id: 7002,
    run_attempt: 1,
    triggering_run_id: 7001,
    triggering_workflow_path: STAGE1_WF_PATH,
    runner_environment: "github-hosted",
    auto_merge_mode: "author_slot_dir",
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
      metric_value: 98.5,
      verified_cost_usd_micros: 12000,
      wall_clock_s: 4.2,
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
    ...overrides,
  };
}

describe("hubFetch SSRF allowlist, redirect blocking & response cap", () => {
  afterAll(() => {
    setTestHubFetch(null);
  });

  it("allows strictly the 5 frozen HTTPS hosts and rejects all others", async () => {
    expect(ALLOWED_HUB_HOSTS.size).toBe(5);
    for (const host of [
      "api.github.com",
      "token.actions.githubusercontent.com",
      "challenges.cloudflare.com",
      "export.arxiv.org",
      "api.crossref.org",
    ]) {
      expect(validateHubFetchUrl(`https://${host}/ok`).hostname).toBe(host);
    }

    const blockedUrls = [
      "https://github.com/login/oauth/access_token",
      "https://evil.example/steal",
      "https://sub.api.github.com/repos",
      "http://api.github.com/user",
      "https://user:pass@api.github.com/user",
      "https://api.github.com:8443/user",
      "https://127.0.0.1/admin",
      "https://[::1]/admin",
      "https://2130706433/admin",
      "https://0x7f000001/admin",
      "ftp://api.github.com/file",
    ];
    for (const bad of blockedUrls) {
      expect(() => validateHubFetchUrl(bad), `expected block: ${bad}`).toThrow(HubFetchError);
    }
  });

  it("blocks redirects and oversized >2 MiB responses fail-closed", async () => {
    setTestHubFetch(async () => new Response("", { status: 302, headers: { Location: "https://evil.example/" } }));
    await expect(
      hubFetch("https://api.github.com/repos/a/b", undefined, { HUB_ENV: "test" }),
    ).rejects.toMatchObject({ code: "redirect_blocked" });

    setTestHubFetch(async () =>
      new Response("x", {
        status: 200,
        headers: { "Content-Length": String(2 * 1024 * 1024 + 1) },
      }),
    );
    await expect(
      hubFetch("https://api.github.com/repos/a/b", undefined, { HUB_ENV: "test" }),
    ).rejects.toMatchObject({ code: "response_too_large" });

    // Streaming overflow with no Content-Length header
    setTestHubFetch(async () => {
      const big = new Uint8Array(2 * 1024 * 1024 + 64);
      const stream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          ctrl.enqueue(big);
          ctrl.close();
        },
      });
      return new Response(stream, { status: 200 });
    });
    const res = await hubFetch("https://api.github.com/repos/a/b", undefined, { HUB_ENV: "test" });
    await expect(res.arrayBuffer()).rejects.toThrow(/exceeded/i);
  });

  it("supports PKCE S256, OAuth cookie sealing, CSP nonce, and safe return_to", async () => {
    const { codeVerifier, codeChallenge } = await generatePkcePair();
    expect(codeVerifier.length).toBeGreaterThanOrEqual(43);
    expect(await computePkceChallenge(codeVerifier)).toBe(codeChallenge);

    const sealed = await sealOAuthPkceCookie(
      { state: "st-1", code_verifier: codeVerifier, return_to: "/s/demo", exp: Date.now() + 60_000 },
      SIGNING_KEY,
    );
    const opened = await openOAuthPkceCookie(sealed, SIGNING_KEY);
    expect(opened?.state).toBe("st-1");
    expect(opened?.code_verifier).toBe(codeVerifier);
    expect(await openOAuthPkceCookie(sealed, "wrong-signing-key-value-123456")).toBeNull();
    expect(await openOAuthPkceCookie(`${sealed}tamper`, SIGNING_KEY)).toBeNull();

    const n1 = generateCspNonce();
    const n2 = generateCspNonce();
    expect(n1).not.toBe(n2);
    const csp = buildCspHeader(n1);
    expect(csp).toContain(`script-src 'self' 'nonce-${n1}' https://challenges.cloudflare.com`);
    expect(csp).toContain("frame-src https://challenges.cloudflare.com");
    expect(csp).toContain("img-src 'self' https://avatars.githubusercontent.com");
    expect(csp).not.toContain("'unsafe-inline'");
    expect(csp).not.toContain("'unsafe-eval'");

    expect(sanitizeReturnTo("/s/foo?tab=1")).toBe("/s/foo?tab=1");
    expect(sanitizeReturnTo("https://evil.example")).toBe("/");
    expect(sanitizeReturnTo("//evil.example")).toBe("/");
  });
});

describe("S2-02 Auth, CSRF/Turnstile, Staging Gate & RS256 OIDC Pipeline (real Miniflare)", () => {
  let mf: Miniflare;
  let db: D1Database;
  let r2: Awaited<ReturnType<Miniflare["getR2Bucket"]>>;
  let workerBundle: BundledWorkerWithWasm;
  let rsaPublicJwk: JsonWebKey & { kid: string; alg: string; use: string };
  let rsaPrivateKey: crypto.KeyObject;
  let mock: MockState;
  let lastExpectedBodySha = "";

  function signJwt(
    claims: Record<string, unknown>,
    headerOverrides?: Record<string, unknown>,
    customKey?: crypto.KeyObject,
  ): string {
    const header = { alg: "RS256", typ: "JWT", kid: OIDC_KID, ...headerOverrides };
    const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(claims))}`;
    if (header.alg === "none") {
      return `${signingInput}.`;
    }
    if (header.alg === "HS256") {
      const mac = crypto.createHmac("sha256", "not-an-rsa-key").update(signingInput).digest();
      return `${signingInput}.${b64url(mac)}`;
    }
    const sig = crypto.sign("RSA-SHA256", Buffer.from(signingInput, "utf8"), customKey ?? rsaPrivateKey);
    return `${signingInput}.${b64url(sig)}`;
  }

  function makeOidcClaims(overrides?: Record<string, unknown>): Record<string, unknown> {
    const nowSec = Math.floor(Date.now() / 1000);
    return {
      iss: OIDC_ISSUER,
      aud: HUB_ORIGIN,
      jti: crypto.randomUUID(),
      iat: nowSec - 10,
      nbf: nowSec - 10,
      exp: nowSec + 300,
      repository: "swarmcns-arena/swarm-wars-ctf",
      repository_id: "900001",
      repository_owner: "swarmcns-arena",
      repository_visibility: "public",
      run_id: "7002",
      run_attempt: "1",
      sha: HEAD_SHA,
      ref: "refs/heads/main",
      job_workflow_ref: "swarmcns-arena/swarm-wars-ctf/.github/workflows/cns-hub-report.yml@refs/heads/main",
      job_workflow_sha: PINNED_WF_SHA,
      runner_environment: "github-hosted",
      ...overrides,
    };
  }

  function createOutboundHandler(stateRef: () => MockState) {
    return async (request: Request): Promise<MfResponse> => {
      const state = stateRef();
      const url = new URL(request.url);
      if (url.hostname === "token.actions.githubusercontent.com" && url.pathname === "/.well-known/jwks") {
        return new MfResponse(JSON.stringify({ keys: [rsaPublicJwk] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.hostname === "github.com" && url.pathname === "/login/oauth/access_token") {
        return new MfResponse(JSON.stringify({ access_token: state.oauthToken, scope: "read:user" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.hostname === "api.github.com" && url.pathname === "/user") {
        return new MfResponse(JSON.stringify(state.oauthUser), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.hostname === "challenges.cloudflare.com" && url.pathname === "/turnstile/v0/siteverify") {
        return new MfResponse(JSON.stringify({ success: state.turnstileSuccess }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.hostname === "api.github.com" && url.pathname.endsWith("/installation")) {
        return new MfResponse(JSON.stringify({ id: 555 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.hostname === "api.github.com" && url.pathname === "/app/installations/555/access_tokens") {
        return new MfResponse(JSON.stringify({ token: "ghs_test_app_token" }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.hostname === "api.github.com") {
        const p = url.pathname;
        if (p.endsWith("/actions/runs/7002")) {
          return new MfResponse(
            JSON.stringify({
              id: 7002,
              status: state.stage2Status,
              event: state.stage2Event,
              head_branch: state.stage2Branch,
              head_sha: state.stage2HeadSha ?? HEAD_SHA,
              runner_environment: state.stage2RunnerEnv,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (p.endsWith("/actions/runs/7001")) {
          return new MfResponse(
            JSON.stringify({
              id: 7001,
              status: state.stage1Status,
              conclusion: state.stage1Conclusion,
              event: state.stage1Event,
              head_sha: state.stage1HeadSha,
              path: state.stage1Path,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (p.endsWith("/pulls/17")) {
          return new MfResponse(
            JSON.stringify({
              number: 17,
              state: "open",
              base: { ref: state.prBaseRef },
              head: { sha: state.prHeadSha },
              user: {
                id: state.prAuthorId,
                login: state.prAuthorLogin,
                avatar_url: `https://avatars.githubusercontent.com/u/${state.prAuthorId}?v=4`,
              },
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (p.endsWith("/pulls/17/files")) {
          return new MfResponse(JSON.stringify(state.prFiles), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (p.includes("/attestations/sha256:")) {
          if (state.dsseMissing) {
            return new MfResponse(JSON.stringify({ attestations: [] }), {
              status: 200,
              headers: { "Content-Type": "application/json" },
            });
          }
          const statement = {
            _type: "https://in-toto.io/Statement/v1",
            subject: [
              {
                name: "cns-hub-attestation.json",
                digest: { sha256: state.dsseOverrideSha ?? lastExpectedBodySha },
              },
            ],
            predicateType: "https://slsa.dev/provenance/v1",
            predicate: {
              buildDefinition: {
                internalParameters: {
                  github: {
                    run_id: String(state.dsseOverrideRunId ?? 7002),
                    sha: state.dsseOverrideHeadSha ?? HEAD_SHA,
                    job_workflow_sha: state.dsseOverrideWfSha ?? PINNED_WF_SHA,
                  },
                },
              },
              runDetails: {
                builder: {
                  id: `https://github.com/swarmcns-arena/swarm-wars-ctf/.github/workflows/cns-hub-report.yml@${state.dsseOverrideWfSha ?? PINNED_WF_SHA}`,
                },
                metadata: {
                  invocationId: `https://github.com/swarmcns-arena/swarm-wars-ctf/actions/runs/${state.dsseOverrideRunId ?? 7002}/attempts/1`,
                },
              },
            },
          };
          return new MfResponse(
            JSON.stringify({
              attestations: [
                {
                  bundle: {
                    dsseEnvelope: {
                      payloadType: "application/vnd.in-toto+json",
                      payload: Buffer.from(JSON.stringify(statement), "utf8").toString("base64"),
                    },
                  },
                },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
      }
      return new MfResponse("unexpected outbound host", { status: 500 });
    };
  }

  async function seedSwarm(opts?: {
    id?: string;
    slug?: string;
    repoFullName?: string;
    provisionalDays?: number;
    repoId?: number;
    pinnedSha?: string;
    oracle?: string;
    lockedStatementSha256?: string | null;
    trustTier?: string;
  }) {
    const id = opts?.id ?? "sw-ctf";
    const slug = opts?.slug ?? "swarmcns-arena/swarm-wars-ctf";
    const repoFullName = opts?.repoFullName ?? slug;
    await db
      .prepare(
        `INSERT OR REPLACE INTO swarms (
           id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
           mode, status, verification_oracle, locked_statement_sha256,
           pinned_workflow_sha, provisional_window_days, trust_tier,
           external_refs_json, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'main', 'Swarm Wars CTF', 'Deterministic bot arena',
                   'duel', 'active', ?, ?, ?, ?, ?, ?, 1, 1)`,
      )
      .bind(
        id,
        slug,
        repoFullName,
        opts?.repoId ?? 900001,
        opts?.oracle ?? "deterministic_sandbox",
        opts?.lockedStatementSha256 ?? null,
        opts?.pinnedSha ?? PINNED_WF_SHA,
        opts?.provisionalDays ?? 0,
        opts?.trustTier ?? "community",
        JSON.stringify({ stage1_workflow_path: STAGE1_WF_PATH }),
      )
      .run();
  }

  async function postAttestation(
    envelope: Record<string, unknown>,
    token: string,
    options?: { gzip?: boolean; rawOverride?: Buffer },
  ) {
    const raw = options?.rawOverride ?? Buffer.from(JSON.stringify(envelope), "utf8");
    lastExpectedBodySha = sha256Hex(raw);
    const body = options?.gzip ? zlib.gzipSync(raw) : raw;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    };
    if (options?.gzip) {
      headers["Content-Encoding"] = "gzip";
    }
    return mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations`, {
      method: "POST",
      headers,
      body,
    });
  }

  beforeAll(async () => {
    const pair = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    rsaPrivateKey = pair.privateKey;
    const jwk = pair.publicKey.export({ format: "jwk" }) as JsonWebKey;
    rsaPublicJwk = { ...jwk, kid: OIDC_KID, alg: "RS256", use: "sig" };

    workerBundle = await bundleWorkerWithWasm(REPO_ROOT);

    mock = defaultMockState();
    mf = new Miniflare({
      modules: workerBundle.modules,
      modulesRoot: workerBundle.modulesRoot,
      compatibilityDate: "2026-07-08",
      bindings: {
        HUB_ENV: "test",
        HUB_ORIGIN,
        HUB_ALLOW_PRIVATE_REPOS: "false",
        HUB_TURNSTILE_TEST_MODE: "true",
        HUB_STAGING_GATE_REQUIRED: "false",
        GITHUB_OAUTH_CLIENT_ID: "gh_client_id_test",
        GITHUB_OAUTH_CLIENT_SECRET: "gh_client_secret_test",
        TURNSTILE_SECRET_KEY: "ts_secret_test",
        SESSION_SIGNING_KEY: SIGNING_KEY,
        OWNER_ADMIN_GITHUB_IDS: "99999",
      },
      d1Databases: { DB: "swarmcns-hub-s202-db" },
      r2Buckets: { ARTIFACTS: "swarmcns-hub-s202-r2" },
      queueProducers: { HUB_SYNC_QUEUE: "swarmcns-hub-s202-q" },
      outboundService: createOutboundHandler(() => mock),
      assets: {
        directory: PUBLIC_DIR,
        binding: "ASSETS",
        routerConfig: {
          has_user_worker: true,
          invoke_user_worker_ahead_of_assets: false,
          static_routing: {
            user_worker: ["/api/*", "/auth/*", "/og/*", "/u/*/badge.svg", "/feed.atom", "/h/*", "/s/*", "/@*"],
          },
        },
        assetConfig: { not_found_handling: "single-page-application" },
      },
    });

    db = await mf.getD1Database("DB");
    r2 = await mf.getR2Bucket("ARTIFACTS");
    const sql = fs.readFileSync(MIGRATION_PATH, "utf8");
    for (const stmt of splitSqlStatements(sql)) {
      await db.prepare(stmt).run();
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();
  });

  afterAll(async () => {
    if (mf) await mf.dispose();
  });

  beforeEach(async () => {
    mock = defaultMockState();
    await db.exec("PRAGMA foreign_keys = OFF;");
    await db.exec("DROP TRIGGER IF EXISTS trg_cred_ledger_no_delete;");
    await db.prepare("DELETE FROM broadcast_queue").run();
    await db.prepare("DELETE FROM notable_results").run();
    await db.prepare("DELETE FROM cred_ledger").run();
    await db.prepare("DELETE FROM submissions").run();
    await db.prepare("DELETE FROM webhook_deliveries").run();
    await db.prepare("DELETE FROM sessions").run();
    await db.prepare("DELETE FROM users").run();
    await db.prepare("DELETE FROM swarms").run();
    await db
      .prepare(
        "CREATE TRIGGER IF NOT EXISTS trg_cred_ledger_no_delete BEFORE DELETE ON cred_ledger BEGIN SELECT RAISE(ABORT, 'cred_ledger is append-only; use a revokes_entry_id compensating entry'); END;",
      )
      .run();
    await db.exec("PRAGMA foreign_keys = ON;");
    await seedSwarm();
  });

  it("accepts valid gzipped RS256 OIDC attestation, upserts shadow_unclaimed pr.user.id, and writes R2 + D1 atomically", async () => {
    const jti = "jti-valid-001";
    const env = makeEnvelope();
    const res = await postAttestation(env, signJwt(makeOidcClaims({ jti })), { gzip: true });
    expect(res.status).toBe(201);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.ok).toBe(true);
    expect(body.status).toBe("verified");
    expect(body.eval_trust).toBe("ci_oidc_verified");
    expect(body.user_account_state).toBe("shadow_unclaimed");

    const userRow = await db
      .prepare("SELECT github_id, handle, account_state, claimed_at FROM users WHERE github_id = ?")
      .bind(42001)
      .first<{ github_id: number; handle: string; account_state: string; claimed_at: number | null }>();
    expect(userRow?.handle).toBe("ShadowHero");
    expect(userRow?.account_state).toBe("shadow_unclaimed");
    expect(userRow?.claimed_at).toBeNull();

    const r2Obj = await r2.get(String(body.r2_proof_key));
    expect(r2Obj).not.toBeNull();

    const swarmRow = await db
      .prepare("SELECT submission_count, verified_submission_count FROM swarms WHERE id = 'sw-ctf'")
      .first<{ submission_count: number; verified_submission_count: number }>();
    expect(swarmRow?.submission_count).toBe(1);
    expect(swarmRow?.verified_submission_count).toBe(1);

    // Replayed jti -> 200 idempotent_replay (no duplicate rows)
    const replayRes = await postAttestation(env, signJwt(makeOidcClaims({ jti })), { gzip: true });
    expect(replayRes.status).toBe(200);
    const replayBody = (await replayRes.json()) as { status: string };
    expect(replayBody.status).toBe("idempotent_replay");

    // New jti with conflicting metric for same (swarm, repo, run, attempt, sha) -> 409
    const conflictEnv = makeEnvelope({
      eval: {
        verification_oracle: "deterministic_sandbox",
        metric_value: 12.0,
        weight_class: "bot_bracket",
      },
    });
    const conflictRes = await postAttestation(conflictEnv, signJwt(makeOidcClaims({ jti: "jti-conflict-002" })), { gzip: true });
    expect(conflictRes.status).toBe(409);
    const conflictBody = (await conflictRes.json()) as { error: string };
    expect(conflictBody.error).toBe("attestation_conflict");
  });

  it("rejects tampered proofs, enforces lean4_kernel + empirical_repro oracles, matches owner/repo slugs, and settles 0-day verified cred", async () => {
    // 1. base_policy_weakening_detected -> 422 proof_tampered
    const weakRes = await postAttestation(
      makeEnvelope({
        proof: {
          verdict: "pass_verified",
          passed: true,
          blast_radius_lines: 10,
          cross_model_distinct: true,
          writer_model_family: "gemini",
          auditor_model_family: "claude",
          signed_commits_verified: true,
          base_policy_weakening_detected: true,
          acceptance_tampered: false,
        },
      }),
      signJwt(makeOidcClaims({ jti: "jti-weak-1" })),
    );
    expect(weakRes.status).toBe(422);
    expect(((await weakRes.json()) as { error: string }).error).toBe("proof_tampered");

    // 2. acceptance_tampered -> 422 proof_tampered
    const tampRes = await postAttestation(
      makeEnvelope({
        proof: {
          verdict: "pass_verified",
          passed: true,
          blast_radius_lines: 10,
          cross_model_distinct: true,
          writer_model_family: "gemini",
          auditor_model_family: "claude",
          signed_commits_verified: true,
          base_policy_weakening_detected: false,
          acceptance_tampered: true,
        },
      }),
      signJwt(makeOidcClaims({ jti: "jti-tamp-1" })),
    );
    expect(tampRes.status).toBe(422);
    expect(((await tampRes.json()) as { error: string }).error).toBe("proof_tampered");

    // 3. lean4_kernel rejects sorryAx, Lean.ofReduceBool, lean4checker_ok:false, and wrong locked_statement_sha256
    const lockedSha = "368f1dbc55f67eec85c3abb1ce7de71b9161bc8e8217311847e92257a4393dbb";
    await seedSwarm({
      id: "sw-lean-oracle",
      slug: "swarmcns-arena-lean-oracle",
      repoFullName: "swarmcns-arena/swarm-wars-ctf",
      repoId: 900001,
      oracle: "lean4_kernel",
      lockedStatementSha256: lockedSha,
      provisionalDays: 0,
      trustTier: "official",
    });

    const badLeanAuditCases: Array<{ label: string; audit: Record<string, unknown>; expectedErr: string }> = [
      {
        label: "sorryAx",
        audit: {
          verify_harness_defeq_ok: true,
          lean4checker_ok: true,
          metaprog_clean: true,
          non_vacuity_linked: true,
          locked_statement_sha256: lockedSha,
          axioms: ["propext", "sorryAx"],
        },
        expectedErr: "forbidden_axiom_sorry",
      },
      {
        label: "native_decide",
        audit: {
          verify_harness_defeq_ok: true,
          lean4checker_ok: true,
          metaprog_clean: true,
          non_vacuity_linked: true,
          locked_statement_sha256: lockedSha,
          axioms: ["Lean.ofReduceBool"],
        },
        expectedErr: "forbidden_axiom_native_decide",
      },
      {
        label: "lean4checker_false",
        audit: {
          verify_harness_defeq_ok: true,
          lean4checker_ok: false,
          metaprog_clean: true,
          non_vacuity_linked: true,
          locked_statement_sha256: lockedSha,
          axioms: ["propext"],
        },
        expectedErr: "lean4checker_failed",
      },
      {
        label: "wrong_locked_sha",
        audit: {
          verify_harness_defeq_ok: true,
          lean4checker_ok: true,
          metaprog_clean: true,
          non_vacuity_linked: true,
          locked_statement_sha256: "f".repeat(64),
          axioms: ["propext"],
        },
        expectedErr: "locked_statement_sha_mismatch",
      },
    ];

    let idx = 0;
    for (const tc of badLeanAuditCases) {
      idx += 1;
      const res = await postAttestation(
        makeEnvelope({
          swarm_slug: "swarmcns-arena-lean-oracle",
          eval: {
            verification_oracle: "lean4_kernel",
            metric_value: 1,
            lean_audit: tc.audit,
          },
        }),
        signJwt(makeOidcClaims({ jti: `jti-bad-lean-${idx}` })),
      );
      expect(res.status, tc.label).toBe(422);
      expect(((await res.json()) as { error: string }).error, tc.label).toBe(tc.expectedErr);
    }

    // 4. Valid lean4_kernel submission succeeds, settles Cred, and records notable_result.
    const goodLean = await postAttestation(
      makeEnvelope({
        swarm_slug: "swarmcns-arena-lean-oracle",
        eval: {
          verification_oracle: "lean4_kernel",
          metric_value: 1,
          lean_audit: {
            verify_harness_defeq_ok: true,
            lean4checker_ok: true,
            metaprog_clean: true,
            non_vacuity_linked: true,
            locked_statement_sha256: lockedSha,
            axioms: ["propext", "Classical.choice", "Quot.sound"],
          },
        },
      }),
      signJwt(makeOidcClaims({ jti: "jti-good-lean-1" })),
    );
    expect(goodLean.status).toBe(201);
    const goodLeanBody = (await goodLean.json()) as {
      status: string;
      cred_awarded: number;
      submission_id: string;
    };
    expect(goodLeanBody.status).toBe("verified");
    expect(goodLeanBody.cred_awarded).toBeGreaterThan(0);

    const notableRow = await db
      .prepare("SELECT kind FROM notable_results WHERE submission_id = ?")
      .bind(goodLeanBody.submission_id)
      .all<{ kind: string }>();
    expect(notableRow.results.some((r) => r.kind === "proof_cracked")).toBe(true);

    // 5. Slug format mismatch: registered as owner-repo, attested with swarm_slug: owner/repo
    await db.prepare("DELETE FROM swarms WHERE id = 'sw-ctf'").run();
    await seedSwarm({
      id: "sw-hyphen",
      slug: "acme-widget-bench",
      repoFullName: "acme/widget-bench",
      repoId: 900055,
      provisionalDays: 0,
      trustTier: "official",
    });
    const slugRes = await postAttestation(
      makeEnvelope({
        swarm_slug: "acme/widget-bench",
        repo_full_name: "acme/widget-bench",
        github_repo_id: 900055,
      }),
      signJwt(
        makeOidcClaims({
          jti: "jti-slug-match-1",
          repository: "acme/widget-bench",
          repository_owner: "acme",
          repository_id: 900055,
        }),
      ),
    );
    expect(slugRes.status).toBe(201);

    // 5b. Live status route works for both /:slug/status and /:owner/:repo/status
    const stSlug = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/swarms/acme-widget-bench/status`);
    expect(stSlug.status).toBe(200);
    const stRepo = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/swarms/acme/widget-bench/status`);
    expect(stRepo.status).toBe(200);
    const stRepoJson = (await stRepo.json()) as { ok: boolean; status: string; slug: string };
    expect(stRepoJson.ok).toBe(true);
    expect(stRepoJson.status).toBe("active");
    expect(stRepoJson.slug).toBe("acme-widget-bench");

    // 6. empirical_repro enforces 3/user/swarm/24h rate cap (422)
    await seedSwarm({
      id: "sw-emp",
      slug: "swarmcns-arena-emp",
      repoFullName: "swarmcns-arena/emp",
      repoId: 900077,
      oracle: "empirical_repro",
    });
    await db
      .prepare(
        `INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, created_at, updated_at)
         VALUES ('u-emp', 42001, 'ShadowHero', 'active', 'ranked_eligible', 1, 1)
         ON CONFLICT(github_id) DO NOTHING`,
      )
      .run();
    const empUser = await db
      .prepare("SELECT id FROM users WHERE github_id = 42001")
      .first<{ id: string }>();
    const now = Date.now();
    for (let i = 0; i < 3; i += 1) {
      await db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
             commit_sha, job_workflow_sha, runner_environment, run_id, run_attempt,
             eval_trust, verification_oracle, verdict, passed, status, attested_at
           ) VALUES (?, 'sw-emp', ?, 'swarmcns-arena/emp', 900077, ?, ?, ?, 'github-hosted', ?, 1,
                     'ci_oidc_verified', 'empirical_repro', 'pass_verified', 1, 'verified', ?)`,
        )
        .bind(`sub-emp-${i}`, empUser!.id, 10 + i, `${i}`.repeat(40), PINNED_WF_SHA, 8000 + i, now)
        .run();
    }
    const empCapRes = await postAttestation(
      makeEnvelope({
        swarm_slug: "swarmcns-arena-emp",
        repo_full_name: "swarmcns-arena/emp",
        github_repo_id: 900077,
        workflow_run_id: 7002,
        triggering_run_id: 7001,
        eval: {
          verification_oracle: "empirical_repro",
          metric_value: 0.91,
        },
      }),
      signJwt(
        makeOidcClaims({
          jti: "jti-emp-cap-1",
          repository: "swarmcns-arena/emp",
          repository_id: 900077,
          run_id: 7002,
        }),
      ),
    );
    expect(empCapRes.status).toBe(422);
    expect(((await empCapRes.json()) as { error: string }).error).toBe("empirical_rate_cap_exceeded");
  });

  it("sets provisional status when swarm has provisional_window_days > 0", async () => {
    await seedSwarm({ id: "sw-lean", slug: "swarmcns-arena/lean-test", repoId: 900001, provisionalDays: 7 });
    const env = makeEnvelope({ swarm_slug: "swarmcns-arena/lean-test" });
    const res = await postAttestation(env, signJwt(makeOidcClaims()), { gzip: false });
    expect(res.status).toBe(201);
    const body = (await res.json()) as { status: string };
    expect(body.status).toBe("provisional");

    const swarmRow = await db
      .prepare("SELECT submission_count, verified_submission_count FROM swarms WHERE id = 'sw-lean'")
      .first<{ submission_count: number; verified_submission_count: number }>();
    expect(swarmRow?.submission_count).toBe(1);
    expect(swarmRow?.verified_submission_count).toBe(0);
  });

  it("rejects expired exp, wrong aud/iss, future nbf, stale iat, alg:none, HS256, and bad signature", async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    const env = makeEnvelope();

    const cases: Array<{ label: string; token: string; expectedErr: string }> = [
      { label: "expired exp", token: signJwt(makeOidcClaims({ exp: nowSec - 5 })), expectedErr: "oidc_token_expired" },
      { label: "wrong aud", token: signJwt(makeOidcClaims({ aud: "https://evil.example" })), expectedErr: "invalid_oidc_aud" },
      { label: "wrong iss", token: signJwt(makeOidcClaims({ iss: "https://fake.issuer" })), expectedErr: "invalid_oidc_iss" },
      { label: "future nbf", token: signJwt(makeOidcClaims({ nbf: nowSec + 120 })), expectedErr: "oidc_token_not_yet_valid" },
      { label: "stale iat", token: signJwt(makeOidcClaims({ iat: nowSec - 301 })), expectedErr: "oidc_iat_stale" },
      { label: "alg none", token: signJwt(makeOidcClaims(), { alg: "none" }), expectedErr: "invalid_oidc_alg" },
      { label: "alg HS256", token: signJwt(makeOidcClaims(), { alg: "HS256" }), expectedErr: "invalid_oidc_alg" },
    ];

    for (const c of cases) {
      const res = await postAttestation(env, c.token);
      expect(res.status, c.label).toBe(401);
      const body = (await res.json()) as { error: string };
      expect(body.error, c.label).toBe(c.expectedErr);
    }

    const otherKey = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
    const badSigRes = await postAttestation(env, signJwt(makeOidcClaims(), undefined, otherKey));
    expect(badSigRes.status).toBe(401);
    expect(((await badSigRes.json()) as { error: string }).error).toBe("invalid_oidc_signature");
  });

  it("enforces sha/repo_id/pinned job_workflow_sha, Stage 2 lifecycle, protected paths, and DSSE tamper check", async () => {
    // Mismatched repo_id
    const repoRes = await postAttestation(
      makeEnvelope({ github_repo_id: 999999 }),
      signJwt(makeOidcClaims({ repository_id: "999999" })),
    );
    expect(repoRes.status).toBe(403);
    expect(((await repoRes.json()) as { error: string }).error).toBe("repo_id_mismatch");

    // Unpinned job_workflow_sha
    const wfRes = await postAttestation(
      makeEnvelope(),
      signJwt(makeOidcClaims({ job_workflow_sha: ALT_WF_SHA })),
    );
    expect(wfRes.status).toBe(403);
    expect(((await wfRes.json()) as { error: string }).error).toBe("unpinned_workflow_sha");

    // Stage 2 completed instead of in_progress
    mock.stage2Status = "completed";
    const s2Res = await postAttestation(makeEnvelope(), signJwt(makeOidcClaims()));
    expect(s2Res.status).toBe(403);
    expect(((await s2Res.json()) as { error: string }).error).toBe("stage2_not_in_progress");
    mock.stage2Status = "in_progress";

    // Mismatched head_sha vs live PR
    mock.prHeadSha = WRONG_HEAD_SHA;
    const shaRes = await postAttestation(makeEnvelope(), signJwt(makeOidcClaims()));
    expect(shaRes.status).toBe(403);
    expect(((await shaRes.json()) as { error: string }).error).toBe("pr_head_sha_mismatch");
    mock.prHeadSha = HEAD_SHA;

    // Protected path modification
    mock.prFiles = [{ filename: ".github/workflows/pwn.yml" }];
    const protRes = await postAttestation(makeEnvelope(), signJwt(makeOidcClaims()));
    expect(protRes.status).toBe(403);
    expect(((await protRes.json()) as { error: string }).error).toBe("protected_path_modified");
    mock.prFiles = [{ filename: "bots/u42001/bot.py" }];

    // Tampered POST body vs DSSE provenance digest
    mock.dsseOverrideSha = "9".repeat(64);
    const tamperRes = await postAttestation(makeEnvelope(), signJwt(makeOidcClaims()));
    expect(tamperRes.status).toBe(403);
    expect(((await tamperRes.json()) as { error: string }).error).toBe("attestation_bundle_mismatch");
  });

  it("downgrades self-hosted runner to unranked_self_hosted with 0 Cred", async () => {
    mock.stage2RunnerEnv = "self-hosted";
    const res = await postAttestation(
      makeEnvelope({ runner_environment: "self-hosted" }),
      signJwt(makeOidcClaims({ runner_environment: "self-hosted" })),
    );
    expect(res.status).toBe(201);
    const body = (await res.json()) as { status: string; eval_trust: string; cred_awarded: number };
    expect(body.status).toBe("unranked_self_hosted");
    expect(body.eval_trust).toBe("unranked_self_hosted");
    expect(body.cred_awarded).toBe(0);
  });

  it("rejects gzip bombs (>768 KiB decompressed) and oversized >256 KiB compressed bodies with 413", async () => {
    const bombRaw = Buffer.alloc(800 * 1024, 0x41); // Compresses to < 2 KiB, decompresses to 800 KiB
    const bombRes = await postAttestation({}, signJwt(makeOidcClaims()), { gzip: true, rawOverride: bombRaw });
    expect(bombRes.status).toBe(413);
    expect(((await bombRes.json()) as { error: string }).error).toBe("decompressed_payload_too_large");

    const hugeRaw = crypto.randomBytes(260 * 1024); // Incompressible -> >256 KiB gzipped
    const hugeRes = await postAttestation({}, signJwt(makeOidcClaims()), { gzip: true, rawOverride: hugeRaw });
    expect(hugeRes.status).toBe(413);
    expect(((await hugeRes.json()) as { error: string }).error).toBe("payload_too_large");
  });

  it("runs full OAuth PKCE S256 flow, claims shadow_unclaimed user, handles rename collisions, and enforces CSRF + Turnstile on logout", async () => {
    // Seed shadow_unclaimed user (github_id 42001) + colliding active user (github_id 55555, handle 'ShadowHero')
    await upsertOrClaimGitHubUser(db, {
      githubId: 42001,
      handle: "OldShadow",
      mode: "shadow_upsert",
      nowMs: 1000,
    });
    await upsertOrClaimGitHubUser(db, {
      githubId: 55555,
      handle: "ShadowHero",
      mode: "oauth_claim",
      nowMs: 1000,
    });

    // 1. OAuth start
    const startRes = await mf.dispatchFetch(`${HUB_ORIGIN}/auth/github/start?return_to=/s/demo`, {
      redirect: "manual",
    });
    expect(startRes.status).toBe(302);
    const loc = new URL(startRes.headers.get("Location")!);
    expect(loc.origin).toBe("https://github.com");
    expect(loc.searchParams.get("scope")).toBe("read:user");
    expect(loc.searchParams.get("code_challenge_method")).toBe("S256");
    const state = loc.searchParams.get("state")!;
    const oauthCookie = extractCookieValue(getSetCookies(startRes), "__Host-cns_oauth_pkce");
    expect(oauthCookie).not.toBeNull();

    // 2. OAuth callback claims shadow row safely without stealing github_id 55555's handle
    const cbRes = await mf.dispatchFetch(
      `${HUB_ORIGIN}/auth/github/callback?code=test-code-123&state=${encodeURIComponent(state)}`,
      {
        redirect: "manual",
        headers: { Cookie: `__Host-cns_oauth_pkce=${oauthCookie}` },
      },
    );
    expect(cbRes.status).toBe(302);
    expect(cbRes.headers.get("Location")).toBe("/s/demo");
    const sid = extractCookieValue(getSetCookies(cbRes), "__Host-cns_hub_sid");
    expect(sid).not.toBeNull();

    const claimedRow = await db
      .prepare("SELECT github_id, handle, account_state, claimed_at FROM users WHERE github_id = 42001")
      .first<{ github_id: number; handle: string; account_state: string; claimed_at: number | null }>();
    expect(claimedRow?.account_state).toBe("active");
    expect(claimedRow?.claimed_at).not.toBeNull();
    expect(claimedRow?.handle).toBe("ShadowHero-gh42001");

    const otherRow = await db
      .prepare("SELECT handle FROM users WHERE github_id = 55555")
      .first<{ handle: string }>();
    expect(otherRow?.handle).toBe("ShadowHero");

    // Replaying OAuth callback fails closed
    const replayCb = await mf.dispatchFetch(
      `${HUB_ORIGIN}/auth/github/callback?code=test-code-123&state=${encodeURIComponent(state)}`,
      {
        redirect: "manual",
        headers: { Cookie: `__Host-cns_oauth_pkce=${oauthCookie}` },
      },
    );
    expect(replayCb.status).toBe(400);

    // 3. /auth/me returns user + csrf_token
    const meRes = await mf.dispatchFetch(`${HUB_ORIGIN}/auth/me`, {
      headers: { Cookie: `__Host-cns_hub_sid=${sid}` },
    });
    expect(meRes.status).toBe(200);
    const me = (await meRes.json()) as { csrf_token: string; user: { github_id: number } };
    expect(me.user.github_id).toBe(42001);
    expect(me.csrf_token.length).toBeGreaterThanOrEqual(32);

    // 4. Logout enforces Origin + Sec-Fetch-Site + Session + CSRF WITHOUT requiring Turnstile.
    const badOrigin = await mf.dispatchFetch(`${HUB_ORIGIN}/auth/logout`, {
      method: "POST",
      headers: {
        Origin: "https://evil.example",
        "Sec-Fetch-Site": "same-origin",
        Cookie: `__Host-cns_hub_sid=${sid}`,
        "X-Hub-CSRF": me.csrf_token,
      },
    });
    expect(badOrigin.status).toBe(403);

    const badCsrf = await mf.dispatchFetch(`${HUB_ORIGIN}/auth/logout`, {
      method: "POST",
      headers: {
        Origin: HUB_ORIGIN,
        "Sec-Fetch-Site": "same-origin",
        Cookie: `__Host-cns_hub_sid=${sid}`,
        "X-Hub-CSRF": "wrong",
      },
    });
    expect(badCsrf.status).toBe(403);

    // Succeeds even when Turnstile fails or token is omitted.
    mock.turnstileSuccess = false;
    const goodLogout = await mf.dispatchFetch(`${HUB_ORIGIN}/auth/logout`, {
      method: "POST",
      headers: {
        Origin: HUB_ORIGIN,
        "Sec-Fetch-Site": "same-origin",
        Cookie: `__Host-cns_hub_sid=${sid}`,
        "X-Hub-CSRF": me.csrf_token,
      },
    });
    expect(goodLogout.status).toBe(200);
    mock.turnstileSuccess = true;

    const afterLogout = await mf.dispatchFetch(`${HUB_ORIGIN}/auth/me`, {
      headers: { Cookie: `__Host-cns_hub_sid=${sid}` },
    });
    expect(afterLogout.status).toBe(401);

    // 5. Per-request nonce CSP header on Worker-handled HTML routes (/s/*, /h/*, /@*)
    const html1 = await mf.dispatchFetch(`${HUB_ORIGIN}/s/acme/demo`);
    const html2 = await mf.dispatchFetch(`${HUB_ORIGIN}/s/acme/demo`);
    const csp1 = html1.headers.get("Content-Security-Policy") ?? "";
    const csp2 = html2.headers.get("Content-Security-Policy") ?? "";
    const m1 = /'nonce-([A-Za-z0-9_-]+)'/.exec(csp1);
    const m2 = /'nonce-([A-Za-z0-9_-]+)'/.exec(csp2);
    expect(m1).not.toBeNull();
    expect(m2).not.toBeNull();
    expect(m1![1]).not.toBe(m2![1]);
    expect(csp1).toContain("img-src 'self' https://avatars.githubusercontent.com");
  });

  it("blocks private repos in production and allows HUB_ALLOWED_ORGS in staging with staging gate enforcement", async () => {
    // Private repo blocked in test/prod env (HUB_ALLOW_PRIVATE_REPOS=false)
    const prodPriv = await postAttestation(
      makeEnvelope(),
      signJwt(makeOidcClaims({ repository_visibility: "private" })),
    );
    expect(prodPriv.status).toBe(403);
    expect(((await prodPriv.json()) as { error: string }).error).toBe("private_repo_forbidden");

    const appKeyPair = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const appPrivatePem = appKeyPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();

    // Spin up staging-configured Miniflare instance
    const stagingMf = new Miniflare({
      modules: workerBundle.modules,
      modulesRoot: workerBundle.modulesRoot,
      compatibilityDate: "2026-07-08",
      bindings: {
        HUB_ENV: "staging",
        HUB_ORIGIN,
        HUB_ALLOW_PRIVATE_REPOS: "true",
        HUB_ALLOWED_ORGS: "swarmcns,swarmcns-arena",
        HUB_TURNSTILE_TEST_MODE: "true",
        HUB_STAGING_GATE_REQUIRED: "true",
        STAGING_GATE_KEY: STAGING_KEY,
        GITHUB_APP_ID: "12345",
        GITHUB_APP_PRIVATE_KEY: appPrivatePem,
      },
      d1Databases: { DB: "swarmcns-hub-s202-staging-db" },
      r2Buckets: { ARTIFACTS: "swarmcns-hub-s202-staging-r2" },
      queueProducers: { HUB_SYNC_QUEUE: "swarmcns-hub-s202-staging-q" },
      outboundService: createOutboundHandler(() => mock),
      assets: {
        directory: PUBLIC_DIR,
        binding: "ASSETS",
        routerConfig: {
          has_user_worker: true,
          invoke_user_worker_ahead_of_assets: false,
          static_routing: {
            user_worker: ["/api/*", "/auth/*"],
          },
        },
        assetConfig: { not_found_handling: "single-page-application" },
      },
    });

    try {
      const sdb = await stagingMf.getD1Database("DB");
      const sql = fs.readFileSync(MIGRATION_PATH, "utf8");
      for (const stmt of splitSqlStatements(sql)) {
        await sdb.prepare(stmt).run();
      }
      await sdb.prepare("PRAGMA foreign_keys = ON").run();

      // Health exempt from staging gate
      const health = await stagingMf.dispatchFetch(`${HUB_ORIGIN}/api/v1/health`);
      expect(health.status).toBe(200);

      // Non-health blocked without Access JWT or X-Hub-Staging-Key
      const blocked = await stagingMf.dispatchFetch(`${HUB_ORIGIN}/api/v1/runtime-status`);
      expect(blocked.status).toBe(403);

      // Allowed with matching X-Hub-Staging-Key and exposes turnstile runtime config
      const withKey = await stagingMf.dispatchFetch(`${HUB_ORIGIN}/api/v1/runtime-status`, {
        headers: { "X-Hub-Staging-Key": STAGING_KEY },
      });
      expect(withKey.status).toBe(200);
      const rtBody = (await withKey.json()) as {
        turnstile?: { site_key: string | null; test_mode: boolean };
      };
      expect(rtBody.turnstile).toEqual({ site_key: null, test_mode: true });

      // Unverified Cf-Access-Jwt-Assertion MUST be rejected (bypass removed!)
      const spoofedAccess = await stagingMf.dispatchFetch(`${HUB_ORIGIN}/api/v1/runtime-status`, {
        headers: { "Cf-Access-Jwt-Assertion": "hdr.pay.sig" },
      });
      expect(spoofedAccess.status).toBe(403);

      // Private repo from disallowed org rejected even in staging
      const disallowedOrg = await stagingMf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${signJwt(makeOidcClaims({ repository: "evil-org/repo", repository_owner: "evil-org", repository_visibility: "private" }))}`,
          "X-Hub-Staging-Key": STAGING_KEY,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(makeEnvelope({ repo_full_name: "evil-org/repo" })),
      });
      expect(disallowedOrg.status).toBe(403);
      expect(((await disallowedOrg.json()) as { error: string }).error).toBe("private_repo_forbidden");

      // Seed swarm & allow private repo in staging for HUB_ALLOWED_ORGS (also exercises GitHub App RS256 JWT exchange!)
      await sdb
        .prepare(
          `INSERT INTO swarms (
             id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
             mode, status, verification_oracle, pinned_workflow_sha, provisional_window_days,
             external_refs_json, created_at, updated_at
           ) VALUES ('sw-priv', 'swarmcns-arena/swarm-wars-ctf', 'swarmcns-arena/swarm-wars-ctf',
                     900001, 'main', 'Private Sim', 'Staging sim', 'duel', 'active',
                     'deterministic_sandbox', ?, 0, ?, 1, 1)`,
        )
        .bind(PINNED_WF_SHA, JSON.stringify({ stage1_workflow_path: STAGE1_WF_PATH }))
        .run();

      const allowedRaw = Buffer.from(JSON.stringify(makeEnvelope()), "utf8");
      lastExpectedBodySha = sha256Hex(allowedRaw);
      const allowedOrg = await stagingMf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${signJwt(makeOidcClaims({ repository_visibility: "private" }))}`,
          "X-Hub-Staging-Key": STAGING_KEY,
          "Content-Type": "application/json",
        },
        body: allowedRaw,
      });
      expect(allowedOrg.status).toBe(201);
      expect(((await allowedOrg.json()) as { status: string }).status).toBe("verified");
    } finally {
      await stagingMf.dispose();
    }
  });

  it("ingests valid integer-only replay into R2, serves GET /api/v1/replays/:submissionId, and rejects non-integer or mismatched replays with 422", async () => {
    const validReplay = {
      grid: [11, 7],
      walls: [[3, 2], [7, 2]],
      bases: [[1, 3], [9, 3]],
      bots: [-1, -2],
      seed: 42,
      max_turns: 2,
      duration_ms: 20000,
      winner: 0,
      reason: 0,
      stats: [[1, 0, 1], [0, 0, 0]],
      frames: [
        [0, 0, 0, 1, 3, -1, 9, 3, -1, 1, 3, 0, 2, 3, 0, 9, 3, 0, 8, 3, 0, [], []],
        [1, 1, 0, 1, 3, -1, 9, 3, -1, 2, 3, 0, 2, 4, 0, 8, 3, 0, 8, 2, 0, [], [1]],
      ],
    };
    const replayDigest = sha256Hex(JSON.stringify(validReplay));

    // Reject non-integer leaf value (string or float) with 422 invalid_replay_payload
    const nonIntRes = await postAttestation(
      makeEnvelope({
        replay: { ...validReplay, seed: "not-an-int" },
      }),
      signJwt(makeOidcClaims({ jti: "jti-rep-bad-str" })),
    );
    expect(nonIntRes.status).toBe(422);
    expect(((await nonIntRes.json()) as { error: string }).error).toBe("invalid_replay_payload");

    const floatRes = await postAttestation(
      makeEnvelope({
        replay: { ...validReplay, seed: 42.5 },
      }),
      signJwt(makeOidcClaims({ jti: "jti-rep-bad-float" })),
    );
    expect(floatRes.status).toBe(422);
    expect(((await floatRes.json()) as { error: string }).error).toBe("invalid_replay_payload");

    // Reject replay SHA-256 mismatch with 422 invalid_replay_payload
    const badShaRes = await postAttestation(
      makeEnvelope({
        eval: {
          verification_oracle: "deterministic_sandbox",
          metric_value: 98.5,
          weight_class: "bot_bracket",
          replay_sha256: "0".repeat(64),
        },
        replay: validReplay,
      }),
      signJwt(makeOidcClaims({ jti: "jti-rep-bad-sha" })),
    );
    expect(badShaRes.status).toBe(422);
    expect(((await badShaRes.json()) as { error: string }).error).toBe("invalid_replay_payload");

    // Accept valid replay with matching eval.replay_sha256
    const okRes = await postAttestation(
      makeEnvelope({
        eval: {
          verification_oracle: "deterministic_sandbox",
          metric_value: 98.5,
          weight_class: "bot_bracket",
          replay_sha256: replayDigest,
        },
        replay: validReplay,
      }),
      signJwt(makeOidcClaims({ jti: "jti-rep-ok" })),
    );
    expect(okRes.status).toBe(201);
    const okBody = (await okRes.json()) as { submission_id: string; replay_r2_key: string | null };
    expect(okBody.replay_r2_key).toBe(`replays/swarmcns-arena/swarm-wars-ctf/${okBody.submission_id}.json`);

    // Serve replay back from GET /api/v1/replays/:submissionId
    const getRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/replays/${encodeURIComponent(okBody.submission_id)}`);
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("Content-Type")).toBe("application/json; charset=utf-8");
    expect(getRes.headers.get("Cache-Control")).toBe("public, max-age=300");
    expect(getRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(await getRes.json()).toEqual(validReplay);

    // Swarm detail includes replay_r2_key on recent_submissions
    const detailRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/swarms/swarmcns-arena%2Fswarm-wars-ctf`);
    expect(detailRes.status).toBe(200);
    const detail = (await detailRes.json()) as {
      recent_submissions: Array<{ id: string; replay_r2_key: string | null }>;
    };
    const match = detail.recent_submissions.find((s) => s.id === okBody.submission_id);
    expect(match?.replay_r2_key).toBe(okBody.replay_r2_key);

    // Quarantined swarm hides replay with 404
    await db.prepare("UPDATE swarms SET status = 'quarantined' WHERE id = 'sw-ctf'").run();
    const hiddenRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/replays/${encodeURIComponent(okBody.submission_id)}`);
    expect(hiddenRes.status).toBe(404);
  });

  it("exposes turnstile config on /api/v1/runtime-status", async () => {
    const rtRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/runtime-status`);
    expect(rtRes.status).toBe(200);
    const rt = (await rtRes.json()) as {
      turnstile?: { site_key: string | null; test_mode: boolean };
    };
    expect(rt.turnstile).toEqual({ site_key: null, test_mode: true });
  });

  it("downgrades spoofed efficiency, local_open_weight, and bot_bracket weight classes to open unless cryptographically backed", () => {
    expect(
      resolveVerifiedWeightClass({
        requestedWeightClass: "efficiency",
        evalWeightClass: "efficiency",
        telemetryTrust: "self_reported_local",
        verifiedCostMicros: 250_000,
        swarmEvaluatorKind: "github_action",
      }),
    ).toBe("open");
    expect(
      resolveVerifiedWeightClass({
        requestedWeightClass: "efficiency",
        evalWeightClass: "efficiency",
        telemetryTrust: "runner_metered",
        verifiedCostMicros: null,
        swarmEvaluatorKind: "github_action",
      }),
    ).toBe("open");
    expect(
      resolveVerifiedWeightClass({
        requestedWeightClass: "efficiency",
        evalWeightClass: "efficiency",
        telemetryTrust: "runner_metered",
        verifiedCostMicros: 250_000,
        swarmEvaluatorKind: "github_action",
      }),
    ).toBe("efficiency");
    expect(
      resolveVerifiedWeightClass({
        requestedWeightClass: "local_open_weight",
        evalWeightClass: "local_open_weight",
        telemetryTrust: "self_reported_local",
        verifiedCostMicros: null,
        swarmEvaluatorKind: "github_action",
      }),
    ).toBe("open");
    expect(
      resolveVerifiedWeightClass({
        requestedWeightClass: "local_open_weight",
        evalWeightClass: "local_open_weight",
        telemetryTrust: "no_net_sandbox_attested",
        verifiedCostMicros: null,
        swarmEvaluatorKind: "github_action",
      }),
    ).toBe("local_open_weight");
    expect(
      resolveVerifiedWeightClass({
        requestedWeightClass: "bot_bracket",
        evalWeightClass: "bot_bracket",
        telemetryTrust: "runner_metered",
        verifiedCostMicros: 0,
        swarmEvaluatorKind: "github_action",
      }),
    ).toBe("open");
    expect(
      resolveVerifiedWeightClass({
        requestedWeightClass: "open",
        evalWeightClass: "bot_bracket",
        telemetryTrust: "no_net_sandbox_attested",
        verifiedCostMicros: 0,
        swarmEvaluatorKind: "bot_tournament",
      }),
    ).toBe("bot_bracket");
  });

  it("accepts real GitHub workflow_run SLSA provenance pinned to default-branch stage2.head_sha and rejects unrelated SHAs", async () => {
    const MAIN_BRANCH_SHA = "4444444444444444444444444444444444444444";
    mock.stage2HeadSha = MAIN_BRANCH_SHA;

    // Unrelated gitCommit SHA matching neither stage2.head_sha nor PR head_sha still fails closed
    mock.dsseOverrideHeadSha = WRONG_HEAD_SHA;
    const badRes = await postAttestation(
      makeEnvelope(),
      signJwt(makeOidcClaims({ jti: "jti-slsa-stage2-sha-bad", sha: MAIN_BRANCH_SHA })),
    );
    expect(badRes.status).toBe(403);
    expect(((await badRes.json()) as { error: string }).error).toBe("attestation_bundle_mismatch");

    // Matching stage2.head_sha (default branch commit) succeeds with 201
    mock.dsseOverrideHeadSha = MAIN_BRANCH_SHA;
    const okRes = await postAttestation(
      makeEnvelope(),
      signJwt(makeOidcClaims({ jti: "jti-slsa-stage2-sha-ok", sha: MAIN_BRANCH_SHA })),
    );
    expect(okRes.status).toBe(201);
  });
});
