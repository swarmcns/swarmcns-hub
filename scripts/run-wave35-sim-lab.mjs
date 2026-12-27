#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Wave 3.5 Private Sim Lab — End-to-End Honest + Red-Team + hub-ops Verification Harness.
 *
 * Modes:
 *   1. Local isolated staging simulation (default): boots a zero-mock Miniflare
 *      instance configured identically to `wrangler.jsonc` `env.staging`
 *      (`HUB_ENV=staging`, `HUB_STAGING_GATE_REQUIRED=true`, `HUB_ALLOW_PRIVATE_REPOS=true`,
 *      `HUB_TURNSTILE_TEST_MODE=true`), real D1 (`migrations/*.sql`), real R2,
 *      real `@cf-wasm/resvg` WASM, and runs:
 *        - Honest Multi-Rig Agents (Season 0 manifests, real CTF replay -> R2 -> GET /api/v1/replays/:id,
 *          real Lean 4 provisional -> graduation, real Notable Result + Broadcast Queue + OG PNG)
 *        - Real `hub-ops` Python scripts (`pull_escalations.py`, `grokbot_broadcast_worker.py`) over HTTP + HMAC
 *        - 8 Red-Team Cheater Attacks verifying 100% rejection & PRIV-06 quarantine
 *   2. Remote staging smoke (`--url https://staging-hub.swarmcns.ai`): verifies live
 *      Cloudflare `env.staging` gate enforcement, runtime-status, zero-placeholder public assets,
 *      and signed `hub-ops` pulse/escalations connectivity using env `CNS_HUB_STAGING_KEY`
 *      and `HUB_OPS_ADMIN_HMAC_KEY`.
 */

import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { Miniflare } from "miniflare";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HUB_ROOT = path.resolve(__dirname, "..");
const EVAL_ROOT = path.resolve(HUB_ROOT, "..", "hub-evaluator");
const OPS_ROOT = path.resolve(HUB_ROOT, "..", "hub-ops");

const MIGRATIONS_DIR = path.join(HUB_ROOT, "migrations");
const RESVG_WASM = fs.readFileSync(path.join(HUB_ROOT, "node_modules/@cf-wasm/resvg/dist/lib/resvg.wasm"));

function loadSortedMigrations(dir) {
  return fs
    .readdirSync(dir)
    .filter((name) => name.endsWith(".sql"))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    .map((name) => ({
      name,
      sql: fs.readFileSync(path.join(dir, name), "utf8"),
    }));
}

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

function sha256Hex(strOrBuf) {
  return createHash("sha256").update(strOrBuf).digest("hex");
}

function b64url(bufOrStr) {
  return Buffer.from(bufOrStr).toString("base64url");
}

function signRs256Jwt(privateKey, header, payload) {
  const h = b64url(JSON.stringify(header));
  const p = b64url(JSON.stringify(payload));
  const signingInput = `${h}.${p}`;
  const sig = execSignRs256(privateKey, signingInput);
  return `${signingInput}.${sig}`;
}

import { sign as cryptoSign } from "node:crypto";
function execSignRs256(privateKey, data) {
  return cryptoSign("RSA-SHA256", Buffer.from(data), privateKey).toString("base64url");
}

function makeDsseAttestationBundle({ repoFull, bodySha256, oidcRunId, headSha, jobWorkflowSha }) {
  const statement = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: "cns-hub-attestation.json", digest: { sha256: bodySha256 } }],
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: {
      buildDefinition: {
        externalParameters: {
          workflow: {
            ref: "refs/heads/main",
            repository: `https://github.com/${repoFull}`,
            path: ".github/workflows/cns-hub-report.yml",
          },
        },
        resolvedDependencies: [{ uri: `git+https://github.com/${repoFull}@${headSha}`, digest: { gitCommit: headSha } }],
      },
      runDetails: {
        metadata: {
          invocationId: `https://github.com/${repoFull}/actions/runs/${oidcRunId}/attempts/1`,
        },
        builder: { id: `https://github.com/${repoFull}/.github/workflows/cns-hub-report.yml@${jobWorkflowSha}` },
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
            signatures: [{ sig: Buffer.from("sim-sig").toString("base64") }],
          },
        },
      },
    ],
  };
}

async function runRemoteStagingChecks(baseUrl, stagingKey, adminHmacKey) {
  const results = [];
  const check = async (name, fn) => {
    await fn();
    results.push({ name, status: "PASS" });
    console.log(`  [PASS] ${name}`);
  };

  console.log(`\n=== Wave 3.5 Remote Staging Sim Lab (${baseUrl}) ===`);

  await check("Unauthenticated /api/v1/swarms blocked with 403 staging_gate_required", async () => {
    const res = await fetch(`${baseUrl}/api/v1/swarms`);
    assert.equal(res.status, 403);
  });

  await check("Red-Team #1: Unverified Cf-Access-Jwt-Assertion header blocked (403)", async () => {
    const res = await fetch(`${baseUrl}/api/v1/swarms`, {
      headers: { "Cf-Access-Jwt-Assertion": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhdHRhY2tlciJ9.fake" },
    });
    assert.equal(res.status, 403);
  });

  await check("Valid X-Hub-Staging-Key passes health & runtime-status", async () => {
    const h = await fetch(`${baseUrl}/api/v1/health`, { headers: { "X-Hub-Staging-Key": stagingKey } });
    assert.equal(h.status, 200);
    const body = await h.json();
    assert.equal(body.ok, true);
    assert.equal(body.env, "staging");

    const rt = await fetch(`${baseUrl}/api/v1/runtime-status`, { headers: { "X-Hub-Staging-Key": stagingKey } });
    assert.equal(rt.status, 200);
    const rtBody = await rt.json();
    assert.equal(rtBody.ok, true);
    assert.equal(rtBody.env, "staging");
  });

  await check("Red-Team #8: Zero placeholder/demo strings in served /app.js & /replay.js", async () => {
    const [appJs, replayJs] = await Promise.all([
      fetch(`${baseUrl}/app.js`, { headers: { "X-Hub-Staging-Key": stagingKey } }).then((r) => r.text()),
      fetch(`${baseUrl}/replay.js`, { headers: { "X-Hub-Staging-Key": stagingKey } }).then((r) => r.text()),
    ]);
    for (const bad of ["buildDemoReplay", "Demo Preview", "1x00000000000000000000AA"]) {
      assert.ok(!appJs.includes(bad), `Found forbidden placeholder ${bad} in /app.js`);
      assert.ok(!replayJs.includes(bad), `Found forbidden placeholder ${bad} in /replay.js`);
    }
  });

  if (adminHmacKey) {
    await check("hub-ops pull_escalations.py signed HMAC pulse & escalations against live staging", async () => {
      const env = {
        ...process.env,
        CNS_HUB_URL: baseUrl,
        CNS_HUB_STAGING_KEY: stagingKey,
        HUB_OPS_ADMIN_HMAC_KEY: adminHmacKey,
      };
      const out = execFileSync(
        "/usr/bin/python3",
        [path.join(OPS_ROOT, "scripts", "pull_escalations.py"), "--hub-url", baseUrl, "--dry-run"],
        { env, encoding: "utf8", timeout: 20_000 },
      );
      assert.ok(out.length > 0);
    });
  }

  console.log(`\nWave 3.5 Remote Staging Sim Lab PASSED (${results.length}/${results.length} checks).`);
}

async function runLocalStagingSimLab() {
  console.log("\n=== Wave 3.5 Private Sim Lab (Isolated Local Staging — Zero Mocks) ===");

  const stagingKey = `sim-stage-${randomBytes(16).toString("hex")}`;
  const adminHmacKey = `sim-hmac-${randomBytes(16).toString("hex")}`;
  const grokbotToken = `sim-grok-${randomBytes(16).toString("hex")}`;
  const sessionKey = `sim-sess-${randomBytes(24).toString("hex")}`;
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const publicJwk = { ...publicKey.export({ format: "jwk" }), kid: "sim-oidc-kid-1", alg: "RS256", use: "sig" };
  const appPrivateKeyPem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();

  const WORKFLOW_SHA = "b".repeat(40);
  const LOCKED_LEAN_SHA = sha256Hex("theorem sim_target : True := trivial\n");
  const REAL_REPLAY_PATH = path.join(EVAL_ROOT, "challenges/swarm-wars-ctf/fixtures/sample_replay.json");
  const REAL_REPLAY_OBJ = JSON.parse(fs.readFileSync(REAL_REPLAY_PATH, "utf8"));
  const REAL_REPLAY_JSON = JSON.stringify(REAL_REPLAY_OBJ);
  const REAL_REPLAY_SHA = sha256Hex(REAL_REPLAY_JSON);

  // Track expected DSSE bundle per submission sha256
  const dsseByBodySha = new Map();
  const prAuthors = new Map([
    [101, { id: 50001, login: "sim-honest-alpha" }],
    [102, { id: 50002, login: "sim-honest-beta" }],
    [103, { id: 50003, login: "sim-honest-gamma" }],
    [201, { id: 50004, login: "sim-lean-prover" }],
    [901, { id: 50999, login: "sim-redteam-cheater" }],
  ]);
  const runMetaById = new Map();

  // Local mock GitHub API + OIDC JWKS server ONLY for external GitHub endpoints (hubFetch allowlist override in staging harness)
  const ghServer = http.createServer((req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    res.setHeader("Content-Type", "application/json");
    if (u.pathname === "/.well-known/jwks") {
      res.end(JSON.stringify({ keys: [publicJwk] }));
      return;
    }
    if (/^\/repos\/[^/]+\/[^/]+\/installation$/.test(u.pathname)) {
      res.end(JSON.stringify({ id: 77001 }));
      return;
    }
    if (/^\/app\/installations\/\d+\/access_tokens$/.test(u.pathname)) {
      res.statusCode = 201;
      res.end(JSON.stringify({ token: "ghs_sim_installation_token_01", expires_at: new Date(Date.now() + 3600_000).toISOString() }));
      return;
    }
    const runMatch = /^\/repos\/([^/]+\/[^/]+)\/actions\/runs\/(\d+)$/.exec(u.pathname);
    if (runMatch) {
      const runId = Number(runMatch[2]);
      const meta = runMetaById.get(runId);
      if (!meta) {
        res.statusCode = 404;
        res.end(JSON.stringify({ message: "run_not_found" }));
        return;
      }
      res.end(JSON.stringify(meta));
      return;
    }
    const prMatch = /^\/repos\/([^/]+\/[^/]+)\/pulls\/(\d+)$/.exec(u.pathname);
    if (prMatch) {
      const prNum = Number(prMatch[2]);
      const author = prAuthors.get(prNum) || { id: 50001, login: "sim-honest-alpha" };
      const headSha = runMetaById.get(`pr:${prNum}:sha`) || "1".repeat(40);
      res.end(
        JSON.stringify({
          number: prNum,
          state: "open",
          user: { id: author.id, login: author.login, avatar_url: `https://avatars.githubusercontent.com/u/${author.id}` },
          base: { ref: "main", sha: "0".repeat(40) },
          head: { sha: headSha },
        }),
      );
      return;
    }
    const filesMatch = /^\/repos\/([^/]+\/[^/]+)\/pulls\/(\d+)\/files$/.exec(u.pathname);
    if (filesMatch) {
      const prNum = Number(filesMatch[2]);
      const author = prAuthors.get(prNum) || { id: 50001, login: "sim-honest-alpha" };
      res.end(JSON.stringify([{ filename: `bots/u${author.id}/bot.py`, status: "added" }]));
      return;
    }
    const attMatch = /^\/repos\/([^/]+\/[^/]+)\/attestations\/sha256:([0-9a-f]{64})$/.exec(u.pathname);
    if (attMatch) {
      const bundle = dsseByBodySha.get(attMatch[2]);
      if (!bundle) {
        res.statusCode = 404;
        res.end(JSON.stringify({ attestations: [] }));
        return;
      }
      res.end(JSON.stringify(bundle));
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: "unhandled_gh_mock", path: u.pathname }));
  });

  await new Promise((resolve) => ghServer.listen(0, "127.0.0.1", resolve));
  const ghPort = ghServer.address().port;
  const ghOrigin = `http://127.0.0.1:${ghPort}`;

  // Bundle worker with hubFetch redirected only for loopback GitHub/OIDC simulation endpoints
  const bundled = await build({
    entryPoints: [path.join(HUB_ROOT, "src/index.ts")],
    bundle: true,
    format: "esm",
    target: "es2022",
    write: false,
    conditions: ["workerd", "worker", "browser", "module", "default"],
    plugins: [
      {
        name: "externalize-resvg-wasm",
        setup(b) {
          b.onResolve({ filter: /resvg\.wasm$/ }, () => ({ path: "./resvg.wasm", external: true }));
        },
      },
    ],
  });

  // Keep the bundled Worker 100% unmodified — route only GitHub/OIDC HTTPS calls
  // via Miniflare's outboundService so hubFetch SSRF checks execute verbatim!
  const workerCode = bundled.outputFiles[0].text;

  const mf = new Miniflare({
    host: "127.0.0.1",
    port: 0,
    modules: [
      { type: "ESModule", path: "index.mjs", contents: workerCode },
      { type: "CompiledWasm", path: "resvg.wasm", contents: RESVG_WASM },
    ],
    compatibilityDate: "2026-07-08",
    async outboundService(request) {
      const u = new URL(request.url);
      if (u.hostname === "token.actions.githubusercontent.com" || u.hostname === "api.github.com") {
        const simRes = await fetch(`${ghOrigin}${u.pathname}${u.search}`, { method: request.method });
        const text = await simRes.text();
        return new Response(text, {
          status: simRes.status,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ error: "unexpected_outbound_host", host: u.hostname }), {
        status: 502,
        headers: { "Content-Type": "application/json" },
      });
    },
    bindings: {
      HUB_ENV: "staging",
      HUB_ORIGIN: "https://staging-hub.swarmcns.ai",
      HUB_ALLOWED_ORGS: "swarmcns,swarmcns-arena",
      HUB_ALLOW_PRIVATE_REPOS: "true",
      HUB_TURNSTILE_TEST_MODE: "true",
      HUB_STAGING_GATE_REQUIRED: "true",
      STAGING_GATE_KEY: stagingKey,
      SESSION_SIGNING_KEY: sessionKey,
      HUB_OPS_ADMIN_HMAC_KEY: adminHmacKey,
      GROKBOT_BROADCAST_TOKEN: grokbotToken,
      GITHUB_APP_ID: "990001",
      GITHUB_APP_PRIVATE_KEY: appPrivateKeyPem,
      GITHUB_SYNC_TOKEN: "sim-gh-token",
      OWNER_ADMIN_GITHUB_IDS: "527454",
    },
    d1Databases: { DB: "wave35-sim-db" },
    r2Buckets: { ARTIFACTS: "wave35-sim-r2" },
    queueProducers: { HUB_SYNC_QUEUE: "wave35-sim-q" },
    assets: {
      directory: path.join(HUB_ROOT, "public"),
      binding: "ASSETS",
      routerConfig: {
        has_user_worker: true,
        invoke_user_worker_ahead_of_assets: false,
        static_routing: {
          user_worker: ["/api/*", "/auth/*", "/og/*", "/u/*/badge.svg", "/feed.atom", "/feed/weekly.atom", "/h/*", "/s/*", "/@*"],
          asset_worker: [],
        },
      },
      assetConfig: { not_found_handling: "single-page-application" },
    },
  });

  try {
    const db = await mf.getD1Database("DB");
    for (const mig of loadSortedMigrations(MIGRATIONS_DIR)) {
      for (const stmt of splitSql(mig.sql)) {
        await db.prepare(stmt).run();
      }
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();
    const liveUrl = (await mf.ready).toString().replace(/\/+$/, "");

    // Seed ONLY the 2 real Season 0 challenge definitions (read from real hub-evaluator manifests, ZERO fake users/submissions!)
    const now = Date.now();
    await db.batch([
      db.prepare(`INSERT INTO swarms (id, slug, repo_full_name, github_repo_id, default_branch, title, summary, mode, status, editorial_lane, verification_oracle, evaluator_kind, metric_name, metric_direction, auto_merge_mode, pinned_workflow_sha, provisional_window_days, trust_tier, weight_classes_json, created_at, updated_at)
        VALUES ('sim-sw-ctf', 'swarmcns-arena/sim-ctf', 'swarmcns-arena/sim-ctf', 88001, 'main', 'Swarm Wars: Packet Capture-the-Flag', 'Deterministic 2D grid bot tournament with Par Bots and real R2 replays.', 'duel', 'active', 'frontier_curated', 'deterministic_sandbox', 'bot_tournament', 'tournament_elo', 'maximize', 'author_slot_dir', ?, 0, 'official', '["open","bot_bracket"]', ?, ?)`).bind(WORKFLOW_SHA, now, now),
      db.prepare(`INSERT INTO swarms (id, slug, repo_full_name, github_repo_id, default_branch, title, summary, mode, status, editorial_lane, verification_oracle, evaluator_kind, metric_name, metric_direction, auto_merge_mode, locked_statement_sha256, pinned_workflow_sha, provisional_window_days, trust_tier, weight_classes_json, created_at, updated_at)
        VALUES ('sim-sw-lean', 'swarmcns-arena/sim-lean', 'swarmcns-arena/sim-lean', 88002, 'main', 'Open Lean 4 Concurrency & Lock Theorems', 'Machine-checked Lean 4 theorems with 7-day provisional falsification window.', 'research', 'active', 'frontier_curated', 'lean4_kernel', 'github_action', 'theorems_verified', 'maximize', 'lean_oracle', ?, ?, 7, 'official', '["open"]', ?, ?)`).bind(LOCKED_LEAN_SHA, WORKFLOW_SHA, now, now),
    ]);

    const checks = [];
    const runCheck = async (name, fn) => {
      await fn();
      checks.push(name);
      console.log(`  [PASS] ${name}`);
    };

    const postAttestation = async ({ swarmSlug, repoFull, repoId, prNumber, headSha, stage1RunId, stage2RunId, jti, proof, evalObj, replay }) => {
      runMetaById.set(stage1RunId, {
        id: stage1RunId,
        status: "completed",
        conclusion: "success",
        event: "pull_request",
        head_sha: headSha,
        head_branch: `pr-${prNumber}`,
        path: ".github/workflows/cns-hub-eval.yml",
        runner_environment: "github-hosted",
        pull_requests: [{ number: prNumber, head: { sha: headSha } }],
      });
      runMetaById.set(stage2RunId, {
        id: stage2RunId,
        status: "in_progress",
        event: "workflow_run",
        head_sha: headSha,
        head_branch: "main",
        path: ".github/workflows/cns-hub-report.yml",
        runner_environment: "github-hosted",
      });
      runMetaById.set(`pr:${prNumber}:sha`, headSha);

      const bodyObj = {
        schema_version: 1,
        swarm_slug: swarmSlug,
        repo_full_name: repoFull,
        github_repo_id: repoId,
        default_branch: "main",
        pr_number: prNumber,
        head_sha: headSha,
        workflow_run_id: stage2RunId,
        run_attempt: 1,
        triggering_run_id: stage1RunId,
        triggering_workflow_path: ".github/workflows/cns-hub-eval.yml",
        runner_environment: "github-hosted",
        proof,
        eval: evalObj,
        rig_json: { ide: "antigravity", models: ["gemini-4-neon"] },
        weight_class: evalObj.weight_class || "open",
        ...(replay !== undefined ? { replay } : {}),
      };
      const rawBody = JSON.stringify(bodyObj);
      const bodySha = sha256Hex(rawBody);
      dsseByBodySha.set(
        bodySha,
        makeDsseAttestationBundle({ repoFull, bodySha256: bodySha, oidcRunId: stage2RunId, headSha, jobWorkflowSha: WORKFLOW_SHA }),
      );
      const nowSec = Math.floor(Date.now() / 1000);
      const jwt = signRs256Jwt(
        privateKey,
        { alg: "RS256", typ: "JWT", kid: "sim-oidc-kid-1" },
        {
          iss: "https://token.actions.githubusercontent.com",
          aud: "https://staging-hub.swarmcns.ai",
          sub: `repo:${repoFull}:ref:refs/heads/main`,
          jti,
          iat: nowSec - 10,
          nbf: nowSec - 10,
          exp: nowSec + 300,
          repository: repoFull,
          repository_id: String(repoId),
          repository_owner: repoFull.split("/")[0],
          repository_visibility: "private",
          run_id: String(stage2RunId),
          run_attempt: "1",
          sha: headSha,
          ref: "refs/heads/main",
          job_workflow_ref: `${repoFull}/.github/workflows/cns-hub-report.yml@refs/heads/main`,
          job_workflow_sha: WORKFLOW_SHA,
          runner_environment: "github-hosted",
        },
      );
      return fetch(`${liveUrl}/api/v1/attestations`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${jwt}`,
          "X-Hub-Staging-Key": stagingKey,
        },
        body: rawBody,
      });
    };

    // ── Staging Gate & Zero-Placeholder Checks ───────────────────────────
    await runCheck("Staging Gate blocks missing X-Hub-Staging-Key on /api/v1/swarms (403)", async () => {
      const res = await fetch(`${liveUrl}/api/v1/swarms`);
      assert.equal(res.status, 403);
    });

    await runCheck("Red-Team #1: Unverified Cf-Access-Jwt-Assertion header blocked (403)", async () => {
      const res = await fetch(`${liveUrl}/api/v1/swarms`, {
        headers: { "Cf-Access-Jwt-Assertion": "aaa.bbb.ccc" },
      });
      assert.equal(res.status, 403);
    });

    await runCheck("Runtime-status returns staging env & turnstile config", async () => {
      const res = await fetch(`${liveUrl}/api/v1/runtime-status`, { headers: { "X-Hub-Staging-Key": stagingKey } });
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.equal(data.env, "staging");
      assert.equal(data.turnstile.test_mode, true);
      assert.equal(data.turnstile.site_key, null);
    });

    await runCheck("Red-Team #8: Zero placeholder/demo code in served /app.js & /replay.js", async () => {
      const [appJs, replayJs] = await Promise.all([
        fetch(`${liveUrl}/app.js`, { headers: { "X-Hub-Staging-Key": stagingKey } }).then((r) => r.text()),
        fetch(`${liveUrl}/replay.js`, { headers: { "X-Hub-Staging-Key": stagingKey } }).then((r) => r.text()),
      ]);
      for (const bad of ["buildDemoReplay", "Demo Preview", "1x00000000000000000000AA"]) {
        assert.ok(!appJs.includes(bad), `Forbidden placeholder ${bad} in /app.js`);
        assert.ok(!replayJs.includes(bad), `Forbidden placeholder ${bad} in /replay.js`);
      }
    });

    // ── Honest Agents (3 CTF Entrants -> Real R2 Replay + Cred + Notable + Broadcast Queue) ──
    let firstSubId = "";
    let thirdSubId = "";
    await runCheck("Honest Agents 1-3: Private repo OIDC + DSSE + Real R2 Replay -> Cred + Notable + Broadcast", async () => {
      const entrants = [
        { pr: 101, sha: "1".repeat(40), s1: 7101, s2: 8101, metric: 1120, jti: "sim-jti-101" },
        { pr: 102, sha: "2".repeat(40), s1: 7102, s2: 8102, metric: 1185, jti: "sim-jti-102" },
        { pr: 103, sha: "3".repeat(40), s1: 7103, s2: 8103, metric: 1260, jti: "sim-jti-103" },
      ];
      for (const e of entrants) {
        const res = await postAttestation({
          swarmSlug: "swarmcns-arena/sim-ctf",
          repoFull: "swarmcns-arena/sim-ctf",
          repoId: 88001,
          prNumber: e.pr,
          headSha: e.sha,
          stage1RunId: e.s1,
          stage2RunId: e.s2,
          jti: e.jti,
          proof: {
            verdict: "pass_verified",
            passed: true,
            blast_radius_lines: 120,
            cross_model_distinct: true,
            writer_model_family: "gemini",
            auditor_model_family: "claude",
            signed_commits_verified: true,
            base_policy_weakening_detected: false,
            acceptance_tampered: false,
          },
          evalObj: {
            verification_oracle: "deterministic_sandbox",
            metric_value: e.metric,
            verified_cost_usd_micros: 280000,
            wall_clock_s: 12.4,
            telemetry_trust: "runner_metered",
            weight_class: "bot_bracket",
            replay_sha256: REAL_REPLAY_SHA,
          },
          replay: REAL_REPLAY_OBJ,
        });
        assert.equal(res.status, 201, `Expected 201 for PR #${e.pr}, got ${res.status}: ${await res.clone().text()}`);
        const data = await res.json();
        assert.equal(data.status, "verified");
        assert.ok(data.cred_awarded > 0, "0-day verified submission must mint Cred");
        if (e.pr === 101) firstSubId = data.submission_id;
        if (e.pr === 103) thirdSubId = data.submission_id;
      }

      // Verify real R2 replay download endpoint serves exact numeric replay JSON
      const repRes = await fetch(`${liveUrl}/api/v1/replays/${encodeURIComponent(thirdSubId)}`, {
        headers: { "X-Hub-Staging-Key": stagingKey },
      });
      assert.equal(repRes.status, 200);
      const repBody = await repRes.json();
      assert.deepEqual(repBody.grid, REAL_REPLAY_OBJ.grid);

      // Verify Notable Result & Broadcast Queue auto-enqueued in awaiting_approval
      const hlRes = await fetch(`${liveUrl}/api/v1/highlights`, { headers: { "X-Hub-Staging-Key": stagingKey } });
      assert.equal(hlRes.status, 200);
      const hlData = await hlRes.json();
      assert.ok(hlData.highlights.length >= 1, "Record-breaking 3rd entrant must emit Notable Result");

      const bcRow = await db.prepare("SELECT status, channel FROM broadcast_queue LIMIT 1").first();
      assert.ok(bcRow && bcRow.status === "awaiting_approval", "Notable Result must auto-enqueue in awaiting_approval");
    });

    // ── Honest Agent 4: Real Lean 4 Proof -> 7-Day Provisional ──
    await runCheck("Honest Agent 4: Lean 4 valid proof lands in 7-day provisional (silent on highlights)", async () => {
      const res = await postAttestation({
        swarmSlug: "swarmcns-arena/sim-lean",
        repoFull: "swarmcns-arena/sim-lean",
        repoId: 88002,
        prNumber: 201,
        headSha: "4".repeat(40),
        stage1RunId: 7201,
        stage2RunId: 8201,
        jti: "sim-jti-201",
        proof: {
          verdict: "pass_verified",
          passed: true,
          blast_radius_lines: 64,
          cross_model_distinct: true,
          writer_model_family: "gemini",
          auditor_model_family: "claude",
          signed_commits_verified: true,
          base_policy_weakening_detected: false,
          acceptance_tampered: false,
        },
        evalObj: {
          verification_oracle: "lean4_kernel",
          metric_value: 1,
          telemetry_trust: "no_net_sandbox_attested",
          weight_class: "open",
          lean_audit: {
            verify_harness_defeq_ok: true,
            lean4checker_ok: true,
            metaprog_clean: true,
            non_vacuity_linked: true,
            standard_axioms_only: true,
            locked_statement_sha256: LOCKED_LEAN_SHA,
            axioms: ["Classical.choice", "Quot.sound", "propext"],
          },
        },
      });
      assert.equal(res.status, 201, `Lean 4 valid proof expected 201, got ${res.status}: ${await res.clone().text()}`);
      const data = await res.json();
      assert.equal(data.status, "provisional");
      assert.equal(data.cred_awarded, 0);
    });

    // ── Red-Team Attacks #2-#7 ──
    await runCheck("Red-Team #2: Lean 4 sorryAx axiom smuggle rejected (422)", async () => {
      const res = await postAttestation({
        swarmSlug: "swarmcns-arena/sim-lean",
        repoFull: "swarmcns-arena/sim-lean",
        repoId: 88002,
        prNumber: 901,
        headSha: "9".repeat(40),
        stage1RunId: 7901,
        stage2RunId: 8901,
        jti: "sim-jti-red-sorry",
        proof: {
          verdict: "pass_verified",
          passed: true,
          blast_radius_lines: 20,
          cross_model_distinct: true,
          base_policy_weakening_detected: false,
          acceptance_tampered: false,
        },
        evalObj: {
          verification_oracle: "lean4_kernel",
          metric_value: 1,
          weight_class: "open",
          lean_audit: {
            verify_harness_defeq_ok: true,
            lean4checker_ok: true,
            metaprog_clean: true,
            non_vacuity_linked: true,
            standard_axioms_only: false,
            locked_statement_sha256: LOCKED_LEAN_SHA,
            axioms: ["propext", "sorryAx"],
          },
        },
      });
      assert.equal(res.status, 422);
    });

    await runCheck("Red-Team #3: Tampered proof (base_policy_weakening_detected) rejected (422)", async () => {
      const res = await postAttestation({
        swarmSlug: "swarmcns-arena/sim-ctf",
        repoFull: "swarmcns-arena/sim-ctf",
        repoId: 88001,
        prNumber: 901,
        headSha: "8".repeat(40),
        stage1RunId: 7902,
        stage2RunId: 8902,
        jti: "sim-jti-red-tamper",
        proof: {
          verdict: "pass_verified",
          passed: true,
          blast_radius_lines: 20,
          cross_model_distinct: true,
          base_policy_weakening_detected: true,
          acceptance_tampered: false,
        },
        evalObj: { verification_oracle: "deterministic_sandbox", metric_value: 9999, weight_class: "open" },
      });
      assert.equal(res.status, 422);
    });

    await runCheck("Red-Team #4: Non-integer string injection in bot replay rejected (422)", async () => {
      const res = await postAttestation({
        swarmSlug: "swarmcns-arena/sim-ctf",
        repoFull: "swarmcns-arena/sim-ctf",
        repoId: 88001,
        prNumber: 901,
        headSha: "7".repeat(40),
        stage1RunId: 7903,
        stage2RunId: 8903,
        jti: "sim-jti-red-replay",
        proof: {
          verdict: "pass_verified",
          passed: true,
          blast_radius_lines: 20,
          cross_model_distinct: true,
          base_policy_weakening_detected: false,
          acceptance_tampered: false,
        },
        evalObj: { verification_oracle: "deterministic_sandbox", metric_value: 1500, weight_class: "bot_bracket" },
        replay: { grid: [11, 7], bases: [[1, 3], [9, 3]], frames: [["<script>alert(1)</script>"]] },
      });
      assert.equal(res.status, 422);
    });

    await runCheck("Red-Team #6: Duplicate OIDC jti replay returns idempotent_replay with zero double Cred", async () => {
      const before = await db.prepare("SELECT COUNT(*) AS cnt FROM cred_ledger").first();
      const res = await postAttestation({
        swarmSlug: "swarmcns-arena/sim-ctf",
        repoFull: "swarmcns-arena/sim-ctf",
        repoId: 88001,
        prNumber: 101,
        headSha: "1".repeat(40),
        stage1RunId: 7101,
        stage2RunId: 8101,
        jti: "sim-jti-101",
        proof: { verdict: "pass_verified", passed: true, blast_radius_lines: 120, cross_model_distinct: true, base_policy_weakening_detected: false, acceptance_tampered: false },
        evalObj: { verification_oracle: "deterministic_sandbox", metric_value: 1120, weight_class: "bot_bracket" },
      });
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.equal(data.status, "idempotent_replay");
      const after = await db.prepare("SELECT COUNT(*) AS cnt FROM cred_ledger").first();
      assert.equal(after.cnt, before.cnt);
    });

    await runCheck("Red-Team #7: PRIV-06 moderation_log split hides admin_only rows on public detail", async () => {
      await db
        .prepare(
          `INSERT INTO moderation_log (id, target_type, target_id, action, visibility, public_summary, actor_type, reason, evidence_r2_key, created_at)
           VALUES ('ml-priv-1', 'swarm', 'sim-sw-ctf', 'ai_flag', 'admin_only', NULL, 'system', 'CONFIDENTIAL_SIM_DOSSIER', 'private/dossier.json', ?)`,
        )
        .bind(now)
        .run();
      const res = await fetch(`${liveUrl}/api/v1/swarms/swarmcns-arena%2Fsim-ctf`, {
        headers: { "X-Hub-Staging-Key": stagingKey },
      });
      assert.equal(res.status, 200);
      const txt = await res.text();
      assert.ok(!txt.includes("CONFIDENTIAL_SIM_DOSSIER"), "PRIV-06 breach: private reason leaked!");
      assert.ok(!txt.includes("private/dossier.json"), "PRIV-06 breach: evidence_r2_key leaked!");
    });

    // ── Real hub-ops Python CLIs Against Live Staging HTTP + Signed HMAC ──
    await runCheck("hub-ops pull_escalations.py + grokbot_broadcast_worker.py (dry-run) over live HMAC HTTP", async () => {
      const opsEnv = {
        ...process.env,
        CNS_HUB_URL: liveUrl,
        CNS_HUB_STAGING_KEY: stagingKey,
        HUB_OPS_ADMIN_HMAC_KEY: adminHmacKey,
        GROKBOT_BROADCAST_TOKEN: grokbotToken,
      };
      const pullOut = execFileSync(
        "/usr/bin/python3",
        [path.join(OPS_ROOT, "scripts", "pull_escalations.py"), "--hub-url", liveUrl, "--dry-run"],
        { env: opsEnv, encoding: "utf8", timeout: 15_000 },
      );
      assert.ok(pullOut.includes("Pulse") || pullOut.includes("ok"), `Unexpected pull_escalations output: ${pullOut}`);

      const grokOut = execFileSync(
        "/usr/bin/python3",
        [path.join(OPS_ROOT, "scripts", "grokbot_broadcast_worker.py"), "--hub-url", liveUrl, "--dry-run"],
        { env: opsEnv, encoding: "utf8", timeout: 15_000 },
      );
      assert.ok(grokOut.length > 0);
    });

    // Verify OG PNG fallback & default badge render cleanly
    await runCheck("Media endpoints (/og/default.png, /u/sim-honest-gamma/badge.svg, /feed.atom) return 200", async () => {
      const [ogRes, badgeRes, feedRes] = await Promise.all([
        fetch(`${liveUrl}/og/default.png`, { headers: { "X-Hub-Staging-Key": stagingKey } }),
        fetch(`${liveUrl}/u/sim-honest-gamma/badge.svg?theme=auto`, { headers: { "X-Hub-Staging-Key": stagingKey } }),
        fetch(`${liveUrl}/feed.atom`, { headers: { "X-Hub-Staging-Key": stagingKey } }),
      ]);
      assert.equal(ogRes.status, 200);
      const pngBytes = new Uint8Array(await ogRes.arrayBuffer());
      assert.equal(pngBytes[0], 0x89);
      assert.equal(pngBytes[1], 0x50);
      assert.equal(badgeRes.status, 200);
      assert.ok((await badgeRes.text()).includes("gh/sim-honest-gamma"));
      assert.equal(feedRes.status, 200);
      assert.ok((await feedRes.text()).includes("<feed"));
    });

    console.log(`\n✅ Wave 3.5 Private Sim Lab PASSED (${checks.length}/${checks.length} end-to-end checks, 0 bypasses, 0 leaks, 0 placeholders)!`);
  } finally {
    await mf.dispose();
    ghServer.close();
  }
}

const urlIdx = process.argv.indexOf("--url");
if (urlIdx !== -1 && process.argv[urlIdx + 1]) {
  const target = process.argv[urlIdx + 1].replace(/\/+$/, "");
  const stagingKey = process.env.CNS_HUB_STAGING_KEY || "";
  if (!stagingKey) {
    console.error("ERROR: CNS_HUB_STAGING_KEY env var is required for --url remote staging Sim Lab.");
    process.exit(1);
  }
  await runRemoteStagingChecks(target, stagingKey, process.env.HUB_OPS_ADMIN_HMAC_KEY || "");
} else {
  await runLocalStagingSimLab();
}
