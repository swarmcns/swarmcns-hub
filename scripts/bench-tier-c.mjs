#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * Deterministic $0.00 Tier-C Benchmark for SwarmCNS Hub (EPIC 066 Wave 3).
 *
 * Verifies:
 *   1. Cross-language byte-for-byte parity between Python `manifest.py` and TS `batchHeat.ts`
 *      across batch sizes 1, 2, 3, 5, 16, and 64 (+ odd-node promotion collision resistance).
 *   2. Real Miniflare 64-PR batched heat ingestion throughput & GitHub API call reduction
 *      (2 API calls per 64 PRs vs 4*64 = 256 single-PR calls => 128x reduction).
 *   3. Tier-2 Federated 2-of-3 quorum promotion & conflict resolution throughput.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { Miniflare, Response as MfResponse } from "miniflare";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const HUB_ROOT = path.resolve(__dirname, "..");
const MIGRATIONS_DIR = path.join(HUB_ROOT, "migrations");
const HUB_EVALUATOR_DIR =
  process.env.HUB_EVALUATOR_DIR ?? path.resolve(HUB_ROOT, "..", "hub-evaluator");
const MANIFEST_PY = path.join(HUB_EVALUATOR_DIR, "runners", "batch_heat", "manifest.py");
const PYTHON_BIN = fs.existsSync("/opt/anaconda3/bin/python")
  ? "/opt/anaconda3/bin/python"
  : "python3";
const WORK_TMP_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "swarmcns-hub-tier-c-"));

const HUB_ORIGIN = "http://127.0.0.1:8787";
const OIDC_ISSUER = "https://token.actions.githubusercontent.com";
const OIDC_KID = "bench-tier-c-rsa-1";
const ADMIN_HMAC_KEY = "bench-tier-c-admin-hmac-key-32-bytes-minimum!";
const PINNED_WF_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const STAGE2_HEAD_SHA = "9999999999999999999999999999999999999999";

function b64url(input) {
  const buf = typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function sha256Hex(input) {
  return crypto.createHash("sha256").update(input).digest("hex");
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

function makeEntry(idx) {
  return {
    pr_number: idx,
    commit_sha: idx.toString(16).padStart(40, "0"),
    author_github_id: 70000 + idx,
    submission_id: `bench-sub-${String(idx).padStart(4, "0")}`,
    eval_sha256: idx.toString(16).padStart(64, "b"),
    metric_value: idx % 3 === 0 ? idx * 1.5 : idx * 10,
    passed: true,
    weight_class: "open",
    eval_mode: "full_bracket",
    replay_sha256: null,
  };
}

function buildPythonEnvelope(swarmSlug, heatId, epochPackId, entries) {
  const script = `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("manifest", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
sys.modules["manifest"] = mod
spec.loader.exec_module(mod)
payload = json.loads(sys.stdin.read())
env = mod.build_batch_heat_envelope(
    swarm_slug=payload["swarm_slug"],
    heat_id=payload["heat_id"],
    epoch_pack_id=payload["epoch_pack_id"],
    entries=payload["entries"],
)
print(json.dumps(env))
`;
  const out = execFileSync(PYTHON_BIN, ["-c", script, MANIFEST_PY], {
    input: JSON.stringify({ swarm_slug: swarmSlug, heat_id: heatId, epoch_pack_id: epochPackId, entries }),
    encoding: "utf8",
  });
  return JSON.parse(out);
}

function signAdmin(method, reqPath, bodyText, scope, nonce) {
  const ts = String(Math.floor(Date.now() / 1000));
  const canonical = `${method}\n${reqPath}\n${ts}\n${nonce}\n${sha256Hex(bodyText)}`;
  return {
    "Content-Type": "application/json",
    "X-Hub-Ops-Scope": scope,
    "X-Hub-Ops-Timestamp": ts,
    "X-Hub-Ops-Nonce": nonce,
    "X-Hub-Ops-Signature": crypto.createHmac("sha256", ADMIN_HMAC_KEY).update(canonical).digest("hex"),
  };
}

async function importTsModule(relPath, outfileName) {
  const outfile = path.join(WORK_TMP_DIR, outfileName);
  await build({
    entryPoints: [path.join(HUB_ROOT, relPath)],
    bundle: true,
    format: "esm",
    platform: "node",
    target: "node22",
    outfile,
  });
  return import(`${outfile}?t=${Date.now()}`);
}

async function bundleWorker() {
  const wasmPath = path.join(HUB_ROOT, "node_modules/@cf-wasm/resvg/dist/lib/resvg.wasm");
  const rawWasm = fs.readFileSync(wasmPath);
  const wasmBytes = new Uint8Array(new ArrayBuffer(rawWasm.byteLength));
  wasmBytes.set(rawWasm);
  const plugin = {
    name: "cf-wasm-external",
    setup(b) {
      b.onResolve({ filter: /\.wasm$/ }, () => ({ path: "./resvg.wasm", external: true }));
    },
  };
  const bundled = await build({
    entryPoints: [path.join(HUB_ROOT, "src/index.ts")],
    bundle: true,
    format: "esm",
    platform: "browser",
    target: "es2022",
    write: false,
    plugins: [plugin],
  });
  return {
    modulesRoot: WORK_TMP_DIR,
    modules: [
      { type: "ESModule", path: path.join(WORK_TMP_DIR, "index.mjs"), contents: bundled.outputFiles[0].text },
      { type: "CompiledWasm", path: path.join(WORK_TMP_DIR, "resvg.wasm"), contents: wasmBytes },
    ],
  };
}

async function main() {
  const batchHeatMod = await importTsModule("src/lib/batchHeat.ts", "bench_batchHeat.mjs");
  const quorumMod = await importTsModule("src/lib/federatedQuorum.ts", "bench_federatedQuorum.mjs");

  // 1. Cross-language Python manifest.py -> TS batchHeat.ts parity (skipped if sibling hub-evaluator absent)
  const paritySizes = [1, 2, 3, 5, 16, 64];
  let parityChecks = 0;
  const hasManifestPy = fs.existsSync(MANIFEST_PY);
  if (hasManifestPy) {
    for (const n of paritySizes) {
      const entries = Array.from({ length: n }, (_, i) => makeEntry(n - i));
      const pyEnv = buildPythonEnvelope("swarmcns-arena/bench-c", `parity-${n}`, "E01", entries);
      const tsEnv = await batchHeatMod.buildBatchHeatEnvelope({
        swarm_slug: "swarmcns-arena/bench-c",
        heat_id: `parity-${n}`,
        epoch_pack_id: "E01",
        entries,
      });
      assert.deepEqual(tsEnv, pyEnv, `Parity mismatch at batch size ${n}`);
      const v = await batchHeatMod.verifyBatchHeatEnvelope(pyEnv);
      assert.equal(v.ok, true, `TS verification failed for Python envelope size ${n}: ${v.errors.join("; ")}`);
      parityChecks += 1;
    }
  }

  // 2. Miniflare 64-PR batched heat throughput & API reduction
  const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const oidcPubJwk = { ...publicKey.export({ format: "jwk" }), kid: OIDC_KID, alg: "RS256", use: "sig" };
  let githubCalls = 0;
  let activeManifestSha = "";
  let activeRunId = 10001;

  const bundled = await bundleWorker();
  const mf = new Miniflare({
    modules: bundled.modules,
    modulesRoot: bundled.modulesRoot,
    compatibilityDate: "2026-07-08",
    bindings: {
      HUB_ENV: "test",
      HUB_ORIGIN,
      HUB_ALLOW_PRIVATE_REPOS: "false",
      HUB_TURNSTILE_TEST_MODE: "true",
      HUB_STAGING_GATE_REQUIRED: "false",
      HUB_OPS_ADMIN_HMAC_KEY: ADMIN_HMAC_KEY,
    },
    d1Databases: { DB: "bench-tier-c-db" },
    r2Buckets: { ARTIFACTS: "bench-tier-c-artifacts" },
    queueProducers: { HUB_SYNC_QUEUE: "bench-tier-c-sync" },
    assets: {
      directory: path.join(HUB_ROOT, "public"),
      binding: "ASSETS",
      routerConfig: {
        has_user_worker: true,
        invoke_user_worker_ahead_of_assets: false,
        static_routing: { user_worker: ["/api/*", "/auth/*"] },
      },
      assetConfig: { not_found_handling: "single-page-application" },
    },
    outboundService: async (req) => {
      const url = new URL(req.url);
      if (url.hostname === "token.actions.githubusercontent.com") {
        return new MfResponse(JSON.stringify({ keys: [oidcPubJwk] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.hostname === "api.github.com") {
        githubCalls += 1;
        if (url.pathname.includes("/actions/runs/")) {
          return new MfResponse(
            JSON.stringify({
              id: activeRunId,
              status: "in_progress",
              event: "workflow_run",
              head_branch: "main",
              head_sha: STAGE2_HEAD_SHA,
              runner_environment: "github-hosted",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (url.pathname.includes("/attestations/sha256:")) {
          const stmt = {
            _type: "https://in-toto.io/Statement/v1",
            subject: [{ name: "cns-hub-batch-attestation.json", digest: { sha256: activeManifestSha } }],
            predicateType: "https://slsa.dev/provenance/v1",
            predicate: {
              buildDefinition: {
                internalParameters: {
                  github: { run_id: String(activeRunId), sha: STAGE2_HEAD_SHA, job_workflow_sha: PINNED_WF_SHA },
                },
              },
              runDetails: {
                builder: { id: `https://github.com/swarmcns-arena/bench-c/.github/workflows/cns-hub-report.yml@${PINNED_WF_SHA}` },
                metadata: { invocationId: `https://github.com/swarmcns-arena/bench-c/actions/runs/${activeRunId}/attempts/1` },
              },
            },
          };
          return new MfResponse(
            JSON.stringify({
              attestations: [{ bundle: { dsseEnvelope: { payload: Buffer.from(JSON.stringify(stmt)).toString("base64") } } }],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
      }
      return new MfResponse("Not Found", { status: 404 });
    },
  });

  try {
    const db = await mf.getD1Database("DB");
    const migrationFiles = fs.readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith(".sql")).sort();
    for (const file of migrationFiles) {
      const sql = fs.readFileSync(path.join(MIGRATIONS_DIR, file), "utf8");
      for (const stmt of splitSql(sql)) {
        await db.prepare(stmt).run();
      }
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
           mode, status, trust_tier, verification_oracle, evaluator_kind,
           pinned_workflow_sha, provisional_window_days, created_at, updated_at
         ) VALUES (
           'sw-bench-c', 'swarmcns-arena/bench-c', 'swarmcns-arena/bench-c', 888001, 'main',
           'Tier-C Bench', 'Wave 3 benchmark swarm',
           'duel', 'active', 'official', 'deterministic_sandbox', 'github_action',
           ?, 0, 1000, 1000
         )`,
      )
      .bind(PINNED_WF_SHA)
      .run();

    const batchEntries = Array.from({ length: 64 }, (_, i) => makeEntry(1 + i));
    const envelope64 = hasManifestPy
      ? buildPythonEnvelope("swarmcns-arena/bench-c", "heat-bench-64", "E01", batchEntries)
      : await batchHeatMod.buildBatchHeatEnvelope({
          swarm_slug: "swarmcns-arena/bench-c",
          heat_id: "heat-bench-64",
          epoch_pack_id: "E01",
          entries: batchEntries,
        });
    activeManifestSha = envelope64.manifest_sha256;
    const nowSec = Math.floor(Date.now() / 1000);
    const jwtHeader = b64url(JSON.stringify({ alg: "RS256", typ: "JWT", kid: OIDC_KID }));
    const jwtClaims = b64url(
      JSON.stringify({
        iss: OIDC_ISSUER,
        aud: HUB_ORIGIN,
        jti: `bench-jti-${crypto.randomUUID()}`,
        iat: nowSec,
        nbf: nowSec - 5,
        exp: nowSec + 300,
        repository: "swarmcns-arena/bench-c",
        repository_id: 888001,
        repository_owner: "swarmcns-arena",
        repository_visibility: "public",
        run_id: activeRunId,
        run_attempt: 1,
        sha: STAGE2_HEAD_SHA,
        ref: "refs/heads/main",
        job_workflow_ref: "swarmcns-arena/bench-c/.github/workflows/cns-hub-report.yml@refs/heads/main",
        job_workflow_sha: PINNED_WF_SHA,
        runner_environment: "github-hosted",
      }),
    );
    const jwtSig = b64url(crypto.sign("RSA-SHA256", Buffer.from(`${jwtHeader}.${jwtClaims}`), privateKey));

    const tBatchStart = performance.now();
    const batchRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${jwtHeader}.${jwtClaims}.${jwtSig}`, "Content-Type": "application/json" },
      body: JSON.stringify(envelope64),
    });
    const batchMs = performance.now() - tBatchStart;
    assert.equal(batchRes.status, 201, `Expected 201, got ${batchRes.status}`);
    const singlePrBaselineCalls = 64 * 4;
    const apiReductionFactor = singlePrBaselineCalls / githubCalls;
    assert.equal(githubCalls, 2, `Expected 2 GitHub API calls for 64 PRs, got ${githubCalls}`);
    assert.ok(apiReductionFactor >= 64, `Expected >=64x API reduction, got ${apiReductionFactor}x`);

    // 3. Tier-2 Federated 2-of-3 Quorum promotion + conflict benchmark
    const opPairs = [];
    for (let i = 1; i <= 3; i += 1) {
      const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
      const regBody = JSON.stringify({
        operator_id: `bench-op-${i}`,
        display_name: `Bench Operator ${i}`,
        key_alg: "Ed25519",
        runner_pool_kind: "cloud_sandbox",
        public_key_jwk: pubJwk,
        reason_code: "BENCH_REG",
        reason: "Tier-C benchmark operator",
      });
      const r = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/federated-operators`, {
        method: "POST",
        headers: signAdmin("POST", "/api/v1/admin/federated-operators", regBody, "admin:full", `bench-reg-${i}`),
        body: regBody,
      });
      assert.equal(r.status, 201);
      opPairs.push({ id: `bench-op-${i}`, privateKey: pair.privateKey });
    }

    async function postVote(op, prNum, verdict, metric) {
      const commitSha = prNum.toString(16).padStart(40, "c");
      const evalSha = prNum.toString(16).padStart(64, "d");
      const digest = await quorumMod.computeSubmissionDigest({
        author_github_id: 90000 + prNum,
        commit_sha: commitSha,
        eval_sha256: evalSha,
        pr_number: prNum,
        swarm_slug: "swarmcns-arena/bench-c",
        weight_class: "open",
      });
      const vote = {
        attestation_sha256: sha256Hex(`${op.id}:${digest}:${verdict}:${metric}`),
        author_github_id: 90000 + prNum,
        commit_sha: commitSha,
        eval_sha256: evalSha,
        eval_trust: "federated_attested",
        metric_value: metric,
        operator_id: op.id,
        pr_number: prNum,
        schema_version: 1,
        submission_digest: digest,
        swarm_slug: "swarmcns-arena/bench-c",
        verdict,
        weight_class: "open",
      };
      const sig = await crypto.subtle.sign({ name: "Ed25519" }, op.privateKey, quorumMod.buildFederatedSigningInput(vote));
      return mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ vote, signature_b64url: b64url(new Uint8Array(sig)) }),
      });
    }

    const tQuorumStart = performance.now();
    // 10 promotions + 5 conflicts
    let promoted = 0;
    let conflicts = 0;
    for (let i = 1; i <= 10; i += 1) {
      const r1 = await postVote(opPairs[0], 500 + i, "pass", 10 + i);
      assert.equal(r1.status, 202);
      const r2 = await postVote(opPairs[1], 500 + i, "pass", 10 + i);
      assert.equal(r2.status, 201);
      promoted += 1;
    }
    for (let i = 1; i <= 5; i += 1) {
      await postVote(opPairs[0], 600 + i, "pass", 10);
      await postVote(opPairs[1], 600 + i, "pass", 50);
      const rc = await postVote(opPairs[2], 600 + i, "fail", 10);
      const jc = await rc.json();
      assert.equal(jc.quorum_state, "quorum_conflict");
      conflicts += 1;
    }
    const quorumMs = performance.now() - tQuorumStart;

    console.log(
      JSON.stringify(
        {
          ok: true,
          suite: "bench-tier-c",
          parity_sizes_verified: paritySizes,
          parity_checks_passed: parityChecks,
          batch_64_ingest_ms: Number(batchMs.toFixed(1)),
          batch_64_github_api_calls: githubCalls,
          single_pr_baseline_api_calls: singlePrBaselineCalls,
          api_call_reduction_factor: `${apiReductionFactor}x`,
          quorum_promotions: promoted,
          quorum_conflicts: conflicts,
          quorum_total_ms: Number(quorumMs.toFixed(1)),
        },
        null,
        2,
      ),
    );
  } finally {
    await mf.dispose();
  }
}

main()
  .finally(() => {
    try {
      fs.rmSync(WORK_TMP_DIR, { recursive: true, force: true });
    } catch {
      // Ignore temp dir cleanup errors on exit.
    }
  })
  .catch((err) => {
    console.error("bench-tier-c FAILED:", err);
    process.exit(1);
  });
