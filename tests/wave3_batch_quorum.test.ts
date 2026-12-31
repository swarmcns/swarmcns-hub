// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare, Response as MfResponse } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import {
  buildBatchHeatEnvelope,
  canonicalJsonString,
  computeMerkleTree,
  hashLeaf,
  verifyBatchHeatEnvelope,
  verifyMerkleProof,
  type BatchHeatEnvelope,
} from "../src/lib/batchHeat";
import { coalesceCounterShards, readEffectiveSwarmCounters } from "../src/lib/counters";
import { clearRuntimeStatusCache } from "../src/db/client";
import { handlePostBatchAttestation } from "../src/routes/attestations";
import {
  buildFederatedSigningInput,
  computeSubmissionDigest,
  evaluateFederatedQuorum,
  handlePostFederatedAttestation,
  metricsAgree,
  type FederatedKeyAlg,
  type FederatedVotePayload,
} from "../src/lib/federatedQuorum";
import { setTestHubFetch } from "../src/lib/hubFetch";
import type { Env } from "../src/types";
import { clearJwksCache } from "../src/lib/oidc";
import { refreshRigRollups } from "../src/lib/rollups";
import { HUB_VERSION } from "../src/version";
import { bundleWorkerWithWasm } from "./helpers/bundleWorker";
import { applyAllMigrations, listMigrationFiles, splitSqlStatements } from "./helpers/migrations";
import fs from "node:fs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const PUBLIC_DIR = path.join(REPO_ROOT, "public");
const HUB_EVALUATOR_DIR =
  process.env.HUB_EVALUATOR_DIR ?? path.resolve(REPO_ROOT, "..", "hub-evaluator");
const MANIFEST_PY = path.join(HUB_EVALUATOR_DIR, "runners", "batch_heat", "manifest.py");
const QUORUM_PY = path.join(HUB_EVALUATOR_DIR, "runners", "federated_quorum", "quorum.py");
const HAS_MANIFEST_PY = fs.existsSync(MANIFEST_PY);
const HAS_QUORUM_PY = fs.existsSync(QUORUM_PY);
const PYTHON_BIN = fs.existsSync("/opt/anaconda3/bin/python")
  ? "/opt/anaconda3/bin/python"
  : "python3";

const HUB_ORIGIN = "http://127.0.0.1:8787";
const OIDC_ISSUER = "https://token.actions.githubusercontent.com";
const OIDC_KID = "wave3-test-rsa-key-1";
const ADMIN_HMAC_KEY = "wave3-admin-hmac-secret-key-at-least-32-bytes!";
const PINNED_WF_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const STAGE2_HEAD_SHA = "9999999999999999999999999999999999999999";

function b64url(input: Buffer | Uint8Array | string): string {
  const buf =
    typeof input === "string" ? Buffer.from(input, "utf8") : Buffer.from(input);
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function sha256Hex(input: Buffer | Uint8Array | string): string {
  return crypto.createHash("sha256").update(input).digest("hex");
}

function commitShaFor(n: number): string {
  return n.toString(16).padStart(40, "0");
}

function evalShaFor(n: number): string {
  return n.toString(16).padStart(64, "a");
}

function makeBatchEntry(idx: number, overrides: Record<string, unknown> = {}) {
  return {
    pr_number: idx,
    commit_sha: commitShaFor(idx),
    author_github_id: 50000 + idx,
    submission_id: `sub-w3-${String(idx).padStart(3, "0")}`,
    eval_sha256: evalShaFor(idx),
    metric_value: idx % 2 === 0 ? idx * 1.25 : idx * 10,
    passed: true,
    weight_class: "open",
    eval_mode: "full_bracket",
    replay_sha256: null,
    ...overrides,
  };
}

function signAdminRequest(method: string, reqPath: string, bodyText: string, scope: string, nonce: string) {
  const ts = String(Math.floor(Date.now() / 1000));
  const bodyHash = sha256Hex(bodyText);
  const canonical = `${method.toUpperCase()}\n${reqPath}\n${ts}\n${nonce}\n${bodyHash}`;
  const sig = crypto.createHmac("sha256", ADMIN_HMAC_KEY).update(canonical).digest("hex");
  return {
    "Content-Type": "application/json",
    "X-Hub-Ops-Scope": scope,
    "X-Hub-Ops-Timestamp": ts,
    "X-Hub-Ops-Nonce": nonce,
    "X-Hub-Ops-Signature": sig,
  };
}

function buildPythonEnvelope(swarmSlug: string, heatId: string, epochPackId: string, entries: unknown[]): BatchHeatEnvelope {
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
ok, errs = mod.verify_batch_heat_envelope(env)
assert ok, f"python verify failed: {errs}"
print(json.dumps(env))
`;
  const out = execFileSync(PYTHON_BIN, ["-c", script, MANIFEST_PY], {
    input: JSON.stringify({ swarm_slug: swarmSlug, heat_id: heatId, epoch_pack_id: epochPackId, entries }),
    encoding: "utf8",
  });
  return JSON.parse(out) as BatchHeatEnvelope;
}

describe("EPIC 066 Wave 3 — v1.2.0 Batched Heats & Federated 2-of-3 Quorum", () => {
  let mf: Miniflare;
  let db: D1Database;
  let r2: R2Bucket;
  let oidcPrivateKey: crypto.KeyObject;
  let oidcPublicJwk: JsonWebKey & { kid: string; alg: string; use: string };

  let githubApiCalls: string[] = [];
  let dsseSubjectShaOverride: string | null = null;
  let stage2Event = "workflow_run";
  let stage2RunnerEnv = "github-hosted";
  let currentManifestSha = "";
  let currentWorkflowSha = PINNED_WF_SHA;
  let currentRunId = 9001;

  function signOidcJwt(claims: Record<string, unknown>): string {
    const nowSec = Math.floor(Date.now() / 1000);
    const header = { alg: "RS256", typ: "JWT", kid: OIDC_KID };
    const fullClaims = {
      iss: OIDC_ISSUER,
      aud: HUB_ORIGIN,
      jti: `jti-${crypto.randomUUID()}`,
      iat: nowSec,
      nbf: nowSec - 5,
      exp: nowSec + 300,
      repository: "swarmcns-arena/wave3-duel",
      repository_id: 777001,
      repository_owner: "swarmcns-arena",
      repository_visibility: "public",
      run_id: currentRunId,
      run_attempt: 1,
      sha: STAGE2_HEAD_SHA,
      ref: "refs/heads/main",
      job_workflow_ref: `swarmcns-arena/wave3-duel/.github/workflows/cns-hub-report.yml@refs/heads/main`,
      job_workflow_sha: PINNED_WF_SHA,
      runner_environment: stage2RunnerEnv,
      ...claims,
    };
    const signingInput = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(fullClaims))}`;
    const sig = crypto.sign("RSA-SHA256", Buffer.from(signingInput, "utf8"), oidcPrivateKey);
    return `${signingInput}.${b64url(sig)}`;
  }

  beforeAll(async () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    oidcPrivateKey = privateKey;
    const exported = publicKey.export({ format: "jwk" }) as JsonWebKey;
    oidcPublicJwk = { ...exported, kid: OIDC_KID, alg: "RS256", use: "sig" };

    const bundled = await bundleWorkerWithWasm(REPO_ROOT);

    mf = new Miniflare({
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
      d1Databases: {
        DB: "swarmcns-hub-wave3-test-db",
      },
      r2Buckets: {
        ARTIFACTS: "swarmcns-hub-wave3-test-artifacts",
      },
      queueProducers: {
        HUB_SYNC_QUEUE: "swarmcns-hub-wave3-sync-test",
      },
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
      outboundService: async (req: Request) => {
        const url = new URL(req.url);
        if (url.hostname === "token.actions.githubusercontent.com") {
          return new MfResponse(JSON.stringify({ keys: [oidcPublicJwk] }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        if (url.hostname === "api.github.com") {
          githubApiCalls.push(url.pathname);
          if (url.pathname.includes("/actions/runs/")) {
            return new MfResponse(
              JSON.stringify({
                id: currentRunId,
                status: "in_progress",
                event: stage2Event,
                head_branch: "main",
                head_sha: STAGE2_HEAD_SHA,
                runner_environment: stage2RunnerEnv,
              }),
              { status: 200, headers: { "Content-Type": "application/json" } },
            );
          }
          if (url.pathname.includes("/attestations/sha256:")) {
            const subjectSha = dsseSubjectShaOverride ?? currentManifestSha;
            const statement = {
              _type: "https://in-toto.io/Statement/v1",
              subject: [{ name: "cns-hub-batch-attestation.json", digest: { sha256: subjectSha } }],
              predicateType: "https://slsa.dev/provenance/v1",
              predicate: {
                buildDefinition: {
                  internalParameters: {
                    github: {
                      run_id: String(currentRunId),
                      sha: STAGE2_HEAD_SHA,
                      job_workflow_sha: currentWorkflowSha,
                    },
                  },
                },
                runDetails: {
                  builder: {
                    id: `https://github.com/swarmcns-arena/wave3-duel/.github/workflows/cns-hub-report.yml@${currentWorkflowSha}`,
                  },
                  metadata: {
                    invocationId: `https://github.com/swarmcns-arena/wave3-duel/actions/runs/${currentRunId}/attempts/1`,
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
        return new MfResponse("Not Found", { status: 404 });
      },
    });

    db = await mf.getD1Database("DB");
    r2 = await mf.getR2Bucket("ARTIFACTS");
    await applyAllMigrations(db, REPO_ROOT);

    // Seed base swarm (0-day provisional window for instant verified Cred settlement tests)
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
           mode, status, trust_tier, verification_oracle, evaluator_kind,
           pinned_workflow_sha, provisional_window_days, created_at, updated_at
         ) VALUES (
           'sw-wave3', 'swarmcns-arena/wave3-duel', 'swarmcns-arena/wave3-duel', 777001, 'main',
           'Wave 3 Duel', 'Batched & Federated Duel Arena',
           'duel', 'active', 'official', 'deterministic_sandbox', 'github_action',
           ?, 0, 1000, 1000
         )`,
      )
      .bind(PINNED_WF_SHA)
      .run();
  });

  beforeEach(() => {
    clearJwksCache();
    clearRuntimeStatusCache();
    githubApiCalls = [];
    dsseSubjectShaOverride = null;
    currentManifestSha = "";
    currentWorkflowSha = PINNED_WF_SHA;
    stage2Event = "workflow_run";
    stage2RunnerEnv = "github-hosted";
    currentRunId += 1;
  });

  afterAll(async () => {
    if (mf) await mf.dispose();
  });

  it("reports HUB_VERSION 1.3.0 in /api/v1/health", async () => {
    expect(HUB_VERSION).toBe("1.3.0");
    const res = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/health`);
    expect(res.status).toBe(200);
    const json = (await res.json()) as { version: string };
    expect(json.version).toBe("1.3.0");
  });

  it("migration 0004 preserves existing rows, elo_version, FK integrity, and widens CHECK constraints", async () => {
    // Use an isolated in-test Miniflare DB to test upgrading from 0001..0003 -> 0004 with pre-existing rows.
    const upgradeMf = new Miniflare({
      modules: true,
      script: "export default { fetch() { return new Response('ok'); } };",
      d1Databases: { DB: "upgrade-test-db" },
    });
    try {
      const udb = await upgradeMf.getD1Database("DB");
      const files = listMigrationFiles(REPO_ROOT);
      for (const name of files.filter((f) => f !== "0004_wave3_batch_heats_and_quorum.sql")) {
        const sql = fs.readFileSync(path.join(REPO_ROOT, "migrations", name), "utf8");
        for (const stmt of splitSqlStatements(sql)) {
          await udb.prepare(stmt).run();
        }
      }
      await udb.prepare("PRAGMA foreign_keys = ON").run();
      await udb.batch([
        udb
          .prepare("INSERT INTO users (id, github_id, handle, created_at, updated_at) VALUES ('u-pre', 10001, 'PreUser', 1, 1)"),
        udb
          .prepare("INSERT INTO swarms (id, slug, title, summary, mode, status, created_at, updated_at) VALUES ('sw-pre', 'pre-swarm', 'Pre', 'Pre', 'duel', 'active', 1, 1)"),
        udb
          .prepare(
            `INSERT INTO submissions (
               id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
               runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
               status, attested_at, elo_version
             ) VALUES (
               'sub-pre', 'sw-pre', 'u-pre', 'org/pre', 100, 1, ?,
               'github-hosted', 11, 1, 'ci_oidc_verified', 'pass', 1,
               'verified', 10, 7
             )`,
          )
          .bind(commitShaFor(1)),
        udb
          .prepare(
            `INSERT INTO cred_ledger (id, user_id, swarm_id, submission_id, bucket, axis, event_type, delta, idempotency_key, entry_hash, created_at)
             VALUES ('cl-pre', 'u-pre', 'sw-pre', 'sub-pre', 'ranked', 'duelist', 'solve', 10, 'ik-pre', 'h-pre', 10)`,
          ),
      ]);

      // Apply 0004 inside a single D1 batch transaction (matching `wrangler d1 migrations apply`),
      // which keeps `PRAGMA defer_foreign_keys = ON;` active through DROP/RENAME.
      const sql0004 = fs.readFileSync(
        path.join(REPO_ROOT, "migrations", "0004_wave3_batch_heats_and_quorum.sql"),
        "utf8",
      );
      const stmts0004 = splitSqlStatements(sql0004).map((s) => udb.prepare(s));
      await udb.batch(stmts0004);

      // Check existing row and elo_version preserved
      const preserved = await udb
        .prepare("SELECT id, elo_version, batch_heat_id, eval_trust, runner_environment FROM submissions WHERE id = 'sub-pre'")
        .first<{ id: string; elo_version: number; batch_heat_id: string | null; eval_trust: string; runner_environment: string }>();
      expect(preserved).toEqual({
        id: "sub-pre",
        elo_version: 7,
        batch_heat_id: null,
        eval_trust: "ci_oidc_verified",
        runner_environment: "github-hosted",
      });

      // Check FK integrity
      const fkCheck = await udb.prepare("PRAGMA foreign_key_check").all();
      expect(fkCheck.results).toHaveLength(0);

      // Check federated_attested + federated accepted
      await udb
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
             runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
             status, attested_at
           ) VALUES (
             'sub-fed', 'sw-pre', 'u-pre', 'org/pre', 100, 2, ?,
             'federated', 12, 1, 'federated_attested', 'pass', 1,
             'verified', 20
           )`,
        )
        .bind(commitShaFor(2))
        .run();

      // Check invalid eval_trust rejected
      await expect(
        udb
          .prepare(
            `INSERT INTO submissions (
               id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number, commit_sha,
               runner_environment, run_id, run_attempt, eval_trust, verdict, passed,
               status, attested_at
             ) VALUES (
               'sub-bad', 'sw-pre', 'u-pre', 'org/pre', 100, 3, ?,
               'federated', 13, 1, 'bogus_trust', 'pass', 1,
               'verified', 30
             )`,
          )
          .bind(commitShaFor(3))
          .run(),
      ).rejects.toThrow(/CHECK/i);
    } finally {
      await upgradeMf.dispose();
    }
  });

  it.skipIf(!HAS_MANIFEST_PY)("achieves byte-for-byte parity between Python manifest.py and TS batchHeat.ts across sizes 1,2,3,5,64 and edge floats", async () => {
    expect(canonicalJsonString({ z: -0, a: "café", b: [1, true, null] })).toBe(
      '{"a":"caf\\u00e9","b":[1,true,null],"z":0}',
    );

    for (const size of [1, 2, 3, 5, 64]) {
      // Pass entries unsorted to verify both Python & TS sort identically.
      const entries = Array.from({ length: size }, (_, i) => makeBatchEntry(size - i));
      const pyEnv = buildPythonEnvelope("swarmcns-arena/wave3-duel", `heat-py-${size}`, "E01", entries);
      const tsEnv = await buildBatchHeatEnvelope({
        swarm_slug: "swarmcns-arena/wave3-duel",
        heat_id: `heat-py-${size}`,
        epoch_pack_id: "E01",
        entries,
      });

      expect(tsEnv).toEqual(pyEnv);
      const verified = await verifyBatchHeatEnvelope(pyEnv);
      expect(verified.ok, verified.errors.join("; ")).toBe(true);
    }

    // Small/edge float parity (< 1e-4, -0.0, integral float, > MAX_SAFE_INTEGER, negative, large)
    const edgeFloats = [
      0.00005,
      1e-5,
      1e-6,
      1e-7,
      -0.0,
      1000.0,
      -42.75,
      1e20,
      1.2345678901234567e20,
      1e21,
    ];
    const edgeEntries = edgeFloats.map((v, i) => makeBatchEntry(900 + i, { metric_value: v }));
    const pyEdge = buildPythonEnvelope("swarmcns-arena/wave3-duel", "heat-edge-floats", "E01", edgeEntries);
    const tsEdge = await buildBatchHeatEnvelope({
      swarm_slug: "swarmcns-arena/wave3-duel",
      heat_id: "heat-edge-floats",
      epoch_pack_id: "E01",
      entries: edgeEntries,
    });
    expect(tsEdge).toEqual(pyEdge);

    // Odd-node promotion collision resistance: [A, B, C] root != [A, B, C, C] root
    const lA = await hashLeaf(makeBatchEntry(1));
    const lB = await hashLeaf(makeBatchEntry(2));
    const lC = await hashLeaf(makeBatchEntry(3));
    const t3 = await computeMerkleTree([lA, lB, lC]);
    const t4 = await computeMerkleTree([lA, lB, lC, lC]);
    expect(t3.merkleRoot).not.toBe(t4.merkleRoot);
    expect(await verifyMerkleProof(lC, t3.proofs[2], t3.merkleRoot)).toBe(true);
  });

  it("ingests a 64-PR batched heat atomically with ONLY 2 GitHub API calls, R2 manifest, replay & tamper guards", async () => {
    const entries = Array.from({ length: 64 }, (_, i) => makeBatchEntry(100 + i));
    const envelope = await buildBatchHeatEnvelope({
      swarm_slug: "swarmcns-arena/wave3-duel",
      heat_id: "heat-64-ok",
      epoch_pack_id: "E01",
      entries,
    });
    currentManifestSha = envelope.manifest_sha256;

    const jwt = signOidcJwt({});
    const res = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${jwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(envelope),
    });
    expect(res.status).toBe(201);
    const body = (await res.json()) as {
      ok: boolean;
      heat_id: string;
      entry_count: number;
      status: string;
      eval_trust: string;
      r2_manifest_key: string;
      merkle_root: string;
      manifest_sha256: string;
    };
    expect(body.ok).toBe(true);
    expect(body.heat_id).toBe("heat-64-ok");
    expect(body.entry_count).toBe(64);
    expect(body.status).toBe("verified");
    expect(body.eval_trust).toBe("ci_oidc_verified");
    expect(body.merkle_root).toBe(envelope.merkle_root);
    expect(body.manifest_sha256).toBe(envelope.manifest_sha256);

    // Strictly 2 GitHub API calls for ALL 64 PRs (32x-128x API reduction!)
    expect(githubApiCalls).toHaveLength(2);
    expect(githubApiCalls[0]).toContain("/actions/runs/");
    expect(githubApiCalls[1]).toContain(`/attestations/sha256:${envelope.manifest_sha256}`);

    // Verify D1 persistence + R2 manifest
    const countRow = await db
      .prepare("SELECT COUNT(*) AS cnt FROM submissions WHERE batch_heat_id = 'heat-64-ok'")
      .first<{ cnt: number }>();
    expect(countRow?.cnt).toBe(64);

    const r2Obj = await r2.get(body.r2_manifest_key);
    expect(r2Obj).not.toBeNull();
    const storedEnv = JSON.parse(await r2Obj!.text()) as BatchHeatEnvelope;
    expect(storedEnv.manifest_sha256).toBe(envelope.manifest_sha256);

    // Counter shards hold +64 submission_count and +64 verified_submission_count
    const preDeltas = await readEffectiveSwarmCounters(db, ["sw-wave3"]);
    expect(preDeltas.get("sw-wave3")?.submission_count).toBe(64);
    expect(preDeltas.get("sw-wave3")?.verified_submission_count).toBe(64);
    await coalesceCounterShards(db, { entityId: "sw-wave3" });

    // Idempotent replay with fresh JWT returns 200
    const replayRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
      body: JSON.stringify(envelope),
    });
    expect(replayRes.status).toBe(200);
    const replayJson = (await replayRes.json()) as { status: string };
    expect(replayJson.status).toBe("idempotent_replay");

    // Duplicate against existing DB row with NEW heat_id returns 409
    const dupEnv = await buildBatchHeatEnvelope({
      swarm_slug: "swarmcns-arena/wave3-duel",
      heat_id: "heat-dup-db",
      epoch_pack_id: "E01",
      entries: [entries[0]!],
    });
    currentManifestSha = dupEnv.manifest_sha256;
    const dupRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
      body: JSON.stringify(dupEnv),
    });
    expect(dupRes.status).toBe(409);

    // fast_gate / ranked_eligible: false rejected with 422
    const fgRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
      body: JSON.stringify({ ...envelope, heat_id: "heat-fg", ranked_eligible: false }),
    });
    expect(fgRes.status).toBe(422);

    // Tampered Merkle root rejected with 422
    const tampered = { ...envelope, heat_id: "heat-tamper", merkle_root: "0".repeat(64) };
    const tamperRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
      body: JSON.stringify(tampered),
    });
    expect(tamperRes.status).toBe(422);

    // Batch size > 64 rejected with 422
    const bigEnv = {
      ...envelope,
      heat_id: "heat-65",
      entry_count: 65,
      entries: [...envelope.entries, makeBatchEntry(999)],
      proofs: [...envelope.proofs, envelope.proofs[0]!],
    };
    const bigRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
      body: JSON.stringify(bigEnv),
    });
    expect(bigRes.status).toBe(422);

    // Duplicate (pr_number, commit_sha) within batch rejected with 409
    const e1 = makeBatchEntry(501);
    const e2 = makeBatchEntry(502, { pr_number: 501, commit_sha: e1.commit_sha });
    const inBatchDup = {
      ...envelope,
      heat_id: "heat-inbatch-dup",
      entry_count: 2,
      entries: [e1, e2],
      proofs: [envelope.proofs[0]!, envelope.proofs[1]!],
    };
    const inBatchDupRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
      body: JSON.stringify(inBatchDup),
    });
    expect(inBatchDupRes.status).toBe(409);

    // DSSE mismatch rejected with 403
    const valid1 = await buildBatchHeatEnvelope({
      swarm_slug: "swarmcns-arena/wave3-duel",
      heat_id: "heat-dsse-bad",
      epoch_pack_id: "E01",
      entries: [makeBatchEntry(601)],
    });
    currentManifestSha = valid1.manifest_sha256;
    dsseSubjectShaOverride = "f".repeat(64);
    const dsseRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
      body: JSON.stringify(valid1),
    });
    expect(dsseRes.status).toBe(403);
  });

  it("enforces federated operator admin RBAC/audit, 2-of-3 quorum across Ed25519/ES256/RS256, conflict & monotonic states", async () => {
    // 1. Generate 3 distinct operator keypairs (Ed25519, ES256, RS256) via Web Crypto.
    const edPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const ecPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const rsaPair = (await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;

    const ops: Array<{ id: string; alg: FederatedKeyAlg; pair: CryptoKeyPair }> = [
      { id: "op-ed25519", alg: "Ed25519", pair: edPair },
      { id: "op-es256", alg: "ES256", pair: ecPair },
      { id: "op-rs256", alg: "RS256", pair: rsaPair },
    ];

    // Reject private JWK registration
    const privJwk = await crypto.subtle.exportKey("jwk", edPair.privateKey);
    const badRegBody = JSON.stringify({
      operator_id: "op-evil",
      display_name: "Evil Op",
      key_alg: "Ed25519",
      runner_pool_kind: "modal",
      public_key_jwk: privJwk,
      reason_code: "OP_REG",
      reason: "Test private key rejection",
    });
    const badRegRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/federated-operators`, {
      method: "POST",
      headers: signAdminRequest("POST", "/api/v1/admin/federated-operators", badRegBody, "admin:full", "nonce-bad-jwk-1"),
      body: badRegBody,
    });
    expect(badRegRes.status).toBe(400);

    // Register all 3 operators
    for (const op of ops) {
      const pubJwk = await crypto.subtle.exportKey("jwk", op.pair.publicKey);
      const regBody = JSON.stringify({
        operator_id: op.id,
        display_name: `Operator ${op.alg}`,
        key_alg: op.alg,
        runner_pool_kind: "cloud_sandbox",
        public_key_jwk: pubJwk,
        reason_code: "OP_REG",
        reason: `Register ${op.alg} federated operator`,
      });
      const res = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/federated-operators`, {
        method: "POST",
        headers: signAdminRequest("POST", "/api/v1/admin/federated-operators", regBody, "admin:full", `nonce-reg-${op.id}`),
        body: regBody,
      });
      expect(res.status).toBe(201);
    }

    // List operators via ops:read
    const listRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/federated-operators`, {
      method: "GET",
      headers: signAdminRequest("GET", "/api/v1/admin/federated-operators", "", "ops:read", "nonce-list-ops-1"),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { operators: Array<{ operator_id: string }> };
    expect(listJson.operators.map((o) => o.operator_id)).toEqual(["op-ed25519", "op-es256", "op-rs256"]);

    // Verify admin_audit_log recorded all 3 registrations
    const auditCnt = await db
      .prepare("SELECT COUNT(*) AS cnt FROM admin_audit_log WHERE action = 'federated_operator_register'")
      .first<{ cnt: number }>();
    expect(auditCnt?.cnt).toBe(3);

    async function signVote(
      op: { id: string; alg: FederatedKeyAlg; pair: CryptoKeyPair },
      params: {
        pr_number: number;
        commit_sha: string;
        author_github_id: number;
        eval_sha256: string;
        verdict: "pass" | "fail";
        metric_value: number | null;
      },
    ) {
      const digest = await computeSubmissionDigest({
        author_github_id: params.author_github_id,
        commit_sha: params.commit_sha,
        eval_sha256: params.eval_sha256,
        pr_number: params.pr_number,
        swarm_slug: "swarmcns-arena/wave3-duel",
        weight_class: "open",
      });
      const votePayload: FederatedVotePayload = {
        attestation_sha256: sha256Hex(`${op.id}:${digest}:${params.verdict}`),
        author_github_id: params.author_github_id,
        commit_sha: params.commit_sha,
        eval_sha256: params.eval_sha256,
        eval_trust: "federated_attested",
        metric_value: params.metric_value,
        operator_id: op.id,
        pr_number: params.pr_number,
        schema_version: 1,
        submission_digest: digest,
        swarm_slug: "swarmcns-arena/wave3-duel",
        verdict: params.verdict,
        weight_class: "open",
      };
      const input = buildFederatedSigningInput(votePayload);
      const algParams =
        op.alg === "Ed25519"
          ? { name: "Ed25519" }
          : op.alg === "ES256"
            ? { name: "ECDSA", hash: "SHA-256" }
            : { name: "RSASSA-PKCS1-v1_5" };
      const sigBuf = await crypto.subtle.sign(algParams, op.pair.privateKey, input);
      return {
        digest,
        body: { vote: votePayload, signature_b64url: b64url(new Uint8Array(sigBuf)) },
      };
    }

    // 2. Test 2-of-3 pass promotion (Ed25519 + ES256 within tolerance -> promoted, RS256 later preserves monotonic state)
    const sub1 = {
      pr_number: 801,
      commit_sha: commitShaFor(801),
      author_github_id: 88001,
      eval_sha256: evalShaFor(801),
    };
    const v1 = await signVote(ops[0]!, { ...sub1, verdict: "pass", metric_value: 100.0 });
    const r1 = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(v1.body),
    });
    expect(r1.status).toBe(202);
    const j1 = (await r1.json()) as { quorum_state: string; promoted_submission_id: string | null };
    expect(j1.quorum_state).toBe("pending");
    expect(j1.promoted_submission_id).toBeNull();

    // Same operator replay -> 200 idempotent_replay
    const r1Replay = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(v1.body),
    });
    expect(r1Replay.status).toBe(200);

    // Same operator conflicting vote -> 409
    const v1Conflict = await signVote(ops[0]!, { ...sub1, verdict: "fail", metric_value: 100.0 });
    const r1Conflict = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(v1Conflict.body),
    });
    expect(r1Conflict.status).toBe(409);

    // Second agreeing operator (within 1e-6 tolerance!) -> 201 quorum_promoted
    const v2 = await signVote(ops[1]!, { ...sub1, verdict: "pass", metric_value: 100.00005 });
    const r2Prom = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(v2.body),
    });
    expect(r2Prom.status).toBe(201);
    const j2 = (await r2Prom.json()) as {
      quorum_state: string;
      promoted_submission_id: string;
      eval_trust: string;
    };
    expect(j2.quorum_state).toBe("quorum_promoted");
    expect(j2.eval_trust).toBe("federated_attested");
    expect(j2.promoted_submission_id).toBeTruthy();

    // Verify promoted submission row in D1
    const subRow = await db
      .prepare("SELECT eval_trust, runner_environment, status FROM submissions WHERE id = ?")
      .bind(j2.promoted_submission_id)
      .first<{ eval_trust: string; runner_environment: string; status: string }>();
    expect(subRow).toEqual({
      eval_trust: "federated_attested",
      runner_environment: "federated",
      status: "verified",
    });

    // Third operator (RS256) submits late fail -> monotonic terminal state stays quorum_promoted!
    const v3 = await signVote(ops[2]!, { ...sub1, verdict: "fail", metric_value: 0 });
    const r3 = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(v3.body),
    });
    expect(r3.status).toBe(202);
    const j3 = (await r3.json()) as { quorum_state: string; promoted_submission_id: string };
    expect(j3.quorum_state).toBe("quorum_promoted");
    expect(j3.promoted_submission_id).toBe(j2.promoted_submission_id);

    // Public GET status endpoint
    const getRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated/${v1.digest}`);
    expect(getRes.status).toBe(200);
    const getJson = (await getRes.json()) as { quorum_state: string; vote_count: number; pass_count: number; fail_count: number };
    expect(getJson.quorum_state).toBe("quorum_promoted");
    expect(getJson.vote_count).toBe(3);
    expect(getJson.pass_count).toBe(2);
    expect(getJson.fail_count).toBe(1);

    // 3. Verify 2-of-3 fail -> rejected (zero submission created)
    const subFail = {
      pr_number: 802,
      commit_sha: commitShaFor(802),
      author_github_id: 88002,
      eval_sha256: evalShaFor(802),
    };
    const f1 = await signVote(ops[0]!, { ...subFail, verdict: "fail", metric_value: 1 });
    const f2 = await signVote(ops[1]!, { ...subFail, verdict: "fail", metric_value: 1 });
    await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(f1.body),
    });
    const rf2 = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(f2.body),
    });
    expect(rf2.status).toBe(202);
    expect(((await rf2.json()) as { quorum_state: string }).quorum_state).toBe("rejected");

    // 4. Verify 3-way disagreement -> quorum_conflict
    const subConf = {
      pr_number: 803,
      commit_sha: commitShaFor(803),
      author_github_id: 88003,
      eval_sha256: evalShaFor(803),
    };
    const c1 = await signVote(ops[0]!, { ...subConf, verdict: "pass", metric_value: 10 });
    const c2 = await signVote(ops[1]!, { ...subConf, verdict: "pass", metric_value: 20 });
    const c3 = await signVote(ops[2]!, { ...subConf, verdict: "fail", metric_value: 10 });
    for (const v of [c1, c2]) {
      await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(v.body),
      });
    }
    const rc3 = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(c3.body),
    });
    expect(rc3.status).toBe(202);
    expect(((await rc3.json()) as { quorum_state: string }).quorum_state).toBe("quorum_conflict");

    // 5. Reject invalid signature (401), unranked_local (422), revoked operator (403)
    const badSigRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...c1.body, signature_b64url: b64url(Buffer.alloc(64, 7)) }),
    });
    expect(badSigRes.status).toBe(401);

    const localRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...c1.body, eval_trust: "unranked_local" }),
    });
    expect(localRes.status).toBe(422);

    const revokeBody = JSON.stringify({ reason_code: "KEY_ROTATE", reason: "Rotating Ed25519 key" });
    const revRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/federated-operators/op-ed25519/revoke`, {
      method: "POST",
      headers: signAdminRequest(
        "POST",
        "/api/v1/admin/federated-operators/op-ed25519/revoke",
        revokeBody,
        "admin:full",
        "nonce-revoke-ed-1",
      ),
      body: revokeBody,
    });
    expect(revRes.status).toBe(200);

    const subRev = {
      pr_number: 804,
      commit_sha: commitShaFor(804),
      author_github_id: 88004,
      eval_sha256: evalShaFor(804),
    };
    const vRev = await signVote(ops[0]!, { ...subRev, verdict: "pass", metric_value: 42 });
    const rRev = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(vRev.body),
    });
    expect(rRev.status).toBe(403);

    // Rig rollups include federated_attested rows
    const rigRes = await refreshRigRollups(db, Date.now());
    expect(rigRes.source_rows_scanned).toBeGreaterThanOrEqual(1);

    // Pure tolerance helper checks
    expect(metricsAgree(100, 100.00009)).toBe(true);
    expect(metricsAgree(100, 100.001)).toBe(false);
    expect(metricsAgree(null, null)).toBe(true);
    expect(metricsAgree(null, 0)).toBe(false);
    expect(metricsAgree(-100, -100.00009)).toBe(true);
    expect(evaluateFederatedQuorum([
      { operator_id: "a", verdict: "pass", metric_value: 1 },
      { operator_id: "a", verdict: "pass", metric_value: 1 },
    ]).state).toBe("pending");
  });

  it("enforces Wave 3 adversarial fixes: read_only_mode, schedule/dispatch events, batch_pinned_workflow_sha, passed:false, lean4 block, R2 rollback, provisional & self-hosted batch, dup key 409, ci_oidc shadow block, 1p+1f+1p, quorum slot cap, concurrent race, GET active-only", async () => {
    // 1. schedule & workflow_dispatch Stage 2 events succeed on POST /api/v1/attestations/batch
    for (const ev of ["schedule", "workflow_dispatch"] as const) {
      stage2Event = ev;
      const envEv = await buildBatchHeatEnvelope({
        swarm_slug: "swarmcns-arena/wave3-duel",
        heat_id: `heat-ev-${ev}`,
        epoch_pack_id: "E01",
        entries: [
          makeBatchEntry(ev === "schedule" ? 710 : 711, { passed: true }),
          makeBatchEntry(ev === "schedule" ? 712 : 713, { passed: false }),
        ],
      });
      currentManifestSha = envEv.manifest_sha256;
      const res = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
        method: "POST",
        headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
        body: JSON.stringify(envEv),
      });
      expect(res.status).toBe(201);
      const body = (await res.json()) as { verified_count: number; entry_count: number };
      expect(body.entry_count).toBe(2);
      expect(body.verified_count).toBe(1);
    }
    currentManifestSha = "";
    currentWorkflowSha = PINNED_WF_SHA;
    stage2Event = "workflow_run";

    // passed: false batch row must be disqualified and excluded from leaderboards
    const failRow = await db
      .prepare("SELECT status, passed FROM submissions WHERE pr_number = 712")
      .first<{ status: string; passed: number }>();
    expect(failRow).toEqual({ status: "disqualified", passed: 0 });
    const lbRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/leaderboards?board=swarm&swarm=swarmcns-arena/wave3-duel`);
    expect(lbRes.status).toBe(200);
    const lbText = await lbRes.text();
    expect(lbText).not.toContain("sub-w3-712");

    // 2. batch_pinned_workflow_sha + provisional_window_days > 0 + self-hosted downgrade
    const altBatchSha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
           mode, status, trust_tier, verification_oracle, evaluator_kind,
           pinned_workflow_sha, external_refs_json, provisional_window_days, created_at, updated_at
         ) VALUES (
           'sw-w3-prov', 'swarmcns-arena/wave3-prov', 'swarmcns-arena/wave3-prov', 777002, 'main',
           'Wave 3 Prov', 'Provisional batch swarm',
           'duel', 'active', 'official', 'deterministic_sandbox', 'github_action',
           ?, ?, 7, 1000, 1000
         )`,
      )
      .bind(PINNED_WF_SHA, JSON.stringify({ batch_pinned_workflow_sha: altBatchSha }))
      .run();
    const provEnv = await buildBatchHeatEnvelope({
      swarm_slug: "swarmcns-arena/wave3-prov",
      heat_id: "heat-prov-1",
      epoch_pack_id: "E01",
      entries: [makeBatchEntry(720)],
    });
    currentManifestSha = provEnv.manifest_sha256;
    currentWorkflowSha = altBatchSha;
    const provRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${signOidcJwt({
          repository: "swarmcns-arena/wave3-prov",
          repository_id: 777002,
          job_workflow_sha: altBatchSha,
        })}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(provEnv),
    });
    expect(provRes.status).toBe(201);
    expect(((await provRes.json()) as { status: string }).status).toBe("provisional");

    // Self-hosted batch runner downgrades to unranked_self_hosted
    stage2RunnerEnv = "self-hosted";
    const shEnv = await buildBatchHeatEnvelope({
      swarm_slug: "swarmcns-arena/wave3-prov",
      heat_id: "heat-sh-1",
      epoch_pack_id: "E01",
      entries: [makeBatchEntry(721)],
    });
    currentManifestSha = shEnv.manifest_sha256;
    const shRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${signOidcJwt({
          repository: "swarmcns-arena/wave3-prov",
          repository_id: 777002,
          job_workflow_sha: altBatchSha,
        })}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(shEnv),
    });
    expect(shRes.status).toBe(201);
    expect(((await shRes.json()) as { status: string; eval_trust: string }).status).toBe("unranked_self_hosted");
    stage2RunnerEnv = "github-hosted";
    currentWorkflowSha = PINNED_WF_SHA;

    // Verify 2 tied entries inside a single batch above pre-batch #1 still emit record_broken against pre-batch #1
    const tiedBatchEnv = await buildBatchHeatEnvelope({
      swarm_slug: "swarmcns-arena/wave3-duel",
      heat_id: "heat-tied-record-1",
      epoch_pack_id: "E01",
      entries: [
        makeBatchEntry(730, { metric_value: 999999, passed: true }),
        makeBatchEntry(731, { metric_value: 999999, passed: true }),
      ],
    });
    const preBestRow = await db
      .prepare(
        `SELECT MAX(primary_metric_value) AS best_val
         FROM submissions
         WHERE swarm_id = 'sw-wave3' AND weight_class = 'open' AND status = 'verified' AND passed = 1`,
      )
      .first<{ best_val: number }>();
    const preBestVal = preBestRow?.best_val ?? 0;
    expect(preBestVal).toBeLessThan(999999);
    currentManifestSha = tiedBatchEnv.manifest_sha256;
    currentWorkflowSha = PINNED_WF_SHA;
    const tiedRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
      body: JSON.stringify(tiedBatchEnv),
    });
    expect(tiedRes.status).toBe(201);
    const tiedNotable = await db
      .prepare(
        `SELECT submission_id, kind, hero_delta
         FROM notable_results
         WHERE swarm_id = 'sw-wave3' AND kind = 'record_broken'
           AND submission_id IN ('sub-w3-730', 'sub-w3-731')`,
      )
      .all<{ submission_id: string; kind: string; hero_delta: string }>();
    expect(tiedNotable.results).toHaveLength(1);
    expect(tiedNotable.results[0]!.hero_delta).toBe(`999999 vs ${preBestVal} prev #1`);

    // 3. lean4_kernel swarm rejected on /api/v1/attestations/batch (422 batch_oracle_unsupported)
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, github_repo_id, default_branch, title, summary,
           mode, status, trust_tier, verification_oracle, evaluator_kind,
           pinned_workflow_sha, provisional_window_days, created_at, updated_at
         ) VALUES (
           'sw-w3-lean', 'swarmcns-arena/wave3-lean', 'swarmcns-arena/wave3-lean', 777003, 'main',
           'Wave 3 Lean', 'Lean batch block test',
           'research', 'active', 'official', 'lean4_kernel', 'github_action',
           ?, 0, 1000, 1000
         )`,
      )
      .bind(PINNED_WF_SHA)
      .run();
    const leanEnv = await buildBatchHeatEnvelope({
      swarm_slug: "swarmcns-arena/wave3-lean",
      heat_id: "heat-lean-bad",
      epoch_pack_id: "E01",
      entries: [makeBatchEntry(722)],
    });
    const leanRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${signOidcJwt({
          repository: "swarmcns-arena/wave3-lean",
          repository_id: 777003,
        })}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(leanEnv),
    });
    expect(leanRes.status).toBe(422);
    expect(((await leanRes.json()) as { error: string }).error).toBe("batch_oracle_unsupported");

    // 4. R2 failure rollback on handlePostBatchAttestation restores D1 cleanly (503)
    const r2FailEnv = await buildBatchHeatEnvelope({
      swarm_slug: "swarmcns-arena/wave3-duel",
      heat_id: "heat-r2-fail",
      epoch_pack_id: "E01",
      entries: [makeBatchEntry(725)],
    });
    currentManifestSha = r2FailEnv.manifest_sha256;
    const preSubCnt = (await db.prepare("SELECT COUNT(*) AS cnt FROM submissions WHERE batch_heat_id = 'heat-r2-fail'").first<{ cnt: number }>())?.cnt ?? 0;
    expect(preSubCnt).toBe(0);
    setTestHubFetch(async (input) => {
      const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url);
      if (url.hostname === "token.actions.githubusercontent.com") {
        return new Response(JSON.stringify({ keys: [oidcPublicJwk] }), { status: 200 });
      }
      if (url.pathname.includes("/actions/runs/")) {
        return new Response(JSON.stringify({
          id: currentRunId, status: "in_progress", event: "workflow_run",
          head_branch: "main", head_sha: STAGE2_HEAD_SHA, runner_environment: "github-hosted",
        }), { status: 200 });
      }
      const stmt = {
        _type: "https://in-toto.io/Statement/v1",
        subject: [{ name: "m.json", digest: { sha256: r2FailEnv.manifest_sha256 } }],
        predicate: {
          buildDefinition: { internalParameters: { github: { run_id: String(currentRunId), sha: STAGE2_HEAD_SHA, job_workflow_sha: PINNED_WF_SHA } } },
          runDetails: { builder: { id: `x@${PINNED_WF_SHA}` }, metadata: { invocationId: `/actions/runs/${currentRunId}/attempts/1` } },
        },
      };
      return new Response(JSON.stringify({ attestations: [{ bundle: { dsseEnvelope: { payload: Buffer.from(JSON.stringify(stmt)).toString("base64") } } }] }), { status: 200 });
    });
    try {
      const throwingR2 = {
        put: async () => { throw new Error("simulated_r2_outage"); },
        delete: async () => {},
      } as unknown as R2Bucket;
      const fakeEnv = {
        DB: db,
        ARTIFACTS: throwingR2,
        HUB_ENV: "test",
        HUB_ORIGIN,
        HUB_ALLOW_PRIVATE_REPOS: "false",
        HUB_TURNSTILE_TEST_MODE: "true",
        HUB_STAGING_GATE_REQUIRED: "false",
      } as unknown as Env;
      const rbRes = await handlePostBatchAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
          method: "POST",
          headers: { Authorization: `Bearer ${signOidcJwt({})}`, "Content-Type": "application/json" },
          body: JSON.stringify(r2FailEnv),
        }),
        fakeEnv,
      );
      expect(rbRes.status).toBe(503);
      const afterHeat = await db.prepare("SELECT heat_id FROM batch_heats WHERE heat_id = 'heat-r2-fail'").first();
      const afterSub = await db.prepare("SELECT id FROM submissions WHERE batch_heat_id = 'heat-r2-fail'").first();
      expect(afterHeat).toBeNull();
      expect(afterSub).toBeNull();
    } finally {
      setTestHubFetch(null);
    }

    // 5. read_only_mode = true blocks ALL 3 attestation routes with 503
    const flagBody = JSON.stringify({ value: true, reason_code: "MAINT", reason: "Testing read-only mode" });
    const flagRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/flags/read_only_mode`, {
      method: "POST",
      headers: signAdminRequest("POST", "/api/v1/admin/flags/read_only_mode", flagBody, "admin:full", "nonce-ro-on"),
      body: flagBody,
    });
    expect(flagRes.status).toBe(200);
    for (const route of ["/api/v1/attestations", "/api/v1/attestations/batch", "/api/v1/attestations/federated"]) {
      const r = await mf.dispatchFetch(`${HUB_ORIGIN}${route}`, { method: "POST", body: "{}" });
      expect(r.status).toBe(503);
      expect(((await r.json()) as { error: string }).error).toBe("read_only_mode");
    }
    const flagOff = JSON.stringify({ value: false, reason_code: "MAINT_END", reason: "Done testing read-only mode" });
    expect((await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/flags/read_only_mode`, {
      method: "POST",
      headers: signAdminRequest("POST", "/api/v1/admin/flags/read_only_mode", flagOff, "admin:full", "nonce-ro-off"),
      body: flagOff,
    })).status).toBe(200);

    // 6. Federated operator duplicate key 409 + 1p+1f+1p + null/neg metric + ci_oidc 409 + slot cap 409 + concurrent race + R2 rollback
    const edOps: Array<{ id: string; pair: CryptoKeyPair }> = [];
    for (let i = 1; i <= 4; i += 1) {
      const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
      const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
      const regBody = JSON.stringify({
        operator_id: `adv-op-${i}`,
        display_name: `Adv Op ${i}`,
        key_alg: "Ed25519",
        runner_pool_kind: "cloud_sandbox",
        public_key_jwk: pubJwk,
        reason_code: "OP_REG",
        reason: "Adversarial regression op",
      });
      const r = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/federated-operators`, {
        method: "POST",
        headers: signAdminRequest("POST", "/api/v1/admin/federated-operators", regBody, "admin:full", `nonce-adv-op-${i}`),
        body: regBody,
      });
      expect(r.status).toBe(201);
      edOps.push({ id: `adv-op-${i}`, pair });
    }
    // Duplicate active key fingerprint rejected with 409
    const dupKeyBody = JSON.stringify({
      operator_id: "adv-op-dup-key",
      display_name: "Dup Key",
      key_alg: "Ed25519",
      runner_pool_kind: "cloud_sandbox",
      public_key_jwk: await crypto.subtle.exportKey("jwk", edOps[0]!.pair.publicKey),
      reason_code: "OP_REG",
      reason: "Test dup key rejection",
    });
    const dupKeyRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/federated-operators`, {
      method: "POST",
      headers: signAdminRequest("POST", "/api/v1/admin/federated-operators", dupKeyBody, "admin:full", "nonce-adv-dup-key"),
      body: dupKeyBody,
    });
    expect(dupKeyRes.status).toBe(409);
    expect(((await dupKeyRes.json()) as { error: string }).error).toBe("duplicate_operator_key");

    async function makeEdVote(op: { id: string; pair: CryptoKeyPair }, pr: number, verdict: "pass" | "fail", metric: number | null, wc = "open") {
      const commit = commitShaFor(pr);
      const evalSha = evalShaFor(pr);
      const digest = await computeSubmissionDigest({
        author_github_id: 95000 + pr,
        commit_sha: commit,
        eval_sha256: evalSha,
        pr_number: pr,
        swarm_slug: "swarmcns-arena/wave3-duel",
        weight_class: wc,
      });
      const vote: FederatedVotePayload = {
        attestation_sha256: sha256Hex(`${op.id}:${digest}:${verdict}:${metric}`),
        author_github_id: 95000 + pr,
        commit_sha: commit,
        eval_sha256: evalSha,
        eval_trust: "federated_attested",
        metric_value: metric,
        operator_id: op.id,
        pr_number: pr,
        schema_version: 1,
        submission_digest: digest,
        swarm_slug: "swarmcns-arena/wave3-duel",
        verdict,
        weight_class: wc,
      };
      const sig = await crypto.subtle.sign({ name: "Ed25519" }, op.pair.privateKey, buildFederatedSigningInput(vote));
      return { digest, body: { vote, signature_b64url: b64url(new Uint8Array(sig)) } };
    }

    // Unsupported weight_class 'efficiency' rejected with 422
    const effVote = await makeEdVote(edOps[0]!, 901, "pass", 10, "efficiency");
    expect((await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(effVote.body),
    })).status).toBe(422);

    // 1 pass + 1 fail -> pending -> 3rd pass (negative metric) -> quorum_promoted; 4th op -> 409 quorum_slots_full
    const pf1 = await makeEdVote(edOps[0]!, 902, "pass", -50.0);
    const pf2 = await makeEdVote(edOps[1]!, 902, "fail", -99.0);
    const pf3 = await makeEdVote(edOps[2]!, 902, "pass", -50.00001);
    const pf4 = await makeEdVote(edOps[3]!, 902, "pass", -50.0);
    expect((await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(pf1.body) })).status).toBe(202);
    expect((await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(pf2.body) })).status).toBe(202);
    const pf3Res = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(pf3.body) });
    expect(pf3Res.status).toBe(201);
    expect(((await pf3Res.json()) as { quorum_state: string }).quorum_state).toBe("quorum_promoted");
    const pf4Res = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(pf4.body) });
    expect(pf4Res.status).toBe(409);
    expect(((await pf4Res.json()) as { error: string }).error).toBe("quorum_slots_full");

    // null metric_value 2-of-3 promotion succeeds
    const nm1 = await makeEdVote(edOps[0]!, 903, "pass", null);
    const nm2 = await makeEdVote(edOps[1]!, 903, "pass", null);
    expect((await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(nm1.body) })).status).toBe(202);
    expect((await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(nm2.body) })).status).toBe(201);

    // Federated promotion blocked with 409 duplicate_pr_commit when ci_oidc_verified row exists (pr_number 100 from 64-PR heat)
    const clash1 = await makeEdVote(edOps[0]!, 100, "pass", 10);
    const clash2 = await makeEdVote(edOps[1]!, 100, "pass", 10);
    expect((await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(clash1.body) })).status).toBe(202);
    const clash2Res = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(clash2.body) });
    expect(clash2Res.status).toBe(409);
    expect(((await clash2Res.json()) as { error: string }).error).toBe("duplicate_pr_commit");

    // Concurrent 2nd + 3rd vote race both return 2xx cleanly
    const cr1 = await makeEdVote(edOps[0]!, 905, "pass", 77);
    const cr2 = await makeEdVote(edOps[1]!, 905, "pass", 77);
    const cr3 = await makeEdVote(edOps[2]!, 905, "pass", 77);
    await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(cr1.body) });
    const [raceA, raceB] = await Promise.all([
      mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(cr2.body) }),
      mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(cr3.body) }),
    ]);
    expect([200, 201, 202]).toContain(raceA.status);
    expect([200, 201, 202]).toContain(raceB.status);

    // Federated R2 rollback on handlePostFederatedAttestation restores pending state cleanly
    const frb1 = await makeEdVote(edOps[0]!, 906, "pass", 123);
    const frb2 = await makeEdVote(edOps[1]!, 906, "pass", 123);
    await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(frb1.body) });
    const fedFakeEnv = {
      DB: db,
      ARTIFACTS: { put: async () => { throw new Error("fed_r2_down"); }, delete: async () => {} } as unknown as R2Bucket,
      HUB_ENV: "test",
      HUB_ORIGIN,
    } as unknown as Env;
    const frbRes = await handlePostFederatedAttestation(
      new Request(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(frb2.body),
      }),
      fedFakeEnv,
    );
    expect(frbRes.status).toBe(503);
    const frbGet = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated/${frb1.digest}`);
    const frbJson = (await frbGet.json()) as { quorum_state: string; vote_count: number };
    expect(frbJson.quorum_state).toBe("pending");
    expect(frbJson.vote_count).toBe(1);

    // Revoking adv-op-4 removes it from GET active vote counts
    const rev4Body = JSON.stringify({ reason_code: "KEY_ROT", reason: "Testing GET active filter" });
    await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/federated-operators/adv-op-3/revoke`, {
      method: "POST",
      headers: signAdminRequest("POST", "/api/v1/admin/federated-operators/adv-op-3/revoke", rev4Body, "admin:full", "nonce-rev-adv-3"),
      body: rev4Body,
    });
    const getAfterRev = (await (await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated/${pf1.digest}`)).json()) as { vote_count: number };
    expect(getAfterRev.vote_count).toBe(2);
  });

  it.skipIf(!HAS_QUORUM_PY)("accepts a flat signed receipt produced directly by Python quorum.py", async () => {
    const pyScript = `
import importlib.util, json, sys
sys.path.insert(0, sys.argv[1])
from runners.federated_quorum.ed25519_stdlib import generate_keypair, public_key_to_jwk
from runners.federated_quorum.quorum import build_federated_vote_receipt
seed, pub = generate_keypair()
jwk = public_key_to_jwk(pub)
receipt = build_federated_vote_receipt(
    operator_id="py-e2e-op",
    private_seed=seed,
    swarm_slug="swarmcns-arena/wave3-duel",
    pr_number=950,
    commit_sha="${commitShaFor(950)}",
    author_github_id=95950,
    eval_sha256="${evalShaFor(950)}",
    weight_class="open",
    metric_value=0.00005,
    verdict="pass",
    attestation_sha256="${evalShaFor(951)}",
)
print(json.dumps({"jwk": jwk, "receipt": receipt}))
`;
    const out = execFileSync(PYTHON_BIN, ["-c", pyScript, HUB_EVALUATOR_DIR], { encoding: "utf8" });
    const { jwk, receipt } = JSON.parse(out) as { jwk: JsonWebKey; receipt: Record<string, unknown> };
    const regBody = JSON.stringify({
      operator_id: "py-e2e-op",
      display_name: "Python E2E Op",
      key_alg: "Ed25519",
      runner_pool_kind: "cloud_sandbox",
      public_key_jwk: jwk,
      reason_code: "PY_E2E",
      reason: "Register Python quorum.py operator",
    });
    expect((await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/admin/federated-operators`, {
      method: "POST",
      headers: signAdminRequest("POST", "/api/v1/admin/federated-operators", regBody, "admin:full", "nonce-py-e2e-reg"),
      body: regBody,
    })).status).toBe(201);

    const voteRes = await mf.dispatchFetch(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(receipt),
    });
    expect(voteRes.status).toBe(202);
    expect(((await voteRes.json()) as { quorum_state: string }).quorum_state).toBe("pending");
  });
});
