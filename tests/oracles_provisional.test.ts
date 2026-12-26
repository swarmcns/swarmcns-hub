// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { createSession } from "../src/lib/auth";
import { DAY_MS } from "../src/lib/cred";
import { setTestHubFetch } from "../src/lib/hubFetch";
import {
  buildFormalizationTemplateUrl,
  confirmExternalSolutionClaim,
  isEligibleBeforeExternalCutoff,
  runHorizonWatcherCron,
  submitExternalSolutionClaim,
  validateCitationUrl,
} from "../src/lib/horizon";
import {
  ALLOWED_LEAN_AXIOMS,
  checkEmpiricalRateCap,
  computeBlindSeedHex,
  evaluateEditorialProposal,
  validateEmpiricalReproAudit,
  validateLean4KernelAudit,
  validateSandboxOrCatalystAudit,
} from "../src/lib/oracles";
import {
  fileProvisionalChallenge,
  resolveProvisionalChallenge,
  runProvisionalGraduationCron,
} from "../src/lib/provisional";
import { handleChallengesRoute } from "../src/routes/challenges";
import type { Env, HubQueueMessage } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const MIGRATION_PATH = path.join(REPO_ROOT, "migrations", "0001_init.sql");
const HUB_ORIGIN = "http://127.0.0.1:8787";
const SIGNING_KEY = "test-oracle-signing-key-32-bytes-minimum!!";
const LOCKED_SHA = "a".repeat(64);
const ALT_SHA = "b".repeat(64);
const COMMIT_SHA = "c".repeat(40);
const BASE_NOW = 1_760_000_000_000;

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

async function resetDb(db: D1Database): Promise<void> {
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
    await db.exec(`DELETE FROM ${t};`);
  }
  await db
    .prepare(
      "CREATE TRIGGER IF NOT EXISTS trg_cred_ledger_no_delete BEFORE DELETE ON cred_ledger BEGIN SELECT RAISE(ABORT, 'cred_ledger is append-only; use a revokes_entry_id compensating entry'); END;",
    )
    .run();
  await db
    .prepare(
      "CREATE TRIGGER IF NOT EXISTS trg_admin_audit_log_no_delete BEFORE DELETE ON admin_audit_log BEGIN SELECT RAISE(ABORT, 'admin_audit_log is append-only'); END;",
    )
    .run();
  await db.exec("PRAGMA foreign_keys = ON;");
  await db
    .prepare("UPDATE system_flags SET value_json = 'false' WHERE key = 'read_only_mode'")
    .run();
}

async function seedUser(
  db: D1Database,
  params: {
    id: string;
    githubId: number;
    handle: string;
    tier?: "probationary" | "voter_eligible" | "ranked_eligible" | "suspended";
    totalCred?: number;
    cooldownUntil?: number | null;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO users (
         id, github_id, handle, account_state, eligibility_tier,
         total_cred, skeptic_cred, challenge_cooldown_until, created_at, updated_at
       ) VALUES (?, ?, ?, 'active', ?, ?, 0, ?, ?, ?)`,
    )
    .bind(
      params.id,
      params.githubId,
      params.handle,
      params.tier ?? "ranked_eligible",
      params.totalCred ?? 0,
      params.cooldownUntil ?? null,
      BASE_NOW,
      BASE_NOW,
    )
    .run();
}

async function seedSwarm(
  db: D1Database,
  params: {
    id: string;
    slug: string;
    title?: string;
    repo?: string;
    mode?: "duel" | "open_build" | "research" | "bug_hunt" | "game_jam" | "catalyst";
    oracle?: "lean4_kernel" | "deterministic_sandbox" | "empirical_repro" | "oss_catalyst";
    lane?: "frontier_curated" | "community";
    trustTier?: "official" | "verified_oss" | "community" | "unranked";
    lockedSha?: string | null;
    externalRefsJson?: string;
    creatorUserId?: string | null;
    status?: string;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO swarms (
         id, slug, repo_full_name, github_repo_id, title, summary,
         mode, status, editorial_lane, verification_oracle, evaluator_kind,
         metric_name, metric_direction, locked_statement_sha256,
         provisional_window_days, trust_tier, external_refs_json,
         creator_user_id, created_at, updated_at
       ) VALUES (?, ?, ?, 1001, ?, 'Summary text long enough for validation checks.',
                 ?, ?, ?, ?, 'github_action', 'score', 'maximize', ?, 7, ?, ?, ?, ?, ?)`,
    )
    .bind(
      params.id,
      params.slug,
      params.repo ?? "swarmcns/lean4-swarm-primitives",
      params.title ?? `Swarm ${params.slug}`,
      params.mode ?? "research",
      params.status ?? "active",
      params.lane ?? "frontier_curated",
      params.oracle ?? "lean4_kernel",
      params.lockedSha === undefined ? LOCKED_SHA : params.lockedSha,
      params.trustTier ?? "official",
      params.externalRefsJson ?? "{}",
      params.creatorUserId ?? null,
      BASE_NOW,
      BASE_NOW,
    )
    .run();
}

async function seedSubmission(
  db: D1Database,
  params: {
    id: string;
    swarmId: string;
    userId: string;
    runId?: number;
    status?: string;
    oracle?: "lean4_kernel" | "deterministic_sandbox" | "empirical_repro" | "oss_catalyst";
    attestedAt?: number;
    expiresAt?: number | null;
    extensionsCount?: number;
    repo?: string;
    metricValue?: number;
  },
): Promise<void> {
  const attested = params.attestedAt ?? BASE_NOW;
  const expires = params.expiresAt === undefined ? attested + 7 * DAY_MS : params.expiresAt;
  await db
    .prepare(
      `INSERT INTO submissions (
         id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
         commit_sha, runner_environment, run_id, run_attempt, eval_trust,
         telemetry_trust, verification_oracle, verdict, passed,
         primary_metric_value, substantive_diff_lines, cross_model_distinct,
         writer_model_family, auditor_model_family, weight_class, rig_json,
         status, provisional_expires_at, provisional_extensions_count, attested_at
       ) VALUES (?, ?, ?, ?, 1001, 42, ?, 'github-hosted', ?, 1, 'ci_oidc_verified',
                 'runner_metered', ?, 'pass_verified', 1, ?, 25, 1, 'openai', 'anthropic',
                 'open', '{"ide":"antigravity"}', ?, ?, ?, ?)`,
    )
    .bind(
      params.id,
      params.swarmId,
      params.userId,
      params.repo ?? "swarmcns/lean4-swarm-primitives",
      COMMIT_SHA,
      params.runId ?? Math.floor(Math.random() * 1_000_000) + 10,
      params.oracle ?? "lean4_kernel",
      params.metricValue ?? 100,
      params.status ?? "provisional",
      expires,
      params.extensionsCount ?? 0,
      attested,
    )
    .run();
}

describe("S2-05 4-Oracle, Provisional Window, Horizon Radar & Editorial Desk", () => {
  let mf: Miniflare;
  let db: D1Database;
  let env: Env;
  const queueMessages: HubQueueMessage[] = [];

  beforeAll(async () => {
    mf = new Miniflare({
      modules: true,
      script: "export default { async fetch() { return new Response('ok'); } }",
      d1Databases: { DB: "s205-test-db" },
    });
    db = await mf.getD1Database("DB");
    const sql = fs.readFileSync(MIGRATION_PATH, "utf8");
    for (const stmt of splitSqlStatements(sql)) {
      await db.prepare(stmt).run();
    }
    const fakeQueue = {
      async send(msg: HubQueueMessage) {
        queueMessages.push(msg);
      },
      async sendBatch(msgs: Array<{ body: HubQueueMessage }>) {
        for (const m of msgs) queueMessages.push(m.body);
      },
    } as unknown as Queue<HubQueueMessage>;

    env = {
      DB: db,
      HUB_SYNC_QUEUE: fakeQueue,
      HUB_ENV: "test",
      HUB_ORIGIN: HUB_ORIGIN,
      HUB_ALLOW_PRIVATE_REPOS: "false",
      HUB_TURNSTILE_TEST_MODE: "true",
      HUB_STAGING_GATE_REQUIRED: "false",
      SESSION_SIGNING_KEY: SIGNING_KEY,
    } as unknown as Env;
  });

  afterAll(async () => {
    setTestHubFetch(null);
    await mf.dispose();
  });

  beforeEach(async () => {
    queueMessages.length = 0;
    setTestHubFetch(null);
    await resetDb(db);
  });

  it("validates lean4_kernel strictly and rejects sorryAx, native_decide, custom axiom, SHA mismatch, and missing non-vacuity", () => {
    const valid = validateLean4KernelAudit(
      {
        verify_harness_defeq_ok: true,
        lean4checker_ok: true,
        metaprog_clean: true,
        non_vacuity_linked: true,
        locked_statement_sha256: LOCKED_SHA,
        axioms: [...ALLOWED_LEAN_AXIOMS],
      },
      LOCKED_SHA,
    );
    expect(valid.ok).toBe(true);
    expect(valid.errors).toHaveLength(0);

    const sorry = validateLean4KernelAudit(
      {
        verify_harness_defeq_ok: true,
        lean4checker_ok: true,
        metaprog_clean: true,
        non_vacuity_linked: true,
        locked_statement_sha256: LOCKED_SHA,
        axioms: ["propext", "sorryAx"],
      },
      LOCKED_SHA,
    );
    expect(sorry.ok).toBe(false);
    expect(sorry.errors.some((e) => e.code === "forbidden_axiom_sorry")).toBe(true);

    const nativeDecide = validateLean4KernelAudit(
      {
        verify_harness_defeq_ok: true,
        lean4checker_ok: true,
        metaprog_clean: true,
        non_vacuity_linked: true,
        locked_statement_sha256: LOCKED_SHA,
        axioms: ["Lean.ofReduceBool", "Lean.trustCompiler"],
      },
      LOCKED_SHA,
    );
    expect(nativeDecide.ok).toBe(false);
    expect(nativeDecide.errors.some((e) => e.code === "forbidden_axiom_native_decide")).toBe(true);

    const customAxiom = validateLean4KernelAudit(
      {
        verify_harness_defeq_ok: true,
        lean4checker_ok: true,
        metaprog_clean: true,
        non_vacuity_linked: true,
        locked_statement_sha256: LOCKED_SHA,
        axioms: ["propext", "MyCheatingAxiom"],
      },
      LOCKED_SHA,
    );
    expect(customAxiom.ok).toBe(false);
    expect(customAxiom.errors.some((e) => e.code === "custom_axiom_rejected")).toBe(true);

    const shaMismatch = validateLean4KernelAudit(
      {
        verify_harness_defeq_ok: true,
        lean4checker_ok: true,
        metaprog_clean: true,
        non_vacuity_linked: true,
        locked_statement_sha256: ALT_SHA,
        axioms: ["propext"],
      },
      LOCKED_SHA,
    );
    expect(shaMismatch.ok).toBe(false);
    expect(shaMismatch.errors.some((e) => e.code === "locked_statement_sha_mismatch")).toBe(true);

    const noNonVacuity = validateLean4KernelAudit(
      {
        verify_harness_defeq_ok: true,
        lean4checker_ok: true,
        metaprog_clean: true,
        non_vacuity_linked: false,
        locked_statement_sha256: LOCKED_SHA,
        axioms: ["Classical.choice"],
      },
      LOCKED_SHA,
    );
    expect(noNonVacuity.ok).toBe(false);
    expect(noNonVacuity.errors.some((e) => e.code === "non_vacuity_missing")).toBe(true);
  });

  it("validates empirical_repro blind HMAC re-seeding, 3/24h cap, canary, compute profile, and blinded 2-family Skeptic panel", async () => {
    const salt = "season-0-secret-salt";
    const seeds = await Promise.all(
      [0, 1, 2].map(async (idx) => ({
        idx,
        digest: await computeBlindSeedHex(salt, "swarm-emp", COMMIT_SHA, idx),
      })),
    );

    const passRes = await validateEmpiricalReproAudit(
      {
        reseed_digests: seeds,
        lcb_score: 0.84,
        lcb_floor: 0.75,
        compute_profile: "external_artifact_eval",
        artifact_size_mib: 256,
        label_shuffle_canary_passed: true,
        panel_blinded: true,
        writer_model_family: "openai",
        skeptic_families: ["anthropic", "google"],
      },
      { seasonSalt: salt, swarmId: "swarm-emp", commitSha: COMMIT_SHA, recentSubmissions24h: 2 },
    );
    expect(passRes.ok).toBe(true);

    const badRes = await validateEmpiricalReproAudit(
      {
        reseed_digests: seeds.slice(0, 2),
        lcb_score: 0.5,
        lcb_floor: 0.75,
        compute_profile: "external_artifact_eval",
        artifact_size_mib: 900,
        label_shuffle_canary_passed: false,
        panel_blinded: true,
        writer_model_family: "openai",
        skeptic_families: ["openai"],
      },
      { seasonSalt: salt, swarmId: "swarm-emp", commitSha: COMMIT_SHA, recentSubmissions24h: 3 },
    );
    expect(badRes.ok).toBe(false);
    const codes = new Set(badRes.errors.map((e) => e.code));
    expect(codes.has("empirical_rate_cap_exceeded")).toBe(true);
    expect(codes.has("insufficient_blind_reseeds")).toBe(true);
    expect(codes.has("lcb_below_floor")).toBe(true);
    expect(codes.has("artifact_size_out_of_bounds")).toBe(true);
    expect(codes.has("label_shuffle_canary_failed")).toBe(true);
    expect(codes.has("insufficient_skeptic_families")).toBe(true);

    await seedUser(db, { id: "u-emp", githubId: 11, handle: "empuser" });
    await seedSwarm(db, { id: "sw-emp", slug: "emp-swarm", oracle: "empirical_repro" });
    await seedSubmission(db, { id: "e1", swarmId: "sw-emp", userId: "u-emp", runId: 1, oracle: "empirical_repro", attestedAt: BASE_NOW });
    await seedSubmission(db, { id: "e2", swarmId: "sw-emp", userId: "u-emp", runId: 2, oracle: "empirical_repro", attestedAt: BASE_NOW + 1000 });
    await seedSubmission(db, { id: "e3", swarmId: "sw-emp", userId: "u-emp", runId: 3, oracle: "empirical_repro", attestedAt: BASE_NOW + 2000 });
    const cap = await checkEmpiricalRateCap(db, "sw-emp", "u-emp", BASE_NOW + 5000);
    expect(cap.ok).toBe(false);
    expect(cap.count).toBe(3);

    const catOk = validateSandboxOrCatalystAudit("oss_catalyst", {
      license: "Apache-2.0",
      conformance_suite_passed: true,
      network_disabled: true,
      verified_by_swarmcns: true,
      writer_model_family: "openai",
      auditor_model_family: "anthropic",
      skeptic_approved: true,
    });
    expect(catOk.ok).toBe(true);
  });

  it("enforces Class A instant 422 reject vs confirmed refutation (+75 Skeptic Cred) and Class B anti-griefing rules", async () => {
    await seedUser(db, { id: "u-author", githubId: 100, handle: "author", totalCred: 50 });
    await seedUser(db, { id: "u-skep", githubId: 101, handle: "skeptic", totalCred: 30 });
    await seedUser(db, { id: "u-low", githubId: 102, handle: "lowcred", totalCred: 10 });
    await seedUser(db, { id: "u-admin", githubId: 103, handle: "steward", totalCred: 100 });
    await seedSwarm(db, { id: "sw-l4", slug: "lean4-test" });
    await seedSubmission(db, { id: "sub-1", swarmId: "sw-l4", userId: "u-author", runId: 501 });
    await seedSubmission(db, { id: "sub-2", swarmId: "sw-l4", userId: "u-author", runId: 502 });
    await seedSubmission(db, { id: "sub-3", swarmId: "sw-l4", userId: "u-author", runId: 503 });

    setTestHubFetch(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.endsWith("/actions/runs/999")) {
        return new Response(
          JSON.stringify({
            id: 999,
            status: "completed",
            conclusion: "failure",
            head_sha: COMMIT_SHA,
            repository: { full_name: "swarmcns/lean4-swarm-primitives" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/actions/runs/777")) {
        return new Response(
          JSON.stringify({
            id: 777,
            status: "completed",
            conclusion: "success",
            head_sha: COMMIT_SHA,
            repository: { full_name: "swarmcns/lean4-swarm-primitives" },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("not found", { status: 404 });
    });

    // Class A non-repro -> instant 422 with zero window stall
    const reject422 = await fileProvisionalChallenge(env, {
      submissionId: "sub-1",
      challengerUserId: "u-skep",
      claimKind: "axiom_smuggle",
      ciVerificationRunId: 999,
      nowMs: BASE_NOW + 1000,
    });
    expect(reject422.ok).toBe(false);
    expect(reject422.status).toBe(422);

    const sub1AfterReject = await db
      .prepare("SELECT status, provisional_extensions_count FROM submissions WHERE id = 'sub-1'")
      .first<{ status: string; provisional_extensions_count: number }>();
    expect(sub1AfterReject?.status).toBe("provisional");
    expect(sub1AfterReject?.provisional_extensions_count).toBe(0);

    // Class A verified refutation -> flips refuted + awards +75 Skeptic Cred
    const upheld = await fileProvisionalChallenge(env, {
      submissionId: "sub-1",
      challengerUserId: "u-skep",
      claimKind: "axiom_smuggle",
      ciVerificationRunId: 777,
      nowMs: BASE_NOW + 2000,
    });
    expect(upheld.ok).toBe(true);
    expect(upheld.status).toBe(201);
    expect(upheld.submission_status).toBe("refuted");
    expect(upheld.skeptic_cred_awarded).toBe(75);

    const skepBal = await db
      .prepare("SELECT skeptic_cred, total_cred FROM users WHERE id = 'u-skep'")
      .first<{ skeptic_cred: number; total_cred: number }>();
    expect(skepBal?.skeptic_cred).toBe(75);
    expect(skepBal?.total_cred).toBe(75);

    // Class B <25 Cred blocked
    const lowCred = await fileProvisionalChallenge(env, {
      submissionId: "sub-2",
      challengerUserId: "u-low",
      claimKind: "data_leakage",
      nowMs: BASE_NOW + 3000,
    });
    expect(lowCred.ok).toBe(false);
    expect(lowCred.status).toBe(403);

    // Class B valid filing extends by +7d (14d total cap) and blocks new Class B during extension
    const b1 = await fileProvisionalChallenge(env, {
      submissionId: "sub-2",
      challengerUserId: "u-skep",
      claimKind: "data_leakage",
      nowMs: BASE_NOW + 3000,
    });
    expect(b1.ok).toBe(true);
    expect(b1.provisional_expires_at).toBe(BASE_NOW + 14 * DAY_MS);

    const blockedExt = await fileProvisionalChallenge(env, {
      submissionId: "sub-2",
      challengerUserId: "u-admin",
      claimKind: "data_leakage",
      nowMs: BASE_NOW + 4000,
    });
    expect(blockedExt.ok).toBe(false);
    expect(blockedExt.status).toBe(409);

    // Max 2 open Hub-wide per challenger
    const b2 = await fileProvisionalChallenge(env, {
      submissionId: "sub-3",
      challengerUserId: "u-skep",
      claimKind: "data_leakage",
      nowMs: BASE_NOW + 5000,
    });
    expect(b2.ok).toBe(true);

    await seedSubmission(db, { id: "sub-4", swarmId: "sw-l4", userId: "u-author", runId: 504 });
    const b3 = await fileProvisionalChallenge(env, {
      submissionId: "sub-4",
      challengerUserId: "u-skep",
      claimKind: "data_leakage",
      nowMs: BASE_NOW + 6000,
    });
    expect(b3.ok).toBe(false);
    expect(b3.status).toBe(429);

    // Frivolous dismissal deducts -15 Cred and sets 14d cooldown
    const dismissed = await resolveProvisionalChallenge(env, {
      challengeId: b1.challenge!.id,
      resolutionStatus: "dismissed_frivolous",
      resolverUserId: "u-admin",
      nowMs: BASE_NOW + 7000,
    });
    expect(dismissed.ok).toBe(true);
    expect(dismissed.skeptic_cred_delta).toBe(-15);
  });

  it("graduates clean expired provisional submissions atomically while blocking challenged ones", async () => {
    await seedUser(db, { id: "u-host", githubId: 200, handle: "hoster" });
    await seedUser(db, { id: "u-alice", githubId: 201, handle: "alice" });
    await seedUser(db, { id: "u-bob", githubId: 202, handle: "bob", totalCred: 50 });
    await seedSwarm(db, {
      id: "sw-grad",
      slug: "grad-swarm",
      creatorUserId: "u-host",
      oracle: "lean4_kernel",
    });
    await seedSubmission(db, {
      id: "sub-clean",
      swarmId: "sw-grad",
      userId: "u-alice",
      runId: 801,
      attestedAt: BASE_NOW,
      expiresAt: BASE_NOW + 7 * DAY_MS,
    });
    await seedSubmission(db, {
      id: "sub-blocked",
      swarmId: "sw-grad",
      userId: "u-alice",
      runId: 802,
      attestedAt: BASE_NOW,
      expiresAt: BASE_NOW + 7 * DAY_MS,
    });

    await db
      .prepare(
        `INSERT INTO provisional_challenges (
           id, submission_id, swarm_id, challenger_user_id, challenge_tier,
           claim_kind, status, window_expires_at, created_at
         ) VALUES ('ch-open', 'sub-blocked', 'sw-grad', 'u-bob', 'steward_triaged',
                   'data_leakage', 'open', ?, ?)`,
      )
      .bind(BASE_NOW + 14 * DAY_MS, BASE_NOW + 1000)
      .run();

    const grad = await runProvisionalGraduationCron(env, BASE_NOW + 8 * DAY_MS);
    expect(grad.graduated_ids).toEqual(["sub-clean"]);
    expect(grad.blocked_or_skipped_ids).toEqual(["sub-blocked"]);

    const cleanRow = await db
      .prepare("SELECT status, verified_at FROM submissions WHERE id = 'sub-clean'")
      .first<{ status: string; verified_at: number | null }>();
    expect(cleanRow?.status).toBe("verified");

    const blockedRow = await db
      .prepare("SELECT status FROM submissions WHERE id = 'sub-blocked'")
      .first<{ status: string }>();
    expect(blockedRow?.status).toBe("provisional");

    const marker = await db
      .prepare("SELECT delivery_key FROM webhook_deliveries WHERE delivery_key = 'grad:sub-clean'")
      .first<{ delivery_key: string }>();
    expect(marker?.delivery_key).toBe("grad:sub-clean");

    expect(queueMessages.some((m) => m.kind === "render_og_png" && m.submission_id === "sub-clean")).toBe(true);
  });

  it("blocks raw arXiv auto-close, resolves Tier-1 Crossref DOI / teorth/erdosproblems with +20 Scout Cred and safe template URL", async () => {
    await seedUser(db, { id: "u-scout", githubId: 300, handle: "scout" });
    await seedUser(db, { id: "u-prior", githubId: 301, handle: "priorworker" });
    await seedSwarm(db, {
      id: "sw-erdos",
      slug: "erdos-42",
      externalRefsJson: JSON.stringify({ erdos_number: 42 }),
    });

    // Seed prior partial-progress Cred that must be preserved.
    await db
      .prepare(
        `INSERT INTO cred_ledger (
           id, user_id, swarm_id, bucket, axis, settlement_state,
           event_type, delta, idempotency_key, entry_hash, created_at
         ) VALUES ('prior-1', 'u-prior', 'sw-erdos', 'ranked', 'builder', 'settled',
                   'builder_card_merged', 35, 'prior:1', 'hash-prior', ?)`,
      )
      .bind(BASE_NOW)
      .run();

    setTestHubFetch(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("export.arxiv.org")) {
        return new Response(
          `<feed><entry><title>Draft Preprint</title><published>2026-12-01T00:00:00Z</published></entry></feed>`,
          { status: 200, headers: { "Content-Type": "application/atom+xml" } },
        );
      }
      if (url.includes("api.crossref.org")) {
        return new Response(
          JSON.stringify({
            message: {
              type: "journal-article",
              title: ["Complete Proof of Conjecture"],
              "published-print": { "date-parts": [[2026, 12, 10]] },
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("teorth/erdosproblems")) {
        const yaml = "- number: 42\n  state: proved\n";
        return new Response(
          JSON.stringify({ encoding: "base64", content: btoa(yaml) }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("not found", { status: 404 });
    });

    // Raw arXiv -> stays under_review, swarm stays active
    const arxivRes = await submitExternalSolutionClaim(env, {
      swarmIdOrSlug: "erdos-42",
      reporterUserId: "u-scout",
      citationUrl: "https://arxiv.org/abs/2612.01234",
      summary: "Preprint claiming proof of Erdos 42 awaiting peer review.",
      nowMs: BASE_NOW + 1000,
    });
    expect(arxivRes.ok).toBe(true);
    expect(arxivRes.tier1_corroborated).toBe(false);
    expect(arxivRes.claim_status).toBe("under_review");
    expect(arxivRes.swarm_status).toBe("active");
    expect(arxivRes.scout_cred_awarded).toBe(0);
    expect(arxivRes.formalization_template_url?.startsWith("https://github.com/new?template_owner=swarmcns&template_name=lean4-formalization-template&")).toBe(true);

    // Tier-1 Crossref journal-article DOI -> resolved_externally + +20 Scout Cred
    const doiRes = await submitExternalSolutionClaim(env, {
      swarmIdOrSlug: "erdos-42",
      reporterUserId: "u-scout",
      citationUrl: "https://doi.org/10.1000/journal.2026.42",
      summary: "Peer-reviewed journal publication resolving Erdos 42.",
      nowMs: BASE_NOW + 2000,
    });
    expect(doiRes.ok).toBe(true);
    expect(doiRes.tier1_corroborated).toBe(true);
    expect(doiRes.swarm_status).toBe("resolved_externally");
    expect(doiRes.scout_cred_awarded).toBe(20);

    // Prior partial-progress Cred preserved
    const prior = await db
      .prepare("SELECT delta FROM cred_ledger WHERE id = 'prior-1'")
      .first<{ delta: number }>();
    expect(prior?.delta).toBe(35);

    expect(isEligibleBeforeExternalCutoff(BASE_NOW, BASE_NOW + 1000)).toBe(true);
    expect(isEligibleBeforeExternalCutoff(BASE_NOW + 2000, BASE_NOW + 1000)).toBe(false);
    expect(validateCitationUrl("https://evil.example/proof").ok).toBe(false);
    expect(
      buildFormalizationTemplateUrl({
        swarmSlug: "erdos-42",
        swarmTitle: "Erdos #42",
        citationUrl: "https://doi.org/10.1000/journal.2026.42",
      }).startsWith("https://github.com/new?template_owner=swarmcns&template_name=lean4-formalization-template&"),
    ).toBe(true);

    // Steward confirmation helper check on a second swarm
    await seedSwarm(db, { id: "sw-erdos-2", slug: "erdos-99", externalRefsJson: JSON.stringify({ erdos_number: 42 }) });
    const arxiv2 = await submitExternalSolutionClaim(env, {
      swarmIdOrSlug: "erdos-99",
      reporterUserId: "u-scout",
      citationUrl: "https://arxiv.org/abs/2612.09999",
      summary: "Second preprint pending steward confirmation.",
      nowMs: BASE_NOW + 3000,
    });
    const confirmed = await confirmExternalSolutionClaim(env, {
      claimId: arxiv2.claim_id!,
      verifierUserId: "u-prior",
      nowMs: BASE_NOW + 4000,
    });
    expect(confirmed.swarm_status).toBe("resolved_externally");
    expect(confirmed.scout_cred_awarded).toBe(20);

    // Horizon watcher cron check
    await seedSwarm(db, {
      id: "sw-cron",
      slug: "erdos-cron",
      externalRefsJson: JSON.stringify({ erdos_number: 42 }),
      creatorUserId: "u-prior",
    });
    const cronRes = await runHorizonWatcherCron(env, BASE_NOW + 5000);
    expect(cronRes.detected_erdos_solved).toBe(1);
  });

  it("enforces Two-Lane Editorial Desk duplicate/prior-art and completeness checks plus HTTP route guards", async () => {
    await seedSwarm(db, {
      id: "sw-existing",
      slug: "existing-theorem",
      title: "Lease Expiry Safety Theorem",
      lockedSha: LOCKED_SHA,
    });

    const dup = await evaluateEditorialProposal(db, {
      slug: "new-slug",
      title: "Completely Different Name",
      summary: "Duplicate theorem with same locked statement SHA.",
      mode: "research",
      editorial_lane: "community",
      verification_oracle: "lean4_kernel",
      locked_statement_sha256: LOCKED_SHA,
      non_vacuity_witness_present: true,
    });
    expect(dup.ok).toBe(false);
    expect(dup.duplicate_matches.some((d) => d.reason === "exact_locked_statement_sha256")).toBe(true);

    const incompleteCatalyst = await evaluateEditorialProposal(db, {
      slug: "my-catalyst",
      title: "Unique Catalyst Scanner Build",
      summary: "An open scanner missing license and conformance suite.",
      mode: "catalyst",
      editorial_lane: "community",
      verification_oracle: "oss_catalyst",
    });
    expect(incompleteCatalyst.ok).toBe(false);
    expect(incompleteCatalyst.missing_requirements).toContain("osi_or_fair_source_license");
    expect(incompleteCatalyst.missing_requirements).toContain("conformance_suite_ref");

    // HTTP routes: GET public, POST auth+CSRF+Turnstile
    await seedUser(db, { id: "u-http", githubId: 400, handle: "httpuser", totalCred: 40 });
    await seedSubmission(db, { id: "sub-http", swarmId: "sw-existing", userId: "u-http", runId: 901 });
    const session = await createSession(db, "u-http", SIGNING_KEY, Date.now());
    const cookieValue = session.cookieHeader.split(";")[0] ?? "";

    const missingOrigin = await handleChallengesRoute(
      new Request(`${HUB_ORIGIN}/api/v1/submissions/sub-http/challenges`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ claim_kind: "axiom_smuggle" }),
      }),
      env,
      "/api/v1/submissions/sub-http/challenges",
    );
    expect(missingOrigin?.status).toBe(403);

    const unauth = await handleChallengesRoute(
      new Request(`${HUB_ORIGIN}/api/v1/submissions/sub-http/challenges`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: HUB_ORIGIN,
          "Sec-Fetch-Site": "same-origin",
        },
        body: JSON.stringify({ claim_kind: "axiom_smuggle" }),
      }),
      env,
      "/api/v1/submissions/sub-http/challenges",
    );
    expect(unauth?.status).toBe(401);

    const getChal = await handleChallengesRoute(
      new Request(`${HUB_ORIGIN}/api/v1/submissions/sub-http/challenges`, { method: "GET" }),
      env,
      "/api/v1/submissions/sub-http/challenges",
    );
    expect(getChal?.status).toBe(200);

    const postExt = await handleChallengesRoute(
      new Request(`${HUB_ORIGIN}/api/v1/swarms/existing-theorem/external-claims`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: HUB_ORIGIN,
          "Sec-Fetch-Site": "same-origin",
          Cookie: cookieValue,
          "X-Hub-CSRF": session.csrfToken,
        },
        body: JSON.stringify({
          citation_url: "https://github.com/example/proof-repo",
          summary: "External Lean proof awaiting steward review.",
          turnstile_token: "1x00000000000000000000AA",
        }),
      }),
      env,
      "/api/v1/swarms/existing-theorem/external-claims",
    );
    expect(postExt?.status).toBe(201);
  });
});
