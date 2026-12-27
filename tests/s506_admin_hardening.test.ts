// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { loadAllMigrationSql, splitSqlStatements } from "./helpers/migrations";
import { bundleWorkerWithWasm } from "./helpers/bundleWorker";
import { clearRuntimeStatusCache } from "../src/db/client";
import {
  ADMIN_HEADER_NONCE,
  ADMIN_HEADER_SCOPE,
  ADMIN_HEADER_SIGNATURE,
  ADMIN_HEADER_TIMESTAMP,
  computeAdminHmacSignature,
} from "../src/lib/adminAuth";
import { BACKLOG_CIRCUIT_BREAKER_THRESHOLD } from "../src/lib/adminControl";
import {
  SESSION_COOKIE_NAME,
  createSession,
  getAuthenticatedSession,
  handleAuthMe,
  upsertOrClaimGitHubUser,
} from "../src/lib/auth";
import { buildBatchHeatEnvelope } from "../src/lib/batchHeat";
import {
  buildFederatedSigningInput,
  computeSubmissionDigest,
  handlePostFederatedAttestation,
  type FederatedVotePayload,
} from "../src/lib/federatedQuorum";
import { setTestHubFetch } from "../src/lib/hubFetch";
import { detectAndRecordNotableResults } from "../src/lib/notable";
import { clearJwksCache } from "../src/lib/oidc";
import { checkAttestationVolumeCap, checkOgRenderVolumeCap } from "../src/lib/spendGuard";
import { handleAdminRoute } from "../src/routes/admin";
import { handlePostBatchAttestation } from "../src/routes/attestations";
import type { Env, HubQueueMessage } from "../src/types";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const HUB_ORIGIN = "http://127.0.0.1:8787";
const SIGNING_KEY = "test-session-signing-key-32-bytes-minimum!!";
const HMAC_KEY = "test-hub-ops-admin-hmac-key-32-bytes!!";
const OWNER_GH_ID = 9001;
const STALE_ADMIN_GH_ID = 9002;
const MOD_STEWARD_GH_ID = 9003;
const LEAN_STEWARD_GH_ID = 9004;
const REGULAR_GH_ID = 9005;

function makeSessionReq(params: {
  method: "GET" | "POST" | "PUT";
  pathname: string;
  query?: string;
  sessionId: string;
  csrfToken: string;
  body?: unknown;
  extraHeaders?: Record<string, string>;
}): Request {
  const headers = new Headers({
    Cookie: `${SESSION_COOKIE_NAME}=${params.sessionId}`,
    ...(params.extraHeaders ?? {}),
  });
  if (params.method !== "GET") {
    headers.set("Content-Type", "application/json");
    headers.set("Origin", HUB_ORIGIN);
    headers.set("Sec-Fetch-Site", "same-origin");
    headers.set("X-Hub-CSRF", params.csrfToken);
  }
  const init: RequestInit = { method: params.method, headers };
  if (params.method !== "GET") {
    init.body = JSON.stringify(params.body ?? {});
  }
  return new Request(`${HUB_ORIGIN}${params.pathname}${params.query ?? ""}`, init);
}

async function makeHmacReq(params: {
  method: "GET" | "POST" | "PUT";
  pathname: string;
  query?: string;
  scope: "ops:read" | "steward:moderate" | "admin:full";
  body?: unknown;
  nowMs?: number;
}): Promise<Request> {
  const rawBody = params.body !== undefined ? JSON.stringify(params.body) : "";
  const ts = String(Math.floor((params.nowMs ?? Date.now()) / 1000));
  const nonce = `s506-${crypto.randomUUID()}`;
  const sig = await computeAdminHmacSignature({
    secret: HMAC_KEY,
    method: params.method,
    pathname: params.pathname,
    timestampSeconds: ts,
    nonce,
    rawBody,
  });
  const headers = new Headers({
    [ADMIN_HEADER_SCOPE]: params.scope,
    [ADMIN_HEADER_TIMESTAMP]: ts,
    [ADMIN_HEADER_NONCE]: nonce,
    [ADMIN_HEADER_SIGNATURE]: sig,
  });
  if (params.method !== "GET") headers.set("Content-Type", "application/json");
  return new Request(`${HUB_ORIGIN}${params.pathname}${params.query ?? ""}`, {
    method: params.method,
    headers,
    ...(params.method !== "GET" ? { body: rawBody } : {}),
  });
}

describe("S5-06 SwarmCNS Hub Admin UI & Control Plane Hardening", () => {
  let mf: Miniflare;
  let db: D1Database;
  let artifacts: R2Bucket;
  let env: Env;
  let sentBatches: Array<Array<{ body: HubQueueMessage }>>;
  const migrationStatements = splitSqlStatements(loadAllMigrationSql(REPO_ROOT));

  async function seedUser(id: string, githubId: number, handle: string, isAdmin = 0, accountState = "active", tier = "ranked_eligible") {
    const now = Date.now();
    await db
      .prepare(
        `INSERT INTO users (id, github_id, handle, account_state, eligibility_tier, is_admin, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(id, githubId, handle, accountState, tier, isAdmin, now, now)
      .run();
  }

  async function seedSwarm(id: string, slug: string, status = "active") {
    const now = Date.now();
    await db
      .prepare(
        `INSERT INTO swarms (
           id, slug, repo_full_name, title, summary, mode, status,
           editorial_lane, verification_oracle, trust_tier, created_at, updated_at
         ) VALUES (?, ?, ?, ?, 'S5-06 test swarm summary', 'duel', ?, 'community', 'lean4_kernel', 'community', ?, ?)`,
      )
      .bind(id, slug, `owner/${slug}`, `Swarm ${slug}`, status, now, now)
      .run();
  }

  beforeAll(async () => {
    mf = new Miniflare({
      modules: true,
      script: "export default { async fetch() { return new Response('ok'); } }",
      compatibilityDate: "2025-06-01",
      d1Databases: { DB: "s506-admin-hardening-db" },
      r2Buckets: { ARTIFACTS: "s506-admin-hardening-r2" },
    });
    db = await mf.getD1Database("DB");
    artifacts = (await mf.getR2Bucket("ARTIFACTS")) as unknown as R2Bucket;
    sentBatches = [];
    env = {
      ASSETS: {
        fetch: async () =>
          new Response("<!doctype html><html><body>admin</body></html>", {
            status: 200,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          }),
      } as unknown as Fetcher,
      DB: db,
      ARTIFACTS: artifacts,
      HUB_SYNC_QUEUE: {
        send: async (body: HubQueueMessage) => {
          sentBatches.push([{ body }]);
        },
        sendBatch: async (msgs: Array<{ body: HubQueueMessage }>) => {
          sentBatches.push(msgs);
        },
      } as unknown as Queue<HubQueueMessage>,
      AI: {} as Ai,
      RATE_LIMITER: { limit: async () => ({ success: true }) },
      HUB_ENV: "test",
      HUB_ORIGIN,
      HUB_ALLOW_PRIVATE_REPOS: "false",
      HUB_TURNSTILE_TEST_MODE: "true",
      HUB_STAGING_GATE_REQUIRED: "false",
      SESSION_SIGNING_KEY: SIGNING_KEY,
      OWNER_ADMIN_GITHUB_IDS: String(OWNER_GH_ID),
      HUB_OPS_ADMIN_HMAC_KEY: HMAC_KEY,
    };
  });

  beforeEach(async () => {
    sentBatches = [];
    clearRuntimeStatusCache();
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
      "federated_quorum_votes",
      "federated_operators",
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
      "batch_heats",
      "swarm_votes",
      "swarms",
      "sessions",
      "users",
    ];
    await db.prepare("PRAGMA foreign_keys = OFF").run();
    for (const trg of dropTriggers) {
      await db.prepare(`DROP TRIGGER IF EXISTS ${trg}`).run();
    }
    for (const tbl of dropTables) {
      await db.prepare(`DROP TABLE IF EXISTS ${tbl}`).run();
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();
    for (const stmt of migrationStatements) {
      await db.prepare(stmt).run();
    }
  });

  afterAll(async () => {
    await mf.dispose();
  });

  it("computes live authz in GET /auth/me from OWNER_ADMIN_GITHUB_IDS + steward_roles (ignoring stale is_admin)", async () => {
    const now = Date.now();
    await seedUser("u-owner", OWNER_GH_ID, "owner", 0);
    await seedUser("u-stale", STALE_ADMIN_GH_ID, "stale-admin", 1);
    await seedUser("u-mod", MOD_STEWARD_GH_ID, "mod-steward", 0);
    await seedUser("u-reg", REGULAR_GH_ID, "regular", 0);
    await db
      .prepare("INSERT INTO steward_roles (user_id, scope, granted_by, created_at) VALUES ('u-mod', 'moderation', 'u-owner', ?)")
      .bind(now)
      .run();

    const sOwner = await createSession(db, "u-owner", SIGNING_KEY, now);
    const sStale = await createSession(db, "u-stale", SIGNING_KEY, now);
    const sMod = await createSession(db, "u-mod", SIGNING_KEY, now);
    const sReg = await createSession(db, "u-reg", SIGNING_KEY, now);

    const ownerMe = (await (await handleAuthMe(makeSessionReq({ method: "GET", pathname: "/auth/me", sessionId: sOwner.sessionId, csrfToken: sOwner.csrfToken }), env)).json()) as {
      user: { is_admin: boolean };
      authz: { is_owner_admin: boolean; admin_scopes: string[]; steward_scopes: string[] };
    };
    expect(ownerMe.user.is_admin).toBe(true);
    expect(ownerMe.authz.is_owner_admin).toBe(true);
    expect(ownerMe.authz.admin_scopes).toEqual(["ops:read", "steward:moderate", "admin:full"]);

    const staleMe = (await (await handleAuthMe(makeSessionReq({ method: "GET", pathname: "/auth/me", sessionId: sStale.sessionId, csrfToken: sStale.csrfToken }), env)).json()) as {
      user: { is_admin: boolean };
      authz: { is_owner_admin: boolean; admin_scopes: string[]; steward_scopes: string[] };
    };
    expect(staleMe.user.is_admin).toBe(false);
    expect(staleMe.authz.is_owner_admin).toBe(false);
    expect(staleMe.authz.admin_scopes).toEqual([]);

    const modMe = (await (await handleAuthMe(makeSessionReq({ method: "GET", pathname: "/auth/me", sessionId: sMod.sessionId, csrfToken: sMod.csrfToken }), env)).json()) as {
      authz: { is_owner_admin: boolean; admin_scopes: string[]; steward_scopes: string[] };
    };
    expect(modMe.authz.is_owner_admin).toBe(false);
    expect(modMe.authz.admin_scopes).toEqual(["ops:read", "steward:moderate"]);
    expect(modMe.authz.steward_scopes).toEqual(["moderation"]);

    const regMe = (await (await handleAuthMe(makeSessionReq({ method: "GET", pathname: "/auth/me", sessionId: sReg.sessionId, csrfToken: sReg.csrfToken }), env)).json()) as {
      authz: { is_owner_admin: boolean; admin_scopes: string[]; steward_scopes: string[] };
    };
    expect(regMe.authz.is_owner_admin).toBe(false);
    expect(regMe.authz.admin_scopes).toEqual([]);
    expect(regMe.authz.steward_scopes).toEqual([]);
  });

  it("fails closed when Authorization: Bearer is supplied on non-broadcast admin routes even with valid cookie", async () => {
    const now = Date.now();
    await seedUser("u-owner", OWNER_GH_ID, "owner", 1);
    const sOwner = await createSession(db, "u-owner", SIGNING_KEY, now);

    const res = await handleAdminRoute(
      makeSessionReq({
        method: "GET",
        pathname: "/api/v1/admin/pulse",
        sessionId: sOwner.sessionId,
        csrfToken: sOwner.csrfToken,
        extraHeaders: { Authorization: "Bearer spoofed-or-wrong-token" },
      }),
      env,
      "/api/v1/admin/pulse",
      now,
    );
    expect(res.status).toBe(401);
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toBe("bearer_auth_not_allowed");
  });

  it("surfaces abuse_steward_holds with scope-based redaction and resolves them atomically", async () => {
    const now = Date.now();
    await seedUser("u-owner", OWNER_GH_ID, "owner", 1);
    await seedUser("u-mod", MOD_STEWARD_GH_ID, "mod-steward", 0);
    await seedUser("u-lean", LEAN_STEWARD_GH_ID, "lean-steward", 0);
    await db
      .prepare("INSERT INTO steward_roles (user_id, scope, granted_by, created_at) VALUES ('u-mod', 'moderation', 'u-owner', ?)")
      .bind(now)
      .run();
    await db
      .prepare("INSERT INTO steward_roles (user_id, scope, granted_by, created_at) VALUES ('u-lean', 'domain_lean4', 'u-owner', ?)")
      .bind(now)
      .run();
    await seedSwarm("sw-hold-1", "watched-one", "active");
    await seedSwarm("sw-hold-2", "watched-two", "active");
    await db
      .prepare(
        `INSERT INTO abuse_steward_holds (swarm_id, distinct_eligible_reports, threshold, hard_pause_threshold, active_watchers, held_at, updated_at)
         VALUES ('sw-hold-1', 4, 4, 8, 120, ?, ?), ('sw-hold-2', 5, 4, 8, 250, ?, ?)`,
      )
      .bind(now - 200, now - 200, now - 100, now - 100)
      .run();

    const sMod = await createSession(db, "u-mod", SIGNING_KEY, now);
    const sLean = await createSession(db, "u-lean", SIGNING_KEY, now);

    // domain_lean4 steward gets redacted count in escalations/pulse, zero hold details, and 403 on holds endpoint.
    const leanEsc = (await (await handleAdminRoute(makeSessionReq({ method: "GET", pathname: "/api/v1/admin/escalations", sessionId: sLean.sessionId, csrfToken: sLean.csrfToken }), env, "/api/v1/admin/escalations", now)).json()) as {
      counts_by_kind: { abuse_steward_hold: number };
      items: Array<{ kind: string }>;
    };
    expect(leanEsc.counts_by_kind.abuse_steward_hold).toBe(2);
    expect(leanEsc.items.some((i) => i.kind === "abuse_steward_hold")).toBe(false);

    const leanHoldsRes = await handleAdminRoute(makeSessionReq({ method: "GET", pathname: "/api/v1/admin/abuse-steward-holds", sessionId: sLean.sessionId, csrfToken: sLean.csrfToken }), env, "/api/v1/admin/abuse-steward-holds", now);
    expect(leanHoldsRes.status).toBe(403);

    // moderation steward sees full hold items and can dismiss/quarantine.
    const modEsc = (await (await handleAdminRoute(makeSessionReq({ method: "GET", pathname: "/api/v1/admin/escalations", sessionId: sMod.sessionId, csrfToken: sMod.csrfToken }), env, "/api/v1/admin/escalations", now)).json()) as {
      counts_by_kind: { abuse_steward_hold: number };
      items: Array<{ kind: string; target_id: string }>;
    };
    expect(modEsc.counts_by_kind.abuse_steward_hold).toBe(2);
    expect(modEsc.items.filter((i) => i.kind === "abuse_steward_hold").length).toBe(2);

    const modHoldsRes = await handleAdminRoute(makeSessionReq({ method: "GET", pathname: "/api/v1/admin/abuse-steward-holds", sessionId: sMod.sessionId, csrfToken: sMod.csrfToken }), env, "/api/v1/admin/abuse-steward-holds", now);
    expect(modHoldsRes.status).toBe(200);
    const modHolds = (await modHoldsRes.json()) as { holds: Array<{ swarm_id: string }> };
    expect(modHolds.holds.length).toBe(2);

    // Dismiss sw-hold-1
    const dismissRes = await handleAdminRoute(
      makeSessionReq({
        method: "POST",
        pathname: "/api/v1/admin/abuse-steward-holds/sw-hold-1/resolve",
        sessionId: sMod.sessionId,
        csrfToken: sMod.csrfToken,
        body: { action: "dismiss_hold", reason_code: "abuse_review", reason: "Verified benign spike." },
      }),
      env,
      "/api/v1/admin/abuse-steward-holds/sw-hold-1/resolve",
      now,
    );
    expect(dismissRes.status).toBe(200);
    expect((await db.prepare("SELECT status FROM swarms WHERE id = 'sw-hold-1'").first<{ status: string }>())?.status).toBe("active");

    // Quarantine sw-hold-2
    const quarRes = await handleAdminRoute(
      makeSessionReq({
        method: "POST",
        pathname: "/api/v1/admin/abuse-steward-holds/sw-hold-2/resolve",
        sessionId: sMod.sessionId,
        csrfToken: sMod.csrfToken,
        body: { action: "quarantine", reason_code: "abuse_review", reason: "Confirmed coordinated spam." },
      }),
      env,
      "/api/v1/admin/abuse-steward-holds/sw-hold-2/resolve",
      now,
    );
    expect(quarRes.status).toBe(200);
    expect((await db.prepare("SELECT status FROM swarms WHERE id = 'sw-hold-2'").first<{ status: string }>())?.status).toBe("quarantined");

    const auditCount = await db
      .prepare("SELECT COUNT(*) AS cnt FROM admin_audit_log WHERE action LIKE 'resolve_abuse_steward_hold:%'")
      .first<{ cnt: number }>();
    expect(auditCount?.cnt).toBe(2);
  });

  it("keeps GET /api/v1/admin/escalations read-only even past backlog threshold", async () => {
    const now = Date.now();
    await seedUser("u-owner", OWNER_GH_ID, "owner", 1);
    for (let i = 0; i < BACKLOG_CIRCUIT_BREAKER_THRESHOLD + 3; i += 1) {
      await db
        .prepare("INSERT INTO broadcast_queue (id, channel, status, rendered_text, dedupe_key, created_at) VALUES (?, 'x_grokbot', 'awaiting_approval', ?, ?, ?)")
        .bind(`bc-ro-${i}`, `Msg ${i}`, `ro-${i}`, now + i)
        .run();
    }
    const res = await handleAdminRoute(
      await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/escalations", scope: "ops:read", nowMs: now }),
      env,
      "/api/v1/admin/escalations",
      now,
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { backlog_warning: boolean; circuit_breaker: { tripped: boolean } };
    expect(body.backlog_warning).toBe(true);
    expect(body.circuit_breaker.tripped).toBe(false);

    const audits = await db.prepare("SELECT COUNT(*) AS cnt FROM admin_audit_log").first<{ cnt: number }>();
    expect(audits?.cnt).toBe(0);
  });

  it("writes clawbackCred audit atomically inside DB.batch, fixes set_eligibility_tier trap, validates forked_formalization_swarm_id, and audits OG rerender", async () => {
    const now = Date.now();
    await seedUser("u-owner", OWNER_GH_ID, "owner", 1);
    await seedUser("u-target", REGULAR_GH_ID, "target-user", 0, "suspended", "suspended");
    await seedSwarm("sw-main", "main-swarm");
    await seedSwarm("sw-fork", "fork-swarm");

    // 1. set_eligibility_tier moving off 'suspended' restores account_state='active'.
    const tierRes = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/users/u-target/moderate",
        scope: "admin:full",
        body: { action: "set_eligibility_tier", eligibility_tier: "ranked_eligible", reason_code: "appeal_ok", reason: "Appeal approved by owner." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/users/u-target/moderate",
      now,
    );
    expect(tierRes.status).toBe(200);
    const tierBody = (await tierRes.json()) as { account_state: string; eligibility_tier: string };
    expect(tierBody.account_state).toBe("active");
    expect(tierBody.eligibility_tier).toBe("ranked_eligible");

    // 2. Atomic clawbackCred + audit log (idempotent on retry).
    await db
      .prepare(
        `INSERT INTO cred_ledger (id, user_id, swarm_id, bucket, axis, settlement_state, event_type, delta, idempotency_key, entry_hash, created_at)
         VALUES ('cl-1', 'u-target', 'sw-main', 'ranked', 'duelist', 'settled', 'verified_pr', 50, 'idem-cl-1', 'hash-cl-1', ?)`,
      )
      .bind(now)
      .run();
    await db.prepare("UPDATE users SET duelist_cred = 50, total_cred = 50 WHERE id = 'u-target'").run();

    const cb1 = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/cred/clawback",
        scope: "admin:full",
        body: { entry_id: "cl-1", reason_code: "manual_clawback", reason: "Invalidated test run." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/cred/clawback",
      now,
    );
    expect(cb1.status).toBe(200);
    const cbAudits1 = await db.prepare("SELECT after_json FROM admin_audit_log WHERE action = 'cred_clawback'").all<{ after_json: string }>();
    expect(cbAudits1.results.length).toBe(1);
    expect(JSON.parse(cbAudits1.results[0]!.after_json).total_cred).toBe(0);

    // Retry clawback must not create a second audit row.
    const cb2 = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/cred/clawback",
        scope: "admin:full",
        body: { entry_id: "cl-1", reason_code: "manual_clawback", reason: "Duplicate retry." },
        nowMs: now + 5,
      }),
      env,
      "/api/v1/admin/cred/clawback",
      now + 5,
    );
    expect(cb2.status).toBe(200);
    const cbAudits2 = await db.prepare("SELECT COUNT(*) AS cnt FROM admin_audit_log WHERE action = 'cred_clawback'").first<{ cnt: number }>();
    expect(cbAudits2?.cnt).toBe(1);

    // 3. external_solution rejects nonexistent forked_formalization_swarm_id with 400.
    await db
      .prepare(
        `INSERT INTO external_solution_claims (id, swarm_id, reporter_user_id, citation_url, citation_source, summary, status, created_at)
         VALUES ('ext-1', 'sw-main', 'u-target', 'https://arxiv.org/abs/2501.00001', 'arxiv', 'External proof found', 'pending', ?)`,
      )
      .bind(now)
      .run();
    const badFork = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/external-solutions/ext-1/resolve",
        scope: "admin:full",
        body: { resolution: "verified", forked_formalization_swarm_id: "nonexistent-swarm", reason_code: "ext_check", reason: "Testing FK check." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/external-solutions/ext-1/resolve",
      now,
    );
    expect(badFork.status).toBe(400);
    const goodFork = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/external-solutions/ext-1/resolve",
        scope: "admin:full",
        body: { resolution: "verified", forked_formalization_swarm_id: "sw-fork", reason_code: "ext_check", reason: "Verified arXiv preprint." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/external-solutions/ext-1/resolve",
      now,
    );
    expect(goodFork.status).toBe(200);

    // 4. OG rerender requires audit reason, sends via sendBatch, writes admin_audit_log.
    await db
      .prepare(
        `INSERT INTO notable_results (id, swarm_id, kind, title, summary, created_at)
         VALUES ('nr-1', 'sw-main', 'record_broken', 'Record 1', 'Summary 1', ?),
                ('nr-2', 'sw-main', 'record_broken', 'Record 2', 'Summary 2', ?)`,
      )
      .bind(now, now + 1)
      .run();
    const ogNoReason = await handleAdminRoute(
      await makeHmacReq({ method: "POST", pathname: "/api/v1/admin/og/rerender", scope: "admin:full", body: {}, nowMs: now }),
      env,
      "/api/v1/admin/og/rerender",
      now,
    );
    expect(ogNoReason.status).toBe(400);

    const ogOk = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/og/rerender",
        scope: "admin:full",
        body: { reason_code: "maintenance_run", reason: "Rebuild cards after font update." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/og/rerender",
      now,
    );
    expect(ogOk.status).toBe(200);
    expect(sentBatches.length).toBe(1);
    expect(sentBatches[0]?.length).toBe(2);
    const ogAudit = await db.prepare("SELECT COUNT(*) AS cnt FROM admin_audit_log WHERE action = 'og_rerender'").first<{ cnt: number }>();
    expect(ogAudit?.cnt).toBe(1);
  });

  it("supports GET /flags + Wave 2 numeric tuning bounds, maintenance cooldown, batch heats, masked operators, quorum CAS, audit-log & stewards", async () => {
    const now = Date.now();
    await seedUser("u-owner", OWNER_GH_ID, "owner", 1);
    await seedUser("u-mod", MOD_STEWARD_GH_ID, "mod-steward", 0);
    await db
      .prepare("INSERT INTO steward_roles (user_id, scope, granted_by, created_at) VALUES ('u-mod', 'moderation', 'u-owner', ?)")
      .bind(now)
      .run();
    await seedSwarm("sw-q", "quorum-swarm");
    const sMod = await createSession(db, "u-mod", SIGNING_KEY, now);

    // 1. Flags GET + Wave 2 numeric validation
    const flagsGet = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/flags", scope: "ops:read", nowMs: now }), env, "/api/v1/admin/flags", now)).json()) as {
      flags: Record<string, unknown>;
    };
    expect(flagsGet.flags.abuse_quarantine_k).toBe(2);
    expect(flagsGet.flags.abuse_steward_hold_min_watchers).toBe(100);

    const badNum = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/flags/abuse_quarantine_k",
        scope: "admin:full",
        body: { value: -5, reason_code: "policy_update", reason: "Out of bounds test." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/flags/abuse_quarantine_k",
      now,
    );
    expect(badNum.status).toBe(400);

    const nonInt = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/flags/abuse_steward_hold_min_watchers",
        scope: "admin:full",
        body: { value: 42.5, reason_code: "policy_update", reason: "Must be integer." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/flags/abuse_steward_hold_min_watchers",
      now,
    );
    expect(nonInt.status).toBe(400);

    const okNum = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/flags/abuse_hard_pause_multiplier",
        scope: "admin:full",
        body: { value: 3, reason_code: "policy_update", reason: "Tune multiplier to 3x." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/flags/abuse_hard_pause_multiplier",
      now,
    );
    expect(okNum.status).toBe(200);

    // 2. Maintenance state + 30s D1 cooldown mutex
    await db
      .prepare("INSERT INTO counter_shards (entity_type, entity_id, metric, shard_id, delta, updated_at) VALUES ('swarm', 'sw-q', 'vote_count', 3, 5, ?)")
      .bind(now)
      .run();
    const mState = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/maintenance/state", scope: "ops:read", nowMs: now }), env, "/api/v1/admin/maintenance/state", now)).json()) as {
      counter_shards: { shard_count: number; net_delta: number };
    };
    expect(mState.counter_shards.shard_count).toBe(1);
    expect(mState.counter_shards.net_delta).toBe(5);

    const mRun1 = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/maintenance/coalesce-and-refresh",
        scope: "admin:full",
        body: { reason_code: "maintenance_run", reason: "Manual rollup rebuild." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/maintenance/coalesce-and-refresh",
      now,
    );
    expect(mRun1.status).toBe(200);

    const mRun2 = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/maintenance/coalesce-and-refresh",
        scope: "admin:full",
        body: { reason_code: "maintenance_run", reason: "Immediate double click." },
        nowMs: now + 5_000,
      }),
      env,
      "/api/v1/admin/maintenance/coalesce-and-refresh",
      now + 5_000,
    );
    expect(mRun2.status).toBe(429);

    // 3. Batch heats list + detail (with R2 manifest metadata)
    const r2Key = "batch-heats/heat-1.json";
    await artifacts.put(r2Key, JSON.stringify({ ok: true }), { httpMetadata: { contentType: "application/json" } });
    await db
      .prepare(
        `INSERT INTO batch_heats (heat_id, swarm_id, epoch_pack_id, merkle_root, manifest_sha256, entry_count, runner_environment, run_id, run_attempt, r2_manifest_key, attested_at)
         VALUES ('heat-1', 'sw-q', 'epoch-1', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 1, 'github-hosted', 77, 1, ?, ?)`,
      )
      .bind(r2Key, now)
      .run();
    const heatsList = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/batch-heats", scope: "ops:read", nowMs: now }), env, "/api/v1/admin/batch-heats", now)).json()) as {
      heats: Array<{ heat_id: string }>;
    };
    expect(heatsList.heats.length).toBe(1);

    const heatDetail = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/batch-heats/heat-1", scope: "ops:read", nowMs: now }), env, "/api/v1/admin/batch-heats/heat-1", now)).json()) as {
      r2_manifest: { exists: boolean; size: number };
    };
    expect(heatDetail.r2_manifest.exists).toBe(true);
    expect(heatDetail.r2_manifest.size).toBeGreaterThan(0);

    // 4. Federated operators masking below admin:full + quorum diagnostic includes revoked operators + CAS resolve
    await db
      .prepare(
        `INSERT INTO federated_operators (operator_id, display_name, public_key_jwk_json, key_alg, key_fingerprint_sha256, runner_pool_kind, status, created_by, created_at, updated_at)
         VALUES ('op-act', 'Active Op', '{"kty":"OKP","crv":"Ed25519","x":"abc"}', 'Ed25519', 'fp-1', 'cloud', 'active', 'u-owner', ?, ?),
                ('op-rev', 'Revoked Op', '{"kty":"OKP","crv":"Ed25519","x":"def"}', 'Ed25519', 'fp-2', 'cloud', 'revoked', 'u-owner', ?, ?)`,
      )
      .bind(now, now, now, now)
      .run();

    const opsMasked = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/federated-operators", scope: "ops:read", nowMs: now }), env, "/api/v1/admin/federated-operators", now)).json()) as {
      masked: boolean;
      operators: Array<{ created_by?: string; public_key_jwk_json?: string }>;
    };
    expect(opsMasked.masked).toBe(true);
    expect(opsMasked.operators[0]?.created_by).toBeUndefined();
    expect(opsMasked.operators[0]?.public_key_jwk_json).toBeUndefined();

    const opsFull = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/federated-operators", scope: "admin:full", nowMs: now }), env, "/api/v1/admin/federated-operators", now)).json()) as {
      masked: boolean;
      operators: Array<{ created_by?: string; public_key_jwk_json?: string }>;
    };
    expect(opsFull.masked).toBe(false);
    expect(opsFull.operators[0]?.created_by).toBe("u-owner");

    const digest = "c".repeat(64);
    await db
      .prepare(
        `INSERT INTO federated_quorum_votes (submission_digest, operator_id, swarm_id, pr_number, commit_sha, author_github_id, verdict, metric_value, attestation_sha256, signature_b64url, quorum_state, created_at, updated_at)
         VALUES (?, 'op-act', 'sw-q', 12, ?, 42, 'pass', 1.0, 'att-1', 'sig-1-padding-bytes', 'quorum_conflict', ?, ?),
                (?, 'op-rev', 'sw-q', 12, ?, 42, 'fail', 0.0, 'att-2', 'sig-2-padding-bytes', 'quorum_conflict', ?, ?)`,
      )
      .bind(digest, "d".repeat(40), now, now, digest, "d".repeat(40), now, now)
      .run();

    const qList = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/federated-quorum", query: "?state=quorum_conflict", scope: "ops:read", nowMs: now }), env, "/api/v1/admin/federated-quorum", now)).json()) as {
      quorums: Array<{ submission_digest: string; vote_count: number; inactive_operator_vote_count: number }>;
    };
    expect(qList.quorums.length).toBe(1);
    expect(qList.quorums[0]?.vote_count).toBe(2);
    expect(qList.quorums[0]?.inactive_operator_vote_count).toBe(1);

    // Must NEVER allow manual bypass to quorum_promoted.
    const noBypass = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: `/api/v1/admin/federated-quorum/${digest}/resolve`,
        scope: "admin:full",
        body: { action: "quorum_promoted", expected_state: "quorum_conflict", expected_vote_count: 2, reason_code: "quorum_triage", reason: "Try bypass." },
        nowMs: now,
      }),
      env,
      `/api/v1/admin/federated-quorum/${digest}/resolve`,
      now,
    );
    expect(noBypass.status).toBe(400);

    // CAS mismatch -> 409.
    const casMiss = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: `/api/v1/admin/federated-quorum/${digest}/resolve`,
        scope: "admin:full",
        body: { action: "reject", expected_state: "quorum_conflict", expected_vote_count: 99, reason_code: "quorum_triage", reason: "Stale count." },
        nowMs: now,
      }),
      env,
      `/api/v1/admin/federated-quorum/${digest}/resolve`,
      now,
    );
    expect(casMiss.status).toBe(409);

    const ackOk = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: `/api/v1/admin/federated-quorum/${digest}/resolve`,
        scope: "admin:full",
        body: { action: "ack_conflict", expected_state: "quorum_conflict", expected_vote_count: 2, reason_code: "quorum_triage", reason: "Reviewed conflict." },
        nowMs: now,
      }),
      env,
      `/api/v1/admin/federated-quorum/${digest}/resolve`,
      now,
    );
    expect(ackOk.status).toBe(200);

    const rejOk = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: `/api/v1/admin/federated-quorum/${digest}/resolve`,
        scope: "admin:full",
        body: { action: "reject", expected_state: "quorum_conflict", expected_vote_count: 2, reason_code: "quorum_triage", reason: "Reject disputed digest." },
        nowMs: now,
      }),
      env,
      `/api/v1/admin/federated-quorum/${digest}/resolve`,
      now,
    );
    expect(rejOk.status).toBe(200);

    // 5. Audit log & stewards strictly admin:full.
    expect((await handleAdminRoute(makeSessionReq({ method: "GET", pathname: "/api/v1/admin/audit-log", sessionId: sMod.sessionId, csrfToken: sMod.csrfToken }), env, "/api/v1/admin/audit-log", now)).status).toBe(403);
    expect((await handleAdminRoute(makeSessionReq({ method: "GET", pathname: "/api/v1/admin/stewards", sessionId: sMod.sessionId, csrfToken: sMod.csrfToken }), env, "/api/v1/admin/stewards", now)).status).toBe(403);

    const auRes = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/audit-log", query: "?action=federated_quorum_reject", scope: "admin:full", nowMs: now }), env, "/api/v1/admin/audit-log", now)).json()) as {
      entries: Array<{ target_id: string }>;
    };
    expect(auRes.entries.length).toBe(1);
    expect(auRes.entries[0]?.target_id).toBe(digest);

    const stRes = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/stewards", scope: "admin:full", nowMs: now }), env, "/api/v1/admin/stewards", now)).json()) as {
      stewards: Array<{ handle: string; scopes: string[] }>;
    };
    expect(stRes.stewards.length).toBe(1);
    expect(stRes.stewards[0]?.handle).toBe("mod-steward");
    expect(stRes.stewards[0]?.scopes).toEqual(["moderation"]);
  });

  it("enforces per-swarm cap isolation (429), global cap auto-trip read_only_mode + audit log, OG cap, and spend flag bounds", async () => {
    const now = Date.now();
    await seedUser("u-owner", OWNER_GH_ID, "owner", 1);
    await seedUser("u-sub", REGULAR_GH_ID, "submitter", 0);
    await seedSwarm("sw-noisy", "noisy-swarm");
    await seedSwarm("sw-quiet", "quiet-swarm");

    // 1. Validate spend guard flag bounds
    const badGlobal = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/flags/max_daily_attestations_global",
        scope: "admin:full",
        body: { value: 0, reason_code: "policy_update", reason: "Invalid zero cap." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/flags/max_daily_attestations_global",
      now,
    );
    expect(badGlobal.status).toBe(400);

    const setPerSwarm = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/flags/max_daily_attestations_per_swarm",
        scope: "admin:full",
        body: { value: 2, reason_code: "policy_update", reason: "Tight per-swarm test cap." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/flags/max_daily_attestations_per_swarm",
      now,
    );
    expect(setPerSwarm.status).toBe(200);

    const setGlobal = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/flags/max_daily_attestations_global",
        scope: "admin:full",
        body: { value: 3, reason_code: "policy_update", reason: "Tight global test cap." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/flags/max_daily_attestations_global",
      now,
    );
    expect(setGlobal.status).toBe(200);

    const setOgCap = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/flags/max_daily_og_renders_global",
        scope: "admin:full",
        body: { value: 1, reason_code: "policy_update", reason: "Tight OG test cap." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/flags/max_daily_og_renders_global",
      now,
    );
    expect(setOgCap.status).toBe(200);

    // Seed 2 recent submissions on sw-noisy (hits per-swarm cap of 2, below global cap of 3)
    for (let i = 0; i < 2; i += 1) {
      await db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
             commit_sha, runner_environment, run_id, run_attempt, eval_trust,
             verdict, passed, status, attested_at
           ) VALUES (?, 'sw-noisy', 'u-sub', 'owner/noisy-swarm', 1, ?, ?, 'github-hosted', ?, 1, 'ci_oidc_verified', 'pass', 1, 'verified', ?)`,
        )
        .bind(`sub-noisy-${i}`, i + 1, "a".repeat(40), 100 + i, now - 1000)
        .run();
    }

    // Per-swarm cap blocks sw-noisy WITHOUT tripping global read_only_mode!
    const noisyBlocked = await checkAttestationVolumeCap(env, "sw-noisy", { incrementCount: 1, nowMs: now });
    expect(noisyBlocked.ok).toBe(false);
    if (!noisyBlocked.ok) {
      expect(noisyBlocked.status).toBe(429);
      expect(noisyBlocked.error).toBe("swarm_daily_volume_cap_exceeded");
      expect(noisyBlocked.tripped_read_only).toBe(false);
    }

    // Quiet swarm is still allowed (2 global < 3 global cap, 0 swarm < 2 swarm cap).
    const quietOk = await checkAttestationVolumeCap(env, "sw-quiet", { incrementCount: 1, nowMs: now });
    expect(quietOk.ok).toBe(true);

    // Seed 1 more submission on sw-quiet -> global count hits 3 (at cap).
    await db
      .prepare(
        `INSERT INTO submissions (
           id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
           commit_sha, runner_environment, run_id, run_attempt, eval_trust,
           verdict, passed, status, attested_at
         ) VALUES ('sub-quiet-0', 'sw-quiet', 'u-sub', 'owner/quiet-swarm', 2, 1, ?, 'github-hosted', 200, 1, 'ci_oidc_verified', 'pass', 1, 'verified', ?)`,
      )
      .bind("b".repeat(40), now - 500)
      .run();

    // Global cap blocks AND automatically trips read_only_mode + writes audit log.
    const globalBlocked = await checkAttestationVolumeCap(env, "sw-quiet", { incrementCount: 1, nowMs: now });
    expect(globalBlocked.ok).toBe(false);
    if (!globalBlocked.ok) {
      expect(globalBlocked.status).toBe(429);
      expect(globalBlocked.error).toBe("global_daily_volume_cap_exceeded");
      expect(globalBlocked.tripped_read_only).toBe(true);
    }
    const roRow = await db.prepare("SELECT value_json FROM system_flags WHERE key = 'read_only_mode'").first<{ value_json: string }>();
    expect(roRow?.value_json).toBe("true");
    const breakerAudit = await db
      .prepare("SELECT actor_role, action FROM admin_audit_log WHERE action = 'spend_breaker_read_only_tripped'")
      .first<{ actor_role: string; action: string }>();
    expect(breakerAudit?.actor_role).toBe("system:spend-breaker");

    // OG render cap enforces limit cleanly.
    await db
      .prepare(
        `INSERT INTO notable_results (id, swarm_id, kind, title, summary, created_at)
         VALUES ('nr-cap-1', 'sw-noisy', 'record_broken', 'R1', 'S1', ?)`,
      )
      .bind(now)
      .run();
    const ogCap = await checkOgRenderVolumeCap(env, now);
    expect(ogCap.allowed).toBe(false);
    expect(ogCap.remaining).toBe(0);

    // Pulse exposes volume_guardrails meters.
    const pulse = (await (await handleAdminRoute(await makeHmacReq({ method: "GET", pathname: "/api/v1/admin/pulse", scope: "ops:read", nowMs: now }), env, "/api/v1/admin/pulse", now)).json()) as {
      volume_guardrails: {
        global_attestations_24h: number;
        read_only_breaker_tripped: boolean;
        top_swarms_24h: Array<{ slug: string; attestations_24h: number }>;
      };
    };
    expect(pulse.volume_guardrails.global_attestations_24h).toBe(3);
    expect(pulse.volume_guardrails.read_only_breaker_tripped).toBe(true);
    expect(pulse.volume_guardrails.top_swarms_24h[0]?.slug).toBe("noisy-swarm");
  });

  it("sets Cache-Control: no-store, Pragma: no-cache, and X-Robots-Tag: noindex, nofollow on /admin HTML responses and _headers", async () => {
    const bundled = await bundleWorkerWithWasm(REPO_ROOT);
    const workerMf = new Miniflare({
      modules: bundled.modules,
      modulesRoot: bundled.modulesRoot,
      compatibilityDate: "2025-06-01",
      d1Databases: { DB: "s506-headers-db" },
      r2Buckets: { ARTIFACTS: "s506-headers-r2" },
      assets: {
        directory: path.join(REPO_ROOT, "public"),
        binding: "ASSETS",
      },
      bindings: {
        HUB_ENV: "test",
        HUB_ORIGIN,
        HUB_ALLOW_PRIVATE_REPOS: "false",
        HUB_TURNSTILE_TEST_MODE: "true",
        HUB_STAGING_GATE_REQUIRED: "false",
      },
    });
    try {
      const res1 = await workerMf.dispatchFetch(`${HUB_ORIGIN}/admin`);
      expect(res1.headers.get("Cache-Control")).toBe("no-store");
      expect(res1.headers.get("Pragma")).toBe("no-cache");
      expect(res1.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");

      const res2 = await workerMf.dispatchFetch(`${HUB_ORIGIN}/admin/settings`);
      expect(res2.headers.get("Cache-Control")).toBe("no-store");
      expect(res2.headers.get("Pragma")).toBe("no-cache");
      expect(res2.headers.get("X-Robots-Tag")).toBe("noindex, nofollow");
    } finally {
      await workerMf.dispose();
    }

    const headersTxt = fs.readFileSync(path.join(REPO_ROOT, "public", "_headers"), "utf8");
    expect(headersTxt).toContain("/admin\n");
    expect(headersTxt).toContain("/admin/*\n");
    expect(headersTxt).toContain("Cache-Control: no-store");
    expect(headersTxt).toContain("Pragma: no-cache");
    expect(headersTxt).toContain("X-Robots-Tag: noindex, nofollow");
  });

  it("evaluates per-swarm cap before global cap so noisy swarm never trips global read_only_mode", async () => {
    const now = Date.now();
    await seedUser("u-owner", OWNER_GH_ID, "owner", 1);
    await seedUser("u-sub", REGULAR_GH_ID, "submitter", 0);
    await seedSwarm("sw-noisy", "noisy-swarm");
    await seedSwarm("sw-quiet", "quiet-swarm");

    await db
      .prepare(
        `INSERT INTO system_flags (key, value_json, reason, updated_by, updated_at)
         VALUES ('max_daily_attestations_per_swarm', '2', 'test', NULL, ?),
                ('max_daily_attestations_global', '3', 'test', NULL, ?)`,
      )
      .bind(now, now)
      .run();

    // Global is already at 3 (2 noisy + 1 quiet) and noisy is already at 2.
    await db
      .prepare(
        `INSERT INTO submissions (
           id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
           commit_sha, runner_environment, run_id, run_attempt, eval_trust,
           verdict, passed, status, attested_at
         ) VALUES
           ('ns-1', 'sw-noisy', 'u-sub', 'owner/noisy-swarm', 1, 1, ?, 'github-hosted', 1, 1, 'ci_oidc_verified', 'pass', 1, 'verified', ?),
           ('ns-2', 'sw-noisy', 'u-sub', 'owner/noisy-swarm', 1, 2, ?, 'github-hosted', 2, 1, 'ci_oidc_verified', 'pass', 1, 'verified', ?),
           ('qs-1', 'sw-quiet', 'u-sub', 'owner/quiet-swarm', 2, 1, ?, 'github-hosted', 3, 1, 'ci_oidc_verified', 'pass', 1, 'verified', ?)`,
      )
      .bind("a".repeat(40), now - 1000, "b".repeat(40), now - 900, "c".repeat(40), now - 800)
      .run();

    // Over-cap noisy swarm MUST be isolated with swarm_daily_volume_cap_exceeded, NOT trip read_only_mode.
    const noisyRes = await checkAttestationVolumeCap(env, "sw-noisy", { incrementCount: 1, nowMs: now });
    expect(noisyRes.ok).toBe(false);
    if (!noisyRes.ok) {
      expect(noisyRes.status).toBe(429);
      expect(noisyRes.error).toBe("swarm_daily_volume_cap_exceeded");
      expect(noisyRes.tripped_read_only).toBe(false);
    }
    const roAfterNoisy = await db
      .prepare("SELECT value_json FROM system_flags WHERE key = 'read_only_mode'")
      .first<{ value_json: string }>();
    expect(roAfterNoisy?.value_json).toBe("false");
  });

  it("does not trip read_only_mode on batch heat idempotent replays or federated replays/quarantined swarms", async () => {
    const now = Date.now();
    const b64u = (input: Buffer | Uint8Array | string) =>
      Buffer.from(input).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");

    // 1. Setup RSA key for OIDC batch heat JWT verification.
    const oidcKeyPair = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"],
    );
    const oidcPubJwk = (await crypto.subtle.exportKey("jwk", oidcKeyPair.publicKey)) as Record<string, unknown>;
    clearJwksCache();
    setTestHubFetch(async (url) => {
      if (url.includes(".well-known/jwks")) {
        return new Response(JSON.stringify({ keys: [{ ...oidcPubJwk, kid: "w4a-kid", use: "sig", alg: "RS256" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response("unexpected", { status: 500 });
    });

    try {
      await seedUser("u-sub", REGULAR_GH_ID, "submitter", 0);
      await seedSwarm("sw-batch", "batch-swarm", "active");
      await seedSwarm("sw-quar", "quar-swarm", "quarantined");
      const wfSha = "1".repeat(40);
      await db
        .prepare("UPDATE swarms SET github_repo_id = 777, pinned_workflow_sha = ?, repo_full_name = 'owner/batch-swarm', verification_oracle = 'deterministic_sandbox' WHERE id = 'sw-batch'")
        .bind(wfSha)
        .run();

      // Tight caps so any non-exempt check trips read_only_mode immediately.
      await db
        .prepare(
          `INSERT INTO system_flags (key, value_json, reason, updated_by, updated_at)
           VALUES ('max_daily_attestations_per_swarm', '100', 'test', NULL, ?),
                  ('max_daily_attestations_global', '1', 'test', NULL, ?)`,
        )
        .bind(now, now)
        .run();
      await db
        .prepare(
          `INSERT INTO submissions (
             id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
             commit_sha, runner_environment, run_id, run_attempt, eval_trust,
             verdict, passed, status, attested_at
           ) VALUES ('cap-fill-1', 'sw-batch', 'u-sub', 'owner/batch-swarm', 777, 1, ?, 'github-hosted', 10, 1, 'ci_oidc_verified', 'pass', 1, 'verified', ?)`,
        )
        .bind("a".repeat(40), now - 100)
        .run();

      const envelope = await buildBatchHeatEnvelope({
        heat_id: "heat-replay-w4a",
        swarm_slug: "batch-swarm",
        repo_full_name: "owner/batch-swarm",
        github_repo_id: 777,
        epoch_pack_id: "ep-1",
        workflow_run_id: 500,
        run_attempt: 1,
        runner_environment: "github-hosted",
        attested_at: now,
        entries: [
          {
            pr_number: 2,
            commit_sha: "b".repeat(40),
            author_github_id: REGULAR_GH_ID,
            submission_id: "sub-w4a-b1",
            eval_sha256: "c".repeat(64),
            metric_value: 10,
            passed: true,
            weight_class: "open",
            eval_mode: "full_bracket",
            replay_sha256: null,
          },
        ],
      });

      const signOidc = async (jti: string) => {
        const hdr = b64u(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "w4a-kid" }));
        const pld = b64u(
          JSON.stringify({
            iss: "https://token.actions.githubusercontent.com",
            aud: HUB_ORIGIN,
            jti,
            iat: Math.floor(now / 1000) - 5,
            nbf: Math.floor(now / 1000) - 5,
            exp: Math.floor(now / 1000) + 300,
            repository: "owner/batch-swarm",
            repository_owner: "owner",
            repository_id: "777",
            repository_visibility: "public",
            run_id: "500",
            run_attempt: "1",
            event_name: "workflow_run",
            ref: "refs/heads/main",
            sha: "9".repeat(40),
            job_workflow_sha: wfSha,
            runner_environment: "github-hosted",
            actor_id: "123",
          }),
        );
        const signingInput = new TextEncoder().encode(`${hdr}.${pld}`);
        const sig = new Uint8Array(await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, oidcKeyPair.privateKey, signingInput));
        return `${hdr}.${pld}.${b64u(sig)}`;
      };

      // 1a. Batch delivery replay returns 200 without tripping read_only_mode.
      await db
        .prepare(
          `INSERT INTO webhook_deliveries (delivery_key, source, repo_full_name, status, http_status, received_at, expires_at)
           VALUES ('oidc:jti-replay-1', 'oidc', 'owner/batch-swarm', 'processed', 200, ?, ?)`,
        )
        .bind(now, now + 60_000)
        .run();
      const resDelivReplay = await handlePostBatchAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
          method: "POST",
          headers: { Authorization: `Bearer ${await signOidc("jti-replay-1")}`, "Content-Type": "application/json" },
          body: JSON.stringify(envelope),
        }),
        env,
        now,
      );
      expect(resDelivReplay.status).toBe(200);
      expect(((await resDelivReplay.json()) as { status: string }).status).toBe("idempotent_replay");

      // 1b. Batch heat replay returns 200 without tripping read_only_mode.
      await db
        .prepare(
          `INSERT INTO batch_heats (heat_id, swarm_id, epoch_pack_id, merkle_root, manifest_sha256, entry_count, runner_environment, run_id, run_attempt, r2_manifest_key, attested_at)
           VALUES (?, 'sw-batch', 'ep-1', ?, ?, 1, 'github-hosted', 500, 1, 'batch/r2.json', ?)`,
        )
        .bind(envelope.heat_id, envelope.merkle_root, envelope.manifest_sha256, now)
        .run();
      const resHeatReplay = await handlePostBatchAttestation(
        new Request(`${HUB_ORIGIN}/api/v1/attestations/batch`, {
          method: "POST",
          headers: { Authorization: `Bearer ${await signOidc("jti-new-for-heat")}`, "Content-Type": "application/json" },
          body: JSON.stringify(envelope),
        }),
        env,
        now,
      );
      expect(resHeatReplay.status).toBe(200);
      expect(((await resHeatReplay.json()) as { status: string }).status).toBe("idempotent_replay");

      // 2. Federated operator Ed25519 key for quarantined swarm & idempotent vote replay.
      const opKey = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
      const opPubJwk = await crypto.subtle.exportKey("jwk", opKey.publicKey);
      await db
        .prepare(
          `INSERT INTO federated_operators (operator_id, display_name, public_key_jwk_json, key_alg, key_fingerprint_sha256, runner_pool_kind, status, created_at, updated_at)
           VALUES ('op-w4a', 'Op W4a', ?, 'Ed25519', 'fp-w4a', 'cloud', 'active', ?, ?)`,
        )
        .bind(JSON.stringify(opPubJwk), now, now)
        .run();

      const makeFedReq = async (swarmSlug: string, prNumber: number, commitSha: string) => {
        const digest = await computeSubmissionDigest({
          author_github_id: REGULAR_GH_ID,
          commit_sha: commitSha,
          eval_sha256: "d".repeat(64),
          pr_number: prNumber,
          swarm_slug: swarmSlug,
          weight_class: "open",
        });
        const payload: FederatedVotePayload = {
          schema_version: 1,
          operator_id: "op-w4a",
          swarm_slug: swarmSlug,
          pr_number: prNumber,
          commit_sha: commitSha,
          author_github_id: REGULAR_GH_ID,
          eval_sha256: "d".repeat(64),
          eval_trust: "federated_attested",
          weight_class: "open",
          verdict: "pass",
          metric_value: 1.5,
          attestation_sha256: "e".repeat(64),
          submission_digest: digest,
        };
        const sig = new Uint8Array(
          await crypto.subtle.sign({ name: "Ed25519" }, opKey.privateKey, buildFederatedSigningInput(payload)),
        );
        return {
          digest,
          req: new Request(`${HUB_ORIGIN}/api/v1/attestations/federated`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ ...payload, signature_b64url: b64u(sig) }),
          }),
        };
      };

      // 2a. Quarantined swarm returns 403 without tripping read_only_mode.
      const quarVote = await makeFedReq("quar-swarm", 9, "f".repeat(40));
      const resQuar = await handlePostFederatedAttestation(quarVote.req, env, now);
      expect(resQuar.status).toBe(403);
      expect(((await resQuar.json()) as { error: string }).error).toBe("swarm_unavailable");

      // 2b. Prior same-op vote replay returns 200 without tripping read_only_mode.
      const replayVote = await makeFedReq("batch-swarm", 12, "2".repeat(40));
      await db
        .prepare(
          `INSERT INTO federated_quorum_votes (submission_digest, operator_id, swarm_id, pr_number, commit_sha, author_github_id, verdict, metric_value, attestation_sha256, signature_b64url, quorum_state, created_at, updated_at)
           VALUES (?, 'op-w4a', 'sw-batch', 12, ?, ?, 'pass', 1.5, ?, 'existing-sig-bytes', 'pending', ?, ?)`,
        )
        .bind(replayVote.digest, "2".repeat(40), REGULAR_GH_ID, "e".repeat(64), now, now)
        .run();
      const resFedReplay = await handlePostFederatedAttestation(replayVote.req, env, now);
      expect(resFedReplay.status).toBe(200);
      expect(((await resFedReplay.json()) as { status: string }).status).toBe("idempotent_replay");

      const roFlag = await db
        .prepare("SELECT value_json FROM system_flags WHERE key = 'read_only_mode'")
        .first<{ value_json: string }>();
      expect(roFlag?.value_json).toBe("false");
    } finally {
      setTestHubFetch(null);
      clearJwksCache();
    }
  });

  it("uses covering indexes for spendGuard time-window queries (EXPLAIN QUERY PLAN)", async () => {
    const now = Date.now();
    const plans = await Promise.all([
      db.prepare("EXPLAIN QUERY PLAN SELECT COUNT(*) FROM submissions WHERE attested_at >= ?").bind(now).all<{ detail: string }>(),
      db.prepare("EXPLAIN QUERY PLAN SELECT COUNT(*) FROM submissions WHERE swarm_id = ? AND attested_at >= ?").bind("s1", now).all<{ detail: string }>(),
      db.prepare("EXPLAIN QUERY PLAN SELECT COUNT(*) FROM federated_quorum_votes WHERE created_at >= ?").bind(now).all<{ detail: string }>(),
      db.prepare("EXPLAIN QUERY PLAN SELECT COUNT(*) FROM notable_results WHERE created_at >= ?").bind(now).all<{ detail: string }>(),
      db.prepare("EXPLAIN QUERY PLAN SELECT COALESCE(SUM(1), 0) FROM admin_audit_log WHERE action = 'og_rerender' AND created_at >= ?").bind(now).all<{ detail: string }>(),
    ]);

    expect(plans[0]!.results.map((r) => r.detail).join(" ")).toContain("idx_sub_attested_at");
    expect(plans[1]!.results.map((r) => r.detail).join(" ")).toContain("idx_sub_swarm_attested_at");
    expect(plans[2]!.results.map((r) => r.detail).join(" ")).toContain("idx_fed_quorum_created_at");
    expect(plans[3]!.results.map((r) => r.detail).join(" ")).toContain("idx_notable_created_at");
    expect(plans[4]!.results.map((r) => r.detail).join(" ")).toContain("idx_admin_audit_og_rerender");
  });

  it("allows exactly 1 OG render when cap=1 and meters /api/v1/admin/og/rerender against the same 24h budget", async () => {
    const now = Date.now();
    await seedUser("u-owner", OWNER_GH_ID, "owner", 1);
    await seedUser("u-sub", REGULAR_GH_ID, "submitter", 0);
    await seedSwarm("sw-og-1", "og-swarm-1", "active");
    await seedSwarm("sw-og-2", "og-swarm-2", "active");
    await db
      .prepare("INSERT INTO system_flags (key, value_json, reason, updated_by, updated_at) VALUES ('max_daily_og_renders_global', '1', 'test', NULL, ?)")
      .bind(now)
      .run();

    // Seed two verified Lean 4 submissions -> 1st notable gets enqueued, 2nd is capped.
    await db
      .prepare(
        `INSERT INTO submissions (
           id, swarm_id, user_id, repo_full_name, github_repo_id, pr_number,
           commit_sha, runner_environment, run_id, run_attempt, eval_trust,
           verification_oracle, verdict, passed, status, attested_at
         ) VALUES
           ('sub-og-1', 'sw-og-1', 'u-sub', 'owner/og-swarm-1', 10, 1, ?, 'github-hosted', 1, 1, 'ci_oidc_verified', 'lean4_kernel', 'pass', 1, 'verified', ?),
           ('sub-og-2', 'sw-og-2', 'u-sub', 'owner/og-swarm-2', 11, 1, ?, 'github-hosted', 2, 1, 'ci_oidc_verified', 'lean4_kernel', 'pass', 1, 'verified', ?)`,
      )
      .bind("a".repeat(40), now, "b".repeat(40), now)
      .run();

    const n1 = await detectAndRecordNotableResults(env, "sub-og-1", { nowMs: now });
    expect(n1.recorded.length).toBe(1);
    expect(n1.recorded[0]!.enqueued_og).toBe(true);

    const n2 = await detectAndRecordNotableResults(env, "sub-og-2", { nowMs: now });
    expect(n2.recorded.length).toBe(1);
    expect(n2.recorded[0]!.enqueued_og).toBe(false);

    // Rerender metering test: move notable rows >48h old, raise cap to 2, ensure 2 rerenders succeed and 3rd is capped.
    const oldTs = now - 48 * 60 * 60 * 1000;
    await db.prepare("UPDATE notable_results SET created_at = ?").bind(oldTs).run();
    await db
      .prepare("UPDATE system_flags SET value_json = '2' WHERE key = 'max_daily_og_renders_global'")
      .run();

    const rr1 = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/og/rerender",
        scope: "admin:full",
        body: { reason_code: "maintenance_run", reason: "First rerender batch." },
        nowMs: now,
      }),
      env,
      "/api/v1/admin/og/rerender",
      now,
    );
    expect(rr1.status).toBe(200);
    const rr1Body = (await rr1.json()) as { enqueued: number; capped: boolean };
    expect(rr1Body.enqueued).toBe(2);
    expect(rr1Body.capped).toBe(false);

    const rr2 = await handleAdminRoute(
      await makeHmacReq({
        method: "POST",
        pathname: "/api/v1/admin/og/rerender",
        scope: "admin:full",
        body: { reason_code: "maintenance_run", reason: "Second rerender must be capped." },
        nowMs: now + 1000,
      }),
      env,
      "/api/v1/admin/og/rerender",
      now + 1000,
    );
    expect(rr2.status).toBe(200);
    const rr2Body = (await rr2.json()) as { enqueued: number; capped: boolean; skipped_for_cap: number; og_used_24h: number };
    expect(rr2Body.enqueued).toBe(0);
    expect(rr2Body.capped).toBe(true);
    expect(rr2Body.skipped_for_cap).toBe(2);
    expect(rr2Body.og_used_24h).toBe(2);
  });

  it("resets stale users.is_admin when removed from OWNER_ADMIN_GITHUB_IDS and enforces it in getAuthenticatedSession", async () => {
    const now = Date.now();
    await seedUser("u-former-owner", STALE_ADMIN_GH_ID, "former-owner", 1);
    const sess = await createSession(db, "u-former-owner", SIGNING_KEY, now);

    // Before re-login, getAuthenticatedSession MUST ignore stale D1 is_admin=1.
    const resolved = await getAuthenticatedSession(
      makeSessionReq({ method: "GET", pathname: "/auth/me", sessionId: sess.sessionId, csrfToken: sess.csrfToken }),
      env,
      now,
    );
    expect(resolved).not.toBeNull();
    expect(resolved!.session.user.is_admin).toBe(false);

    // On OAuth re-claim without being in OWNER_ADMIN_GITHUB_IDS, D1 is_admin resets to 0.
    const claimed = await upsertOrClaimGitHubUser(db, {
      githubId: STALE_ADMIN_GH_ID,
      handle: "former-owner",
      mode: "oauth_claim",
      ownerAdminGithubIds: String(OWNER_GH_ID),
      nowMs: now,
    });
    expect(claimed.user.is_admin).toBe(false);
    const row = await db.prepare("SELECT is_admin FROM users WHERE id = 'u-former-owner'").first<{ is_admin: number }>();
    expect(row?.is_admin).toBe(0);

    // Re-adding to OWNER_ADMIN_GITHUB_IDS restores is_admin=true in both session and D1.
    const restoredSession = await getAuthenticatedSession(
      makeSessionReq({ method: "GET", pathname: "/auth/me", sessionId: sess.sessionId, csrfToken: sess.csrfToken }),
      { ...env, OWNER_ADMIN_GITHUB_IDS: `${OWNER_GH_ID},${STALE_ADMIN_GH_ID}` },
      now,
    );
    expect(restoredSession!.session.user.is_admin).toBe(true);
  });

  it("hardens Hub Admin UI confirmTarget gate, modal cleanup on 401/403, and /admin re-route on auth failure", () => {
    const appJs = fs.readFileSync(path.join(REPO_ROOT, "public", "app.js"), "utf8");
    // auto_merge_paused and read_only_mode require typed confirmTarget when enabling OR disabling.
    expect(appJs).toContain(
      'confirmTarget: ((!isOn && (flagKey === "read_only_mode" || flagKey === "auto_merge_paused")) || isOn) ? flagKey : ""',
    );
    // clearAdminState closes adminConfirmDialog and clears adminConfirmBody.
    expect(appJs).toMatch(/function clearAdminState\(\)[\s\S]*?adminConfirmDialog\.close\(\)[\s\S]*?clearNode\(adminConfirmBody\)/);
    // loadAuthState().catch() re-routes when on /admin.
    expect(appJs).toMatch(/\.catch\(function \(\) \{[\s\S]*?clearAdminState\(\);[\s\S]*?window\.location\.pathname === "\/admin"[\s\S]*?routeCurrentUrl\(\);/);
    // openAdminConfirmDialog, abuse holds, register operator, and audit-log load-more route 401/403 to handleAdminApiFailure.
    expect(appJs).toContain('handleAdminApiFailure(holdsRes, host, "Loading abuse steward holds", version)');
    expect(appJs).toContain('handleAdminApiFailure(rr, feedbackHost, "Register operator", version)');
    expect(appJs).toContain('handleAdminApiFailure(mr, feedbackHost, "Loading more audit entries", version)');
    expect(appJs).toContain('handleAdminApiFailure(\n              { status: result.status, data: { error: result.message || "" } },');
  });

  it("purges Hub edge cache after runManualMaintenance completes", async () => {
    const now = Date.now();
    const deletedKeys: string[] = [];
    const origCaches = (globalThis as { caches?: unknown }).caches;
    Object.defineProperty(globalThis, "caches", {
      configurable: true,
      writable: true,
      value: {
        default: {
          delete: async (key: string) => {
            deletedKeys.push(key);
            return true;
          },
        },
      },
    });
    try {
      const res = await handleAdminRoute(
        await makeHmacReq({
          method: "POST",
          pathname: "/api/v1/admin/maintenance/coalesce-and-refresh",
          scope: "admin:full",
          body: { reason_code: "maintenance_run", reason: "Verify edge cache purge after maintenance." },
          nowMs: now,
        }),
        env,
        "/api/v1/admin/maintenance/coalesce-and-refresh",
        now,
      );
      expect(res.status).toBe(200);
      expect(deletedKeys).toContain(`${HUB_ORIGIN}/api/v1/swarms`);
      expect(deletedKeys).toContain(`${HUB_ORIGIN}/api/v1/leaderboards`);
    } finally {
      Object.defineProperty(globalThis, "caches", {
        configurable: true,
        writable: true,
        value: origCaches,
      });
    }
  });
});
