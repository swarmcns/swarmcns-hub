// SPDX-License-Identifier: Apache-2.0

import "@cf-wasm/resvg/node";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { scanRepository } from "../scripts/lint-invariants.mjs";
import {
  buildDefaultOgSvg,
  buildHighlightOgSvg,
  DEFAULT_OG_PNG_BYTES,
  escapeXml,
  hasPngMagic,
  OG_FALLBACK_CACHE_CONTROL,
  OG_HEIGHT,
  OG_IMMUTABLE_CACHE_CONTROL,
  OG_WIDTH,
  processRenderOgQueueJob,
  readPngDimensions,
  renderSvgToPng,
} from "../src/lib/ogRenderer";
import {
  ATOM_CACHE_CONTROL,
  BADGE_CACHE_CONTROL,
  buildAtomFeedXml,
  buildUserBadgeSvg,
} from "../src/routes/media";
import { bundleWorkerWithWasm } from "./helpers/bundleWorker";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const MIGRATION_PATH = path.join(REPO_ROOT, "migrations", "0001_init.sql");
const PUBLIC_DIR = path.join(REPO_ROOT, "public");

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

describe("S3-02 Highlights OG PNG renderer, README SVG badges & Atom feeds", () => {
  let mf: Miniflare;
  let db: D1Database;
  let r2: R2Bucket;

  const NOW_MS = Date.now();
  const TWO_DAYS_AGO_MS = NOW_MS - 2 * 24 * 60 * 60 * 1000;
  const TEN_DAYS_AGO_MS = NOW_MS - 10 * 24 * 60 * 60 * 1000;
  const SAMPLE_SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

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
        DB: "swarmcns-hub-media-test-db",
      },
      r2Buckets: {
        ARTIFACTS: "swarmcns-hub-media-test-artifacts",
      },
      queueProducers: {
        HUB_SYNC_QUEUE: "swarmcns-hub-media-sync-test",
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
              "/feed/weekly.atom",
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

    await db.batch([
      // Active user with 4-axis Cred and receipt-attested Rig badges.
      db
        .prepare(
          `INSERT INTO users (id, github_id, handle, display_name, account_state, eligibility_tier,
                              duelist_cred, builder_cred, skeptic_cred, host_cred, total_cred,
                              community_cred, rig_badges_json, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'active', 'ranked_eligible', 140, 55, 75, 20, 290, 12, ?, ?, ?)`,
        )
        .bind(
          "u-alice",
          3001,
          "alice",
          "Alice Builder",
          JSON.stringify(["Claude Code", "Gemini CLI", "Cursor"]),
          NOW_MS,
          NOW_MS,
        ),
      // Suspended user (must 404 on /u/:handle/badge.svg and be excluded from Atom/OG).
      db
        .prepare(
          `INSERT INTO users (id, github_id, handle, display_name, account_state, eligibility_tier,
                              duelist_cred, builder_cred, skeptic_cred, host_cred, total_cred,
                              community_cred, rig_badges_json, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'suspended', 'suspended', 999, 0, 0, 0, 999, 0, '["SecretRig"]', ?, ?)`,
        )
        .bind("u-suspended", 3002, "suspendeddev", "Suspended", NOW_MS, NOW_MS),
      // Hostile XML/SVG injection user row.
      db
        .prepare(
          `INSERT INTO users (id, github_id, handle, display_name, account_state, eligibility_tier,
                              duelist_cred, builder_cred, skeptic_cred, host_cred, total_cred,
                              community_cred, rig_badges_json, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'active', 'ranked_eligible', 10, 0, 0, 0, 10, 0, ?, ?, ?)`,
        )
        .bind(
          "u-hostile",
          3003,
          'xss<script>&"evil',
          "Hostile",
          JSON.stringify(['<svg onload=alert(1)>]]>"&\'']),
          NOW_MS,
          NOW_MS,
        ),
      // Active official swarm.
      db
        .prepare(
          `INSERT INTO swarms (id, slug, repo_full_name, title, summary, mode, status,
                               editorial_lane, verification_oracle, evaluator_kind,
                               metric_direction, auto_merge_mode, trust_tier,
                               created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'duel', 'active', 'frontier_curated',
                   'deterministic_sandbox', 'bot_tournament', 'maximize',
                   'author_slot_dir', 'official', ?, ?)`,
        )
        .bind(
          "sw-ctf",
          "swarm-wars-ctf",
          "swarmcns/swarm-wars-ctf",
          "Swarm Wars: Packet CTF",
          "Deterministic 2D grid bot tournament.",
          NOW_MS,
          NOW_MS,
        ),
      // Quarantined swarm (must never appear in Atom or OG rendering).
      db
        .prepare(
          `INSERT INTO swarms (id, slug, repo_full_name, title, summary, mode, status,
                               editorial_lane, verification_oracle, evaluator_kind,
                               metric_direction, auto_merge_mode, trust_tier,
                               created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'open_build', 'quarantined', 'community',
                   'deterministic_sandbox', 'pr_proof_only', 'pass_fail',
                   'none', 'unranked', ?, ?)`,
        )
        .bind(
          "sw-quar",
          "quarantined-arena",
          "evil/quarantined",
          "QUARANTINED SECRET SWARM",
          "DO NOT PUBLISH",
          NOW_MS,
          NOW_MS,
        ),
      // Verified recent submission.
      db
        .prepare(
          `INSERT INTO submissions (id, swarm_id, user_id, repo_full_name, github_repo_id,
                                    pr_number, commit_sha, runner_environment, run_id,
                                    run_attempt, eval_trust, verification_oracle, verdict,
                                    passed, primary_metric_value, verified_cost_usd_micros,
                                    rig_json, proof_sha256, status, verified_at, attested_at)
           VALUES (?, ?, ?, ?, ?, 12, 'abc123', 'github-hosted', 1001, 1,
                   'ci_oidc_verified', 'deterministic_sandbox', 'pass_verified',
                   1, 98.5, 290000, ?, ?, 'verified', ?, ?)`,
        )
        .bind(
          "sub-verified-1",
          "sw-ctf",
          "u-alice",
          "swarmcns/swarm-wars-ctf",
          777,
          JSON.stringify({ ide: "Claude Code", model: "Sonnet" }),
          SAMPLE_SHA,
          TWO_DAYS_AGO_MS,
          TWO_DAYS_AGO_MS,
        ),
      // Provisional submission (must be excluded from Atom and OG rendering).
      db
        .prepare(
          `INSERT INTO submissions (id, swarm_id, user_id, repo_full_name, github_repo_id,
                                    pr_number, commit_sha, runner_environment, run_id,
                                    run_attempt, eval_trust, verification_oracle, verdict,
                                    passed, status, attested_at)
           VALUES (?, ?, ?, ?, ?, 13, 'def456', 'github-hosted', 1002, 1,
                   'ci_oidc_verified', 'lean4_kernel', 'pass_verified',
                   1, 'provisional', ?)`,
        )
        .bind("sub-provisional", "sw-ctf", "u-alice", "swarmcns/swarm-wars-ctf", 777, NOW_MS),
      // Refuted submission (must be excluded from Atom and OG rendering).
      db
        .prepare(
          `INSERT INTO submissions (id, swarm_id, user_id, repo_full_name, github_repo_id,
                                    pr_number, commit_sha, runner_environment, run_id,
                                    run_attempt, eval_trust, verification_oracle, verdict,
                                    passed, status, attested_at)
           VALUES (?, ?, ?, ?, ?, 14, 'ghi789', 'github-hosted', 1003, 1,
                   'ci_oidc_verified', 'lean4_kernel', 'fail',
                   0, 'refuted', ?)`,
        )
        .bind("sub-refuted", "sw-ctf", "u-alice", "swarmcns/swarm-wars-ctf", 777, NOW_MS),
      // Verified submission owned by hostile handle.
      db
        .prepare(
          `INSERT INTO submissions (id, swarm_id, user_id, repo_full_name, github_repo_id,
                                    pr_number, commit_sha, runner_environment, run_id,
                                    run_attempt, eval_trust, verification_oracle, verdict,
                                    passed, rig_json, proof_sha256, status, verified_at, attested_at)
           VALUES (?, ?, ?, ?, ?, 15, 'jkl012', 'github-hosted', 1004, 1,
                   'ci_oidc_verified', 'deterministic_sandbox', 'pass_verified',
                   1, ?, ?, 'verified', ?, ?)`,
        )
        .bind(
          "sub-hostile",
          "sw-ctf",
          "u-hostile",
          "swarmcns/swarm-wars-ctf",
          777,
          JSON.stringify({ ide: "<script>alert(1)</script>" }),
          SAMPLE_SHA,
          NOW_MS,
          NOW_MS,
        ),
      // Verified submission owned by suspended user.
      db
        .prepare(
          `INSERT INTO submissions (id, swarm_id, user_id, repo_full_name, github_repo_id,
                                    pr_number, commit_sha, runner_environment, run_id,
                                    run_attempt, eval_trust, verification_oracle, verdict,
                                    passed, status, verified_at, attested_at)
           VALUES (?, ?, ?, ?, ?, 16, 'mno345', 'github-hosted', 1005, 1,
                   'ci_oidc_verified', 'deterministic_sandbox', 'pass_verified',
                   1, 'verified', ?, ?)`,
        )
        .bind(
          "sub-suspended",
          "sw-ctf",
          "u-suspended",
          "swarmcns/swarm-wars-ctf",
          777,
          NOW_MS,
          NOW_MS,
        ),
      // Notable results: recent verified, old verified (>7d), hostile verified, provisional, refuted, quarantined, suspended.
      db
        .prepare(
          `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary, hero_delta, is_featured, created_at)
           VALUES (?, ?, ?, 'efficiency_upset', ?, ?, ?, 1, ?)`,
        )
        .bind(
          "hl-recent-1",
          "sw-ctf",
          "sub-verified-1",
          "Efficiency Upset on Swarm Wars: Packet CTF",
          "Solved at 6% of published Par cost.",
          "$0.29 vs $4.80 Par (16.6x cheaper)",
          TWO_DAYS_AGO_MS,
        ),
      db
        .prepare(
          `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary, hero_delta, is_featured, created_at)
           VALUES (?, ?, ?, 'record_broken', ?, ?, ?, 0, ?)`,
        )
        .bind(
          "hl-old-1",
          "sw-ctf",
          "sub-verified-1",
          "Older Verified Highlight",
          "Verified more than 7 days ago.",
          "#1 score: 98.5",
          TEN_DAYS_AGO_MS,
        ),
      db
        .prepare(
          `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary, hero_delta, is_featured, created_at)
           VALUES (?, ?, ?, 'record_broken', ?, ?, ?, 0, ?)`,
        )
        .bind(
          "hl-hostile-1",
          "sw-ctf",
          "sub-hostile",
          'Hostile <script>alert("x")</script> & ]]> Title',
          'Summary with </summary><img src=x onerror=1> \u202eBiDi',
          '10x & "<faster>"',
          NOW_MS,
        ),
      db
        .prepare(
          `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary, hero_delta, is_featured, created_at)
           VALUES (?, ?, ?, 'proof_cracked', ?, ?, ?, 0, ?)`,
        )
        .bind(
          "hl-provisional",
          "sw-ctf",
          "sub-provisional",
          "PROVISIONAL DO NOT PUBLISH",
          "Still inside 7-day falsification window.",
          "provisional",
          NOW_MS,
        ),
      db
        .prepare(
          `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary, hero_delta, is_featured, created_at)
           VALUES (?, ?, ?, 'proof_cracked', ?, ?, ?, 0, ?)`,
        )
        .bind(
          "hl-refuted",
          "sw-ctf",
          "sub-refuted",
          "REFUTED DO NOT PUBLISH",
          "Refuted proof.",
          "refuted",
          NOW_MS,
        ),
      db
        .prepare(
          `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary, hero_delta, is_featured, created_at)
           VALUES (?, ?, NULL, 'mega_swarm_shipped', ?, ?, ?, 0, ?)`,
        )
        .bind(
          "hl-quarantined",
          "sw-quar",
          "QUARANTINED DO NOT PUBLISH",
          "Quarantined swarm.",
          "quarantined",
          NOW_MS,
        ),
      db
        .prepare(
          `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary, hero_delta, is_featured, created_at)
           VALUES (?, ?, ?, 'record_broken', ?, ?, ?, 0, ?)`,
        )
        .bind(
          "hl-suspended",
          "sw-ctf",
          "sub-suspended",
          "SUSPENDED USER DO NOT PUBLISH",
          "Suspended account.",
          "suspended",
          NOW_MS,
        ),
    ]);
  });

  afterAll(async () => {
    if (mf) {
      await mf.dispose();
    }
  });

  it("renders pre-baked DEFAULT_OG_PNG_BYTES and resvg PNGs with valid 89 50 4E 47 magic and 1200x630 IHDR", async () => {
    expect(hasPngMagic(DEFAULT_OG_PNG_BYTES)).toBe(true);
    expect(readPngDimensions(DEFAULT_OG_PNG_BYTES)).toEqual({
      width: OG_WIDTH,
      height: OG_HEIGHT,
    });

    const rendered = await renderSvgToPng(buildDefaultOgSvg());
    expect(hasPngMagic(rendered)).toBe(true);
    expect(readPngDimensions(rendered)).toEqual({
      width: OG_WIDTH,
      height: OG_HEIGHT,
    });
    // Regression guard: embedded Apache-2.0 fonts must actually render glyphs
    // (a textless card without loaded fonts compresses to ~14 KB; with rendered
    // typography, both DEFAULT_OG_PNG_BYTES and rendered PNG exceed 25 KB and
    // strictly differ from a text-stripped SVG).
    expect(DEFAULT_OG_PNG_BYTES.byteLength).toBeGreaterThan(25_000);
    expect(rendered.byteLength).toBeGreaterThan(25_000);
    const textlessSvg = buildDefaultOgSvg().replace(/<text[\s\S]*?<\/text>/g, "");
    const textlessPng = await renderSvgToPng(textlessSvg);
    expect(rendered.byteLength).toBeGreaterThan(textlessPng.byteLength + 10_000);
  });

  it("processRenderOgQueueJob writes immutable 1200x630 PNG to R2, updates og_r2_key, and skips unverified/quarantined rows", async () => {
    const res = await processRenderOgQueueJob(
      { DB: db, ARTIFACTS: r2, HUB_ORIGIN: "https://hub.swarmcns.ai" },
      "hl-recent-1",
    );
    expect(res.ok).toBe(true);
    expect(res.key).toBe("og/h/hl-recent-1.png");
    expect(res.width).toBe(1200);
    expect(res.height).toBe(630);

    const obj = await r2.get("og/h/hl-recent-1.png");
    expect(obj).not.toBeNull();
    expect(obj?.httpMetadata?.contentType).toBe("image/png");
    expect(obj?.httpMetadata?.cacheControl).toBe(OG_IMMUTABLE_CACHE_CONTROL);
    const bytes = new Uint8Array(await obj!.arrayBuffer());
    expect(hasPngMagic(bytes)).toBe(true);
    expect(readPngDimensions(bytes)).toEqual({ width: 1200, height: 630 });

    const row = await db
      .prepare("SELECT og_r2_key FROM notable_results WHERE id = ?")
      .bind("hl-recent-1")
      .first<{ og_r2_key: string | null }>();
    expect(row?.og_r2_key).toBe("og/h/hl-recent-1.png");

    // Non-verified, quarantined, suspended, and traversal IDs must be rejected cleanly.
    expect(
      (await processRenderOgQueueJob({ DB: db, ARTIFACTS: r2 }, "hl-provisional")).skippedReason,
    ).toBe("submission_not_verified");
    expect(
      (await processRenderOgQueueJob({ DB: db, ARTIFACTS: r2 }, "hl-quarantined")).skippedReason,
    ).toBe("swarm_unavailable");
    expect(
      (await processRenderOgQueueJob({ DB: db, ARTIFACTS: r2 }, "hl-suspended")).skippedReason,
    ).toBe("user_suspended");
    expect(
      (await processRenderOgQueueJob({ DB: db, ARTIFACTS: r2 }, "../escape")).skippedReason,
    ).toBe("invalid_id");
  });

  it("GET /og/h/:id.png serves R2 PNG with immutable cache header and falls back cleanly on missing ID", async () => {
    const hitRes = await mf.dispatchFetch("https://hub.swarmcns.ai/og/h/hl-recent-1.png");
    expect(hitRes.status).toBe(200);
    expect(hitRes.headers.get("Content-Type")).toBe("image/png");
    expect(hitRes.headers.get("Cache-Control")).toBe(OG_IMMUTABLE_CACHE_CONTROL);
    expect(hitRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(hitRes.headers.get("X-Hub-Og-Fallback")).toBeNull();
    const hitBytes = new Uint8Array(await hitRes.arrayBuffer());
    expect(readPngDimensions(hitBytes)).toEqual({ width: 1200, height: 630 });

    const missRes = await mf.dispatchFetch("https://hub.swarmcns.ai/og/h/nonexistent-id.png");
    expect(missRes.status).toBe(200);
    expect(missRes.headers.get("Content-Type")).toBe("image/png");
    expect(missRes.headers.get("Cache-Control")).toBe(OG_FALLBACK_CACHE_CONTROL);
    expect(missRes.headers.get("X-Hub-Og-Fallback")).toBe("default");
    const missBytes = new Uint8Array(await missRes.arrayBuffer());
    expect(hasPngMagic(missBytes)).toBe(true);
    expect(readPngDimensions(missBytes)).toEqual({ width: 1200, height: 630 });

    const defaultRes = await mf.dispatchFetch("https://hub.swarmcns.ai/og/default.png");
    expect(defaultRes.status).toBe(200);
    expect(defaultRes.headers.get("Content-Type")).toBe("image/png");
    expect(readPngDimensions(new Uint8Array(await defaultRes.arrayBuffer()))).toEqual({
      width: 1200,
      height: 630,
    });
  });

  it("escapes hostile XML/SVG/CDATA/BiDi injection across OG SVG, README SVG badge, and Atom XML", async () => {
    expect(escapeXml('<script>&"\']]>' + "\x00\u202e")).toBe(
      "&lt;script&gt;&amp;&quot;&apos;]]&gt;  ",
    );

    const hostileOg = buildHighlightOgSvg({
      id: "hl-xss",
      kind: "efficiency_upset",
      title: '<script>alert("t")</script>]]>',
      summary: '<foreignObject>boom</foreignObject> & \'q\'\u202e',
      heroDelta: '"><svg onload=alert(1)>',
      swarmTitle: "Arena <img src=x onerror=alert(1)>",
      swarmSlug: "arena",
      handle: "evil<script>&\"'",
      proofSha256: "not-hex-garbage<script>",
      rigBadges: ['<rect onload=1>]]>', "Claude Code"],
    });
    expect(hostileOg).not.toContain("<script>");
    expect(hostileOg).not.toContain("<foreignObject>");
    expect(hostileOg).not.toContain("<img ");
    expect(hostileOg).not.toContain("]]>");
    expect(hostileOg).not.toContain("\u202e");
    expect(hostileOg).toContain("gh/evil&lt;script&gt;&amp;&quot;&apos;");
    expect(hostileOg).toContain("VERIFIED RESULT");

    const hostileBadge = buildUserBadgeSvg({
      handle: 'evil<script>&"test',
      totalCred: 10,
      duelistCred: 10,
      builderCred: 0,
      skepticCred: 0,
      hostCred: 0,
      communityCred: 0,
      rigBadges: ['<svg onload=alert(1)>]]>'],
      theme: "auto",
    });
    expect(hostileBadge).not.toContain("<script>");
    expect(hostileBadge).not.toContain("<svg onload=");
    expect(hostileBadge).not.toContain("]]>");
    expect(hostileBadge).toContain("&lt;script&gt;");

    const hostileAtom = buildAtomFeedXml({
      origin: "https://hub.swarmcns.ai",
      selfPath: "/feed.atom",
      title: "Feed",
      subtitle: "Sub",
      updatedMs: NOW_MS,
      entries: [
        {
          id: "hl-hostile-1",
          kind: "record_broken",
          title: 'Bad <script>alert(1)</script> & ]]>',
          summary: "</summary><script>x</script>",
          heroDelta: '10x "<fast>"',
          swarmSlug: "swarm-wars-ctf",
          swarmTitle: "Swarm <bad>",
          handle: "bad<handle>",
          proofSha256: SAMPLE_SHA,
          createdAtMs: NOW_MS,
        },
      ],
    });
    expect(hostileAtom).not.toContain("<script>");
    expect(hostileAtom).not.toContain("]]>");
    expect(hostileAtom).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
  });

  it("GET /u/:handle/badge.svg supports auto/dark/light themes, shows 4-axis Cred & Rigs, and 404s on suspended/missing", async () => {
    const autoRes = await mf.dispatchFetch("https://hub.swarmcns.ai/u/alice/badge.svg?theme=auto");
    expect(autoRes.status).toBe(200);
    expect(autoRes.headers.get("Content-Type")).toBe("image/svg+xml; charset=utf-8");
    expect(autoRes.headers.get("Cache-Control")).toBe(BADGE_CACHE_CONTROL);
    expect(autoRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const autoSvg = await autoRes.text();
    expect(autoSvg).toContain("@media (prefers-color-scheme:dark)");
    expect(autoSvg).toContain("gh/alice");
    expect(autoSvg).toContain("290 Cred");
    expect(autoSvg).toContain("D 140 · B 55 · S 75 · H 20 (+12 Comm)");
    expect(autoSvg).toContain("Claude Code");
    expect(autoSvg).toContain("Gemini CLI");
    expect(autoSvg).toContain("Cursor");

    const darkRes = await mf.dispatchFetch("https://hub.swarmcns.ai/u/alice/badge.svg?theme=dark");
    const darkSvg = await darkRes.text();
    expect(darkSvg).not.toContain("@media (prefers-color-scheme:dark)");
    expect(darkSvg).toContain(".bg{fill:#0F1B2D}");

    const lightRes = await mf.dispatchFetch("https://hub.swarmcns.ai/u/alice/badge.svg?theme=light");
    const lightSvg = await lightRes.text();
    expect(lightSvg).not.toContain("@media (prefers-color-scheme:dark)");
    expect(lightSvg).toContain(".bg{fill:#FFFFFF}");

    const susRes = await mf.dispatchFetch("https://hub.swarmcns.ai/u/suspendeddev/badge.svg");
    expect(susRes.status).toBe(404);

    const missingRes = await mf.dispatchFetch("https://hub.swarmcns.ai/u/nobodyhere/badge.svg");
    expect(missingRes.status).toBe(404);
  });

  it("GET /feed.atom and /feed/weekly.atom emit valid RFC 4287 Atom 1.0 and exclude provisional/refuted/quarantined/suspended", async () => {
    const atomRes = await mf.dispatchFetch("https://hub.swarmcns.ai/feed.atom");
    expect(atomRes.status).toBe(200);
    expect(atomRes.headers.get("Content-Type")).toBe("application/atom+xml; charset=utf-8");
    expect(atomRes.headers.get("Cache-Control")).toBe(ATOM_CACHE_CONTROL);
    expect(atomRes.headers.get("X-Content-Type-Options")).toBe("nosniff");

    const atomXml = await atomRes.text();
    expect(atomXml).toContain('<?xml version="1.0" encoding="utf-8"?>');
    expect(atomXml).toContain('<feed xmlns="http://www.w3.org/2005/Atom">');
    expect(atomXml).toContain('<link rel="alternate" type="text/html" href="https://hub.swarmcns.ai/h/hl-recent-1" />');
    expect(atomXml).toContain('<link rel="enclosure" type="image/png" href="https://hub.swarmcns.ai/og/h/hl-recent-1.png" />');
    expect(atomXml).toContain(SAMPLE_SHA);
    expect(atomXml).toContain("Older Verified Highlight");
    // Hostile DB row must be XML-escaped in live HTTP output too.
    expect(atomXml).not.toContain("<script>");
    expect(atomXml).not.toContain("]]>");
    expect(atomXml).not.toContain("\u202e");
    // Strictly excluded statuses.
    expect(atomXml).not.toContain("PROVISIONAL DO NOT PUBLISH");
    expect(atomXml).not.toContain("REFUTED DO NOT PUBLISH");
    expect(atomXml).not.toContain("QUARANTINED DO NOT PUBLISH");
    expect(atomXml).not.toContain("SUSPENDED USER DO NOT PUBLISH");

    const weeklyRes = await mf.dispatchFetch("https://hub.swarmcns.ai/feed/weekly.atom");
    expect(weeklyRes.status).toBe(200);
    expect(weeklyRes.headers.get("Content-Type")).toBe("application/atom+xml; charset=utf-8");
    const weeklyXml = await weeklyRes.text();
    expect(weeklyXml).toContain("hl-recent-1");
    expect(weeklyXml).not.toContain("Older Verified Highlight");
    expect(weeklyXml).not.toContain("PROVISIONAL DO NOT PUBLISH");
  });

  it("GET /api/v1/replays/:submissionId serves verified R2 replay JSON and 404s for missing/refuted/quarantined", async () => {
    const sampleReplay = {
      grid: [11, 7],
      walls: [[3, 2]],
      bases: [[1, 3], [9, 3]],
      bots: [-1, -2],
      seed: 7,
      max_turns: 1,
      duration_ms: 20000,
      winner: 0,
      reason: 0,
      stats: [[1, 0, 1], [0, 0, 0]],
      frames: [[0, 0, 0, 1, 3, -1, 9, 3, -1, 1, 3, 0, 2, 3, 0, 9, 3, 0, 8, 3, 0, [], []]],
    };
    const replayKey = "replays/swarm-wars-ctf/sub-verified-1.json";
    await r2.put(replayKey, JSON.stringify(sampleReplay), {
      httpMetadata: { contentType: "application/json" },
    });
    await db
      .prepare("UPDATE submissions SET replay_r2_key = ? WHERE id = 'sub-verified-1'")
      .bind(replayKey)
      .run();

    const okRes = await mf.dispatchFetch("https://hub.swarmcns.ai/api/v1/replays/sub-verified-1");
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get("Content-Type")).toBe("application/json; charset=utf-8");
    expect(okRes.headers.get("Cache-Control")).toBe("public, max-age=300");
    expect(okRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    const body = (await okRes.json()) as { seed: number; frames: unknown[] };
    expect(body.seed).toBe(7);
    expect(body.frames.length).toBe(1);

    // Missing replay returns 404.
    const missRes = await mf.dispatchFetch("https://hub.swarmcns.ai/api/v1/replays/does-not-exist");
    expect(missRes.status).toBe(404);

    // Refuted submission with a replay key returns 404.
    await r2.put("replays/swarm-wars-ctf/sub-refuted.json", JSON.stringify(sampleReplay), {
      httpMetadata: { contentType: "application/json" },
    });
    await db
      .prepare("UPDATE submissions SET replay_r2_key = ? WHERE id = 'sub-refuted'")
      .bind("replays/swarm-wars-ctf/sub-refuted.json")
      .run();
    const refutedRes = await mf.dispatchFetch("https://hub.swarmcns.ai/api/v1/replays/sub-refuted");
    expect(refutedRes.status).toBe(404);

    // Submission belonging to a quarantined swarm returns 404.
    await db
      .prepare(
        `INSERT INTO submissions (id, swarm_id, user_id, repo_full_name, github_repo_id,
                                  pr_number, commit_sha, runner_environment, run_id,
                                  run_attempt, eval_trust, verification_oracle, verdict,
                                  passed, replay_r2_key, status, attested_at)
         VALUES ('sub-quar-rep', 'sw-quar', 'u-alice', 'evil/quarantined', 888, 1, 'q1',
                 'github-hosted', 9001, 1, 'ci_oidc_verified', 'deterministic_sandbox',
                 'pass_verified', 1, 'replays/quarantined-arena/sub-quar-rep.json', 'verified', ?)`,
      )
      .bind(NOW_MS)
      .run();
    await r2.put("replays/quarantined-arena/sub-quar-rep.json", JSON.stringify(sampleReplay), {
      httpMetadata: { contentType: "application/json" },
    });
    const quarRes = await mf.dispatchFetch("https://hub.swarmcns.ai/api/v1/replays/sub-quar-rep");
    expect(quarRes.status).toBe(404);
  });

  it("keeps zero lint-invariants violations across src/ and public/", () => {
    const { violations } = scanRepository(REPO_ROOT);
    expect(violations).toEqual([]);
  });
});
