// SPDX-License-Identifier: Apache-2.0

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { scanRepository } from "../scripts/lint-invariants.mjs";
import { bundleWorkerWithWasm } from "./helpers/bundleWorker";
import {
  escapeHtmlAttr,
  isOgRewritePath,
  OG_CACHE_CONTROL,
  sanitizeMetaText,
} from "../src/lib/ogRewriter";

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

describe("S3-01 HTMLRewriter OG tags, CSP & zero-XSS static UI", () => {
  let mf: Miniflare;
  let db: D1Database;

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
        DB: "swarmcns-hub-ui-test-db",
      },
      r2Buckets: {
        ARTIFACTS: "swarmcns-hub-ui-test-artifacts",
      },
      queueProducers: {
        HUB_SYNC_QUEUE: "swarmcns-hub-ui-sync-test",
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
    const migrationSql = fs.readFileSync(MIGRATION_PATH, "utf8");
    for (const stmt of splitSqlStatements(migrationSql)) {
      await db.prepare(stmt).run();
    }
    await db.prepare("PRAGMA foreign_keys = ON").run();

    // Seed clean user, suspended user, clean swarm, hostile XSS swarm, quarantined swarm, and highlight.
    const now = 1_760_000_000_000;
    await db.batch([
      db
        .prepare(
          `INSERT INTO users (id, github_id, handle, display_name, account_state, eligibility_tier,
                              duelist_cred, builder_cred, skeptic_cred, host_cred, total_cred,
                              community_cred, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'active', 'ranked_eligible', 120, 45, 75, 20, 260, 15, ?, ?)`,
        )
        .bind("u-alice", 2001, "alice", 'Alice <script>"Builder"</script>', now, now),
      db
        .prepare(
          `INSERT INTO users (id, github_id, handle, display_name, account_state, eligibility_tier,
                              duelist_cred, builder_cred, skeptic_cred, host_cred, total_cred,
                              community_cred, created_at, updated_at)
           VALUES (?, ?, ?, ?, 'suspended', 'suspended', 0, 0, 0, 0, 999, 0, ?, ?)`,
        )
        .bind("u-bad", 2002, "banneduser", "Secret Suspended Bio", now, now),
      db
        .prepare(
          `INSERT INTO swarms (id, slug, repo_full_name, title, summary, mode, status,
                               editorial_lane, verification_oracle, evaluator_kind,
                               metric_direction, auto_merge_mode, trust_tier,
                               has_bounty, bounty_usd_cents, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'duel', 'active', 'frontier_curated',
                   'deterministic_sandbox', 'bot_tournament', 'maximize',
                   'author_slot_dir', 'official', 1, 50000, ?, ?)`,
        )
        .bind(
          "sw-ctf",
          "swarm-wars-ctf",
          "swarmcns/swarm-wars-ctf",
          "Swarm Wars: Packet CTF",
          "Deterministic 2D grid bot tournament.",
          now,
          now,
        ),
      db
        .prepare(
          `INSERT INTO swarms (id, slug, repo_full_name, title, summary, mode, status,
                               editorial_lane, verification_oracle, evaluator_kind,
                               metric_direction, auto_merge_mode, trust_tier,
                               created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'open_build', 'active', 'community',
                   'deterministic_sandbox', 'pr_proof_only', 'pass_fail',
                   'skeptic_verified', 'community', ?, ?)`,
        )
        .bind(
          "sw-xss",
          "hostile-xss-swarm",
          "evil/test-xss",
          '</title><script>alert("xss")</script> & \'quoted\'',
          '"><img src=x onerror=alert(1)> safe?\u202eBIDI',
          now,
          now,
        ),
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
          "quarantined-swarm",
          "bad/quar",
          "DO NOT LEAK QUARANTINED TITLE",
          "DO NOT LEAK QUARANTINED SUMMARY",
          now,
          now,
        ),
      db
        .prepare(
          `INSERT INTO notable_results (id, swarm_id, submission_id, kind, title, summary,
                                        hero_delta, og_r2_key, is_featured, created_at)
           VALUES (?, ?, NULL, 'efficiency_upset', ?, ?, ?, ?, 1, ?)`,
        )
        .bind(
          "hl-upset-1",
          "sw-ctf",
          '16.5x Cheaper Upset "Live" & Verified',
          "Solved below 25% of Par cost.",
          "$0.29 vs $4.80 Par",
          "og/h/hl-upset-1.png",
          now,
        ),
    ]);
  });

  afterAll(async () => {
    if (mf) {
      await mf.dispose();
    }
  });

  it("matches only /s/*, /h/*, and /@* routes and escapes hostile HTML/BiDi characters", () => {
    expect(isOgRewritePath("/s/swarm-wars-ctf")).toBe(true);
    expect(isOgRewritePath("/h/hl-upset-1")).toBe(true);
    expect(isOgRewritePath("/@alice")).toBe(true);
    expect(isOgRewritePath("/")).toBe(false);
    expect(isOgRewritePath("/api/v1/swarms")).toBe(false);
    expect(isOgRewritePath("/app.js")).toBe(false);

    expect(escapeHtmlAttr('a&b<c>d"e\'f')).toBe("a&amp;b&lt;c&gt;d&quot;e&#39;f");
    expect(sanitizeMetaText("hello\x00\u202eworld  \n test", 100)).toBe("hello world test");
  });

  it("injects OG tags, nonce CSP, and 60s cache header on /s/:slug", async () => {
    const res1 = await mf.dispatchFetch("https://hub.swarmcns.ai/s/swarm-wars-ctf");
    expect(res1.status).toBe(200);
    expect(res1.headers.get("Cache-Control")).toBe(OG_CACHE_CONTROL);
    const csp1 = res1.headers.get("Content-Security-Policy") ?? "";
    expect(csp1).toMatch(/script-src 'self' 'nonce-[A-Za-z0-9_-]{16,}'/);

    const html = await res1.text();
    expect(html).toContain("<title>Swarm Wars: Packet CTF — SwarmCNS™ Hub</title>");
    expect(html).toContain('property="og:title" content="Swarm Wars: Packet CTF — SwarmCNS™ Hub"');
    expect(html).toContain("[$500 Sponsor Bounty]");
    expect(html).toContain('property="og:image" content="https://hub.swarmcns.ai/og/h/hl-upset-1.png"');
    expect(html).toContain('property="og:url" content="https://hub.swarmcns.ai/s/swarm-wars-ctf"');
    expect(html).toContain('name="twitter:card" content="summary_large_image"');

    // Second request must emit a distinct CSP nonce.
    const res2 = await mf.dispatchFetch("https://hub.swarmcns.ai/s/swarm-wars-ctf");
    expect(res2.headers.get("Content-Security-Policy")).not.toBe(csp1);
  });

  it("escapes hostile XSS titles/descriptions on /s/:slug without emitting raw script tags", async () => {
    const res = await mf.dispatchFetch("https://hub.swarmcns.ai/s/hostile-xss-swarm");
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).not.toContain("<script>alert");
    expect(html).not.toContain("<img src=x onerror=");
    expect(html).not.toContain("\u202e");
    expect(html).toContain("&lt;/title&gt;&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
    expect(html).toContain("&#39;quoted&#39;");
    expect(html).toContain('property="og:image" content="https://hub.swarmcns.ai/og/default.png"');
  });

  it("injects OG tags on /h/:id and /@:handle and hides quarantined/suspended entities", async () => {
    const hlRes = await mf.dispatchFetch("https://hub.swarmcns.ai/h/hl-upset-1");
    expect(hlRes.status).toBe(200);
    const hlHtml = await hlRes.text();
    expect(hlHtml).toContain('property="og:image" content="https://hub.swarmcns.ai/og/h/hl-upset-1.png"');
    expect(hlHtml).toContain("&quot;Live&quot; &amp; Verified");
    expect(hlHtml).toContain("$0.29 vs $4.80 Par");

    const userRes = await mf.dispatchFetch("https://hub.swarmcns.ai/@alice");
    expect(userRes.status).toBe(200);
    const userHtml = await userRes.text();
    expect(userHtml).toContain("@alice (260 Cred) — SwarmCNS™ Hub");
    expect(userHtml).toContain("Duelist 120");
    expect(userHtml).not.toContain('<script>"Builder"</script>');
    expect(userHtml).toContain("&lt;script&gt;&quot;Builder&quot;&lt;/script&gt;");
    expect(userHtml).toContain('property="og:type" content="profile"');

    // Quarantined swarm must not leak metadata.
    const quarRes = await mf.dispatchFetch("https://hub.swarmcns.ai/s/quarantined-swarm");
    expect(quarRes.status).toBe(200);
    const quarHtml = await quarRes.text();
    expect(quarHtml).not.toContain("DO NOT LEAK QUARANTINED");
    expect(quarHtml).toContain('property="og:image" content="https://hub.swarmcns.ai/og/default.png"');

    // Suspended user must not leak metadata.
    const susRes = await mf.dispatchFetch("https://hub.swarmcns.ai/@banneduser");
    expect(susRes.status).toBe(200);
    const susHtml = await susRes.text();
    expect(susHtml).not.toContain("Secret Suspended Bio");
    expect(susHtml).not.toContain("999 Cred");
  });

  it("enforces static asset CSP headers and zero lint-invariants violations across src/ and public/", () => {
    const headersText = fs.readFileSync(path.join(PUBLIC_DIR, "_headers"), "utf8");
    expect(headersText).toContain("script-src 'self' https://challenges.cloudflare.com");
    expect(headersText).toContain("frame-src https://challenges.cloudflare.com");
    expect(headersText).toContain("style-src 'self'");
    expect(headersText).toContain("frame-ancestors 'none'");
    expect(headersText).not.toContain("'unsafe-inline'");
    expect(headersText).not.toContain("'unsafe-eval'");

    const { filesScanned, violations } = scanRepository(REPO_ROOT);
    expect(filesScanned).toBeGreaterThan(10);
    expect(violations).toEqual([]);
  });

  it("enforces mobile overflow guards, /duels All Brackets default, live duels badge, logout check, and Class A repro_failure label", () => {
    const cssText = fs.readFileSync(path.join(PUBLIC_DIR, "styles.css"), "utf8");
    expect(cssText).toContain("cns-progress-map");
    expect(cssText).toContain("overflow-wrap: anywhere");
    expect(cssText).toMatch(/@media\s*\(max-width:\s*640px\)/);
    expect(cssText).toContain(".select-control");
    expect(cssText).toContain("white-space: normal");

    const appJsText = fs.readFileSync(path.join(PUBLIC_DIR, "app.js"), "utf8");
    expect(appJsText).toContain('all: "All Brackets"');
    expect(appJsText).toContain('var DUEL_BRACKET_TABS = ["all", "open", "efficiency", "local_open_weight", "bot_bracket"]');
    expect(appJsText).toContain("/api/v1/leaderboards?axis=duelist&limit=50");
    expect(appJsText).toContain("function refreshLiveDuelsCount()");
    expect(appJsText).toContain("/api/v1/swarms?mode=duel&status=active&limit=50");
    expect(appJsText).toMatch(/loadAuthState\(\);\s*refreshLiveDuelsCount\(\);/);
    expect(appJsText).toMatch(/apiRequest\("POST",\s*"\/auth\/logout",\s*\{\}\)\.then\(function\s*\(res\)\s*\{\s*if\s*\(res\.ok\)/);
    expect(appJsText).toContain('id: "repro_failure", label: "Reproducibility Failure (Class A · Machine-Verifiable)"');
    expect(appJsText).not.toContain('id: "repro_failure", label: "Reproducibility Failure (Class B · Steward-Triaged)"');

    // Zero fake demo replay or hardcoded Turnstile test-token UI literals.
    const replayJsText = fs.readFileSync(path.join(PUBLIC_DIR, "replay.js"), "utf8");
    expect(appJsText).not.toContain("buildDemoReplay");
    expect(replayJsText).not.toContain("buildDemoReplay");
    expect(appJsText).not.toContain("Demo Preview");
    expect(replayJsText).not.toContain("Demo Preview");
    expect(replayJsText).toContain("function drawEmptyCanvasState(ctx, canvas)");
    expect(replayJsText).not.toContain("drawEmptyCanvasState()");
    expect(appJsText).not.toContain("1x00000000000000000000AA");
    expect(replayJsText).not.toContain("1x00000000000000000000AA");
    expect(appJsText).not.toContain("Turnstile Token (test mode:");
    expect(appJsText).toContain("/api/v1/replays/");
    expect(appJsText).toContain("No verified match replays recorded yet.");
    expect(appJsText).toContain("mountTurnstileWidget");
    expect(appJsText).toContain("getTurnstileSubmissionToken");
  });

  it("wires S3-09 multi-leaderboard boards, public /status page, and Owner /admin dashboard with zero placeholders", () => {
    const htmlText = fs.readFileSync(path.join(PUBLIC_DIR, "index.html"), "utf8");
    expect(htmlText).toContain('href="/status" data-nav="/status"');
    expect(htmlText).toContain('href="/about" data-nav="/about"');
    expect(htmlText).toContain(">Status</a>");
    expect(htmlText).toContain(">Health JSON</a>");
    expect(htmlText).toContain(">Runtime JSON</a>");

    const cssText = fs.readFileSync(path.join(PUBLIC_DIR, "styles.css"), "utf8");
    expect(cssText).toContain(".board-switcher");
    expect(cssText).toContain(".domain-banner");
    expect(cssText).toContain(".status-grid-7");
    expect(cssText).toContain(".flag-grid");
    expect(cssText).toContain(".admin-quad-grid");
    expect(cssText).toContain(".inline-admin-link");

    const appJsText = fs.readFileSync(path.join(PUBLIC_DIR, "app.js"), "utf8");

    // Multi-leaderboard boards (global, 5 domains, swarm, rigs)
    expect(appJsText).toContain('id: "global", label: "Global Overall"');
    expect(appJsText).toContain('domain: "duels"');
    expect(appJsText).toContain('domain: "lean4"');
    expect(appJsText).toContain('domain: "oss_catalyst"');
    expect(appJsText).toContain('domain: "bug_hunts"');
    expect(appJsText).toContain('domain: "empirical"');
    expect(appJsText).toContain('id: "swarm", label: "By Challenge"');
    expect(appJsText).toContain('id: "rigs", label: "Verified Rigs"');
    expect(appJsText).toContain('board: "swarm"');
    expect(appJsText).toContain('q.set("board", "rigs")');
    expect(appJsText).toContain("/api/v1/leaderboards?board=rigs");

    // Public /status route, cmd-K entry, and all 8 system_flags
    expect(appJsText).toContain('pathname === "/status"');
    expect(appJsText).toContain('pathname === "/about"');
    expect(appJsText).toContain("https://github.com/swarmcns/swarmcns");
    expect(appJsText).toContain("renderStatusScreen");
    expect(appJsText).toContain('"/api/v1/status"');
    expect(appJsText).toContain("System Status (/status)");
    [
      "broadcast_mode",
      "read_only_mode",
      "registrations_paused",
      "voting_paused",
      "auto_merge_paused",
      "broadcast_paused",
      "ai_moderation_paused",
      "auto_rotation_paused",
    ].forEach((flag) => {
      expect(appJsText).toContain(flag);
    });
    expect(appJsText).toContain("Scheduled Cron Liveness");

    // Owner/Steward /admin route, gating, pulse, kill-switches, and broadcast approvals
    expect(appJsText).toContain('pathname === "/admin"');
    expect(appJsText).toContain("renderAdminScreen");
    expect(appJsText).toContain("state.user.is_admin === true");
    expect(appJsText).toContain('navLink("/admin", "Admin"');
    expect(appJsText).toContain("Owner / Steward Access Required");
    expect(appJsText).toContain('"/api/v1/admin/pulse"');
    expect(appJsText).toContain('"/api/v1/admin/escalations?limit=25"');
    expect(appJsText).toContain('"/api/v1/admin/flags/"');
    expect(appJsText).toContain('"/api/v1/admin/broadcasts/"');
    expect(appJsText).toContain('"/decision"');

    // Zero inline HTML sinks, inline styles, or placeholder strings
    expect(appJsText).not.toContain("TODO");
    expect(appJsText).not.toContain("lorem ipsum");
    expect(appJsText).not.toMatch(/\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(|setAttribute\(\s*["']style["']/);
    expect(appJsText).not.toMatch(/\.style\./);
  });

  it("wires Cards/List toggles, sortable headers, debounced search, Load More, Reset filters, and read-only SwarmCNS Board tab", () => {
    const cssText = fs.readFileSync(path.join(PUBLIC_DIR, "styles.css"), "utf8");
    expect(cssText).toContain(".view-toggle");
    expect(cssText).toContain(".search-control");
    expect(cssText).toContain(".sort-th-btn");
    expect(cssText).toContain(".pagination-bar");
    expect(cssText).toContain(".reset-filters-btn");
    expect(cssText).toContain(".board-panel-head");

    const widgetText = fs.readFileSync(path.join(PUBLIC_DIR, "cns-widget.js"), "utf8");
    expect(widgetText).toContain("_renderGantt(");
    expect(widgetText).toContain('["subway", "grid", "gantt", "micro"]');
    expect(widgetText).not.toMatch(/\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(|setAttribute\(\s*["']style["']/);
    expect(widgetText).not.toMatch(/\.style\./);

    const appJsText = fs.readFileSync(path.join(PUBLIC_DIR, "app.js"), "utf8");
    // View mode toggles & persistence
    expect(appJsText).toContain("cns_hub_view_explore");
    expect(appJsText).toContain("cns_hub_view_duels");
    expect(appJsText).toContain("cns_hub_view_highlights");
    expect(appJsText).toContain("function buildViewToggle(");
    // Debounced inline search + clear + Reset filters
    expect(appJsText).toContain("function buildSearchControl(");
    expect(appJsText).toContain("function buildResetFiltersBtn(");
    expect(appJsText).toContain("}, 200);");
    // Sortable columns with aria-sort
    expect(appJsText).toContain('th.setAttribute("aria-sort", ariaSort)');
    expect(appJsText).toContain("function buildSwarmListTable(");
    // Progressive Load more pagination
    expect(appJsText).toContain("function buildPaginationBar(");
    expect(appJsText).toContain('"Showing " + shownCount + " of " + totalCount');
    expect(appJsText).toContain('"Load more"');
    // Duels status filter + Highlights kind pills
    expect(appJsText).toContain('label: "Live / Active"');
    expect(appJsText).toContain('record_broken: "#1 Takeover"');
    expect(appJsText).toContain('efficiency_upset: "Efficiency Upset"');
    // Read-only SwarmCNS Board tab on /s/:slug
    expect(appJsText).toContain('id: "board", label: "SwarmCNS Board"');
    expect(appJsText).toContain("Read-only public view · Fork & PR via cns join to contribute");
    expect(appJsText).toContain("cns join ");
    expect(appJsText).toContain(" && cns ui");
    expect(appJsText).toContain("/specs");
    expect(appJsText).toContain("/cns/hub.yaml");
  });
});
