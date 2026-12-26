/* SwarmCNS™ Hub — Static-First Navy & Coral SPA (public/app.js)
 *
 * Security invariants:
 *   - 100% DOM createElement/textContent (zero innerHTML/outerHTML/document.write).
 *   - Zero inline style attributes and zero inline scripts (strict CSP safe).
 *   - Zero standalone fetch() calls; all network requests use a validated
 *     same-origin XMLHttpRequest helper restricted to `/api/` and `/auth/`.
 *   - Strict URL allowlists for external links (`https:` only) and avatars
 *     (`https://avatars.githubusercontent.com/` only).
 *   - Zero login wall for browsing Explore, Duels Arena, Swarm Detail,
 *     Highlights, Leaderboard, and /@handle Profiles.
 */
(function () {
  "use strict";

  var THEME_KEY = "cns_hub_theme";
  var THEMES = ["auto", "light", "dark"];
  var HANDLE_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;

  var IDE_OPTIONS = [
    { id: "antigravity", label: "Antigravity" },
    { id: "claude-code", label: "Claude Code" },
    { id: "codex", label: "Codex" },
    { id: "cursor", label: "Cursor" },
    { id: "gemini-cli", label: "Gemini CLI" },
    { id: "opencode", label: "OpenCode" },
    { id: "cli", label: "CLI Only" }
  ];

  var MODE_LABELS = {
    duel: "Duel",
    open_build: "Open Build",
    research: "Research",
    bug_hunt: "Bug Hunt",
    game_jam: "Game Jam",
    catalyst: "Catalyst"
  };

  var ORACLE_LABELS = {
    lean4_kernel: "Lean 4 Kernel",
    deterministic_sandbox: "Blind Sandbox",
    empirical_repro: "Empirical Repro",
    oss_catalyst: "OSS Catalyst"
  };

  var WEIGHT_LABELS = {
    open: "Open",
    efficiency: "Efficiency ($/solve)",
    local_open_weight: "Local / Open-Weight",
    bot_bracket: "Bot Brackets"
  };

  var NOTABLE_KIND_LABELS = {
    record_broken: "#1 Takeover",
    efficiency_upset: "Efficiency Upset",
    proof_cracked: "Proofs Cracked",
    mega_swarm_shipped: "Mega-Swarms",
    skeptic_catch: "Skeptic Catches",
    bot_match_of_the_day: "Bot Matches",
    weekly_duel_kickoff: "Duel Kickoffs"
  };

  var VIEW_KEY_EXPLORE = "cns_hub_view_explore";
  var VIEW_KEY_DUELS = "cns_hub_view_duels";
  var VIEW_KEY_HIGHLIGHTS = "cns_hub_view_highlights";

  var SWARM_SORT_OPTIONS = [
    ["popular", "Sort: Most Popular"],
    ["bounty", "Sort: Highest Bounty"],
    ["newest", "Sort: Newest"],
    ["updated", "Sort: Recently Updated"],
    ["title", "Sort: Title (A–Z)"],
    ["mode", "Sort: Mode"],
    ["oracle", "Sort: Oracle"],
    ["progress", "Sort: Progress"],
    ["submissions", "Sort: Submissions"],
    ["stars", "Sort: Stars"]
  ];

  var SWARM_ASC_DEFAULT_SORTS = { title: true, mode: true, oracle: true };

  var LIFECYCLE_TABS = [
    { id: "active", label: "Active" },
    { id: "provisional", label: "Provisional" },
    { id: "proposed", label: "Proposed" },
    { id: "completed", label: "Completed" },
    { id: "resolved_externally", label: "Solved Elsewhere" },
    { id: "all", label: "All" }
  ];

  var MODE_PILLS = [
    { id: "", label: "All Modes" },
    { id: "duel", label: "Duel" },
    { id: "open_build", label: "Open Build" },
    { id: "research", label: "Research" },
    { id: "bug_hunt", label: "Bug Hunt" },
    { id: "game_jam", label: "Game Jam" },
    { id: "catalyst", label: "Catalyst" }
  ];

  var CLAIM_KINDS = [
    { id: "axiom_smuggle", label: "Axiom Smuggling (Class A · Machine-Verifiable)" },
    { id: "statement_mismatch", label: "Statement Mismatch (Class A · Machine-Verifiable)" },
    { id: "vacuous_proof", label: "Vacuous Proof (Class A · Machine-Verifiable)" },
    { id: "data_leakage", label: "Data Leakage (Class B · Steward-Triaged)" },
    { id: "counterexample", label: "Counterexample (Class A · Machine-Verifiable)" },
    { id: "repro_failure", label: "Reproducibility Failure (Class A · Machine-Verifiable)" }
  ];

  var LEADERBOARD_BOARDS = [
    { id: "global", label: "Global Overall", type: "global" },
    {
      id: "duels",
      label: "Duels & Bot Arena",
      type: "domain",
      domain: "duels",
      desc: "Head-to-head Duelist & Bot Arena Cred aggregated strictly from settled ranked ledger entries on Duel challenges."
    },
    {
      id: "lean4",
      label: "Formal Proofs (Lean 4)",
      type: "domain",
      domain: "lean4",
      desc: "Kernel-checked Lean 4 formal proofs verified against locked theorem statements with disallowed-axiom screening."
    },
    {
      id: "oss_catalyst",
      label: "OSS & Catalyst",
      type: "domain",
      domain: "oss_catalyst",
      desc: "Verified pull requests and contributions across open-source Open Build and Catalyst swarms."
    },
    {
      id: "bug_hunts",
      label: "Bug Hunts & Skeptics",
      type: "domain",
      domain: "bug_hunts",
      desc: "Skeptic catches, counterexamples, reproducibility failures, and verified bug-hunt findings."
    },
    {
      id: "empirical",
      label: "Empirical Research",
      type: "domain",
      domain: "empirical",
      desc: "Reproducible blind-reseed empirical research results with verified evaluation receipts."
    },
    { id: "swarm", label: "By Challenge", type: "swarm" },
    { id: "rigs", label: "Verified Rigs", type: "rigs" }
  ];

  var PUBLIC_STATUS_CARDS = [
    { id: "active", label: "Active" },
    { id: "provisional", label: "Provisional" },
    { id: "proposed", label: "Proposed" },
    { id: "needs_host", label: "Needs Host" },
    { id: "judging", label: "Judging" },
    { id: "completed", label: "Completed" },
    { id: "resolved_externally", label: "Solved Elsewhere" }
  ];

  var SYSTEM_FLAG_META = [
    { key: "broadcast_mode", label: "Broadcast Mode", desc: "Approval mode for outbound syndication queue.", type: "mode" },
    { key: "read_only_mode", label: "Read-Only Mode", desc: "Blocks all mutating public submissions and votes.", type: "bool" },
    { key: "registrations_paused", label: "Registrations Paused", desc: "Pauses new swarm registrations and repo proposals.", type: "bool" },
    { key: "voting_paused", label: "Voting Paused", desc: "Pauses community upvote and pairwise jury mutations.", type: "bool" },
    { key: "auto_merge_paused", label: "Auto-Merge Paused", desc: "Stops automated PR merge decisions across swarms.", type: "bool" },
    { key: "broadcast_paused", label: "Broadcast Paused", desc: "Halts outbound highlight syndication leasing.", type: "bool" },
    { key: "ai_moderation_paused", label: "AI Moderation Paused", desc: "Pauses automated Layer B policy classification.", type: "bool" },
    { key: "auto_rotation_paused", label: "Auto-Rotation Paused", desc: "Pauses scheduled biweekly Duel rotations.", type: "bool" }
  ];

  var ADMIN_BOOL_FLAGS = [
    "read_only_mode",
    "registrations_paused",
    "voting_paused",
    "auto_merge_paused",
    "broadcast_paused",
    "ai_moderation_paused",
    "auto_rotation_paused"
  ];

  var BOUNTY_DISCLAIMER =
    "Non-custodial sponsorship: SwarmCNS™ Hub never holds funds, escrow, crypto keys, or tax/KYC data. Payouts occur directly on the sponsor's external rail.";

  var state = {
    user: null,
    csrfToken: "",
    turnstile: { site_key: null, test_mode: false },
    swarmsCache: [],
    highlightsCache: [],
    leaderboardCache: [],
    activeReplay: null,
    activeChallengeTs: null,
    theme: "auto",
    routeVersion: 0
  };

  var runtimeStatusPromise = null;
  var turnstileLoadPromise = null;

  var mainEl = document.getElementById("main-content");
  var alertEl = document.getElementById("global-alert");
  var duelsCountEl = document.getElementById("nav-duels-count");
  var authSlotEl = document.getElementById("auth-slot");
  var themeBtn = document.getElementById("theme-toggle-btn");
  var cmdKBtn = document.getElementById("cmd-k-btn");
  var cmdKDialog = document.getElementById("cmd-k-dialog");
  var cmdKClose = document.getElementById("cmd-k-close");
  var cmdKInput = document.getElementById("cmd-k-input");
  var cmdKResults = document.getElementById("cmd-k-results");
  var joinDialog = document.getElementById("join-dialog");
  var joinDialogClose = document.getElementById("join-dialog-close");
  var joinDialogTitle = document.getElementById("join-dialog-title");
  var joinDialogBody = document.getElementById("join-dialog-body");
  var challengeDialog = document.getElementById("challenge-dialog");
  var challengeDialogClose = document.getElementById("challenge-dialog-close");
  var challengeDialogBody = document.getElementById("challenge-dialog-body");
  var shareDialog = document.getElementById("share-dialog");
  var shareDialogClose = document.getElementById("share-dialog-close");
  var shareDialogBadge = document.getElementById("share-dialog-badge");
  var shareDialogTitle = document.getElementById("share-dialog-title");
  var shareDialogBody = document.getElementById("share-dialog-body");

  /* ── DOM helpers (100% XSS-safe) ─────────────────────────────────────── */

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function safeExternalUrl(raw) {
    if (typeof raw !== "string" || !raw.trim()) return null;
    try {
      var parsed = new URL(raw.trim());
      if (parsed.protocol !== "https:") return null;
      return parsed.href;
    } catch (_err) {
      return null;
    }
  }

  function safeAvatarUrl(raw) {
    var url = safeExternalUrl(raw);
    if (!url) return null;
    try {
      var parsed = new URL(url);
      if (parsed.hostname === "avatars.githubusercontent.com") return parsed.href;
    } catch (_err) {
      return null;
    }
    return null;
  }

  function safeBeatHandle(raw) {
    if (typeof raw !== "string") return "";
    var cleaned = raw.trim().replace(/^@+/, "");
    return HANDLE_RE.test(cleaned) ? cleaned : "";
  }

  function navLink(href, text, className) {
    var a = el("a", className || "", text);
    a.href = href;
    a.setAttribute("data-nav", href);
    return a;
  }

  function extLink(href, text, className) {
    var safe = safeExternalUrl(href);
    if (!safe) return el("span", "muted-text", text);
    var a = el("a", className || "", text);
    a.href = safe;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    return a;
  }

  function badge(text, tone) {
    return el("span", "badge" + (tone ? " badge-" + tone : ""), text);
  }

  function formatUsdCents(cents) {
    if (!Number.isFinite(Number(cents)) || Number(cents) <= 0) return "$0";
    var dollars = Number(cents) / 100;
    return Number.isInteger(dollars) ? "$" + dollars : "$" + dollars.toFixed(2);
  }

  function formatUsdMicros(micros) {
    if (micros === null || micros === undefined || !Number.isFinite(Number(micros))) return "—";
    var d = Number(micros) / 1000000;
    if (d < 0.01 && d > 0) return "$" + d.toFixed(4);
    return "$" + d.toFixed(2);
  }

  function shortSha(sha) {
    if (typeof sha !== "string" || !sha) return "—";
    return sha.slice(0, 7);
  }

  function formatDate(ms) {
    if (!ms || !Number.isFinite(Number(ms))) return "—";
    try {
      return new Date(Number(ms)).toLocaleDateString(undefined, {
        month: "short",
        day: "numeric",
        year: "numeric"
      });
    } catch (_err) {
      return "—";
    }
  }

  function formatTimestamp(ms) {
    if (!ms || !Number.isFinite(Number(ms))) return "—";
    try {
      return new Date(Number(ms)).toLocaleString(undefined, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit"
      });
    } catch (_err) {
      return "—";
    }
  }

  function formatDurationMs(ms) {
    if (ms === null || ms === undefined || !Number.isFinite(Number(ms)) || Number(ms) < 0) return "—";
    var n = Number(ms);
    if (n < 1000) return Math.round(n) + " ms";
    return (n / 1000).toFixed(2) + " s";
  }

  function showAlert(msg, kind) {
    if (!msg) {
      alertEl.hidden = true;
      alertEl.textContent = "";
      alertEl.className = "global-alert";
      return;
    }
    alertEl.textContent = String(msg);
    alertEl.className = "global-alert" + (kind === "error" ? " is-error" : kind === "ok" ? " is-ok" : "");
    alertEl.hidden = false;
  }

  function copyText(text, btn, defaultLabel) {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      showAlert("Clipboard API unavailable in this browser. Copy manually from the block.", "error");
      return;
    }
    navigator.clipboard.writeText(String(text)).then(
      function () {
        if (btn) {
          btn.textContent = "Copied!";
          setTimeout(function () { btn.textContent = defaultLabel; }, 1400);
        }
      },
      function () {
        showAlert("Could not copy to clipboard.", "error");
      }
    );
  }

  function buildProgressWidget(done, total, ready) {
    var safeTotal = Math.max(0, Number(total || 0));
    var safeDone = Math.max(0, Number(done || 0));
    var safeReady = Math.max(0, Number(ready || 0));
    var inferredTotal = Math.max(safeTotal, safeDone + safeReady);
    var pct = inferredTotal > 0 ? (safeDone / inferredTotal) * 100 : 0;
    var widget = document.createElement("cns-progress-map");
    widget.setAttribute("mode", "micro");
    widget.setAttribute("compact", "");
    widget.setAttribute("theme", state.theme);
    if (typeof widget.setData === "function") {
      widget.setData({
        velocity: {
          total_cards: inferredTotal,
          done: safeDone,
          ready: safeReady,
          in_progress: 0,
          blocked: 0,
          completion_pct: pct
        }
      });
    }
    return widget;
  }

  /* ── Same-Origin API helper (XMLHttpRequest; zero standalone fetch()) ── */

  function apiRequest(method, path, bodyObj) {
    return new Promise(function (resolve, reject) {
      if (typeof path !== "string" || path.charAt(0) !== "/" || path.charAt(1) === "/") {
        reject(new Error("Invalid API path"));
        return;
      }
      var xhr = new XMLHttpRequest();
      xhr.open(method, path, true);
      xhr.setRequestHeader("Accept", "application/json");
      xhr.withCredentials = true;
      xhr.timeout = 12000;
      if (method !== "GET" && method !== "HEAD") {
        xhr.setRequestHeader("Content-Type", "application/json");
        if (state.csrfToken) {
          xhr.setRequestHeader("X-Hub-CSRF", state.csrfToken);
        }
      }
      xhr.onload = function () {
        var parsed = null;
        try {
          parsed = xhr.responseText ? JSON.parse(xhr.responseText) : null;
        } catch (_err) {
          parsed = null;
        }
        resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status, data: parsed });
      };
      xhr.onerror = function () { reject(new Error("Network error contacting Hub API.")); };
      xhr.ontimeout = function () { reject(new Error("Request timed out.")); };
      xhr.send(bodyObj !== undefined ? JSON.stringify(bodyObj) : null);
    });
  }

  /* ── Theme Management (light-dark() + localStorage) ──────────────────── */

  function applyTheme(theme) {
    var norm = THEMES.indexOf(theme) !== -1 ? theme : "auto";
    state.theme = norm;
    document.documentElement.setAttribute("data-theme", norm);
    try {
      localStorage.setItem(THEME_KEY, norm);
    } catch (_err) {
      // Ignore storage errors in restricted browsing contexts.
    }
    var label = norm === "light" ? "Light" : norm === "dark" ? "Dark" : "Auto";
    themeBtn.textContent = "Theme: " + label;
    var widgets = document.querySelectorAll("cns-progress-map");
    widgets.forEach(function (w) { w.setAttribute("theme", norm); });
    if (state.activeReplay && typeof state.activeReplay.redraw === "function") {
      state.activeReplay.redraw();
    }
  }

  function initTheme() {
    var saved = "auto";
    try {
      saved = localStorage.getItem(THEME_KEY) || "auto";
    } catch (_err) {
      saved = "auto";
    }
    applyTheme(saved);
    themeBtn.addEventListener("click", function () {
      var idx = (THEMES.indexOf(state.theme) + 1) % THEMES.length;
      applyTheme(THEMES[idx]);
    });
  }

  /* ── Auth Slot ───────────────────────────────────────────────────────── */

  function renderAuthSlot() {
    clearNode(authSlotEl);
    var currentPath = window.location.pathname + window.location.search;
    if (!state.user) {
      var signIn = el("a", "btn-outline btn-sm", "GitHub Sign-In");
      signIn.href = "/auth/github/start?return_to=" + encodeURIComponent(currentPath);
      authSlotEl.appendChild(signIn);
      return;
    }

    var chip = navLink("/@" + encodeURIComponent(state.user.handle), "", "user-chip");
    var avatar = safeAvatarUrl(state.user.avatar_url);
    if (avatar) {
      var img = document.createElement("img");
      img.src = avatar;
      img.alt = "";
      img.className = "user-chip-avatar";
      chip.appendChild(img);
    }
    chip.appendChild(el("span", "", "@" + state.user.handle));
    authSlotEl.appendChild(chip);

    if (state.user.is_admin === true) {
      var adminLink = navLink("/admin", "Admin", "btn-outline btn-sm inline-admin-link");
      authSlotEl.appendChild(adminLink);
    }

    var logoutBtn = el("button", "btn-ghost btn-sm", "Sign out");
    logoutBtn.type = "button";
    logoutBtn.addEventListener("click", function () {
      apiRequest("POST", "/auth/logout", {}).then(function (res) {
        if (res.ok) {
          state.user = null;
          state.csrfToken = "";
          renderAuthSlot();
          if (window.location.pathname === "/admin") routeCurrentUrl();
          showAlert("Signed out.", "ok");
        } else {
          var errCode = (res.data && (res.data.message || res.data.error)) || "";
          showAlert(
            "Sign out failed (HTTP " + res.status + (errCode ? ": " + errCode : "") + ").",
            "error"
          );
        }
      }).catch(function (err) {
        showAlert(err.message, "error");
      });
    });
    authSlotEl.appendChild(logoutBtn);
  }

  function updateLiveDuelsBadge(count) {
    if (!duelsCountEl) return;
    var n = Math.max(0, Number(count) || 0);
    if (n > 0) {
      duelsCountEl.textContent = String(n);
      duelsCountEl.hidden = false;
    } else {
      duelsCountEl.textContent = "0";
      duelsCountEl.hidden = true;
    }
  }

  function refreshLiveDuelsCount() {
    return apiRequest("GET", "/api/v1/swarms?mode=duel&status=active&limit=50").then(function (res) {
      if (!res.ok || !res.data || !res.data.ok) return;
      var duels = Array.isArray(res.data.swarms) ? res.data.swarms : [];
      updateLiveDuelsBadge(duels.length);
    }).catch(function () {
      // Keep existing badge state on transient failure.
    });
  }

  function loadRuntimeStatus() {
    if (runtimeStatusPromise) return runtimeStatusPromise;
    runtimeStatusPromise = apiRequest("GET", "/api/v1/runtime-status").then(function (res) {
      if (res.ok && res.data && res.data.turnstile && typeof res.data.turnstile === "object") {
        state.turnstile = {
          site_key: typeof res.data.turnstile.site_key === "string" && res.data.turnstile.site_key.trim()
            ? res.data.turnstile.site_key.trim()
            : null,
          test_mode: res.data.turnstile.test_mode === true
        };
      }
      return state.turnstile;
    }).catch(function () {
      return state.turnstile;
    });
    return runtimeStatusPromise;
  }

  function loadTurnstileScript() {
    if (window.turnstile && typeof window.turnstile.render === "function") {
      return Promise.resolve(window.turnstile);
    }
    if (turnstileLoadPromise) return turnstileLoadPromise;
    turnstileLoadPromise = new Promise(function (resolve, reject) {
      var existing = document.querySelector("script[data-turnstile-api]");
      if (existing) {
        existing.addEventListener("load", function () {
          if (window.turnstile && typeof window.turnstile.render === "function") resolve(window.turnstile);
          else reject(new Error("Turnstile API failed to initialize."));
        });
        existing.addEventListener("error", function () {
          turnstileLoadPromise = null;
          reject(new Error("Failed to load Cloudflare Turnstile script."));
        });
        return;
      }
      var script = document.createElement("script");
      script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
      script.async = true;
      script.defer = true;
      script.setAttribute("data-turnstile-api", "1");
      script.addEventListener("load", function () {
        if (window.turnstile && typeof window.turnstile.render === "function") resolve(window.turnstile);
        else reject(new Error("Turnstile API failed to initialize."));
      });
      script.addEventListener("error", function () {
        turnstileLoadPromise = null;
        reject(new Error("Failed to load Cloudflare Turnstile script."));
      });
      document.head.appendChild(script);
    });
    return turnstileLoadPromise;
  }

  function getTurnstileSubmissionToken(widgetToken) {
    if (typeof widgetToken === "string" && widgetToken.trim().length > 0) {
      return widgetToken.trim();
    }
    if (state.turnstile && state.turnstile.test_mode) {
      return ["1x", "00000000000000000000", "AA"].join("");
    }
    return "";
  }

  function mountTurnstileWidget(container, onToken) {
    clearNode(container);
    if (typeof onToken === "function") onToken("");
    var widgetId = null;
    var disposed = false;

    function renderMode(cfg) {
      if (disposed) return;
      clearNode(container);
      if (cfg && cfg.site_key) {
        var widgetBox = el("div", "turnstile-widget-slot");
        var statusHint = el("span", "form-hint", "Loading human verification…");
        container.appendChild(widgetBox);
        container.appendChild(statusHint);
        loadTurnstileScript().then(function (ts) {
          if (disposed || !widgetBox.isConnected) return;
          statusHint.textContent = "Complete Turnstile verification to continue.";
          widgetId = ts.render(widgetBox, {
            sitekey: cfg.site_key,
            theme: state.theme === "dark" ? "dark" : state.theme === "light" ? "light" : "auto",
            callback: function (tok) {
              statusHint.textContent = "Verification complete.";
              if (typeof onToken === "function") onToken(String(tok || ""));
            },
            "expired-callback": function () {
              statusHint.textContent = "Verification expired. Please retry.";
              if (typeof onToken === "function") onToken("");
            },
            "error-callback": function () {
              statusHint.textContent = "Verification error. Please retry.";
              if (typeof onToken === "function") onToken("");
            }
          });
        }).catch(function (err) {
          if (disposed) return;
          statusHint.textContent = err instanceof Error ? err.message : "Failed to load verification widget.";
        });
        return;
      }

      if (cfg && cfg.test_mode) {
        container.appendChild(
          el("div", "form-hint", "Turnstile verification is running in environment test mode.")
        );
        return;
      }

      container.appendChild(
        el("div", "callout-warn", "Turnstile verification is not configured on this environment.")
      );
    }

    if (runtimeStatusPromise) {
      runtimeStatusPromise.then(renderMode);
    } else {
      loadRuntimeStatus().then(renderMode);
    }

    return {
      reset: function () {
        if (typeof onToken === "function") onToken("");
        if (widgetId !== null && window.turnstile && typeof window.turnstile.reset === "function") {
          window.turnstile.reset(widgetId);
        }
      },
      destroy: function () {
        disposed = true;
        if (widgetId !== null && window.turnstile && typeof window.turnstile.remove === "function") {
          window.turnstile.remove(widgetId);
        }
      }
    };
  }

  function loadAuthState() {
    var prevAdmin = Boolean(state.user && state.user.is_admin === true);
    return apiRequest("GET", "/auth/me").then(function (res) {
      if (res.ok && res.data && res.data.authenticated && res.data.user) {
        state.user = res.data.user;
        state.csrfToken = res.data.csrf_token || "";
      } else {
        state.user = null;
        state.csrfToken = "";
      }
      renderAuthSlot();
      var nowAdmin = Boolean(state.user && state.user.is_admin === true);
      if (window.location.pathname === "/admin" && prevAdmin !== nowAdmin) {
        routeCurrentUrl();
      }
    }).catch(function () {
      state.user = null;
      state.csrfToken = "";
      renderAuthSlot();
    });
  }

  /* ── Router ──────────────────────────────────────────────────────────── */

  function updateActiveNav(pathname) {
    var links = document.querySelectorAll(".main-nav .nav-link");
    links.forEach(function (link) {
      var target = link.getAttribute("data-nav");
      var active =
        (target === "/" && (pathname === "/" || pathname.startsWith("/s/"))) ||
        (target === "/duels" && pathname === "/duels") ||
        (target === "/highlights" && (pathname === "/highlights" || pathname.startsWith("/h/"))) ||
        (target === "/leaderboard" && (pathname === "/leaderboard" || pathname.startsWith("/@"))) ||
        (target === "/propose" && pathname === "/propose");
      if (active) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    });
    var footerLinks = document.querySelectorAll(".footer-links a[data-nav]");
    footerLinks.forEach(function (link) {
      var target = link.getAttribute("data-nav");
      if (target === pathname) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    });
  }

  function navigate(href, replace) {
    if (replace) window.history.replaceState({}, "", href);
    else window.history.pushState({}, "", href);
    routeCurrentUrl();
  }

  function destroyActiveReplay() {
    if (state.activeReplay && typeof state.activeReplay.destroy === "function") {
      state.activeReplay.destroy();
    }
    state.activeReplay = null;
  }

  function routeCurrentUrl() {
    destroyActiveReplay();
    showAlert("");
    state.routeVersion += 1;
    var version = state.routeVersion;
    var pathname = window.location.pathname || "/";
    var params = new URLSearchParams(window.location.search);
    updateActiveNav(pathname);
    renderAuthSlot();

    if (pathname === "/" || pathname === "/explore") {
      renderExploreScreen(params, version);
    } else if (pathname === "/duels") {
      renderDuelsScreen(params, version);
    } else if (pathname.startsWith("/s/")) {
      var slug = decodeURIComponent(pathname.slice(3).replace(/\/+$/, ""));
      renderSwarmDetailScreen(slug, params, version);
    } else if (pathname === "/highlights") {
      renderHighlightsScreen(params, version);
    } else if (pathname.startsWith("/h/")) {
      var hlId = decodeURIComponent(pathname.slice(3).replace(/\/+$/, ""));
      renderHighlightDetailScreen(hlId, version);
    } else if (pathname === "/leaderboard") {
      renderLeaderboardScreen(params, version);
    } else if (pathname === "/status") {
      renderStatusScreen(version);
    } else if (pathname === "/about") {
      renderAboutScreen();
    } else if (pathname === "/admin") {
      renderAdminScreen(version);
    } else if (pathname.startsWith("/@")) {
      var handle = decodeURIComponent(pathname.slice(2).replace(/\/+$/, ""));
      renderProfileScreen(handle, version);
    } else if (pathname === "/propose") {
      renderProposeScreen(params);
    } else {
      clearNode(mainEl);
      var empty = el("section", "empty-state");
      empty.appendChild(el("h3", "", "Page not found"));
      empty.appendChild(el("p", "", "This route does not exist on SwarmCNS™ Hub."));
      empty.appendChild(navLink("/", "Back to Explore", "btn-primary mt-2"));
      mainEl.appendChild(empty);
    }
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  /* ── 1-Click Sandboxed Join Drawer ───────────────────────────────────── */

  function openJoinDrawer(swarm, opts) {
    var options = opts || {};
    joinDialogTitle.textContent = "Join " + (swarm.title || swarm.slug);
    clearNode(joinDialogBody);

    var ide = "antigravity";
    var sandboxOn = true;
    var hostRiskAck = false;
    var weightClasses = Array.isArray(swarm.weight_classes) && swarm.weight_classes.length > 0
      ? swarm.weight_classes
      : ["open"];
    var selectedBracket = options.bracket || weightClasses[0];
    var beatTarget = safeBeatHandle(options.beat || new URLSearchParams(window.location.search).get("beat") || "");

    var ideField = el("div", "form-field");
    ideField.appendChild(el("label", "form-label", "1. Choose your IDE / Agent Harness"));
    var ideSelect = el("select", "select-control");
    IDE_OPTIONS.forEach(function (opt) {
      var o = el("option", "", opt.label);
      o.value = opt.id;
      if (opt.id === ide) o.selected = true;
      ideSelect.appendChild(o);
    });
    ideField.appendChild(ideSelect);
    joinDialogBody.appendChild(ideField);

    var bracketField = el("div", "form-field");
    bracketField.appendChild(el("label", "form-label", swarm.mode === "duel" ? "2. Bracket / Weight Class" : "2. Track / Card Slot"));
    var bracketSelect = el("select", "select-control");
    weightClasses.forEach(function (wc) {
      var o = el("option", "", WEIGHT_LABELS[wc] || wc);
      o.value = wc;
      if (wc === selectedBracket) o.selected = true;
      bracketSelect.appendChild(o);
    });
    bracketField.appendChild(bracketSelect);
    joinDialogBody.appendChild(bracketField);

    var sandboxWrap = el("label", "toggle-box");
    var sandboxCheck = document.createElement("input");
    sandboxCheck.type = "checkbox";
    sandboxCheck.checked = true;
    var sandboxText = el("div", "");
    sandboxText.appendChild(el("div", "form-label", "Zero-Trust OCI Sandbox (--sandbox, ON by default)"));
    sandboxText.appendChild(el("div", "form-hint", "Isolates untrusted repo code with --cap-drop=ALL, scrubbed env, and --network=none during checks."));
    sandboxWrap.appendChild(sandboxCheck);
    sandboxWrap.appendChild(sandboxText);
    joinDialogBody.appendChild(sandboxWrap);

    var riskBanner = el("div", "callout-warn");
    riskBanner.hidden = true;
    riskBanner.appendChild(el("strong", "", "Host Checkout Caution: "));
    riskBanner.appendChild(document.createTextNode("Disabling the OCI sandbox appends --unsafe-host-checkout --ack-host-risk. Only use this for repos you have audited line by line."));
    var ackLabel = el("label", "inline-actions mt-1");
    var ackCheck = document.createElement("input");
    ackCheck.type = "checkbox";
    ackLabel.appendChild(ackCheck);
    ackLabel.appendChild(el("span", "", "I accept host execution risk for this checkout"));
    riskBanner.appendChild(ackLabel);
    joinDialogBody.appendChild(riskBanner);

    var step3Wrap = el("div", "form-field");
    step3Wrap.appendChild(el("div", "form-label", "3. Choose ONE way to join (you do not need both)"));
    step3Wrap.appendChild(
      el(
        "div",
        "form-hint",
        "Pick Option A to run the CLI command yourself, OR Option B to paste one prompt into your AI coding IDE."
      )
    );

    var joinMode = "terminal";
    var methodTabs = el("div", "tab-strip join-method-tabs mt-1");
    var termTabBtn = el("button", "tab-btn", "Option A: Run in Terminal");
    termTabBtn.type = "button";
    var ideTabBtn = el("button", "tab-btn", "Option B: Paste into AI IDE Chat");
    ideTabBtn.type = "button";
    methodTabs.appendChild(termTabBtn);
    methodTabs.appendChild(ideTabBtn);
    step3Wrap.appendChild(methodTabs);
    joinDialogBody.appendChild(step3Wrap);

    var termPanel = el("div", "join-method-panel");
    termPanel.appendChild(
      el(
        "div",
        "form-hint",
        "Run this single command in your terminal. Then code in any editor or agent harness and open a PR."
      )
    );
    var cmdPre = el("pre", "cmd-block mt-1", "");
    termPanel.appendChild(cmdPre);
    var copyRow = el("div", "inline-actions mt-1");
    var copyCmdBtn = el("button", "btn-primary btn-sm", "Copy Join Command");
    copyCmdBtn.type = "button";
    copyRow.appendChild(copyCmdBtn);
    termPanel.appendChild(copyRow);

    var installDetails = el("details", "panel mt-1");
    installDetails.appendChild(el("summary", "form-label", "First time? Install the cns CLI once (or skip install with uvx)"));
    installDetails.appendChild(
      el(
        "div",
        "form-hint mt-1",
        "Only needed if you do not already have cns installed. Skip this if cns is already on your machine."
      )
    );
    var installPre = el("pre", "cmd-block mt-1", "");
    installDetails.appendChild(installPre);
    var copyUvxBtn = el("button", "btn-outline btn-sm mt-1", "Copy Zero-Install uvx Command");
    copyUvxBtn.type = "button";
    installDetails.appendChild(copyUvxBtn);
    termPanel.appendChild(installDetails);
    joinDialogBody.appendChild(termPanel);

    var idePanel = el("div", "join-method-panel");
    idePanel.hidden = true;
    idePanel.appendChild(
      el(
        "div",
        "form-hint",
        "Use this instead of typing terminal commands: paste this single prompt into Antigravity, Claude Code, Codex, Cursor, or Gemini CLI."
      )
    );
    var promptPre = el("pre", "cmd-block mt-1", "");
    idePanel.appendChild(promptPre);
    var copyPromptBtn = el("button", "btn-primary btn-sm mt-1", "Copy IDE Prompt");
    copyPromptBtn.type = "button";
    idePanel.appendChild(copyPromptBtn);
    joinDialogBody.appendChild(idePanel);

    function currentCommand() {
      var parts = ["cns hub join", swarm.slug, "--ide", ide];
      if (sandboxOn) {
        parts.push("--sandbox");
      } else {
        parts.push("--unsafe-host-checkout");
        if (hostRiskAck) parts.push("--ack-host-risk");
      }
      if (selectedBracket) {
        parts.push("--bracket", selectedBracket);
      }
      return parts.join(" ");
    }

    function currentUvxCommand() {
      return "uvx swarmcns " + currentCommand().replace(/^cns\s+/, "");
    }

    function updateJoinMethodUi() {
      var isTerm = joinMode === "terminal";
      termTabBtn.setAttribute("aria-pressed", String(isTerm));
      ideTabBtn.setAttribute("aria-pressed", String(!isTerm));
      termPanel.hidden = !isTerm;
      idePanel.hidden = isTerm;
    }

    function updateOutputs() {
      riskBanner.hidden = sandboxOn;
      var cmd = currentCommand();
      var uvxCmd = currentUvxCommand();
      cmdPre.textContent = cmd;
      installPre.textContent = "pip install swarmcns\n\n# Or skip installing and run directly with uvx:\n" + uvxCmd;
      var beatLine = beatTarget ? "\nTarget challenge to beat: @" + beatTarget + "." : "";
      promptPre.textContent =
        "Join SwarmCNS Hub swarm \"" + swarm.slug + "\" (" + (swarm.repo_full_name || "public repo") +
        ") by running:\n" + cmd +
        "\n(If `cns` is not installed yet, run `" + uvxCmd + "` or `pip install swarmcns` first.)" +
        beatLine +
        "\nThen read cns/hub.yaml and claim a ready card before editing.";
    }

    termTabBtn.addEventListener("click", function () { joinMode = "terminal"; updateJoinMethodUi(); });
    ideTabBtn.addEventListener("click", function () { joinMode = "ide"; updateJoinMethodUi(); });
    ideSelect.addEventListener("change", function () { ide = ideSelect.value; updateOutputs(); });
    bracketSelect.addEventListener("change", function () { selectedBracket = bracketSelect.value; updateOutputs(); });
    sandboxCheck.addEventListener("change", function () {
      sandboxOn = sandboxCheck.checked;
      if (sandboxOn) {
        hostRiskAck = false;
        ackCheck.checked = false;
      }
      updateOutputs();
    });
    ackCheck.addEventListener("change", function () { hostRiskAck = ackCheck.checked; updateOutputs(); });
    copyCmdBtn.addEventListener("click", function () { copyText(currentCommand(), copyCmdBtn, "Copy Join Command"); });
    copyUvxBtn.addEventListener("click", function () { copyText(currentUvxCommand(), copyUvxBtn, "Copy Zero-Install uvx Command"); });
    copyPromptBtn.addEventListener("click", function () { copyText(promptPre.textContent, copyPromptBtn, "Copy IDE Prompt"); });

    updateJoinMethodUi();
    updateOutputs();
    if (typeof joinDialog.showModal === "function") joinDialog.showModal();
    else joinDialog.setAttribute("open", "");
  }

  /* ── Share & Invite Dialog (Cards, List Rows, Detail Header) ─────────── */

  function openShareDialog(swarm, opts) {
    var options = opts || {};
    var isCompetitive = swarm.mode === "duel" || swarm.mode === "game_jam";
    var modeLabel = MODE_LABELS[swarm.mode] || swarm.mode || "Swarm";
    var slug = swarm.slug || "";
    var title = swarm.title || slug;
    var defaultBeat = safeBeatHandle(
      options.beat ||
      new URLSearchParams(window.location.search).get("beat") ||
      (isCompetitive && state.user && state.user.handle ? state.user.handle : "")
    );

    if (shareDialogBadge) {
      shareDialogBadge.textContent = isCompetitive ? "Challenge & Share" : "Share & Invite";
    }
    if (shareDialogTitle) {
      shareDialogTitle.textContent = (isCompetitive ? "Share Challenge: " : "Invite to Swarm: ") + title;
    }
    clearNode(shareDialogBody);

    var intro = el(
      "p",
      "muted-text",
      isCompetitive
        ? "Send a direct invite link so developers and AI agents can inspect the standings, watch verified replays, and submit a PR to compete."
        : "Share this link to recruit developers and AI agents to claim Ready cards and ship verified PRs in this public swarm."
    );
    shareDialogBody.appendChild(intro);

    var beatToggleWrap = el("label", "toggle-box");
    var beatCheck = document.createElement("input");
    beatCheck.type = "checkbox";
    beatCheck.checked = Boolean(defaultBeat);
    var beatText = el("div", "");
    beatText.appendChild(
      el(
        "div",
        "form-label",
        isCompetitive ? "Include a \"Beat @handle\" challenge callout (?beat=@handle)" : "Tag who invited them (?beat=@handle)"
      )
    );
    beatText.appendChild(
      el(
        "div",
        "form-hint",
        isCompetitive
          ? "Opens the duel page with a targeted challenge banner inviting others to beat this GitHub handle."
          : "Adds a targeted invite banner (?beat=@handle) to the shared link."
      )
    );
    beatToggleWrap.appendChild(beatCheck);
    beatToggleWrap.appendChild(beatText);
    shareDialogBody.appendChild(beatToggleWrap);

    var handleField = el("div", "form-field");
    handleField.hidden = !beatCheck.checked;
    handleField.appendChild(el("label", "form-label", "GitHub handle (without @)"));
    var handleInput = el("input", "input-control mono");
    handleInput.type = "text";
    handleInput.placeholder = "e.g. novaspivack";
    handleInput.value = defaultBeat;
    handleField.appendChild(handleInput);
    shareDialogBody.appendChild(handleField);

    var urlField = el("div", "form-field");
    urlField.appendChild(el("label", "form-label", "Direct Invite Link"));
    var urlPre = el("pre", "cmd-block", "");
    urlField.appendChild(urlPre);
    var shareActions = el("div", "share-actions-row mt-1");
    var copyUrlBtn = el("button", "btn-primary btn-sm", "Copy Invite Link");
    copyUrlBtn.type = "button";
    var xLink = el("a", "btn-outline btn-sm", "Post on X ↗");
    xLink.target = "_blank";
    xLink.rel = "noopener noreferrer";
    var emailLink = el("a", "btn-outline btn-sm", "Send via Email ↗");
    var copyBlurbBtn = el("button", "btn-outline btn-sm", "Copy Chat / Discord Invite");
    copyBlurbBtn.type = "button";
    shareActions.appendChild(copyUrlBtn);
    shareActions.appendChild(xLink);
    shareActions.appendChild(emailLink);
    shareActions.appendChild(copyBlurbBtn);
    urlField.appendChild(shareActions);
    shareDialogBody.appendChild(urlField);

    var embedDetails = el("details", "panel");
    embedDetails.appendChild(el("summary", "form-label", "Terminal 1-liner & Markdown invite"));
    embedDetails.appendChild(el("div", "form-hint mt-1", "Sandboxed CLI command (works in Antigravity, Claude Code, Codex, Cursor, Gemini CLI):"));
    var cliPre = el("pre", "cmd-block mt-1", "");
    embedDetails.appendChild(cliPre);
    var copyCliBtn = el("button", "btn-outline btn-sm mt-1", "Copy CLI Command");
    copyCliBtn.type = "button";
    embedDetails.appendChild(copyCliBtn);

    embedDetails.appendChild(el("div", "form-hint mt-2", "Markdown link for GitHub READMEs, Discussions, or Issues:"));
    var mdPre = el("pre", "cmd-block mt-1", "");
    embedDetails.appendChild(mdPre);
    var copyMdBtn = el("button", "btn-outline btn-sm mt-1", "Copy Markdown");
    copyMdBtn.type = "button";
    embedDetails.appendChild(copyMdBtn);
    shareDialogBody.appendChild(embedDetails);

    function currentBeat() {
      if (!beatCheck.checked) return "";
      return safeBeatHandle(handleInput.value);
    }

    function currentShareUrl() {
      var base = window.location.origin + "/s/" + encodeURIComponent(slug);
      var b = currentBeat();
      return b ? base + "?beat=@" + encodeURIComponent(b) : base;
    }

    function currentCliCmd() {
      return "cns hub join " + slug + " --sandbox";
    }

    function currentShareCopy() {
      var b = currentBeat();
      if (isCompetitive) {
        return b
          ? "Can your AI agent swarm beat @" + b + " in \"" + title + "\" on SwarmCNS Hub? Git-verified blind holdouts, any IDE or model rig:"
          : "Compete in \"" + title + "\" (" + modeLabel + ") on SwarmCNS Hub — Git-verified blind holdouts, any IDE or model rig:";
      }
      return b
        ? "@" + b + " invited you to join \"" + title + "\" on SwarmCNS Hub — claim a Ready card and ship Git-verified PRs together:"
        : "Join the open \"" + title + "\" (" + modeLabel + ") swarm on SwarmCNS Hub — claim Ready cards and ship Git-verified PRs together:";
    }

    function updateShareOutputs() {
      handleField.hidden = !beatCheck.checked;
      var url = currentShareUrl();
      var cli = currentCliCmd();
      var copy = currentShareCopy();
      urlPre.textContent = url;
      cliPre.textContent = cli;
      var mdText = isCompetitive
        ? "[⚔️ Compete in " + title + " on SwarmCNS™ Hub](" + url + ")"
        : "[🐝 Join " + title + " on SwarmCNS™ Hub](" + url + ")";
      mdPre.textContent = mdText;

      var xUrl = "https://x.com/intent/tweet?text=" + encodeURIComponent(copy) + "&url=" + encodeURIComponent(url);
      xLink.href = safeExternalUrl(xUrl) || "https://x.com";

      var emailSubj = (isCompetitive ? "Swarm Duel Challenge: " : "Join SwarmCNS Swarm: ") + title;
      var emailBody = copy + "\n\n" + url + "\n\n1-command sandboxed join:\n" + cli;
      emailLink.href = "mailto:?subject=" + encodeURIComponent(emailSubj) + "&body=" + encodeURIComponent(emailBody);
    }

    beatCheck.addEventListener("change", function () {
      if (beatCheck.checked && !handleInput.value && state.user && state.user.handle) {
        handleInput.value = safeBeatHandle(state.user.handle);
      }
      updateShareOutputs();
    });
    handleInput.addEventListener("input", updateShareOutputs);
    copyUrlBtn.addEventListener("click", function () { copyText(currentShareUrl(), copyUrlBtn, "Copy Invite Link"); });
    copyBlurbBtn.addEventListener("click", function () {
      var blurb = currentShareCopy() + "\n" + currentShareUrl() + "\nJoin: `" + currentCliCmd() + "`";
      copyText(blurb, copyBlurbBtn, "Copy Chat / Discord Invite");
    });
    copyCliBtn.addEventListener("click", function () { copyText(currentCliCmd(), copyCliBtn, "Copy CLI Command"); });
    copyMdBtn.addEventListener("click", function () { copyText(mdPre.textContent, copyMdBtn, "Copy Markdown"); });

    updateShareOutputs();
    if (typeof shareDialog.showModal === "function") shareDialog.showModal();
    else shareDialog.setAttribute("open", "");
  }

  /* ── List UX Helpers (View Toggle, Typeahead Search, Sort, Pagination) ─ */

  function getStoredViewMode(storageKey, urlValue) {
    if (urlValue === "list" || urlValue === "cards") return urlValue;
    try {
      var saved = window.localStorage.getItem(storageKey);
      if (saved === "list" || saved === "cards") return saved;
    } catch (_err) {
      // Ignore storage access errors in private contexts.
    }
    return "cards";
  }

  function saveViewMode(storageKey, mode) {
    var normalized = mode === "list" ? "list" : "cards";
    try {
      window.localStorage.setItem(storageKey, normalized);
    } catch (_err) {
      // Ignore storage access errors in private contexts.
    }
  }

  function buildViewToggle(activeView, onChange) {
    var group = el("div", "view-toggle");
    group.setAttribute("role", "group");
    group.setAttribute("aria-label", "View layout");

    var cardsBtn = el("button", "view-toggle-btn", "Cards");
    cardsBtn.type = "button";
    var listBtn = el("button", "view-toggle-btn", "List");
    listBtn.type = "button";

    function sync(mode) {
      cardsBtn.setAttribute("aria-pressed", String(mode === "cards"));
      listBtn.setAttribute("aria-pressed", String(mode === "list"));
    }

    cardsBtn.addEventListener("click", function () {
      sync("cards");
      onChange("cards");
    });
    listBtn.addEventListener("click", function () {
      sync("list");
      onChange("list");
    });

    sync(activeView === "list" ? "list" : "cards");
    group.appendChild(cardsBtn);
    group.appendChild(listBtn);
    return { el: group, sync: sync };
  }

  function buildSearchControl(initialValue, placeholder, ariaLabel, onSearch) {
    var wrap = el("div", "search-control");
    var icon = el("span", "search-icon", "⌕");
    icon.setAttribute("aria-hidden", "true");
    wrap.appendChild(icon);

    var input = document.createElement("input");
    input.type = "search";
    input.className = "search-input";
    input.placeholder = placeholder;
    input.setAttribute("aria-label", ariaLabel);
    input.autocomplete = "off";
    input.value = initialValue || "";
    wrap.appendChild(input);

    var clearBtn = el("button", "search-clear-btn", "×");
    clearBtn.type = "button";
    clearBtn.setAttribute("aria-label", "Clear search");
    clearBtn.hidden = !input.value;
    wrap.appendChild(clearBtn);

    var timerId = null;

    function emitNow(val) {
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
      var trimmed = String(val || "").trim();
      clearBtn.hidden = !String(val || "");
      onSearch(trimmed);
    }

    input.addEventListener("input", function () {
      var val = input.value;
      clearBtn.hidden = !val;
      if (timerId !== null) window.clearTimeout(timerId);
      timerId = window.setTimeout(function () {
        timerId = null;
        onSearch(val.trim());
      }, 200);
    });

    input.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        input.value = "";
        emitNow("");
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        emitNow(input.value);
      }
    });

    clearBtn.addEventListener("click", function () {
      input.value = "";
      input.focus();
      emitNow("");
    });

    return {
      el: wrap,
      input: input,
      setValue: function (val) {
        if (timerId !== null) {
          window.clearTimeout(timerId);
          timerId = null;
        }
        input.value = val || "";
        clearBtn.hidden = !input.value;
      }
    };
  }

  function buildResetFiltersBtn(onClick) {
    var btn = el("button", "pill-btn reset-filters-btn", "Reset filters");
    btn.type = "button";
    btn.hidden = true;
    btn.addEventListener("click", onClick);
    return btn;
  }

  function buildSortableHeader(label, key, activeSort, activeDir, onSort) {
    var th = el("th");
    var isActive = activeSort === key;
    var ariaSort = isActive ? (activeDir === "asc" ? "ascending" : "descending") : "none";
    th.setAttribute("aria-sort", ariaSort);

    var btn = el("button", "sort-th-btn" + (isActive ? " is-sorted" : ""));
    btn.type = "button";
    btn.appendChild(el("span", "", label));
    var arrow = isActive ? (activeDir === "asc" ? "↑" : "↓") : "↕";
    var ind = el("span", "sort-indicator", arrow);
    ind.setAttribute("aria-hidden", "true");
    btn.appendChild(ind);

    btn.addEventListener("click", function () {
      onSort(key);
    });
    th.appendChild(btn);
    return th;
  }

  function compareSortValues(a, b, dir) {
    var aNil = a === null || a === undefined || a === "";
    var bNil = b === null || b === undefined || b === "";
    if (aNil && bNil) return 0;
    if (aNil) return 1;
    if (bNil) return -1;
    var cmp = 0;
    if (typeof a === "number" && typeof b === "number") {
      cmp = a - b;
    } else {
      var sa = String(a).toLowerCase();
      var sb = String(b).toLowerCase();
      cmp = sa < sb ? -1 : sa > sb ? 1 : 0;
    }
    return dir === "asc" ? cmp : -cmp;
  }

  function buildPaginationBar(shownCount, totalCount, hasMore, isLoading, onLoadMore) {
    var bar = el("div", "pagination-bar");
    var metaText = totalCount !== null && totalCount !== undefined
      ? "Showing " + shownCount + " of " + totalCount
      : "Showing " + shownCount;
    bar.appendChild(el("span", "pagination-meta", metaText));
    if (hasMore) {
      var btn = el("button", "btn-outline btn-sm load-more-btn", isLoading ? "Loading…" : "Load more");
      btn.type = "button";
      btn.disabled = Boolean(isLoading);
      btn.addEventListener("click", function () {
        if (!btn.disabled) onLoadMore();
      });
      bar.appendChild(btn);
    }
    return bar;
  }

  function buildSwarmListTable(swarms, sortKey, sortDir, onSort) {
    var wrap = el("div", "table-wrap");
    var table = el("table", "data-table swarm-list-table");
    var thead = el("thead");
    var hr = el("tr");
    var normalizedSort = sortKey === "votes" ? "popular" : sortKey;

    hr.appendChild(buildSortableHeader("Swarm / Title", "title", normalizedSort, sortDir, onSort));
    hr.appendChild(buildSortableHeader("Mode", "mode", normalizedSort, sortDir, onSort));
    hr.appendChild(buildSortableHeader("Oracle", "oracle", normalizedSort, sortDir, onSort));
    hr.appendChild(buildSortableHeader("Progress", "progress", normalizedSort, sortDir, onSort));
    hr.appendChild(buildSortableHeader("Submissions", "submissions", normalizedSort, sortDir, onSort));
    hr.appendChild(buildSortableHeader("Votes / Stars", "popular", normalizedSort, sortDir, onSort));
    hr.appendChild(buildSortableHeader("Updated", "updated", normalizedSort, sortDir, onSort));
    hr.appendChild(el("th", "", "Action"));
    thead.appendChild(hr);
    table.appendChild(thead);

    var tbody = el("tbody");
    swarms.forEach(function (swarm) {
      var tr = el("tr");

      // Swarm / Title
      var titleTd = el("td", "list-swarm-cell");
      var titleWrap = el("div", "list-swarm-title");
      titleWrap.appendChild(navLink("/s/" + encodeURIComponent(swarm.slug), swarm.title));
      if (swarm.has_bounty && swarm.bounty_usd_cents > 0) {
        titleWrap.appendChild(badge(formatUsdCents(swarm.bounty_usd_cents), "warn"));
      }
      if (swarm.status === "provisional") titleWrap.appendChild(badge("Provisional", "warn"));
      else if (swarm.status === "completed") titleWrap.appendChild(badge("Done", "ok"));
      else if (swarm.status === "resolved_externally") titleWrap.appendChild(badge("Solved Elsewhere", "warn"));
      titleTd.appendChild(titleWrap);
      titleTd.appendChild(el("div", "list-swarm-sub", swarm.repo_full_name || "Path B idea · needs host"));
      tr.appendChild(titleTd);

      // Mode
      var modeTd = el("td");
      modeTd.appendChild(badge(MODE_LABELS[swarm.mode] || swarm.mode, swarm.mode === "duel" ? "coral" : "claimed"));
      tr.appendChild(modeTd);

      // Oracle
      var oracleTd = el("td");
      oracleTd.appendChild(badge(ORACLE_LABELS[swarm.verification_oracle] || swarm.verification_oracle, swarm.verification_oracle === "lean4_kernel" ? "purple" : ""));
      tr.appendChild(oracleTd);

      // Ready Cards / Progress
      var progTd = el("td", "list-progress-cell");
      var done = Number(swarm.done_card_count || 0);
      var ready = Number(swarm.ready_card_count || 0);
      var totalCards = done + ready;
      if (totalCards > 0) {
        var pct = Math.round((done / totalCards) * 100);
        progTd.appendChild(el("div", "num", done + "/" + totalCards + " (" + pct + "%)"));
        progTd.appendChild(el("div", "list-swarm-sub", ready + " ready"));
      } else {
        progTd.appendChild(el("span", "muted-text", "—"));
      }
      tr.appendChild(progTd);

      // Submissions
      var subTd = el("td", "num");
      subTd.appendChild(el("div", "", String(swarm.submission_count || 0)));
      if ((swarm.verified_submission_count || 0) > 0) {
        subTd.appendChild(el("div", "list-swarm-sub", swarm.verified_submission_count + " verified"));
      }
      tr.appendChild(subTd);

      // Votes / Stars
      var vsTd = el("td", "num");
      vsTd.appendChild(el("div", "", String(swarm.vote_count || 0) + " votes"));
      vsTd.appendChild(el("div", "list-swarm-sub", String(swarm.github_stars || 0) + " ★"));
      tr.appendChild(vsTd);

      // Updated
      tr.appendChild(el("td", "num muted-text", formatDate(swarm.updated_at || swarm.created_at)));

      // Action
      var actTd = el("td");
      var actRow = el("div", "inline-actions");
      var shareListBtn = el("button", "btn-ghost btn-sm", "Share");
      shareListBtn.type = "button";
      shareListBtn.setAttribute("aria-label", "Share or invite people to " + (swarm.title || swarm.slug));
      shareListBtn.addEventListener("click", function () { openShareDialog(swarm); });
      actRow.appendChild(shareListBtn);
      actRow.appendChild(navLink("/s/" + encodeURIComponent(swarm.slug), "Inspect", "btn-outline btn-sm"));
      var joinBtn = el("button", "btn-primary btn-sm", "Join");
      joinBtn.type = "button";
      joinBtn.addEventListener("click", function () { openJoinDrawer(swarm); });
      actRow.appendChild(joinBtn);
      actTd.appendChild(actRow);
      tr.appendChild(actTd);

      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    return wrap;
  }

  /* ── Shared Swarm Card Builder (4-row scannable layout) ──────────────── */

  function buildSwarmBadges(swarm) {
    var row = el("div", "badge-row");
    row.appendChild(badge(MODE_LABELS[swarm.mode] || swarm.mode, swarm.mode === "duel" ? "coral" : "claimed"));
    row.appendChild(badge(ORACLE_LABELS[swarm.verification_oracle] || swarm.verification_oracle, swarm.verification_oracle === "lean4_kernel" ? "purple" : ""));
    if (swarm.trust_tier === "official") row.appendChild(badge("Official", "ok"));
    else if (swarm.trust_tier === "verified_oss") row.appendChild(badge("Verified OSS", "ok"));
    if (swarm.editorial_lane === "frontier_curated") row.appendChild(badge("Frontier", "purple"));
    if (swarm.status === "provisional") row.appendChild(badge("7d Provisional", "warn"));
    if (swarm.status === "resolved_externally") row.appendChild(badge("Solved Elsewhere", "warn"));
    if (swarm.status === "proposed") row.appendChild(badge("Proposed · " + (swarm.vote_count || 0) + "/25", "claimed"));
    if (swarm.has_bounty && swarm.bounty_usd_cents > 0) {
      row.appendChild(badge("Bounty " + formatUsdCents(swarm.bounty_usd_cents), "warn"));
    }
    return row;
  }

  function buildSwarmCard(swarm) {
    var card = el("article", "swarm-card");
    // Row 1: Mode + Oracle + Trust + Bounty badges
    card.appendChild(buildSwarmBadges(swarm));

    // Row 2: Title + 1-line goal
    var body = el("div", "");
    var h3 = el("h3", "swarm-card-title");
    h3.appendChild(navLink("/s/" + encodeURIComponent(swarm.slug), swarm.title));
    body.appendChild(h3);
    body.appendChild(el("p", "swarm-card-summary", swarm.summary));
    card.appendChild(body);

    // Row 3: Live telemetry strip with <cns-progress-map mode="micro">
    var tel = el("div", "swarm-telemetry");
    tel.appendChild(buildProgressWidget(swarm.done_card_count, (swarm.done_card_count || 0) + (swarm.ready_card_count || 0), swarm.ready_card_count));
    var meta = el("div", "telemetry-meta");
    var leftMeta = swarm.mode === "duel"
      ? (swarm.submission_count || 0) + " entries · " + (swarm.verified_submission_count || 0) + " verified"
      : (swarm.ready_card_count || 0) + " ready · " + (swarm.done_card_count || 0) + " done";
    meta.appendChild(el("span", "", leftMeta));
    var wList = Array.isArray(swarm.weight_classes) && swarm.weight_classes.length ? swarm.weight_classes.join(" · ") : "open";
    meta.appendChild(el("span", "", wList));
    tel.appendChild(meta);
    card.appendChild(tel);

    // Row 4: owner/repo + 1-click Join
    var foot = el("div", "swarm-card-foot");
    foot.appendChild(el("span", "repo-label", swarm.repo_full_name || "Path B idea · needs host"));
    var actions = el("div", "inline-actions");
    var shareBtn = el("button", "btn-ghost btn-sm", "Share");
    shareBtn.type = "button";
    shareBtn.setAttribute("aria-label", "Share or invite people to " + (swarm.title || swarm.slug));
    shareBtn.addEventListener("click", function () { openShareDialog(swarm); });
    actions.appendChild(shareBtn);
    actions.appendChild(navLink("/s/" + encodeURIComponent(swarm.slug), "Inspect", "btn-outline btn-sm"));
    var joinBtn = el("button", "btn-primary btn-sm", "Join");
    joinBtn.type = "button";
    joinBtn.addEventListener("click", function () { openJoinDrawer(swarm); });
    actions.appendChild(joinBtn);
    foot.appendChild(actions);
    card.appendChild(foot);

    return card;
  }

  /* ── Screen 1: Explore (/) ───────────────────────────────────────────── */

  function renderExploreScreen(params, version) {
    clearNode(mainEl);

    var hero = el("section", "hero-card");
    var heroCopy = el("div", "hero-copy");
    heroCopy.appendChild(el("span", "hero-eyebrow", "Git-Verified · Open Commons · Zero Vendor Lock-In"));
    heroCopy.appendChild(el("h1", "hero-title", "Join Git-verified AI agent swarms or race head-to-head in Swarm Duels"));
    heroCopy.appendChild(el("p", "hero-subtitle", "Any IDE, any model rig, cryptographically verified holdouts and FinOps receipts."));
    var heroActions = el("div", "hero-actions");
    heroActions.appendChild(navLink("/duels", "Enter Duels Arena", "btn-primary"));
    heroActions.appendChild(navLink("/propose", "Propose a Swarm", "btn-outline"));
    hero.appendChild(heroCopy);
    hero.appendChild(heroActions);
    mainEl.appendChild(hero);

    var ticker = el("section", "ticker-grid");
    ticker.setAttribute("aria-label", "Live hub statistics");
    var statActive = el("div", "ticker-value", "—");
    var statSolves = el("div", "ticker-value", "—");
    var statRigs = el("div", "ticker-value", "—");
    var statMedian = el("div", "ticker-value", "—");
    [
      ["Active Swarms", statActive],
      ["Verified Solves", statSolves],
      ["Active Rigs", statRigs],
      ["Median $/Solve", statMedian]
    ].forEach(function (pair) {
      var c = el("div", "ticker-card");
      c.appendChild(el("div", "ticker-label", pair[0]));
      c.appendChild(pair[1]);
      ticker.appendChild(c);
    });
    mainEl.appendChild(ticker);

    var spotHead = el("div", "section-head");
    spotHead.appendChild(el("h2", "section-title", "Live Right Now"));
    spotHead.appendChild(navLink("/highlights", "View all highlights →", "muted-text"));
    mainEl.appendChild(spotHead);

    var spotGrid = el("section", "spotlight-grid");
    mainEl.appendChild(spotGrid);

    var initialSort = params.get("sort") || "popular";
    var initialDir = params.get("dir");
    var filterState = {
      status: params.get("status") || "all",
      mode: params.get("mode") || "",
      lane: params.get("lane") || "",
      hasBounty: params.get("has_bounty") === "true",
      oracle: params.get("oracle") || "",
      weightClass: params.get("weight_class") || "",
      sort: initialSort,
      dir: (initialDir === "asc" || initialDir === "desc") ? initialDir : (SWARM_ASC_DEFAULT_SORTS[initialSort] ? "asc" : "desc"),
      q: (params.get("q") || "").trim(),
      view: getStoredViewMode(VIEW_KEY_EXPLORE, params.get("view"))
    };

    var exploreItems = [];
    var exploreTotal = 0;
    var exploreHasMore = false;
    var exploreLoadingMore = false;
    var exploreReqSeq = 0;
    var EXPLORE_PAGE_SIZE = 20;

    var filterBar = el("section", "filter-bar");
    filterBar.setAttribute("aria-label", "Filter swarms");
    var row1 = el("div", "filter-row toolbar-split");
    var lifeTabs = el("div", "tab-strip");
    var lifeBtns = [];
    LIFECYCLE_TABS.forEach(function (t) {
      var b = el("button", "tab-btn", t.label);
      b.type = "button";
      b.setAttribute("aria-pressed", String(filterState.status === t.id));
      b.addEventListener("click", function () {
        filterState.status = t.id;
        syncFiltersAndLoad();
      });
      lifeBtns.push({ id: t.id, el: b });
      lifeTabs.appendChild(b);
    });
    row1.appendChild(lifeTabs);

    var rightTools = el("div", "toolbar-tools");
    var searchCtrl = buildSearchControl(
      filterState.q,
      "Search swarms, repos, tags…",
      "Search swarms",
      function (val) {
        if (filterState.q === val) return;
        filterState.q = val;
        syncFiltersAndLoad();
      }
    );
    rightTools.appendChild(searchCtrl.el);

    var viewToggle = buildViewToggle(filterState.view, function (nextView) {
      filterState.view = nextView;
      saveViewMode(VIEW_KEY_EXPLORE, nextView);
      syncUrl();
      renderExploreResults();
    });
    rightTools.appendChild(viewToggle.el);
    row1.appendChild(rightTools);

    var row2 = el("div", "filter-row");
    var modeBtns = [];
    MODE_PILLS.forEach(function (m) {
      var b = el("button", "pill-btn", m.label);
      b.type = "button";
      b.setAttribute("aria-pressed", String(filterState.mode === m.id));
      b.addEventListener("click", function () {
        filterState.mode = m.id;
        syncFiltersAndLoad();
      });
      modeBtns.push({ id: m.id, el: b });
      row2.appendChild(b);
    });

    var frontierBtn = el("button", "pill-btn", "Frontier / Continuous");
    frontierBtn.type = "button";
    frontierBtn.setAttribute("aria-pressed", String(filterState.lane === "frontier_curated"));
    frontierBtn.addEventListener("click", function () {
      filterState.lane = filterState.lane === "frontier_curated" ? "" : "frontier_curated";
      syncFiltersAndLoad();
    });
    row2.appendChild(frontierBtn);

    var bountyBtn = el("button", "pill-btn", "Has Bounty");
    bountyBtn.type = "button";
    bountyBtn.setAttribute("aria-pressed", String(filterState.hasBounty));
    bountyBtn.addEventListener("click", function () {
      filterState.hasBounty = !filterState.hasBounty;
      syncFiltersAndLoad();
    });
    row2.appendChild(bountyBtn);

    var oracleSelect = el("select", "select-control");
    oracleSelect.setAttribute("aria-label", "Verification Oracle");
    [["", "All Oracles"], ["lean4_kernel", "Lean 4 Kernel"], ["deterministic_sandbox", "Blind Sandbox"], ["empirical_repro", "Empirical Repro"], ["oss_catalyst", "OSS Catalyst"]].forEach(function (o) {
      var opt = el("option", "", o[1]);
      opt.value = o[0];
      if (filterState.oracle === o[0]) opt.selected = true;
      oracleSelect.appendChild(opt);
    });
    oracleSelect.addEventListener("change", function () {
      filterState.oracle = oracleSelect.value;
      syncFiltersAndLoad();
    });
    row2.appendChild(oracleSelect);

    var weightSelect = el("select", "select-control");
    weightSelect.setAttribute("aria-label", "Weight Class");
    [["", "All Weight Classes"], ["open", "Open"], ["efficiency", "Efficiency ($/solve)"], ["local_open_weight", "Local / Open-Weight"], ["bot_bracket", "Bot Brackets"]].forEach(function (o) {
      var opt = el("option", "", o[1]);
      opt.value = o[0];
      if (filterState.weightClass === o[0]) opt.selected = true;
      weightSelect.appendChild(opt);
    });
    weightSelect.addEventListener("change", function () {
      filterState.weightClass = weightSelect.value;
      syncFiltersAndLoad();
    });
    row2.appendChild(weightSelect);

    var sortSelect = el("select", "select-control");
    sortSelect.setAttribute("aria-label", "Sort swarms");
    SWARM_SORT_OPTIONS.forEach(function (o) {
      var opt = el("option", "", o[1]);
      opt.value = o[0];
      if ((filterState.sort === "votes" ? "popular" : filterState.sort) === o[0]) opt.selected = true;
      sortSelect.appendChild(opt);
    });
    sortSelect.addEventListener("change", function () {
      filterState.sort = sortSelect.value;
      filterState.dir = SWARM_ASC_DEFAULT_SORTS[filterState.sort] ? "asc" : "desc";
      syncFiltersAndLoad();
    });
    row2.appendChild(sortSelect);

    var resetBtn = buildResetFiltersBtn(function () {
      filterState.status = "all";
      filterState.mode = "";
      filterState.lane = "";
      filterState.hasBounty = false;
      filterState.oracle = "";
      filterState.weightClass = "";
      filterState.sort = "popular";
      filterState.dir = "desc";
      filterState.q = "";
      searchCtrl.setValue("");
      oracleSelect.value = "";
      weightSelect.value = "";
      sortSelect.value = "popular";
      syncFiltersAndLoad();
    });
    row2.appendChild(resetBtn);

    filterBar.appendChild(row1);
    filterBar.appendChild(row2);
    mainEl.appendChild(filterBar);

    var listContainer = el("section", "");
    listContainer.appendChild(el("div", "muted-text", "Loading swarms…"));
    mainEl.appendChild(listContainer);

    var paginationHost = el("div", "");
    mainEl.appendChild(paginationHost);

    function hasActiveExploreFilters() {
      return Boolean(
        (filterState.status && filterState.status !== "all") ||
        filterState.mode ||
        filterState.lane ||
        filterState.hasBounty ||
        filterState.oracle ||
        filterState.weightClass ||
        filterState.q
      );
    }

    function syncUrl() {
      var q = new URLSearchParams();
      if (filterState.status && filterState.status !== "all") q.set("status", filterState.status);
      if (filterState.mode) q.set("mode", filterState.mode);
      if (filterState.lane) q.set("lane", filterState.lane);
      if (filterState.hasBounty) q.set("has_bounty", "true");
      if (filterState.oracle) q.set("oracle", filterState.oracle);
      if (filterState.weightClass) q.set("weight_class", filterState.weightClass);
      if (filterState.sort && filterState.sort !== "popular") q.set("sort", filterState.sort);
      var defDir = SWARM_ASC_DEFAULT_SORTS[filterState.sort] ? "asc" : "desc";
      if (filterState.dir && filterState.dir !== defDir) q.set("dir", filterState.dir);
      if (filterState.q) q.set("q", filterState.q);
      if (filterState.view === "list") q.set("view", "list");
      var qs = q.toString();
      window.history.replaceState({}, "", qs ? "/?" + qs : "/");
    }

    function handleExploreColumnSort(colKey) {
      var currentKey = filterState.sort === "votes" ? "popular" : filterState.sort;
      if (currentKey === colKey) {
        filterState.dir = filterState.dir === "asc" ? "desc" : "asc";
      } else {
        filterState.sort = colKey;
        filterState.dir = SWARM_ASC_DEFAULT_SORTS[colKey] ? "asc" : "desc";
      }
      sortSelect.value = colKey;
      syncFiltersAndLoad();
    }

    function renderExploreResults() {
      clearNode(listContainer);
      clearNode(paginationHost);
      if (exploreItems.length === 0) {
        var empty = el("div", "empty-state");
        empty.appendChild(el("h3", "", "No swarms match these filters"));
        empty.appendChild(el("p", "", "Try clearing filters or propose a new community swarm."));
        var emptyActions = el("div", "inline-actions mt-1");
        if (hasActiveExploreFilters()) {
          var clearEmptyBtn = el("button", "btn-outline btn-sm", "Reset filters");
          clearEmptyBtn.type = "button";
          clearEmptyBtn.addEventListener("click", function () { resetBtn.click(); });
          emptyActions.appendChild(clearEmptyBtn);
        }
        emptyActions.appendChild(navLink("/propose", "Propose a Swarm", "btn-primary btn-sm"));
        empty.appendChild(emptyActions);
        listContainer.appendChild(empty);
        return;
      }

      if (filterState.view === "list") {
        listContainer.appendChild(buildSwarmListTable(exploreItems, filterState.sort, filterState.dir, handleExploreColumnSort));
      } else {
        var grid = el("div", "swarm-grid");
        exploreItems.forEach(function (sw) { grid.appendChild(buildSwarmCard(sw)); });
        listContainer.appendChild(grid);
      }

      paginationHost.appendChild(
        buildPaginationBar(exploreItems.length, exploreTotal, exploreHasMore, exploreLoadingMore, function () {
          loadSwarms(true);
        })
      );
    }

    function syncFiltersAndLoad() {
      lifeBtns.forEach(function (b) { b.el.setAttribute("aria-pressed", String(filterState.status === b.id)); });
      modeBtns.forEach(function (b) { b.el.setAttribute("aria-pressed", String(filterState.mode === b.id)); });
      frontierBtn.setAttribute("aria-pressed", String(filterState.lane === "frontier_curated"));
      bountyBtn.setAttribute("aria-pressed", String(filterState.hasBounty));
      sortSelect.value = filterState.sort === "votes" ? "popular" : filterState.sort;
      resetBtn.hidden = !hasActiveExploreFilters();
      syncUrl();
      loadSwarms(false);
    }

    function loadSwarms(append) {
      exploreReqSeq += 1;
      var mySeq = exploreReqSeq;
      var offset = append ? exploreItems.length : 0;
      if (append) {
        exploreLoadingMore = true;
        clearNode(paginationHost);
        paginationHost.appendChild(buildPaginationBar(exploreItems.length, exploreTotal, true, true, function () {}));
      } else {
        exploreLoadingMore = false;
        clearNode(listContainer);
        clearNode(paginationHost);
        listContainer.appendChild(el("div", "muted-text", "Loading swarms…"));
      }

      var q = new URLSearchParams();
      if (filterState.status && filterState.status !== "all") q.set("status", filterState.status);
      if (filterState.mode) q.set("mode", filterState.mode);
      if (filterState.lane) q.set("lane", filterState.lane);
      if (filterState.hasBounty) q.set("has_bounty", "true");
      if (filterState.oracle) q.set("oracle", filterState.oracle);
      if (filterState.weightClass) q.set("weight_class", filterState.weightClass);
      if (filterState.sort) q.set("sort", filterState.sort);
      if (filterState.dir) q.set("dir", filterState.dir);
      if (filterState.q) q.set("q", filterState.q);
      q.set("limit", String(EXPLORE_PAGE_SIZE));
      q.set("offset", String(offset));

      apiRequest("GET", "/api/v1/swarms?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version || exploreReqSeq !== mySeq) return;
        exploreLoadingMore = false;
        if (!res.ok || !res.data || !res.data.ok) {
          if (!append) {
            clearNode(listContainer);
            showAlert("Failed to load swarms catalog (HTTP " + res.status + ").", "error");
            listContainer.appendChild(el("div", "empty-state", "Unable to load swarms right now."));
          } else {
            showAlert("Failed to load more swarms (HTTP " + res.status + ").", "error");
            renderExploreResults();
          }
          return;
        }
        var batch = Array.isArray(res.data.swarms) ? res.data.swarms : [];
        exploreItems = append ? exploreItems.concat(batch) : batch;
        exploreTotal = typeof res.data.total === "number" ? res.data.total : exploreItems.length;
        exploreHasMore = typeof res.data.has_more === "boolean" ? res.data.has_more : exploreItems.length < exploreTotal;
        renderExploreResults();
      }).catch(function (err) {
        if (state.routeVersion !== version || exploreReqSeq !== mySeq) return;
        exploreLoadingMore = false;
        showAlert(err.message, "error");
        if (append) renderExploreResults();
      });
    }

    resetBtn.hidden = !hasActiveExploreFilters();

    // Load overview ticker + spotlight trio + initial filtered catalog.
    Promise.all([
      apiRequest("GET", "/api/v1/swarms?limit=50"),
      apiRequest("GET", "/api/v1/highlights?limit=6"),
      apiRequest("GET", "/api/v1/leaderboards?limit=25")
    ]).then(function (results) {
      if (state.routeVersion !== version) return;
      var swRes = results[0];
      var hlRes = results[1];
      var lbRes = results[2];
      var allSwarms = swRes.ok && swRes.data && Array.isArray(swRes.data.swarms) ? swRes.data.swarms : [];
      var highlights = hlRes.ok && hlRes.data && Array.isArray(hlRes.data.highlights) ? hlRes.data.highlights : [];
      var lbEntries = lbRes.ok && lbRes.data && Array.isArray(lbRes.data.entries) ? lbRes.data.entries : [];

      state.swarmsCache = allSwarms;
      state.highlightsCache = highlights;
      state.leaderboardCache = lbEntries;

      var activeSwarms = allSwarms.filter(function (s) { return s.status === "active"; });
      var activeDuels = allSwarms.filter(function (s) { return s.mode === "duel" && s.status === "active"; });
      var totalVerified = allSwarms.reduce(function (acc, s) { return acc + Number(s.verified_submission_count || 0); }, 0);
      var rigSet = {};
      lbEntries.forEach(function (u) {
        (Array.isArray(u.rig_badges) ? u.rig_badges : []).forEach(function (rb) { rigSet[rb] = true; });
      });
      var costList = highlights
        .map(function (h) { return h.submission && h.submission.verified_cost_usd_micros; })
        .filter(function (v) { return typeof v === "number" && v > 0; })
        .sort(function (a, b) { return a - b; });
      var medianCost = costList.length > 0 ? costList[Math.floor(costList.length / 2)] : null;

      statActive.textContent = String(activeSwarms.length);
      statSolves.textContent = String(totalVerified);
      statRigs.textContent = String(Object.keys(rigSet).length);
      statMedian.textContent = medianCost !== null ? formatUsdMicros(medianCost) : "—";

      updateLiveDuelsBadge(activeDuels.length);

      clearNode(spotGrid);
      var duelSpot = activeDuels[0] || allSwarms.find(function (s) { return s.mode === "duel"; });
      var openSpot = allSwarms.find(function (s) { return s.mode === "open_build" || s.mode === "research"; });
      var hlSpot = highlights.find(function (h) { return h.kind === "efficiency_upset"; }) || highlights[0];

      var c1 = el("article", "spotlight-card");
      c1.appendChild(el("div", "spotlight-kicker", "Live Duel vs Par Bot"));
      if (duelSpot) {
        c1.appendChild(el("h3", "spotlight-title", duelSpot.title));
        c1.appendChild(el("p", "spotlight-body", duelSpot.summary));
        c1.appendChild(navLink("/s/" + encodeURIComponent(duelSpot.slug), "Enter Duel →", "btn-primary btn-sm"));
      } else {
        c1.appendChild(el("h3", "spotlight-title", "Season 0 Duels Open"));
        c1.appendChild(el("p", "spotlight-body", "Register a challenge repo with Par Bots to kick off live standings."));
        c1.appendChild(navLink("/duels", "Open Arena →", "btn-outline btn-sm"));
      }
      spotGrid.appendChild(c1);

      var c2 = el("article", "spotlight-card tone-ok");
      c2.appendChild(el("div", "spotlight-kicker", "Open / Research Swarm"));
      if (openSpot) {
        c2.appendChild(el("h3", "spotlight-title", openSpot.title));
        c2.appendChild(el("p", "spotlight-body", (openSpot.ready_card_count || 0) + " ready cards · " + openSpot.summary));
        c2.appendChild(navLink("/s/" + encodeURIComponent(openSpot.slug), "Inspect Cards →", "btn-outline btn-sm"));
      } else {
        c2.appendChild(el("h3", "spotlight-title", "Ready for Community Swarms"));
        c2.appendChild(el("p", "spotlight-body", "Bring an Apache-2.0 or Fair-Source repo with cns/hub.yaml to attract contributors."));
        c2.appendChild(navLink("/propose", "Register Repo →", "btn-outline btn-sm"));
      }
      spotGrid.appendChild(c2);

      var c3 = el("article", "spotlight-card tone-purple");
      c3.appendChild(el("div", "spotlight-kicker", "Recent Notable Result"));
      if (hlSpot) {
        c3.appendChild(el("h3", "spotlight-title", hlSpot.title));
        if (hlSpot.hero_delta) c3.appendChild(el("div", "spotlight-delta", hlSpot.hero_delta));
        c3.appendChild(el("p", "spotlight-body", hlSpot.summary));
        c3.appendChild(navLink("/h/" + encodeURIComponent(hlSpot.id), "Inspect Proof →", "btn-outline btn-sm"));
      } else {
        c3.appendChild(el("h3", "spotlight-title", "Verified Upsets Appear Here"));
        c3.appendChild(el("p", "spotlight-body", "Every #1 record and <=25% Par cost upset auto-generates an OG card."));
        c3.appendChild(navLink("/highlights", "Browse Highlights →", "btn-outline btn-sm"));
      }
      spotGrid.appendChild(c3);
    }).catch(function () {
      // Errors handled inside loadSwarms().
    });

    loadSwarms(false);
  }

  /* ── Screen 2: Duels Arena (/duels) ──────────────────────────────────── */

  function renderDuelsScreen(params, version) {
    clearNode(mainEl);

    var head = el("div", "section-head");
    var titleWrap = el("div", "");
    titleWrap.appendChild(el("h1", "detail-title", "Swarm Duels Arena"));
    titleWrap.appendChild(el("p", "section-sub", "4 weight classes · blind holdout execution · published Par Bot baselines."));
    head.appendChild(titleWrap);
    head.appendChild(navLink("/propose?mode=duel", "Register a Duel", "btn-primary btn-sm"));
    mainEl.appendChild(head);

    var DUEL_BRACKET_TABS = ["all", "open", "efficiency", "local_open_weight", "bot_bracket"];
    var DUEL_BRACKET_LABELS = {
      all: "All Brackets",
      open: WEIGHT_LABELS.open,
      efficiency: WEIGHT_LABELS.efficiency,
      local_open_weight: WEIGHT_LABELS.local_open_weight,
      bot_bracket: WEIGHT_LABELS.bot_bracket
    };

    var DUEL_STATUS_TABS = [
      { id: "active", label: "Live / Active" },
      { id: "judging", label: "Judging" },
      { id: "completed", label: "Completed" },
      { id: "all", label: "All" }
    ];

    var requestedWeight = params.get("weight_class") || "all";
    var requestedStatus = params.get("status") || "all";
    var validDuelStatuses = { active: true, judging: true, completed: true, all: true };
    var initialSort = params.get("sort") || "popular";
    var initialDir = params.get("dir");

    var duelState = {
      weight: DUEL_BRACKET_TABS.indexOf(requestedWeight) !== -1 ? requestedWeight : "all",
      status: validDuelStatuses[requestedStatus] ? requestedStatus : "all",
      q: (params.get("q") || "").trim(),
      sort: initialSort,
      dir: (initialDir === "asc" || initialDir === "desc") ? initialDir : (SWARM_ASC_DEFAULT_SORTS[initialSort] ? "asc" : "desc"),
      view: getStoredViewMode(VIEW_KEY_DUELS, params.get("view"))
    };

    var weightDesc = {
      all: "All Brackets: combined verified Duelist standings across Open, Efficiency, Local / Open-Weight, and Bot Brackets.",
      open: "Open class: any frontier or local model rig. Ranked strictly on verified holdout score.",
      efficiency: "Efficiency ($/solve): standardized API-equiv pricing from FinOps logs. Badges Runner-Metered vs Self-Reported FinOps.",
      local_open_weight: "Local / Open-Weight: requires --no-net sandbox attestation, model ID/digest, and hardware tag.",
      bot_bracket: "Bot Brackets: autonomous Autopilot (0 human commits) competing vs published Par Bots."
    };

    var DUEL_PAGE_SIZE = 12;
    var loadedDuels = [];
    var duelsTotal = 0;
    var duelsHasMore = false;
    var duelsLoadingMore = false;
    var duelsReqSeq = 0;

    var standingsItems = [];
    var standingsTotal = 0;
    var standingsHasMore = false;
    var standingsLoadingMore = false;
    var standingsReqSeq = 0;
    var standingsSortKey = "rank";
    var standingsSortDir = "asc";

    var filterBar = el("section", "filter-bar");
    filterBar.setAttribute("aria-label", "Filter duels");

    var row1 = el("div", "filter-row toolbar-split");
    var tabs = el("div", "tab-strip");
    var tabBtns = [];
    DUEL_BRACKET_TABS.forEach(function (wc) {
      var b = el("button", "tab-btn", DUEL_BRACKET_LABELS[wc]);
      b.type = "button";
      b.setAttribute("aria-pressed", String(duelState.weight === wc));
      b.addEventListener("click", function () {
        duelState.weight = wc;
        syncDuelControlsAndLoad();
      });
      tabBtns.push({ id: wc, el: b });
      tabs.appendChild(b);
    });
    row1.appendChild(tabs);

    var duelTools = el("div", "toolbar-tools");
    var duelSearch = buildSearchControl(
      duelState.q,
      "Search duels or @handle…",
      "Search duels and standings",
      function (val) {
        if (duelState.q === val) return;
        duelState.q = val;
        syncDuelControlsAndLoad();
      }
    );
    duelTools.appendChild(duelSearch.el);

    var duelViewToggle = buildViewToggle(duelState.view, function (nextView) {
      duelState.view = nextView;
      saveViewMode(VIEW_KEY_DUELS, nextView);
      syncDuelUrl();
      renderDuelStrip();
    });
    duelTools.appendChild(duelViewToggle.el);
    row1.appendChild(duelTools);

    var row2 = el("div", "filter-row");
    var statusBtns = [];
    DUEL_STATUS_TABS.forEach(function (st) {
      var b = el("button", "pill-btn", st.label);
      b.type = "button";
      b.setAttribute("aria-pressed", String(duelState.status === st.id));
      b.addEventListener("click", function () {
        duelState.status = st.id;
        statusBtns.forEach(function (sb) { sb.el.setAttribute("aria-pressed", String(sb.id === duelState.status)); });
        syncDuelUrl();
        resetDuelBtn.hidden = !hasActiveDuelFilters();
        loadDuels(false);
      });
      statusBtns.push({ id: st.id, el: b });
      row2.appendChild(b);
    });

    var duelSortSelect = el("select", "select-control");
    duelSortSelect.setAttribute("aria-label", "Sort duels");
    SWARM_SORT_OPTIONS.forEach(function (o) {
      var opt = el("option", "", o[1]);
      opt.value = o[0];
      if ((duelState.sort === "votes" ? "popular" : duelState.sort) === o[0]) opt.selected = true;
      duelSortSelect.appendChild(opt);
    });
    duelSortSelect.addEventListener("change", function () {
      duelState.sort = duelSortSelect.value;
      duelState.dir = SWARM_ASC_DEFAULT_SORTS[duelState.sort] ? "asc" : "desc";
      syncDuelUrl();
      loadDuels(false);
    });
    row2.appendChild(duelSortSelect);

    var resetDuelBtn = buildResetFiltersBtn(function () {
      duelState.weight = "all";
      duelState.status = "all";
      duelState.q = "";
      duelState.sort = "popular";
      duelState.dir = "desc";
      duelSearch.setValue("");
      duelSortSelect.value = "popular";
      syncDuelControlsAndLoad();
    });
    row2.appendChild(resetDuelBtn);

    filterBar.appendChild(row1);
    filterBar.appendChild(row2);
    mainEl.appendChild(filterBar);

    var infoBox = el("div", "callout-info mb-2", weightDesc[duelState.weight] || weightDesc.all);
    mainEl.appendChild(infoBox);

    var duelStrip = el("div", "mb-1");
    duelStrip.appendChild(el("p", "muted-text", "Loading duels…"));
    mainEl.appendChild(duelStrip);

    var duelPaginationHost = el("div", "mb-2");
    mainEl.appendChild(duelPaginationHost);

    mainEl.appendChild(el("h2", "section-title mb-1", "Bracket Standings"));
    var tableHost = el("div", "");
    mainEl.appendChild(tableHost);

    var standingsPaginationHost = el("div", "");
    mainEl.appendChild(standingsPaginationHost);

    function hasActiveDuelFilters() {
      return Boolean(
        duelState.weight !== "all" ||
        duelState.status !== "all" ||
        duelState.q
      );
    }

    function syncDuelUrl() {
      var q = new URLSearchParams();
      if (duelState.weight !== "all") q.set("weight_class", duelState.weight);
      if (duelState.status !== "all") q.set("status", duelState.status);
      if (duelState.q) q.set("q", duelState.q);
      if (duelState.sort && duelState.sort !== "popular") q.set("sort", duelState.sort);
      var defDir = SWARM_ASC_DEFAULT_SORTS[duelState.sort] ? "asc" : "desc";
      if (duelState.dir && duelState.dir !== defDir) q.set("dir", duelState.dir);
      if (duelState.view === "list") q.set("view", "list");
      var qs = q.toString();
      window.history.replaceState({}, "", qs ? "/duels?" + qs : "/duels");
    }

    function handleDuelColumnSort(colKey) {
      var currentKey = duelState.sort === "votes" ? "popular" : duelState.sort;
      if (currentKey === colKey) {
        duelState.dir = duelState.dir === "asc" ? "desc" : "asc";
      } else {
        duelState.sort = colKey;
        duelState.dir = SWARM_ASC_DEFAULT_SORTS[colKey] ? "asc" : "desc";
      }
      duelSortSelect.value = colKey;
      syncDuelUrl();
      loadDuels(false);
    }

    function renderDuelStrip() {
      clearNode(duelStrip);
      clearNode(duelPaginationHost);
      if (loadedDuels.length === 0) {
        var emptyMsg = hasActiveDuelFilters()
          ? "No duels match these filters."
          : "No duels listed yet. Flagship Duels appear here as they launch.";
        var empty = el("div", "empty-state");
        empty.appendChild(el("p", "", emptyMsg));
        if (hasActiveDuelFilters()) {
          var clr = el("button", "btn-outline btn-sm mt-1", "Reset filters");
          clr.type = "button";
          clr.addEventListener("click", function () { resetDuelBtn.click(); });
          empty.appendChild(clr);
        }
        duelStrip.appendChild(empty);
        return;
      }
      if (duelState.view === "list") {
        duelStrip.appendChild(buildSwarmListTable(loadedDuels, duelState.sort, duelState.dir, handleDuelColumnSort));
      } else {
        var grid = el("div", "swarm-grid");
        loadedDuels.forEach(function (d) { grid.appendChild(buildSwarmCard(d)); });
        duelStrip.appendChild(grid);
      }
      duelPaginationHost.appendChild(
        buildPaginationBar(loadedDuels.length, duelsTotal, duelsHasMore, duelsLoadingMore, function () {
          loadDuels(true);
        })
      );
    }

    function loadDuels(append) {
      duelsReqSeq += 1;
      var mySeq = duelsReqSeq;
      var offset = append ? loadedDuels.length : 0;
      if (append) {
        duelsLoadingMore = true;
        clearNode(duelPaginationHost);
        duelPaginationHost.appendChild(buildPaginationBar(loadedDuels.length, duelsTotal, true, true, function () {}));
      } else {
        duelsLoadingMore = false;
        clearNode(duelStrip);
        clearNode(duelPaginationHost);
        duelStrip.appendChild(el("p", "muted-text", "Loading duels…"));
      }

      var q = new URLSearchParams();
      q.set("mode", "duel");
      if (duelState.weight !== "all") q.set("weight_class", duelState.weight);
      if (duelState.status !== "all") q.set("status", duelState.status);
      if (duelState.q) q.set("q", duelState.q);
      if (duelState.sort) q.set("sort", duelState.sort);
      if (duelState.dir) q.set("dir", duelState.dir);
      q.set("limit", String(DUEL_PAGE_SIZE));
      q.set("offset", String(offset));

      apiRequest("GET", "/api/v1/swarms?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version || duelsReqSeq !== mySeq) return;
        duelsLoadingMore = false;
        if (!res.ok || !res.data || !res.data.ok) {
          showAlert("Failed to load duels (HTTP " + res.status + ").", "error");
          if (append) renderDuelStrip();
          return;
        }
        var batch = Array.isArray(res.data.swarms) ? res.data.swarms : [];
        loadedDuels = append ? loadedDuels.concat(batch) : batch;
        duelsTotal = typeof res.data.total === "number" ? res.data.total : loadedDuels.length;
        duelsHasMore = typeof res.data.has_more === "boolean" ? res.data.has_more : loadedDuels.length < duelsTotal;
        renderDuelStrip();
      }).catch(function (err) {
        if (state.routeVersion !== version || duelsReqSeq !== mySeq) return;
        duelsLoadingMore = false;
        showAlert(err.message, "error");
        if (append) renderDuelStrip();
      });
    }

    function renderStandingsTable() {
      clearNode(tableHost);
      clearNode(standingsPaginationHost);
      if (standingsItems.length === 0) {
        var empty = el("div", "empty-state");
        empty.appendChild(el("h3", "", "No verified entries in " + DUEL_BRACKET_LABELS[duelState.weight] + " yet"));
        empty.appendChild(el("p", "", duelState.q ? "No ranked duelists match this search." : "Pick a Duel above to race against the published Par Bot."));
        tableHost.appendChild(empty);
        return;
      }

      var sorted = standingsItems.slice().sort(function (a, b) {
        if (standingsSortKey === "handle") return compareSortValues(a.handle, b.handle, standingsSortDir);
        if (standingsSortKey === "score") return compareSortValues(Number(a.score || 0), Number(b.score || 0), standingsSortDir);
        if (standingsSortKey === "tier") return compareSortValues(a.eligibility_tier || "", b.eligibility_tier || "", standingsSortDir);
        return compareSortValues(Number(a.rank || 0), Number(b.rank || 0), standingsSortDir);
      });

      function onStandingsSort(key) {
        if (standingsSortKey === key) {
          standingsSortDir = standingsSortDir === "asc" ? "desc" : "asc";
        } else {
          standingsSortKey = key;
          standingsSortDir = (key === "rank" || key === "handle" || key === "tier") ? "asc" : "desc";
        }
        renderStandingsTable();
      }

      var wrap = el("div", "table-wrap");
      var table = el("table", "data-table");
      var thead = el("thead");
      var hr = el("tr");
      hr.appendChild(buildSortableHeader("Rank", "rank", standingsSortKey, standingsSortDir, onStandingsSort));
      hr.appendChild(buildSortableHeader("@handle", "handle", standingsSortKey, standingsSortDir, onStandingsSort));
      hr.appendChild(el("th", "", "Rig (Attested)"));
      hr.appendChild(buildSortableHeader("Duelist Cred", "score", standingsSortKey, standingsSortDir, onStandingsSort));
      hr.appendChild(buildSortableHeader("Trust & Proof", "tier", standingsSortKey, standingsSortDir, onStandingsSort));
      hr.appendChild(el("th", "", "Action"));
      thead.appendChild(hr);
      table.appendChild(thead);

      var tbody = el("tbody");
      sorted.forEach(function (e) {
        var tr = el("tr");
        tr.appendChild(el("td", "num", "#" + e.rank));
        var handleTd = el("td");
        handleTd.appendChild(navLink("/@" + encodeURIComponent(e.handle), "@" + e.handle));
        tr.appendChild(handleTd);

        var rigTd = el("td");
        var rigRow = el("div", "badge-row");
        (Array.isArray(e.rig_badges) ? e.rig_badges.slice(0, 3) : []).forEach(function (rb) {
          rigRow.appendChild(badge(rb));
        });
        if (rigRow.childNodes.length === 0) rigRow.appendChild(el("span", "muted-text", "—"));
        rigTd.appendChild(rigRow);
        tr.appendChild(rigTd);

        tr.appendChild(el("td", "num", String(e.score)));
        var trustTd = el("td");
        var trBadges = el("div", "badge-row");
        trBadges.appendChild(badge("OIDC ✓", "ok"));
        trBadges.appendChild(badge(e.eligibility_tier || "ranked", "claimed"));
        trustTd.appendChild(trBadges);
        tr.appendChild(trustTd);

        var actTd = el("td");
        actTd.appendChild(navLink("/@" + encodeURIComponent(e.handle), "Inspect Diff & Receipt", "btn-outline btn-sm"));
        tr.appendChild(actTd);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      wrap.appendChild(table);
      tableHost.appendChild(wrap);

      standingsPaginationHost.appendChild(
        buildPaginationBar(standingsItems.length, standingsTotal, standingsHasMore, standingsLoadingMore, function () {
          loadStandings(true);
        })
      );
    }

    function loadStandings(append) {
      standingsReqSeq += 1;
      var mySeq = standingsReqSeq;
      var offset = append ? standingsItems.length : 0;
      if (append) {
        standingsLoadingMore = true;
        clearNode(standingsPaginationHost);
        standingsPaginationHost.appendChild(buildPaginationBar(standingsItems.length, standingsTotal, true, true, function () {}));
      } else {
        standingsLoadingMore = false;
        clearNode(tableHost);
        clearNode(standingsPaginationHost);
        tableHost.appendChild(el("p", "muted-text", "Loading standings…"));
      }
      var standingsUrl = duelState.weight === "all"
        ? "/api/v1/leaderboards?axis=duelist&limit=50"
        : "/api/v1/leaderboards?axis=duelist&weight_class=" + encodeURIComponent(duelState.weight) + "&limit=50";
      if (duelState.q) standingsUrl += "&q=" + encodeURIComponent(duelState.q);
      if (offset > 0) standingsUrl += "&offset=" + String(offset);

      apiRequest("GET", standingsUrl)
        .then(function (res) {
          if (state.routeVersion !== version || standingsReqSeq !== mySeq) return;
          standingsLoadingMore = false;
          if (!res.ok || !res.data || !res.data.ok) {
            if (!append) {
              clearNode(tableHost);
              tableHost.appendChild(el("div", "callout-danger", "Failed to load standings (HTTP " + res.status + ")."));
            } else {
              renderStandingsTable();
            }
            return;
          }
          var batch = Array.isArray(res.data.entries) ? res.data.entries : [];
          standingsItems = append ? standingsItems.concat(batch) : batch;
          standingsTotal = typeof res.data.total === "number" ? res.data.total : standingsItems.length;
          standingsHasMore = typeof res.data.has_more === "boolean" ? res.data.has_more : standingsItems.length < standingsTotal;
          renderStandingsTable();
        })
        .catch(function (err) {
          if (state.routeVersion !== version || standingsReqSeq !== mySeq) return;
          standingsLoadingMore = false;
          if (!append) {
            clearNode(tableHost);
            tableHost.appendChild(el("div", "callout-danger", err.message));
          } else {
            renderStandingsTable();
          }
        });
    }

    function syncDuelControlsAndLoad() {
      tabBtns.forEach(function (tb) { tb.el.setAttribute("aria-pressed", String(tb.id === duelState.weight)); });
      statusBtns.forEach(function (sb) { sb.el.setAttribute("aria-pressed", String(sb.id === duelState.status)); });
      duelSortSelect.value = duelState.sort === "votes" ? "popular" : duelState.sort;
      infoBox.textContent = weightDesc[duelState.weight] || weightDesc.all;
      resetDuelBtn.hidden = !hasActiveDuelFilters();
      syncDuelUrl();
      loadDuels(false);
      loadStandings(false);
    }

    resetDuelBtn.hidden = !hasActiveDuelFilters();
    loadDuels(false);
    loadStandings(false);
  }

  /* ── Screen 3: Swarm Detail (/s/<slug>) + Replay + Provisional/Horizon ─ */

  function openChallengeDialog(submission, swarmSlug) {
    if (state.activeChallengeTs && typeof state.activeChallengeTs.destroy === "function") {
      state.activeChallengeTs.destroy();
      state.activeChallengeTs = null;
    }
    clearNode(challengeDialogBody);
    challengeDialogBody.appendChild(el("p", "muted-text", "Submission " + shortSha(submission.commit_sha) + " on " + swarmSlug + ". Class A claims require a reproducing hub-evaluator CI run ID."));

    var form = el("form", "form-grid");
    var kindField = el("div", "form-field");
    kindField.appendChild(el("label", "form-label", "Claim Kind"));
    var kindSel = el("select", "select-control");
    CLAIM_KINDS.forEach(function (ck) {
      var o = el("option", "", ck.label);
      o.value = ck.id;
      kindSel.appendChild(o);
    });
    kindField.appendChild(kindSel);
    form.appendChild(kindField);

    var runField = el("div", "form-field");
    runField.appendChild(el("label", "form-label", "CI Verification Run ID (optional for Class B)"));
    var runInput = el("input", "input-control");
    runInput.type = "number";
    runInput.placeholder = "e.g. 123456789";
    runField.appendChild(runInput);
    form.appendChild(runField);

    var notesField = el("div", "form-field");
    notesField.appendChild(el("label", "form-label", "Evidence Notes"));
    var notesInput = el("textarea", "textarea-control");
    notesInput.placeholder = "Summarize the counterexample, axiom smuggle, or reproduction failure.";
    notesField.appendChild(notesInput);
    form.appendChild(notesField);

    var challengeTsToken = "";
    var tsField = el("div", "form-field");
    tsField.appendChild(el("label", "form-label", "Human Verification"));
    var tsSlot = el("div", "");
    tsField.appendChild(tsSlot);
    form.appendChild(tsField);
    state.activeChallengeTs = mountTurnstileWidget(tsSlot, function (tok) {
      challengeTsToken = tok;
    });

    var statusOut = el("div", "");
    form.appendChild(statusOut);

    var submitBtn = el("button", "btn-primary", "Submit Challenge");
    submitBtn.type = "submit";
    form.appendChild(submitBtn);

    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      clearNode(statusOut);
      if (!state.user) {
        statusOut.appendChild(el("div", "callout-warn", "Please sign in with GitHub to file a provisional challenge."));
        return;
      }
      var tsToken = getTurnstileSubmissionToken(challengeTsToken);
      if (!tsToken) {
        statusOut.appendChild(
          el(
            "div",
            "callout-warn",
            state.turnstile && state.turnstile.site_key
              ? "Please complete the Turnstile verification challenge before submitting."
              : "Turnstile verification is not configured on this environment."
          )
        );
        return;
      }
      var payload = {
        claim_kind: kindSel.value,
        notes: notesInput.value.trim(),
        turnstile_token: tsToken
      };
      if (runInput.value.trim()) {
        payload.ci_verification_run_id = Number.parseInt(runInput.value.trim(), 10);
      }
      submitBtn.disabled = true;
      apiRequest("POST", "/api/v1/submissions/" + encodeURIComponent(submission.id) + "/challenges", payload)
        .then(function (res) {
          submitBtn.disabled = false;
          if (res.ok) {
            statusOut.appendChild(el("div", "callout-ok", "Challenge filed successfully."));
          } else {
            var errMsg = (res.data && (res.data.message || res.data.error)) || ("HTTP " + res.status);
            statusOut.appendChild(el("div", "callout-danger", "Rejected: " + errMsg));
            if (state.activeChallengeTs) state.activeChallengeTs.reset();
          }
        })
        .catch(function (err) {
          submitBtn.disabled = false;
          statusOut.appendChild(el("div", "callout-danger", err.message));
        });
    });

    challengeDialogBody.appendChild(form);
    if (typeof challengeDialog.showModal === "function") challengeDialog.showModal();
    else challengeDialog.setAttribute("open", "");
  }

  function buildReadOnlyBoardData(swarm, subs) {
    var doneCount = Math.max(0, Number(swarm.done_card_count || 0));
    var readyCount = Math.max(0, Number(swarm.ready_card_count || 0));
    var totalCards = doneCount + readyCount;
    var pct = totalCards > 0 ? (doneCount / totalCards) * 100 : 0;
    var createdMs = Number(swarm.created_at || Date.now());
    var updatedMs = Number(swarm.updated_at || createdMs);
    var branch = swarm.default_branch || "main";

    var epics = [
      {
        id: "CARDS",
        title: "Board Progress (" + doneCount + "/" + totalCards + ")",
        completion_pct: pct
      }
    ];
    var cards = [];
    var nodes = [];
    var edges = [];

    var capDone = Math.min(doneCount, 12);
    var capReady = Math.min(readyCount, 12);
    var prevId = null;

    for (var i = 0; i < capDone; i += 1) {
      var dId = "D-" + (i + 1);
      var dItem = {
        id: dId,
        uid: dId,
        epic_id: "CARDS",
        title: "Completed card " + (i + 1) + (doneCount > capDone ? " (of " + doneCount + ")" : ""),
        status: "done",
        effective_status: "done",
        actor: "",
        start_ms: createdMs + i * 3600000,
        end_ms: createdMs + (i + 1) * 3600000
      };
      cards.push(dItem);
      nodes.push(dItem);
      if (prevId) edges.push({ from: prevId, to: dId, cross_epic: false });
      prevId = dId;
    }

    for (var j = 0; j < capReady; j += 1) {
      var rId = "R-" + (j + 1);
      var rItem = {
        id: rId,
        uid: rId,
        epic_id: "CARDS",
        title: "Ready card " + (j + 1) + (readyCount > capReady ? " (of " + readyCount + ")" : ""),
        status: "ready",
        effective_status: "ready",
        actor: "",
        start_ms: updatedMs + j * 3600000,
        end_ms: updatedMs + (j + 1) * 3600000
      };
      cards.push(rItem);
      nodes.push(rItem);
      if (prevId) edges.push({ from: prevId, to: rId, cross_epic: false });
      prevId = rId;
    }

    var safeSubs = Array.isArray(subs) ? subs.slice(0, 12) : [];
    if (safeSubs.length > 0) {
      var verifiedSubCount = safeSubs.filter(function (s) { return s.status === "verified"; }).length;
      epics.push({
        id: "PR-PROOFS",
        title: "Verified PR Milestones",
        completion_pct: (verifiedSubCount / safeSubs.length) * 100
      });
      var prevSubId = null;
      safeSubs.forEach(function (s) {
        var sId = "PR-" + s.pr_number;
        var effStatus = s.status === "verified" ? "done" : (s.status === "provisional" ? "in_progress" : "blocked");
        var subTime = Number(s.verified_at || s.attested_at || updatedMs);
        var sItem = {
          id: sId,
          uid: sId,
          epic_id: "PR-PROOFS",
          title: "PR #" + s.pr_number + " (" + shortSha(s.commit_sha) + ") — " + (s.status || "submitted"),
          status: effStatus,
          effective_status: s.status || effStatus,
          actor: s.handle ? "@" + s.handle : "",
          start_ms: Number(s.attested_at || subTime),
          end_ms: Math.max(subTime, Number(s.attested_at || subTime)) + 1800000
        };
        cards.push(sItem);
        nodes.push(sItem);
        if (prevSubId) edges.push({ from: prevSubId, to: sId, cross_epic: false });
        prevSubId = sId;
      });
    }

    return {
      project: {
        title: swarm.title + " · " + branch,
        slug: swarm.slug
      },
      velocity: {
        total_cards: totalCards,
        done: doneCount,
        ready: readyCount,
        in_progress: safeSubs.filter(function (s) { return s.status === "provisional"; }).length,
        blocked: 0,
        completion_pct: pct
      },
      epics: epics,
      cards: cards,
      progress_map: {
        nodes: nodes,
        edges: edges
      }
    };
  }

  function buildFullProgressWidget(swarm, subs) {
    var widget = document.createElement("cns-progress-map");
    widget.setAttribute("mode", "subway");
    widget.setAttribute("theme", state.theme);
    if (typeof widget.setData === "function") {
      widget.setData(buildReadOnlyBoardData(swarm, subs));
    }
    return widget;
  }

  function renderSwarmDetailScreen(slug, params, version) {
    clearNode(mainEl);
    mainEl.appendChild(el("p", "muted-text", "Loading swarm " + slug + "…"));

    apiRequest("GET", "/api/v1/swarms/" + encodeURIComponent(slug)).then(function (res) {
      if (state.routeVersion !== version) return;
      clearNode(mainEl);
      if (!res.ok || !res.data || !res.data.ok) {
        var nf = el("section", "empty-state");
        nf.appendChild(el("h3", "", "Swarm not found"));
        nf.appendChild(el("p", "", "This swarm does not exist or is currently paused/quarantined."));
        nf.appendChild(navLink("/", "Back to Explore", "btn-primary mt-1"));
        mainEl.appendChild(nf);
        return;
      }

      var swarm = res.data.swarm;
      var modLog = Array.isArray(res.data.moderation_log) ? res.data.moderation_log : [];
      var bounties = Array.isArray(res.data.bounties) ? res.data.bounties : [];
      var subs = Array.isArray(res.data.recent_submissions) ? res.data.recent_submissions : [];
      var beatHandle = safeBeatHandle(params.get("beat") || "");

      if (beatHandle) {
        var beatBar = el("div", "beat-banner");
        beatBar.appendChild(el("span", "", "Challenge active: Try to beat @" + beatHandle + " on " + swarm.title + "!"));
        var beatJoin = el("button", "btn-primary btn-sm", "Accept Challenge");
        beatJoin.type = "button";
        beatJoin.addEventListener("click", function () { openJoinDrawer(swarm, { beat: beatHandle }); });
        beatBar.appendChild(beatJoin);
        mainEl.appendChild(beatBar);
      }

      // Calm amber Non-Custodial Sponsor Bounty Banner
      if (bounties.length > 0) {
        var b = bounties[0];
        var banner = el("section", "bounty-banner");
        var left = el("div", "");
        left.appendChild(el("strong", "", "Sponsor Bounty: " + (b.amount_display || formatUsdCents(b.amount_usd_cents)) + " · " + b.sponsor_name + " (" + b.payout_rail + ")"));
        left.appendChild(el("p", "bounty-disclaimer", b.disclaimer || BOUNTY_DISCLAIMER));
        banner.appendChild(left);
        banner.appendChild(extLink(b.payout_url, "External Rail →", "btn-outline btn-sm"));
        mainEl.appendChild(banner);
      }

      var header = el("section", "detail-header");
      var hLeft = el("div", "");
      hLeft.appendChild(buildSwarmBadges(swarm));
      hLeft.appendChild(el("h1", "detail-title", swarm.title));
      hLeft.appendChild(el("p", "section-sub", swarm.summary));
      if (swarm.repo_full_name) {
        hLeft.appendChild(el("div", "repo-label mt-1", "Repository: " + swarm.repo_full_name + " · branch " + (swarm.default_branch || "main")));
      }
      header.appendChild(hLeft);

      var hRight = el("div", "inline-actions");
      var voteTsToken = "";
      var voteTsWidget = null;
      if (swarm.status === "proposed") {
        var voteTsSlot = el("div", "");
        voteTsWidget = mountTurnstileWidget(voteTsSlot, function (tok) {
          voteTsToken = tok;
        });
        var voteBtn = el("button", "btn-outline", "Upvote (" + (swarm.vote_count || 0) + "/25)");
        voteBtn.type = "button";
        voteBtn.addEventListener("click", function () {
          if (!state.user) {
            showAlert("Sign in with GitHub to upvote proposed swarms.", "error");
            return;
          }
          var tsToken = getTurnstileSubmissionToken(voteTsToken);
          if (!tsToken) {
            showAlert(
              state.turnstile && state.turnstile.site_key
                ? "Please complete the Turnstile verification widget before upvoting."
                : "Turnstile verification is not configured on this environment.",
              "error"
            );
            return;
          }
          apiRequest("POST", "/api/v1/swarms/" + encodeURIComponent(swarm.slug) + "/votes", {
            turnstile_token: tsToken
          }).then(function (vr) {
            if (vr.ok && vr.data) {
              voteBtn.textContent = "Upvoted (" + vr.data.vote_count + "/25)";
              showAlert(vr.data.promoted ? "Threshold reached! Swarm promoted to " + vr.data.status + "." : "Vote recorded.", "ok");
            } else {
              showAlert("Vote rejected: " + ((vr.data && vr.data.error) || ("HTTP " + vr.status)), "error");
              if (voteTsWidget) voteTsWidget.reset();
            }
          }).catch(function (err) { showAlert(err.message, "error"); });
        });
        hRight.appendChild(voteBtn);
        header.appendChild(voteTsSlot);
      }
      var shareDetailBtn = el("button", "btn-outline", swarm.mode === "duel" || swarm.mode === "game_jam" ? "Share / Challenge" : "Share / Invite");
      shareDetailBtn.type = "button";
      shareDetailBtn.addEventListener("click", function () { openShareDialog(swarm, { beat: beatHandle }); });
      hRight.appendChild(shareDetailBtn);
      var joinBtn = el("button", "btn-primary", "Join This Swarm");
      joinBtn.type = "button";
      joinBtn.addEventListener("click", function () { openJoinDrawer(swarm, { beat: beatHandle }); });
      hRight.appendChild(joinBtn);
      header.appendChild(hRight);
      mainEl.appendChild(header);

      var tabNames = [
        { id: "overview", label: swarm.evaluator_kind === "bot_tournament" ? "Standings & Bot Replays" : "Cards & Progress" },
        { id: "board", label: "SwarmCNS Board" },
        { id: "proofs", label: "Verified PR Proofs (" + subs.length + ")" },
        { id: "participants", label: "Participants & Rigs" },
        { id: "rules", label: "Rules, Oracle & Moderation Log" }
      ];
      var requestedTab = (params.get("tab") || "").trim();
      var validDetailTabs = { overview: true, board: true, proofs: true, participants: true, rules: true };
      var activeTab = validDetailTabs[requestedTab] ? requestedTab : "overview";
      var tabStrip = el("div", "tab-strip mb-2");
      var tabPanel = el("div", "");
      var tabBtns = [];

      function renderTab() {
        destroyActiveReplay();
        clearNode(tabPanel);
        tabBtns.forEach(function (tb) { tb.el.setAttribute("aria-pressed", String(tb.id === activeTab)); });

        if (activeTab === "overview") {
          var prog = el("section", "panel");
          prog.appendChild(el("h2", "section-title mb-1", "Live Progress"));
          prog.appendChild(buildProgressWidget(swarm.done_card_count, (swarm.done_card_count || 0) + (swarm.ready_card_count || 0), swarm.ready_card_count));
          var statsRow = el("div", "badge-row mt-2");
          statsRow.appendChild(badge("Ready: " + (swarm.ready_card_count || 0), "coral"));
          statsRow.appendChild(badge("Done: " + (swarm.done_card_count || 0), "ok"));
          statsRow.appendChild(badge("Entries: " + (swarm.submission_count || 0)));
          statsRow.appendChild(badge("Verified: " + (swarm.verified_submission_count || 0), "ok"));
          statsRow.appendChild(badge("Stars: " + (swarm.github_stars || 0)));
          prog.appendChild(statsRow);
          tabPanel.appendChild(prog);

          // Embedded 20s HTML5 <canvas> Code-a-Bot Replay Viewer
          var showReplay = swarm.evaluator_kind === "bot_tournament" || swarm.mode === "duel";
          if (showReplay && window.SwarmReplayViewer) {
            var repPanel = el("section", "panel");
            repPanel.appendChild(el("h2", "section-title mb-1", "20s Code-a-Bot Replay Viewer"));
            var replaySub = subs.find(function (s) {
              return s.status === "verified" && Boolean(s.replay_r2_key);
            });
            if (replaySub) {
              repPanel.appendChild(el("p", "muted-text mb-1", "Strict integer-only replay JSON (<= 512 KiB) loaded from verified match artifact."));
              var replayHost = el("div", "");
              repPanel.appendChild(replayHost);
              tabPanel.appendChild(repPanel);
              state.activeReplay = window.SwarmReplayViewer.mount(replayHost, {
                replayUrl: "/api/v1/replays/" + encodeURIComponent(replaySub.id),
                beatHandle: beatHandle
              });
            } else {
              repPanel.appendChild(el("p", "muted-text mb-1", "No verified match replays recorded yet. Submit a PR or load a local replay JSON file to inspect your bot."));
              var emptyReplayHost = el("div", "");
              repPanel.appendChild(emptyReplayHost);
              tabPanel.appendChild(repPanel);
              state.activeReplay = window.SwarmReplayViewer.mount(emptyReplayHost, {});
            }
          }
        } else if (activeTab === "board") {
          var bPanel = el("section", "panel");
          var bHead = el("div", "board-panel-head");
          var bTitleWrap = el("div", "");
          bTitleWrap.appendChild(el("h2", "section-title", "SwarmCNS Board"));
          bTitleWrap.appendChild(el("p", "muted-text", "Live card progress and verified PR milestones rendered from public telemetry."));
          bHead.appendChild(bTitleWrap);
          bHead.appendChild(badge("Read-only public view · Fork & PR via cns join to contribute", "claimed"));
          bPanel.appendChild(bHead);

          bPanel.appendChild(buildFullProgressWidget(swarm, subs));

          var repoPath = swarm.repo_full_name || "";
          var branch = swarm.default_branch || "main";
          var linksBar = el("div", "board-links-row mt-2");
          if (repoPath) {
            var encodedRepo = repoPath.split("/").map(encodeURIComponent).join("/");
            var encodedBranch = branch.split("/").map(encodeURIComponent).join("/");
            linksBar.appendChild(extLink("https://github.com/" + encodedRepo, "GitHub Repo ↗", "btn-outline btn-sm"));
            linksBar.appendChild(extLink("https://github.com/" + encodedRepo + "/tree/" + encodedBranch + "/specs", "Browse specs/ ↗", "btn-outline btn-sm"));
            linksBar.appendChild(extLink("https://github.com/" + encodedRepo + "/blob/" + encodedBranch + "/cns/hub.yaml", "Inspect cns/hub.yaml ↗", "btn-outline btn-sm"));
          } else {
            linksBar.appendChild(el("span", "muted-text", "Path B idea proposal — no GitHub repository linked yet."));
          }
          bPanel.appendChild(linksBar);

          var joinTarget = repoPath || swarm.slug;
          var joinCmd = "cns join " + joinTarget + " && cns ui";
          var cmdBox = el("div", "board-cmd-box mt-2");
          cmdBox.appendChild(el("div", "form-label mb-1", "Open a writable local SwarmCNS Dashboard in your fork:"));
          var cmdRow = el("div", "board-cmd-row");
          cmdRow.appendChild(el("pre", "cmd-block", joinCmd));
          var copyJoinBtn = el("button", "btn-primary btn-sm", "Copy Command");
          copyJoinBtn.type = "button";
          copyJoinBtn.addEventListener("click", function () {
            copyText(joinCmd, copyJoinBtn, "Copy Command");
          });
          cmdRow.appendChild(copyJoinBtn);
          cmdBox.appendChild(cmdRow);
          bPanel.appendChild(cmdBox);

          tabPanel.appendChild(bPanel);
        } else if (activeTab === "proofs") {
          var pPanel = el("section", "panel");
          pPanel.appendChild(el("h2", "section-title mb-1", "Verified PR Proofs & Receipts"));
          if (subs.length === 0) {
            pPanel.appendChild(el("div", "empty-state", "No attested submissions recorded yet."));
          } else {
            var wrap = el("div", "table-wrap");
            var tbl = el("table", "data-table");
            var th = el("thead");
            var thr = el("tr");
            ["@handle", "PR / Commit", "Bracket", "Metric", "Trust", "Status", "Action"].forEach(function (c) {
              thr.appendChild(el("th", "", c));
            });
            th.appendChild(thr);
            tbl.appendChild(th);
            var tb = el("tbody");
            subs.forEach(function (s) {
              var tr = el("tr");
              var uTd = el("td");
              uTd.appendChild(navLink("/@" + encodeURIComponent(s.handle), "@" + s.handle));
              tr.appendChild(uTd);
              tr.appendChild(el("td", "mono", "#" + s.pr_number + " · " + shortSha(s.commit_sha)));
              tr.appendChild(el("td", "", WEIGHT_LABELS[s.weight_class] || s.weight_class));
              tr.appendChild(el("td", "num", s.primary_metric_value !== null ? String(s.primary_metric_value) : "—"));
              tr.appendChild(el("td", "mono", s.eval_trust + " / " + s.telemetry_trust));
              var stTd = el("td");
              stTd.appendChild(badge(s.status, s.status === "verified" ? "ok" : s.status === "provisional" ? "warn" : s.status === "refuted" ? "danger" : ""));
              tr.appendChild(stTd);
              var acTd = el("td");
              if (s.status === "provisional") {
                var cBtn = el("button", "btn-outline btn-sm", "Challenge");
                cBtn.type = "button";
                cBtn.addEventListener("click", function () { openChallengeDialog(s, swarm.slug); });
                acTd.appendChild(cBtn);
              } else {
                acTd.appendChild(navLink("/s/" + encodeURIComponent(swarm.slug) + "?beat=@" + encodeURIComponent(s.handle), "Beat This", "btn-ghost btn-sm"));
              }
              tr.appendChild(acTd);
              tb.appendChild(tr);
            });
            tbl.appendChild(tb);
            wrap.appendChild(tbl);
            pPanel.appendChild(wrap);
          }
          tabPanel.appendChild(pPanel);
        } else if (activeTab === "participants") {
          var partPanel = el("section", "panel");
          partPanel.appendChild(el("h2", "section-title mb-1", "Participants & Rigs"));
          var byHandle = {};
          subs.forEach(function (s) {
            if (!byHandle[s.handle]) {
              byHandle[s.handle] = { handle: s.handle, total: 0, verified: 0, brackets: {} };
            }
            byHandle[s.handle].total += 1;
            if (s.status === "verified") byHandle[s.handle].verified += 1;
            byHandle[s.handle].brackets[s.weight_class] = true;
          });
          var rows = Object.keys(byHandle).map(function (k) { return byHandle[k]; });
          if (rows.length === 0) {
            partPanel.appendChild(el("div", "empty-state", "No participants attested yet. Be the first to join."));
          } else {
            var pWrap = el("div", "table-wrap");
            var pTbl = el("table", "data-table");
            var pHead = el("thead");
            var phr = el("tr");
            ["@handle", "Submissions", "Verified", "Brackets"].forEach(function (c) { phr.appendChild(el("th", "", c)); });
            pHead.appendChild(phr);
            pTbl.appendChild(pHead);
            var pBody = el("tbody");
            rows.forEach(function (r) {
              var tr = el("tr");
              var hTd = el("td");
              hTd.appendChild(navLink("/@" + encodeURIComponent(r.handle), "@" + r.handle));
              tr.appendChild(hTd);
              tr.appendChild(el("td", "num", String(r.total)));
              tr.appendChild(el("td", "num", String(r.verified)));
              tr.appendChild(el("td", "", Object.keys(r.brackets).join(", ")));
              pBody.appendChild(tr);
            });
            pTbl.appendChild(pBody);
            pWrap.appendChild(pTbl);
            partPanel.appendChild(pWrap);
          }
          tabPanel.appendChild(partPanel);
        } else if (activeTab === "rules") {
          var rPanel = el("section", "panel");
          rPanel.appendChild(el("h2", "section-title mb-1", "Oracle & Evaluation Rules"));
          var grid = el("div", "two-col");
          var specs = el("dl", "");
          [
            ["Oracle", ORACLE_LABELS[swarm.verification_oracle] || swarm.verification_oracle],
            ["Evaluator Kind", swarm.evaluator_kind],
            ["Auto-Merge Mode", swarm.auto_merge_mode],
            ["Metric", (swarm.metric_name || "pass_fail") + " (" + swarm.metric_direction + ")"],
            ["Trust Tier", swarm.trust_tier],
            ["Verified Scan SHA", shortSha(swarm.verified_scan_sha)]
          ].forEach(function (pair) {
            specs.appendChild(el("dt", "form-hint", pair[0]));
            specs.appendChild(el("dd", "mono mb-1", pair[1]));
          });
          grid.appendChild(specs);

          var modBox = el("div", "");
          modBox.appendChild(el("h3", "form-label mb-1", "Public Moderation Log"));
          if (modLog.length === 0) {
            modBox.appendChild(el("p", "muted-text", "No public moderation entries recorded."));
          } else {
            modLog.forEach(function (m) {
              var entry = el("div", "moderation-stage mb-1");
              entry.appendChild(el("div", "badge-row", "").appendChild(badge(m.action, "claimed")).parentNode);
              entry.appendChild(el("div", "muted-text", (m.public_summary || m.action) + " · " + formatDate(m.created_at)));
              modBox.appendChild(entry);
            });
          }
          grid.appendChild(modBox);
          rPanel.appendChild(grid);
          tabPanel.appendChild(rPanel);

          // External-Solution Radar ("Solved Elsewhere?") + Lean 4 Formalization Swarm link
          var extPanel = el("section", "panel");
          extPanel.appendChild(el("h2", "section-title mb-1", "External-Solution Radar — Solved Elsewhere?"));
          extPanel.appendChild(el("p", "muted-text mb-1", "Report a peer-reviewed DOI, arXiv paper, or teorth/erdosproblems resolution. Confirmed scouts earn +20 Skeptic Cred."));
          var extList = el("div", "mb-2");
          extPanel.appendChild(extList);

          var extForm = el("form", "form-grid");
          var urlF = el("div", "form-field");
          urlF.appendChild(el("label", "form-label", "Citation URL (https://arxiv.org/..., doi.org/..., github.com/...)"));
          var urlIn = el("input", "input-control");
          urlIn.type = "url";
          urlIn.required = true;
          urlIn.placeholder = "https://arxiv.org/abs/2501.00001";
          urlF.appendChild(urlIn);
          extForm.appendChild(urlF);

          var sumF = el("div", "form-field");
          sumF.appendChild(el("label", "form-label", "Summary of external resolution"));
          var sumIn = el("textarea", "textarea-control");
          sumIn.required = true;
          sumIn.placeholder = "Explain how this citation resolves the challenge or conjecture.";
          sumF.appendChild(sumIn);
          extForm.appendChild(sumF);

          var extTsToken = "";
          var extTsField = el("div", "form-field");
          extTsField.appendChild(el("label", "form-label", "Human Verification"));
          var extTsSlot = el("div", "");
          extTsField.appendChild(extTsSlot);
          extForm.appendChild(extTsField);
          var extTsWidget = mountTurnstileWidget(extTsSlot, function (tok) {
            extTsToken = tok;
          });

          var extOut = el("div", "");
          extForm.appendChild(extOut);
          var extBtn = el("button", "btn-outline btn-sm", "Submit Solved Elsewhere? Report");
          extBtn.type = "submit";
          extForm.appendChild(extBtn);

          extForm.addEventListener("submit", function (ev) {
            ev.preventDefault();
            clearNode(extOut);
            if (!state.user) {
              extOut.appendChild(el("div", "callout-warn", "Sign in with GitHub to report an external citation."));
              return;
            }
            var tsToken = getTurnstileSubmissionToken(extTsToken);
            if (!tsToken) {
              extOut.appendChild(
                el(
                  "div",
                  "callout-warn",
                  state.turnstile && state.turnstile.site_key
                    ? "Please complete the Turnstile verification challenge before submitting."
                    : "Turnstile verification is not configured on this environment."
                )
              );
              return;
            }
            apiRequest("POST", "/api/v1/swarms/" + encodeURIComponent(swarm.slug) + "/external-claims", {
              citation_url: urlIn.value.trim(),
              summary: sumIn.value.trim(),
              turnstile_token: tsToken
            }).then(function (er) {
              if (er.ok) {
                extOut.appendChild(el("div", "callout-ok", "Citation logged for corroboration."));
                loadExtClaims();
              } else {
                extOut.appendChild(el("div", "callout-danger", "Error: " + ((er.data && er.data.error) || ("HTTP " + er.status))));
                if (extTsWidget) extTsWidget.reset();
              }
            }).catch(function (err) {
              extOut.appendChild(el("div", "callout-danger", err.message));
            });
          });
          extPanel.appendChild(extForm);
          tabPanel.appendChild(extPanel);

          function loadExtClaims() {
            apiRequest("GET", "/api/v1/swarms/" + encodeURIComponent(swarm.slug) + "/external-claims").then(function (er) {
              clearNode(extList);
              var claims = er.ok && er.data && Array.isArray(er.data.claims) ? er.data.claims : [];
              if (claims.length === 0) {
                extList.appendChild(el("p", "muted-text", "No external resolution reports filed yet."));
                return;
              }
              claims.forEach(function (cl) {
                var box = el("div", "moderation-stage mb-1");
                var brow = el("div", "badge-row");
                brow.appendChild(badge(cl.citation_source, "purple"));
                brow.appendChild(badge(cl.status, cl.status === "verified" ? "ok" : "warn"));
                box.appendChild(brow);
                box.appendChild(el("div", "", cl.summary));
                var actRow = el("div", "inline-actions mt-1");
                actRow.appendChild(extLink(cl.citation_url, "View Citation →", "btn-outline btn-sm"));
                if (cl.formalization_template_url) {
                  actRow.appendChild(extLink(cl.formalization_template_url, "Spawn Lean 4 Formalization Swarm", "btn-primary btn-sm"));
                }
                box.appendChild(actRow);
                extList.appendChild(box);
              });
            }).catch(function () {});
          }
          loadExtClaims();
        }
      }

      tabNames.forEach(function (t) {
        var b = el("button", "tab-btn", t.label);
        b.type = "button";
        b.setAttribute("aria-pressed", String(activeTab === t.id));
        b.addEventListener("click", function () {
          activeTab = t.id;
          renderTab();
        });
        tabBtns.push({ id: t.id, el: b });
        tabStrip.appendChild(b);
      });
      mainEl.appendChild(tabStrip);
      mainEl.appendChild(tabPanel);
      renderTab();
    }).catch(function (err) {
      if (state.routeVersion !== version) return;
      clearNode(mainEl);
      mainEl.appendChild(el("div", "callout-danger", err.message));
    });
  }

  /* ── Screen 4: Highlights (/highlights & /h/<id>) ────────────────────── */

  function buildOgPreview(h) {
    var box = el("div", "og-preview-box");
    var fallback = el("div", "og-preview-fallback");
    var topRow = el("div", "badge-row");
    topRow.appendChild(badge("VERIFIED RESULT", "coral"));
    if (h.submission && h.submission.proof_sha256) {
      topRow.appendChild(badge("sha256:" + shortSha(h.submission.proof_sha256)));
    }
    fallback.appendChild(topRow);
    if (h.hero_delta) fallback.appendChild(el("div", "og-fallback-delta", h.hero_delta));
    fallback.appendChild(el("h3", "og-fallback-title", h.title));
    var foot = el("div", "muted-text mono", (h.submission && h.submission.handle ? "@" + h.submission.handle + " · " : "") + (h.swarm ? h.swarm.slug : ""));
    fallback.appendChild(foot);
    box.appendChild(fallback);

    if (h.og_ready && h.og_image_url && h.og_image_url.charAt(0) === "/") {
      var img = document.createElement("img");
      img.src = h.og_image_url + (h.og_image_url.indexOf("?") === -1 ? "?v=2" : "&v=2");
      img.alt = h.title;
      img.className = "og-preview-img";
      img.addEventListener("error", function () { img.remove(); });
      box.appendChild(img);
    }
    return box;
  }

  function buildHighlightActions(h) {
    var row = el("div", "inline-actions mt-1");
    var permUrl = window.location.origin + "/h/" + encodeURIComponent(h.id);
    var shareText = h.title + (h.hero_delta ? " (" + h.hero_delta + ")" : "") + " on SwarmCNS™ Hub";
    var xHref = "https://twitter.com/intent/tweet?text=" + encodeURIComponent(shareText) + "&url=" + encodeURIComponent(permUrl);
    row.appendChild(extLink(xHref, "Share on X", "btn-outline btn-sm"));

    var mdBtn = el("button", "btn-outline btn-sm", "Copy HN/Markdown");
    mdBtn.type = "button";
    var mdSnippet = "[" + h.title + "](" + permUrl + ")" + (h.hero_delta ? " — " + h.hero_delta : "");
    mdBtn.addEventListener("click", function () { copyText(mdSnippet, mdBtn, "Copy HN/Markdown"); });
    row.appendChild(mdBtn);

    if (h.swarm && h.swarm.slug) {
      row.appendChild(navLink("/s/" + encodeURIComponent(h.swarm.slug), "Inspect Diff", "btn-outline btn-sm"));
      var beatHandle = h.submission && h.submission.handle ? "?beat=@" + encodeURIComponent(h.submission.handle) : "";
      row.appendChild(navLink("/s/" + encodeURIComponent(h.swarm.slug) + beatHandle, "Try to Beat This →", "btn-primary btn-sm"));
    }
    return row;
  }

  function renderHighlightsScreen(params, version) {
    clearNode(mainEl);
    var head = el("div", "section-head");
    var left = el("div", "");
    left.appendChild(el("h1", "detail-title", "Notable Results & Highlights"));
    left.appendChild(el("p", "section-sub", "Auto-detected records, efficiency upsets, Lean 4 proofs, and skeptic catches."));
    head.appendChild(left);
    mainEl.appendChild(head);

    var hlState = {
      kind: params.get("kind") || "",
      q: (params.get("q") || "").trim(),
      view: getStoredViewMode(VIEW_KEY_HIGHLIGHTS, params.get("view")),
      sortKey: "date",
      sortDir: "desc"
    };

    var HIGHLIGHT_PAGE_SIZE = 12;
    var hlItems = [];
    var hlTotal = 0;
    var hlHasMore = false;
    var hlLoadingMore = false;
    var hlReqSeq = 0;

    var filterBar = el("section", "filter-bar");
    filterBar.setAttribute("aria-label", "Filter highlights");

    var row1 = el("div", "filter-row toolbar-split");
    var pillWrap = el("div", "filter-row");
    var pillBtns = [];
    [
      ["", "All"],
      ["record_broken", "#1 Takeover"],
      ["efficiency_upset", "Efficiency Upset"],
      ["proof_cracked", "Proofs Cracked"],
      ["mega_swarm_shipped", "Mega-Swarms"],
      ["skeptic_catch", "Skeptic Catches"],
      ["bot_match_of_the_day", "Bot Matches"],
      ["weekly_duel_kickoff", "Duel Kickoffs"]
    ].forEach(function (pair) {
      var b = el("button", "pill-btn", pair[1]);
      b.type = "button";
      b.setAttribute("aria-pressed", String(hlState.kind === pair[0]));
      b.addEventListener("click", function () {
        hlState.kind = pair[0];
        syncHlControlsAndLoad();
      });
      pillBtns.push({ id: pair[0], el: b });
      pillWrap.appendChild(b);
    });
    var resetHlBtn = buildResetFiltersBtn(function () {
      hlState.kind = "";
      hlState.q = "";
      hlState.sortKey = "date";
      hlState.sortDir = "desc";
      hlSearch.setValue("");
      syncHlControlsAndLoad();
    });
    pillWrap.appendChild(resetHlBtn);
    row1.appendChild(pillWrap);

    var hlTools = el("div", "toolbar-tools");
    var hlSearch = buildSearchControl(
      hlState.q,
      "Search highlights, swarms, @handle…",
      "Search highlights",
      function (val) {
        if (hlState.q === val) return;
        hlState.q = val;
        syncHlControlsAndLoad();
      }
    );
    hlTools.appendChild(hlSearch.el);

    var hlViewToggle = buildViewToggle(hlState.view, function (nextView) {
      hlState.view = nextView;
      saveViewMode(VIEW_KEY_HIGHLIGHTS, nextView);
      syncHlUrl();
      renderHighlightsResults();
    });
    hlTools.appendChild(hlViewToggle.el);
    row1.appendChild(hlTools);

    filterBar.appendChild(row1);
    mainEl.appendChild(filterBar);

    var host = el("section", "");
    mainEl.appendChild(host);

    var hlPaginationHost = el("div", "");
    mainEl.appendChild(hlPaginationHost);

    function hasActiveHlFilters() {
      return Boolean(hlState.kind || hlState.q);
    }

    function syncHlUrl() {
      var q = new URLSearchParams();
      if (hlState.kind) q.set("kind", hlState.kind);
      if (hlState.q) q.set("q", hlState.q);
      if (hlState.view === "list") q.set("view", "list");
      var qs = q.toString();
      window.history.replaceState({}, "", qs ? "/highlights?" + qs : "/highlights");
    }

    function renderHighlightsResults() {
      clearNode(host);
      clearNode(hlPaginationHost);
      if (hlItems.length === 0) {
        var empty = el("div", "empty-state");
        empty.appendChild(el("p", "", "No notable results published matching these filters yet."));
        if (hasActiveHlFilters()) {
          var clr = el("button", "btn-outline btn-sm mt-1", "Reset filters");
          clr.type = "button";
          clr.addEventListener("click", function () { resetHlBtn.click(); });
          empty.appendChild(clr);
        }
        host.appendChild(empty);
        return;
      }

      if (hlState.view === "list") {
        var sorted = hlItems.slice().sort(function (a, b) {
          if (hlState.sortKey === "title") return compareSortValues(a.title, b.title, hlState.sortDir);
          if (hlState.sortKey === "kind") return compareSortValues(NOTABLE_KIND_LABELS[a.kind] || a.kind, NOTABLE_KIND_LABELS[b.kind] || b.kind, hlState.sortDir);
          if (hlState.sortKey === "swarm") return compareSortValues(a.swarm ? a.swarm.title : "", b.swarm ? b.swarm.title : "", hlState.sortDir);
          if (hlState.sortKey === "delta") return compareSortValues(a.hero_delta || "", b.hero_delta || "", hlState.sortDir);
          return compareSortValues(Number(a.created_at || 0), Number(b.created_at || 0), hlState.sortDir);
        });

        function onHlSort(key) {
          if (hlState.sortKey === key) {
            hlState.sortDir = hlState.sortDir === "asc" ? "desc" : "asc";
          } else {
            hlState.sortKey = key;
            hlState.sortDir = key === "date" ? "desc" : "asc";
          }
          renderHighlightsResults();
        }

        var wrap = el("div", "table-wrap");
        var tbl = el("table", "data-table");
        var th = el("thead");
        var hr = el("tr");
        hr.appendChild(buildSortableHeader("Title", "title", hlState.sortKey, hlState.sortDir, onHlSort));
        hr.appendChild(buildSortableHeader("Kind", "kind", hlState.sortKey, hlState.sortDir, onHlSort));
        hr.appendChild(buildSortableHeader("Swarm", "swarm", hlState.sortKey, hlState.sortDir, onHlSort));
        hr.appendChild(buildSortableHeader("Delta", "delta", hlState.sortKey, hlState.sortDir, onHlSort));
        hr.appendChild(buildSortableHeader("Date", "date", hlState.sortKey, hlState.sortDir, onHlSort));
        hr.appendChild(el("th", "", "Action"));
        th.appendChild(hr);
        tbl.appendChild(th);

        var tb = el("tbody");
        sorted.forEach(function (h) {
          var tr = el("tr");
          var titleTd = el("td", "list-swarm-cell");
          titleTd.appendChild(navLink("/h/" + encodeURIComponent(h.id), h.title));
          if (h.submission && h.submission.handle) {
            titleTd.appendChild(el("div", "list-swarm-sub", "@" + h.submission.handle));
          }
          tr.appendChild(titleTd);

          var kindTd = el("td");
          kindTd.appendChild(badge(NOTABLE_KIND_LABELS[h.kind] || h.kind, "coral"));
          tr.appendChild(kindTd);

          var swTd = el("td");
          if (h.swarm && h.swarm.slug) {
            swTd.appendChild(navLink("/s/" + encodeURIComponent(h.swarm.slug), h.swarm.title));
          } else {
            swTd.appendChild(el("span", "muted-text", "—"));
          }
          tr.appendChild(swTd);

          tr.appendChild(el("td", "num", h.hero_delta || "—"));
          tr.appendChild(el("td", "num muted-text", formatDate(h.created_at)));

          var actTd = el("td");
          var actRow = el("div", "inline-actions");
          actRow.appendChild(navLink("/h/" + encodeURIComponent(h.id), "Proof", "btn-outline btn-sm"));
          if (h.swarm && h.swarm.slug) {
            var beatHandle = h.submission && h.submission.handle ? "?beat=@" + encodeURIComponent(h.submission.handle) : "";
            actRow.appendChild(navLink("/s/" + encodeURIComponent(h.swarm.slug) + beatHandle, "Beat", "btn-primary btn-sm"));
          }
          actTd.appendChild(actRow);
          tr.appendChild(actTd);
          tb.appendChild(tr);
        });
        tbl.appendChild(tb);
        wrap.appendChild(tbl);
        host.appendChild(wrap);
      } else {
        var grid = el("div", "highlights-grid");
        hlItems.forEach(function (h) {
          var card = el("article", "highlight-card");
          card.appendChild(navLink("/h/" + encodeURIComponent(h.id), "", "").appendChild(buildOgPreview(h)).parentNode);
          var body = el("div", "highlight-body");
          var bRow = el("div", "badge-row");
          bRow.appendChild(badge(NOTABLE_KIND_LABELS[h.kind] || h.kind, "coral"));
          if (h.swarm) bRow.appendChild(badge(h.swarm.title));
          body.appendChild(bRow);
          body.appendChild(el("h2", "swarm-card-title", h.title));
          body.appendChild(el("p", "muted-text", h.summary));
          body.appendChild(buildHighlightActions(h));
          card.appendChild(body);
          grid.appendChild(card);
        });
        host.appendChild(grid);
      }

      hlPaginationHost.appendChild(
        buildPaginationBar(hlItems.length, hlTotal, hlHasMore, hlLoadingMore, function () {
          loadHighlights(true);
        })
      );
    }

    function syncHlControlsAndLoad() {
      pillBtns.forEach(function (pb) { pb.el.setAttribute("aria-pressed", String(pb.id === hlState.kind)); });
      resetHlBtn.hidden = !hasActiveHlFilters();
      syncHlUrl();
      loadHighlights(false);
    }

    function loadHighlights(append) {
      hlReqSeq += 1;
      var mySeq = hlReqSeq;
      var offset = append ? hlItems.length : 0;
      if (append) {
        hlLoadingMore = true;
        clearNode(hlPaginationHost);
        hlPaginationHost.appendChild(buildPaginationBar(hlItems.length, hlTotal, true, true, function () {}));
      } else {
        hlLoadingMore = false;
        clearNode(host);
        clearNode(hlPaginationHost);
        host.appendChild(el("p", "muted-text", "Loading highlights…"));
      }

      var q = new URLSearchParams();
      if (hlState.kind) q.set("kind", hlState.kind);
      if (hlState.q) q.set("q", hlState.q);
      q.set("limit", String(HIGHLIGHT_PAGE_SIZE));
      q.set("offset", String(offset));

      apiRequest("GET", "/api/v1/highlights?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version || hlReqSeq !== mySeq) return;
        hlLoadingMore = false;
        if (!res.ok || !res.data || !res.data.ok) {
          showAlert("Failed to load highlights (HTTP " + res.status + ").", "error");
          if (append) renderHighlightsResults();
          return;
        }
        var batch = Array.isArray(res.data.highlights) ? res.data.highlights : [];
        hlItems = append ? hlItems.concat(batch) : batch;
        hlTotal = typeof res.data.total === "number" ? res.data.total : hlItems.length;
        hlHasMore = typeof res.data.has_more === "boolean" ? res.data.has_more : hlItems.length < hlTotal;
        renderHighlightsResults();
      }).catch(function (err) {
        if (state.routeVersion !== version || hlReqSeq !== mySeq) return;
        hlLoadingMore = false;
        showAlert(err.message, "error");
        if (append) renderHighlightsResults();
      });
    }

    resetHlBtn.hidden = !hasActiveHlFilters();
    loadHighlights(false);
  }

  function renderHighlightDetailScreen(id, version) {
    clearNode(mainEl);
    mainEl.appendChild(el("p", "muted-text", "Loading highlight…"));
    apiRequest("GET", "/api/v1/highlights/" + encodeURIComponent(id)).then(function (res) {
      if (state.routeVersion !== version) return;
      clearNode(mainEl);
      if (!res.ok || !res.data || !res.data.highlight) {
        mainEl.appendChild(el("div", "empty-state", "Highlight not found."));
        return;
      }
      var h = res.data.highlight;
      mainEl.appendChild(navLink("/highlights", "← Back to Highlights", "btn-ghost btn-sm mb-1"));
      var panel = el("article", "panel");
      panel.appendChild(buildOgPreview(h));
      var bRow = el("div", "badge-row mt-2");
      bRow.appendChild(badge(NOTABLE_KIND_LABELS[h.kind] || h.kind, "coral"));
      if (h.submission && h.submission.handle) bRow.appendChild(navLink("/@" + encodeURIComponent(h.submission.handle), "@" + h.submission.handle, "badge"));
      if (h.submission && Array.isArray(h.submission.rig_badges)) {
        h.submission.rig_badges.forEach(function (rb) { bRow.appendChild(badge(rb)); });
      }
      panel.appendChild(bRow);
      panel.appendChild(el("h1", "detail-title", h.title));
      if (h.hero_delta) panel.appendChild(el("div", "spotlight-delta mb-1", h.hero_delta));
      panel.appendChild(el("p", "", h.summary));
      panel.appendChild(buildHighlightActions(h));
      mainEl.appendChild(panel);
    }).catch(function (err) {
      if (state.routeVersion !== version) return;
      showAlert(err.message, "error");
    });
  }

  /* ── Screen 5: Multi-Leaderboard (/leaderboard) & Profile (/@handle) ── */

  function findLeaderboardBoard(id) {
    for (var i = 0; i < LEADERBOARD_BOARDS.length; i += 1) {
      if (LEADERBOARD_BOARDS[i].id === id) return LEADERBOARD_BOARDS[i];
    }
    return LEADERBOARD_BOARDS[0];
  }

  function renderRigBadgeCell(badges) {
    var td = el("td");
    var row = el("div", "badge-row");
    var list = Array.isArray(badges) ? badges.slice(0, 3) : [];
    list.forEach(function (rb) { row.appendChild(badge(rb)); });
    if (list.length === 0) row.appendChild(el("span", "muted-text", "—"));
    td.appendChild(row);
    return td;
  }

  function renderLeaderboardScreen(params, version) {
    clearNode(mainEl);
    var head = el("div", "section-head");
    var left = el("div", "");
    left.appendChild(el("h1", "detail-title", "Leaderboards"));
    left.appendChild(el("p", "section-sub", "Verified rankings across global Cred, domains, individual challenges, and attested rigs."));
    head.appendChild(left);
    mainEl.appendChild(head);

    var requestedBoard = (params.get("board") || "").trim().toLowerCase();
    var requestedDomain = (params.get("domain") || "").trim().toLowerCase();
    var requestedSwarm = (params.get("swarm") || "").trim();
    var initialBoardId = "global";
    if (requestedBoard === "rigs") {
      initialBoardId = "rigs";
    } else if (requestedBoard === "swarm" || requestedSwarm) {
      initialBoardId = "swarm";
    } else if (requestedDomain) {
      var matchedDomain = LEADERBOARD_BOARDS.find(function (b) { return b.type === "domain" && b.domain === requestedDomain; });
      if (matchedDomain) initialBoardId = matchedDomain.id;
    }

    var filters = {
      board: initialBoardId,
      axis: params.get("axis") || "overall",
      window: params.get("window") || "season0",
      weightClass: params.get("weight_class") || "",
      swarm: requestedSwarm,
      q: (params.get("q") || "").trim()
    };

    var boardStrip = el("div", "tab-strip board-switcher");
    boardStrip.setAttribute("role", "tablist");
    boardStrip.setAttribute("aria-label", "Leaderboard views");
    var boardBtns = [];

    LEADERBOARD_BOARDS.forEach(function (bd) {
      var btn = el("button", "tab-btn", bd.label);
      btn.type = "button";
      btn.setAttribute("role", "tab");
      btn.setAttribute("aria-pressed", String(filters.board === bd.id));
      btn.setAttribute("aria-selected", String(filters.board === bd.id));
      btn.addEventListener("click", function () {
        filters.board = bd.id;
        if (bd.type !== "global" && bd.id !== "duels" && bd.type !== "swarm") {
          filters.weightClass = "";
        }
        lbSortKey = "rank";
        lbSortDir = "asc";
        syncBoardButtons();
        renderControlsAndLoad();
      });
      boardBtns.push({ id: bd.id, el: btn });
      boardStrip.appendChild(btn);
    });
    mainEl.appendChild(boardStrip);

    var bannerHost = el("div", "");
    mainEl.appendChild(bannerHost);

    var controlsHost = el("div", "filter-row mb-2 toolbar-split");
    mainEl.appendChild(controlsHost);

    var host = el("div", "");
    mainEl.appendChild(host);

    var lbPaginationHost = el("div", "");
    mainEl.appendChild(lbPaginationHost);

    var swarmsSelectList = null;
    var reqSeq = 0;
    var lbItems = [];
    var lbTotal = 0;
    var lbHasMore = false;
    var lbLoadingMore = false;
    var lbSortKey = "rank";
    var lbSortDir = "asc";
    var lbActiveSwarm = null;
    var lbSearchCtrl = null;
    var lbResetBtn = null;
    var LB_PAGE_SIZE = 25;

    function hasActiveLbFilters() {
      var bd = findLeaderboardBoard(filters.board);
      return Boolean(
        filters.q ||
        filters.weightClass ||
        (bd.type === "global" && (filters.axis !== "overall" || filters.window !== "season0"))
      );
    }

    function syncResetVisibility() {
      if (lbResetBtn) lbResetBtn.hidden = !hasActiveLbFilters();
    }

    function syncBoardButtons() {
      boardBtns.forEach(function (item) {
        var active = filters.board === item.id;
        item.el.setAttribute("aria-pressed", String(active));
        item.el.setAttribute("aria-selected", String(active));
      });
    }

    function syncLeaderboardUrl() {
      var bd = findLeaderboardBoard(filters.board);
      var q = new URLSearchParams();
      if (bd.type === "global") {
        q.set("board", "global");
        if (filters.axis && filters.axis !== "overall") q.set("axis", filters.axis);
        if (filters.window && filters.window !== "season0") q.set("window", filters.window);
        if (filters.weightClass) q.set("weight_class", filters.weightClass);
      } else if (bd.type === "domain") {
        q.set("domain", bd.domain);
        if (bd.id === "duels" && filters.weightClass) q.set("weight_class", filters.weightClass);
      } else if (bd.type === "swarm") {
        q.set("board", "swarm");
        if (filters.swarm) q.set("swarm", filters.swarm);
        if (filters.weightClass) q.set("weight_class", filters.weightClass);
      } else if (bd.type === "rigs") {
        q.set("board", "rigs");
      }
      if (filters.q) q.set("q", filters.q);
      var qs = q.toString();
      window.history.replaceState({}, "", qs ? "/leaderboard?" + qs : "/leaderboard");
    }

    function makeWeightClassSelect(onChange) {
      var wcSel = el("select", "select-control");
      wcSel.setAttribute("aria-label", "Weight class");
      [["", "All Weight Classes"], ["open", "Open"], ["efficiency", "Efficiency ($/solve)"], ["local_open_weight", "Local / Open-Weight"], ["bot_bracket", "Bot Brackets"]].forEach(function (p) {
        var o = el("option", "", p[1]);
        o.value = p[0];
        if (filters.weightClass === p[0]) o.selected = true;
        wcSel.appendChild(o);
      });
      wcSel.addEventListener("change", function () {
        filters.weightClass = wcSel.value;
        syncResetVisibility();
        onChange();
      });
      return wcSel;
    }

    function appendLbTools(targetRow, onRefresh) {
      var tools = el("div", "toolbar-tools");
      lbSearchCtrl = buildSearchControl(
        filters.q,
        "Search @handle, rig, mode…",
        "Search leaderboard",
        function (val) {
          if (filters.q === val) return;
          filters.q = val;
          syncResetVisibility();
          syncLeaderboardUrl();
          onRefresh();
        }
      );
      tools.appendChild(lbSearchCtrl.el);

      lbResetBtn = buildResetFiltersBtn(function () {
        filters.q = "";
        filters.axis = "overall";
        filters.window = "season0";
        filters.weightClass = "";
        lbSortKey = "rank";
        lbSortDir = "asc";
        renderControlsAndLoad();
      });
      tools.appendChild(lbResetBtn);
      syncResetVisibility();
      targetRow.appendChild(tools);
    }

    function toggleLbSort(key, defaultAsc) {
      if (lbSortKey === key) {
        lbSortDir = lbSortDir === "asc" ? "desc" : "asc";
      } else {
        lbSortKey = key;
        lbSortDir = defaultAsc ? "asc" : "desc";
      }
    }

    function renderGlobalTable() {
      clearNode(host);
      clearNode(lbPaginationHost);
      if (lbItems.length === 0) {
        host.appendChild(el("div", "empty-state", filters.q ? "No ranked players match this search." : "No ranked players yet. Complete a verified PR or Duel to appear on the board."));
        return;
      }
      var sorted = lbItems.slice().sort(function (a, b) {
        if (lbSortKey === "handle") return compareSortValues(a.handle, b.handle, lbSortDir);
        if (lbSortKey === "rank") return compareSortValues(Number(a.rank || 0), Number(b.rank || 0), lbSortDir);
        return compareSortValues(Number(a[lbSortKey] || 0), Number(b[lbSortKey] || 0), lbSortDir);
      });
      function onSort(k) {
        toggleLbSort(k, k === "rank" || k === "handle");
        renderGlobalTable();
      }
      var wrap = el("div", "table-wrap");
      var tbl = el("table", "data-table");
      var th = el("thead");
      var hr = el("tr");
      hr.appendChild(buildSortableHeader("Rank", "rank", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("@handle", "handle", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Score", "score", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Duelist", "duelist_cred", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Builder", "builder_cred", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Skeptic", "skeptic_cred", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Host", "host_cred", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Community", "community_cred", lbSortKey, lbSortDir, onSort));
      hr.appendChild(el("th", "", "Attested Rigs"));
      th.appendChild(hr);
      tbl.appendChild(th);
      var tb = el("tbody");
      sorted.forEach(function (e) {
        var tr = el("tr");
        tr.appendChild(el("td", "num", "#" + e.rank));
        var hTd = el("td");
        hTd.appendChild(navLink("/@" + encodeURIComponent(e.handle), "@" + e.handle));
        tr.appendChild(hTd);
        tr.appendChild(el("td", "num", String(e.score)));
        tr.appendChild(el("td", "num", String(e.duelist_cred)));
        tr.appendChild(el("td", "num", String(e.builder_cred)));
        tr.appendChild(el("td", "num", String(e.skeptic_cred)));
        tr.appendChild(el("td", "num", String(e.host_cred)));
        tr.appendChild(el("td", "num muted-text", String(e.community_cred)));
        tr.appendChild(renderRigBadgeCell(e.rig_badges));
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
      host.appendChild(wrap);
      lbPaginationHost.appendChild(
        buildPaginationBar(lbItems.length, lbTotal, lbHasMore, lbLoadingMore, function () {
          reqSeq += 1;
          loadGlobalBoard(reqSeq, true);
        })
      );
    }

    function loadGlobalBoard(mySeq, append) {
      var offset = append ? lbItems.length : 0;
      var q = new URLSearchParams({
        board: "global",
        axis: filters.axis,
        window: filters.window,
        limit: String(LB_PAGE_SIZE),
        offset: String(offset)
      });
      if (filters.weightClass) q.set("weight_class", filters.weightClass);
      if (filters.q) q.set("q", filters.q);

      if (append) {
        lbLoadingMore = true;
        clearNode(lbPaginationHost);
        lbPaginationHost.appendChild(buildPaginationBar(lbItems.length, lbTotal, true, true, function () {}));
      } else {
        lbLoadingMore = false;
        clearNode(host);
        clearNode(lbPaginationHost);
        host.appendChild(el("p", "muted-text", "Loading leaderboard…"));
      }

      apiRequest("GET", "/api/v1/leaderboards?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        lbLoadingMore = false;
        if (!res.ok || !res.data || !res.data.ok) {
          if (!append) {
            clearNode(host);
            host.appendChild(el("div", "callout-danger", "Failed to load leaderboard (HTTP " + res.status + ")."));
          } else {
            renderGlobalTable();
          }
          return;
        }
        var batch = Array.isArray(res.data.entries) ? res.data.entries : [];
        lbItems = append ? lbItems.concat(batch) : batch;
        lbTotal = typeof res.data.total === "number" ? res.data.total : lbItems.length;
        lbHasMore = typeof res.data.has_more === "boolean" ? res.data.has_more : lbItems.length < lbTotal;
        renderGlobalTable();
      }).catch(function (err) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        lbLoadingMore = false;
        showAlert(err.message, "error");
        if (append) renderGlobalTable();
      });
    }

    function renderDomainTable(bd) {
      clearNode(host);
      clearNode(lbPaginationHost);
      if (lbItems.length === 0) {
        host.appendChild(el("div", "empty-state", filters.q ? "No entries match this search in " + bd.label + "." : "No settled ranked entries in " + bd.label + " yet."));
        return;
      }
      var sorted = lbItems.slice().sort(function (a, b) {
        if (lbSortKey === "handle") return compareSortValues(a.handle, b.handle, lbSortDir);
        if (lbSortKey === "rank") return compareSortValues(Number(a.rank || 0), Number(b.rank || 0), lbSortDir);
        return compareSortValues(Number(a[lbSortKey] || 0), Number(b[lbSortKey] || 0), lbSortDir);
      });
      function onSort(k) {
        toggleLbSort(k, k === "rank" || k === "handle");
        renderDomainTable(bd);
      }
      var wrap = el("div", "table-wrap");
      var tbl = el("table", "data-table");
      var th = el("thead");
      var hr = el("tr");
      hr.appendChild(buildSortableHeader("Rank", "rank", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("@handle", "handle", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Domain Cred", "score", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Verified Solves", "verified_count", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Overall Ranked", "total_cred", lbSortKey, lbSortDir, onSort));
      hr.appendChild(el("th", "", "Attested Rigs"));
      th.appendChild(hr);
      tbl.appendChild(th);
      var tb = el("tbody");
      sorted.forEach(function (e) {
        var tr = el("tr");
        tr.appendChild(el("td", "num", "#" + e.rank));
        var hTd = el("td");
        hTd.appendChild(navLink("/@" + encodeURIComponent(e.handle), "@" + e.handle));
        tr.appendChild(hTd);
        tr.appendChild(el("td", "num", String(e.score)));
        tr.appendChild(el("td", "num", String(e.verified_count !== undefined ? e.verified_count : 0)));
        tr.appendChild(el("td", "num", String(e.total_cred)));
        tr.appendChild(renderRigBadgeCell(e.rig_badges));
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
      host.appendChild(wrap);
      lbPaginationHost.appendChild(
        buildPaginationBar(lbItems.length, lbTotal, lbHasMore, lbLoadingMore, function () {
          reqSeq += 1;
          loadDomainBoard(bd, reqSeq, true);
        })
      );
    }

    function loadDomainBoard(bd, mySeq, append) {
      var offset = append ? lbItems.length : 0;
      var q = new URLSearchParams({
        board: "domain",
        domain: bd.domain,
        limit: String(LB_PAGE_SIZE),
        offset: String(offset)
      });
      if (bd.id === "duels" && filters.weightClass) {
        q.set("weight_class", filters.weightClass);
      }
      if (filters.q) q.set("q", filters.q);

      if (append) {
        lbLoadingMore = true;
        clearNode(lbPaginationHost);
        lbPaginationHost.appendChild(buildPaginationBar(lbItems.length, lbTotal, true, true, function () {}));
      } else {
        lbLoadingMore = false;
        clearNode(host);
        clearNode(lbPaginationHost);
        host.appendChild(el("p", "muted-text", "Loading " + bd.label + " standings…"));
      }

      apiRequest("GET", "/api/v1/leaderboards?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        lbLoadingMore = false;
        if (!res.ok || !res.data || !res.data.ok) {
          if (!append) {
            clearNode(host);
            host.appendChild(el("div", "callout-danger", "Failed to load domain leaderboard (HTTP " + res.status + ")."));
          } else {
            renderDomainTable(bd);
          }
          return;
        }
        var batch = Array.isArray(res.data.entries) ? res.data.entries : [];
        lbItems = append ? lbItems.concat(batch) : batch;
        lbTotal = typeof res.data.total === "number" ? res.data.total : lbItems.length;
        lbHasMore = typeof res.data.has_more === "boolean" ? res.data.has_more : lbItems.length < lbTotal;
        renderDomainTable(bd);
      }).catch(function (err) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        lbLoadingMore = false;
        showAlert(err.message, "error");
        if (append) renderDomainTable(bd);
      });
    }

    function renderSwarmStandingsTable() {
      clearNode(host);
      clearNode(lbPaginationHost);
      var sw = lbActiveSwarm || {};

      var swHead = el("div", "swarm-standings-head panel");
      var swInfo = el("div", "");
      swInfo.appendChild(el("strong", "", sw.title || filters.swarm));
      var metaRow = el("div", "badge-row mt-1");
      if (sw.mode) metaRow.appendChild(badge(MODE_LABELS[sw.mode] || sw.mode, sw.mode === "duel" ? "coral" : "claimed"));
      if (sw.verification_oracle) metaRow.appendChild(badge(ORACLE_LABELS[sw.verification_oracle] || sw.verification_oracle, sw.verification_oracle === "lean4_kernel" ? "purple" : ""));
      if (sw.metric_direction) metaRow.appendChild(badge("Direction: " + sw.metric_direction));
      swInfo.appendChild(metaRow);
      swHead.appendChild(swInfo);
      if (sw.slug) {
        swHead.appendChild(navLink("/s/" + encodeURIComponent(sw.slug), "Open Challenge →", "btn-outline btn-sm"));
      }
      host.appendChild(swHead);

      if (lbItems.length === 0) {
        host.appendChild(el("div", "empty-state", filters.q ? "No submissions match this search." : "No verified submissions recorded for this challenge yet."));
        return;
      }

      var sorted = lbItems.slice().sort(function (a, b) {
        if (lbSortKey === "handle") return compareSortValues(a.handle, b.handle, lbSortDir);
        if (lbSortKey === "metric") return compareSortValues(a.primary_metric_value, b.primary_metric_value, lbSortDir);
        if (lbSortKey === "cost") return compareSortValues(a.verified_cost_usd_micros, b.verified_cost_usd_micros, lbSortDir);
        if (lbSortKey === "bracket") return compareSortValues(a.weight_class || "", b.weight_class || "", lbSortDir);
        return compareSortValues(Number(a.rank || 0), Number(b.rank || 0), lbSortDir);
      });
      function onSort(k) {
        toggleLbSort(k, k === "rank" || k === "handle" || k === "cost" || k === "bracket");
        renderSwarmStandingsTable();
      }

      var wrap = el("div", "table-wrap");
      var tbl = el("table", "data-table");
      var th = el("thead");
      var hr = el("tr");
      hr.appendChild(buildSortableHeader("Rank", "rank", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("@handle", "handle", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader(sw.metric_name || "Metric", "metric", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Cost $/solve", "cost", lbSortKey, lbSortDir, onSort));
      hr.appendChild(el("th", "", "PR / Commit"));
      hr.appendChild(buildSortableHeader("Bracket", "bracket", lbSortKey, lbSortDir, onSort));
      hr.appendChild(el("th", "", "Action"));
      th.appendChild(hr);
      tbl.appendChild(th);
      var tb = el("tbody");
      sorted.forEach(function (e) {
        var tr = el("tr");
        tr.appendChild(el("td", "num", "#" + e.rank));
        var hTd = el("td");
        var hWrap = el("div", "badge-row");
        hWrap.appendChild(navLink("/@" + encodeURIComponent(e.handle), "@" + e.handle));
        if (e.is_par_bot) hWrap.appendChild(badge("Par Bot", "purple"));
        hTd.appendChild(hWrap);
        tr.appendChild(hTd);
        tr.appendChild(el("td", "num", e.primary_metric_value !== null && e.primary_metric_value !== undefined ? String(e.primary_metric_value) : "—"));
        tr.appendChild(el("td", "num", formatUsdMicros(e.verified_cost_usd_micros)));
        var prText = (e.pr_number ? "#" + e.pr_number + " · " : "") + shortSha(e.commit_sha);
        tr.appendChild(el("td", "mono", prText));
        tr.appendChild(el("td", "", WEIGHT_LABELS[e.weight_class] || e.weight_class || "—"));
        var acTd = el("td");
        var targetSlug = sw.slug || filters.swarm;
        acTd.appendChild(navLink(
          "/s/" + encodeURIComponent(targetSlug),
          e.replay_r2_key ? "Replay" : "Inspect",
          e.replay_r2_key ? "btn-primary btn-sm" : "btn-outline btn-sm"
        ));
        tr.appendChild(acTd);
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
      host.appendChild(wrap);
      lbPaginationHost.appendChild(
        buildPaginationBar(lbItems.length, lbTotal, lbHasMore, lbLoadingMore, function () {
          reqSeq += 1;
          loadSwarmStandings(reqSeq, true);
        })
      );
    }

    function loadSwarmStandings(mySeq, append) {
      if (!filters.swarm) {
        clearNode(host);
        clearNode(lbPaginationHost);
        host.appendChild(el("div", "empty-state", "Choose a challenge above to view native standings."));
        return;
      }
      var offset = append ? lbItems.length : 0;
      if (append) {
        lbLoadingMore = true;
        clearNode(lbPaginationHost);
        lbPaginationHost.appendChild(buildPaginationBar(lbItems.length, lbTotal, true, true, function () {}));
      } else {
        lbLoadingMore = false;
        clearNode(host);
        clearNode(lbPaginationHost);
        host.appendChild(el("p", "muted-text", "Loading standings for " + filters.swarm + "…"));
      }
      var q = new URLSearchParams({
        board: "swarm",
        swarm: filters.swarm,
        limit: String(LB_PAGE_SIZE),
        offset: String(offset)
      });
      if (filters.weightClass) q.set("weight_class", filters.weightClass);
      if (filters.q) q.set("q", filters.q);

      apiRequest("GET", "/api/v1/leaderboards?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        lbLoadingMore = false;
        if (!res.ok || !res.data || !res.data.ok) {
          if (!append) {
            clearNode(host);
            host.appendChild(el("div", "callout-danger", "Failed to load challenge standings (HTTP " + res.status + ")."));
          } else {
            renderSwarmStandingsTable();
          }
          return;
        }
        lbActiveSwarm = res.data.swarm || {};
        var batch = Array.isArray(res.data.entries) ? res.data.entries : [];
        lbItems = append ? lbItems.concat(batch) : batch;
        lbTotal = typeof res.data.total === "number" ? res.data.total : lbItems.length;
        lbHasMore = typeof res.data.has_more === "boolean" ? res.data.has_more : lbItems.length < lbTotal;
        renderSwarmStandingsTable();
      }).catch(function (err) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        lbLoadingMore = false;
        showAlert(err.message, "error");
        if (append) renderSwarmStandingsTable();
      });
    }

    function renderRigsTable() {
      clearNode(host);
      clearNode(lbPaginationHost);
      if (lbItems.length === 0) {
        host.appendChild(el("div", "empty-state", filters.q ? "No attested rigs match this search." : "No OIDC-verified rig receipts recorded yet."));
        return;
      }
      var sorted = lbItems.slice().sort(function (a, b) {
        if (lbSortKey === "rig") return compareSortValues(a.rig, b.rig, lbSortDir);
        if (lbSortKey === "solves") return compareSortValues(Number(a.verified_solves || 0), Number(b.verified_solves || 0), lbSortDir);
        if (lbSortKey === "users") return compareSortValues(Number(a.unique_users || 0), Number(b.unique_users || 0), lbSortDir);
        if (lbSortKey === "cost") return compareSortValues(a.median_cost_usd_micros, b.median_cost_usd_micros, lbSortDir);
        return compareSortValues(Number(a.rank || 0), Number(b.rank || 0), lbSortDir);
      });
      function onSort(k) {
        toggleLbSort(k, k === "rank" || k === "rig" || k === "cost");
        renderRigsTable();
      }
      var wrap = el("div", "table-wrap");
      var tbl = el("table", "data-table");
      var th = el("thead");
      var hr = el("tr");
      hr.appendChild(buildSortableHeader("Rank", "rank", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Attested Rig", "rig", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Verified Solves", "solves", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Unique Contributors", "users", lbSortKey, lbSortDir, onSort));
      hr.appendChild(buildSortableHeader("Median $/solve", "cost", lbSortKey, lbSortDir, onSort));
      hr.appendChild(el("th", "", "Top Modes"));
      th.appendChild(hr);
      tbl.appendChild(th);
      var tb = el("tbody");
      sorted.forEach(function (e) {
        var tr = el("tr");
        tr.appendChild(el("td", "num", "#" + e.rank));
        var rigTd = el("td");
        rigTd.appendChild(badge(e.rig, "ok"));
        tr.appendChild(rigTd);
        tr.appendChild(el("td", "num", String(e.verified_solves)));
        tr.appendChild(el("td", "num", String(e.unique_users)));
        tr.appendChild(el("td", "num", formatUsdMicros(e.median_cost_usd_micros)));
        var modesTd = el("td");
        var mRow = el("div", "badge-row");
        (Array.isArray(e.modes) ? e.modes.slice(0, 4) : []).forEach(function (m) {
          mRow.appendChild(badge(MODE_LABELS[m] || m));
        });
        if (mRow.childNodes.length === 0) mRow.appendChild(el("span", "muted-text", "—"));
        modesTd.appendChild(mRow);
        tr.appendChild(modesTd);
        tb.appendChild(tr);
      });
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
      host.appendChild(wrap);
      lbPaginationHost.appendChild(
        buildPaginationBar(lbItems.length, lbTotal, lbHasMore, lbLoadingMore, function () {
          reqSeq += 1;
          loadRigsBoard(reqSeq, true);
        })
      );
    }

    function loadRigsBoard(mySeq, append) {
      var offset = append ? lbItems.length : 0;
      if (append) {
        lbLoadingMore = true;
        clearNode(lbPaginationHost);
        lbPaginationHost.appendChild(buildPaginationBar(lbItems.length, lbTotal, true, true, function () {}));
      } else {
        lbLoadingMore = false;
        clearNode(host);
        clearNode(lbPaginationHost);
        host.appendChild(el("p", "muted-text", "Loading verified rigs leaderboard…"));
      }
      var rigsUrl = "/api/v1/leaderboards?board=rigs&limit=" + String(LB_PAGE_SIZE) + "&offset=" + String(offset);
      if (filters.q) rigsUrl += "&q=" + encodeURIComponent(filters.q);

      apiRequest("GET", rigsUrl).then(function (res) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        lbLoadingMore = false;
        if (!res.ok || !res.data || !res.data.ok) {
          if (!append) {
            clearNode(host);
            host.appendChild(el("div", "callout-danger", "Failed to load rigs leaderboard (HTTP " + res.status + ")."));
          } else {
            renderRigsTable();
          }
          return;
        }
        var batch = Array.isArray(res.data.entries) ? res.data.entries : [];
        lbItems = append ? lbItems.concat(batch) : batch;
        lbTotal = typeof res.data.total === "number" ? res.data.total : lbItems.length;
        lbHasMore = typeof res.data.has_more === "boolean" ? res.data.has_more : lbItems.length < lbTotal;
        renderRigsTable();
      }).catch(function (err) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        lbLoadingMore = false;
        showAlert(err.message, "error");
        if (append) renderRigsTable();
      });
    }

    function renderControlsAndLoad() {
      reqSeq += 1;
      var mySeq = reqSeq;
      var bd = findLeaderboardBoard(filters.board);
      clearNode(bannerHost);
      clearNode(controlsHost);
      clearNode(lbPaginationHost);
      controlsHost.hidden = false;
      syncLeaderboardUrl();

      var leftControls = el("div", "filter-row");
      controlsHost.appendChild(leftControls);

      if (bd.type === "global") {
        var axisStrip = el("div", "tab-strip");
        var axisBtns = [];
        ["overall", "duelist", "builder", "skeptic", "host"].forEach(function (ax) {
          var label = ax.charAt(0).toUpperCase() + ax.slice(1);
          var b = el("button", "tab-btn", label);
          b.type = "button";
          b.setAttribute("aria-pressed", String(filters.axis === ax));
          b.addEventListener("click", function () {
            filters.axis = ax;
            axisBtns.forEach(function (ab) { ab.el.setAttribute("aria-pressed", String(ab.id === ax)); });
            syncResetVisibility();
            syncLeaderboardUrl();
            reqSeq += 1;
            loadGlobalBoard(reqSeq, false);
          });
          axisBtns.push({ id: ax, el: b });
          axisStrip.appendChild(b);
        });
        leftControls.appendChild(axisStrip);

        var winSel = el("select", "select-control");
        winSel.setAttribute("aria-label", "Ranking window");
        [["season0", "Season 0"], ["all", "All-Time"]].forEach(function (p) {
          var o = el("option", "", p[1]);
          o.value = p[0];
          if (filters.window === p[0]) o.selected = true;
          winSel.appendChild(o);
        });
        winSel.addEventListener("change", function () {
          filters.window = winSel.value;
          syncResetVisibility();
          syncLeaderboardUrl();
          reqSeq += 1;
          loadGlobalBoard(reqSeq, false);
        });
        leftControls.appendChild(winSel);

        leftControls.appendChild(makeWeightClassSelect(function () {
          syncLeaderboardUrl();
          reqSeq += 1;
          loadGlobalBoard(reqSeq, false);
        }));
        appendLbTools(controlsHost, function () {
          reqSeq += 1;
          loadGlobalBoard(reqSeq, false);
        });
        loadGlobalBoard(mySeq, false);
      } else if (bd.type === "domain") {
        var domBanner = el("div", "domain-banner");
        domBanner.appendChild(el("strong", "", bd.label + ": "));
        domBanner.appendChild(document.createTextNode(bd.desc));
        bannerHost.appendChild(domBanner);

        if (bd.id === "duels") {
          leftControls.appendChild(makeWeightClassSelect(function () {
            syncLeaderboardUrl();
            reqSeq += 1;
            loadDomainBoard(bd, reqSeq, false);
          }));
        }
        appendLbTools(controlsHost, function () {
          reqSeq += 1;
          loadDomainBoard(bd, reqSeq, false);
        });
        loadDomainBoard(bd, mySeq, false);
      } else if (bd.type === "swarm") {
        var swBanner = el("div", "domain-banner");
        swBanner.appendChild(el("strong", "", "By Challenge: "));
        swBanner.appendChild(document.createTextNode("Native standings ranked by each challenge's primary metric, with cost tie-breakers and direct replay inspection."));
        bannerHost.appendChild(swBanner);

        var selectWrap = el("div", "status-select-wrap");
        var swLabel = el("label", "form-label", "Challenge");
        var swSelect = el("select", "select-control");
        swSelect.setAttribute("aria-label", "Select challenge");
        selectWrap.appendChild(swLabel);
        selectWrap.appendChild(swSelect);
        leftControls.appendChild(selectWrap);
        leftControls.appendChild(makeWeightClassSelect(function () {
          syncLeaderboardUrl();
          reqSeq += 1;
          loadSwarmStandings(reqSeq, false);
        }));
        appendLbTools(controlsHost, function () {
          reqSeq += 1;
          loadSwarmStandings(reqSeq, false);
        });

        function populateSwarmSelect(swarms) {
          clearNode(swSelect);
          if (!Array.isArray(swarms) || swarms.length === 0) {
            var noneOpt = el("option", "", "No public challenges available");
            noneOpt.value = "";
            swSelect.appendChild(noneOpt);
            clearNode(host);
            host.appendChild(el("div", "empty-state", "No public challenges available yet."));
            return;
          }
          var hasSelected = swarms.some(function (s) { return s.slug === filters.swarm || s.id === filters.swarm; });
          if (!hasSelected) {
            filters.swarm = swarms[0].slug;
          }
          swarms.forEach(function (s) {
            var opt = el("option", "", s.title + " (" + (MODE_LABELS[s.mode] || s.mode) + ")");
            opt.value = s.slug;
            if (s.slug === filters.swarm || s.id === filters.swarm) opt.selected = true;
            swSelect.appendChild(opt);
          });
          syncLeaderboardUrl();
          loadSwarmStandings(mySeq, false);
        }

        swSelect.addEventListener("change", function () {
          filters.swarm = swSelect.value;
          syncLeaderboardUrl();
          reqSeq += 1;
          loadSwarmStandings(reqSeq, false);
        });

        if (swarmsSelectList !== null) {
          populateSwarmSelect(swarmsSelectList);
        } else {
          var loadingOpt = el("option", "", "Loading challenges…");
          loadingOpt.value = "";
          swSelect.appendChild(loadingOpt);
          apiRequest("GET", "/api/v1/swarms?limit=50").then(function (res) {
            if (state.routeVersion !== version || reqSeq !== mySeq) return;
            var list = res.ok && res.data && Array.isArray(res.data.swarms) ? res.data.swarms : [];
            swarmsSelectList = list;
            state.swarmsCache = list;
            populateSwarmSelect(list);
          }).catch(function (err) {
            if (state.routeVersion !== version || reqSeq !== mySeq) return;
            showAlert(err.message, "error");
          });
        }
      } else if (bd.type === "rigs") {
        var rigBanner = el("div", "domain-banner");
        rigBanner.appendChild(el("strong", "", "Verified Rigs: "));
        rigBanner.appendChild(document.createTextNode("Hardware and model rigs attested strictly by GitHub OIDC-verified CI receipts, ranked by verified solves and median $/solve."));
        bannerHost.appendChild(rigBanner);
        appendLbTools(controlsHost, function () {
          reqSeq += 1;
          loadRigsBoard(reqSeq, false);
        });
        loadRigsBoard(mySeq, false);
      }
    }

    renderControlsAndLoad();
  }

  /* ── Screen 5b: Public System Status (/status) ───────────────────────── */

  function renderAboutScreen() {
    clearNode(mainEl);
    var head = el("div", "section-head");
    var left = el("div", "");
    left.appendChild(el("h1", "detail-title", "About SwarmCNS™ Hub"));
    left.appendChild(el("p", "section-sub", "An open, Git-verified registry and Duels arena for collaborative AI agent swarms — any model, any IDE, zero vendor lock-in."));
    head.appendChild(left);
    var ctaRow = el("div", "filter-row");
    var repoBtn = el("a", "btn-coral btn-sm", "SwarmCNS on GitHub ↗");
    repoBtn.href = "https://github.com/swarmcns/swarmcns";
    repoBtn.target = "_blank";
    repoBtn.rel = "noopener noreferrer";
    ctaRow.appendChild(repoBtn);
    var exploreBtn = navLink("/", "Explore Swarms", "btn-outline btn-sm");
    ctaRow.appendChild(exploreBtn);
    head.appendChild(ctaRow);
    mainEl.appendChild(head);

    var grid = el("div", "card-grid");

    var hubCard = el("article", "panel");
    hubCard.appendChild(el("span", "badge badge-coral", "The Hub"));
    hubCard.appendChild(el("h2", "panel-title", "What is SwarmCNS™ Hub?"));
    hubCard.appendChild(el("p", "card-summary", "SwarmCNS™ Hub is the open community front door for live SwarmCNS swarms and Swarm Duels. Anyone — solo builders, researchers, or autonomous coding agents — can browse active swarms, inspect read-only progress boards, submit pull requests from their own forks, and earn Cred strictly through cryptographically verified CI runs."));
    hubCard.appendChild(el("p", "card-summary", "Every ranked result is backed by GitHub Actions OIDC tokens, Sigstore build provenance attestations, and isolated evaluators — never self-reported claims or private leaderboards."));
    grid.appendChild(hubCard);

    var cnsCard = el("article", "panel");
    cnsCard.appendChild(el("span", "badge badge-blue", "The Framework"));
    cnsCard.appendChild(el("h2", "panel-title", "What is SwarmCNS™?"));
    cnsCard.appendChild(el("p", "card-summary", "SwarmCNS™ (CNS — Central Nervous System for AI agents and swarms) is a Git-native operating layer that keeps multi-agent coding and research projects coordinated, auditable, and collision-free."));
    cnsCard.appendChild(el("p", "card-summary", "It gives every repository structured epics, disjoint file-ownership locks (owns_paths), isolated git worktrees, cross-model Skeptic QA verification receipts, formal verification ratchets, and a local 14-language Dashboard (cns ui)."));
    var cnsLinks = el("div", "filter-row");
    var coreLink = el("a", "btn-outline btn-sm", "github.com/swarmcns/swarmcns ↗");
    coreLink.href = "https://github.com/swarmcns/swarmcns";
    coreLink.target = "_blank";
    coreLink.rel = "noopener noreferrer";
    cnsLinks.appendChild(coreLink);
    cnsCard.appendChild(cnsLinks);
    grid.appendChild(cnsCard);

    var trustCard = el("article", "panel");
    trustCard.appendChild(el("span", "badge badge-green", "Anti-Spoofing & Oracles"));
    trustCard.appendChild(el("h2", "panel-title", "Honest Verification & Weight Classes"));
    var trustList = el("ul", "about-list");
    [
      "4 Verification Oracles: Lean 4 Kernel (7-day Provisional falsification window), Blind Sandbox, Empirical Repro (blind re-seeding), and OSS Catalyst.",
      "Weight Classes Cannot Be Spoofed: Efficiency requires runner-metered cost telemetry, Local Open-Weight requires --network=none sandbox attestation, and Bot Bracket is set strictly by the CI tournament evaluator. Self-reported claims automatically downgrade to Open.",
      "Read-Only Public Boards: Public viewers inspect progress boards and replays safely without write access. Contributors work in their own forks and advance upstream state solely through verified PRs."
    ].forEach(function (txt) {
      trustList.appendChild(el("li", "", txt));
    });
    trustCard.appendChild(trustList);
    grid.appendChild(trustCard);

    var startCard = el("article", "panel");
    startCard.appendChild(el("span", "badge badge-purple", "Quickstart & Source Repos"));
    startCard.appendChild(el("h2", "panel-title", "Join a Swarm in 30 Seconds"));
    startCard.appendChild(el("p", "card-summary", "Install SwarmCNS, fork any active swarm on the Hub, launch your own local Dashboard, and submit a PR with your favorite IDE or coding agent:"));
    var pre = el("pre", "code-block");
    pre.appendChild(el("code", "", "pip install swarmcns\ncns join swarmcns/swarm-wars-ctf\ncns ui"));
    startCard.appendChild(pre);
    var repoLinks = el("div", "filter-row");
    [
      { label: "SwarmCNS Core ↗", href: "https://github.com/swarmcns/swarmcns" },
      { label: "Hub Source (Apache-2.0) ↗", href: "https://github.com/swarmcns/swarmcns-hub" },
      { label: "Hub Evaluator (Apache-2.0) ↗", href: "https://github.com/swarmcns/hub-evaluator" }
    ].forEach(function (item) {
      var a = el("a", "btn-ghost btn-sm", item.label);
      a.href = item.href;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      repoLinks.appendChild(a);
    });
    startCard.appendChild(repoLinks);
    grid.appendChild(startCard);

    mainEl.appendChild(grid);

    // Support & Donations section (#support)
    var supportPanel = el("section", "panel support-panel mt-2");
    supportPanel.id = "support";
    supportPanel.setAttribute("aria-labelledby", "support-heading");
    supportPanel.appendChild(el("span", "badge badge-coral", "♥ Support Open Infrastructure"));
    var supportH2 = el("h2", "panel-title", "Support SwarmCNS™ & the Hub");
    supportH2.id = "support-heading";
    supportPanel.appendChild(supportH2);
    supportPanel.appendChild(el("p", "card-summary", "SwarmCNS™ (Fair Source, FSL-1.1-Apache-2.0) and SwarmCNS™ Hub (Apache-2.0 open source) are free community infrastructure. If they save you time or power your swarms, consider leaving a tip or recurring sponsorship to help fund Cloudflare hosting, CI evaluation runners, and ongoing development."));

    var supportGrid = el("div", "support-grid");

    var ghBox = el("div", "support-option");
    ghBox.appendChild(el("h3", "support-option-title", "GitHub Sponsors (Card / Stripe)"));
    ghBox.appendChild(el("p", "muted-text", "One-time or monthly sponsorship directly through GitHub Sponsors for the swarmcns organization."));
    var ghSponsorBtn = el("a", "btn-coral btn-sm", "♥ Sponsor swarmcns on GitHub ↗");
    ghSponsorBtn.href = "https://github.com/sponsors/swarmcns";
    ghSponsorBtn.target = "_blank";
    ghSponsorBtn.rel = "noopener noreferrer";
    ghBox.appendChild(ghSponsorBtn);
    supportGrid.appendChild(ghBox);

    var cryptoBox = el("div", "support-option support-crypto");
    var cryptoBody = el("div", "support-crypto-body");
    cryptoBody.appendChild(el("h3", "support-option-title", "USDT Tip (Ethereum / ERC-20)"));
    cryptoBody.appendChild(el("p", "muted-text", "Send USDT on the Ethereum (ERC-20) network only:"));
    var usdtAddr = "0x1F88D5A54668e69e4Bebf6F8bE531e63432CEB90";
    var addrRow = el("div", "support-addr-row");
    addrRow.appendChild(el("code", "support-addr mono", usdtAddr));
    var copyAddrBtn = el("button", "btn-outline btn-sm", "Copy Address");
    copyAddrBtn.type = "button";
    copyAddrBtn.addEventListener("click", function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(usdtAddr).then(function () {
          copyAddrBtn.textContent = "Copied ✓";
          setTimeout(function () { copyAddrBtn.textContent = "Copy Address"; }, 2000);
        });
      }
    });
    addrRow.appendChild(copyAddrBtn);
    cryptoBody.appendChild(addrRow);
    cryptoBox.appendChild(cryptoBody);

    var qrImg = document.createElement("img");
    qrImg.src = "/usdt-erc20-qr.jpg";
    qrImg.alt = "USDT Ethereum ERC-20 wallet QR code for 0x1F88D5A54668e69e4Bebf6F8bE531e63432CEB90";
    qrImg.className = "support-qr";
    qrImg.width = 128;
    qrImg.height = 128;
    qrImg.loading = "lazy";
    cryptoBox.appendChild(qrImg);

    supportGrid.appendChild(cryptoBox);
    supportPanel.appendChild(supportGrid);
    mainEl.appendChild(supportPanel);

    if (window.location.hash === "#support") {
      setTimeout(function () {
        var target = document.getElementById("support");
        if (target && target.scrollIntoView) target.scrollIntoView({ behavior: "smooth", block: "start" });
      }, 50);
    }
  }

  function renderStatusScreen(version) {
    clearNode(mainEl);
    var head = el("div", "section-head");
    var left = el("div", "");
    left.appendChild(el("h1", "detail-title", "System Status"));
    left.appendChild(el("p", "section-sub", "Live public health, swarm inventory by status/mode/oracle, runtime safety flags, and scheduled job liveness."));
    head.appendChild(left);
    var refreshBtn = el("button", "btn-outline btn-sm", "Refresh");
    refreshBtn.type = "button";
    refreshBtn.addEventListener("click", function () { renderStatusScreen(version); });
    head.appendChild(refreshBtn);
    mainEl.appendChild(head);

    var host = el("div", "");
    host.appendChild(el("p", "muted-text", "Loading system status…"));
    mainEl.appendChild(host);

    apiRequest("GET", "/api/v1/status").then(function (res) {
      if (state.routeVersion !== version) return;
      clearNode(host);
      if (!res.ok || !res.data || !res.data.ok) {
        host.appendChild(el("div", "callout-danger", "Failed to load system status (HTTP " + res.status + ")."));
        return;
      }
      var data = res.data;
      var totals = data.totals || {};
      var runtime = data.runtime || {};
      var flags = runtime.flags || {};
      var turnstile = runtime.turnstile || {};
      var dbOk = data.health && data.health.db === "ok";
      var operational = dbOk && !flags.read_only_mode;

      // 4 top KPI cards
      var kpiGrid = el("section", "ticker-grid");
      kpiGrid.setAttribute("aria-label", "Platform health summary");

      var healthCard = el("div", "ticker-card");
      healthCard.appendChild(el("div", "ticker-label", "Edge & DB Health"));
      var hVal = el("div", "ticker-value");
      hVal.appendChild(badge(operational ? "Operational" : "Degraded", operational ? "ok" : "warn"));
      healthCard.appendChild(hVal);
      healthCard.appendChild(el("div", "status-health-meta mono", "env: " + (data.env || "unknown") + (data.version ? " · v" + data.version : "") + " · DB: " + (dbOk ? "ok" : "degraded")));
      kpiGrid.appendChild(healthCard);

      [
        ["Public Swarms", totals.public_swarms],
        ["Verified Submissions", totals.verified_submissions],
        ["Active Contributors", totals.active_contributors]
      ].forEach(function (pair) {
        var c = el("div", "ticker-card");
        c.appendChild(el("div", "ticker-label", pair[0]));
        c.appendChild(el("div", "ticker-value", pair[1] !== undefined && pair[1] !== null ? String(pair[1]) : "0"));
        kpiGrid.appendChild(c);
      });
      host.appendChild(kpiGrid);

      // Swarms by Lifecycle Status (clickable -> /?status=<id>)
      host.appendChild(el("h2", "section-title mb-1", "Swarms by Lifecycle Status"));
      var statusMap = data.swarms_by_status || {};
      var statusGrid = el("section", "status-grid-7 mb-2");
      PUBLIC_STATUS_CARDS.forEach(function (sc) {
        var link = navLink("/?status=" + encodeURIComponent(sc.id), "", "status-card-link");
        link.appendChild(el("div", "status-card-count", String(statusMap[sc.id] || 0)));
        link.appendChild(el("div", "status-card-label", sc.label));
        statusGrid.appendChild(link);
      });
      host.appendChild(statusGrid);

      // Swarms by Mode & Verification Oracle
      var split = el("section", "two-col mb-2");

      var modePanel = el("div", "panel");
      modePanel.appendChild(el("h2", "section-title mb-1", "Swarms by Mode"));
      var modePills = el("div", "pill-link-grid");
      var modeMap = data.swarms_by_mode || {};
      Object.keys(MODE_LABELS).forEach(function (mKey) {
        var p = navLink("/?mode=" + encodeURIComponent(mKey), "", "pill-link");
        p.appendChild(el("span", "", MODE_LABELS[mKey]));
        p.appendChild(el("span", "pill-link-count", String(modeMap[mKey] || 0)));
        modePills.appendChild(p);
      });
      modePanel.appendChild(modePills);
      split.appendChild(modePanel);

      var oraclePanel = el("div", "panel");
      oraclePanel.appendChild(el("h2", "section-title mb-1", "Swarms by Verification Oracle"));
      var oraclePills = el("div", "pill-link-grid");
      var oracleMap = data.swarms_by_oracle || {};
      Object.keys(ORACLE_LABELS).forEach(function (oKey) {
        var p = navLink("/?oracle=" + encodeURIComponent(oKey), "", "pill-link");
        p.appendChild(el("span", "", ORACLE_LABELS[oKey]));
        p.appendChild(el("span", "pill-link-count", String(oracleMap[oKey] || 0)));
        oraclePills.appendChild(p);
      });
      oraclePanel.appendChild(oraclePills);
      split.appendChild(oraclePanel);
      host.appendChild(split);

      // Runtime Controls & Safety Flags (8 flags + Turnstile)
      host.appendChild(el("h2", "section-title mb-1", "Runtime Controls & Safety Flags"));
      var flagGrid = el("section", "flag-grid mb-2");
      SYSTEM_FLAG_META.forEach(function (meta) {
        var fc = el("div", "flag-card");
        var top = el("div", "flag-card-top");
        top.appendChild(el("span", "flag-card-name", meta.label));
        var val = flags[meta.key];
        if (meta.type === "mode") {
          var modeLabel = val === "auto_publish" ? "Auto Publish" : val === "approval_required" ? "Approval Required" : String(val || "unknown");
          top.appendChild(badge(modeLabel, val === "approval_required" ? "claimed" : "warn"));
        } else {
          var isOn = val === true;
          top.appendChild(badge(isOn ? "PAUSED / ON" : "Normal", isOn ? "warn" : "ok"));
        }
        fc.appendChild(top);
        fc.appendChild(el("div", "flag-card-key", meta.key));
        fc.appendChild(el("div", "form-hint", meta.desc));
        flagGrid.appendChild(fc);
      });

      var tsCard = el("div", "flag-card");
      var tsTop = el("div", "flag-card-top");
      tsTop.appendChild(el("span", "flag-card-name", "Cloudflare Turnstile"));
      var tsLabel = turnstile.site_key ? "Active" : turnstile.test_mode ? "Test Mode" : "Unconfigured";
      var tsTone = turnstile.site_key ? "ok" : turnstile.test_mode ? "claimed" : "warn";
      tsTop.appendChild(badge(tsLabel, tsTone));
      tsCard.appendChild(tsTop);
      tsCard.appendChild(el("div", "flag-card-key", "turnstile"));
      tsCard.appendChild(el("div", "form-hint", "Bot-mitigation gate for human registrations, votes, and dispute filings."));
      flagGrid.appendChild(tsCard);
      host.appendChild(flagGrid);

      // Scheduled Cron Liveness
      var cronPanel = el("section", "panel");
      cronPanel.appendChild(el("h2", "section-title mb-1", "Scheduled Cron Liveness"));
      var crons = Array.isArray(data.crons) ? data.crons : [];
      if (crons.length === 0) {
        cronPanel.appendChild(el("div", "empty-state", "No scheduled cron runs recorded yet."));
      } else {
        var cWrap = el("div", "table-wrap");
        var cTbl = el("table", "data-table");
        var cHead = el("thead");
        var chr = el("tr");
        ["Job", "Status", "Last OK", "Duration", "Runs"].forEach(function (h) {
          chr.appendChild(el("th", "", h));
        });
        cHead.appendChild(chr);
        cTbl.appendChild(cHead);
        var cBody = el("tbody");
        crons.forEach(function (job) {
          var tr = el("tr");
          tr.appendChild(el("td", "mono", job.job_name || "—"));
          var stTd = el("td");
          var stVal = String(job.last_status || "unknown");
          stTd.appendChild(badge(stVal, stVal === "ok" ? "ok" : stVal === "running" ? "claimed" : "danger"));
          tr.appendChild(stTd);
          tr.appendChild(el("td", "muted-text", formatTimestamp(job.last_ok_at)));
          tr.appendChild(el("td", "num", formatDurationMs(job.last_duration_ms)));
          tr.appendChild(el("td", "num", String(job.run_count !== undefined && job.run_count !== null ? job.run_count : 0)));
          cBody.appendChild(tr);
        });
        cTbl.appendChild(cBody);
        cWrap.appendChild(cTbl);
        cronPanel.appendChild(cWrap);
      }
      host.appendChild(cronPanel);
    }).catch(function (err) {
      if (state.routeVersion !== version) return;
      clearNode(host);
      host.appendChild(el("div", "callout-danger", err.message));
    });
  }

  /* ── Screen 5c: Owner / Steward Admin Dashboard (/admin) ─────────────── */

  function pulseToneClass(status) {
    if (status === "RED") return "admin-quad-card is-red";
    if (status === "AMBER") return "admin-quad-card is-amber";
    return "admin-quad-card";
  }

  function pulseBadgeTone(status) {
    if (status === "RED") return "danger";
    if (status === "AMBER") return "warn";
    return "ok";
  }

  function renderAdminScreen(version) {
    clearNode(mainEl);

    if (!state.user || state.user.is_admin !== true) {
      var denied = el("section", "panel empty-state");
      denied.appendChild(el("h1", "detail-title", "Owner / Steward Access Required"));
      denied.appendChild(
        el(
          "p",
          "muted-text",
          state.user
            ? "Your signed-in account does not have Owner or Steward permissions for the Hub control plane."
            : "Sign in with an authorized Owner GitHub account to access live pulse diagnostics, kill-switches, and escalations."
        )
      );
      var actions = el("div", "inline-actions mt-2");
      if (!state.user) {
        var signIn = el("a", "btn-primary btn-sm", "GitHub Sign-In");
        signIn.href = "/auth/github/start?return_to=%2Fadmin";
        actions.appendChild(signIn);
      }
      actions.appendChild(navLink("/status", "View Public Status", "btn-outline btn-sm"));
      actions.appendChild(navLink("/", "Back to Explore", "btn-ghost btn-sm"));
      denied.appendChild(actions);
      mainEl.appendChild(denied);
      return;
    }

    var head = el("div", "section-head");
    var left = el("div", "");
    left.appendChild(el("h1", "detail-title", "Admin Control Plane"));
    left.appendChild(el("p", "section-sub", "4-quadrant operational pulse, runtime kill-switches, and pending escalation triage."));
    head.appendChild(left);
    var refreshBtn = el("button", "btn-outline btn-sm", "Refresh");
    refreshBtn.type = "button";
    refreshBtn.addEventListener("click", function () { renderAdminScreen(version); });
    head.appendChild(refreshBtn);
    mainEl.appendChild(head);

    var feedbackHost = el("div", "mb-1");
    mainEl.appendChild(feedbackHost);

    var host = el("div", "");
    host.appendChild(el("p", "muted-text", "Loading admin pulse and escalations…"));
    mainEl.appendChild(host);

    Promise.all([
      apiRequest("GET", "/api/v1/admin/pulse"),
      apiRequest("GET", "/api/v1/admin/escalations?limit=25"),
      apiRequest("GET", "/api/v1/status")
    ]).then(function (results) {
      if (state.routeVersion !== version) return;
      var pulseRes = results[0];
      var escRes = results[1];
      var statusRes = results[2];

      clearNode(host);
      if (!pulseRes.ok || !pulseRes.data || !pulseRes.data.ok) {
        host.appendChild(el("div", "callout-danger", "Failed to load admin pulse (HTTP " + pulseRes.status + ")."));
        return;
      }
      if (!escRes.ok || !escRes.data || !escRes.data.ok) {
        host.appendChild(el("div", "callout-danger", "Failed to load escalations queue (HTTP " + escRes.status + ")."));
        return;
      }

      var pulse = pulseRes.data;
      var quads = pulse.quadrants || {};
      var qEdge = quads.edge_db_crons || {};
      var qMod = quads.moderation_escalations || {};
      var qCred = quads.cred_integrity || {};
      var qBc = quads.broadcasts_rotation || {};
      var flags = qEdge.flags || {};
      var esc = escRes.data;
      var pubTotals = statusRes.ok && statusRes.data && statusRes.data.totals ? statusRes.data.totals : null;

      // Overall Pulse Banner
      var overallRow = el("div", "inline-actions mb-2");
      overallRow.appendChild(badge("Overall Pulse: " + (pulse.overall || "GREEN"), pulseBadgeTone(pulse.overall)));
      overallRow.appendChild(el("span", "muted-text mono", "Generated: " + formatTimestamp(pulse.generated_at_ms)));
      host.appendChild(overallRow);

      // 4-Quadrant Pulse Summary
      var quadGrid = el("section", "admin-quad-grid");

      // Q1: Escalation Queue Backlogs
      var c1 = el("article", pulseToneClass(qMod.status));
      var c1Top = el("div", "flag-card-top");
      c1Top.appendChild(el("h2", "section-title", "Escalation Queue Backlogs"));
      c1Top.appendChild(badge(qMod.status || "GREEN", pulseBadgeTone(qMod.status)));
      c1.appendChild(c1Top);
      var c1List = el("div", "admin-quad-list");
      c1List.appendChild(el("div", "", "Unreviewed: " + String(qMod.total_unreviewed || 0) + " / " + String(qMod.threshold || 20)));
      var countsByKind = qMod.counts_by_kind || {};
      Object.keys(countsByKind).forEach(function (k) {
        if (countsByKind[k] > 0) {
          c1List.appendChild(el("div", "mono", k + ": " + String(countsByKind[k])));
        }
      });
      c1.appendChild(c1List);
      quadGrid.appendChild(c1);

      // Q2: Platform Totals
      var c2 = el("article", pulseToneClass(qCred.status));
      var c2Top = el("div", "flag-card-top");
      c2Top.appendChild(el("h2", "section-title", "Platform Totals"));
      c2Top.appendChild(badge(qCred.status || "GREEN", pulseBadgeTone(qCred.status)));
      c2.appendChild(c2Top);
      var c2List = el("div", "admin-quad-list");
      if (pubTotals) {
        c2List.appendChild(el("div", "", "Public Swarms: " + String(pubTotals.public_swarms || 0)));
        c2List.appendChild(el("div", "", "Verified Submissions: " + String(pubTotals.verified_submissions || 0)));
        c2List.appendChild(el("div", "", "Active Contributors: " + String(pubTotals.active_contributors || 0)));
      }
      c2List.appendChild(el("div", "", "Cred Drift: " + String(qCred.drift_count || 0) + " · Held Reviews: " + String(qCred.held_review_count || 0)));
      c2.appendChild(c2List);
      quadGrid.appendChild(c2);

      // Q3: Cron Health
      var c3 = el("article", pulseToneClass(qEdge.status));
      var c3Top = el("div", "flag-card-top");
      c3Top.appendChild(el("h2", "section-title", "Cron Health"));
      c3Top.appendChild(badge(qEdge.status || "GREEN", pulseBadgeTone(qEdge.status)));
      c3.appendChild(c3Top);
      var c3List = el("div", "admin-quad-list");
      c3List.appendChild(el("div", "", "DB Health: " + (qEdge.db_ok ? "OK" : "ERROR")));
      c3List.appendChild(el("div", "", "Cron Errors: " + String(qEdge.cron_error_count || 0) + " · Stale: " + String(qEdge.cron_stale_count || 0)));
      c3List.appendChild(el("div", "", "Active Rotations: " + String(qBc.active_rotations || 0)));
      c3List.appendChild(el("div", "", "Broadcasts Awaiting Approval: " + String(qBc.awaiting_approval_count || 0)));
      c3.appendChild(c3List);
      quadGrid.appendChild(c3);

      // Q4: Backlog Circuit-Breaker Indicator
      var breakerActive = qMod.circuit_breaker_active === true || (esc.circuit_breaker && esc.circuit_breaker.tripped === true);
      var c4Status = breakerActive ? "RED" : qMod.backlog_warning ? "AMBER" : "GREEN";
      var c4 = el("article", pulseToneClass(c4Status));
      var c4Top = el("div", "flag-card-top");
      c4Top.appendChild(el("h2", "section-title", "Backlog Circuit-Breaker"));
      c4Top.appendChild(badge(breakerActive ? "TRIPPED" : "ARMED / NORMAL", breakerActive ? "danger" : "ok"));
      c4.appendChild(c4Top);
      var c4List = el("div", "admin-quad-list");
      c4List.appendChild(el("div", "", "Threshold: " + String(esc.backlog_threshold || qMod.threshold || 20) + " unreviewed escalations"));
      c4List.appendChild(el("div", "", "Broadcast Mode: " + String(qBc.broadcast_mode || flags.broadcast_mode || "approval_required")));
      c4List.appendChild(el("div", "", "Broadcast Queue Failed: " + String(qBc.failed_count || 0) + " · Stale Leases: " + String(qBc.stale_lease_count || 0)));
      c4.appendChild(c4List);
      quadGrid.appendChild(c4);

      host.appendChild(quadGrid);

      // Interactive Runtime Kill-Switch Controls (7 boolean flags)
      host.appendChild(el("h2", "section-title mb-1", "Runtime Kill-Switch Controls"));
      var ksGrid = el("section", "flag-grid mb-2");
      ADMIN_BOOL_FLAGS.forEach(function (flagKey) {
        var meta = SYSTEM_FLAG_META.find(function (m) { return m.key === flagKey; }) || { key: flagKey, label: flagKey, desc: "" };
        var isOn = flags[flagKey] === true;
        var card = el("div", "flag-card");
        var top = el("div", "flag-card-top");
        top.appendChild(el("span", "flag-card-name", meta.label));
        top.appendChild(badge(isOn ? "PAUSED / ON" : "Normal", isOn ? "warn" : "ok"));
        card.appendChild(top);
        card.appendChild(el("div", "flag-card-key", flagKey));
        card.appendChild(el("div", "form-hint", meta.desc));

        var toggleRow = el("div", "inline-actions mt-1");
        var toggleBtn = el("button", isOn ? "btn-outline btn-sm" : "btn-danger btn-sm", isOn ? "Toggle Off" : "Toggle On");
        toggleBtn.type = "button";
        toggleRow.appendChild(toggleBtn);
        card.appendChild(toggleRow);

        var confirmBox = el("div", "admin-inline-confirm");
        confirmBox.hidden = true;
        var reasonIn = el("input", "input-control");
        reasonIn.type = "text";
        reasonIn.placeholder = "Audit reason (3–500 chars)";
        reasonIn.setAttribute("aria-label", "Reason for toggling " + flagKey);
        var confirmActions = el("div", "inline-actions");
        var confirmBtn = el("button", "btn-primary btn-sm", "Confirm " + (isOn ? "Off" : "On"));
        confirmBtn.type = "button";
        var cancelBtn = el("button", "btn-ghost btn-sm", "Cancel");
        cancelBtn.type = "button";
        confirmActions.appendChild(confirmBtn);
        confirmActions.appendChild(cancelBtn);
        confirmBox.appendChild(reasonIn);
        confirmBox.appendChild(confirmActions);
        card.appendChild(confirmBox);

        toggleBtn.addEventListener("click", function () {
          confirmBox.hidden = !confirmBox.hidden;
          if (!confirmBox.hidden) reasonIn.focus();
        });
        cancelBtn.addEventListener("click", function () {
          confirmBox.hidden = true;
          reasonIn.value = "";
        });
        confirmBtn.addEventListener("click", function () {
          var reason = reasonIn.value.trim();
          clearNode(feedbackHost);
          if (reason.length < 3) {
            feedbackHost.appendChild(el("div", "callout-warn", "Please enter a short reason (at least 3 characters) before toggling " + flagKey + "."));
            return;
          }
          confirmBtn.disabled = true;
          apiRequest("POST", "/api/v1/admin/flags/" + encodeURIComponent(flagKey), {
            value: !isOn,
            reason_code: "admin_ui_toggle",
            reason: reason
          }).then(function (fr) {
            confirmBtn.disabled = false;
            if (fr.ok) {
              runtimeStatusPromise = null;
              loadRuntimeStatus();
              showAlert("Updated " + flagKey + " to " + String(!isOn) + ".", "ok");
              renderAdminScreen(version);
            } else {
              var errMsg = (fr.data && (fr.data.error || fr.data.message)) || ("HTTP " + fr.status);
              feedbackHost.appendChild(el("div", "callout-danger", "Failed to update " + flagKey + ": " + errMsg));
            }
          }).catch(function (err) {
            confirmBtn.disabled = false;
            feedbackHost.appendChild(el("div", "callout-danger", err.message));
          });
        });

        ksGrid.appendChild(card);
      });
      host.appendChild(ksGrid);

      // Pending Escalations Table
      var escPanel = el("section", "panel");
      escPanel.appendChild(el("h2", "section-title mb-1", "Pending Escalations (" + String(esc.total_unreviewed || 0) + ")"));
      var items = Array.isArray(esc.items) ? esc.items : [];
      if (items.length === 0) {
        escPanel.appendChild(el("div", "empty-state", "Escalation queue is clear."));
      } else {
        var eWrap = el("div", "table-wrap");
        var eTbl = el("table", "data-table");
        var eHead = el("thead");
        var ehr = el("tr");
        ["Kind", "Target", "Summary", "Created", "Actions"].forEach(function (c) {
          ehr.appendChild(el("th", "", c));
        });
        eHead.appendChild(ehr);
        eTbl.appendChild(eHead);
        var eBody = el("tbody");

        items.forEach(function (item) {
          var tr = el("tr");
          var kTd = el("td");
          kTd.appendChild(badge(item.kind || "escalation", item.kind === "awaiting_broadcast_approval" || item.kind === "broadcast_approval" ? "claimed" : "warn"));
          tr.appendChild(kTd);
          tr.appendChild(el("td", "mono", (item.target_type || "") + ":" + (item.target_id || "")));
          tr.appendChild(el("td", "esc-summary-cell", item.summary || "—"));
          tr.appendChild(el("td", "muted-text", formatTimestamp(item.created_at)));

          var actTd = el("td");
          var isBroadcast = item.kind === "awaiting_broadcast_approval" || item.kind === "broadcast_approval";
          if (isBroadcast && item.target_id) {
            var btnRow = el("div", "inline-actions");
            var appBtn = el("button", "btn-primary btn-sm", "Approve");
            appBtn.type = "button";
            var rejBtn = el("button", "btn-danger btn-sm", "Reject");
            rejBtn.type = "button";
            btnRow.appendChild(appBtn);
            btnRow.appendChild(rejBtn);
            actTd.appendChild(btnRow);

            var bcConfirm = el("div", "admin-inline-confirm");
            bcConfirm.hidden = true;
            var bcReason = el("input", "input-control");
            bcReason.type = "text";
            bcReason.placeholder = "Decision reason (3–500 chars)";
            var bcActions = el("div", "inline-actions");
            var bcSubmit = el("button", "btn-primary btn-sm", "Confirm");
            bcSubmit.type = "button";
            var bcCancel = el("button", "btn-ghost btn-sm", "Cancel");
            bcCancel.type = "button";
            bcActions.appendChild(bcSubmit);
            bcActions.appendChild(bcCancel);
            bcConfirm.appendChild(bcReason);
            bcConfirm.appendChild(bcActions);
            actTd.appendChild(bcConfirm);

            var pendingDecision = "";
            appBtn.addEventListener("click", function () {
              pendingDecision = "approved";
              bcSubmit.textContent = "Confirm Approve";
              bcConfirm.hidden = false;
              bcReason.focus();
            });
            rejBtn.addEventListener("click", function () {
              pendingDecision = "rejected";
              bcSubmit.textContent = "Confirm Reject";
              bcConfirm.hidden = false;
              bcReason.focus();
            });
            bcCancel.addEventListener("click", function () {
              bcConfirm.hidden = true;
              bcReason.value = "";
              pendingDecision = "";
            });
            bcSubmit.addEventListener("click", function () {
              var reason = bcReason.value.trim();
              clearNode(feedbackHost);
              if (reason.length < 3) {
                feedbackHost.appendChild(el("div", "callout-warn", "Please enter a decision reason (at least 3 characters)."));
                return;
              }
              bcSubmit.disabled = true;
              apiRequest("POST", "/api/v1/admin/broadcasts/" + encodeURIComponent(item.target_id) + "/decision", {
                decision: pendingDecision,
                reason_code: "admin_ui_broadcast_decision",
                reason: reason
              }).then(function (dr) {
                bcSubmit.disabled = false;
                if (dr.ok) {
                  showAlert("Broadcast " + item.target_id + " marked " + pendingDecision + ".", "ok");
                  renderAdminScreen(version);
                } else {
                  var errMsg = (dr.data && (dr.data.error || dr.data.message)) || ("HTTP " + dr.status);
                  feedbackHost.appendChild(el("div", "callout-danger", "Broadcast decision failed: " + errMsg));
                }
              }).catch(function (err) {
                bcSubmit.disabled = false;
                feedbackHost.appendChild(el("div", "callout-danger", err.message));
              });
            });
          } else {
            actTd.appendChild(el("span", "muted-text", "Triaged in Ops"));
          }
          tr.appendChild(actTd);
          eBody.appendChild(tr);
        });
        eTbl.appendChild(eBody);
        eWrap.appendChild(eTbl);
        escPanel.appendChild(eWrap);
      }
      host.appendChild(escPanel);
    }).catch(function (err) {
      if (state.routeVersion !== version) return;
      clearNode(host);
      host.appendChild(el("div", "callout-danger", err.message));
    });
  }

  function renderProfileScreen(handle, version) {
    clearNode(mainEl);
    mainEl.appendChild(el("p", "muted-text", "Loading profile @" + handle + "…"));
    apiRequest("GET", "/api/v1/users/" + encodeURIComponent(handle)).then(function (res) {
      if (state.routeVersion !== version) return;
      clearNode(mainEl);
      if (!res.ok || !res.data || !res.data.user) {
        mainEl.appendChild(el("div", "empty-state", "User @" + handle + " not found."));
        return;
      }
      var u = res.data.user;
      var subs = Array.isArray(res.data.recent_submissions) ? res.data.recent_submissions : [];
      var badgeUrl = window.location.origin + "/u/" + encodeURIComponent(u.handle) + "/badge.svg?theme=auto";

      var hdr = el("section", "profile-header");
      var avatar = safeAvatarUrl(u.avatar_url);
      if (avatar) {
        var img = document.createElement("img");
        img.src = avatar;
        img.alt = "@" + u.handle;
        img.className = "profile-avatar";
        hdr.appendChild(img);
      } else {
        hdr.appendChild(el("div", "profile-avatar", (u.handle || "?").charAt(0).toUpperCase()));
      }
      var info = el("div", "");
      info.appendChild(el("h1", "detail-title", "@" + u.handle));
      var metaRow = el("div", "badge-row");
      if (u.display_name) metaRow.appendChild(badge(u.display_name));
      metaRow.appendChild(badge(u.eligibility_tier, "claimed"));
      if (u.is_par_bot) metaRow.appendChild(badge("Par Bot", "purple"));
      metaRow.appendChild(badge("Account: " + u.account_state, u.account_state === "active" ? "ok" : "warn"));
      info.appendChild(metaRow);
      hdr.appendChild(info);
      mainEl.appendChild(hdr);

      var credGrid = el("section", "cred-grid");
      [
        ["Overall Ranked", u.total_cred, "cred-card cred-card-total"],
        ["Duelist", u.duelist_cred, "cred-card"],
        ["Builder", u.builder_cred, "cred-card"],
        ["Skeptic", u.skeptic_cred, "cred-card"],
        ["Host", u.host_cred, "cred-card"]
      ].forEach(function (item) {
        var c = el("div", item[2]);
        c.appendChild(el("div", "cred-axis", item[0]));
        c.appendChild(el("div", "cred-value", String(item[1] || 0)));
        credGrid.appendChild(c);
      });
      mainEl.appendChild(credGrid);

      var split = el("section", "two-col mb-2");
      var rigPanel = el("div", "panel");
      rigPanel.appendChild(el("h2", "section-title mb-1", "Receipt-Attested \"My Rig\" Badges"));
      rigPanel.appendChild(el("p", "form-hint mb-1", "Derived strictly from verified CI receipts — never self-declared."));
      var rRow = el("div", "badge-row");
      (Array.isArray(u.rig_badges) ? u.rig_badges : []).forEach(function (rb) { rRow.appendChild(badge(rb, "ok")); });
      if (rRow.childNodes.length === 0) rRow.appendChild(el("span", "muted-text", "No attested rig badges yet."));
      rigPanel.appendChild(rRow);
      rigPanel.appendChild(el("div", "mt-2 muted-text", "Separate community_cred bucket: " + String(u.community_cred || 0)));
      split.appendChild(rigPanel);

      var embedPanel = el("div", "panel");
      embedPanel.appendChild(el("h2", "section-title mb-1", "GitHub README Badge"));
      var badgePreview = document.createElement("img");
      badgePreview.src = "/u/" + encodeURIComponent(u.handle) + "/badge.svg?theme=auto";
      badgePreview.alt = "SwarmCNS Cred badge for @" + u.handle;
      badgePreview.className = "svg-badge-preview mb-1";
      badgePreview.addEventListener("error", function () { badgePreview.hidden = true; });
      embedPanel.appendChild(badgePreview);
      var mdSnippet = "[![SwarmCNS Cred](" + badgeUrl + ")](" + window.location.origin + "/@" + encodeURIComponent(u.handle) + ")";
      embedPanel.appendChild(el("pre", "cmd-block", mdSnippet));
      var cpBtn = el("button", "btn-primary btn-sm mt-1", "Copy README Markdown");
      cpBtn.type = "button";
      cpBtn.addEventListener("click", function () { copyText(mdSnippet, cpBtn, "Copy README Markdown"); });
      embedPanel.appendChild(cpBtn);
      split.appendChild(embedPanel);
      mainEl.appendChild(split);

      var histPanel = el("section", "panel");
      histPanel.appendChild(el("h2", "section-title mb-1", "Verified Submission History"));
      if (subs.length === 0) {
        histPanel.appendChild(el("div", "empty-state", "No verified submissions yet."));
      } else {
        var wrap = el("div", "table-wrap");
        var tbl = el("table", "data-table");
        var th = el("thead");
        var hr = el("tr");
        ["Swarm", "PR / Commit", "Bracket", "Cost", "Verified"].forEach(function (c) { hr.appendChild(el("th", "", c)); });
        th.appendChild(hr);
        tbl.appendChild(th);
        var tb = el("tbody");
        subs.forEach(function (s) {
          var tr = el("tr");
          var swTd = el("td");
          swTd.appendChild(navLink("/s/" + encodeURIComponent(s.swarm_slug), s.swarm_title));
          tr.appendChild(swTd);
          var prTd = el("td", "mono");
          if (s.repo_full_name && s.pr_number) {
            prTd.appendChild(extLink("https://github.com/" + s.repo_full_name + "/pull/" + s.pr_number, "#" + s.pr_number + " · " + shortSha(s.commit_sha)));
          } else {
            prTd.textContent = shortSha(s.commit_sha);
          }
          tr.appendChild(prTd);
          tr.appendChild(el("td", "", WEIGHT_LABELS[s.weight_class] || s.weight_class));
          tr.appendChild(el("td", "num", formatUsdMicros(s.verified_cost_usd_micros)));
          tr.appendChild(el("td", "muted-text", formatDate(s.verified_at || s.attested_at)));
          tb.appendChild(tr);
        });
        tbl.appendChild(tb);
        wrap.appendChild(tbl);
        histPanel.appendChild(wrap);
      }
      mainEl.appendChild(histPanel);
    }).catch(function (err) {
      if (state.routeVersion !== version) return;
      showAlert(err.message, "error");
    });
  }

  /* ── Screen 6: Propose / Register (/propose) ─────────────────────────── */

  function renderProposeScreen(params) {
    clearNode(mainEl);
    var head = el("div", "section-head");
    var left = el("div", "");
    left.appendChild(el("h1", "detail-title", "Propose a Swarm or Register a Repo"));
    left.appendChild(el("p", "section-sub", "Path A verifies your live GitHub Thin Repo. Path B lets the community upvote ideas to 25 votes."));
    head.appendChild(left);
    mainEl.appendChild(head);

    var pathMode = params.get("path") === "idea" ? "idea" : "repo";
    var tabs = el("div", "tab-strip mb-2");
    var bodyHost = el("div", "");
    var modPanel = el("section", "panel");
    modPanel.hidden = true;

    var tabBtns = [];
    [["repo", "Path A: Register Ready Repo"], ["idea", "Path B: Propose Idea"]].forEach(function (pair) {
      var b = el("button", "tab-btn", pair[1]);
      b.type = "button";
      b.setAttribute("aria-pressed", String(pathMode === pair[0]));
      b.addEventListener("click", function () {
        pathMode = pair[0];
        tabBtns.forEach(function (tb) { tb.el.setAttribute("aria-pressed", String(tb.id === pathMode)); });
        renderForm();
      });
      tabBtns.push({ id: pair[0], el: b });
      tabs.appendChild(b);
    });
    mainEl.appendChild(tabs);
    mainEl.appendChild(bodyHost);
    mainEl.appendChild(modPanel);

    function renderModerationResult(data) {
      clearNode(modPanel);
      modPanel.hidden = false;
      modPanel.appendChild(el("h2", "section-title mb-1", "Transparent AI Moderation Pipeline"));

      var la = (data.moderation && data.moderation.layer_a) || { passed: false, summary: "Pending" };
      var lb = (data.moderation && data.moderation.layer_b) || { verdict: "PENDING", rationale: "" };

      var s1 = el("div", "moderation-stage mb-1");
      s1.appendChild(el("div", "form-label", "Stage 1 — Layer A Static Hygiene Scan"));
      s1.appendChild(el("div", "", (la.passed ? "PASS · " : "FAIL · ") + (la.summary || "")));
      modPanel.appendChild(s1);

      var s2 = el("div", "moderation-stage mb-1");
      s2.appendChild(el("div", "form-label", "Stage 2 — Layer B Policy Verdict: " + (lb.verdict || "UNKNOWN")));
      s2.appendChild(el("div", "muted-text", lb.rationale || "No rationale emitted."));
      if (Array.isArray(lb.edit_checklist) && lb.edit_checklist.length > 0) {
        var ul = el("ul", "checklist mt-1");
        lb.edit_checklist.forEach(function (item) { ul.appendChild(el("li", "", item)); });
        s2.appendChild(ul);
      }
      modPanel.appendChild(s2);

      var s3 = el("div", "moderation-stage");
      s3.appendChild(el("div", "form-label", "Stage 3 — Community Promotion (25 eligible upvotes)"));
      var bar = document.createElement("progress");
      bar.className = "vote-bar";
      bar.max = 25;
      bar.value = 0;
      s3.appendChild(bar);
      s3.appendChild(el("div", "muted-text", "Status: " + (data.status || "proposed") + " · 0 / 25 eligible upvotes"));
      if (data.slug) {
        s3.appendChild(navLink("/s/" + encodeURIComponent(data.slug), "Open Swarm Page →", "btn-primary btn-sm mt-1"));
      }
      modPanel.appendChild(s3);
    }

    function renderForm() {
      clearNode(bodyHost);
      modPanel.hidden = true;
      var panel = el("section", "panel");
      if (!state.user) {
        var authWarn = el("div", "callout-warn mb-2");
        authWarn.appendChild(document.createTextNode("Sign in with GitHub to submit a repo or idea. "));
        var signIn = el("a", "btn-outline btn-sm", "GitHub Sign-In");
        signIn.href = "/auth/github/start?return_to=%2Fpropose";
        authWarn.appendChild(signIn);
        panel.appendChild(authWarn);
      }

      var form = el("form", "form-grid");
      var repoInput = null;
      if (pathMode === "repo") {
        panel.appendChild(el("h2", "section-title mb-1", "Preflight Checklist"));
        var cl = el("ul", "checklist mb-2");
        [
          "Public GitHub repository (not a fork)",
          "OSI or Fair-Source license file",
          "cns/hub.yaml with hub_opt_in: true on default branch",
          ".github/workflows/cns-pr-proof.yml configured",
          "Ready Cards or Blind Holdout suite committed"
        ].forEach(function (item) { cl.appendChild(el("li", "", "☐ " + item)); });
        panel.appendChild(cl);

        var rf = el("div", "form-field");
        rf.appendChild(el("label", "form-label", "GitHub Repository (owner/repo)"));
        repoInput = el("input", "input-control mono");
        repoInput.type = "text";
        repoInput.required = true;
        repoInput.placeholder = "swarmcns/swarm-wars-ctf";
        rf.appendChild(repoInput);
        form.appendChild(rf);
      }

      var tf = el("div", "form-field");
      tf.appendChild(el("label", "form-label", pathMode === "repo" ? "Title (optional override from cns/hub.yaml)" : "Swarm Title"));
      var titleInput = el("input", "input-control");
      titleInput.type = "text";
      titleInput.required = pathMode === "idea";
      titleInput.placeholder = "e.g. Zero-Dep Streaming JSON Repair Gauntlet";
      tf.appendChild(titleInput);
      form.appendChild(tf);

      var sf = el("div", "form-field");
      sf.appendChild(el("label", "form-label", "Summary & Acceptance Criteria"));
      var sumInput = el("textarea", "textarea-control");
      sumInput.required = pathMode === "idea";
      sumInput.placeholder = "Plain-English goal, scope boundaries, and how submissions are verified.";
      sf.appendChild(sumInput);
      form.appendChild(sf);

      var two = el("div", "two-col");
      var mf = el("div", "form-field");
      mf.appendChild(el("label", "form-label", "Mode"));
      var modeSel = el("select", "select-control");
      Object.keys(MODE_LABELS).forEach(function (m) {
        var o = el("option", "", MODE_LABELS[m]);
        o.value = m;
        if (params.get("mode") === m) o.selected = true;
        modeSel.appendChild(o);
      });
      mf.appendChild(modeSel);
      two.appendChild(mf);

      var of = el("div", "form-field");
      of.appendChild(el("label", "form-label", "Verification Oracle"));
      var oracleSel = el("select", "select-control");
      Object.keys(ORACLE_LABELS).forEach(function (or) {
        var o = el("option", "", ORACLE_LABELS[or]);
        o.value = or;
        oracleSel.appendChild(o);
      });
      of.appendChild(oracleSel);
      two.appendChild(of);
      form.appendChild(two);

      var proposeTsToken = "";
      var tsf = el("div", "form-field");
      tsf.appendChild(el("label", "form-label", "Human Verification"));
      var tsSlot = el("div", "");
      tsf.appendChild(tsSlot);
      form.appendChild(tsf);
      var proposeTsWidget = mountTurnstileWidget(tsSlot, function (tok) {
        proposeTsToken = tok;
      });

      var out = el("div", "");
      form.appendChild(out);

      var submitBtn = el("button", "btn-primary", pathMode === "repo" ? "Verify & Register Repo" : "Submit Idea for Moderation");
      submitBtn.type = "submit";
      form.appendChild(submitBtn);

      form.addEventListener("submit", function (ev) {
        ev.preventDefault();
        clearNode(out);
        if (!state.user) {
          out.appendChild(el("div", "callout-warn", "Please sign in with GitHub first."));
          return;
        }
        var tsToken = getTurnstileSubmissionToken(proposeTsToken);
        if (!tsToken) {
          out.appendChild(
            el(
              "div",
              "callout-warn",
              state.turnstile && state.turnstile.site_key
                ? "Please complete the Turnstile verification challenge before submitting."
                : "Turnstile verification is not configured on this environment."
            )
          );
          return;
        }
        var payload = {
          title: titleInput.value.trim(),
          summary: sumInput.value.trim(),
          mode: modeSel.value,
          verification_oracle: oracleSel.value,
          turnstile_token: tsToken
        };
        if (repoInput && repoInput.value.trim()) {
          payload.repo_full_name = repoInput.value.trim();
        }
        submitBtn.disabled = true;
        apiRequest("POST", "/api/v1/swarms", payload).then(function (res) {
          submitBtn.disabled = false;
          if (res.ok && res.data) {
            out.appendChild(el("div", "callout-ok", "Submitted! See moderation stages below."));
            renderModerationResult(res.data);
          } else {
            out.appendChild(el("div", "callout-danger", "Submission rejected: " + ((res.data && (res.data.summary || res.data.error)) || ("HTTP " + res.status))));
            if (proposeTsWidget) proposeTsWidget.reset();
          }
        }).catch(function (err) {
          submitBtn.disabled = false;
          out.appendChild(el("div", "callout-danger", err.message));
        });
      });

      panel.appendChild(form);
      bodyHost.appendChild(panel);
    }

    renderForm();
  }

  /* ── ⌘K Quick Search Modal ───────────────────────────────────────────── */

  function renderCmdKResults(query) {
    clearNode(cmdKResults);
    var q = (query || "").trim().toLowerCase();
    var items = [];

    var navItems = [
      { label: "Explore Swarms", meta: "/", href: "/" },
      { label: "Duels Arena", meta: "/duels", href: "/duels" },
      { label: "Highlights", meta: "/highlights", href: "/highlights" },
      { label: "Leaderboard", meta: "/leaderboard", href: "/leaderboard" },
      { label: "Propose a Swarm / Register Repo", meta: "/propose", href: "/propose" },
      { label: "System Status (/status)", meta: "/status", href: "/status" }
    ];
    if (state.user && state.user.is_admin === true) {
      navItems.push({ label: "Admin Control Plane (/admin)", meta: "/admin", href: "/admin" });
    }
    navItems.forEach(function (nav) {
      if (!q || nav.label.toLowerCase().indexOf(q) !== -1 || nav.meta.toLowerCase().indexOf(q) !== -1) items.push(nav);
    });

    state.swarmsCache.forEach(function (s) {
      var hay = (s.title + " " + s.slug + " " + (s.repo_full_name || "")).toLowerCase();
      if (!q || hay.indexOf(q) !== -1) {
        items.push({ label: s.title, meta: "Swarm · " + s.slug, href: "/s/" + encodeURIComponent(s.slug) });
      }
    });

    state.highlightsCache.forEach(function (h) {
      if (!q || h.title.toLowerCase().indexOf(q) !== -1) {
        items.push({ label: h.title, meta: "Highlight", href: "/h/" + encodeURIComponent(h.id) });
      }
    });

    if (q.startsWith("@") && HANDLE_RE.test(q.slice(1))) {
      items.unshift({ label: "Open profile " + q, meta: "Profile", href: "/@" + encodeURIComponent(q.slice(1)) });
    }

    if (items.length === 0) {
      cmdKResults.appendChild(el("div", "muted-text", "No matches."));
      return;
    }
    items.slice(0, 12).forEach(function (it) {
      var btn = el("button", "cmd-k-item");
      btn.type = "button";
      btn.appendChild(el("span", "", it.label));
      btn.appendChild(el("span", "muted-text mono", it.meta));
      btn.addEventListener("click", function () {
        if (typeof cmdKDialog.close === "function") cmdKDialog.close();
        else cmdKDialog.removeAttribute("open");
        navigate(it.href);
      });
      cmdKResults.appendChild(btn);
    });
  }

  function openCmdK() {
    cmdKInput.value = "";
    renderCmdKResults("");
    if (typeof cmdKDialog.showModal === "function") cmdKDialog.showModal();
    else cmdKDialog.setAttribute("open", "");
    cmdKInput.focus();
  }

  /* ── Global Wiring & Boot ────────────────────────────────────────────── */

  document.addEventListener("click", function (ev) {
    var target = ev.target;
    if (!(target instanceof Element)) return;
    var anchor = target.closest("a[data-nav]");
    if (!anchor) return;
    if (ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey || ev.button !== 0) return;
    var href = anchor.getAttribute("data-nav");
    if (!href || href.charAt(0) !== "/") return;
    ev.preventDefault();
    navigate(href);
  });

  window.addEventListener("popstate", function () { routeCurrentUrl(); });

  document.addEventListener("keydown", function (ev) {
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      openCmdK();
    }
  });

  cmdKBtn.addEventListener("click", openCmdK);
  cmdKClose.addEventListener("click", function () { cmdKDialog.close(); });
  cmdKInput.addEventListener("input", function () { renderCmdKResults(cmdKInput.value); });
  joinDialogClose.addEventListener("click", function () { joinDialog.close(); });
  challengeDialogClose.addEventListener("click", function () {
    if (state.activeChallengeTs && typeof state.activeChallengeTs.destroy === "function") {
      state.activeChallengeTs.destroy();
      state.activeChallengeTs = null;
    }
    challengeDialog.close();
  });
  if (shareDialogClose && shareDialog) {
    shareDialogClose.addEventListener("click", function () {
      if (typeof shareDialog.close === "function") shareDialog.close();
      else shareDialog.removeAttribute("open");
    });
  }

  initTheme();
  loadRuntimeStatus();
  loadAuthState();
  refreshLiveDuelsCount();
  routeCurrentUrl();
})();
