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
    record_broken: "Arena Record Broken",
    efficiency_upset: "Efficiency Upset",
    proof_cracked: "Proof Cracked",
    mega_swarm_shipped: "Mega-Swarm Shipped",
    skeptic_catch: "Skeptic Catch",
    bot_match_of_the_day: "Bot Match of the Day",
    weekly_duel_kickoff: "Weekly Duel Kickoff"
  };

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

    var cmdWrap = el("div", "form-field");
    cmdWrap.appendChild(el("label", "form-label", "3. Run this command in your terminal"));
    var cmdPre = el("pre", "cmd-block", "");
    cmdWrap.appendChild(cmdPre);
    var copyRow = el("div", "inline-actions mt-1");
    var copyCmdBtn = el("button", "btn-primary btn-sm", "Copy Join Command");
    copyCmdBtn.type = "button";
    copyRow.appendChild(copyCmdBtn);
    cmdWrap.appendChild(copyRow);
    joinDialogBody.appendChild(cmdWrap);

    var details = el("details", "panel");
    details.appendChild(el("summary", "form-label", "First-time setup & IDE paste prompt"));
    var installPre = el("pre", "cmd-block mt-1", "pip install swarmcns\n# or\nuvx swarmcns --version");
    details.appendChild(installPre);
    var promptPre = el("pre", "cmd-block mt-1", "");
    details.appendChild(promptPre);
    var copyPromptBtn = el("button", "btn-outline btn-sm mt-1", "Copy IDE Prompt");
    copyPromptBtn.type = "button";
    details.appendChild(copyPromptBtn);
    joinDialogBody.appendChild(details);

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
      if (beatTarget) {
        parts.push("--beat", "@" + beatTarget);
      }
      return parts.join(" ");
    }

    function updateOutputs() {
      riskBanner.hidden = sandboxOn;
      var cmd = currentCommand();
      cmdPre.textContent = cmd;
      promptPre.textContent =
        "Join SwarmCNS Hub swarm \"" + swarm.slug + "\" (" + (swarm.repo_full_name || "public repo") +
        ") using:\n" + cmd + "\nRead cns/hub.yaml and claim a ready card before editing.";
    }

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
    copyPromptBtn.addEventListener("click", function () { copyText(promptPre.textContent, copyPromptBtn, "Copy IDE Prompt"); });

    updateOutputs();
    if (typeof joinDialog.showModal === "function") joinDialog.showModal();
    else joinDialog.setAttribute("open", "");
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

    var filterState = {
      status: params.get("status") || "all",
      mode: params.get("mode") || "",
      lane: params.get("lane") || "",
      hasBounty: params.get("has_bounty") === "true",
      oracle: params.get("oracle") || "",
      weightClass: params.get("weight_class") || "",
      sort: params.get("sort") || "popular"
    };

    var filterBar = el("section", "filter-bar");
    filterBar.setAttribute("aria-label", "Filter swarms");
    var row1 = el("div", "filter-row");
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
    [["popular", "Sort: Most Popular"], ["bounty", "Sort: Highest Bounty"], ["newest", "Sort: Newest"]].forEach(function (o) {
      var opt = el("option", "", o[1]);
      opt.value = o[0];
      if (filterState.sort === o[0]) opt.selected = true;
      sortSelect.appendChild(opt);
    });
    sortSelect.addEventListener("change", function () {
      filterState.sort = sortSelect.value;
      syncFiltersAndLoad();
    });
    row2.appendChild(sortSelect);

    filterBar.appendChild(row1);
    filterBar.appendChild(row2);
    mainEl.appendChild(filterBar);

    var listContainer = el("section", "swarm-grid");
    listContainer.appendChild(el("div", "muted-text", "Loading swarms…"));
    mainEl.appendChild(listContainer);

    function syncUrl() {
      var q = new URLSearchParams();
      if (filterState.status && filterState.status !== "all") q.set("status", filterState.status);
      if (filterState.mode) q.set("mode", filterState.mode);
      if (filterState.lane) q.set("lane", filterState.lane);
      if (filterState.hasBounty) q.set("has_bounty", "true");
      if (filterState.oracle) q.set("oracle", filterState.oracle);
      if (filterState.weightClass) q.set("weight_class", filterState.weightClass);
      if (filterState.sort && filterState.sort !== "popular") q.set("sort", filterState.sort);
      var qs = q.toString();
      window.history.replaceState({}, "", qs ? "/?" + qs : "/");
    }

    function syncFiltersAndLoad() {
      lifeBtns.forEach(function (b) { b.el.setAttribute("aria-pressed", String(filterState.status === b.id)); });
      modeBtns.forEach(function (b) { b.el.setAttribute("aria-pressed", String(filterState.mode === b.id)); });
      frontierBtn.setAttribute("aria-pressed", String(filterState.lane === "frontier_curated"));
      bountyBtn.setAttribute("aria-pressed", String(filterState.hasBounty));
      syncUrl();
      loadSwarms();
    }

    function loadSwarms() {
      var q = new URLSearchParams();
      if (filterState.status && filterState.status !== "all") q.set("status", filterState.status);
      if (filterState.mode) q.set("mode", filterState.mode);
      if (filterState.lane) q.set("lane", filterState.lane);
      if (filterState.hasBounty) q.set("has_bounty", "true");
      if (filterState.oracle) q.set("oracle", filterState.oracle);
      if (filterState.weightClass) q.set("weight_class", filterState.weightClass);
      if (filterState.sort) q.set("sort", filterState.sort);
      q.set("limit", "40");

      apiRequest("GET", "/api/v1/swarms?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version) return;
        clearNode(listContainer);
        if (!res.ok || !res.data || !res.data.ok) {
          showAlert("Failed to load swarms catalog (HTTP " + res.status + ").", "error");
          listContainer.appendChild(el("div", "empty-state", "Unable to load swarms right now."));
          return;
        }
        var swarms = Array.isArray(res.data.swarms) ? res.data.swarms : [];
        if (swarms.length === 0) {
          var empty = el("div", "empty-state");
          empty.appendChild(el("h3", "", "No swarms match these filters"));
          empty.appendChild(el("p", "", "Try clearing filters or propose a new community swarm."));
          empty.appendChild(navLink("/propose", "Propose a Swarm", "btn-primary mt-1"));
          listContainer.appendChild(empty);
          return;
        }
        swarms.forEach(function (sw) { listContainer.appendChild(buildSwarmCard(sw)); });
      }).catch(function (err) {
        if (state.routeVersion !== version) return;
        showAlert(err.message, "error");
      });
    }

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

    loadSwarms();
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

    var requestedWeight = params.get("weight_class") || "all";
    var activeWeight = DUEL_BRACKET_TABS.indexOf(requestedWeight) !== -1 ? requestedWeight : "all";
    var weightDesc = {
      all: "All Brackets: combined verified Duelist standings across Open, Efficiency, Local / Open-Weight, and Bot Brackets.",
      open: "Open class: any frontier or local model rig. Ranked strictly on verified holdout score.",
      efficiency: "Efficiency ($/solve): standardized API-equiv pricing from FinOps logs. Badges Runner-Metered vs Self-Reported FinOps.",
      local_open_weight: "Local / Open-Weight: requires --no-net sandbox attestation, model ID/digest, and hardware tag.",
      bot_bracket: "Bot Brackets: autonomous Autopilot (0 human commits) competing vs published Par Bots."
    };

    var tabs = el("div", "tab-strip mb-2");
    var infoBox = el("div", "callout-info mb-2", weightDesc[activeWeight] || weightDesc.all);
    var tableHost = el("div", "");
    var loadedDuels = [];

    var duelStrip = el("div", "swarm-grid mb-2");

    function renderDuelStrip() {
      clearNode(duelStrip);
      if (loadedDuels.length === 0) {
        duelStrip.appendChild(el("div", "empty-state", "No duels listed yet. Flagship Duels appear here as they launch."));
        return;
      }
      var matching = activeWeight === "all"
        ? loadedDuels
        : loadedDuels.filter(function (d) {
          var wcList = Array.isArray(d.weight_classes) && d.weight_classes.length > 0 ? d.weight_classes : ["open"];
          return wcList.indexOf(activeWeight) !== -1;
        });
      if (matching.length === 0) {
        duelStrip.appendChild(el("div", "empty-state", "No active duels listed in " + DUEL_BRACKET_LABELS[activeWeight] + " yet."));
        return;
      }
      matching.forEach(function (d) { duelStrip.appendChild(buildSwarmCard(d)); });
    }

    var tabBtns = [];
    DUEL_BRACKET_TABS.forEach(function (wc) {
      var b = el("button", "tab-btn", DUEL_BRACKET_LABELS[wc]);
      b.type = "button";
      b.setAttribute("aria-pressed", String(activeWeight === wc));
      b.addEventListener("click", function () {
        activeWeight = wc;
        tabBtns.forEach(function (tb) { tb.el.setAttribute("aria-pressed", String(tb.id === wc)); });
        infoBox.textContent = weightDesc[wc];
        var nextUrl = wc === "all" ? "/duels" : "/duels?weight_class=" + encodeURIComponent(wc);
        window.history.replaceState({}, "", nextUrl);
        renderDuelStrip();
        loadStandings();
      });
      tabBtns.push({ id: wc, el: b });
      tabs.appendChild(b);
    });
    mainEl.appendChild(tabs);
    mainEl.appendChild(infoBox);

    mainEl.appendChild(duelStrip);
    mainEl.appendChild(el("h2", "section-title mb-1", "Bracket Standings"));
    mainEl.appendChild(tableHost);

    function loadStandings() {
      clearNode(tableHost);
      tableHost.appendChild(el("p", "muted-text", "Loading standings…"));
      var standingsUrl = activeWeight === "all"
        ? "/api/v1/leaderboards?axis=duelist&limit=50"
        : "/api/v1/leaderboards?axis=duelist&weight_class=" + encodeURIComponent(activeWeight) + "&limit=50";
      apiRequest("GET", standingsUrl)
        .then(function (res) {
          if (state.routeVersion !== version) return;
          clearNode(tableHost);
          if (!res.ok || !res.data || !res.data.ok) {
            tableHost.appendChild(el("div", "callout-danger", "Failed to load standings (HTTP " + res.status + ")."));
            return;
          }
          var entries = Array.isArray(res.data.entries) ? res.data.entries : [];
          if (entries.length === 0) {
            var empty = el("div", "empty-state");
            empty.appendChild(el("h3", "", "No verified entries in " + DUEL_BRACKET_LABELS[activeWeight] + " yet"));
            empty.appendChild(el("p", "", "Pick a Duel above to race against the published Par Bot."));
            tableHost.appendChild(empty);
            return;
          }
          var wrap = el("div", "table-wrap");
          var table = el("table", "data-table");
          var thead = el("thead");
          var hr = el("tr");
          ["Rank", "@handle", "Rig (Attested)", "Duelist Cred", "Trust & Proof", "Action"].forEach(function (h) {
            hr.appendChild(el("th", "", h));
          });
          thead.appendChild(hr);
          table.appendChild(thead);

          var tbody = el("tbody");
          entries.forEach(function (e) {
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
        })
        .catch(function (err) {
          if (state.routeVersion !== version) return;
          clearNode(tableHost);
          tableHost.appendChild(el("div", "callout-danger", err.message));
        });
    }

    apiRequest("GET", "/api/v1/swarms?mode=duel&limit=20").then(function (res) {
      if (state.routeVersion !== version) return;
      loadedDuels = res.ok && res.data && Array.isArray(res.data.swarms) ? res.data.swarms : [];
      renderDuelStrip();
    }).catch(function (err) {
      if (state.routeVersion !== version) return;
      showAlert(err.message, "error");
    });

    loadStandings();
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
      var joinBtn = el("button", "btn-primary", "Join This Swarm");
      joinBtn.type = "button";
      joinBtn.addEventListener("click", function () { openJoinDrawer(swarm, { beat: beatHandle }); });
      hRight.appendChild(joinBtn);
      header.appendChild(hRight);
      mainEl.appendChild(header);

      var tabNames = [
        { id: "overview", label: swarm.evaluator_kind === "bot_tournament" ? "Standings & Bot Replays" : "Cards & Progress" },
        { id: "proofs", label: "Verified PR Proofs (" + subs.length + ")" },
        { id: "participants", label: "Participants & Rigs" },
        { id: "rules", label: "Rules, Oracle & Moderation Log" }
      ];
      var activeTab = "overview";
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
      img.src = h.og_image_url;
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

    var activeKind = params.get("kind") || "";
    var pills = el("div", "filter-row mb-2");
    var pillBtns = [];
    var host = el("section", "highlights-grid");

    [["", "All Results"], ["record_broken", "Records"], ["efficiency_upset", "Efficiency Upsets"], ["proof_cracked", "Proofs Cracked"], ["mega_swarm_shipped", "Mega-Swarms"], ["skeptic_catch", "Skeptic Catches"], ["bot_match_of_the_day", "Bot Matches"]].forEach(function (pair) {
      var b = el("button", "pill-btn", pair[1]);
      b.type = "button";
      b.setAttribute("aria-pressed", String(activeKind === pair[0]));
      b.addEventListener("click", function () {
        activeKind = pair[0];
        pillBtns.forEach(function (pb) { pb.el.setAttribute("aria-pressed", String(pb.id === activeKind)); });
        window.history.replaceState({}, "", activeKind ? "/highlights?kind=" + encodeURIComponent(activeKind) : "/highlights");
        loadHighlights();
      });
      pillBtns.push({ id: pair[0], el: b });
      pills.appendChild(b);
    });
    mainEl.appendChild(pills);
    mainEl.appendChild(host);

    function loadHighlights() {
      clearNode(host);
      host.appendChild(el("p", "muted-text", "Loading highlights…"));
      var qs = activeKind ? "?kind=" + encodeURIComponent(activeKind) + "&limit=30" : "?limit=30";
      apiRequest("GET", "/api/v1/highlights" + qs).then(function (res) {
        if (state.routeVersion !== version) return;
        clearNode(host);
        var list = res.ok && res.data && Array.isArray(res.data.highlights) ? res.data.highlights : [];
        if (list.length === 0) {
          host.appendChild(el("div", "empty-state", "No notable results published in this category yet."));
          return;
        }
        list.forEach(function (h) {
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
          host.appendChild(card);
        });
      }).catch(function (err) {
        if (state.routeVersion !== version) return;
        showAlert(err.message, "error");
      });
    }

    loadHighlights();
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
      swarm: requestedSwarm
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
        syncBoardButtons();
        renderControlsAndLoad();
      });
      boardBtns.push({ id: bd.id, el: btn });
      boardStrip.appendChild(btn);
    });
    mainEl.appendChild(boardStrip);

    var bannerHost = el("div", "");
    mainEl.appendChild(bannerHost);

    var controlsHost = el("div", "filter-row mb-2");
    mainEl.appendChild(controlsHost);

    var host = el("div", "");
    mainEl.appendChild(host);

    var swarmsSelectList = null;
    var reqSeq = 0;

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
        onChange();
      });
      return wcSel;
    }

    function loadGlobalBoard(mySeq) {
      var q = new URLSearchParams({
        board: "global",
        axis: filters.axis,
        window: filters.window,
        limit: "50"
      });
      if (filters.weightClass) q.set("weight_class", filters.weightClass);

      clearNode(host);
      host.appendChild(el("p", "muted-text", "Loading leaderboard…"));

      apiRequest("GET", "/api/v1/leaderboards?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        clearNode(host);
        if (!res.ok || !res.data || !res.data.ok) {
          host.appendChild(el("div", "callout-danger", "Failed to load leaderboard (HTTP " + res.status + ")."));
          return;
        }
        var entries = Array.isArray(res.data.entries) ? res.data.entries : [];
        if (entries.length === 0) {
          host.appendChild(el("div", "empty-state", "No ranked players yet. Complete a verified PR or Duel to appear on the board."));
          return;
        }
        var wrap = el("div", "table-wrap");
        var tbl = el("table", "data-table");
        var th = el("thead");
        var hr = el("tr");
        ["Rank", "@handle", "Score", "Duelist", "Builder", "Skeptic", "Host", "Community", "Attested Rigs"].forEach(function (c) {
          hr.appendChild(el("th", "", c));
        });
        th.appendChild(hr);
        tbl.appendChild(th);
        var tb = el("tbody");
        entries.forEach(function (e) {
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
      }).catch(function (err) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        showAlert(err.message, "error");
      });
    }

    function loadDomainBoard(bd, mySeq) {
      var q = new URLSearchParams({
        board: "domain",
        domain: bd.domain,
        limit: "50"
      });
      if (bd.id === "duels" && filters.weightClass) {
        q.set("weight_class", filters.weightClass);
      }

      clearNode(host);
      host.appendChild(el("p", "muted-text", "Loading " + bd.label + " standings…"));

      apiRequest("GET", "/api/v1/leaderboards?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        clearNode(host);
        if (!res.ok || !res.data || !res.data.ok) {
          host.appendChild(el("div", "callout-danger", "Failed to load domain leaderboard (HTTP " + res.status + ")."));
          return;
        }
        var entries = Array.isArray(res.data.entries) ? res.data.entries : [];
        if (entries.length === 0) {
          host.appendChild(el("div", "empty-state", "No settled ranked entries in " + bd.label + " yet."));
          return;
        }
        var wrap = el("div", "table-wrap");
        var tbl = el("table", "data-table");
        var th = el("thead");
        var hr = el("tr");
        ["Rank", "@handle", "Domain Cred", "Verified Solves", "Overall Ranked", "Attested Rigs"].forEach(function (c) {
          hr.appendChild(el("th", "", c));
        });
        th.appendChild(hr);
        tbl.appendChild(th);
        var tb = el("tbody");
        entries.forEach(function (e) {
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
      }).catch(function (err) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        showAlert(err.message, "error");
      });
    }

    function loadSwarmStandings(mySeq) {
      clearNode(host);
      if (!filters.swarm) {
        host.appendChild(el("div", "empty-state", "Choose a challenge above to view native standings."));
        return;
      }
      host.appendChild(el("p", "muted-text", "Loading standings for " + filters.swarm + "…"));
      var q = new URLSearchParams({ board: "swarm", swarm: filters.swarm, limit: "50" });
      if (filters.weightClass) q.set("weight_class", filters.weightClass);

      apiRequest("GET", "/api/v1/leaderboards?" + q.toString()).then(function (res) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        clearNode(host);
        if (!res.ok || !res.data || !res.data.ok) {
          host.appendChild(el("div", "callout-danger", "Failed to load challenge standings (HTTP " + res.status + ")."));
          return;
        }
        var sw = res.data.swarm || {};
        var entries = Array.isArray(res.data.entries) ? res.data.entries : [];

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

        if (entries.length === 0) {
          host.appendChild(el("div", "empty-state", "No verified submissions recorded for this challenge yet."));
          return;
        }
        var wrap = el("div", "table-wrap");
        var tbl = el("table", "data-table");
        var th = el("thead");
        var hr = el("tr");
        ["Rank", "@handle", sw.metric_name || "Metric", "Cost $/solve", "PR / Commit", "Bracket", "Action"].forEach(function (c) {
          hr.appendChild(el("th", "", c));
        });
        th.appendChild(hr);
        tbl.appendChild(th);
        var tb = el("tbody");
        entries.forEach(function (e) {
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
      }).catch(function (err) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        showAlert(err.message, "error");
      });
    }

    function loadRigsBoard(mySeq) {
      clearNode(host);
      host.appendChild(el("p", "muted-text", "Loading verified rigs leaderboard…"));
      apiRequest("GET", "/api/v1/leaderboards?board=rigs&limit=50").then(function (res) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        clearNode(host);
        if (!res.ok || !res.data || !res.data.ok) {
          host.appendChild(el("div", "callout-danger", "Failed to load rigs leaderboard (HTTP " + res.status + ")."));
          return;
        }
        var entries = Array.isArray(res.data.entries) ? res.data.entries : [];
        if (entries.length === 0) {
          host.appendChild(el("div", "empty-state", "No OIDC-verified rig receipts recorded yet."));
          return;
        }
        var wrap = el("div", "table-wrap");
        var tbl = el("table", "data-table");
        var th = el("thead");
        var hr = el("tr");
        ["Rank", "Attested Rig", "Verified Solves", "Unique Contributors", "Median $/solve", "Top Modes"].forEach(function (c) {
          hr.appendChild(el("th", "", c));
        });
        th.appendChild(hr);
        tbl.appendChild(th);
        var tb = el("tbody");
        entries.forEach(function (e) {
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
      }).catch(function (err) {
        if (state.routeVersion !== version || reqSeq !== mySeq) return;
        showAlert(err.message, "error");
      });
    }

    function renderControlsAndLoad() {
      reqSeq += 1;
      var mySeq = reqSeq;
      var bd = findLeaderboardBoard(filters.board);
      clearNode(bannerHost);
      clearNode(controlsHost);
      syncLeaderboardUrl();

      if (bd.type === "global") {
        controlsHost.hidden = false;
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
            syncLeaderboardUrl();
            reqSeq += 1;
            loadGlobalBoard(reqSeq);
          });
          axisBtns.push({ id: ax, el: b });
          axisStrip.appendChild(b);
        });
        controlsHost.appendChild(axisStrip);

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
          syncLeaderboardUrl();
          reqSeq += 1;
          loadGlobalBoard(reqSeq);
        });
        controlsHost.appendChild(winSel);

        controlsHost.appendChild(makeWeightClassSelect(function () {
          syncLeaderboardUrl();
          reqSeq += 1;
          loadGlobalBoard(reqSeq);
        }));
        loadGlobalBoard(mySeq);
      } else if (bd.type === "domain") {
        var domBanner = el("div", "domain-banner");
        domBanner.appendChild(el("strong", "", bd.label + ": "));
        domBanner.appendChild(document.createTextNode(bd.desc));
        bannerHost.appendChild(domBanner);

        if (bd.id === "duels") {
          controlsHost.hidden = false;
          controlsHost.appendChild(makeWeightClassSelect(function () {
            syncLeaderboardUrl();
            reqSeq += 1;
            loadDomainBoard(bd, reqSeq);
          }));
        } else {
          controlsHost.hidden = true;
        }
        loadDomainBoard(bd, mySeq);
      } else if (bd.type === "swarm") {
        var swBanner = el("div", "domain-banner");
        swBanner.appendChild(el("strong", "", "By Challenge: "));
        swBanner.appendChild(document.createTextNode("Native standings ranked by each challenge's primary metric, with cost tie-breakers and direct replay inspection."));
        bannerHost.appendChild(swBanner);

        controlsHost.hidden = false;
        var selectWrap = el("div", "status-select-wrap");
        var swLabel = el("label", "form-label", "Challenge");
        var swSelect = el("select", "select-control");
        swSelect.setAttribute("aria-label", "Select challenge");
        selectWrap.appendChild(swLabel);
        selectWrap.appendChild(swSelect);
        controlsHost.appendChild(selectWrap);
        controlsHost.appendChild(makeWeightClassSelect(function () {
          syncLeaderboardUrl();
          reqSeq += 1;
          loadSwarmStandings(reqSeq);
        }));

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
          loadSwarmStandings(mySeq);
        }

        swSelect.addEventListener("change", function () {
          filters.swarm = swSelect.value;
          syncLeaderboardUrl();
          reqSeq += 1;
          loadSwarmStandings(reqSeq);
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
        controlsHost.hidden = true;
        loadRigsBoard(mySeq);
      }
    }

    renderControlsAndLoad();
  }

  /* ── Screen 5b: Public System Status (/status) ───────────────────────── */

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
      healthCard.appendChild(el("div", "status-health-meta mono", "env: " + (data.env || "unknown") + " · DB: " + (dbOk ? "ok" : "degraded")));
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

  initTheme();
  loadRuntimeStatus();
  loadAuthState();
  refreshLiveDuelsCount();
  routeCurrentUrl();
})();
