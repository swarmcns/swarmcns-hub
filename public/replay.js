/* SwarmCNS Hub Code-a-Bot 20s HTML5 <canvas> Replay Viewer
 * Zero innerHTML, zero inline styles, zero standalone fetch().
 * Strictly rejects non-integer replay leaves (bot-string-free JSON <= 512 KiB).
 * Adapted from hub-evaluator/challenges/swarm-wars-ctf/viewer/replay.js.
 */
(function (rootScope) {
  "use strict";

  var MAX_REPLAY_BYTES = 512 * 1024;
  var DEFAULT_DURATION_MS = 20000;
  var HANDLE_RE = /^@[A-Za-z0-9][A-Za-z0-9-]{0,38}$/;

  var REASON_LABELS = {
    0: "SCORE LIMIT",
    1: "TURN LIMIT",
    2: "CPU TIMEOUT",
    3: "WALL TIMEOUT",
    4: "INVALID IO",
    5: "CRASH FORFEIT",
    6: "SANDBOX ERROR"
  };

  var EVENT_LABELS = {
    1: "Team A packet +1",
    2: "Team B packet +1",
    3: "Team A stole the flag!",
    4: "Team B stole the flag!",
    5: "TEAM A CAPTURE +5!",
    6: "TEAM B CAPTURE +5!",
    7: "Team A tagged intruder +1",
    8: "Team B tagged intruder +1"
  };

  var PAR_BOT_NAMES = {
    "-1": "Par: Greedy",
    "-2": "Par: Defensive",
    "-3": "Par: Minimax"
  };

  function el(tag, className, textValue) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (textValue !== undefined && textValue !== null) node.textContent = String(textValue);
    return node;
  }

  function formatBotId(id) {
    var key = String(id);
    if (Object.prototype.hasOwnProperty.call(PAR_BOT_NAMES, key)) {
      return PAR_BOT_NAMES[key];
    }
    return "Bot u" + key;
  }

  function isInt(val) {
    return typeof val === "number" && Number.isInteger(val);
  }

  function validateNumericOnly(value, depth) {
    if (depth > 8) return false;
    if (isInt(value)) return true;
    if (Array.isArray(value)) {
      for (var i = 0; i < value.length; i += 1) {
        if (!validateNumericOnly(value[i], depth + 1)) return false;
      }
      return true;
    }
    if (value && typeof value === "object") {
      var keys = Object.keys(value);
      for (var j = 0; j < keys.length; j += 1) {
        if (!validateNumericOnly(value[keys[j]], depth + 1)) return false;
      }
      return true;
    }
    return false;
  }

  function validateReplay(doc) {
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
      throw new Error("Replay root must be a JSON object.");
    }
    if (!validateNumericOnly(doc, 0)) {
      throw new Error("Replay rejected: non-integer leaf value detected.");
    }
    if (!Array.isArray(doc.grid) || doc.grid.length !== 2) {
      throw new Error("Replay missing grid dimensions.");
    }
    if (!Array.isArray(doc.frames) || doc.frames.length < 1) {
      throw new Error("Replay contains no frames.");
    }
    if (!Array.isArray(doc.bases) || doc.bases.length !== 2) {
      throw new Error("Replay missing base coordinates.");
    }
    return doc;
  }

  function cssVar(name, fallback) {
    var val = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return val || fallback;
  }

  function roundRect(context, x, y, w, h, r) {
    var rad = Math.min(r, w / 2, h / 2);
    context.moveTo(x + rad, y);
    context.arcTo(x + w, y, x + w, y + h, rad);
    context.arcTo(x + w, y + h, x, y + h, rad);
    context.arcTo(x, y + h, x, y, rad);
    context.arcTo(x, y, x + w, y, rad);
    context.closePath();
  }

  /**
   * Build a small strictly numeric preview replay (clearly badged in UI as Demo Preview).
   */
  function buildDemoReplay() {
    var cols = 11;
    var rows = 7;
    var walls = [[3, 2], [7, 2], [5, 1], [5, 5], [3, 4], [7, 4]];
    var bases = [[1, 3], [9, 3]];
    var frames = [];
    var totalTurns = 24;
    for (var t = 0; t <= totalTurns; t += 1) {
      var ax0 = t < 8 ? 1 + t : t < 16 ? 9 - (t - 8) : 1;
      var ay0 = t < 4 ? 3 - Math.min(2, t) : t < 12 ? 1 + Math.min(2, t - 4) : 3;
      var carryingA = t >= 8 && t < 16 ? 1 : 0;
      var flagBX = carryingA ? ax0 : 9;
      var flagBY = carryingA ? ay0 : 3;
      var flagBCarrier = carryingA ? 0 : -1;
      var scoreA = t >= 16 ? 6 : t >= 6 ? 1 : 0;
      var scoreB = t >= 12 ? 1 : 0;
      var pkts = t < 6 ? [5, 3, 2, 5, 8, 1] : t < 12 ? [2, 5, 8, 1] : [2, 5];
      var evs = [];
      if (t === 6) evs = [1];
      if (t === 8) evs = [3];
      if (t === 12) evs = [2];
      if (t === 16) evs = [5];
      frames.push([
        t, scoreA, scoreB,
        1, 3, -1,
        flagBX, flagBY, flagBCarrier,
        ax0, ay0, carryingA,
        2, 3 + (t % 3) - 1, 0,
        9 - Math.min(5, Math.floor(t / 3)), 3 + (t % 2), 0,
        8, 1 + (t % 5), 0,
        pkts, evs
      ]);
    }
    return {
      grid: [cols, rows],
      walls: walls,
      bases: bases,
      bots: [-1, -3],
      seed: 42,
      max_turns: totalTurns,
      duration_ms: DEFAULT_DURATION_MS,
      winner: 0,
      reason: 0,
      stats: [[1, 0, 1], [0, 0, 1]],
      frames: frames
    };
  }

  function loadSameOriginReplayText(url, onOk, onErr) {
    if (!url || url.charAt(0) !== "/" || url.charAt(1) === "/") {
      onErr(new Error("Only same-origin replay paths are allowed."));
      return;
    }
    var xhr = new XMLHttpRequest();
    xhr.open("GET", url, true);
    xhr.timeout = 10000;
    xhr.onload = function () {
      if (xhr.status < 200 || xhr.status >= 300) {
        onErr(new Error("HTTP " + xhr.status));
        return;
      }
      var txt = xhr.responseText || "";
      var byteLen = new TextEncoder().encode(txt).length;
      if (byteLen > MAX_REPLAY_BYTES) {
        onErr(new Error("Replay exceeds 512 KiB limit."));
        return;
      }
      onOk(txt, byteLen);
    };
    xhr.onerror = function () { onErr(new Error("Network error loading replay.")); };
    xhr.ontimeout = function () { onErr(new Error("Timed out loading replay.")); };
    xhr.send();
  }

  function mount(container, options) {
    var opts = options || {};
    while (container.firstChild) {
      container.removeChild(container.firstChild);
    }

    var root = el("div", "replay-viewer");

    var errorBanner = el("div", "callout-danger");
    errorBanner.hidden = true;
    root.appendChild(errorBanner);

    var headerRow = el("div", "inline-actions");
    var sourceBadge = el("span", "badge badge-warn", opts.isDemo ? "Demo Preview (numeric format)" : "Verified Replay");
    var seedLabel = el("span", "badge", "Seed —");
    var sizeLabel = el("span", "badge", "0 KiB");
    headerRow.appendChild(sourceBadge);
    headerRow.appendChild(seedLabel);
    headerRow.appendChild(sizeLabel);
    if (opts.beatHandle && HANDLE_RE.test(opts.beatHandle.startsWith("@") ? opts.beatHandle : "@" + opts.beatHandle)) {
      var normBeat = opts.beatHandle.startsWith("@") ? opts.beatHandle : "@" + opts.beatHandle;
      var beatCopyBtn = el("button", "btn-outline btn-sm", "Copy ?beat=" + normBeat);
      beatCopyBtn.type = "button";
      beatCopyBtn.addEventListener("click", function () {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(window.location.href).then(function () {
            beatCopyBtn.textContent = "Copied!";
            setTimeout(function () { beatCopyBtn.textContent = "Copy ?beat=" + normBeat; }, 1200);
          });
        }
      });
      headerRow.appendChild(beatCopyBtn);
    }
    root.appendChild(headerRow);

    var hud = el("div", "replay-hud");
    var teamA = el("div", "replay-team");
    var botALabel = el("div", "form-label", "Team A");
    var scoreAEl = el("div", "replay-score replay-score-a", "0");
    var statsAEl = el("div", "muted-text mono", "Caps 0 · Tags 0 · Pkts 0");
    teamA.appendChild(botALabel);
    teamA.appendChild(scoreAEl);
    teamA.appendChild(statsAEl);

    var center = el("div", "replay-center");
    var statusBadge = el("div", "badge badge-coral", "READY");
    var turnCounter = el("div", "mt-1", "Turn 0 / 0");
    var clockLabel = el("div", "", "0.0s / 20.0s");
    center.appendChild(statusBadge);
    center.appendChild(turnCounter);
    center.appendChild(clockLabel);

    var teamB = el("div", "replay-team replay-team-b");
    var botBLabel = el("div", "form-label", "Team B");
    var scoreBEl = el("div", "replay-score replay-score-b", "0");
    var statsBEl = el("div", "muted-text mono", "Caps 0 · Tags 0 · Pkts 0");
    teamB.appendChild(botBLabel);
    teamB.appendChild(scoreBEl);
    teamB.appendChild(statsBEl);

    hud.appendChild(teamA);
    hud.appendChild(center);
    hud.appendChild(teamB);
    root.appendChild(hud);

    var canvasWrap = el("div", "replay-canvas-wrap");
    var canvas = el("canvas", "replay-canvas");
    canvas.width = 760;
    canvas.height = 440;
    var eventToast = el("div", "replay-toast", "");
    canvasWrap.appendChild(canvas);
    canvasWrap.appendChild(eventToast);
    root.appendChild(canvasWrap);

    var controls = el("div", "replay-controls");
    var playBtn = el("button", "btn-primary btn-sm", "Play");
    playBtn.type = "button";
    var restartBtn = el("button", "btn-outline btn-sm", "Restart");
    restartBtn.type = "button";
    var scrubBar = el("input", "replay-scrub");
    scrubBar.type = "range";
    scrubBar.min = "0";
    scrubBar.max = "1";
    scrubBar.value = "0";
    scrubBar.setAttribute("aria-label", "Replay timeline scrubber");

    controls.appendChild(playBtn);
    controls.appendChild(restartBtn);
    controls.appendChild(scrubBar);

    var speeds = [0.5, 1, 2, 4];
    var speedButtons = [];
    var currentSpeed = 1;
    speeds.forEach(function (spd) {
      var btn = el("button", "btn-outline btn-sm speed-btn" + (spd === 1 ? " active" : ""), spd + "x");
      btn.type = "button";
      btn.addEventListener("click", function () {
        currentSpeed = spd;
        speedButtons.forEach(function (b) { b.classList.toggle("active", b === btn); });
      });
      speedButtons.push(btn);
      controls.appendChild(btn);
    });

    var fileLabel = el("label", "btn-outline btn-sm replay-file-label", "Load Replay JSON");
    var fileInput = el("input", "replay-file-input");
    fileInput.type = "file";
    fileInput.accept = "application/json,.json";
    fileLabel.appendChild(fileInput);
    controls.appendChild(fileLabel);

    root.appendChild(controls);
    container.appendChild(root);

    var ctx = canvas.getContext("2d");
    var replay = null;
    var playing = false;
    var progress = 0;
    var lastTickTs = 0;
    var rafId = 0;
    var toastUntil = 0;

    function showError(msg) {
      errorBanner.textContent = String(msg);
      errorBanner.hidden = false;
    }

    function clearError() {
      errorBanner.textContent = "";
      errorBanner.hidden = true;
    }

    function drawBase(ox, oy, cell, gx, gy, color) {
      var cx = ox + (gx + 0.5) * cell;
      var cy = oy + (gy + 0.5) * cell;
      ctx.save();
      ctx.strokeStyle = color;
      ctx.lineWidth = 3;
      ctx.setLineDash([5, 4]);
      ctx.beginPath();
      ctx.arc(cx, cy, cell * 0.4, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();
    }

    function drawFlag(ox, oy, cell, gx, gy, carrier, color) {
      if (carrier !== -1) return;
      var cx = ox + (gx + 0.5) * cell;
      var cy = oy + (gy + 0.5) * cell;
      ctx.save();
      ctx.strokeStyle = color;
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.moveTo(cx - cell * 0.14, cy + cell * 0.24);
      ctx.lineTo(cx - cell * 0.14, cy - cell * 0.24);
      ctx.stroke();
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.moveTo(cx - cell * 0.12, cy - cell * 0.24);
      ctx.lineTo(cx + cell * 0.24, cy - cell * 0.08);
      ctx.lineTo(cx - cell * 0.12, cy + cell * 0.06);
      ctx.closePath();
      ctx.fill();
      ctx.restore();
    }

    function drawAgent(ox, oy, cell, gx, gy, color, label, carrying, textColor) {
      var cx = ox + (gx + 0.5) * cell;
      var cy = oy + (gy + 0.5) * cell;
      var r = cell * 0.31;
      if (carrying) {
        ctx.save();
        ctx.strokeStyle = cssVar("--packet", "#FBBF24");
        ctx.lineWidth = 4;
        ctx.beginPath();
        ctx.arc(cx, cy, r + 5, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.fill();
      ctx.fillStyle = "#FFFFFF";
      ctx.font = "700 " + Math.max(10, Math.floor(cell * 0.22)) + "px ui-monospace, SFMono-Regular, monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(label, cx, cy + 0.5);
      if (carrying) {
        ctx.fillStyle = textColor;
        ctx.beginPath();
        ctx.arc(cx + r * 0.72, cy - r * 0.72, 4, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    function drawArena() {
      if (!replay || !ctx) return;
      var cols = replay.grid[0];
      var rows = replay.grid[1];
      var pad = 16;
      var cell = Math.floor(Math.min((canvas.width - pad * 2) / cols, (canvas.height - pad * 2) / rows));
      var ox = Math.floor((canvas.width - cell * cols) / 2);
      var oy = Math.floor((canvas.height - cell * rows) / 2);

      var maxIdx = replay.frames.length - 1;
      var idx0 = Math.max(0, Math.min(maxIdx, Math.floor(progress)));
      var idx1 = Math.min(maxIdx, idx0 + 1);
      var alpha = progress - idx0;

      var f0 = replay.frames[idx0];
      var f1 = replay.frames[idx1];

      var colBg = cssVar("--surface", "#FFFFFF");
      var colLine = cssVar("--grid-line", "#DCE4EE");
      var colWall = cssVar("--wall", "#24364E");
      var colCoral = cssVar("--coral", "#E2553F");
      var colBlue = cssVar("--blue-team", "#2563EB");
      var colHalfA = cssVar("--half-a", "rgba(226,85,63,0.06)");
      var colHalfB = cssVar("--half-b", "rgba(37,99,235,0.06)");
      var colPacket = cssVar("--packet", "#D97706");
      var colText = cssVar("--text", "#0F1B2D");

      ctx.fillStyle = colBg;
      ctx.fillRect(0, 0, canvas.width, canvas.height);

      var midCol = Math.floor(cols / 2);
      ctx.fillStyle = colHalfA;
      ctx.fillRect(ox, oy, midCol * cell, rows * cell);
      ctx.fillStyle = colHalfB;
      ctx.fillRect(ox + (midCol + 1) * cell, oy, (cols - midCol - 1) * cell, rows * cell);

      ctx.strokeStyle = colLine;
      ctx.lineWidth = 1;
      for (var x = 0; x <= cols; x += 1) {
        ctx.beginPath();
        ctx.moveTo(ox + x * cell + 0.5, oy);
        ctx.lineTo(ox + x * cell + 0.5, oy + rows * cell);
        ctx.stroke();
      }
      for (var y = 0; y <= rows; y += 1) {
        ctx.beginPath();
        ctx.moveTo(ox, oy + y * cell + 0.5);
        ctx.lineTo(ox + cols * cell, oy + y * cell + 0.5);
        ctx.stroke();
      }

      ctx.strokeStyle = colCoral;
      ctx.globalAlpha = 0.28;
      ctx.lineWidth = 2;
      ctx.strokeRect(ox + midCol * cell + 1, oy + 1, cell - 2, rows * cell - 2);
      ctx.globalAlpha = 1;

      ctx.fillStyle = colWall;
      for (var w = 0; w < replay.walls.length; w += 1) {
        var wx = replay.walls[w][0];
        var wy = replay.walls[w][1];
        ctx.beginPath();
        roundRect(ctx, ox + wx * cell + 3, oy + wy * cell + 3, cell - 6, cell - 6, 8);
        ctx.fill();
      }

      drawBase(ox, oy, cell, replay.bases[0][0], replay.bases[0][1], colCoral);
      drawBase(ox, oy, cell, replay.bases[1][0], replay.bases[1][1], colBlue);

      var pkts = f0[21] || [];
      for (var p = 0; p + 1 < pkts.length; p += 2) {
        var px = ox + (pkts[p] + 0.5) * cell;
        var py = oy + (pkts[p + 1] + 0.5) * cell;
        ctx.save();
        ctx.translate(px, py);
        ctx.rotate(Math.PI / 4);
        ctx.fillStyle = colPacket;
        var s = cell * 0.22;
        ctx.fillRect(-s, -s, s * 2, s * 2);
        ctx.restore();
      }

      drawFlag(ox, oy, cell, f0[3], f0[4], f0[5], colCoral);
      drawFlag(ox, oy, cell, f0[6], f0[7], f0[8], colBlue);

      var agentOffsets = [
        { idx: 9, color: colCoral, label: "A0" },
        { idx: 12, color: colCoral, label: "A1" },
        { idx: 15, color: colBlue, label: "B0" },
        { idx: 18, color: colBlue, label: "B1" }
      ];
      for (var i = 0; i < agentOffsets.length; i += 1) {
        var a = agentOffsets[i];
        var x0 = f0[a.idx];
        var y0 = f0[a.idx + 1];
        var carry = f0[a.idx + 2];
        var x1 = f1[a.idx];
        var y1 = f1[a.idx + 1];
        var jump = Math.abs(x1 - x0) + Math.abs(y1 - y0) > 1.5;
        var gx = jump ? x0 : x0 + (x1 - x0) * alpha;
        var gy = jump ? y0 : y0 + (y1 - y0) * alpha;
        drawAgent(ox, oy, cell, gx, gy, a.color, a.label, carry === 1, colText);
      }

      turnCounter.textContent = "Turn " + f0[0] + " / " + replay.max_turns;
      scoreAEl.textContent = String(f0[1]);
      scoreBEl.textContent = String(f0[2]);
      scrubBar.value = String(idx0);

      var durMs = replay.duration_ms || DEFAULT_DURATION_MS;
      var durSec = (durMs / 1000).toFixed(1);
      var curSec = (maxIdx > 0 ? (progress / maxIdx) * (durMs / 1000) : 0).toFixed(1);
      clockLabel.textContent = curSec + "s / " + durSec + "s";

      if (idx0 >= maxIdx) {
        var winLabel = replay.winner === 0 ? "TEAM A WINS" : replay.winner === 1 ? "TEAM B WINS" : "DRAW";
        statusBadge.textContent = winLabel + " · " + (REASON_LABELS[replay.reason] || "ENDED");
      } else if (playing) {
        statusBadge.textContent = "PLAYING";
      } else {
        statusBadge.textContent = idx0 === 0 ? "READY" : "PAUSED";
      }

      var evs = f0[22];
      if (Array.isArray(evs) && evs.length > 0) {
        var msg = EVENT_LABELS[evs[evs.length - 1]];
        if (msg) {
          eventToast.textContent = msg;
          eventToast.classList.add("visible");
          toastUntil = performance.now() + 900;
        }
      } else if (performance.now() > toastUntil) {
        eventToast.classList.remove("visible");
      }
    }

    function tick(ts) {
      if (!playing || !replay) return;
      if (lastTickTs === 0) lastTickTs = ts;
      var dtMs = Math.max(0, Math.min(100, ts - lastTickTs));
      lastTickTs = ts;
      var maxIdx = Math.max(1, replay.frames.length - 1);
      var totalMs = replay.duration_ms || DEFAULT_DURATION_MS;
      progress += dtMs * currentSpeed * (maxIdx / totalMs);
      if (progress >= maxIdx) {
        progress = maxIdx;
        playing = false;
        playBtn.textContent = "Play";
        drawArena();
        return;
      }
      drawArena();
      rafId = requestAnimationFrame(tick);
    }

    function loadReplayObject(doc, rawBytes, labelOverride) {
      replay = validateReplay(doc);
      progress = 0;
      playing = false;
      lastTickTs = 0;
      playBtn.textContent = "Play";
      scrubBar.max = String(Math.max(0, replay.frames.length - 1));
      scrubBar.value = "0";
      botALabel.textContent = formatBotId(replay.bots[0]);
      botBLabel.textContent = formatBotId(replay.bots[1]);
      seedLabel.textContent = "Seed " + replay.seed;
      sizeLabel.textContent = (rawBytes / 1024).toFixed(1) + " KiB";
      if (labelOverride) sourceBadge.textContent = labelOverride;
      if (Array.isArray(replay.stats) && replay.stats.length === 2) {
        statsAEl.textContent = "Caps " + replay.stats[0][0] + " · Tags " + replay.stats[0][1] + " · Pkts " + replay.stats[0][2];
        statsBEl.textContent = "Caps " + replay.stats[1][0] + " · Tags " + replay.stats[1][1] + " · Pkts " + replay.stats[1][2];
      }
      clearError();
      drawArena();
    }

    playBtn.addEventListener("click", function () {
      if (!replay) return;
      if (progress >= replay.frames.length - 1) progress = 0;
      playing = !playing;
      playBtn.textContent = playing ? "Pause" : "Play";
      lastTickTs = 0;
      if (playing) rafId = requestAnimationFrame(tick);
      else {
        cancelAnimationFrame(rafId);
        drawArena();
      }
    });

    restartBtn.addEventListener("click", function () {
      if (!replay) return;
      progress = 0;
      lastTickTs = 0;
      playing = true;
      playBtn.textContent = "Pause";
      cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(tick);
    });

    scrubBar.addEventListener("input", function () {
      if (!replay) return;
      playing = false;
      playBtn.textContent = "Play";
      cancelAnimationFrame(rafId);
      progress = Number(scrubBar.value) || 0;
      drawArena();
    });

    fileInput.addEventListener("change", function (event) {
      var file = event.target.files && event.target.files[0];
      if (!file) return;
      if (file.size > MAX_REPLAY_BYTES) {
        showError("Replay file exceeds 512 KiB limit.");
        return;
      }
      file.text().then(
        function (txt) {
          try {
            loadReplayObject(JSON.parse(txt), file.size, "Loaded Replay JSON");
          } catch (err) {
            showError(err instanceof Error ? err.message : "Failed to parse replay.");
          }
        },
        function () { showError("Failed to read replay file."); }
      );
    });

    if (opts.replay) {
      try {
        var byteLen = new TextEncoder().encode(JSON.stringify(opts.replay)).length;
        loadReplayObject(opts.replay, byteLen, opts.isDemo ? "Demo Preview (numeric format)" : "Verified Replay");
      } catch (err) {
        showError(err instanceof Error ? err.message : "Invalid replay payload.");
      }
    } else if (opts.replayUrl) {
      loadSameOriginReplayText(
        opts.replayUrl,
        function (txt, byteLen) {
          try {
            loadReplayObject(JSON.parse(txt), byteLen, "Verified Replay");
          } catch (err) {
            showError(err instanceof Error ? err.message : "Failed to parse replay.");
          }
        },
        function (err) {
          showError(err.message);
        }
      );
    }

    return {
      redraw: drawArena,
      destroy: function () { cancelAnimationFrame(rafId); },
      loadReplayObject: loadReplayObject
    };
  }

  rootScope.SwarmReplayViewer = {
    mount: mount,
    validateReplay: validateReplay,
    buildDemoReplay: buildDemoReplay
  };
})(typeof globalThis !== "undefined" ? globalThis : window);
