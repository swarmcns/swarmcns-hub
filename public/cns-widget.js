/* SwarmCNS Public Progress Map Web Component (<cns-progress-map>)
 * Zero-CDN, Shadow-DOM, CSP-safe (adoptedStyleSheets, zero inline style/script,
 * zero innerHTML, zero standalone fetch()).
 * Adapted from swarmcns/framework/site_assets/cns-widget.js for SwarmCNS Hub.
 */
(function (rootScope) {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";
  var VALID_MODES = ["subway", "grid", "gantt", "micro"];
  var VALID_COLORS = ["status", "actor"];
  var VALID_THEMES = ["auto", "light", "dark"];
  var VALID_LOCALES = ["en", "es", "fr", "de", "pt", "ja", "zh", "zh-TW", "ar", "ko", "hi", "it", "nl", "he"];
  var RTL_LOCALES = { ar: true, he: true };

  var WIDGET_I18N = {
    en: {
      default_title: "SwarmCNS Community Swarm Progress",
      loading: "Loading public progress...",
      waiting: "Waiting for public-status.json...",
      invalid_src: "Invalid status source URL (only same-origin relative paths are allowed).",
      load_error: "Unable to load public status: {err}",
      progress_sub: "{done}/{total} cards done ({pct}%)",
      subway: "Subway Map",
      grid: "Completion Grid",
      gantt: "Gantt Timeline",
      micro: "Compact Bar",
      status: "Status",
      actor: "Actor",
      apply: "Apply to Join Swarm",
      epics: "Epics",
      in_progress: "In Progress",
      ready: "Ready",
      blocked: "Blocked",
      lean_sorrys: "Lean sorrys",
      experiments: "Experiments",
      unassigned: "unassigned",
      status_lbl: "status",
      stage_lbl: "stage",
      actor_lbl: "actor",
      aria_subway: "SwarmCNS Subway Progress Map"
    },
    es: {
      default_title: "Progreso del Enjambre Comunitario SwarmCNS",
      loading: "Cargando progreso público...",
      waiting: "Esperando public-status.json...",
      invalid_src: "URL de origen no válida.",
      load_error: "No se puede cargar el estado público: {err}",
      progress_sub: "{done}/{total} tarjetas ({pct}%)",
      subway: "Mapa de Metro",
      grid: "Cuadrícula",
      gantt: "Gantt",
      micro: "Barra compacta",
      status: "Estado",
      actor: "Agente",
      apply: "Unirse",
      epics: "Épicas",
      in_progress: "En progreso",
      ready: "Listas",
      blocked: "Bloqueadas",
      lean_sorrys: "Sorrys Lean",
      experiments: "Experimentos",
      unassigned: "sin asignar",
      status_lbl: "estado",
      stage_lbl: "etapa",
      actor_lbl: "actor",
      aria_subway: "Mapa de progreso de metro SwarmCNS"
    },
    fr: {
      default_title: "Progression de l'Essaim SwarmCNS",
      loading: "Chargement...",
      waiting: "En attente de public-status.json...",
      invalid_src: "URL source invalide.",
      load_error: "Impossible de charger le statut : {err}",
      progress_sub: "{done}/{total} cartes ({pct}%)",
      subway: "Plan Métro",
      grid: "Grille",
      gantt: "Gantt",
      micro: "Barre compacte",
      status: "Statut",
      actor: "Acteur",
      apply: "Rejoindre",
      epics: "Épiques",
      in_progress: "En cours",
      ready: "Prêtes",
      blocked: "Bloquées",
      lean_sorrys: "Sorrys Lean",
      experiments: "Expériences",
      unassigned: "non assigné",
      status_lbl: "statut",
      stage_lbl: "étape",
      actor_lbl: "acteur",
      aria_subway: "Plan métro SwarmCNS"
    },
    de: {
      default_title: "SwarmCNS Schwarm-Fortschritt",
      loading: "Laden...",
      waiting: "Warte auf public-status.json...",
      invalid_src: "Ungültige Quell-URL.",
      load_error: "Status konnte nicht geladen werden: {err}",
      progress_sub: "{done}/{total} Karten ({pct}%)",
      subway: "Liniennetz",
      grid: "Raster",
      gantt: "Gantt",
      micro: "Kompaktbalken",
      status: "Status",
      actor: "Akteur",
      apply: "Beitreten",
      epics: "Epics",
      in_progress: "In Arbeit",
      ready: "Bereit",
      blocked: "Blockiert",
      lean_sorrys: "Lean-Sorrys",
      experiments: "Experimente",
      unassigned: "nicht zugewiesen",
      status_lbl: "Status",
      stage_lbl: "Phase",
      actor_lbl: "Akteur",
      aria_subway: "SwarmCNS Liniennetz"
    },
    pt: {
      default_title: "Progresso do Enxame SwarmCNS",
      loading: "Carregando...",
      waiting: "Aguardando public-status.json...",
      invalid_src: "URL de origem inválida.",
      load_error: "Erro ao carregar: {err}",
      progress_sub: "{done}/{total} cartões ({pct}%)",
      subway: "Metrô",
      grid: "Grade",
      gantt: "Gantt",
      micro: "Barra compacta",
      status: "Status",
      actor: "Ator",
      apply: "Entrar",
      epics: "Épicos",
      in_progress: "Em andamento",
      ready: "Prontos",
      blocked: "Bloqueados",
      lean_sorrys: "Sorrys Lean",
      experiments: "Experimentos",
      unassigned: "não atribuído",
      status_lbl: "status",
      stage_lbl: "etapa",
      actor_lbl: "ator",
      aria_subway: "Mapa de metrô SwarmCNS"
    },
    ja: {
      default_title: "SwarmCNS 進捗",
      loading: "読み込み中...",
      waiting: "待機中...",
      invalid_src: "無効なURL",
      load_error: "読み込み失敗: {err}",
      progress_sub: "{done}/{total} 完了 ({pct}%)",
      subway: "路線図",
      grid: "グリッド",
      gantt: "ガント",
      micro: "コンパクトバー",
      status: "状態",
      actor: "担当",
      apply: "参加",
      epics: "エピック",
      in_progress: "進行中",
      ready: "準備完了",
      blocked: "ブロック中",
      lean_sorrys: "Lean sorry",
      experiments: "実験",
      unassigned: "未割り当て",
      status_lbl: "状態",
      stage_lbl: "ステージ",
      actor_lbl: "担当",
      aria_subway: "SwarmCNS 路線図"
    },
    zh: {
      default_title: "SwarmCNS 进度",
      loading: "加载中...",
      waiting: "等待数据...",
      invalid_src: "无效URL",
      load_error: "加载失败: {err}",
      progress_sub: "{done}/{total} 已完成 ({pct}%)",
      subway: "地铁图",
      grid: "网格",
      gantt: "甘特",
      micro: "紧凑进度条",
      status: "状态",
      actor: "执行者",
      apply: "加入",
      epics: "史诗",
      in_progress: "进行中",
      ready: "就绪",
      blocked: "已阻塞",
      lean_sorrys: "Lean sorry",
      experiments: "实验",
      unassigned: "未分配",
      status_lbl: "状态",
      stage_lbl: "阶段",
      actor_lbl: "执行者",
      aria_subway: "SwarmCNS 地铁图"
    },
    "zh-TW": {
      default_title: "SwarmCNS 進度",
      loading: "載入中...",
      waiting: "等待資料...",
      invalid_src: "無效URL",
      load_error: "載入失敗: {err}",
      progress_sub: "{done}/{total} 已完成 ({pct}%)",
      subway: "地鐵圖",
      grid: "網格",
      gantt: "甘特",
      micro: "精簡進度條",
      status: "狀態",
      actor: "執行者",
      apply: "加入",
      epics: "史詩",
      in_progress: "進行中",
      ready: "就緒",
      blocked: "已阻塞",
      lean_sorrys: "Lean sorry",
      experiments: "實驗",
      unassigned: "未指派",
      status_lbl: "狀態",
      stage_lbl: "階段",
      actor_lbl: "執行者",
      aria_subway: "SwarmCNS 地鐵圖"
    },
    ar: {
      default_title: "تقدم SwarmCNS",
      loading: "جارٍ التحميل...",
      waiting: "في الانتظار...",
      invalid_src: "عنوان غير صالح",
      load_error: "تعذر التحميل: {err}",
      progress_sub: "{done}/{total} مكتمل ({pct}%)",
      subway: "خريطة المترو",
      grid: "شبكة",
      gantt: "غانت",
      micro: "شريط مضغوط",
      status: "الحالة",
      actor: "المنفذ",
      apply: "انضمام",
      epics: "الملاحم",
      in_progress: "قيد التنفيذ",
      ready: "جاهز",
      blocked: "محظور",
      lean_sorrys: "Lean sorrys",
      experiments: "التجارب",
      unassigned: "غير معين",
      status_lbl: "الحالة",
      stage_lbl: "المرحلة",
      actor_lbl: "المنفذ",
      aria_subway: "خريطة SwarmCNS"
    },
    ko: {
      default_title: "SwarmCNS 진행 현황",
      loading: "불러오는 중...",
      waiting: "대기 중...",
      invalid_src: "잘못된 URL",
      load_error: "불러오기 실패: {err}",
      progress_sub: "{done}/{total} 완료 ({pct}%)",
      subway: "노선도",
      grid: "그리드",
      gantt: "간트",
      micro: "간편 막대",
      status: "상태",
      actor: "수행자",
      apply: "참여",
      epics: "에픽",
      in_progress: "진행 중",
      ready: "준비됨",
      blocked: "차단됨",
      lean_sorrys: "Lean sorry",
      experiments: "실험",
      unassigned: "미할당",
      status_lbl: "상태",
      stage_lbl: "단계",
      actor_lbl: "수행자",
      aria_subway: "SwarmCNS 노선도"
    },
    hi: {
      default_title: "SwarmCNS प्रगति",
      loading: "लोड हो रहा है...",
      waiting: "प्रतीक्षा...",
      invalid_src: "अमान्य URL",
      load_error: "लोड विफल: {err}",
      progress_sub: "{done}/{total} पूर्ण ({pct}%)",
      subway: "सबवे मैप",
      grid: "ग्रिड",
      gantt: "गैंट",
      micro: "कॉम्पैक्ट बार",
      status: "स्थिति",
      actor: "कर्ता",
      apply: "जुड़ें",
      epics: "एपिक्स",
      in_progress: "प्रगति पर",
      ready: "तैयार",
      blocked: "अवरुद्ध",
      lean_sorrys: "Lean sorrys",
      experiments: "प्रयोग",
      unassigned: "अनिर्दिष्ट",
      status_lbl: "स्थिति",
      stage_lbl: "चरण",
      actor_lbl: "कर्ता",
      aria_subway: "SwarmCNS मैप"
    },
    it: {
      default_title: "Avanzamento SwarmCNS",
      loading: "Caricamento...",
      waiting: "In attesa...",
      invalid_src: "URL non valido",
      load_error: "Errore: {err}",
      progress_sub: "{done}/{total} schede ({pct}%)",
      subway: "Metro",
      grid: "Griglia",
      gantt: "Gantt",
      micro: "Barra compatta",
      status: "Stato",
      actor: "Attore",
      apply: "Partecipa",
      epics: "Epic",
      in_progress: "In corso",
      ready: "Pronte",
      blocked: "Bloccate",
      lean_sorrys: "Sorry Lean",
      experiments: "Esperimenti",
      unassigned: "non assegnato",
      status_lbl: "stato",
      stage_lbl: "fase",
      actor_lbl: "attore",
      aria_subway: "Mappa metro SwarmCNS"
    },
    nl: {
      default_title: "SwarmCNS-voortgang",
      loading: "Laden...",
      waiting: "Wachten...",
      invalid_src: "Ongeldige URL",
      load_error: "Fout: {err}",
      progress_sub: "{done}/{total} kaarten ({pct}%)",
      subway: "Metrokaart",
      grid: "Raster",
      gantt: "Gantt",
      micro: "Compacte balk",
      status: "Status",
      actor: "Actor",
      apply: "Meedoen",
      epics: "Epics",
      in_progress: "Bezig",
      ready: "Gereed",
      blocked: "Geblokkeerd",
      lean_sorrys: "Lean sorrys",
      experiments: "Experimenten",
      unassigned: "niet toegewezen",
      status_lbl: "status",
      stage_lbl: "fase",
      actor_lbl: "actor",
      aria_subway: "SwarmCNS Metrokaart"
    },
    he: {
      default_title: "התקדמות SwarmCNS",
      loading: "טוען...",
      waiting: "ממתין...",
      invalid_src: "כתובת לא חוקית",
      load_error: "שגיאה: {err}",
      progress_sub: "{done}/{total} הושלמו ({pct}%)",
      subway: "מטרו",
      grid: "רשת",
      gantt: "גאנט",
      micro: "פס קומפקטי",
      status: "סטטוס",
      actor: "מבצע",
      apply: "הצטרפות",
      epics: "אפיקים",
      in_progress: "בביצוע",
      ready: "מוכן",
      blocked: "חסום",
      lean_sorrys: "Lean sorrys",
      experiments: "ניסויים",
      unassigned: "לא משויך",
      status_lbl: "סטטוס",
      stage_lbl: "שלב",
      actor_lbl: "מבצע",
      aria_subway: "מפת SwarmCNS"
    }
  };

  var STATUS_PALETTE = {
    done: "#10b981",
    in_progress: "#3b82f6",
    claimed: "#0284c7",
    ready: "#6366f1",
    todo: "#64748b",
    waiting_deps: "#94a3b8",
    blocked: "#ef4444",
    held: "#f59e0b",
    deferred: "#8b5cf6",
    moved: "#64748b",
    dropped: "#475569"
  };

  var ACTOR_PALETTE = [
    "#E2553F", "#10b981", "#2563eb", "#7c3aed",
    "#d97706", "#0891b2", "#65a30d", "#db2777"
  ];

  var WIDGET_CSS = [
    ":host {",
    "  display: block;",
    "  color-scheme: light dark;",
    "  font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, Roboto, sans-serif;",
    "  --bg: light-dark(#ffffff, #121928);",
    "  --bg-subtle: light-dark(#e2e8f0, #1e293b);",
    "  --bg-card: light-dark(#f8fafc, #162033);",
    "  --text: light-dark(#0f1b2d, #f1f5f9);",
    "  --muted: light-dark(#475569, #94a3b8);",
    "  --border: light-dark(#d8dee9, #243044);",
    "  --accent: #e2553f;",
    "  --accent-text: #ffffff;",
    "  color: var(--text);",
    "}",
    ":host([theme='light']) { color-scheme: light; }",
    ":host([theme='dark']) { color-scheme: dark; }",
    ".cns-shell { background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 14px; box-sizing: border-box; }",
    ".cns-header { display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between; align-items: center; margin-bottom: 10px; }",
    ".cns-title { font-size: 15px; font-weight: 700; margin: 0; color: var(--text); }",
    ".cns-subtitle { font-size: 12px; color: var(--muted); }",
    ".cns-controls { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }",
    ".cns-btn-group { display: inline-flex; border: 1px solid var(--border); border-radius: 7px; overflow: hidden; }",
    ".cns-btn { border: 0; background: var(--bg-subtle); color: var(--text); font-size: 11px; font-weight: 600; padding: 5px 9px; cursor: pointer; }",
    ".cns-btn[aria-pressed='true'] { background: var(--accent); color: var(--accent-text); }",
    ".cns-badges { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px; }",
    ".cns-badge { background: var(--bg-card); border: 1px solid var(--border); border-radius: 999px; padding: 2px 9px; font-size: 11px; color: var(--text); }",
    ".cns-canvas-wrap { border: 1px solid var(--border); border-radius: 8px; background: var(--bg-card); overflow: auto; padding: 8px; }",
    ".cns-svg { display: block; width: 100%; height: auto; }",
    ".cns-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 8px; }",
    ".cns-epic-card { border: 1px solid var(--border); border-radius: 8px; padding: 8px; background: var(--bg); }",
    ".cns-epic-head { display: flex; justify-content: space-between; gap: 6px; font-size: 12px; font-weight: 700; margin-bottom: 5px; }",
    ".cns-tile-list { display: flex; flex-wrap: wrap; gap: 4px; }",
    ".cns-tile { border: 0; border-radius: 5px; padding: 3px 6px; font-size: 10px; font-weight: 600; background: var(--accent); color: #ffffff; cursor: pointer; }",
    ".cns-inspector { margin-top: 8px; padding: 8px 10px; border-radius: 7px; background: var(--bg-card); border: 1px solid var(--border); font-size: 11px; }",
    ".cns-error { padding: 8px 10px; border-radius: 7px; border: 1px solid #ef4444; color: #ef4444; font-size: 12px; }",
    ".cns-micro-shell { display: flex; flex-direction: column; gap: 4px; }",
    ".cns-micro-top { display: flex; justify-content: space-between; align-items: baseline; gap: 8px; font-size: 11px; color: var(--muted); }",
    ".cns-micro-label { font-weight: 600; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }",
    ".cns-micro-pct { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 700; color: var(--text); flex-shrink: 0; }",
    ".cns-micro-svg { display: block; width: 100%; height: 7px; border-radius: 999px; overflow: hidden; }",
    ".cns-micro-stats { display: flex; flex-wrap: wrap; gap: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10px; color: var(--muted); }"
  ].join("\n");

  var sharedSheet = null;
  function getSharedSheet() {
    if (sharedSheet) return sharedSheet;
    if (typeof CSSStyleSheet === "function" && typeof CSSStyleSheet.prototype.replaceSync === "function") {
      try {
        var sheet = new CSSStyleSheet();
        sheet.replaceSync(WIDGET_CSS);
        sharedSheet = sheet;
      } catch (_err) {
        sharedSheet = null;
      }
    }
    return sharedSheet;
  }

  function normalizeWidgetLocale(raw) {
    var s = String(raw == null ? "" : raw).trim().replace(/_/g, "-").toLowerCase();
    if (!s) return "";
    if (s.indexOf("zh") === 0) {
      if (/(?:^|-)(?:tw|hk|mo|hant)(?:-|$)/.test(s)) return "zh-TW";
      return "zh";
    }
    var base = s.split("-")[0];
    if (base === "iw") base = "he";
    else if (base === "in") base = "hi";
    return VALID_LOCALES.indexOf(base) !== -1 ? base : "";
  }

  function normalizeLocale(raw) {
    return normalizeWidgetLocale(raw) || "en";
  }

  function detectWidgetLocale() {
    if (typeof navigator !== "undefined") {
      var list = Array.isArray(navigator.languages) && navigator.languages.length ? navigator.languages : [navigator.language];
      for (var i = 0; i < list.length; i += 1) {
        var found = normalizeWidgetLocale(list[i]);
        if (found) return found;
      }
    }
    return "en";
  }

  function isRtlLocale(code) {
    return Boolean(RTL_LOCALES[normalizeLocale(code)]);
  }

  function wt(locale, key, vars) {
    var norm = normalizeLocale(locale);
    var cat = WIDGET_I18N[norm] || WIDGET_I18N.en;
    var raw = cat[key] != null ? cat[key] : (WIDGET_I18N.en[key] != null ? WIDGET_I18N.en[key] : key);
    if (!vars || typeof vars !== "object") return String(raw);
    return String(raw).replace(/\{([A-Za-z0-9_]+)\}/g, function (full, k) {
      return Object.prototype.hasOwnProperty.call(vars, k) && vars[k] != null ? String(vars[k]) : full;
    });
  }

  function normalizeChoice(value, allowed, fallback) {
    var v = String(value == null ? "" : value).trim().toLowerCase();
    return allowed.indexOf(v) !== -1 ? v : fallback;
  }

  function normalizeMode(value) {
    return normalizeChoice(value, VALID_MODES, "micro");
  }

  function normalizeColor(value) {
    return normalizeChoice(value, VALID_COLORS, "status");
  }

  function normalizeTheme(value) {
    return normalizeChoice(value, VALID_THEMES, "auto");
  }

  function validateStatusUrl(rawUrl) {
    var raw = String(rawUrl == null ? "" : rawUrl).trim();
    if (!raw || raw.length > 2048 || /[\x00-\x1f\x7f]/.test(raw)) {
      return null;
    }
    if (raw.charAt(0) === "/" && raw.charAt(1) !== "/") {
      return raw;
    }
    return null;
  }

  function hashColorIndex(label) {
    var str = String(label || "unassigned");
    var h = 2166136261;
    for (var i = 0; i < str.length; i += 1) {
      h ^= str.charCodeAt(i);
      h = (h * 16777619) >>> 0;
    }
    return h % ACTOR_PALETTE.length;
  }

  function nodeFillColor(node, colorMode) {
    if (colorMode === "actor") {
      var actor = String((node && node.actor) || "").trim();
      if (!actor) return "#94a3b8";
      return ACTOR_PALETTE[hashColorIndex(actor)];
    }
    var eff = String((node && (node.effective_status || node.status)) || "todo").toLowerCase();
    return STATUS_PALETTE[eff] || STATUS_PALETTE[String((node && node.status) || "todo").toLowerCase()] || "#64748b";
  }

  function computeSubwayLayout(progressMap) {
    var nodes = Array.isArray(progressMap && progressMap.nodes) ? progressMap.nodes : [];
    var edges = Array.isArray(progressMap && progressMap.edges) ? progressMap.edges : [];
    var epicOrder = [];
    var epicBuckets = Object.create(null);
    for (var i = 0; i < nodes.length; i += 1) {
      var n = nodes[i];
      if (!n || !n.uid) continue;
      var epId = String(n.epic_id || "EPIC");
      if (!epicBuckets[epId]) {
        epicBuckets[epId] = [];
        epicOrder.push(epId);
      }
      epicBuckets[epId].push(n);
    }

    var placed = [];
    var byUid = Object.create(null);
    var lanes = [];
    var maxDepth = 0;
    for (var r = 0; r < epicOrder.length; r += 1) {
      var ep = epicOrder[r];
      var list = epicBuckets[ep].slice().sort(function (a, b) {
        var da = Number(a.depth || 0);
        var db = Number(b.depth || 0);
        if (da !== db) return da - db;
        return String(a.id || "").localeCompare(String(b.id || ""));
      });
      var yBase = 44 + r * 68;
      lanes.push({ epic_id: ep, y: yBase, color: ACTOR_PALETTE[r % ACTOR_PALETTE.length], count: list.length });
      var depthStack = Object.create(null);
      for (var j = 0; j < list.length; j += 1) {
        var item = list[j];
        var d = Math.max(0, Number(item.depth || 0));
        if (d > maxDepth) maxDepth = d;
        var st = depthStack[d] || 0;
        depthStack[d] = st + 1;
        var pNode = {
          uid: item.uid,
          id: item.id || item.uid,
          epic_id: ep,
          title: item.title || item.id || "",
          status: item.status || "todo",
          effective_status: item.effective_status || item.status || "todo",
          actor: item.actor || "",
          critical_path: Boolean(item.critical_path),
          x: 140 + d * 124 + st * 30,
          y: yBase + (st % 2 === 0 ? 0 : 14)
        };
        placed.push(pNode);
        byUid[pNode.uid] = pNode;
      }
    }

    var placedEdges = [];
    for (var e = 0; e < edges.length; e += 1) {
      var edge = edges[e];
      if (!edge) continue;
      var fromNode = byUid[edge.to];
      var toNode = byUid[edge.from];
      if (fromNode && toNode) {
        placedEdges.push({ from: fromNode, to: toNode, cross_epic: Boolean(edge.cross_epic) });
      }
    }

    return {
      width: Math.max(520, 140 + (maxDepth + 1) * 124 + 80),
      height: Math.max(130, 44 + Math.max(1, epicOrder.length) * 68 + 24),
      lanes: lanes,
      nodes: placed,
      edges: placedEdges
    };
  }

  function loadSameOriginJson(url, onOk, onErr) {
    if (typeof XMLHttpRequest !== "function") {
      onErr(new Error("xhr_unavailable"));
      return;
    }
    var xhr = new XMLHttpRequest();
    xhr.open("GET", url, true);
    xhr.setRequestHeader("Accept", "application/json");
    xhr.timeout = 10000;
    xhr.onload = function () {
      if (xhr.status < 200 || xhr.status >= 300) {
        onErr(new Error("HTTP " + xhr.status));
        return;
      }
      try {
        onOk(JSON.parse(xhr.responseText));
      } catch (_err) {
        onErr(new Error("invalid_json"));
      }
    };
    xhr.onerror = function () {
      onErr(new Error("network_error"));
    };
    xhr.ontimeout = function () {
      onErr(new Error("timeout"));
    };
    xhr.send();
  }

  rootScope.CnsProgressWidget = {
    VALID_MODES: VALID_MODES,
    VALID_COLORS: VALID_COLORS,
    VALID_THEMES: VALID_THEMES,
    VALID_LOCALES: VALID_LOCALES,
    validateStatusUrl: validateStatusUrl,
    normalizeMode: normalizeMode,
    normalizeColor: normalizeColor,
    normalizeTheme: normalizeTheme,
    normalizeLocale: normalizeLocale,
    isRtlLocale: isRtlLocale,
    wt: wt,
    nodeFillColor: nodeFillColor,
    computeSubwayLayout: computeSubwayLayout
  };

  if (typeof HTMLElement === "undefined" || typeof customElements === "undefined" || typeof document === "undefined") {
    return;
  }

  function el(tag, className, textValue) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (textValue !== undefined && textValue !== null) node.textContent = String(textValue);
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i += 1) {
        node.setAttribute(keys[i], String(attrs[keys[i]]));
      }
    }
    return node;
  }

  class CnsProgressMapElement extends HTMLElement {
    static get observedAttributes() {
      return ["src", "mode", "color", "theme", "locale", "compact"];
    }

    constructor() {
      super();
      this._shadow = this.attachShadow({ mode: "open" });
      var sheet = getSharedSheet();
      if (sheet && "adoptedStyleSheets" in this._shadow) {
        this._shadow.adoptedStyleSheets = [sheet];
      }
      this._data = null;
      this._errorKey = "";
      this._errorVars = null;
      this._selectedNode = null;
      this._mode = "micro";
      this._color = "status";
      this._locale = detectWidgetLocale();
      this._loadedSrc = "";
    }

    connectedCallback() {
      this._mode = normalizeMode(this.getAttribute("mode"));
      this._color = normalizeColor(this.getAttribute("color"));
      var rawLoc = this.getAttribute("locale");
      this._locale = rawLoc ? normalizeLocale(rawLoc) : detectWidgetLocale();
      this.render();
      this._loadIfNeeded();
    }

    attributeChangedCallback(name, _oldVal, newVal) {
      if (name === "mode") this._mode = normalizeMode(newVal);
      else if (name === "color") this._color = normalizeColor(newVal);
      else if (name === "locale") this._locale = newVal ? normalizeLocale(newVal) : detectWidgetLocale();
      else if (name === "src") {
        this._loadedSrc = "";
        if (this.isConnected) this._loadIfNeeded();
      }
      if (this.isConnected) this.render();
    }

    setData(payload) {
      this._data = payload && typeof payload === "object" ? payload : null;
      this._errorKey = "";
      this._errorVars = null;
      this._selectedNode = null;
      this.render();
    }

    _loadIfNeeded() {
      var rawSrc = this.getAttribute("src");
      if (!rawSrc) return;
      var safeSrc = validateStatusUrl(rawSrc);
      if (!safeSrc) {
        this._errorKey = "invalid_src";
        this._errorVars = null;
        this.render();
        return;
      }
      if (safeSrc === this._loadedSrc && this._data) return;
      this._loadedSrc = safeSrc;
      var self = this;
      loadSameOriginJson(
        safeSrc,
        function (jsonData) {
          self._data = jsonData;
          self._errorKey = "";
          self._errorVars = null;
          self.render();
        },
        function (err) {
          self._errorKey = "load_error";
          self._errorVars = { err: err && err.message ? err.message : String(err) };
          self.render();
        }
      );
    }

    _renderMicro(container, data, loc) {
      var vel = (data && data.velocity) || {};
      var total = Math.max(0, Number(vel.total_cards || 0));
      var done = Math.max(0, Number(vel.done || 0));
      var inProg = Math.max(0, Number(vel.in_progress || 0));
      var ready = Math.max(0, Number(vel.ready || 0));
      var blocked = Math.max(0, Number(vel.blocked || 0));
      var pct = total > 0
        ? Math.max(0, Math.min(100, (done / total) * 100))
        : Math.max(0, Math.min(100, Number(vel.completion_pct || 0)));

      var wrap = el("div", "cns-micro-shell");
      var top = el("div", "cns-micro-top");
      top.appendChild(el("span", "cns-micro-label", wt(loc, "progress_sub", {
        done: done,
        total: total,
        pct: pct.toFixed(0)
      })));
      top.appendChild(el("span", "cns-micro-pct", pct.toFixed(0) + "%"));
      wrap.appendChild(top);

      var svg = svgEl("svg", {
        viewBox: "0 0 100 7",
        preserveAspectRatio: "none",
        class: "cns-micro-svg",
        role: "progressbar",
        "aria-valuemin": "0",
        "aria-valuemax": "100",
        "aria-valuenow": String(Math.round(pct)),
        "aria-label": wt(loc, "micro")
      });
      svg.appendChild(svgEl("rect", {
        x: "0", y: "0", width: "100", height: "7", rx: "3.5", fill: "#334155", "fill-opacity": "0.28"
      }));

      var denom = total > 0 ? total : Math.max(1, done + inProg + ready + blocked);
      // Ready (unclaimed) cards remain represented by the subtle unfilled track so
      // 0% done reads visually as an empty bar rather than 100% filled.
      var segs = [
        { color: "#10b981", val: done },
        { color: "#3b82f6", val: inProg },
        { color: "#ef4444", val: blocked }
      ];
      var cursor = 0;
      for (var i = 0; i < segs.length; i += 1) {
        if (segs[i].val <= 0 || cursor >= 100) continue;
        var w = Math.min(100 - cursor, (segs[i].val / denom) * 100);
        if (w <= 0) continue;
        svg.appendChild(svgEl("rect", {
          x: cursor.toFixed(2),
          y: "0",
          width: w.toFixed(2),
          height: "7",
          fill: segs[i].color
        }));
        cursor += w;
      }
      wrap.appendChild(svg);

      var stats = el("div", "cns-micro-stats");
      stats.appendChild(el("span", "", wt(loc, "ready") + ": " + ready));
      stats.appendChild(el("span", "", wt(loc, "in_progress") + ": " + inProg));
      if (blocked > 0) stats.appendChild(el("span", "", wt(loc, "blocked") + ": " + blocked));
      wrap.appendChild(stats);
      container.appendChild(wrap);
    }

    _renderSubway(container, data) {
      var layout = computeSubwayLayout(data.progress_map || { nodes: [], edges: [] });
      var svg = svgEl("svg", {
        viewBox: "0 0 " + layout.width + " " + layout.height,
        class: "cns-svg",
        role: "img",
        "aria-label": wt(this._locale, "aria_subway")
      });
      for (var l = 0; l < layout.lanes.length; l += 1) {
        var lane = layout.lanes[l];
        svg.appendChild(svgEl("line", {
          x1: 120, y1: lane.y, x2: layout.width - 20, y2: lane.y,
          stroke: lane.color, "stroke-width": 4, "stroke-opacity": 0.28, "stroke-linecap": "round"
        }));
        var lbl = svgEl("text", { x: 10, y: lane.y + 4, fill: "currentColor", "font-size": 12, "font-weight": 700 });
        lbl.textContent = lane.epic_id;
        svg.appendChild(lbl);
      }
      for (var e = 0; e < layout.edges.length; e += 1) {
        var ed = layout.edges[e];
        var mx = Math.round((ed.from.x + ed.to.x) / 2);
        var dAttr = "M " + ed.from.x + " " + ed.from.y + " C " + mx + " " + ed.from.y + ", " + mx + " " + ed.to.y + ", " + ed.to.x + " " + ed.to.y;
        svg.appendChild(svgEl("path", {
          d: dAttr, fill: "none",
          stroke: ed.cross_epic ? "#f59e0b" : "#94a3b8",
          "stroke-width": ed.cross_epic ? 1.25 : 1.75
        }));
      }
      var self = this;
      for (var n = 0; n < layout.nodes.length; n += 1) {
        (function (node) {
          var g = svgEl("g", {});
          g.appendChild(svgEl("circle", {
            cx: node.x, cy: node.y, r: node.critical_path ? 10 : 8,
            fill: nodeFillColor(node, self._color), stroke: "#ffffff", "stroke-width": 2
          }));
          var text = svgEl("text", {
            x: node.x, y: node.y - 12, "text-anchor": "middle", fill: "currentColor", "font-size": 10, "font-weight": 600
          });
          text.textContent = node.id;
          g.appendChild(text);
          g.addEventListener("click", function () {
            self._selectedNode = node;
            self.render();
          });
          svg.appendChild(g);
        })(layout.nodes[n]);
      }
      container.appendChild(svg);
    }

    _renderGrid(container, data) {
      var grid = el("div", "cns-grid");
      var epics = Array.isArray(data.epics) ? data.epics : [];
      var cards = Array.isArray(data.cards) ? data.cards : [];
      var byEpic = Object.create(null);
      for (var i = 0; i < cards.length; i += 1) {
        var c = cards[i];
        var ep = String(c.epic_id || "EPIC");
        if (!byEpic[ep]) byEpic[ep] = [];
        byEpic[ep].push(c);
      }
      var self = this;
      for (var j = 0; j < epics.length; j += 1) {
        var epic = epics[j];
        var box = el("div", "cns-epic-card");
        var head = el("div", "cns-epic-head");
        head.appendChild(el("span", "", epic.id));
        head.appendChild(el("span", "", Number(epic.completion_pct || 0).toFixed(0) + "%"));
        box.appendChild(head);
        var tiles = el("div", "cns-tile-list");
        var epCards = byEpic[epic.id] || [];
        for (var k = 0; k < epCards.length; k += 1) {
          (function (card) {
            var btn = el("button", "cns-tile", card.id);
            btn.type = "button";
            btn.title = (card.title || card.id) + " (" + (card.effective_status || card.status || "") + ")";
            btn.addEventListener("click", function () {
              self._selectedNode = card;
              self.render();
            });
            tiles.appendChild(btn);
          })(epCards[k]);
        }
        box.appendChild(tiles);
        grid.appendChild(box);
      }
      container.appendChild(grid);
    }

    _renderGantt(container, data) {
      var cards = Array.isArray(data.cards) ? data.cards : [];
      if (cards.length === 0) {
        container.appendChild(el("div", "cns-micro-stats", wt(this._locale, "waiting")));
        return;
      }
      var rowH = 26;
      var padTop = 26;
      var labelW = 148;
      var chartW = 540;
      var totalW = labelW + chartW + 20;
      var totalH = padTop + cards.length * rowH + 16;

      var dated = cards.filter(function (c) {
        return typeof c.start_ms === "number" && Number.isFinite(c.start_ms);
      });
      var minMs = dated.length > 0 ? dated[0].start_ms : 0;
      var maxMs = minMs + 1;
      for (var d = 0; d < dated.length; d += 1) {
        var s = dated[d].start_ms;
        var e = typeof dated[d].end_ms === "number" && dated[d].end_ms >= s ? dated[d].end_ms : s + 3600000;
        if (s < minMs) minMs = s;
        if (e > maxMs) maxMs = e;
      }
      var spanMs = Math.max(1, maxMs - minMs);

      var svg = svgEl("svg", {
        viewBox: "0 0 " + totalW + " " + totalH,
        class: "cns-svg",
        role: "img",
        "aria-label": wt(this._locale, "gantt")
      });

      svg.appendChild(svgEl("line", {
        x1: labelW, y1: 18, x2: labelW + chartW, y2: 18,
        stroke: "#94a3b8", "stroke-width": 1, "stroke-opacity": 0.45
      }));

      var self = this;
      for (var i = 0; i < cards.length; i += 1) {
        (function (card, idx) {
          var y = padTop + idx * rowH;
          var barX;
          var barW;
          if (typeof card.start_ms === "number" && Number.isFinite(card.start_ms) && dated.length > 0) {
            var cEnd = typeof card.end_ms === "number" && card.end_ms >= card.start_ms ? card.end_ms : card.start_ms + spanMs * 0.08;
            barX = labelW + ((card.start_ms - minMs) / spanMs) * chartW;
            barW = Math.max(18, ((cEnd - card.start_ms) / spanMs) * chartW);
            if (barX + barW > labelW + chartW) barW = Math.max(12, labelW + chartW - barX);
          } else {
            var slot = chartW / Math.max(1, cards.length);
            barX = labelW + idx * slot;
            barW = Math.max(24, slot - 4);
          }

          var g = svgEl("g", {});
          var lbl = svgEl("text", {
            x: 8, y: y + 14, fill: "currentColor", "font-size": 10, "font-weight": 600
          });
          lbl.textContent = String(card.id || card.title || ("item-" + (idx + 1))).slice(0, 22);
          g.appendChild(lbl);

          g.appendChild(svgEl("rect", {
            x: labelW, y: y + 6, width: chartW, height: 10, rx: 4,
            fill: "#334155", "fill-opacity": 0.14
          }));
          g.appendChild(svgEl("rect", {
            x: barX.toFixed(1), y: y + 5, width: barW.toFixed(1), height: 12, rx: 4,
            fill: nodeFillColor(card, self._color)
          }));
          g.addEventListener("click", function () {
            self._selectedNode = card;
            self.render();
          });
          svg.appendChild(g);
        })(cards[i], i);
      }
      container.appendChild(svg);
    }

    render() {
      var shadow = this._shadow;
      while (shadow.firstChild) {
        shadow.removeChild(shadow.firstChild);
      }
      var loc = this._locale || "en";
      var rtl = isRtlLocale(loc);
      this.setAttribute("dir", rtl ? "rtl" : "ltr");

      var isMicro = this._mode === "micro" || this.hasAttribute("compact");
      if (isMicro) {
        var microShell = el("section", "cns-micro-shell");
        microShell.setAttribute("dir", rtl ? "rtl" : "ltr");
        microShell.setAttribute("lang", loc);
        if (this._errorKey) {
          microShell.appendChild(el("div", "cns-error", wt(loc, this._errorKey, this._errorVars)));
        } else if (!this._data) {
          microShell.appendChild(el("div", "cns-micro-stats", wt(loc, "loading")));
        } else {
          this._renderMicro(microShell, this._data, loc);
        }
        shadow.appendChild(microShell);
        return;
      }

      var shell = el("section", "cns-shell");
      shell.setAttribute("dir", rtl ? "rtl" : "ltr");
      shell.setAttribute("lang", loc);
      var header = el("div", "cns-header");
      var titleWrap = el("div", "");
      var proj = (this._data && this._data.project) || {};
      var vel = (this._data && this._data.velocity) || {};
      titleWrap.appendChild(el("h2", "cns-title", proj.title || wt(loc, "default_title")));
      titleWrap.appendChild(el("div", "cns-subtitle", this._data
        ? wt(loc, "progress_sub", {
            done: vel.done || 0,
            total: vel.total_cards || 0,
            pct: Number(vel.completion_pct || 0).toFixed(1)
          })
        : wt(loc, "loading")));
      header.appendChild(titleWrap);

      var controls = el("div", "cns-controls");
      var modeGroup = el("div", "cns-btn-group");
      var self = this;
      var labels = {
        subway: wt(loc, "subway"),
        grid: wt(loc, "grid"),
        gantt: wt(loc, "gantt"),
        micro: wt(loc, "micro")
      };
      ["subway", "grid", "gantt", "micro"].forEach(function (mKey) {
        var b = el("button", "cns-btn", labels[mKey]);
        b.type = "button";
        b.setAttribute("aria-pressed", String(self._mode === mKey));
        b.addEventListener("click", function () {
          self._mode = mKey;
          self.render();
        });
        modeGroup.appendChild(b);
      });
      controls.appendChild(modeGroup);
      header.appendChild(controls);
      shell.appendChild(header);

      if (this._errorKey) {
        shell.appendChild(el("div", "cns-error", wt(loc, this._errorKey, this._errorVars)));
        shadow.appendChild(shell);
        return;
      }
      if (!this._data) {
        shell.appendChild(el("div", "cns-canvas-wrap", wt(loc, "waiting")));
        shadow.appendChild(shell);
        return;
      }

      var badges = el("div", "cns-badges");
      badges.appendChild(el("span", "cns-badge", wt(loc, "ready") + ": " + (vel.ready || 0)));
      badges.appendChild(el("span", "cns-badge", wt(loc, "in_progress") + ": " + (vel.in_progress || 0)));
      badges.appendChild(el("span", "cns-badge", wt(loc, "blocked") + ": " + (vel.blocked || 0)));
      shell.appendChild(badges);

      var wrap = el("div", "cns-canvas-wrap");
      if (this._mode === "grid") this._renderGrid(wrap, this._data);
      else if (this._mode === "gantt") this._renderGantt(wrap, this._data);
      else this._renderSubway(wrap, this._data);
      shell.appendChild(wrap);

      if (this._selectedNode) {
        var sn = this._selectedNode;
        shell.appendChild(el("div", "cns-inspector", [
          sn.uid || sn.id,
          sn.title || "",
          wt(loc, "status_lbl") + "=" + (sn.effective_status || sn.status || ""),
          sn.actor ? wt(loc, "actor_lbl") + "=" + sn.actor : wt(loc, "unassigned")
        ].filter(Boolean).join(" | ")));
      }
      shadow.appendChild(shell);
    }
  }

  if (!customElements.get("cns-progress-map")) {
    customElements.define("cns-progress-map", CnsProgressMapElement);
  }
})(typeof globalThis !== "undefined" ? globalThis : window);
