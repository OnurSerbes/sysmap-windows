"use strict";
/* sysmap UI — read-only. Runs nothing; commands are only copied to the clipboard. */

const STRONG = new Set(["owns", "owned_by", "launches", "loads", "payload", "com_server", "depends_on",
  "uses_runtime", "provided_by", "rt_depends", "appx_dep", "includes"]);
const NEED = new Set([...STRONG, "component"]);

const CLASS_IDS = ["suspicious", "orphan", "unused", "background", "used", "required", "system", "unknown"];
const CLS_RANK = Object.fromEntries(CLASS_IDS.map((c, i) => [c, i]));
const TYPE_IDS = ["program", "appx", "service", "driver", "task", "autorun", "runtime"];

// ---------------- i18n ----------------
const I18N = {
  en: {
    brand_sub: "read-only system map",
    tab_graph: "Graph",
    tab_focus: "Focus",
    tab_table: "Table",
    search_ph: "Search: name, path, publisher, signer…  ( / )",
    f_class: "Class",
    f_type: "Type",
    show_system: "Show system items",
    show_hidden: "Show hidden MSI sub-components",
    show_files: "Also list files",
    list_count: "{n} items (Shift+click: only that filter)",
    list_more: "… {n} more (narrow the search)",
    graph_hint: "Drag: pan · Wheel: zoom · Click: select · Double-click: focus view",
    relayout: "Re-layout",
    focus_left: "← What needs this (affected if removed)",
    focus_right: "What this needs →",
    focus_empty: "Select an item for the focus view (double-click it in the graph).",
    col_in2: "2nd degree",
    col_in1: "Directly needed by",
    col_sel: "Selected",
    col_out1: "Directly needs",
    col_out2: "2nd degree",
    more: "… +{n} more",
    word_trust: "trust",
    rows: "{n} rows",
    csv: "Download CSV",
    c_name: "Name",
    c_type: "Type",
    c_class: "Class",
    c_trust: "Trust",
    c_last: "Last used",
    c_size: "Size (MB)",
    c_deps: "Dependents",
    c_pub: "Publisher / signer",
    c_reason: "Reason",
    c_path: "Path / command",
    c_advice: "Advice",
    c_hint: "Uninstall/disable hint",
    empty_detail: "Select an item from the list, the graph or the table.",
    no_analysis: "No analysis found.<br>Run first: <code>python -m sysmap scan --analyze</code>",
    load_failed: "Could not load: {e}",
    b_trust: "trust: {s} · {l}",
    b_nec: "necessity: {v}",
    b_conf: "decision confidence: {v}",
    sec_why: "Why this class",
    why_none: "Nothing that is used or part of Windows depends on this, and there is no usage evidence.",
    sec_trust: "Trust score (own evidence only, independent of dependencies)",
    sec_usage: "Usage evidence",
    k_last: "Last used",
    k_source: "Source",
    k_running: "Running now",
    k_listening: "Listening ports",
    launches: "{n} launches",
    no_evidence: "no evidence",
    yes: "yes",
    no: "no",
    manual: " (started by you)",
    sec_impact: "What happens if I remove this?",
    affected: "Items that may be affected:",
    affected_bad: "({n} of them used/required ⚠)",
    cascade: "Would become unneeded with it:",
    none: "None.",
    sec_info: "Details",
    sec_cmds: "Commands (copy only)",
    cmd_uninstall: "Uninstall command",
    cmd_disable: "Disable command",
    cmd_warn: "sysmap does not run these commands. Create a restore point first, then run them yourself, as administrator, on purpose.",
    copy: "Copy",
    btn_focus: "Show in focus",
    btn_graph: "Find in graph",
    btn_keep: "Add to keep list…",
    btn_sha: "Copy SHA256",
    t_copied: "Copied to clipboard",
    t_cmd: "Command copied (not executed)",
    t_fail: "Could not copy",
    t_sha: "SHA256 copied",
    t_keep: "Copied for sysmap.config.json. Add it to the file, then run 'python -m sysmap analyze'",
    ago_today: "today",
    ago_days: "{n} days ago",
    ago_months: "{n} months ago",
    ago_years: "{n} years ago",
    admin: "admin: {v}",
    cls_suspicious: "Suspicious",
    cls_orphan: "Orphan / leftover",
    cls_unused: "Unused",
    cls_background: "Background",
    cls_used: "In use",
    cls_required: "Required",
    cls_system: "System",
    cls_unknown: "Unknown",
    type_program: "Program",
    type_appx: "Store/Appx",
    type_service: "Service",
    type_driver: "Driver",
    type_task: "Task",
    type_autorun: "Autostart",
    type_runtime: "Runtime",
    type_file: "File",
    trust_trusted: "trusted",
    trust_neutral: "neutral",
    trust_suspicious: "suspicious",
    trust_unknown: "unknown",
    nec_anchor: "anchor",
    nec_required: "required",
    nec_component: "component",
    nec_background: "background",
    nec_none: "none",
    conf_high: "high",
    conf_medium: "medium",
    conf_low: "low",
  },
  tr: {
    brand_sub: "salt okunur sistem haritası",
    tab_graph: "Graf",
    tab_focus: "Odak",
    tab_table: "Tablo",
    search_ph: "Ara: ad, yol, yayıncı, imza…  ( / )",
    f_class: "Sınıf",
    f_type: "Tür",
    show_system: "Sistem öğelerini göster",
    show_hidden: "Gizli MSI alt bileşenlerini göster",
    show_files: "Dosyaları da listele",
    list_count: "{n} öğe (Shift+tık: yalnızca o filtre)",
    list_more: "… {n} öğe daha (aramayı daraltın)",
    graph_hint: "Sürükle: kaydır · Tekerlek: yakınlaştır · Tıkla: seç · Çift tıkla: odak görünümü",
    relayout: "Yeniden yerleştir",
    focus_left: "← Buna ihtiyaç duyanlar (kaldırılırsa etkilenir)",
    focus_right: "Bunun ihtiyaç duydukları →",
    focus_empty: "Odak için bir öğe seçin (graf üzerinde çift tıklayın).",
    col_in2: "2. derece",
    col_in1: "Doğrudan ihtiyaç duyan",
    col_sel: "Seçili",
    col_out1: "Doğrudan ihtiyacı",
    col_out2: "2. derece",
    more: "… +{n} daha",
    word_trust: "güven",
    rows: "{n} satır",
    csv: "CSV indir",
    c_name: "Ad",
    c_type: "Tür",
    c_class: "Sınıf",
    c_trust: "Güven",
    c_last: "Son kullanım",
    c_size: "Boyut (MB)",
    c_deps: "Bağımlı",
    c_pub: "Yayıncı / imza",
    c_reason: "Gerekçe",
    c_path: "Yol / komut",
    c_advice: "Öneri",
    c_hint: "Kaldırma/devre dışı ipucu",
    empty_detail: "Listeden, graftan ya da tablodan bir öğe seçin.",
    no_analysis: "Analiz bulunamadı.<br>Önce: <code>python -m sysmap scan --analyze</code>",
    load_failed: "Yüklenemedi: {e}",
    b_trust: "güven: {s} · {l}",
    b_nec: "gereklilik: {v}",
    b_conf: "karar güveni: {v}",
    sec_why: "Neden bu sınıf",
    why_none: "Hiçbir kullanılan veya sistem öğesi buna bağlı değil ve kullanım kanıtı yok.",
    sec_trust: "Güven puanı (kendi kanıtlarından, bağımlılıktan bağımsız)",
    sec_usage: "Kullanım kanıtı",
    k_last: "Son kullanım",
    k_source: "Kaynak",
    k_running: "Şu an çalışıyor",
    k_listening: "Dinlenen port",
    launches: "{n} kez açılmış",
    no_evidence: "kanıt yok",
    yes: "evet",
    no: "hayır",
    manual: " (elle açılmış)",
    sec_impact: "Kaldırırsam ne olur?",
    affected: "Etkilenebilecek öğe:",
    affected_bad: "({n} tanesi kullanılan/gerekli ⚠)",
    cascade: "Birlikte gereksizleşecek:",
    none: "Yok.",
    sec_info: "Bilgiler",
    sec_cmds: "Komutlar (yalnızca kopyalanır)",
    cmd_uninstall: "Kaldırma komutu",
    cmd_disable: "Devre dışı bırakma komutu",
    cmd_warn: "sysmap bu komutları çalıştırmaz. Uygulamadan önce bir geri yükleme noktası oluşturun ve yönetici olarak, bilerek çalıştırın.",
    copy: "Kopyala",
    btn_focus: "Odakta göster",
    btn_graph: "Grafta bul",
    btn_keep: "Koruma listesine ekle…",
    btn_sha: "SHA256 kopyala",
    t_copied: "Panoya kopyalandı",
    t_cmd: "Komut kopyalandı (çalıştırılmadı)",
    t_fail: "Kopyalanamadı",
    t_sha: "SHA256 kopyalandı",
    t_keep: "sysmap.config.json için kopyalandı. Dosyaya ekleyip 'python -m sysmap analyze' çalıştırın",
    ago_today: "bugün",
    ago_days: "{n} gün önce",
    ago_months: "{n} ay önce",
    ago_years: "{n} yıl önce",
    admin: "admin: {v}",
    cls_suspicious: "Şüpheli",
    cls_orphan: "Yetim / kalıntı",
    cls_unused: "Kullanılmıyor",
    cls_background: "Arka plan",
    cls_used: "Kullanılıyor",
    cls_required: "Gerekli",
    cls_system: "Sistem",
    cls_unknown: "Bilinmiyor",
    type_program: "Program",
    type_appx: "Store/Appx",
    type_service: "Servis",
    type_driver: "Sürücü",
    type_task: "Görev",
    type_autorun: "Açılış",
    type_runtime: "Runtime",
    type_file: "Dosya",
    trust_trusted: "güvenilir",
    trust_neutral: "nötr",
    trust_suspicious: "şüpheli",
    trust_unknown: "bilinmiyor",
    nec_anchor: "çapa",
    nec_required: "gerekli",
    nec_component: "bileşen",
    nec_background: "arka plan",
    nec_none: "yok",
    conf_high: "yüksek",
    conf_medium: "orta",
    conf_low: "düşük",
  },
};
const LANGS = Object.keys(I18N);

function pickLang() {
  const h = new URLSearchParams(location.hash.slice(1)).get("lang");
  if (LANGS.includes(h)) return h;
  try { const s = localStorage.getItem("sysmap.lang"); if (LANGS.includes(s)) return s; } catch { /* storage unavailable */ }
  return (navigator.language || "en").toLowerCase().startsWith("tr") ? "tr" : "en";
}
let LANG = pickLang();
function L(key, params) {
  let s = (I18N[LANG] && I18N[LANG][key]) ?? I18N.en[key] ?? key;
  if (params) for (const [k, v] of Object.entries(params)) s = s.replaceAll(`{${k}}`, v);
  return s;
}
/* Localized analysis values are {en, tr}; plain strings pass through. */
const tx = v => (v && typeof v === "object") ? (v[LANG] ?? v.en ?? "") : (v ?? "");
const clsLabel = c => L(`cls_${c}`);
const typeLabel = t => L(`type_${t}`);

const S = {
  data: null, byId: new Map(), out: new Map(), inc: new Map(),
  selected: null, view: "graph", q: "",
  cls: new Set(CLASS_IDS), types: new Set(TYPE_IDS),
  showSystem: false, showHidden: false, showFiles: false,
  base: null, roots: [], sort: { key: "cls", dir: 1 },
};

const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const cssVar = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

function toast(text) {
  const t = $("#toast");
  t.textContent = text;
  t.classList.remove("hidden");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.add("hidden"), 2400);
}

function daysAgo(iso) {
  if (!iso) return null;
  return Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 86400000));
}
function fmtAgo(iso) {
  const d = daysAgo(iso);
  if (d === null) return "—";
  if (d === 0) return L("ago_today");
  if (d < 31) return L("ago_days", { n: d });
  if (d < 365) return L("ago_months", { n: Math.round(d / 30) });
  return L("ago_years", { n: (d / 365).toFixed(1) });
}

// ---------------- Static text + language switch ----------------
function applyStatic() {
  document.documentElement.lang = LANG;
  document.querySelectorAll("[data-i18n]").forEach(el => { el.textContent = L(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-ph]").forEach(el => { el.placeholder = L(el.dataset.i18nPh); });
  const other = LANGS.find(l => l !== LANG);
  const b = $("#langBtn");
  b.textContent = other.toUpperCase();
  b.title = other === "tr" ? "Türkçe" : "English";
}
function setLang(l) {
  LANG = l;
  try { localStorage.setItem("sysmap.lang", l); } catch { /* storage unavailable */ }
  applyStatic(); buildChips(); syncChips();
  if (!S.data) return;
  renderSummary(); updateChipCounts(); renderList(); renderDetail();
  if (S.view === "focus") renderFocus();
  if (S.view === "table") renderTable();
  writeHash();
}

// ---------------- Loading ----------------
async function init() {
  applyStatic();
  buildChips();
  bindUI();
  const list = await (await fetch("/api/analyses")).json();
  const sel = $("#analysisSel");
  if (!list.length) { $("#detail").innerHTML = `<div class="empty">${L("no_analysis")}</div>`; return; }
  sel.innerHTML = list.map(a => `<option value="${esc(a.name)}">${esc(a.name.replace("analysis-", "").replace(".json", ""))}</option>`).join("");
  sel.onchange = () => load(sel.value);
  await load(list[0].name);
}

async function load(name) {
  const data = await (await fetch(`/api/analysis?name=${encodeURIComponent(name)}`)).json();
  S.data = data;
  S.byId = new Map(data.nodes.map(n => [n.id, n]));
  S.out = new Map(); S.inc = new Map();
  for (const n of data.nodes) { S.out.set(n.id, []); S.inc.set(n.id, []); }
  for (const e of data.edges) {
    if (!S.out.has(e.s) || !S.inc.has(e.t)) continue;
    S.out.get(e.s).push(e); S.inc.get(e.t).push(e);
  }
  for (const n of data.nodes) {
    const i = n.info || {};
    n._hay = [n.label, n.id, i.path, i.publisher, i.signer, i.company, i.product, i.dir, i.command, i.name, i.description]
      .filter(Boolean).join(" ").toLowerCase();
  }
  // Roots for impact analysis: anchors + background roots
  const roots = new Set();
  for (const n of data.nodes) {
    if (n.necessity.level === "anchor") roots.add(n.id);
    if (n.necessity.root) roots.add(n.necessity.root);
  }
  S.roots = [...roots];
  S.base = reach(S.roots, null);
  S.selected = null;
  G.pos.clear(); G._fitted = false;
  renderSummary(); updateChipCounts(); refresh(true);
  $("#detail").innerHTML = `<div class="empty">${L("empty_detail")}</div>`;
  // Deep link: #sel=<id>&view=focus|table|graph&lang=en|tr
  const h = new URLSearchParams(location.hash.slice(1));
  if (h.get("sel") && S.byId.has(h.get("sel"))) select(h.get("sel"));
  if (["graph", "focus", "table"].includes(h.get("view"))) setView(h.get("view"));
}
function writeHash() {
  const h = new URLSearchParams();
  if (S.selected) h.set("sel", S.selected);
  if (S.view !== "graph") h.set("view", S.view);
  h.set("lang", LANG);
  history.replaceState(null, "", "#" + h.toString());
}

// ---------------- Filters ----------------
function passes(n) {
  if (n.type === "file" && !S.showFiles) return false;
  if (n.cls === "system" && !S.showSystem) return false;
  if (n.hidden_component && !S.showHidden) return false;
  if (!S.cls.has(n.cls)) return false;
  if (n.type !== "file" && !S.types.has(n.type)) return false;
  if (S.q && !n._hay.includes(S.q)) return false;
  return true;
}
function filtered() { return S.data ? S.data.nodes.filter(passes) : []; }

function buildChips() {
  $("#clsChips").innerHTML = CLASS_IDS.map(c =>
    `<button class="chip" data-cls="${c}"><span class="dot k-${c}"></span>${esc(clsLabel(c))} <span class="n" data-n="${c}"></span></button>`).join("");
  $("#typeChips").innerHTML = TYPE_IDS.map(t => `<button class="chip" data-type="${t}">${esc(typeLabel(t))} <span class="n" data-tn="${t}"></span></button>`).join("");
  $("#legend").innerHTML = CLASS_IDS.map(c => `<div><span class="dot k-${c}"></span>${esc(clsLabel(c))}</div>`).join("");
  if (S.data) updateChipCounts();
}
function updateChipCounts() {
  const units = S.data.nodes.filter(n => n.type !== "file" && !n.hidden_component);
  for (const c of CLASS_IDS) {
    const el = document.querySelector(`[data-n="${c}"]`);
    if (el) el.textContent = units.filter(n => n.cls === c).length;
  }
  for (const t of TYPE_IDS) {
    const el = document.querySelector(`[data-tn="${t}"]`);
    if (el) el.textContent = units.filter(n => n.type === t).length;
  }
}
function renderSummary() {
  const units = S.data.nodes.filter(n => n.type !== "file" && !n.hidden_component && n.cls !== "system");
  const m = S.data.machine || {};
  const pills = ["suspicious", "orphan", "unused", "background"].map(c =>
    `<span class="pill"><span class="dot k-${c}"></span>${esc(clsLabel(c))}: <b>${units.filter(n => n.cls === c).length}</b></span>`);
  pills.push(`<span class="pill">${esc(L("admin", { v: m.is_admin ? L("yes") : L("no") }))}</span>`);
  $("#summary").innerHTML = pills.join("");
}

function bindUI() {
  $("#clsChips").addEventListener("click", e => {
    const b = e.target.closest("[data-cls]"); if (!b) return;
    const c = b.dataset.cls;
    if (e.shiftKey || e.ctrlKey) S.cls = new Set([c]);
    else S.cls.has(c) ? S.cls.delete(c) : S.cls.add(c);
    if (c === "system" && S.cls.has("system")) { S.showSystem = true; $("#showSystem").checked = true; }
    syncChips(); refresh(true);
  });
  $("#typeChips").addEventListener("click", e => {
    const b = e.target.closest("[data-type]"); if (!b) return;
    const t = b.dataset.type;
    if (e.shiftKey || e.ctrlKey) S.types = new Set([t]);
    else S.types.has(t) ? S.types.delete(t) : S.types.add(t);
    syncChips(); refresh(true);
  });
  let qt;
  $("#q").addEventListener("input", e => { clearTimeout(qt); qt = setTimeout(() => { S.q = e.target.value.trim().toLowerCase(); refresh(true); }, 150); });
  $("#showSystem").onchange = e => { S.showSystem = e.target.checked; refresh(true); };
  $("#showHidden").onchange = e => { S.showHidden = e.target.checked; refresh(true); };
  $("#showFiles").onchange = e => { S.showFiles = e.target.checked; refresh(false); };
  $("#tabs").addEventListener("click", e => { const b = e.target.closest("button"); if (b) setView(b.dataset.view); });
  $("#langBtn").onclick = () => setLang(LANGS.find(l => l !== LANG));
  $("#csvBtn").onclick = exportCsv;
  $("#relayout").onclick = () => { G.pos.clear(); buildGraph(); };
  document.addEventListener("keydown", e => {
    if (e.key === "/" && document.activeElement !== $("#q")) { e.preventDefault(); $("#q").focus(); }
    if (e.key === "Escape") select(null);
  });
  $("#list").addEventListener("click", e => { const r = e.target.closest("[data-id]"); if (r) select(r.dataset.id); });
  $("#detail").addEventListener("click", onDetailClick);
  window.addEventListener("resize", () => { resizeCanvas(); if (S.view === "focus") renderFocus(); });
  initCanvas();
}
function syncChips() {
  document.querySelectorAll("[data-cls]").forEach(b => b.classList.toggle("off", !S.cls.has(b.dataset.cls)));
  document.querySelectorAll("[data-type]").forEach(b => b.classList.toggle("off", !S.types.has(b.dataset.type)));
}

function setView(v) {
  S.view = v;
  document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("active", b.dataset.view === v));
  $("#graphView").classList.toggle("hidden", v !== "graph");
  $("#focusView").classList.toggle("hidden", v !== "focus");
  $("#tableView").classList.toggle("hidden", v !== "table");
  if (v === "graph") { resizeCanvas(); draw(); }
  if (v === "focus") renderFocus();
  if (v === "table") renderTable();
  writeHash();
}

function refresh(rebuildGraph) {
  if (!S.data) return;
  renderList();
  if (rebuildGraph) buildGraph();
  if (S.view === "table") renderTable();
  if (S.view === "focus") renderFocus();
}

// ---------------- List ----------------
function renderList() {
  const nodes = filtered().sort((a, b) => (CLS_RANK[a.cls] - CLS_RANK[b.cls]) || a.label.localeCompare(b.label, LANG));
  $("#listCount").textContent = L("list_count", { n: nodes.length });
  const max = 1500;
  let html = "", grp = null;
  for (const n of nodes.slice(0, max)) {
    if (n.cls !== grp) { grp = n.cls; html += `<div class="grp">${esc(clsLabel(grp))}</div>`; }
    const sc = n.trust.score ?? "";
    html += `<div class="li${n.id === S.selected ? " sel" : ""}" data-id="${esc(n.id)}"><span class="dot k-${n.cls}"></span>` +
      `<span class="lbl" title="${esc(n.label)}">${esc(n.label)}</span><span class="ty">${esc(typeLabel(n.type))}</span><span class="sc">${sc}</span></div>`;
  }
  if (nodes.length > max) html += `<div class="grp">${esc(L("list_more", { n: nodes.length - max }))}</div>`;
  $("#list").innerHTML = html;
}

// ---------------- Graph (dependency-free force layout) ----------------
const G = { nodes: [], edges: [], idx: new Map(), pos: new Map(), k: 1, tx: 0, ty: 0, alpha: 0, raf: 0,
  hover: null, drag: null, cv: null, ctx: null, dpr: 1, colors: {}, active: [], ringR: 0 };

function repGraph(id) {
  const n = S.byId.get(id);
  if (!n) return null;
  return n.type === "file" ? (n.owner || null) : id;
}

function buildGraph() {
  if (!S.data) return;
  const nodes = S.data.nodes.filter(n => n.type !== "file" && passes(n));
  const set = new Set(nodes.map(n => n.id));
  const em = new Map();
  for (const e of S.data.edges) {
    if (!NEED.has(e.type)) continue;
    const s = repGraph(e.s), t = repGraph(e.t);
    if (!s || !t || s === t || !set.has(s) || !set.has(t)) continue;
    const k = s + "|" + t;
    if (!em.has(k)) em.set(k, { s, t });
  }
  const deg = new Map();
  for (const e of em.values()) { deg.set(e.s, (deg.get(e.s) || 0) + 1); deg.set(e.t, (deg.get(e.t) || 0) + 1); }
  let fresh = 0;
  G.nodes = nodes.map(n => {
    let p = G.pos.get(n.id);
    if (!p) {
      const a = Math.random() * Math.PI * 2, r = Math.sqrt(Math.random()) * 250;
      p = { x: Math.cos(a) * r, y: Math.sin(a) * r, vx: 0, vy: 0 };
      G.pos.set(n.id, p); fresh++;
    }
    return { n, p, r: radius(n), deg: deg.get(n.id) || 0, fixed: false };
  });
  G.idx = new Map(G.nodes.map((g, i) => [g.n.id, i]));
  G.edges = [...em.values()].map(e => ({ a: G.idx.get(e.s), b: G.idx.get(e.t) }));

  // Connected nodes are laid out by physics; isolated ones go on outer rings, grouped by class
  const iso = G.nodes.filter(g => !g.deg).sort((a, b) =>
    (CLS_RANK[a.n.cls] - CLS_RANK[b.n.cls]) || a.n.label.localeCompare(b.n.label, LANG));
  iso.forEach(g => { g.fixed = true; });
  G.active = G.nodes.filter(g => !g.fixed);
  if (fresh) G.ringR = 0;
  G.alpha = 1;
  if (fresh) { const t0 = performance.now(); while (G.alpha > 0.05 && performance.now() - t0 < 900) { tick(G.alpha); G.alpha *= 0.98; } }
  let maxR = 0;
  for (const g of G.active) maxR = Math.max(maxR, Math.hypot(g.p.x, g.p.y));
  let R = maxR + 70, k = 0;
  G.ringR = iso.length ? R : 0;
  while (k < iso.length) {
    const cap = Math.max(12, Math.floor(2 * Math.PI * R / 16));
    const ring = iso.slice(k, k + cap);
    ring.forEach((g, i) => {
      const a = -Math.PI / 2 + i / ring.length * Math.PI * 2;
      g.p.x = Math.cos(a) * R; g.p.y = Math.sin(a) * R; g.p.vx = g.p.vy = 0;
    });
    k += cap; R += 22;
  }
  G.colors = Object.fromEntries(CLASS_IDS.map(c => [c, cssVar(`--c-${c}`)]));
  G.colors.edge = cssVar("--edge"); G.colors.text = cssVar("--text"); G.colors.accent = cssVar("--accent");
  if (!G._fitted && fresh) { fitView(); G._fitted = true; }
  draw();
  if (!G.raf) G.raf = requestAnimationFrame(loop);
}
function fitView() {
  const r = G.cv.getBoundingClientRect();
  if (!r.width || !G.nodes.length) return;
  let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
  for (const g of G.nodes) { x0 = Math.min(x0, g.p.x); y0 = Math.min(y0, g.p.y); x1 = Math.max(x1, g.p.x); y1 = Math.max(y1, g.p.y); }
  G.k = Math.min(r.width / (x1 - x0 + 80), r.height / (y1 - y0 + 80), 2);
  G.tx = r.width / 2 - (x0 + x1) / 2 * G.k; G.ty = r.height / 2 - (y0 + y1) / 2 * G.k;
}
function radius(n) {
  if (n.type === "runtime") return 8;
  if (n.type === "program") return 4 + Math.min(7, Math.log2(1 + ((n.info || {}).size_mb || 0)) / 1.6);
  if (n.type === "service" || n.type === "driver") return 4.5;
  return 4;
}

function tick(alpha) {
  const ns = G.active, N = ns.length;
  for (let i = 0; i < N; i++) {
    const a = ns[i].p;
    for (let j = i + 1; j < N; j++) {
      const b = ns[j].p;
      let dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy;
      if (d2 > 160000) continue;
      if (d2 < 1) { dx = Math.random() - .5; dy = Math.random() - .5; d2 = 1; }
      const f = 700 * alpha / d2;
      a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
    }
  }
  for (const e of G.edges) {
    const A = G.nodes[e.a].p, B = G.nodes[e.b].p;
    const dx = B.x - A.x, dy = B.y - A.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
    const f = (d - 60) * 0.03 * alpha / d;
    A.vx += dx * f; A.vy += dy * f; B.vx -= dx * f; B.vy -= dy * f;
  }
  for (const g of ns) {
    const p = g.p;
    p.vx -= p.x * 0.006 * alpha; p.vy -= p.y * 0.006 * alpha;
    if (G.drag && G.drag.node === g) { p.vx = p.vy = 0; continue; }
    p.vx *= 0.82; p.vy *= 0.82;
    p.x += Math.max(-30, Math.min(30, p.vx)); p.y += Math.max(-30, Math.min(30, p.vy));
  }
  // Keep connected nodes inside the ring of isolated ones
  if (G.ringR) for (const g of ns) {
    const d = Math.hypot(g.p.x, g.p.y);
    if (d > G.ringR - 30) { const s = (G.ringR - 30) / d; g.p.x *= s; g.p.y *= s; }
  }
}
function loop() {
  G.raf = 0;
  if (G.alpha > 0.02) { tick(G.alpha); G.alpha *= 0.985; }
  if (S.view === "graph") draw();
  if (G.alpha > 0.02 || G.drag) G.raf = requestAnimationFrame(loop);
}

function initCanvas() {
  G.cv = $("#cv"); G.ctx = G.cv.getContext("2d");
  resizeCanvas();
  const cv = G.cv;
  const toWorld = (ex, ey) => { const r = cv.getBoundingClientRect(); return [(ex - r.left - G.tx) / G.k, (ey - r.top - G.ty) / G.k]; };
  const hit = (ex, ey) => {
    const [x, y] = toWorld(ex, ey);
    let best = null, bd = Infinity;
    for (const g of G.nodes) {
      const dx = g.p.x - x, dy = g.p.y - y, d = dx * dx + dy * dy, rr = (g.r + 4 / G.k) ** 2;
      if (d < rr && d < bd) { bd = d; best = g; }
    }
    return best;
  };
  cv.addEventListener("mousedown", e => {
    G.drag = { node: hit(e.clientX, e.clientY), x: e.clientX, y: e.clientY, moved: false, tx: G.tx, ty: G.ty };
    cv.classList.add("dragging");
  });
  window.addEventListener("mousemove", e => {
    if (!G.drag) {
      if (S.view !== "graph") return;
      const g = hit(e.clientX, e.clientY);
      if (g !== G.hover) { G.hover = g; cv.title = g ? `${g.n.label} — ${clsLabel(g.n.cls)}` : ""; draw(); }
      return;
    }
    const dx = e.clientX - G.drag.x, dy = e.clientY - G.drag.y;
    if (Math.abs(dx) + Math.abs(dy) > 3) G.drag.moved = true;
    if (G.drag.node && !G.drag.node.fixed) {
      const [x, y] = toWorld(e.clientX, e.clientY);
      G.drag.node.p.x = x; G.drag.node.p.y = y;
      G.alpha = Math.max(G.alpha, 0.15);
      if (!G.raf) G.raf = requestAnimationFrame(loop);
    } else if (!G.drag.node) { G.tx = G.drag.tx + dx; G.ty = G.drag.ty + dy; draw(); }
  });
  window.addEventListener("mouseup", () => {
    if (!G.drag) return;
    const d = G.drag; G.drag = null; cv.classList.remove("dragging");
    if (!d.moved) select(d.node ? d.node.n.id : null);
  });
  cv.addEventListener("dblclick", e => { const g = hit(e.clientX, e.clientY); if (g) { select(g.n.id); setView("focus"); } });
  cv.addEventListener("wheel", e => {
    e.preventDefault();
    const r = cv.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
    const k = Math.max(0.15, Math.min(6, G.k * Math.exp(-e.deltaY * 0.0015)));
    G.tx = mx - (mx - G.tx) * (k / G.k); G.ty = my - (my - G.ty) * (k / G.k); G.k = k;
    draw();
  }, { passive: false });
}
function resizeCanvas() {
  const cv = G.cv; if (!cv) return;
  const r = cv.getBoundingClientRect();
  if (!r.width) return;
  G.dpr = window.devicePixelRatio || 1;
  cv.width = r.width * G.dpr; cv.height = r.height * G.dpr;
  draw();
}
function draw() {
  const { ctx, cv } = G; if (!ctx || !cv.width) return;
  ctx.setTransform(1, 0, 0, 1, 0, 0);
  ctx.clearRect(0, 0, cv.width, cv.height);
  ctx.setTransform(G.dpr * G.k, 0, 0, G.dpr * G.k, G.dpr * G.tx, G.dpr * G.ty);
  const sel = S.selected != null ? G.idx.get(S.selected) : undefined;
  const nb = new Set();
  if (sel !== undefined) { nb.add(sel); for (const e of G.edges) { if (e.a === sel) nb.add(e.b); if (e.b === sel) nb.add(e.a); } }
  const dim = sel !== undefined;
  ctx.lineWidth = 1 / G.k;
  for (const e of G.edges) {
    const A = G.nodes[e.a].p, B = G.nodes[e.b].p;
    const on = dim && (e.a === sel || e.b === sel);
    ctx.strokeStyle = on ? G.colors.accent : G.colors.edge;
    ctx.globalAlpha = dim && !on ? 0.25 : 1;
    ctx.beginPath(); ctx.moveTo(A.x, A.y); ctx.lineTo(B.x, B.y); ctx.stroke();
    if (on) { // arrow s -> t (s needs t)
      const dx = B.x - A.x, dy = B.y - A.y, d = Math.hypot(dx, dy) || 1, r = G.nodes[e.b].r + 2;
      const ex = B.x - dx / d * r, ey = B.y - dy / d * r, s = 6 / G.k;
      ctx.fillStyle = G.colors.accent; ctx.beginPath();
      ctx.moveTo(ex, ey); ctx.lineTo(ex - dx / d * s - dy / d * s * .5, ey - dy / d * s + dx / d * s * .5);
      ctx.lineTo(ex - dx / d * s + dy / d * s * .5, ey - dy / d * s - dx / d * s * .5); ctx.fill();
    }
  }
  for (let i = 0; i < G.nodes.length; i++) {
    const g = G.nodes[i];
    ctx.globalAlpha = dim && !nb.has(i) ? 0.2 : 1;
    ctx.fillStyle = G.colors[g.n.cls] || "#888";
    ctx.beginPath();
    if (g.n.type === "runtime") ctx.rect(g.p.x - g.r, g.p.y - g.r, g.r * 2, g.r * 2);
    else ctx.arc(g.p.x, g.p.y, g.r, 0, Math.PI * 2);
    ctx.fill();
    if (i === sel || g === G.hover) { ctx.strokeStyle = G.colors.text; ctx.lineWidth = 2 / G.k; ctx.stroke(); ctx.lineWidth = 1 / G.k; }
  }
  ctx.globalAlpha = 1;
  ctx.fillStyle = G.colors.text;
  ctx.font = `${11 / G.k}px Segoe UI, sans-serif`;
  ctx.textBaseline = "middle";
  for (let i = 0; i < G.nodes.length; i++) {
    const g = G.nodes[i];
    const show = G.k > 1.8 || (g.n.type === "runtime" && g.deg > 0 && !dim && G.k > 0.9) || nb.has(i) || g === G.hover;
    if (!show) continue;
    ctx.globalAlpha = dim && !nb.has(i) ? 0.3 : 0.95;
    const t = g.n.label.length > 42 ? g.n.label.slice(0, 40) + "…" : g.n.label;
    ctx.fillText(t, g.p.x + g.r + 3 / G.k, g.p.y);
  }
  ctx.globalAlpha = 1;
}
function centerOn(id) {
  const i = G.idx.get(id); if (i === undefined) return;
  const r = G.cv.getBoundingClientRect(), p = G.nodes[i].p;
  G.tx = r.width / 2 - p.x * G.k; G.ty = r.height / 2 - p.y * G.k;
}

// ---------------- Focus view (layered) ----------------
function repFocus(id) { const n = S.byId.get(id); return n && n.type === "file" ? (n.owner || id) : id; }
function members(id) {
  const n = S.byId.get(id);
  const m = [id];
  if (n && (n.type === "program" || n.type === "appx")) for (const e of S.out.get(id)) if (e.type === "owns") m.push(e.t);
  return m;
}
function neighbors(id, dir) {
  const res = new Map();
  for (const m of members(id)) {
    for (const e of (dir === "out" ? S.out.get(m) : S.inc.get(m)) || []) {
      if (!NEED.has(e.type)) continue;
      const other = repFocus(dir === "out" ? e.t : e.s);
      if (other === id || other === m) continue;
      if (!res.has(other)) res.set(other, e.type);
    }
  }
  return res;
}
function layers(center, dir, depth) {
  const seen = new Set([center]), out = [];
  let frontier = [center];
  for (let d = 0; d < depth; d++) {
    const next = new Map();
    for (const f of frontier) for (const [nb, et] of neighbors(f, dir)) {
      if (seen.has(nb)) { if (next.has(nb)) next.get(nb).from.push(f); continue; }
      const nn = S.byId.get(nb);
      if (!nn || (nn.hidden_component && !S.showHidden)) continue;
      seen.add(nb);
      next.set(nb, { id: nb, from: [f], et });
    }
    const arr = [...next.values()].sort((a, b) => {
      const A = S.byId.get(a.id), B = S.byId.get(b.id);
      return (CLS_RANK[A.cls] - CLS_RANK[B.cls]) || A.label.localeCompare(B.label, LANG);
    });
    out.push(arr);
    frontier = arr.map(x => x.id);
    if (!frontier.length) break;
  }
  return out;
}
function renderFocus() {
  const svg = $("#focusSvg");
  if (!S.selected) {
    svg.setAttribute("width", 700); svg.setAttribute("height", 80);
    svg.innerHTML = `<text x="30" y="40">${esc(L("focus_empty"))}</text>`;
    return;
  }
  const left = layers(S.selected, "in", 2), right = layers(S.selected, "out", 2);
  const MAX = 35, BH = 30, GAP = 8;
  const cols = [left[1] || [], left[0] || [], [{ id: S.selected, from: [] }], right[0] || [], right[1] || []];
  const W = Math.max($("#focusView").clientWidth - 20, 700);
  const BW = Math.max(120, Math.min(220, Math.floor((W - 20) / 5) - 26));
  const CH = Math.floor((BW - 16) / 6.6);   // approx. characters that fit in a box
  const colX = i => 10 + i * ((W - BW - 20) / 4);
  const heads = ["col_in2", "col_in1", "col_sel", "col_out1", "col_out2"].map(k => L(k));
  const pos = new Map();
  const parts = [];
  let maxH = 0;
  cols.forEach((col, ci) => {
    const shown = col.slice(0, MAX);
    const y0 = 30, totalH = shown.length * (BH + GAP);
    parts.push(`<text class="colhead" x="${colX(ci)}" y="16">${esc(heads[ci])} (${col.length})</text>`);
    shown.forEach((it, k) => pos.set(it.id, { x: colX(ci), y: y0 + k * (BH + GAP), ci }));
    if (col.length > MAX) parts.push(`<text class="colhead" x="${colX(ci)}" y="${y0 + totalH + 14}">${esc(L("more", { n: col.length - MAX }))}</text>`);
    maxH = Math.max(maxH, y0 + totalH + 30);
  });
  const paths = [];
  cols.forEach((col, ci) => {
    if (ci === 2) return;
    for (const it of col.slice(0, MAX)) {
      const p = pos.get(it.id);
      for (const f of it.from) {
        const q = pos.get(f); if (!q) continue;
        const [a, b] = ci < 2 ? [p, q] : [q, p];   // always left to right: needer -> needed
        const x1 = a.x + BW, y1 = a.y + BH / 2, x2 = b.x, y2 = b.y + BH / 2, mx = (x1 + x2) / 2;
        paths.push(`<path d="M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}"/>`);
      }
    }
  });
  const boxes = [];
  for (const [id, p] of pos) {
    const n = S.byId.get(id);
    const lbl = n.label.length > CH ? n.label.slice(0, CH - 1) + "…" : n.label;
    let sub = `${typeLabel(n.type)} · ${clsLabel(n.cls)}` + (n.trust.score != null ? ` · ${L("word_trust")} ${n.trust.score}` : "");
    if (sub.length > CH + 6) sub = sub.slice(0, CH + 5) + "…";
    boxes.push(`<g class="fnode${id === S.selected ? " center" : ""}" data-id="${esc(id)}" transform="translate(${p.x},${p.y})">` +
      `<title>${esc(n.label)} — ${esc(clsLabel(n.cls))}</title>` +
      `<rect class="box" width="${BW}" height="${BH}" rx="6"/>` +
      `<rect class="s-${n.cls}" width="5" height="${BH}" rx="2"/>` +
      `<text x="12" y="13">${esc(lbl)}</text>` +
      `<text class="ty" x="12" y="25">${esc(sub)}</text></g>`);
  }
  svg.setAttribute("width", W); svg.setAttribute("height", Math.max(maxH, 200));
  svg.innerHTML = parts.join("") + paths.join("") + boxes.join("");
  svg.onclick = e => { const g = e.target.closest(".fnode"); if (g) select(g.dataset.id); };
}

// ---------------- Table ----------------
const COLS = [
  ["label", "c_name", n => n.label],
  ["type", "c_type", n => typeLabel(n.type)],
  ["cls", "c_class", n => clsLabel(n.cls), n => CLS_RANK[n.cls]],
  ["trust", "c_trust", n => n.trust.score ?? "", n => n.trust.score ?? -1, true],
  ["last", "c_last", n => fmtAgo(n.usage.last_user), n => -(daysAgo(n.usage.last_user) ?? 1e9)],
  ["size", "c_size", n => (n.info || {}).size_mb ?? "", n => (n.info || {}).size_mb ?? -1, true],
  ["deps", "c_deps", n => n.dependents, n => n.dependents, true],
  ["pub", "c_pub", n => (n.info || {}).publisher || (n.info || {}).signer || ""],
  ["reason", "c_reason", n => tx(n.orphan) || tx(n.necessity.reason) || ""],
  ["path", "c_path", n => { const i = n.info || {}; return i.path || i.dir || i.command || (i.commands || []).join(" | ") || ""; }],
];
function sortedRows() {
  const col = COLS.find(c => c[0] === S.sort.key) || COLS[2];
  const key = col[3] || col[2];
  return filtered().sort((a, b) => {
    const A = key(a), B = key(b);
    const r = typeof A === "number" && typeof B === "number" ? A - B : String(A).localeCompare(String(B), LANG);
    return r * S.sort.dir || a.label.localeCompare(b.label, LANG);
  });
}
function renderTable() {
  const rows = sortedRows();
  $("#tableCount").textContent = L("rows", { n: rows.length });
  $("#tbl thead").innerHTML = "<tr>" + COLS.map(c =>
    `<th data-k="${c[0]}">${esc(L(c[1]))}${S.sort.key === c[0] ? (S.sort.dir > 0 ? " ▲" : " ▼") : ""}</th>`).join("") + "</tr>";
  $("#tbl thead").onclick = e => {
    const th = e.target.closest("th"); if (!th) return;
    S.sort = { key: th.dataset.k, dir: S.sort.key === th.dataset.k ? -S.sort.dir : 1 };
    renderTable();
  };
  $("#tbl tbody").innerHTML = rows.slice(0, 2500).map(n =>
    `<tr data-id="${esc(n.id)}"${n.id === S.selected ? ' class="sel"' : ""}>` + COLS.map(c => {
      const v = c[2](n);
      const first = c[0] === "cls" ? `<span class="dot k-${n.cls}"></span> ` : "";
      return `<td class="${c[4] ? "num" : ""}" title="${esc(v)}">${first}${esc(v)}</td>`;
    }).join("") + "</tr>").join("");
  $("#tbl tbody").onclick = e => { const tr = e.target.closest("tr"); if (tr) select(tr.dataset.id); };
}
function exportCsv() {
  const rows = sortedRows();
  const q = v => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const head = [...COLS.map(c => L(c[1])), L("c_advice"), L("c_hint")];
  const lines = [head.map(q).join(";")];
  for (const n of rows) {
    const i = n.info || {};
    lines.push([...COLS.map(c => c[2](n)), tx(n.advice), i.uninstall_hint || i.disable_hint || ""].map(q).join(";"));
  }
  const blob = new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `sysmap-${(S.data.snapshot_created_at || "").slice(0, 10)}.csv`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ---------------- Impact analysis ----------------
function reach(roots, skip) {
  const seen = new Set(), q = [];
  for (const r of roots) if (r !== skip && !seen.has(r)) { seen.add(r); q.push(r); }
  while (q.length) {
    const x = q.pop();
    for (const e of S.out.get(x) || []) {
      if (!NEED.has(e.type) || e.t === skip || seen.has(e.t)) continue;
      seen.add(e.t); q.push(e.t);
    }
  }
  return seen;
}
function impact(id) {
  // 1) What may be affected: everything that (transitively) needs this
  const affected = new Set(), q = [id];
  const own = new Set(members(id));
  const visited = new Set([id]);
  while (q.length && visited.size < 5000) {
    const x = q.pop();
    for (const e of S.inc.get(x) || []) {
      if (!NEED.has(e.type) || visited.has(e.s)) continue;
      visited.add(e.s); q.push(e.s);
      const r = repFocus(e.s);
      if (r !== id && !own.has(e.s)) affected.add(r);
    }
  }
  // 2) What becomes unneeded: roots can no longer reach it without passing through this
  let cascade = [];
  if (S.base.has(id)) {
    const after = reach(S.roots, id);
    const lost = new Set();
    for (const x of S.base) if (!after.has(x) && x !== id) { const r = repFocus(x); if (r !== id) lost.add(r); }
    cascade = [...lost];
  }
  const keep = x => { const n = S.byId.get(x); return n && !(n.hidden_component && !S.showHidden); };
  const sortFn = (a, b) => { const A = S.byId.get(a), B = S.byId.get(b); return (CLS_RANK[A.cls] - CLS_RANK[B.cls]) || A.label.localeCompare(B.label, LANG); };
  return { affected: [...affected].filter(keep).sort(sortFn), cascade: cascade.filter(keep).sort(sortFn) };
}

// ---------------- Detail panel ----------------
function select(id) {
  S.selected = id && S.byId.has(id) ? id : null;
  renderList();
  draw();
  if (S.view === "focus") renderFocus();
  if (S.view === "table") document.querySelectorAll("#tbl tbody tr").forEach(tr => tr.classList.toggle("sel", tr.dataset.id === S.selected));
  renderDetail();
  writeHash();
  const li = document.querySelector(`.li[data-id="${CSS.escape(S.selected || "")}"]`);
  if (li) li.scrollIntoView({ block: "nearest" });
}

function implist(ids, warnUsed) {
  if (!ids.length) return `<div class="muted">${esc(L("none"))}</div>`;
  return `<div class="impact">` + ids.slice(0, 300).map(x => {
    const n = S.byId.get(x);
    const w = warnUsed && ["used", "required", "system"].includes(n.cls) ? " ⚠" : "";
    return `<div class="row" data-go="${esc(x)}"><span class="dot k-${n.cls}"></span><span class="lbl" title="${esc(n.label)}">${esc(n.label)}${w}</span><span class="ty">${esc(typeLabel(n.type))}</span></div>`;
  }).join("") + (ids.length > 300 ? `<div class="muted">${esc(L("more", { n: ids.length - 300 }))}</div>` : "") + `</div>`;
}

function renderDetail() {
  const el = $("#detail");
  const n = S.byId.get(S.selected);
  if (!n) { el.innerHTML = `<div class="empty">${esc(L("empty_detail"))}</div>`; return; }
  const t = n.trust, nec = n.necessity, u = n.usage, info = n.info || {};
  const h = [];
  h.push(`<h2>${esc(n.label)}</h2>`);
  h.push(`<div class="badges"><span class="badge"><span class="dot k-${n.cls}"></span>${esc(clsLabel(n.cls))}</span>` +
    `<span class="badge">${esc(typeLabel(n.type))}</span>` +
    `<span class="badge">${esc(L("b_trust", { s: t.score ?? "?", l: L(`trust_${t.level}`) }))}</span>` +
    `<span class="badge">${esc(L("b_nec", { v: L(`nec_${nec.level}`) }))}</span>` +
    `<span class="badge">${esc(L("b_conf", { v: L(`conf_${n.confidence}`) }))}</span></div>`);
  h.push(`<p class="advice">${esc(tx(n.advice))}</p>`);

  // Why
  const why = [];
  if (n.orphan) why.push(`<div>⚠ ${esc(tx(n.orphan))}</div>`);
  if (nec.reason) why.push(`<div>${esc(tx(nec.reason))}</div>`);
  if (nec.chain && nec.chain.length > 1)
    why.push(`<div class="chain">${nec.chain.map((c, i) => (i ? `<span class="arr">→</span>` : "") + `<span class="step">${esc(c)}</span>`).join("")}</div>`);
  if (!why.length) why.push(`<div class="muted">${esc(L("why_none"))}</div>`);
  h.push(`<div class="sec"><h3>${esc(L("sec_why"))}</h3>${why.join("")}</div>`);

  // Trust
  h.push(`<div class="sec"><h3>${esc(L("sec_trust"))}</h3>` +
    `<div class="bar"><div class="lv-${t.level}" data-w="${t.score ?? 0}"></div></div><ul class="reasons">` +
    t.reasons.map(r => `<li><span class="d ${r.d > 0 ? "pos" : r.d < 0 ? "neg" : "zero"}">${r.d > 0 ? "+" + r.d : r.d || "·"}</span><span>${esc(tx(r.t))}</span></li>`).join("") +
    `</ul></div>`);

  // Usage
  const dateFmt = iso => new Date(iso).toLocaleDateString(LANG === "tr" ? "tr-TR" : "en-GB");
  const ku = [];
  ku.push(kv(L("k_last"), u.last_user ? `${fmtAgo(u.last_user)} (${dateFmt(u.last_user)})` : L("no_evidence")));
  if (u.sources && u.sources.length) ku.push(kv(L("k_source"), u.sources.join(", ") + (u.run_count ? ` · ${L("launches", { n: u.run_count })}` : "")));
  ku.push(kv(L("k_running"), u.running ? `${L("yes")}${u.running_manual ? L("manual") : ""} · ${u.memory_mb} MB` : L("no")));
  if (u.listening && u.listening.length) ku.push(kv(L("k_listening"), u.listening.slice(0, 8).join(", ")));
  h.push(`<div class="sec"><h3>${esc(L("sec_usage"))}</h3><div class="kv">${ku.join("")}</div></div>`);

  // Impact
  const im = impact(n.id);
  const badA = im.affected.filter(x => ["used", "required", "system"].includes(S.byId.get(x).cls)).length;
  h.push(`<div class="sec"><h3>${esc(L("sec_impact"))}</h3>` +
    `<div class="impact-sum">${esc(L("affected"))} <b class="${badA ? "bad" : ""}">${im.affected.length}</b>` +
    (badA ? ` ${esc(L("affected_bad", { n: badA }))}` : "") + `</div>${implist(im.affected, true)}` +
    `<div class="impact-sum">${esc(L("cascade"))} <b>${im.cascade.length}</b></div>${implist(im.cascade, false)}</div>`);

  // Details
  const skip = new Set(["uninstall_hint", "disable_hint"]);
  const rows = Object.entries(info).filter(([k, v]) => !skip.has(k) && v !== null && v !== "" && v !== false && !(Array.isArray(v) && !v.length));
  if (rows.length) h.push(`<div class="sec"><h3>${esc(L("sec_info"))}</h3><div class="kv">${rows.map(([k, v]) =>
    kv(k, Array.isArray(v) ? v.join("\n") : v === true ? L("yes") : String(v), /path|dir|command|sha|key|dll|location/.test(k))).join("")}</div></div>`);

  // Commands (copy only)
  const cmds = [];
  if (info.uninstall_hint) cmds.push([L("cmd_uninstall"), info.uninstall_hint]);
  if (info.disable_hint) cmds.push([L("cmd_disable"), info.disable_hint]);
  if (cmds.length) h.push(`<div class="sec"><h3>${esc(L("sec_cmds"))}</h3>` +
    cmds.map(([l, c], i) => `<div class="muted">${esc(l)}</div><div class="cmd"><code>${esc(c)}</code><button class="btn" data-copy="${i}">${esc(L("copy"))}</button></div>`).join("") +
    `<div class="warn">${esc(L("cmd_warn"))}</div></div>`);
  el._cmds = cmds.map(c => c[1]);

  h.push(`<div class="actions"><button class="btn" data-act="focus">${esc(L("btn_focus"))}</button><button class="btn" data-act="graph">${esc(L("btn_graph"))}</button>` +
    `<button class="btn" data-act="keep">${esc(L("btn_keep"))}</button>` + (info.sha256 ? `<button class="btn" data-act="sha">${esc(L("btn_sha"))}</button>` : "") + `</div>`);
  el.innerHTML = h.join("");
  const bar = el.querySelector(".bar > div");
  if (bar) bar.style.width = `${bar.dataset.w}%`;
}
function kv(k, v, mono) {
  return `<div class="k">${esc(k)}</div><div class="v${mono ? " mono" : ""}">${esc(v)}</div>`;
}
async function copy(text, okMsg) {
  try { await navigator.clipboard.writeText(text); toast(okMsg || L("t_copied")); }
  catch { toast(L("t_fail")); }
}
function onDetailClick(e) {
  const go = e.target.closest("[data-go]");
  if (go) return select(go.dataset.go);
  const c = e.target.closest("[data-copy]");
  if (c) return copy($("#detail")._cmds[+c.dataset.copy], L("t_cmd"));
  const a = e.target.closest("[data-act]");
  if (!a) return;
  const n = S.byId.get(S.selected);
  if (a.dataset.act === "focus") setView("focus");
  if (a.dataset.act === "graph") { setView("graph"); centerOn(n.id); draw(); }
  if (a.dataset.act === "sha") copy(n.info.sha256, L("t_sha"));
  if (a.dataset.act === "keep") copy(JSON.stringify({ keep: [n.label] }, null, 2), L("t_keep"));
}

init().catch(err => { $("#detail").innerHTML = `<div class="empty">${esc(L("load_failed", { e: err.message }))}</div>`; });
