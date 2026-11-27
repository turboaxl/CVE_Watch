"use strict";

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);
const SEV_LABEL = { CRITICAL: "Critical", HIGH: "High", MEDIUM: "Medium", LOW: "Low" };
const PER_PAGE = 50;
const SUMMARY_MAX = 150;
const VIEWS = ["trending", "list", "likes"];

// Période unique, partagée par l'accueil, la liste et la profondeur interrogée à la NVD
const DEPTHS = { 30: "1 month", 90: "3 months", 180: "6 months", 365: "1 year", 730: "2 years", 1095: "3 years" };
const DEFAULT_DEPTH = "30";          // une nouvelle recherche repart sur 1 mois
const TRENDING_DEPTH = "90";         // l'accueil se cale sur la fenêtre des PoC trending

const DEFAULTS = { q: "", poc: false, strict: false, days: "30", sort: "published", magic: "" };
const state = { view: "trending", ...DEFAULTS, severity: new Set(), page: 1, depth: TRENDING_DEPTH };

let likesRetry = 0;
let likesRetryTimer;
let wasUpdating = false;
let statusTimer;
let trendingTimer;
let remoteSeq = 0;
let remoteFadeTimer;

// ------------------------------------------------------------------ utils
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const fmtDate = (iso, opts = { day: "numeric", month: "short" }) => iso
  ? new Date(iso + (iso.length > 10 && !iso.endsWith("Z") ? "Z" : "")).toLocaleDateString("en-GB", opts) : "";

const safeUrl = (u) => /^https?:\/\//i.test(u) ? u : "#";

function debounce(fn, ms) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// Coupe au dernier mot entier avant `max` caractères et ajoute [...]
function truncate(text, max) {
  text = (text || "").replace(/\s+/g, " ").trim();
  if (text.length <= max) return esc(text);
  const cut = text.slice(0, max);
  const at = cut.lastIndexOf(" ");
  return esc((at > max * 0.6 ? cut.slice(0, at) : cut).replace(/[\s,.;:]+$/, "")) + ' <span class="more">[...]</span>';
}

// Préférences locales (le stockage peut être indisponible : on ignore alors silencieusement)
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* ignoré */ } },
};

// ------------------------------------------------------------------ cœur (like)
const HEART_PATH = "M12 20.5S3 15 3 8.8C3 6.1 5.1 4 7.7 4c1.8 0 3.4 1 4.3 2.5C12.9 5 14.5 4 16.3 4 18.9 4 21 6.1 21 8.8 21 15 12 20.5 12 20.5z";

const heartBtn = (id, liked) => `
  <button class="heart${liked ? " liked" : ""}" type="button" data-like="${esc(id)}" aria-pressed="${liked}"
          title="${liked ? "Remove from favourites" : "Add to favourites"}">
    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="${HEART_PATH}"/></svg>
  </button>`;

// Score CVSS : le chiffre passe en rouge à partir de 8
const CVSS_RED = 8;
const hpBar = (score, severity) => score == null
  ? `<span class="hp"><small>CVSS</small><span class="sev">N/A</span></span>`
  : `<span class="hp"><small>CVSS</small><b class="${score >= CVSS_RED ? "high" : ""}">${score.toFixed(1)}</b><span class="sev">${esc(SEV_LABEL[severity] || "")}</span></span>`;

// ------------------------------------------------------------------ URL <-> état
function readUrl() {
  const p = new URLSearchParams(location.search);
  state.view = VIEWS.includes(p.get("view")) ? p.get("view") : (p.toString() ? "list" : "trending");
  state.q = p.get("q") || "";
  state.poc = p.get("poc") === "1";
  state.strict = p.get("strict") === "1";
  state.days = p.has("days") ? p.get("days") : DEFAULTS.days;
  state.severity = new Set((p.get("severity") || "").split(",").filter(Boolean));
  state.sort = p.get("sort") || DEFAULTS.sort;
  state.magic = p.get("magic") || "";
  state.page = parseInt(p.get("page") || "1", 10);
}

function filterParams() {
  const p = new URLSearchParams();
  // Les favoris sont une liste à part : aucun filtre de recherche ne s'y applique. Sinon un
  // terme resté dans la barre masque la CVE qu'on vient d'ajouter — elle semble perdue.
  if (state.view === "likes") {
    p.set("liked", "1");
    if (state.sort !== DEFAULTS.sort) p.set("sort", state.sort);
    return p;
  }
  if (state.q) p.set("q", state.q);
  if (state.poc) p.set("poc", "1");
  if (state.strict) p.set("strict", "1");
  p.set("days", state.days);
  if (state.severity.size) p.set("severity", [...state.severity].join(","));
  if (state.sort !== DEFAULTS.sort) p.set("sort", state.sort);
  if (state.magic) p.set("magic", state.magic);
  return p;
}

function writeUrl() {
  if (state.view === "trending") { history.replaceState(null, "", location.pathname); return; }
  const p = filterParams();
  p.delete("liked");
  p.set("view", state.view);
  if (state.page > 1) p.set("page", state.page);
  history.replaceState(null, "", "?" + p);
}

const hasFilters = () => state.q || state.poc || state.strict || state.days !== DEFAULTS.days || state.severity.size
  || state.magic;

function syncControls() {
  if (document.activeElement !== $("#search")) $("#search").value = state.q;
  $("#f-poc").setAttribute("aria-pressed", String(state.poc));
  $("#f-strict").setAttribute("aria-pressed", String(state.strict));
  $("#btn-reset").hidden = !hasFilters();
  $$("#f-severity .opt").forEach((b) => b.classList.toggle("active", state.severity.has(b.dataset.v)));
  $$("#f-sort .opt").forEach((b) => b.classList.toggle("active", b.dataset.v === state.sort));
  $$("#f-depth .opt").forEach((b) => b.classList.toggle("active", b.dataset.v === state.depth));
  $("#depth-label").textContent = DEPTHS[state.depth];
  $("#sev-badge").textContent = state.severity.size || "";
  $("#magic-badge").textContent = state.magic ? "1" : "";
  renderMagic();
  renderAddMagic();
  $("#btn-likes").setAttribute("aria-pressed", String(state.view === "likes"));
}

// ------------------------------------------------------------------ vues
function setView(view) {
  // L'accueil et les favoris repartent propres : barre de recherche vidée et filtres remis
  // à zéro, pour que le bandeau décrive bien ce qui est affiché. L'accueil cale en plus la
  // période sur 3 mois (la fenêtre des PoC trending) ; la préférence enregistrée n'est pas écrasée.
  if (view !== "list") {
    Object.assign(state, DEFAULTS, { severity: new Set() });
    if (view === "trending") state.depth = TRENDING_DEPTH;
    likesRetry = 0;
  }
  state.view = view;
  state.page = 1;
  render();
}

function render() {
  clearTimeout(trendingTimer);
  $("#view-trending").hidden = state.view !== "trending";
  $("#view-list").hidden = state.view === "trending";
  writeUrl();
  syncControls();
  if (state.view === "trending") {
    loadTrending();
  } else {
    loadList();
  }
}

// Toute recherche / tout filtre quitte la page trending pour la liste
function applyFilters() {
  if (state.view === "trending") state.view = "list";
  state.page = 1;
  render();
}

// ------------------------------------------------------------------ liste
async function loadList() {
  const p = filterParams();
  p.set("per_page", PER_PAGE);
  p.set("page", state.page);
  const data = await (await fetch("/api/cves?" + p)).json();
  renderList(data);
  // Un favori absent de la base (liké depuis une carte trending) est récupéré en arrière-plan :
  // on recharge quelques fois pour qu'il apparaisse sans intervention.
  clearTimeout(likesRetryTimer);
  if (!data.pending) likesRetry = 0;
  else if (likesRetry++ < 3) likesRetryTimer = setTimeout(loadList, 6000);
}

function renderList(data) {
  const likes = state.view === "likes";
  $("#list-title").textContent = likes ? "Favourites" : state.magic ? `✦ ${state.magic}` : "Vulnerabilities";
  $("#result-count").textContent = `${data.total.toLocaleString("en-GB")} result${data.total > 1 ? "s" : ""}`;
  $("#list").innerHTML = data.items.length ? data.items.map((v) => `
    <article class="card" tabindex="0" data-id="${esc(v.id)}">
      <div class="card-top">
        <span class="cve-id">${esc(v.id)}</span>
        ${v.has_poc ? `<span class="poc" title="${v.poc_count} public exploit(s)${v.max_stars != null ? ` · ★ ${v.max_stars}` : ""}">POC</span>` : ""}
        ${hpBar(v.score, v.severity)}
        <span class="date">${fmtDate(v.published)}</span>
      </div>
      <p class="summary">${v.unknown
        ? '<span class="more">Not found on the NVD — withdrawn, or not published yet.</span>'
        : truncate(v.summary, SUMMARY_MAX)}</p>
      ${v.tags.length ? `<div class="tags">${esc(v.tags.join(" · "))}</div>` : ""}
      ${heartBtn(v.id, v.liked)}
    </article>`).join("")
    : `<p class="empty">${likes ? "No favourites yet. Click a heart to add one." : "No vulnerability matches these filters."}</p>`;

  const pages = Math.max(1, Math.ceil(data.total / data.per_page));
  // Saut direct : sur de longues listes, atteindre une page éloignée au clic-à-clic est pénible
  $("#pager").innerHTML = pages > 1 ? `
    <button data-p="1" ${data.page <= 1 ? "disabled" : ""} title="First page">⏮</button>
    <button data-p="${data.page - 1}" ${data.page <= 1 ? "disabled" : ""}>◀ PREV</button>
    <span class="jump">page
      <input id="page-input" type="number" min="1" max="${pages}" value="${data.page}"
             aria-label="Go to page"> / ${pages}</span>
    <button data-p="${data.page + 1}" ${data.page >= pages ? "disabled" : ""}>NEXT ▶</button>
    <button data-p="${pages}" ${data.page >= pages ? "disabled" : ""} title="Last page">⏭</button>` : "";
}

// ------------------------------------------------------------------ trending
async function loadTrending(attempt = 0) {
  const list = $("#trending-list");
  if (!attempt) list.innerHTML = `<p class="empty"><span class="spinner"></span>Searching GitHub for PoCs…</p>`;
  let data;
  try {
    data = await (await fetch("/api/trending?days=" + encodeURIComponent(state.depth))).json();
  } catch {
    list.innerHTML = `<p class="empty">GitHub is not responding. Try again later.</p>`;
    return;
  }
  if (state.view !== "trending") return;
  $("#trending-sub").textContent =
    `The ${data.items.length} CVEs with the most starred GitHub PoCs, created over ${DEPTHS[String(data.days)] || data.days + " d"}. `
    + `A CVE appears only once: its PoCs are grouped.`;
  list.innerHTML = data.items.length ? data.items.map((t, i) => `
    <article class="card trend" tabindex="0" data-id="${esc(t.cve_id)}">
      <div class="card-top">
        <span class="rank">${String(i + 1).padStart(2, "0")}</span>
        <span class="repo">${esc(t.name)}</span>
        <span class="stars">★ ${t.stars.toLocaleString("en-GB")}</span>
        ${t.poc_count > 1 ? `<span class="poc-count">${t.poc_count} PoC</span>` : ""}
      </div>
      <div class="sub">
        <span class="cve-id">${esc(t.cve_ids.join(" · "))}</span>
        ${t.known ? hpBar(t.score, t.severity) : ""}
        ${t.tags.length ? `<span class="tags">${esc(t.tags.join(" · "))}</span>` : ""}
      </div>
      <p class="summary">${truncate(t.description || t.summary || "", SUMMARY_MAX) || '<span class="more">No description.</span>'}</p>
      ${(t.others || []).length ? `<div class="others">Other PoCs:
        ${t.others.slice(0, 4).map((o) => `<a href="${esc(safeUrl(o.url))}" target="_blank" rel="noopener">${esc(o.name)} <span class="stars">★ ${o.stars}</span></a>`).join("")}
        ${t.others.length > 4 ? `<span class="more">+ ${t.others.length - 4}</span>` : ""}</div>` : ""}
      <div class="foot">
        <span>Created on ${fmtDate(t.created, { day: "numeric", month: "short", year: "numeric" })}</span>
        <a href="${esc(safeUrl(t.url))}" target="_blank" rel="noopener">View on GitHub ▶</a>
      </div>
      ${heartBtn(t.cve_id, t.liked)}
    </article>`).join("")
    : `<p class="empty">No PoC found on GitHub.</p>`;

  // Les CVE absentes de la base sont récupérées en arrière-plan : on rafraîchit quelques fois
  if (data.pending && attempt < 30) trendingTimer = setTimeout(() => loadTrending(attempt + 1), 8000);
}

// ------------------------------------------------------------------ likes
async function toggleLike(btn) {
  const id = btn.dataset.like;
  const liked = !btn.classList.contains("liked");
  const setAll = (on) => $$(`.heart[data-like="${CSS.escape(id)}"]`).forEach((b) => {
    b.classList.toggle("liked", on);
    b.setAttribute("aria-pressed", String(on));
    b.title = on ? "Remove from favourites" : "Add to favourites";
  });
  setAll(liked);
  btn.classList.remove("pop"); void btn.offsetWidth; btn.classList.add("pop");
  try {
    const res = await fetch(`/api/likes/${encodeURIComponent(id)}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ liked }),
    });
    if (!res.ok) throw new Error();
    if (state.view === "likes" && !liked) loadList();
  } catch {
    setAll(!liked);
  }
}

// ------------------------------------------------------------------ détail
async function openDetail(id) {
  $("#drawer-content").innerHTML = `<p class="note"><span class="spinner"></span>Loading ${esc(id)}…</p>`;
  $("#drawer").classList.add("open");
  $("#drawer").setAttribute("aria-hidden", "false");
  $("#drawer-backdrop").hidden = false;
  $("#drawer").scrollTop = 0;

  const res = await fetch("/api/cves/" + encodeURIComponent(id));
  if (!res.ok) {
    $("#drawer-content").innerHTML = `<h2>${esc(id)}</h2><p class="note">This CVE cannot be found on the NVD right now.</p>`;
    return;
  }
  const v = await res.json();
  const hasGithub = v.pocs.some((p) => p.source === "github");

  $("#drawer-content").innerHTML = `
    <div class="head"><h2>${esc(v.id)}</h2>${heartBtn(v.id, v.liked)}</div>
    ${v.aliases.length ? `<div class="aliases">Aliases: ${v.aliases.map((a) => `<b>${esc(a)}</b>`).join(", ")}</div>` : ""}
    <div class="meta">
      ${hpBar(v.score, v.severity)}
      <span>Published on ${fmtDate(v.published, { day: "numeric", month: "long", year: "numeric" })}</span>
      <a href="https://nvd.nist.gov/vuln/detail/${esc(v.id)}" target="_blank" rel="noopener">NVD ▶</a>
    </div>
    ${v.tags.length ? `<div class="meta tags">${esc(v.tags.join(" · "))}</div>` : ""}

    <h4>DESCRIPTION</h4>
    <p class="description">${esc(v.description)}</p>
    ${v.vector || v.cwes.length ? `<div class="small">${esc(v.vector || "")}${v.vector && v.cwes.length ? " · " : ""}${v.cwes.map((c) =>
      `<a href="https://cwe.mitre.org/data/definitions/${esc(c.slice(4))}.html" target="_blank" rel="noopener">${esc(c)}</a>`).join(", ")}</div>` : ""}

    <h4>PUBLIC EXPLOITS${v.pocs.length ? ` (${v.pocs.length})` : ""}</h4>
    ${v.pocs.length ? `
      ${hasGithub ? `<p class="note warn">Unverified PoCs: review the code before running it.</p>` : ""}
      <ul class="poc-list">${v.pocs.map((p) => `
        <li>
          <a href="${esc(safeUrl(p.url))}" target="_blank" rel="noopener">${esc(p.name || p.url)}</a>
          <span class="stars">${p.stars != null ? `★ ${p.stars}` : esc(p.source)}</span>
          ${p.description ? `<span class="desc">${esc(p.description)}</span>` : ""}
        </li>`).join("")}</ul>`
      : `<p class="note">No public exploit code listed.</p>`}

    ${v.versions.length ? `<h4>AFFECTED VERSIONS</h4>
      <ul class="versions">${v.versions.slice(0, 15).map((r) =>
        `<li><span class="product">${esc(r.product)}</span><code>${esc(r.range)}</code></li>`).join("")}
      ${v.versions.length > 15 ? `<li class="note">+ ${v.versions.length - 15} more</li>` : ""}</ul>`
    : v.products.length ? `<h4>AFFECTED PRODUCTS</h4>
      <ul class="products">${v.products.slice(0, 10).map((p) => `<li>${esc(p)}</li>`).join("")}
      ${v.products.length > 10 ? `<li class="note">+ ${v.products.length - 10} more</li>` : ""}</ul>` : ""}
    ${v.versions.length ? "" : `<p class="note">No version range published for this CVE.</p>`}

    ${v.articles.length ? `<h4>REFERENCES (${v.articles.length})</h4>
      <ul class="ref-list">${v.articles.map((r) => `
        <li><a href="${esc(safeUrl(r.url))}" target="_blank" rel="noopener">${esc(r.url)}</a>${(r.tags || []).length ? `<span class="rtag">${esc(r.tags.join(", "))}</span>` : ""}</li>`).join("")}</ul>` : ""}
  `;
}

function closeDetail() {
  $("#drawer").classList.remove("open");
  $("#drawer").setAttribute("aria-hidden", "true");
  $("#drawer-backdrop").hidden = true;
}

// ------------------------------------------------------------------ recherche NVD à la demande
// Seule la barre de recherche interroge la NVD, sur la profondeur choisie dans le menu
// « Recherche sur… ». Les filtres ne font que filtrer ce qui est déjà en base.
let remoteProgressTimer;

async function searchRemote(payload, label, url = "/api/search-nvd") {
  const seq = ++remoteSeq;
  const el = $("#remote-status");
  clearTimeout(remoteFadeTimer);
  el.className = "remote";
  const waiting = (extra = "") =>
    `<span class="spinner"></span>NVD: searching “${esc(label)}” over ${DEPTHS[state.depth]}…${extra}`;
  el.innerHTML = waiting();
  // Les résultats arrivent page par page : on affiche la progression et on rafraîchit la liste
  clearInterval(remoteProgressTimer);
  remoteProgressTimer = setInterval(async () => {
    if (seq !== remoteSeq) return;
    try {
      const s = await (await fetch("/api/status")).json();
      const pages = Object.values(s.searches || {})[0];
      const m = (s.searches || {}).magic;
      if (m) el.innerHTML = waiting(` (technology ${esc(m)})`);
      else if (pages === "GitHub") el.innerHTML = waiting(" (looking up the nickname on GitHub)");
      else if (pages && pages !== "1/1") el.innerHTML = waiting(` (${esc(pages)})`);
      if (state.view !== "trending") loadList();
    } catch { /* ignoré */ }
  }, 4000);
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...payload, days: parseInt(state.depth, 10) }),
    });
    const data = await res.json();
    if (seq !== remoteSeq) return;  // une recherche plus récente a pris le relais
    if (!res.ok) {
      el.className = "remote error";
      el.textContent = `${data.error || "NVD search failed"}`;
      return;
    }
    if (data.cached) { el.textContent = ""; return; }
    const n = data.added;
    el.className = data.partial ? "remote error" : "remote done";
    // Une recherche partielle affiche quand même ce qui a été récupéré : rien n'est perdu
    el.textContent = data.partial
      ? `NVD partially unavailable: ${n} vulnerabilit${n > 1 ? "ies" : "y"} added, run again to complete`
      : n ? `+ ${n} vulnerabilit${n > 1 ? "ies" : "y"} added from the NVD`
          : "NVD: nothing new";
    if (data.fetched && state.view !== "trending") loadList();
  } catch {
    if (seq === remoteSeq) { el.className = "remote error"; el.textContent = "NVD search failed"; }
  } finally {
    if (seq === remoteSeq) clearInterval(remoteProgressTimer);  // fin du suivi de progression
  }
  remoteFadeTimer = setTimeout(() => el.classList.add("fade"), 6000);
}

// La profondeur est un paramètre de recherche : la changer relance la recherche en cours
// (magic filter ou texte) et aligne la fenêtre de la liste. Sans recherche active, ce n'est
// qu'une préférence : on ne touche pas à la période de la liste.
function applyDepthChange() {
  // Unique contrôle de période. Sur l'accueil, il redéfinit la fenêtre des PoC trending.
  if (state.view === "trending") {
    loadTrending();
    return;
  }
  state.days = state.depth;
  if (!state.magic && state.q.length < 3) {
    applyFilters();
    return;
  }
  applyFilters();
  if (state.magic) {
    searchRemote({ days: parseInt(state.depth, 10) }, state.magic,
                 `/api/magic${magicPath(state.magic)}/search`);
  } else {
    searchRemote({ term: state.q }, state.q);
  }
}

// Une nouvelle recherche repart propre : les filtres du menu de gauche sont effacés et la
// profondeur revient à sa valeur par défaut. La barre de recherche est le point d'entrée
// principal : on évite qu'un filtre oublié masque les résultats.
function resetForNewSearch() {
  state.poc = DEFAULTS.poc;
  state.strict = DEFAULTS.strict;
  state.severity.clear();
  state.magic = DEFAULTS.magic;
  state.depth = DEFAULT_DEPTH;
  store.set("search-depth", state.depth);
  state.days = state.depth;
}

const remoteSearchQuery = debounce(() => {
  if (state.q.length >= 3) searchRemote({ term: state.q }, state.q);
}, 900);

// ------------------------------------------------------------------ magic filters
// Recherches prédéfinies multi-technos (ex. « Active Directory »), créées et modifiées par l'utilisateur.
let magicFilters = [];
const magicEditing = new Set();   // filtres dont l'édition est dépliée

async function magicApi(path, method = "GET", body) {
  const res = await fetch("/api/magic" + path, {
    method, headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Erreur");
  magicFilters = data;
  syncControls();
  return data;
}
const magicPath = (name) => "/" + encodeURIComponent(name);

function renderMagic() {
  $("#magic-list").innerHTML = magicFilters.map((f) => {
    const open = magicEditing.has(f.name);
    return `
    <div class="magic" data-name="${esc(f.name)}">
      <div class="magic-head">
        <button class="opt magic-run${state.magic === f.name ? " active" : ""}" title="Lancer la recherche sur ses ${f.terms.length} technos">
          ${esc(f.name)}<span class="count">${f.terms.length}</span>
        </button>
        <button class="icon magic-edit${open ? " on" : ""}" title="Modifier les technos" aria-expanded="${open}">✎</button>
      </div>
      ${open ? `
      <div class="magic-body">
        <div class="chips">${f.terms.map((t) => `
          <span class="chip">${esc(t)}<button class="chip-x" data-term="${esc(t)}" title="Remove ${esc(t)}">×</button></span>`).join("")
          || '<span class="hint">No technology yet.</span>'}</div>
        <form class="magic-add" autocomplete="off"><input class="field" name="term" placeholder="+ Add a technology (e.g. ADCS, SCCM…)" maxlength="100"></form>
        <button class="link magic-delete" type="button">Delete this magic filter</button>
      </div>` : ""}
    </div>`;
  }).join("") || '<p class="hint">No magic filter.</p>';
}

// Bouton « + Ajouter « nginx » à un magic filter » visible pendant une recherche
function renderAddMagic() {
  const show = !!state.q && state.view !== "trending";
  $("#add-magic").hidden = !show;
  if (!show) return;
  $("#btn-add-magic").textContent = `+ Add “${state.q}” to a magic filter`;
  $("#f-add-magic").innerHTML = magicFilters.map((f) => {
    const has = f.terms.some((t) => t.toLowerCase() === state.q.toLowerCase());
    return `<button class="opt${has ? " active" : ""}" data-name="${esc(f.name)}" ${has ? "disabled" : ""}>${esc(f.name)}${has ? " (already there)" : ""}</button>`;
  }).join("") + '<button class="opt new" data-new="1">+ Nouveau magic filter…</button>';
}

function runMagic(name) {
  if (state.magic === name) { state.magic = ""; applyFilters(); return; }  // second clic : désactive
  state.magic = name;
  state.q = "";
  state.days = state.depth;  // la liste couvre la période recherchée
  applyFilters();
  searchRemote({ days: parseInt(state.depth, 10) }, name, `/api/magic${magicPath(name)}/search`);
}

function flash(msg, error = false) {
  const el = $("#remote-status");
  clearTimeout(remoteFadeTimer);
  el.className = `remote ${error ? "error" : "done"}`;
  el.textContent = msg;
  remoteFadeTimer = setTimeout(() => el.classList.add("fade"), 4000);
}

function bindMagic() {
  $("#magic-list").addEventListener("click", async (e) => {
    const box = e.target.closest(".magic"); if (!box) return;
    const name = box.dataset.name;
    if (e.target.closest(".magic-run")) runMagic(name);
    else if (e.target.closest(".magic-edit")) {
      magicEditing.has(name) ? magicEditing.delete(name) : magicEditing.add(name);
      renderMagic();
    } else if (e.target.closest(".chip-x")) {
      await magicApi(magicPath(name) + "/terms", "POST", { remove: e.target.closest(".chip-x").dataset.term });
      if (state.magic === name) loadList();
    } else if (e.target.closest(".magic-delete")) {
      if (!confirm(`Delete the magic filter “${name}”?`)) return;
      if (state.magic === name) state.magic = "";
      await magicApi(magicPath(name), "DELETE");
      applyFilters();
    }
  });
  $("#magic-list").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = e.target.closest(".magic").dataset.name;
    const term = e.target.term.value.trim(); if (!term) return;
    await magicApi(magicPath(name) + "/terms", "POST", { add: term });
    $(`.magic[data-name="${CSS.escape(name)}"] .magic-add input`)?.focus();
    if (state.magic === name) loadList();
  });
  $("#magic-new").addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = e.target.name.value.trim(); if (!name) return;
    try {
      await magicApi("", "POST", { name });
      e.target.reset();
      magicEditing.add(name);
      renderMagic();
      $(`.magic[data-name="${CSS.escape(name)}"] .magic-add input`)?.focus();
    } catch (err) { flash(err.message, true); }
  });

  $("#btn-add-magic").addEventListener("click", () => setMenu("addmagic", $("#f-add-magic").hidden));
  $("#f-add-magic").addEventListener("click", async (e) => {
    const b = e.target.closest("button"); if (!b || b.disabled) return;
    setMenu("addmagic", false);
    if (b.dataset.new) {  // ouvre le panneau des magic filters sur la création
      e.stopPropagation();  // sinon le clic « hors du menu » le refermerait aussitôt
      setMenu("magic", true);
      $("#magic-new input").focus();
      return;
    }
    await magicApi(magicPath(b.dataset.name) + "/terms", "POST", { add: state.q });
    flash(`“${state.q}” added to ${b.dataset.name}`);
  });
}

// ------------------------------------------------------------------ clé API NVD
// La clé est stockée côté application ; le navigateur n'en reçoit qu'un indice (4 derniers
// caractères), jamais la valeur complète.
let nvdKey = { set: false, source: null, hint: null };

function renderKey() {
  $("#key-badge").textContent = nvdKey.set ? "✓" : "";
  $("#key-remove").hidden = nvdKey.source !== "interface";
  const el = $("#key-status");
  if (!nvdKey.set) {
    el.textContent = "No key: searches limited to 5 requests / 30 s.";
  } else if (nvdKey.source === "environnement") {
    el.textContent = `Key provided by the environment (${nvdKey.hint}).`;
  } else {
    el.textContent = `Key active (${nvdKey.hint}).`;
  }
}

async function loadKey() {
  try {
    nvdKey = (await (await fetch("/api/settings")).json()).nvd_key;
    renderKey();
  } catch { /* ignoré */ }
}

function bindKey() {
  $("#key-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("#key-input");
    const key = input.value.trim();
    if (!key) return;
    const el = $("#key-status");
    el.textContent = "Checking with the NVD…";
    try {
      const res = await fetch("/api/settings/nvd-key", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ key }),
      });
      const data = await res.json();
      if (!res.ok) { el.textContent = data.error || "Key rejected"; return; }
      nvdKey = data.nvd_key;
      input.value = "";
      renderKey();
      flash("NVD key saved: searches sped up");
    } catch {
      el.textContent = "Enregistrement impossible";
    }
  });
  $("#key-remove").addEventListener("click", async () => {
    try {
      nvdKey = (await (await fetch("/api/settings/nvd-key", { method: "DELETE" })).json()).nvd_key;
      renderKey();
    } catch { /* ignoré */ }
  });
}

// ------------------------------------------------------------------ menus déroulants (Tri, profondeur)
const MENUS = {
  sort: ["#btn-sort", "#f-sort"], depth: ["#btn-depth", "#f-depth"],
  severity: ["#btn-severity", "#f-severity"], magic: ["#btn-magic", "#magic-panel"],
  key: ["#btn-key", "#key-panel"], addmagic: ["#btn-add-magic", "#f-add-magic"],
};
function setMenu(name, open) {
  for (const [key, [btn, list]] of Object.entries(MENUS)) {
    const on = key === name && open;
    $(list).hidden = !on;
    $(btn).setAttribute("aria-expanded", String(on));
  }
}

// ------------------------------------------------------------------ statut de mise à jour
async function pollStatus() {
  clearTimeout(statusTimer);
  try {
    const s = await (await fetch("/api/status")).json();
    const el = $("#status-text");
    $("#btn-update").disabled = s.running;
    if (s.running) {
      el.innerHTML = `<span class="spinner"></span>${esc(s.message)}`;
    } else if (s.error) {
      el.innerHTML = `<span class="error" title="${esc(s.error)}">Update failed</span>`;
    } else {
      el.textContent = s.last_update
        ? `Updated ${new Date(s.last_update).toLocaleString("en-GB", { dateStyle: "short", timeStyle: "short" })}`
        : "No data";
    }
    if (wasUpdating && !s.running && state.view !== "trending") loadList();
    wasUpdating = s.running;
    statusTimer = setTimeout(pollStatus, s.running ? 2000 : 30000);
  } catch {
    statusTimer = setTimeout(pollStatus, 5000);
  }
}

// ------------------------------------------------------------------ événements
function bind() {
  $("#search").addEventListener("input", debounce((e) => {
    const q = e.target.value.trim();
    const changed = q !== state.q;
    state.q = q;
    if (changed && q) resetForNewSearch();
    applyFilters();
    remoteSearchQuery();
  }, 300));
  $("#brand").addEventListener("click", () => setView("trending"));
  // Le cœur bascule entre les favoris et l'accueil
  $("#btn-likes").addEventListener("click", () => setView(state.view === "likes" ? "trending" : "likes"));

  $("#f-poc").addEventListener("click", () => { state.poc = !state.poc; applyFilters(); });
  $("#f-strict").addEventListener("click", () => { state.strict = !state.strict; applyFilters(); });
  $("#f-severity").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    state.severity.has(b.dataset.v) ? state.severity.delete(b.dataset.v) : state.severity.add(b.dataset.v);
    applyFilters();
  });
  $("#btn-severity").addEventListener("click", () => setMenu("severity", $("#f-severity").hidden));
  $("#btn-magic").addEventListener("click", () => setMenu("magic", $("#magic-panel").hidden));
  $("#btn-key").addEventListener("click", () => setMenu("key", $("#key-panel").hidden));
  $("#btn-sort").addEventListener("click", () => setMenu("sort", $("#f-sort").hidden));
  $("#f-sort").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    state.sort = b.dataset.v;
    setMenu("sort", false);
    applyFilters();
  });
  $("#btn-depth").addEventListener("click", () => setMenu("depth", $("#f-depth").hidden));
  $("#f-depth").addEventListener("click", (e) => {
    const b = e.target.closest("button"); if (!b) return;
    state.depth = b.dataset.v;
    store.set("search-depth", state.depth);
    setMenu("depth", false);
    syncControls();
    applyDepthChange();
  });
  $("#btn-reset").addEventListener("click", () => {
    Object.assign(state, DEFAULTS, { severity: new Set(), page: 1 });
    render();
  });

  const goToPage = (n) => {
    state.page = Math.max(1, n);
    writeUrl();
    loadList();
    window.scrollTo({ top: 0 });
  };
  $("#pager").addEventListener("click", (e) => {
    const b = e.target.closest("button[data-p]"); if (!b || b.disabled) return;
    goToPage(parseInt(b.dataset.p, 10));
  });
  $("#pager").addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || e.target.id !== "page-input") return;
    e.preventDefault();
    const n = parseInt(e.target.value, 10);
    if (n) goToPage(Math.min(n, parseInt(e.target.max, 10) || n));
  });

  // Cartes (liste + trending + détail) : cœur, lien externe ou ouverture du détail
  document.addEventListener("click", (e) => {
    // Un clic en dehors du menu (et de son bouton / sa poignée) le referme.
    // composedPath() est figé au moment du clic : fiable même si l'élément cliqué est re-rendu.
    // composedPath() est figé au moment du clic : fiable même si l'élément est re-rendu
    const path = e.composedPath();
    if (![...$$(".menu-wrap")].some((m) => path.includes(m))) setMenu(null, false);

    const heart = e.target.closest(".heart");
    if (heart) { e.stopPropagation(); toggleLike(heart); return; }
    if (e.target.closest("a")) return;
    const card = e.target.closest(".card");
    if (!card) return;
    if (card.dataset.href) {            // carte d'article : on ouvre l'article
      window.open(card.dataset.href, "_blank", "noopener");
    } else if (card.dataset.id) {       // carte de CVE : on ouvre le détail
      openDetail(card.dataset.id);
    }
  });
  $("#drawer-close").addEventListener("click", closeDetail);
  $("#drawer-backdrop").addEventListener("click", closeDetail);
  document.addEventListener("keydown", (e) => {
    const typing = ["INPUT", "TEXTAREA"].includes(document.activeElement.tagName);
    if (e.key === "Escape") { closeDetail(); setMenu(null, false); }
    if (e.key === "Enter" && document.activeElement.classList.contains("card")) openDetail(document.activeElement.dataset.id);
    if (typing) return;
    if (e.key === "/") { e.preventDefault(); $("#search").focus(); }
  });

  $("#btn-update").addEventListener("click", async () => {
    await fetch("/api/update", { method: "POST" });
    wasUpdating = true;
    pollStatus();
  });
}

readUrl();
state.depth = state.view === "trending" ? TRENDING_DEPTH
  : (DEPTHS[store.get("search-depth")] ? store.get("search-depth") : DEFAULT_DEPTH);
bind();
bindMagic();
bindKey();
magicApi("").catch(() => {});
loadKey();
render();
pollStatus();
