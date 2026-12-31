// LobbyLock UI. Talks to the Windows host through WebView2 messages:
//   host -> UI: full state JSON (string) whenever it changes
//   UI -> host: JSON commands {cmd: ...}
(() => {
  "use strict";

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const I18N = window.LL_I18N;
  let lang = "en";

  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  function t(key, vars) {
    let s = (I18N[lang] && I18N[lang][key]) ?? I18N.en[key] ?? key;
    if (vars) s = s.replace(/\{(\w+)\}/g, (_, k) => (vars[k] === undefined || vars[k] === null ? "–" : esc(vars[k])));
    return s;
  }
  const round = (v) => (v === null || v === undefined ? null : Math.round(v));

  // ------------------------------------------------------------------ bridge
  const bridge = window.chrome && window.chrome.webview
    ? {
        send: (o) => window.chrome.webview.postMessage(JSON.stringify(o)),
        on: (fn) => window.chrome.webview.addEventListener("message", (e) => fn(typeof e.data === "string" ? JSON.parse(e.data) : e.data)),
      }
    : window.LL_MOCK || { send: () => {}, on: () => {} };
  const send = (o) => bridge.send(o);

  // ------------------------------------------------------------------ UI state
  let S = null;              // last state from the host
  let prevSweeps = -1;
  let lastLogKey = null;
  let tab = "ALL";
  let search = "";
  let drawerKey = null;
  let dragging = false;      // ping slider
  let sliderValue = null;
  let rulesOpenAt = null;    // "Show my firewall rules" dialog open since (ms), null = closed
  let langPending = null;    // language picked locally, until the host echoes it back
  let obShown = false;
  let obStep = 0;
  let obPreset = "none";
  let obFilter = true;

  // ------------------------------------------------------------------ helpers
  function msColor(ms) {
    if (ms === null || ms === undefined) return "var(--gray)";
    const k = Math.max(0, Math.min(1, (ms - 40) / 160));
    return `hsl(${Math.round(150 - k * 150)}, 85%, ${Math.round(58 - k * 4)}%)`;
  }
  function ago(iso) {
    if (!iso) return t("neverMeasured");
    const s = (Date.now() - new Date(iso).getTime()) / 1000;
    if (s < 60) return t("ago_s");
    if (s < 3600) return t("ago_m", { n: Math.floor(s / 60) });
    if (s < 86400) return t("ago_h", { n: Math.floor(s / 3600) });
    return t("ago_d", { n: Math.floor(s / 86400) });
  }
  function clock(iso) {
    const d = new Date(iso);
    return d.toLocaleTimeString(lang === "es" ? undefined : "en-US", { hour: "2-digit", minute: "2-digit" });
  }
  function mmss(sec) {
    sec = Math.max(0, Math.floor(sec));
    const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
    return (h ? h + ":" + String(m).padStart(2, "0") : m) + ":" + String(s).padStart(2, "0");
  }
  const contName = (c) => t("cont" + c);
  const statusText = (s) => t({ allowed: "stAllowed", blocked: "stBlocked", deferred: "stDeferred", unmeasured: "stUnmeasured" }[s] || "stUnmeasured");
  const presetName = (p) => t({ none: "presetNone", na: "presetNA", americas: "presetAmericas", eu: "presetEU" }[p] || "presetNone");

  // Local mirror of the host's planner, used for live preview while dragging the slider.
  function presetKeeps(preset, cont) {
    if (preset === "na") return cont === "NA";
    if (preset === "americas") return cont === "NA" || cont === "SA";
    if (preset === "eu") return cont === "EU" || cont === "ME";
    return true;
  }
  function decide(r, limit) {
    if (r.status === "deferred") return "deferred";
    if (r.override === "allow") return "allowed";
    if (r.override === "block") return "blocked";
    // v0.2.9 re-test rule (host: Freshness.Retests): an old result just over the limit is set aside
    const retest = S.settings.useLatency && r.ms !== null && r.stale && r.ms >= limit && r.ms < limit + (S.settings.retestMarginMs || 0);
    if (S.settings.useLatency && r.ms !== null && !retest) return r.ms >= limit ? "blocked" : "allowed";
    if (!presetKeeps(S.settings.preset, r.continent)) return "blocked";
    if (r.ms !== null) return "allowed";
    return "unmeasured";
  }
  const effStatus = (r) => (dragging ? decide(r, sliderValue) : r.status);

  // ------------------------------------------------------------------ static text
  function applyStatic() {
    document.documentElement.lang = lang;
    $$("[data-i18n]").forEach((el) => (el.innerHTML = t(el.dataset.i18n)));
    $("#search").placeholder = t("searchPh");
    $$("#langSeg button").forEach((b) => b.classList.toggle("on", b.dataset.lang === lang));
  }

  // ------------------------------------------------------------------ top bar + banners
  function renderChips() {
    const g = $("#chipGame"), c = $("#chipCapture"), f = $("#chipFw");
    g.className = "chip " + (S.game.running ? "ok" : "");
    $(".txt", g).textContent = S.game.running ? t("chipGameOn") : t("chipGameOff");
    const live = S.capture.running && S.capture.lastPacketAgoSec !== null && S.capture.lastPacketAgoSec < 5;
    c.className = "chip " + (S.capture.error ? "bad" : S.capture.running ? "ok" + (live ? " live" : "") : "warn");
    $(".txt", c).textContent = S.capture.error ? t("chipCapErr") : live ? t("chipCapOk") : t("chipCapIdle");
    const fw = S.firewall;
    f.className = "chip " + (!fw.available ? "bad" : !fw.filterOn ? "" : fw.paused ? "warn" : "ok");
    $(".txt", f).innerHTML = !fw.available ? t("chipFwErr") : !fw.filterOn ? t("chipFwOff") : fw.paused ? t("chipFwPaused") : t("chipFwOn", { n: fw.rules });
  }

  function renderBanners() {
    const b = [];
    if (S.app.demo) b.push(["violet", t("bannerDemo")]);
    if (!S.firewall.available && S.firewall.error) b.push(["red", t("bannerFwErr", { error: S.firewall.error })]);
    else if (S.firewall.filterOn && S.firewall.available && !S.firewall.profilesOn) b.push(["red", t("bannerFwOff")]);
    if (S.capture.error) b.push(["amber", t("bannerCapErr", { error: S.capture.error })]);
    else if (S.capture.inPkts > 300 && S.capture.outPkts === 0) b.push(["amber", t("bannerNoOut")]);
    if (!S.app.demo && S.game.running && S.sweeps.count === 0 && !S.match && !S.regions.some((r) => r.ms !== null))
      b.push(["blue", t("bannerFirstScan")]);
    const html = b.map(([cls, txt]) => `<div class="banner ${cls}">${txt}</div>`).join("");
    const el = $("#banners");
    if (el.dataset.html !== html) { el.innerHTML = html; el.dataset.html = html; }
  }

  // ------------------------------------------------------------------ filter card
  function renderFilter() {
    const fw = S.firewall;
    const input = $("#filterInput");
    input.checked = fw.filterOn;
    $("#filterSwitch").classList.toggle("paused", fw.paused);
    const st = $("#filterState");
    st.className = "filter-state " + (fw.filterOn ? (fw.paused ? "paused" : "on") : "");
    st.textContent = fw.filterOn ? (fw.paused ? t("filterPaused") : t("filterOn")) : t("filterOff");
    const blocked = S.counts.blocked;
    $("#filterDetail").innerHTML = !fw.filterOn ? t("filterOffDetail")
      : fw.paused ? t("filterPausedDetail")
      : blocked === 0 ? t("filterOnEmpty")
      : t("filterOnDetail", { regions: blocked, ranges: S.counts.planRanges.toLocaleString() });
    const btn = $("#btnPause");
    btn.disabled = !fw.filterOn;
    btn.textContent = fw.paused ? t("resume") : t("pause30");
    $("#pauseInfo").innerHTML = fw.paused && fw.pauseUntil ? t("pausedLeft", { time: mmss((new Date(fw.pauseUntil) - Date.now()) / 1000) }) : "";
  }

  // ------------------------------------------------------------------ slider card
  function renderSlider() {
    const limit = dragging ? sliderValue : S.settings.threshold;
    const slider = $("#pingSlider");
    if (!dragging) slider.value = limit;
    const min = +slider.min, max = +slider.max;
    slider.style.setProperty("--p", ((limit - min) / (max - min)) * 100 + "%");
    $("#pingValue").textContent = limit;
    $("#useLatency").checked = S.settings.useLatency;
    $("#cardSlider").classList.toggle("off", !S.settings.useLatency);
    slider.disabled = !S.settings.useLatency;
    $$("#presetSeg button").forEach((b) => b.classList.toggle("on", b.dataset.preset === S.settings.preset));
    // latency ticks above the slider: one dot per measured datacenter
    const ticks = S.regions.filter((r) => r.ms !== null && r.ms <= max).map((r) => {
      const p = ((Math.max(min, r.ms) - min) / (max - min)) * 100;
      const col = r.ms < limit ? "var(--green)" : "var(--red)";
      return `<i title="${esc(r.city)} ${round(r.ms)} ms" style="left:${p}%;background:${col}"></i>`;
    }).join("");
    const tk = $("#sliderTicks");
    if (tk.dataset.html !== ticks) { tk.innerHTML = ticks; tk.dataset.html = ticks; }
    // preview counts
    const counts = { allowed: 0, blocked: 0, deferred: 0, unmeasured: 0 };
    S.regions.forEach((r) => counts[effStatus(r)]++);
    const measured = S.regions.some((r) => r.ms !== null);
    let html = `<span><b class="g">${t("previewAllowed", { n: counts.allowed })}</b></span>` +
               `<span><b class="r">${t("previewBlocked", { n: counts.blocked })}</b></span>`;
    if (counts.deferred) html += `<span><b class="a">${counts.deferred} · ${statusText("deferred")}</b></span>`;
    if (counts.unmeasured) html += `<span class="muted">${t("previewUnmeasured", { n: counts.unmeasured })}</span>`;
    if (!S.settings.useLatency) html = `<span class="muted">${t("previewLatencyOff")}</span> ` + html;
    else if (!measured) html = `<span class="muted">${t("previewNoData")}</span>`;
    $("#preview").innerHTML = html;
  }

  // ------------------------------------------------------------------ match card
  function renderMatch() {
    const el = $("#cardMatch");
    let html;
    if (S.match) {
      const m = S.match;
      const secs = (Date.now() - new Date(m.since).getTime()) / 1000;
      html = `<span class="live-badge">${t("live")}</span>
        <div class="match-city">${esc(m.city)} <span class="cc">${esc(m.cc)}</span></div>
        <div class="match-meta">${esc(m.provider)} · ${esc(m.ip)}</div>
        <div class="match-stats">
          <div class="stat"><b style="color:${msColor(m.ms)}">${m.ms !== null ? round(m.ms) + " ms" : t("matchUnknownPing")}</b><span>${t("estPing")}</span></div>
          <div class="stat"><b>${mmss(secs)}</b><span>${t("duration")}</span></div>
        </div>`;
    } else {
      let title, sub;
      if (S.app.demo && S.sweeps.count === 0) { title = t("waitingMatch"); sub = t("demoWaiting"); }
      else if (!S.game.running) { title = t("waitingGame"); sub = t("waitingGameSub"); }
      else {
        title = t("waitingMatch");
        sub = S.sweeps.last ? t("waitingMatchSub", { ago: ago(S.sweeps.last.time), replied: S.sweeps.last.replied, probed: S.sweeps.last.probed }) : t("waitingFirstScan");
      }
      // #1 review: the radar node is kept, so its short spin is not restarted whenever the "ago" text changes
      const body = `<div class="card-title" style="position:relative">${t("server")}</div>
        <div class="waiting-title">${title}</div><div class="waiting-sub">${sub}</div>`;
      if (el.dataset.mode !== "wait") {
        el.innerHTML = `<div class="radar-wrap"><div class="radar"></div></div><div class="wait-body" style="position:relative"></div>`;
        el.dataset.mode = "wait"; el.dataset.html = "";
      }
      const wb = $(".wait-body", el);
      if (wb.dataset.html !== body) { wb.innerHTML = body; wb.dataset.html = body; }
      return;
    }
    el.dataset.mode = "match";
    if (el.dataset.html !== html) { el.innerHTML = html; el.dataset.html = html; }
  }

  // ------------------------------------------------------------------ map
  const VIEWS = {
    world: [0, 25, 1000, 395],
    americas: [40, 95, 600, 237],
    europe: [430, 70, 230, 91],
    asia: [600, 95, 400, 158],
  };
  let vb = VIEWS.world.slice();
  const dotEls = new Map();
  const proj = (lat, lon) => [((lon + 180) / 360) * 1000, ((90 - lat) / 180) * 500];
  const JITTER = { Vultr: [0, 0], "Google Cloud": [2.6, 1.6], Azure: [-2.6, 1.6] };

  function initMap() {
    $("#land").setAttribute("d", window.LL_WORLD.d);
    let g = "";
    for (let lon = -150; lon <= 150; lon += 30) { const x = proj(0, lon)[0]; g += `<line x1="${x}" y1="0" x2="${x}" y2="500"/>`; }
    for (let lat = -60; lat <= 60; lat += 30) { const y = proj(lat, 0)[1]; g += `<line x1="0" y1="${y}" x2="1000" y2="${y}"/>`; }
    $("#graticule").innerHTML = g;
    const svg = $("#map");
    // wheel zoom around the cursor
    svg.addEventListener("wheel", (e) => {
      e.preventDefault();
      const r = svg.getBoundingClientRect();
      const [mx, my] = toSvg(e.clientX, e.clientY, r);
      const k = e.deltaY > 0 ? 1.18 : 1 / 1.18;
      const w = Math.min(1000, Math.max(120, vb[2] * k)), h = w * (395 / 1000);
      setView([mx - ((mx - vb[0]) * w) / vb[2], my - ((my - vb[1]) * h) / vb[3], w, h], false);
    }, { passive: false });
    let drag = null;
    svg.addEventListener("mousedown", (e) => { if (e.button === 0) { drag = { x: e.clientX, y: e.clientY, vb: vb.slice(), moved: false }; } });
    window.addEventListener("mousemove", (e) => {
      if (!drag) return;
      const r = svg.getBoundingClientRect();
      const dx = ((e.clientX - drag.x) / r.width) * drag.vb[2], dy = ((e.clientY - drag.y) / r.height) * drag.vb[3];
      if (Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) > 3) { drag.moved = true; svg.classList.add("dragging"); }
      setView([drag.vb[0] - dx, drag.vb[1] - dy, drag.vb[2], drag.vb[3]], false);
    });
    window.addEventListener("mouseup", () => { if (drag) { svg.classList.remove("dragging"); setTimeout(() => (drag = null), 0); } });
    svg.addEventListener("click", (e) => {
      if (drag && drag.moved) return;
      const dot = e.target.closest(".dc");
      if (dot) openDrawer(dot.dataset.key);
    });
    $$("#viewSeg button").forEach((b) => b.addEventListener("click", () => setView(VIEWS[b.dataset.view].slice(), true, b.dataset.view)));
    $$("#viewSeg button")[0].classList.add("on");
  }

  function toSvg(cx, cy, r) {
    // preserveAspectRatio meet: compute the drawn box
    const scale = Math.min(r.width / vb[2], r.height / vb[3]);
    const ox = (r.width - vb[2] * scale) / 2, oy = (r.height - vb[3] * scale) / 2;
    return [vb[0] + (cx - r.left - ox) / scale, vb[1] + (cy - r.top - oy) / scale];
  }

  let anim = null;
  function setView(target, animate, name) {
    target[2] = Math.min(1000, target[2]); target[3] = target[2] * (395 / 1000);
    target[0] = Math.max(-100, Math.min(1100 - target[2], target[0]));
    target[1] = Math.max(0, Math.min(500 - target[3], target[1]));
    $$("#viewSeg button").forEach((b) => b.classList.toggle("on", b.dataset.view === name));
    if (anim) cancelAnimationFrame(anim);
    if (!animate) { vb = target; applyView(); return; }
    const from = vb.slice(), t0 = performance.now();
    const step = (now) => {
      const k = Math.min(1, (now - t0) / 450), e = 1 - Math.pow(1 - k, 3);
      vb = from.map((v, i) => v + (target[i] - v) * e);
      applyView();
      if (k < 1) anim = requestAnimationFrame(step);
    };
    anim = requestAnimationFrame(step);
  }
  function applyView() {
    $("#map").setAttribute("viewBox", vb.map((v) => v.toFixed(2)).join(" "));
    const z = 1000 / vb[2];
    // keep dots a constant on-screen size
    dotEls.forEach((g) => g.setAttribute("transform", `translate(${g.dataset.x} ${g.dataset.y}) scale(${(1 / Math.sqrt(z)).toFixed(3)})`));
    $("#map").classList.toggle("zoomed", z > 2.2);
    renderLabels();
  }

  function renderMap() {
    const layer = $("#dots");
    const seen = new Set();
    for (const r of S.regions) {
      if (r.lat === null || r.lon === null) continue;
      seen.add(r.key);
      let g = dotEls.get(r.key);
      if (!g) {
        const [x0, y0] = proj(r.lat, r.lon);
        const j = JITTER[r.provider] || [0, 0];
        g = document.createElementNS("http://www.w3.org/2000/svg", "g");
        g.dataset.key = r.key; g.dataset.x = (x0 + j[0]).toFixed(2); g.dataset.y = (y0 + j[1]).toFixed(2);
        g.innerHTML = `<circle class="halo" r="9"></circle><circle class="core" r="3.6"></circle><text x="6" y="3"></text>`;
        g.addEventListener("mouseenter", (e) => showTip(r.key, e));
        g.addEventListener("mousemove", (e) => moveTip(e));
        g.addEventListener("mouseleave", hideTip);
        layer.appendChild(g);
        dotEls.set(r.key, g);
      }
      const st = effStatus(r);
      g.setAttribute("class", "dc " + st);
      $("circle.halo", g).setAttribute("r", st === "allowed" && r.ms !== null ? 9 : 0);
      $("circle.core", g).setAttribute("r", S.match && S.match.key === r.key ? 5 : 3.6);
      $("text", g).textContent = r.ms !== null ? `${r.city} ${round(r.ms)}` : r.city;
    }
    dotEls.forEach((g, k) => { if (!seen.has(k)) { g.remove(); dotEls.delete(k); } });
    applyView();
    renderMatchOnMap();
    // ping wave when a new scan finished
    if (prevSweeps >= 0 && S.sweeps.count > prevSweeps) pingWave();
    prevSweeps = S.sweeps.count;
  }

  function renderLabels() {
    const zoomed = 1000 / vb[2] > 2.2;
    dotEls.forEach((g) => { $("text", g).style.display = zoomed ? "" : "none"; });
  }

  function renderMatchOnMap() {
    const layer = $("#matchLayer");
    // #1 review: clearing also forgets the cached html, so a later match at the same datacenter is drawn again
    if (!S.match || !S.match.key) { layer.innerHTML = ""; layer.dataset.html = ""; return; }
    const g = dotEls.get(S.match.key);
    if (!g) { layer.innerHTML = ""; layer.dataset.html = ""; return; }
    const html = `<g transform="translate(${g.dataset.x} ${g.dataset.y})"><circle class="match-ring" r="8"></circle>` +
      `<text class="match-label" x="10" y="-8">LIVE · ${esc(S.match.city)}</text></g>`;
    if (layer.dataset.html !== html) { layer.innerHTML = html; layer.dataset.html = html; }
  }

  function pingWave() {
    const layer = $("#ripples");
    S.regions.forEach((r) => {
      const g = dotEls.get(r.key);
      if (!g) return;
      const color = r.status === "blocked" ? "var(--red)" : r.status === "allowed" ? "var(--green)" : "var(--gray)";
      const delay = Math.min(1500, (r.ms ?? 400) * 3);
      setTimeout(() => {
        const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        c.setAttribute("class", "ripple"); c.setAttribute("cx", g.dataset.x); c.setAttribute("cy", g.dataset.y);
        c.setAttribute("r", 2); c.style.stroke = color;
        layer.appendChild(c);
        setTimeout(() => c.remove(), 1900);
      }, delay);
    });
  }

  function tipHtml(r) {
    const st = effStatus(r);
    return `<div class="tt-city">${esc(r.city)} <span class="cc">${esc(r.cc)}</span></div>
      <div class="muted small">${esc(r.provider)}</div>
      <div style="margin-top:6px;display:flex;justify-content:space-between;gap:10px;align-items:center">
        <b style="color:${msColor(r.ms)}">${r.ms !== null ? round(r.ms) + " ms" : r.silent > 0 ? t("noReply") : "—"}</b>
        <span class="pill ${st}">${statusText(st)}</span></div>`;
  }
  let tipKey = null;
  function showTip(key, e) {
    const r = S.regions.find((x) => x.key === key);
    if (!r) return;
    tipKey = key;
    const tip = $("#tooltip");
    tip.innerHTML = tipHtml(r);
    tip.classList.add("show");
    moveTip(e);
  }
  function moveTip(e) {
    const wrap = $("#mapWrap").getBoundingClientRect(), tip = $("#tooltip");
    let x = e.clientX - wrap.left + 14, y = e.clientY - wrap.top + 14;
    if (x + tip.offsetWidth > wrap.width - 6) x -= tip.offsetWidth + 28;
    if (y + tip.offsetHeight > wrap.height - 6) y -= tip.offsetHeight + 28;
    tip.style.left = x + "px"; tip.style.top = y + "px";
  }
  function hideTip() { tipKey = null; $("#tooltip").classList.remove("show"); }

  // ------------------------------------------------------------------ region list
  function renderRegions() {
    const conts = {};
    S.regions.forEach((r) => (conts[r.continent] = (conts[r.continent] || 0) + 1));
    const order = ["NA", "SA", "EU", "ME", "AS", "OC", "AF"].filter((c) => conts[c]);
    if (tab !== "ALL" && !conts[tab]) tab = "ALL";
    const tabs = [`<button data-tab="ALL" class="${tab === "ALL" ? "on" : ""}">${t("tabAll")}<i>${S.regions.length}</i></button>`]
      .concat(order.map((c) => `<button data-tab="${c}" class="${tab === c ? "on" : ""}">${contName(c)}<i>${conts[c]}</i></button>`)).join("");
    const tabsEl = $("#contTabs");
    if (tabsEl.dataset.html !== tabs) { tabsEl.innerHTML = tabs; tabsEl.dataset.html = tabs; }
    const q = search.trim().toLowerCase();
    const list = S.regions.filter((r) => (tab === "ALL" || r.continent === tab) &&
      (!q || (r.city + " " + r.cc + " " + r.provider + " " + contName(r.continent)).toLowerCase().includes(q)));
    $("#regionCount").textContent = list.length;
    const html = list.length === 0 ? `<div class="empty">${t("noRegions")}</div>` : list.map((r) => {
      const st = effStatus(r);
      const isMatch = S.match && S.match.key === r.key;
      const w = r.ms === null ? 0 : Math.min(100, (r.ms / 300) * 100);
      return `<div class="rrow${isMatch ? " match" : ""}" data-key="${esc(r.key)}">
        <span class="sdot ${st}"></span>
        <div class="rname"><span class="city">${esc(r.city)}</span><span class="cc">${esc(r.cc || "??")}</span>${r.override !== "auto" ? `<span class="ov-tag">${r.override === "allow" ? "✓" : "⛔"}</span>` : ""}${isMatch ? `<span class="live-badge" style="padding:0 6px">LIVE</span>` : ""}</div>
        <div class="rms" style="color:${msColor(r.ms)}">${r.ms !== null ? round(r.ms) + " ms" : r.silent > 0 ? `<span class="muted small">${t("noReply")}</span>` : "—"}</div>
        <div class="rsub"><span class="prov">${esc(r.provider)}</span><div class="bar"><i style="width:${w}%;background:${msColor(r.ms)}"></i></div></div>
        <span class="pill ${st}">${statusText(st)}</span>
      </div>`;
    }).join("");
    const el = $("#regionList");
    if (el.dataset.html !== html) { el.innerHTML = html; el.dataset.html = html; }
  }

  // ------------------------------------------------------------------ history & activity
  function renderHistory() {
    const h = S.history || [];
    const html = h.length === 0 ? `<div class="empty">${t("noHistory")}</div>` : h.map((m) => {
      const mins = m.end ? (new Date(m.end) - new Date(m.start)) / 60000 : 0;
      return `<div class="hrow"><div class="hbadge" style="color:${msColor(m.ms)};background:rgba(255,255,255,.04)">${m.ms !== null ? round(m.ms) : "—"}</div>
        <div style="flex:1;min-width:0"><div class="hcity">${esc(m.city)} <span class="cc">${esc(m.cc)}</span></div>
        <div class="hmeta">${esc(m.provider)} · ${t("minutes", { n: mins.toFixed(0) })} · ${clock(m.start)}</div></div></div>`;
    }).join("");
    const el = $("#history");
    if (el.dataset.html !== html) { el.innerHTML = html; el.dataset.html = html; }
  }

  const ICON = { start: "🚀", prevCrashed: "💥", prevUnknown: "🛑", prevUnknownRestart: "🔌", rulesAppliedUnverified: "⚠️", sweep: "📡", matchStart: "🎮", matchEnd: "🏁", rulesApplied: "🛡️", rulesRemoved: "🧹", rulesRemovedUnverified: "⚠️", paused: "⏸️", resumed: "▶️",
    filterOn: "🛡️", filterOff: "⭕", feedsUpdating: "⏳", feedsUpdated: "🗺️", feedsFailed: "⚠️", feedsRefused: "🛡️", firewallError: "⚠️", captureError: "⚠️",
    gameFound: "✅", gameLost: "💤", statsReset: "🧽", feedbackSaved: "📦" };
  function logText(e) {
    const a = Object.assign({}, e.args);
    if (a.ms !== undefined) a.ms = round(a.ms);
    if (a.bestMs !== undefined) a.bestMs = round(a.bestMs);
    if (a.ranges !== undefined && a.ranges !== null) a.ranges = Number(a.ranges).toLocaleString();
    return t("log_" + e.code, a);
  }
  function renderActivity() {
    const html = (S.log || []).map((e) => `<div class="arow"><span class="t">${clock(e.t)}</span><span class="ic">${ICON[e.code] || "•"}</span><span>${logText(e)}</span></div>`).join("");
    const el = $("#activity");
    if (el.dataset.html !== html) { el.innerHTML = html; el.dataset.html = html; }
  }

  // ------------------------------------------------------------------ drawer
  function openDrawer(key) {
    drawerKey = key;
    renderDrawer();
    $("#drawer").classList.add("show");
    $("#drawerBackdrop").classList.add("show");
  }
  function closeDrawer() {
    drawerKey = null;
    $("#drawer").classList.remove("show");
    $("#drawerBackdrop").classList.remove("show");
  }
  function sparkline(vals) {
    if (!vals || vals.length === 0) return `<div class="empty small">${t("neverMeasured")}</div>`;
    const W = 320, H = 70, max = Math.max(...vals) * 1.15, min = Math.max(0, Math.min(...vals) * 0.8);
    const xs = (i) => (vals.length === 1 ? W / 2 : 14 + (i * (W - 28)) / (vals.length - 1));
    const ys = (v) => H - 10 - ((v - min) / Math.max(1, max - min)) * (H - 20);
    const pts = vals.map((v, i) => `${xs(i).toFixed(1)},${ys(v).toFixed(1)}`).join(" ");
    const limY = ys(S.settings.threshold);
    return `<svg class="spark" viewBox="0 0 ${W} ${H}">
      ${limY > 0 && limY < H ? `<line x1="0" x2="${W}" y1="${limY}" y2="${limY}" stroke="var(--red)" stroke-dasharray="4 4" opacity=".6"/>` : ""}
      <polyline points="${pts}" fill="none" stroke="var(--cyan)" stroke-width="2"/>
      ${vals.map((v, i) => `<circle cx="${xs(i)}" cy="${ys(v)}" r="3" fill="${msColor(v)}"><title>${round(v)} ms</title></circle>`).join("")}
    </svg>`;
  }
  function renderDrawer() {
    if (!drawerKey || !S) return;
    const r = S.regions.find((x) => x.key === drawerKey);
    if (!r) { closeDrawer(); return; }
    const st = r.status;
    const reason = { latency: t("reasonLatency", { ms: round(r.ms), limit: S.settings.threshold }), override: t("reasonOverride"),
      // review v0.2.9 R2-02/R3-01: a measured region decided by the region rule is either an expired result (measured
      // ping on) or a result that is not used (measured ping off); only an unmeasured one is "not measured yet"
      preset: r.ms === null ? t("reasonPreset", { preset: presetName(S.settings.preset) })
        : !S.settings.useLatency ? t("reasonPresetNoLatency", { preset: presetName(S.settings.preset), ms: round(r.ms) })
        : r.stale ? t("reasonPresetOld", { preset: presetName(S.settings.preset), ms: round(r.ms) })
        // review v0.2.9 R4 (low): settings just changed and the plan is not rebuilt yet; never call a measured region unmeasured
        : t("reasonPresetMeasured", { preset: presetName(S.settings.preset) }), none: r.silent > 0 ? t("reasonSilent") : t("reasonNone"), match: t("reasonMatch"),
      retest: t("reasonRetest", { ms: round(r.ms), limit: S.settings.threshold }) }[r.reason] || "";
    const html = `<button class="icon-btn close" id="drawerClose">✕</button>
      <div class="muted small">${esc(r.provider)} · ${contName(r.continent)}</div>
      <h2>${esc(r.city)} <span class="cc">${esc(r.cc)}</span></h2>
      <span class="pill ${st}">${statusText(st)}</span>
      <div class="kv">
        <div><span>${t("drawerMeasured")}</span><b style="color:${msColor(r.ms)}">${r.ms !== null ? round(r.ms) + " ms" : "—"}</b></div>
        <div><span>${t("drawerBest")}</span><b>${r.best !== null ? round(r.best) + " ms" : "—"}</b></div>
        <div><span>${t("drawerSweeps")}</span><b>${r.sweeps}</b></div>
        <div><span>${t("drawerSilent")}</span><b>${r.silent}</b></div>
      </div>
      <div class="card-title">${t("sparkTitle")}</div>
      ${sparkline(r.recent)}
      <div class="muted small" style="margin:6px 0 16px">${t("drawerLast")}: ${ago(r.lastSeen)}</div>
      <div class="card-title">${t("drawerChoice")}</div>
      <div class="seg" id="ovSeg">
        <button data-ov="auto" class="${r.override === "auto" ? "on" : ""}">${t("ovAuto")}</button>
        <button data-ov="allow" class="allow ${r.override === "allow" ? "on" : ""}">${t("ovAllow")}</button>
        <button data-ov="block" class="block ${r.override === "block" ? "on" : ""}">${t("ovBlock")}</button>
      </div>
      <div class="reason">${reason}${r.silent > 0 && st === "blocked" ? "<br><br>" + t("silentNote") : ""}</div>`;
    const d = $("#drawer");
    if (d.dataset.html !== html) { d.innerHTML = html; d.dataset.html = html; }
    $("#drawerClose").onclick = closeDrawer;
    $$("#ovSeg button").forEach((b) => (b.onclick = () => send({ cmd: "setOverride", key: r.key, mode: b.dataset.ov })));
  }

  // ------------------------------------------------------------------ menu
  function renderMenu() {
    const a = S.app;
    $("#menu").innerHTML = `
      <button data-act="refresh" ${a.feedsBusy ? "disabled" : ""}>🗺️ ${t("menuRefresh")}${a.feedsBusy ? " …" : ""}</button>
      <button data-act="notify">${a.notify ? "🔔" : "🔕"} ${t("menuNotify")} ${a.notify ? "✓" : ""}</button>
      <button data-act="tour">🎓 ${t("menuTour")}</button>
      ${a.demo ? "" : `<button data-act="demo">🧪 ${t("menuDemo")}</button>`}
      <button data-act="folder">📁 ${t("menuFolder")}</button>
      <button data-act="rules">🛡️ ${t("menuRules")}</button>
      ${`<hr><div class="menu-label">${t("menuExit")}</div>
      <div class="seg small menu-seg" id="exitSeg">${["disable", "keep", "remove"].map((m) =>
        `<button data-exit="${m}" class="${S.settings.onExit === m ? "on" : ""}">${t({ disable: "exitDisable", keep: "exitKeep", remove: "exitRemove" }[m])}</button>`).join("")}</div>
      <div class="menu-hint">${t("exitHint")}</div>`}
      <hr><button data-act="reset">🧽 ${t("menuReset")}</button>
      <hr><button data-act="donate"><img class="bmc-ico" src="bmc-cup.png" alt=""> ${t("menuDonate")}</button><div class="menu-hint">${t("donateHint")}</div>
      <hr><div class="about">LobbyLock ${esc(a.version)}<br>${t("about", { source: a.dbSource === "downloaded" ? t("srcDownloaded") : t("srcEmbedded"), date: a.dbDate, regions: a.dbRegions, prefixes: a.dbPrefixes.toLocaleString() })}</div>`;
  }
  function toggleMenu(show) {
    const m = $("#menu");
    const on = show ?? !m.classList.contains("show");
    if (on) renderMenu();
    m.classList.toggle("show", on);
  }

  // ------------------------------------------------------------------ firewall rules dialog
  function openRules() {
    rulesOpenAt = Date.now();
    send({ cmd: "listRules" });
    renderRules();
    $("#rulesDlg").classList.add("show");
  }
  function closeRules() { rulesOpenAt = null; $("#rulesDlg").classList.remove("show"); }
  function renderRules() {
    if (rulesOpenAt === null || !S) return;
    const fr = S.firewallRules;
    const fresh = fr && new Date(fr.time).getTime() >= rulesOpenAt - 2000;
    const mode = t({ disable: "exitDisable", keep: "exitKeep", remove: "exitRemove" }[S.settings.onExit] || "exitDisable");
    let body;
    if (!fresh) body = `<div class="empty">${t("rulesLoading")}</div>`;
    else if (fr.error) body = `<div class="banner red">${t("rulesError", { error: fr.error })}</div>`;
    else {
      const blocks = fr.rules.filter((r) => r.action === "block");
      const unverified = fr.unverified || 0, unreadable = fr.unreadable || 0;
      body = (unverified > 0 ? `<div class="banner amber">${t("rulesUnverified", { n: unverified })}</div>` : "") +
        (blocks.length === 0 ? `<div class="empty">${t(unverified > 0 ? "rulesNoneReadable" : "rulesNone")}</div>` : "") +
        `<div class="rules-list">${fr.rules.map((r) => `<div class="rule-row">
          <div class="rule-name">${esc(r.name)}</div>
          <div class="rule-tags">
            <span class="pill ${r.action === "block" ? "blocked" : r.action === "allow" ? "allowed" : "unmeasured"}">${r.direction === "in" ? t("ruleIn") : r.direction === "out" ? t("ruleOut") : "?"} · ${r.action === "block" ? t("ruleBlock") : r.action === "allow" ? t("ruleAllow") : "?"}</span>
            ${r.error ? `<span class="pill unmeasured">${t("ruleUnknown")}</span>` : `<span class="pill ${r.enabled ? "allowed" : "unmeasured"}">${r.enabled ? t("ruleOn") : t("ruleOff")}</span>`}
            <span class="muted small">${esc(r.protocol)}${r.ranges ? " · " + t("ruleRanges", { n: r.ranges.toLocaleString() }) : ""}</span>
          </div>
          ${r.program ? `<div class="muted small rule-prog">${t("ruleProgram")}: ${esc(r.program)}</div>` : r.localPorts ? `<div class="muted small rule-prog">${t("rulePorts")}: ${esc(r.localPorts)}</div>` : ""}
          ${r.error ? `<div class="small rule-err">⚠️ ${t("ruleReadError", { error: r.error })}</div>` : ""}
        </div>`).join("")}</div>` +
        (unreadable > 0 ? `<p class="muted small">${t("rulesUnreadable", { n: unreadable })}</p>` : "");
    }
    const html = `<div class="modal" style="width:min(680px,94vw)"><h1 style="font-size:20px">🛡️ ${t("rulesTitle")}</h1>
      <p class="small">${t("rulesIntro")}</p>${body}
      <p class="muted small">${t("rulesWhere", { mode })}</p>
      <div class="ob-foot"><button class="btn ghost" id="rulesOpenFw">${t("rulesOpen")}</button><button class="btn primary" id="rulesClose">${t("close")}</button></div></div>`;
    const o = $("#rulesDlg");
    if (o.dataset.html !== html) { o.innerHTML = html; o.dataset.html = html; }
    $("#rulesClose").onclick = closeRules;
    const ofw = $("#rulesOpenFw"); if (ofw) ofw.onclick = () => send({ cmd: "openFirewall" });
  }

  function confirmBox(title, text, okText, onOk) {
    const o = $("#confirm");
    o.innerHTML = `<div class="modal" style="width:min(440px,92vw)"><h1 style="font-size:20px">${title}</h1><p>${text}</p>
      <div class="ob-foot"><button class="btn ghost" id="cfNo">${t("cancel")}</button><button class="btn danger" id="cfYes">${okText}</button></div></div>`;
    o.classList.add("show");
    $("#cfNo").onclick = () => o.classList.remove("show");
    $("#cfYes").onclick = () => { o.classList.remove("show"); onOk(); };
  }

  // ------------------------------------------------------------------ onboarding
  const OB_ART = [
    `<svg viewBox="0 0 600 150" width="100%" height="150"><path d="${(window.LL_WORLD || { d: "" }).d}" transform="translate(40 -10) scale(.52)" fill="#1b2840"/>
      <circle cx="165" cy="110" r="7" fill="#3cf0a0"><animate attributeName="r" values="6;9;6" dur="1.6s" repeatCount="indefinite"/></circle>
      <circle cx="150" cy="90" r="6" fill="#3cf0a0"/><circle cx="300" cy="75" r="6" fill="#ff5470"/><circle cx="455" cy="100" r="6" fill="#ff5470"/><circle cx="215" cy="190" r="6" fill="#ff5470"/></svg>`,
    `<div class="radar" style="left:50%;top:50%;right:auto;width:220px;height:220px;margin:-110px 0 0 -110px;opacity:.9"></div>`,
    `<svg viewBox="0 0 600 150" width="100%" height="150"><g transform="translate(300 78)"><path d="M0,-55 L45,-40 L45,5 Q45,40 0,60 Q-45,40 -45,5 L-45,-40 Z" fill="none" stroke="#3cf0a0" stroke-width="5"/>
      <path d="M-18,2 L-4,16 L22,-14" fill="none" stroke="#3cf0a0" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"><animate attributeName="stroke-dasharray" values="0 80;80 0" dur="1s" fill="freeze"/></path></g></svg>`,
  ];
  function renderOnboard() {
    const o = $("#onboard");
    const steps = [["ob1Title", "ob1Text"], ["ob2Title", "ob2Text"], ["ob3Title", "ob3Text"]];
    const [ti, tx] = steps[obStep];
    const choices = obStep === 2 ? `<div class="ob-choice">${[["none", "presetNone", "obNoneD"], ["na", "presetNA", "obNAD"], ["americas", "presetAmericas", "obAmD"], ["eu", "presetEU", "obEUD"]]
      .map(([p, n, d]) => `<button data-p="${p}" class="${obPreset === p ? "on" : ""}"><b>${t(n)}</b><span>${t(d)}</span></button>`).join("")}</div>
      <label class="mini-toggle" style="font-size:14px;color:var(--text)"><input type="checkbox" id="obFilter" ${obFilter ? "checked" : ""}>${t("obFilter")}</label>` : "";
    o.innerHTML = `<div class="modal"><div class="ob-steps">${steps.map((_, i) => `<i class="${i <= obStep ? "on" : ""}"></i>`).join("")}</div>
      <div class="ob-art">${OB_ART[obStep]}</div><h1>${t(ti)}</h1><p>${t(tx)}</p>${choices}
      <div class="ob-foot"><button class="btn ghost" id="obBack">${obStep === 0 ? t("skip") : t("back")}</button>
      <button class="btn primary" id="obNext">${obStep === 2 ? t("start") : t("next")}</button></div></div>`;
    o.classList.add("show");
    $$(".ob-choice button", o).forEach((b) => (b.onclick = () => { obPreset = b.dataset.p; renderOnboard(); }));
    const f = $("#obFilter"); if (f) f.onchange = () => (obFilter = f.checked);
    $("#obBack").onclick = () => { if (obStep === 0) finishOnboard(false); else { obStep--; renderOnboard(); } };
    $("#obNext").onclick = () => { if (obStep < 2) { obStep++; renderOnboard(); } else finishOnboard(true); };
  }
  function startOnboard() { obStep = 0; obPreset = S ? S.settings.preset : "none"; obFilter = true; renderOnboard(); }
  function finishOnboard(apply) {
    $("#onboard").classList.remove("show");
    if (apply) {
      send({ cmd: "setPreset", value: obPreset });
      if (obFilter && !S.firewall.filterOn) send({ cmd: "setFilter", value: true });
    }
    send({ cmd: "finishOnboarding" });
  }

  // ------------------------------------------------------------------ toasts
  function toast(html, ms = 3800) {
    const el = document.createElement("div");
    el.className = "toast";
    el.innerHTML = html;
    $("#toasts").appendChild(el);
    setTimeout(() => { el.classList.add("out"); setTimeout(() => el.remove(), 320); }, ms);
  }
  const TOAST_CODES = new Set(["matchStart", "rulesApplied", "rulesRemoved", "rulesRemovedUnverified", "rulesAppliedUnverified", "feedsUpdated", "feedsFailed", "feedsRefused", "firewallError", "paused", "resumed", "statsReset"]);
  function toastNewLog() {
    const log = S.log || [];
    if (log.length === 0) return;
    const key = log[0].t + "|" + log[0].code;
    if (lastLogKey === null) { lastLogKey = key; return; }
    const fresh = [];
    for (const e of log) { if (e.t + "|" + e.code === lastLogKey) break; fresh.push(e); }
    lastLogKey = key;
    fresh.slice(0, 3).reverse().forEach((e) => {
      if (e.code === "feedbackSaved") toast("📦 " + t("toastFeedback"), 6000);
      else if (TOAST_CODES.has(e.code)) toast(`${ICON[e.code] || "•"} ${logText(e)}`);
    });
  }

  // ------------------------------------------------------------------ main render
  function render() {
    if (!S) return;
    if (langPending && S.app.lang === langPending) langPending = null;
    const wanted = langPending || S.app.lang;
    if (wanted !== lang) { lang = wanted; applyStatic(); }
    renderChips();
    renderBanners();
    renderFilter();
    renderSlider();
    renderMatch();
    renderMap();
    renderRegions();
    renderHistory();
    renderActivity();
    if (drawerKey) renderDrawer();
    if (tipKey) { const r = S.regions.find((x) => x.key === tipKey); if (r) $("#tooltip").innerHTML = tipHtml(r); }
    if ($("#menu").classList.contains("show")) renderMenu();
    if (rulesOpenAt !== null) renderRules();
    toastNewLog();
    if (!S.app.onboarded && !obShown) { obShown = true; startOnboard(); }
  }

  function wire() {
    $("#filterInput").addEventListener("change", (e) => send({ cmd: "setFilter", value: e.target.checked }));
    $("#btnPause").addEventListener("click", () => send({ cmd: "pause", minutes: S.firewall.paused ? 0 : 30 }));
    const slider = $("#pingSlider");
    slider.addEventListener("input", () => { dragging = true; sliderValue = +slider.value; renderSlider(); renderMap(); renderRegions(); });
    slider.addEventListener("change", () => {
      send({ cmd: "setThreshold", value: +slider.value });
      S.settings.threshold = +slider.value; // optimistic until the host confirms
      dragging = false;
      render();
    });
    $("#useLatency").addEventListener("change", (e) => send({ cmd: "setUseLatency", value: e.target.checked }));
    $$("#presetSeg button").forEach((b) => b.addEventListener("click", () => send({ cmd: "setPreset", value: b.dataset.preset })));
    $$("#langSeg button").forEach((b) => b.addEventListener("click", () => {
      langPending = b.dataset.lang;
      send({ cmd: "setLang", value: langPending });
      render();
    }));
    $("#contTabs").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) { tab = b.dataset.tab; renderRegions(); } });
    $("#search").addEventListener("input", (e) => { search = e.target.value; renderRegions(); });
    $("#regionList").addEventListener("click", (e) => { const row = e.target.closest(".rrow"); if (row) openDrawer(row.dataset.key); });
    $("#drawerBackdrop").addEventListener("click", closeDrawer);
    $("#btnFeedback").addEventListener("click", () => send({ cmd: "exportFeedback" }));
    $("#btnDonate").addEventListener("click", () => send({ cmd: "openDonate" }));
    $("#btnMenu").addEventListener("click", (e) => { e.stopPropagation(); toggleMenu(); });
    document.addEventListener("click", (e) => { if (!e.target.closest("#menu") && !e.target.closest("#btnMenu")) toggleMenu(false); });
    $("#menu").addEventListener("click", (e) => {
      const ex = e.target.closest("button[data-exit]");
      if (ex) { e.stopPropagation(); S.settings.onExit = ex.dataset.exit; send({ cmd: "setOnExit", value: ex.dataset.exit }); renderMenu(); return; }
      const b = e.target.closest("button[data-act]");
      if (!b) return;
      const act = b.dataset.act;
      toggleMenu(false);
      if (act === "refresh") send({ cmd: "refreshFeeds" });
      else if (act === "notify") send({ cmd: "setNotify", value: !S.app.notify });
      else if (act === "tour") startOnboard();
      else if (act === "demo") send({ cmd: "openDemo" });
      else if (act === "folder") send({ cmd: "openDataFolder" });
      else if (act === "rules") openRules();
      else if (act === "donate") send({ cmd: "openDonate" });
      else if (act === "reset") confirmBox(t("confirmResetTitle"), t("confirmResetText"), t("reset"), () => send({ cmd: "resetStats" }));
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { closeDrawer(); toggleMenu(false); $("#confirm").classList.remove("show"); closeRules(); }
    });
    // 1 s local refresh for timers ("ago", pause countdown, match clock)
    // #1: nothing to draw while the window is hidden (tray/minimized); catch up as soon as it is shown again
    setInterval(() => { if (S && !document.hidden) { renderFilter(); renderMatch(); renderChips(); } }, 1000);
    document.addEventListener("visibilitychange", () => { if (S && !document.hidden) render(); });
  }

  // ------------------------------------------------------------------ boot
  applyStatic();
  initMap();
  wire();
  bridge.on((state) => { S = state; render(); });
  send({ cmd: "ready" });
  window.LL_DEBUG = { get state() { return S; }, render, setView, openDrawer };
})();
