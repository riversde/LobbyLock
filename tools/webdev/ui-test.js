// Headless UI check: loads the dev site, exercises every control, fails on any JS error.
// Usage: NODE_PATH=<dir with playwright> node ui-test.js <site/index.html> <screenshot dir>
const { chromium } = require("playwright");
const path = require("path");
const fs = require("fs");

(async () => {
  const [, , page0, outDir] = process.argv;
  fs.mkdirSync(outDir, { recursive: true });
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push("pageerror: " + e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push("console: " + m.text()); });
  let fails = 0;
  const check = (name, ok, detail) => { console.log((ok ? "PASS " : "FAIL ") + name + (ok || !detail ? "" : "  -> " + detail)); if (!ok) fails++; };
  const shot = (n) => page.screenshot({ path: path.join(outDir, n + ".png") });
  // geometry checks: no card overlaps, no clipped card content, key controls clickable
  async function layoutCheck(label) {
    const r = await page.evaluate(() => {
      const cards = Array.from(document.querySelectorAll(".card"));
      const name = (c) => c.id || c.className;
      const ov = [];
      for (let i = 0; i < cards.length; i++) for (let j = i + 1; j < cards.length; j++) {
        const a = cards[i].getBoundingClientRect(), b = cards[j].getBoundingClientRect();
        if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1) ov.push(name(cards[i]) + "/" + name(cards[j]));
      }
      const clipped = cards.filter((c) => c.scrollHeight > c.clientHeight + 2 || c.scrollWidth > c.clientWidth + 2).map(name);
      const hit = (sel) => {
        const el = document.querySelector(sel); el.scrollIntoView({ block: "nearest" });
        const b = el.getBoundingClientRect(); const top = document.elementFromPoint(b.x + b.width / 2, b.y + b.height / 2);
        return top === el || el.contains(top);
      };
      const blocked = ["#btnPause", "#pingSlider", "#filterSwitch .track", "#btnFeedback", "#search", "#presetSeg button"].filter((s) => !hit(s));
      document.querySelector(".grid").scrollTop = 0;
      return { ov, clipped, blocked, hscroll: document.querySelector(".grid").scrollWidth > document.querySelector(".grid").clientWidth };
    });
    check(`layout ${label}: no overlapping cards`, r.ov.length === 0, r.ov.join(", "));
    check(`layout ${label}: no clipped cards`, r.clipped.length === 0, r.clipped.join(", "));
    check(`layout ${label}: controls clickable`, r.blocked.length === 0, r.blocked.join(", "));
    check(`layout ${label}: no horizontal scroll`, !r.hscroll);
  }

  await page.goto("file://" + page0);
  await page.waitForTimeout(600);
  const counts = await page.evaluate(() => ({
    rows: document.querySelectorAll(".rrow").length, dots: document.querySelectorAll(".dc").length,
    filter: document.querySelector("#filterState").textContent, chipFw: document.querySelector("#chipFw .txt").textContent,
    match: !!document.querySelector(".live-badge"), history: document.querySelectorAll(".hrow").length,
    activity: document.querySelectorAll(".arow").length, banners: document.querySelectorAll(".banner").length,
    ping: document.querySelector("#pingValue").textContent,
  }));
  check("ui: 64 region rows (hidden preset regions not listed)", counts.rows === 64, JSON.stringify(counts));
  check("ui: 64 map dots", counts.dots === 64, counts.dots);
  check("ui: filter shows ON", counts.filter === "ON", counts.filter);
  check("ui: live match card", counts.match);
  check("ui: history rows", counts.history >= 1, counts.history);
  check("ui: activity rows", counts.activity >= 3, counts.activity);
  check("ui: demo banner", counts.banners >= 1);
  await layoutCheck("1440x900");
  await shot("01-main");

  // slider drag -> live preview recolours map and list, then sends setThreshold
  const before = await page.evaluate(() => document.querySelectorAll(".dc.blocked").length);
  await page.evaluate(() => { const s = document.querySelector("#pingSlider"); s.value = 60; s.dispatchEvent(new Event("input")); });
  await page.waitForTimeout(100);
  const during = await page.evaluate(() => ({ blocked: document.querySelectorAll(".dc.blocked").length, ping: document.querySelector("#pingValue").textContent }));
  check("ui: drag preview blocks more", during.blocked > before && during.ping === "60", JSON.stringify({ before, during }));
  await shot("02-slider-60");
  await page.evaluate(() => document.querySelector("#pingSlider").dispatchEvent(new Event("change")));
  await page.waitForTimeout(200);
  const sent = await page.evaluate(() => window.LL_SENT.map((x) => x.cmd));
  check("ui: setThreshold sent", sent.includes("setThreshold"), sent.join(","));

  // region drawer via list click
  await page.click(".rrow");
  await page.waitForTimeout(400);
  check("ui: drawer opens", await page.evaluate(() => document.querySelector("#drawer").classList.contains("show")));
  await shot("03-drawer");
  await page.click("#ovSeg button[data-ov=block]");
  await page.waitForTimeout(200);
  check("ui: override sent + reflected", await page.evaluate(() => window.LL_SENT.some((x) => x.cmd === "setOverride" && x.mode === "block") && document.querySelector("#ovSeg button[data-ov=block]").classList.contains("on")));
  await page.keyboard.press("Escape");
  await page.waitForTimeout(300);
  check("ui: Esc closes drawer", await page.evaluate(() => !document.querySelector("#drawer").classList.contains("show")));

  // issue #1 (GPU): no endless animation and no backdrop blur anywhere in the styles; reduced-motion turns them off
  // (file:// stylesheets can't be read from the page, so the CSS text is read from disk next to the page)
  const cssText = require("fs").readFileSync(require("path").join(require("path").dirname(process.argv[2]), "app.css"), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "");
  const anim = await page.evaluate(() => {
    const radar = document.querySelector(".radar");
    return { it: radar ? getComputedStyle(radar, "::after").animationIterationCount : "none" };
  });
  anim.bad = (cssText.match(/[^;{}]*(infinite|backdrop-filter)[^;{}]*/g) || []).map((s) => s.trim());
  anim.reduced = /@media\s*\(prefers-reduced-motion:\s*reduce\)/.test(cssText);
  check("ui: no endless animations or backdrop blur (issue #1)", anim.bad.length === 0 && anim.reduced && anim.it !== "infinite", JSON.stringify(anim));
  // #1 review: the waiting radar is not rebuilt (and its spin restarted) when its text changes
  const hadMatch = await page.evaluate(() => !!window.LL_DEBUG.state.match);
  if (hadMatch) { await page.evaluate(() => window.LL_MOCK.endMatch()); await page.waitForTimeout(200); }
  const keep = await page.evaluate(() => {
    const S = window.LL_DEBUG.state;
    if (S.match) return { skipped: "match" };
    const before = document.querySelector("#cardMatch .radar");
    const textBefore = document.querySelector("#cardMatch .wait-body").textContent;
    S.game.running = true;
    S.sweeps.last = { time: new Date(Date.now() - 7200000).toISOString(), replied: 3, probed: 9 };
    window.LL_DEBUG.render();
    const after = document.querySelector("#cardMatch .radar");
    return { same: before !== null && before === after, changed: document.querySelector("#cardMatch .wait-body").textContent !== textBefore };
  });
  check("ui: waiting radar kept when its text changes (issue #1)", keep.same === true && keep.changed === true, JSON.stringify(keep));

  // v0.2.9 re-test: an old result just over the limit is allowed and explained; the slider preview mirrors the rule
  const rt = await page.evaluate(() => {
    const skip = new Set(window.LL_SENT.filter((x) => x.cmd === "setOverride").map((x) => x.key));
    if (window.LL_MOCK_STATE.match) skip.add(window.LL_MOCK_STATE.match.key);
    const r = window.LL_MOCK_STATE.regions.find((x) => x.ms !== null && x.override === "auto" && x.continent === "NA" && !skip.has(x.key));
    // the limit in use now (an earlier step moved the slider), not the initial one
    return { key: r.key, limit: Number(document.querySelector("#pingSlider").value), margin: window.LL_MOCK_STATE.settings.retestMarginMs };
  });
  await page.evaluate((a) => window.LL_MOCK.makeStale(a.key, a.limit + 10), rt);
  await page.waitForTimeout(200);
  const rowSel = (k) => `.rrow[data-key="${k}"] .sdot`;
  const dotStatus = async () => page.evaluate((sel) => { const d = document.querySelector(sel); return d ? [...d.classList].find((c) => ["allowed", "blocked", "deferred", "unmeasured"].includes(c)) : "missing"; }, rowSel(rt.key));
  const s1 = await dotStatus();
  await page.click(`.rrow[data-key="${rt.key}"]`);
  await page.waitForTimeout(400);
  const drawerTxt = await page.evaluate(() => document.querySelector("#drawer").textContent);
  check("ui: re-test region allowed and explained", s1 === "allowed" && drawerTxt.includes("Re-testing") && rt.margin === 25, JSON.stringify({ s1, rt, d: drawerTxt.slice(0, 80) }));
  await page.keyboard.press("Escape");
  await page.waitForTimeout(300);
  const drag = async (v) => { await page.evaluate((x) => { const s = document.querySelector("#pingSlider"); s.value = x; s.dispatchEvent(new Event("input")); }, v); await page.waitForTimeout(100); return dotStatus(); };
  const inMargin = await drag(rt.limit - 5);      // result = limit+10 -> 15 over the new limit: still re-tested
  const outMargin = await drag(rt.limit - 20);    // 30 over: outside the 25 ms margin -> blocked
  const under = await drag(rt.limit + 15);        // under the limit: allowed on latency
  await page.evaluate((v) => { const s = document.querySelector("#pingSlider"); s.value = v; s.dispatchEvent(new Event("input")); s.dispatchEvent(new Event("change")); }, rt.limit);
  await page.waitForTimeout(250);
  check("ui: slider preview follows the re-test margin", inMargin === "allowed" && outMargin === "blocked" && under === "allowed", JSON.stringify({ inMargin, outMargin, under }));

  // review v0.2.9 R3-01: a FRESH measured region outside the region rule, with "Use measured ping" off, is blocked by
  // the region rule and must not be described as expired (English and Spanish); expired wording only for stale results
  const prevPreset = await page.evaluate(() => window.LL_MOCK_STATE.settings.preset);
  const pr = await page.evaluate(() => {
    const r = window.LL_MOCK_STATE.regions.find((x) => x.ms !== null && !x.stale && x.override === "auto" && x.continent === "EU");
    window.LL_MOCK.send({ cmd: "setPreset", value: "na" });
    window.LL_MOCK.send({ cmd: "setUseLatency", value: false });
    return r.key;
  });
  const drawerFor = async (key) => {
    await page.click("#contTabs button[data-tab=ALL]").catch(() => {});
    await page.evaluate(() => { const q = document.querySelector("#regionSearch"); if (q) { q.value = ""; q.dispatchEvent(new Event("input")); } });
    await page.waitForTimeout(150);
    await page.click(`.rrow[data-key="${key}"]`);
    await page.waitForTimeout(350);
    const txt = await page.evaluate(() => document.querySelector("#drawer").textContent);
    await page.keyboard.press("Escape");
    await page.waitForTimeout(250);
    return txt;
  };
  const offEn = await drawerFor(pr);
  await page.click("#langSeg button[data-lang=es]");
  await page.waitForTimeout(200);
  const offEs = await drawerFor(pr);
  await page.click("#langSeg button[data-lang=en]");
  await page.waitForTimeout(200);
  check("ui: measured ping off: region-rule reason not called expired (en + es)",
    offEn.includes("is not used because") && !offEn.includes("earlier session") && offEs.includes("no se usa porque") && !offEs.includes("sesión anterior"),
    JSON.stringify({ en: offEn.slice(0, 160), es: offEs.slice(0, 160) }));
  await page.evaluate(() => window.LL_MOCK.send({ cmd: "setUseLatency", value: true }));
  // expired and just over the limit, outside the region rule: the region rule decides (Planner: re-test -> preset)
  await page.evaluate((a) => window.LL_MOCK.makeStale(a.k, a.ms), { k: pr, ms: rt.limit + 10 });
  await page.waitForTimeout(200);
  const oldEn = await drawerFor(pr);
  check("ui: expired result decided by the region rule says so", oldEn.includes("earlier session") && !oldEn.includes("Not measured yet"), oldEn.slice(0, 160));
  await page.evaluate((p) => window.LL_MOCK.send({ cmd: "setPreset", value: p }), prevPreset);
  await page.waitForTimeout(150);

  // map dot tooltip + click
  const dot = await page.$(".dc.allowed");
  await dot.hover();
  await page.waitForTimeout(200);
  check("ui: map tooltip", await page.evaluate(() => document.querySelector("#tooltip").classList.contains("show")));
  await shot("04-tooltip");
  await page.click("#viewSeg button[data-view=americas]");
  await page.waitForTimeout(600);
  check("ui: zoom to Americas", await page.evaluate(() => document.querySelector("#map").getAttribute("viewBox").startsWith("40")));
  await shot("05-americas");

  // continent tab + search
  await page.click("#contTabs button[data-tab=EU]");
  await page.waitForTimeout(100);
  const eu = await page.evaluate(() => document.querySelectorAll(".rrow").length);
  check("ui: Europe tab filters", eu > 5 && eu < 62, eu);
  await page.click("#contTabs button[data-tab=ALL]");
  await page.fill("#search", "miami");
  await page.waitForTimeout(100);
  check("ui: search", (await page.evaluate(() => document.querySelectorAll(".rrow").length)) >= 1);
  await page.fill("#search", "");

  // pause + filter toggle
  await page.click("#btnPause");
  await page.waitForTimeout(250);
  check("ui: paused state", (await page.evaluate(() => document.querySelector("#filterState").textContent)) === "PAUSED");
  await shot("06-paused");
  await page.click("#btnPause");
  await page.click("#filterSwitch .track");
  await page.waitForTimeout(250);
  check("ui: filter off", (await page.evaluate(() => document.querySelector("#filterState").textContent)) === "OFF");
  await page.click("#filterSwitch .track");
  await page.waitForTimeout(250);

  // menu
  await page.click("#btnMenu");
  await page.waitForTimeout(250);
  check("ui: menu opens", await page.evaluate(() => document.querySelector("#menu").classList.contains("show")));
  await shot("07-menu");
  // exit setting (default: turn blocking off) + firewall rules dialog
  check("ui: exit setting shows default 'disable'", await page.evaluate(() => document.querySelector("#exitSeg button.on")?.dataset.exit === "disable"));
  await page.click("#exitSeg button[data-exit=keep]");
  await page.waitForTimeout(200);
  check("ui: exit setting sent + reflected", await page.evaluate(() => window.LL_SENT.some((x) => x.cmd === "setOnExit" && x.value === "keep")
    && document.querySelector("#exitSeg button.on")?.dataset.exit === "keep" && document.querySelector("#menu").classList.contains("show")));
  await page.click("#exitSeg button[data-exit=disable]");
  await page.click("#menu button[data-act=rules]");
  await page.waitForTimeout(300);
  const rd = await page.evaluate(() => ({ open: document.querySelector("#rulesDlg").classList.contains("show"),
    rows: document.querySelectorAll("#rulesDlg .rule-row").length, sent: window.LL_SENT.some((x) => x.cmd === "listRules"),
    text: document.querySelector("#rulesDlg").textContent }));
  check("ui: rules dialog lists block + monitor rules", rd.open && rd.sent && rd.rows >= 2 && rd.text.includes("Outbound") && rd.text.includes("Turn blocking off"), JSON.stringify({ ...rd, text: rd.text.slice(0, 120) }));
  await shot("07b-rules");
  const re = await page.evaluate(() => { const d = document.querySelector("#rulesDlg");
    return { warn: d.querySelector(".rule-err")?.textContent || "", injected: !!d.querySelector(".rule-err b"), unknown: d.textContent.includes("State unknown") }; });
  const agg = await page.evaluate(() => { const d = document.querySelector("#rulesDlg"); const rows = [...d.querySelectorAll(".rule-row")];
    const unk = rows.find((r) => r.querySelector(".rule-name").textContent === "?");
    return { banner: d.querySelector(".banner.amber")?.textContent || "", tail: d.textContent.includes("2 other firewall rule"),
             unkPill: unk ? unk.querySelector(".pill").textContent : "" }; });
  check("ui: unverified/unreadable rules shown as separate warnings", agg.banner.includes("1 rule(s) named like LobbyLock") && agg.tail, JSON.stringify(agg));
  check("ui: unknown direction/action rendered neutrally", agg.unkPill.trim() === "? · ?", agg.unkPill);
  check("ui: per-rule read error shown, escaped, state unknown", re.warn.includes("Access denied") && !re.injected && re.unknown, JSON.stringify(re));
  await page.click("#rulesOpenFw");
  check("ui: open Windows Firewall sent", await page.evaluate(() => window.LL_SENT.some((x) => x.cmd === "openFirewall")));
  await page.click("#rulesClose");
  await page.waitForTimeout(200);
  check("ui: rules dialog closes", await page.evaluate(() => !document.querySelector("#rulesDlg").classList.contains("show")));
  await page.click("#btnMenu");
  await page.waitForTimeout(250);
  await page.click("#menu button[data-act=reset]");
  await page.waitForTimeout(250);
  check("ui: reset asks to confirm", await page.evaluate(() => document.querySelector("#confirm").classList.contains("show")));
  await page.click("#cfNo");

  // Spanish
  await page.click("#langSeg button[data-lang=es]");
  await page.waitForTimeout(300);
  const es = await page.evaluate(() => ({ t: document.querySelector("#filterState").textContent, map: document.querySelector(".map-card .card-title").textContent }));
  check("ui: Spanish", es.t === "ACTIVO" && es.map.includes("Datacenters"), JSON.stringify(es));
  await shot("08-spanish");
  await page.click("#langSeg button[data-lang=en]");

  // donate: one menu entry, sends only the fixed host command (no URL from the page), menu closes
  await page.click("#btnMenu");
  await page.waitForTimeout(200);
  check("ui: menu has the Support LobbyLock entry", await page.evaluate(() => /Buy Me a Coffee/.test(document.querySelector("#menu button[data-act=donate]")?.textContent || "")));
  check("ui: donate entry shows the Buy Me a Coffee cup (local image, loaded)", await page.evaluate(() => {
    const i = document.querySelector("#menu button[data-act=donate] img.bmc-ico");
    return !!i && i.complete && i.naturalWidth > 0 && new URL(i.src).pathname.endsWith("/bmc-cup.png") && Math.round(i.getBoundingClientRect().width) === 16;
  }));
  // reachable: the entry is the topmost element at its own centre once scrolled into view (not covered or clipped)
  check("ui: donate entry is visible and clickable", await page.evaluate(() => {
    const b = document.querySelector("#menu button[data-act=donate]");
    b.scrollIntoView({ block: "nearest" });
    const r = b.getBoundingClientRect();
    return r.height > 10 && r.bottom <= innerHeight && document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)?.closest("button") === b;
  }));
  await page.click("#menu button[data-act=donate]");
  await page.waitForTimeout(150);
  check("ui: donate sends openDonate only, no URL, menu closes", await page.evaluate(() => {
    const d = window.LL_SENT.filter((x) => x.cmd === "openDonate");
    return d.length === 1 && Object.keys(d[0]).length === 1 && !document.querySelector("#menu").classList.contains("show");
  }));

  // header "Buy me a coffee" pill: right of the Filter chip, same row, visible, clickable, sends only openDonate
  check("ui: header coffee button sits right of the Filter chip, same row, visible", await page.evaluate(() => {
    const b = document.querySelector("#btnDonate"), fw = document.querySelector("#chipFw");
    if (!b || !fw) return false;
    const r = b.getBoundingClientRect(), f = fw.getBoundingClientRect();
    const cup = b.querySelector("img");
    return r.left >= f.right && Math.abs((r.top + r.bottom) / 2 - (f.top + f.bottom) / 2) < 4 && r.height > 20
      && document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2)?.closest("button") === b
      && /Buy me a coffee/.test(b.textContent) && cup.complete && cup.naturalWidth > 0;
  }));
  const sentBefore = await page.evaluate(() => window.LL_SENT.length);
  await page.click("#btnDonate");
  await page.waitForTimeout(150);
  check("ui: header coffee button sends exactly one message, {cmd:openDonate}", await page.evaluate((n) => {
    const delta = window.LL_SENT.slice(n);
    return JSON.stringify(delta) === JSON.stringify([{ cmd: "openDonate" }]);
  }, sentBefore));
  await page.screenshot({ path: path.join(outDir, "12-header-coffee.png"), clip: { x: 0, y: 0, width: 1400, height: 70 } });

  // feedback toast
  await page.click("#btnFeedback");
  await page.waitForTimeout(400);
  check("ui: feedback toast", await page.evaluate(() => document.querySelector("#toasts").textContent.includes("Desktop")));
  // private names/locations come from a file outside the repo ($LL_PRIVATE_TERMS); without it the check is skipped
  const termsFile = process.env.LL_PRIVATE_TERMS || "/root/build/lobbylock-tools/private-terms.txt";
  if (fs.existsSync(termsFile)) {
    const terms = fs.readFileSync(termsFile, "utf8").split(/\r?\n/).map((s) => s.trim().toLowerCase()).filter(Boolean);
    const text = (await page.evaluate(() => JSON.stringify(window.LL_I18N) + document.body.textContent)).toLowerCase();
    check("ui: no private names or locations in any UI text", terms.length > 0 && !terms.some((t) => text.includes(t)));
  } else {
    console.log("SKIP ui: private-terms file not found (" + termsFile + ")");
  }

  // sweep ripple + match end
  await page.evaluate(() => window.LL_MOCK.sweep());
  await page.waitForTimeout(700);
  check("ui: ping wave ripples", (await page.evaluate(() => document.querySelectorAll(".ripple").length)) > 0);
  await page.evaluate(() => window.LL_MOCK.endMatch());
  await page.waitForTimeout(300);
  check("ui: waiting card after match", await page.evaluate(() => !!document.querySelector(".waiting-title")));
  await shot("09-between-matches");

  // first run: onboarding
  await page.evaluate(() => window.LL_MOCK.fresh());
  await page.reload();
  await page.evaluate(() => window.LL_MOCK && window.LL_MOCK.fresh());
  await page.waitForTimeout(500);
  check("ui: onboarding shows on first run", await page.evaluate(() => document.querySelector("#onboard").classList.contains("show")));
  await shot("10-onboard-1");
  await page.click("#obNext"); await page.waitForTimeout(150);
  await page.click("#obNext"); await page.waitForTimeout(150);
  await shot("11-onboard-3");
  await page.click(".ob-choice button[data-p=na]");
  await page.click("#obNext");
  await page.waitForTimeout(300);
  const ob = await page.evaluate(() => window.LL_SENT.map((x) => x.cmd + (x.value !== undefined ? ":" + x.value : "")));
  check("ui: onboarding sends preset, filter, done", ob.includes("setPreset:na") && ob.includes("finishOnboarding"), ob.slice(-5).join(","));
  await shot("12-fresh-no-data");

  // other window sizes (Spanish = longest strings)
  await page.click("#langSeg button[data-lang=es]").catch(() => {});
  for (const [w, h] of [[1920, 1080], [1280, 720], [1100, 760], [1040, 700]]) {
    await page.setViewportSize({ width: w, height: h });
    await page.waitForTimeout(300);
    await layoutCheck(`${w}x${h} es`);
    await shot(`13-${w}x${h}`);
  }

  check("ui: no JS errors", errors.length === 0, errors.join(" | "));
  await browser.close();
  console.log(fails === 0 ? "UI ALL PASSED" : `UI FAILED (${fails})`);
  process.exit(fails);
})();
