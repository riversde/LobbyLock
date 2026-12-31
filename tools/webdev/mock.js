// Dev-only stand-in for the WebView2 host: serves LL_MOCK_STATE and applies commands locally.
(() => {
  const S = JSON.parse(JSON.stringify(window.LL_MOCK_STATE));
  const listeners = [];
  const sent = (window.LL_SENT = []);
  const keeps = (p, c) => (p === "na" ? c === "NA" : p === "americas" ? c === "NA" || c === "SA" : p === "eu" ? c === "EU" || c === "ME" : true);
  function replan() {
    let blocked = 0, allowed = 0, unmeasured = 0;
    for (const r of S.regions) {
      let st, reason;
      if (r.override === "allow") { st = "allowed"; reason = "override"; }
      else if (r.override === "block") { st = "blocked"; reason = "override"; }
      else if (S.settings.useLatency && r.ms !== null && !(r.stale && r.ms >= S.settings.threshold && r.ms < S.settings.threshold + (S.settings.retestMarginMs || 0))) { st = r.ms >= S.settings.threshold ? "blocked" : "allowed"; reason = "latency"; }
      else if (!keeps(S.settings.preset, r.continent)) { st = "blocked"; reason = "preset"; }
      else if (S.settings.useLatency && r.ms !== null) { st = "allowed"; reason = "retest"; }
      else if (r.ms !== null) { st = "allowed"; reason = "latency"; }
      else { st = "unmeasured"; reason = "none"; }
      if (st === "blocked" && S.match && S.match.key === r.key) { st = "deferred"; reason = "match"; }
      r.status = st; r.reason = reason;
      if (st === "blocked") blocked++; else if (st === "allowed") allowed++; else if (st === "unmeasured") unmeasured++;
    }
    S.counts.blocked = blocked; S.counts.allowed = allowed; S.counts.unmeasured = unmeasured;
    S.counts.deferred = S.regions.filter((r) => r.status === "deferred").length;
    S.counts.planRanges = blocked * 37;
    S.firewall.rules = S.firewall.filterOn ? Math.ceil(S.counts.planRanges / 500) : 0;
  }
  function log(code, args) { S.log.unshift({ t: new Date().toISOString(), code, args: args || {} }); }
  function emit() { const copy = JSON.parse(JSON.stringify(S)); listeners.forEach((fn) => fn(copy)); }
  window.LL_MOCK = {
    on: (fn) => listeners.push(fn),
    send: (o) => {
      sent.push(o);
      switch (o.cmd) {
        case "ready": break;
        case "setThreshold": S.settings.threshold = o.value; break;
        case "setUseLatency": S.settings.useLatency = o.value; break;
        case "setPreset": S.settings.preset = o.value; break;
        case "setOverride": { const r = S.regions.find((x) => x.key === o.key); if (r) r.override = o.mode; break; }
        case "setFilter": S.firewall.filterOn = o.value; S.firewall.paused = false; log(o.value ? "filterOn" : "filterOff"); break;
        case "pause": S.firewall.paused = o.minutes > 0; S.firewall.pauseUntil = o.minutes > 0 ? new Date(Date.now() + o.minutes * 60000).toISOString() : null; log(o.minutes > 0 ? "paused" : "resumed", { minutes: o.minutes }); break;
        case "setLang": S.app.lang = o.value; break;
        case "setNotify": S.app.notify = o.value; break;
        case "finishOnboarding": S.app.onboarded = true; break;
        case "setOnExit": S.settings.onExit = o.value; break;
        case "listRules": {
          const rules = [];
          for (let i = 0; i < S.firewall.rules; i++) rules.push({ name: `LobbyLock - block far game servers ${i + 1}/${S.firewall.rules}`, direction: "out", action: "block", enabled: !S.firewall.paused, protocol: "UDP", program: "D:\\Games\\Call of Duty\\Content\\cod.exe", localPorts: null, ranges: 500 });
          rules.push({ name: "LobbyLock - block far game servers 9/9", direction: "out", action: "block", enabled: false, protocol: "?", program: null, localPorts: null, ranges: 0, error: "<b>Access denied</b> (0x80070005)" });
          rules.push({ name: "LobbyLock - packet monitor (inbound to LobbyLock.exe)", direction: "in", action: "allow", enabled: true, protocol: "Any", program: "C:\\Tools\\LobbyLock.exe", localPorts: null, ranges: 0 });
          rules.push({ name: "?", direction: "?", action: "?", enabled: false, protocol: "?", program: null, localPorts: null, ranges: 0, error: "group unreadable" });
          S.firewallRules = { time: new Date().toISOString(), error: null, rules, unreadable: 2, unverified: 1 };
          break;
        }
        case "resetStats": S.regions.forEach((r) => { r.ms = null; r.recent = []; r.sweeps = 0; }); S.history = []; log("statsReset"); break;
        case "exportFeedback": log("feedbackSaved", { path: "C:\\Users\\you\\Desktop\\LobbyLock-feedback.zip" }); break;
        case "refreshFeeds": log("feedsUpdated", { regions: 159 }); break;
      }
      replan();
      setTimeout(emit, 30);
    },
    sweep: () => { S.sweeps.count++; S.sweeps.last = { time: new Date().toISOString(), probed: 62, replied: 17, unknown: 0 }; log("sweep", { probed: 62, replied: 17, best: "Miami", bestMs: 51.2 }); emit(); },
    endMatch: () => { S.match = null; replan(); emit(); },
    // v0.2.9: make one region's result old and just over the limit (re-test rule)
    makeStale: (key, ms) => { const r = S.regions.find((x) => x.key === key); r.stale = true; r.ms = ms; r.recent = [ms, ms, ms]; replan(); emit(); },
    fresh: () => { S.app.onboarded = false; S.regions.forEach((r) => { r.ms = null; r.recent = []; }); S.match = null; S.history = []; S.sweeps = { count: 0, last: null }; S.game.running = true; replan(); emit(); },
  };
  replan();
  setTimeout(emit, 50);
})();
