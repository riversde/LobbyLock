using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace LobbyLock.Core
{
    public sealed class UiLogEntry
    {
        [JsonPropertyName("t")] public DateTime TimeUtc { get; set; }
        [JsonPropertyName("code")] public string Code { get; set; } = "";
        [JsonPropertyName("args")] public Dictionary<string, object?> Args { get; set; } = new();
    }

    /// <summary>
    /// The whole app minus the OS: settings, measurement engine, block plan, firewall reconciliation,
    /// state for the UI and command handling. The Windows host supplies the firewall, game detector,
    /// captured packets and a 1-second Tick. Everything here runs on Linux in tests.
    /// </summary>
    public sealed class AppController
    {
        public const int DebounceMs = 1200;
        public const int GameScanEveryMs = 3000;
        public const int FirewallStatusEveryMs = 5000;
        public const int SaveEveryMs = 30000;
        public static readonly ushort[] DefaultGamePorts = { 3074, 3075, 3076 };

        private readonly Store _store;
        private readonly FileLog _log;
        private readonly IFirewall _firewall;
        private readonly IGameDetector? _detector;
        private readonly Func<long> _clock;
        private readonly Func<DateTime> _utcNow;
        private readonly QosEngine _engine;
        /// <summary>Issue #013 diagnostic: small UDP to known COD server ranges on any port, logged only.</summary>
        internal SweepDiagnostics Diagnostics { get; }
        private int _diagErrors;
        private readonly PersistedState _state;
        private readonly LinkedList<UiLogEntry> _uiLog = new();
        private readonly DemoTraffic? _demo;
        private readonly MemoryFirewall? _demoFirewall;

        private volatile HashSet<ushort> _gamePorts = new(DefaultGamePorts);
        private GameInfo? _game;
        private FirewallStatus _fwStatus = new();
        private BlockPlan? _plan;
        private string? _appliedScope;
        private bool? _appliedEnabled;
        private DateTime? _lastApplyUtc;
        private int _appliedRegions, _appliedRanges;
        // ---- Observation gate (reviews v0.1.4 + v0.1.5) ----------------------------------------------------------
        // An ENABLED rule may only be written or enabled when LobbyLock can see what the game is doing:
        //   * the game is confirmed absent (two clean scans in a row), or
        //   * the packet monitor has been running WITHOUT interruption for ObserveMs (a fresh window after every failure).
        // A failed process scan is "unknown", never "closed". While gated, changes are coalesced and recomputed when it
        // opens. Removing (filter off) and disabling (pause) are never gated. On top of the gate, every server with
        // gameplay-sized traffic in the last ProtectWindowMs is carved out of the plan (provisional protection), so a
        // match that is still being identified cannot be cut either.
        public const int ObserveMs = 15000;
        public const int ProtectWindowMs = 15000;
        public const int AbsentScansToConfirm = 2;
        public const int StartupGameGraceMs = ObserveMs; // kept for older references
        private enum GameScan { Unknown, Running, Absent }
        private GameScan _gameScan = GameScan.Unknown;
        private int _absentScans;
        private bool _starting;
        private long _observeSince = -1;
        private bool _gatePending, _gateLogged;
        /// <summary>True while enabled rules may not be written (see the observation gate above).</summary>
        public bool StartupHoldActive => GateActive(_clock());
        private bool GateActive(long now)
        {
            if (Demo) return false;
            if (_starting) return true;
            if (_gameScan == GameScan.Absent) return false;
            return _observeSince < 0 || now - _observeSince < ObserveMs;
        }
        private long _dirtyAt = -1, _lastGameScan = -1, _lastFwStatus = -1, _lastSave, _lastDemo, _lastPacketAt = -1;
        private bool _captureRunning;
        private string? _captureError;
        private RegionDb? _pendingDb;
        private int _feedsBusy;
        private string? _lastStateJson;
        private List<FirewallRuleInfo>? _ruleList;
        private int? _ruleUnreadable, _ruleUnverified;   // null = unknown (the last listing failed; review v0.2.1)
        private string? _ruleListError;
        private DateTime? _ruleListTime;

        public AppController(string dataDir, IFirewall firewall, IGameDetector? detector, string version,
                             bool demo = false, Func<long>? clockMs = null, Func<DateTime>? utcNow = null,
                             RegionDb? db = null, Func<DateTime>? bootUtc = null, string? runId = null)
        {
            RunId = runId ?? ProcessRunId;
            _bootUtc = bootUtc ?? (() => DateTime.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64));
            Version = version;
            Demo = demo;
            _clock = clockMs ?? (() => Environment.TickCount64);
            _utcNow = utcNow ?? (() => DateTime.UtcNow);
            _sessionStartUtc = _utcNow();
            _store = new Store(dataDir);
            _log = new FileLog(_store.LogDir);
            _state = _store.Load(_log.Write);
            if (demo)
            {
                _demoFirewall = firewall as MemoryFirewall ?? new MemoryFirewall();
                _firewall = _demoFirewall;
            }
            else _firewall = firewall;
            _detector = detector;
            var regionDb = db ?? RegionDb.LoadBest(_store.FeedCachePath, _log.Write);
            _engine = new QosEngine(regionDb, _utcNow);
            Diagnostics = new SweepDiagnostics(ip => _engine.Db.Lookup(ip));   // current server list, also after an update
            _engine.LoadState(_state.Stats, _state.History);
            _engine.Event += OnEngineEvent;
            if (demo) _demo = new DemoTraffic(regionDb, startMs: _clock());
            _lastSave = _lastDemo = _lastFreshnessCheck = _clock();
        }

        public string Version { get; }
        public bool Demo { get; }
        public Settings Settings => _state.Settings;
        public QosEngine Engine => _engine;
        public BlockPlan? Plan => _plan;
        public string DataDir => _store.Dir;
        public string LogPath => _log.CurrentPath;

        /// <summary>Raised with the full UI state (JSON) whenever it changed.</summary>
        public event Action<string>? StateChanged;
        /// <summary>Tray notification (title, text) in the UI language.</summary>
        public event Action<string, string>? Notify;
        /// <summary>Commands only the host can do: exportFeedback, openDataFolder, openDemo, openFirewall, openDonate.</summary>
        public event Action<string>? HostCommand;

        /// <summary>The only page "Support LobbyLock" opens. Fixed here (never taken from the UI), opened in the default
        /// browser; LobbyLock sends nothing and nothing in the app depends on a donation.</summary>
        public const string DonateUrl = "https://buymeacoffee.com/riversde";

        public void Log(string message) => _log.Write(message);

        private readonly Func<DateTime> _bootUtc;
        /// <summary>One id per process, known before any initialization, so the crash handler can tag its marker.</summary>
        public static readonly string ProcessRunId = Guid.NewGuid().ToString("N");
        public string RunId { get; }
        /// <summary>How the previous session ended (set by Start).</summary>
        public PreviousExit PreviousExit { get; private set; } = PreviousExit.Clean;

        // ================================================================== lifecycle

        public void Start()
        {
            _log.Write($"LobbyLock {Version} starting{(Demo ? " (DEMO)" : "")}; servers: {_engine.Db.Source} {_engine.Db.Generated}, " +
                       $"{_engine.Db.Regions.Count} regions, {_engine.Db.PrefixCount} prefixes; filter {(Settings.FilterOn ? "on" : "off")}");
            AddUi("start", ("version", Version), ("demo", Demo));
            var marker = Path.Combine(_store.Dir, ExitCause.CrashMarkerName);
            var seen = Path.Combine(_store.Dir, ExitCause.SeenMarkerName);
            string? mRun = null; DateTime? mUtc = null;
            if (File.Exists(marker))
            {
                string? text = null;
                try { text = File.ReadAllText(marker); } catch (Exception ex) { _log.Write("Crash marker could not be read: " + ex.Message); }
                if (ExitCause.TryParseMarker(text, out var r, out var u)) { mRun = r; mUtc = u; }
                else _log.Write("Ignored an unreadable crash marker");
                // a marker an earlier start already reported (it could not be deleted then) is not a new crash, even if
                // that start could not save its state either (review v0.1.9 F05, retained marker + failed persistence)
                string? seenRun = null;
                try { if (File.Exists(seen)) seenRun = File.ReadAllText(seen).Trim(); } catch { }
                if (mRun != null && mRun == seenRun)
                {
                    _log.Write("Ignored a crash marker that was already reported");
                    mRun = null; mUtc = null;
                }
                try
                {
                    DeleteFile(marker);   // our own one-line marker; a stale one is also ignored by its id and time
                    try { if (File.Exists(seen)) DeleteFile(seen); } catch { }
                }
                catch (Exception ex)
                {
                    _log.Write("Crash marker could not be deleted (it will be ignored next time): " + ex.Message);
                    if (mRun != null)
                    {
                        try { File.WriteAllText(seen, mRun); }
                        catch (Exception ex2) { _log.Write("Could not record the crash marker as reported: " + ex2.Message); }
                    }
                }
            }
            else
            {
                try { if (File.Exists(seen)) DeleteFile(seen); } catch { }
            }
            PreviousExit = ExitCause.Classify(_state.CleanExit, _state.RunId, _state.LastAliveUtc, _bootUtc(), mRun, mUtc);
            if (PreviousExit != PreviousExit.Clean)
            {
                string why = PreviousExit switch
                {
                    PreviousExit.Crashed => "LobbyLock stopped because of an error (fatal-error marker of that session found" +
                                            (File.Exists(Path.Combine(_store.Dir, "crash.log")) ? "; details in crash.log)" : ")"),
                    PreviousExit.NotRecordedSinceRestart => "no normal exit and no error recorded; cause unknown; Windows appears to have restarted since the last save",
                    _ => "no normal exit and no error recorded; cause unknown (for example End task in Task Manager)",
                };
                _log.Write($"Previous session: {why}. Its exit setting could not run.");
                AddUi(PreviousExit switch
                {
                    PreviousExit.Crashed => "prevCrashed",
                    PreviousExit.NotRecordedSinceRestart => "prevUnknownRestart",
                    _ => "prevUnknown",
                });
            }
            _state.RunId = RunId;
            _state.CleanExit = false;
            Save();
            RefreshFirewallStatus();
            _starting = true;               // discovery only: ScanGame may find a new exe path, but writes nothing now
            ScanGame(force: true);
            _starting = false;
            if (Demo) _observeSince = _clock();
            if (Settings.FilterOn && GateActive(_clock()))
                _log.Write(_gameScan == GameScan.Running
                    ? $"Game already running at startup: blocking waits until the packet monitor has watched it for {ObserveMs / 1000} s"
                    : "Startup: blocking waits until the game is confirmed closed or the packet monitor has watched for " + ObserveMs / 1000 + " s");
            Reconcile("startup", force: _state.AppliedFingerprint == null && Settings.FilterOn);
            if (!Demo && (_engine.Db.Source == "embedded" || FeedCacheAgeDays() > 14)) StartFeedRefresh(auto: true);
            PushState(force: true);
        }

        /// <summary>Clean exit (tray Exit, sign-out, shutdown): apply the "when LobbyLock exits" setting.
        /// Returns what happened to the block rules: none | kept | disabled | removed | failed.</summary>
        public string Shutdown()
        {
            lock (_opGate)
            {
                if (_stopped) return "already";   // once only, whichever path (tray Exit, session end, close) comes first
                _stopped = true;
                return ShutdownCore();
            }
        }

        private string ShutdownCore()
        {
            string result = "none";
            if (Settings.FilterOn && !Demo)
            {
                try
                {
                    switch (Settings.OnExit)
                    {
                        case ExitModes.Keep:
                            result = "kept";
                            break;
                        case ExitModes.Remove:
                            _firewall.RemoveBlockRules();
                            _state.AppliedFingerprint = null; // recreate at next start
                            result = "removed";
                            break;
                        default:
                            _firewall.SetBlockRulesEnabled(false); // next start re-enables them (scope is re-applied)
                            result = "disabled";
                            break;
                    }
                }
                catch (FirewallVerificationException ex)
                {
                    // the change ran but could not be read back completely: never claim it is confirmed
                    _log.Write("Exit setting applied but NOT verified: " + ex.Message);
                    result = Settings.OnExit == ExitModes.Remove ? "removed-unverified" : "disabled-unverified";
                }
                catch (Exception ex)
                {
                    _log.Write("Exit setting could not be applied: " + ex.Message);
                    result = "failed";
                }
            }
            _state.CleanExit = true;
            Save();
            _log.Write("LobbyLock stopping; block rules " + result + " (exit setting: " + Settings.OnExit + ")");
            return result;
        }

        // Tick/commands run on the UI thread; Shutdown may come from the Windows session-end thread.
        private readonly object _opGate = new();
        private bool _stopped;
        public bool Stopped { get { lock (_opGate) return _stopped; } }

        /// <summary>Host calls this about once per second on the UI thread.</summary>
        public void Tick()
        {
            lock (_opGate)
            {
                if (_stopped) return;
                TickCore();
            }
        }

        /// <summary>A tick arriving this much later than the previous one means sleep/hibernate or a long stall.</summary>
        public const int TickGapMs = 10000;
        private long _lastTickAt = -1;

        /// <summary>Sleep/resume or a long stall: the game may have started or changed while nothing was watched. Restart
        /// the observation window and forget "absent" before any restrictive write (review v0.1.9).</summary>
        public void NotifyResume(string why)
        {
            _observeSince = _captureRunning && _captureError == null ? _clock() : -1;
            if (_gameScan == GameScan.Absent) _gameScan = GameScan.Unknown;
            _absentScans = 0;
            _log.Write($"Observation restarts ({why})");
        }

        /// <summary>A sampling gap (sleep, resume, a stall) restarts observation. Checked by every tick AND before every
        /// restrictive write, so a command that reconciles before the first post-wake tick cannot use the old window
        /// (review v0.1.9 F06).</summary>
        private bool CheckSamplingGap(long now)
        {
            // before the first-ever tick the observation start is the baseline (review: gap before the first tick)
            long last = _lastTickAt >= 0 ? _lastTickAt : _observeSince;
            if (last < 0 || now - last <= TickGapMs || Demo) return false;
            NotifyResume($"no sampling for {(now - last) / 1000} s: sleep, resume or a stall");
            _lastTickAt = now;   // the gap is handled once; the next tick does not report it again
            return true;
        }

        private void TickCore()
        {
            long now = _clock();
            CheckSamplingGap(now);
            _lastTickAt = now;
            var db = Interlocked.Exchange(ref _pendingDb, null);
            if (db != null)
            {
                _engine.SetDb(db);
                MarkDirty(now);
            }
            if (_demo != null)
            {
                _demo.Advance(_lastDemo, now, ip => _demoFirewall!.Blocks(ip), (t, o, ip, len) =>
                {
                    _lastPacketAt = t;
                    _engine.OnPacket(t, o, ip, len);
                });
                _lastDemo = now;
                _captureRunning = true;
            }
            _engine.Tick(now);
            if (now - _lastGameScan >= GameScanEveryMs) ScanGame(force: false);
            // protection set changed (a server started or stopped gameplay traffic): recompute so a new one is carved out
            // at once and an old one is blocked again after its window (match ended)
            if (_plan != null && Settings.FilterOn)
            {
                var prot = ProtectedIps();
                if (prot.Count != _plan.ProtectedIps.Count || prot.Except(_plan.ProtectedIps).Any())
                    Reconcile("protected servers changed");
            }
            try { foreach (var line in Diagnostics.Flush(now)) _log.Write(line); }
            catch { Interlocked.Increment(ref _diagErrors); }
            int diagErrors = Interlocked.Exchange(ref _diagErrors, 0);
            if (diagErrors > 0) _log.Write($"Diagnostic: {diagErrors} internal errors (ignored; blocking and measurement unaffected)");
            // a postponed update (protected servers or the rule sets kept changing) retries on its own schedule: nothing
            // else may trigger a reconcile while the plan itself is unchanged (review v0.2.0 round 3)
            if (_retryReconcileAt >= 0 && now >= _retryReconcileAt && Settings.FilterOn)
            {
                _retryReconcileAt = -1;
                Reconcile("retry after a postponed update");
            }
            if (_gatePending && !GateActive(now))
            {
                _gatePending = false;
                _gateLogged = false;
                _log.Write(_gameScan == GameScan.Absent ? "Blocking allowed: game confirmed closed" : "Blocking allowed: game traffic watched by the packet monitor");
                Reconcile("observation gate opened", force: true);
            }
            if (now - _lastFwStatus >= FirewallStatusEveryMs) RefreshFirewallStatus();
            if (Settings.PauseUntilUtc is DateTime until && _utcNow() >= until)
            {
                Settings.PauseUntilUtc = null;
                AddUi("resumed");
                _log.Write("Pause ended; block rules re-enabled");
                Reconcile("pause ended");
            }
            // v0.2.9: a result that grows older than Freshness.StaleDays while LobbyLock keeps running is re-tested too;
            // nothing else would re-plan, because no sweep can measure a blocked region
            if (now - _lastFreshnessCheck >= FreshnessCheckEveryMs)
            {
                _lastFreshnessCheck = now;
                if (_plan != null)
                {
                    var rebuilt = BuildPlan();
                    if (Settings.FilterOn && rebuilt.Fingerprint != _plan.Fingerprint) Reconcile("old measurements expired");
                    // same blocked ranges but other reasons (e.g. latency -> region rule): keep the shown reasons current
                    // without touching the firewall (review v0.2.9 F03)
                    else if (!Settings.FilterOn || rebuilt.Fingerprint == _plan.Fingerprint) _plan = rebuilt;
                }
            }
            if (_dirtyAt >= 0 && now - _dirtyAt >= DebounceMs)
            {
                _dirtyAt = -1;
                Reconcile("settings changed");
                Save();
            }
            if (now - _lastSave >= SaveEveryMs) Save();
            PushState(force: false);
        }

        // ================================================================== packets

        /// <summary>Capture thread: one IPv4/UDP datagram. isLocal(ip) tells which side is this PC.</summary>
        public void OnCapturedPacket(long tMs, in UdpPacket p, Func<uint, bool> isLocal)
        {
            var ports = _gamePorts;
            // diagnostic (issue #013): small UDP to known COD server ranges on any local port; measures and changes
            // nothing, and a failure in it never stops the packet from reaching the engine below
            bool srcLocal = isLocal(p.Src), dstLocal = isLocal(p.Dst);
            if (srcLocal != dstLocal && !Demo)
            {
                try
                {
                    ushort lp = srcLocal ? p.SrcPort : p.DstPort;
                    Diagnostics.OnPacket(tMs, lp, srcLocal, srcLocal ? p.Dst : p.Src, srcLocal ? p.DstPort : p.SrcPort, p.PayloadLength, ports.Contains(lp));
                }
                catch { Interlocked.Increment(ref _diagErrors); }   // diagnostic only; counted, logged once per tick
            }
            bool outbound;
            uint remote;
            if (isLocal(p.Src) && ports.Contains(p.SrcPort)) { outbound = true; remote = p.Dst; }
            else if (isLocal(p.Dst) && ports.Contains(p.DstPort)) { outbound = false; remote = p.Src; }
            else return;
            _lastPacketAt = tMs;
            _engine.OnPacket(tMs, outbound, remote, p.PayloadLength);
        }

        private int _captureGeneration;

        /// <summary>Monitor status with a socket generation: a new generation means the sockets were replaced, so the
        /// observation window starts over even if the monitor never reported a failure in between (review v0.1.6).</summary>
        public void SetCaptureStatus(bool running, string? error, int generation)
        {
            if (generation != _captureGeneration)
            {
                _captureGeneration = generation;
                if (running && error == null)
                {
                    _observeSince = _clock();
                    _log.Write("Packet monitor sockets replaced: observation restarts");
                }
            }
            SetCaptureStatus(running, error);
        }

        public void SetCaptureStatus(bool running, string? error)
        {
            if (_captureRunning == running && _captureError == error) return;
            bool wasObserving = _captureRunning && _captureError == null;
            _captureRunning = running;
            _captureError = error;
            bool observing = running && error == null;
            // a fresh observation window after every start or recovery; any failure resets it (review v0.1.5)
            if (observing && !wasObserving) _observeSince = _clock();
            else if (!observing) _observeSince = -1;
            if (error != null)
            {
                _log.Write("Capture error: " + error);
                AddUi("captureError", ("error", error));
            }
            else if (running) _log.Write("Capture running");
        }

        public IReadOnlyCollection<ushort> GamePorts => _gamePorts;

        // ================================================================== engine events

        private void OnEngineEvent(EngineEvent e)
        {
            switch (e.Kind)
            {
                case EngineEventKind.SweepFinished:
                {
                    var s = e.Sweep!;
                    var best = s.Regions.FirstOrDefault(r => r.Ms != null);
                    var bestRegion = best == null ? null : _engine.Db.Get(best.Key);
                    _log.Write($"QoS sweep{(s.Partial ? " (partial)" : "")}: {s.Probed} datacenters probed, {s.Replied} replied; best {bestRegion?.Provider} {bestRegion?.City} {best?.Ms} ms; unknown {s.UnknownIps.Count}" +
                               (s.UnknownIps.Count > 0 ? " [" + string.Join(" ", s.UnknownIps.Take(20)) + "]" : ""));
                    foreach (var r in s.Regions)
                        _log.Write($"   {r.Key,-34} {(r.Ms == null ? "no reply" : r.Ms + " ms")}");
                    AddUi("sweep", ("probed", s.Probed), ("replied", s.Replied), ("best", bestRegion?.City), ("bestMs", best?.Ms));
                    Reconcile("sweep");
                    Save();
                    break;
                }
                case EngineEventKind.MatchStarted:
                {
                    var m = e.Match!;
                    _log.Write($"Match started: {m.Ip} {m.Provider} {m.City} {m.Cc} (~{m.LatencyMs?.ToString("0") ?? "?"} ms)");
                    AddUi("matchStart", ("city", m.City), ("cc", m.Cc), ("ms", m.LatencyMs), ("ip", m.Ip));
                    if (Settings.Notifications) Notify?.Invoke("LobbyLock", Texts.MatchStarted(Settings.Lang, m.City, m.LatencyMs));
                    Reconcile("match started");
                    break;
                }
                case EngineEventKind.MatchEnded:
                {
                    var m = e.Match!;
                    var mins = m.EndUtc.HasValue ? (m.EndUtc.Value - m.StartUtc).TotalMinutes : 0;
                    _log.Write($"Match ended: {m.Ip} {m.City} after {mins:0.0} min, {m.Packets} packets");
                    AddUi("matchEnd", ("city", m.City), ("minutes", Math.Round(mins, 1)));
                    Reconcile("match ended");
                    Save();
                    break;
                }
                case EngineEventKind.MatchDiscarded:
                {
                    var m = e.Match!;
                    var secs = m.EndUtc.HasValue ? (m.EndUtc.Value - m.StartUtc).TotalSeconds : 0;
                    _log.Write($"Short session ignored (under {QosEngine.MatchConfirmMs / 1000} s, not a match): {m.Ip} {m.City} {secs:0} s, {m.Packets} packets");
                    Reconcile("short session ended");
                    break;
                }
            }
        }

        // ================================================================== game + firewall

        private void ScanGame(bool force)
        {
            _lastGameScan = _clock();
            if (Demo)
            {
                _game = new GameInfo { Pid = 0, Name = "cod (demo)", Path = null, UdpPorts = DefaultGamePorts };
                return;
            }
            if (_detector == null) { _gameScan = GameScan.Absent; return; }
            GameInfo? g;
            try { g = _detector.Detect(Settings.GameProcessNames); }
            catch (Exception ex)
            {
                // a failed scan proves nothing: keep the previous answer (review v0.1.5 blocker)
                _absentScans = 0;   // a failure breaks the clean-absence streak (review v0.1.6)
                // ... and voids an earlier "absent": the game may have started since (review v0.1.7)
                if (_gameScan == GameScan.Absent) _gameScan = GameScan.Unknown;
                _log.Write("Game detection failed (state kept as " + _gameScan + "): " + ex.Message);
                return;
            }
            if (g == null && _gameScan != GameScan.Absent)
            {
                // one empty result can be transient: confirm closure with a second clean scan
                if (++_absentScans < AbsentScansToConfirm) return;
            }
            _absentScans = 0;
            _gameScan = g == null ? GameScan.Absent : GameScan.Running;
            bool wasRunning = _game != null;
            _game = g;
            var ports = new HashSet<ushort>(DefaultGamePorts);
            if (g != null) ports.UnionWith(g.UdpPorts);
            if (!ports.SetEquals(_gamePorts))
            {
                _gamePorts = ports;
                if (g != null) _log.Write("Game UDP ports now watched: " + string.Join(",", ports.OrderBy(p => p)));
            }
            if (g != null && !wasRunning)
            {
                _log.Write($"Game found: {g.Name} pid {g.Pid} path {g.Path ?? "?"} udp [{string.Join(",", g.UdpPorts)}]");
                AddUi("gameFound", ("name", g.Name));
            }
            else if (g == null && wasRunning && !force)
            {
                _log.Write("Game closed");
                AddUi("gameLost");
            }
            if (g?.Path != null && !string.Equals(g.Path, Settings.GameExePath, StringComparison.OrdinalIgnoreCase))
            {
                Settings.GameExePath = g.Path;
                _log.Write("Remembered game executable: " + g.Path);
                Reconcile("game path changed");
                Save();
            }
        }

        private void RefreshFirewallStatus()
        {
            _lastFwStatus = _clock();
            try { _fwStatus = _firewall.GetStatus(); }
            catch (Exception ex) { _fwStatus = new FirewallStatus { Available = false, Error = ex.Message }; }
        }

        /// <summary>Attempts per Reconcile when the protected servers change while an update is being built.</summary>
        public const int MaxProtectionRetries = 3;
        /// <summary>After a postponed update: first retry delay, doubled per further postponement up to the maximum.</summary>
        public const int RetryReconcileMs = 2000, MaxRetryReconcileMs = 30000;
        private long _retryReconcileAt = -1;
        private int _retryDelayMs = RetryReconcileMs;

        /// <summary>Current match server plus every server with recent gameplay traffic (provisional protection).</summary>
        private List<uint> ProtectedIps()
        {
            var set = new HashSet<uint>(_engine.RecentGameplayIps(_clock(), ProtectWindowMs));
            uint live = _engine.CurrentMatchIp;
            if (live != 0) set.Add(live);
            return set.ToList();
        }

        public RuleScope CurrentScope() => new() { ProgramPath = Settings.GameExePath };

        /// <summary>v0.2.9: start of this LobbyLock session. Latency results from before it are re-tested when they are just
        /// over the limit (see <see cref="Freshness"/>): opening LobbyLock again measures those regions again.</summary>
        private readonly DateTime _sessionStartUtc;
        /// <summary>How often a running LobbyLock checks whether a result has become old enough to re-test.</summary>
        public const int FreshnessCheckEveryMs = 60000;
        private long _lastFreshnessCheck;

        internal Freshness CurrentFreshness() => new(_utcNow(), _sessionStartUtc);

        private BlockPlan BuildPlan()
        {
            var stats = _engine.GetStats();
            var plan = Planner.BuildProtecting(_engine.Db, stats, Settings, ProtectedIps(), CurrentFreshness());
            // review v0.2.9 F01: a re-tested region's next result replaces its old ones (set from every plan build);
            // R2-01: regions measured after this stats snapshot are not re-marked
            _engine.SetRetestKeys(plan.Decisions.Where(d => d.Reason == "retest").Select(d => d.Region.Key),
                                  stats.ToDictionary(x => x.Key, x => x.LastSeenUtc, StringComparer.Ordinal));
            return plan;
        }

        /// <summary>Settings (limit, latency rule, region rule, overrides) or the server list changed: the firewall
        /// update waits for the debounce, but which regions are being re-tested must follow at once, or a check that
        /// finishes inside the debounce is measured with the old marks (review v0.2.9 R2-01). The plan is not stored.</summary>
        private void MarkDirty(long now)
        {
            _dirtyAt = now;
            try { BuildPlan(); }
            catch (Exception ex) { _log.Write("Re-test marks not refreshed: " + ex.Message); }
        }

        /// <summary>Make Windows Firewall match the plan. Cheap when nothing changed.</summary>
        public void Reconcile(string why, bool force = false)
        {
            var match = _engine.CurrentMatch;
            _plan = BuildPlan();
            try
            {
                if (!Settings.FilterOn)
                {
                    if (_state.AppliedFingerprint != null || _fwStatus.BlockRules > 0 || force)
                    {
                        string? unverified = null;
                        try { _firewall.RemoveBlockRules(); }
                        catch (FirewallVerificationException vex) { unverified = vex.Message; }
                        _state.AppliedFingerprint = null;
                        _appliedEnabled = null;
                        _appliedRegions = _appliedRanges = 0;
                        // exactly one result: confirmed, or qualified (never a success after a failed verification)
                        if (unverified != null)
                        {
                            _log.Write($"Block rules removed but NOT verified ({why}): {unverified}");
                            AddUi("rulesRemovedUnverified", ("error", unverified));
                        }
                        else
                        {
                            _log.Write($"Block rules removed ({why})");
                            AddUi("rulesRemoved");
                        }
                    }
                    return;
                }
                bool enabled = !(Settings.PauseUntilUtc is DateTime u && _utcNow() < u);
                if (enabled) CheckSamplingGap(_clock());
                if (enabled && GateActive(_clock()))
                {
                    // central gate: no enabled rule is written while the game may be running unobserved
                    if (!_gateLogged) _log.Write($"Rule update held until the game is watched or confirmed closed ({why})");
                    _gateLogged = true;
                    _gatePending = true;
                    return;
                }
                var scope = CurrentScope();
                var scopeText = scope.ToString();
                bool rulesMissing = _plan.Chunks.Count > 0 && _fwStatus.Available && _fwStatus.BlockRules < _plan.Chunks.Count && _appliedEnabled != null;
                // turning blocking ON always re-applies the current protected plan through the preflight: a blanket
                // "enable all" could revive a stale or excluded rule covering the live server (review v0.1.7)
                bool needEnable = enabled && _appliedEnabled != true;
                if (force || rulesMissing || needEnable || _plan.Fingerprint != _state.AppliedFingerprint || scopeText != _appliedScope)
                {
                    string? applyWarning = null;
                    for (int attempt = 1; ; attempt++)
                    {
                        var planned = _plan;
                        // re-checked right before each new rule is turned on: a server that started gameplay while the
                        // update was being built must not be blocked by it (review v0.2.0)
                        bool StillSafe() => !ProtectedIps().Except(planned.ProtectedIps).Any();
                        try
                        {
                            _firewall.ApplyBlockRules(planned.Chunks.Select(c => (IReadOnlyList<string>)c).ToList(), scope, enabled, StillSafe);
                            _retryReconcileAt = -1;
                            _retryDelayMs = RetryReconcileMs;
                            break;
                        }
                        catch (FirewallVerificationException vex)                                          // ours verified; others unproven
                        {
                            applyWarning = vex.Message;
                            _retryReconcileAt = -1;
                            _retryDelayMs = RetryReconcileMs;
                            break;
                        }
                        catch (FirewallRetryException rex) when (attempt < MaxProtectionRetries)
                        {
                            _log.Write($"Rule update restarted ({why}): {rex.Message} Re-planning with the current protected servers");
                            _plan = BuildPlan();
                        }
                        catch (FirewallRetryException rex)
                        {
                            // the previous rules are unchanged and still verified; a scheduled retry re-plans later
                            _log.Write($"Rule update postponed ({why}) after {attempt} attempts: {rex.Message} Previous rules unchanged; retrying in {_retryDelayMs / 1000} s");
                            _state.AppliedFingerprint = null;
                            _retryReconcileAt = _clock() + _retryDelayMs;
                            _retryDelayMs = Math.Min(_retryDelayMs * 2, MaxRetryReconcileMs);   // bounded backoff
                            return;
                        }
                    }
                    _state.AppliedFingerprint = _plan.Fingerprint;
                    _appliedScope = scopeText;
                    _appliedEnabled = enabled;
                    _appliedRegions = _plan.BlockedKeys.Count;
                    _appliedRanges = _plan.Cidrs.Count;
                    _lastApplyUtc = _utcNow();
                    _log.Write($"Block rules applied ({why}): {_plan.BlockedKeys.Count} regions, {_plan.Cidrs.Count} ranges, {_plan.Chunks.Count} rules, scope {scopeText}, enabled {enabled}; " +
                               $"settings: max ping {Settings.ThresholdMs} ms (latency rule {(Settings.UseLatency ? "on" : "off")}), region rule {Settings.Preset}, {Settings.Overrides.Count} overrides" +
                               (_plan.BlockedKeys.Count > 0 ? " [" + string.Join(" ", _plan.BlockedKeys) + "]" : ""));
                    string? note = null;
                    try { note = _firewall.LastApplyNote; } catch (Exception) { }
                    if (note != null) _log.Write("Rule update note: " + note);
                    if (applyWarning == null) AddUi("rulesApplied", ("regions", _plan.BlockedKeys.Count), ("ranges", _plan.Cidrs.Count));
                    else
                    {
                        _log.Write("Block rules applied, but not fully verified: " + applyWarning);
                        AddUi("rulesAppliedUnverified", ("regions", _plan.BlockedKeys.Count), ("ranges", _plan.Cidrs.Count), ("error", applyWarning));
                    }
                }
                else if (_appliedEnabled != enabled && !enabled)
                {
                    _firewall.SetBlockRulesEnabled(false);
                    _appliedEnabled = enabled;
                    _log.Write($"Block rules {(enabled ? "enabled" : "disabled")} ({why})");
                }
                foreach (var d in _plan.Decisions.Where(d => d.Status == RegionStatus.Deferred))
                    _log.Write($"Deferred until the match ends: {d.Region.Key}");
            }
            catch (Exception ex)
            {
                _log.Write($"Firewall update failed ({why}): {ex}");
                AddUi("firewallError", ("error", ex.Message));
                _state.AppliedFingerprint = null; // retry on the next change
            }
            finally
            {
                RefreshFirewallStatus();
            }
        }

        // ================================================================== feeds

        private double FeedCacheAgeDays()
        {
            try { return File.Exists(_store.FeedCachePath) ? (DateTime.UtcNow - File.GetLastWriteTimeUtc(_store.FeedCachePath)).TotalDays : 999; }
            catch { return 999; }
        }

        public Task StartFeedRefresh(bool auto)
        {
            if (Interlocked.Exchange(ref _feedsBusy, 1) == 1) return Task.CompletedTask;
            AddUi("feedsUpdating");
            var meta = _engine.Db;
            return Task.Run(async () =>
            {
                try
                {
                    var doc = await FeedUpdater.DownloadAsync(meta, CancellationToken.None).ConfigureAwait(false);
                    // v0.2.9: a list that would drop a COD region, or most of its addresses, is refused (it would quietly
                    // stop blocking it); the list in use and its cache stay unchanged
                    if (FeedUpdater.CheckAgainst(meta, doc) is string refused)
                    {
                        _log.Write("Server list update refused, current list kept: " + refused);
                        AddUi("feedsRefused");
                        return;
                    }
                    RegionDb.WriteDocument(doc, _store.FeedCachePath);
                    var db = new RegionDb(doc, "downloaded");
                    Interlocked.Exchange(ref _pendingDb, db);
                    _log.Write($"Server lists updated: {db.Regions.Count} regions, {db.PrefixCount} prefixes");
                    AddUi("feedsUpdated", ("regions", db.Regions.Count));
                }
                catch (Exception ex)
                {
                    _log.Write("Server list update failed: " + ex.Message);
                    if (!auto) AddUi("feedsFailed", ("error", ex.Message));
                }
                finally { Interlocked.Exchange(ref _feedsBusy, 0); }
            });
        }

        // ================================================================== commands from the UI

        public void HandleCommand(string json)
        {
            lock (_opGate)
            {
                if (_stopped) return;
                HandleCommandCore(json);
            }
        }

        private void HandleCommandCore(string json)
        {
            string cmd = "?";
            try
            {
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                cmd = root.TryGetProperty("cmd", out var c) ? c.GetString() ?? "" : "";
                var s = Settings;
                long now = _clock();
                switch (cmd)
                {
                    case "ready":
                        PushState(force: true);
                        return;
                    case "setThreshold":
                        s.ThresholdMs = Math.Clamp(root.GetProperty("value").GetInt32(), Settings.MinThreshold, Settings.MaxThreshold);
                        MarkDirty(now);
                        break;
                    case "setUseLatency":
                        s.UseLatency = root.GetProperty("value").GetBoolean();
                        MarkDirty(now);
                        break;
                    case "setPreset":
                    {
                        var p = root.GetProperty("value").GetString();
                        if (!Presets.IsValid(p)) throw new ArgumentException("Unknown preset");
                        s.Preset = p!;
                        MarkDirty(now);
                        break;
                    }
                    case "setOverride":
                    {
                        var key = root.GetProperty("key").GetString() ?? "";
                        var mode = root.GetProperty("mode").GetString();
                        if (_engine.Db.Get(key) == null || !OverrideModes.IsValid(mode)) throw new ArgumentException("Bad override");
                        if (mode == OverrideModes.Auto) s.Overrides.Remove(key); else s.Overrides[key] = mode!;
                        MarkDirty(now);
                        break;
                    }
                    case "setFilter":
                    {
                        bool on = root.GetProperty("value").GetBoolean();
                        s.FilterOn = on;
                        if (!on) s.PauseUntilUtc = null;
                        AddUi(on ? "filterOn" : "filterOff");
                        _log.Write("Filter turned " + (on ? "ON" : "OFF") + " by the user");
                        Reconcile("filter toggled");
                        Save();
                        break;
                    }
                    case "pause":
                    {
                        int minutes = root.GetProperty("minutes").GetInt32();
                        if (minutes <= 0) { s.PauseUntilUtc = null; AddUi("resumed"); }
                        else
                        {
                            s.PauseUntilUtc = _utcNow().AddMinutes(Math.Min(minutes, 24 * 60));
                            AddUi("paused", ("minutes", minutes));
                        }
                        _log.Write(minutes <= 0 ? "Resumed by the user" : $"Paused for {minutes} min by the user");
                        Reconcile("pause");
                        Save();
                        break;
                    }
                    case "refreshFeeds":
                        _ = StartFeedRefresh(auto: false);
                        break;
                    case "setLang":
                        s.Lang = root.GetProperty("value").GetString() == "es" ? "es" : "en";
                        Save();
                        break;
                    case "setNotify":
                        s.Notifications = root.GetProperty("value").GetBoolean();
                        Save();
                        break;
                    case "setOnExit":
                    {
                        var m = root.GetProperty("value").GetString();
                        if (!ExitModes.IsValid(m)) throw new ArgumentException("Unknown exit mode");
                        s.OnExit = m!;
                        _log.Write("Exit setting changed: " + m);
                        Save();
                        break;
                    }
                    case "listRules":
                        ListRules();
                        break;
                    case "finishOnboarding":
                        s.Onboarded = true;
                        Save();
                        break;
                    case "resetStats":
                        _engine.ResetStats();
                        _log.Write("Measurements and match history cleared by the user");
                        AddUi("statsReset");
                        MarkDirty(now);
                        break;
                    case "exportFeedback":
                    case "openDataFolder":
                    case "openDemo":
                    case "openFirewall":
                    case "openDonate":
                        HostCommand?.Invoke(cmd);
                        break;
                    default:
                        throw new ArgumentException("Unknown command");
                }
                PushState(force: true);
            }
            catch (Exception ex)
            {
                _log.Write($"Command '{cmd}' rejected: {ex.Message} ({Truncate(json, 200)})");
            }
        }

        /// <summary>Read the LobbyLock rules from Windows Firewall for the "Show my firewall rules" dialog.</summary>
        public void ListRules()
        {
            try
            {
                var listing = _firewall.ListRules();
                _ruleList = listing.Rules;
                _ruleUnreadable = listing.Unreadable;
                _ruleUnverified = listing.UnverifiedOurs;
                _ruleListError = null;
            }
            catch (Exception ex)
            {
                _ruleList = new List<FirewallRuleInfo>();
                _ruleUnreadable = _ruleUnverified = null;   // never keep counts from an older listing
                _ruleListError = ex.Message;
                _log.Write("Listing firewall rules failed: " + ex.Message);
            }
            _ruleListTime = _utcNow();
        }

        private static string Truncate(string s, int n) => s.Length <= n ? s : s.Substring(0, n) + "...";

        // ================================================================== feedback bundle

        /// <summary>Zip with logs + a JSON report, for testers to send back. Returns the zip path.</summary>
        public string ExportFeedback(string folder, IDictionary<string, string> systemInfo) =>
            ExportFeedback(folder, systemInfo, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Environment.UserName);

        /// <summary>Same, with the identity to redact given explicitly (tests).</summary>
        public string ExportFeedback(string folder, IDictionary<string, string> systemInfo, string? profileDir, string? userName)
        {
            // a fresh rules listing (with per-rule read errors) goes into the bundle, not the one from the last time the
            // dialog was opened (issue #011: the zip carried a listing hours old)
            lock (_opGate) { if (!_stopped) ListRules(); }
            Save();
            Directory.CreateDirectory(folder);
            var path = Path.Combine(folder, $"LobbyLock-feedback-{DateTime.Now:yyyyMMdd-HHmmss}.zip");
            using (var zip = ZipFile.Open(path, ZipArchiveMode.Create))
            {
                var report = new Dictionary<string, object?>
                {
                    ["app"] = Version, ["demo"] = Demo, ["system"] = systemInfo,
                    ["state"] = JsonDocument.Parse(BuildStateJson()).RootElement,
                };
                void Add(string name, string text, bool json)
                {
                    var entry = zip.CreateEntry(name);
                    using var w = new StreamWriter(entry.Open(), new UTF8Encoding(false));
                    w.Write(json ? RedactJson(text, profileDir, userName) : Redact(text, profileDir, userName));
                }
                Add("report.json", JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true }), true);
                if (File.Exists(_store.StatePath)) Add("state.json", File.ReadAllText(_store.StatePath, Encoding.UTF8), true);
                if (Directory.Exists(_store.LogDir))
                    foreach (var f in Directory.GetFiles(_store.LogDir, "lobbylock-*.log").OrderByDescending(f => f).Take(3))
                    {
                        // the log may be open for append: read via shared access
                        using var src = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                        using var rd = new StreamReader(src, Encoding.UTF8);
                        Add("logs/" + Path.GetFileName(f), rd.ReadToEnd(), false);
                    }
            }
            _log.Write("Feedback bundle written: " + path);
            AddUi("feedbackSaved", ("path", path));
            PushState(force: true);
            return path;
        }

        /// <summary>Feedback bundles leave the PC: replace the Windows user folder and account name.</summary>
        public static string Redact(string text) => Redact(text,
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Environment.UserName);

        public static string RedactJson(string json) => RedactJson(json,
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), Environment.UserName);

        /// <summary>JSON files: redact the DECODED string values only, so escaped characters (José -> Jos\u00E9) are
        /// caught and keys, null/true/false and numbers are never touched (review v0.1.3). Falls back to text redaction
        /// if the input is not valid JSON.</summary>
        public static string RedactJson(string json, string? profileDir, string? userName)
        {
            System.Text.Json.Nodes.JsonNode? root;
            try { root = System.Text.Json.Nodes.JsonNode.Parse(json); }
            catch (JsonException) { return Redact(json, profileDir, userName); }
            if (root == null) return json;
            // returns a replacement node when a string changed, else null (nodes keep their parent: never re-attach them)
            System.Text.Json.Nodes.JsonNode? Walk(System.Text.Json.Nodes.JsonNode? n)
            {
                switch (n)
                {
                    case System.Text.Json.Nodes.JsonObject o:
                        foreach (var key in o.Select(kv => kv.Key).ToList())
                            if (Walk(o[key]) is { } rep) o[key] = rep;
                        return null;
                    case System.Text.Json.Nodes.JsonArray arr:
                        for (int i = 0; i < arr.Count; i++)
                            if (Walk(arr[i]) is { } rep) arr[i] = rep;
                        return null;
                    case System.Text.Json.Nodes.JsonValue v when v.TryGetValue<string>(out var s):
                        var red = Redact(s, profileDir, userName);
                        return red == s ? null : System.Text.Json.Nodes.JsonValue.Create(red);
                    default:
                        return null;
                }
            }
            if (Walk(root) is { } top) root = top;
            return root.ToJsonString(new JsonSerializerOptions { WriteIndented = true });
        }

        /// <summary>Plain text (logs). Names shorter than 3 characters are not replaced (too many false hits);
        /// a name that is also a common word (e.g. "game") is replaced everywhere it appears as a whole word.</summary>
        public static string Redact(string text, string? profileDir, string? userName)
        {
            if (string.IsNullOrEmpty(text)) return text;
            // #007: OneDrive for work/school folders are named "OneDrive - <organization>"
            text = System.Text.RegularExpressions.Regex.Replace(text, @"OneDrive - [^\\/""\r\n:*?<>|]+", "OneDrive - <org>",
                System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant);
            foreach (var dir in new[] { profileDir, profileDir?.Replace("\\", "\\\\") })
                if (!string.IsNullOrEmpty(dir) && dir.Length > 3)
                    text = text.Replace(dir, dir == profileDir ? "%USERPROFILE%" : "%USERPROFILE%", StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(userName) && userName.Length >= 3)
                text = System.Text.RegularExpressions.Regex.Replace(text,
                    @"(?<![A-Za-z0-9])" + System.Text.RegularExpressions.Regex.Escape(userName) + @"(?![A-Za-z0-9])", "<user>",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            return text;
        }

        // ================================================================== UI state

        private void AddUi(string code, params (string Key, object? Value)[] args)
        {
            var e = new UiLogEntry { TimeUtc = _utcNow(), Code = code };
            foreach (var (k, v) in args) e.Args[k] = v;
            lock (_uiLog)
            {
                _uiLog.AddFirst(e);
                while (_uiLog.Count > 80) _uiLog.RemoveLast();
            }
        }

        /// <summary>File deletion (tests inject a failure to cover a locked crash marker).</summary>
        internal Action<string> DeleteFile = File.Delete;
        /// <summary>Tests set this to make state saving fail.</summary>
        internal bool FailSavesForTest;

        private void Save()
        {
            _lastSave = _clock();
            try
            {
                if (FailSavesForTest) throw new IOException("test: state save failure");
                if (!_state.CleanExit) _state.LastAliveUtc = _utcNow();
                _state.Stats = _engine.GetStats();
                _state.History = _engine.GetHistory();
                _store.Save(_state);
            }
            catch (Exception ex) { _log.Write("Saving state failed: " + ex.Message); }
        }

        private void PushState(bool force)
        {
            var json = BuildStateJson();
            if (!force && json == _lastStateJson) return;
            _lastStateJson = json;
            StateChanged?.Invoke(json);
        }

        private static readonly JsonSerializerOptions UiJson = new()
        {
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
            DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        };

        public string BuildStateJson()
        {
            var plan = _plan ?? BuildPlan();
            var s = Settings;
            var match = _engine.ConfirmedMatch;
            bool paused = s.PauseUntilUtc is DateTime u && _utcNow() < u;
            var visible = plan.Decisions.Where(d => !d.Hidden).ToList();
            var fresh = CurrentFreshness();
            var regions = visible.Select(d => new
            {
                key = d.Region.Key, provider = d.Region.Provider, city = d.Region.City, cc = d.Region.Cc,
                continent = d.Region.Continent, lat = d.Region.Lat, lon = d.Region.Lon, cod = d.Region.Cod,
                ms = d.Stat?.Median, best = d.Stat?.Best, recent = d.Stat?.Recent ?? new List<double>(),
                sweeps = d.Stat?.Sweeps ?? 0, silent = d.Stat?.SilentSweeps ?? 0, lastSeen = d.Stat?.LastSeenUtc,
                status = d.Status.ToString().ToLowerInvariant(), reason = d.Reason, @override = d.Override,
                stale = d.Stat != null && fresh.IsStale(d.Stat),   // v0.2.9: slider preview mirrors the re-test rule
            }).OrderBy(r => r.ms ?? 10000).ThenBy(r => r.city).ToList();
            List<UiLogEntry> log;
            lock (_uiLog) log = _uiLog.Take(60).ToList();
            long now = _clock();
            var state = new
            {
                app = new
                {
                    version = Version, demo = Demo, lang = s.Lang, onboarded = s.Onboarded, notify = s.Notifications,
                    dbSource = _engine.Db.Source, dbDate = _engine.Db.Generated, dbRegions = _engine.Db.Regions.Count,
                    dbPrefixes = _engine.Db.PrefixCount, feedsBusy = _feedsBusy == 1, dataDir = _store.Dir,
                },
                game = new
                {
                    running = _game != null, name = _game?.Name, pid = _game?.Pid, path = _game?.Path ?? s.GameExePath,
                    ports = _gamePorts.OrderBy(p => p).ToArray(),
                },
                capture = new
                {
                    running = _captureRunning, error = _captureError, inPkts = _engine.PacketsIn, outPkts = _engine.PacketsOut,
                    lastPacketAgoSec = _lastPacketAt < 0 ? (double?)null : Math.Round((now - _lastPacketAt) / 1000.0, 1),
                },
                firewall = new
                {
                    available = _fwStatus.Available, profilesOn = _fwStatus.EnabledForActiveProfiles, rules = _fwStatus.BlockRules,
                    rulesEnabled = _fwStatus.BlockRulesEnabled, error = _fwStatus.Error, filterOn = s.FilterOn, paused,
                    pauseUntil = paused ? s.PauseUntilUtc : null, appliedRegions = _appliedRegions, appliedRanges = _appliedRanges,
                    lastApply = _lastApplyUtc, scope = s.GameExePath != null ? "program" : "ports",
                },
                settings = new { threshold = s.ThresholdMs, useLatency = s.UseLatency, preset = s.Preset, onExit = s.OnExit, retestMarginMs = Freshness.RetestMarginMs },
                counts = new
                {
                    allowed = visible.Count(d => d.Status == RegionStatus.Allowed),
                    blocked = visible.Count(d => d.Status == RegionStatus.Blocked),
                    deferred = visible.Count(d => d.Status == RegionStatus.Deferred),
                    unmeasured = visible.Count(d => d.Status == RegionStatus.Unmeasured),
                    hiddenBlocked = plan.Decisions.Count(d => d.Hidden && d.Status == RegionStatus.Blocked),
                    planRanges = plan.Cidrs.Count,
                },
                firewallRules = _ruleListTime == null ? null : new
                {
                    time = _ruleListTime, error = _ruleListError, unreadable = _ruleUnreadable, unverified = _ruleUnverified,
                    rules = _ruleList!.Select(r => new { name = r.Name, direction = r.Direction, action = r.Action, enabled = r.Enabled,
                                                         protocol = r.Protocol, program = r.Program, localPorts = r.LocalPorts, ranges = r.Ranges, error = r.Error }).ToList(),
                },
                regions,
                match = match == null ? null : new
                {
                    ip = match.Ip, key = match.RegionKey, city = match.City, cc = match.Cc, provider = match.Provider,
                    ms = match.LatencyMs, since = match.StartUtc, packets = match.Packets,
                },
                history = _engine.GetHistory().AsEnumerable().Reverse().Take(25).ToList(),
                sweeps = new
                {
                    count = _engine.SweepCount,
                    last = _engine.LastSweep == null ? null : new
                    {
                        time = _engine.LastSweep.TimeUtc, probed = _engine.LastSweep.Probed,
                        replied = _engine.LastSweep.Replied, unknown = _engine.LastSweep.UnknownIps.Count,
                    },
                },
                log,
            };
            return JsonSerializer.Serialize(state, UiJson);
        }
    }

    /// <summary>The few texts produced outside the web UI (tray notifications).</summary>
    public static class Texts
    {
        public static string MatchStarted(string lang, string city, double? ms)
        {
            var p = ms == null ? "" : $" (~{ms:0} ms)";
            return lang == "es" ? $"Partida en {city}{p}" : $"Match on {city}{p}";
        }
    }
}
