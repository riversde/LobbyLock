using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;

namespace LobbyLock.Core
{
    /// <summary>Latency history of one datacenter region, measured from the game's own QoS pings.</summary>
    public sealed class RegionStat
    {
        [JsonPropertyName("key")] public string Key { get; set; } = "";
        /// <summary>Per-sweep medians, newest last (max <see cref="QosEngine.KeepSweeps"/>).</summary>
        [JsonPropertyName("recent")] public List<double> Recent { get; set; } = new();
        [JsonPropertyName("best")] public double? Best { get; set; }
        [JsonPropertyName("sweeps")] public int Sweeps { get; set; }
        [JsonPropertyName("silent")] public int SilentSweeps { get; set; }
        [JsonPropertyName("lastSeen")] public DateTime? LastSeenUtc { get; set; }
        [JsonPropertyName("lastSilent")] public DateTime? LastSilentUtc { get; set; }
        [JsonPropertyName("lastIp")] public string? LastIp { get; set; }

        [JsonIgnore] public double? Median => Recent.Count == 0 ? null : QosEngine.MedianOf(Recent);
    }

    public sealed class MatchRecord
    {
        [JsonPropertyName("start")] public DateTime StartUtc { get; set; }
        [JsonPropertyName("end")] public DateTime? EndUtc { get; set; }
        [JsonPropertyName("ip")] public string Ip { get; set; } = "";
        [JsonPropertyName("region")] public string? RegionKey { get; set; }
        [JsonPropertyName("city")] public string City { get; set; } = "";
        [JsonPropertyName("cc")] public string Cc { get; set; } = "";
        [JsonPropertyName("provider")] public string Provider { get; set; } = "";
        [JsonPropertyName("ms")] public double? LatencyMs { get; set; }
        [JsonPropertyName("packets")] public long Packets { get; set; }
    }

    public sealed class SweepRegionResult
    {
        public string Key { get; set; } = "";
        public double? Ms { get; set; }
        public int Ips { get; set; }
    }

    public sealed class SweepResult
    {
        public DateTime TimeUtc { get; set; }
        public int Probed { get; set; }
        public int Replied { get; set; }
        public List<SweepRegionResult> Regions { get; set; } = new();
        public List<string> UnknownIps { get; set; } = new();
        /// <summary>Issue #013: found by the partial-check tracker (not by the full-check rule), whatever the final
        /// number of addresses (review v0.2.8 F09).</summary>
        public bool Partial { get; set; }
    }

    /// <summary>MatchStarted/MatchEnded only for confirmed matches (at least <see cref="QosEngine.MatchConfirmMs"/>);
    /// shorter bursts (lobby handoff after a match) end as MatchDiscarded and never reach the history.</summary>
    public enum EngineEventKind { SweepFinished, MatchStarted, MatchEnded, MatchDiscarded }

    public sealed class EngineEvent
    {
        public EngineEventKind Kind { get; set; }
        public SweepResult? Sweep { get; set; }
        public MatchRecord? Match { get; set; }
    }

    /// <summary>
    /// Watches the game's UDP traffic (game ports only) and derives:
    ///  * QoS sweeps: between matches the game sends a small probe to many datacenters within a few
    ///    seconds (a full check: 8+ addresses; since late 2026 also partial checks of 5+ addresses in known
    ///    COD ranges and 3+ regions); probe -> reply time is the real latency to that datacenter.
    ///  * The current match server: the remote with sustained high packet rate.
    /// Pure logic, no OS calls: fed by the capture layer (or the demo generator / tests).
    /// </summary>
    public sealed class QosEngine
    {
        public const int SmallPayloadMax = 64;     // QoS probe/reply (seen: 18 B out, 27-29 B in)
        public const int PairWindowMs = 1000;      // reply must follow the probe within this time
        public const int SweepDetectWindowMs = 6000;
        public const int SweepMinDistinct = 8;
        // issue #013 (live v0.2.7): COD now also runs partial checks (6 small probes seen). A partial check counts
        // when at least 5 distinct addresses in KNOWN COD server ranges, in at least 3 different regions, are probed
        // within the same window. Unknown addresses or one region (e.g. one provider's service traffic) never count.
        public const int PartialMinCod = 5;
        public const int PartialMinRegions = 3;
        public const int SweepLengthMs = 12000;
        public const int MatchMinPayload = 100;    // match traffic: ~200 B up / ~1100 B down
        public const double MatchStartPps = 15;
        public const int MatchStartTicks = 3;
        public const double MatchIdlePps = 2;
        public const int MatchEndTicks = 10;
        public const int MatchConfirmMs = 60000;   // live 0.1.1: 20-50 s bursts right after a match ended
        public const int KeepSweeps = 6;
        public const int KeepHistory = 50;

        private sealed class Remote
        {
            public long PendingProbe = -1;
            public long LastSeen;
            public long Packets;
            public int TickPackets;
            public int HighTicks;
            public long FirstHighAt;
            public long LastHighAt = -1;   // last tick with gameplay-rate traffic (provisional protection)
            public long LastBurstAt = -1;  // last moment with a gameplay-sized burst, even inside a tick (review v0.1.6)
            public long ClaimedUntil = -1; // replies up to here were recorded by a partial check (review v0.2.8 F11)
            public readonly Queue<long> BigTimes = new();
            public readonly List<(long T, double Rtt)> Samples = new();
        }

        private RegionDb _db;
        private readonly Func<DateTime> _utcNow;
        private readonly object _gate = new();
        private readonly Dictionary<uint, Remote> _remotes = new();
        private readonly Queue<(long T, uint Ip)> _recentProbes = new();
        private readonly Dictionary<string, RegionStat> _stats = new(StringComparer.Ordinal);
        private readonly List<MatchRecord> _history = new();
        private long _sweepOpenAt = -1;
        private readonly HashSet<uint> _sweepIps = new();
        private readonly List<PartialCheck> _partials = new();  // partial checks not yet recorded, oldest first (#013)
        private readonly Queue<(long T, uint Ip)> _partialProbes = new();
        private readonly List<EngineEvent> _pending = new();   // checks closed inside OnPacket, raised on the next Tick
        private long _lastTick = -1;
        private uint _matchIp;
        private MatchRecord? _match;
        private int _matchLowTicks;
        private long _matchStartMs;
        private long _matchLastActiveMs;   // last tick with gameplay traffic: confirmation counts real play, not idle grace
        private bool _matchConfirmed;

        public QosEngine(RegionDb db, Func<DateTime>? utcNow = null)
        {
            _db = db;
            _utcNow = utcNow ?? (() => DateTime.UtcNow);
        }

        /// <summary>A short gameplay-sized burst (not yet a full tick) is protected provisionally: it may be a match
        /// that is just starting. Small QoS/service packets never count.</summary>
        public const int BurstMinPackets = 4;
        public const int BurstWindowMs = 1000;

        public event Action<EngineEvent>? Event;

        public SweepResult? LastSweep { get; private set; }
        public int SweepCount { get; private set; }
        public long PacketsIn { get; private set; }
        public long PacketsOut { get; private set; }
        public RegionDb Db { get { lock (_gate) return _db; } }

        /// <summary>Swap in a refreshed region database (stats are keyed by region, so they carry over).</summary>
        public void SetDb(RegionDb db) { lock (_gate) _db = db; }

        public static double MedianOf(IReadOnlyList<double> values)
        {
            var s = values.OrderBy(v => v).ToArray();
            int n = s.Length;
            return n % 2 == 1 ? s[n / 2] : (s[n / 2 - 1] + s[n / 2]) / 2.0;
        }

        // ------------------------------------------------------------------ input

        public void OnPacket(long tMs, bool outbound, uint remote, int payload)
        {
            if (!IpV4.IsPublic(remote)) return;
            lock (_gate)
            {
                if (outbound) PacketsOut++; else PacketsIn++;
                if (!_remotes.TryGetValue(remote, out var r)) { r = new Remote(); _remotes[remote] = r; }
                r.LastSeen = tMs;
                r.Packets++;
                // only gameplay-sized packets count toward "match": QoS sweeps and Demonware
                // service traffic are bursts of small packets (seen live: false match on Demonware)
                if (payload >= MatchMinPayload)
                {
                    r.TickPackets++;
                    // pending evidence between ticks: BurstMinPackets gameplay-sized packets within BurstWindowMs
                    r.BigTimes.Enqueue(tMs);
                    while (r.BigTimes.Count > 0 && tMs - r.BigTimes.Peek() > BurstWindowMs) r.BigTimes.Dequeue();
                    if (r.BigTimes.Count >= BurstMinPackets) r.LastBurstAt = tMs;
                }
                if (payload <= SmallPayloadMax)
                {
                    if (outbound)
                    {
                        r.PendingProbe = tMs;
                        NoteProbe(tMs, remote);
                    }
                    else if (r.PendingProbe >= 0)
                    {
                        long dt = tMs - r.PendingProbe;
                        if (dt >= 0 && dt <= PairWindowMs) { r.Samples.Add((tMs, dt)); NotePartialReply(remote, tMs, dt); }
                        r.PendingProbe = -1;
                    }
                }
                if (r.Samples.Count > 64) r.Samples.RemoveRange(0, r.Samples.Count - 64);
            }
        }

        private void NoteProbe(long t, uint ip)
        {
            // full checks: exactly the v0.2.7 logic (review v0.2.8 F01: a partial check never changes it)
            if (_sweepOpenAt >= 0)
            {
                if (t - _sweepOpenAt <= SweepLengthMs) _sweepIps.Add(ip);
                return;
            }
            _recentProbes.Enqueue((t, ip));
            while (_recentProbes.Count > 0 && t - _recentProbes.Peek().T > SweepDetectWindowMs) _recentProbes.Dequeue();
            var distinct = new HashSet<uint>(_recentProbes.Select(p => p.Ip));
            if (distinct.Count >= SweepMinDistinct)
            {
                _sweepOpenAt = _recentProbes.Peek().T;
                _sweepIps.Clear();
                _sweepIps.UnionWith(distinct);
                _recentProbes.Clear();
                // pending partial checks yield to the full check (review v0.2.8 F07): each keeps only the addresses it
                // probed before the full check's first probe and only replies before that moment; the full check owns
                // everything from its start, exactly as in v0.2.7, so no reply is ever counted twice
                foreach (var p in _partials)
                {
                    var before = p.Joined.Where(j => j.Value < _sweepOpenAt).Select(j => j.Key).ToHashSet();
                    if (before.Count >= PartialMinCod && IsPartialCheck(before))
                        _pending.Add(MeasurePartial(p, before, Math.Min(p.SampleEnd, _sweepOpenAt - 1)));
                }
                _partials.Clear();
                _partialProbes.Clear();
                return;
            }
            NotePartialProbe(t, ip);
        }

        /// <summary>Issue #013: separate tracker for partial checks (>= 5 addresses in known COD ranges, >= 3 regions,
        /// within the detection window). It only runs while no full check is open and never alters full detection.</summary>
        private void NotePartialProbe(long t, uint ip)
        {
            var cur = _partials.Count > 0 ? _partials[^1] : null;
            if (cur != null && t <= cur.SampleEnd)
            {
                // still collecting: a new address joins (within 6 s of the last new one and 12 s of the start);
                // repeated probes to its own addresses never extend it
                if (!cur.Joined.ContainsKey(ip)) { cur.Joined[ip] = t; cur.LastNew = t; }
                return;
            }
            // review v0.2.8 F08: after a candidate stops collecting, detection of the NEXT one keeps running
            _partialProbes.Enqueue((t, ip));
            while (_partialProbes.Count > 0 && t - _partialProbes.Peek().T > SweepDetectWindowMs) _partialProbes.Dequeue();
            var distinct = new HashSet<uint>(_partialProbes.Select(p => p.Ip));
            if (distinct.Count >= PartialMinCod && IsPartialCheck(distinct))
            {
                var c = new PartialCheck { Start = _partialProbes.Peek().T, LastNew = t };
                foreach (var p in _partialProbes) c.Joined.TryAdd(p.Ip, p.T);
                // replies already paired inside its span (before it was recognised) are copied now
                foreach (var ipj in c.Joined.Keys)
                    if (_remotes.TryGetValue(ipj, out var rj))
                        foreach (var s in rj.Samples) if (s.T >= c.Start && s.T <= t) c.AddReply(ipj, s.T, s.Rtt);
                _partials.Add(c);
                // memory bound if ticks stop: never more than MaxPendingPartials undecided (oldest dropped)
                if (_partials.Count > MaxPendingPartials) _partials.RemoveAt(0);
                _partialProbes.Clear();
            }
        }

        public const int MaxPendingPartials = 8;

        /// <summary>Review v0.2.8 F12: a partial check keeps its own copy of the replies inside its span, so later
        /// traffic to the same address (the shared buffer keeps only 64) cannot push them out before it is recorded.</summary>
        private void NotePartialReply(uint ip, long t, double rtt)
        {
            foreach (var p in _partials)
                if (t >= p.Start && t <= p.SampleEnd && p.Joined.ContainsKey(ip)) p.AddReply(ip, t, rtt);
        }

        private sealed class PartialCheck
        {
            public long Start, LastNew;
            public readonly Dictionary<uint, long> Joined = new();   // address -> its first probe
            public readonly Dictionary<uint, List<(long T, double Rtt)>> Replies = new();
            public void AddReply(uint ip, long t, double rtt)
            {
                if (!Replies.TryGetValue(ip, out var l)) { l = new List<(long, double)>(); Replies[ip] = l; }
                if (l.Count < 64 && !l.Contains((t, rtt))) l.Add((t, rtt));
            }
            /// <summary>End of its own probes and replies: 6 s after the last new address, at most 12 s after the start.</summary>
            public long SampleEnd => Math.Min(LastNew + SweepDetectWindowMs, Start + SweepLengthMs);
            /// <summary>Recorded only once no full check could still overlap it (a full check's window starts at most
            /// 6 s before it is recognised).</summary>
            public long DecideAt => SampleEnd + SweepDetectWindowMs + PairWindowMs;
        }

        private bool IsPartialCheck(HashSet<uint> ips)
        {
            int cod = 0;
            var regions = new HashSet<string>(StringComparer.Ordinal);
            foreach (var ip in ips)
            {
                var r = _db.Lookup(ip);
                if (r == null || !r.Cod) continue;
                cod++;
                regions.Add(r.Key);
            }
            return cod >= PartialMinCod && regions.Count >= PartialMinRegions;
        }

        // ------------------------------------------------------------------ periodic

        /// <summary>Call about once per second with the same clock as OnPacket.</summary>
        public void Tick(long nowMs)
        {
            var events = new List<EngineEvent>();
            lock (_gate)
            {
                long dt = _lastTick < 0 ? 1000 : Math.Max(1, nowMs - _lastTick);
                _lastTick = nowMs;
                events.AddRange(_pending);
                _pending.Clear();
                if (_sweepOpenAt >= 0 && nowMs - _sweepOpenAt >= SweepLengthMs) events.Add(CloseSweep(nowMs));
                while (_partials.Count > 0 && nowMs >= _partials[0].DecideAt)
                {
                    var p = _partials[0];
                    _partials.RemoveAt(0);
                    events.Add(MeasurePartial(p, p.Joined.Keys.ToHashSet(), p.SampleEnd));
                }
                TrackMatch(nowMs, dt, events);
                // forget remotes idle for 10 minutes
                if (_remotes.Count > 2000 || nowMs % 60000 < dt)
                {
                    foreach (var k in _remotes.Where(kv => nowMs - kv.Value.LastSeen > 600000 && kv.Key != _matchIp).Select(kv => kv.Key).ToList())
                        _remotes.Remove(k);
                }
            }
            foreach (var e in events) Event?.Invoke(e);
        }

        private EngineEvent CloseSweep(long nowMs)
        {
            // v0.2.7 window; replies already recorded by a partial check are excluded (review v0.2.8 F11). With packets in
            // time order a full check never starts before a recorded partial check's span ends, so this changes nothing
            // there; it only stops a delayed packet from letting one reply count twice.
            long from = _sweepOpenAt;
            var res = Measure(_sweepIps, (ip, r) => r.Samples.Where(s => s.T >= from && s.T <= nowMs && s.T > r.ClaimedUntil).Select(s => s.Rtt).ToList(), partial: false);
            foreach (var ip in _sweepIps) if (_remotes.TryGetValue(ip, out var r)) r.Samples.Clear();
            _sweepOpenAt = -1;
            _sweepIps.Clear();
            return Finish(res);
        }

        /// <summary>A partial check uses only replies inside its own time span and leaves the samples in place, so a
        /// full check that follows (and may reuse addresses) still measures from its own window.</summary>
        private EngineEvent MeasurePartial(PartialCheck c, HashSet<uint> ips, long toMs)
        {
            var res = Measure(ips, (ip, r) => c.Replies.TryGetValue(ip, out var l)
                                  ? l.Where(s => s.T >= c.Start && s.T <= toMs && s.T > r.ClaimedUntil).Select(s => s.Rtt).ToList()
                                  : new List<double>(), partial: true);
            foreach (var ip in ips) if (_remotes.TryGetValue(ip, out var r)) r.ClaimedUntil = Math.Max(r.ClaimedUntil, toMs);
            return Finish(res);
        }

        private EngineEvent Finish(SweepResult res)
        {
            LastSweep = res;
            SweepCount++;
            return new EngineEvent { Kind = EngineEventKind.SweepFinished, Sweep = res };
        }

        private SweepResult Measure(IReadOnlyCollection<uint> ips, Func<uint, Remote, List<double>> samplesOf, bool partial)
        {
            var now = _utcNow();
            var res = new SweepResult { TimeUtc = now, Probed = ips.Count, Partial = partial };
            var byRegion = new Dictionary<string, (List<double> Ms, int Ips, string LastIp)>(StringComparer.Ordinal);
            foreach (var ip in ips)
            {
                if (!_remotes.TryGetValue(ip, out var r)) continue;
                var samples = samplesOf(ip, r);
                double? ms = samples.Count > 0 ? MedianOf(samples) : null;
                if (ms != null) res.Replied++;
                var region = _db.Lookup(ip);
                if (region == null)
                {
                    res.UnknownIps.Add(IpV4.ToText(ip));
                    continue;
                }
                if (!byRegion.TryGetValue(region.Key, out var acc)) acc = (new List<double>(), 0, "");
                if (ms != null) acc.Ms.Add(ms.Value);
                byRegion[region.Key] = (acc.Ms, acc.Ips + 1, IpV4.ToText(ip));
            }
            foreach (var (key, acc) in byRegion)
            {
                if (!_stats.TryGetValue(key, out var st)) { st = new RegionStat { Key = key }; _stats[key] = st; }
                double? med = acc.Ms.Count > 0 ? MedianOf(acc.Ms) : null;
                if (med != null)
                {
                    // v0.2.9 (review F01): a region being re-tested starts a new window, so its old results (the ones set
                    // aside) can neither keep it blocked after it got faster nor keep it allowed after a new slow result
                    if (_retestKeys.Remove(key)) st.Recent.Clear();
                    st.Recent.Add(Math.Round(med.Value, 1));
                    if (st.Recent.Count > KeepSweeps) st.Recent.RemoveAt(0);
                    st.Best = st.Best == null ? med : Math.Min(st.Best.Value, med.Value);
                    st.Sweeps++;
                    st.LastSeenUtc = now;
                }
                else
                {
                    st.SilentSweeps++;
                    st.LastSilentUtc = now;
                }
                st.LastIp = acc.LastIp;
                res.Regions.Add(new SweepRegionResult { Key = key, Ms = med == null ? null : Math.Round(med.Value, 1), Ips = acc.Ips });
            }
            res.Regions.Sort((a, b) => (a.Ms ?? double.MaxValue).CompareTo(b.Ms ?? double.MaxValue));
            return res;
        }

        private void TrackMatch(long nowMs, long dt, List<EngineEvent> events)
        {
            uint bestIp = 0;
            double bestPps = 0;
            foreach (var (ip, r) in _remotes)
            {
                double pps = r.TickPackets * 1000.0 / dt;
                if (pps >= MatchStartPps)
                {
                    if (r.HighTicks == 0) r.FirstHighAt = nowMs;
                    r.HighTicks++;
                    r.LastHighAt = nowMs;
                }
                else r.HighTicks = 0;
                if (ip == _matchIp && _match != null)
                {
                    _match.Packets = r.Packets;
                    _matchLowTicks = pps < MatchIdlePps ? _matchLowTicks + 1 : 0;
                    if (pps >= MatchIdlePps) _matchLastActiveMs = nowMs;
                }
                if (r.HighTicks >= MatchStartTicks && pps > bestPps) { bestPps = pps; bestIp = ip; }
                r.TickPackets = 0;
            }

            if (_match != null && _matchLowTicks >= MatchEndTicks)
                events.Add(EndMatch());

            if (bestIp != 0 && bestIp != _matchIp)
            {
                if (_match != null) events.Add(EndMatch());
                StartMatch(bestIp, nowMs);
            }

            if (_match != null && !_matchConfirmed && _matchLastActiveMs - _matchStartMs >= MatchConfirmMs)
            {
                _matchConfirmed = true;
                events.Add(new EngineEvent { Kind = EngineEventKind.MatchStarted, Match = _match });
            }
        }

        private void StartMatch(uint ip, long nowMs)
        {
            var region = _db.Lookup(ip);
            _stats.TryGetValue(region?.Key ?? "", out var st);
            _matchIp = ip;
            _matchLowTicks = 0;
            _matchStartMs = nowMs;
            _matchLastActiveMs = nowMs;
            _matchConfirmed = false;
            _match = new MatchRecord
            {
                StartUtc = _utcNow(),
                Ip = IpV4.ToText(ip),
                RegionKey = region?.Key,
                City = region?.City ?? "Unknown",
                Cc = region?.Cc ?? "",
                Provider = region?.Provider ?? "",
                LatencyMs = st?.Median,
                Packets = _remotes.TryGetValue(ip, out var r) ? r.Packets : 0,
            };
        }

        private EngineEvent EndMatch()
        {
            var m = _match!;
            m.EndUtc = _utcNow();
            bool confirmed = _matchConfirmed;
            if (confirmed)
            {
                _history.Add(m);
                if (_history.Count > KeepHistory) _history.RemoveAt(0);
            }
            _match = null;
            _matchIp = 0;
            _matchLowTicks = 0;
            _matchConfirmed = false;
            return new EngineEvent { Kind = confirmed ? EngineEventKind.MatchEnded : EngineEventKind.MatchDiscarded, Match = m };
        }

        // ------------------------------------------------------------------ state

        /// <summary>Server with match-like traffic right now, confirmed or not. Used to never block it mid-game.</summary>
        public MatchRecord? CurrentMatch { get { lock (_gate) return _match; } }

        /// <summary>Servers with gameplay-rate traffic (gameplay-sized packets at match rate) in the last windowMs,
        /// including ones not yet confirmed as the match (they need 3 ticks): protected provisionally.</summary>
        public List<uint> RecentGameplayIps(long nowMs, long windowMs)
        {
            lock (_gate)
                return _remotes.Where(kv => Recent(kv.Value.LastHighAt) || Recent(kv.Value.LastBurstAt)).Select(kv => kv.Key).ToList();
            bool Recent(long t) => t >= 0 && nowMs - t <= windowMs;
        }
        /// <summary>The current match once it lasted <see cref="MatchConfirmMs"/>; what the UI shows.</summary>
        public MatchRecord? ConfirmedMatch { get { lock (_gate) return _matchConfirmed ? _match : null; } }
        public uint CurrentMatchIp { get { lock (_gate) return _matchIp; } }

        public List<RegionStat> GetStats() { lock (_gate) return _stats.Values.Select(Clone).ToList(); }

        /// <summary>v0.2.9: regions whose old result is set aside for a re-test (Planner reason "retest"). Their next
        /// successful measurement replaces the old results instead of joining them; set from every plan build.</summary>
        private HashSet<string> _retestKeys = new(StringComparer.Ordinal);
        /// <param name="seenAtSnapshot">LastSeenUtc of each region in the stats snapshot the plan was built from (review
        /// v0.2.9 R2-01): a region measured after that snapshot is not marked again, so a stale plan cannot re-arm a
        /// re-test the measurement already consumed.</param>
        public void SetRetestKeys(IEnumerable<string> keys, IReadOnlyDictionary<string, DateTime?>? seenAtSnapshot = null)
        {
            var wanted = keys.ToList();
            lock (_gate)
            {
                var set = new HashSet<string>(StringComparer.Ordinal);
                foreach (var k in wanted)
                {
                    // R3: with a snapshot, a key must be in it and in the current stats with the same LastSeenUtc
                    if (seenAtSnapshot != null && (!seenAtSnapshot.TryGetValue(k, out var seen)
                        || !_stats.TryGetValue(k, out var cur) || cur.LastSeenUtc != seen)) continue;
                    set.Add(k);
                }
                _retestKeys = set;
            }
        }
        internal bool IsRetesting(string key) { lock (_gate) return _retestKeys.Contains(key); }
        public List<MatchRecord> GetHistory() { lock (_gate) return _history.ToList(); }

        public void LoadState(IEnumerable<RegionStat>? stats, IEnumerable<MatchRecord>? history)
        {
            lock (_gate)
            {
                _stats.Clear();
                foreach (var s in stats ?? Enumerable.Empty<RegionStat>())
                    if (!string.IsNullOrEmpty(s.Key)) _stats[s.Key] = Clone(s);
                _history.Clear();
                // drop short sessions saved by 0.1.x (lobby handoffs, not matches)
                _history.AddRange((history ?? Enumerable.Empty<MatchRecord>())
                    .Where(m => m.EndUtc == null || (m.EndUtc.Value - m.StartUtc).TotalMilliseconds >= MatchConfirmMs)
                    .TakeLast(KeepHistory));
            }
        }

        public void ResetStats()
        {
            // review v0.2.8 F06: a check measured just before the reset must not be reported after it
            lock (_gate) { _stats.Clear(); _history.Clear(); LastSweep = null; SweepCount = 0; _pending.Clear(); _partials.Clear(); _partialProbes.Clear(); _retestKeys = new HashSet<string>(StringComparer.Ordinal); }
        }

        private static RegionStat Clone(RegionStat s) => new()
        {
            Key = s.Key, Recent = s.Recent.ToList(), Best = s.Best, Sweeps = s.Sweeps, SilentSweeps = s.SilentSweeps,
            LastSeenUtc = s.LastSeenUtc, LastSilentUtc = s.LastSilentUtc, LastIp = s.LastIp,
        };
    }
}
