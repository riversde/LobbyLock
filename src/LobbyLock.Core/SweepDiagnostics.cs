using System;
using System.Collections.Generic;
using System.Linq;

namespace LobbyLock.Core
{
    /// <summary>
    /// Diagnostic only (issue #013). Looks at small UDP packets (up to 300 B) to and from addresses in KNOWN COD SERVER
    /// RANGES (regions flagged <c>cod</c>; these ranges may also host other services), on every local port, so the log
    /// shows whether COD's server checks moved to another socket or changed size, or whether nothing like a check was
    /// sent at all. It changes no measurement, rule or state. It keeps no packet contents and logs no addresses: per
    /// burst one line with counts, size categories, region count, port numbers and duration; every 15 minutes one
    /// coverage line. Traffic to and from other addresses is ignored entirely.
    /// </summary>
    public sealed class SweepDiagnostics
    {
        public const int MaxPayload = 300;        // checks were 18 B out / 27-29 B in; room for a changed format
        public const int SmallMax = 64;           // what QosEngine counts as a probe
        public const int WindowMs = 6000;         // like QosEngine.SweepDetectWindowMs, across ALL local ports
        public const int MinDistinct = 8;         // like QosEngine.SweepMinDistinct
        public const int QuietCloseMs = 4000;     // a burst ends this long after its last NEW destination (hard deadline)
        public const int MaxBurstMs = 30000;      // and is cut this long after its first probe (hard deadline)
        public const int MaxDestinations = 256;   // per burst; more are counted as "not tracked"
        public const int MaxLocalPorts = 64;      // distinct local ports counted per burst; more shown as "64+"
        public const int PortSample = 3;          // local / remote port numbers listed per burst
        public const int MaxQueue = 4096;         // opening window; overflow is counted and reported
        public const int MaxLinesPerHour = 30;    // burst lines incl. the "not logged" note
        public const int CoverageEveryMs = 15 * 60 * 1000;
        public const int MaxCoverageDestinations = 1024;
        private const int None = int.MaxValue;

        private sealed class Dest
        {
            public string Region = "";
            public int MinOutWatched = None, MinOutOther = None;   // smallest probe per port class (review v0.2.7 R2-1)
            public int MinIn = -1;
        }

        private sealed class Burst
        {
            public long First = -1, LastNew;
            public readonly Dictionary<uint, Dest> Dests = new();
            public int NotTracked;
            public readonly HashSet<ushort> LocalPorts = new();
            public bool LocalPortsFull;
            public readonly SortedSet<ushort> OtherPorts = new();
            public readonly SortedSet<ushort> RemotePorts = new();
            public bool OtherPortsMore, RemotePortsMore;
        }

        private readonly record struct Seen(long T, uint Ip, string Region, bool Out, ushort LocalPort, bool Watched, ushort RemotePort, int Len);

        private readonly Func<uint, Region?> _lookup;
        private readonly object _gate = new();
        private readonly Queue<Seen> _window = new();
        private readonly Dictionary<uint, int> _windowOut = new();   // outbound packets per destination in the window
        private Burst? _active;
        private readonly List<Burst> _closed = new();
        private readonly Queue<long> _linesAt = new();
        private int _suppressed;
        // coverage since the last coverage line
        private long _covStart = -1;
        private long _covOutWatched, _covOutOther, _covOutSmall, _covOutMedium, _covIn, _covOverflow;
        private int _covBursts;
        private readonly HashSet<uint> _covDests = new();
        private bool _covDestsFull;

        public SweepDiagnostics(Func<uint, Region?> lookup) { _lookup = lookup; }

        public int BurstCount { get; private set; }

        /// <summary>One UDP packet between this PC and a public address. <paramref name="watched"/>: the local port is one
        /// of the game ports LobbyLock measures from.</summary>
        public void OnPacket(long t, ushort localPort, bool outbound, uint remote, ushort remotePort, int payload, bool watched)
        {
            if (payload > MaxPayload || !IpV4.IsPublic(remote)) return;
            var region = _lookup(remote);                     // thread-safe, cached; outside our lock
            if (region == null || !region.Cod) return;        // only known COD server ranges
            var s = new Seen(t, remote, region.Key, outbound, localPort, watched, remotePort, payload);
            lock (_gate)
            {
                if (_covStart < 0) _covStart = t;
                Count(s);
                // close an expired burst on arrival, so separate bursts are never merged
                if (_active != null && Expired(_active, t)) CloseActive();
                if (_active != null) { AddTo(_active, s); return; }
                _window.Enqueue(s);
                if (s.Out) _windowOut[s.Ip] = _windowOut.GetValueOrDefault(s.Ip) + 1;
                while (_window.Count > 0 && (t - _window.Peek().T > WindowMs || _window.Count > MaxQueue))
                {
                    bool overflow = _window.Count > MaxQueue && t - _window.Peek().T <= WindowMs;
                    var old = _window.Dequeue();
                    if (overflow) _covOverflow++;
                    if (old.Out && --_windowOut[old.Ip] == 0) _windowOut.Remove(old.Ip);
                }
                if (!s.Out || _windowOut.Count < MinDistinct) return;
                var b = new Burst();
                foreach (var x in _window) AddTo(b, x);       // replay in arrival order: replies count only after a probe
                _window.Clear();
                _windowOut.Clear();
                _active = b;
                _covBursts++;                                 // counted when recognised, in this coverage period (R2-2)
            }
        }

        private static bool Expired(Burst b, long now) => now - b.LastNew >= QuietCloseMs || now - b.First >= MaxBurstMs;

        private void Count(in Seen s)
        {
            if (!s.Out) { _covIn++; return; }
            if (s.Watched) _covOutWatched++; else _covOutOther++;
            if (s.Len <= SmallMax) _covOutSmall++; else _covOutMedium++;
            if (_covDests.Count < MaxCoverageDestinations) _covDests.Add(s.Ip); else if (!_covDests.Contains(s.Ip)) _covDestsFull = true;
        }

        private static void AddTo(Burst b, in Seen s)
        {
            if (s.Out)
            {
                if (!b.Dests.TryGetValue(s.Ip, out var d))
                {
                    if (b.Dests.Count >= MaxDestinations) { b.NotTracked++; return; }
                    d = new Dest { Region = s.Region };
                    b.Dests[s.Ip] = d;
                    if (b.First < 0) b.First = s.T;            // duration from the first probe, not a rejected reply (R2-4)
                    b.LastNew = s.T;
                }
                if (s.Watched) d.MinOutWatched = Math.Min(d.MinOutWatched, s.Len);
                else d.MinOutOther = Math.Min(d.MinOutOther, s.Len);
                if (!b.LocalPorts.Contains(s.LocalPort))
                {
                    if (b.LocalPorts.Count < MaxLocalPorts) b.LocalPorts.Add(s.LocalPort); else b.LocalPortsFull = true;
                }
                if (!s.Watched && !b.OtherPorts.Contains(s.LocalPort))
                {
                    if (b.OtherPorts.Count < PortSample) b.OtherPorts.Add(s.LocalPort); else b.OtherPortsMore = true;
                }
                if (!b.RemotePorts.Contains(s.RemotePort))
                {
                    if (b.RemotePorts.Count < PortSample) b.RemotePorts.Add(s.RemotePort); else b.RemotePortsMore = true;
                }
            }
            else if (b.Dests.TryGetValue(s.Ip, out var d))   // a reply only from a destination already probed
            {
                d.MinIn = d.MinIn < 0 ? s.Len : Math.Min(d.MinIn, s.Len);
            }
        }

        private void CloseActive()
        {
            if (_active == null) return;
            _closed.Add(_active);
            _active = null;
            BurstCount++;
        }

        /// <summary>Start a new coverage period: every counter is cleared, whether a line was written or not (R2-2).</summary>
        private void ResetCoverage(long start)
        {
            _covStart = start;
            _covOutWatched = _covOutOther = _covOutSmall = _covOutMedium = _covIn = _covOverflow = 0;
            _covBursts = 0;
            _covDests.Clear();
            _covDestsFull = false;
        }

        /// <summary>Close finished bursts and return log lines (burst lines rate-limited; one coverage line every 15 min).
        /// Call about once per second.</summary>
        public List<string> Flush(long now)
        {
            List<Burst> done;
            var lines = new List<string>();
            string? coverage = null;
            lock (_gate)
            {
                if (_active != null && Expired(_active, now)) CloseActive();
                done = new List<Burst>(_closed);
                _closed.Clear();
                if (_covStart >= 0 && now - _covStart >= CoverageEveryMs)
                {
                    if (_covOutWatched + _covOutOther + _covIn + _covBursts > 0)
                        coverage = $"Diagnostic coverage (last {(now - _covStart) / 60000} min): small UDP to/from known COD server ranges: " +
                                   $"out {_covOutWatched + _covOutOther} (watched game ports {_covOutWatched}, other ports {_covOutOther}; " +
                                   $"<=64 B {_covOutSmall}, 65-300 B {_covOutMedium}) to {_covDests.Count}{(_covDestsFull ? "+" : "")} destinations, " +
                                   $"in {_covIn}, bursts {_covBursts}, window overflow {_covOverflow}";
                    // an empty period writes nothing; counting restarts with the next packet
                    ResetCoverage(coverage != null ? now : -1);
                }
                while (_linesAt.Count > 0 && now - _linesAt.Peek() > 3600_000) _linesAt.Dequeue();
                // a pending "not logged" note goes first and uses the same budget
                if (_suppressed > 0 && _linesAt.Count < MaxLinesPerHour)
                {
                    lines.Add($"Diagnostic: {_suppressed} more bursts not logged (limit {MaxLinesPerHour} lines per hour)");
                    _linesAt.Enqueue(now);
                    _suppressed = 0;
                }
                var budget = new List<Burst>();
                foreach (var b in done)
                {
                    if (_linesAt.Count >= MaxLinesPerHour) { _suppressed++; continue; }
                    _linesAt.Enqueue(now);
                    budget.Add(b);
                }
                done = budget;
            }
            foreach (var b in done) lines.Add(Describe(b));   // closed bursts are no longer changed: no lock needed
            if (coverage != null) lines.Add(coverage);
            return lines;
        }

        private static string Sizes(IEnumerable<int> mins)
        {
            int small = 0, medium = 0;
            foreach (var m in mins) { if (m == None) continue; if (m <= SmallMax) small++; else medium++; }
            return $"{small + medium} (<=64 B {small}, 65-300 B {medium})";
        }

        private static string Describe(Burst b)
        {
            var d = b.Dests.Values;
            int regions = d.Select(x => x.Region).Distinct().Count();
            int replied = d.Count(x => x.MinIn >= 0);
            int rSmall = d.Count(x => x.MinIn >= 0 && x.MinIn <= SmallMax), rMedium = replied - rSmall;
            string other = b.OtherPorts.Count > 0 ? $"; sample of other local ports {string.Join(",", b.OtherPorts)}{(b.OtherPortsMore ? ",..." : "")}" : "";
            string more = b.NotTracked > 0 ? $" (+{b.NotTracked} probes to further destinations not tracked)" : "";
            string lp = b.LocalPorts.Count + (b.LocalPortsFull ? "+" : "");
            return $"Diagnostic: burst to known COD server ranges: {b.Dests.Count} destinations in {regions} regions{more}, " +
                   $"from {lp} local ports; destinations probed via watched game ports {Sizes(d.Select(x => x.MinOutWatched))}, " +
                   $"via other ports {Sizes(d.Select(x => x.MinOutOther))}{other}; " +
                   $"replies from {replied} (<=64 B {rSmall}, 65-300 B {rMedium}); " +
                   $"sample of remote ports {string.Join(",", b.RemotePorts)}{(b.RemotePortsMore ? ",..." : "")}, {(b.LastNew - b.First) / 1000.0:0.0} s";
        }
    }
}
