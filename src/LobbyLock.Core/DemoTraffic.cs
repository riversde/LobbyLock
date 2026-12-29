using System;
using System.Collections.Generic;
using System.Linq;

namespace LobbyLock.Core
{
    /// <summary>
    /// Synthetic game traffic for Demo mode (and tests): periodic QoS sweeps to every COD region and
    /// matches on the best allowed region. Latency is modelled from distance to a home location.
    /// Regions the caller reports as blocked never reply (as the firewall would cause).
    /// </summary>
    public sealed class DemoTraffic
    {
        public const int SweepEveryMs = 90000;
        public const int MatchLengthMs = 70000; // > QosEngine.MatchConfirmMs, ends before the next sweep

        private readonly List<(Region R, uint Ip, double Rtt)> _targets;
        private readonly Random _rnd;
        private long _nextSweep;
        private long _matchStart = -1, _matchEnd = -1;
        private uint _matchIp;
        private readonly List<(long T, bool Out, uint Ip, int Len)> _queue = new();

        public DemoTraffic(RegionDb db, double homeLat = 18.4, double homeLon = -66.1, int seed = 7, long startMs = 0)
        {
            _rnd = new Random(seed);
            _targets = db.Regions.Where(r => r.Cod && r.Lat != null && r.Ranges.Count > 0)
                .Select(r => (r, r.Ranges[0].Start + 10, RttFor(homeLat, homeLon, r.Lat!.Value, r.Lon!.Value)))
                .ToList();
            _nextSweep = startMs + 4000;
        }

        public static double RttFor(double lat1, double lon1, double lat2, double lon2)
        {
            double R = 6371, d2r = Math.PI / 180;
            double dLat = (lat2 - lat1) * d2r, dLon = (lon2 - lon1) * d2r;
            double a = Math.Sin(dLat / 2) * Math.Sin(dLat / 2) + Math.Cos(lat1 * d2r) * Math.Cos(lat2 * d2r) * Math.Sin(dLon / 2) * Math.Sin(dLon / 2);
            double km = 2 * R * Math.Asin(Math.Sqrt(a));
            return 20 + km * 0.019;
        }

        /// <summary>Emit every packet due in (from, to]. isBlocked(ip) = firewall would drop it.</summary>
        public void Advance(long from, long to, Func<uint, bool> isBlocked, Action<long, bool, uint, int> emit)
        {
            if (to >= _nextSweep && _nextSweep > from)
            {
                long t = _nextSweep;
                foreach (var (r, ip, rtt) in _targets)
                {
                    long pt = t + _rnd.Next(0, 2500);
                    for (int i = 0; i < 6; i++)
                    {
                        _queue.Add((pt, true, ip, 18));
                        double j = rtt * (0.95 + _rnd.NextDouble() * 0.1);
                        if (!isBlocked(ip)) _queue.Add((pt + (long)j, false, ip, 27));
                        pt += (long)j + 3;
                    }
                }
                // next match on the best region that still answers
                var best = _targets.Where(x => !isBlocked(x.Ip)).OrderBy(x => x.Rtt + _rnd.NextDouble() * 25).FirstOrDefault();
                if (best.R != null)
                {
                    _matchIp = best.Ip + 1;
                    _matchStart = t + 15000;
                    _matchEnd = _matchStart + MatchLengthMs;
                }
                _nextSweep += SweepEveryMs;
            }
            if (_matchStart >= 0)
            {
                long s = Math.Max(from + 1, _matchStart), e = Math.Min(to, _matchEnd);
                for (long t = s - (s - _matchStart) % 16; t <= e; t += 16)
                {
                    if (t <= from) continue;
                    _queue.Add((t, true, _matchIp, 210));
                    if ((t / 16) % 3 == 0) _queue.Add((t + 5, false, _matchIp, 1100));
                }
                if (to >= _matchEnd) _matchStart = -1;
            }
            _queue.Sort((a, b) => a.T.CompareTo(b.T));
            int n = 0;
            foreach (var p in _queue)
            {
                if (p.T > to) break;
                emit(p.T, p.Out, p.Ip, p.Len);
                n++;
            }
            _queue.RemoveRange(0, n);
        }
    }
}
