using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.Json;
using LobbyLock.Core;

namespace CoreCheck
{
    /// <summary>Plain console test runner: prints PASS/FAIL per check, exit code = failures.</summary>
    internal static class Program
    {
        private static int _fail, _pass;

        private static void Check(string name, bool ok, string? detail = null)
        {
            if (ok) { _pass++; Console.WriteLine("PASS " + name); }
            else { _fail++; Console.WriteLine("FAIL " + name + (detail == null ? "" : "  -> " + detail)); }
        }

        private static uint Ip(string s) { IpV4.TryParse(s, out var ip); return ip; }

        private static int Main(string[] args)
        {
            if (args.Length == 2 && args[0] == "--dump-state")
            {
                // realistic UI state for the web dev harness: demo traffic, filter on, mid-match
                var db = RegionDb.LoadEmbedded();
                long clock = 1000;
                var now = DateTime.UtcNow.AddMinutes(-7);
                var c = new AppController(TempDir(), new MemoryFirewall(), null, "0.1.0", demo: true, clockMs: () => clock, utcNow: () => now, db: db);
                c.Start();
                c.HandleCommand("{\"cmd\":\"setFilter\",\"value\":true}");
                c.HandleCommand("{\"cmd\":\"finishOnboarding\"}");
                c.HandleCommand("{\"cmd\":\"setOverride\",\"key\":\"vultr:US:Dallas\",\"mode\":\"allow\"}");
                // 450 s: inside the 5th demo match, after its 60 s confirmation
                for (int s = 0; s < 450; s++) { clock += 1000; now = now.AddSeconds(1); c.Tick(); }
                File.WriteAllText(args[1], "window.LL_MOCK_STATE = " + c.BuildStateJson() + ";\n");
                Console.WriteLine("state written: " + args[1]);
                return 0;
            }
            var sections = new (string Name, Action Run)[]
            {
                ("ip", IpTests), ("packets", PacketTests), ("regiondb", RegionDbTests), ("engine", EngineTests),
                ("planner", PlannerTests), ("feeds", FeedTests), ("settings", SettingsTests),
                ("controller", ControllerTests), ("startup-hold", StartupHoldTests), ("review-v016", ReviewV016Tests), ("review-v017", ReviewV017Tests), ("exit-cause", ExitCauseTests), ("exit-heartbeat", ExitCauseHeartbeatTest), ("review-v019", ReviewV019Tests), ("issue-010", Issue010Tests), ("issue-011", Issue011Tests), ("issue-013", Issue013Tests), ("retest", RetestTests), ("feed-guard", FeedGuardTests), ("demo", DemoTests),
            };
            foreach (var (name, run) in sections)
            {
                try { run(); }
                catch (Exception ex) { Check(name + ": no exception", false, ex.ToString()); }
            }
            Console.WriteLine($"{_pass} passed, {_fail} failed");
            Console.WriteLine(_fail == 0 ? "ALL PASSED" : "FAILED");
            return _fail;
        }

        // ------------------------------------------------------------------ fixtures

        private static List<(string Time, string Ip, double Ms)> Sweeps()
        {
            var rows = new List<(string, string, double)>();
            var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "cod_sweeps_20261220.csv");
            foreach (var line in File.ReadAllLines(path).Skip(1))
            {
                var f = SplitCsv(line.TrimEnd('\r'));
                rows.Add((f[0], f[1], double.Parse(f[5], System.Globalization.CultureInfo.InvariantCulture)));
            }
            return rows;
        }

        private static List<string> SplitCsv(string line)
        {
            var r = new List<string>();
            var sb = new StringBuilder();
            bool q = false;
            foreach (var ch in line)
            {
                if (ch == '"') q = !q;
                else if (ch == ',' && !q) { r.Add(sb.ToString()); sb.Clear(); }
                else sb.Append(ch);
            }
            r.Add(sb.ToString());
            return r;
        }

        private static string TempDir()
        {
            var d = Path.Combine(Path.GetTempPath(), "lobbylock-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(d);
            return d;
        }

        /// <summary>Feed one stop-and-wait QoS sweep (6 probes per IP) into the engine.</summary>
        private static long FeedSweep(QosEngine e, long t0, IEnumerable<(string Ip, double Ms)> targets, Func<string, bool>? silent = null)
        {
            long maxT = t0;
            int i = 0;
            foreach (var (ip, ms) in targets)
            {
                long t = t0 + (i++ % 20) * 100;
                for (int k = 0; k < 6; k++)
                {
                    e.OnPacket(t, true, Ip(ip), 18);
                    t += (long)ms;
                    if (silent == null || !silent(ip)) e.OnPacket(t, false, Ip(ip), 27);
                    t += 3;
                }
                maxT = Math.Max(maxT, t);
            }
            return maxT;
        }

        // ------------------------------------------------------------------ tests

        private static void IpTests()
        {
            Check("ip: parse", IpV4.TryParse("45.77.160.91", out var ip) && IpV4.ToText(ip) == "45.77.160.91");
            Check("ip: reject bad", !IpV4.TryParse("1.2.3", out _) && !IpV4.TryParse("1.2.3.256", out _) && !IpV4.TryParse("a.b.c.d", out _) && !IpV4.TryParse("2001:db8::1", out _));
            Check("ip: cidr range", IpV4.TryParseCidr("10.1.2.99/24", out var s, out var e) && IpV4.ToText(s) == "10.1.2.0" && IpV4.ToText(e) == "10.1.2.255");
            Check("ip: cidr /0", IpV4.TryParseCidr("0.0.0.0/0", out s, out e) && s == 0 && e == uint.MaxValue);
            Check("ip: cidr bad len", !IpV4.TryParseCidr("1.2.3.4/33", out _, out _));
            var c = IpV4.ToCidrs(new[] { (Ip("10.0.0.0"), Ip("10.0.0.127")), (Ip("10.0.0.128"), Ip("10.0.0.255")), (Ip("10.0.1.0"), Ip("10.0.1.255")) });
            Check("ip: merge adjacent -> /23", c.Count == 1 && c[0] == "10.0.0.0/23", string.Join(",", c));
            var odd = IpV4.RangeToCidrs(Ip("10.0.0.1"), Ip("10.0.0.6")).ToList();
            Check("ip: odd range exact cover", string.Join(",", odd) == "10.0.0.1/32,10.0.0.2/31,10.0.0.4/31,10.0.0.6/32", string.Join(",", odd));
            var all = IpV4.RangeToCidrs(0, uint.MaxValue).ToList();
            Check("ip: full space", all.Count == 1 && all[0] == "0.0.0.0/0");
            Check("ip: public/private", IpV4.IsPublic(Ip("45.77.160.91")) && !IpV4.IsPublic(Ip("192.168.100.26")) && !IpV4.IsPublic(Ip("100.69.195.2"))
                                        && !IpV4.IsPublic(Ip("239.255.255.250")) && !IpV4.IsPublic(Ip("255.255.255.255")) && !IpV4.IsPublic(Ip("172.20.1.1")));
        }

        private static void PacketTests()
        {
            var b = PacketParser.Build(Ip("192.168.100.26"), Ip("45.77.160.91"), 3075, 44998, 18);
            Check("packet: parse built UDP", PacketParser.TryParseIPv4Udp(b, out var p) && p.Src == Ip("192.168.100.26") && p.Dst == Ip("45.77.160.91")
                                              && p.SrcPort == 3075 && p.DstPort == 44998 && p.PayloadLength == 18);
            var tcp = (byte[])b.Clone(); tcp[9] = 6;
            Check("packet: reject TCP", !PacketParser.TryParseIPv4Udp(tcp, out _));
            var frag = (byte[])b.Clone(); frag[7] = 0x10;
            Check("packet: reject non-first fragment", !PacketParser.TryParseIPv4Udp(frag, out _));
            Check("packet: reject short", !PacketParser.TryParseIPv4Udp(b.AsSpan(0, 20), out _));
            var v6 = (byte[])b.Clone(); v6[0] = 0x60;
            Check("packet: reject IPv6", !PacketParser.TryParseIPv4Udp(v6, out _));
        }

        private static void RegionDbTests()
        {
            var db = RegionDb.LoadEmbedded();
            Check("db: embedded loads", db.Regions.Count >= 100 && db.PrefixCount >= 5000, $"{db.Regions.Count} regions {db.PrefixCount} prefixes");
            Check("db: 64 COD regions (62 from capture + Finland, Seoul seen live)", db.Regions.Count(r => r.Cod) == 64, db.Regions.Count(r => r.Cod).ToString());
            Check("db: Miami match server", db.Lookup(Ip("45.77.160.91"))?.Key == "vultr:US:Miami");
            Check("db: Atlanta", db.Lookup(Ip("66.42.83.221"))?.City == "Atlanta");
            Check("db: Chicago (Elk Grove)", db.Lookup(Ip("216.128.150.37"))?.City == "Chicago");
            Check("db: Google us-east4", db.Lookup(Ip("35.212.84.101"))?.Key == "gcp:us-east4");
            Check("db: Azure eastus", db.Lookup(Ip("20.231.84.203"))?.Key == "azure:eastus");
            Check("db: Google us-west1 179.x range", db.Lookup(Ip("179.67.64.1"))?.Key == "gcp:us-west1");
            Check("db: Demonware not in any region", db.Lookup(Ip("185.34.107.128")) == null);
            Check("db: home ISP not in any region", db.Lookup(Ip("38.50.93.43")) == null);
            int mapped = 0, total = 0;
            foreach (var (_, ip, _) in Sweeps())
            {
                total++;
                var r = db.Lookup(Ip(ip));
                if (r != null && r.Cod) mapped++;
            }
            Check("db: every IP from the real PR sweeps maps to a COD region", mapped == total, $"{mapped}/{total}");
            Check("db: COD regions all have coordinates", db.Regions.Where(r => r.Cod).All(r => r.Lat != null && r.Lon != null));
            Check("db: continents known", db.Regions.All(r => r.Continent != "??"), string.Join(",", db.Regions.Where(r => r.Continent == "??").Select(r => r.Key)));
        }

        private static void EngineTests()
        {
            var db = RegionDb.LoadEmbedded();
            var now = new DateTime(2026, 12, 20, 22, 44, 0, DateTimeKind.Utc);
            var e = new QosEngine(db, () => now);
            var events = new List<EngineEvent>();
            e.Event += events.Add;
            var first = Sweeps().Where(r => r.Time == "2026-12-20 18:44:24").Select(r => (r.Ip, r.Ms)).ToList();
            long end = FeedSweep(e, 1000, first);
            e.Tick(end + QosEngine.SweepLengthMs);
            var sweep = events.FirstOrDefault(x => x.Kind == EngineEventKind.SweepFinished)?.Sweep;
            Check("engine: sweep detected", sweep != null);
            Check("engine: all probed IPs replied", sweep != null && sweep.Probed == first.Count && sweep.Replied == first.Count, $"{sweep?.Probed}/{sweep?.Replied} of {first.Count}");
            var stats = e.GetStats().ToDictionary(s => s.Key);
            Check("engine: Miami ~52.8 ms", stats.TryGetValue("vultr:US:Miami", out var mia) && Math.Abs(mia.Median!.Value - 52.8) <= 1.0, mia?.Median?.ToString());
            Check("engine: Sydney Vultr far", stats.TryGetValue("vultr:AU:Alexandria", out var syd) && syd.Median > 300, syd?.Median?.ToString());
            Check("engine: unknown IPs none", sweep != null && sweep.UnknownIps.Count == 0);
            Check("engine: regions sorted fastest first", sweep != null && sweep.Regions.First().Ms <= sweep.Regions.Last(r => r.Ms != null).Ms);

            // second sweep: Europe silent (as if blocked)
            events.Clear();
            var eu = new HashSet<string>(first.Where(t => db.Lookup(Ip(t.Ip))?.Continent == "EU").Select(t => t.Ip));
            long t2 = end + 600000;
            long end2 = FeedSweep(e, t2, first, ip => eu.Contains(ip));
            e.Tick(end2 + QosEngine.SweepLengthMs);
            stats = e.GetStats().ToDictionary(s => s.Key);
            Check("engine: silent region counted", stats["vultr:GB:London"].SilentSweeps == 1 && stats["vultr:GB:London"].Recent.Count == 1);
            Check("engine: replying region gets 2nd sample", stats["vultr:US:Miami"].Recent.Count == 2);

            // fewer than 8 distinct: a partial check only with >= 5 known COD addresses in >= 3 regions (issue #013)
            SweepResult? RunPartial(IEnumerable<(string Ip, double Ms)> probes)
            {
                var ex = new QosEngine(db);
                var evx = new List<EngineEvent>(); ex.Event += evx.Add;
                long tx = FeedSweep(ex, 0, probes);
                ex.Tick(tx + 20000);
                return ex.SweepCount == 1 ? evx.Single(x => x.Kind == EngineEventKind.SweepFinished).Sweep : (ex.SweepCount == 0 ? null : new SweepResult());
            }
            var codFirst = first.Where(p => db.Lookup(Ip(p.Ip))?.Cod == true).ToList();
            // 5 known COD addresses in 5 different regions
            var fiveRegions = codFirst.GroupBy(p => db.Lookup(Ip(p.Ip))!.Key).Select(g => g.First()).Take(5).ToList();
            var part = RunPartial(fiveRegions);
            Check("engine: partial check (5 COD addresses, 5 regions) is measured and marked partial",
                  part != null && part.Partial && part.Probed == 5 && part.Replied == 5 && part.Regions.Count == 5, $"{part?.Probed}/{part?.Replied} partial={part?.Partial}");
            Check("engine: 4 probes is not a sweep", RunPartial(fiveRegions.Take(4)) == null);
            // 5+ COD addresses but only 2 regions -> not a check
            var byRegion2 = codFirst.GroupBy(p => db.Lookup(Ip(p.Ip))!.Key).ToList();
            var twoRegions = new List<(string Ip, double Ms)>();
            foreach (var g in byRegion2.Take(2)) twoRegions.AddRange(g);
            // pad with extra addresses in those same two regions' prefixes if the fixture has too few
            var regionKeys2 = byRegion2.Take(2).Select(g => g.Key).ToHashSet();
            var pad = db.Regions.Where(r => regionKeys2.Contains(r.Key)).SelectMany(r => r.Prefixes)
                        .Select(p => { IpV4.TryParse(p.Split('/')[0], out var a); return a + 7; })
                        .Where(a => regionKeys2.Contains(db.Lookup(a)?.Key ?? "")).Select(a => (IpV4.ToText(a), 40.0));
            twoRegions = twoRegions.Concat(pad).DistinctBy(p => p.Item1).Take(7).ToList();
            Check("engine: 7 COD addresses in only 2 regions is not a sweep", twoRegions.Count == 7 && RunPartial(twoRegions) == null, $"{twoRegions.Count} addresses");
            // 5-7 addresses that are not in known COD ranges -> not a check
            var unknown = new[] { "1.1.1.1", "9.9.9.9", "208.67.222.222", "1.0.0.1", "149.112.112.112", "208.67.220.220", "8.26.56.26" }
                          .Where(a => db.Lookup(Ip(a))?.Cod != true).Select(a => (a, 30.0)).ToList();
            Check("engine: 7 addresses outside known COD ranges is not a sweep", unknown.Count >= 5 && RunPartial(unknown) == null);
            // 4 COD in 4 regions + 3 unknown: 7 distinct but only 4 COD -> not a check
            Check("engine: 4 COD + 3 unknown is not a sweep", RunPartial(fiveRegions.Take(4).Concat(unknown.Take(3))) == null);
            // a full check is never marked partial, even though the partial rule opens it earlier
            Check("engine: full check is not marked partial", sweep != null && !sweep.Partial);
            // addresses from the server list itself: n per region, inside that region's ranges
            List<(string Ip, double Ms)> FromRegions(IEnumerable<Region> regions, params int[] perRegion)
            {
                var list = new List<(string, double)>();
                int ri = 0;
                foreach (var reg in regions)
                {
                    if (ri >= perRegion.Length) break;
                    var addrs = reg.Prefixes.Select(p => { IpV4.TryParse(p.Split('/')[0], out var a); return a; })
                                   .SelectMany(a => new[] { a + 1, a + 2, a + 3 }).Where(a => db.Lookup(a)?.Key == reg.Key).Distinct().Take(perRegion[ri]).ToList();
                    if (addrs.Count < perRegion[ri]) continue;
                    list.AddRange(addrs.Select(a => (IpV4.ToText(a), 40.0)));
                    ri++;
                }
                return list;
            }
            var exact = FromRegions(db.Regions.Where(r => r.Cod), 2, 2, 1);
            var exactRes = RunPartial(exact);
            Check("engine: exactly 5 COD addresses in exactly 3 regions is a partial check",
                  exact.Count == 5 && exactRes != null && exactRes.Partial && exactRes.Probed == 5 && exactRes.Regions.Count == 3, $"{exact.Count} addresses, {exactRes?.Regions.Count} regions");
            var nonCodKnown = FromRegions(db.Regions.Where(r => !r.Cod), 2, 2, 2);
            Check("engine: 6 addresses in 3 known but non-COD regions is not a sweep", nonCodKnown.Count == 6 && RunPartial(nonCodKnown) == null, $"{nonCodKnown.Count} addresses");
            {
                // review v0.2.8 F01/F03: chronological runs (packets and 1 s ticks merged in time order); a partial
                // check never changes how a full check is found or measured, whatever addresses it reuses
                var pool = FromRegions(db.Regions.Where(r => r.Cod), 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1);
                Check("engine: 13 COD addresses in 13 regions for the timing runs", pool.Count == 13, pool.Count.ToString());
                var A = pool.Take(5).ToList(); var B = pool.Skip(5).Take(4).ToList(); var C = pool.Skip(9).Take(4).ToList();
                List<(long T, bool Out, string Ip, int Len)> Probes(long t0, IEnumerable<(string Ip, double Ms)> to, int rtt = 40)
                {
                    var list = new List<(long, bool, string, int)>();
                    int i = 0;
                    foreach (var (ip, _) in to)
                    {
                        long t = t0 + i++ * 100;
                        for (int k = 0; k < 3; k++) { list.Add((t + k * 300, true, ip, 18)); list.Add((t + k * 300 + rtt, false, ip, 27)); }
                    }
                    return list;
                }
                QosEngine? lastEngine = null;
                List<SweepResult> Chrono(params List<(long T, bool Out, string Ip, int Len)>[] parts)
                {
                    var e = new QosEngine(db, () => now);
                    lastEngine = e;
                    var got = new List<SweepResult>();
                    e.Event += x => { if (x.Kind == EngineEventKind.SweepFinished) got.Add(x.Sweep!); };
                    var pk = parts.SelectMany(p => p).ToList();
                    long end = pk.Max(p => p.T) + 20000;
                    var all = pk.Select(p => (p.T, 0, (Action)(() => e.OnPacket(p.T, p.Out, Ip(p.Ip), p.Len))))
                                .Concat(Enumerable.Range(1, (int)(end / 1000)).Select(s => ((long)s * 1000, 1, (Action)(() => e.Tick(s * 1000L)))))
                                .OrderBy(x => x.Item1).ThenBy(x => x.Item2).ToList();
                    foreach (var x in all) x.Item3();
                    return got;
                }
                string Show(List<SweepResult> g) => string.Join(" | ", g.Select(s => $"{s.Probed}/{s.Replied}{(s.Partial ? " partial" : "")}"));
                bool Is(List<SweepResult> g, params (int Probed, bool Partial)[] want) =>
                    g.Count == want.Length && g.Zip(want).All(z => z.First.Probed == z.Second.Probed && z.First.Partial == z.Second.Partial && z.First.Replied == z.First.Probed);
                var keepalive = new List<(long, bool, string, int)>();
                for (long k = 1000; k < 10000; k += 500) { keepalive.Add((k, true, A[0].Ip, 20)); keepalive.Add((k + 30, false, A[0].Ip, 20)); }
                var r1 = Chrono(Probes(0, A), keepalive, Probes(10000, B), Probes(13000, C));
                // the keepalive address is a small probe too, so (exactly as in v0.2.7) the full check counts it: 9
                Check("engine: partial at 0 s, keepalives, new full check at 10-13 s -> partial 5 + full 9 (as v0.2.7)", Is(r1, (5, true), (9, false)), Show(r1));
                var r0 = Chrono(Probes(0, A), Probes(10000, B), Probes(13000, C));
                Check("engine: review scenario 5 at 0 s, 4 new at 10 s, 4 new at 13 s -> partial 5 + full 8", Is(r0, (5, true), (8, false)), Show(r0));
                var r2 = Chrono(Probes(0, A), Probes(10000, A.Take(4), rtt: 90), Probes(13000, C));
                var aKeys = A.Take(4).Select(a => db.Lookup(Ip(a.Ip))!.Key).ToHashSet();
                bool ownReplies = r2.Count == 2
                    && r2[0].Regions.Count(g => aKeys.Contains(g.Key)) == 4 && r2[0].Regions.Where(g => aKeys.Contains(g.Key)).All(g => g.Ms == 40)
                    && r2[1].Regions.Count(g => aKeys.Contains(g.Key)) == 4 && r2[1].Regions.Where(g => aKeys.Contains(g.Key)).All(g => g.Ms == 90);
                Check("engine: full check that reuses 4 addresses of the partial one -> partial 5 + full 8, each with its own replies",
                      Is(r2, (5, true), (8, false)) && ownReplies,
                      Show(r2) + " | " + string.Join(";", r2.Select(s => string.Join(",", s.Regions.Where(g => aKeys.Contains(g.Key)).Select(g => g.Ms)))));
                var r3 = Chrono(Probes(0, A), Probes(10000, C.Take(3).Concat(A)));
                Check("engine: full check, new addresses first then reused -> partial 5 + full 8", Is(r3, (5, true), (8, false)), Show(r3));
                var r3b = Chrono(Probes(0, A), Probes(10000, A.Concat(C.Take(3))));
                Check("engine: full check, reused addresses first then new -> partial 5 + full 8", Is(r3b, (5, true), (8, false)), Show(r3b));
                var r4 = Chrono(Probes(0, pool.Take(12)));
                Check("engine: compact full check -> one full check, no partial", Is(r4, (12, false)), Show(r4));
                var r5 = Chrono(Probes(0, A), Probes(5000, B.Concat(C)));
                Check("engine: full check 5 s after a partial one (as in v0.2.7: one check) -> full 13", Is(r5, (13, false)), Show(r5));
                var r6 = Chrono(Probes(0, A), Probes(4000, B.Take(1)), Probes(8000, B.Skip(1).Take(1)), Probes(11000, B.Skip(2).Take(1)));
                Check("engine: partial check growing with small gaps -> one partial check of 8", Is(r6, (8, true)), Show(r6));
                // review v0.2.8 F07: the partial check already includes the full check's first 4 addresses (5 s gap ok)
                // when the full check is recognised -> the partial keeps only what came before the full check; no reply
                // is counted twice: every region (one address each) gets exactly one history entry
                var D = FromRegions(db.Regions.Where(r => r.Cod).Skip(40), 1, 1, 1, 1, 1);
                var r7 = Chrono(Probes(0, A), Probes(5000, pool.Skip(5).Take(1)), Probes(10000, pool.Skip(6).Take(4)), Probes(13000, pool.Skip(10).Concat(D.Take(1))));
                var recent7 = lastEngine!.GetStats().Where(s => s.Recent.Count > 0).ToDictionary(s => s.Key, s => s.Recent.Count);
                Check("engine: overlapping partial and full check -> partial 6 + full 8, one history entry per region",
                      Is(r7, (6, true), (8, false)) && recent7.Count == 14 && recent7.Values.All(n => n == 1),
                      Show(r7) + " | regions " + recent7.Count + ", max entries " + (recent7.Count > 0 ? recent7.Values.Max() : 0));
                // review v0.2.8 F13: the partial check's span (to ~11 s) reaches past the full check's start (10 s), and the
                // full check reprobes A0 (90 ms) -> the partial keeps only its replies before 10 s (40 ms)
                var r9 = Chrono(Probes(0, A), Probes(5000, pool.Skip(5).Take(1)), Probes(10000, A.Take(1).Concat(pool.Skip(6).Take(3)), rtt: 90), Probes(13000, pool.Skip(9).Take(4)));
                var a0k = db.Lookup(Ip(A[0].Ip))!.Key;
                double? p9 = r9.FirstOrDefault(s => s.Partial)?.Regions.SingleOrDefault(g => g.Key == a0k)?.Ms;
                double? f9 = r9.FirstOrDefault(s => !s.Partial)?.Regions.SingleOrDefault(g => g.Key == a0k)?.Ms;
                Check("engine: partial check cut exactly at the full check's start (A0: partial 40 ms, full 90 ms)",
                      Is(r9, (6, true), (8, false)) && p9 == 40 && f9 == 90, Show(r9) + $" | A0 partial {p9} full {f9}");
                // review v0.2.8 F08: two partial checks 9 s apart are both measured
                var r8 = Chrono(Probes(0, A), Probes(9000, D));
                Check("engine: two partial checks 9 s apart -> two partial checks of 5", D.Count == 5 && !D.Intersect(A).Any() && Is(r8, (5, true), (5, true)), Show(r8));
                {
                    // review v0.2.8 F11: a capture packet delivered late (stamped before a partial check was recorded)
                    // opens a full check whose window reaches back into the partial's span: no reply counts twice
                    var e11 = new QosEngine(db, () => now);
                    var got11 = new List<SweepResult>();
                    e11.Event += x => { if (x.Kind == EngineEventKind.SweepFinished) got11.Add(x.Sweep!); };
                    var six = pool.Skip(5).Take(6).ToList();
                    var seq = Probes(0, A).Concat(new List<(long T, bool Out, string Ip, int Len)> { (6300, true, A[0].Ip, 18), (6350, false, A[0].Ip, 27) })
                              .Concat(Probes(7400, six)).OrderBy(p => p.T).ToList();
                    long tick = 1000;
                    foreach (var p in seq) { while (tick <= p.T) { e11.Tick(tick); tick += 1000; } e11.OnPacket(p.T, p.Out, Ip(p.Ip), p.Len); }
                    while (tick <= 14000) { e11.Tick(tick); tick += 1000; }          // the first partial check is recorded
                    e11.OnPacket(12300, true, Ip(pool[11].Ip), 18);                   // late packet stamped 12.3 s
                    while (tick <= 40000) { e11.Tick(tick); tick += 1000; }
                    var a0Key = db.Lookup(Ip(A[0].Ip))!.Key;
                    int a0Entries = e11.GetStats().Single(s => s.Key == a0Key).Recent.Count;
                    Check("engine: late packet -> the partial check's reply is not counted again by the full check",
                          got11.Any(s => s.Partial) && got11.Any(s => !s.Partial) && a0Entries == 1, Show(got11) + $" | A0 entries {a0Entries}");
                }
                {
                    // review v0.2.8 F12: heavy traffic to a reused address before the partial check is recorded does not
                    // push its replies out (the shared buffer keeps only 64)
                    var e12 = new QosEngine(db, () => now);
                    var got12 = new List<SweepResult>();
                    e12.Event += x => { if (x.Kind == EngineEventKind.SweepFinished) got12.Add(x.Sweep!); };
                    var seq = Probes(0, A).ToList();
                    for (int k = 0; k < 70; k++) { seq.Add((7000 + k * 100, true, A[0].Ip, 18)); seq.Add((7000 + k * 100 + 30, false, A[0].Ip, 27)); }
                    long tick = 1000;
                    foreach (var p in seq.OrderBy(p => p.T)) { while (tick <= p.T) { e12.Tick(tick); tick += 1000; } e12.OnPacket(p.T, p.Out, Ip(p.Ip), p.Len); }
                    while (tick <= 30000) { e12.Tick(tick); tick += 1000; }
                    var a0 = got12.FirstOrDefault(s => s.Partial)?.Regions.SingleOrDefault(g => g.Key == db.Lookup(Ip(A[0].Ip))!.Key);
                    Check("engine: partial check keeps its own replies under heavy later traffic", a0 != null && a0.Ms == 40, Show(got12) + $" | A0 {a0?.Ms}");
                }
                {
                    // review v0.2.8 F10: a partial check already queued (a full check opened after it) is dropped by a
                    // reset that comes before the next tick
                    var eq = new QosEngine(db, () => now);
                    var evq = new List<EngineEvent>(); eq.Event += evq.Add;
                    // no tick until the full check has opened: the partial check is queued, not yet reported
                    foreach (var p in Probes(0, A).Concat(Probes(10000, B.Concat(C))).OrderBy(p => p.T)) eq.OnPacket(p.T, p.Out, Ip(p.Ip), p.Len);
                    eq.ResetStats();
                    for (long s = 1000; s <= 40000; s += 1000) eq.Tick(s);
                    Check("engine: queued partial check is dropped by ResetStats", evq.Count(x => x.Kind == EngineEventKind.SweepFinished && x.Sweep!.Partial) == 0,
                          string.Join(",", evq.Where(x => x.Kind == EngineEventKind.SweepFinished).Select(x => x.Sweep!.Probed + (x.Sweep.Partial ? "p" : ""))));
                }
            }
            {
                // review v0.2.8 F06: a check closed just before ResetStats is not reported after it
                var er = new QosEngine(db, () => now);
                var evr = new List<EngineEvent>(); er.Event += evr.Add;
                FeedSweep(er, 0, first);
                er.Tick(QosEngine.SweepLengthMs + 5000);   // closes the full check
                evr.Clear();
                var five = codFirst.GroupBy(p => db.Lookup(Ip(p.Ip))!.Key).Select(g => g.First()).Take(5).ToList();
                FeedSweep(er, 60000, five);                // partial candidate open
                er.ResetStats();
                for (long s = 61000; s <= 90000; s += 1000) er.Tick(s);
                Check("engine: an open partial check is dropped by ResetStats", evr.Count(x => x.Kind == EngineEventKind.SweepFinished) == 0 && er.SweepCount == 0, $"{evr.Count} events");
            }

            // late reply outside window ignored
            var e3 = new QosEngine(db);
            var ev3 = new List<EngineEvent>(); e3.Event += ev3.Add;
            int n = 0;
            foreach (var (ip, _) in first.Take(10)) { e3.OnPacket(n * 10, true, Ip(ip), 18); n++; }
            foreach (var (ip, _) in first.Take(10)) e3.OnPacket(5000, false, Ip(ip), 27);
            e3.Tick(20000);
            var s3 = ev3.FirstOrDefault()?.Sweep;
            Check("engine: replies after 1 s are not latency", s3 != null && s3.Replied == 0, $"replied {s3?.Replied}");

            // match detection
            var e4 = new QosEngine(db, () => now);
            var ev4 = new List<EngineEvent>(); e4.Event += ev4.Add;
            void Play(QosEngine e, string ip, int fromSec, int toSec)
            {
                for (int sec = fromSec; sec < toSec; sec++)
                {
                    long tp = sec * 1000L;
                    for (int k = 0; k < 60; k++) { e.OnPacket(tp, true, Ip(ip), 210); e.OnPacket(tp + 5, false, Ip(ip), 1100); tp += 16; }
                    e.Tick(sec * 1000L + 1000);
                }
            }
            Play(e4, "45.77.160.91", 0, 6);
            Check("engine: match tracked at once (for deferral) but not announced yet", e4.CurrentMatch?.City == "Miami" && e4.ConfirmedMatch == null
                                                                                     && !ev4.Any(x => x.Kind == EngineEventKind.MatchStarted));
            Check("engine: current match ip", IpV4.ToText(e4.CurrentMatchIp) == "45.77.160.91");
            Play(e4, "45.77.160.91", 6, 70);
            Check("engine: match confirmed after 60 s", ev4.Count(x => x.Kind == EngineEventKind.MatchStarted && x.Match!.City == "Miami") == 1 && e4.ConfirmedMatch != null);
            for (int sec = 70; sec < 84; sec++) e4.Tick(sec * 1000 + 1000);
            Check("engine: match ended after idle", ev4.Any(x => x.Kind == EngineEventKind.MatchEnded) && e4.CurrentMatch == null && e4.GetHistory().Count == 1);
            // live bug 0.1.1: 20-50 s burst right after a match ended was logged as a match
            var e7 = new QosEngine(db, () => now);
            var ev7 = new List<EngineEvent>(); e7.Event += ev7.Add;
            Play(e7, "207.246.67.133", 0, 20);
            for (int sec = 20; sec < 34; sec++) e7.Tick(sec * 1000 + 1000);
            Check("engine: 20 s burst is discarded, not a match", ev7.Any(x => x.Kind == EngineEventKind.MatchDiscarded)
                  && !ev7.Any(x => x.Kind is EngineEventKind.MatchStarted or EngineEventKind.MatchEnded) && e7.GetHistory().Count == 0 && e7.CurrentMatch == null);
            // review v0.1.3: idle grace must not count toward confirmation (55 s of play + silence is not a match)
            var e9 = new QosEngine(db, () => now);
            var ev9 = new List<EngineEvent>(); e9.Event += ev9.Add;
            Play(e9, "45.77.160.91", 0, 55);
            for (int sec = 55; sec < 80; sec++) e9.Tick(sec * 1000 + 1000);
            Check("engine: 55 s of play then silence is not a match", !ev9.Any(x => x.Kind is EngineEventKind.MatchStarted or EngineEventKind.MatchEnded)
                  && ev9.Any(x => x.Kind == EngineEventKind.MatchDiscarded) && e9.GetHistory().Count == 0, string.Join(",", ev9.Select(x => x.Kind)));
            var e8 = new QosEngine(db, () => now);
            e8.LoadState(null, new[]
            {
                new MatchRecord { City = "Miami", StartUtc = now, EndUtc = now.AddSeconds(18) },
                new MatchRecord { City = "Chicago", StartUtc = now, EndUtc = now.AddMinutes(15) },
            });
            Check("engine: short sessions dropped from saved history", e8.GetHistory().Count == 1 && e8.GetHistory()[0].City == "Chicago");
            {
                var e2 = new QosEngine(db);
                var ev2 = new List<EngineEvent>(); e2.Event += ev2.Add;
                long tt = FeedSweep(e2, 0, first.Take(5));
                // then 70 s of sustained small packets (40/s) to one COD address: still never a match
                for (long k = tt; k < tt + 70000; k += 25) { e2.OnPacket(k, true, Ip(first[0].Ip), 40); e2.OnPacket(k + 10, false, Ip(first[0].Ip), 40); }
                bool everMatch = false;
                for (long s = 1000; s <= tt + 80000; s += 1000) { e2.Tick(s); everMatch |= e2.CurrentMatch != null; }
                Check("engine: QoS probes and small packets never count as a match",
                      !everMatch && !ev2.Any(x => x.Kind is EngineEventKind.MatchStarted or EngineEventKind.MatchDiscarded));
            }
            // live bug 0.1.0: Demonware burst of small packets (~56 B, 40/s) was reported as a match
            var e6 = new QosEngine(db, () => now);
            var ev6 = new List<EngineEvent>(); e6.Event += ev6.Add;
            for (int sec = 0; sec < 8; sec++)
            {
                for (int k = 0; k < 40; k++) e6.OnPacket(sec * 1000 + k * 25, true, Ip("185.34.107.128"), 56);
                e6.Tick(sec * 1000 + 1000);
            }
            Check("engine: small-packet service burst is not a match", !ev6.Any(x => x.Kind == EngineEventKind.MatchStarted));
            // private remote ignored
            var e5 = new QosEngine(db);
            e5.OnPacket(0, true, Ip("192.168.1.1"), 18);
            Check("engine: private remote ignored", e5.PacketsOut == 0);
        }

        private static List<RegionStat> StatsFromFixture(RegionDb db)
        {
            var e = new QosEngine(db);
            var first = Sweeps().Where(r => r.Time == "2026-12-20 18:44:24").Select(r => (r.Ip, r.Ms)).ToList();
            long end = FeedSweep(e, 0, first);
            e.Tick(end + QosEngine.SweepLengthMs);
            return e.GetStats();
        }

        private static void PlannerTests()
        {
            var db = RegionDb.LoadEmbedded();
            var stats = StatsFromFixture(db);
            var s = new Settings { ThresholdMs = 95 };
            var plan = Planner.Build(db, stats, s, null);
            var blocked = new HashSet<string>(plan.BlockedKeys);
            Check("plan: Miami allowed", !blocked.Contains("vultr:US:Miami"));
            Check("plan: London blocked", blocked.Contains("vultr:GB:London"));
            Check("plan: Los Angeles blocked (>95)", blocked.Contains("vultr:US:Los Angeles"));
            Check("plan: Dallas allowed (85)", !blocked.Contains("vultr:US:Dallas"));
            bool InPlan(string ip) => plan.Cidrs.Any(c => IpV4.TryParseCidr(c, out var a, out var b) && Ip(ip) >= a && Ip(ip) <= b);
            Check("plan: match server IP not in blocked ranges", !InPlan("45.77.160.91"));
            Check("plan: Demonware never in ranges", !InPlan("185.34.107.128"));
            Check("plan: home ISP never in ranges", !InPlan("38.50.93.43"));
            Check("plan: a London IP is in ranges", InPlan("192.248.168.182"));
            Check("plan: chunks <= 1000", plan.Chunks.All(c => c.Count <= Planner.RuleChunkSize) && plan.Chunks.Sum(c => c.Count) == plan.Cidrs.Count);
            Check("plan: fingerprint stable", Planner.Build(db, stats, s, null).Fingerprint == plan.Fingerprint);

            s.Overrides["vultr:GB:London"] = OverrideModes.Allow;
            s.Overrides["vultr:US:Atlanta"] = OverrideModes.Block;
            var p2 = Planner.Build(db, stats, s, null);
            Check("plan: override allow beats latency", !p2.BlockedKeys.Contains("vultr:GB:London"));
            Check("plan: override block beats latency", p2.BlockedKeys.Contains("vultr:US:Atlanta"));
            Check("plan: fingerprint changes", p2.Fingerprint != plan.Fingerprint);

            var p3 = Planner.Build(db, stats, s, Ip("66.42.83.221"));
            Check("plan: current match region deferred", !p3.BlockedKeys.Contains("vultr:US:Atlanta")
                                                         && p3.Decisions.Single(d => d.Region.Key == "vultr:US:Atlanta").Status == RegionStatus.Deferred);
            bool InCidrs(BlockPlan pl, string ip) => pl.Cidrs.Any(c => IpV4.TryParseCidr(c, out var a, out var b) && Ip(ip) >= a && Ip(ip) <= b);
            // review v0.1.3 blocker: live server inside a region that only the expanded preset blocks (never-seen key)
            var naFresh = new Settings { Preset = Presets.NorthAmerica };
            var hiddenIp = IpV4.ToText(db.Get("azure:centralindia")!.Ranges[0].Start + 10);
            var pBefore = Planner.Build(db, new List<RegionStat>(), naFresh, null);
            var pLive = Planner.Build(db, new List<RegionStat>(), naFresh, Ip(hiddenIp));
            Check("plan: live server never in blocked ranges (hidden preset region)", InCidrs(pBefore, hiddenIp) && !InCidrs(pLive, hiddenIp)
                  && pLive.Decisions.Single(d => d.Region.Key == "azure:centralindia").Status == RegionStatus.Deferred, hiddenIp);
            // and with an override + latency block on its region, looked up fresh from the database
            var sBlockMiami = new Settings { ThresholdMs = 95 }; sBlockMiami.Overrides["vultr:US:Miami"] = OverrideModes.Block;
            var pMiami = Planner.Build(db, stats, sBlockMiami, Ip("45.77.160.91"));
            Check("plan: live Miami server protected from an explicit block", !InCidrs(pMiami, "45.77.160.91") && !pMiami.BlockedKeys.Contains("vultr:US:Miami"));
            // carve: overlapping / adjacent ranges never contain the protected address
            var carved = Planner.Carve(new List<(uint, uint)> { (Ip("10.0.0.0"), Ip("10.0.0.255")), (Ip("10.0.0.5"), Ip("10.0.0.5")), (Ip("10.0.0.0"), Ip("10.0.1.0")) }, Ip("10.0.0.5"));
            Check("plan: carve removes the address from overlapping ranges", carved.All(r => Ip("10.0.0.5") < r.Item1 || Ip("10.0.0.5") > r.Item2)
                  && IpV4.ToCidrs(carved).Count > 0 && carved.Any(r => r.Item1 <= Ip("10.0.0.4") && r.Item2 >= Ip("10.0.0.4")));
            Check("plan: carve edge addresses", Planner.Carve(new List<(uint, uint)> { (5, 5) }, 5).Count == 0
                  && Planner.Carve(new List<(uint, uint)> { (5, 9) }, 5).Single() == (6u, 9u) && Planner.Carve(new List<(uint, uint)> { (5, 9) }, 9).Single() == (5u, 8u));
            // overlapping prefixes in a refreshed feed: the live IP sits in TWO regions, both blocked; whichever key the
            // lookup returns is deferred, the other region's range must still not contain the live IP (carve)
            {
                var vcsv = new StringBuilder("# test\n");
                for (int k = 0; k < 25; k++) vcsv.Append($"10.{k}.0.0/16,US,US-FL,City{k},33100\n");
                vcsv.Append("45.77.160.0/24,US,US-FL,Miami,33142\n");
                string gjs = "{\"prefixes\":[{\"ipv4Prefix\":\"45.77.160.0/24\",\"scope\":\"europe-west1\"}]}";
                string ajs = "{\"values\":[{\"name\":\"AzureCloud.eastus\",\"properties\":{\"addressPrefixes\":[\"20.231.84.0/24\"]}}]}";
                var odb = new RegionDb(FeedUpdater.Build(db, vcsv.ToString(), gjs, ajs), "overlap");
                var so = new Settings { Preset = Presets.NorthAmerica }; so.Overrides["vultr:US:Miami"] = OverrideModes.Block;
                var po = Planner.Build(odb, new List<RegionStat>(), so, Ip("45.77.160.91"));
                Check("plan: overlapping regions never block the live IP", po.BlockedKeys.Count > 0 && !InCidrs(po, "45.77.160.91") && InCidrs(po, "45.77.160.90"),
                      string.Join(" ", po.BlockedKeys));
            }
            // review v0.1.3: unknown location (no metadata) is never inferred to be outside the preset
            Check("plan: unknown continent is kept by every preset", Presets.Keeps(Presets.NorthAmerica, "??") && Presets.Keeps(Presets.Europe, "") && !Presets.Keeps(Presets.NorthAmerica, "EU"));

            var fresh = new Settings { Preset = Presets.NorthAmerica };
            var p4 = Planner.Build(db, new List<RegionStat>(), fresh, null);
            Check("plan: NA preset blocks unmeasured Europe", p4.BlockedKeys.Contains("vultr:GB:London") && !p4.BlockedKeys.Contains("vultr:US:Miami"));
            Check("plan: NA preset keeps US West when unmeasured", !p4.BlockedKeys.Contains("vultr:US:Los Angeles"));
            var none = Planner.Build(db, new List<RegionStat>(), new Settings(), null);
            Check("plan: no data + no preset blocks nothing", none.BlockedKeys.Count == 0 && none.Chunks.Count == 0);
            Check("plan: candidates are COD regions only", none.Decisions.Count == 64, none.Decisions.Count.ToString());
            var p4hidden = p4.Decisions.Where(d => d.Hidden).ToList();
            Check("plan: NA preset also blocks never-seen regions outside NA (hidden)", p4.BlockedKeys.Contains("azure:centralindia") && p4hidden.Any(d => d.Region.Key == "azure:centralindia" && d.Status == RegionStatus.Blocked));
            Check("plan: NA preset never blocks non-COD NA regions", !p4.BlockedKeys.Contains("azure:centralus") && !p4.Decisions.Any(d => d.Region.Key == "azure:centralus"));
            Check("plan: Finland and Seoul are visible COD regions, blocked by NA preset", p4.Decisions.Any(d => d.Region.Key == "gcp:europe-north1" && !d.Hidden && d.Status == RegionStatus.Blocked)
                                                                                     && p4.BlockedKeys.Contains("gcp:asia-northeast3"));
            Check("plan: hidden regions never include NA or the match IP", p4hidden.All(d => d.Region.Continent != "NA"));
            var naStats = Planner.Build(db, stats, new Settings { Preset = Presets.NorthAmerica, ThresholdMs = 95 }, null);
            bool InPlanNa(string ip) => naStats.Cidrs.Any(c => IpV4.TryParseCidr(c, out var a, out var b) && Ip(ip) >= a && Ip(ip) <= b);
            Check("plan: NA preset keeps Demonware, home ISP and Miami out", !InPlanNa("185.34.107.128") && !InPlanNa("38.50.93.43") && !InPlanNa("45.77.160.91"));
            var latOff = new Settings { UseLatency = false, Preset = Presets.Americas };
            var p5 = Planner.Build(db, stats, latOff, null);
            Check("plan: latency off uses preset only", !p5.BlockedKeys.Contains("vultr:US:Los Angeles") && p5.BlockedKeys.Contains("vultr:GB:London") && !p5.BlockedKeys.Contains("vultr:BR:Osasco"));
        }

        // ------------------------------------------------------------------ v0.2.9: re-test old results, feed guard
        private static RegionStat Stat(string key, double ms, DateTime? seen) =>
            new() { Key = key, Recent = new List<double> { ms, ms, ms }, Sweeps = 3, LastSeenUtc = seen };

        private static void RetestTests()
        {
            var db = RegionDb.LoadEmbedded();
            var start = new DateTime(2026, 12, 31, 18, 0, 0, DateTimeKind.Utc);
            var fresh = new Freshness(start.AddMinutes(5), start);
            const string dal = "vultr:US:Dallas", lon = "vultr:GB:London", mia = "vultr:US:Miami";
            var s = new Settings { ThresholdMs = 75, Preset = Presets.NorthAmerica };
            RegionDecision D(BlockPlan p, string k) => p.Decisions.Single(d => d.Region.Key == k);
            var before = start.AddHours(-1);

            // results from an earlier session, just over the limit: re-tested (allowed until COD measures again)
            var stats = new List<RegionStat> { Stat(dal, 80, before), Stat(lon, 150, before), Stat(mia, 45, before) };
            var p = Planner.Build(db, stats, s, null, fresh);
            Check("retest: old result just over the limit is re-tested", D(p, dal).Status == RegionStatus.Allowed && D(p, dal).Reason == "retest"
                  && !p.BlockedKeys.Contains(dal));
            Check("retest: without the rule the old result still blocks (null = v0.2.8 behaviour)",
                  Planner.Build(db, stats, s, null).BlockedKeys.Contains(dal));
            Check("retest: far region stays blocked (outside the margin)", D(p, lon).Status == RegionStatus.Blocked && p.BlockedKeys.Contains(lon));
            Check("retest: region under the limit stays allowed on latency", D(p, mia).Status == RegionStatus.Allowed && D(p, mia).Reason == "latency");
            // the far region would also be blocked by latency alone with the region rule off
            var sNone = new Settings { ThresholdMs = 75 };
            var pNone = Planner.Build(db, stats, sNone, null, fresh);
            Check("retest: margin keeps far regions blocked with the region rule off", D(pNone, lon).Status == RegionStatus.Blocked && D(pNone, lon).Reason == "latency"
                  && D(pNone, dal).Reason == "retest");

            // measured in THIS session: the result counts
            var pNow = Planner.Build(db, new List<RegionStat> { Stat(dal, 80, start.AddMinutes(1)) }, s, null, fresh);
            Check("retest: a result from this session blocks", pNow.BlockedKeys.Contains(dal) && D(pNow, dal).Reason == "latency");
            // exactly at the session start counts as this session
            Check("retest: result at the session start counts as this session",
                  Planner.Build(db, new List<RegionStat> { Stat(dal, 80, start) }, s, null, fresh).BlockedKeys.Contains(dal));

            // margin boundaries: limit + 25 is outside, just below it is inside; the limit itself is inside
            Check("retest: limit + margin is not re-tested", Planner.Build(db, new List<RegionStat> { Stat(dal, 75 + Freshness.RetestMarginMs, before) }, s, null, fresh).BlockedKeys.Contains(dal));
            Check("retest: just under limit + margin is re-tested", !Planner.Build(db, new List<RegionStat> { Stat(dal, 75 + Freshness.RetestMarginMs - 0.1, before) }, s, null, fresh).BlockedKeys.Contains(dal));
            Check("retest: exactly at the limit is re-tested", !Planner.Build(db, new List<RegionStat> { Stat(dal, 75, before) }, s, null, fresh).BlockedKeys.Contains(dal));

            // age: in this session but older than StaleDays (LobbyLock kept running)
            var longRun = new Freshness(start.AddDays(Freshness.StaleDays).AddMinutes(2), start);
            Check("retest: result older than 3 days is re-tested while running",
                  !Planner.Build(db, new List<RegionStat> { Stat(dal, 80, start.AddMinutes(1)) }, s, null, longRun).BlockedKeys.Contains(dal));
            Check("retest: result just under 3 days old still counts",
                  Planner.Build(db, new List<RegionStat> { Stat(dal, 80, start.AddMinutes(3)) }, s, null, longRun).BlockedKeys.Contains(dal));
            Check("retest: no time recorded counts as old", !Planner.Build(db, new List<RegionStat> { Stat(dal, 80, null) }, s, null, fresh).BlockedKeys.Contains(dal));

            // the region rule still applies: an old near-limit result outside the chosen continents stays blocked
            var sEu = new Settings { ThresholdMs = 75, Preset = Presets.Europe };
            var pEu = Planner.Build(db, new List<RegionStat> { Stat(dal, 80, before) }, sEu, null, fresh);
            Check("retest: region rule still blocks outside its continents", pEu.BlockedKeys.Contains(dal) && D(pEu, dal).Reason == "preset");
            // overrides and latency-off are unchanged
            var sOv = new Settings { ThresholdMs = 75 }; sOv.Overrides[dal] = OverrideModes.Block;
            Check("retest: Always block beats the re-test", Planner.Build(db, new List<RegionStat> { Stat(dal, 80, before) }, sOv, null, fresh).BlockedKeys.Contains(dal));
            var sOff = new Settings { ThresholdMs = 75, UseLatency = false, Preset = Presets.NorthAmerica };
            Check("retest: latency off is unchanged", Planner.Build(db, stats, sOff, null, fresh).Fingerprint == Planner.Build(db, stats, sOff, null).Fingerprint);
            // nothing old and near the limit: same plan as before (no accidental coupling)
            var freshStats = new List<RegionStat> { Stat(dal, 80, start.AddMinutes(2)), Stat(lon, 150, before), Stat(mia, 45, before) };
            Check("retest: plan identical when no result qualifies", Planner.Build(db, freshStats, s, null, fresh).Fingerprint == Planner.Build(db, freshStats, s, null).Fingerprint);

            // ---- controller: opening LobbyLock again re-tests; a result that ages while running is re-tested too
            uint dalIp = db.Get(dal)!.Ranges[0].Start + 10, lonIp = db.Get(lon)!.Ranges[0].Start + 10;
            (AppController C, MemoryFirewall Fw, Func<long> Clock, Action<int> Run, Action<TimeSpan> Shift) Make(DateTime seen, DateTime now0, double lonMs = 150, double dalMs = 80, int limit = 75, RegionStat? extra = null)
            {
                var dir = TempDir();
                var st = new PersistedState { CleanExit = true };
                st.Settings.FilterOn = true; st.Settings.ThresholdMs = limit; st.Settings.Preset = Presets.NorthAmerica; st.Settings.Onboarded = true;
                st.Stats.Add(Stat(dal, dalMs, seen)); st.Stats.Add(Stat(lon, lonMs, seen));
                if (extra != null) st.Stats.Add(extra);
                new Store(dir).Save(st);
                long clock = 0; var now = now0;
                var fw = new MemoryFirewall();
                var c = new AppController(dir, fw, new FakeDetector(), "0.2.9-test", clockMs: () => clock, utcNow: () => now, db: db);
                c.Start();
                c.SetCaptureStatus(true, null);
                void Run(int secs) { for (int i = 0; i < secs; i++) { clock += 1000; now = now.AddSeconds(1); c.Tick(); } }
                return (c, fw, () => clock, Run, d => now = now.Add(d));
            }
            var t0 = new DateTime(2026, 12, 31, 20, 0, 0, DateTimeKind.Utc);
            var a = Make(t0.AddHours(-3), t0);   // measured in the previous session
            a.Run(20);
            var js = JsonDocument.Parse(a.C.BuildStateJson()).RootElement;
            var dj = js.GetProperty("regions").EnumerateArray().Single(r => r.GetProperty("key").GetString() == dal);
            Check("retest ctl: reopened LobbyLock re-tests the near-limit region", !a.Fw.Blocks(dalIp) && a.Fw.Blocks(lonIp) && a.Fw.Chunks.Count > 0,
                  $"dal {a.Fw.Blocks(dalIp)} lon {a.Fw.Blocks(lonIp)}");
            Check("retest ctl: state carries reason, stale flag and margin", dj.GetProperty("reason").GetString() == "retest" && dj.GetProperty("stale").GetBoolean()
                  && js.GetProperty("settings").GetProperty("retestMarginMs").GetInt32() == Freshness.RetestMarginMs);

            var b = Make(t0.AddMinutes(1), t0);  // measured in this session (clock skew: seen after start)
            b.Run(20);
            Check("retest ctl: a result from this session keeps blocking", b.Fw.Blocks(dalIp) && b.Fw.Blocks(lonIp));
            int applies = b.Fw.ApplyCount;
            b.Run(70);
            Check("retest ctl: nothing re-planned while the result is fresh", b.Fw.ApplyCount == applies && b.Fw.Blocks(dalIp));
            b.Shift(TimeSpan.FromDays(Freshness.StaleDays));
            b.Run(Freshness.StaleDays > 0 ? AppController.FreshnessCheckEveryMs / 1000 + 2 : 1);
            Check("retest ctl: a result that ages past 3 days while running is re-tested", !b.Fw.Blocks(dalIp) && b.Fw.Blocks(lonIp) && b.Fw.ApplyCount > applies);

            // review v0.2.9 F01: a re-tested region's next result replaces its old ones (real QoS engine, real sweep)
            var first = Sweeps().Where(r => r.Time == "2026-12-20 18:44:24").Select(r => (r.Ip, r.Ms)).ToList();
            List<(string, double)> WithMiami(double ms) => first.Select(x => db.Lookup(Ip(x.Ip))?.Key == mia ? (x.Ip, ms) : (x.Ip, x.Ms)).ToList();
            bool stillRetesting = false;
            RegionStat RunSweep(List<double> recent, bool retest, double ms, bool silent = false)
            {
                var e = new QosEngine(db, () => start.AddMinutes(10));
                e.LoadState(new[] { new RegionStat { Key = mia, Recent = recent, Sweeps = recent.Count, LastSeenUtc = before } }, null);
                if (retest) e.SetRetestKeys(new[] { mia });
                long end = FeedSweep(e, 1000, WithMiami(ms), silent ? ip => db.Lookup(Ip(ip))?.Key == mia : null);
                e.Tick(end + QosEngine.SweepLengthMs);
                stillRetesting = e.IsRetesting(mia);
                return e.GetStats().Single(x => x.Key == mia);
            }
            var faster = RunSweep(new List<double> { 80, 80, 80 }, true, 45);
            Check("retest engine: faster result replaces the old ones", faster.Recent.Count == 1 && Math.Abs(faster.Median!.Value - 45) <= 1, string.Join(",", faster.Recent));
            Check("retest engine: and it now decides (allowed)", !Planner.Build(db, new List<RegionStat> { faster }, s, null, fresh).BlockedKeys.Contains(mia));
            var slower = RunSweep(new List<double> { 110, 80, 80, 70, 70, 70 }, true, 76);
            Check("retest engine: a new slow result is not hidden by old fast ones", Math.Abs(slower.Median!.Value - 76) <= 1
                  && Planner.Build(db, new List<RegionStat> { slower }, s, null, fresh).BlockedKeys.Contains(mia), string.Join(",", slower.Recent));
            var normal = RunSweep(new List<double> { 80, 80, 80 }, false, 45);
            Check("retest engine: without a re-test the window keeps rolling (unchanged)", normal.Recent.Count == 4 && normal.Median == 80);
            var quiet = RunSweep(new List<double> { 80, 80, 80 }, true, 45, silent: true);
            Check("retest engine: no reply keeps the old results and the re-test", quiet.Recent.Count == 3 && quiet.SilentSweeps == 1 && quiet.LastSeenUtc == before
                  && stillRetesting);

            // the controller marks the re-tested regions in the engine (Dallas above)
            Check("retest ctl: re-tested region is marked in the engine", a.C.Engine.IsRetesting(dal) && !a.C.Engine.IsRetesting(lon));

            // review v0.2.9 F03: expiry that changes only the reason (same blocked ranges) refreshes what is shown
            // London 80 ms vs 75: blocked on latency, and the NA rule blocks it too. Dallas far (150 ms) so nothing else
            // changes on expiry: the blocked ranges stay identical and no reconcile runs (only the reason changes)
            var c3 = Make(t0.AddMinutes(1), t0, lonMs: 80, dalMs: 150);
            c3.Run(20);
            string LonReason() => JsonDocument.Parse(c3.C.BuildStateJson()).RootElement.GetProperty("regions").EnumerateArray()
                .Single(r => r.GetProperty("key").GetString() == lon).GetProperty("reason").GetString()!;
            string r1 = LonReason();
            int ap3 = c3.Fw.ApplyCount;
            c3.Shift(TimeSpan.FromDays(Freshness.StaleDays).Add(TimeSpan.FromHours(1)));
            c3.Run(AppController.FreshnessCheckEveryMs / 1000 + 2);
            string r2 = LonReason();
            Check("retest ctl: reason refreshed without a firewall change", r1 == "latency" && r2 == "preset" && c3.Fw.Blocks(lonIp)
                  && c3.Fw.ApplyCount == ap3, $"{r1} -> {r2}, applies {ap3}->{c3.Fw.ApplyCount}");

            // review v0.2.9 R2-01: a settings change marks/unmarks re-tests at once, not after the 1.2 s debounce, so a COD
            // check that finishes right after the change uses the new marks. Each case runs twice: once to find the tick
            // that closes the check, then again with the limit changed just before that tick.
            bool IsLocalPc(uint ip) => ip == Ip("192.168.100.26");
            (int CloseTick, RegionStat Mia, bool Blocked, bool Marked) Transition(int limit0, int? limit1, int cmdTick, double miaMs, List<double> old)
            {
                var m = Make(t0.AddMinutes(1), t0, dalMs: 150, limit: limit0,
                             extra: new RegionStat { Key = mia, Recent = old, Sweeps = old.Count, LastSeenUtc = t0.AddHours(-3) });
                m.Run(20);
                long tp = m.Clock() + 100;
                int i = 0;
                foreach (var (ipText, ms) in WithMiami(miaMs))
                {
                    long t = tp + (i++ % 20) * 100;
                    for (int k = 0; k < 6; k++)
                    {
                        PacketParser.TryParseIPv4Udp(PacketParser.Build(Ip("192.168.100.26"), Ip(ipText), 3075, 30000, 18), out var po); m.C.OnCapturedPacket(t, po, IsLocalPc);
                        t += (long)ms;
                        PacketParser.TryParseIPv4Udp(PacketParser.Build(Ip(ipText), Ip("192.168.100.26"), 30000, 3075, 27), out var pi); m.C.OnCapturedPacket(t, pi, IsLocalPc);
                        t += 3;
                    }
                }
                int close = -1;
                for (int k = 0; k < 40; k++)
                {
                    if (k == cmdTick && limit1 is int l1) m.C.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":" + l1 + "}");
                    m.Run(1);
                    if (close < 0 && m.C.Engine.SweepCount > 0) close = k;
                }
                uint miaIp = Ip(WithMiami(miaMs).First(x => db.Lookup(Ip(x.Item1))?.Key == mia).Item1);
                return (close, m.C.Engine.GetStats().Single(x => x.Key == mia), m.Fw.Blocks(miaIp), m.C.Engine.IsRetesting(mia));
            }
            // limit 85 -> 75 (Miami's old 80 becomes a re-test) just before a 45 ms check closes: the 45 replaces the old 80s
            int closeA = Transition(85, null, -1, 45, new List<double> { 80, 80, 80 }).CloseTick;
            var ta = Transition(85, 75, closeA, 45, new List<double> { 80, 80, 80 });
            Check("retest ctl: lowering the limit marks the re-test at once", closeA >= 0 && ta.Mia.Recent.Count == 1 && !ta.Blocked,
                  $"close {closeA}, recent {string.Join(",", ta.Mia.Recent)}, blocked {ta.Blocked}");
            // limit 75 -> 85 (Miami's 80 is no longer a re-test) just before a 110 ms check closes: the old window is kept
            int closeB = Transition(75, null, -1, 110, new List<double> { 80, 80, 80, 80, 80 }).CloseTick;
            var tb = Transition(75, 85, closeB, 110, new List<double> { 80, 80, 80, 80, 80 });
            Check("retest ctl: raising the limit unmarks the re-test at once", closeB >= 0 && tb.Mia.Recent.Count == 6 && tb.Mia.Median == 80 && !tb.Blocked,
                  $"close {closeB}, recent {string.Join(",", tb.Mia.Recent)}, blocked {tb.Blocked}");
            // the engine never re-arms a re-test the measurement already consumed (stale plan snapshot)
            var eSnap = new QosEngine(db, () => start.AddMinutes(10));
            eSnap.LoadState(new[] { new RegionStat { Key = mia, Recent = new List<double> { 45 }, Sweeps = 1, LastSeenUtc = start.AddMinutes(9) } }, null);
            eSnap.SetRetestKeys(new[] { mia }, new Dictionary<string, DateTime?> { [mia] = before });
            Check("retest engine: stale snapshot does not re-arm a consumed re-test", !eSnap.IsRetesting(mia));
            eSnap.SetRetestKeys(new[] { mia }, new Dictionary<string, DateTime?> { [mia] = start.AddMinutes(9) });
            Check("retest engine: current snapshot marks it", eSnap.IsRetesting(mia));
            eSnap.SetRetestKeys(new[] { mia, dal }, new Dictionary<string, DateTime?> { [mia] = start.AddMinutes(9) });
            Check("retest engine: key missing from the snapshot or the stats is not marked", eSnap.IsRetesting(mia) && !eSnap.IsRetesting(dal));
            eSnap.ResetStats();
            Check("retest engine: reset clears the marks", !eSnap.IsRetesting(mia));
        }

        private static void FeedGuardTests()
        {
            RegionDbDocument Doc(params (string Key, bool Cod, string[] Prefixes)[] rs)
            {
                var d = new RegionDbDocument { Generated = "t" };
                foreach (var (k, cod, px) in rs) d.Regions.Add(new Region { Key = k, Cod = cod, Prefixes = px.ToList() });
                return d;
            }
            var cur = new RegionDb(Doc(("vultr:US:Miami", true, new[] { "45.77.160.0/22", "66.42.64.0/24" }), ("azure:x", false, new[] { "20.0.0.0/16" })), "cur");
            Check("feed guard: same list accepted", FeedUpdater.CheckAgainst(cur, Doc(("vultr:US:Miami", true, new[] { "45.77.160.0/22", "66.42.64.0/24" }))) == null);
            var miss = FeedUpdater.CheckAgainst(cur, Doc(("azure:x", false, new[] { "20.0.0.0/16" })));
            Check("feed guard: missing COD region refused", miss != null && miss.Contains("vultr:US:Miami missing"), miss ?? "null");
            Check("feed guard: COD region shrunk under half refused", FeedUpdater.CheckAgainst(cur, Doc(("vultr:US:Miami", true, new[] { "45.77.160.0/24" }))) != null);
            Check("feed guard: COD region at exactly half accepted", FeedUpdater.CheckAgainst(cur, Doc(("vultr:US:Miami", true, new[] { "45.77.160.0/23", "66.42.64.0/25" }))) == null);
            Check("feed guard: non-COD region may disappear", FeedUpdater.CheckAgainst(cur, Doc(("vultr:US:Miami", true, new[] { "45.77.160.0/22", "66.42.64.0/24" }))) == null);
            Check("feed guard: growth accepted", FeedUpdater.CheckAgainst(cur, Doc(("vultr:US:Miami", true, new[] { "45.77.160.0/21" }))) == null);
            Check("feed guard: overlapping prefixes counted once", FeedUpdater.AddressCount(new[] { "10.0.0.0/24", "10.0.0.0/25", "10.0.1.0/24" }) == 512
                  && FeedUpdater.AddressCount(new[] { "bad", "1.2.3.4/32" }) == 1 && FeedUpdater.AddressCount(Array.Empty<string>()) == 0);
            // padded-out list (overlaps) cannot hide a shrink
            Check("feed guard: overlapping copies cannot hide a shrink", FeedUpdater.CheckAgainst(cur, Doc(("vultr:US:Miami", true, new[] { "45.77.160.0/24", "45.77.160.0/25", "45.77.160.128/25" }))) != null);
            // the real embedded list passes against itself
            var emb = RegionDb.LoadEmbedded();
            var same = new RegionDbDocument { Generated = "t" };
            foreach (var r in emb.Regions) same.Regions.Add(new Region { Key = r.Key, Cod = r.Cod, Prefixes = r.Prefixes.ToList() });
            Check("feed guard: embedded list accepted against itself", FeedUpdater.CheckAgainst(emb, same) == null);

            // review v0.2.9 F04: a COD region with no addresses now is still refused when it disappears
            var empty = new RegionDb(Doc(("vultr:US:Miami", true, Array.Empty<string>())), "cur");
            Check("feed guard: missing COD region refused even when empty", FeedUpdater.CheckAgainst(empty, Doc(("azure:x", false, new[] { "20.0.0.0/16" }))) != null);

            // review v0.2.9 F02: COD flags come only from the embedded list; an old cache cannot keep a retired region guarded
            var dir = TempDir();
            var cachePath = Path.Combine(dir, "regions-downloaded.json.gz");
            var cached = new RegionDbDocument { Generated = "t" };
            foreach (var r in emb.Regions) cached.Regions.Add(new Region { Key = r.Key, Cod = r.Cod, Prefixes = r.Prefixes.ToList(), City = r.City, Cc = r.Cc, Continent = r.Continent, Provider = r.Provider, Lat = r.Lat, Lon = r.Lon });
            cached.Regions.Add(new Region { Key = "vultr:XX:Retired", Cod = true, Prefixes = new List<string> { "203.0.113.0/24" }, Provider = "Vultr" });
            RegionDb.WriteDocument(cached, cachePath);
            var loaded = RegionDb.LoadBest(cachePath, null);
            Check("feed guard: cache loaded", loaded.Source == "downloaded");
            Check("feed guard: COD flag of a region the release dropped is cleared", loaded.Get("vultr:XX:Retired") is { Cod: false });
            var codKey = emb.Regions.First(r => r.Cod).Key;
            Check("feed guard: COD flags of the release kept", loaded.Get(codKey) is { Cod: true });
            var next = new RegionDbDocument { Generated = "t" };
            foreach (var r in loaded.Regions.Where(r => r.Key != "vultr:XX:Retired")) next.Regions.Add(new Region { Key = r.Key, Cod = r.Cod, Prefixes = r.Prefixes.ToList() });
            Check("feed guard: updates accepted again after the release dropped it", FeedUpdater.CheckAgainst(loaded, next) == null);
        }

        private static void FeedTests()
        {
            var meta = RegionDb.LoadEmbedded();
            var regions = new StringBuilder("# test\n");
            for (int i = 0; i < 25; i++) regions.Append($"10.{i}.0.0/16,US,US-FL,City{i},33100\n");
            regions.Append("45.77.160.0/24,US,US-FL,Miami,33142\n2001:19f0::/32,US,US-FL,Miami,33142\n");
            string gcp = "{\"prefixes\":[{\"ipv4Prefix\":\"35.212.84.0/24\",\"scope\":\"us-east4\"},{\"ipv6Prefix\":\"2600::/32\",\"scope\":\"us-east4\"},{\"ipv4Prefix\":\"8.8.4.0/24\",\"scope\":\"global\"}]}";
            string az = "{\"values\":[{\"name\":\"AzureCloud.eastus\",\"properties\":{\"addressPrefixes\":[\"20.231.84.0/24\",\"2603::/32\"]}},{\"name\":\"AzureCloud.usstagee\",\"properties\":{\"addressPrefixes\":[\"1.1.1.0/24\"]}},{\"name\":\"Storage.eastus\",\"properties\":{\"addressPrefixes\":[\"2.2.2.0/24\"]}}]}";
            var doc = FeedUpdater.Build(meta, regions.ToString(), gcp, az);
            var db = new RegionDb(doc, "test");
            Check("feeds: vultr row + metadata kept", db.Lookup(Ip("45.77.160.91")) is { City: "Miami", Cod: true, Lat: not null });
            Check("feeds: gcp v4 only, no global", db.Lookup(Ip("35.212.84.101"))?.Key == "gcp:us-east4" && db.Lookup(Ip("8.8.4.4")) == null);
            Check("feeds: azure regional only, stage skipped", db.Lookup(Ip("20.231.84.203"))?.Key == "azure:eastus" && db.Lookup(Ip("1.1.1.1")) == null && db.Lookup(Ip("2.2.2.2")) == null);
            Check("feeds: unknown city keeps raw name", db.Get("vultr:US:City3")?.City == "City3" && db.Get("vultr:US:City3")?.Continent == "NA");
            bool threw = false;
            try { FeedUpdater.Build(meta, "", "{\"prefixes\":[]}", "{\"values\":[]}"); } catch (InvalidDataException) { threw = true; }
            Check("feeds: empty feeds rejected", threw);

            var real = "/root/build/lobbylock-tools/feeds";
            if (File.Exists(Path.Combine(real, "az.json")))
            {
                var d2 = FeedUpdater.Build(meta, File.ReadAllText(Path.Combine(real, "vultr.csv")), File.ReadAllText(Path.Combine(real, "gcp.json")), File.ReadAllText(Path.Combine(real, "az.json")));
                var rdb = new RegionDb(d2, "real");
                Check("feeds: real feeds parse to same regions as embedded", rdb.Regions.Count == meta.Regions.Count, $"{rdb.Regions.Count} vs {meta.Regions.Count}");
                Check("feeds: real feeds same prefix count", rdb.PrefixCount == meta.PrefixCount, $"{rdb.PrefixCount} vs {meta.PrefixCount}");
                var tmp = Path.Combine(TempDir(), "c.json.gz");
                RegionDb.WriteDocument(d2, tmp);
                var back = RegionDb.LoadBest(tmp);
                Check("feeds: cached copy reloads as downloaded", back.Source == "downloaded" && back.Regions.Count == rdb.Regions.Count && back.Get("vultr:US:Miami")!.Cod);
            }
            else Console.WriteLine("SKIP feeds: real feed files not present");
            var badPath = Path.Combine(TempDir(), "bad.json.gz");
            File.WriteAllText(badPath, "not gzip");
            Check("feeds: corrupt cache falls back to embedded", RegionDb.LoadBest(badPath).Source == "embedded");
        }

        private static void SettingsTests()
        {
            var s = new Settings { ThresholdMs = 5, Preset = "mars", Lang = "fr", GameProcessNames = new List<string> { " COD.exe ", "", "cod" } };
            s.Overrides["a"] = "auto"; s.Overrides["b"] = "nonsense"; s.Overrides["c"] = "block";
            s.Normalize();
            Check("settings: clamp threshold", s.ThresholdMs == Settings.MinThreshold);
            Check("settings: bad preset reset", s.Preset == Presets.None);
            Check("settings: bad lang -> en", s.Lang == "en");
            Check("settings: overrides cleaned", s.Overrides.Count == 1 && s.Overrides["c"] == "block");
            Check("settings: game names normalized", s.GameProcessNames.SequenceEqual(new[] { "cod" }), string.Join("|", s.GameProcessNames));
            Check("settings: exit mode defaults to disable", new Settings().OnExit == ExitModes.Disable);
            var sx = new Settings { OnExit = "explode" }; sx.Normalize();
            Check("settings: bad exit mode -> disable", sx.OnExit == ExitModes.Disable);
            var js1 = System.Text.Json.JsonSerializer.Serialize(new { path = @"C:\Users\José\Desktop\x.zip", user = "José", other = (string?)null, game = "cod", n = 5 });
            var red1 = AppController.RedactJson(js1, @"C:\Users\José", "José");
            var back1 = JsonDocument.Parse(red1).RootElement;
            Check("redact json: escaped non-ASCII name caught, schema kept", back1.GetProperty("path").GetString() == @"%USERPROFILE%\Desktop\x.zip"
                  && back1.GetProperty("user").GetString() == "<user>" && !red1.Contains("Jos") && back1.GetProperty("n").GetInt32() == 5, red1);
            var red2 = AppController.RedactJson(js1, @"C:\Users\null", "null");
            Check("redact json: user named 'null' keeps JSON valid", JsonDocument.Parse(red2).RootElement.GetProperty("other").ValueKind == JsonValueKind.Null);
            var red3 = AppController.RedactJson(js1, @"C:\Users\game", "game");
            Check("redact json: user named like a key keeps the key", JsonDocument.Parse(red3).RootElement.TryGetProperty("game", out _));
            var mapped = System.Runtime.InteropServices.Marshal.GetExceptionForHR(unchecked((int)0x80070002))!;
            Check("rules: missing-rule HRESULT recognised whatever .NET maps it to", mapped is FileNotFoundException && BlockRuleMatch.IsNotFound(mapped)
                  && BlockRuleMatch.IsNotFound(new System.Runtime.InteropServices.COMException("x", unchecked((int)0x80070002)))
                  && BlockRuleMatch.IsNotFound(new System.Runtime.InteropServices.COMException("x", unchecked((int)0x80070490))), mapped.GetType().Name);
            Check("rules: access denied is not 'not found'", !BlockRuleMatch.IsNotFound(System.Runtime.InteropServices.Marshal.GetExceptionForHR(unchecked((int)0x80070005))!)
                  && !BlockRuleMatch.IsNotFound(new InvalidOperationException()));
            Check("rules: partial set (only 2/2) still found", BlockRuleMatch.IsBlockRule("LobbyLock - block far game servers 2/2", "LobbyLock", 2, 0));
            Check("rules: name pattern is exact", !BlockRuleMatch.IsBlockRule("LobbyLock - block far game servers 3/2", "LobbyLock", 2, 0)
                  && !BlockRuleMatch.IsBlockRule("LobbyLock - block far game servers 0/2", "LobbyLock", 2, 0)
                  && !BlockRuleMatch.IsBlockRule("LobbyLock - block far game servers 01/2", "LobbyLock", 2, 0)
                  && !BlockRuleMatch.IsBlockRule("LobbyLock - block far game servers 1/2 x", "LobbyLock", 2, 0));
            Check("rules: only our group, outbound, block", !BlockRuleMatch.IsBlockRule("LobbyLock - block far game servers 1/1", "Other", 2, 0)
                  && !BlockRuleMatch.IsBlockRule("LobbyLock - block far game servers 1/1", "LobbyLock", 1, 0)
                  && !BlockRuleMatch.IsBlockRule("LobbyLock - block far game servers 1/1", "LobbyLock", 2, 1)
                  && !BlockRuleMatch.IsBlockRule("LobbyLock - packet monitor (inbound to LobbyLock.exe)", "LobbyLock", 2, 0));
            Check("redact: user folder and name hidden", AppController.Redact(@"path C:\Users\Gamer42\OneDrive\Desktop\x.zip and ""C:\\Users\\Gamer42\\a"" user Gamer42, gamer42x", @"C:\Users\Gamer42", "Gamer42")
                  == @"path %USERPROFILE%\OneDrive\Desktop\x.zip and ""%USERPROFILE%\\a"" user <user>, gamer42x",
                  AppController.Redact(@"path C:\Users\Gamer42\OneDrive\Desktop\x.zip and ""C:\\Users\\Gamer42\\a"" user Gamer42, gamer42x", @"C:\Users\Gamer42", "Gamer42"));
            var dir = TempDir();
            File.WriteAllText(Path.Combine(dir, "state.json"), "{ broken");
            var st = new Store(dir).Load();
            Check("store: corrupt state kept aside, defaults used", st.Settings.ThresholdMs == 95 && Directory.GetFiles(dir, "state.json.corrupt-*").Length == 1);
        }

        private sealed class FakeDetector : IGameDetector
        {
            public GameInfo? Game;
            public bool Throw;
            public GameInfo? Detect(IReadOnlyList<string> names) => Throw ? throw new InvalidOperationException("process scan failed") : Game;
        }

        private static void ControllerTests()
        {
            var db = RegionDb.LoadEmbedded();
            var dir = TempDir();
            long clock = 0;
            var now = new DateTime(2026, 12, 22, 20, 0, 0, DateTimeKind.Utc);
            var fw = new MemoryFirewall();
            var det = new FakeDetector { Game = new GameInfo { Pid = 42, Name = "cod", Path = @"C:\Games\Call of Duty\cod.exe", UdpPorts = new ushort[] { 3075, 61000 } } };
            var c = new AppController(dir, fw, det, "0.1.0-test", clockMs: () => clock, utcNow: () => now, db: db);
            var states = new List<string>();
            c.StateChanged += states.Add;
            c.Start();
            c.SetCaptureStatus(true, null);   // packet monitor watching from t=0 (observation gate opens at 15 s)
            Check("ctl: starts with filter off, no rules", !c.Settings.FilterOn && fw.Chunks.Count == 0);
            Check("ctl: game ports include detected", c.GamePorts.Contains((ushort)61000) && c.GamePorts.Contains((ushort)3074));
            Check("ctl: game exe remembered", c.Settings.GameExePath == @"C:\Games\Call of Duty\cod.exe");
            Check("ctl: state pushed", states.Count > 0 && JsonDocument.Parse(states.Last()).RootElement.GetProperty("game").GetProperty("running").GetBoolean());

            // captured packets -> sweep, filtered by local side + game port
            bool IsLocal(uint ip) => ip == Ip("192.168.100.26");
            var first = Sweeps().Where(r => r.Time == "2026-12-20 18:44:24").ToList();
            int i = 0;
            foreach (var r in first)
            {
                long t = 1000 + (i++ % 20) * 100;
                for (int k = 0; k < 6; k++)
                {
                    var o = PacketParser.Build(Ip("192.168.100.26"), Ip(r.Ip), 3075, 30000, 18);
                    PacketParser.TryParseIPv4Udp(o, out var po); c.OnCapturedPacket(t, po, IsLocal);
                    t += (long)r.Ms;
                    var inn = PacketParser.Build(Ip(r.Ip), Ip("192.168.100.26"), 30000, 3075, 27);
                    PacketParser.TryParseIPv4Udp(inn, out var pi); c.OnCapturedPacket(t, pi, IsLocal);
                    t += 3;
                }
            }
            var other = PacketParser.Build(Ip("192.168.100.26"), Ip("45.77.160.91"), 50000, 443, 18);
            PacketParser.TryParseIPv4Udp(other, out var px); c.OnCapturedPacket(1500, px, IsLocal);
            for (clock = 1000; clock <= 20000; clock += 1000) c.Tick();   // the app ticks every second; a 19 s jump would be a sampling gap
            Check("ctl: sweep measured through capture path", c.Engine.SweepCount == 1 && c.Engine.GetStats().Count > 50);
            Check("ctl: non-game port ignored", c.Engine.PacketsOut == first.Count * 6);
            Check("ctl: filter off -> still no rules after sweep", fw.Chunks.Count == 0);

            c.HandleCommand("{\"cmd\":\"setFilter\",\"value\":true}");
            Check("ctl: filter on applies rules", fw.Chunks.Count > 0 && fw.Enabled && fw.Scope!.ProgramPath == @"C:\Games\Call of Duty\cod.exe");
            bool Blocks(string ip) => fw.Blocks(Ip(ip));
            Check("ctl: London blocked, Miami not", Blocks("192.248.168.182") && !Blocks("45.77.160.91") && !Blocks("185.34.107.128"));
            int applies = fw.ApplyCount;
            clock = 21000; c.Tick(); clock = 30000; c.Tick();
            Check("ctl: no reapply when nothing changed", fw.ApplyCount == applies);

            c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":60}");
            clock = 30500; c.Tick();
            Check("ctl: debounce (not yet applied)", fw.ApplyCount == applies);
            clock = 32000; c.Tick();
            Check("ctl: threshold 60 blocks Dallas (85 ms), keeps Miami", Blocks("104.238.145.209") && !Blocks("45.77.160.91"));
            c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":9999}");
            Check("ctl: threshold clamped", c.Settings.ThresholdMs == Settings.MaxThreshold);
            c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":95}");
            clock = 34000; c.Tick();

            // pause / resume
            c.HandleCommand("{\"cmd\":\"pause\",\"minutes\":30}");
            Check("ctl: pause disables rules", !fw.Enabled && fw.Chunks.Count > 0);
            now = now.AddMinutes(31); clock = 40000; c.Tick();
            Check("ctl: pause expiry re-enables", fw.Enabled && c.Settings.PauseUntilUtc == null);

            // match deferral: during a match on Dallas, lowering threshold must not block Dallas
            for (int sec = 0; sec < 65; sec++)
            {
                long tb = 41000 + sec * 1000;
                for (int k = 0; k < 40; k++)
                {
                    var mp = PacketParser.Build(Ip("104.238.145.209"), Ip("192.168.100.26"), 40000, 3075, 1100);
                    PacketParser.TryParseIPv4Udp(mp, out var pm); c.OnCapturedPacket(tb + k * 20, pm, IsLocal);
                }
                clock = tb + 1000; now = now.AddSeconds(1); c.Tick();
            }
            Check("ctl: match detected on Dallas", c.Engine.CurrentMatch?.City == "Dallas" && c.Engine.ConfirmedMatch != null);
            c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":60}");
            clock += 1500; c.Tick();
            Check("ctl: match region deferred, not blocked mid-match", !Blocks("104.238.145.209"));
            var stDoc = JsonDocument.Parse(c.BuildStateJson()).RootElement;
            Check("ctl: UI shows deferred", stDoc.GetProperty("counts").GetProperty("deferred").GetInt32() == 1);
            // match ends after 10 idle ticks; its server stays provisionally protected for ProtectWindowMs after the last gameplay
            for (int k = 0; k < 20; k++) { clock += 1000; c.Tick(); }
            Check("ctl: after match ends region is blocked", c.Engine.CurrentMatch == null && Blocks("104.238.145.209"));

            // override + bad commands
            c.HandleCommand("{\"cmd\":\"setOverride\",\"key\":\"vultr:GB:London\",\"mode\":\"allow\"}");
            clock += 1500; c.Tick();
            Check("ctl: override allow unblocks", !Blocks("192.248.168.182"));
            c.HandleCommand("{\"cmd\":\"setOverride\",\"key\":\"nope\",\"mode\":\"allow\"}");
            c.HandleCommand("{\"cmd\":\"explode\"}");
            c.HandleCommand("not json");
            Check("ctl: bad commands ignored safely", !c.Settings.Overrides.ContainsKey("nope"));

            // state JSON shape
            var js = JsonDocument.Parse(c.BuildStateJson()).RootElement;
            Check("ctl: state has regions with status", js.GetProperty("regions").GetArrayLength() >= 62 &&
                                                       js.GetProperty("regions")[0].GetProperty("status").GetString() is "allowed" or "blocked" or "deferred" or "unmeasured");
            Check("ctl: state history has the match", js.GetProperty("history").GetArrayLength() == 1);
            Check("ctl: state log has entries", js.GetProperty("log").GetArrayLength() > 3);

            // feedback zip
            var zipPath = c.ExportFeedback(Path.Combine(dir, "out"), new Dictionary<string, string> { ["os"] = "test" });
            // review v0.1.3: a user named like a JSON literal must not break the JSON files in the zip
            var zipNull = c.ExportFeedback(Path.Combine(dir, "out2"), new Dictionary<string, string> { ["os"] = "test" }, "/home/null", "null");
            using (var z = ZipFile.OpenRead(zipNull))
            {
                bool ok = true;
                foreach (var name in new[] { "report.json", "state.json" })
                {
                    using var rd = new StreamReader(z.GetEntry(name)!.Open());
                    try { var root = JsonDocument.Parse(rd.ReadToEnd()).RootElement; ok &= root.ValueKind == JsonValueKind.Object; }
                    catch (JsonException) { ok = false; }
                }
                Check("ctl: feedback JSON stays valid with user 'null'", ok);
            }
            using (var z = ZipFile.OpenRead(zipPath))
                Check("ctl: feedback zip has report, state and log", z.GetEntry("report.json") != null && z.GetEntry("state.json") != null && z.Entries.Any(en => en.FullName.StartsWith("logs/")));
            using (var z = ZipFile.OpenRead(zipPath))
            {
                // issue #011: the bundle carries a rules listing taken when the zip is made (it was hours old)
                using var rd = new StreamReader(z.GetEntry("report.json")!.Open());
                var fr = JsonDocument.Parse(rd.ReadToEnd()).RootElement.GetProperty("state").GetProperty("firewallRules");
                Check("ctl: feedback zip takes a fresh firewall rules listing", fr.TryGetProperty("time", out var tm) && tm.ValueKind == JsonValueKind.String,
                      fr.ToString());
            }

            // persistence
            c.Shutdown();
            var fw2 = new MemoryFirewall();
            var c2 = new AppController(dir, fw2, det, "0.1.0-test", clockMs: () => clock, utcNow: () => now, db: db);
            void Grace(AppController x) { x.SetCaptureStatus(true, null); for (int k = 0; k < 16; k++) { clock += 1000; x.Tick(); } }
            c2.Start();
            Check("ctl: settings + stats survive restart", c2.Settings.FilterOn && c2.Settings.ThresholdMs == 60 && c2.Engine.GetStats().Count > 50 && c2.Engine.GetHistory().Count == 1);
            Check("ctl: game already running at start -> rules wait for the live-server check", fw2.Chunks.Count == 0);
            Grace(c2);
            Check("ctl: rules re-applied at startup", fw2.Chunks.Count > 0 && fw2.Enabled);
            c2.HandleCommand("{\"cmd\":\"listRules\"}");
            var rulesJs = JsonDocument.Parse(c2.BuildStateJson()).RootElement.GetProperty("firewallRules");
            Check("ctl: listRules reports the block rules", rulesJs.GetProperty("rules").GetArrayLength() == fw2.Chunks.Count && rulesJs.GetProperty("rules")[0].GetProperty("enabled").GetBoolean());
            Check("ctl: running session is marked not clean", !JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "state.json"))).RootElement.GetProperty("cleanExit").GetBoolean());

            // exit setting: default disables, next start re-enables
            Check("ctl: exit (default) disables rules but keeps them", c2.Shutdown() == "disabled" && !fw2.Enabled && fw2.Chunks.Count > 0);
            Check("ctl: clean exit recorded", JsonDocument.Parse(File.ReadAllText(Path.Combine(dir, "state.json"))).RootElement.GetProperty("cleanExit").GetBoolean());
            var c3 = new AppController(dir, fw2, det, "0.1.0-test", clockMs: () => clock, utcNow: () => now, db: db);
            c3.Start(); Grace(c3);
            Check("ctl: next start re-enables rules", fw2.Enabled && fw2.Chunks.Count > 0);
            c3.HandleCommand("{\"cmd\":\"setOnExit\",\"value\":\"remove\"}");
            Check("ctl: exit remove deletes rules", c3.Shutdown() == "removed" && fw2.Chunks.Count == 0);
            var c4 = new AppController(dir, fw2, det, "0.1.0-test", clockMs: () => clock, utcNow: () => now, db: db);
            c4.Start(); Grace(c4);
            Check("ctl: next start recreates removed rules", fw2.Enabled && fw2.Chunks.Count > 0);
            c4.HandleCommand("{\"cmd\":\"setOnExit\",\"value\":\"keep\"}");
            c4.HandleCommand("{\"cmd\":\"setOnExit\",\"value\":\"bogus\"}");
            Check("ctl: bad exit mode rejected", c4.Settings.OnExit == ExitModes.Keep);
            Check("ctl: exit keep leaves rules on", c4.Shutdown() == "kept" && fw2.Enabled && fw2.Chunks.Count > 0);
            Check("ctl: shutdown runs once (session end + window close)", c4.Shutdown() == "already" && c4.Stopped);
            int before = fw2.ApplyCount;
            c4.HandleCommand("{\"cmd\":\"setFilter\",\"value\":false}"); clock += 1000; c4.Tick();
            Check("ctl: no rule changes after shutdown", fw2.ApplyCount == before && fw2.Chunks.Count > 0 && c4.Settings.FilterOn);
            var c5 = new AppController(dir, fw2, det, "0.1.0-test", clockMs: () => clock, utcNow: () => now, db: db);
            c5.Start(); Grace(c5);
            c5.HandleCommand("{\"cmd\":\"setOnExit\",\"value\":\"disable\"}");
            c5.HandleCommand("{\"cmd\":\"setFilter\",\"value\":false}");
            Check("ctl: filter off removes rules", fw2.Chunks.Count == 0);
            Check("ctl: exit with filter off touches nothing", c5.Shutdown() == "none");

            // review v0.1.5: a change that cannot be read back completely is never reported as confirmed
            var fw3 = new MemoryFirewall();
            var c6 = new AppController(TempDir(), fw3, null, "0.1.0-test", clockMs: () => clock, utcNow: () => now, db: db);
            c6.Start(); c6.SetCaptureStatus(true, null);
            c6.HandleCommand("{\"cmd\":\"setFilter\",\"value\":true}");
            c6.HandleCommand("{\"cmd\":\"setOverride\",\"key\":\"vultr:GB:London\",\"mode\":\"block\"}");
            for (int k = 0; k < 6; k++) { clock += 1000; c6.Tick(); }
            fw3.SimulateUnverified = 1;
            c6.HandleCommand("{\"cmd\":\"listRules\"}");
            var lr = JsonDocument.Parse(c6.BuildStateJson()).RootElement.GetProperty("firewallRules");
            Check("ctl: listing reports unverified rules separately", lr.GetProperty("unverified").GetInt32() == 1 && lr.GetProperty("rules").GetArrayLength() > 0);
            Check("ctl: exit with unverifiable rules says so", c6.Shutdown() == "disabled-unverified", "");
        }

        /// <summary>Reviews v0.1.4 + v0.1.5 blockers: the live server must never be blocked while LobbyLock cannot see the
        /// game, on any path to the firewall. Asserts real firewall coverage on Start and on EVERY tick.</summary>
        private static void StartupHoldTests()
        {
            var db = RegionDb.LoadEmbedded();
            const string srv = "45.77.160.91", london = "192.248.168.182", local = "192.168.100.26";
            bool IsLocal(uint ip) => ip == Ip(local);
            GameInfo Cod() => new GameInfo { Pid = 7, Name = "cod", Path = @"C:\Games\cod.exe", UdpPorts = new ushort[] { 3075 } };

            // firstBlocked: first tick the live server was blocked while it had traffic (-1 = never)
            // firstEnabled: first tick any enabled block rule existed (-1 = never)
            (int firstBlocked, int firstEnabled, MemoryFirewall fw, AppController c) Run(bool savedPath, int trafficFrom, int trafficTo, int ticks,
                Action<AppController, int, FakeDetector>? hook = null, Func<int, bool>? captureAt = null, bool game = true, int? pauseSeconds = null)
            {
                var dir = TempDir();
                var now = new DateTime(2026, 12, 24, 20, 0, 0, DateTimeKind.Utc);
                var st = new PersistedState { CleanExit = true };
                st.Settings.FilterOn = true; st.Settings.Onboarded = true; st.Settings.Preset = Presets.NorthAmerica;
                st.Settings.Overrides["vultr:US:Miami"] = OverrideModes.Block;   // worst case: the live region is blocked
                if (savedPath) st.Settings.GameExePath = @"C:\Games\cod.exe";
                st.Settings.PauseUntilUtc = pauseSeconds is int ps ? now.AddSeconds(ps) : null;
                new Store(dir).Save(st);
                long clock = 1000;
                var fw = new MemoryFirewall();
                var det = new FakeDetector { Game = game ? Cod() : null };
                var c = new AppController(dir, fw, det, "test", clockMs: () => clock, utcNow: () => now, db: db);
                c.Start();
                int first = fw.Blocks(Ip(srv)) ? 0 : -1;
                int firstOn = fw.Enabled && fw.Chunks.Count > 0 ? 0 : -1;
                hook?.Invoke(c, 0, det);
                for (int tick = 1; tick <= ticks; tick++)
                {
                    bool traffic = tick >= trafficFrom && tick <= trafficTo;
                    if (traffic && !fw.Blocks(Ip(srv)))   // a block cuts the traffic
                        for (int k = 0; k < 60; k++)
                        {
                            long tp = clock + k * 16;
                            PacketParser.TryParseIPv4Udp(PacketParser.Build(Ip(srv), Ip(local), 30000, 3075, 1100), out var pin); c.OnCapturedPacket(tp, pin, IsLocal);
                            PacketParser.TryParseIPv4Udp(PacketParser.Build(Ip(local), Ip(srv), 3075, 30000, 210), out var pout); c.OnCapturedPacket(tp + 5, pout, IsLocal);
                        }
                    bool cap = captureAt?.Invoke(tick) ?? true;
                    c.SetCaptureStatus(cap, cap ? null : "monitor lost");
                    det.Throw = false;
                    hook?.Invoke(c, tick, det);
                    clock += 1000; now = now.AddSeconds(1);
                    c.Tick();
                    if (first < 0 && fw.Blocks(Ip(srv)) && traffic) first = tick;
                    if (firstOn < 0 && fw.Enabled && fw.Chunks.Count > 0) firstOn = tick;
                }
                return (first, firstOn, fw, c);
            }
            Func<int, bool> Never = _ => false;

            // v0.1.4 rows (all paths through the gate)
            var a = Run(true, 1, 40, 30);
            Check("hold: saved path, traffic from tick 1 -> never blocked, rules applied later", a.firstBlocked == -1 && a.fw.Blocks(Ip(london)), a.firstBlocked.ToString());
            var b = Run(false, 1, 40, 30);
            Check("hold: new exe path found at Start -> no write inside Start, never blocked", b.firstBlocked == -1 && b.fw.Blocks(Ip(london)) && b.c.Settings.GameExePath != null, b.firstBlocked.ToString());
            var pe = Run(true, 1, 40, 30, pauseSeconds: 1);
            Check("hold: pause expiring at 1 s -> never blocked", pe.firstBlocked == -1 && pe.fw.Blocks(Ip(london)), pe.firstBlocked.ToString());
            var d = Run(true, 1, 40, 30, (c, tick, _) => { if (tick == 0) c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":60}"); });
            Check("hold: setThreshold right after Start -> never blocked", d.firstBlocked == -1 && d.fw.Blocks(Ip(london)), d.firstBlocked.ToString());
            // traffic that starts AFTER blocking is in place is a new connection attempt to a blocked server: that is
            // the filter working, so only starts up to the gate opening (tick 15) are "live games" here
            foreach (int from in new[] { 2, 8, 13, 14, 15 })
            {
                var e = Run(true, from, 60, 40);
                Check($"hold: first traffic at tick {from} -> never blocked", e.firstBlocked == -1 && e.fw.Blocks(Ip(london)), e.firstBlocked.ToString());
            }
            // v0.1.5 blocker 1: a failed scan is not "game closed"
            var s1 = Run(true, 2, 60, 40, (c, tick, det) => { if (tick == 3) det.Throw = true; });
            Check("hold: detector fails once at tick 3, traffic from tick 2 -> never blocked", s1.firstBlocked == -1 && s1.fw.Blocks(Ip(london)), s1.firstBlocked.ToString());
            var s2 = Run(true, 2, 60, 28, (c, tick, det) => { if (tick == 3) det.Throw = true; }, captureAt: Never);
            Check("hold: detector fails + no monitor -> nothing enabled", s2.firstEnabled == -1, s2.firstEnabled.ToString());
            var s3 = Run(true, 999, 0, 28, (c, tick, det) => det.Game = tick == 3 ? null : Cod(), captureAt: Never);
            Check("hold: one transient empty scan + no monitor -> nothing enabled", s3.firstEnabled == -1, s3.firstEnabled.ToString());
            var s4 = Run(true, 999, 0, 12, (c, tick, det) => { if (tick >= 3) det.Game = null; }, captureAt: Never);
            Check("hold: confirmed closure (2 clean scans) + no monitor -> rules applied", s4.firstEnabled > 0 && s4.firstEnabled <= 7 && s4.fw.Blocks(Ip(london)), s4.firstEnabled.ToString());
            var s5 = Run(true, 999, 0, 6, (c, tick, det) => det.Throw = true, captureAt: Never);
            Check("hold: every scan failing + no monitor -> nothing enabled", s5.firstEnabled == -1);
            // v0.1.5 blocker 2: observation must be uninterrupted and fresh
            var o1 = Run(true, 20, 60, 45, captureAt: t => t >= 20);
            Check("hold: monitor and gameplay first available at tick 20 -> never blocked, applied 15 s later", o1.firstBlocked == -1 && o1.firstEnabled >= 34, o1.firstBlocked + "/" + o1.firstEnabled);
            var o2 = Run(true, 1, 1, 28, captureAt: t => t == 1);
            Check("hold: one tick of packets, then monitor failure (no recovery) -> nothing enabled", o2.firstEnabled == -1, o2.firstEnabled.ToString());
            var o3 = Run(true, 999, 0, 30);
            Check("hold: quiet lobby, monitor running -> applied after the observation window", o3.firstEnabled >= 15 && o3.firstEnabled <= 17 && o3.fw.Blocks(Ip(london)), o3.firstEnabled.ToString());
            var o4 = Run(true, 999, 0, 45, (c, tick, det) => { if (tick == 19) c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":60}"); },
                         captureAt: t => t < 18 || t >= 20);
            Check("hold: monitor lost mid-session -> new changes wait for a fresh 15 s window", o4.fw.Blocks(Ip(london)) && o4.c.Settings.ThresholdMs == 60);
            var o5 = Run(true, 999, 0, 33, (c, tick, det) => { if (tick == 19) c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":60}"); }, captureAt: t => t < 18 || t >= 20);
            int applied19 = o5.fw.ApplyCount;
            var o6 = Run(true, 999, 0, 36, (c, tick, det) => { if (tick == 19) c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":60}"); }, captureAt: t => t < 18 || t >= 20);
            Check("hold: change made while the monitor was down applies only after the fresh window", o6.fw.ApplyCount > applied19, applied19 + "->" + o6.fw.ApplyCount);
            // controls
            var f2 = Run(true, 999, 0, 40, (c, tick, det) => { if (tick >= 30) det.Game = null; }, captureAt: Never);
            Check("hold: no packet monitor -> rules applied once the game closes", f2.fw.Enabled && f2.fw.Blocks(Ip(london)) && f2.firstEnabled >= 30);
            var g = Run(true, 999, 0, 5, game: false);
            Check("hold: no game at startup -> rules applied once closure is confirmed (2 scans)", g.fw.Enabled && g.fw.Blocks(Ip(london)) && g.firstEnabled <= 4, g.firstEnabled.ToString());
            var h = Run(true, 1, 40, 5, (c, tick, _) => { if (tick == 2) c.HandleCommand("{\"cmd\":\"setFilter\",\"value\":false}"); });
            Check("hold: filter off during the hold -> nothing written, nothing blocked", h.fw.Chunks.Count == 0 && h.c.StartupHoldActive);
            var i = Run(true, 1, 25, 60);
            Check("hold: after the match ends, the live region's block applies", i.firstBlocked == -1 && i.fw.Blocks(Ip(srv)) && i.c.Engine.CurrentMatch == null);
        }

        /// <summary>Review v0.1.6 findings: rule ownership on every path, failed enumeration, pending packet evidence,
        /// capture generations, one qualified removal result, OneDrive redaction.</summary>
        private static void ReviewV016Tests()
        {
            const string P = BlockRuleMatch.BlockPrefix;
            RuleProbe Own(string name, string app = @"C:\G\cod.exe", bool on = true) => new RuleProbe { Name = name, Grouping = "LobbyLock",
                Direction = 2, Action = 0, Protocol = 17, Enabled = on, Application = app };
            bool Same(RuleProbe r) => r.Application == @"C:\G\cod.exe";
            bool Conflict(Action a) { try { a(); return false; } catch (FirewallConflictException) { return true; } }
            string Kinds(List<ApplyStep> s) => string.Join(",", s.Select(x => x.Kind + ":" + x.Name.Replace(P, "")));

            // ---- classification (shared by scan, apply, verify, list)
            Check("own: name+group unreadable -> possible ours", RuleClassifier.Classify(new RuleProbe { NameErr = true, GroupErr = true }) == RuleClass.PossibleOurs);
            Check("own: group unreadable, foreign name -> other unreadable", RuleClassifier.Classify(new RuleProbe { Name = "Chrome", GroupErr = true }) == RuleClass.OtherUnreadable);
            Check("own: group unreadable, LobbyLock name -> possible ours", RuleClassifier.Classify(new RuleProbe { Name = P + "1/1", GroupErr = true }) == RuleClass.PossibleOurs);
            Check("own: our group, direction unreadable -> possible ours", RuleClassifier.Classify(new RuleProbe { Name = P + "1/1", Grouping = "LobbyLock", PropErr = true }) == RuleClass.PossibleOurs);
            Check("own: our group, block name but TCP -> possible ours", RuleClassifier.Classify(Own(P + "1/1") with { }) == RuleClass.Owned
                  && RuleClassifier.Classify(new RuleProbe { Name = P + "1/1", Grouping = "LobbyLock", Direction = 2, Action = 0, Protocol = 6 }) == RuleClass.PossibleOurs);
            Check("own: packet-monitor rule -> ours, not a block rule", RuleClassifier.Classify(new RuleProbe { Name = "LobbyLock - packet monitor (inbound to LobbyLock.exe)",
                  Grouping = "LobbyLock", Direction = 1, Action = 1, Protocol = 256 }) == RuleClass.OursOther);
            Check("own: same name in another group -> foreign", RuleClassifier.Classify(Own(P + "1/1") is var o ? new RuleProbe { Name = o.Name, Grouping = "Other", Direction = 2, Action = 0, Protocol = 17 } : null!) == RuleClass.Foreign);

            // ---- apply preflight
            Check("apply: owned control -> update in place", Kinds(ApplyPlanner.Plan(new[] { Own(P + "1/1") }, new[] { P + "1/1" }, Same)) == "Update:1/1");
            Check("apply: same-name rule in group Other -> conflict, nothing planned",
                  Conflict(() => ApplyPlanner.Plan(new[] { new RuleProbe { Name = P + "1/1", Grouping = "Other", Direction = 2, Action = 0, Protocol = 17 } }, new[] { P + "1/1" }, Same)));
            Check("apply: same-name rule with unreadable group -> conflict",
                  Conflict(() => ApplyPlanner.Plan(new[] { new RuleProbe { Name = P + "1/1", GroupErr = true } }, new[] { P + "1/1" }, Same)));
            Check("apply: same-name rule with unreadable direction -> conflict",
                  Conflict(() => ApplyPlanner.Plan(new[] { new RuleProbe { Name = P + "1/1", Grouping = "LobbyLock", PropErr = true } }, new[] { P + "1/1" }, Same)));
            Check("apply: owned + foreign duplicate name -> conflict",
                  Conflict(() => ApplyPlanner.Plan(new[] { Own(P + "1/1"), new RuleProbe { Name = P + "1/1", Grouping = "Other" } }, new[] { P + "1/1" }, Same)));
            Check("apply: duplicate owned names -> update one, disable the other, never remove by name",
                  Kinds(ApplyPlanner.Plan(new[] { Own(P + "1/1"), Own(P + "1/1") }, new[] { P + "1/1" }, Same)) == "Update:1/1,Disable:1/1");
            Check("apply: scope changed (program -> other program) -> remove by name then add",
                  Kinds(ApplyPlanner.Plan(new[] { Own(P + "1/1", @"C:\Old\cod.exe") }, new[] { P + "1/1" }, Same)) == "RemoveByNameThenAdd:1/1");
            Check("apply: scope changed (ports scope) -> remove by name then add",
                  Kinds(ApplyPlanner.Plan(new[] { Own(P + "1/1", null!) with { LocalPorts = "3074-3076" } }, new[] { P + "1/1" }, Same)) == "RemoveByNameThenAdd:1/1");
            Check("apply: scope changed with duplicate owned -> in place, no remove",
                  Kinds(ApplyPlanner.Plan(new[] { Own(P + "1/1", @"C:\Old\cod.exe"), Own(P + "1/1", @"C:\Old\cod.exe") }, new[] { P + "1/1" }, Same)) == "UpdateScopeInPlace:1/1,Disable:1/1");
            Check("apply: leftovers of an old 2-rule set removed by name",
                  Kinds(ApplyPlanner.Plan(new[] { Own(P + "1/2"), Own(P + "2/2") }, new[] { P + "1/1" }, Same)) == "Add:1/1,RemoveByName:1/2,RemoveByName:2/2");
            Check("apply: a rule with an unreadable name present -> leftovers disabled, not removed by name",
                  Kinds(ApplyPlanner.Plan(new[] { Own(P + "2/2"), new RuleProbe { NameErr = true, GroupErr = true } }, new[] { P + "1/1" }, Same)) == "Add:1/1,Disable:2/2");
            Check("remove: foreign rule shares our name -> ours disabled, nothing removed by name",
                  Kinds(ApplyPlanner.PlanRemoval(new[] { Own(P + "1/1"), new RuleProbe { Name = P + "1/1", Grouping = "Other" } })) == "Disable:1/1");
            Check("remove: clean owned set -> removed by name", Kinds(ApplyPlanner.PlanRemoval(new[] { Own(P + "1/2"), Own(P + "2/2") })) == "RemoveByName:1/2,RemoveByName:2/2");

            // ---- game detection: failed enumeration is never "absent"
            GameInfo Desc(string n, int pid) => new GameInfo { Pid = pid, Name = n + ".exe" };
            bool Fails(Func<GameInfo?> f) { try { f(); return false; } catch (GameScanFailedException) { return true; } }
            var names = new[] { "cod", "blackops6" };
            Check("detect: every lookup fails -> scan failed", Fails(() => GameDetection.Detect(names, _ => throw new InvalidOperationException("denied"), Desc)));
            Check("detect: one lookup fails, none found -> scan failed", Fails(() => GameDetection.Detect(names, n => n == "cod" ? throw new InvalidOperationException("x") : Array.Empty<int>(), Desc)));
            Check("detect: one lookup fails, another finds the game -> game", GameDetection.Detect(names, n => n == "cod" ? throw new InvalidOperationException("x") : new[] { 42 }, Desc)?.Pid == 42);
            Check("detect: all lookups clean and empty -> absent", GameDetection.Detect(names, _ => Array.Empty<int>(), Desc) == null);

            // ---- capture binder: recovery and socket generations
            var cb = new CaptureBinder();
            var s0 = cb.OnScan("A", null, 0);
            var b0 = cb.AfterBind("A", 1, null);
            var s1 = cb.OnScan("A", null, 1);
            var s2 = cb.OnScan(null, "adapter list failed", 1);
            var s3 = cb.OnScan("A", null, 1);
            var s4 = cb.OnScan("A", null, 1);
            Check("capture: A, list error, healthy A -> true, false, recovery reported once",
                  s0.Rebind && b0 is { Running: true, Generation: 1 } && s1.Report == null && s2.Report is { Running: false }
                  && s3.Report is { Running: true, Generation: 1 } && !s3.Rebind && s4.Report == null);
            var s5 = cb.OnScan("B", null, 1);
            var b5 = cb.AfterBind("B", 1, null);
            Check("capture: A -> B rebind -> new generation", s5.Rebind && b5 is { Running: true, Generation: 2 });
            var b6 = cb.AfterBind("B", 0, "no adapter");
            var b7 = cb.AfterBind("B", 0, "no adapter");
            Check("capture: repeated identical failure reported once", b6 is { Running: false } && b7 == null);

            // ---- #007 redaction
            const string prof = @"C:\Users\Gamer42";
            var red = AppController.Redact(@"Saved to C:\Users\Gamer42\OneDrive - Contoso Health Partners\Desktop\fb.zip", prof, "Gamer42");
            Check("redact: OneDrive organization folder removed", !red.Contains("Contoso") && red.Contains("OneDrive - <org>") && red.Contains("%USERPROFILE%"), red);
            var redJ = AppController.RedactJson("{\"p\":\"C:\\\\Users\\\\Gamer42\\\\OneDrive - Contoso\\\\Desktop\"}", prof, "Gamer42");
            Check("redact: OneDrive organization removed in JSON values", !redJ.Contains("Contoso") && JsonDocument.Parse(redJ).RootElement.GetProperty("p").GetString()!.Contains("OneDrive - <org>"), redJ);

            // ---- controller timelines
            var db = RegionDb.LoadEmbedded();
            const string srv = "45.77.160.91", london = "192.248.168.182", local = "192.168.100.26";
            bool IsLocal(uint ip) => ip == Ip(local);
            AppController Make(MemoryFirewall fw, FakeDetector det, Func<long> clk, bool filterOn)
            {
                var dir = TempDir();
                var st = new PersistedState { CleanExit = true };
                st.Settings.FilterOn = filterOn; st.Settings.Onboarded = true; st.Settings.Preset = Presets.NorthAmerica;
                st.Settings.Overrides["vultr:US:Miami"] = OverrideModes.Block;
                st.Settings.GameExePath = @"C:\Games\cod.exe";
                new Store(dir).Save(st);
                var now = new DateTime(2026, 12, 24, 20, 0, 0, DateTimeKind.Utc);
                return new AppController(dir, fw, det, "test", clockMs: clk, utcNow: () => now.AddMilliseconds(clk()), db: db);
            }
            GameInfo Cod() => new GameInfo { Pid = 7, Name = "cod", Path = @"C:\Games\cod.exe", UdpPorts = new ushort[] { 3075 } };
            void Gameplay(AppController c, long from, int count)
            {
                for (int k = 0; k < count; k++)
                {
                    long tp = from + k * 16;
                    PacketParser.TryParseIPv4Udp(PacketParser.Build(Ip(srv), Ip(local), 30000, 3075, 1100), out var pin); c.OnCapturedPacket(tp, pin, IsLocal);
                }
            }

            // partial first tick: six gameplay packets just before the gate opens
            {
                long clock = 1000;
                var fw = new MemoryFirewall();
                var c = Make(fw, new FakeDetector { Game = Cod() }, () => clock, true);
                c.Start(); c.SetCaptureStatus(true, null);
                for (int k = 0; k < 14; k++) { clock += 1000; c.Tick(); }
                Gameplay(c, clock + 864, 6);
                bool openedEarly = fw.Enabled && fw.Chunks.Count > 0;
                clock += 1000; c.Tick();
                bool ok = !openedEarly && fw.Enabled && fw.Blocks(Ip(london)) && !fw.Blocks(Ip(srv));
                Check("pending: 6-packet burst just before the gate opens -> live server not blocked", ok, $"{openedEarly} {fw.Enabled} {fw.Blocks(Ip(srv))}");
                for (int k = 0; k < 20; k++) { clock += 1000; c.Tick(); }
                Check("pending: the quiet server becomes blockable again after the window", fw.Blocks(Ip(srv)));
            }
            // command-time coverage: filter turned on mid-tick right after gameplay packets
            {
                long clock = 1000;
                var fw = new MemoryFirewall();
                var c = Make(fw, new FakeDetector { Game = Cod() }, () => clock, false);
                c.Start(); c.SetCaptureStatus(true, null);
                for (int k = 0; k < 15; k++) { clock += 1000; c.Tick(); }
                Gameplay(c, clock + 1, 60);
                clock += 990;
                c.HandleCommand("{\"cmd\":\"setFilter\",\"value\":true}");
                bool atCommand = fw.Blocks(Ip(srv));
                clock += 10; c.Tick();
                Check("pending: filter on mid-tick after gameplay -> not blocked at the command, nor after the tick",
                      !atCommand && !fw.Blocks(Ip(srv)) && fw.Blocks(Ip(london)), $"{atCommand} {fw.Blocks(Ip(srv))} {fw.Blocks(Ip(london))}");
            }
            // empty / error / empty is not two clean scans
            {
                long clock = 1000;
                var fw = new MemoryFirewall();
                var det = new FakeDetector { Game = Cod() };
                var c = Make(fw, det, () => clock, true);
                c.Start();
                int firstOn = -1;
                for (int tick = 1; tick <= 14; tick++)
                {
                    det.Game = tick is >= 3 and <= 5 or >= 9 and <= 11 ? null : Cod();
                    det.Throw = tick is >= 6 and <= 8;
                    c.SetCaptureStatus(false, "no monitor");
                    clock += 1000; c.Tick();
                    if (firstOn < 0 && fw.Enabled && fw.Chunks.Count > 0) firstOn = tick;
                }
                Check("detect: empty, error, empty (no monitor) -> nothing enabled", firstOn == -1, firstOn.ToString());
            }
            // a new socket generation restarts the observation window
            {
                long clock = 1000;
                var fw = new MemoryFirewall();
                var c = Make(fw, new FakeDetector { Game = Cod() }, () => clock, true);
                c.Start(); c.SetCaptureStatus(true, null, 1);
                long replacedAt = -1, firstOnAt = -1;
                for (int tick = 1; tick <= 30; tick++)
                {
                    if (tick == 10) { c.SetCaptureStatus(true, null, 2); replacedAt = clock; }
                    clock += 1000; c.Tick();
                    if (firstOnAt < 0 && fw.Enabled && fw.Chunks.Count > 0) firstOnAt = clock;
                }
                Check("capture: sockets replaced -> blocking only after a full fresh window", firstOnAt - replacedAt >= AppController.ObserveMs, (firstOnAt - replacedAt).ToString());
            }
            // unverified removal -> exactly one, qualified result
            {
                long clock = 1000;
                var fw = new MemoryFirewall();
                var c = Make(fw, new FakeDetector { Game = null }, () => clock, true);
                c.Start(); c.SetCaptureStatus(true, null);
                for (int k = 0; k < 6; k++) { clock += 1000; c.Tick(); }
                fw.SimulateUnverified = 1;
                c.HandleCommand("{\"cmd\":\"setFilter\",\"value\":false}");
                for (int k = 0; k < 3; k++) { clock += 1000; c.Tick(); }
                var codes = JsonDocument.Parse(c.BuildStateJson()).RootElement.GetProperty("log").EnumerateArray().Select(e => e.GetProperty("code").GetString()).ToList();
                int iq = codes.IndexOf("rulesRemovedUnverified");
                Check("remove: unverified -> one qualified result, no later success", iq >= 0 && !codes.Take(iq).Contains("rulesRemoved") && !codes.Contains("rulesRemoved"),
                      string.Join(",", codes.Take(6)));
            }
        }

        // ---------------------------------------------------------------- fake Windows Firewall policy (review v0.1.7)
        private sealed class FakeRule : IFwRule
        {
            public string Mode = "owned";   // owned | foreign | hiddenForeign | both | group | direction | tcp | ignoreWrite | capture
            public string Id = BlockRuleMatch.BlockPrefix + "1/1";
            public bool On = true;
            public string? App = @"C:\Games\cod.exe", Ports;
            public string Addr = "45.77.160.0/24";
            public int? Proto;
            public string? Name => Mode is "both" or "hiddenForeign" ? throw new UnauthorizedAccessException() : Id;
            public string? Grouping => Mode is "foreign" or "hiddenForeign" ? "Other" : Mode is "group" or "both" ? throw new UnauthorizedAccessException() : "LobbyLock";
            public int Direction => Mode == "direction" ? throw new UnauthorizedAccessException() : Mode == "capture" ? 1 : 2;
            public int Action => Mode == "capture" ? 1 : 0;
            public int Protocol => Proto ?? (Mode == "tcp" ? 6 : Mode == "capture" ? 256 : 17);
            private int _enabledReads;
            // lateOn: really on, but the first read (the scan) says off and a disable is ignored -> models an ignored disable
            // scanOff: really on, the first read says off (turned on between scan and write); a disable works normally
            public bool Enabled
            {
                get => Mode is "lateOn" or "scanOff" ? _enabledReads++ > 0 && On : On;
                set { Writes++; if (value && Mode == "failEnable") throw new UnauthorizedAccessException("enable refused"); if (!value && Mode is "stuckOn" or "lateOn") return; On = value; Changed?.Invoke(); }
            }
            private int _appReads;
            /// <summary>appErrWhile: ApplicationName unreadable while this is true (a read failure that recovers).</summary>
            public bool Broken = true;
            // appErr: ApplicationName never readable; appErrOnce: only the first read fails (a transient COM error)
            public string? ApplicationName
            {
                get => Mode == "appErr" || (Mode == "appErrOnce" && _appReads++ == 0) || (Mode == "appErrWhile" && Broken) ? throw new UnauthorizedAccessException() : App;
                set { Writes++; App = value; Changed?.Invoke(); }
            }
            public string? LocalPorts { get => Ports; set { Writes++; Ports = value; Changed?.Invoke(); } }
            public bool WrittenWhileOn;     // transition check: an active rule must never be rewritten
            /// <summary>Every property write (enable/disable, addresses, program, ports): a rule never to be touched stays 0.</summary>
            public int Writes;
            public string? RemoteAddresses { get => Addr; set { Writes++; if (On) WrittenWhileOn = true; if (Mode != "ignoreWrite") Addr = value!; Changed?.Invoke(); } }
            /// <summary>Called after EVERY firewall change (rule property, add, remove): lets a test check an invariant at
            /// each intermediate state, not only at the end (issue #010: the gap existed only mid-apply).</summary>
            public static Action? Changed;
        }

        private sealed class FakePolicy : IFwPolicy
        {
            public readonly List<FakeRule> Rules = new();
            public bool IgnoreAdd;
            public IReadOnlyList<IFwRule> Snapshot() => Rules.ToList();
            public void Add(NewRuleSpec s) { if (!IgnoreAdd) AddCore(s); FakeRule.Changed?.Invoke(); }
            private void AddCore(NewRuleSpec s) => Rules.Add(new FakeRule
            {
                Mode = s.Direction == 1 ? "capture" : "owned", Id = s.Name, On = s.Enabled, App = s.ApplicationName, Ports = s.LocalPorts, Addr = s.RemoteAddresses ?? "",
            });
            // like Windows: first rule with that name (by the underlying name, even if its getter throws)
            public void RemoveByName(string name) { var r = Rules.FirstOrDefault(x => x.Id == name); if (r != null) Rules.Remove(r); FakeRule.Changed?.Invoke(); }
            public bool FirewallOnForActiveProfiles() => true;
            public bool Covers(uint ip) => Rules.Any(r => r.On && r.Mode != "foreign" && r.Mode != "hiddenForeign" && r.Mode != "capture" && AddressSet.Contains(r.Addr, ip));
            /// <summary>Scope-aware: is outbound UDP from <paramref name="app"/> on local <paramref name="port"/> to ip blocked?
            /// (program, ports and protocol count, not only the address; review v0.2.0)</summary>
            public bool CoversFlow(uint ip, string app, int port) => Rules.Any(r => r.On && r.Mode is not ("foreign" or "hiddenForeign" or "capture")
                && r.Protocol == 17 && AddressSet.Contains(r.Addr, ip)
                && (string.IsNullOrEmpty(r.App) || string.Equals(r.App, app, StringComparison.OrdinalIgnoreCase)) && PortIn(r.Ports, port));
            private static bool PortIn(string? ports, int port)
            {
                if (string.IsNullOrEmpty(ports) || ports == "*") return true;
                foreach (var part in ports.Split(','))
                {
                    var ab = part.Trim().Split('-');
                    if (int.TryParse(ab[0], out var a) && int.TryParse(ab[^1], out var b) && port >= a && port <= b) return true;
                }
                return false;
            }
        }

        /// <summary>FakePolicy whose Nth snapshot fails (models a scan error after the writes; review v0.2.0).</summary>
        private sealed class ThrowOnScanPolicy : IFwPolicy
        {
            public readonly FakePolicy Inner = new();
            public int Snapshots, ThrowAt = 5;   // apply: initial, staged, enabled, final read-back, then the ownership scan
            public IReadOnlyList<IFwRule> Snapshot() { if (++Snapshots == ThrowAt) throw new UnauthorizedAccessException("scan failed"); return Inner.Snapshot(); }
            public void Add(NewRuleSpec s) => Inner.Add(s);
            public void RemoveByName(string name) => Inner.RemoveByName(name);
            public bool FirewallOnForActiveProfiles() => true;
        }

        /// <summary>Controller-level firewall that reports "rule set busy" for the next N applies (review v0.2.0 round 3).</summary>
        private sealed class BusyFirewall : IFirewall
        {
            public readonly MemoryFirewall Inner = new();
            public int BusyLeft;
            public bool ListFails;
            public FirewallStatus GetStatus() => Inner.GetStatus();
            public FirewallRuleListing ListRules() => ListFails ? throw new InvalidOperationException("test: listing failed") : Inner.ListRules();
            public void ApplyBlockRules(IReadOnlyList<IReadOnlyList<string>> chunks, RuleScope scope, bool enabled, Func<bool>? stillSafe = null)
            {
                if (BusyLeft > 0) { BusyLeft--; throw new RuleSetBusyException("test: rule set busy."); }
                Inner.ApplyBlockRules(chunks, scope, enabled, stillSafe);
            }
            public void SetBlockRulesEnabled(bool enabled) => Inner.SetBlockRulesEnabled(enabled);
            public void RemoveBlockRules() => Inner.RemoveBlockRules();
        }

        private static void ReviewV017Tests()
        {
            const string P = BlockRuleMatch.BlockPrefix;
            const string cod = @"C:\Games\cod.exe";
            var scope = new RuleScope { ProgramPath = cod };
            IReadOnlyList<IReadOnlyList<string>> London = new[] { new[] { "192.0.2.0/24" } };
            uint miami = Ip("45.77.160.91"), lon = Ip("192.0.2.10");

            // ---- address normalization (what Windows stores vs what was written)
            Check("addr: mask form equals CIDR", AddressSet.SameSet("192.0.2.0/255.255.255.0", new[] { "192.0.2.0/24" }));
            Check("addr: range form equals CIDRs", AddressSet.SameSet("10.0.0.0-10.0.1.255", new[] { "10.0.0.0/24", "10.0.1.0/24" }));
            Check("addr: single host equals /32", AddressSet.SameSet("198.51.100.7", new[] { "198.51.100.7/32" }));
            Check("addr: different sets differ", !AddressSet.SameSet("45.77.160.0/24", new[] { "192.0.2.0/24" }) && !AddressSet.SameSet("*", new[] { "192.0.2.0/24" }));

            // ---- blocker 2: unreadable foreign name blocks name-only deletion, in both orders
            foreach (var order in new[] { "foreign first", "owned first" })
            {
                var pol = new FakePolicy();
                var hidden = new FakeRule { Mode = "hiddenForeign" };
                var own = new FakeRule();
                if (order == "foreign first") { pol.Rules.Add(hidden); pol.Rules.Add(own); } else { pol.Rules.Add(own); pol.Rules.Add(hidden); }
                var fw = new PolicyFirewall(pol);
                bool qualified = false;
                try { fw.RemoveBlockRules(); } catch (FirewallVerificationException) { qualified = true; }
                Check($"remove: hidden-name foreign rule ({order}) -> preserved, ours turned off, result qualified",
                      pol.Rules.Contains(hidden) && pol.Rules.Contains(own) && !own.On && qualified);
            }
            {
                var pol = new FakePolicy();
                var hidden = new FakeRule { Mode = "hiddenForeign" };
                var own = new FakeRule { Id = P + "1/2" };
                pol.Rules.Add(hidden); pol.Rules.Add(own);
                new PolicyFirewall(pol).ApplyBlockRules(London, scope, true);
                Check("apply: leftover with a hidden-name rule present -> disabled, foreign preserved", pol.Rules.Contains(hidden) && pol.Rules.Contains(own) && !own.On
                      && pol.Covers(lon) && !pol.Covers(miami));
            }
            {
                var pol = new FakePolicy();
                var hidden = new FakeRule { Mode = "hiddenForeign", Id = PolicyFirewall.CaptureRuleName };
                var cap = new FakeRule { Mode = "capture", Id = PolicyFirewall.CaptureRuleName, App = @"C:\Old\LobbyLock.exe" };
                pol.Rules.Add(hidden); pol.Rules.Add(cap);
                new PolicyFirewall(pol).EnsureCaptureRule(@"C:\New\LobbyLock.exe");
                Check("capture rule: hidden same-name foreign rule -> fixed in place, foreign preserved", pol.Rules.Contains(hidden) && cap.App == @"C:\New\LobbyLock.exe" && cap.On);
            }

            // ---- major: read-back checks the effective address set and extra enabled rules
            {
                var pol = new FakePolicy();
                var stuck = new FakeRule { Mode = "ignoreWrite", On = false };
                pol.Rules.Add(stuck);
                bool failed = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(London, scope, true); } catch (InvalidOperationException) { failed = true; }
                Check("verify: ignored address write -> read-back fails", failed);
            }
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Addr = "192.0.2.0/255.255.255.0", On = false });
                bool ok = true;
                try { new PolicyFirewall(pol).ApplyBlockRules(London, scope, true); } catch (Exception) { ok = false; }
                Check("verify: equivalent stored form accepted", ok && pol.Covers(lon));
            }
            {
                var pol = new FakePolicy();
                new PolicyFirewall(pol).ApplyBlockRules(London, scope, true);
                pol.Rules.Add(new FakeRule { Id = P + "1/1" });                          // a second active owned duplicate
                bool failed = false;
                try { new PolicyFirewall(pol).VerifyOnlyForTest(London, scope, true); } catch (InvalidOperationException) { failed = true; }
                Check("verify: an extra enabled owned rule fails read-back", failed);
            }

            // ---- major: cleanup only removes verified rules, counts honestly
            {
                var pol = new FakePolicy();
                var tcp = new FakeRule { Mode = "tcp" };
                pol.Rules.Add(tcp);
                pol.Rules.Add(new FakeRule { Id = P + "1/2" });
                pol.Rules.Add(new FakeRule { Mode = "capture", Id = PolicyFirewall.CaptureRuleName, App = @"C:\Tools\LobbyLock.exe" });
                var res = new PolicyFirewall(pol).RemoveEverything();
                Check("cleanup: wrong-protocol block-name rule left alone, verified rules removed", pol.Rules.Count == 1 && pol.Rules[0] == tcp
                      && res == new CleanupResult(2, 0, 1) && !res.Complete, res.ToString());
            }
            {
                var pol = new FakePolicy();
                var foreign = new FakeRule { Mode = "foreign" };
                var own = new FakeRule();
                pol.Rules.Add(foreign); pol.Rules.Add(own);
                var res = new PolicyFirewall(pol).RemoveEverything();
                Check("cleanup: readable foreign collision -> ours turned off, counted as disabled, not removed",
                      pol.Rules.Count == 2 && !own.On && foreign.On && res == new CleanupResult(0, 1, 0) && !res.Complete, res.ToString());
            }

            // ---- blocker 1: resume re-applies the current protected plan (controller, real PolicyFirewall)
            var fixture = new RegionDb(new RegionDbDocument
            {
                Regions = new()
                {
                    new Region { Key = "Miami", Continent = "NA", Cod = true, Prefixes = new() { "45.77.160.0/24" } },
                    new Region { Key = "London", Continent = "EU", Cod = true, Prefixes = new() { "192.0.2.0/24" } },
                },
            }, "test");
            foreach (var mode in new[] { "normal", "duplicate", "leftover" })
            foreach (var how in new[] { "command", "timer" })
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { On = false });
                if (mode == "duplicate") pol.Rules.Add(new FakeRule { On = false });
                if (mode == "leftover") { pol.Rules.Add(new FakeRule { Id = P + "1/2", On = false }); pol.Rules.Add(new FakeRule { Id = P + "1/2", Mode = "foreign", On = false }); }
                long clock = 1000;
                var now = new DateTime(2026, 12, 24, 20, 0, 0, DateTimeKind.Utc);
                var dir = TempDir();
                var st = new PersistedState { CleanExit = true };
                st.Settings.FilterOn = true; st.Settings.Onboarded = true; st.Settings.Preset = Presets.NorthAmerica;
                st.Settings.Overrides["Miami"] = OverrideModes.Block;
                st.Settings.GameExePath = cod;
                new Store(dir).Save(st);
                var c = new AppController(dir, new PolicyFirewall(pol), new FakeDetector { Game = new GameInfo { Pid = 7, Name = "cod", Path = cod, UdpPorts = new ushort[] { 3075 } } },
                                          "test", clockMs: () => clock, utcNow: () => now, db: fixture);
                c.Start(); c.SetCaptureStatus(true, null, 1);
                bool everBlocked = false;
                void Tick(int n)
                {
                    for (int t = 0; t < n; t++)
                    {
                        for (int k = 0; k < 60; k++) c.Engine.OnPacket(clock + 16 * k, false, miami, 1100);
                        clock += 1000; now = now.AddSeconds(1); c.Tick();
                        everBlocked |= pol.Covers(miami);
                    }
                }
                Tick(17);
                bool applied = pol.Covers(lon) && !pol.Covers(miami);
                c.HandleCommand("{\"cmd\":\"pause\",\"minutes\":1}");
                bool paused = !pol.Covers(lon) && !pol.Covers(miami);
                if (how == "command") c.HandleCommand("{\"cmd\":\"pause\",\"minutes\":0}");
                Tick(how == "command" ? 2 : 62);
                everBlocked |= pol.Covers(miami);
                Check($"resume ({mode}, {how}): live server never blocked, London blocked again",
                      applied && paused && !everBlocked && pol.Covers(lon), $"{applied} {paused} {everBlocked} {pol.Covers(lon)}");
            }

            // ---- major: an earlier "absent" does not survive a failed scan
            {
                long clock = 1000;
                var fw = new MemoryFirewall();
                var det = new FakeDetector { Game = null };
                var dir = TempDir();
                var st = new PersistedState { CleanExit = true };
                st.Settings.Onboarded = true; st.Settings.Preset = Presets.NorthAmerica; st.Settings.GameExePath = cod;
                new Store(dir).Save(st);
                var c = new AppController(dir, fw, det, "test", clockMs: () => clock, db: RegionDb.LoadEmbedded());
                c.Start();
                for (int t = 1; t <= 8; t++) { c.SetCaptureStatus(false, "no monitor"); clock += 1000; c.Tick(); }
                bool wasOpen = !c.StartupHoldActive;
                det.Throw = true;
                for (int t = 0; t < 4; t++) { clock += 1000; c.Tick(); }
                c.HandleCommand("{\"cmd\":\"setFilter\",\"value\":true}");
                for (int t = 0; t < 3; t++) { clock += 1000; c.Tick(); }
                Check("detect: absent, then scan failure, filter on (no monitor) -> held, nothing enabled",
                      wasOpen && c.StartupHoldActive && (fw.Chunks.Count == 0 || !fw.Enabled), $"{wasOpen} {c.StartupHoldActive} {fw.Enabled}");
            }

            // ---- major: partial capture coverage is not observation
            {
                var cb = new CaptureBinder();
                var s0 = cb.OnScan("A,B", null, 0);
                var b0 = cb.AfterBind("A,B", 1, 2, "B: access denied");
                bool degraded = cb.Degraded;
                var s1 = cb.OnScan("A,B", null, 1);
                var b1 = cb.AfterBind("A,B", 2, 2, null);
                var s2 = cb.OnScan("A,B", null, 2);
                Check("capture: 1 of 2 bound -> reported as an error, retried on the next scan, healthy once both bind",
                      s0.Rebind && b0 is { Running: true } && b0.Value.Error != null && degraded && !cb.Degraded
                      && s1.Rebind && b1 is { Running: true, Error: null } && !s2.Rebind && s2.Report == null);
                long clock = 1000;
                var fw = new MemoryFirewall();
                var dir = TempDir();
                var st = new PersistedState { CleanExit = true };
                st.Settings.FilterOn = true; st.Settings.Onboarded = true; st.Settings.Preset = Presets.NorthAmerica; st.Settings.GameExePath = cod;
                new Store(dir).Save(st);
                var c = new AppController(dir, fw, new FakeDetector { Game = new GameInfo { Pid = 7, Name = "cod", Path = cod } }, "test", clockMs: () => clock, db: RegionDb.LoadEmbedded());
                c.Start(); c.SetCaptureStatus(b0!.Value.Running, b0.Value.Error, b0.Value.Generation);
                for (int t = 0; t < 30; t++) { clock += 1000; c.Tick(); }
                Check("capture: degraded coverage -> blocking held while the game runs", fw.Chunks.Count == 0 || !fw.Enabled);
            }

            // ---- #007 case-insensitive
            foreach (var spelling in new[] { "ONEDRIVE - TestOrgX", "onedrive - TestOrgX", "OneDrive - TestOrgX" })
            {
                var red = AppController.Redact(@"C:\Users\Gamer42\" + spelling + @"\Desktop", @"C:\Users\Gamer42", "Gamer42");
                var redJ = AppController.RedactJson("{\"p\":\"C:\\\\x\\\\" + spelling + "\\\\Desktop\"}", null, null);
                Check($"redact: '{spelling.Split(' ')[0]}' organization removed (text + JSON)", !red.Contains("TestOrgX") && !redJ.Contains("TestOrgX"), red + " | " + redJ);
            }
        }

        /// <summary>Previous-exit classification (review v0.1.9): only a crash is recorded positively; anything else that
        /// skipped the exit step is "not recorded, cause unknown". Stale or malformed markers never invent a crash.</summary>
        private static void ExitCauseTests()
        {
            var alive = new DateTime(2026, 12, 24, 12, 0, 0, DateTimeKind.Utc);
            var bootBefore = alive.AddHours(-2);
            string M(string run, DateTime t) => ExitCause.MarkerText(run, t);
            bool Parse(string s, out string run, out DateTime t) => ExitCause.TryParseMarker(s, out run, out t);
            Check("exit: marker round-trips", Parse(M("run0001abc", alive), out var rr, out var tt) && rr == "run0001abc" && tt == alive);
            Check("exit: empty / old-format / garbage markers rejected", !Parse("", out _, out _) && !Parse(alive.ToString("o"), out _, out _) && !Parse("LobbyLockCrash v1 x", out _, out _));
            PreviousExit C(bool clean, string? stateRun, DateTime? last, DateTime boot, string? mRun, DateTime? mUtc) => ExitCause.Classify(clean, stateRun, last, boot, mRun, mUtc);
            Check("exit: clean, no marker -> clean", C(true, "runA", alive, bootBefore, null, null) == PreviousExit.Clean);
            Check("exit: marker of the last session -> crashed", C(false, "runA", alive, bootBefore, "runA", alive.AddSeconds(1)) == PreviousExit.Crashed);
            Check("exit: crash before the first save (marker newer than last save) -> crashed, even if state says clean",
                  C(true, "runA", alive, bootBefore, "runB", alive.AddMinutes(5)) == PreviousExit.Crashed);
            Check("exit: 10-day-old marker from another session -> ignored", C(false, "runB", alive, bootBefore, "runA", alive.AddDays(-10)) == PreviousExit.NotRecorded);
            Check("exit: no marker, Windows up throughout -> not recorded (cause unknown)", C(false, "runA", alive, bootBefore, null, null) == PreviousExit.NotRecorded);
            Check("exit: no marker, boot after the last save -> not recorded + restart hint", C(false, "runA", alive, alive.AddMinutes(2), null, null) == PreviousExit.NotRecordedSinceRestart);
            Check("exit: no save time -> not recorded", C(false, null, null, alive, null, null) == PreviousExit.NotRecorded);
            // review v0.1.9 F05: missing or reset state is insufficient evidence for another session's marker
            {
                // ids that the marker parser accepts, so the cases are reachable from a real marker file
                Check("exit: test ids are parser-valid", Parse(M("oldrun0001", alive), out _, out _) && Parse(M("runA00001", alive), out _, out _));
                Check("exit: valid marker of another session, state missing -> not recorded (never crashed)",
                      C(false, null, null, alive, "oldrun0001", alive.AddDays(-10)) == PreviousExit.NotRecorded
                      && C(true, null, null, alive, "oldrun0001", alive) == PreviousExit.Clean);
                Check("exit: state has a run id but no save time, foreign marker -> not recorded",
                      C(false, "runA00001", null, alive, "runB00001", alive) == PreviousExit.NotRecorded);
                Check("exit: own marker still counts with no save time (crash before the first save of a known run)",
                      C(false, "runA00001", null, alive, "runA00001", alive) == PreviousExit.Crashed);
            }
            {
                // controller level: missing state.json + a valid old marker of an unrelated run -> no crash reported
                var dir = TempDir();
                File.WriteAllText(Path.Combine(dir, ExitCause.CrashMarkerName), ExitCause.MarkerText("oldrun0001", alive.AddDays(-3)));
                var c = new AppController(dir, new MemoryFirewall(), null, "test", utcNow: () => alive, db: RegionDb.LoadEmbedded(), bootUtc: () => alive.AddHours(-1), runId: "newrun0001");
                c.Start();
                Check("exit: controller, state missing + unrelated valid marker -> not crashed", c.PreviousExit != PreviousExit.Crashed, c.PreviousExit.ToString());
                c.Shutdown();
            }
            {
                // locked marker + failed state saves across successive launches: the crash is reported once, not again
                var dir = TempDir();
                new Store(dir).Save(new PersistedState { CleanExit = false, LastAliveUtc = alive, RunId = "crashrun01" });
                File.WriteAllText(Path.Combine(dir, ExitCause.CrashMarkerName), ExitCause.MarkerText("crashrun01", alive.AddSeconds(2)));
                var results = new List<PreviousExit>();
                for (int launch = 0; launch < 3; launch++)
                {
                    var c = new AppController(dir, new MemoryFirewall(), null, "test", utcNow: () => alive.AddMinutes(10 + launch), db: RegionDb.LoadEmbedded(), bootUtc: () => alive.AddHours(-1), runId: $"launch{launch:D4}");
                    c.DeleteFile = p => { if (p.EndsWith(ExitCause.CrashMarkerName)) throw new IOException("test: locked"); File.Delete(p); };
                    c.FailSavesForTest = true;
                    c.Start();
                    results.Add(c.PreviousExit);
                    c.Shutdown();
                }
                Check("exit: locked marker + failed saves -> crash reported on the first launch only",
                      results[0] == PreviousExit.Crashed && results[1] != PreviousExit.Crashed && results[2] != PreviousExit.Crashed,
                      string.Join(",", results));
                // the lock clears: the marker and the reported note are both removed, a new crash is still detected
                var c3 = new AppController(dir, new MemoryFirewall(), null, "test", utcNow: () => alive.AddMinutes(20), db: RegionDb.LoadEmbedded(), bootUtc: () => alive.AddHours(-1), runId: "launch0003");
                c3.Start(); c3.Shutdown();
                Check("exit: once the marker can be deleted, marker and reported note are gone",
                      !File.Exists(Path.Combine(dir, ExitCause.CrashMarkerName)) && !File.Exists(Path.Combine(dir, ExitCause.SeenMarkerName)));
                File.WriteAllText(Path.Combine(dir, ExitCause.CrashMarkerName), ExitCause.MarkerText("launch0004", alive.AddMinutes(31)));
                new Store(dir).Save(new PersistedState { CleanExit = false, LastAliveUtc = alive.AddMinutes(30), RunId = "launch0004" });
                var c4 = new AppController(dir, new MemoryFirewall(), null, "test", utcNow: () => alive.AddMinutes(40), db: RegionDb.LoadEmbedded(), bootUtc: () => alive.AddHours(-1), runId: "launch0005");
                c4.Start();
                Check("exit: a later real crash is still reported", c4.PreviousExit == PreviousExit.Crashed, c4.PreviousExit.ToString());
                c4.Shutdown();
            }

            foreach (var (name, markerText, bootMin, expect, code) in new[]
            {
                ("task manager", (string?)null, -120, PreviousExit.NotRecorded, "prevUnknown"),
                ("crash", "SESSION", -120, PreviousExit.Crashed, "prevCrashed"),
                ("stale marker", ExitCause.MarkerText("someoldrun", alive.AddDays(-10)), -120, PreviousExit.NotRecorded, "prevUnknown"),
                ("malformed marker", "garbage", -120, PreviousExit.NotRecorded, "prevUnknown"),
                ("later reboot", null, 5, PreviousExit.NotRecordedSinceRestart, "prevUnknownRestart"),
            })
            {
                var dir = TempDir();
                var now = alive.AddMinutes(10);
                new Store(dir).Save(new PersistedState { CleanExit = false, LastAliveUtc = alive, RunId = "prevrun0001" });
                if (markerText != null)
                    File.WriteAllText(Path.Combine(dir, ExitCause.CrashMarkerName), markerText == "SESSION" ? ExitCause.MarkerText("prevrun0001", alive.AddSeconds(3)) : markerText);
                var c = new AppController(dir, new MemoryFirewall(), null, "test", utcNow: () => now, db: RegionDb.LoadEmbedded(), bootUtc: () => alive.AddMinutes(bootMin), runId: "nextrun0001");
                c.Start();
                var codes = JsonDocument.Parse(c.BuildStateJson()).RootElement.GetProperty("log").EnumerateArray().Select(e => e.GetProperty("code").GetString()).ToList();
                Check($"exit: controller reports {name}", c.PreviousExit == expect && codes.Contains(code) && !File.Exists(Path.Combine(dir, ExitCause.CrashMarkerName)), string.Join(",", codes));
                c.Shutdown();
                var c2 = new AppController(dir, new MemoryFirewall(), null, "test", utcNow: () => now, db: RegionDb.LoadEmbedded(), bootUtc: () => alive.AddMinutes(bootMin), runId: "thirdrun001");
                c2.Start();
                Check($"exit: after {name}, a clean exit is reported clean", c2.PreviousExit == PreviousExit.Clean);
            }
        }

        /// <summary>Issue #013 diagnostic: small UDP to known COD server ranges on any local port is logged (counts,
        /// buckets, ports; never addresses) and changes nothing; traffic to other addresses is ignored.</summary>
        private static void Issue013Tests()
        {
            var db = RegionDb.LoadEmbedded();
            var ips = Sweeps().Where(r => r.Time == "2026-12-20 18:44:24").Select(r => Ip(r.Ip)).Distinct()
                              .Where(ip => db.Lookup(ip)?.Cod == true).Take(12).ToList();
            var spare = Sweeps().Select(r => Ip(r.Ip)).Distinct().Where(ip => db.Lookup(ip)?.Cod == true && !ips.Contains(ip)).ToList();
            var nonCod = new[] { "1.1.1.1", "9.9.9.9", "208.67.222.222", "1.0.0.1", "149.112.112.112", "208.67.220.220", "8.26.56.26", "185.228.168.9", "76.76.2.0", "94.140.14.14" }
                         .Select(Ip).Where(ip => IpV4.IsPublic(ip) && db.Lookup(ip) == null).ToList();
            Check("#013: fixtures (12 known COD addresses, 8+ unrelated public addresses)", ips.Count == 12 && nonCod.Count >= 8 && spare.Count >= 2,
                  $"{ips.Count} cod, {nonCod.Count} other, {spare.Count} spare");
            SweepDiagnostics New() => new(ip => db.Lookup(ip));
            void Probe(SweepDiagnostics d, long t0, IList<uint> to, Func<int, (ushort port, bool watched)> via, int outLen = 18, int inLen = 27, bool replies = true)
            {
                long t = t0;
                for (int k = 0; k < to.Count; k++)
                {
                    var (port, w) = via(k);
                    d.OnPacket(t, port, true, to[k], 30000, outLen, w);
                    if (replies) d.OnPacket(t + 40, port, false, to[k], 30000, inLen, w);
                    t += 100;
                }
            }
            {
                var d = New();
                Probe(d, 1000, ips, _ => (61000, false));
                var early = d.Flush(3000);
                var lines = d.Flush(10000);
                string l = lines.FirstOrDefault() ?? "";
                Check("#013: checks from an unwatched port -> one line after it goes quiet, attributed to other ports",
                      early.Count == 0 && lines.Count == 1 && l.Contains("12 destinations")
                      && l.Contains("via watched game ports 0 (<=64 B 0, 65-300 B 0), via other ports 12 (<=64 B 12, 65-300 B 0)")
                      && l.Contains("sample of other local ports 61000;") && l.Contains("sample of remote ports 30000,"), l);
                Check("#013: replies by destination, no addresses in the line",
                      l.Contains("replies from 12 (<=64 B 12, 65-300 B 0)") && !ips.Any(ip => l.Contains(IpV4.ToText(ip))), l);
            }
            {
                // mixed: the first 4 probes via the watched port, the rest via another socket -> each counted where it was sent
                var d = New();
                Probe(d, 1000, ips, k => k < 4 ? ((ushort)3075, true) : ((ushort)61000, false));
                string l = d.Flush(10000).FirstOrDefault() ?? "";
                Check("#013: mixed sockets -> watched 4, other 8 (attribution per probe, not per burst)",
                      l.Contains("from 2 local ports") && l.Contains("via watched game ports 4 (") && l.Contains("via other ports 8 ("), l);
            }
            {
                // review v0.2.7 R2-1: size is reported per port class, so these two patterns give different lines
                // B: bigger probes via the watched port; C: bigger probes via the other port
                var b2 = New();
                long t = 1000;
                for (int k = 0; k < 8; k++) { bool w = k < 4; b2.OnPacket(t, w ? (ushort)3075 : (ushort)61000, true, ips[k], 30000, w ? 120 : 18, w); t += 100; }
                var c2 = New();
                t = 1000;
                for (int k = 0; k < 8; k++) { bool w = k < 4; c2.OnPacket(t, w ? (ushort)3075 : (ushort)61000, true, ips[k], 30000, w ? 18 : 120, w); t += 100; }
                string lb = b2.Flush(10000).FirstOrDefault() ?? "", lc = c2.Flush(10000).FirstOrDefault() ?? "";
                Check("#013: bigger probes on watched ports vs on other ports are told apart",
                      lb.Contains("via watched game ports 4 (<=64 B 0, 65-300 B 4), via other ports 4 (<=64 B 4, 65-300 B 0)")
                      && lc.Contains("via watched game ports 4 (<=64 B 4, 65-300 B 0), via other ports 4 (<=64 B 0, 65-300 B 4)"), lb + " || " + lc);
            }
            {
                // one socket per destination (no single port reaches 8) is still one burst, across ports
                var d = New();
                Probe(d, 1000, ips, k => ((ushort)(62000 + k), false));
                string l = d.Flush(10000).FirstOrDefault() ?? "";
                Check("#013: one local port per destination -> still one burst", l.Contains("12 destinations") && l.Contains("from 12 local ports"), l);
            }
            {
                // review v0.2.7 R2-7: match traffic (200 B, another COD server) runs through and after the burst, in time
                // order; the burst still closes 4 s after its last new destination, while the match goes on
                // every packet and every once-a-second Flush merged into one timeline, strictly in time order
                var d = New();
                var events = new List<(long T, int Order, Action Run)>();
                for (long t = 1000; t <= 20000; t += 20)
                {
                    long tt = t;
                    events.Add((tt, 0, () => d.OnPacket(tt, 3075, true, spare[0], 30000, 200, true)));
                    events.Add((tt + 5, 0, () => d.OnPacket(tt + 5, 3075, false, spare[0], 30000, 280, true)));
                }
                for (int k = 0; k < ips.Count; k++)
                {
                    long tp = 1101 + k * 100; uint ip = ips[k];
                    events.Add((tp, 0, () => d.OnPacket(tp, 3075, true, ip, 30000, 120, true)));
                    events.Add((tp + 40, 0, () => d.OnPacket(tp + 40, 3075, false, ip, 30000, 140, true)));
                }
                var lines = new List<(long T, string L)>();
                for (long f = 1000; f <= 20000; f += 1000) { long ff = f; events.Add((ff, 1, () => { foreach (var l2 in d.Flush(ff)) lines.Add((ff, l2)); })); }
                foreach (var e in events.OrderBy(e => e.T).ThenBy(e => e.Order)) e.Run();
                var burst = lines.FirstOrDefault(x => x.L.StartsWith("Diagnostic: burst"));
                long lastProbe = 1101 + (ips.Count - 1) * 100;                       // 2201
                long expectAt = (lastProbe + SweepDiagnostics.QuietCloseMs + 999) / 1000 * 1000;   // first flush at or after the deadline: 7000
                Check("#013: ongoing match traffic does not keep the burst open; closed at the first flush after the deadline; one destination, not the size range",
                      burst.L != null && burst.T == expectAt && burst.L.Contains("13 destinations")
                      && burst.L.Contains("via watched game ports 13 (<=64 B 0, 65-300 B 13)") && lines.Count(x => x.L.StartsWith("Diagnostic: burst")) == 1,
                      $"expected at {expectAt}, got {burst.T}: {burst.L}");
            }
            {
                var d = New();
                Probe(d, 1000, nonCod.Take(8).ToList(), _ => (52000, false));                 // other services: ignored
                Probe(d, 1000, ips.Take(5).ToList(), _ => (52001, false));                    // 5 destinations: no burst
                Probe(d, 30000, ips, _ => (52002, false), outLen: 1200, inLen: 1200);         // large packets: ignored
                var lines = d.Flush(60000);
                Check("#013: unrelated addresses, 5 destinations and large packets -> no burst", lines.Count == 0 && d.BurstCount == 0, string.Join(" | ", lines));
            }
            {
                // a reply that arrives before its probe is not counted as a reply
                var d = New();
                d.OnPacket(900, 61000, false, ips[0], 30000, 27, false);
                Probe(d, 1000, ips, _ => (61000, false), replies: false);
                string l = d.Flush(10000).FirstOrDefault() ?? "";
                Check("#013: inbound before the probe is not a reply", l.Contains("replies from 0"), l);
            }
            {
                // two bursts 5 s apart with no flush in between are two lines (closed on arrival, not merged)
                var d = New();
                Probe(d, 1000, ips.Take(8).ToList(), _ => (61000, false));
                Probe(d, 1000 + 800 + SweepDiagnostics.QuietCloseMs + 1000, ips, _ => (61000, false));
                var lines = d.Flush(30000);
                Check("#013: separate bursts are not merged", lines.Count == 2 && lines[0].Contains("8 destinations") && lines[1].Contains("12 destinations"), string.Join(" | ", lines));
            }
            {
                // more destinations than tracked -> counted as not tracked, memory bounded
                var d = New();
                var wide = db.Regions.Where(r => r.Cod).SelectMany(r => r.Prefixes).Take(400)
                             .Select(p => { IpV4.TryParse(p.Split('/')[0], out var a); return a + 1; })
                             .Where(a => db.Lookup(a)?.Cod == true).Distinct().Take(300).ToList();
                long t = 1000;
                foreach (var a in wide) { d.OnPacket(t, 61000, true, a, 30000, 18, false); t += 10; }
                string l = d.Flush(t + 10000).FirstOrDefault() ?? "";
                Check("#013: at most 256 destinations tracked per burst, the rest counted",
                      wide.Count > SweepDiagnostics.MaxDestinations && l.Contains($"{SweepDiagnostics.MaxDestinations} destinations") && l.Contains($"+{wide.Count - SweepDiagnostics.MaxDestinations} probes"),
                      $"{wide.Count} addresses: {l}");
            }
            {
                // rate limit: never more than 30 lines in any hour, the note included; the note comes once there is room
                var d = New();
                var stamped = new List<(long T, string L)>();
                long t = 1000;
                for (int i = 0; i < 40; i++)
                {
                    Probe(d, t, ips, _ => (61000, false));
                    t += 10000;
                    foreach (var l in d.Flush(t)) if (!l.StartsWith("Diagnostic coverage")) stamped.Add((t, l));
                }
                for (int i = 0; i < 150; i++)   // still saturated (1 per minute) when the first hour rolls over
                {
                    t += 50_000;
                    Probe(d, t, ips, _ => (61000, false));
                    foreach (var l in d.Flush(t + 10000)) if (!l.StartsWith("Diagnostic coverage")) stamped.Add((t + 10000, l));
                }
                int worst = stamped.Max(a => stamped.Count(b => b.T >= a.T && b.T - a.T < 3600_000));
                Check("#013: at most 30 diagnostic lines in any hour (note included)", worst <= SweepDiagnostics.MaxLinesPerHour, $"worst hour {worst}");
                Check("#013: the 'not logged' note appears once there is room", stamped.Any(s => s.L.Contains("more bursts not logged")),
                      string.Join(" | ", stamped.Select(s => s.L).Where(l => l.Contains("not logged"))));
            }
            {
                // coverage line every 15 min while such packets exist; none for an empty period
                var d = New();
                Probe(d, 1000, ips.Take(3).ToList(), _ => (3075, true));
                var lines = d.Flush(1000 + SweepDiagnostics.CoverageEveryMs);
                string cov = lines.FirstOrDefault(l => l.StartsWith("Diagnostic coverage")) ?? "";
                Check("#013: coverage line counts packets by port kind and size", cov.Contains("out 3 (watched game ports 3, other ports 0; <=64 B 3, 65-300 B 0) to 3 destinations") && cov.Contains("in 3") && cov.Contains("bursts 0"), cov);
                var empty = d.Flush(1000 + 3L * SweepDiagnostics.CoverageEveryMs);
                Check("#013: no coverage line for a period without such packets", !empty.Any(l => l.StartsWith("Diagnostic coverage")), string.Join(" | ", empty));
            }
            {
                // review v0.2.7 R2-2: a burst opened just before a coverage boundary belongs to that period, and an empty
                // period in between clears everything, so a later session never reports it again
                var d = New();
                long p = SweepDiagnostics.CoverageEveryMs;
                d.OnPacket(1000, 3075, true, ips[0], 30000, 18, true);                       // period starts at 1000
                Probe(d, 1000 + p - 2000, ips, _ => (3075, true));                            // burst opens just before the boundary
                var atBoundary = d.Flush(1000 + p);
                var closed = d.Flush(1000 + p + 10_000);
                var empty = d.Flush(1000 + 2 * p + 20_000);                                  // a period with nothing
                Probe(d, 1000 + 3 * p, ips.Take(3).ToList(), _ => (3075, true));             // a later session: 3 packets
                var later = d.Flush(1000 + 4 * p + 1000);
                string c1 = atBoundary.FirstOrDefault(l => l.StartsWith("Diagnostic coverage")) ?? "";
                string c2 = later.FirstOrDefault(l => l.StartsWith("Diagnostic coverage")) ?? "";
                Check("#013: burst counted in the period it started; not carried into a later period",
                      c1.Contains("bursts 1") && closed.Any(l => l.StartsWith("Diagnostic: burst")) && !empty.Any(l => l.StartsWith("Diagnostic coverage"))
                      && c2.Contains("bursts 0") && c2.Contains("out 3 "), c1 + " || " + c2);
            }
            {
                // review v0.2.7 R2-6: a new destination exactly 4 s after the last new one starts a new burst (hard deadline)
                var d = New();
                Probe(d, 1000, ips.Take(8).ToList(), _ => (61000, false));                   // last new destination at 1700
                Probe(d, 1700 + SweepDiagnostics.QuietCloseMs, ips.Skip(4).Take(8).ToList(), _ => (61000, false));
                var lines = d.Flush(30000).Where(l => l.StartsWith("Diagnostic: burst")).ToList();
                Check("#013: quiet deadline is exclusive of the next destination (>=)", lines.Count == 2 && lines[0].Contains(" 8 destinations"), string.Join(" | ", lines));
            }
            {
                // review v0.2.7 R2-5: more than 64 local ports -> "64+", port lists marked as samples
                var d = New();
                var wide2 = db.Regions.Where(r => r.Cod).SelectMany(r => r.Prefixes).Take(400)
                              .Select(p => { IpV4.TryParse(p.Split('/')[0], out var a); return a + 1; })
                              .Where(a => db.Lookup(a)?.Cod == true).Distinct().Take(100).ToList();
                long t = 1000;
                for (int k = 0; k < wide2.Count; k++) { d.OnPacket(t, (ushort)(50000 + k), true, wide2[k], (ushort)(30000 + k), 18, false); t += 10; }
                string l = d.Flush(t + 10000).FirstOrDefault(x => x.StartsWith("Diagnostic: burst")) ?? "";
                Check("#013: local port count saturates visibly and port lists are marked as samples",
                      wide2.Count > SweepDiagnostics.MaxLocalPorts && l.Contains("from 64+ local ports") && l.Contains("sample of other local ports 50000,50001,50002,...")
                      && l.Contains("sample of remote ports 30000,30001,30002,..."), $"{wide2.Count}: {l}");
            }
            {
                // through the controller: logged, but the engine measures nothing and no rule changes
                long clock = 1000;
                var fw = new MemoryFirewall();
                var dir = TempDir();
                var c = new AppController(dir, fw, null, "test", clockMs: () => clock, db: db);
                c.Start(); c.SetCaptureStatus(true, null, 1);
                bool IsLocal(uint ip) => ip == Ip("192.168.100.26");
                long t = 1000;
                foreach (var ip in ips)
                {
                    var o = PacketParser.Build(Ip("192.168.100.26"), ip, 61000, 30000, 18);
                    PacketParser.TryParseIPv4Udp(o, out var po); c.OnCapturedPacket(t, po, IsLocal);
                    var i2 = PacketParser.Build(ip, Ip("192.168.100.26"), 30000, 61000, 27);
                    PacketParser.TryParseIPv4Udp(i2, out var pi); c.OnCapturedPacket(t + 40, pi, IsLocal);
                    t += 100;
                }
                for (int s = 0; s < 10; s++) { clock += 1000; c.Tick(); }
                c.Shutdown();
                var log = string.Join("\n", Directory.GetFiles(Path.Combine(dir, "logs")).Select(File.ReadAllText));
                Check("#013: controller logs the burst, engine measures nothing, firewall untouched",
                      c.Diagnostics.BurstCount == 1 && log.Contains("Diagnostic: burst to known COD server ranges: 12 destinations") && c.Engine.SweepCount == 0 && fw.Chunks.Count == 0,
                      $"bursts {c.Diagnostics.BurstCount}, sweeps {c.Engine.SweepCount}, chunks {fw.Chunks.Count}");
            }
        }

        // the running app must record that it is alive: an old save time would add a false restart hint
        private static void ExitCauseHeartbeatTest()
        {
            var dir = TempDir();
            var t0 = new DateTime(2026, 12, 24, 12, 0, 0, DateTimeKind.Utc);
            new Store(dir).Save(new PersistedState { CleanExit = true, LastAliveUtc = t0.AddHours(-5) });
            long clock = 1000;
            var now = t0;
            var boot = t0.AddMinutes(-30);                 // Windows has been up since before this session
            var c = new AppController(dir, new MemoryFirewall(), null, "test", clockMs: () => clock, utcNow: () => now, db: RegionDb.LoadEmbedded(), bootUtc: () => boot, runId: "runheart01");
            c.Start();
            for (int k = 0; k < 40; k++) { clock += 1000; now = now.AddSeconds(1); c.Tick(); }
            // no Shutdown(): the process is ended from Task Manager
            var c2 = new AppController(dir, new MemoryFirewall(), null, "test", clockMs: () => clock, utcNow: () => now.AddMinutes(1), db: RegionDb.LoadEmbedded(), bootUtc: () => boot, runId: "runheart02");
            c2.Start();
            Check("exit: real session ended abruptly (Windows up throughout) -> not recorded, no restart hint", c2.PreviousExit == PreviousExit.NotRecorded, c2.PreviousExit.ToString());
        }

        /// <summary>Review v0.1.9 firewall + observation findings, against the real PolicyFirewall and controller.</summary>
        private static void ReviewV019Tests()
        {
            const string P = BlockRuleMatch.BlockPrefix;
            const string cod = @"C:\Games\cod.exe";
            var scope = new RuleScope { ProgramPath = cod };
            uint miami = Ip("45.77.160.91"), lon = Ip("192.0.2.10"), other = Ip("198.51.100.10");
            IReadOnlyList<IReadOnlyList<string>> One = new[] { new[] { "192.0.2.0/24" } };
            IReadOnlyList<IReadOnlyList<string>> Two = new[] { new[] { "192.0.2.0/24" }, new[] { "198.51.100.0/24" } };
            bool Throws(Action a) { try { a(); return false; } catch (InvalidOperationException) { return true; } }

            // blocker: a failed write never leaves a stale block enabled
            {
                var pol = new FakePolicy();
                var stuck = new FakeRule { Mode = "ignoreWrite", On = false };
                pol.Rules.Add(stuck);
                bool failed = Throws(() => new PolicyFirewall(pol).ApplyBlockRules(One, scope, true));
                Check("stage: ignored address write on apply -> failure, stale Miami never enabled, all ours off", failed && !pol.Covers(miami) && !stuck.On && !pol.Rules.Any(r => r.On));
            }
            {
                // v0.1.12 (#010): the active set is never rewritten; the new set is built beside it and the old one retired
                var pol = new FakePolicy();
                var live = new FakeRule { Mode = "ignoreWrite", On = true };             // already active with old addresses
                pol.Rules.Add(live);
                bool failed = Throws(() => new PolicyFirewall(pol).ApplyBlockRules(One, scope, true));
                Check("stage: active rule that would ignore a rewrite -> not rewritten, retired after the new set is on",
                      !failed && !pol.Rules.Contains(live) && !live.WrittenWhileOn && pol.Covers(lon) && !pol.Covers(miami));
            }
            {
                // both sets on (an interrupted switch), one ignores writes: neither is rewritten; set C is built, then both retired
                var pol = new FakePolicy();
                var a = new FakeRule { Mode = "ignoreWrite", On = true };
                var b = new FakeRule { Id = P + "B 1/1", Addr = "198.51.100.0/24", On = true };
                pol.Rules.Add(a); pol.Rules.Add(b);
                bool failed = Throws(() => new PolicyFirewall(pol).ApplyBlockRules(One, scope, true));
                Check("stage: both sets on, one ignores writes -> neither rewritten, set C built, both retired",
                      !failed && !a.WrittenWhileOn && !b.WrittenWhileOn && !pol.Rules.Contains(a) && !pol.Rules.Contains(b) && pol.Covers(lon) && !pol.Covers(miami));
            }
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/2", Addr = "192.0.2.0/24", On = false });
                pol.Rules.Add(new FakeRule { Id = P + "2/2", Mode = "ignoreWrite", On = false });
                bool failed = Throws(() => new PolicyFirewall(pol).ApplyBlockRules(Two, scope, true));
                Check("stage: later chunk fails -> nothing enabled (earlier chunk not left on alone)", failed && !pol.Rules.Any(r => r.On) && !pol.Covers(miami));
            }
            {
                var pol = new FakePolicy();
                var bad = new FakeRule { Mode = "failEnable", Addr = "192.0.2.0/24", On = false };
                pol.Rules.Add(bad);
                bool failed = Throws(() => new PolicyFirewall(pol).ApplyBlockRules(One, scope, true));
                Check("stage: enabling throws -> failure reported, nothing active", failed && !pol.Rules.Any(r => r.On));
            }
            {
                var pol = new FakePolicy();
                new PolicyFirewall(pol).ApplyBlockRules(Two, scope, true);
                Check("stage: control -> both chunks active with the new addresses", pol.Covers(lon) && pol.Covers(other) && !pol.Covers(miami) && pol.Rules.Count == 2);
            }
            {
                // the scan saw the rule off, but it is on by the time it would be rewritten (turned on in between):
                // it is never rewritten or turned off while building; the update stops and a retry builds the other set
                var pol = new FakePolicy();
                var active = new FakeRule { On = true, Mode = "scanOff" };                // set A, old Miami addresses
                pol.Rules.Add(active);
                bool busy = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(One, scope, true); } catch (RuleSetBusyException) { busy = true; }
                bool untouched = !active.WrittenWhileOn && active.On && active.Addr == "45.77.160.0/24";
                new PolicyFirewall(pol).ApplyBlockRules(One, scope, true);
                Check("stage: an active rule is never rewritten (stale scan -> busy, untouched; retry switches sets)",
                      busy && untouched && !pol.Rules.Contains(active) && pol.Covers(lon) && !pol.Covers(miami));
            }
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/2", Addr = "192.0.2.0/24", On = false });
                pol.Rules.Add(new FakeRule { Id = P + "2/2", Mode = "failEnable", Addr = "198.51.100.0/24", On = false });
                bool failed = Throws(() => new PolicyFirewall(pol).ApplyBlockRules(Two, scope, true));
                Check("stage: activation fails on the 2nd chunk -> the 1st is turned off again", failed && !pol.Rules.Any(r => r.On));
            }

            // scope: program rule restricted to a port is not equivalent
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Addr = "192.0.2.0/24", Ports = "9999" });
                bool failed = Throws(() => new PolicyFirewall(pol).VerifyOnlyForTest(One, scope, true));
                new PolicyFirewall(pol).ApplyBlockRules(One, scope, true);
                Check("scope: program rule limited to port 9999 is not accepted; apply replaces it", failed && pol.Rules.Count == 1 && pol.Rules[0].Ports == null && pol.Covers(lon));
            }
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Addr = "192.0.2.0/24", Ports = "*" });
                bool ok = !Throws(() => new PolicyFirewall(pol).VerifyOnlyForTest(One, scope, true));
                Check("scope: program rule with unrestricted ports '*' accepted", ok);
            }
            {
                var pol = new FakePolicy();
                var unreadable = new FakeRule { Mode = "appErr", Addr = "192.0.2.0/24", On = false };
                pol.Rules.Add(unreadable);
                bool threw = Throws(() => new PolicyFirewall(pol).ApplyBlockRules(One, scope, true));
                // never treated as "no program" (review v0.1.9) and never changed; since issue #011 its set is skipped and the
                // other set is built instead of stopping every update
                Check("scope: unreadable program path -> not treated as 'no program': left unchanged, the other set is built",
                      !threw && pol.Rules.Contains(unreadable) && !unreadable.On && unreadable.Addr == "192.0.2.0/24" && unreadable.Writes == 0
                      && pol.Rules.Any(r => r.Id == BlockRuleMatch.RuleName('B', 1, 1) && r.On), $"writes {unreadable.Writes}");
            }
            // an enabled possible-ours extra qualifies the result
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/2", Mode = "group", On = true });
                bool qualified = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(One, scope, true); } catch (FirewallVerificationException) { qualified = true; }
                Check("verify: enabled unproven extra block -> applied but qualified (unproven rule untouched)", qualified && pol.Covers(lon) && pol.Rules.First(r => r.Mode == "group").On);
            }

            // monitor rule ownership + read-back
            {
                var pol = new FakePolicy();
                var tcp = new FakeRule { Mode = "capture", Id = PolicyFirewall.CaptureRuleName, App = @"C:\Other\other.exe", Proto = 6 };
                pol.Rules.Add(tcp);
                var res = new PolicyFirewall(pol).RemoveEverything();
                Check("monitor: same-name TCP rule for other.exe is not LobbyLock's (kept, unresolved)", pol.Rules.Contains(tcp) && res.Removed == 0 && res.Unresolved == 1 && !res.Complete, res.ToString());
            }
            {
                var pol = new FakePolicy();
                var tcpOurs = new FakeRule { Mode = "capture", Id = PolicyFirewall.CaptureRuleName, App = @"C:\Tools\LobbyLock.exe", Proto = 6 };
                pol.Rules.Add(tcpOurs);
                var res = new PolicyFirewall(pol).RemoveEverything();
                Check("monitor: right name and program but TCP (LobbyLock creates ANY) -> kept, unresolved", pol.Rules.Contains(tcpOurs) && res.Unresolved == 1 && res.Removed == 0, res.ToString());
            }
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Mode = "capture", Id = PolicyFirewall.CaptureRuleName, App = @"C:\Old\LobbyLock.exe" });
                var res = new PolicyFirewall(pol).RemoveEverything();
                Check("monitor: valid monitor rule control removed by cleanup", pol.Rules.Count == 0 && res == new CleanupResult(1, 0, 0));
            }
            {
                var pol = new FakePolicy { IgnoreAdd = true };
                Check("monitor: ignored add -> EnsureCaptureRule fails", Throws(() => new PolicyFirewall(pol).EnsureCaptureRule(@"C:\New\LobbyLock.exe")));
            }
            {
                var pol = new FakePolicy();
                var old = new FakeRule { Mode = "capture", Id = PolicyFirewall.CaptureRuleName, App = @"C:\Old\LobbyLock.exe" };
                var cur = new FakeRule { Mode = "capture", Id = PolicyFirewall.CaptureRuleName, App = @"C:\New\LobbyLock.exe" };
                pol.Rules.Add(old); pol.Rules.Add(cur);
                new PolicyFirewall(pol).EnsureCaptureRule(@"C:\New\LobbyLock.exe");
                Check("monitor: duplicate from a moved install turned off, current one kept", cur.On && !old.On);
            }

            // controller: resume with a failing write (reviewer table) never covers the live server
            var fixture = new RegionDb(new RegionDbDocument
            {
                Regions = new()
                {
                    new Region { Key = "Miami", Continent = "NA", Cod = true, Prefixes = new() { "45.77.160.0/24" } },
                    new Region { Key = "London", Continent = "EU", Cod = true, Prefixes = new() { "192.0.2.0/24" } },
                },
            }, "test");
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Mode = "ignoreWrite", On = false });
                long clock = 1000;
                var now = new DateTime(2026, 12, 24, 20, 0, 0, DateTimeKind.Utc);
                var dir = TempDir();
                var st = new PersistedState { CleanExit = true };
                st.Settings.FilterOn = true; st.Settings.Onboarded = true; st.Settings.Preset = Presets.NorthAmerica;
                st.Settings.Overrides["Miami"] = OverrideModes.Block; st.Settings.GameExePath = cod;
                new Store(dir).Save(st);
                var c = new AppController(dir, new PolicyFirewall(pol), new FakeDetector { Game = new GameInfo { Pid = 7, Name = "cod", Path = cod, UdpPorts = new ushort[] { 3075 } } },
                                          "test", clockMs: () => clock, utcNow: () => now, db: fixture);
                c.Start(); c.SetCaptureStatus(true, null, 1);
                bool ever = false;
                void Tick(int n) { for (int t = 0; t < n; t++) { for (int k = 0; k < 60; k++) c.Engine.OnPacket(clock + 16 * k, false, miami, 1100); clock += 1000; now = now.AddSeconds(1); c.Tick(); ever |= pol.Covers(miami); } }
                Tick(17);
                c.HandleCommand("{\"cmd\":\"pause\",\"minutes\":1}"); ever |= pol.Covers(miami);
                c.HandleCommand("{\"cmd\":\"pause\",\"minutes\":0}"); ever |= pol.Covers(miami);
                Tick(3);
                c.HandleCommand("{\"cmd\":\"pause\",\"minutes\":1}");
                Tick(62);
                var codes = JsonDocument.Parse(c.BuildStateJson()).RootElement.GetProperty("log").EnumerateArray().Select(e => e.GetProperty("code").GetString()).ToList();
                Check("stage: controller apply/resume/timer with an ignored write -> live server never covered, error reported, no success",
                      !ever && codes.Contains("firewallError") && !codes.Contains("rulesApplied"), string.Join(",", codes.Take(5)));
            }

            // sleep gap: a long clock gap restarts observation before any restrictive write
            {
                long clock = 1000;
                var fw = new MemoryFirewall();
                var dir = TempDir();
                var st = new PersistedState { CleanExit = true };
                st.Settings.FilterOn = true; st.Settings.Onboarded = true; st.Settings.Preset = Presets.NorthAmerica; st.Settings.GameExePath = cod;
                new Store(dir).Save(st);
                var c = new AppController(dir, fw, new FakeDetector { Game = new GameInfo { Pid = 7, Name = "cod", Path = cod } }, "test", clockMs: () => clock, db: RegionDb.LoadEmbedded());
                c.Start(); c.SetCaptureStatus(true, null, 1);
                clock += 1000; c.Tick();
                clock += 8 * 3600 * 1000L;                                  // 8 h asleep, same capture generation
                int firstOn = -1;
                for (int t = 1; t <= 20; t++) { c.Tick(); if (firstOn < 0 && fw.Enabled && fw.Chunks.Count > 0) firstOn = t; clock += 1000; }
                Check("sleep: 8 h gap after 1 s observed -> blocking only after a fresh 15 s window", firstOn >= 15, firstOn.ToString());
            }

            // review v0.1.9 F06: a command that reconciles BEFORE the first post-gap tick must not use the old window
            foreach (var cmd in new[] { "filter", "resume" })
            {
                long clock = 1000;
                var fw = new MemoryFirewall();
                var dir = TempDir();
                var st = new PersistedState { CleanExit = true };
                st.Settings.FilterOn = cmd != "filter"; st.Settings.Onboarded = true; st.Settings.Preset = Presets.NorthAmerica; st.Settings.GameExePath = cod;
                if (cmd == "resume") st.Settings.PauseUntilUtc = DateTime.UtcNow.AddMinutes(30);
                new Store(dir).Save(st);
                var c = new AppController(dir, fw, new FakeDetector { Game = new GameInfo { Pid = 7, Name = "cod", Path = cod } }, "test", clockMs: () => clock, db: RegionDb.LoadEmbedded());
                c.Start(); c.SetCaptureStatus(true, null, 1);
                for (int t = 0; t < 14; t++) { clock += 1000; c.Tick(); }       // 14 s observed: 1 s short of the window
                clock += 8 * 3600 * 1000L;                                       // 8 h asleep, no tick yet
                c.HandleCommand(cmd == "filter" ? "{\"cmd\":\"setFilter\",\"value\":true}" : "{\"cmd\":\"pause\",\"minutes\":0}");
                bool onRightAway = fw.Enabled && fw.Chunks.Count > 0;
                int firstOn = -1;
                for (int t = 1; t <= 20; t++) { clock += 1000; c.Tick(); if (firstOn < 0 && fw.Enabled && fw.Chunks.Count > 0) firstOn = t; }
                c.Shutdown();
                Check($"sleep: {cmd} command before the first post-gap tick -> no blocking until a fresh 15 s window",
                      !onRightAway && firstOn >= 15, $"right away {onRightAway}, first on at tick {firstOn}");
            }

            // a gap BEFORE the first-ever tick (capture started, then sleep, then a command) uses the observation start
            foreach (var cmd in new[] { "filter", "resume" })
            {
                long clock = 1000;
                var fw = new MemoryFirewall();
                var dir = TempDir();
                var st = new PersistedState { CleanExit = true };
                st.Settings.FilterOn = cmd != "filter"; st.Settings.Onboarded = true; st.Settings.Preset = Presets.NorthAmerica; st.Settings.GameExePath = cod;
                if (cmd == "resume") st.Settings.PauseUntilUtc = DateTime.UtcNow.AddMinutes(30);
                new Store(dir).Save(st);
                var c = new AppController(dir, fw, new FakeDetector { Game = new GameInfo { Pid = 7, Name = "cod", Path = cod } }, "test", clockMs: () => clock, db: RegionDb.LoadEmbedded());
                c.Start(); c.SetCaptureStatus(true, null, 1);                    // observation starts, no tick yet
                clock += 8 * 3600 * 1000L;                                       // 8 h asleep before the first tick
                c.HandleCommand(cmd == "filter" ? "{\"cmd\":\"setFilter\",\"value\":true}" : "{\"cmd\":\"pause\",\"minutes\":0}");
                bool onRightAway = fw.Enabled && fw.Chunks.Count > 0;
                int firstOn = -1;
                for (int t = 1; t <= 20; t++) { clock += 1000; c.Tick(); if (firstOn < 0 && fw.Enabled && fw.Chunks.Count > 0) firstOn = t; }
                c.Shutdown();
                Check($"sleep: {cmd} command after a gap before the first-ever tick -> no blocking until a fresh 15 s window",
                      !onRightAway && firstOn >= 15, $"right away {onRightAway}, first on at tick {firstOn}");
            }
        }

        /// <summary>Issue #011 (live 2026-12-26): a retired set was left disabled and later could not be read; the next update
        /// picked that set and would stop forever with "Nothing was changed".</summary>
        private static void Issue011Tests()
        {
            const string P = BlockRuleMatch.BlockPrefix;
            const string cod = @"C:\Games\cod.exe";
            var scope = new RuleScope { ProgramPath = cod };
            uint lon = Ip("192.0.2.10");
            IReadOnlyList<IReadOnlyList<string>> OneLon = new[] { new[] { "192.0.2.0/24" } };
            FakeRule ActiveA() => new FakeRule { Id = P + "1/1", Addr = "192.0.2.0/24", On = true, App = cod };
            {
                // the live state: A on, the retired B set disabled and unreadable
                var pol = new FakePolicy();
                var a = ActiveA();
                var b = new FakeRule { Id = P + "B 1/1", Addr = "198.51.100.0/24", On = false, App = cod, Mode = "appErr" };
                pol.Rules.Add(a); pol.Rules.Add(b);
                bool gap = false;
                FakeRule.Changed = () => { if (!pol.CoversFlow(lon, cod, 3075)) gap = true; };
                Exception? err = null;
                var fw = new PolicyFirewall(pol);
                try { fw.ApplyBlockRules(OneLon, scope, true); } catch (Exception ex) { err = ex; } finally { FakeRule.Changed = null; }
                var c = pol.Rules.FirstOrDefault(x => x.Id == P + "C 1/1");
                Check("#011: unreadable retired set is skipped -> recovery set C built, no 'Nothing was changed'",
                      err == null && c != null && c.On && !gap && !pol.Rules.Contains(a), err?.Message ?? "");
                Check("#011: the unreadable rules are left exactly as they were (no write at all)", pol.Rules.Contains(b) && !b.On && b.Addr == "198.51.100.0/24" && b.Writes == 0,
                      $"writes {b.Writes}");
                Check("#011: the update note says which set was built and why", fw.LastApplyNote?.Contains("built rule set C") == true, fw.LastApplyNote ?? "null");
                // the next update uses the free set A again, B still untouched
                fw.ApplyBlockRules(OneLon, scope, true);
                Check("#011: next update goes back to set A, unreadable B untouched",
                      pol.Rules.Any(x => x.Id == P + "1/1" && x.On) && !pol.Rules.Any(x => x.Id.StartsWith(P + "C ")) && pol.Rules.Contains(b) && !b.On);
            }
            {
                // no free set at all because of unreadable rules: stop with nothing changed (never the all-off path)
                var pol = new FakePolicy();
                var a = ActiveA();
                var b = new FakeRule { Id = P + "B 1/1", Addr = "198.51.100.0/24", On = false, App = cod, Mode = "appErr" };
                var cc = new FakeRule { Id = P + "C 1/1", Addr = "203.0.113.0/24", On = false, App = cod, Mode = "appErr" };
                pol.Rules.Add(a); pol.Rules.Add(b); pol.Rules.Add(cc);
                bool conflict = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true); } catch (FirewallConflictException) { conflict = true; }
                Check("#011: no free set (B and C unreadable) -> stop, nothing changed, A keeps blocking",
                      conflict && a.On && a.Addr == "192.0.2.0/24" && pol.Rules.Count == 3 && !b.On && !cc.On);
            }
            {
                // a transient read error: read again, the rule is proven ours and used normally
                var pol = new FakePolicy();
                pol.Rules.Add(ActiveA());
                var b = new FakeRule { Id = P + "B 1/1", Addr = "198.51.100.0/24", On = false, App = cod, Mode = "appErrOnce" };
                pol.Rules.Add(b);
                var fw = new PolicyFirewall(pol);
                fw.ApplyBlockRules(OneLon, scope, true);
                Check("#011: a rule unreadable only once is read again and reused (set B), no skip",
                      b.On && b.Addr == "192.0.2.0/24" && !pol.Rules.Any(x => x.Id.StartsWith(P + "C ")) && fw.LastApplyNote == null, fw.LastApplyNote ?? "");
            }
            {
                // removal by name is not provably safe (a foreign rule with a hidden name): retired rules turned off + noted
                var pol = new FakePolicy();
                var a = ActiveA();
                pol.Rules.Add(a);
                pol.Rules.Add(new FakeRule { Id = "Some app rule", Mode = "hiddenForeign" });
                var fw = new PolicyFirewall(pol);
                fw.ApplyBlockRules(OneLon, scope, true);
                Check("#011: retired set turned off instead of removed is logged with the reason",
                      pol.Rules.Contains(a) && !a.On && fw.LastApplyNote?.Contains("turned off instead of removed") == true
                      && fw.LastApplyNote.Contains("name that cannot be read"), fw.LastApplyNote ?? "null");
                // and that disabled set is simply rewritten by the next update (it is readable and off)
                fw.ApplyBlockRules(OneLon, scope, true);
                Check("#011: a disabled leftover set is reused by the next update", a.On && pol.Rules.Count(x => x.Id.StartsWith(P)) == 2);
            }
            {
                // review v0.2.1 (high): a foreign rule with the old set's name appears between activation and retirement;
                // removal by name could delete it, so the old rule must be turned off through its own object instead
                var pol = new FakePolicy();
                var a = ActiveA();
                pol.Rules.Add(a);
                var dup = new FakeRule { Id = P + "1/1", Mode = "foreign", On = true, Addr = "203.0.113.0/24" };
                int calls = 0;
                var fw = new PolicyFirewall(pol);
                Exception? err = null;
                // the last protection check runs after activation and before retirement: inject the duplicate there, first
                // in the list so a by-name removal would hit it
                try { fw.ApplyBlockRules(OneLon, scope, true, () => { if (++calls == 2) pol.Rules.Insert(0, dup); return true; }); }
                catch (Exception ex) { err = ex; }
                Check("review v0.2.1: duplicate name added before retirement -> foreign rule kept untouched, old rule turned off (not removed)",
                      err == null && calls == 2 && pol.Rules.Contains(dup) && dup.On && dup.Writes == 0 && pol.Rules.Contains(a) && !a.On
                      && pol.Rules.Any(x => x.Id == P + "B 1/1" && x.On) && fw.LastApplyNote?.Contains("shares the name") == true,
                      $"{err?.Message} calls {calls} note {fw.LastApplyNote}");
            }
            {
                // review v0.2.1 (high): a rule unreadable at preflight (and on) becomes readable and provably ours before
                // retirement: it is retired with the old set, never left on unreported
                var pol = new FakePolicy();
                pol.Rules.Add(ActiveA());
                var b = new FakeRule { Id = P + "B 1/1", Addr = "198.51.100.0/24", On = true, App = cod, Mode = "appErrWhile" };
                pol.Rules.Add(b);
                int calls = 0;
                Exception? err = null;
                var fw = new PolicyFirewall(pol);
                try { fw.ApplyBlockRules(OneLon, scope, true, () => { if (++calls == 2) b.Broken = false; return true; }); }
                catch (Exception ex) { err = ex; }
                Check("review v0.2.1: skipped rule readable again before retirement -> retired too, result verified",
                      err == null && (!pol.Rules.Contains(b) || !b.On) && pol.Rules.Any(x => x.Id == P + "C 1/1" && x.On)
                      && pol.Rules.Count(x => x.On) == 1, err?.Message ?? "");
                // review v0.2.1 r2: the note describes the selection-time decision, never claims the rule was left unchanged
                Check("review v0.2.1 r2: skip note does not claim a later-retired rule was left unchanged",
                      fw.LastApplyNote?.Contains("could not be verified when the set was chosen") == true && !fw.LastApplyNote.Contains("left unchanged"),
                      fw.LastApplyNote ?? "null");
            }
            {
                // and while it stays unreadable and on, the success is qualified (never a silent success)
                var pol = new FakePolicy();
                pol.Rules.Add(ActiveA());
                var b = new FakeRule { Id = P + "B 1/1", Addr = "198.51.100.0/24", On = true, App = cod, Mode = "appErr" };
                pol.Rules.Add(b);
                bool qualified = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true); } catch (FirewallVerificationException) { qualified = true; }
                Check("#011: an unreadable rule that is on stays untouched and qualifies the result", qualified && b.On && b.Writes == 0);
            }
            {
                // donate button: a fixed https address, passed to the host as a command with no URL from the UI
                var fw = new BusyFirewall();
                var c = new AppController(TempDir(), fw, new FakeDetector(), "0.2.2-test", clockMs: () => 0,
                                          utcNow: () => new DateTime(2026, 12, 27, 12, 0, 0, DateTimeKind.Utc), db: RegionDb.LoadEmbedded());
                var got = new List<string>();
                c.HostCommand += got.Add;
                c.Start();
                c.HandleCommand("{\"cmd\":\"openDonate\",\"url\":\"https://evil.example/\"}");
                c.Shutdown();
                Check("donate: openDonate reaches the host as a plain command; the address is the fixed constant",
                      got.SequenceEqual(new[] { "openDonate" }) && AppController.DonateUrl == "https://buymeacoffee.com/riversde",
                      string.Join(",", got));
            }
            {
                // issue #012: only exact, known addresses may open in the browser; the window never leaves its own host
                Check("#012: only the fixed donate and WebView2 addresses may be opened",
                      ExternalLinks.IsAllowed(AppController.DonateUrl) && ExternalLinks.IsAllowed(ExternalLinks.WebView2Download)
                      && !ExternalLinks.IsAllowed("https://buymeacoffee.com/someone-else") && !ExternalLinks.IsAllowed(AppController.DonateUrl + "/")
                      && !ExternalLinks.IsAllowed("https://evil.example/") && !ExternalLinks.IsAllowed("HTTPS://BUYMEACOFFEE.COM/RIVERSDE")
                      && !ExternalLinks.IsAllowed("") && !ExternalLinks.IsAllowed(null));
                Check("#012: navigation allowed only inside the app's virtual host",
                      ExternalLinks.IsAppNavigation("https://lobbylock.app/index.html", "lobbylock.app")
                      && !ExternalLinks.IsAppNavigation("https://lobbylock.app.evil.example/", "lobbylock.app")
                      && !ExternalLinks.IsAppNavigation("https://evil.example/?https://lobbylock.app/", "lobbylock.app")
                      && !ExternalLinks.IsAppNavigation("https://user@lobbylock.app/", "lobbylock.app")
                      && !ExternalLinks.IsAppNavigation("https://lobbylock.app:8443/", "lobbylock.app")
                      && !ExternalLinks.IsAppNavigation("http://lobbylock.app/", "lobbylock.app")
                      && !ExternalLinks.IsAppNavigation("file:///C:/x.html", "lobbylock.app")
                      && !ExternalLinks.IsAppNavigation("javascript:alert(1)", "lobbylock.app")
                      && !ExternalLinks.IsAppNavigation(null, "lobbylock.app"));
            }
            {
                // review v0.2.1: a failed listing must not keep the counts of an older successful one
                var fw = new BusyFirewall();
                fw.Inner.SimulateUnverified = 3;
                var det = new FakeDetector();
                var c = new AppController(TempDir(), fw, det, "0.2.1-test", clockMs: () => 0, utcNow: () => new DateTime(2026, 12, 26, 20, 0, 0, DateTimeKind.Utc),
                                          db: RegionDb.LoadEmbedded());
                c.Start();
                c.HandleCommand("{\"cmd\":\"listRules\"}");
                int? Unverified() { var fr = JsonDocument.Parse(c.BuildStateJson()).RootElement.GetProperty("firewallRules").GetProperty("unverified");
                                    return fr.ValueKind == JsonValueKind.Number ? fr.GetInt32() : null; }
                int? before = Unverified();
                fw.ListFails = true;
                c.HandleCommand("{\"cmd\":\"listRules\"}");
                int? after = Unverified();
                c.Shutdown();
                Check("review v0.2.1: failed rules listing resets the unverified count to unknown", before == 3 && after == null, $"before {before} after {after}");
            }
            {
                // the dialog and the feedback zip say which property failed (type + code only)
                var pol = new FakePolicy();
                pol.Rules.Add(ActiveA());
                pol.Rules.Add(new FakeRule { Id = P + "B 1/1", On = false, App = cod, Mode = "appErr" });
                var listing = new PolicyFirewall(pol).ListRules();
                var bad = listing.Rules.FirstOrDefault(r => r.Name == P + "B 1/1");
                Check("#011: listing names the failed read and its code, and that it failed twice",
                      listing.UnverifiedOurs == 1 && bad?.Error?.Contains("ApplicationName: UnauthorizedAccessException 0x80070005") == true
                      && bad.Error.Contains("second read"), bad?.Error ?? "null");
            }
        }

        /// <summary>Issue #010 (live 2026-12-26): every apply turned all blocking off while it rewrote the rules, and COD's
        /// follow-up sweep got through. Make-before-break: the new set is built and enabled beside the active one.</summary>
        private static void Issue010Tests()
        {
            const string P = BlockRuleMatch.BlockPrefix;
            const string cod = @"C:\Games\cod.exe";
            var scope = new RuleScope { ProgramPath = cod };
            uint lon = Ip("192.0.2.10"), other = Ip("198.51.100.10"), tokyo = Ip("203.0.113.10"), miami = Ip("45.77.160.91");
            IReadOnlyList<IReadOnlyList<string>> Two = new[] { new[] { "192.0.2.0/24" }, new[] { "198.51.100.0/24" } };
            // one more range shifts every chunk boundary: the case that rewrote every rule live
            IReadOnlyList<IReadOnlyList<string>> Three = new[] { new[] { "192.0.2.0/24", "198.51.100.0/24" }, new[] { "203.0.113.0/24" } };
            IReadOnlyList<IReadOnlyList<string>> OneLon = new[] { new[] { "192.0.2.0/24" } };

            // names: generation B is ours, look-alikes are not
            Check("gen: 'B i/n' is a block rule name", BlockRuleMatch.IsBlockRule(P + "B 1/2", "LobbyLock", 2, 0) && BlockRuleMatch.IsBlockRule(P + "B 2/2", "LobbyLock", 2, 0));
            Check("gen: 'C i/n' (recovery set) is a block rule name", BlockRuleMatch.IsBlockRule(P + "C 1/2", "LobbyLock", 2, 0)
                  && BlockRuleMatch.TryParseName(P + "C 2/2", out var gc, out _, out _) && gc == 'C');
            Check("gen: look-alike names are not ours", !BlockRuleMatch.IsBlockRule(P + "B 0/2", "LobbyLock", 2, 0) && !BlockRuleMatch.IsBlockRule(P + "D 1/2", "LobbyLock", 2, 0)
                  && !BlockRuleMatch.IsBlockRule(P + "C1/2", "LobbyLock", 2, 0) && !BlockRuleMatch.IsBlockRule(P + "B C 1/2", "LobbyLock", 2, 0)
                  && !BlockRuleMatch.IsBlockRule(P + "B1/2", "LobbyLock", 2, 0) && !BlockRuleMatch.IsBlockRule(P + "B B 1/2", "LobbyLock", 2, 0)
                  && !BlockRuleMatch.IsBlockRule(P + "B 3/2", "LobbyLock", 2, 0));
            Check("gen: names round-trip", BlockRuleMatch.TryParseName(BlockRuleMatch.RuleName('B', 3, 7), out var g1, out var i1, out var n1) && g1 == 'B' && i1 == 3 && n1 == 7
                  && BlockRuleMatch.TryParseName(BlockRuleMatch.RuleName('A', 1, 1), out var g2, out _, out _) && g2 == 'A' && BlockRuleMatch.RuleName('A', 1, 1) == P + "1/1");

            // the core property: an address blocked before AND after an apply is blocked at EVERY intermediate state
            // scope-aware: the game's own flow (cod.exe, local port 3075) must stay blocked, not just "some rule has the address"
            // the watcher result survives an exception from the apply (review v0.2.0 round 2, m1)
            (bool gap, string where, Exception? error) WatchApplyScoped(FakePolicy pol, IReadOnlyList<IReadOnlyList<string>> chunks, RuleScope sc, Func<bool>? stillSafe, params uint[] keep)
            {
                bool gap = false; string where = "";
                Exception? error = null;
                int step = 0;
                var outer = FakeRule.Changed;                                              // chain an outer probe, if any
                FakeRule.Changed = () =>
                {
                    outer?.Invoke();
                    step++;
                    foreach (var ip in keep) if (!pol.CoversFlow(ip, cod, 3075) && !gap) { gap = true; where = $"step {step}: {IpV4.ToText(ip)} unblocked"; }
                };
                try { new PolicyFirewall(pol).ApplyBlockRules(chunks, sc, true, stillSafe); }
                catch (Exception ex) { error = ex; }
                finally { FakeRule.Changed = outer; }
                return (gap, where, error);
            }
            (bool gap, string where) WatchApply(FakePolicy pol, IReadOnlyList<IReadOnlyList<string>> chunks, params uint[] keep)
            {
                var r = WatchApplyScoped(pol, chunks, scope, null, keep);
                if (r.error != null) throw r.error;
                return (r.gap, r.where);
            }
            {
                var pol = new FakePolicy();
                new PolicyFirewall(pol).ApplyBlockRules(Two, scope, true);                 // set A on
                var r1 = WatchApply(pol, Three, lon, other);                              // A -> B, every chunk changes
                bool okB = pol.Rules.Count == 2 && pol.Rules.All(r => r.Id.StartsWith(P + "B ")) && pol.Covers(tokyo) && pol.Rules.All(r => r.On);
                var r2 = WatchApply(pol, Two, lon, other);                                // B -> A
                bool okA = pol.Rules.Count == 2 && pol.Rules.All(r => !r.Id.StartsWith(P + "B ")) && !pol.Covers(tokyo);
                Check("no gap: rule update A -> B keeps every still-blocked address blocked at every step", !r1.gap && okB, r1.where);
                Check("no gap: rule update B -> A likewise, and the old set is gone afterwards", !r2.gap && okA, r2.where);
            }
            {
                // unchanged plan re-applied (e.g. resume): still no gap
                var pol = new FakePolicy();
                new PolicyFirewall(pol).ApplyBlockRules(Two, scope, true);
                var r = WatchApply(pol, Two, lon, other);
                Check("no gap: same plan applied again", !r.gap && pol.Rules.Count == 2, r.where);
            }
            {
                // the old set cannot be removed by name (hidden-name foreign rule): it is turned off after the new set is on,
                // and the next apply reuses it (no growth)
                var pol = new FakePolicy();
                var hidden = new FakeRule { Mode = "hiddenForeign" };
                pol.Rules.Add(hidden);
                new PolicyFirewall(pol).ApplyBlockRules(Two, scope, true);
                var r1 = WatchApply(pol, Three, lon, other);
                int ours1 = pol.Rules.Count(x => x != hidden), on1 = pol.Rules.Count(x => x != hidden && x.On);
                var r2 = WatchApply(pol, Two, lon, other);
                int ours2 = pol.Rules.Count(x => x != hidden), on2 = pol.Rules.Count(x => x != hidden && x.On);
                Check("no gap: old set only disabled (name removal unsafe) -> still no gap, reused next time, no growth",
                      !r1.gap && !r2.gap && ours1 == 4 && on1 == 2 && ours2 == 4 && on2 == 2 && pol.Rules.Contains(hidden) && !pol.Covers(tokyo) && pol.Covers(other),
                      $"{r1.where} {r2.where} ours {ours1}/{ours2} on {on1}/{on2}");
            }
            {
                // upgrade from an older build: its rules (set A names) were disabled at exit -> rewritten in place, nothing added
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/2", Addr = "45.77.160.0/24", On = false });
                pol.Rules.Add(new FakeRule { Id = P + "2/2", Addr = "45.77.161.0/24", On = false });
                new PolicyFirewall(pol).ApplyBlockRules(Two, scope, true);
                Check("upgrade: disabled older-build rules are reused in place", pol.Rules.Count == 2 && pol.Rules.All(r => r.On && !r.Id.StartsWith(P + "B "))
                      && pol.Covers(lon) && pol.Covers(other) && !pol.Covers(miami));
            }
            {
                // upgrade with the older build's rules still ON (exit setting 'keep'): the new build switches to set B
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/1", Addr = "192.0.2.0/24", On = true });
                var r = WatchApply(pol, Three, lon);
                Check("upgrade: active older-build rules stay on until set B is on", !r.gap && pol.Rules.Count == 2 && pol.Rules.All(x => x.Id.StartsWith(P + "B ")), r.where);
            }
            {
                // interrupted switch: both sets on -> one consistent set afterwards, nothing extra enabled
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/2", Addr = "192.0.2.0/24", On = true });
                pol.Rules.Add(new FakeRule { Id = P + "2/2", Addr = "198.51.100.0/24", On = true });
                pol.Rules.Add(new FakeRule { Id = P + "B 1/1", Addr = "45.77.160.0/24", On = true });
                new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true);
                Check("interrupted switch: both sets on -> one verified set, the other retired", pol.Rules.Count == 1 && pol.Rules[0].On && pol.Covers(lon) && !pol.Covers(miami) && !pol.Covers(other),
                      string.Join(",", pol.Rules.Select(x => x.Id.Substring(P.Length) + (x.On ? "+" : "-"))));
            }
            {
                // failure while the new set is built: the old set is turned off too (allowing traffic is the safe direction)
                var pol = new FakePolicy();
                new PolicyFirewall(pol).ApplyBlockRules(Two, scope, true);
                pol.IgnoreAdd = true;                                                      // new set never appears
                bool failed = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(Three, scope, true); } catch (InvalidOperationException) { failed = true; }
                Check("failure building the new set -> reported, every LobbyLock rule off (safe state), old set not left half-on", failed && !pol.Rules.Any(r => r.On));
            }
            {
                // the old set refuses to turn off: the final read-back must not report success
                var pol = new FakePolicy();
                var stuck = new FakeRule { Id = P + "1/1", Addr = "45.77.160.0/24", On = true, Mode = "stuckOn" };
                pol.Rules.Add(stuck);
                pol.Rules.Add(new FakeRule { Mode = "hiddenForeign" });                    // name removal unsafe -> disable path
                string msg = "";
                bool failed = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true); } catch (InvalidOperationException ex) { failed = true; msg = ex.Message; }
                Check("old set stuck on -> apply reported as failed, safe state NOT claimed", failed && msg.Contains("NOT confirmed") && stuck.On, msg);
            }
            // ---- review v0.2.0: interrupted switch with DISJOINT coverage (the reviewer's counterexample)
            foreach (var (label, bRules) in new[] { ("B smaller", 1), ("equal counts", 2) })
            {
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/2", Addr = "192.0.2.0/24", On = true });            // A covers X
                pol.Rules.Add(new FakeRule { Id = P + "2/2", Addr = "198.51.100.0/24", On = true });         // A covers Y
                pol.Rules.Add(new FakeRule { Id = P + "B 1/" + bRules, Addr = "203.0.113.0/24", On = true }); // B covers Z (only B)
                if (bRules == 2) pol.Rules.Add(new FakeRule { Id = P + "B 2/2", Addr = "203.0.114.0/24", On = true });
                IReadOnlyList<IReadOnlyList<string>> keepZ = new[] { new[] { "203.0.113.0/24" } };
                var r = WatchApply(pol, keepZ, tokyo);
                Check($"interrupted switch ({label}): an address only the smaller set covered stays blocked at every step; C built, A and B retired",
                      !r.gap && pol.Rules.Count == 1 && pol.Rules[0].Id == P + "C 1/1" && pol.Rules[0].On && !pol.Covers(lon) && !pol.Covers(other), r.where);
                var r2 = WatchApply(pol, keepZ, tokyo);
                Check($"interrupted switch ({label}): the next update leaves C for A, still no gap", !r2.gap && pol.Rules.Count == 1 && pol.Rules[0].Id == P + "1/1", r2.where);
            }
            {
                // all three sets on (two interrupted updates): no set can be built without touching an active rule -> safe state
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/1", Addr = "192.0.2.0/24", On = true });
                pol.Rules.Add(new FakeRule { Id = P + "B 1/1", Addr = "192.0.2.0/24", On = true });
                pol.Rules.Add(new FakeRule { Id = P + "C 1/1", Addr = "192.0.2.0/24", On = true });
                bool failed = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true); } catch (InvalidOperationException) { failed = true; }
                Check("all three sets on -> reported failure, everything off (safe direction), nothing rewritten", failed && !pol.Rules.Any(x => x.On) && pol.Rules.All(x => !x.WrittenWhileOn));
            }
            {
                // stale scan + ignored disable: the target rule is really on -> never disabled or rewritten; retry, no error
                var pol = new FakePolicy();
                var sneaky = new FakeRule { Id = P + "1/1", Addr = "45.77.160.0/24", On = true, Mode = "lateOn" };
                pol.Rules.Add(sneaky);
                bool busy = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true); } catch (RuleSetBusyException) { busy = true; }
                Check("target rule really on (stale scan) -> update stops untouched (busy, retry), rule not rewritten",
                      busy && sneaky.Addr == "45.77.160.0/24" && !sneaky.WrittenWhileOn && sneaky.On && pol.Rules.Where(x => x != sneaky).All(x => !x.On));
            }
            {
                // review v0.2.0 round 2, M4: stale scan of the ONLY rule covering an address the next plan keeps
                var pol = new FakePolicy();
                var only = new FakeRule { Id = P + "1/1", Addr = "192.0.2.0/24", On = true, Mode = "scanOff" };
                pol.Rules.Add(only);
                var r1 = WatchApplyScoped(pol, OneLon, scope, null, lon);
                var r2 = WatchApplyScoped(pol, OneLon, scope, null, lon);                 // retry: fresh scan sees it on
                Check("stale scan, retained address: first attempt busy and untouched, retry builds the other set, no gap at any step",
                      r1.error is RuleSetBusyException && !r1.gap && r2.error == null && !r2.gap && !pol.Rules.Contains(only)
                      && pol.Rules.Count(x => x.On) == 1 && pol.Rules.First(x => x.On).Id == P + "B 1/1",
                      $"{r1.error?.GetType().Name} {r1.where} | {r2.error?.Message} {r2.where}");
            }
            {
                // a target-set leftover (other chunk count) that is really on is not removed while building
                var pol = new FakePolicy();
                var left = new FakeRule { Id = P + "1/2", Addr = "192.0.2.0/24", On = true, Mode = "scanOff" };
                pol.Rules.Add(left);
                var r = WatchApplyScoped(pol, OneLon, scope, null, lon);
                Check("stale scan of a target-set leftover -> not removed while it may be the only coverage (busy, no gap)",
                      r.error is RuleSetBusyException && !r.gap && pol.Rules.Contains(left), r.where);
            }
            {
                // port scope -> program scope: the game's flow stays blocked at every step (scope-aware watch)
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/1", Addr = "192.0.2.0/24", App = null, Ports = "3074-3076", On = true });
                var r = WatchApply(pol, OneLon, lon);
                Check("scope change ports -> program: the game's flow stays blocked at every step", !r.gap && pol.Rules.Count == 1 && pol.Rules[0].App == cod && pol.CoversFlow(lon, cod, 3075), r.where);
            }
            // ---- review v0.2.0: protection re-checked right before activation
            {
                var pol = new FakePolicy();
                new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true);               // A on: London
                IReadOnlyList<IReadOnlyList<string>> lonAndOther = new[] { new[] { "192.0.2.0/24" }, new[] { "198.51.100.0/24" } };
                var w = WatchApplyScoped(pol, lonAndOther, scope, () => false, lon);
                Check("protection changed before activation -> nothing new turned on, previous set unchanged, no gap",
                      w.error is ProtectionChangedException && !w.gap && !pol.Covers(other) && pol.Covers(lon) && pol.Rules.Count(x => x.On) == 1
                      && pol.Rules.First(x => x.On).Id == P + "1/1", $"{w.error?.GetType().Name} {w.where}");
            }
            {
                // review v0.2.0 round 2, B1: gameplay detected AFTER the last activation check but before retirement
                var pol = new FakePolicy();
                new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true);
                IReadOnlyList<IReadOnlyList<string>> lonAndOther = new[] { new[] { "192.0.2.0/24" }, new[] { "198.51.100.0/24" } };
                int calls = 0;
                // 'other' stands for the server whose gameplay is detected during activation: best effort, not zero
                // interruption: it may be blocked briefly by the new set, and must be unblocked again by the rollback
                bool transient = false;
                FakeRule.Changed = () => { if (pol.CoversFlow(other, cod, 3075)) transient = true; };
                (bool gap, string where, Exception? error) w;
                try { w = WatchApplyScoped(pol, lonAndOther, scope, () => ++calls <= 2, lon); }   // both enable checks pass, the post-check fails
                finally { FakeRule.Changed = null; }
                Check("protection changed after the last activation -> rolled back before the old set is retired (newly protected server unblocked again), no gap",
                      w.error is ProtectionChangedException && calls == 3 && !w.gap && pol.Rules.First(x => x.Id == P + "1/1").On
                      && pol.Rules.Where(x => x.Id.StartsWith(P + "B ")).All(x => !x.On) && !pol.Covers(other),
                      $"{w.error?.GetType().Name} calls {calls} {w.where} transientBlock {transient}");
            }
            {
                var pol = new FakePolicy();
                new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true);
                IReadOnlyList<IReadOnlyList<string>> lonAndOther = new[] { new[] { "192.0.2.0/24" }, new[] { "198.51.100.0/24" } };
                int calls = 0;
                var w = WatchApplyScoped(pol, lonAndOther, scope, () => ++calls < 2, lon);
                bool threw = w.error is ProtectionChangedException;
                Check("protection changed between two activations -> the already-enabled new rule is turned off again", threw && calls == 2 && !w.gap && !pol.Covers(other) && pol.Covers(lon)
                      && pol.Rules.Where(x => x.Id.StartsWith(P + "B ")).All(x => !x.On), w.where);
                new PolicyFirewall(pol).ApplyBlockRules(lonAndOther, scope, true);          // retry later: reuses the staged set
                Check("after an aborted update the retry succeeds without growth", pol.Covers(other) && pol.Rules.Count == 2 && pol.Rules.All(x => x.On));
            }
            {
                // controller: gameplay starts on Dallas WHILE the update that would block it is being built
                var db = RegionDb.LoadEmbedded();
                long clock = 0;
                var now = new DateTime(2026, 12, 26, 15, 0, 0, DateTimeKind.Utc);
                var fw = new MemoryFirewall();
                var det = new FakeDetector { Game = new GameInfo { Pid = 42, Name = "cod", Path = @"C:\Games\Call of Duty\cod.exe", UdpPorts = new ushort[] { 3075 } } };
                var c = new AppController(TempDir(), fw, det, "0.2.0-test", clockMs: () => clock, utcNow: () => now, db: db);
                c.Start();
                c.SetCaptureStatus(true, null);
                bool IsLocal(uint ip) => ip == Ip("192.168.100.26");
                void Pkt(long t, string from, string to, ushort sp, ushort dp, int len)
                {
                    var raw = PacketParser.Build(Ip(from), Ip(to), sp, dp, len);
                    PacketParser.TryParseIPv4Udp(raw, out var pp); c.OnCapturedPacket(t, pp, IsLocal);
                }
                int k = 0;
                foreach (var r in Sweeps().Where(r => r.Time == "2026-12-20 18:44:24"))
                {
                    long t = 1000 + (k++ % 20) * 100;
                    for (int j = 0; j < 6; j++) { Pkt(t, "192.168.100.26", r.Ip, 3075, 30000, 18); t += (long)r.Ms; Pkt(t, r.Ip, "192.168.100.26", 30000, 3075, 27); t += 3; }
                }
                for (clock = 1000; clock <= 20000; clock += 1000) c.Tick();   // the app ticks every second; a 19 s jump would be a sampling gap
                c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":95}");
                c.HandleCommand("{\"cmd\":\"setFilter\",\"value\":true}");
                clock = 23000; c.Tick();
                bool dallasAllowed = !fw.Blocks(Ip("104.238.145.209"));
                int applies = fw.ApplyCount;
                bool fired = false;
                fw.DuringApply = () =>
                {
                    if (fired) return;
                    fired = true;                                                             // a match starts on Dallas mid-update
                    for (int j = 0; j < 8; j++) Pkt(clock - 400 + j * 50, "104.238.145.209", "192.168.100.26", 40000, 3075, 1100);
                };
                c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":60}");
                clock += 2000; c.Tick();
                Check("controller: server that starts gameplay during an update is not blocked by it (re-planned, applied once)",
                      dallasAllowed && fired && !fw.Blocks(Ip("104.238.145.209")) && fw.Blocks(Ip("192.248.168.182")) && fw.ApplyCount == applies + 1,
                      $"allowedBefore {dallasAllowed} fired {fired} dallasBlocked {fw.Blocks(Ip("104.238.145.209"))} applies {fw.ApplyCount - applies}");
            }
            {
                // review v0.2.0 round 3: three postponed attempts must schedule a retry even if nothing else changes
                var db = RegionDb.LoadEmbedded();
                long clock = 0;
                var now = new DateTime(2026, 12, 26, 15, 0, 0, DateTimeKind.Utc);
                var fw = new BusyFirewall();
                var det = new FakeDetector { Game = new GameInfo { Pid = 42, Name = "cod", Path = @"C:\Games\Call of Duty\cod.exe", UdpPorts = new ushort[] { 3075 } } };
                var c = new AppController(TempDir(), fw, det, "0.2.0-test", clockMs: () => clock, utcNow: () => now, db: db);
                c.Start();
                c.SetCaptureStatus(true, null);
                bool IsLocal(uint ip) => ip == Ip("192.168.100.26");
                void Pkt(long t, string from, string to, ushort sp, ushort dp, int len)
                {
                    var raw = PacketParser.Build(Ip(from), Ip(to), sp, dp, len);
                    PacketParser.TryParseIPv4Udp(raw, out var pp); c.OnCapturedPacket(t, pp, IsLocal);
                }
                int k = 0;
                foreach (var r in Sweeps().Where(r => r.Time == "2026-12-20 18:44:24"))
                {
                    long t = 1000 + (k++ % 20) * 100;
                    for (int j = 0; j < 6; j++) { Pkt(t, "192.168.100.26", r.Ip, 3075, 30000, 18); t += (long)r.Ms; Pkt(t, r.Ip, "192.168.100.26", 30000, 3075, 27); t += 3; }
                }
                for (clock = 1000; clock <= 20000; clock += 1000) c.Tick();   // the app ticks every second; a 19 s jump would be a sampling gap
                c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":95}");
                c.HandleCommand("{\"cmd\":\"setFilter\",\"value\":true}");
                clock = 23000; c.Tick();
                uint dallas = Ip("104.238.145.209");
                bool before = fw.Inner.Chunks.Count > 0 && !fw.Inner.Blocks(dallas);
                fw.BusyLeft = AppController.MaxProtectionRetries;                         // every attempt of the next update
                c.HandleCommand("{\"cmd\":\"setThreshold\",\"value\":60}");
                clock += 2000; c.Tick();
                bool postponed = fw.BusyLeft == 0 && !fw.Inner.Blocks(dallas);
                clock += 1000; c.Tick();
                bool notYet = !fw.Inner.Blocks(dallas);                                     // inside the 2 s backoff
                clock += 1500; c.Tick();
                Check("postponed update retries on its own after the backoff (no other trigger needed)",
                      before && postponed && notYet && fw.Inner.Blocks(dallas), $"before {before} postponed {postponed} notYet {notYet} blocked {fw.Inner.Blocks(dallas)}");
            }
            {
                // review v0.2.0 round 3: disabled leftovers of the target set are removed BEFORE new rules are added,
                // so even with them the peak stays at 3 x 64 (it was 255 when adding first)
                var pol = new FakePolicy();
                string Host(int set, int i) => $"10.{set}.{i / 250}.{i % 250 + 1}/32";
                for (int i = 0; i < PolicyFirewall.MaxRules; i++)
                {
                    pol.Rules.Add(new FakeRule { Id = P + $"{i + 1}/{PolicyFirewall.MaxRules}", Addr = Host(1, i), On = true });
                    pol.Rules.Add(new FakeRule { Id = P + $"B {i + 1}/{PolicyFirewall.MaxRules}", Addr = Host(2, i), On = true });
                }
                for (int i = 0; i < PolicyFirewall.MaxRules - 1; i++)
                    pol.Rules.Add(new FakeRule { Id = P + $"C {i + 1}/{PolicyFirewall.MaxRules - 1}", Addr = Host(3, i), On = false });
                var full = Enumerable.Range(0, PolicyFirewall.MaxRules).Select(i => (IReadOnlyList<string>)new[] { Host(2, i) }).ToList();
                int peak = pol.Rules.Count;
                FakeRule.Changed = () => peak = Math.Max(peak, pol.Rules.Count);
                try { new PolicyFirewall(pol).ApplyBlockRules(full, scope, true); } finally { FakeRule.Changed = null; }
                Check("max recovery with disabled target leftovers: peak still 3 x 64 rules, ends with 64 rules of set C",
                      peak == 3 * PolicyFirewall.MaxRules && pol.Rules.Count == PolicyFirewall.MaxRules && pol.Rules.All(x => x.On && x.Id.StartsWith(P + "C ")), $"peak {peak}");
            }
            {
                // review v0.2.0 round 2, m2: maximum recovery envelope = two full interrupted sets + the new one (3 x 64 rules)
                var pol = new FakePolicy();
                string Host(int set, int i) => $"10.{set}.{i / 250}.{i % 250 + 1}/32";
                for (int i = 0; i < PolicyFirewall.MaxRules; i++)
                {
                    pol.Rules.Add(new FakeRule { Id = P + $"{i + 1}/{PolicyFirewall.MaxRules}", Addr = Host(1, i), On = true });
                    pol.Rules.Add(new FakeRule { Id = P + $"B {i + 1}/{PolicyFirewall.MaxRules}", Addr = Host(2, i), On = true });
                }
                var full = Enumerable.Range(0, PolicyFirewall.MaxRules).Select(i => (IReadOnlyList<string>)new[] { Host(2, i) }).ToList();
                int peak = 0;
                FakeRule.Changed = () => peak = Math.Max(peak, pol.Rules.Count);
                try { new PolicyFirewall(pol).ApplyBlockRules(full, scope, true); } finally { FakeRule.Changed = null; }
                Check("max recovery: 2 x 64 interrupted + 64 new -> peak 192 rules, ends with 64 rules of set C",
                      peak == 3 * PolicyFirewall.MaxRules && pol.Rules.Count == PolicyFirewall.MaxRules && pol.Rules.All(x => x.On && x.Id.StartsWith(P + "C ")), $"peak {peak}");
            }
            {
                // a failing final scan is a failure (safe state), not a success
                var pol = new ThrowOnScanPolicy();
                bool failed = false;
                try { new PolicyFirewall(pol).ApplyBlockRules(OneLon, scope, true); } catch (InvalidOperationException) { failed = true; }
                Check("final scan fails -> reported as failure, safe state applied", failed && !pol.Inner.Rules.Any(x => x.On), pol.Snapshots.ToString());
            }
            {
                // exit / pause still turn everything off; cleanup removes both sets
                var pol = new FakePolicy();
                pol.Rules.Add(new FakeRule { Id = P + "1/1", Addr = "192.0.2.0/24", On = false });
                pol.Rules.Add(new FakeRule { Id = P + "B 1/1", Addr = "198.51.100.0/24", On = true });
                var fw = new PolicyFirewall(pol);
                fw.SetBlockRulesEnabled(false);
                bool off = !pol.Rules.Any(r => r.On);
                var res = fw.RemoveEverything();
                Check("both sets: disable turns every set off; cleanup removes both", off && pol.Rules.Count == 0 && res.Removed == 2 && res.Complete, res.ToString());
            }
        }

        private static void DemoTests()
        {
            var db = RegionDb.LoadEmbedded();
            long clock = 1000;
            var now = new DateTime(2026, 12, 22, 20, 0, 0, DateTimeKind.Utc);
            var fw = new MemoryFirewall();
            var c = new AppController(TempDir(), fw, null, "0.1.0-test", demo: true, clockMs: () => clock, utcNow: () => now, db: db);
            c.Start();
            c.HandleCommand("{\"cmd\":\"setFilter\",\"value\":true}");
            for (int s = 0; s < 100; s++) { clock += 1000; now = now.AddSeconds(1); c.Tick(); }
            Check("demo: first sweep measured", c.Engine.SweepCount >= 1);
            Check("demo: rules applied after sweep", fw.Chunks.Count > 0);
            Check("demo: match played", c.Engine.CurrentMatch != null || c.Engine.GetHistory().Count > 0);
            var city = c.Engine.CurrentMatch?.City ?? c.Engine.GetHistory().LastOrDefault()?.City;
            Check("demo: match on a near (allowed) region", city is "Miami" or "Atlanta" or "Chicago" or "New Jersey" or "Virginia" or "South Carolina" or "Virginia 2" or "Washington" or "Dallas", city);
            for (int s = 0; s < 100; s++) { clock += 1000; now = now.AddSeconds(1); c.Tick(); }
            var london = c.Engine.GetStats().FirstOrDefault(x => x.Key == "vultr:GB:London");
            Check("demo: blocked region silent in 2nd sweep", c.Engine.SweepCount >= 2 && london != null && london.SilentSweeps >= 1, $"sweeps {c.Engine.SweepCount} silent {london?.SilentSweeps}");
        }
    }
}