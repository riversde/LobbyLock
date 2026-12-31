using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Serialization;

namespace LobbyLock.Core
{
    public static class Presets
    {
        public const string None = "none";
        public const string NorthAmerica = "na";
        public const string Americas = "americas";
        public const string Europe = "eu";

        public static bool IsValid(string? p) => p is None or NorthAmerica or Americas or Europe;

        /// <summary>True when the preset keeps (allows) a region on this continent.</summary>
        /// <summary>Unknown location (no metadata after a feed refresh) is never treated as outside the preset.</summary>
        public static bool IsKnownContinent(string? c) => c is "NA" or "SA" or "EU" or "ME" or "AS" or "OC" or "AF";

        public static bool Keeps(string preset, string continent) => !IsKnownContinent(continent) || preset switch
        {
            NorthAmerica => continent == "NA",
            Americas => continent is "NA" or "SA",
            Europe => continent is "EU" or "ME",
            _ => true,
        };
    }

    /// <summary>What happens to the block rules when LobbyLock exits (tray Exit, sign-out, shutdown).</summary>
    public static class ExitModes
    {
        public const string Disable = "disable";   // keep the rules in Windows Firewall but turn them off
        public const string Keep = "keep";         // keep blocking while LobbyLock is closed
        public const string Remove = "remove";     // delete the rules
        public static bool IsValid(string? m) => m is Disable or Keep or Remove;
    }

    public static class OverrideModes
    {
        public const string Auto = "auto";
        public const string Allow = "allow";
        public const string Block = "block";
        public static bool IsValid(string? m) => m is Auto or Allow or Block;
    }

    /// <summary>User settings (persisted).</summary>
    public sealed class Settings
    {
        public const int MinThreshold = 30;
        public const int MaxThreshold = 300;

        [JsonPropertyName("threshold")] public int ThresholdMs { get; set; } = 95;
        [JsonPropertyName("useLatency")] public bool UseLatency { get; set; } = true;
        [JsonPropertyName("preset")] public string Preset { get; set; } = Presets.None;
        [JsonPropertyName("overrides")] public Dictionary<string, string> Overrides { get; set; } = new(StringComparer.Ordinal);
        [JsonPropertyName("filterOn")] public bool FilterOn { get; set; }
        [JsonPropertyName("pauseUntil")] public DateTime? PauseUntilUtc { get; set; }
        [JsonPropertyName("lang")] public string Lang { get; set; } = "en";
        [JsonPropertyName("gameExe")] public string? GameExePath { get; set; }
        [JsonPropertyName("gameNames")] public List<string> GameProcessNames { get; set; } = new() { "cod", "cod24-cod", "cod23-cod", "cod22-cod", "blackops6", "blackopscoldwar", "modernwarfare" };
        [JsonPropertyName("onboarded")] public bool Onboarded { get; set; }
        [JsonPropertyName("notify")] public bool Notifications { get; set; } = true;
        [JsonPropertyName("onExit")] public string OnExit { get; set; } = ExitModes.Disable;

        public void Normalize()
        {
            ThresholdMs = Math.Clamp(ThresholdMs, MinThreshold, MaxThreshold);
            if (!Presets.IsValid(Preset)) Preset = Presets.None;
            if (!ExitModes.IsValid(OnExit)) OnExit = ExitModes.Disable;
            Overrides ??= new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var k in Overrides.Where(kv => !OverrideModes.IsValid(kv.Value) || kv.Value == OverrideModes.Auto).Select(kv => kv.Key).ToList())
                Overrides.Remove(k);
            if (Lang != "es") Lang = "en";
            GameProcessNames = (GameProcessNames ?? new List<string>()).Where(n => !string.IsNullOrWhiteSpace(n))
                .Select(n => n.Trim().ToLowerInvariant().Replace(".exe", "")).Distinct().ToList();
            if (GameProcessNames.Count == 0) GameProcessNames.Add("cod");
        }
    }

    public enum RegionStatus { Allowed, Blocked, Deferred, Unmeasured }

    public sealed class RegionDecision
    {
        public Region Region { get; init; } = null!;
        public RegionStat? Stat { get; init; }
        public RegionStatus Status { get; init; }
        /// <summary>latency | override | preset | none | match</summary>
        public string Reason { get; init; } = "none";
        public string Override { get; init; } = OverrideModes.Auto;
        /// <summary>Blocked only because of the region rule and never seen in COD traffic: kept out of the UI list.</summary>
        public bool Hidden { get; init; }
    }

    /// <summary>
    /// When a ping result is old enough to be measured again (v0.2.9). A blocked region is never measured while it is
    /// blocked (the firewall drops COD's ping before the packet monitor sees it), so its last result would otherwise stay
    /// forever. A region blocked on latency whose last result is close to the limit is re-tested when its result is
    /// older than this LobbyLock session (the app was closed and opened again) or older than <see cref="StaleDays"/>.
    /// Re-testing means the latency result is set aside and the region rule decides until COD measures it again.
    /// </summary>
    public sealed class Freshness
    {
        /// <summary>A result older than this is re-tested even while LobbyLock keeps running.</summary>
        public const int StaleDays = 3;
        /// <summary>Only regions whose last result is below limit + this margin are re-tested; far regions stay blocked.</summary>
        public const int RetestMarginMs = 25;

        public DateTime NowUtc { get; }
        /// <summary>Start of this LobbyLock session: results from an earlier session are re-tested.</summary>
        public DateTime SessionStartUtc { get; }

        public Freshness(DateTime nowUtc, DateTime sessionStartUtc) { NowUtc = nowUtc; SessionStartUtc = sessionStartUtc; }

        /// <summary>True when the region's last measurement is from an earlier session or older than StaleDays.</summary>
        public bool IsStale(RegionStat st) =>
            st.LastSeenUtc is not DateTime seen || seen < SessionStartUtc || NowUtc - seen > TimeSpan.FromDays(StaleDays);

        /// <summary>A region over the limit, but close to it, with an old result: set its result aside and re-test it.</summary>
        public bool Retests(RegionStat st, double median, int thresholdMs) =>
            median >= thresholdMs && median < thresholdMs + RetestMarginMs && IsStale(st);
    }

    public sealed class BlockPlan
    {
        public List<RegionDecision> Decisions { get; } = new();
        public List<string> BlockedKeys { get; } = new();
        public List<string> Cidrs { get; } = new();
        public List<List<string>> Chunks { get; } = new();
        /// <summary>Live game server kept out of every blocked range (0 = none).</summary>
        public uint ProtectedIp { get; set; }
        /// <summary>All protected addresses (match server + recent gameplay servers).</summary>
        public List<uint> ProtectedIps { get; } = new();
        /// <summary>Stable fingerprint of the blocked address set; equal = no firewall change needed.</summary>
        public string Fingerprint { get; set; } = "";
    }

    /// <summary>Turns settings + measured latency into the list of address ranges to block.</summary>
    public static class Planner
    {
        /// <summary>Addresses per firewall rule; kept moderate so each rule's RemoteAddresses string stays small.</summary>
        public const int RuleChunkSize = 500;

        /// <summary>Regions shown and decided: known COD regions plus anything seen in a sweep or overridden.</summary>
        public static bool IsVisible(Region r, IReadOnlyDictionary<string, RegionStat> stats, Settings s) =>
            r.Cod || stats.ContainsKey(r.Key) || s.Overrides.ContainsKey(r.Key);

        /// <summary>Regions the plan considers: the visible ones, plus every provider region outside the
        /// region rule's continents, so a datacenter COD starts using later is blocked from its first sweep
        /// (live 0.1.1: Finland and Seoul answered once before being measured).</summary>
        public static IEnumerable<Region> Candidates(RegionDb db, IReadOnlyDictionary<string, RegionStat> stats, Settings s) =>
            db.Regions.Where(r => IsVisible(r, stats, s) || (s.Preset != Presets.None && !Presets.Keeps(s.Preset, r.Continent)));

        /// <param name="protectIp">Server the game is exchanging gameplay traffic with right now (0/null = none).
        /// Its region is deferred AND the address itself is carved out of every blocked range, so no feed change,
        /// key remap or overlapping prefix can cut the current game (review v0.1.3, blocker).</param>
        public static BlockPlan Build(RegionDb db, IEnumerable<RegionStat> statList, Settings s, uint? protectIp, Freshness? fresh = null) =>
            BuildProtecting(db, statList, s, protectIp is uint ip && ip != 0 ? new[] { ip } : Array.Empty<uint>(), fresh);

        /// <param name="protectIps">Every server that must stay reachable now: the match server and any server with recent
        /// gameplay traffic. Each one's region is deferred and each address is carved out of every blocked range.</param>
        /// <param name="fresh">Re-test rule for old results (null = every result counts, whatever its age).</param>
        public static BlockPlan BuildProtecting(RegionDb db, IEnumerable<RegionStat> statList, Settings s, IReadOnlyCollection<uint> protectIps,
                                                Freshness? fresh = null)
        {
            var stats = statList.ToDictionary(x => x.Key, StringComparer.Ordinal);
            var protect = protectIps.Where(ip => ip != 0).Distinct().ToList();
            var plan = new BlockPlan { ProtectedIp = protect.FirstOrDefault() };
            plan.ProtectedIps.AddRange(protect);
            // look the regions up NOW (not keys remembered when a match started: the database may have changed)
            var protectedKeys = new HashSet<string>(protect.Select(ip => db.Lookup(ip)?.Key).Where(k => k != null)!, StringComparer.Ordinal);
            var ranges = new List<(uint, uint)>();
            foreach (var r in Candidates(db, stats, s).OrderBy(r => r.Key, StringComparer.Ordinal))
            {
                stats.TryGetValue(r.Key, out var st);
                s.Overrides.TryGetValue(r.Key, out var ov);
                ov ??= OverrideModes.Auto;
                RegionStatus status;
                string reason;
                if (ov == OverrideModes.Allow) { status = RegionStatus.Allowed; reason = "override"; }
                else if (ov == OverrideModes.Block) { status = RegionStatus.Blocked; reason = "override"; }
                else if (s.UseLatency && st?.Median is double med && !(fresh != null && fresh.Retests(st, med, s.ThresholdMs)))
                {
                    status = med >= s.ThresholdMs ? RegionStatus.Blocked : RegionStatus.Allowed;
                    reason = "latency";
                }
                else if (!Presets.Keeps(s.Preset, r.Continent)) { status = RegionStatus.Blocked; reason = "preset"; }
                // old result just over the limit: allowed until COD measures it again (the region rule still applies above)
                else if (s.UseLatency && st?.Median != null && fresh != null && fresh.Retests(st, st.Median.Value, s.ThresholdMs))
                { status = RegionStatus.Allowed; reason = "retest"; }
                else if (st?.Median != null) { status = RegionStatus.Allowed; reason = "latency"; }
                else { status = RegionStatus.Unmeasured; reason = "none"; }

                // Never cut the connection to the server you are playing on: apply after the match.
                if (status == RegionStatus.Blocked && protectedKeys.Contains(r.Key))
                {
                    status = RegionStatus.Deferred;
                    reason = "match";
                }

                plan.Decisions.Add(new RegionDecision { Region = r, Stat = st, Status = status, Reason = reason, Override = ov, Hidden = !IsVisible(r, stats, s) });
                if (status == RegionStatus.Blocked)
                {
                    plan.BlockedKeys.Add(r.Key);
                    ranges.AddRange(r.Ranges);
                }
            }
            foreach (var ip in protect) ranges = Carve(ranges, ip);
            plan.Cidrs.AddRange(IpV4.ToCidrs(ranges));
            for (int i = 0; i < plan.Cidrs.Count; i += RuleChunkSize)
                plan.Chunks.Add(plan.Cidrs.GetRange(i, Math.Min(RuleChunkSize, plan.Cidrs.Count - i)));
            plan.Fingerprint = Fingerprint(plan.Cidrs);
            return plan;
        }

        /// <summary>Remove one address from every range that contains it.</summary>
        public static List<(uint, uint)> Carve(List<(uint, uint)> ranges, uint ip)
        {
            var outList = new List<(uint, uint)>(ranges.Count + 2);
            foreach (var (a, b) in ranges)
            {
                if (ip < a || ip > b) { outList.Add((a, b)); continue; }
                if (ip > a) outList.Add((a, ip - 1));
                if (ip < b) outList.Add((ip + 1, b));
            }
            return outList;
        }

        public static string Fingerprint(IEnumerable<string> cidrs)
        {
            unchecked
            {
                ulong h = 1469598103934665603UL;
                int n = 0;
                foreach (var c in cidrs)
                {
                    foreach (var ch in c) { h ^= ch; h *= 1099511628211UL; }
                    h ^= ','; h *= 1099511628211UL;
                    n++;
                }
                return n + ":" + h.ToString("x16");
            }
        }
    }
}
