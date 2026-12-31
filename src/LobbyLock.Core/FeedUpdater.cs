using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace LobbyLock.Core
{
    /// <summary>
    /// Rebuilds the region database from the providers' official, public feeds
    /// (Vultr geofeed, Google Cloud cloud.json, Azure Service Tags).
    /// Metadata (display city, coordinates, COD flag) comes from the embedded database.
    /// </summary>
    public static class FeedUpdater
    {
        public const string VultrUrl = "https://geofeed.constant.com/?csv";
        public const string GcpUrl = "https://www.gstatic.com/ipranges/cloud.json";
        public const string AzurePageUrl = "https://www.microsoft.com/en-us/download/details.aspx?id=56519";
        private static readonly Regex AzureJsonUrl = new(@"https://download\.microsoft\.com/[^""'\s]*ServiceTags_Public_\d+\.json", RegexOptions.CultureInvariant);
        private static readonly HashSet<string> AzureSkip = new(StringComparer.Ordinal) { "centraluseuap", "eastus2euap", "usstagec", "usstagee" };

        public static async Task<RegionDbDocument> DownloadAsync(RegionDb metadata, CancellationToken ct)
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(90) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("LobbyLock/0.1 (+https://github.com/riversde)");
            var vultr = await http.GetStringAsync(VultrUrl, ct).ConfigureAwait(false);
            var gcp = await http.GetStringAsync(GcpUrl, ct).ConfigureAwait(false);
            var page = await http.GetStringAsync(AzurePageUrl, ct).ConfigureAwait(false);
            var m = AzureJsonUrl.Match(page);
            if (!m.Success) throw new InvalidDataException("Azure Service Tags link not found on the Microsoft download page.");
            var azure = await http.GetStringAsync(m.Value, ct).ConfigureAwait(false);
            return Build(metadata, vultr, gcp, azure);
        }

        /// <summary>Pure parser (unit-tested): feeds text -> database document.</summary>
        public static RegionDbDocument Build(RegionDb metadata, string vultrCsv, string gcpJson, string azureJson)
        {
            var regions = new Dictionary<string, (Region R, List<(uint, uint)> Ranges)>(StringComparer.Ordinal);

            void Add(string key, string provider, string rawCity, string cc, uint s, uint e)
            {
                if (!regions.TryGetValue(key, out var entry))
                {
                    var meta = metadata.Get(key);
                    var r = new Region
                    {
                        Key = key, Provider = provider,
                        City = meta?.City ?? rawCity, Cc = meta?.Cc ?? cc,
                        Continent = meta?.Continent ?? Continents.Of(cc),
                        Lat = meta?.Lat, Lon = meta?.Lon, Cod = meta?.Cod ?? false,
                    };
                    entry = (r, new List<(uint, uint)>());
                    regions[key] = entry;
                }
                entry.Ranges.Add((s, e));
            }

            // Vultr geofeed: prefix,country,subdivision,city,postal
            foreach (var raw in vultrCsv.Split('\n'))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                var p = line.Split(',');
                if (p.Length < 4 || !IpV4.TryParseCidr(p[0], out var s, out var e)) continue; // IPv6 rows fail to parse
                Add($"vultr:{p[1]}:{p[3]}", "Vultr", p[3], p[1], s, e);
            }

            using (var doc = JsonDocument.Parse(gcpJson))
            {
                foreach (var p in doc.RootElement.GetProperty("prefixes").EnumerateArray())
                {
                    if (!p.TryGetProperty("ipv4Prefix", out var v4)) continue;
                    var scope = p.TryGetProperty("scope", out var sc) ? sc.GetString() ?? "" : "";
                    if (scope.Length == 0 || scope == "global") continue;
                    if (!IpV4.TryParseCidr(v4.GetString(), out var s, out var e)) continue;
                    Add("gcp:" + scope, "Google Cloud", scope, "", s, e);
                }
            }

            using (var doc = JsonDocument.Parse(azureJson))
            {
                foreach (var v in doc.RootElement.GetProperty("values").EnumerateArray())
                {
                    var name = v.GetProperty("name").GetString() ?? "";
                    if (!name.StartsWith("AzureCloud.", StringComparison.Ordinal)) continue;
                    var reg = name.Substring("AzureCloud.".Length);
                    if (AzureSkip.Contains(reg)) continue;
                    foreach (var pfx in v.GetProperty("properties").GetProperty("addressPrefixes").EnumerateArray())
                    {
                        if (!IpV4.TryParseCidr(pfx.GetString(), out var s, out var e)) continue;
                        Add("azure:" + reg, "Azure", reg, "", s, e);
                    }
                }
            }

            var outDoc = new RegionDbDocument
            {
                Generated = DateTime.UtcNow.ToString("yyyy-MM-dd"),
                Source = "downloaded",
            };
            foreach (var (r, ranges) in regions.Values.OrderBy(x => x.R.Key, StringComparer.Ordinal))
            {
                r.Prefixes = IpV4.ToCidrs(ranges);
                outDoc.Regions.Add(r);
            }
            if (outDoc.Regions.Count < 20) throw new InvalidDataException("Downloaded feeds produced too few regions (" + outDoc.Regions.Count + ").");
            return outDoc;
        }

        /// <summary>A COD region may not lose more than this share of its addresses in one update.</summary>
        public const double MaxCodShrink = 0.5;

        /// <summary>
        /// Sanity check of a downloaded list against the one in use (v0.2.9). A provider feed glitch that drops a COD
        /// region, or most of its addresses, would otherwise quietly stop blocking it (fails open). Returns null when the
        /// new list is acceptable, else the reason it is refused (the current list then stays in use).
        /// </summary>
        public static string? CheckAgainst(RegionDb current, RegionDbDocument next)
        {
            var byKey = new Dictionary<string, Region>(StringComparer.Ordinal);
            foreach (var r in next.Regions) byKey.TryAdd(r.Key, r);
            var problems = new List<string>();
            foreach (var old in current.Regions.Where(r => r.Cod).OrderBy(r => r.Key, StringComparer.Ordinal))
            {
                // a COD region missing from the new list is refused even when it has no addresses now (review v0.2.9 F04)
                if (!byKey.TryGetValue(old.Key, out var now)) { problems.Add($"{old.Key} missing"); continue; }
                ulong before = AddressCount(old.Prefixes);
                ulong after = AddressCount(now.Prefixes);
                if (after < before * (1 - MaxCodShrink)) problems.Add($"{old.Key} {before} -> {after} addresses");
            }
            return problems.Count == 0 ? null : "COD server ranges would shrink: " + string.Join(", ", problems);
        }

        /// <summary>Addresses covered by a prefix list (overlaps counted once).</summary>
        public static ulong AddressCount(IEnumerable<string> prefixes)
        {
            var ranges = new List<(uint S, uint E)>();
            foreach (var p in prefixes)
                if (IpV4.TryParseCidr(p, out var s, out var e)) ranges.Add((s, e));
            ranges.Sort((a, b) => a.S.CompareTo(b.S));
            ulong total = 0;
            long curS = -1, curE = -1;
            foreach (var (s, e) in ranges)
            {
                if (curS >= 0 && s <= curE + 1) { if (e > curE) curE = e; continue; }
                if (curS >= 0) total += (ulong)(curE - curS + 1);
                curS = s; curE = e;
            }
            if (curS >= 0) total += (ulong)(curE - curS + 1);
            return total;
        }
    }

    public static class Continents
    {
        private static readonly Dictionary<string, string> Map = Build();

        private static Dictionary<string, string> Build()
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            void Set(string c, string codes) { foreach (var x in codes.Split(' ')) d[x] = c; }
            Set("NA", "US CA MX PR");
            Set("SA", "BR CL AR CO PE");
            Set("EU", "GB IE FR DE NL BE ES IT PL SE FI CH AT DK NO PT");
            Set("ME", "IL QA SA AE BH");
            Set("AS", "JP KR SG HK TW IN ID TH MY");
            Set("OC", "AU NZ");
            Set("AF", "ZA");
            return d;
        }

        public static string Of(string cc) => Map.TryGetValue(cc ?? "", out var c) ? c : "??";
    }
}
