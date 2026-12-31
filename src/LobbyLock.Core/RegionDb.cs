using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace LobbyLock.Core
{
    /// <summary>One cloud datacenter region (e.g. Vultr Miami, Google us-east4).</summary>
    public sealed class Region
    {
        [JsonPropertyName("key")] public string Key { get; set; } = "";
        [JsonPropertyName("provider")] public string Provider { get; set; } = "";
        [JsonPropertyName("city")] public string City { get; set; } = "";
        [JsonPropertyName("cc")] public string Cc { get; set; } = "";
        [JsonPropertyName("continent")] public string Continent { get; set; } = "??";
        [JsonPropertyName("lat")] public double? Lat { get; set; }
        [JsonPropertyName("lon")] public double? Lon { get; set; }
        /// <summary>True when COD is known to use this region (seen in real QoS sweeps).</summary>
        [JsonPropertyName("cod")] public bool Cod { get; set; }
        [JsonPropertyName("prefixes")] public List<string> Prefixes { get; set; } = new();

        [JsonIgnore] internal List<(uint Start, uint End)> Ranges { get; } = new();
    }

    public sealed class RegionDbDocument
    {
        [JsonPropertyName("generated")] public string Generated { get; set; } = "";
        [JsonPropertyName("source")] public string? Source { get; set; }
        [JsonPropertyName("regions")] public List<Region> Regions { get; set; } = new();
    }

    /// <summary>Maps IPv4 addresses to provider regions using the providers' published prefix lists.</summary>
    public sealed class RegionDb
    {
        private readonly Dictionary<string, Region> _byKey = new(StringComparer.Ordinal);
        private (uint Start, uint End, int Len, Region R)[] _index = Array.Empty<(uint, uint, int, Region)>();
        private readonly Dictionary<uint, Region?> _cache = new();
        private readonly object _gate = new();
        private readonly ulong _maxSpan;

        public string Generated { get; }
        public string Source { get; }
        public IReadOnlyCollection<Region> Regions => _byKey.Values;
        public int PrefixCount { get; }

        public RegionDb(RegionDbDocument doc, string source)
        {
            Generated = doc.Generated;
            Source = doc.Source ?? source;
            var idx = new List<(uint, uint, int, Region)>();
            foreach (var r in doc.Regions)
            {
                if (string.IsNullOrEmpty(r.Key) || _byKey.ContainsKey(r.Key)) continue;
                _byKey[r.Key] = r;
                foreach (var p in r.Prefixes)
                {
                    if (!IpV4.TryParseCidr(p, out var s, out var e)) continue;
                    r.Ranges.Add((s, e));
                    idx.Add((s, e, PrefixLen(s, e), r));
                }
            }
            idx.Sort((a, b) => a.Item1 != b.Item1 ? a.Item1.CompareTo(b.Item1) : b.Item3.CompareTo(a.Item3));
            _index = idx.ToArray();
            PrefixCount = _index.Length;
            foreach (var e in _index) _maxSpan = Math.Max(_maxSpan, (ulong)e.End - e.Start);
        }

        private static int PrefixLen(uint s, uint e)
        {
            ulong size = (ulong)e - s + 1;
            int len = 32;
            while (size > 1) { size >>= 1; len--; }
            return len;
        }

        public Region? Get(string key) => _byKey.TryGetValue(key, out var r) ? r : null;

        /// <summary>Most specific region containing <paramref name="ip"/>, or null (unknown network).</summary>
        public Region? Lookup(uint ip)
        {
            lock (_gate)
            {
                if (_cache.TryGetValue(ip, out var hit)) return hit;
            }
            Region? best = null;
            int bestLen = -1;
            // binary search: last index with Start <= ip
            int lo = 0, hi = _index.Length - 1, pos = -1;
            while (lo <= hi)
            {
                int mid = (lo + hi) >> 1;
                if (_index[mid].Start <= ip) { pos = mid; lo = mid + 1; } else hi = mid - 1;
            }
            // walk back: a containing prefix starts at most _maxSpan addresses before ip
            for (int i = pos; i >= 0 && (ulong)ip - _index[i].Start <= _maxSpan; i--)
            {
                var e = _index[i];
                if (e.End >= ip && e.Len > bestLen) { best = e.R; bestLen = e.Len; }
            }
            lock (_gate)
            {
                if (_cache.Count > 50000) _cache.Clear();
                _cache[ip] = best;
            }
            return best;
        }

        public static RegionDbDocument ReadDocument(Stream gz)
        {
            using var z = new GZipStream(gz, CompressionMode.Decompress);
            return JsonSerializer.Deserialize<RegionDbDocument>(z) ?? throw new InvalidDataException("Empty region database.");
        }

        public static void WriteDocument(RegionDbDocument doc, string path)
        {
            var tmp = path + ".tmp";
            using (var fs = File.Create(tmp))
            using (var z = new GZipStream(fs, CompressionLevel.Optimal))
                JsonSerializer.Serialize(z, doc);
            File.Move(tmp, path, true);
        }

        /// <summary>The database compiled into the app (feeds snapshot from build time).</summary>
        public static RegionDb LoadEmbedded()
        {
            using var s = typeof(RegionDb).Assembly.GetManifestResourceStream("LobbyLock.regions.json.gz")
                          ?? throw new InvalidDataException("Embedded region database missing.");
            return new RegionDb(ReadDocument(s), "embedded");
        }

        /// <summary>Cached (downloaded) database if valid, else the embedded one.</summary>
        public static RegionDb LoadBest(string? cachePath, Action<string>? log = null)
        {
            var embedded = LoadEmbedded();
            if (cachePath != null && File.Exists(cachePath))
            {
                try
                {
                    using var fs = File.OpenRead(cachePath);
                    var doc = ReadDocument(fs);
                    if (doc.Regions.Count >= 20 && doc.Regions.Sum(r => r.Prefixes.Count) >= 1000)
                    {
                        // COD knowledge comes from the embedded copy only (review v0.2.9 F02): a release that drops a
                        // retired COD region also clears the flag carried by an older cache, so the feed guard no
                        // longer protects it and updates are accepted again
                        foreach (var r in doc.Regions)
                            r.Cod = embedded.Get(r.Key) is { Cod: true };
                        return new RegionDb(doc, "downloaded");
                    }
                    log?.Invoke("Cached server list looks incomplete; using the built-in list.");
                }
                catch (Exception ex)
                {
                    log?.Invoke("Cached server list unreadable (" + ex.Message + "); using the built-in list.");
                }
            }
            return embedded;
        }
    }
}
