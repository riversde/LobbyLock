using System;
using System.Collections.Generic;
using System.Globalization;

namespace LobbyLock.Core
{
    /// <summary>IPv4 helpers: parsing, CIDR math, range collapsing. Addresses are host-order uint.</summary>
    public static class IpV4
    {
        public static bool TryParse(string? s, out uint ip)
        {
            ip = 0;
            if (string.IsNullOrWhiteSpace(s)) return false;
            var parts = s.Trim().Split('.');
            if (parts.Length != 4) return false;
            foreach (var p in parts)
            {
                if (p.Length == 0 || p.Length > 3) return false;
                if (!uint.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var b) || b > 255) return false;
                ip = (ip << 8) | b;
            }
            return true;
        }

        public static string ToText(uint ip) =>
            string.Create(CultureInfo.InvariantCulture, $"{ip >> 24}.{(ip >> 16) & 255}.{(ip >> 8) & 255}.{ip & 255}");

        /// <summary>Parse "a.b.c.d/n" (or a bare address = /32) into an inclusive range.</summary>
        public static bool TryParseCidr(string? s, out uint start, out uint end)
        {
            start = end = 0;
            if (string.IsNullOrWhiteSpace(s)) return false;
            var slash = s.IndexOf('/');
            var addr = slash < 0 ? s : s.Substring(0, slash);
            int len = 32;
            if (slash >= 0 && (!int.TryParse(s.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out len) || len < 0 || len > 32))
                return false;
            if (!TryParse(addr, out var ip)) return false;
            uint mask = len == 0 ? 0u : uint.MaxValue << (32 - len);
            start = ip & mask;
            end = start | ~mask;
            return true;
        }

        public static bool IsPublic(uint ip)
        {
            uint a = ip >> 24, b = (ip >> 16) & 255;
            if (a == 0 || a == 10 || a == 127 || a >= 224) return false;      // this-net, private, loopback, multicast/reserved
            if (a == 169 && b == 254) return false;                            // link-local
            if (a == 172 && b >= 16 && b <= 31) return false;
            if (a == 192 && b == 168) return false;
            if (a == 100 && b >= 64 && b <= 127) return false;                 // CGNAT
            return true;
        }

        /// <summary>Merge overlapping/adjacent ranges.</summary>
        public static List<(uint Start, uint End)> MergeRanges(IEnumerable<(uint Start, uint End)> ranges)
        {
            var list = new List<(uint Start, uint End)>(ranges);
            list.Sort((x, y) => x.Start.CompareTo(y.Start));
            var merged = new List<(uint Start, uint End)>();
            foreach (var r in list)
            {
                if (merged.Count > 0)
                {
                    var last = merged[merged.Count - 1];
                    if (last.End == uint.MaxValue || r.Start <= last.End + 1)
                    {
                        if (r.End > last.End) merged[merged.Count - 1] = (last.Start, r.End);
                        continue;
                    }
                }
                merged.Add(r);
            }
            return merged;
        }

        /// <summary>Exact minimal CIDR cover of an inclusive range.</summary>
        public static IEnumerable<string> RangeToCidrs(uint start, uint end)
        {
            ulong cur = start, last = end;
            while (cur <= last)
            {
                int len = 32;
                while (len > 0)
                {
                    int bits = 32 - (len - 1);
                    ulong size = 1UL << bits;
                    if (cur % size != 0 || cur + size - 1 > last) break;
                    len--;
                }
                yield return ToText((uint)cur) + "/" + len.ToString(CultureInfo.InvariantCulture);
                cur += 1UL << (32 - len);
            }
        }

        public static List<string> ToCidrs(IEnumerable<(uint Start, uint End)> ranges)
        {
            var result = new List<string>();
            foreach (var r in MergeRanges(ranges)) result.AddRange(RangeToCidrs(r.Start, r.End));
            return result;
        }
    }
}
