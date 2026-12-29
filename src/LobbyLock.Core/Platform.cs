using System;
using System.Collections.Generic;

namespace LobbyLock.Core
{
    /// <summary>Where the block rules apply: the game's executable (preferred) or its UDP ports.</summary>
    public sealed class RuleScope
    {
        public string? ProgramPath { get; init; }
        public string LocalPorts { get; init; } = "3074-3076";
        public override string ToString() => ProgramPath != null ? "program " + ProgramPath : "local UDP ports " + LocalPorts;
    }

    public sealed class FirewallStatus
    {
        public bool Available { get; init; }
        /// <summary>Windows Firewall on for every active profile (rules have no effect otherwise).</summary>
        public bool EnabledForActiveProfiles { get; init; }
        public int BlockRules { get; init; }
        public int BlockRulesEnabled { get; init; }
        public string? Error { get; init; }
    }

    /// <summary>One LobbyLock rule as Windows Firewall shows it (for "Show my firewall rules").</summary>
    public sealed class FirewallRuleInfo
    {
        public string Name { get; init; } = "";
        public string Direction { get; init; } = "out";   // out | in
        public string Action { get; init; } = "block";    // block | allow
        public bool Enabled { get; init; }
        public string Protocol { get; init; } = "UDP";
        public string? Program { get; init; }
        public string? LocalPorts { get; init; }
        public int Ranges { get; init; }
        /// <summary>Set when some properties of the rule could not be read.</summary>
        public string? Error { get; init; }
    }

    /// <summary>Which Windows Firewall rules are LobbyLock block rules (pure, testable without COM).</summary>
    public static class BlockRuleMatch
    {
        /// <summary>HRESULTs Windows Firewall's Rules.Item uses for a missing name, whatever exception type .NET maps
        /// them to (0x80070002 becomes FileNotFoundException).</summary>
        public static bool IsNotFound(Exception ex) => (uint)ex.HResult is 0x80070002 or 0x80070490;

        public const string Group = "LobbyLock";
        public const string BlockPrefix = "LobbyLock - block far game servers ";
        public const int DirOut = 2, ActionBlock = 0;

        /// <summary>Rule sets ("generations"): A = "<prefix>i/n" (the original names, so rules written by older builds are
        /// generation A), B = "<prefix>B i/n", C = "<prefix>C i/n". An apply builds a set that has NO enabled rule and retires
        /// the others only after the new set is on (make-before-break, issue #010). A and B take turns; C exists so that
        /// even an interrupted switch (A and B both on) can be replaced without touching a rule that is blocking.</summary>
        public const string GenBTag = "B ", GenCTag = "C ";
        public const char GenA = 'A', GenB = 'B', GenC = 'C';

        private static string Tag(char gen) => gen == GenB ? GenBTag : gen == GenC ? GenCTag : "";

        /// <summary>Block rule name for generation <paramref name="gen"/>, chunk i of n.</summary>
        public static string RuleName(char gen, int i, int n) => BlockPrefix + Tag(gen) + i + "/" + n;

        /// <summary>Exact name pattern "<prefix>i/n" (A), "<prefix>B i/n" (B) or "<prefix>C i/n" (C), 1 &lt;= i &lt;= n,
        /// canonical numbers only. Anything else with the prefix is not ours to change.</summary>
        public static bool TryParseName(string? name, out char gen, out int i, out int n)
        {
            gen = GenA; i = n = 0;
            if (name == null || !name.StartsWith(BlockPrefix, StringComparison.Ordinal)) return false;
            var rest = name.Substring(BlockPrefix.Length);
            if (rest.StartsWith(GenBTag, StringComparison.Ordinal)) { gen = GenB; rest = rest.Substring(GenBTag.Length); }
            else if (rest.StartsWith(GenCTag, StringComparison.Ordinal)) { gen = GenC; rest = rest.Substring(GenCTag.Length); }
            var parts = rest.Split('/');
            return parts.Length == 2 && int.TryParse(parts[0], out i) && int.TryParse(parts[1], out n)
                   && i >= 1 && i <= n && parts[0] == i.ToString() && parts[1] == n.ToString();
        }

        /// <summary>Exact name pattern (either generation), our group, outbound, block.
        /// Matches ANY i/n, so partial or mixed sets (e.g. only "2/2" left) are still found (review v0.1.3).</summary>
        public static bool IsBlockRule(string? name, string? grouping, int direction, int action)
        {
            if (grouping != Group || direction != DirOut || action != ActionBlock || name == null) return false;
            return TryParseName(name, out _, out _, out _);
        }
    }

    /// <summary>Result of listing: the rules read, plus what could NOT be verified (never reported as "no rules").</summary>
    public sealed class FirewallRuleListing
    {
        public List<FirewallRuleInfo> Rules { get; init; } = new();
        /// <summary>Rules whose group could not be read and whose name is unreadable too: ownership unknown.</summary>
        public int Unreadable { get; init; }
        /// <summary>Rules NAMED like LobbyLock block rules whose group/state could not be read: never modified, never verified.</summary>
        public int UnverifiedOurs { get; init; }
    }

    /// <summary>A rule update stopped WITHOUT the safe-state path because the previous verified rules are still the right
    /// state: the new rules are off and the old ones untouched. Re-plan / re-scan and retry (not an error for the user).</summary>
    public abstract class FirewallRetryException : Exception
    {
        protected FirewallRetryException(string message) : base(message) { }
    }

    /// <summary>The protected-server set grew while a rule update was being built (a server started gameplay mid-update):
    /// the new set was NOT turned on (or was turned off again) and the previous set is unchanged. Re-plan and retry.</summary>
    public sealed class ProtectionChangedException : FirewallRetryException
    {
        public ProtectionChangedException(string message) : base(message) { }
    }

    /// <summary>A rule of the set chosen for rebuilding turned out to be ON (the scan was stale): it may be the only rule
    /// covering an address, so nothing of it was changed. Re-scan and retry.</summary>
    public sealed class RuleSetBusyException : FirewallRetryException
    {
        public RuleSetBusyException(string message) : base(message) { }
    }

    /// <summary>A rule change ran, but some possible LobbyLock rules could not be read back: success is NOT confirmed.</summary>
    public sealed class FirewallVerificationException : Exception
    {
        public FirewallVerificationException(string message) : base(message) { }
    }

    public interface IFirewall
    {
        FirewallStatus GetStatus();
        /// <summary>Every rule in the LobbyLock group (block rules and the packet-monitor rule), plus unverifiable counts.</summary>
        FirewallRuleListing ListRules();
        /// <summary>Replace all LobbyLock block rules with one rule per chunk (UDP, outbound).</summary>
        /// <param name="stillSafe">Called right before each new rule is turned on; false = the protected servers changed since
        /// the plan was made: abort with <see cref="ProtectionChangedException"/>, leaving the previous rules as they were.</param>
        void ApplyBlockRules(IReadOnlyList<IReadOnlyList<string>> chunks, RuleScope scope, bool enabled, Func<bool>? stillSafe = null);
        void SetBlockRulesEnabled(bool enabled);
        void RemoveBlockRules();
        /// <summary>Non-error detail of the last successful ApplyBlockRules worth a log line (issue #011), or null.</summary>
        string? LastApplyNote => null;
    }

    public sealed class GameInfo
    {
        public int Pid { get; init; }
        public string Name { get; init; } = "";
        public string? Path { get; init; }
        public IReadOnlyCollection<ushort> UdpPorts { get; init; } = Array.Empty<ushort>();
    }

    public interface IGameDetector
    {
        /// <summary>First running process whose name (without .exe) is in the list, with its UDP ports.</summary>
        GameInfo? Detect(IReadOnlyList<string> processNames);
    }

    /// <summary>Firewall stand-in for Demo mode and tests: remembers the rules in memory.</summary>
    public sealed class MemoryFirewall : IFirewall
    {
        private readonly List<IReadOnlyList<string>> _chunks = new();
        public bool Enabled { get; private set; }
        public RuleScope? Scope { get; private set; }
        public int ApplyCount { get; private set; }
        public IReadOnlyList<IReadOnlyList<string>> Chunks => _chunks;

        public FirewallStatus GetStatus() => new()
        {
            Available = true, EnabledForActiveProfiles = true,
            BlockRules = _chunks.Count, BlockRulesEnabled = Enabled ? _chunks.Count : 0,
        };

        private readonly List<(uint S, uint E)> _ranges = new();

        /// <summary>Test hook: runs inside ApplyBlockRules before activation (e.g. to inject gameplay packets mid-update).</summary>
        public Action? DuringApply { get; set; }

        public void ApplyBlockRules(IReadOnlyList<IReadOnlyList<string>> chunks, RuleScope scope, bool enabled, Func<bool>? stillSafe = null)
        {
            DuringApply?.Invoke();
            if (enabled && stillSafe != null && !stillSafe())
                throw new ProtectionChangedException("protected servers changed during the update.");
            _chunks.Clear();
            _chunks.AddRange(chunks);
            _ranges.Clear();
            foreach (var c in chunks)
                foreach (var cidr in c)
                    if (IpV4.TryParseCidr(cidr, out var s, out var e)) _ranges.Add((s, e));
            Scope = scope;
            Enabled = enabled;
            ApplyCount++;
        }

        /// <summary>Test hook: pretend N rules named like ours could not be read (verification must fail).</summary>
        public int SimulateUnverified { get; set; }

        public void SetBlockRulesEnabled(bool enabled)
        {
            Enabled = enabled;
            if (SimulateUnverified > 0) throw new FirewallVerificationException($"{SimulateUnverified} rule(s) could not be verified");
        }

        public FirewallRuleListing ListRules()
        {
            var list = new List<FirewallRuleInfo>();
            for (int i = 0; i < _chunks.Count; i++)
                list.Add(new FirewallRuleInfo
                {
                    Name = $"LobbyLock - block far game servers {i + 1}/{_chunks.Count}", Enabled = Enabled,
                    Program = Scope?.ProgramPath, LocalPorts = Scope?.ProgramPath == null ? Scope?.LocalPorts : null, Ranges = _chunks[i].Count,
                });
            return new FirewallRuleListing { Rules = list, UnverifiedOurs = SimulateUnverified };
        }
        public void RemoveBlockRules()
        {
            _chunks.Clear(); _ranges.Clear(); Enabled = false;
            if (SimulateUnverified > 0) throw new FirewallVerificationException($"{SimulateUnverified} rule(s) could not be verified");
        }

        public bool Blocks(uint ip)
        {
            if (!Enabled) return false;
            foreach (var (s, e) in _ranges) if (ip >= s && ip <= e) return true;
            return false;
        }
    }
}
