using System;
using System.Collections.Generic;
using System.Linq;

namespace LobbyLock.Core
{
    // ============================================================== firewall rule ownership (review v0.1.6)

    /// <summary>What could be read from one Windows Firewall rule. Null = not read; *Err = the read threw.</summary>
    public sealed record RuleProbe
    {
        public string? Name { get; init; }
        public bool NameErr { get; init; }
        public string? Grouping { get; init; }
        public bool GroupErr { get; init; }
        public int? Direction { get; init; }
        public int? Action { get; init; }
        public int? Protocol { get; init; }
        /// <summary>Direction, Action or Protocol could not be read.</summary>
        public bool PropErr { get; init; }
        public bool? Enabled { get; init; }
        public string? Application { get; init; }
        public string? LocalPorts { get; init; }
        /// <summary>Which reads failed, e.g. "ApplicationName: COMException 0x80070005" (type + code only, never a message
        /// or a value, so it cannot carry a path or a user name; issue #011 diagnostics).</summary>
        public string? ReadError { get; init; }
    }

    public enum RuleClass
    {
        /// <summary>Our group, exact block-rule name, outbound, block, UDP: LobbyLock may change it.</summary>
        Owned,
        /// <summary>Our group but not a block rule (the packet-monitor allow rule): never touched by block logic.</summary>
        OursOther,
        /// <summary>Readable and in another group: never touched; a planned name clash is a conflict.</summary>
        Foreign,
        /// <summary>Could be a LobbyLock block rule but ownership could not be proven: never touched, makes results unverified.</summary>
        PossibleOurs,
        /// <summary>Unreadable group, readable name clearly not LobbyLock's: ignored, counted for information.</summary>
        OtherUnreadable,
    }

    /// <summary>One classification shared by scan, apply, verification and listing.</summary>
    public static class RuleClassifier
    {
        public const int ProtoUdp = 17;

        public static RuleClass Classify(RuleProbe p)
        {
            if (p.GroupErr)
            {
                if (p.NameErr || p.Name == null) return RuleClass.PossibleOurs;
                return p.Name.StartsWith("LobbyLock", StringComparison.Ordinal) ? RuleClass.PossibleOurs : RuleClass.OtherUnreadable;
            }
            if (p.Grouping != BlockRuleMatch.Group) return RuleClass.Foreign;
            if (p.NameErr || p.PropErr || p.Name == null || p.Direction == null || p.Action == null || p.Protocol == null)
                return RuleClass.PossibleOurs;
            if (BlockRuleMatch.IsBlockRule(p.Name, p.Grouping, p.Direction.Value, p.Action.Value) && p.Protocol == ProtoUdp)
                return RuleClass.Owned;
            // our group and named like a block rule but not outbound/block/UDP: ambiguous, do not touch
            return p.Name.StartsWith(BlockRuleMatch.BlockPrefix, StringComparison.Ordinal) ? RuleClass.PossibleOurs : RuleClass.OursOther;
        }
    }

    /// <summary>Planned names clash with a rule LobbyLock does not own (or cannot prove it owns). Nothing was changed.</summary>
    public sealed class FirewallConflictException : Exception
    {
        public FirewallConflictException(string message) : base(message) { }
    }

    public enum ApplyKind { Update, UpdateScopeInPlace, RemoveByNameThenAdd, Add, RemoveByName, Disable }

    /// <summary>One step on the real policy. Index refers to the probe list given to the planner.</summary>
    public readonly record struct ApplyStep(ApplyKind Kind, string Name, int Index, int Chunk);

    /// <summary>Decides every firewall change BEFORE any is made. Rules are only changed through the object of an
    /// Owned entry; removal by name only when every rule carrying that name is Owned and no rule has an unreadable
    /// name (Windows can only remove by name, and duplicates are allowed).</summary>
    public static class ApplyPlanner
    {
        public static List<ApplyStep> Plan(IReadOnlyList<RuleProbe> rules, IReadOnlyList<string> plannedNames,
                                           Func<RuleProbe, bool> sameScope)
        {
            var cls = rules.Select(RuleClassifier.Classify).ToList();
            bool SafeToRemove(string name) => NameRemovalSafe(rules, name, (r, i) => cls[i] == RuleClass.Owned);

            var planned = new HashSet<string>(plannedNames, StringComparer.Ordinal);
            var conflicts = rules.Select((r, i) => (r, i))
                .Where(x => x.r.Name != null && planned.Contains(x.r.Name) && cls[x.i] != RuleClass.Owned)
                .Select(x => $"{x.r.Name} ({cls[x.i]})").ToList();
            if (conflicts.Count > 0)
                throw new FirewallConflictException("Windows Firewall already has rule(s) with LobbyLock's names that LobbyLock cannot prove it owns: "
                                                    + string.Join(", ", conflicts) + ". Nothing was changed.");

            var steps = new List<ApplyStep>();
            for (int c = 0; c < plannedNames.Count; c++)
            {
                var name = plannedNames[c];
                var owned = rules.Select((r, i) => (r, i)).Where(x => x.r.Name == name && cls[x.i] == RuleClass.Owned).ToList();
                if (owned.Count == 0) { steps.Add(new ApplyStep(ApplyKind.Add, name, -1, c)); continue; }
                var first = owned[0];
                if (sameScope(first.r)) steps.Add(new ApplyStep(ApplyKind.Update, name, first.i, c));
                else if (owned.Count == 1 && SafeToRemove(name)) steps.Add(new ApplyStep(ApplyKind.RemoveByNameThenAdd, name, first.i, c));
                else steps.Add(new ApplyStep(ApplyKind.UpdateScopeInPlace, name, first.i, c));
                foreach (var dup in owned.Skip(1)) steps.Add(new ApplyStep(ApplyKind.Disable, name, dup.i, c));
            }
            foreach (var g in rules.Select((r, i) => (r, i)).Where(x => cls[x.i] == RuleClass.Owned && !planned.Contains(x.r.Name!)).GroupBy(x => x.r.Name!))
            {
                if (SafeToRemove(g.Key)) steps.Add(new ApplyStep(ApplyKind.RemoveByName, g.Key, g.First().i, -1));
                else foreach (var x in g) steps.Add(new ApplyStep(ApplyKind.Disable, g.Key, x.i, -1));
            }
            return steps;
        }

        /// <summary>Windows can only remove rules by NAME, and names are not unique. Removing by name is safe only when
        /// every rule carrying that name is authorized AND no rule in the whole snapshot has an unreadable name (any
        /// class: a foreign rule with a hidden name may carry it too, and which duplicate Windows removes is not
        /// defined). Review v0.1.7.</summary>
        public static bool NameRemovalSafe(IReadOnlyList<RuleProbe> rules, string name, Func<RuleProbe, int, bool> authorized)
        {
            if (rules.Any(r => r.NameErr || r.Name == null)) return false;
            bool any = false;
            for (int i = 0; i < rules.Count; i++)
            {
                if (rules[i].Name != name) continue;
                if (!authorized(rules[i], i)) return false;
                any = true;
            }
            return any;
        }

        /// <summary>Removal plan for filter off / exit "remove": remove by name where safe, otherwise disable.</summary>
        public static List<ApplyStep> PlanRemoval(IReadOnlyList<RuleProbe> rules) => Plan(rules, Array.Empty<string>(), _ => true);
    }

    // ============================================================== game detection (review v0.1.6)

    /// <summary>Some process lookups failed and none found the game: the game may be running. Never "absent".</summary>
    public sealed class GameScanFailedException : Exception
    {
        public GameScanFailedException(string message, Exception? inner) : base(message, inner) { }
    }

    public static class GameDetection
    {
        /// <summary>First running process among the names. Throws <see cref="GameScanFailedException"/> when any lookup
        /// failed and none found the game, so a failure is never reported as a clean "not running".</summary>
        public static GameInfo? Detect(IReadOnlyList<string> names, Func<string, int[]> listPids, Func<string, int, GameInfo> describe)
        {
            Exception? failure = null;
            foreach (var name in names)
            {
                int[] pids;
                try { pids = listPids(name); }
                catch (Exception ex) { failure ??= ex; continue; }
                if (pids.Length == 0) continue;
                try { return describe(name, pids[0]); }
                catch (Exception) { return new GameInfo { Pid = pids[0], Name = name + ".exe" }; } // running is what matters
            }
            if (failure != null) throw new GameScanFailedException("Process scan failed: " + failure.Message, failure);
            return null;
        }
    }

    // ============================================================== packet monitor binding (review v0.1.6, #006)

    /// <summary>Status the monitor reports to the controller. A new Generation = sockets were replaced, so any
    /// observation so far does not count (fresh window).</summary>
    public readonly record struct CaptureReport(bool Running, string? Error, int Generation);

    /// <summary>Pure rebind decisions for the raw-socket monitor: when to rebind and what to report.</summary>
    public sealed class CaptureBinder
    {
        private string? _boundKey;
        private int _requested;
        private bool _healthy;
        private string? _lastError;
        public int Generation { get; private set; }
        /// <summary>Last bind opened fewer sockets than requested adapters: the monitor may not see the game's route,
        /// so it reports an error (observation incomplete) and every scan retries (review v0.1.7).</summary>
        public bool Degraded { get; private set; }

        /// <summary>After listing adapters. key = sorted local addresses (null = listing failed). Returns whether to
        /// (re)bind and a report to send now, if any.</summary>
        /// <summary>Forget the bound set (after resume): the next scan rebinds and starts a new generation.</summary>
        public void Invalidate() { _boundKey = null; }

        public (bool Rebind, CaptureReport? Report) OnScan(string? key, string? listError, int liveSockets)
        {
            if (key == null)
            {
                var err = "Cannot list network adapters: " + listError;
                return (false, Fail(err));
            }
            if (key == _boundKey && liveSockets > 0 && liveSockets >= _requested)
            {
                // unchanged: report recovery only if an error was reported since (not on routine scans)
                if (_healthy) return (false, null);
                _healthy = true; _lastError = null;
                return (false, new CaptureReport(true, null, Generation));
            }
            return (true, null);
        }

        /// <summary>After closing the old sockets and opening new ones for <paramref name="key"/>.</summary>
        public CaptureReport? AfterBind(string key, int opened, int requested, string? error)
        {
            _boundKey = key;
            _requested = requested;
            if (opened > 0) Generation++;          // sockets replaced: observation starts over
            if (opened > 0 && opened >= requested)
            {
                Degraded = false;
                _healthy = true; _lastError = null;
                return new CaptureReport(true, null, Generation);
            }
            if (opened > 0)
            {
                // partial coverage counts as NOT observing: blocking waits (or the game must be confirmed closed)
                Degraded = true;
                var err = $"Packet monitor watches only {opened} of {requested} network connections" + (error != null ? " (" + error + ")" : "");
                bool changed = _healthy || _lastError != err;
                _healthy = false; _lastError = err;
                return changed ? new CaptureReport(true, err, Generation) : null;
            }
            Degraded = false;
            return Fail(error ?? "Packet monitor could not start.");
        }

        public CaptureReport? AfterBind(string key, int opened, string? error) => AfterBind(key, opened, opened > 0 ? opened : 1, error);

        private CaptureReport? Fail(string err)
        {
            bool changed = _healthy || _lastError != err;
            _healthy = false; _lastError = err;
            return changed ? new CaptureReport(false, err, Generation) : null;
        }
    }
}
