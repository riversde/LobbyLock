using System;
using System.Collections.Generic;
using System.Linq;

namespace LobbyLock.Core
{
    // The Windows Firewall logic lives here, in Core, behind two tiny interfaces. The Windows build implements them
    // over COM (HNetCfg.FwPolicy2) with no decisions of its own; the tests implement them with a fake policy whose
    // getters can throw, whose writes can be ignored and whose duplicates come in any order (review v0.1.7).

    /// <summary>One firewall rule. Getters may throw (unreadable rule); setters write to the real rule.</summary>
    public interface IFwRule
    {
        string? Name { get; }
        string? Grouping { get; }
        int Direction { get; }
        int Action { get; }
        int Protocol { get; }
        bool Enabled { get; set; }
        string? ApplicationName { get; set; }
        string? LocalPorts { get; set; }
        string? RemoteAddresses { get; set; }
    }

    public sealed class NewRuleSpec
    {
        public string Name { get; init; } = "";
        public string Description { get; init; } = "";
        public string Grouping { get; init; } = PolicyFirewall.Group;
        public int Protocol { get; init; }
        public int Direction { get; init; }
        public int Action { get; init; }
        public string? RemoteAddresses { get; init; }
        public string? ApplicationName { get; init; }
        public string? LocalPorts { get; init; }
        public bool Enabled { get; init; }
    }

    /// <summary>The firewall policy. Windows can only remove by name (first match, undefined among duplicates).</summary>
    public interface IFwPolicy
    {
        IReadOnlyList<IFwRule> Snapshot();
        void Add(NewRuleSpec spec);
        void RemoveByName(string name);
        /// <summary>False if the firewall is off for an active profile.</summary>
        bool FirewallOnForActiveProfiles();
    }

    /// <summary>Result of --cleanup. Never counts a disable as a removal.</summary>
    public sealed record CleanupResult(int Removed, int Disabled, int Unresolved)
    {
        public bool Complete => Disabled == 0 && Unresolved == 0;
    }

    /// <summary>Normalized address sets, so read-back compares what Windows stores ("a.b.c.d/255.255.255.0",
    /// "a-b", single addresses) with what was written (CIDRs).</summary>
    public static class AddressSet
    {
        public static bool TryParse(string? text, out List<(uint Start, uint End)> set)
        {
            set = new();
            if (string.IsNullOrWhiteSpace(text) || text.Trim() == "*") return false;
            var raw = new List<(uint, uint)>();
            foreach (var tok0 in text.Split(','))
            {
                var tok = tok0.Trim();
                if (tok.Length == 0) continue;
                int dash = tok.IndexOf('-');
                int slash = tok.IndexOf('/');
                if (dash > 0)
                {
                    if (!IpV4.TryParse(tok[..dash], out var a) || !IpV4.TryParse(tok[(dash + 1)..], out var b) || b < a) return false;
                    raw.Add((a, b));
                }
                else if (slash > 0 && tok[(slash + 1)..].Contains('.'))
                {
                    if (!IpV4.TryParse(tok[..slash], out var a) || !IpV4.TryParse(tok[(slash + 1)..], out var mask)) return false;
                    uint inv = ~mask;
                    if ((inv & (inv + 1)) != 0) return false;            // not a contiguous mask
                    raw.Add((a & mask, (a & mask) | inv));
                }
                else if (slash > 0)
                {
                    if (!IpV4.TryParseCidr(tok, out var s, out var e)) return false;
                    raw.Add((s, e));
                }
                else
                {
                    if (!IpV4.TryParse(tok, out var a)) return false;
                    raw.Add((a, a));
                }
            }
            set = IpV4.MergeRanges(raw);
            return set.Count > 0;
        }

        public static bool SameSet(string? stored, IEnumerable<string> written)
        {
            if (!TryParse(stored, out var a)) return false;
            if (!TryParse(string.Join(",", written), out var b)) return false;
            return a.SequenceEqual(b);
        }

        public static bool Contains(string? stored, uint ip) =>
            TryParse(stored, out var set) && set.Any(r => ip >= r.Start && ip <= r.End);
    }

    /// <summary>All LobbyLock firewall decisions: classification, preflight, changes, verification, listing, cleanup.</summary>
    public sealed class PolicyFirewall : IFirewall
    {
        public const string Group = BlockRuleMatch.Group;
        public const string BlockPrefix = BlockRuleMatch.BlockPrefix;
        public const string CaptureRuleName = "LobbyLock - packet monitor (inbound to LobbyLock.exe)";
        public const int MaxRules = 64;
        public const int DirIn = 1, DirOut = 2, ActionBlock = 0, ActionAllow = 1, ProtoUdp = 17, ProtoAny = 256;
        private const string BlockDescription = "Created by LobbyLock. Blocks game QoS/match traffic to far datacenters. Turn the filter off in LobbyLock or run 'LobbyLock.exe --cleanup' to remove.";
        private const string CaptureDescription = "Created by LobbyLock: lets its packet monitor see game-server replies to measure ping. It opens no listening port.";

        private readonly IFwPolicy _policy;
        public PolicyFirewall(IFwPolicy policy) { _policy = policy; }

        private sealed record Entry(IFwRule Rule, RuleProbe Probe, RuleClass Class);

        /// <summary>Last scan: rules that might be LobbyLock block rules but could not be proven (never touched).</summary>
        public int UnverifiedOurs { get; private set; }
        /// <summary>Last scan: unreadable rules that are clearly not LobbyLock's.</summary>
        public int UnreadableRules { get; private set; }

        /// <summary>"Property: ExceptionType 0x8007xxxx" (no message, no value: safe for a feedback zip).</summary>
        private static string ReadErr(string prop, Exception ex) => $"{prop}: {ex.GetType().Name} 0x{ex.HResult:X8}";

        private static RuleProbe Probe(IFwRule r)
        {
            string? name = null, grp = null, app = null, ports = null;
            bool nameErr = false, grpErr = false, propErr = false;
            int? dir = null, act = null, proto = null;
            bool? en = null;
            var errs = new List<string>();
            // one property per try: the diagnostics name exactly which read failed (issue #011)
            string? Read(string prop, Func<string?> get, ref bool err)
            {
                try { return get(); } catch (Exception ex) { err = true; errs.Add(ReadErr(prop, ex)); return null; }
            }
            int? ReadInt(string prop, Func<int> get)
            {
                try { return get(); } catch (Exception ex) { propErr = true; errs.Add(ReadErr(prop, ex)); return null; }
            }
            name = Read("Name", () => r.Name, ref nameErr);
            grp = Read("Grouping", () => r.Grouping, ref grpErr);
            // details only for rules that are (or may be) ours: thousands of foreign rules stay cheap
            if (grpErr || grp == Group)
            {
                dir = ReadInt("Direction", () => r.Direction);
                act = ReadInt("Action", () => r.Action);
                proto = ReadInt("Protocol", () => r.Protocol);
                try { en = r.Enabled; } catch (Exception ex) { propErr = true; errs.Add(ReadErr("Enabled", ex)); }
                // a failed read is NOT "no program / no ports" (review v0.1.9): it makes the rule unverifiable
                app = Read("ApplicationName", () => r.ApplicationName, ref propErr);
                if (proto is ProtoUdp or 6) ports = Read("LocalPorts", () => r.LocalPorts, ref propErr);
            }
            return new RuleProbe { Name = name, NameErr = nameErr, Grouping = grp, GroupErr = grpErr, Direction = dir, Action = act,
                                   Protocol = proto, PropErr = propErr, Enabled = en, Application = app, LocalPorts = ports,
                                   ReadError = errs.Count > 0 ? string.Join("; ", errs) : null };
        }

        private List<Entry> Scan()
        {
            var all = _policy.Snapshot().Select(r =>
            {
                var p = Probe(r);
                var c = RuleClassifier.Classify(p);
                if (c == RuleClass.PossibleOurs)
                {
                    // read failures can be transient (another firewall tool editing rules): read it once more; only a
                    // rule that is unreadable twice stays "possibly ours" (issue #011). Reads only, never a write.
                    var again = Probe(r);
                    var c2 = RuleClassifier.Classify(again);
                    if (c2 != RuleClass.PossibleOurs) { p = again; c = c2; }
                    else
                    {
                        // keep both reads apart (review v0.2.1): they may fail on different properties, or not fail at all
                        // (readable but ambiguous: our group and name, not outbound/block/UDP)
                        string Describe(RuleProbe x) => x.ReadError ?? "no read failed (ownership ambiguous)";
                        p = again with { ReadError = $"first read: {Describe(p)}; second read: {Describe(again)}" };
                    }
                }
                return new Entry(r, p, c);
            }).ToList();
            UnverifiedOurs = all.Count(x => x.Class == RuleClass.PossibleOurs);
            UnreadableRules = all.Count(x => x.Class == RuleClass.OtherUnreadable);
            return all;
        }

        /// <summary>Verified packet-monitor rule: our group, exact name, inbound allow, protocol ANY (what LobbyLock creates)
        /// and a program named LobbyLock.exe (any folder: the app may have been moved). Anything else is not touched.</summary>
        private static bool IsCaptureRule(Entry x) =>
            x.Class == RuleClass.OursOther && x.Probe.Name == CaptureRuleName && x.Probe.Direction == DirIn && x.Probe.Action == ActionAllow
            && x.Probe.Protocol == ProtoAny && x.Probe.Application is string app
            && string.Equals(WinFileName(app), "LobbyLock.exe", StringComparison.OrdinalIgnoreCase);

        /// <summary>File name of a Windows path on any OS (Path.GetFileName ignores '\' off Windows).</summary>
        private static string WinFileName(string path) => path.Substring(path.LastIndexOfAny(new[] { '\\', '/' }) + 1);

        private static char GenOf(Entry x) => BlockRuleMatch.TryParseName(x.Probe.Name, out var g, out _, out _) ? g : BlockRuleMatch.GenA;

        /// <summary>Generation the next apply builds (issue #010): one with NO enabled rule, so every rule that is blocking now
        /// stays untouched until the new set is on. Prefer A/B (they take turns); between two free ones reuse the one that
        /// already has rules (an upgrade rewrites the old names in place); C only when A and B are both on (an interrupted
        /// switch; review v0.2.0: rebuilding either of them could unblock an address only it covered). Null = no free set.
        /// A set that holds a rule LobbyLock cannot read (named like that set, ownership unproven) is never a target either:
        /// its names would clash in the preflight and every update would stop with "Nothing was changed" (issue #011).
        /// Such a set is skipped (C is used instead) and the unreadable rules are left exactly as they are.</summary>
        private static char? ChooseTarget(List<Entry> all, out bool blockedByUnreadable)
        {
            var owned = all.Where(x => x.Class == RuleClass.Owned).ToList();
            bool On(char g) => owned.Any(x => GenOf(x) == g && x.Probe.Enabled != false);
            bool Unreadable(char g) => all.Any(x => x.Class == RuleClass.PossibleOurs && x.Probe.Name != null
                                                   && BlockRuleMatch.TryParseName(x.Probe.Name, out var pg, out _, out _) && pg == g);
            bool Free(char g) => !On(g) && !Unreadable(g);
            int Count(char g) => owned.Count(x => GenOf(x) == g);
            char[] gens = { BlockRuleMatch.GenA, BlockRuleMatch.GenB, BlockRuleMatch.GenC };
            blockedByUnreadable = gens.Any(g => !On(g) && Unreadable(g));
            bool a = Free(BlockRuleMatch.GenA), b = Free(BlockRuleMatch.GenB);
            if (a && b) return Count(BlockRuleMatch.GenB) > Count(BlockRuleMatch.GenA) ? BlockRuleMatch.GenB : BlockRuleMatch.GenA;
            if (a) return BlockRuleMatch.GenA;
            if (b) return BlockRuleMatch.GenB;
            if (Free(BlockRuleMatch.GenC)) return BlockRuleMatch.GenC;
            return null;
        }

        /// <summary>Set after a successful apply when something worth a log line happened that is not an error (issue
        /// #011: retired rules turned off instead of removed, or an unreadable set skipped). Null otherwise.</summary>
        public string? LastApplyNote { get; private set; }

        private static List<string> Names(char gen, int count) => Enumerable.Range(1, count).Select(i => BlockRuleMatch.RuleName(gen, i, count)).ToList();

        /// <summary>Program scope also requires unrestricted local ports, or the rule would not cover all game traffic
        /// (review v0.1.9). Windows reports "unrestricted" as "*" (or empty).</summary>
        private static bool SameScope(RuleProbe pr, RuleScope scope) =>
            !string.IsNullOrEmpty(scope.ProgramPath)
                ? string.Equals(pr.Application, scope.ProgramPath, StringComparison.OrdinalIgnoreCase) && (string.IsNullOrEmpty(pr.LocalPorts) || pr.LocalPorts == "*")
                : string.IsNullOrEmpty(pr.Application) && pr.LocalPorts == scope.LocalPorts;

        public FirewallStatus GetStatus()
        {
            try
            {
                bool on = _policy.FirewallOnForActiveProfiles();
                var owned = Scan().Where(x => x.Class == RuleClass.Owned).ToList();
                return new FirewallStatus { Available = true, EnabledForActiveProfiles = on, BlockRules = owned.Count, BlockRulesEnabled = owned.Count(x => x.Probe.Enabled == true) };
            }
            catch (Exception ex)
            {
                return new FirewallStatus { Available = false, Error = ex.Message };
            }
        }

        private void RemoveNameCount(string name, int count)
        {
            for (int k = 0; k < count; k++) _policy.RemoveByName(name);
        }

        public void ApplyBlockRules(IReadOnlyList<IReadOnlyList<string>> chunks, RuleScope scope, bool enabled, Func<bool>? stillSafe = null)
        {
            if (chunks.Count > MaxRules) throw new InvalidOperationException($"Too many address chunks ({chunks.Count}).");
            var all = Scan();
            LastApplyNote = null;
            if (ChooseTarget(all, out bool skippedUnreadable) is not char target)
            {
                // no free set because of rules LobbyLock cannot read: nothing is changed (they may be blocking, and they are
                // never touched); the user is told how to clear them (issue #011)
                if (skippedUnreadable)
                    throw new FirewallConflictException($"No LobbyLock rule set is free: {UnverifiedOurs} rule(s) named like LobbyLock rules could not be read. " +
                                                        "Nothing was changed. Send feedback first, then check them in Windows Firewall: delete only rules you confirm are " +
                                                        "LobbyLock's own block rules (group LobbyLock, outbound, block, UDP), then change a setting again.");
                // all three sets on (interrupted updates): none can be rebuilt without touching an active rule.
                // Safe direction: everything off, reported; the next update starts from a clean state.
                throw new InvalidOperationException("All three LobbyLock rule sets are on (interrupted updates). " + DisableAllOwnedAfterFailure());
            }
            var notes = new List<string>();
            if (skippedUnreadable)
                notes.Add($"built rule set {target}: {UnverifiedOurs} rule(s) named like LobbyLock rules could not be verified when the set was chosen, so their set was skipped");
            var names = Names(target, chunks.Count);
            // preflight: every decision before any change; FirewallConflictException = nothing modified
            var steps = ApplyPlanner.Plan(all.Select(x => x.Probe).ToList(), names, pr => SameScope(pr, scope));
            // build = the target generation (planned rules + its own leftovers, all off: the target has no enabled rule);
            // retire = the other generations, i.e. every set that may be blocking now
            bool OtherGen(ApplyStep s) => s.Chunk < 0 && GenOf(all[s.Index]) != target;
            // the target set's own leftovers (all off) go first, so the peak rule count is bounded by the other sets plus
            // the new one (review v0.2.0 round 3: adding before removing could peak at 255 rules)
            var build = steps.Where(s => s.Chunk < 0 && !OtherGen(s)).Concat(steps.Where(s => s.Chunk >= 0)).ToList();
            int plausible, hiddenNames = 0;
            List<ApplyStep> retireNow = new();
            try
            {
                // 1. build the new set DISABLED next to the active one (a rule is never active while being rewritten);
                //    any existing rule of the target set that turns out to be ON stops the update untouched (retry)
                Stage(build, all, chunks, scope, building: true);
                // 2. read back the staged set: contents, scope, the new set off (the old set may still be blocking)
                var intended = VerifyApplied(names, chunks, scope, false, target, otherGenerationMayBeOn: true);
                // protection changed mid-update: new rules off again (read back), previous set untouched, re-plan
                void AbortIfUnsafe()
                {
                    if (stillSafe == null || stillSafe()) return;
                    foreach (var x in intended) x.Enabled = false;
                    VerifyApplied(names, chunks, scope, false, target, otherGenerationMayBeOn: true);
                    throw new ProtectionChangedException("A server started gameplay during the rule update: the new rules were turned off again; the previous rules are unchanged.");
                }
                if (enabled)
                {
                    // 3. activate only the verified intended rules, re-checking the live-server protection right before
                    //    EACH one (a server may have started gameplay while the set was built; review v0.2.0), 4. read back
                    foreach (var r in intended)
                    {
                        AbortIfUnsafe();
                        r.Enabled = true;
                    }
                    VerifyApplied(names, chunks, scope, true, target, otherGenerationMayBeOn: true);
                    // 4b. once more AFTER the last activation and BEFORE the old set is retired: gameplay detected up to
                    //     here makes the update roll back (new set off again, old set kept). Best effort, not zero
                    //     interruption: a match starting while the new rules are already on can be blocked briefly until
                    //     the rollback; later detections are reconciled by the controller (docs/reviews/v0.2.0-review-response-3.md)
                    AbortIfUnsafe();
                }
                // 5. make-before-break (issue #010): only now retire the old set, so an address blocked before and after a
                //    successful (or rolled-back) update has no gap; a real failure takes the all-off safe path below
                //    Retirement is planned from a FRESH snapshot taken now, not the preflight one (review v0.2.1): another
                //    tool may have added a rule with the same name (removal by name would then be unsafe), a rule's
                //    ownership may have changed, or a rule unreadable at preflight may be readable and on by now.
                var fresh = Scan();
                retireNow = PlanRetire(fresh, target, names);
                Stage(retireNow, fresh, chunks, scope, building: false);
                // 6. ONE final snapshot for the read-back, the extra-enabled check and the qualification (review v0.2.1)
                var final = Scan();
                VerifyApplied(names, chunks, scope, enabled, target, otherGenerationMayBeOn: false, final);
                // rules that may be ours but are not proven: never changed; scanned inside the guard so a failing scan is a
                // failure (safe state), not a success (review v0.2.0)
                plausible = final.Count(x => x.Class == RuleClass.PossibleOurs && x.Probe.Enabled != false);
                hiddenNames = fresh.Count(x => x.Probe.NameErr || x.Probe.Name == null);
            }
            catch (Exception ex) when (ex is not FirewallRetryException)
            {
                // any failure after the preflight: put every PROVEN LobbyLock block rule off (allowing traffic is the
                // safe direction), re-read, and report what is still active (review v0.1.9 blocker)
                throw new InvalidOperationException(ex.Message + " " + DisableAllOwnedAfterFailure(), ex);
            }
            // Windows removes rules by NAME only: with any unreadable rule name in the firewall, removal is not provably
            // safe, so retired rules are turned off instead (they block nothing). Say so in the log (issue #011).
            int turnedOff = retireNow.Count(s => s.Kind == ApplyKind.Disable);
            if (turnedOff > 0)
            {
                notes.Add($"{turnedOff} retired rule(s) were turned off instead of removed (" +
                          (hiddenNames > 0 ? $"{hiddenNames} firewall rule(s) have a name that cannot be read, so removing by name is not provably safe" :
                                             "another rule shares the name") + "); they block nothing");
            }
            LastApplyNote = notes.Count > 0 ? string.Join("; ", notes) : null;
            // verified, but qualified: unproven rules were deliberately left untouched (a warning, not a failure)
            if (plausible > 0)
                throw new FirewallVerificationException($"{plausible} rule(s) that may belong to LobbyLock are on or could not be read; LobbyLock did not change them.");
        }

        private string DisableAllOwnedAfterFailure()
        {
            try
            {
                foreach (var x in Scan().Where(x => x.Class == RuleClass.Owned)) { try { x.Rule.Enabled = false; } catch (Exception) { } }
                var after = Scan();
                int on = after.Count(x => x.Class == RuleClass.Owned && x.Probe.Enabled != false);
                int maybe = after.Count(x => x.Class == RuleClass.PossibleOurs && x.Probe.Enabled != false);
                return on == 0 && maybe == 0
                    ? "Safe state: all LobbyLock block rules are off."
                    : $"Safe state NOT confirmed: {on} LobbyLock block rule(s) still on, {maybe} possible LobbyLock rule(s) on or unreadable.";
            }
            catch (Exception e2) { return "Safe state NOT confirmed: " + e2.Message; }
        }

        /// <summary>While BUILDING, an existing rule of the target set must be off right now (read back, not the scan): if it is
        /// on (or unreadable), it may be the only rule covering some address, so it is never disabled, rewritten or removed
        /// here; the update stops untouched and is retried with a fresh scan (review v0.2.0 rounds 1+2).</summary>
        private static void EnsureIdle(IFwRule r, string name)
        {
            bool? on;
            try { on = r.Enabled; } catch (Exception) { on = null; }
            if (on != false) throw new RuleSetBusyException($"{name} is on although the scan showed it off; nothing was changed.");
        }

        private void Stage(List<ApplyStep> steps, List<Entry> all, IReadOnlyList<IReadOnlyList<string>> chunks, RuleScope scope, bool building)
        {
            const bool enabled = false;
            foreach (var st in steps)
            {
                if (building)
                {
                    // every existing rule this step touches: the indexed one, or every rule carrying the removed name
                    if (st.Kind == ApplyKind.RemoveByName) { foreach (var x in all.Where(x => x.Probe.Name == st.Name)) EnsureIdle(x.Rule, st.Name); }
                    else if (st.Kind != ApplyKind.Add) EnsureIdle(all[st.Index].Rule, st.Name);
                }
                switch (st.Kind)
                {
                    case ApplyKind.Update:
                    {
                        var r = all[st.Index].Rule;
                        r.RemoteAddresses = string.Join(",", chunks[st.Chunk]);
                        break;
                    }
                    case ApplyKind.UpdateScopeInPlace:
                    {
                        var r = all[st.Index].Rule;
                        if (!string.IsNullOrEmpty(scope.ProgramPath)) { r.LocalPorts = "*"; r.ApplicationName = scope.ProgramPath; }
                        else { r.ApplicationName = null; r.LocalPorts = scope.LocalPorts; }
                        r.RemoteAddresses = string.Join(",", chunks[st.Chunk]);
                        break;
                    }
                    case ApplyKind.RemoveByNameThenAdd:
                        _policy.RemoveByName(st.Name);
                        _policy.Add(BlockSpec(st.Name, chunks[st.Chunk], scope, enabled));
                        break;
                    case ApplyKind.Add:
                        _policy.Add(BlockSpec(st.Name, chunks[st.Chunk], scope, enabled));
                        break;
                    case ApplyKind.Disable:
                        all[st.Index].Rule.Enabled = false;
                        break;
                    case ApplyKind.RemoveByName:
                        RemoveNameCount(st.Name, all.Count(x => x.Probe.Name == st.Name));
                        break;
                }
            }
        }

        /// <summary>Retirement from a fresh snapshot (review v0.2.1): every PROVEN LobbyLock block rule that is not one of the
        /// new set's names. Removed by name only if that is provably safe in THIS snapshot (every rule carrying the name is
        /// ours and no rule has an unreadable name); otherwise each rule is turned off through its own, freshly proven
        /// object. Rules that are not proven ours are never touched.</summary>
        private static List<ApplyStep> PlanRetire(List<Entry> fresh, char target, List<string> names)
        {
            var keep = new HashSet<string>(names, StringComparer.Ordinal);
            var probes = fresh.Select(x => x.Probe).ToList();
            var steps = new List<ApplyStep>();
            var retiring = fresh.Select((x, i) => (x, i))
                                .Where(t => t.x.Class == RuleClass.Owned && !(GenOf(t.x) == target && keep.Contains(t.x.Probe.Name!)))
                                .GroupBy(t => t.x.Probe.Name!, StringComparer.Ordinal);
            foreach (var g in retiring)
            {
                if (ApplyPlanner.NameRemovalSafe(probes, g.Key, (r, i) => fresh[i].Class == RuleClass.Owned))
                    steps.Add(new ApplyStep(ApplyKind.RemoveByName, g.Key, g.First().i, -1));
                else
                    foreach (var t in g) steps.Add(new ApplyStep(ApplyKind.Disable, g.Key, t.i, -1));
            }
            return steps;
        }

        /// <summary>Read back the EFFECTIVE result: for each planned chunk exactly one owned rule with that name in the
        /// requested state, the same normalized address set and the same scope; no other owned rule enabled.</summary>
        private List<IFwRule> VerifyApplied(List<string> names, IReadOnlyList<IReadOnlyList<string>> chunks, RuleScope scope, bool enabled,
                                            char target, bool otherGenerationMayBeOn, List<Entry>? snapshot = null)
        {
            var owned = (snapshot ?? Scan()).Where(x => x.Class == RuleClass.Owned).ToList();
            var problems = new List<string>();
            var intended = new HashSet<IFwRule>(ReferenceEqualityComparer.Instance);
            for (int i = 0; i < names.Count; i++)
            {
                var good = owned.Where(x => x.Probe.Name == names[i] && x.Probe.Enabled == enabled && SameScope(x.Probe, scope)
                                            && AddressesMatch(x.Rule, chunks[i])).ToList();
                if (good.Count == 0) problems.Add(names[i] + " missing or not as written");
                else intended.Add(good[0].Rule);
            }
            // while the new set is built, the OTHER generation is the old set still blocking: allowed then, never after
            int extraOn = owned.Count(x => x.Probe.Enabled == true && !intended.Contains(x.Rule)
                                           && !(otherGenerationMayBeOn && GenOf(x) != target));
            if (extraOn > 0) problems.Add($"{extraOn} other LobbyLock block rule(s) still enabled");
            if (problems.Count > 0)
                throw new InvalidOperationException("Firewall read-back failed: " + string.Join("; ", problems) + ".");
            return intended.ToList();
        }

        /// <summary>Read-back only (no changes), for tests and diagnostics.</summary>
        public void VerifyOnlyForTest(IReadOnlyList<IReadOnlyList<string>> chunks, RuleScope scope, bool enabled, char gen = BlockRuleMatch.GenA) =>
            _ = VerifyApplied(Names(gen, chunks.Count), chunks, scope, enabled, gen, otherGenerationMayBeOn: false);

        private static bool AddressesMatch(IFwRule r, IReadOnlyList<string> chunk)
        {
            try { return AddressSet.SameSet(r.RemoteAddresses, chunk); }
            catch (Exception) { return false; }
        }

        private static NewRuleSpec BlockSpec(string name, IReadOnlyList<string> chunk, RuleScope scope, bool enabled) => new()
        {
            Name = name, Description = BlockDescription, Grouping = Group, Protocol = ProtoUdp, Direction = DirOut, Action = ActionBlock,
            RemoteAddresses = string.Join(",", chunk),
            ApplicationName = string.IsNullOrEmpty(scope.ProgramPath) ? null : scope.ProgramPath,
            LocalPorts = string.IsNullOrEmpty(scope.ProgramPath) ? scope.LocalPorts : null,
            Enabled = enabled,
        };

        /// <summary>Only DISABLING is supported here (pause, exit). Enabling always goes through
        /// <see cref="ApplyBlockRules"/> with the current protected plan, so a stale or excluded rule is never turned
        /// back on (review v0.1.7).</summary>
        public void SetBlockRulesEnabled(bool enabled)
        {
            if (enabled) throw new InvalidOperationException("Enable block rules by applying the current plan.");
            foreach (var x in Scan().Where(x => x.Class == RuleClass.Owned)) x.Rule.Enabled = false;
            var after = Scan();
            int wrong = after.Count(x => x.Class == RuleClass.Owned && x.Probe.Enabled != false);
            if (wrong > 0) throw new InvalidOperationException($"{wrong} LobbyLock block rule(s) did not turn off.");
            if (UnverifiedOurs > 0)
                throw new FirewallVerificationException($"{UnverifiedOurs} rule(s) that may belong to LobbyLock could not be read, so the change is not verified.");
        }

        public void RemoveBlockRules()
        {
            var all = Scan();
            foreach (var st in ApplyPlanner.PlanRemoval(all.Select(x => x.Probe).ToList()))
            {
                if (st.Kind == ApplyKind.RemoveByName) RemoveNameCount(st.Name, all.Count(x => x.Probe.Name == st.Name));
                else if (st.Kind == ApplyKind.Disable) all[st.Index].Rule.Enabled = false;
            }
            var left = Scan().Where(x => x.Class == RuleClass.Owned).ToList();
            int stillOn = left.Count(x => x.Probe.Enabled != false);
            if (stillOn > 0) throw new InvalidOperationException($"{stillOn} LobbyLock block rule(s) could not be removed or turned off.");
            if (left.Count > 0)
                throw new FirewallVerificationException($"{left.Count} LobbyLock block rule(s) could not be removed safely (another rule shares the name or a rule name is unreadable); they were turned off instead.");
            if (UnverifiedOurs > 0)
                throw new FirewallVerificationException($"{UnverifiedOurs} rule(s) that may belong to LobbyLock could not be read, so removal is not verified.");
        }

        public FirewallRuleListing ListRules()
        {
            var all = Scan();
            var list = new List<FirewallRuleInfo>();
            foreach (var x in all)
            {
                bool ours = x.Class is RuleClass.Owned or RuleClass.OursOther || (x.Class == RuleClass.PossibleOurs && x.Probe.Name != null);
                if (!ours) continue;
                var pr = x.Probe;
                string? err = x.Class == RuleClass.PossibleOurs
                    ? "Ownership or settings could not be read; LobbyLock does not change this rule." + (pr.ReadError != null ? " (" + pr.ReadError + ")" : "")
                    : null;
                string? remote = null;
                if (x.Class != RuleClass.PossibleOurs) { try { remote = x.Rule.RemoteAddresses; } catch (Exception ex) { err = ReadErr("RemoteAddresses", ex); } }
                list.Add(new FirewallRuleInfo
                {
                    Name = pr.Name ?? "?",
                    Direction = pr.Direction == DirIn ? "in" : pr.Direction == DirOut ? "out" : "?",
                    Action = pr.Action == ActionAllow ? "allow" : pr.Action == ActionBlock ? "block" : "?",
                    Enabled = pr.Enabled == true,
                    Protocol = pr.Protocol == ProtoUdp ? "UDP" : pr.Protocol == 6 ? "TCP" : pr.Protocol == ProtoAny ? "Any" : pr.Protocol?.ToString() ?? "?",
                    Program = string.IsNullOrEmpty(pr.Application) ? null : pr.Application,
                    LocalPorts = string.IsNullOrEmpty(pr.LocalPorts) || pr.LocalPorts == "*" ? null : pr.LocalPorts,
                    Ranges = string.IsNullOrEmpty(remote) || remote == "*" ? 0 : remote.Split(',').Length,
                    Error = err,
                });
            }
            return new FirewallRuleListing { Rules = list, UnverifiedOurs = UnverifiedOurs, Unreadable = UnreadableRules };
        }

        /// <summary>Inbound allow rule for LobbyLock.exe so the packet monitor sees replies. Never removes or changes a
        /// rule it cannot prove is its own capture rule.</summary>
        public void EnsureCaptureRule(string exePath)
        {
            var all = Scan();
            var same = all.Where(x => x.Probe.Name == CaptureRuleName).ToList();
            if (same.Count > 0)
            {
                if (!same.All(IsCaptureRule))
                    throw new FirewallConflictException("Another rule already uses the packet monitor rule name; nothing was changed.");
                bool Mine(Entry x) => string.Equals(x.Probe.Application, exePath, StringComparison.OrdinalIgnoreCase);
                if (same.Any(x => Mine(x) && x.Probe.Enabled == true))
                {
                    // keep exactly one active: old copies (moved install) are turned off, not left behind
                    foreach (var x in same.Where(x => !Mine(x) && x.Probe.Enabled != false)) x.Rule.Enabled = false;
                }
                else if (ApplyPlanner.NameRemovalSafe(all.Select(x => x.Probe).ToList(), CaptureRuleName, (p, i) => IsCaptureRule(all[i])))
                {
                    RemoveNameCount(CaptureRuleName, same.Count);
                    AddCaptureRule(exePath);
                }
                else
                {
                    // cannot remove safely: fix the verified rule in place
                    var r = same[0].Rule;
                    r.ApplicationName = exePath;
                    r.Enabled = true;
                }
            }
            else AddCaptureRule(exePath);
            // read back: exactly one active verified monitor rule for this exe, no other active copy
            var after = Scan().Where(x => x.Probe.Name == CaptureRuleName).ToList();
            int good = after.Count(x => IsCaptureRule(x) && x.Probe.Enabled == true && string.Equals(x.Probe.Application, exePath, StringComparison.OrdinalIgnoreCase));
            int otherOn = after.Count(x => x.Probe.Enabled != false) - good;
            if (good != 1 || otherOn > 0)
                throw new InvalidOperationException($"Packet monitor rule could not be verified ({good} active for this program, {otherOn} other active).");
        }

        private void AddCaptureRule(string exePath) => _policy.Add(new NewRuleSpec
        {
            Name = CaptureRuleName, Description = CaptureDescription, Grouping = Group, Protocol = ProtoAny,
            Direction = DirIn, Action = ActionAllow, ApplicationName = exePath, Enabled = true,
        });

        /// <summary>--cleanup: removes verified LobbyLock block rules and the verified capture rule. Anything else in
        /// the group, or that may be ours, is left alone and reported as unresolved. Verified afterwards.</summary>
        public CleanupResult RemoveEverything()
        {
            var all = Scan();
            var probes = all.Select(x => x.Probe).ToList();
            bool Authorized(int i) => all[i].Class == RuleClass.Owned || IsCaptureRule(all[i]);
            int before = Enumerable.Range(0, all.Count).Count(Authorized);
            foreach (var g in Enumerable.Range(0, all.Count).Where(Authorized).GroupBy(i => all[i].Probe.Name!))
            {
                if (ApplyPlanner.NameRemovalSafe(probes, g.Key, (p, i) => Authorized(i))) RemoveNameCount(g.Key, g.Count());
                else foreach (var i in g) all[i].Rule.Enabled = false;
            }
            var after = Scan();
            var leftAuth = after.Where(x => x.Class == RuleClass.Owned || IsCaptureRule(x)).ToList();
            if (leftAuth.Any(x => x.Probe.Enabled != false))
                throw new InvalidOperationException($"{leftAuth.Count(x => x.Probe.Enabled != false)} LobbyLock rule(s) could not be removed or turned off.");
            int unresolved = after.Count(x => x.Class == RuleClass.PossibleOurs || (x.Class == RuleClass.OursOther && !IsCaptureRule(x)));
            return new CleanupResult(before - leftAuth.Count, leftAuth.Count, unresolved);
        }
    }
}