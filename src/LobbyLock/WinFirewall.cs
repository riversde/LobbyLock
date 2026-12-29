using System;
using System.Collections.Generic;
using LobbyLock.Core;

namespace LobbyLock
{
    /// <summary>
    /// Windows Defender Firewall through its COM API (HNetCfg.FwPolicy2). This file only reads and writes rule
    /// properties: every decision (ownership, preflight, verification, cleanup) is made by <see cref="PolicyFirewall"/>
    /// in Core, which is tested against a fake policy with unreadable rules, ignored writes and duplicates
    /// (review v0.1.7).
    /// </summary>
    internal sealed class WinFirewall : IFirewall
    {
        public const string Group = PolicyFirewall.Group;
        public const string BlockPrefix = PolicyFirewall.BlockPrefix;
        public const string CaptureRuleName = PolicyFirewall.CaptureRuleName;

        private readonly PolicyFirewall _impl = new(new ComPolicy());

        public FirewallStatus GetStatus() => _impl.GetStatus();
        public FirewallRuleListing ListRules() => _impl.ListRules();
        public void ApplyBlockRules(IReadOnlyList<IReadOnlyList<string>> chunks, RuleScope scope, bool enabled, Func<bool>? stillSafe = null) => _impl.ApplyBlockRules(chunks, scope, enabled, stillSafe);
        public void SetBlockRulesEnabled(bool enabled) => _impl.SetBlockRulesEnabled(enabled);
        public void RemoveBlockRules() => _impl.RemoveBlockRules();
        public string? LastApplyNote => _impl.LastApplyNote;

        /// <summary>Allow inbound packets to LobbyLock.exe so the raw-socket monitor also sees replies.</summary>
        public static void EnsureCaptureRule(string exePath) => new PolicyFirewall(new ComPolicy()).EnsureCaptureRule(exePath);

        /// <summary>--cleanup.</summary>
        public static CleanupResult RemoveEverything() => new PolicyFirewall(new ComPolicy()).RemoveEverything();

        // ------------------------------------------------------------------ COM adapter (no decisions)

        private sealed class ComPolicy : IFwPolicy
        {
            private static dynamic Policy()
            {
                var t = Type.GetTypeFromProgID("HNetCfg.FwPolicy2") ?? throw new InvalidOperationException("Windows Firewall COM API not available.");
                return Activator.CreateInstance(t) ?? throw new InvalidOperationException("Cannot open Windows Firewall policy.");
            }

            public IReadOnlyList<IFwRule> Snapshot()
            {
                var list = new List<IFwRule>();
                dynamic rules = Policy().Rules;
                foreach (dynamic r in rules) list.Add(new ComRule((object)r));
                return list;
            }

            public void Add(NewRuleSpec s)
            {
                var t = Type.GetTypeFromProgID("HNetCfg.FWRule") ?? throw new InvalidOperationException("Windows Firewall rule type not available.");
                dynamic rule = Activator.CreateInstance(t) ?? throw new InvalidOperationException("Cannot create a firewall rule.");
                rule.Name = s.Name;
                rule.Description = s.Description;
                rule.Grouping = s.Grouping;
                rule.Protocol = s.Protocol;            // before ports: ports exist only for TCP/UDP
                rule.Direction = s.Direction;
                rule.Action = s.Action;
                if (s.RemoteAddresses != null) rule.RemoteAddresses = s.RemoteAddresses;
                if (s.ApplicationName != null) rule.ApplicationName = s.ApplicationName;
                if (s.LocalPorts != null) rule.LocalPorts = s.LocalPorts;
                rule.Profiles = 0x7FFFFFFF;            // all profiles
                rule.InterfaceTypes = "All";
                rule.Enabled = s.Enabled;
                Policy().Rules.Add(rule);
            }

            public void RemoveByName(string name) => Policy().Rules.Remove(name);

            public bool FirewallOnForActiveProfiles()
            {
                object p = Policy();
                int current = (int)p.GetType().InvokeMember("CurrentProfileTypes", System.Reflection.BindingFlags.GetProperty, null, p, null)!;
                foreach (int bit in new[] { 1, 2, 4 })
                    if ((current & bit) != 0 && p.GetType().InvokeMember("FirewallEnabled", System.Reflection.BindingFlags.GetProperty, null, p, new object[] { bit }) is bool b && !b)
                        return false;
                return true;
            }
        }

        /// <summary>One COM rule. Getters throw when Windows cannot read the property; PolicyFirewall handles that.</summary>
        private sealed class ComRule : IFwRule
        {
            private readonly dynamic _r;
            public ComRule(object r) { _r = r; }
            public string? Name => (string?)_r.Name;
            public string? Grouping => (string?)_r.Grouping;
            public int Direction => (int)_r.Direction;
            public int Action => (int)_r.Action;
            public int Protocol => (int)_r.Protocol;
            public bool Enabled { get => (bool)_r.Enabled; set => _r.Enabled = value; }
            public string? ApplicationName { get => (string?)_r.ApplicationName; set => _r.ApplicationName = value; }
            public string? LocalPorts { get => (string?)_r.LocalPorts; set => _r.LocalPorts = value; }
            public string? RemoteAddresses { get => (string?)_r.RemoteAddresses; set => _r.RemoteAddresses = value; }
        }
    }
}
