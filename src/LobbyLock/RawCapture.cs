using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using LobbyLock.Core;

namespace LobbyLock
{
    /// <summary>Monotonic millisecond clock with sub-ms resolution, shared by capture and controller.</summary>
    internal static class HighResClock
    {
        private static readonly Stopwatch Sw = Stopwatch.StartNew();
        public static long NowMs => Sw.ElapsedTicks * 1000 / Stopwatch.Frequency;
    }

    /// <summary>
    /// Packet monitor built into Windows: one raw IPv4 socket per active adapter with SIO_RCVALL.
    /// No driver is installed. It only reads packet headers; it never injects or alters traffic.
    /// </summary>
    internal sealed class RawCapture : IDisposable
    {
        private readonly Action<long, UdpPacket, Func<uint, bool>> _onPacket;
        private readonly Action<bool, string?, int> _onStatus;
        private readonly CaptureBinder _binder = new();
        private readonly object _gate = new();
        /// <summary>One receiver per address. Alive turns false when its thread exits for any reason, so a dead receiver
        /// is never counted as coverage (review v0.1.9).</summary>
        private sealed class Receiver
        {
            public Socket S = null!;
            public volatile bool Alive = true;
            public volatile bool Closing;
        }
        private readonly List<Receiver> _sockets = new();
        private int LiveReceivers() => _sockets.Count(r => r.Alive);
        private HashSet<uint> _local = new();
        private volatile bool _running;
        private Timer? _rescan;
        private bool _fastRetry;

        public RawCapture(Action<long, UdpPacket, Func<uint, bool>> onPacket, Action<bool, string?, int> onStatus)
        {
            _onPacket = onPacket;
            _onStatus = onStatus;
        }

        public void Start()
        {
            _running = true;
            // timer exists (stopped) before the first bind, so a startup failure schedules the 2 s retry (review v0.1.7)
            _rescan = new Timer(_ => { if (_running) Rebind(); }, null, Timeout.Infinite, Timeout.Infinite);
            Rebind();
            int period = _fastRetry ? 2000 : 10000;
            _rescan.Change(period, period);
        }

        /// <summary>IPv4 addresses to watch. Adapters with a gateway first; if none has one (seen live, #006: a DHCP
        /// renew or adapter reset can drop the gateway for a few seconds) fall back to every up adapter with a usable
        /// IPv4 address. <paramref name="seen"/> describes what was found, for the log.</summary>
        private static List<IPAddress> ActiveAddresses(out string seen, out int unknown)
        {
            unknown = 0;   // up adapters whose properties could not be read: coverage unknown, counted as missing
            var withGw = new List<IPAddress>();
            var fallback = new List<IPAddress>();
            var desc = new List<string>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                // one bad adapter must not abort the whole list (review v0.1.7)
                try
                {
                    if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                    if (nic.OperationalStatus != OperationalStatus.Up) { desc.Add($"{nic.NetworkInterfaceType}/{nic.OperationalStatus}"); continue; }
                    IPInterfaceProperties props;
                    try { props = nic.GetIPProperties(); }
                    catch (Exception ex) { unknown++; desc.Add($"{nic.NetworkInterfaceType}/Up/unreadable ({ex.GetType().Name})"); continue; }
                    bool hasGateway = props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any));
                    var v4 = props.UnicastAddresses.Select(u => u.Address)
                        .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.ToString().StartsWith("169.254.")).ToList();
                    desc.Add($"{nic.NetworkInterfaceType}/Up/{(hasGateway ? "gw" : "no-gw")}/{v4.Count}");
                    if (v4.Count == 0) continue;
                    (hasGateway ? withGw : fallback).AddRange(v4);
                }
                catch (Exception ex) { desc.Add("adapter unreadable (" + ex.GetType().Name + ")"); }
            }
            seen = string.Join(", ", desc);
            return withGw.Count > 0 ? withGw : fallback;
        }

        private static uint ToUint(IPAddress a)
        {
            var b = a.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        private void Report(CaptureReport? r)
        {
            if (r is not CaptureReport rep) return;
            _onStatus(rep.Running, rep.Error, rep.Generation);
            // #006: retry every 2 s while the monitor is down, every 10 s when healthy
            bool fast = !rep.Running || rep.Error != null;   // down or degraded
            if (fast != _fastRetry) { _fastRetry = fast; try { _rescan?.Change(fast ? 2000 : 10000, fast ? 2000 : 10000); } catch (ObjectDisposedException) { } }
        }

        private void Rebind()
        {
            List<IPAddress> addrs;
            string seen;
            string? key;
            string? listErr = null;
            int unknown = 0;
            try { addrs = ActiveAddresses(out seen, out unknown); key = string.Join(",", addrs.Select(a => a.ToString()).OrderBy(x => x)) + (unknown > 0 ? "|?" + unknown : ""); }
            catch (Exception ex) { addrs = new(); seen = ""; key = null; listErr = ex.Message; }
            lock (_gate)
            {
                // the binder reports recovery on an unchanged adapter set after an error, and a new generation
                // whenever sockets are replaced (review v0.1.6)
                var (rebind, report) = _binder.OnScan(key, listErr, LiveReceivers());
                if (!rebind) { Report(report); return; }
                CloseAll();
                if (addrs.Count == 0) { Report(_binder.AfterBind(key!, 0, "No active network adapter with an IPv4 address (seen: " + seen + ").")); return; }
                _local = new HashSet<uint>(addrs.Select(ToUint));
                var errors = new List<string>();
                foreach (var a in addrs)
                {
                    try
                    {
                        var s = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP);
                        s.ReceiveBufferSize = 8 * 1024 * 1024;
                        s.Bind(new IPEndPoint(a, 0));
                        s.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
                        s.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), new byte[4]);
                        var rcv = new Receiver { S = s };
                        var t = new Thread(() => Loop(rcv)) { IsBackground = true, Name = "LobbyLock capture " + a, Priority = ThreadPriority.AboveNormal };
                        _sockets.Add(rcv);
                        t.Start();
                    }
                    catch (Exception ex) { errors.Add(a + ": " + ex.Message); }
                }
                // fewer sockets than addresses = degraded (reported as an error, retried on every scan)
                if (unknown > 0) errors.Add($"{unknown} connected adapter(s) could not be read");
                Report(_binder.AfterBind(key!, _sockets.Count, addrs.Count + unknown, errors.Count > 0 ? string.Join("; ", errors) : null));
            }
        }

        private void Loop(Receiver rcv)
        {
            try { LoopCore(rcv.S); }
            finally
            {
                rcv.Alive = false;
                // an unexpected exit: rescan now instead of waiting up to 10 s
                if (_running && !rcv.Closing) try { _rescan?.Change(0, _fastRetry ? 2000 : 10000); } catch (ObjectDisposedException) { }
            }
        }

        /// <summary>After resume from sleep: rebind and start a new generation.</summary>
        public void ForceRebind()
        {
            lock (_gate) _binder.Invalidate();
            ThreadPool.QueueUserWorkItem(_ => { if (_running) Rebind(); });
        }

        private void LoopCore(Socket s)
        {
            var buf = new byte[65535];
            var local = _local;
            Func<uint, bool> isLocal = ip => local.Contains(ip);
            while (_running)
            {
                int n;
                try { n = s.Receive(buf); }
                catch (ObjectDisposedException) { return; }
                catch (SocketException ex)
                {
                    if (!_running || ex.SocketErrorCode is SocketError.Interrupted or SocketError.OperationAborted or SocketError.NotSocket) return;
                    continue; // e.g. message too long: skip that packet
                }
                long t = HighResClock.NowMs;
                if (PacketParser.TryParseIPv4Udp(buf.AsSpan(0, n), out var p))
                {
                    try { _onPacket(t, p, isLocal); }
                    catch { /* never let one packet kill the monitor */ }
                }
            }
        }

        private void CloseAll()
        {
            foreach (var r in _sockets)
            {
                r.Closing = true;
                try { r.S.Close(); } catch { }
            }
            _sockets.Clear();
        }

        public void Dispose()
        {
            _running = false;
            _rescan?.Dispose();
            lock (_gate) CloseAll();
        }
    }
}
