using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using LobbyLock.Core;

namespace LobbyLock
{
    /// <summary>
    /// Finds the running game and its UDP ports WITHOUT opening a handle to the game process
    /// (anti-cheat friendly): process list + image path via NtQuerySystemInformation(SystemProcessIdInformation),
    /// ports via the IP Helper UDP owner table.
    /// </summary>
    internal sealed class GameDetector : IGameDetector
    {
        /// <summary>Throws <see cref="GameScanFailedException"/> when a lookup failed and no name found the game:
        /// a failed enumeration is "unknown", never "not running" (review v0.1.6).</summary>
        public GameInfo? Detect(IReadOnlyList<string> processNames) =>
            GameDetection.Detect(processNames, ListPids, (name, pid) => new GameInfo
            {
                Pid = pid,
                Name = name + ".exe",
                Path = ImagePath(pid),
                UdpPorts = UdpPortsOf(pid),
            });

        private static int[] ListPids(string name)
        {
            var procs = Process.GetProcessesByName(name);
            try { return procs.Select(p => p.Id).ToArray(); }
            finally { foreach (var p in procs) p.Dispose(); }
        }

        // ------------------------------------------------------------ UDP owner table

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool sort, int af, int tableClass, uint reserved);

        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int UDP_TABLE_OWNER_PID = 1;

        /// <summary>UDP ports owned by pid, from the IPv4 AND IPv6 tables (games often bind dual-stack sockets,
        /// which appear only in the IPv6 table; seen live: COD's IPv4 table was empty).</summary>
        internal static ushort[] UdpPortsOf(int pid)
        {
            var all = new SortedSet<ushort>(PortsFrom(pid, AF_INET));
            all.UnionWith(PortsFrom(pid, AF_INET6));
            var arr = new ushort[all.Count];
            all.CopyTo(arr);
            return arr;
        }

        private static ushort[] PortsFrom(int pid, int af)
        {
            // MIB_UDPROW_OWNER_PID: addr(4) port(4) pid(4) = 12 bytes
            // MIB_UDP6ROW_OWNER_PID: addr(16) scope(4) port(4) pid(4) = 28 bytes
            int rowSize = af == AF_INET ? 12 : 28, portOff = af == AF_INET ? 4 : 20, pidOff = af == AF_INET ? 8 : 24;
            int size = 0;
            GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, UDP_TABLE_OWNER_PID, 0);
            for (int attempt = 0; attempt < 3; attempt++)
            {
                size += 4096;
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint rc = GetExtendedUdpTable(buf, ref size, false, af, UDP_TABLE_OWNER_PID, 0);
                    if (rc == 122) continue; // ERROR_INSUFFICIENT_BUFFER: table grew
                    if (rc != 0) return Array.Empty<ushort>();
                    int count = Marshal.ReadInt32(buf);
                    var ports = new SortedSet<ushort>();
                    for (int i = 0; i < count; i++)
                    {
                        IntPtr row = buf + 4 + i * rowSize;
                        int owner = Marshal.ReadInt32(row + pidOff);
                        if (owner != pid) continue;
                        uint raw = (uint)Marshal.ReadInt32(row + portOff);
                        ushort port = (ushort)(((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF));
                        ports.Add(port);
                    }
                    var arr = new ushort[ports.Count];
                    ports.CopyTo(arr);
                    return arr;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
            return Array.Empty<ushort>();
        }

        // ------------------------------------------------------------ image path without a process handle

        [StructLayout(LayoutKind.Sequential)]
        private struct UNICODE_STRING
        {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SYSTEM_PROCESS_ID_INFORMATION
        {
            public IntPtr ProcessId;
            public UNICODE_STRING ImageName;
        }

        [DllImport("ntdll.dll")]
        private static extern int NtQuerySystemInformation(int infoClass, ref SYSTEM_PROCESS_ID_INFORMATION info, int length, out int returnLength);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint QueryDosDevice(string deviceName, StringBuilder target, int max);

        private const int SystemProcessIdInformation = 88;

        internal static string? ImagePath(int pid)
        {
            const int cap = 2048; // bytes
            IntPtr buf = Marshal.AllocHGlobal(cap);
            try
            {
                var info = new SYSTEM_PROCESS_ID_INFORMATION
                {
                    ProcessId = (IntPtr)pid,
                    ImageName = new UNICODE_STRING { Length = 0, MaximumLength = cap, Buffer = buf },
                };
                int status = NtQuerySystemInformation(SystemProcessIdInformation, ref info, Marshal.SizeOf<SYSTEM_PROCESS_ID_INFORMATION>(), out _);
                if (status != 0 || info.ImageName.Length == 0) return null;
                var nt = Marshal.PtrToStringUni(buf, info.ImageName.Length / 2);
                return NtToDos(nt);
            }
            catch { return null; }
            finally { Marshal.FreeHGlobal(buf); }
        }

        /// <summary>"\Device\HarddiskVolume3\Games\cod.exe" -> "D:\Games\cod.exe".</summary>
        private static string? NtToDos(string nt)
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                var letter = drive.Name.TrimEnd('\\');
                var sb = new StringBuilder(512);
                if (QueryDosDevice(letter, sb, sb.Capacity) == 0) continue;
                var dev = sb.ToString();
                if (nt.StartsWith(dev + "\\", StringComparison.OrdinalIgnoreCase))
                    return letter + nt.Substring(dev.Length);
            }
            return null;
        }
    }
}
