using System;
using System.Buffers.Binary;

namespace LobbyLock.Core
{
    public readonly struct UdpPacket
    {
        public UdpPacket(uint src, uint dst, ushort srcPort, ushort dstPort, int payloadLength)
        {
            Src = src; Dst = dst; SrcPort = srcPort; DstPort = dstPort; PayloadLength = payloadLength;
        }
        public uint Src { get; }
        public uint Dst { get; }
        public ushort SrcPort { get; }
        public ushort DstPort { get; }
        public int PayloadLength { get; }
    }

    public static class PacketParser
    {
        /// <summary>Parse an IPv4 datagram (as delivered by a raw socket) carrying UDP. Non-first fragments are rejected.</summary>
        public static bool TryParseIPv4Udp(ReadOnlySpan<byte> buf, out UdpPacket packet)
        {
            packet = default;
            if (buf.Length < 28) return false;
            if (buf[0] >> 4 != 4) return false;
            int ihl = (buf[0] & 0x0F) * 4;
            if (ihl < 20 || buf.Length < ihl + 8) return false;
            if (buf[9] != 17) return false;                                   // UDP
            ushort flagsFrag = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(6, 2));
            if ((flagsFrag & 0x1FFF) != 0) return false;                       // fragment offset > 0
            uint src = BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(12, 4));
            uint dst = BinaryPrimitives.ReadUInt32BigEndian(buf.Slice(16, 4));
            var udp = buf.Slice(ihl);
            ushort sp = BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(0, 2));
            ushort dp = BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(2, 2));
            int ulen = BinaryPrimitives.ReadUInt16BigEndian(udp.Slice(4, 2));
            int payload = Math.Max(0, ulen - 8);
            packet = new UdpPacket(src, dst, sp, dp, payload);
            return true;
        }

        /// <summary>Build a minimal IPv4/UDP datagram (tests and demo mode).</summary>
        public static byte[] Build(uint src, uint dst, ushort sp, ushort dp, int payload)
        {
            var b = new byte[28 + payload];
            b[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), (ushort)b.Length);
            b[8] = 64; b[9] = 17;
            BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(12), src);
            BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(16), dst);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(20), sp);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(22), dp);
            BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(24), (ushort)(8 + payload));
            return b;
        }
    }
}
