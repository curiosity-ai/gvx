// C# twin of oracle/bench_nftables_test.go: nftables evaluation of a
// realistic input chain (protocol and port compares, a verdict map lookup,
// a masked address compare, a mark check, and counters).
using System.Buffers.Binary;
using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Nftables;
using Gvx.Tcpip.Stack;
using Chain = Gvx.Tcpip.Nftables.Chain;
using Rule = Gvx.Tcpip.Nftables.Rule;
using Table = Gvx.Tcpip.Nftables.Table;

namespace Gvx.Benchmarks;

/// <summary>Netlink attribute encoders of the oracle (nftNla and friends).</summary>
internal static class NftEnc
{
    public static byte[] Nla(int t, ReadOnlySpan<byte> payload)
    {
        int l = 4 + payload.Length;
        var b = new byte[(l + 3) & ~3];
        BinaryPrimitives.WriteUInt16LittleEndian(b, (ushort)l);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(2), (ushort)t);
        payload.CopyTo(b.AsSpan(4));
        return b;
    }

    public static byte[] Cat(params byte[][] parts) => parts.SelectMany(p => p).ToArray();

    public static byte[] Str(int t, string s) => Nla(t, [.. System.Text.Encoding.UTF8.GetBytes(s), 0]);

    public static byte[] U32(int t, uint v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, v);
        return Nla(t, b);
    }

    public static byte[] U64(int t, ulong v)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(b, v);
        return Nla(t, b);
    }

    public static byte[] Nest(int t, params byte[][] parts) => Nla(t | Linux.NLA_F_NESTED, Cat(parts));

    public static byte[] Data(byte[] b) => Nla(Linux.NFTA_DATA_VALUE, b);

    public static byte[] Verdict(int code) => Nest(Linux.NFTA_DATA_VERDICT, U32(Linux.NFTA_VERDICT_CODE, (uint)code));

    public static byte[] Expr(string name, params byte[][] data) =>
        Nest(Linux.NFTA_LIST_ELEM, Str(Linux.NFTA_EXPR_NAME, name), Nest(Linux.NFTA_EXPR_DATA, data));

    public static byte[] Imm(int code) => Expr("immediate", U32(Linux.NFTA_IMMEDIATE_DREG, Linux.NFT_REG_VERDICT), Nest(Linux.NFTA_IMMEDIATE_DATA, Verdict(code)));

    public static byte[] Cmp(int op, int reg, byte[] data) =>
        Expr("cmp", U32(Linux.NFTA_CMP_SREG, (uint)reg), U32(Linux.NFTA_CMP_OP, (uint)op), Nest(Linux.NFTA_CMP_DATA, Data(data)));

    public static byte[] Payload(int b, uint off, uint len, int dreg) =>
        Expr("payload", U32(Linux.NFTA_PAYLOAD_DREG, (uint)dreg), U32(Linux.NFTA_PAYLOAD_BASE, (uint)b), U32(Linux.NFTA_PAYLOAD_OFFSET, off), U32(Linux.NFTA_PAYLOAD_LEN, len));

    public static byte[] Meta(int key, int dreg) => Expr("meta", U32(Linux.NFTA_META_KEY, (uint)key), U32(Linux.NFTA_META_DREG, (uint)dreg));

    public static byte[] Bitwise(int sreg, int dreg, uint len, byte[] mask, byte[] xor) =>
        Expr("bitwise", U32(Linux.NFTA_BITWISE_SREG, (uint)sreg), U32(Linux.NFTA_BITWISE_DREG, (uint)dreg), U32(Linux.NFTA_BITWISE_LEN, len),
            Nest(Linux.NFTA_BITWISE_MASK, Data(mask)), Nest(Linux.NFTA_BITWISE_XOR, Data(xor)));

    public static byte[] Counter() => Expr("counter", U64(Linux.NFTA_COUNTER_BYTES, 0), U64(Linux.NFTA_COUNTER_PACKETS, 0));

    public static byte[] Lookup(string set, int sreg, int dreg) =>
        Expr("lookup", Str(Linux.NFTA_LOOKUP_SET, set), U32(Linux.NFTA_LOOKUP_SREG, (uint)sreg), U32(Linux.NFTA_LOOKUP_DREG, (uint)dreg));
}

[Config(typeof(PortConfig))]
public class NftablesBench
{
    private NFTables _nf = null!;
    private PacketBuffer _pkt = null!;

    /// <summary>nftBenchRules in the Go benchmark.</summary>
    internal static byte[][] Rules()
    {
        const int r0 = Linux.NFT_REG32_00, r1 = Linux.NFT_REG32_01, r2 = Linux.NFT_REG32_02, r3 = Linux.NFT_REG32_03;
        const int nh = Linux.NFT_PAYLOAD_NETWORK_HEADER, th = Linux.NFT_PAYLOAD_TRANSPORT_HEADER;
        return
        [
            NftEnc.Cat(NftEnc.Meta(Linux.NFT_META_L4PROTO, r0), NftEnc.Cmp(Linux.NFT_CMP_EQ, r0, [6]), NftEnc.Payload(th, 2, 2, r1),
                NftEnc.Cmp(Linux.NFT_CMP_EQ, r1, [0, 22]), NftEnc.Imm(Linux.NF_ACCEPT)),
            NftEnc.Cat(NftEnc.Payload(nh, 12, 4, r0), NftEnc.Lookup("blocklist", r0, Linux.NFT_REG_VERDICT)),
            NftEnc.Cat(NftEnc.Payload(th, 2, 2, r0), NftEnc.Cmp(Linux.NFT_CMP_EQ, r0, [0, 80]), NftEnc.Imm(Linux.NF_ACCEPT)),
            NftEnc.Cat(NftEnc.Payload(th, 2, 2, r0), NftEnc.Cmp(Linux.NFT_CMP_EQ, r0, [1, 187]), NftEnc.Imm(Linux.NF_ACCEPT)),
            NftEnc.Cat(NftEnc.Payload(nh, 16, 4, r2), NftEnc.Bitwise(r2, r2, 4, [255, 255, 255, 0], [0, 0, 0, 0]), NftEnc.Cmp(Linux.NFT_CMP_EQ, r2, [10, 0, 0, 0]), NftEnc.Counter()),
            NftEnc.Cat(NftEnc.Meta(Linux.NFT_META_MARK, r3), NftEnc.Cmp(Linux.NFT_CMP_NEQ, r3, [0, 0, 0, 0]), NftEnc.Imm(Linux.NF_ACCEPT)),
            NftEnc.Cat(NftEnc.Payload(th, 2, 2, r0), NftEnc.Cmp(Linux.NFT_CMP_GTE, r0, [0x1f, 0x40]), NftEnc.Cmp(Linux.NFT_CMP_LTE, r0, [0x23, 0x27]), NftEnc.Counter()),
        ];
    }

    private static Dictionary<ushort, BytesView> Attrs(byte[] b)
    {
        NftAttrs.NfParse(new AttrsView(b), out Dictionary<ushort, BytesView> m);
        return m;
    }

    /// <summary>The state of nftBenchState: the chain and a TCP SYN to port 8080.</summary>
    internal static (NFTables Nf, PacketBuffer Pkt) State()
    {
        var nf = NFTables.NewNFTables(null, ManualClock.NewManualClock(), new Rand.RNG(new MemoryStream(new byte[1 << 16])));
        Check(nf.AddTable(AddressFamily.IP, "filter", false, out Table? tab));
        Check(nf.AddChainToTable(tab!, "input",
            BaseChainInfo.NewBaseChainInfo(BaseChainType.BaseChainTypeFilter, NFHook.NFInput, Priority.NewIntPriority(0), "", false),
            "", false, 0, null, Linux.NF_DROP, out Chain? ch));
        var ms = new MessageSet(0, 1);
        byte[] setAttrs = NftEnc.Cat(NftEnc.Str(Linux.NFTA_SET_TABLE, "filter"), NftEnc.Str(Linux.NFTA_SET_NAME, "blocklist"), NftEnc.U32(Linux.NFTA_SET_ID, 1),
            NftEnc.U32(Linux.NFTA_SET_KEY_TYPE, 7), NftEnc.U32(Linux.NFTA_SET_KEY_LEN, 4), NftEnc.U32(Linux.NFTA_SET_FLAGS, Linux.NFT_SET_MAP),
            NftEnc.U32(Linux.NFTA_SET_DATA_TYPE, Linux.NFT_DATA_VERDICT));
        Check(nf.NewSet(Attrs(setAttrs), AddressFamily.IP, Linux.NLM_F_CREATE, ms));
        var list = new List<byte[]>();
        for (int i = 0; i < 100; i++)
        {
            list.Add(NftEnc.Nest(Linux.NFTA_LIST_ELEM, NftEnc.Nest(Linux.NFTA_SET_ELEM_KEY, NftEnc.Data([172, 16, (byte)(i / 256), (byte)i])),
                NftEnc.Nest(Linux.NFTA_SET_ELEM_DATA, NftEnc.Verdict(Linux.NF_DROP))));
        }
        byte[] elems = NftEnc.Cat(NftEnc.Str(Linux.NFTA_SET_ELEM_LIST_TABLE, "filter"), NftEnc.Str(Linux.NFTA_SET_ELEM_LIST_SET, "blocklist"),
            NftEnc.Nest(Linux.NFTA_SET_ELEM_LIST_ELEMENTS, [.. list]));
        Check(nf.NewSetElements(new AttrsView(elems), AddressFamily.IP, 0, ms));
        foreach (byte[] rb in Rules())
        {
            Check(NFTables.ParseNestedExprs(new AttrsView(rb), 128, out List<ExprInfo>? infos));
            var r = new Rule();
            foreach (ExprInfo info in infos!)
            {
                Check(r.AddOpFromExprInfo(nf, tab!, info));
            }
            Check(ch!.RegisterRule(r, -1));
        }
        return (nf, TcpPacket());
    }

    private static void Check(Syserr.AnnotatedError? err)
    {
        if (err is not null)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    // nftTCP4(40000, 8080, SYN, 2): IPv4 10.0.0.2 -> 10.0.0.1 with a TCP header and "hello".
    private static PacketBuffer TcpPacket()
    {
        byte[] pl = "hello"u8.ToArray();
        var nh = new byte[Header.IPv4MinimumSize];
        new IPv4(nh).Encode(new IPv4Fields
        {
            TOS = 0x10,
            TotalLength = (ushort)(Header.IPv4MinimumSize + Header.TCPMinimumSize + pl.Length),
            ID = 0x1234,
            TTL = 64,
            Protocol = 6,
            SrcAddr = Address.AddrFrom4(10, 0, 0, 2),
            DstAddr = Address.AddrFrom4(10, 0, 0, 1),
        });
        var th = new byte[Header.TCPMinimumSize];
        BinaryPrimitives.WriteUInt16BigEndian(th, 40000);
        BinaryPrimitives.WriteUInt16BigEndian(th.AsSpan(2), 8080);
        th[12] = 5 << 4;
        th[13] = 0x02;
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData([.. nh, .. th, .. pl]) });
        pkt.NetworkHeader().Consume(nh.Length, out _);
        pkt.NetworkProtocolNumber = Header.IPv4ProtocolNumber;
        pkt.TransportHeader().Consume(th.Length, out _);
        pkt.TransportProtocolNumber = Header.TCPProtocolNumber;
        pkt.InputNICID = (NICID)2;
        return pkt;
    }

    [GlobalSetup]
    public void Setup()
    {
        (_nf, _pkt) = State();
        Check(_nf.EvaluateHook(AddressFamily.IP, NFHook.NFInput, _pkt, null, 0, out Verdict v));
        if (v.Code != Linux.NF_DROP)
        {
            throw new InvalidOperationException($"verdict {v.Code}");
        }
    }

    [GlobalCleanup]
    public void Cleanup() => _pkt.DecRef();

    [Benchmark(Description = "NftablesEvaluate")]
    public uint Evaluate()
    {
        _nf.EvaluateHook(AddressFamily.IP, NFHook.NFInput, _pkt, null, 0, out Verdict v);
        return v.Code;
    }
}
