// Port of pkg/sentry/socket/netstack/ethtool_xplat.go: SIOCETHTOOL with
// per-link offload features that follow Linux's feature rules.

using System.Buffers.Binary;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using InetPkg = Gvx.Sentry.Inet.Inet;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>The user buffer of an ethtool request (Go: ethtoolUserBuffer).</summary>
internal interface IEthtoolUserBuffer
{
    Errno CopyIn(int off, Span<byte> dst);

    Errno CopyOut(int off, ReadOnlySpan<byte> src);
}

/// <summary>The offload features of one link (Go: linkFeatures).</summary>
internal sealed class LinkFeatures
{
    public ulong Hw;
    public ulong Wanted;
    public ulong Active;

    public void Update() => Active = Ethtool.FixFeatures((Active & ~Hw) | Wanted);

    public bool WantMask(ulong mask, bool on)
    {
        mask &= Hw;
        if (mask == 0)
        {
            return false;
        }
        if (on)
        {
            Wanted |= mask;
        }
        else
        {
            Wanted &= ~mask;
        }
        Update();
        return true;
    }

    public uint Flags()
    {
        uint v = 0;
        foreach (var (flag, feature) in Ethtool.LegacyFlagMap)
        {
            if ((Active & feature) != 0)
            {
                v |= flag;
            }
        }
        return v;
    }
}

internal static class Ethtool
{
    public const uint GSET = 0x01;
    public const uint GDRVINFO = 0x03;
    public const uint GMSGLVL = 0x07;
    public const uint GLINK = 0x0a;
    public const uint GCOALESCE = 0x0e;
    public const uint GRINGPARAM = 0x10;
    public const uint GPAUSEPARAM = 0x12;
    public const uint GRXCSUM = 0x14;
    public const uint SRXCSUM = 0x15;
    public const uint GTXCSUM = 0x16;
    public const uint STXCSUM = 0x17;
    public const uint GSG = 0x18;
    public const uint SSG = 0x19;
    public const uint GSTRINGS = 0x1b;
    public const uint GSTATS = 0x1d;
    public const uint GTSO = 0x1e;
    public const uint STSO = 0x1f;
    public const uint GPERMADDR = 0x20;
    public const uint GUFO = 0x21;
    public const uint GGSO = 0x23;
    public const uint SGSO = 0x24;
    public const uint GFLAGS = 0x25;
    public const uint SFLAGS = 0x26;
    public const uint GPFLAGS = 0x27;
    public const uint GRXFH = 0x29;
    public const uint GGRO = 0x2b;
    public const uint SGRO = 0x2c;
    public const uint GRXRINGS = 0x2d;
    public const uint GRXCLSRLCNT = 0x2e;
    public const uint GRXCLSRULE = 0x2f;
    public const uint GRXCLSRLALL = 0x30;
    public const uint GSSETINFO = 0x37;
    public const uint GRXFHINDIR = 0x38;
    public const uint GFEATURES = 0x3a;
    public const uint SFEATURES = 0x3b;
    public const uint GCHANNELS = 0x3c;
    public const uint GETTSINFO = 0x41;
    public const uint GEEE = 0x44;
    public const uint GRSSH = 0x46;
    public const uint GTUNABLE = 0x48;
    public const uint GPHYSTATS = 0x4a;
    public const uint GLINKSETS = 0x4c;
    public const uint GFECPARAM = 0x50;

    private const int EthSSFeatures = 4;
    private const int FUnsupported = 1 << 0;
    private const int FWish = 1 << 1;
    private const uint EthFlagTxVlan = 1 << 7;
    private const uint EthFlagRxVlan = 1 << 8;
    private const uint EthFlagLRO = 1 << 15;
    private const uint EthFlagNtuple = 1 << 27;
    private const uint EthFlagRxHash = 1 << 28;

    private const int EthGStringLen = 32;
    private const int DrvinfoSize = 196;
    private const int CmdSize = 44;
    private const int LinkSetSize = 48;
    private const int TSInfoSize = 44;
    private const int BlockSize = 16;
    private const int SetBlockSize = 8;
    private const int SSetInfoSize = 16;
    private const int LinkModeMaskWords = 4;

    private const uint SpeedUnknown = 0xffffffff;
    private const byte DuplexFull = 0x01;
    private const byte DuplexUnknown = 0xff;
    private const byte PortTP = 0x00;
    private const byte PortOther = 0xff;

    // Feature bits, in the order of Linux's netdev_features.h.
    private const int BitSG = 0, BitIPCsum = 1, BitHWCsum = 3, BitIPv6Csum = 4, BitHighDMA = 5, BitFraglist = 6,
        BitVlanCtagTX = 7, BitVlanCtagRX = 8, BitVlanCtagFilter = 9, BitVlanChallenged = 10, BitGSO = 11, BitLLTX = 12,
        BitNetnsLocal = 13, BitGRO = 14, BitLRO = 15, BitTSO = 16, BitGSORobust = 17, BitTSOECN = 18, BitTSOMangleID = 19,
        BitTSO6 = 20, BitFSO = 21, BitGSOGRE = 22, BitGSOGRECsum = 23, BitGSOIPXIP4 = 24, BitGSOIPXIP6 = 25,
        BitGSOUDPTunnel = 26, BitGSOUDPTunnelCsum = 27, BitGSOPartial = 28, BitGSOTunnelRemcsum = 29, BitGSOSCTP = 30,
        BitGSOESP = 31, BitGSOUDP = 32, BitGSOUDPL4 = 33, BitGSOFraglist = 34, BitFCoECRC = 35, BitSCTPCRC = 36,
        BitFCoEMTU = 37, BitNtuple = 38, BitRXHash = 39, BitRXCsum = 40, BitNocacheCopy = 41, BitLoopback = 42,
        BitRXFCS = 43, BitRXAll = 44, BitVlanStagTX = 45, BitVlanStagRX = 46, BitVlanStagFilter = 47,
        BitL2FwdOffload = 48, BitHWTC = 49, BitHWESP = 50, BitHWESPTxCsum = 51, BitRXUDPTunnelPort = 52,
        BitHWTLSTX = 53, BitHWTLSRX = 54, BitGROHW = 55, BitHWTLSRecord = 56, BitGROFraglist = 57, BitHWMacsec = 58,
        BitGROUDPFwd = 59, BitHWHSRTagIns = 60, BitHWHSRTagRm = 61, BitHWHSRFwd = 62, BitHWHSRDup = 63;

    private const int FeatureCount = 64;
    private const int FeatureWords = (FeatureCount + 31) / 32;

    private static readonly string[] s_featureNames = BuildFeatureNames();

    private static string[] BuildFeatureNames()
    {
        var n = new string[FeatureCount];
        Array.Fill(n, "");
        n[BitSG] = "tx-scatter-gather";
        n[BitIPCsum] = "tx-checksum-ipv4";
        n[BitHWCsum] = "tx-checksum-ip-generic";
        n[BitIPv6Csum] = "tx-checksum-ipv6";
        n[BitHighDMA] = "highdma";
        n[BitFraglist] = "tx-scatter-gather-fraglist";
        n[BitVlanCtagTX] = "tx-vlan-hw-insert";
        n[BitVlanCtagRX] = "rx-vlan-hw-parse";
        n[BitVlanCtagFilter] = "rx-vlan-filter";
        n[BitVlanChallenged] = "vlan-challenged";
        n[BitGSO] = "tx-generic-segmentation";
        n[BitLLTX] = "tx-lockless";
        n[BitNetnsLocal] = "netns-local";
        n[BitGRO] = "rx-gro";
        n[BitLRO] = "rx-lro";
        n[BitTSO] = "tx-tcp-segmentation";
        n[BitGSORobust] = "tx-gso-robust";
        n[BitTSOECN] = "tx-tcp-ecn-segmentation";
        n[BitTSOMangleID] = "tx-tcp-mangleid-segmentation";
        n[BitTSO6] = "tx-tcp6-segmentation";
        n[BitFSO] = "tx-fcoe-segmentation";
        n[BitGSOGRE] = "tx-gre-segmentation";
        n[BitGSOGRECsum] = "tx-gre-csum-segmentation";
        n[BitGSOIPXIP4] = "tx-ipxip4-segmentation";
        n[BitGSOIPXIP6] = "tx-ipxip6-segmentation";
        n[BitGSOUDPTunnel] = "tx-udp_tnl-segmentation";
        n[BitGSOUDPTunnelCsum] = "tx-udp_tnl-csum-segmentation";
        n[BitGSOPartial] = "tx-gso-partial";
        n[BitGSOTunnelRemcsum] = "tx-tunnel-remcsum-segmentation";
        n[BitGSOSCTP] = "tx-sctp-segmentation";
        n[BitGSOESP] = "tx-esp-segmentation";
        n[BitGSOUDPL4] = "tx-udp-segmentation";
        n[BitGSOFraglist] = "tx-gso-list";
        n[BitFCoECRC] = "tx-checksum-fcoe-crc";
        n[BitSCTPCRC] = "tx-checksum-sctp";
        n[BitFCoEMTU] = "fcoe-mtu";
        n[BitNtuple] = "rx-ntuple-filter";
        n[BitRXHash] = "rx-hashing";
        n[BitRXCsum] = "rx-checksum";
        n[BitNocacheCopy] = "tx-nocache-copy";
        n[BitLoopback] = "loopback";
        n[BitRXFCS] = "rx-fcs";
        n[BitRXAll] = "rx-all";
        n[BitVlanStagTX] = "tx-vlan-stag-hw-insert";
        n[BitVlanStagRX] = "rx-vlan-stag-hw-parse";
        n[BitVlanStagFilter] = "rx-vlan-stag-filter";
        n[BitL2FwdOffload] = "l2-fwd-offload";
        n[BitHWTC] = "hw-tc-offload";
        n[BitHWESP] = "esp-hw-offload";
        n[BitHWESPTxCsum] = "esp-tx-csum-hw-offload";
        n[BitRXUDPTunnelPort] = "rx-udp_tunnel-port-offload";
        n[BitHWTLSTX] = "tls-hw-tx-offload";
        n[BitHWTLSRX] = "tls-hw-rx-offload";
        n[BitGROHW] = "rx-gro-hw";
        n[BitHWTLSRecord] = "tls-hw-record";
        n[BitGROFraglist] = "rx-gro-list";
        n[BitHWMacsec] = "macsec-hw-offload";
        n[BitGROUDPFwd] = "rx-udp-gro-forwarding";
        n[BitHWHSRTagIns] = "hsr-tag-ins-offload";
        n[BitHWHSRTagRm] = "hsr-tag-rm-offload";
        n[BitHWHSRFwd] = "hsr-fwd-offload";
        n[BitHWHSRDup] = "hsr-dup-offload";
        return n;
    }

    private static ulong F(params ReadOnlySpan<int> bits)
    {
        ulong m = 0;
        foreach (int b in bits)
        {
            m |= 1UL << b;
        }
        return m;
    }

    private static readonly ulong s_csumMask = F(BitIPCsum, BitIPv6Csum, BitHWCsum);
    private static readonly ulong s_allTSO = F(BitTSO, BitTSO6, BitTSOECN, BitTSOMangleID);
    private static readonly ulong s_gsoSoftware = s_allTSO | F(BitGSOSCTP, BitGSOUDPL4, BitGSOFraglist);
    private static readonly ulong s_gsoEncapAll = F(BitGSOGRE, BitGSOGRECsum, BitGSOUDPTunnel, BitGSOUDPTunnelCsum, BitGSOIPXIP4, BitGSOIPXIP6);
    private static readonly ulong s_softFeatures = F(BitGSO, BitGRO);
    private static readonly ulong s_neverChange = F(BitVlanChallenged, BitLLTX, BitNetnsLocal);

    // (1<<featureCount - 1): Go's untyped constant has every feature bit set.
    private static readonly ulong s_ethtoolBits = ulong.MaxValue & ~s_neverChange;
    private static readonly ulong s_vlanHWAll = F(BitVlanCtagTX, BitVlanCtagRX, BitVlanStagTX, BitVlanStagRX);
    private static readonly ulong s_legacyTxCsum = s_csumMask | F(BitFCoECRC, BitSCTPCRC);

    internal static readonly (uint Flag, ulong Feature)[] LegacyFlagMap =
    [
        (EthFlagTxVlan, F(BitVlanCtagTX)),
        (EthFlagRxVlan, F(BitVlanCtagRX)),
        (EthFlagLRO, F(BitLRO)),
        (EthFlagNtuple, F(BitNtuple)),
        (EthFlagRxHash, F(BitRXHash)),
    ];

    /// <summary>Applies Linux's feature dependencies (Go: fixFeatures).</summary>
    internal static ulong FixFeatures(ulong f)
    {
        if ((f & F(BitHWCsum)) != 0 && (f & F(BitIPCsum, BitIPv6Csum)) != 0)
        {
            f &= ~F(BitIPCsum, BitIPv6Csum);
        }
        if ((f & F(BitSG)) != 0 && (f & s_csumMask) == 0)
        {
            f &= ~F(BitSG);
        }
        if ((f & s_allTSO) != 0 && (f & F(BitSG)) == 0)
        {
            f &= ~s_allTSO;
        }
        if ((f & s_allTSO) == F(BitTSOECN))
        {
            f &= ~F(BitTSOECN);
        }
        if ((f & F(BitGSO)) != 0 && (f & F(BitSG)) == 0)
        {
            f &= ~F(BitGSO);
        }
        if ((f & F(BitGSOUDPL4)) != 0 && (f & F(BitHWCsum)) == 0 && (f & F(BitIPCsum, BitIPv6Csum)) != F(BitIPCsum, BitIPv6Csum))
        {
            f &= ~F(BitGSOUDPL4);
        }
        if ((f & F(BitRXCsum)) == 0)
        {
            f &= ~F(BitGROHW, BitHWTLSRX);
        }
        if ((f & F(BitRXFCS)) != 0)
        {
            f &= ~F(BitLRO, BitGROHW);
        }
        return f;
    }

    internal sealed class Settings(uint speed, byte duplex, byte port)
    {
        public readonly uint Speed = speed;
        public readonly byte Duplex = duplex;
        public readonly byte Port = port;
    }

    internal sealed class Profile
    {
        public string Driver = "", Version = "", BusInfo = "";
        public ulong Features, Hw;
        public Settings? Settings;
        public bool OwnAddress;
        public bool CarrierAlways;
    }

    internal static Profile ProfileOf(string kind, bool loopback)
    {
        if (loopback)
        {
            return new Profile
            {
                Features = F(BitSG, BitFraglist, BitHWCsum, BitRXCsum, BitSCTPCRC, BitHighDMA, BitLLTX, BitNetnsLocal, BitVlanChallenged, BitLoopback) | s_gsoSoftware,
                Hw = s_gsoSoftware,
                CarrierAlways = true,
            };
        }
        switch (kind)
        {
            case "veth":
            {
                ulong veth = F(BitSG, BitFraglist, BitHWCsum, BitRXCsum, BitSCTPCRC, BitHighDMA) | s_gsoSoftware | s_gsoEncapAll | s_vlanHWAll;
                return new Profile
                {
                    Driver = "veth",
                    Version = "1",
                    Features = veth | F(BitLLTX),
                    Hw = veth,
                    Settings = new Settings(10000, DuplexFull, PortTP),
                };
            }
            case "bridge":
            {
                ulong common = F(BitSG, BitFraglist, BitHighDMA, BitHWCsum);
                return new Profile
                {
                    Driver = "bridge",
                    Version = "2.3",
                    Features = common | F(BitLLTX, BitNetnsLocal, BitVlanCtagTX, BitVlanStagTX) | s_gsoSoftware | s_gsoEncapAll,
                    Hw = common | F(BitVlanCtagTX, BitVlanStagTX),
                    Settings = new Settings(SpeedUnknown, DuplexUnknown, PortOther),
                };
            }
            case "vxlan":
            {
                ulong hw = F(BitSG, BitHWCsum, BitRXCsum) | s_gsoSoftware;
                return new Profile { Driver = "vxlan", Version = "0.1", Features = hw | F(BitLLTX), Hw = hw, CarrierAlways = true };
            }
            case "wireguard":
            {
                ulong hw = F(BitHWCsum, BitRXCsum, BitSG, BitGSO, BitHighDMA) | s_gsoSoftware;
                return new Profile { Features = hw | F(BitLLTX), Hw = hw, CarrierAlways = true };
            }
            default:
            {
                ulong hw = F(BitSG, BitHWCsum, BitRXCsum, BitHighDMA) | s_gsoSoftware;
                return new Profile
                {
                    Driver = "virtio_net",
                    Version = "1.0.0",
                    BusInfo = "virtio0",
                    Features = hw,
                    Hw = hw,
                    OwnAddress = true,
                    Settings = new Settings(SpeedUnknown, DuplexUnknown, PortOther),
                };
            }
        }
    }

    internal static LinkFeatures NewLinkFeatures(Profile p, bool loopback)
    {
        ulong hw = p.Hw | s_softFeatures;
        ulong features = p.Features | s_softFeatures;
        var l = new LinkFeatures { Wanted = features & hw };
        if (!loopback)
        {
            hw |= F(BitNocacheCopy);
        }
        if ((hw & F(BitTSO)) != 0)
        {
            hw |= F(BitTSOMangleID);
        }
        l.Hw = hw;
        l.Active = FixFeatures(features);
        return l;
    }

    private static readonly HashSet<uint> s_readOnly =
    [
        GSET, GDRVINFO, GMSGLVL, GLINK, GCOALESCE, GRINGPARAM, GPAUSEPARAM, GRXCSUM, GTXCSUM, GSG, GSSETINFO,
        GSTRINGS, GSTATS, GPHYSTATS, GTSO, GPERMADDR, GUFO, GGSO, GGRO, GFLAGS, GPFLAGS, GRXFH, GRXRINGS,
        GRXCLSRLCNT, GRXCLSRULE, GRXCLSRLALL, GRXFHINDIR, GRSSH, GFEATURES, GCHANNELS, GETTSINFO, GEEE,
        GTUNABLE, GLINKSETS, GFECPARAM,
    ];

    internal static bool ReadOnly(uint cmd) => s_readOnly.Contains(cmd);

    internal static uint BoolToUint32(bool b) => b ? 1u : 0u;

    internal static ulong LegacyMask(uint cmd) => cmd switch
    {
        GTXCSUM or STXCSUM => s_legacyTxCsum,
        GRXCSUM or SRXCSUM => F(BitRXCsum),
        GSG or SSG => F(BitSG),
        GTSO or STSO => s_allTSO,
        GGSO or SGSO => F(BitGSO),
        GGRO or SGRO => F(BitGRO),
        _ => 0,
    };

    internal static Errno PutValue(IEthtoolUserBuffer u, uint cmd, uint data)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(b, cmd);
        BinaryPrimitives.WriteUInt32LittleEndian(b[4..], data);
        return u.CopyOut(0, b);
    }

    internal static Errno SetOne(IEthtoolUserBuffer u, LinkFeatures l, uint cmd)
    {
        Span<byte> b = stackalloc byte[8];
        Errno err = u.CopyIn(0, b);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return l.WantMask(LegacyMask(cmd), BinaryPrimitives.ReadUInt32LittleEndian(b[4..]) != 0) ? Errno.NOERRNO : Errno.EOPNOTSUPP;
    }

    private static void PutString(Span<byte> dst, string s)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        b.AsSpan(0, Math.Min(b.Length, dst.Length)).CopyTo(dst);
    }

    internal static Errno GetDrvinfo(IEthtoolUserBuffer u, Profile p)
    {
        var b = new byte[DrvinfoSize];
        BinaryPrimitives.WriteUInt32LittleEndian(b, GDRVINFO);
        PutString(b.AsSpan(4, 32), p.Driver);
        PutString(b.AsSpan(36, 32), p.Version);
        PutString(b.AsSpan(100, 32), p.BusInfo);
        return u.CopyOut(0, b);
    }

    internal static Errno GetSettings(IEthtoolUserBuffer u, Profile p)
    {
        if (p.Settings is null)
        {
            return Errno.EOPNOTSUPP;
        }
        var b = new byte[CmdSize];
        BinaryPrimitives.WriteUInt32LittleEndian(b, GSET);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(12), (ushort)p.Settings.Speed);
        b[14] = p.Settings.Duplex;
        b[15] = p.Settings.Port;
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(32), (ushort)(p.Settings.Speed >> 16));
        return u.CopyOut(0, b);
    }

    internal static Errno GetLinkSettings(IEthtoolUserBuffer u, Profile p)
    {
        if (p.Settings is null)
        {
            return Errno.EOPNOTSUPP;
        }
        Span<byte> req = stackalloc byte[LinkSetSize];
        Errno err = u.CopyIn(0, req);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var b = new byte[LinkSetSize + 3 * LinkModeMaskWords * 4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, GLINKSETS);
        if ((sbyte)req[15] != LinkModeMaskWords)
        {
            b[15] = 0x100 - LinkModeMaskWords;
            return u.CopyOut(0, b.AsSpan(0, LinkSetSize));
        }
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), p.Settings.Speed);
        b[8] = p.Settings.Duplex;
        b[9] = p.Settings.Port;
        b[15] = LinkModeMaskWords;
        return u.CopyOut(0, b);
    }

    internal static Errno GetFeatures(IEthtoolUserBuffer u, LinkFeatures l)
    {
        Span<byte> hdr = stackalloc byte[8];
        Errno err = u.CopyIn(0, hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint blocks = Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(hdr[4..]), FeatureWords);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr, GFEATURES);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[4..], FeatureWords);
        err = u.CopyOut(0, hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var o = new byte[(int)blocks * BlockSize];
        for (int i = 0; i < (int)blocks; i++)
        {
            int shift = 32 * i;
            Span<byte> blk = o.AsSpan(i * BlockSize);
            BinaryPrimitives.WriteUInt32LittleEndian(blk, (uint)(l.Hw >> shift));
            BinaryPrimitives.WriteUInt32LittleEndian(blk[4..], (uint)(l.Wanted >> shift));
            BinaryPrimitives.WriteUInt32LittleEndian(blk[8..], (uint)(l.Active >> shift));
            BinaryPrimitives.WriteUInt32LittleEndian(blk[12..], (uint)(s_neverChange >> shift));
        }
        return u.CopyOut(hdr.Length, o);
    }

    internal static Errno SetFeatures(IEthtoolUserBuffer u, LinkFeatures l, out long ret)
    {
        ret = 0;
        Span<byte> hdr = stackalloc byte[8];
        Errno err = u.CopyIn(0, hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(hdr[4..]) != FeatureWords)
        {
            return Errno.EINVAL;
        }
        var raw = new byte[FeatureWords * SetBlockSize];
        err = u.CopyIn(hdr.Length, raw);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong valid = 0, wanted = 0;
        for (int i = 0; i < FeatureWords; i++)
        {
            valid |= (ulong)BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(i * SetBlockSize)) << (32 * i);
            wanted |= (ulong)BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(i * SetBlockSize + 4)) << (32 * i);
        }
        if ((valid & ~s_ethtoolBits) != 0)
        {
            return Errno.EINVAL;
        }
        if ((valid & ~l.Hw) != 0)
        {
            valid &= l.Hw;
            ret |= FUnsupported;
        }
        l.Wanted = (l.Wanted & ~valid) | (wanted & valid);
        l.Update();
        if (((l.Wanted ^ l.Active) & valid) != 0)
        {
            ret |= FWish;
        }
        return Errno.NOERRNO;
    }

    internal static Errno SetFlags(IEthtoolUserBuffer u, LinkFeatures l)
    {
        Span<byte> b = stackalloc byte[8];
        Errno err = u.CopyIn(0, b);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint data = BinaryPrimitives.ReadUInt32LittleEndian(b[4..]);
        uint all = 0;
        ulong allFeatures = 0, features = 0;
        foreach (var (flag, feature) in LegacyFlagMap)
        {
            all |= flag;
            allFeatures |= feature;
            if ((data & flag) != 0)
            {
                features |= feature;
            }
        }
        if ((data & ~all) != 0)
        {
            return Errno.EINVAL;
        }
        ulong changed = (features ^ l.Active) & allFeatures;
        if ((changed & ~l.Hw) != 0)
        {
            return (changed & l.Hw) != 0 ? Errno.EINVAL : Errno.EOPNOTSUPP;
        }
        l.Wanted = (l.Wanted & ~changed) | (features & changed);
        l.Update();
        return Errno.NOERRNO;
    }

    internal static Errno GetSSetInfo(IEthtoolUserBuffer u)
    {
        Span<byte> hdr = stackalloc byte[SSetInfoSize];
        Errno err = u.CopyIn(0, hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong mask = BinaryPrimitives.ReadUInt64LittleEndian(hdr[8..]);
        if (mask == 0)
        {
            return Errno.NOERRNO;
        }
        ulong have = 0;
        bool counts = false;
        if ((mask & (1UL << EthSSFeatures)) != 0)
        {
            have |= 1UL << EthSSFeatures;
            counts = true;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(hdr, GSSETINFO);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[4..], 0);
        BinaryPrimitives.WriteUInt64LittleEndian(hdr[8..], have);
        err = u.CopyOut(0, hdr);
        if (err != Errno.NOERRNO || !counts)
        {
            return err;
        }
        Span<byte> c = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(c, FeatureCount);
        return u.CopyOut(hdr.Length, c);
    }

    internal static Errno GetStrings(IEthtoolUserBuffer u)
    {
        Span<byte> hdr = stackalloc byte[12];
        Errno err = u.CopyIn(0, hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(hdr[4..]) != EthSSFeatures)
        {
            return Errno.EOPNOTSUPP;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[8..], FeatureCount);
        err = u.CopyOut(0, hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var o = new byte[FeatureCount * EthGStringLen];
        for (int i = 0; i < FeatureCount; i++)
        {
            PutString(o.AsSpan(i * EthGStringLen, EthGStringLen), s_featureNames[i]);
        }
        return u.CopyOut(hdr.Length, o);
    }

    internal static Errno GetPermAddr(IEthtoolUserBuffer u, in NICInfo info, Profile p)
    {
        Span<byte> hdr = stackalloc byte[8];
        Errno err = u.CopyIn(0, hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int addrLen = info.LinkAddress.Length;
        if ((int)BinaryPrimitives.ReadUInt32LittleEndian(hdr[4..]) < addrLen)
        {
            // Go: errors.New(errno.Errno(525), "buffer too small"), ETOOSMALL.
            return (Errno)525;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(hdr, GPERMADDR);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr[4..], (uint)addrLen);
        err = u.CopyOut(0, hdr);
        if (err != Errno.NOERRNO || addrLen == 0)
        {
            return err;
        }
        var perm = new byte[addrLen];
        if (p.OwnAddress)
        {
            info.LinkAddress.AsSpan().CopyTo(perm);
        }
        return u.CopyOut(hdr.Length, perm);
    }

    internal static Errno GetTSInfo(IEthtoolUserBuffer u)
    {
        const uint rxSoftware = 1 << 3, txSoftware = 1 << 1, software = 1 << 4;
        var b = new byte[TSInfoSize];
        BinaryPrimitives.WriteUInt32LittleEndian(b, GETTSINFO);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), rxSoftware | txSoftware | software);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), 0xffffffff);
        return u.CopyOut(0, b);
    }
}

internal sealed class TaskEthtoolBuffer(KTask t, Addr addr) : IEthtoolUserBuffer
{
    public Errno CopyIn(int off, Span<byte> dst) => t.CopyInBytes(addr + (ulong)off, dst, out _);

    public Errno CopyOut(int off, ReadOnlySpan<byte> src) => t.CopyOutBytes(addr + (ulong)off, src, out _);
}

public sealed partial class Stack
{
    private readonly Lock _offloadsMu = new();
    private Dictionary<NICID, LinkFeatures>? _offloads;

    // Preconditions: _offloadsMu is held.
    private LinkFeatures LinkFeaturesLocked(NICID id, in NICInfo info)
    {
        if (_offloads is not null)
        {
            foreach (NICID other in _offloads.Keys.ToArray())
            {
                if (!TcpipStack.SingleNICInfo(other, out _))
                {
                    _offloads.Remove(other);
                }
            }
            if (_offloads.TryGetValue(id, out LinkFeatures? l0))
            {
                return l0;
            }
        }
        _offloads ??= [];
        LinkFeatures l = Ethtool.NewLinkFeatures(Ethtool.ProfileOf(info.Kind ?? "", info.Flags.Loopback), info.Flags.Loopback);
        _offloads[id] = l;
        return l;
    }

    private void DropLinkFeatures(NICID id)
    {
        lock (_offloadsMu)
        {
            _offloads?.Remove(id);
        }
    }

    private void MoveLinkFeatures(NICID id, Stack dst, NICID newID)
    {
        LinkFeatures? l;
        lock (_offloadsMu)
        {
            if (_offloads is null || !_offloads.Remove(id, out l))
            {
                return;
            }
        }
        lock (dst._offloadsMu)
        {
            dst._offloads ??= [];
            dst._offloads[newID] = l;
        }
    }

    /// <summary>Implements SIOCETHTOOL (Go: ethtoolIoctl).</summary>
    internal static Errno EthtoolIoctl(IContext ctx, KTask t, Addr ifrAddr, out ulong ret)
    {
        ret = 0;
        var ifr = default(IFReq);
        Errno err = t.CopyInBytes(ifrAddr, Marshaller.AsBytes(ref ifr), out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (InetPkg.StackFromContext(ctx) is not Stack stk)
        {
            return Errno.ENODEV;
        }
        var data = new Addr(BinaryPrimitives.ReadUInt64LittleEndian(ifr.Data));
        bool admin = t.NetworkNamespace()!.HasCapability(ctx, Linux.CAP_NET_ADMIN);
        err = stk.EthtoolCmd(Encoding.UTF8.GetString(ifr.Name().Span), admin, new TaskEthtoolBuffer(t, data), out long r);
        ret = (ulong)r;
        return err;
    }

    internal Errno EthtoolCmd(string name, bool admin, IEthtoolUserBuffer u, out long ret)
    {
        ret = 0;
        NICID id = 0;
        NICInfo info = default;
        bool ok = false;
        foreach (var (nid, ni) in TcpipStack.NICInfo())
        {
            if (ni.Name == name)
            {
                (id, info, ok) = (nid, ni, true);
                break;
            }
        }
        if (!ok)
        {
            return Errno.ENODEV;
        }
        Span<byte> cmdBuf = stackalloc byte[4];
        Errno err = u.CopyIn(0, cmdBuf);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint cmd = BinaryPrimitives.ReadUInt32LittleEndian(cmdBuf);
        if (!Ethtool.ReadOnly(cmd) && !admin)
        {
            return Errno.EPERM;
        }
        lock (_offloadsMu)
        {
            LinkFeatures l = LinkFeaturesLocked(id, info);
            Ethtool.Profile profile = Ethtool.ProfileOf(info.Kind ?? "", info.Flags.Loopback);
            switch (cmd)
            {
                case Ethtool.GDRVINFO:
                    return Ethtool.GetDrvinfo(u, profile);
                case Ethtool.GLINK:
                    return Ethtool.PutValue(u, cmd, Ethtool.BoolToUint32(info.Flags.Running || profile.CarrierAlways));
                case Ethtool.GSET:
                    return Ethtool.GetSettings(u, profile);
                case Ethtool.GLINKSETS:
                    return Ethtool.GetLinkSettings(u, profile);
                case Ethtool.GFEATURES:
                    return Ethtool.GetFeatures(u, l);
                case Ethtool.SFEATURES:
                    return Ethtool.SetFeatures(u, l, out ret);
                case Ethtool.GSSETINFO:
                    return Ethtool.GetSSetInfo(u);
                case Ethtool.GSTRINGS:
                    return Ethtool.GetStrings(u);
                case Ethtool.GFLAGS:
                    return Ethtool.PutValue(u, cmd, l.Flags());
                case Ethtool.SFLAGS:
                    return Ethtool.SetFlags(u, l);
                case Ethtool.GPERMADDR:
                    return Ethtool.GetPermAddr(u, info, profile);
                case Ethtool.GETTSINFO:
                    return Ethtool.GetTSInfo(u);
                case Ethtool.GTXCSUM:
                case Ethtool.GRXCSUM:
                case Ethtool.GSG:
                case Ethtool.GTSO:
                case Ethtool.GGSO:
                case Ethtool.GGRO:
                    return Ethtool.PutValue(u, cmd, Ethtool.BoolToUint32((l.Active & Ethtool.LegacyMask(cmd)) != 0));
                case Ethtool.STXCSUM:
                case Ethtool.SRXCSUM:
                case Ethtool.SSG:
                case Ethtool.STSO:
                case Ethtool.SGSO:
                case Ethtool.SGRO:
                    return Ethtool.SetOne(u, l, cmd);
                default:
                    return Errno.EOPNOTSUPP;
            }
        }
    }
}
