// Port of pkg/sentry/socket/netlink/netfilter/ipset_xplat.go: the ipset
// subsystem of NETLINK_NETFILTER (NFNL_SUBSYS_IPSET), over the per-stack set
// registry of pkg/ipset (Gvx.Ipset). Set names and strings decode as UTF-8,
// as in Gvx.Ipset. parseElement walks the attributes in ascending type order, one of the
// orders Go's map iteration can take.

using System.Buffers.Binary;
using System.Text;
using Gvx.Abi;
using Gvx.Ipset;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using IpsetAddr = Gvx.Ipset.Addr;
using IpsetPkg = Gvx.Ipset.Ipset;
using IpsetRegistry = Gvx.Ipset.Registry;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using NetlinkPkg = Gvx.Sentry.Socket.Netlink.Netlink;
using NetlinkSocket = Gvx.Sentry.Socket.Netlink.Socket;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netlink.Netfilter;

public sealed partial class Protocol
{
    private const int IpsetCmdProtocol = 1, IpsetCmdCreate = 2, IpsetCmdDestroy = 3, IpsetCmdFlush = 4, IpsetCmdRename = 5,
        IpsetCmdSwap = 6, IpsetCmdList = 7, IpsetCmdSave = 8, IpsetCmdAdd = 9, IpsetCmdDel = 10, IpsetCmdTest = 11,
        IpsetCmdHeader = 12, IpsetCmdType = 13, IpsetCmdGetByName = 14, IpsetCmdGetByIndex = 15, IpsetMsgMax = 16;

    private const ushort IpsetAttrProtocol = 1, IpsetAttrSetname = 2, IpsetAttrTypename = 3, IpsetAttrSetname2 = 3,
        IpsetAttrRevision = 4, IpsetAttrFamily = 5, IpsetAttrFlags = 6, IpsetAttrData = 7, IpsetAttrADT = 8,
        IpsetAttrLineno = 9, IpsetAttrRevMin = 10, IpsetAttrIndex = 11, IpsetAttrCmdMax = 11, IpsetAttrProtoMin = 10,
        IpsetAttrIPAddrV4 = 1, IpsetAttrIPAddrV6 = 2, IpsetAttrIPAddrMax = 2;

    private const ushort IpsetAttrIP = 1, IpsetAttrIPTo = 2, IpsetAttrCIDR = 3, IpsetAttrPort = 4, IpsetAttrPortTo = 5,
        IpsetAttrTimeout = 6, IpsetAttrProto = 7, IpsetAttrCadtFlags = 8, IpsetAttrMark = 10, IpsetAttrMarkmask = 11,
        IpsetAttrBitmask = 12, IpsetAttrInitval = 17, IpsetAttrHashsize = 18, IpsetAttrMaxelem = 19,
        IpsetAttrNetmask = 20, IpsetAttrBucketsize = 21, IpsetAttrResize = 22, IpsetAttrSize = 23, IpsetAttrElements = 24,
        IpsetAttrReferences = 25, IpsetAttrMemsize = 26, IpsetAttrCreateMax = 26;

    private const ushort IpsetAttrEther = 17, IpsetAttrName = 18, IpsetAttrNameRef = 19, IpsetAttrIP2 = 20,
        IpsetAttrCIDR2 = 21, IpsetAttrIP2To = 22, IpsetAttrIface = 23, IpsetAttrBytes = 24, IpsetAttrPackets = 25,
        IpsetAttrComment = 26, IpsetAttrSkbMark = 27, IpsetAttrSkbPrio = 28, IpsetAttrSkbQueue = 29, IpsetAttrADTMax = 30;

    private const ushort NlaFNested = 1 << 15, NlaFNetByteorder = 1 << 14;
    private const int IpsetMaxNameLen = 32;

    // A result that means the request already answered with an error.
    private const int CodeAnswered = -1 << 20;

    private const int ErrnoInval = 22, ErrnoNotSupported = 95, ErrnoNoEnt = 2;

    private enum AttrKind : byte
    {
        Unspec,
        U8,
        U16,
        U32,
        U64,
        String,
        Nested,
        Binary,
    }

    private readonly record struct AttrPolicy(AttrKind Kind, int MaxLen = 0);

    private static readonly Dictionary<ushort, AttrPolicy> s_cmdPolicy = new()
    {
        [IpsetAttrProtocol] = new(AttrKind.U8),
        [IpsetAttrSetname] = new(AttrKind.String, IpsetMaxNameLen - 1),
        [IpsetAttrTypename] = new(AttrKind.String, IpsetMaxNameLen - 1),
        [IpsetAttrRevision] = new(AttrKind.U8),
        [IpsetAttrFamily] = new(AttrKind.U8),
        [IpsetAttrFlags] = new(AttrKind.U32),
        [IpsetAttrData] = new(AttrKind.Nested),
        [IpsetAttrADT] = new(AttrKind.Nested),
        [IpsetAttrLineno] = new(AttrKind.U32),
        [IpsetAttrIndex] = new(AttrKind.U16),
    };

    private static readonly Dictionary<ushort, AttrPolicy> s_createPolicy = new()
    {
        [IpsetAttrPort] = new(AttrKind.U16),
        [IpsetAttrPortTo] = new(AttrKind.U16),
        [IpsetAttrTimeout] = new(AttrKind.U32),
        [IpsetAttrCadtFlags] = new(AttrKind.U32),
        [IpsetAttrMarkmask] = new(AttrKind.U32),
        [IpsetAttrBitmask] = new(AttrKind.Nested),
        [IpsetAttrInitval] = new(AttrKind.U32),
        [IpsetAttrHashsize] = new(AttrKind.U32),
        [IpsetAttrMaxelem] = new(AttrKind.U32),
        [IpsetAttrNetmask] = new(AttrKind.U8),
        [IpsetAttrBucketsize] = new(AttrKind.U8),
        [IpsetAttrResize] = new(AttrKind.U8),
        [IpsetAttrSize] = new(AttrKind.U32),
    };

    private static readonly Dictionary<ushort, AttrPolicy> s_adtPolicy = new()
    {
        [IpsetAttrIP] = new(AttrKind.Nested),
        [IpsetAttrIPTo] = new(AttrKind.Nested),
        [IpsetAttrCIDR] = new(AttrKind.U8),
        [IpsetAttrPort] = new(AttrKind.U16),
        [IpsetAttrPortTo] = new(AttrKind.U16),
        [IpsetAttrTimeout] = new(AttrKind.U32),
        [IpsetAttrProto] = new(AttrKind.U8),
        [IpsetAttrCadtFlags] = new(AttrKind.U32),
        [IpsetAttrLineno] = new(AttrKind.U32),
        [IpsetAttrMark] = new(AttrKind.U32),
        [IpsetAttrEther] = new(AttrKind.Binary),
        [IpsetAttrName] = new(AttrKind.String, IpsetMaxNameLen),
        [IpsetAttrNameRef] = new(AttrKind.String, IpsetMaxNameLen),
        [IpsetAttrIP2] = new(AttrKind.Nested),
        [IpsetAttrCIDR2] = new(AttrKind.U8),
        [IpsetAttrIP2To] = new(AttrKind.Nested),
        [IpsetAttrIface] = new(AttrKind.String, 15),
        [IpsetAttrBytes] = new(AttrKind.U64),
        [IpsetAttrPackets] = new(AttrKind.U64),
        [IpsetAttrComment] = new(AttrKind.String, IpsetPkg.MaxCommentSize),
        [IpsetAttrSkbMark] = new(AttrKind.U64),
        [IpsetAttrSkbPrio] = new(AttrKind.U32),
        [IpsetAttrSkbQueue] = new(AttrKind.U16),
    };

    private static readonly Dictionary<ushort, AttrPolicy> s_ipAddrPolicy = new()
    {
        [IpsetAttrIPAddrV4] = new(AttrKind.U32),
        [IpsetAttrIPAddrV6] = new(AttrKind.Binary),
    };

    // Go: ipsetAttr. Offset is the position of the value in the message.
    private readonly record struct IpsetAttr(ReadOnlyMemory<byte> Value, ushort Flags, int Offset)
    {
        public bool NetOrder => (Flags & NlaFNetByteorder) != 0;

        public byte U8() => Value.Span[0];

        public ushort Be16() => BinaryPrimitives.ReadUInt16BigEndian(Value.Span);

        public uint Be32() => BinaryPrimitives.ReadUInt32BigEndian(Value.Span);

        public ulong Be64() => BinaryPrimitives.ReadUInt64BigEndian(Value.Span);

        // The bytes up to the first NUL.
        public string Str()
        {
            ReadOnlySpan<byte> v = Value.Span;
            int end = v.IndexOf((byte)0);
            return Encoding.UTF8.GetString(end < 0 ? v : v[..end]);
        }
    }

    // Go: parseIPSetAttrs. Types above maxType are skipped; a later attribute
    // replaces an earlier one of its type.
    private static Dictionary<ushort, IpsetAttr>? ParseIPSetAttrs(ReadOnlyMemory<byte> b, int baseOffset, ushort maxType, Dictionary<ushort, AttrPolicy> policy)
    {
        var attrs = new Dictionary<ushort, IpsetAttr>();
        int pos = 0;
        while (b.Length - pos >= Linux.NetlinkAttrHeaderSize)
        {
            int l = BinaryPrimitives.ReadUInt16LittleEndian(b.Span[pos..]);
            ushort typ = BinaryPrimitives.ReadUInt16LittleEndian(b.Span[(pos + 2)..]);
            if (l < Linux.NetlinkAttrHeaderSize || l > b.Length - pos)
            {
                return null;
            }
            ushort flags = (ushort)(typ & (NlaFNested | NlaFNetByteorder));
            typ &= unchecked((ushort)~(NlaFNested | NlaFNetByteorder));
            ReadOnlyMemory<byte> value = b[(pos + Linux.NetlinkAttrHeaderSize)..(pos + l)];
            if (typ <= maxType)
            {
                if (policy.TryGetValue(typ, out AttrPolicy p) && !ValidAttr(p, value.Span))
                {
                    return null;
                }
                attrs[typ] = new IpsetAttr(value, flags, baseOffset + pos + Linux.NetlinkAttrHeaderSize);
            }
            pos += (l + Linux.NLA_ALIGNTO - 1) & ~(Linux.NLA_ALIGNTO - 1);
        }
        return attrs;
    }

    // Go: validAttr.
    private static bool ValidAttr(AttrPolicy p, ReadOnlySpan<byte> v)
    {
        switch (p.Kind)
        {
            case AttrKind.U8:
                return v.Length >= 1;
            case AttrKind.U16:
                return v.Length >= 2;
            case AttrKind.U32:
                return v.Length >= 4;
            case AttrKind.U64:
                return v.Length >= 8;
            case AttrKind.String:
                {
                    // A NUL byte must end the string within the length limit.
                    int window = v.Length;
                    if (p.MaxLen > 0)
                    {
                        window = Math.Min(window, p.MaxLen + 1);
                    }
                    return window > 0 && v[..window].IndexOf((byte)0) >= 0;
                }
            default:
                return true;
        }
    }

    // Go: attrBuilder.
    private sealed class AttrBuilder
    {
        public readonly List<byte> B = [];

        public void Put(ushort typ, ReadOnlySpan<byte> data)
        {
            Span<byte> h = stackalloc byte[4];
            BinaryPrimitives.WriteUInt16LittleEndian(h, (ushort)(Linux.NetlinkAttrHeaderSize + data.Length));
            BinaryPrimitives.WriteUInt16LittleEndian(h[2..], typ);
            B.AddRange(h);
            B.AddRange(data);
            while (B.Count % Linux.NLA_ALIGNTO != 0)
            {
                B.Add(0);
            }
        }

        public void U8(ushort typ, byte v) => Put(typ, [v]);

        public void Str(ushort typ, string s)
        {
            byte[] b = new byte[Encoding.UTF8.GetByteCount(s) + 1];
            Encoding.UTF8.GetBytes(s, b);
            Put(typ, b);
        }

        public void Net16(ushort typ, ushort v)
        {
            Span<byte> b = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(b, v);
            Put((ushort)(typ | NlaFNetByteorder), b);
        }

        public void Net32(ushort typ, uint v)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(b, v);
            Put((ushort)(typ | NlaFNetByteorder), b);
        }

        public void Net64(ushort typ, ulong v)
        {
            Span<byte> b = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(b, v);
            Put((ushort)(typ | NlaFNetByteorder), b);
        }

        public int StartNest(ushort typ)
        {
            int start = B.Count;
            ushort t = (ushort)(typ | NlaFNested);
            B.AddRange([0, 0, (byte)t, (byte)(t >> 8)]);
            return start;
        }

        public void EndNest(int start)
        {
            ushort l = (ushort)(B.Count - start);
            B[start] = (byte)l;
            B[start + 1] = (byte)(l >> 8);
        }

        public void IPAddr(ushort typ, byte family, IpsetAddr addr)
        {
            int n = StartNest(typ);
            byte[] a = addr.ToArray();
            if (family == IpsetPkg.FamilyIPv6)
            {
                Put(IpsetAttrIPAddrV6 | NlaFNetByteorder, a);
            }
            else
            {
                Put(IpsetAttrIPAddrV4 | NlaFNetByteorder, a.AsSpan(0, 4));
            }
            EndNest(n);
        }
    }

    // Go: processIPSet.
    private static SysErr? ProcessIPSet(IContext ctx, NetlinkSocket s, Message msg, MessageSet ms)
    {
        var stk = ((NetstackStack)s.Stack()!).TcpipStack;
        IpsetRegistry reg = IpsetRegistry.ForStack(stk, IpsetRegistry.ModuleFor(KernelT.KernelFromContext(ctx)));
        return ServeIPSet(reg, s, msg, ms);
    }

    // Go: ipsetRequest.
    private sealed class IpsetRequest(IpsetRegistry reg, NetlinkSocket? dumps, Message msg, MessageSet ms)
    {
        public readonly IpsetRegistry Reg = reg;
        public readonly NetlinkSocket? Dumps = dumps;
        public readonly Message Msg = msg;
        public readonly MessageSet Ms = ms;
        public readonly NetlinkMessageHeader Hdr = msg.Header();
        public Dictionary<ushort, IpsetAttr> Attrs = [];

        // Go: fail. The error goes into the reply; the result is null.
        public SysErr? Fail(int errno)
        {
            FailWith(errno, Msg.Buffer().Span, false);
            return null;
        }

        public void FailWith(int errno, ReadOnlySpan<byte> request, bool uncapped)
        {
            if (!uncapped && Dumps is not null)
            {
                Dumps.DumpErrorRaw(request, Ms, errno);
                return;
            }
            NetlinkPkg.DumpErrorUncappedRaw(request, Ms, errno);
        }

        public bool ProtocolFailed() => !Attrs.TryGetValue(IpsetAttrProtocol, out IpsetAttr a) || a.U8() != IpsetPkg.ProtocolVersion;

        public bool ProtocolMinFailed() => !Attrs.TryGetValue(IpsetAttrProtocol, out IpsetAttr a) || a.U8() < IpsetPkg.ProtocolVersionMin;

        public uint ExistFlag() => (Hdr.Flags & Linux.NLM_F_EXCL) != 0 ? 0 : IpsetPkg.FlagExist;

        public bool SetName(out string name)
        {
            if (!Attrs.TryGetValue(IpsetAttrSetname, out IpsetAttr a))
            {
                name = "";
                return false;
            }
            name = a.Str();
            return true;
        }

        public void Reply(int cmd, AttrBuilder attrs)
        {
            Message m = Ms.AddMessage(new NetlinkMessageHeader { Type = (ushort)((Linux.NFNL_SUBSYS_IPSET << 8) | cmd) });
            m.Put(new NetFilterGenMsg { Family = AfInet, Version = Linux.NFNETLINK_V0 });
            m.Put(new OptBytes([.. attrs.B]));
        }
    }

    // Go: codeOf.
    private static int CodeOf(IpsetError? err) => err is null ? 0 : -err.Code;

    // Go: serveIPSet.
    private static SysErr? ServeIPSet(IpsetRegistry reg, NetlinkSocket? dumps, Message msg, MessageSet ms)
    {
        var r = new IpsetRequest(reg, dumps, msg, ms);
        int cmd = r.Hdr.NetFilterMsgType().Value;
        if (cmd >= IpsetMsgMax)
        {
            return r.Fail(ErrnoInval);
        }
        NetFilterGenMsg gen = default;
        if (!msg.GetData(ref gen, out AttrsView view))
        {
            return null;
        }
        int offset = msg.Buffer().Length - view.Bytes.Length;
        if (ParseIPSetAttrs(view.Bytes, offset, IpsetAttrCmdMax, s_cmdPolicy) is not { } attrs)
        {
            return r.Fail(ErrnoInval);
        }
        r.Attrs = attrs;
        int code = cmd switch
        {
            IpsetCmdProtocol => IpsetProtocol(r),
            IpsetCmdCreate => IpsetCreate(r),
            IpsetCmdDestroy => IpsetDestroy(r),
            IpsetCmdFlush => IpsetFlush(r),
            IpsetCmdRename => IpsetRename(r),
            IpsetCmdSwap => IpsetSwap(r),
            IpsetCmdList or IpsetCmdSave => IpsetList(r),
            IpsetCmdAdd => IpsetAdt(r, Adt.AdtAdd),
            IpsetCmdDel => IpsetAdt(r, Adt.AdtDel),
            IpsetCmdTest => IpsetTest(r),
            IpsetCmdHeader => IpsetHeader(r),
            IpsetCmdType => IpsetTypeInfo(r),
            IpsetCmdGetByName => IpsetGetByName(r),
            IpsetCmdGetByIndex => IpsetGetByIndex(r),
            _ => -ErrnoNotSupported,
        };
        if (code == CodeAnswered)
        {
            return null;
        }
        if (code != 0)
        {
            return r.Fail(-code);
        }
        return null;
    }

    private static int IpsetProtocol(IpsetRequest r)
    {
        if (!r.Attrs.ContainsKey(IpsetAttrProtocol))
        {
            return -IpsetPkg.ErrProtocol;
        }
        var a = new AttrBuilder();
        a.U8(IpsetAttrProtocol, IpsetPkg.ProtocolVersion);
        a.U8(IpsetAttrProtoMin, IpsetPkg.ProtocolVersionMin);
        r.Reply(IpsetCmdProtocol, a);
        return 0;
    }

    private static int IpsetDestroy(IpsetRequest r)
    {
        if (r.ProtocolMinFailed())
        {
            return -IpsetPkg.ErrProtocol;
        }
        bool ok = r.SetName(out string name);
        return CodeOf(r.Reg.Destroy(name, !ok, r.ExistFlag() != 0));
    }

    private static int IpsetFlush(IpsetRequest r)
    {
        if (r.ProtocolMinFailed())
        {
            return -IpsetPkg.ErrProtocol;
        }
        bool ok = r.SetName(out string name);
        return CodeOf(r.Reg.Flush(name, !ok));
    }

    private static bool TwoNames(IpsetRequest r, out string from, out string to)
    {
        from = to = "";
        bool aok = r.Attrs.TryGetValue(IpsetAttrSetname, out IpsetAttr a);
        bool bok = r.Attrs.TryGetValue(IpsetAttrSetname2, out IpsetAttr b);
        if (r.ProtocolMinFailed() || !aok || !bok)
        {
            return false;
        }
        from = a.Str();
        to = b.Str();
        return true;
    }

    private static int IpsetRename(IpsetRequest r) =>
        TwoNames(r, out string from, out string to) ? CodeOf(r.Reg.Rename(from, to)) : -IpsetPkg.ErrProtocol;

    private static int IpsetSwap(IpsetRequest r) =>
        TwoNames(r, out string from, out string to) ? CodeOf(r.Reg.Swap(from, to)) : -IpsetPkg.ErrProtocol;

    private static int IpsetHeader(IpsetRequest r)
    {
        bool ok = r.SetName(out string name);
        if (r.ProtocolMinFailed() || !ok)
        {
            return -IpsetPkg.ErrProtocol;
        }
        if (r.Reg.Info(name, out SetInfo info) is { } err)
        {
            return CodeOf(err);
        }
        var a = new AttrBuilder();
        a.U8(IpsetAttrProtocol, r.Attrs[IpsetAttrProtocol].U8());
        a.Str(IpsetAttrSetname, info.Name);
        a.Str(IpsetAttrTypename, info.TypeName);
        a.U8(IpsetAttrFamily, info.Family);
        a.U8(IpsetAttrRevision, info.Revision);
        r.Reply(IpsetCmdHeader, a);
        return 0;
    }

    private static int IpsetTypeInfo(IpsetRequest r)
    {
        bool tok = r.Attrs.TryGetValue(IpsetAttrTypename, out IpsetAttr tn);
        bool fok = r.Attrs.TryGetValue(IpsetAttrFamily, out IpsetAttr fam);
        if (r.ProtocolMinFailed() || !tok || !fok)
        {
            return -IpsetPkg.ErrProtocol;
        }
        if (IpsetPkg.FindType(tn.Str(), fam.U8(), out byte lo, out byte hi) is { } err)
        {
            return CodeOf(err);
        }
        var a = new AttrBuilder();
        a.U8(IpsetAttrProtocol, r.Attrs[IpsetAttrProtocol].U8());
        a.Str(IpsetAttrTypename, tn.Str());
        a.U8(IpsetAttrFamily, fam.U8());
        a.U8(IpsetAttrRevision, hi);
        a.U8(IpsetAttrRevMin, lo);
        r.Reply(IpsetCmdType, a);
        return 0;
    }

    private static int IpsetGetByName(IpsetRequest r)
    {
        bool ok = r.SetName(out string name);
        if (r.ProtocolFailed() || !ok)
        {
            return -IpsetPkg.ErrProtocol;
        }
        if (!r.Reg.Lookup(name, out ushort id, out byte family))
        {
            return -ErrnoNoEnt;
        }
        var a = new AttrBuilder();
        a.U8(IpsetAttrProtocol, r.Attrs[IpsetAttrProtocol].U8());
        a.U8(IpsetAttrFamily, family);
        a.Net16(IpsetAttrIndex, id);
        r.Reply(IpsetCmdGetByName, a);
        return 0;
    }

    private static int IpsetGetByIndex(IpsetRequest r)
    {
        bool ok = r.Attrs.TryGetValue(IpsetAttrIndex, out IpsetAttr idx);
        if (r.ProtocolFailed() || !ok || !idx.NetOrder)
        {
            return -IpsetPkg.ErrProtocol;
        }
        if (!r.Reg.NameByIndex(idx.Be16(), out string name))
        {
            return -ErrnoNoEnt;
        }
        var a = new AttrBuilder();
        a.U8(IpsetAttrProtocol, r.Attrs[IpsetAttrProtocol].U8());
        a.Str(IpsetAttrSetname, name);
        r.Reply(IpsetCmdGetByIndex, a);
        return 0;
    }

    private static int IpsetCreate(IpsetRequest r)
    {
        bool nok = r.SetName(out string name);
        bool tok = r.Attrs.TryGetValue(IpsetAttrTypename, out IpsetAttr tn);
        bool rok = r.Attrs.TryGetValue(IpsetAttrRevision, out IpsetAttr rev);
        bool fok = r.Attrs.TryGetValue(IpsetAttrFamily, out IpsetAttr fam);
        bool dok = r.Attrs.TryGetValue(IpsetAttrData, out IpsetAttr data);
        if (r.ProtocolMinFailed() || !nok || !tok || !rok || !fok || (dok && (data.Flags & NlaFNested) == 0))
        {
            return -IpsetPkg.ErrProtocol;
        }
        var p = new CreateParams
        {
            Name = name,
            TypeName = tn.Str(),
            Family = fam.U8(),
            Revision = rev.U8(),
            Exist = r.ExistFlag() != 0,
        };
        // The type must exist before the attributes can be read.
        if (IpsetPkg.FindType(p.TypeName, p.Family, out _, out _) is { } err)
        {
            return CodeOf(err);
        }
        if (dok)
        {
            if (ParseIPSetAttrs(data.Value, data.Offset, IpsetAttrCreateMax, s_createPolicy) is not { } attrs)
            {
                return -IpsetPkg.ErrProtocol;
            }
            int code = FillCreate(p, attrs);
            if (code != 0)
            {
                return code;
            }
        }
        return CodeOf(r.Reg.Create(p));
    }

    // Go: fillCreate.
    private static int FillCreate(CreateParams p, Dictionary<ushort, IpsetAttr> attrs)
    {
        bool U32(ushort typ, CreateGiven given, ref uint dst)
        {
            if (!attrs.TryGetValue(typ, out IpsetAttr a))
            {
                return true;
            }
            if (!a.NetOrder)
            {
                return false;
            }
            dst = a.Be32();
            p.Given |= given;
            return true;
        }
        bool U16(ushort typ, CreateGiven given, ref ushort dst)
        {
            if (!attrs.TryGetValue(typ, out IpsetAttr a))
            {
                return true;
            }
            if (!a.NetOrder)
            {
                return false;
            }
            dst = a.Be16();
            p.Given |= given;
            return true;
        }
        bool ok = U32(IpsetAttrHashsize, CreateGiven.GivenHashSize, ref p.HashSize) &&
            U32(IpsetAttrMaxelem, CreateGiven.GivenMaxElem, ref p.MaxElem) &&
            U32(IpsetAttrInitval, CreateGiven.GivenInitVal, ref p.InitVal) &&
            U32(IpsetAttrTimeout, CreateGiven.GivenTimeout, ref p.Timeout) &&
            U32(IpsetAttrCadtFlags, CreateGiven.GivenCadtFlags, ref p.CadtFlags) &&
            U32(IpsetAttrSize, CreateGiven.GivenSize, ref p.Size) &&
            U16(IpsetAttrPort, CreateGiven.GivenPortFrom, ref p.PortFrom) &&
            U16(IpsetAttrPortTo, CreateGiven.GivenPortTo, ref p.PortTo);
        if (!ok)
        {
            return -IpsetPkg.ErrProtocol;
        }
        if (attrs.TryGetValue(IpsetAttrNetmask, out IpsetAttr nm))
        {
            p.Netmask = nm.U8();
            p.Given |= CreateGiven.GivenNetmask;
        }
        if (attrs.TryGetValue(IpsetAttrBucketsize, out IpsetAttr bs))
        {
            p.BucketSize = bs.U8();
            p.Given |= CreateGiven.GivenBucketSize;
        }
        if (attrs.TryGetValue(IpsetAttrBitmask, out IpsetAttr bm))
        {
            int code = ParseIPAddr(p.Family, bm, out IpsetAddr addr);
            if (code != 0)
            {
                return -IpsetPkg.ErrInvalidNetmask;
            }
            p.Bitmask = addr;
            p.Given |= CreateGiven.GivenBitmask;
        }
        return 0;
    }

    // Go: parseIPAddr.
    private static int ParseIPAddr(byte family, IpsetAttr a, out IpsetAddr addr)
    {
        addr = default;
        if ((a.Flags & NlaFNested) == 0)
        {
            return -IpsetPkg.ErrProtocol;
        }
        if (ParseIPSetAttrs(a.Value, a.Offset, IpsetAttrIPAddrMax, s_ipAddrPolicy) is not { } inner)
        {
            return -ErrnoInval;
        }
        Span<byte> b = stackalloc byte[16];
        b.Clear();
        switch (family)
        {
            case IpsetPkg.FamilyIPv4:
                {
                    if (!inner.TryGetValue(IpsetAttrIPAddrV4, out IpsetAttr v) || !v.NetOrder)
                    {
                        return -IpsetPkg.ErrProtocol;
                    }
                    ReadOnlySpan<byte> s = v.Value.Span;
                    s[..Math.Min(s.Length, 4)].CopyTo(b);
                    break;
                }
            case IpsetPkg.FamilyIPv6:
                {
                    if (!inner.TryGetValue(IpsetAttrIPAddrV6, out IpsetAttr v) || !v.NetOrder || v.Value.Length < 16)
                    {
                        return -IpsetPkg.ErrProtocol;
                    }
                    v.Value.Span[..16].CopyTo(b);
                    break;
                }
            default:
                return -IpsetPkg.ErrProtocol;
        }
        addr = IpsetAddr.FromBytes(b);
        return 0;
    }

    // Go: parseElement. lineno is null when the element has none.
    private static int ParseElement(byte family, IpsetAttr data, out Element e, out byte[]? lineno)
    {
        e = default;
        lineno = null;
        if (ParseIPSetAttrs(data.Value, data.Offset, IpsetAttrADTMax, s_adtPolicy) is not { } attrs)
        {
            return -IpsetPkg.ErrProtocol;
        }
        foreach (ushort typ in attrs.Keys.Order())
        {
            IpsetAttr a = attrs[typ];
            switch (typ)
            {
                case IpsetAttrLineno:
                    lineno = a.Value.Span[..4].ToArray();
                    break;
                case IpsetAttrIP:
                case IpsetAttrIPTo:
                case IpsetAttrIP2:
                case IpsetAttrIP2To:
                    {
                        if (family == IpsetPkg.FamilyUnspec)
                        {
                            continue;
                        }
                        int code = ParseIPAddr(family, a, out IpsetAddr addr);
                        if (code != 0)
                        {
                            return code;
                        }
                        switch (typ)
                        {
                            case IpsetAttrIP:
                                e.IP = addr;
                                e.Has |= Present.HasIP;
                                break;
                            case IpsetAttrIPTo:
                                e.IPTo = addr;
                                e.Has |= Present.HasIPTo;
                                break;
                            case IpsetAttrIP2:
                                e.IP2 = addr;
                                e.Has |= Present.HasIP2;
                                break;
                            default:
                                e.IP2To = addr;
                                e.Has |= Present.HasIP2To;
                                break;
                        }
                        break;
                    }
                case IpsetAttrCIDR:
                    e.CIDR = a.U8();
                    e.Has |= Present.HasCIDR;
                    break;
                case IpsetAttrCIDR2:
                    e.CIDR2 = a.U8();
                    e.Has |= Present.HasCIDR2;
                    break;
                case IpsetAttrProto:
                    e.Proto = a.U8();
                    e.Has |= Present.HasProto;
                    break;
                case IpsetAttrName:
                    e.Name = a.Str();
                    e.Has |= Present.HasName;
                    break;
                case IpsetAttrNameRef:
                    e.NameRef = a.Str();
                    e.Has |= Present.HasNameRef;
                    break;
                case IpsetAttrComment:
                    e.Comment = a.Str();
                    e.Has |= Present.HasComment;
                    break;
                case IpsetAttrPort:
                case IpsetAttrPortTo:
                case IpsetAttrTimeout:
                case IpsetAttrCadtFlags:
                case IpsetAttrSkbPrio:
                case IpsetAttrSkbQueue:
                case IpsetAttrBytes:
                case IpsetAttrPackets:
                case IpsetAttrSkbMark:
                    if (!a.NetOrder)
                    {
                        return -IpsetPkg.ErrProtocol;
                    }
                    switch (typ)
                    {
                        case IpsetAttrPort:
                            e.Port = a.Be16();
                            e.Has |= Present.HasPort;
                            break;
                        case IpsetAttrPortTo:
                            e.PortTo = a.Be16();
                            e.Has |= Present.HasPortTo;
                            break;
                        case IpsetAttrTimeout:
                            e.Timeout = a.Be32();
                            e.Has |= Present.HasTimeout;
                            break;
                        case IpsetAttrCadtFlags:
                            e.CadtFlags = a.Be32();
                            e.Has |= Present.HasCadtFlags;
                            break;
                        case IpsetAttrSkbPrio:
                            e.SkbPrio = a.Be32();
                            e.Has |= Present.HasSkbPrio;
                            break;
                        case IpsetAttrSkbQueue:
                            e.SkbQueue = a.Be16();
                            e.Has |= Present.HasSkbQueue;
                            break;
                        case IpsetAttrBytes:
                            e.Bytes = a.Be64();
                            e.Has |= Present.HasBytes;
                            break;
                        case IpsetAttrPackets:
                            e.Packets = a.Be64();
                            e.Has |= Present.HasPackets;
                            break;
                        default:
                            e.SkbMark = a.Be64();
                            e.Has |= Present.HasSkbMark;
                            break;
                    }
                    break;
            }
        }
        return 0;
    }

    private static int IpsetAdt(IpsetRequest r, Adt adt)
    {
        bool nok = r.SetName(out string name);
        bool dok = r.Attrs.TryGetValue(IpsetAttrData, out IpsetAttr data);
        bool bok = r.Attrs.TryGetValue(IpsetAttrADT, out IpsetAttr batch);
        bool lok = r.Attrs.ContainsKey(IpsetAttrLineno);
        if (r.ProtocolMinFailed() || !nok || dok == bok ||
            (dok && (data.Flags & NlaFNested) == 0) ||
            (bok && ((batch.Flags & NlaFNested) == 0 || !lok)))
        {
            return -IpsetPkg.ErrProtocol;
        }
        if (!r.Reg.Family(name, out byte family))
        {
            return -ErrnoNoEnt;
        }
        uint flags = r.ExistFlag();
        if (dok)
        {
            return ApplyOne(r, name, family, adt, data, flags);
        }
        int pos = 0;
        ReadOnlyMemory<byte> bv = batch.Value;
        while (bv.Length - pos >= Linux.NetlinkAttrHeaderSize)
        {
            int l = BinaryPrimitives.ReadUInt16LittleEndian(bv.Span[pos..]);
            ushort typ = BinaryPrimitives.ReadUInt16LittleEndian(bv.Span[(pos + 2)..]);
            if (l < Linux.NetlinkAttrHeaderSize || l > bv.Length - pos)
            {
                return -IpsetPkg.ErrProtocol;
            }
            if ((typ & ~(NlaFNested | NlaFNetByteorder)) != IpsetAttrData || (typ & NlaFNested) == 0)
            {
                return -IpsetPkg.ErrProtocol;
            }
            var elem = new IpsetAttr(bv[(pos + Linux.NetlinkAttrHeaderSize)..(pos + l)], NlaFNested, batch.Offset + pos + Linux.NetlinkAttrHeaderSize);
            int code = ApplyOne(r, name, family, adt, elem, flags);
            if (code != 0)
            {
                return code;
            }
            pos += (l + Linux.NLA_ALIGNTO - 1) & ~(Linux.NLA_ALIGNTO - 1);
        }
        return 0;
    }

    // Go: applyOne. An error of a numbered element of a batch goes out with
    // that line number in the echoed request.
    private static int ApplyOne(IpsetRequest r, string name, byte family, Adt adt, IpsetAttr data, uint flags)
    {
        int code = ParseElement(family, data, out Element e, out byte[]? lineno);
        if (code == 0)
        {
            code = r.Reg.Uadt(name, adt, e, flags);
        }
        if (code >= 0 || (code == -IpsetPkg.ErrExist && (flags & IpsetPkg.FlagExist) != 0))
        {
            return 0;
        }
        if (r.Attrs.TryGetValue(IpsetAttrLineno, out IpsetAttr top) && lineno is not null && BinaryPrimitives.ReadUInt32LittleEndian(lineno) != 0)
        {
            byte[] request = r.Msg.Buffer().ToArray();
            lineno.CopyTo(request, top.Offset);
            r.FailWith(-code, request, true);
            return CodeAnswered;
        }
        return code;
    }

    private static int IpsetTest(IpsetRequest r)
    {
        bool nok = r.SetName(out string name);
        bool dok = r.Attrs.TryGetValue(IpsetAttrData, out IpsetAttr data) && (data.Flags & NlaFNested) != 0;
        if (r.ProtocolMinFailed() || !nok || !dok)
        {
            return -IpsetPkg.ErrProtocol;
        }
        if (!r.Reg.Family(name, out byte family))
        {
            return -ErrnoNoEnt;
        }
        int code = ParseElement(family, data, out Element e, out _);
        if (code != 0)
        {
            return code;
        }
        return r.Reg.Uadt(name, Adt.AdtTest, e, 0) > 0 ? 0 : -IpsetPkg.ErrExist;
    }

    private static int IpsetList(IpsetRequest r)
    {
        if (r.ProtocolMinFailed())
        {
            return -IpsetPkg.ErrProtocol;
        }
        bool one = r.SetName(out string name);
        uint flags = r.Attrs.TryGetValue(IpsetAttrFlags, out IpsetAttr fa) ? fa.Be32() : 0;
        if (r.Reg.NewDump(name, one, out Dump? d) is { } err)
        {
            return CodeOf(err);
        }
        var dump = new IpsetDump(d!, r.Attrs[IpsetAttrProtocol].U8(), flags);
        if (r.Dumps!.StartDump(dump) is { } serr)
        {
            d!.Close();
            return -(int)serr.ToLinux();
        }
        return 0;
    }

    // Go: ipsetDump. info is the set in progress; started tells that its
    // header went out.
    private sealed class IpsetDump(Dump dump, byte proto, uint flags) : IDumper
    {
        private SetInfo _info;
        private bool _active;
        private Cursor? _cursor;

        public SysErr? DumpChunk(IContext ctx, MessageSet chunk, int limit, out bool more)
        {
            var a = new AttrBuilder();
            a.U8(IpsetAttrProtocol, proto);
            if (!_active)
            {
                if (dump.Next(out SetInfo info, out Head head, out bool ok) is not null)
                {
                    more = false;
                    return Syserr.ErrNoFileOrDir;
                }
                if (!ok)
                {
                    more = false;
                    return null;
                }
                _info = info;
                _active = true;
                _cursor = dump.Cursor();
                a.Str(IpsetAttrSetname, info.Name);
                if ((flags & IpsetPkg.FlagListSetname) != 0)
                {
                    _active = false;
                    Emit(chunk, a);
                    more = true;
                    return null;
                }
                a.Str(IpsetAttrTypename, info.TypeName);
                a.U8(IpsetAttrFamily, info.Family);
                a.U8(IpsetAttrRevision, info.Revision);
                if (proto > IpsetPkg.ProtocolVersionMin)
                {
                    a.Net16(IpsetAttrIndex, info.Index);
                }
                PutHead(a, head);
                if ((flags & IpsetPkg.FlagListHeader) != 0)
                {
                    _active = false;
                    Emit(chunk, a);
                    more = true;
                    return null;
                }
            }
            else
            {
                a.Str(IpsetAttrSetname, _info.Name);
            }
            int nest = a.StartNest(IpsetAttrADT);
            bool first = true;
            while (true)
            {
                if (!_cursor!.Peek(out Element e))
                {
                    _active = false;
                    break;
                }
                var el = new AttrBuilder();
                int en = el.StartNest(IpsetAttrData);
                PutElement(el, _info.Family, e);
                el.EndNest(en);
                // A message holds at most limit bytes, and one element at
                // least, so that the dump advances.
                if (!first && Linux.NetlinkMessageHeaderSize + Linux.SizeOfNetfilterGenMsg + a.B.Count + el.B.Count > limit)
                {
                    break;
                }
                a.B.AddRange(el.B);
                _cursor.Advance();
                first = false;
            }
            a.EndNest(nest);
            Emit(chunk, a);
            more = true;
            return null;
        }

        private static void Emit(MessageSet chunk, AttrBuilder a)
        {
            Message m = chunk.AddMessage(new NetlinkMessageHeader { Type = (ushort)((Linux.NFNL_SUBSYS_IPSET << 8) | IpsetCmdList) });
            m.Put(new NetFilterGenMsg { Family = AfInet, Version = Linux.NFNETLINK_V0 });
            m.Put(new OptBytes([.. a.B]));
        }

        public void DumpDone() => dump.Close();
    }

    // Go: putHead.
    private static void PutHead(AttrBuilder a, in Head h)
    {
        int n = a.StartNest(IpsetAttrData);
        if (h.HasPort)
        {
            a.Net16(IpsetAttrPort, h.PortFrom);
            a.Net16(IpsetAttrPortTo, h.PortTo);
        }
        if (h.HasSize)
        {
            a.Net32(IpsetAttrSize, h.Size);
        }
        if (h.HasHash)
        {
            a.Net32(IpsetAttrHashsize, h.HashSize);
            a.Net32(IpsetAttrMaxelem, h.MaxElem);
        }
        if (h.HasBitmask)
        {
            int bn = a.StartNest(IpsetAttrBitmask);
            IpsetAddr bm = h.Bitmask;
            byte[] b = bm.ToArray();
            if ((bm[4] | bm[5] | bm[6] | bm[7] | bm[8]) == 0 && bm[15] == 0 && bm[9] == 0)
            {
                a.Put(IpsetAttrIPAddrV4 | NlaFNetByteorder, b.AsSpan(0, 4));
            }
            else
            {
                a.Put(IpsetAttrIPAddrV6 | NlaFNetByteorder, b);
            }
            a.EndNest(bn);
        }
        if (h.Netmask != 0)
        {
            a.U8(IpsetAttrNetmask, h.Netmask);
        }
        if (h.HasBucket)
        {
            a.U8(IpsetAttrBucketsize, h.BucketSize);
            a.Net32(IpsetAttrInitval, h.InitVal);
        }
        a.Net32(IpsetAttrReferences, h.References);
        a.Net32(IpsetAttrMemsize, h.MemSize);
        a.Net32(IpsetAttrElements, h.Elements);
        if (h.HasTimeout)
        {
            a.Net32(IpsetAttrTimeout, h.Timeout);
        }
        if (h.CadtFlags != 0)
        {
            a.Net32(IpsetAttrCadtFlags, h.CadtFlags);
        }
        a.EndNest(n);
    }

    // Go: putElement.
    private static void PutElement(AttrBuilder a, byte family, in Element e)
    {
        Present has = e.Has;
        if ((has & Present.HasIP) != 0)
        {
            a.IPAddr(IpsetAttrIP, family, e.IP);
        }
        if ((has & Present.HasCIDR) != 0)
        {
            a.U8(IpsetAttrCIDR, e.CIDR);
        }
        if ((has & Present.HasPort) != 0)
        {
            a.Net16(IpsetAttrPort, e.Port);
        }
        if ((has & Present.HasProto) != 0)
        {
            a.U8(IpsetAttrProto, e.Proto);
        }
        if ((has & Present.HasIP2) != 0)
        {
            a.IPAddr(IpsetAttrIP2, family, e.IP2);
        }
        if ((has & Present.HasCIDR2) != 0)
        {
            a.U8(IpsetAttrCIDR2, e.CIDR2);
        }
        if ((has & Present.HasName) != 0)
        {
            a.Str(IpsetAttrName, e.Name);
        }
        if ((has & Present.HasCadtFlags) != 0)
        {
            a.Net32(IpsetAttrCadtFlags, e.CadtFlags);
        }
        if ((has & Present.HasTimeout) != 0)
        {
            a.Net32(IpsetAttrTimeout, e.Timeout);
        }
        if ((has & Present.HasBytes) != 0)
        {
            a.Net64(IpsetAttrBytes, e.Bytes);
        }
        if ((has & Present.HasPackets) != 0)
        {
            a.Net64(IpsetAttrPackets, e.Packets);
        }
        if ((has & Present.HasComment) != 0)
        {
            a.Str(IpsetAttrComment, e.Comment);
        }
        if ((has & Present.HasSkbMark) != 0)
        {
            a.Net64(IpsetAttrSkbMark, e.SkbMark);
        }
        if ((has & Present.HasSkbPrio) != 0)
        {
            a.Net32(IpsetAttrSkbPrio, e.SkbPrio);
        }
        if ((has & Present.HasSkbQueue) != 0)
        {
            a.Net16(IpsetAttrSkbQueue, e.SkbQueue);
        }
    }
}
