// Port of pkg/sentry/socket/netlink/genetlink/controller.go: the nlctrl
// family, which resolves family names to IDs and lists the families.

using Gvx.Abi;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netlink.Genetlink;

public static partial class Genetlink
{
    private const byte CtrlCmdNewFamily = 1;
    private const byte CtrlCmdGetFamily = 3;

    private const ushort CtrlAttrFamilyID = 1;
    private const ushort CtrlAttrFamilyName = 2;
    private const ushort CtrlAttrVersion = 3;
    private const ushort CtrlAttrHdrSize = 4;
    private const ushort CtrlAttrMaxAttr = 5;
    private const ushort CtrlAttrOps = 6;

    private const ushort CtrlAttrOpID = 1;
    private const ushort CtrlAttrOpFlags = 2;

    private const uint CtrlAttrMax = 10;

    // Go: registerController. The controller has the fixed ID GENL_ID_CTRL.
    private static void RegisterController()
    {
        var c = new Family
        {
            Name = "nlctrl",
            Version = 2,
            MaxAttr = CtrlAttrMax,
            Ops = [new Op { Cmd = CtrlCmdGetFamily, Do = CtrlGetFamily, Dump = CtrlDumpFamilies }],
            Id = ControllerID,
        };
        lock (s_registryMu)
        {
            s_byID[c.Id] = c;
            s_byName[c.Name] = c;
        }
    }

    /// <summary>
    /// Parses attributes into a map by type, without the nested and
    /// byte-order flags; a later attribute replaces an earlier one of its type
    /// (Go: ParseAttrs). Returns null for a malformed attribute.
    /// </summary>
    public static Dictionary<ushort, BytesView>? ParseAttrs(AttrsView view)
    {
        var attrs = new Dictionary<ushort, BytesView>();
        while (!view.Empty())
        {
            if (!view.ParseFirst(out NetlinkAttrHeader hdr, out ReadOnlyMemory<byte> value, out AttrsView rest))
            {
                return null;
            }
            view = rest;
            attrs[(ushort)(hdr.Type & Linux.NLA_TYPE_MASK)] = new BytesView(value);
        }
        return attrs;
    }

    // Go: ctrlGetFamily.
    private static SysErr? CtrlGetFamily(IContext ctx, Request req, Reply reply)
    {
        if (req.ParseAttrs() is not { } attrs)
        {
            return Syserr.ErrInvalidArgument;
        }
        Family? f;
        if (attrs.TryGetValue(CtrlAttrFamilyID, out BytesView idv))
        {
            if (!idv.TryUint16(out ushort id))
            {
                return Syserr.ErrInvalidArgument;
            }
            f = LookupID(id);
        }
        else if (attrs.TryGetValue(CtrlAttrFamilyName, out BytesView namev))
        {
            if (namev.ToByteString().Length >= MaxNameLen)
            {
                return Syserr.ErrInvalidArgument;
            }
            f = LookupName(namev.ToString());
        }
        else
        {
            return Syserr.ErrInvalidArgument;
        }
        if (f is null)
        {
            return Syserr.ErrNoFileOrDir;
        }
        FillFamily(reply.Message(CtrlCmdNewFamily), f);
        return null;
    }

    // Go: ctrlDumpFamilies.
    private static SysErr? CtrlDumpFamilies(IContext ctx, Request req, out IDumper? dumper)
    {
        dumper = new FamilyDump(Families());
        return null;
    }

    // Go: familyDump. Lists the families registered when the dump started.
    private sealed class FamilyDump(List<Family> families) : IDumper
    {
        private List<Family>? _families = families;
        private int _next;

        public SysErr? DumpChunk(IContext ctx, Chunk chunk, out bool more)
        {
            while (_families is not null && _next < _families.Count)
            {
                FillFamily(chunk.Message(CtrlCmdNewFamily), _families[_next]);
                if (chunk.Size() > chunk.Limit() && chunk.Count() > 1)
                {
                    chunk.Discard();
                    more = true;
                    return null;
                }
                _next++;
            }
            more = false;
            return null;
        }

        public void DumpDone() => _families = null;
    }

    // Go: fillFamily.
    internal static void FillFamily(Message m, Family f)
    {
        m.PutAttr(CtrlAttrFamilyID, f.Id);
        m.PutAttrString(CtrlAttrFamilyName, f.Name);
        m.PutAttr(CtrlAttrVersion, (uint)f.Version);
        m.PutAttr(CtrlAttrHdrSize, f.HdrSize);
        m.PutAttr(CtrlAttrMaxAttr, f.MaxAttr);
        if (f.Ops.Length == 0)
        {
            return;
        }
        var ops = new NestedAttr();
        for (int i = 0; i < f.Ops.Length; i++)
        {
            Op op = f.Ops[i];
            OpFlags flags = op.Flags;
            if (op.Do is not null)
            {
                flags |= OpFlags.OpCapDo;
            }
            if (op.Dump is not null)
            {
                flags |= OpFlags.OpCapDump;
            }
            var entry = new NestedAttr();
            entry.PutAttr(CtrlAttrOpID, (uint)op.Cmd);
            entry.PutAttr(CtrlAttrOpFlags, (uint)flags);
            // The type of each entry is its 1-based position.
            ops.PutAttrBytes((ushort)(i + 1), entry.Span);
        }
        m.PutAttrBytes(CtrlAttrOps, ops.Span);
    }
}
