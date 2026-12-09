// The twin of oracle/syscallsgolden/genetlink_family_test.go: a generic
// netlink family for the genetlink script of tests/golden/syscalls. Keep the
// two identical. Command 1 echoes the attributes of a request, command 2
// dumps messages of 200-byte payloads, command 3 needs CAP_NET_ADMIN, and
// command 4 fails without attribute 1.

using Gvx.Errors;
using Gvx.Sentry.Socket.Netlink.Genetlink;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using GenetlinkPkg = Gvx.Sentry.Socket.Netlink.Genetlink.Genetlink;
using GenlChunk = Gvx.Sentry.Socket.Netlink.Genetlink.Chunk;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Tests;

internal static class GenetlinkTestFamily
{
    private static readonly Lazy<Family> s_family = new(() =>
    {
        GenetlinkPkg.Register();
        var f = new Family
        {
            Name = "gvx_test",
            Version = 1,
            HdrSize = 4,
            MaxAttr = 5,
            Ops =
            [
                new Op { Cmd = 1, Do = Echo },
                new Op { Cmd = 2, Dump = Dump },
                new Op { Cmd = 3, Flags = OpFlags.OpNetAdmin, Do = (_, _, _) => null },
                new Op { Cmd = 4, Do = NeedAttr },
            ],
        };
        GenetlinkPkg.RegisterFamily(f);
        return f;
    });

    /// <summary>Registers genetlink and the family once, as the Go binary's init does.</summary>
    public static Family Register() => s_family.Value;

    private static SysErr? Echo(IContext ctx, Request req, Reply reply)
    {
        if (req.ParseAttrs() is not { } attrs)
        {
            return Syserr.ErrInvalidArgument;
        }
        Message m = reply.Message(1);
        foreach (ushort t in attrs.Keys.Order())
        {
            m.PutAttrBytes(t, attrs[t].Memory.Span);
        }
        m.PutAttr(99, (uint)req.Version);
        return null;
    }

    private static SysErr? NeedAttr(IContext ctx, Request req, Reply reply)
    {
        if (req.ParseAttrs() is not { } attrs)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (!attrs.ContainsKey(1))
        {
            return Syserr.ErrInvalidArgument;
        }
        reply.Message(4);
        return null;
    }

    private static SysErr? Dump(IContext ctx, Request req, out IDumper? dumper)
    {
        dumper = null;
        if (req.ParseAttrs() is not { } attrs)
        {
            return Syserr.ErrInvalidArgument;
        }
        var d = new Dumper { Count = 3 };
        if (attrs.TryGetValue(1, out BytesView v))
        {
            if (!v.TryUint32(out uint c))
            {
                return Syserr.ErrInvalidArgument;
            }
            d.Count = c;
        }
        dumper = d;
        return null;
    }

    private sealed class Dumper : IDumper
    {
        public uint Next;
        public uint Count;

        public SysErr? DumpChunk(IContext ctx, GenlChunk chunk, out bool more)
        {
            while (Next < Count)
            {
                Message m = chunk.Message(2);
                m.PutAttr(1, Next);
                var payload = new byte[200];
                Array.Fill(payload, (byte)Next);
                m.PutAttrBytes(2, payload);
                if (chunk.Size() > chunk.Limit() && chunk.Count() > 1)
                {
                    chunk.Discard();
                    more = true;
                    return null;
                }
                Next++;
            }
            more = false;
            return null;
        }

        public void DumpDone()
        {
        }
    }
}
