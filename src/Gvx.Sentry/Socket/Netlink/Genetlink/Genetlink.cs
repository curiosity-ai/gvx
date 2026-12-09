// Port of pkg/sentry/socket/netlink/genetlink/genetlink.go: generic netlink
// (NETLINK_GENERIC). Families register commands; the protocol finds the
// family of each request by its message type and runs the command's Do or
// Dump handler. Call Genetlink.Register at startup, as Go's init does.
// Save and restore of dumps (dumpAdapter.saveFamily) are not ported.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using KTask = Gvx.Sentry.Kernel.Task;
using NetlinkPkg = Gvx.Sentry.Socket.Netlink.Netlink;
using NetlinkSocket = Gvx.Sentry.Socket.Netlink.Socket;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Sentry.Socket.Netlink.Genetlink;

/// <summary>Permission and capability flags of a command (Go: OpFlags).</summary>
[Flags]
public enum OpFlags : uint
{
    /// <summary>GENL_UNS_ADMIN_PERM: CAP_NET_ADMIN in the user namespace of the network namespace.</summary>
    OpNetAdmin = 0x10,

    /// <summary>GENL_CMD_CAP_DO: the command has a Do function.</summary>
    OpCapDo = 0x02,

    /// <summary>GENL_CMD_CAP_DUMP: the command has a Dump function.</summary>
    OpCapDump = 0x04,
}

/// <summary>A generic netlink request (Go: Request).</summary>
public sealed class Request
{
    /// <summary>The socket that sent the request; its namespace is the request's.</summary>
    public required NetlinkSocket Socket { get; init; }

    /// <summary>The netlink header of the request.</summary>
    public NetlinkMessageHeader Header { get; init; }

    /// <summary>The cmd field of struct genlmsghdr.</summary>
    public byte Cmd { get; init; }

    /// <summary>The version field of struct genlmsghdr.</summary>
    public byte Version { get; init; }

    /// <summary>The attributes after the generic and the family header.</summary>
    public AttrsView Attrs { get; init; }

    /// <summary>Parses the attributes of the request (Go: Request.ParseAttrs).</summary>
    public Dictionary<ushort, BytesView>? ParseAttrs() => Genetlink.ParseAttrs(Attrs);
}

/// <summary>The answer to a request without NLM_F_DUMP (Go: Reply).</summary>
public sealed class Reply(Family family, MessageSet ms)
{
    /// <summary>Adds a message of the family with the generic header of cmd.</summary>
    public Message Message(byte cmd) => Genetlink.NewMessage(ms, family, cmd);
}

/// <summary>The messages of one datagram of a dump (Go: Chunk).</summary>
public sealed class Chunk(Family family, MessageSet ms, int limit)
{
    /// <summary>Adds a message of the family with the generic header of cmd.</summary>
    public Message Message(byte cmd) => Genetlink.NewMessage(ms, family, cmd);

    /// <summary>The size the chunk SHOULD stay within.</summary>
    public int Limit() => limit;

    /// <summary>Removes the last message, so that a later chunk sends it again.</summary>
    public void Discard()
    {
        int n = ms.Messages.Count;
        if (n > 0)
        {
            ms.Messages.RemoveAt(n - 1);
        }
    }

    /// <summary>The number of messages in the chunk.</summary>
    public int Count() => ms.Messages.Count;

    /// <summary>The size of the chunk's messages with their padding.</summary>
    public int Size()
    {
        int n = 0;
        foreach (Message m in ms.Messages)
        {
            n += NetlinkPkg.MessageSize(m);
        }
        return n;
    }
}

/// <summary>
/// Produces the messages of a dump in chunks (Go: Dumper). DumpChunk SHOULD
/// stop once chunk.Size() reaches chunk.Limit(), MUST add a message when one
/// is left, and returns whether a later call can add more. An error ends the
/// dump. DumpDone runs once, after the last DumpChunk or on close.
/// </summary>
public interface IDumper
{
    SysErr? DumpChunk(IContext ctx, Chunk chunk, out bool more);

    void DumpDone();
}

/// <summary>A command of a family (Go: Op).</summary>
public sealed class Op
{
    /// <summary>The command number: the cmd field of struct genlmsghdr.</summary>
    public byte Cmd { get; init; }

    /// <summary>Permission requirements of the command.</summary>
    public OpFlags Flags { get; init; }

    /// <summary>Answers a request without NLM_F_DUMP; null when the command has no such form.</summary>
    public Func<IContext, Request, Reply, SysErr?>? Do { get; init; }

    /// <summary>
    /// Starts the answer to a request with NLM_F_DUMP; null when the command
    /// has no such form. It MUST NOT keep the request after it returns.
    /// </summary>
    public DumpFunc? Dump { get; init; }
}

/// <summary>Starts a dump (the type of Go's Op.Dump).</summary>
public delegate SysErr? DumpFunc(IContext ctx, Request req, out IDumper? dumper);

/// <summary>A generic netlink family (Go: Family).</summary>
public sealed class Family
{
    /// <summary>The family name; at most 15 bytes.</summary>
    public required string Name { get; init; }

    /// <summary>The version of the family.</summary>
    public byte Version { get; init; }

    /// <summary>The size of the family header after struct genlmsghdr.</summary>
    public uint HdrSize { get; init; }

    /// <summary>The largest attribute type the family accepts.</summary>
    public uint MaxAttr { get; init; }

    /// <summary>The commands of the family.</summary>
    public Op[] Ops { get; init; } = [];

    internal ushort Id;

    /// <summary>The family ID that RegisterFamily assigned.</summary>
    public ushort ID() => Id;
}

/// <summary>Package-level declarations of pkg/sentry/socket/netlink/genetlink.</summary>
public static partial class Genetlink
{
    /// <summary>GENL_ID_CTRL: the family ID of the controller.</summary>
    public const ushort ControllerID = 0x10;

    // GENL_MIN_ID + 1: the first ID RegisterFamily assigns.
    private const ushort FirstDynamicID = ControllerID + 1;

    // GENL_MAX_ID.
    private const ushort MaxFamilyID = 1023;

    // GENL_HDRLEN: the size of struct genlmsghdr.
    private const int HeaderSize = 4;

    // GENL_NAMSIZ: the size of a family name with its NUL byte.
    private const int MaxNameLen = 16;

    private static readonly Lock s_registryMu = new();
    private static readonly Dictionary<ushort, Family> s_byID = [];
    private static readonly Dictionary<string, Family> s_byName = new(StringComparer.Ordinal);
    private static ushort s_nextID = FirstDynamicID;
    private static int s_registered;

    /// <summary>
    /// Registers the NETLINK_GENERIC provider and the controller family, as
    /// Go's init does. Idempotent.
    /// </summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref s_registered, 1) != 0)
        {
            return;
        }
        NetlinkPkg.RegisterProvider(Linux.NETLINK_GENERIC, NewProtocol);
        RegisterController();
    }

    /// <summary>
    /// Registers a family and assigns its ID (Go: RegisterFamily). Throws
    /// for an invalid or duplicate family, as Go panics.
    /// </summary>
    public static void RegisterFamily(Family f)
    {
        if (f.Name.Length == 0 || System.Text.Encoding.UTF8.GetByteCount(f.Name) >= MaxNameLen)
        {
            throw new InvalidOperationException($"genetlink: invalid family name {GoText.Quote(f.Name)}");
        }
        foreach (Op op in f.Ops)
        {
            if (op.Do is null && op.Dump is null)
            {
                throw new InvalidOperationException($"genetlink: command {op.Cmd} of {GoText.Quote(f.Name)} has no handler");
            }
        }
        lock (s_registryMu)
        {
            if (s_byName.ContainsKey(f.Name))
            {
                throw new InvalidOperationException($"genetlink: family {GoText.Quote(f.Name)} is already registered");
            }
            if (s_nextID > MaxFamilyID)
            {
                throw new InvalidOperationException("genetlink: no free family ID");
            }
            f.Id = s_nextID;
            s_nextID++;
            s_byID[f.Id] = f;
            s_byName[f.Name] = f;
        }
    }

    // Go: lookupID.
    internal static Family? LookupID(ushort id)
    {
        lock (s_registryMu)
        {
            return s_byID.GetValueOrDefault(id);
        }
    }

    // Go: lookupName.
    internal static Family? LookupName(string name)
    {
        lock (s_registryMu)
        {
            return s_byName.GetValueOrDefault(name);
        }
    }

    // Go: families. The registered families in ID order.
    internal static List<Family> Families()
    {
        lock (s_registryMu)
        {
            var output = new List<Family>(s_byID.Count);
            for (int id = ControllerID; id < s_nextID; id++)
            {
                if (s_byID.TryGetValue((ushort)id, out Family? f))
                {
                    output.Add(f);
                }
            }
            return output;
        }
    }

    // Go: newMessage. A message of the family with the generic header.
    internal static Message NewMessage(MessageSet ms, Family f, byte cmd)
    {
        Message m = ms.AddMessage(new NetlinkMessageHeader { Type = f.Id });
        m.Put(new OptBytes([cmd, f.Version, 0, 0]));
        return m;
    }

    /// <summary>Creates the protocol of a NETLINK_GENERIC socket (Go: NewProtocol).</summary>
    public static SysErr? NewProtocol(KTask t, out IProtocol? protocol)
    {
        protocol = new Protocol();
        return null;
    }

    // Go: dumpAdapter.
    private sealed class DumpAdapter(Family family, IDumper dumper) : global::Gvx.Sentry.Socket.Netlink.IDumper
    {
        public SysErr? DumpChunk(IContext ctx, MessageSet chunk, int limit, out bool more) =>
            dumper.DumpChunk(ctx, new Chunk(family, chunk, limit), out more);

        public void DumpDone() => dumper.DumpDone();
    }

    /// <summary>The NETLINK_GENERIC protocol (Go: Protocol).</summary>
    public sealed class Protocol : IProtocol
    {
        int IProtocol.Protocol() => Linux.NETLINK_GENERIC;

        public bool CanSend() => true;

        public SysErr? Receive(IContext ctx, NetlinkSocket s, ReadOnlyMemory<byte> buf) => s.ProcessMessages(ctx, buf);

        public SysErr? ProcessMessage(IContext ctx, NetlinkSocket s, Message msg, MessageSet ms)
        {
            NetlinkMessageHeader hdr = msg.Header();
            if (LookupID(hdr.Type) is not { } f)
            {
                return Syserr.ErrNoFileOrDir;
            }
            uint gh = 0;
            if (!msg.GetData(ref gh, out AttrsView attrs))
            {
                return Syserr.ErrInvalidArgument;
            }
            // The family header follows the generic header, padded to 4 bytes.
            int skip = (int)((f.HdrSize + 3) & ~3u);
            if (skip > 0)
            {
                if (attrs.Bytes.Length < skip)
                {
                    return Syserr.ErrInvalidArgument;
                }
                attrs = new AttrsView(attrs.Bytes[skip..]);
            }
            var req = new Request { Socket = s, Header = hdr, Cmd = (byte)gh, Version = (byte)(gh >> 8), Attrs = attrs };
            Op? op = null;
            foreach (Op o in f.Ops)
            {
                if (o.Cmd == req.Cmd)
                {
                    op = o;
                    break;
                }
            }
            if (op is null)
            {
                return Gvx.Tcpip.SyserrNetstack.ErrNotSupported;
            }
            if ((op.Flags & OpFlags.OpNetAdmin) != 0 && !s.NetworkNamespace().HasCapability(ctx, Linux.CAP_NET_ADMIN))
            {
                return Syserr.ErrNotPermitted;
            }
            if ((hdr.Flags & Linux.NLM_F_DUMP) == Linux.NLM_F_DUMP)
            {
                if (op.Dump is null)
                {
                    return Gvx.Tcpip.SyserrNetstack.ErrNotSupported;
                }
                SysErr? err = op.Dump(ctx, req, out IDumper? dumper);
                if (err is not null)
                {
                    return err;
                }
                err = s.StartDump(new DumpAdapter(f, dumper!));
                if (err is not null)
                {
                    dumper!.DumpDone();
                    return err;
                }
                return null;
            }
            if (op.Do is null)
            {
                return Gvx.Tcpip.SyserrNetstack.ErrNotSupported;
            }
            return op.Do(ctx, req, new Reply(f, ms));
        }
    }
}
