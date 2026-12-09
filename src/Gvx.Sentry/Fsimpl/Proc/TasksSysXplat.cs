// Port of pkg/sentry/fsimpl/proc/tasks_sys_xplat.go, netconf_xplat.go,
// rpfilter_xplat.go, and tasks_sys_neigh_xplat.go: the per-link conf and
// neigh directories, net/bridge, and the optional network stack interfaces
// that back them.
//
// The network stack implements the optional interfaces below when it
// supports a setting. Without them, the files fail as Go's do when the type
// assertion fails.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Tcpip;
using Gvx.Usermem;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>The per-link route_localnet of a stack (Go linkRouteLocalnet).</summary>
public interface ILinkRouteLocalnet
{
    Errno LinkRouteLocalnet(int id, out bool enabled);

    Errno SetLinkRouteLocalnet(int id, bool enable);
}

/// <summary>A stack whose bridges pass forwarded IP frames through iptables (Go bridgeNetfilterStack).</summary>
public interface IBridgeNetfilterStack
{
    bool BridgeNetfilter(NetworkProtocolNumber protocol);

    void SetBridgeNetfilter(NetworkProtocolNumber protocol, bool enable);
}

/// <summary>Per-link integer settings of conf and neigh (Go linkConfStack).</summary>
public interface ILinkConfStack
{
    Errno LinkConfValue(int id, string dir, string name, int def, out int value);

    Errno SetLinkConfValue(int id, string dir, string name, int v);
}

/// <summary>The IPv4 forwarding switch of each link (Go linkForwardingStack).</summary>
public interface ILinkForwardingStack
{
    Errno LinkForwarding(int id, out bool enabled);

    Errno SetLinkForwarding(int id, bool enable);
}

/// <summary>The rp_filter switches of all and default (Go rpFilterStack).</summary>
public interface IRPFilterStack
{
    int RPFilterAll();

    void SetRPFilterAll(int v);

    int RPFilterDefault();

    void SetRPFilterDefault(int v);
}

/// <summary>The rp_filter switch of each link (Go linkRPFilterStack).</summary>
public interface ILinkRPFilterStack
{
    Errno LinkRPFilter(int id, out int value);

    Errno SetLinkRPFilter(int id, int v);
}

/// <summary>/proc/sys/net additions beyond upstream procfs (Go tasks_sys_xplat.go functions).</summary>
internal static class SysXplat
{
    internal const string NetIPv4ConfPath = "net/ipv4/conf";
    internal const string NetIPv6ConfPath = "net/ipv6/conf";
    internal const string NetIPv4NeighPath = "net/ipv4/neigh";

    // netstack.ConfDirIPv4 and netstack.NeighDirIPv4.
    internal const string ConfDirIPv4 = "ipv4/conf";
    internal const string NeighDirIPv4 = "ipv4/neigh";

    private static readonly string[] s_net = ["ipv4", "core", "ipv6", "bridge", "netfilter"];
    private static readonly string[] s_confNeigh = ["conf", "neigh"];
    private static readonly string[] s_default = ["default"];

    /// <summary>
    /// The subdirectory list for /proc/sys paths that add bridge,
    /// netfilter, or neighbor directories beyond upstream procfs (Go
    /// sysSubdirsXplat).
    /// </summary>
    public static string[]? SysSubdirsXplat(string path) => path switch
    {
        "net" => s_net,
        "net/ipv4" or "net/ipv6" => s_confNeigh,
        "net/ipv4/neigh" or "net/ipv6/neigh" => s_default,
        _ => null,
    };

    /// <summary>
    /// The directory inode for the subdirectory at path of a /proc/sys
    /// directory (Go filesystem.newSysSubdir). Every subdirectory is a lazy
    /// directory, except the conf directories of a network stack.
    /// </summary>
    public static KInode NewSysSubdir(IContext ctx, ProcFilesystem fs, Credentials root, KernelT k, IStack? stack, string path)
    {
        if (stack is null || (path != NetIPv4ConfPath && path != NetIPv6ConfPath && path != NetIPv4NeighPath))
        {
            return LazySysDir.New(ctx, fs, root, k, path);
        }
        return LazySysDir.Init(ctx, new NetConfDir(fs, k, root, path, stack));
    }

    /// <summary>
    /// The files of the directories that this file adds to /proc/sys/net:
    /// net/bridge, net/netfilter, and net/*/neigh (Go
    /// filesystem.sysNetXplatFiles). Null for any other path.
    /// </summary>
    public static Dictionary<string, KInode>? SysNetXplatFiles(IContext ctx, ProcFilesystem fs, Credentials root, IStack? stack, string path)
    {
        if (path == "net/bridge")
        {
            return SysBridgeNetfilterFiles(ctx, fs, root, stack!);
        }
        if (path == "net/netfilter" || IsNeighDir(path))
        {
            return [];
        }
        return null;
    }

    /// <summary>Whether path is a neighbor directory (Go isNeighDir).</summary>
    public static bool IsNeighDir(string path) =>
        path is "net/ipv4/neigh" or "net/ipv6/neigh" or "net/ipv4/neigh/default" or "net/ipv6/neigh/default";

    private static readonly (string Name, int Initial)[] s_bridgeFiles =
    [
        ("bridge-nf-call-arptables", 1),
        ("bridge-nf-call-ip6tables", 1),
        ("bridge-nf-call-iptables", 1),
        ("bridge-nf-filter-pppoe-tagged", 0),
        ("bridge-nf-filter-vlan-tagged", 0),
        ("bridge-nf-pass-vlan-input-dev", 0),
    ];

    /// <summary>
    /// The files of /proc/sys/net/bridge (Go sysBridgeNetfilterFiles). The
    /// iptables and ip6tables files switch the iptables hooks for the bridged
    /// IP frames of the network namespace; the others store their values
    /// only. Go visits the defaults map in random order, which assigns inode
    /// numbers in that order; the port uses name order.
    /// </summary>
    private static Dictionary<string, KInode> SysBridgeNetfilterFiles(IContext ctx, ProcFilesystem fs, Credentials root, IStack stack)
    {
        var files = new Dictionary<string, KInode>();
        if (stack is IBridgeNetfilterStack)
        {
            files["bridge-nf-call-iptables"] = fs.NewInode(ctx, root, 0x1A4, new NsBridgeNetfilter(stack, SysNet.IPv4));
            files["bridge-nf-call-ip6tables"] = fs.NewInode(ctx, root, 0x1A4, new NsBridgeNetfilter(stack, SysNet.IPv6));
        }
        foreach ((string name, int initial) in s_bridgeFiles)
        {
            if (files.ContainsKey(name))
            {
                continue;
            }
            files[name] = fs.NewInode(ctx, root, 0x1A4, new BoolSysctlFile(new StrongBoxInt32(initial)));
        }
        return files;
    }

    /// <summary>The live links of stack, names by index (Go liveLinks).</summary>
    internal static Dictionary<int, string> LiveLinks(IStack stack)
    {
        var live = new Dictionary<int, string>();
        foreach ((int id, Interface nic) in stack.Interfaces())
        {
            live[id] = nic.Name ?? "";
        }
        return live;
    }

    /// <summary>Whether the link with index id still has the name (Go linkDirValid).</summary>
    internal static bool LinkDirValid(Dictionary<int, string> live, int id, string name) =>
        live.TryGetValue(id, out string? got) && got == name;

    /// <summary>
    /// Compares the link directories of a conf directory with the live links
    /// (Go diffLinkDirs). have maps directory names to link indexes. stale
    /// lists the directories to remove; add maps the directories to create
    /// to the indexes of their links.
    /// </summary>
    internal static (List<string> Stale, List<(string Name, int Id)> Add) DiffLinkDirs(Dictionary<string, int> have, Dictionary<int, string> live)
    {
        var stale = new List<string>();
        var add = new List<(string, int)>();
        foreach ((string name, int id) in have)
        {
            if (!LinkDirValid(live, id, name))
            {
                stale.Add(name);
            }
        }
        // Go visits the live links in map order; the port visits them by
        // index.
        var ids = new List<int>(live.Keys);
        ids.Sort();
        foreach (int id in ids)
        {
            string name = live[id];
            // The directories all and default belong to the conf directory.
            // A link with one of these names has no directory of its own.
            if (name.Length == 0 || name == "all" || name == "default" || name.Contains('/'))
            {
                continue;
            }
            if (!have.TryGetValue(name, out int haveID) || haveID != id)
            {
                add.Add((name, id));
            }
        }
        stale.Sort(StringComparer.Ordinal);
        return (stale, add);
    }

    /// <summary>The files of the conf directory of one link (Go filesystem.linkConfFiles).</summary>
    internal static Dictionary<string, KInode> LinkConfFiles(IContext ctx, ProcFilesystem fs, Credentials root, IStack stack, string confPath, int id)
    {
        if (confPath == NetIPv4NeighPath)
        {
            return LinkNeighFiles(ctx, fs, root, stack, id);
        }
        if (confPath == NetIPv4ConfPath)
        {
            var files = new Dictionary<string, KInode>
            {
                ["route_localnet"] = fs.NewInode(ctx, root, 0x1A4, new RouteLocalnetLinkData(stack, id)),
                ["rp_filter"] = fs.NewInode(ctx, root, 0x1A4, new LinkRPFilter(stack, id)),
            };
            AddLinkConfValueFiles(ctx, fs, root, stack, id, files);
            return files;
        }
        var acceptRA = new StrongBoxInt32(1);
        return new Dictionary<string, KInode>
        {
            ["accept_ra"] = fs.NewInode(ctx, root, 0x1A4, new AtomicInt32File(acceptRA.Load, acceptRA.Store, 0, 2, acceptRA)),
        };
    }

    /// <summary>Adds the integer files and the forwarding switch of conf/[link] (Go addLinkConfValueFiles).</summary>
    private static void AddLinkConfValueFiles(IContext ctx, ProcFilesystem fs, Credentials root, IStack stack, int id, Dictionary<string, KInode> files)
    {
        files["forwarding"] = fs.NewInode(ctx, root, 0x1A4, new LinkForwarding(stack, id));
        foreach (ConfInt c in SysNode.IPv4ConfInts)
        {
            files[c.Name] = fs.NewInode(ctx, root, 0x1A4, new LinkConfFile(stack, id, ConfDirIPv4, c));
        }
    }

    /// <summary>The files of neigh/[link] (Go linkNeighFiles).</summary>
    private static Dictionary<string, KInode> LinkNeighFiles(IContext ctx, ProcFilesystem fs, Credentials root, IStack stack, int id)
    {
        var files = new Dictionary<string, KInode>(SysNode.IPv4NeighInts.Length);
        foreach (ConfInt c in SysNode.IPv4NeighInts)
        {
            files[c.Name] = fs.NewInode(ctx, root, 0x1A4, new LinkConfFile(stack, id, NeighDirIPv4, c));
        }
        return files;
    }
}

/// <summary>
/// A conf directory whose link subdirectories follow the links of the
/// network stack (Go netConfDir). A lookup or an open of the directory
/// first adds the subdirectories of new links and removes those of deleted
/// links.
/// </summary>
internal sealed partial class NetConfDir : LazySysDir
{
    private readonly IStack _stack;

    // Serializes SyncLinks calls.
    private readonly System.Threading.Lock _syncMu = new();

    public NetConfDir(ProcFilesystem fs, KernelT k, Credentials creds, string path, IStack stack)
        : base(fs, k, creds, path) => _stack = stack;

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        SyncLinks(ctx);
        return base.Lookup(ctx, name, out inode);
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry kd, OpenOptions opts, out FileDescription? fd)
    {
        SyncLinks(ctx);
        return base.Open(ctx, rp, kd, opts, out fd);
    }

    /// <summary>
    /// Makes the subdirectories match the links of the stack. The
    /// subdirectories all and default always stay.
    /// </summary>
    private void SyncLinks(IContext ctx)
    {
        Populate(ctx);
        lock (_syncMu)
        {
            var have = new Dictionary<string, int>();
            Children.ForEachChild((name, child) =>
            {
                if (child is NetLinkDir link)
                {
                    have[name.ToString()] = link.Id;
                }
            });
            (List<string> stale, List<(string Name, int Id)> add) = SysXplat.DiffLinkDirs(have, SysXplat.LiveLinks(_stack));
            foreach (string name in stale)
            {
                if (Children.RemoveStatic(ctx, ByteString.FromString(name)) == Errno.NOERRNO)
                {
                    DecLinks();
                }
            }
            foreach ((string name, int id) in add)
            {
                var child = LazySysDir.Init(ctx, new NetLinkDir(Fs, K, Creds, Path + "/" + name, _stack, id, name));
                child.Children.Populate(SysXplat.LinkConfFiles(ctx, Fs, Creds, _stack, Path, id));
                child.MarkPopulated();
                Children.Populate(new Dictionary<string, KInode> { [name] = child });
                IncLinks(1);
            }
        }
    }
}

/// <summary>
/// The conf directory of one network link (Go netLinkDir). A path walk
/// drops its cached dentry when the link no longer exists, or when a new
/// link took the name of the old one.
/// </summary>
internal sealed partial class NetLinkDir : LazySysDir
{
    private readonly IStack _stack;

    // The index of the link. Link indexes never repeat. Immutable.
    internal readonly int Id;

    // The name of the link. Immutable.
    private readonly string _link;

    public NetLinkDir(ProcFilesystem fs, KernelT k, Credentials creds, string path, IStack stack, int id, string link)
        : base(fs, k, creds, path)
    {
        _stack = stack;
        Id = id;
        _link = link;
    }

    /// <inheritdoc/>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) =>
        SysXplat.LinkDirValid(SysXplat.LiveLinks(_stack), Id, _link);
}

/// <summary>
/// /proc/sys/net/ipv4/conf/[link]/route_localnet (Go
/// routeLocalnetLinkData). The value belongs to one link.
/// </summary>
internal sealed class RouteLocalnetLinkData(IStack stack, int id) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    internal int SavedId => id;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (stack is not ILinkRouteLocalnet s)
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = s.LinkRouteLocalnet(id, out bool enabled);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        buf.Write(enabled ? "1\n"u8 : "0\n"u8);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0)
        {
            return Errno.EINVAL;
        }
        if (stack is not ILinkRouteLocalnet s)
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = SysctlWrite.ReadOne(ctx, src, offset, out int v, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        err = s.SetLinkRouteLocalnet(id, v != 0);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = c;
        return Errno.NOERRNO;
    }
}

/// <summary>
/// A sysctl whose value is 0 or 1 (Go boolSysctlFile). A write of any other
/// non-zero number stores 1, as Linux does for the bridge-nf-call files.
/// </summary>
internal sealed class BoolSysctlFile(StrongBoxInt32 val) : DynamicInode, IWritableDynamicBytesSource
{
    internal StrongBoxInt32 SavedVal => val;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteInt(buf, val.Load());
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        Errno err = SysctlWrite.ReadOne(ctx, src, offset, out int v, out n);
        if (err != Errno.NOERRNO || n == 0)
        {
            n = 0;
            return err;
        }
        val.Store(v != 0 ? 1 : 0);
        return Errno.NOERRNO;
    }
}

/// <summary>
/// bridge-nf-call-iptables or bridge-nf-call-ip6tables (Go
/// nsBridgeNetfilter). The value belongs to the network namespace of the
/// caller; stack serves a caller without one.
/// </summary>
internal sealed class NsBridgeNetfilter(IStack stack, NetworkProtocolNumber protocol) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    internal NetworkProtocolNumber SavedProtocol => protocol;

    private Errno BridgeStack(IContext ctx, out IBridgeNetfilterStack? s)
    {
        s = SysNode.SysctlStack(ctx, stack) as IBridgeNetfilterStack;
        return s is null ? Errno.ENOENT : Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Errno err = BridgeStack(ctx, out IBridgeNetfilterStack? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ProcText.WriteInt(buf, s!.BridgeNetfilter(protocol) ? 1 : 0);
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        Errno err = SysctlWrite.ReadOne(ctx, src, offset, out int v, out n);
        if (err != Errno.NOERRNO || n == 0)
        {
            n = 0;
            return err;
        }
        err = BridgeStack(ctx, out IBridgeNetfilterStack? s);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        s!.SetBridgeNetfilter(protocol, v != 0);
        return Errno.NOERRNO;
    }
}

/// <summary>A per-link integer of conf or neigh (Go linkConfFile).</summary>
internal sealed class LinkConfFile(IStack stack, int id, string dir, ConfInt conf) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    internal int SavedId => id;

    internal string SavedDir => dir;

    internal ConfInt SavedConf => conf;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (stack is not ILinkConfStack s)
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = s.LinkConfValue(id, dir, conf.Name, conf.Def, out int v);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ProcText.WriteInt(buf, v);
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0)
        {
            return Errno.EINVAL;
        }
        if (stack is not ILinkConfStack s)
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = SysctlWrite.ReadOne(ctx, src, offset, out int v, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        err = s.SetLinkConfValue(id, dir, conf.Name, v);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = c;
        return Errno.NOERRNO;
    }
}

/// <summary>conf/[link]/forwarding (Go linkForwarding).</summary>
internal sealed class LinkForwarding(IStack stack, int id) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    internal int SavedId => id;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (stack is not ILinkForwardingStack s)
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = s.LinkForwarding(id, out bool on);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        buf.Write(on ? "1\n"u8 : "0\n"u8);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0)
        {
            return Errno.EINVAL;
        }
        if (stack is not ILinkForwardingStack s)
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = SysctlWrite.ReadOne(ctx, src, offset, out int v, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        err = s.SetLinkForwarding(id, v != 0);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = c;
        return Errno.NOERRNO;
    }
}

/// <summary>conf/{all,default}/rp_filter (Go nsRPFilter).</summary>
internal sealed class NsRPFilter(IStack? stack, bool isDefault) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack? SavedStack => stack;

    internal bool SavedIsDefault => isDefault;

    private Errno RpStack(IContext ctx, out IRPFilterStack? s)
    {
        s = SysNode.SysctlStack(ctx, stack) as IRPFilterStack;
        return s is null ? Errno.ENOENT : Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Errno err = RpStack(ctx, out IRPFilterStack? s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ProcText.WriteInt(buf, isDefault ? s!.RPFilterDefault() : s!.RPFilterAll());
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        Errno err = SysctlWrite.ReadOne(ctx, src, offset, out int v, out n);
        if (err != Errno.NOERRNO || n == 0)
        {
            n = 0;
            return err;
        }
        err = RpStack(ctx, out IRPFilterStack? s);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        if (isDefault)
        {
            s!.SetRPFilterDefault(v);
        }
        else
        {
            s!.SetRPFilterAll(v);
        }
        return Errno.NOERRNO;
    }
}

/// <summary>conf/[link]/rp_filter (Go linkRPFilter).</summary>
internal sealed class LinkRPFilter(IStack stack, int id) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    internal int SavedId => id;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (stack is not ILinkRPFilterStack s)
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = s.LinkRPFilter(id, out int v);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ProcText.WriteInt(buf, v);
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        Errno err = SysctlWrite.ReadOne(ctx, src, offset, out int v, out n);
        if (err != Errno.NOERRNO || n == 0)
        {
            n = 0;
            return err;
        }
        if (stack is not ILinkRPFilterStack s)
        {
            n = 0;
            return Errno.EOPNOTSUPP;
        }
        err = s.SetLinkRPFilter(id, v);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        return Errno.NOERRNO;
    }
}
