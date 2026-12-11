// Port of pkg/sentry/fsimpl/proc/tasks_sys.go, yama.go, and keys.go.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Tcpip;
using Gvx.Usermem;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KernelContextID = Gvx.Sentry.Kernel.ContextID;
using PipePkg = Gvx.Sentry.Kernel.Pipe.Pipe;
using VersionPkg = Gvx.Sentry.Kernel.Version;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>
/// A /proc/sys directory whose children are created on first use (Go
/// lazySysDir). Most workloads access few of the many /proc/sys inodes.
/// It is only used for directories that have children, so HasChildren need
/// not populate it.
/// </summary>
internal partial class LazySysDir : StaticDirectory
{
    internal readonly ProcFilesystem Fs;
    internal readonly KernelT K;
    internal readonly Credentials Creds;

    // The path of the directory relative to /proc/sys. It identifies the
    // children to create. Immutable.
    internal readonly string Path;

    private readonly System.Threading.Lock _populateMu = new();
    private volatile bool _populated;

    protected LazySysDir(ProcFilesystem fs, KernelT k, Credentials creds, string path)
    {
        Fs = fs;
        K = k;
        Creds = creds;
        Path = path;
    }

    // Go newLazySysDir.
    internal static T Init<T>(IContext ctx, T d)
        where T : LazySysDir
    {
        d.Init(ctx, d.Creds, Linux.UNNAMED_MAJOR, d.Fs.DevMinor, d.Fs.NextIno(), new FileMode(0x16D /* 0555 */),
            new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndZero });
        d.InitRefs();
        d.Children.Init(default);
        // Set the link count of the populated directory now, so that Stat
        // does not need to populate d.
        d.IncLinks((uint)SysDirs.SysSubdirs(d.Path).Length);
        return d;
    }

    internal static LazySysDir New(IContext ctx, ProcFilesystem fs, Credentials creds, KernelT k, string path) =>
        Init(ctx, new LazySysDir(fs, k, creds, path));

    internal bool Populated => _populated;

    internal void MarkPopulated() => _populated = true;

    /// <summary>Creates the children of d if it is not already populated.</summary>
    internal void Populate(IContext ctx)
    {
        if (_populated)
        {
            return;
        }
        lock (_populateMu)
        {
            if (_populated)
            {
                return;
            }
            // sysDirChildren creates subdirectories only from sysSubdirs, so
            // the link count set by newLazySysDir is correct unless
            // sysDirFiles returns a directory.
            uint links = Children.Populate(SysDirs.SysDirChildren(ctx, Fs, Creds, K, Path));
            uint want = (uint)SysDirs.SysSubdirs(Path).Length;
            if (links != want)
            {
                throw new InvalidOperationException($"/proc/sys/{Path} populated {links} subdirectories, want {want}");
            }
            _populated = true;
        }
    }

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        Populate(ctx);
        return base.Lookup(ctx, name, out inode);
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry kd, OpenOptions opts, out FileDescription? fd)
    {
        // Populate before GenericDirectoryFD reads the children.
        Populate(ctx);
        return base.Open(ctx, rp, kd, opts, out fd);
    }

    /// <inheritdoc/>
    public override bool HasChildren() => !_populated || base.HasChildren();

    /// <inheritdoc/>
    public override string RefType() => "proc.lazySysDir";
}

/// <summary>The /proc/sys tree (Go tasks_sys.go functions).</summary>
internal static class SysDirs
{
    /// <summary>Returns the inode of /proc/sys (Go filesystem.newSysDir).</summary>
    public static KInode NewSysDir(IContext ctx, ProcFilesystem fs, Credentials root, KernelT k) => LazySysDir.New(ctx, fs, root, k, "");

    /// <summary>
    /// The names of the subdirectories of the /proc/sys directory at path,
    /// relative to /proc/sys (Go sysSubdirs). All are lazy directories.
    /// </summary>
    public static string[] SysSubdirs(string path)
    {
        if (SysXplat.SysSubdirsXplat(path) is { } subdirs)
        {
            return subdirs;
        }
        return path switch
        {
            "" => s_root,
            "kernel" => s_kernel,
            "net" => s_net,
            "net/ipv4" or "net/ipv6" => s_conf,
            "net/ipv4/conf" or "net/ipv6/conf" => s_allDefault,
            _ => [],
        };
    }

    private static readonly string[] s_root = ["kernel", "fs", "vm", "user", "net"];
    private static readonly string[] s_kernel = ["random", "yama", "keys"];
    private static readonly string[] s_net = ["ipv4", "core", "ipv6"];
    private static readonly string[] s_conf = ["conf"];
    private static readonly string[] s_allDefault = ["all", "default"];

    /// <summary>
    /// The children of the /proc/sys directory at path, relative to /proc/sys
    /// (Go filesystem.sysDirChildren).
    /// </summary>
    public static Dictionary<string, KInode> SysDirChildren(IContext ctx, ProcFilesystem fs, Credentials root, KernelT k, string path)
    {
        // TODO(gvisor.dev/issue/1833): Support for using the network stack in
        // the network namespace of the calling process. The stack of the root
        // network namespace is set when the kernel is initialized and does not
        // change after that, so it is safe to retrieve it here.
        IStack? stack = k.RootNetworkNamespace()?.Stack();

        Dictionary<string, KInode> children = SysDirFiles(ctx, fs, root, k, stack, path) ?? [];
        string[] subdirs = SysSubdirs(path);
        SysNode.AddNodeSysctlFiles(ctx, fs, root, k, stack, path, children);
        foreach (string name in subdirs)
        {
            if (path.Length == 0 && name == "net" && stack is null)
            {
                // Without a network stack, /proc/sys/net is empty.
                children[name] = fs.NewStaticDir(ctx, root, null);
                continue;
            }
            string subdir = path.Length == 0 ? name : path + "/" + name;
            children[name] = SysXplat.NewSysSubdir(ctx, fs, root, k, stack, subdir);
        }
        return children;
    }

    private static KInode Static(ProcFilesystem fs, IContext ctx, Credentials root, uint perm, string data) =>
        fs.NewInode(ctx, root, perm, StaticFile.New(data));

    // Go ipcData.
    private static KInode Ipc(ProcFilesystem fs, IContext ctx, Credentials root, ulong v) =>
        Static(fs, ctx, root, 0x124, v.ToString(System.Globalization.CultureInfo.InvariantCulture));

    /// <summary>
    /// The non-directory children of the /proc/sys directory at path (Go
    /// filesystem.sysDirFiles). stack is the stack of the root network
    /// namespace.
    /// </summary>
    private static Dictionary<string, KInode>? SysDirFiles(IContext ctx, ProcFilesystem fs, Credentials root, KernelT k, IStack? stack, string path)
    {
        var c = System.Globalization.CultureInfo.InvariantCulture;
        switch (path)
        {
            case "":
            case "net":
            case "net/ipv4/conf":
            case "net/ipv6/conf":
                // These directories only contain subdirectories.
                return null;
            case "kernel":
                return new Dictionary<string, KInode>
                {
                    ["cap_last_cap"] = Static(fs, ctx, root, 0x124, $"{Linux.CAP_LAST_CAP}\n"),
                    ["hostname"] = fs.NewInode(ctx, root, 0x124, new HostnameData()),
                    ["domainname"] = fs.NewInode(ctx, root, 0x124, new DomainnameData()),
                    ["overflowgid"] = Static(fs, ctx, root, 0x124, $"{AuthPkg.OverflowGID.Value}\n"),
                    ["overflowuid"] = Static(fs, ctx, root, 0x124, $"{AuthPkg.OverflowUID.Value}\n"),
                    ["pid_max"] = Static(fs, ctx, root, 0x1A4, $"{KernelConsts.TasksLimit}\n"),
                    ["randomize_va_space"] = Static(fs, ctx, root, 0x1A4, "2\n"),
                    ["sem"] = Static(fs, ctx, root, 0x124, string.Create(c, $"{Linux.SEMMSL}\t{Linux.SEMMNS}\t{Linux.SEMOPM}\t{Linux.SEMMNI}\n")),
                    ["shmall"] = Ipc(fs, ctx, root, Linux.SHMALL),
                    ["shmmax"] = Ipc(fs, ctx, root, Linux.SHMMAX),
                    ["shmmni"] = Ipc(fs, ctx, root, Linux.SHMMNI),
                    ["msgmni"] = Ipc(fs, ctx, root, Linux.MSGMNI),
                    ["msgmax"] = Ipc(fs, ctx, root, Linux.MSGMAX),
                    ["msgmnb"] = Ipc(fs, ctx, root, Linux.MSGMNB),
                    ["osrelease"] = Static(fs, ctx, root, 0x124, VersionPkg.LinuxRelease()),
                    ["ostype"] = Static(fs, ctx, root, 0x124, VersionPkg.LinuxSysname),
                    ["version"] = Static(fs, ctx, root, 0x124, VersionPkg.LinuxVersion),
                };
            case "kernel/random":
                return new Dictionary<string, KInode>
                {
                    ["boot_id"] = Static(fs, ctx, root, 0x124, k.BootID() + "\n"),
                    ["uuid"] = fs.NewInode(ctx, root, 0x124, new UuidData()),
                };
            case "kernel/yama":
                return new Dictionary<string, KInode>
                {
                    ["ptrace_scope"] = fs.NewInode(ctx, root, 0x1A4, new YamaPtraceScope(k)),
                };
            case "kernel/keys":
                return new Dictionary<string, KInode>
                {
                    ["maxkeys"] = fs.NewInode(ctx, root, 0x1A4, new MaxKeySize(k)),
                };
            case "fs":
                return new Dictionary<string, KInode>
                {
                    // AIO contexts are not limited or counted system-wide, so
                    // report Linux's default limit and no contexts in use.
                    ["aio-max-nr"] = Static(fs, ctx, root, 0x124, "65536\n"),
                    ["aio-nr"] = Static(fs, ctx, root, 0x124, "0\n"),
                    ["file-max"] = Static(fs, ctx, root, 0x124, $"{long.MaxValue}\n"),
                    ["file-nr"] = fs.NewInode(ctx, root, 0x124, new FileNrData(k.VFS())),
                    ["mount-max"] = fs.NewInode(ctx, root, 0x1A4, new AtomicInt32File(
                        () => Volatile.Read(ref k.VFS().MountMax), v => Volatile.Write(ref k.VFS().MountMax, v), 1, int.MaxValue, k.VFS())),
                    ["nr_open"] = fs.NewInode(ctx, root, 0x1A4, new AtomicInt32File(
                        () => k.MaxFDLimit.Load(), v => k.MaxFDLimit.Store(v), 8, KernelConsts.MaxFdLimit, k)),
                    ["pipe-max-size"] = Static(fs, ctx, root, 0x1A4, $"{PipePkg.MaximumPipeSize}\n"),
                };
            case "vm":
                return new Dictionary<string, KInode>
                {
                    ["max_map_count"] = Static(fs, ctx, root, 0x124, "2147483647\n"),
                    ["mmap_min_addr"] = fs.NewInode(ctx, root, 0x124, new MmapMinAddrData(k)),
                    ["overcommit_memory"] = Static(fs, ctx, root, 0x124, "0\n"),
                };
            case "user":
                return new Dictionary<string, KInode>
                {
                    ["max_user_namespaces"] = fs.NewInode(ctx, root, 0x1A4, new MaxUserNamespacesData()),
                };
            case "net/ipv4":
                return new Dictionary<string, KInode>
                {
                    ["ip_forward"] = fs.NewInode(ctx, root, 0x1A4, new IpForwarding(stack!, SysNet.IPv4)),
                    ["ip_local_port_range"] = fs.NewInode(ctx, root, 0x1A4, new PortRange(stack!)),
                    ["tcp_recovery"] = fs.NewInode(ctx, root, 0x1A4, new TcpRecoveryData(stack!)),
                    ["tcp_rmem"] = fs.NewInode(ctx, root, 0x1A4, new TcpMemData(stack!, false)),
                    ["tcp_sack"] = fs.NewInode(ctx, root, 0x1A4, new TcpSackData(stack!)),
                    ["tcp_wmem"] = fs.NewInode(ctx, root, 0x1A4, new TcpMemData(stack!, true)),

                    // The following files are simple stubs until they are
                    // implemented in netstack, most of these files are
                    // configuration related. We use the value closest to the
                    // actual netstack behavior or any empty file, all of these
                    // files will have mode 0444 (read-only for all users).
                    ["ip_local_reserved_ports"] = Static(fs, ctx, root, 0x124, ""),
                    ["ipfrag_time"] = Static(fs, ctx, root, 0x124, "30"),
                    ["ip_nonlocal_bind"] = Static(fs, ctx, root, 0x124, "0"),
                    ["ip_no_pmtu_disc"] = Static(fs, ctx, root, 0x124, "1"),

                    // tcp_allowed_congestion_control tell the user what they
                    // are able to do as an unprivledged process so we leave it
                    // empty.
                    ["tcp_allowed_congestion_control"] = Static(fs, ctx, root, 0x124, ""),
                    ["tcp_available_congestion_control"] = Static(fs, ctx, root, 0x124, "reno"),
                    ["tcp_congestion_control"] = Static(fs, ctx, root, 0x124, "reno"),

                    // Many of the following stub files are features netstack
                    // doesn't support. The unsupported features return "0" to
                    // indicate they are disabled.
                    ["tcp_base_mss"] = Static(fs, ctx, root, 0x124, "1280"),
                    ["tcp_dsack"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_early_retrans"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_fack"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_fastopen"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_fastopen_key"] = Static(fs, ctx, root, 0x124, ""),
                    ["tcp_invalid_ratelimit"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_keepalive_intvl"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_keepalive_probes"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_keepalive_time"] = Static(fs, ctx, root, 0x124, "7200"),
                    ["tcp_mtu_probing"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_no_metrics_save"] = Static(fs, ctx, root, 0x124, "1"),
                    ["tcp_probe_interval"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_probe_threshold"] = Static(fs, ctx, root, 0x124, "0"),
                    ["tcp_retries1"] = Static(fs, ctx, root, 0x124, "3"),
                    ["tcp_retries2"] = Static(fs, ctx, root, 0x124, "15"),
                    ["tcp_rfc1337"] = Static(fs, ctx, root, 0x124, "1"),
                    ["tcp_slow_start_after_idle"] = Static(fs, ctx, root, 0x124, "1"),
                    ["tcp_synack_retries"] = Static(fs, ctx, root, 0x124, "5"),
                    ["tcp_syn_retries"] = Static(fs, ctx, root, 0x124, "3"),
                    ["tcp_timestamps"] = Static(fs, ctx, root, 0x124, "1"),
                };
            case "net/ipv4/conf/all":
            case "net/ipv4/conf/default":
                // route_localnet toggles acceptance of martian loopback
                // packets on non-loopback NICs (kube-proxy enables this). It is
                // backed by the IPv4 protocol's AllowExternalLoopbackTraffic.
                return new Dictionary<string, KInode>
                {
                    ["route_localnet"] = fs.NewInode(ctx, root, 0x1A4, new RouteLocalnetData(stack!)),
                };
            case "net/core":
                return new Dictionary<string, KInode>
                {
                    ["default_qdisc"] = Static(fs, ctx, root, 0x124, "pfifo_fast"),
                    ["message_burst"] = Static(fs, ctx, root, 0x124, "10"),
                    ["message_cost"] = Static(fs, ctx, root, 0x124, "5"),
                    ["optmem_max"] = Static(fs, ctx, root, 0x124, "0"),
                    ["rmem_default"] = Static(fs, ctx, root, 0x124, "212992"),
                    ["rmem_max"] = Static(fs, ctx, root, 0x124, "212992"),
                    ["somaxconn"] = Static(fs, ctx, root, 0x124, "1024"),
                    ["wmem_default"] = Static(fs, ctx, root, 0x124, "212992"),
                    ["wmem_max"] = Static(fs, ctx, root, 0x124, "212992"),
                };
            case "net/ipv6":
                return new Dictionary<string, KInode>
                {
                    ["bindv6only"] = Static(fs, ctx, root, 0x124, "0"),
                    ["ip6frag_time"] = Static(fs, ctx, root, 0x124, "60"),
                    ["ip_nonlocal_bind"] = Static(fs, ctx, root, 0x124, "0"),
                    ["auto_flowlabels"] = Static(fs, ctx, root, 0x124, "1"),
                };
            case "net/ipv6/conf/all":
                return new Dictionary<string, KInode>
                {
                    ["forwarding"] = fs.NewInode(ctx, root, 0x1A4, new IpForwarding(stack!, SysNet.IPv6)),
                    ["keep_addr_on_down"] = fs.NewInode(ctx, root, 0x1A4, new Ipv6KeepAddrOnDown(stack!)),
                };
            case "net/ipv6/conf/default":
            {
                // Stub for conf/default/forwarding.
                var val = new StrongBoxInt32();
                return new Dictionary<string, KInode>
                {
                    ["forwarding"] = fs.NewInode(ctx, root, 0x1A4, new AtomicInt32File(val.Load, val.Store, 0, 1, val)),
                };
            }
        }
        if (SysXplat.SysNetXplatFiles(ctx, fs, root, stack, path) is { } files)
        {
            return files;
        }
        throw new InvalidOperationException($"unknown /proc/sys directory {GoText.Quote(path)}");
    }
}

/// <summary>An int32 cell for sysctl files that own their value.</summary>
internal sealed class StrongBoxInt32
{
    private int _v;

    public StrongBoxInt32(int v = 0) => _v = v;

    public int Load() => Volatile.Read(ref _v);

    public void Store(int v) => Volatile.Write(ref _v, v);
}

/// <summary>Network protocol numbers used by the sysctl files.</summary>
internal static class SysNet
{
    public const NetworkProtocolNumber IPv4 = (NetworkProtocolNumber)0x0800;
    public const NetworkProtocolNumber IPv6 = (NetworkProtocolNumber)0x86dd;
}

/// <summary>/proc/sys/vm/mmap_min_addr (Go mmapMinAddrData).</summary>
internal sealed class MmapMinAddrData(KernelT k) : DynamicInode
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteUint(buf, k.Platform.MinUserAddress().Value);
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/sys/kernel/hostname (Go hostnameData).</summary>
internal sealed partial class HostnameData : DynamicInode, IPollableDynamicBytesSource
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        var utsns = (UTSNamespace)ctx.Value(KernelContextID.CtxUTSNamespace)!;
        try
        {
            ProcText.WriteString(buf, utsns.HostName());
            ProcText.WriteByte(buf, (byte)'\n');
            return Errno.NOERRNO;
        }
        finally
        {
            utsns.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public DynamicBytesPoller GetDynamicBytesPoller(IContext ctx) => KernelT.KernelFromContext(ctx)!.HostNamePoller;
}

/// <summary>/proc/sys/kernel/domainname (Go domainnameData).</summary>
internal sealed partial class DomainnameData : DynamicInode, IPollableDynamicBytesSource
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        var utsns = (UTSNamespace)ctx.Value(KernelContextID.CtxUTSNamespace)!;
        try
        {
            ProcText.WriteString(buf, utsns.DomainName());
            ProcText.WriteByte(buf, (byte)'\n');
            return Errno.NOERRNO;
        }
        finally
        {
            utsns.DecRef(ctx);
        }
    }

    /// <inheritdoc/>
    public DynamicBytesPoller GetDynamicBytesPoller(IContext ctx) => KernelT.KernelFromContext(ctx)!.DomainNamePoller;
}

/// <summary>/proc/sys/kernel/random/uuid (Go uuidData).</summary>
internal sealed class UuidData : DynamicInode
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteString(buf, Rand.UUID());
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/sys/user/max_user_namespaces (Go maxUserNamespacesData).</summary>
internal sealed class MaxUserNamespacesData : DynamicInode, IWritableDynamicBytesSource
{
    /// <summary>
    /// In Linux, this file's access can be granted via CAP_SYS_RESOURCE in
    /// the caller's user namespace, and read-only access otherwise.
    /// </summary>
    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        if (((ats & AccessTypes.MayWrite) != 0 && !creds.HasSelfCapability(new Capability(Linux.CAP_SYS_RESOURCE))) || (ats & AccessTypes.MayExec) != 0)
        {
            return Errno.EACCES;
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        UserNamespace userns = AuthPkg.CredentialsFromContext(ctx).UserNamespace;
        ProcText.WriteInt(buf, userns.MaxUserNamespaces());
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0)
        {
            // Ignore partial writes.
            return Errno.EINVAL;
        }
        Span<int> buf = stackalloc int[1];
        Errno err = TaskFilesPkg.ParseInt32Vec(ctx, src, buf, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        // The limit is a non-negative count.
        if (buf[0] < 0)
        {
            return Errno.EINVAL;
        }
        AuthPkg.CredentialsFromContext(ctx).UserNamespace.SetMaxUserNamespaces(buf[0]);
        n = c;
        return Errno.NOERRNO;
    }
}

/// <summary>Writes of one int32 at offset 0, the common sysctl write (Go writes over ParseInt32Vec).</summary>
internal static class SysctlWrite
{
    public static Errno ReadOne(IContext ctx, IOSequence src, long offset, out int v, out long n)
    {
        v = 0;
        n = 0;
        if (offset != 0)
        {
            // No need to handle partial writes thus far.
            return Errno.EINVAL;
        }
        Span<int> buf = stackalloc int[1];
        Errno err = TaskFilesPkg.ParseInt32Vec(ctx, src, buf, out n);
        v = buf[0];
        return err;
    }
}

/// <summary>/proc/sys/net/ipv6/conf/all/keep_addr_on_down (Go ipv6KeepAddrOnDown).</summary>
internal sealed class Ipv6KeepAddrOnDown(IStack stack) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        buf.Write(stack.IPv6KeepAddrOnDown() ? "1\n"u8 : "0\n"u8);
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
        err = stack.SetIPv6KeepAddrOnDown(v > 0);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/sys/net/ipv4/tcp_sack (Go tcpSackData).</summary>
internal sealed class TcpSackData(IStack stack) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Errno err = stack.TCPSACKEnabled(out bool enabled);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Technically, this is not quite compatible with Linux. Linux stores
        // these as an integer, so if you write "2" into tcp_sack, you should
        // get 2 back. Tough luck.
        buf.Write(enabled ? "1\n"u8 : "0\n"u8);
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
        return stack.SetTCPSACKEnabled(v != 0);
    }
}

/// <summary>/proc/sys/net/ipv4/tcp_recovery (Go tcpRecoveryData).</summary>
internal sealed class TcpRecoveryData(IStack stack) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Errno err = stack.TCPRecovery(out TCPLossRecovery recovery);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ProcText.WriteInt(buf, (int)recovery);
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
        err = stack.SetTCPRecovery((TCPLossRecovery)v);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/sys/net/ipv4/tcp_rmem and tcp_wmem (Go tcpMemData).</summary>
internal sealed class TcpMemData(IStack stack, bool write) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;
    internal bool SavedWrite => write;

    // Serializes reads and read-modify-write updates through this source.
    private readonly System.Threading.Lock _mu = new();

    private Errno ReadSizeLocked(out TCPBufferSize size) =>
        write ? stack.TCPSendBufferSize(out size) : stack.TCPReceiveBufferSize(out size);

    private Errno WriteSizeLocked(TCPBufferSize size) =>
        write ? stack.SetTCPSendBufferSize(size) : stack.SetTCPReceiveBufferSize(size);

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        lock (_mu)
        {
            Errno err = ReadSizeLocked(out TCPBufferSize size);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ProcText.WriteInt(buf, size.Min);
            ProcText.WriteByte(buf, (byte)'\t');
            ProcText.WriteInt(buf, size.Default);
            ProcText.WriteByte(buf, (byte)'\t');
            ProcText.WriteInt(buf, size.Max);
            ProcText.WriteByte(buf, (byte)'\n');
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0)
        {
            // No need to handle partial writes thus far.
            return Errno.EINVAL;
        }
        lock (_mu)
        {
            Errno err = ReadSizeLocked(out TCPBufferSize size);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Span<int> buf = [(int)size.Min, (int)size.Default, (int)size.Max];
            err = TaskFilesPkg.ParseInt32Vec(ctx, src, buf, out long c);
            if (err != Errno.NOERRNO || c == 0)
            {
                return err;
            }
            var newSize = new TCPBufferSize { Min = buf[0], Default = buf[1], Max = buf[2] };
            err = WriteSizeLocked(newSize);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            n = c;
            return Errno.NOERRNO;
        }
    }
}

/// <summary>
/// /proc/sys/net/ipv4/ip_forward and /proc/sys/net/ipv6/conf/all/forwarding
/// (Go ipForwarding). The value is the last one written, which may differ
/// from the forwarding state of individual interfaces.
/// </summary>
internal sealed class IpForwarding(IStack stack, NetworkProtocolNumber protocol) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;
    internal NetworkProtocolNumber SavedProtocol => protocol;
    internal bool SavedEnabled { get => _enabled; set => _enabled = value; }

    private readonly System.Threading.Lock _mu = new();
    private bool _enabled;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        bool enabled;
        lock (_mu)
        {
            enabled = _enabled;
        }
        // Linux preserves the written integer; this file reports a boolean,
        // so a nonzero value such as "2" is read back as "1".
        buf.Write(enabled ? "1\n"u8 : "0\n"u8);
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
        bool enabled = v != 0;
        lock (_mu)
        {
            err = stack.SetForwarding(protocol, enabled);
            if (err != Errno.NOERRNO)
            {
                n = 0;
                return err;
            }
            _enabled = enabled;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>
/// /proc/sys/net/ipv4/conf/{all,default}/route_localnet (Go
/// routeLocalnetData). Enabling it accepts martian loopback packets.
/// </summary>
internal sealed class RouteLocalnetData(IStack stack) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Errno err = stack.GetAllowExternalLoopbackTraffic(SysNet.IPv4, out bool enabled);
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
        Errno err = SysctlWrite.ReadOne(ctx, src, offset, out int v, out n);
        if (err != Errno.NOERRNO || n == 0)
        {
            n = 0;
            return err;
        }
        err = stack.SetAllowExternalLoopbackTraffic(SysNet.IPv4, v != 0);
        if (err != Errno.NOERRNO)
        {
            n = 0;
            return err;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/sys/net/ipv4/ip_local_port_range (Go portRange).</summary>
internal sealed class PortRange(IStack stack) : DynamicInode, IWritableDynamicBytesSource
{
    internal IStack SavedStack => stack;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        (ushort start, ushort end) = SysNode.SysctlStack(ctx, stack)!.PortRange();
        ProcText.WriteUint(buf, start);
        ProcText.WriteByte(buf, (byte)' ');
        ProcText.WriteUint(buf, end);
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (offset != 0)
        {
            // No need to handle partial writes thus far.
            return Errno.EINVAL;
        }
        Span<int> ports = stackalloc int[2];
        Errno err = TaskFilesPkg.ParseInt32Vec(ctx, src, ports, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        // Port numbers must be uint16s.
        if (ports[0] < 0 || ports[1] < 0 || ports[0] > ushort.MaxValue || ports[1] > ushort.MaxValue)
        {
            return Errno.EINVAL;
        }
        err = SysNode.SysctlStack(ctx, stack)!.SetPortRange((ushort)ports[0], (ushort)ports[1]);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = c;
        return Errno.NOERRNO;
    }
}

/// <summary>A sysctl backed by an int32 (Go atomicInt32File).</summary>
internal sealed class AtomicInt32File(Func<int> load, Action<int> store, int min, int max, object target) : DynamicInode, IWritableDynamicBytesSource
{
    // The int32 the file reads: a Kernel (MaxFDLimit), a VirtualFilesystem (MountMax), or its own box.
    internal object SavedTarget => target;
    internal int SavedMin => min;
    internal int SavedMax => max;
    internal int SavedValue => load();

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteInt(buf, load());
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
        if (v < min || v > max)
        {
            n = 0;
            return Errno.EINVAL;
        }
        store(v);
        return Errno.NOERRNO;
    }
}

/// <summary>
/// /proc/sys/fs/file-nr (Go fileNrData). Like Linux's proc_nr_files, the
/// fields are the allocated file count, the unused file count (always 0),
/// and the maximum number of files.
/// </summary>
internal sealed class FileNrData(VirtualFilesystem vfs) : DynamicInode
{
    internal VirtualFilesystem SavedVfs => vfs;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteInt(buf, vfs.NumFiles());
        buf.Write("\t0\t"u8);
        ProcText.WriteInt(buf, long.MaxValue);
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/sys/kernel/yama/ptrace_scope (Go yamaPtraceScope).</summary>
internal sealed class YamaPtraceScope(KernelT k) : DynamicInode, IWritableDynamicBytesSource
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteInt(buf, k.YAMAPtraceScope.Load());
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
        Span<int> buf = stackalloc int[1];
        Errno err = TaskFilesPkg.ParseInt32Vec(ctx, src, buf, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        if (buf[0] < Linux.YAMA_SCOPE_DISABLED || buf[0] > Linux.YAMA_SCOPE_RELATIONAL)
        {
            return Errno.EINVAL;
        }
        k.YAMAPtraceScope.Store(buf[0]);
        n = c;
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/sys/kernel/keys/maxkeys (Go maxKeySize).</summary>
internal sealed class MaxKeySize(KernelT k) : DynamicInode, IWritableDynamicBytesSource
{
    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteInt(buf, k.MaxKeySetSize.Load());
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
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        if (!creds.HasRootCapability(new Capability(Linux.CAP_SYS_ADMIN)))
        {
            return Errno.EPERM;
        }
        Span<int> buf = stackalloc int[1];
        Errno err = TaskFilesPkg.ParseInt32Vec(ctx, src, buf, out long c);
        if (err != Errno.NOERRNO || c == 0)
        {
            return err;
        }
        if (buf[0] <= 0)
        {
            return Errno.EINVAL;
        }
        k.MaxKeySetSize.Store(buf[0]);
        n = c;
        return Errno.NOERRNO;
    }
}
