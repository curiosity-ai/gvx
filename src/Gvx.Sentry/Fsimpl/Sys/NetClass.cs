// Port of pkg/sentry/fsimpl/sys/netclass_xplat.go, ipset_xplat.go, and
// xtrecent_xplat.go.
//
// The xt_recent module of the netfilter port does not exist yet, so the
// xt_recent parameters read the Go defaults of a missing module (100 and 0)
// and writes fail with ENOENT, as Go's do without a netstack stack.

using System.Buffers;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using IpsetModule = Gvx.Ipset.Module;
using IpsetRegistry = Gvx.Ipset.Registry;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using ProcText = Gvx.Sentry.Fsimpl.Proc.ProcText;

namespace Gvx.Sentry.Fsimpl.Sys;

/// <summary>
/// Link kinds with their own sysfs rules (Go netstack.LinkKind's NoLinkLayer
/// and OperStateUnknown). The netstack port registers its kinds here.
/// </summary>
public static class NetLinkKinds
{
    private static readonly System.Threading.Lock s_mu = new();
    private static readonly Dictionary<string, (bool NoLinkLayer, bool OperStateUnknown)> s_kinds = [];

    /// <summary>Registers the rules of kind.</summary>
    public static void Register(string kind, bool noLinkLayer, bool operStateUnknown)
    {
        lock (s_mu)
        {
            s_kinds[kind] = (noLinkLayer, operStateUnknown);
        }
    }

    private static bool Lookup(string? kind, out (bool NoLinkLayer, bool OperStateUnknown) k)
    {
        lock (s_mu)
        {
            return s_kinds.TryGetValue(kind ?? "", out k);
        }
    }

    /// <summary>Whether links of kind have no link layer (Go netstack.LinkHasNoLinkLayer).</summary>
    public static bool LinkHasNoLinkLayer(string? kind) => Lookup(kind, out var k) && k.NoLinkLayer;

    /// <summary>The operstate name of a link of kind with flags, if the kind has a rule (Go netstack.LinkOperStateName).</summary>
    public static bool LinkOperStateName(string? kind, uint flags, out string name)
    {
        name = "";
        if (!Lookup(kind, out var k) || !k.OperStateUnknown)
        {
            return false;
        }
        name = (flags & Linux.IFF_UP) == 0 ? "down" : "unknown";
        return true;
    }
}

/// <summary>/sys/class/net, which lists the links of the reader (Go netClassDir).</summary>
internal sealed partial class NetClassDir : SysDir
{
    private SysFilesystem _fs = null!;
    private Credentials _creds = null!;

    public static KInode New(IContext ctx, SysFilesystem fs, Credentials creds)
    {
        var d = new NetClassDir { _fs = fs, _creds = creds };
        return fs.InitDir(ctx, creds, d, null);
    }

    // Go readerNetNamespace.
    private static InetNamespace? ReaderNetNamespace(IContext ctx)
    {
        if (KernelT.TaskFromContext(ctx) is { } t)
        {
            return t.NetworkNamespace();
        }
        return KernelT.KernelFromContext(ctx)?.RootNetworkNamespace();
    }

    // Go readerLinks.
    internal static (IStack? Stack, Dictionary<int, Interface>? Links) ReaderLinks(IContext ctx)
    {
        IStack? st = ReaderNetNamespace(ctx)?.Stack() ?? Inet.Inet.StackFromContext(ctx);
        return st is null ? (null, null) : (st, st.Interfaces());
    }

    // Go findLink.
    internal static bool FindLink(IContext ctx, string name, out IStack? st, out int id, out Interface nic)
    {
        (st, Dictionary<int, Interface>? links) = ReaderLinks(ctx);
        if (links is not null)
        {
            foreach ((int i, Interface n) in links)
            {
                if (n.Name == name)
                {
                    id = i;
                    nic = n;
                    return true;
                }
            }
        }
        st = null;
        id = 0;
        nic = default;
        return false;
    }

    /// <inheritdoc/>
    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        inode = null;
        string n = Encoding.UTF8.GetString(name);
        if (!FindLink(ctx, n, out _, out _, out _))
        {
            return Errno.ENOENT;
        }
        inode = NetLinkDir.New(ctx, _fs, _creds, n);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset)
    {
        (_, Dictionary<int, Interface>? links) = ReaderLinks(ctx);
        var ids = new List<int>(links?.Keys ?? (IEnumerable<int>)[]);
        ids.Sort();
        long @base = offset - relOffset;
        for (int i = (int)relOffset; i < ids.Count; i++)
        {
            var dirent = new Dirent
            {
                Name = ByteString.FromString(links![ids[i]].Name ?? ""),
                Type = Linux.DT_DIR,
                Ino = _fs.NextIno(),
                NextOff = @base + i + 1,
            };
            Errno err = cb.Handle(dirent);
            if (err != Errno.NOERRNO)
            {
                newOffset = @base + i;
                return err;
            }
        }
        newOffset = @base + ids.Count;
        return Errno.NOERRNO;
    }
}

/// <summary>A /sys/class/net/[link] directory (Go netLinkDir).</summary>
internal sealed partial class NetLinkDir : SysDir
{
    private string _link = "";

    private static readonly (string Name, int Index)[] s_linkStatistics =
    [
        ("rx_bytes", 0), ("tx_bytes", 8),
        ("rx_packets", 1), ("tx_packets", 9),
        ("rx_errors", 2), ("tx_errors", 10),
        ("rx_dropped", 3), ("tx_dropped", 11),
    ];

    /// <summary>Returns the directory of link (Go filesystem.newNetLinkDir).</summary>
    public static KInode New(IContext ctx, SysFilesystem fs, Credentials creds, string link)
    {
        var stats = new Dictionary<string, KInode>(s_linkStatistics.Length);
        foreach ((string name, int index) in s_linkStatistics)
        {
            stats[name] = NetLinkFile.New(ctx, fs, creds, link, NetLinkFileKind.Statistic, index);
        }
        var contents = new Dictionary<string, KInode>
        {
            ["address"] = NetLinkFile.New(ctx, fs, creds, link, NetLinkFileKind.Address, 0),
            ["mtu"] = NetLinkFile.New(ctx, fs, creds, link, NetLinkFileKind.MTU, 0),
            ["operstate"] = NetLinkFile.New(ctx, fs, creds, link, NetLinkFileKind.Operstate, 0),
            ["ifindex"] = NetLinkFile.New(ctx, fs, creds, link, NetLinkFileKind.Ifindex, 0),
            ["statistics"] = fs.NewDir(ctx, creds, stats),
        };
        return fs.InitDir(ctx, creds, new NetLinkDir { _link = link }, contents);
    }

    /// <inheritdoc/>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) => NetClassDir.FindLink(ctx, _link, out _, out _, out _);
}

internal enum NetLinkFileKind
{
    Address,
    MTU,
    Operstate,
    Ifindex,
    Statistic,
}

/// <summary>A file of a /sys/class/net/[link] directory (Go netLinkFile).</summary>
internal sealed partial class NetLinkFile : DynamicBytesFile, IDynamicBytesSource
{
    private string _link = "";
    private NetLinkFileKind _kind;
    private int _statIndex;

    public static KInode New(IContext ctx, SysFilesystem fs, Credentials creds, string link, NetLinkFileKind kind, int statIndex)
    {
        var f = new NetLinkFile { _link = link, _kind = kind, _statIndex = statIndex };
        f.Init(ctx, creds, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), f, new FileMode(0x124 /* 0444 */));
        return f;
    }

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (!NetClassDir.FindLink(ctx, _link, out IStack? st, out int id, out Interface nic))
        {
            return Errno.ENOENT;
        }
        switch (_kind)
        {
            case NetLinkFileKind.Address:
            {
                byte[] addr = nic.Addr ?? [];
                if (addr.Length == 0)
                {
                    if (NetLinkKinds.LinkHasNoLinkLayer(nic.Kind))
                    {
                        ProcText.WriteByte(buf, (byte)'\n');
                        return Errno.NOERRNO;
                    }
                    addr = new byte[6];
                }
                // Go net.HardwareAddr.String: lowercase hex pairs joined by colons.
                for (int i = 0; i < addr.Length; i++)
                {
                    if (i > 0)
                    {
                        ProcText.WriteByte(buf, (byte)':');
                    }
                    ProcText.WriteHex(buf, addr[i], 2);
                }
                ProcText.WriteByte(buf, (byte)'\n');
                break;
            }
            case NetLinkFileKind.MTU:
                ProcText.WriteUint(buf, nic.MTU);
                ProcText.WriteByte(buf, (byte)'\n');
                break;
            case NetLinkFileKind.Operstate:
                ProcText.WriteString(buf, LinkOperState(nic));
                ProcText.WriteByte(buf, (byte)'\n');
                break;
            case NetLinkFileKind.Ifindex:
                ProcText.WriteInt(buf, id);
                ProcText.WriteByte(buf, (byte)'\n');
                break;
            case NetLinkFileKind.Statistic:
            {
                var dev = new System.Runtime.CompilerServices.StrongBox<StatDev>();
                _ = st!.Statistics(dev, nic.Name ?? "");
                ProcText.WriteUint(buf, dev.Value[_statIndex]);
                ProcText.WriteByte(buf, (byte)'\n');
                break;
            }
            default:
                return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    // Go linkOperState.
    private static string LinkOperState(Interface nic)
    {
        if (nic.DeviceType == Linux.ARPHRD_LOOPBACK)
        {
            return "unknown";
        }
        if (NetLinkKinds.LinkOperStateName(nic.Kind, nic.Flags, out string name))
        {
            return name;
        }
        if ((nic.Flags & Linux.IFF_UP) != 0 && (nic.Flags & Linux.IFF_RUNNING) != 0)
        {
            return "up";
        }
        return "down";
    }
}

/// <summary>/sys/module/nf_conntrack/parameters/hashsize (Go hashsizeFile).</summary>
internal sealed partial class HashsizeFile : DynamicBytesFile, IWritableDynamicBytesSource
{
    private uint _size = (uint)Gvx.Tcpip.Stack.ConnTrack.ConntrackBucketCount;

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteUint(buf, Volatile.Read(ref _size));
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
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        src = src.TakeFirst((long)HostArch.PageSize - 1);
        var buf = new byte[src.NumBytes];
        Errno err = src.CopyIn(ctx, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!GoText.TryParseUint(Encoding.UTF8.GetBytes(GoText.TrimSpace(Encoding.UTF8.GetString(buf))), 10, out ulong v, 32) || v == 0)
        {
            return Errno.EINVAL;
        }
        Volatile.Write(ref _size, (uint)v);
        n = buf.Length;
        return Errno.NOERRNO;
    }
}

/// <summary>/sys/module/ip_set/parameters/max_sets (Go maxSetsFile).</summary>
internal sealed partial class MaxSetsFile : DynamicBytesFile, IWritableDynamicBytesSource
{
    private static IpsetModule Module(IContext ctx) => IpsetRegistry.ModuleFor(KernelT.KernelFromContext(ctx));

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteInt(buf, Module(ctx).MaxSets());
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
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        src = src.TakeFirst((long)HostArch.PageSize - 1);
        var buf = new byte[src.NumBytes];
        Errno err = src.CopyIn(ctx, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(GoText.TrimSpace(Encoding.UTF8.GetString(buf))), 10, out long v, 32) || v < 0)
        {
            return Errno.EINVAL;
        }
        Module(ctx).SetMaxSets((int)v);
        n = buf.Length;
        return Errno.NOERRNO;
    }
}

internal enum XtRecentParamKind
{
    ListTot,
    PktListTot,
}

/// <summary>/sys/module/xt_recent/parameters/* (Go xtRecentParam).</summary>
internal sealed partial class XtRecentParam(XtRecentParamKind kind) : DynamicBytesFile, IWritableDynamicBytesSource
{
    internal XtRecentParamKind Kind => kind;

    // The defaults of netfilter.RecentModule: ip_list_tot 100, ip_pkt_list_tot 0.
    private uint Get() => kind == XtRecentParamKind.ListTot ? 100u : 0u;

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        // Without a netstack stack there is no module, and Go reads the
        // defaults of a new one.
        ProcText.WriteUint(buf, Get());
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
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        src = src.TakeFirst((long)HostArch.PageSize - 1);
        var buf = new byte[src.NumBytes];
        Errno err = src.CopyIn(ctx, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = ParseModuleUint(Encoding.UTF8.GetString(buf), out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // No module without a netstack stack.
        return Errno.ENOENT;
    }

    /// <summary>
    /// Reads an unsigned 32-bit value as kstrtouint does with base 0 (Go
    /// parseModuleUint). It accepts one trailing newline. A value that does
    /// not fit gives ERANGE, and any other malformed text gives EINVAL.
    /// </summary>
    internal static Errno ParseModuleUint(string text, out uint value)
    {
        value = 0;
        if (text.EndsWith('\n'))
        {
            text = text[..^1];
        }
        int @base = 10;
        string digits = text;
        if (text.StartsWith("0x", StringComparison.Ordinal) || text.StartsWith("0X", StringComparison.Ordinal))
        {
            @base = 16;
            digits = text[2..];
        }
        else if (text.Length > 1 && text[0] == '0')
        {
            @base = 8;
            digits = text[1..];
        }
        if (digits.Length == 0 || digits.AsSpan().IndexOfAny("+-_ ") >= 0)
        {
            return Errno.EINVAL;
        }
        if (!GoText.TryParseUint(digits, @base, 64, out ulong v, out string? perr))
        {
            return perr is not null && perr.Contains("value out of range", StringComparison.Ordinal) ? Errno.ERANGE : Errno.EINVAL;
        }
        if (v > uint.MaxValue)
        {
            return Errno.ERANGE;
        }
        value = (uint)v;
        return Errno.NOERRNO;
    }
}

/// <summary>The /sys/module children (Go netclass_xplat.go newModuleDirChildren).</summary>
internal static class NetClass
{
    public static Dictionary<string, KInode> NewModuleDirChildren(IContext ctx, SysFilesystem fs, Credentials creds)
    {
        var hashsize = new HashsizeFile();
        hashsize.Init(ctx, creds, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), hashsize, new FileMode(0x1A4 /* 0644 */));
        return new Dictionary<string, KInode>
        {
            ["ip_set"] = NewIPSetModuleDir(ctx, fs, creds),
            ["nf_conntrack"] = fs.NewDir(ctx, creds, new Dictionary<string, KInode>
            {
                ["parameters"] = fs.NewDir(ctx, creds, new Dictionary<string, KInode>
                {
                    ["hashsize"] = hashsize,
                }),
            }),
            ["xt_recent"] = NewXtRecentDir(ctx, fs, creds),
        };
    }

    // Go filesystem.newIPSetModuleDir.
    private static KInode NewIPSetModuleDir(IContext ctx, SysFilesystem fs, Credentials creds)
    {
        var maxSets = new MaxSetsFile();
        maxSets.Init(ctx, creds, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), maxSets, new FileMode(0x180 /* 0600 */));
        return fs.NewDir(ctx, creds, new Dictionary<string, KInode>
        {
            ["parameters"] = fs.NewDir(ctx, creds, new Dictionary<string, KInode>
            {
                ["max_sets"] = maxSets,
            }),
        });
    }

    // Go filesystem.newXtRecentDir.
    private static KInode NewXtRecentDir(IContext ctx, SysFilesystem fs, Credentials creds)
    {
        KInode Param(XtRecentParamKind kind)
        {
            var f = new XtRecentParam(kind);
            f.Init(ctx, creds, Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), f, new FileMode(0x100 /* 0400 */));
            return f;
        }
        return fs.NewDir(ctx, creds, new Dictionary<string, KInode>
        {
            ["parameters"] = fs.NewDir(ctx, creds, new Dictionary<string, KInode>
            {
                ["ip_list_tot"] = Param(XtRecentParamKind.ListTot),
                ["ip_pkt_list_tot"] = Param(XtRecentParamKind.PktListTot),
            }),
        });
    }
}
