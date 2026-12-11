// Replays tests/golden/sentryprocfs (oracle/kernelgolden/procfs_golden_test.go):
// the same kernel with fixed clocks, CPU features, random source, and test
// network stack, the same tasks, mounts, walks, writes, and exits, compared
// line by line with the Go output.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Abi;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Time;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using KTask = Gvx.Sentry.Kernel.Task;
using ProcFilesystemType = Gvx.Sentry.Fsimpl.Proc.FilesystemType;
using ProcPkg = Gvx.Sentry.Fsimpl.Proc.Proc;
using SysFilesystemType = Gvx.Sentry.Fsimpl.Sys.FilesystemType;
using SysExt = Gvx.Sentry.Fsimpl.Sys;
using SysPkg = Gvx.Sentry.Fsimpl.Sys.Sys;
using TaskContext = Gvx.IContext;

namespace Gvx.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ProcfsGoldenCollection
{
    public const string Name = "procfs-golden";
}

/// <summary>A clock source whose readings never change (Go procfsClocks).</summary>
internal sealed class ProcfsClocks : IClocks
{
    public const long Mono = 7_250_000_000;
    public const long Real = 1_700_000_000_123_456_789;

    public UpdateResult Update(bool parked) => new()
    {
        Monotonic = new Parameters(0, Mono, 1_000_000_000),
        MonotonicOk = true,
        Realtime = new Parameters(0, Real, 1_000_000_000),
        RealtimeOk = true,
    };

    public Errno GetTime(ClockID c, out long ns)
    {
        ns = c == ClockID.Realtime ? Real : Mono;
        return Errno.NOERRNO;
    }

    public bool MonotonicRawEnabled() => false;

    public bool TSCSnapshot(out TSCSnapshot snap)
    {
        snap = default;
        return false;
    }
}

/// <summary>
/// A deterministic replacement for Rand.Reader: the little-endian outputs of
/// splitmix64 seeded with 1 (Go procfsRandReader).
/// </summary>
internal sealed class ProcfsRandStream : Stream
{
    private ulong _state = 1;
    private readonly byte[] _buf = new byte[8];
    private int _n;

    public override int Read(Span<byte> buffer)
    {
        for (int i = 0; i < buffer.Length; i++)
        {
            if (_n == 0)
            {
                _state += 0x9e3779b97f4a7c15;
                ulong z = _state;
                z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
                z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
                z ^= z >> 31;
                BinaryPrimitives.WriteUInt64LittleEndian(_buf, z);
                _n = 8;
            }
            buffer[i] = _buf[8 - _n];
            _n--;
        }
        return buffer.Length;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}

/// <summary>The procfs scenario of the Go golden, shared with the benchmarks.</summary>
internal sealed class ProcfsScenario
{
    public readonly KernelTestFixture F = new();

    /// <summary>A fixed Intel feature set without XSAVE (Go procfsFeatureSet).</summary>
    public static FeatureSet FeatureSet() => new Static
    {
        [new In(0)] = new Out(0xd, 0x756e6547, 0x6c65746e, 0x49656e69),
        [new In(1)] = new Out(0x000906ea, 0x00040800, 0x02982203, 0x07888111),
        [new In(7)] = new Out(0, 0, 0, 0),
        [new In(0x80000000)] = new Out(0x80000008, 0, 0, 0),
        [new In(0x80000001)] = new Out(0, 0, 0x1, 0x20100800),
        [new In(0x80000008)] = new Out(0x3027, 0, 0, 0),
    }.ToFeatureSet();

    /// <summary>A root network namespace over a test stack with one link (Go procfsNetns).</summary>
    public static InetNamespace NetNS(UserNamespace userNS)
    {
        var s = TestStack.NewTestStack();
        s.InterfacesMap[2] = new Interface
        {
            DeviceType = (ushort)Linux.ARPHRD_ETHER,
            Flags = (uint)(Linux.IFF_UP | Linux.IFF_RUNNING | Linux.IFF_BROADCAST | Linux.IFF_MULTICAST),
            Name = "eth0",
            Addr = [0x02, 0x42, 0xac, 0x11, 0x00, 0x02],
            MTU = 1500,
        };
        s.InterfaceAddrsMap[2] =
        [
            new InterfaceAddr { Family = (byte)Linux.AF_INET, PrefixLen = 16, Addr = [172, 17, 0, 2] },
            new InterfaceAddr { Family = (byte)Linux.AF_INET6, PrefixLen = 64, Flags = 0x80, Addr = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x42, 0xac, 0xff, 0xfe, 0x11, 0, 2] },
        ];
        s.RouteList =
        [
            new Route { Family = (byte)Linux.AF_INET, Table = Linux.RT_TABLE_MAIN, Type = (byte)Linux.RTN_UNICAST, OutputInterface = 2, GatewayAddr = [172, 17, 0, 1], Priority = 100 },
            new Route { Family = (byte)Linux.AF_INET, DstLen = 16, Table = Linux.RT_TABLE_MAIN, Type = (byte)Linux.RTN_UNICAST, OutputInterface = 2, DstAddr = [172, 17, 0, 0] },
            new Route { Family = (byte)Linux.AF_INET, DstLen = 32, Table = Linux.RT_TABLE_LOCAL, Type = (byte)Linux.RTN_LOCAL, OutputInterface = 2, DstAddr = [172, 17, 0, 2] },
            new Route { Family = (byte)Linux.AF_INET6, DstLen = 64, Table = Linux.RT_TABLE_MAIN, Type = (byte)Linux.RTN_UNICAST, OutputInterface = 2 },
        ];
        s.SupportsIPv6Flag = true;
        s.TCPRecvBufSize = new TCPBufferSize { Min = 4096, Default = 131072, Max = 6291456 };
        s.TCPSendBufSize = new TCPBufferSize { Min = 4096, Default = 16384, Max = 4194304 };
        s.TCPSACKFlag = true;
        return InetNamespace.NewRootNamespace(s, null, userNS);
    }

    private static PathOperation Pop(VirtualDentry root, string path, bool follow = false) =>
        new() { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)), FollowFinalSymlink = follow };

    /// <summary>Creates the mount points and a data file (Go procfsSetup).</summary>
    private static void Setup(TaskContext ctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root)
    {
        foreach (string d in new[] { "/proc", "/sys", "/tmp" })
        {
            var pop = Pop(root, d);
            var mopts = new MkdirOptions { Mode = new FileMode(0x1ED) };
            if (vfsObj.MkdirAt(ctx, creds, ref pop, ref mopts) != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"MkdirAt({d})");
            }
        }
        var dpop = Pop(root, "/tmp/data");
        var oopts = new OpenOptions { Flags = (uint)(Linux.O_CREAT | Linux.O_WRONLY), Mode = new FileMode(0x1A4) };
        if (vfsObj.OpenAt(ctx, creds, ref dpop, ref oopts, out FileDescription? fd) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("OpenAt");
        }
        var data = new StringBuilder();
        for (int i = 0; i < 512; i++)
        {
            data.Append("procfs golden data\n");
        }
        fd!.Write(ctx, IOSequence.OfBytes(Encoding.ASCII.GetBytes(data.ToString())), default, out _);
        fd.DecRef(ctx);
    }

    /// <summary>Builds the kernel, mounts proc and sysfs, and opens and maps the data file.</summary>
    public void Init()
    {
        F.Init(new KernelTestOptions
        {
            FeatureSet = FeatureSet(),
            Clocks = new ProcfsClocks(),
            NetNS = NetNS,
            Argv = ["/init", "--flag", "arg with space"],
            Envv = ["HOME=/", "TERM=linux", "PATH=/bin:/usr/bin"],
            Setup = Setup,
        });
        F.K.SetReportedMemory(8UL << 30);
        F.Run(1, t =>
        {
            VirtualFilesystem vfsObj = t.Kernel().VFS();
            vfsObj.MustRegisterFilesystemType(ProcPkg.Name, new ProcFilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
            vfsObj.MustRegisterFilesystemType(SysPkg.Name, new SysFilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
            VirtualDentry root = t.FSContext().RootDirectory();
            try
            {
                foreach ((string path, string type) in new[] { ("/proc", ProcPkg.Name), ("/sys", SysPkg.Name) })
                {
                    var pop = Pop(root, path);
                    if (vfsObj.MountAt(t, t.Credentials(), "none", ref pop, type, new MountOptions(), out _) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"MountAt({path})");
                    }
                }
            }
            finally
            {
                root.DecRef(t);
            }
        });
        F.Run(1, t =>
        {
            VirtualFilesystem vfsObj = t.Kernel().VFS();
            VirtualDentry root = t.FSContext().RootDirectory();
            try
            {
                var pop = Pop(root, "/tmp/data");
                var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDWR | Linux.O_APPEND) };
                if (vfsObj.OpenAt(t, t.Credentials(), ref pop, ref oopts, out FileDescription? fd) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("OpenAt");
                }
                try
                {
                    F.SetName(fd!, "data");
                    if (t.NewFDFrom(0, fd!, new FDFlags(true), out _) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("NewFDFrom");
                    }
                    var opts = new MMapOpts
                    {
                        Length = 2 * 4096,
                        Offset = 4096,
                        Private = false,
                        Perms = AccessType.ReadOnly,
                        MaxPerms = AccessType.AnyAccess,
                    };
                    if (fd!.ConfigureMMap(t, opts) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("ConfigureMMap");
                    }
                    if (t.MemoryManager()!.MMap(t, opts, out _) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("MMap");
                    }
                    // Touch a page of the anonymous stack so that the RSS is not zero.
                    if (t.CopyOutBytes(new Addr(t.Arch().Stack() - 4096), new byte[8], out _) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("CopyOutBytes");
                    }
                }
                finally
                {
                    fd!.DecRef(t);
                }
            }
            finally
            {
                root.DecRef(t);
            }
        });
    }
}

/// <summary>Prints file system trees as one task sees them (Go procfsDumper).</summary>
internal sealed class ProcfsDumper(List<string> w)
{
    /// <summary>Leaves inode numbers out of walks, for trees Go builds in map order (Go noIno).</summary>
    public bool NoIno;

    private static readonly Regex s_taskStat = new(@"^/proc/(self|thread-self|[0-9]+)(/task/[0-9]+)?/stat$", RegexOptions.CultureInvariant);
    private static readonly Regex s_digits = new("[0-9]+", RegexOptions.CultureInvariant);
    private static readonly Regex s_meminfo = new(@":\s*[0-9]+", RegexOptions.CultureInvariant);

    private static string D(long v) => v.ToString(CultureInfo.InvariantCulture);

    private static PathOperation Pop(KTask t, string path, bool follow, out VirtualDentry root)
    {
        root = t.FSContext().RootDirectory();
        return new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.UTF8.GetBytes(path)), FollowFinalSymlink = follow };
    }

    private static int ErrnoOf(Errno err) => KTask.ExtractErrno(err);

    private static string Type(uint mode) => (mode & Linux.S_IFMT) switch
    {
        Linux.S_IFDIR => "dir",
        Linux.S_IFLNK => "lnk",
        Linux.S_IFREG => "reg",
        Linux.S_IFCHR => "chr",
        Linux.S_IFBLK => "blk",
        Linux.S_IFIFO => "fifo",
        Linux.S_IFSOCK => "sock",
        _ => "?",
    };

    /// <summary>Go procfsNormalize. The data is Latin-1 decoded bytes.</summary>
    public static string Normalize(string path, string data)
    {
        if (s_taskStat.IsMatch(path))
        {
            string[] fs = data.Split(' ');
            for (int i = 13; i < 17 && i < fs.Length; i++)
            {
                fs[i] = "N";
            }
            return string.Join(' ', fs);
        }
        if (path == "/proc/stat")
        {
            string[] lines = data.Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].StartsWith("cpu", StringComparison.Ordinal))
                {
                    int sp = lines[i].IndexOf(' ');
                    string name = sp < 0 ? lines[i] : lines[i][..sp];
                    string rest = sp < 0 ? "" : lines[i][(sp + 1)..];
                    lines[i] = name + " " + s_digits.Replace(rest, "N");
                }
            }
            return string.Join('\n', lines);
        }
        if (path == "/proc/sentry-meminfo")
        {
            return s_meminfo.Replace(data, ": N");
        }
        if (path == "/proc/cpuinfo")
        {
            string[] lines = data.Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].StartsWith("cpu MHz", StringComparison.Ordinal) || lines[i].StartsWith("bogomips", StringComparison.Ordinal))
                {
                    int colon = lines[i].IndexOf(':');
                    lines[i] = (colon < 0 ? lines[i] : lines[i][..colon]) + ": N";
                }
            }
            return string.Join('\n', lines);
        }
        if (path.EndsWith("/status", StringComparison.Ordinal))
        {
            string[] lines = data.Split('\n');
            for (int i = 0; i < lines.Length; i++)
            {
                if (lines[i].StartsWith("voluntary_ctxt_switches:", StringComparison.Ordinal))
                {
                    lines[i] = "voluntary_ctxt_switches:\tN";
                }
            }
            return string.Join('\n', lines);
        }
        return data;
    }

    private static bool IsText(string data)
    {
        foreach (char c in data)
        {
            if (c != '\n' && c != '\t' && (c < 0x20 || c > 0x7e))
            {
                return false;
            }
        }
        return true;
    }

    private void PrintData(string path, byte[] raw)
    {
        string data = Normalize(path, Encoding.Latin1.GetString(raw));
        if (!IsText(data))
        {
            w.Add($"q {path} {GoText.Quote(Encoding.Latin1.GetBytes(data))}");
            return;
        }
        w.Add($"r {path}");
        if (data.Length == 0)
        {
            return;
        }
        bool nl = data.EndsWith('\n');
        if (nl)
        {
            data = data[..^1];
        }
        foreach (string l in data.Split('\n'))
        {
            w.Add("| " + l);
        }
        if (!nl)
        {
            w.Add("\\ no newline");
        }
    }

    public void Read(KTask t, string path)
    {
        VirtualFilesystem vfsObj = t.Kernel().VFS();
        var pop = Pop(t, path, true, out VirtualDentry root);
        try
        {
            var oopts = new OpenOptions { Flags = (uint)Linux.O_RDONLY };
            Errno err = vfsObj.OpenAt(t, t.Credentials(), ref pop, ref oopts, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                w.Add($"f {path} err {D(ErrnoOf(err))}");
                return;
            }
            try
            {
                var data = new List<byte>();
                var buf = new byte[4096];
                while (true)
                {
                    err = fd!.Read(t, IOSequence.OfBytes(buf), default, out long n);
                    data.AddRange(buf.AsSpan(0, (int)n));
                    if (err == GoErr.EOF || (err == Errno.NOERRNO && n == 0))
                    {
                        break;
                    }
                    if (err != Errno.NOERRNO)
                    {
                        w.Add($"f {path} err {D(ErrnoOf(err))}");
                        return;
                    }
                }
                PrintData(path, [.. data]);
            }
            finally
            {
                fd!.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
        }
    }

    public void Readlink(KTask t, string path)
    {
        var pop = Pop(t, path, false, out VirtualDentry root);
        try
        {
            Errno err = t.Kernel().VFS().ReadlinkAt(t, t.Credentials(), ref pop, out ByteString target);
            if (err != Errno.NOERRNO)
            {
                w.Add($"l {path} err {D(ErrnoOf(err))}");
                return;
            }
            w.Add($"l {path} -> {Encoding.UTF8.GetString(target.Span)}");
        }
        finally
        {
            root.DecRef(t);
        }
    }

    public bool Stat(KTask t, string path, out Statx st)
    {
        var pop = Pop(t, path, false, out VirtualDentry root);
        try
        {
            Errno err = t.Kernel().VFS().StatAt(t, t.Credentials(), ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out st);
            if (err != Errno.NOERRNO)
            {
                w.Add($"e {path} err {D(ErrnoOf(err))}");
                return false;
            }
            string line = $"e {path} {Type(st.Mode)} {Convert.ToString(st.Mode & 0xFFF, 8).PadLeft(4, '0')} {D(st.Nlink)} {D(st.UID)} {D(st.GID)}";
            uint ft = (uint)(st.Mode & Linux.S_IFMT);
            if (ft == Linux.S_IFCHR || ft == Linux.S_IFBLK)
            {
                line += $" {D(st.RdevMajor)}:{D(st.RdevMinor)}";
            }
            w.Add(line);
            return true;
        }
        finally
        {
            root.DecRef(t);
        }
    }

    private sealed class Collect : IIterDirentsCallback
    {
        public readonly List<string> Names = [];

        public Errno Handle(Dirent dirent)
        {
            string name = Encoding.UTF8.GetString(dirent.Name.Span);
            if (name != "." && name != "..")
            {
                Names.Add(name);
            }
            return Errno.NOERRNO;
        }
    }

    public Errno List(KTask t, string path, out List<string> names)
    {
        names = [];
        var pop = Pop(t, path, true, out VirtualDentry root);
        try
        {
            var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
            Errno err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref oopts, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                var c = new Collect();
                err = fd!.IterDirents(t, c);
                names = c.Names;
                names.Sort(StringComparer.Ordinal);
                return err;
            }
            finally
            {
                fd!.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
        }
    }

    public void Walk(KTask t, string path, HashSet<string>? skip)
    {
        Errno err = List(t, path, out List<string> names);
        if (err != Errno.NOERRNO)
        {
            w.Add($"d {path} err {D(ErrnoOf(err))}");
            return;
        }
        var inos = new List<ulong>();
        var entries = new List<(string Path, Statx St)>();
        var lines = new List<string>();
        var sub = new ProcfsDumper(lines);
        foreach (string name in names)
        {
            string p = path == "/" ? "/" + name : path + "/" + name;
            if (skip is not null && skip.Contains(p))
            {
                continue;
            }
            if (!sub.Stat(t, p, out Statx st))
            {
                continue;
            }
            inos.Add(st.Ino);
            entries.Add((p, st));
        }
        inos.Sort();
        w.Add(NoIno ? $"d {path} n={D(names.Count)}" : $"d {path} n={D(names.Count)} inos={string.Join(',', inos)}");
        w.AddRange(lines);
        foreach ((string p, Statx st) in entries)
        {
            switch (st.Mode & Linux.S_IFMT)
            {
                case Linux.S_IFDIR:
                    Walk(t, p, skip);
                    break;
                case Linux.S_IFLNK:
                    Readlink(t, p);
                    break;
                case Linux.S_IFREG:
                    if ((st.Mode & 0x124) == 0)
                    {
                        continue;
                    }
                    Read(t, p);
                    break;
            }
        }
    }

    public void Write(KTask t, string path, string data)
    {
        var pop = Pop(t, path, true, out VirtualDentry root);
        string q = GoText.Quote(data);
        try
        {
            var oopts = new OpenOptions { Flags = (uint)Linux.O_WRONLY };
            Errno err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref oopts, out FileDescription? fd);
            if (err != Errno.NOERRNO)
            {
                w.Add($"w {path} {q} err {D(ErrnoOf(err))}");
                return;
            }
            try
            {
                err = fd!.Write(t, IOSequence.OfBytes(Encoding.UTF8.GetBytes(data)), default, out long n);
                if (err != Errno.NOERRNO)
                {
                    w.Add($"w {path} {q} err {D(ErrnoOf(err))}");
                    return;
                }
                w.Add($"w {path} {q} = {D(n)}");
            }
            finally
            {
                fd!.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
        }
    }
}

[Collection(ProcfsGoldenCollection.Name)]
public sealed class SentryProcfsGoldenTests
{
    private static readonly string[][] s_writes =
    [
        ["/proc/self/comm", "renamed-init-with-a-long-name"],
        ["/proc/self/oom_score_adj", "-500\n"],
        ["/proc/self/oom_score_adj", "1001"],
        ["/proc/self/coredump_filter", "0x7f"],
        ["/proc/self/coredump_filter", "bogus"],
        ["/proc/2/comm", "x"],
        ["/proc/sys/kernel/yama/ptrace_scope", "2"],
        ["/proc/sys/kernel/yama/ptrace_scope", "7"],
        ["/proc/sys/kernel/keys/maxkeys", "300"],
        ["/proc/sys/kernel/keys/maxkeys", "0"],
        ["/proc/sys/kernel/panic", "5"],
        ["/proc/sys/kernel/printk", "7 4"],
        ["/proc/sys/kernel/printk_devkmsg", "off\n"],
        ["/proc/sys/kernel/dmesg_restrict", "1"],
        ["/proc/sys/vm/overcommit_memory", "3"],
        ["/proc/sys/vm/overcommit_memory", "1"],
        ["/proc/sys/fs/nr_open", "4096"],
        ["/proc/sys/fs/nr_open", "1"],
        ["/proc/sys/fs/mount-max", "1000"],
        ["/proc/sys/user/max_user_namespaces", "77"],
        ["/proc/sys/net/ipv4/tcp_sack", "0"],
        ["/proc/sys/net/ipv4/tcp_rmem", "8192 65536"],
        ["/proc/sys/net/ipv4/tcp_wmem", "1 2 3 4"],
        ["/proc/sys/net/ipv4/tcp_recovery", "1"],
        ["/proc/sys/net/ipv4/ip_local_port_range", "1000 2000"],
        ["/proc/sys/net/ipv4/ip_local_port_range", "1000 70000"],
        ["/proc/sys/net/ipv4/conf/all/route_localnet", "1"],
        ["/proc/sys/net/ipv6/conf/all/keep_addr_on_down", "1"],
        ["/proc/sys/net/ipv6/conf/default/forwarding", "1"],
        ["/proc/sys/net/ipv6/conf/default/forwarding", "2"],
        ["/proc/sys/net/bridge/bridge-nf-call-iptables", "5"],
        ["/proc/sys/net/ipv4/conf/eth0/accept_redirects", "0"],
        ["/sys/module/nf_conntrack/parameters/hashsize", "1024\n"],
        ["/sys/module/nf_conntrack/parameters/hashsize", "0"],
    ];

    private static readonly string[] s_rereads =
    [
        "/proc/self/comm",
        "/proc/self/oom_score_adj",
        "/proc/self/coredump_filter",
        "/proc/self/stat",
        "/proc/2/comm",
        "/proc/sys/kernel/yama/ptrace_scope",
        "/proc/sys/kernel/keys/maxkeys",
        "/proc/sys/kernel/panic",
        "/proc/sys/kernel/printk",
        "/proc/sys/kernel/printk_devkmsg",
        "/proc/sys/kernel/dmesg_restrict",
        "/proc/sys/vm/overcommit_memory",
        "/proc/sys/fs/nr_open",
        "/proc/sys/fs/mount-max",
        "/proc/sys/user/max_user_namespaces",
        "/proc/sys/net/ipv4/tcp_sack",
        "/proc/sys/net/ipv4/tcp_rmem",
        "/proc/sys/net/ipv4/tcp_wmem",
        "/proc/sys/net/ipv4/tcp_recovery",
        "/proc/sys/net/ipv4/ip_local_port_range",
        "/proc/sys/net/ipv4/conf/all/route_localnet",
        "/proc/sys/net/ipv6/conf/all/keep_addr_on_down",
        "/proc/sys/net/ipv6/conf/default/forwarding",
        "/proc/sys/net/bridge/bridge-nf-call-iptables",
        "/sys/module/nf_conntrack/parameters/hashsize",
    ];

    private static readonly string[] s_selfFiles =
    [
        "/proc/self",
        "/proc/thread-self",
        "/proc/self/stat",
        "/proc/self/status",
        "/proc/thread-self/stat",
        "/proc/loadavg",
    ];

    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    /// <summary>Runs the Go scenario and returns its output.</summary>
    internal static List<string> RunScenario()
    {
        Stream saved = Rand.Reader;
        Rand.Reader = new ProcfsRandStream();
        try
        {
            var w = new List<string>();
            var s = new ProcfsScenario();
            KernelTestFixture f = s.F;
            s.Init();
            var d = new ProcfsDumper(w);
            f.Op("pipe 1");
            f.Op("fork 1");
            f.Op("clone 1 0x50f00 1");
            f.Op("setsid 2");
            f.Run(2, t => t.SetName("child"));
            f.Op("sigaction 1 10 h 0x0 0x0");
            f.Op("sigaction 1 13 ign 0x0 0x0");
            f.Op("sigmask 1 0x4000");
            f.Quiesce();

            w.Add("# tree /proc from 1");
            f.Run(1, t => d.Walk(t, "/proc", ["/proc/sys"]));
            w.Add("# tree /proc/sys from 1");
            f.Run(1, t => d.Walk(t, "/proc/sys", null));
            w.Add("# tree /sys from 1");
            f.Run(1, t => d.Walk(t, "/sys", null));
            foreach (int tid in new[] { 2, 3 })
            {
                w.Add($"# self from {tid}");
                f.Run(tid, t =>
                {
                    foreach (string p in s_selfFiles)
                    {
                        if (p is "/proc/self" or "/proc/thread-self")
                        {
                            d.Readlink(t, p);
                        }
                        else
                        {
                            d.Read(t, p);
                        }
                    }
                });
            }
            w.Add("# errors from 1");
            f.Run(1, t =>
            {
                foreach (string p in new[] { "/proc/99", "/proc/01", "/proc/1/fd/99", "/proc/1/task/2", "/proc/1/fdinfo/x", "/sys/devices/system/cpu/cpu9", "/sys/class/net/eth1" })
                {
                    d.Stat(t, p, out _);
                }
                d.Read(t, "/proc/1/mem");
            });
            w.Add("# writes from 1");
            f.Run(1, t =>
            {
                foreach (string[] wr in s_writes)
                {
                    d.Write(t, wr[0], wr[1]);
                }
                foreach (string p in s_rereads)
                {
                    d.Read(t, p);
                }
            });
            w.Add("# exits");
            f.Op("exit 3 0");
            f.Op("exitgroup 2 5");
            f.Quiesce();
            f.Run(1, t =>
            {
                d.Walk(t, "/proc/1/task", null);
                foreach (string p in new[] { "/proc/2/stat", "/proc/2/status", "/proc/2/cmdline", "/proc/2/maps", "/proc/2/cgroup", "/proc/2/oom_score_adj", "/proc/1/task/3/stat", "/proc/loadavg" })
                {
                    d.Read(t, p);
                }
                d.Readlink(t, "/proc/2/exe");
                d.Readlink(t, "/proc/2/cwd");
            });
            f.Op("wait 1 2 0x0");
            f.Quiesce();
            f.Run(1, t =>
            {
                d.Stat(t, "/proc/2", out _);
                d.Read(t, "/proc/2/stat");
                Errno err = d.List(t, "/proc", out List<string> names);
                if (err != Errno.NOERRNO)
                {
                    w.Add($"ls /proc err {KTask.ExtractErrno(err)}");
                }
                w.Add("ls /proc " + string.Join(' ', names));
            });
            Topologies(f, d, w);
            Rdma(f, d, w);
            f.Op("killall 0");
            return w;
        }
        finally
        {
            Rand.Reader = saved;
        }
    }

    // Go: procfsRDMASnapshot.
    private static Gvx.Rdma.Snapshot RdmaSnapshot() => new()
    {
        VerbsABIVersion = "6\n",
        PCINodes =
        [
            new() { Path = "devices/pci0000:0c", Attrs = new() { ["power"] = "on\n", ["bad name"] = "x" } },
            new()
            {
                Path = "devices/pci0000:0c/0000:0c:01.0",
                Attrs = new() { ["vendor"] = "0x8086\n", ["class"] = "0x060400\n", ["numa_node"] = "1\n", ["local_cpus"] = "ff\n", ["local_cpulist"] = "0-7\n" },
            },
            new()
            {
                Path = "devices/pci0000:0c/0000:0c:01.0/0000:0d:00.0",
                Attrs = new()
                {
                    ["uevent"] = "DRIVER=mlx5_core\nPCI_CLASS=20000\n", ["vendor"] = "0x15b3\n", ["device"] = "0x1021\n",
                    ["numa_node"] = "-1\n", ["local_cpus"] = "1\n", ["local_cpulist"] = "0\n",
                },
                Config = [0xb3, 0x15, 0x21, 0x10, 0x00, 0x7f],
            },
        ],
        Devices =
        [
            new()
            {
                Uverbs = "uverbs0",
                IBDev = "gvxtest_ib0",
                LeafPCI = "devices/pci0000:0c/0000:0c:01.0/0000:0d:00.0",
                Dev = "231:192\n",
                ABIVersion = "1\n",
                IBAttrs = new() { ["node_type"] = "1: CA\n", ["fw_ver"] = "28.39.1002\n" },
                Ports = new()
                {
                    ["1"] = new()
                    {
                        StaticAttrs = new() { ["link_layer"] = "Ethernet\n", ["cap_mask"] = "0x00010000\n" },
                        LiveAttrs = ["state", "rate"],
                        GIDNames = ["0", "1"],
                        PKeyNames = ["0"],
                        CounterNames = ["port_rcv_data"],
                        HWCounterNames = ["out_of_buffer"],
                    },
                },
                NetDevs =
                [
                    new() { Name = "gvxeth9", Attrs = new() { ["address"] = "02:00:00:00:00:09\n", ["mtu"] = "9000\n" }, ErrAttrs = new() { ["speed"] = 22, ["duplex"] = 0 } },
                    new() { Name = "bad/name" },
                ],
            },
        ],
        NUMA = new() { Aggregate = new() { ["has_cpu"] = "0-1\n" } },
    };

    // Go: procfsRDMA.
    private static void Rdma(KernelTestFixture f, ProcfsDumper d, List<string> w)
    {
        w.Add("# sysfs rdma");
        Gvx.Rdma.Snapshot[] snaps =
        [
            RdmaSnapshot(),
            new() { PCINodes = [new() { Path = "sys/x" }] },
            new() { PCINodes = [new() { Path = "devices/a b" }] },
            new() { Devices = [new() { LeafPCI = "devices/pci0000:00", IBDev = "ib/0", Uverbs = "uverbs0" }] },
            new() { Devices = [new() { LeafPCI = "class/x" }] },
            new(),
        ];
        f.Run(1, t =>
        {
            VirtualFilesystem vfsObj = t.Kernel().VFS();
            VirtualDentry root = t.FSContext().RootDirectory();
            try
            {
                for (int i = 0; i < snaps.Length; i++)
                {
                    var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes("/sys")) };
                    var opts = new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { InternalData = new SysExt.InternalData { RDMASysfs = snaps[i] } } };
                    try
                    {
                        Errno err = vfsObj.MountAt(t, t.Credentials(), "none", ref pop, SysPkg.Name, opts, out _);
                        if (err != Errno.NOERRNO)
                        {
                            w.Add($"mount {i} err {err.Message()}");
                            continue;
                        }
                    }
                    catch (SysExt.RdmaSysfsException e)
                    {
                        w.Add($"mount {i} err {e.Message}");
                        continue;
                    }
                    w.Add($"mount {i} ok");
                    if (i != 0)
                    {
                        continue;
                    }
                    d.NoIno = true;
                    foreach (string p in new[] { "/sys/devices/pci0000:0c", "/sys/class/infiniband", "/sys/class/infiniband_verbs", "/sys/class/net", "/sys/class/pci_bus", "/sys/bus" })
                    {
                        d.Walk(t, p, null);
                    }
                    d.NoIno = false;
                }
            }
            finally
            {
                root.DecRef(t);
            }
        });
    }

    // Go: procfsTopologyCases.
    private static (List<List<SysExt.TopologyAddition>> Cases, List<string> Errs) TopologyCases()
    {
        static SysExt.NodeSpec File(string name, string content) => new() { Name = name, Kind = SysExt.NodeKind.NodeFile, Content = content };
        static SysExt.NodeSpec Dir(string name, params SysExt.NodeSpec[] children) => new() { Name = name, Kind = SysExt.NodeKind.NodeDir, Children = [.. children] };
        var cases = new List<List<SysExt.TopologyAddition>>
        {
            new() { new() { Class = [Dir("ext", File("dup", "1\n"))] }, new() { Class = [Dir("ext", File("dup", "2\n"))] } },
            new() { new() { Class = [File("ext", "x"), Dir("ext")] } },
            new() { new() { Bus = [File("a/b", "")] } },
            new() { new() { DevChar = [new() { Name = "1:1", Kind = SysExt.NodeKind.NodeSymlink, Target = "/abs" }] } },
            new() { new() { Devices = [new() { Name = "f", Kind = SysExt.NodeKind.NodeFile, Children = [File("c", "")] }] } },
            new() { new() { Devices = [new() { Name = "k", Kind = (SysExt.NodeKind)9 }] } },
            new() { new() { Class = [Dir("net")] } },
        };
        var errs = new List<string>();
        var alloc = new SysExt.SlotAllocator();
        var adds = new List<SysExt.TopologyAddition>();
        string[] classes = ["drm", "drm", "misc"];
        string[] drivers = ["virtio_gpu", "", "virtio_misc"];
        string[] types = ["drm_minor", "", ""];
        for (int i = 0; i < classes.Length; i++)
        {
            string slot = alloc.AllocatePCISlot();
            adds.Add(SysExt.Topology.VirtioPCIDeviceTopology(new SysExt.VirtioPCIDeviceSpec
            {
                PCISlot = slot,
                VirtioName = alloc.AllocateVirtioIndex(),
                VendorID = 0x1af4,
                DeviceID = (ushort)(0x1050 + i),
                SubVendorID = 0x1af4,
                SubDeviceID = 0x1100,
                Revision = (byte)(i + 1),
                ClassCode = 0x030000u + (uint)i,
                VirtioDeviceID = 0x10,
                VirtioDriver = drivers[i],
                ClassName = classes[i],
                NodeName = $"renderD{128 + i}",
                DevType = types[i],
                Major = 226,
                Minor = (uint)(128 + i),
                ExtraFiles = [new() { Name = "mode", Kind = SysExt.NodeKind.NodeFile, Mode = 0x180, Content = "secret\n" }],
            }));
        }
        adds.Add(new() { BusPCIDrivers = [Dir("virtio-pci", File("bind", ""))] });
        foreach (SysExt.VirtioPCIDeviceSpec bad in new SysExt.VirtioPCIDeviceSpec[] { new() { PCISlot = "", VirtioName = "v" }, new() { PCISlot = "s", VirtioName = ".." }, new() { PCISlot = "s", VirtioName = "v", ClassName = "c" } })
        {
            try
            {
                SysExt.Topology.VirtioPCIDeviceTopology(bad);
            }
            catch (SysExt.TopologyException e)
            {
                errs.Add($"{e.Message} conflict={(e.Conflict ? "true" : "false")}");
            }
        }
        for (int i = 0; i < 32; i++)
        {
            try
            {
                alloc.AllocatePCISlot();
            }
            catch (SysExt.TopologyException e)
            {
                errs.Add($"slot {i}: {e.Message}");
                break;
            }
        }
        cases.Add(adds);
        return (cases, errs);
    }

    // Go: procfsTopologies.
    private static void Topologies(KernelTestFixture f, ProcfsDumper d, List<string> w)
    {
        w.Add("# sysfs topologies");
        (List<List<SysExt.TopologyAddition>> cases, List<string> errs) = TopologyCases();
        foreach (string e in errs)
        {
            w.Add("spec err " + e);
        }
        f.Run(1, t =>
        {
            VirtualFilesystem vfsObj = t.Kernel().VFS();
            VirtualDentry root = t.FSContext().RootDirectory();
            try
            {
                for (int i = 0; i < cases.Count; i++)
                {
                    try
                    {
                        SysExt.Topology.ValidateTopologyAdditions(cases[i]);
                        w.Add($"validate {i} ok");
                    }
                    catch (SysExt.TopologyException e)
                    {
                        w.Add($"validate {i} err {e.Message} conflict={(e.Conflict ? "true" : "false")}");
                    }
                    var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes("/sys")) };
                    var opts = new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { InternalData = new SysExt.InternalData { Topologies = cases[i] } } };
                    try
                    {
                        Errno err = vfsObj.MountAt(t, t.Credentials(), "none", ref pop, SysPkg.Name, opts, out _);
                        w.Add(err == Errno.NOERRNO ? $"mount {i} ok" : $"mount {i} err {err.Message()}");
                    }
                    catch (SysExt.TopologyException e)
                    {
                        w.Add($"mount {i} err {e.Message}");
                    }
                }
                foreach (string p in new[] { "/sys/devices/pci0000:00", "/sys/class/drm", "/sys/class/misc", "/sys/bus", "/sys/dev/char" })
                {
                    d.Walk(t, p, null);
                }
            }
            finally
            {
                root.DecRef(t);
            }
        });
    }

    [Fact]
    public void ProcAndSysMatchGo()
    {
        if (!Supported())
        {
            return;
        }
        string[] golden = Golden.Lines("sentryprocfs", "procfs.txt");
        List<string> got = RunScenario();
        for (int i = 0; i < Math.Min(golden.Length, got.Count); i++)
        {
            Assert.True(golden[i] == got[i], $"line {i + 1}:\n  go:   {golden[i]}\n  c#:   {got[i]}");
        }
        Assert.Equal(golden.Length, got.Count);
    }

    /// <summary>Rereading a generated file with pread does not allocate.</summary>
    [Fact]
    public void HotReadsDoNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var s = new ProcfsScenario();
        s.Init();
        string[] paths = ["/proc/self/stat", "/proc/self/maps", "/proc/meminfo", "/proc/self/status", "/proc/self/statm", "/proc/loadavg"];
        var allocs = new long[paths.Length];
        var errs = new Errno[paths.Length];
        s.F.Run(1, t =>
        {
            VirtualFilesystem vfsObj = t.Kernel().VFS();
            VirtualDentry root = t.FSContext().RootDirectory();
            IOSequence dst = IOSequence.OfBytes(new byte[4096]);
            try
            {
                for (int i = 0; i < paths.Length; i++)
                {
                    var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes(paths[i])), FollowFinalSymlink = true };
                    var oopts = new OpenOptions { Flags = (uint)Linux.O_RDONLY };
                    errs[i] = vfsObj.OpenAt(t, t.Credentials(), ref pop, ref oopts, out FileDescription? fd);
                    if (errs[i] != Errno.NOERRNO)
                    {
                        continue;
                    }
                    Errno err = Errno.NOERRNO;
                    allocs[i] = Alloc.Min(() =>
                    {
                        Errno e = fd!.PRead(t, dst, 0, default, out long n);
                        if (e != Errno.NOERRNO || n == 0)
                        {
                            err = e == Errno.NOERRNO ? Errno.EIO : e;
                        }
                    });
                    errs[i] = err;
                    fd!.DecRef(t);
                }
            }
            finally
            {
                root.DecRef(t);
            }
        });
        s.F.Op("killall 0");
        for (int i = 0; i < paths.Length; i++)
        {
            Assert.True(errs[i] == Errno.NOERRNO, $"{paths[i]}: {errs[i]}");
            // maps allocates only the names of its two file-backed mappings
            // (/init and /tmp/data), which MappedName returns as strings, as
            // Go's PathnameWithDeleted does.
            long limit = paths[i] == "/proc/self/maps" ? 2 * 160 : 0;
            Assert.True(allocs[i] <= limit, $"{paths[i]}: {allocs[i]} bytes");
        }
    }
}
