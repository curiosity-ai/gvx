// Replays tests/golden/rdmaproxy (oracle/rdmaproxygolden/rdmaproxy_golden_test.go):
// registration of uverbs devices with the mlx5, efa, and generic plug-ins,
// and RDMA_VERBS_IOCTL translation, page mirroring, and event FDs driven on
// the kernel fixture against a scripted host. The scripted host mirrors the
// Go one, which answers the shadow copy of rdmaproxy.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Devices;
using Gvx.Sentry.Devices.Rdmaproxy;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using IbAbi = Gvx.Abi.Ib.Ib;
using KTask = Gvx.Sentry.Kernel.Task;
using RdmaproxyPkg = Gvx.Sentry.Devices.Rdmaproxy.Rdmaproxy;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Tests;

/// <summary>The scripted host of the rdmaproxy golden (Go rdHost).</summary>
internal sealed class RdFakeHost : IDeviceProxyHost
{
    public const int ScratchPages = 4;

    private readonly IDeviceProxyHost _real = new LinuxDeviceProxyHost();
    private readonly Lock _mu = new();
    private readonly Dictionary<int, string> _names = [];
    private readonly Dictionary<string, int> _opens = [];
    private List<string> _log = [];
    public readonly List<(int Errno, long Ret, List<string> Items)> Replies = [];
    public int OpenErr;
    public ulong Scratch;

    public Lock Mu => _mu;

    private static ushort U16(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt16LittleEndian(b[off..]);

    private static ulong U64(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt64LittleEndian(b[off..]);

    private static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>Formats bytes, replacing scratch addresses (Go rdOut).</summary>
    public static string Out(ReadOnlySpan<byte> b, ulong scratch)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < b.Length;)
        {
            if (i % 8 == 0 && i + 8 <= b.Length)
            {
                ulong v = U64(b, i);
                if (v >= scratch && v < scratch + ScratchPages * 4096)
                {
                    sb.Append(CultureInfo.InvariantCulture, $"[+{v - scratch}]");
                    i += 8;
                    continue;
                }
            }
            sb.Append(b[i].ToString("x2", CultureInfo.InvariantCulture));
            i++;
        }
        return sb.ToString();
    }

    private static string Data(ReadOnlySpan<byte> b, ulong scratch)
    {
        string t = Out(b, scratch);
        if (b.Length <= 64)
        {
            return t;
        }
        uint h = 2166136261;
        foreach (char c in t)
        {
            h ^= c;
            h *= 16777619;
        }
        return $"len={b.Length},fnv={h:x8}";
    }

    private static Span<byte> Mem(ulong p, int n) => HostMemory.Span((nint)p, n);

    private string FdName(long fd)
    {
        if (_names.TryGetValue((int)fd, out string? n))
        {
            return n;
        }
        return fd < 0 ? fd.ToString(CultureInfo.InvariantCulture) : "hostfd";
    }

    private int NewFD(string bas)
    {
        int fd = Posix.Eventfd(0, Linux.EFD_CLOEXEC | Linux.EFD_NONBLOCK);
        if (fd < 0)
        {
            throw new InvalidOperationException("eventfd failed");
        }
        int n = _opens.GetValueOrDefault(bas) + 1;
        _opens[bas] = n;
        _names[fd] = $"{bas}#{n}";
        return fd;
    }

    // Formats an address the proxy forwarded (Go ptr).
    private string Ptr(ulong v, int n)
    {
        if (v == 0)
        {
            return "0";
        }
        if (v >= Scratch && v < Scratch + ScratchPages * 4096)
        {
            return $"[+{v - Scratch}]";
        }
        return "m:" + Data(Mem(v, n), Scratch);
    }

    private static bool IsRegMR(ReadOnlySpan<byte> attrs, int n)
    {
        for (int i = 0; i < n; i++)
        {
            if (U16(attrs, i * 16) == IbAbi.UVERBS_ATTR_WRITE_CMD)
            {
                return U64(attrs, i * 16 + 8) == IbAbi.IB_USER_VERBS_CMD_REG_MR;
            }
        }
        return false;
    }

    // Formats a forwarded RDMA_VERBS_IOCTL request (Go describe).
    private string Describe(ulong arg)
    {
        var hd = Mem(arg, 24);
        ushort obj = U16(hd, 2), meth = U16(hd, 4);
        int n = U16(hd, 6);
        var attrs = Mem(arg + 24, n * 16);
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"obj={obj} meth={meth} len={U16(hd, 0)}");
        ulong regLen = 0;
        for (int i = 0; i < n; i++)
        {
            if (obj == IbAbi.UVERBS_OBJECT_MR && meth == IbAbi.UVERBS_METHOD_REG_MR && U16(attrs, i * 16) == IbAbi.UVERBS_ATTR_REG_MR_LENGTH)
            {
                regLen = U64(attrs, i * 16 + 8);
            }
        }
        for (int i = 0; i < n; i++)
        {
            var a = attrs[(i * 16)..];
            ushort id = U16(a, 0), ln = U16(a, 2), fl = U16(a, 4);
            ulong data = U64(a, 8);
            sb.Append(CultureInfo.InvariantCulture, $" {id}/{ln}/{fl}=");
            MethodSchema? schema = RdmaproxyPkg.LookupSchema(obj, meth);
            AttrType typ = default;
            bool ok = schema is not null && schema.Attrs.TryGetValue(id, out typ);
            if (!ok)
            {
                sb.Append(Hex(data));
            }
            else if (obj == IbAbi.UVERBS_OBJECT_MR && meth == IbAbi.UVERBS_METHOD_REG_MR && id == IbAbi.UVERBS_ATTR_REG_MR_ADDR)
            {
                sb.Append(Ptr(data, (int)Math.Min(regLen, 64)));
            }
            else if (typ is AttrType.FdIn or AttrType.RawFd)
            {
                sb.Append(FdName((int)data));
            }
            else if ((typ == AttrType.PtrIn && ln > 8) || (typ == AttrType.PtrOut && ln > 0))
            {
                var p = Mem(data, ln);
                if (id == IbAbi.UVERBS_ATTR_UHW_IN && ln >= 16 && (obj == IbAbi.UVERBS_OBJECT_CQ || obj == IbAbi.UVERBS_OBJECT_QP || obj == IbAbi.UVERBS_OBJECT_SRQ))
                {
                    sb.Append($"*{{buf={Ptr(U64(p, 0), 64)} db={Ptr(U64(p, 8), 16)}}}{Data(p[16..], Scratch)}");
                }
                else if (id == IbAbi.UVERBS_ATTR_CORE_IN && meth == IbAbi.UVERBS_METHOD_INVOKE_WRITE && ln >= 40 && U64(p, 16) != 0 && IsRegMR(attrs, n))
                {
                    byte[] c = p.ToArray();
                    BinaryPrimitives.WriteUInt64LittleEndian(c.AsSpan(8), 0);
                    sb.Append($"*{Data(c, Scratch)}{{start={Ptr(U64(p, 8), (int)Math.Min(U64(p, 16), 64))}}}");
                }
                else
                {
                    sb.Append('*').Append(Data(p, Scratch));
                }
            }
            else
            {
                sb.Append(Hex(data));
            }
        }
        return sb.ToString();
    }

    private static Span<byte> AttrOf(ulong arg, ushort id)
    {
        int n = U16(Mem(arg, 8), 6);
        var attrs = Mem(arg + 24, n * 16);
        for (int i = 0; i < n; i++)
        {
            if (U16(attrs, i * 16) == id)
            {
                return attrs.Slice(i * 16, 16);
            }
        }
        throw new InvalidOperationException($"no attr {id}");
    }

    public long Ioctl(int fd, ulong cmdArg, ulong arg)
    {
        lock (_mu)
        {
            uint cmd = (uint)cmdArg;
            if (cmd != IbAbi.RDMAVerbsIoctl)
            {
                _log.Add($"ioctl {FdName(fd)} {Hex(cmd)} arg={Hex(arg)} = -25");
                return -25;
            }
            string line = $"ioctl {FdName(fd)} {Describe(arg)}";
            (int Errno, long Ret, List<string> Items) r = (0, 0, []);
            if (Replies.Count > 0)
            {
                r = Replies[0];
                Replies.RemoveAt(0);
            }
            if (r.Errno != 0)
            {
                _log.Add($"{line} = {-r.Errno}");
                return -r.Errno;
            }
            var made = new List<string>();
            foreach (string it in r.Items)
            {
                int eq = it.IndexOf('=');
                string kind = it[..eq], rest = it[(eq + 1)..];
                if (kind.StartsWith("of", StringComparison.Ordinal))
                {
                    ushort id = ushort.Parse(kind[2..], CultureInfo.InvariantCulture);
                    int colon = rest.IndexOf(':');
                    int off = int.Parse(rest[..colon], CultureInfo.InvariantCulture);
                    var a = AttrOf(arg, id);
                    int nfd = NewFD(rest[(colon + 1)..]);
                    made.Add(_names[nfd]);
                    BinaryPrimitives.WriteUInt32LittleEndian(Mem(U64(a, 8) + (ulong)off, 4), (uint)nfd);
                }
                else if (kind[0] == 'o')
                {
                    var a = AttrOf(arg, ushort.Parse(kind[1..], CultureInfo.InvariantCulture));
                    byte[] b = Convert.FromHexString(rest);
                    var dst = Mem(U64(a, 8), U16(a, 2));
                    b.AsSpan(0, Math.Min(b.Length, dst.Length)).CopyTo(dst);
                }
                else if (kind[0] == 'd')
                {
                    ulong v = rest.StartsWith("0x", StringComparison.Ordinal)
                        ? ulong.Parse(rest[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
                        : ulong.Parse(rest, CultureInfo.InvariantCulture);
                    BinaryPrimitives.WriteUInt64LittleEndian(AttrOf(arg, ushort.Parse(kind[1..], CultureInfo.InvariantCulture))[8..], v);
                }
                else if (kind[0] == 'f')
                {
                    int nfd = NewFD(rest);
                    made.Add(_names[nfd]);
                    BinaryPrimitives.WriteUInt64LittleEndian(AttrOf(arg, ushort.Parse(kind[1..], CultureInfo.InvariantCulture))[8..], (ulong)nfd);
                }
            }
            if (made.Count > 0)
            {
                line += " new=" + string.Join(',', made);
            }
            _log.Add($"{line} = {r.Ret}");
            return r.Ret;
        }
    }

    public int Openat(string path, int flags) => throw new InvalidOperationException("rdmaproxy opens through the gofer");

    public Errno GoferOpenAt(IContext ctx, string relpath, uint flags, out int fd, out string containerName)
    {
        containerName = "";
        lock (_mu)
        {
            if (OpenErr != 0)
            {
                int err = OpenErr;
                OpenErr = 0;
                _log.Add($"gofer open {relpath} flags={Hex(flags)} = {-err}");
                fd = -1;
                return DeviceProxyHost.Err(-err);
            }
            fd = NewFD(System.IO.Path.GetFileName(relpath));
            _log.Add($"gofer open {relpath} flags={Hex(flags)} = {_names[fd]}");
            return Errno.NOERRNO;
        }
    }

    public int Close(int fd)
    {
        lock (_mu)
        {
            _log.Add($"close {FdName(fd)}");
            _names.Remove(fd);
        }
        return Posix.Close(fd);
    }

    public long Mmap(ulong addr, ulong length, int prot, int flags, int fd, long offset)
    {
        lock (_mu)
        {
            _log.Add($"mmap len={Hex(length)} prot={Hex((ulong)prot)} flags={Hex((ulong)flags)} fd={FdName(fd)}");
        }
        return _real.Mmap(addr, length, prot, flags, fd, offset);
    }

    public long Munmap(ulong addr, ulong length)
    {
        lock (_mu)
        {
            _log.Add($"munmap len={Hex(length)}");
        }
        return _real.Munmap(addr, length);
    }

    public long Mremap(ulong oldAddr, ulong oldSize, ulong newSize, int flags, ulong newAddr)
    {
        lock (_mu)
        {
            _log.Add($"mremap len={Hex(newSize)} flags={Hex((ulong)flags)}");
        }
        return _real.Mremap(oldAddr, oldSize, newSize, flags, newAddr);
    }

    public long Madvise(ulong addr, ulong length, int advice)
    {
        lock (_mu)
        {
            _log.Add($"madvise len={Hex(length)} advice={advice}");
        }
        return 0;
    }

    public long Read(int fd, ulong buf, ulong count)
    {
        long r = _real.Read(fd, buf, count);
        lock (_mu)
        {
            _log.Add($"read {FdName(fd)} len={count} = {r}");
        }
        return r;
    }

    public long Pread(int fd, ulong buf, ulong count, long offset) => _real.Pread(fd, buf, count, offset);

    public long Pwrite(int fd, ulong buf, ulong count, long offset) => _real.Pwrite(fd, buf, count, offset);

    public int Eventfd(uint initval, int flags) => _real.Eventfd(initval, flags);

    /// <summary>Adds 1 to the named host eventfd (Go write).</summary>
    public void Write(string name)
    {
        lock (_mu)
        {
            foreach (var (fd, n) in _names)
            {
                if (n == name)
                {
                    Span<byte> b = stackalloc byte[8];
                    BinaryPrimitives.WriteUInt64LittleEndian(b, 1);
                    Posix.Write(fd, b);
                    return;
                }
            }
        }
        throw new InvalidOperationException("no host fd " + name);
    }

    public List<string> Drain()
    {
        lock (_mu)
        {
            List<string> l = _log;
            _log = [];
            return l;
        }
    }
}

/// <summary>The extra state of the rdmaproxy golden (Go rdState).</summary>
internal sealed class RdmaproxyGoldenDriver
{
    public const ulong SysOpen = 1000, SysIoctl = 1001, SysRead = 1002, SysWrite = 1003;

    private static readonly string[] s_paths = ["uverbs0", "uverbs1", "uverbs2"];

    public readonly KernelTestFixture F;
    public readonly RdFakeHost Host = new();
    private readonly Lock _mu = new();
    private readonly Dictionary<int, (string In, int OutLen)> _pending = [];
    private readonly Dictionary<object, Addr> _scratch = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<string, int> _opens = [];

    public RdmaproxyGoldenDriver(KernelTestFixture f)
    {
        F = f;
        f.Extra[SysOpen] = Fn(Open);
        f.Extra[SysIoctl] = Fn(Ioctl);
        f.Extra[SysRead] = Fn(Read);
        f.Extra[SysWrite] = Fn(Write);
    }

    private static SyscallFn Fn(Func<KTask, SyscallArguments, (ulong, Errno)> fn) =>
        (KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        {
            ctrl = null;
            (rval, var err) = fn(t, args);
            return err;
        };

    private int Tid(KTask t) => F.K.TaskSet()!.Root.IDOfTask(t).Value;

    private (ulong, Errno) Open(KTask t, SyscallArguments a)
    {
        string p = s_paths[a[0].Int()];
        var root = t.FSContext().RootDirectory();
        FileDescription? file;
        Errno err;
        try
        {
            var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes("/" + p)) };
            var opts = new OpenOptions { Flags = a[1].Uint() };
            err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref opts, out file);
        }
        finally
        {
            root.DecRef(t);
        }
        if (err != Errno.NOERRNO)
        {
            return (0, err);
        }
        try
        {
            lock (_mu)
            {
                int n = _opens.GetValueOrDefault(p) + 1;
                _opens[p] = n;
                F.SetName(file!, $"{p}#{n}");
            }
            err = t.NewFDFrom(0, file!, default, out int fd);
            return ((ulong)(long)fd, err);
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>Lays out an input description in a scratch block (Go rdParseIn).</summary>
    private static byte[] ParseIn(string input, ulong scratch)
    {
        if (input == "-")
        {
            return [];
        }
        var buf = new List<byte>();
        int pos = 0;
        var a = new byte[8];
        void Put(ReadOnlySpan<byte> b)
        {
            while (buf.Count < pos + b.Length)
            {
                buf.Add(0);
            }
            for (int k = 0; k < b.Length; k++)
            {
                buf[pos + k] = b[k];
            }
            pos += b.Length;
        }
        for (int i = 0; i < input.Length;)
        {
            if (input[i] == '[')
            {
                int j = input.IndexOf(']', i);
                ulong off = ulong.Parse(input[(i + 2)..j], CultureInfo.InvariantCulture);
                BinaryPrimitives.WriteUInt64LittleEndian(a, scratch + off);
                Put(a);
                i = j + 1;
            }
            else if (input[i] == '@')
            {
                int j = input.IndexOf(':', i);
                pos = int.Parse(input[(i + 1)..j], CultureInfo.InvariantCulture);
                i = j + 1;
            }
            else
            {
                Put([byte.Parse(input.AsSpan(i, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture)]);
                i += 2;
            }
        }
        return [.. buf];
    }

    private (ulong, Errno) Ioctl(KTask t, SyscallArguments a)
    {
        (string In, int OutLen) p;
        lock (_mu)
        {
            _pending.Remove(Tid(t), out p);
        }
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            var mm = t.MemoryManager()!;
            Addr addr;
            bool ok;
            lock (_mu)
            {
                ok = _scratch.TryGetValue(mm, out addr);
            }
            if (!ok)
            {
                Errno merr = mm.MMap(t, new MMapOpts { Length = RdFakeHost.ScratchPages * 4096, Private = true, Perms = AccessType.ReadWrite, MaxPerms = AccessType.AnyAccess }, out addr);
                if (merr != Errno.NOERRNO)
                {
                    return (0, merr);
                }
                lock (_mu)
                {
                    _scratch[mm] = addr;
                }
            }
            Errno err = t.CopyOutBytes(addr, new byte[RdFakeHost.ScratchPages * 4096], out _);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            err = t.CopyOutBytes(addr, ParseIn(p.In, addr.Value), out _);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            lock (Host.Mu)
            {
                Host.Scratch = addr.Value;
            }
            var args = a;
            args[2] = new Gvx.Sentry.Arch.SyscallArgument(addr.Value);
            Errno ierr = file.Ioctl(t, mm, 16, in args, out ulong r);
            if (p.OutLen > 0)
            {
                var o = new byte[p.OutLen];
                err = t.CopyInBytes(addr, o, out _);
                if (err != Errno.NOERRNO)
                {
                    return (0, err);
                }
                F.SetResult(Tid(t), "out=" + RdFakeHost.Out(o, addr.Value));
            }
            return (r, ierr);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private (ulong, Errno) Read(KTask t, SyscallArguments a)
    {
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            var buf = new byte[a[1].Int()];
            Errno err = file.Read(t, IOSequence.OfBytes(buf), default, out long n);
            if (err == Errno.NOERRNO)
            {
                F.SetResult(Tid(t), "data=" + Convert.ToHexStringLower(buf.AsSpan(0, (int)n)));
            }
            return ((ulong)n, err);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private (ulong, Errno) Write(KTask t, SyscallArguments a)
    {
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            Errno err = file.Write(t, IOSequence.OfBytes([1, 2, 3, 4]), default, out long n);
            return ((ulong)n, err);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    // Sorts the driver list of a registration error (Go rdErr).
    private static readonly Regex s_supported = new(@"\(supported: \[([^\]]*)\]\)", RegexOptions.CultureInvariant);

    private static string ErrText(Exception? e) => e is null ? "nil" : s_supported.Replace(e.Message, m =>
    {
        var names = m.Groups[1].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        Array.Sort(names, StringComparer.Ordinal);
        return "(supported: [" + string.Join(' ', names) + "])";
    });

    /// <summary>Registers the plug-ins and devices and creates their nodes (Go setup).</summary>
    public void Setup()
    {
        var sctx = F.K.SupervisorContext();
        var vfsObj = F.K.VFS();
        Gvx.Sentry.Devices.Rdmaproxy.Cxproxy.Cxproxy.Init();
        Gvx.Sentry.Devices.Rdmaproxy.Efaproxy.Efaproxy.Init();
        Gvx.Sentry.Devices.Rdmaproxy.Genericproxy.Genericproxy.Init();
        foreach (var (dev, driver, abi, minor) in new (string, string, string, uint)[]
        {
            ("uverbs0", "mlx5_core", "6", 0),
            ("uverbs1", "efa", " 6\n", 1),
            ("uverbs2", "irdma", "6", 2),
            ("uverbs3", "bnxt_re", "6", 3),
            ("uverbs4", "mlx5_core", "5", 4),
            ("uverbs5", "mlx5_core", "", 5),
            ("uverbs6", "ice", "x6", 6),
        })
        {
            Exception? err = null;
            try
            {
                RdmaproxyPkg.Register(vfsObj, dev, minor, driver, abi);
            }
            catch (InvalidOperationException e)
            {
                err = e;
            }
            F.Out.Add($"= drv register {dev} {driver} {GoText.Quote(abi)}: {ErrText(err)}");
        }
        static string B(bool v) => v ? "true" : "false";
        F.Out.Add($"= drv lookup ice={B(RdmaproxyPkg.LookupDriver("ice") is not null)} i40e={B(RdmaproxyPkg.LookupDriver("i40e") is not null)} other={B(RdmaproxyPkg.LookupDriver("other") is not null)}");
        var root = F.Task(1).FSContext().RootDirectory();
        try
        {
            for (int i = 0; i < s_paths.Length; i++)
            {
                var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes("/" + s_paths[i])) };
                Errno err = vfsObj.MknodAt(sctx, F._creds, ref pop, new MknodOptions
                {
                    Mode = new Gvx.Abi.FileMode((ushort)(Linux.ModeCharacterDevice | 0x1B6)),
                    DevMajor = IbAbi.IB_UVERBS_MAJOR,
                    DevMinor = (uint)i,
                });
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"MknodAt({s_paths[i]}): {err}");
                }
            }
        }
        finally
        {
            root.DecRef(sctx);
        }
    }

    /// <summary>Parses and runs one operation line (Go op).</summary>
    public void Op(string line)
    {
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        ulong N(int i)
        {
            string s = fs[i];
            bool neg = s.StartsWith('-');
            if (neg)
            {
                s = s[1..];
            }
            long v = s.StartsWith("0x", StringComparison.Ordinal)
                ? long.Parse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
                : long.Parse(s, CultureInfo.InvariantCulture);
            return (ulong)(neg ? -v : v);
        }
        switch (fs[0])
        {
            case "ropen":
                F.Out.Add("> " + line);
                F.Syscall((int)N(1), SysOpen, (ulong)(long)Array.IndexOf(s_paths, fs[2]), N(3));
                F.Dump();
                break;
            case "rioctl":
                F.Out.Add("> " + line);
                lock (_mu)
                {
                    _pending[(int)N(1)] = (fs[4], int.Parse(fs[5], CultureInfo.InvariantCulture));
                }
                F.Syscall((int)N(1), SysIoctl, N(2), N(3));
                F.Dump();
                break;
            case "rread":
                F.Out.Add("> " + line);
                F.Syscall((int)N(1), SysRead, N(2), N(3));
                F.Dump();
                break;
            case "rwrite":
                F.Out.Add("> " + line);
                F.Syscall((int)N(1), SysWrite, N(2));
                F.Dump();
                break;
            case "hwrite":
                F.Out.Add("> " + line);
                Host.Write(fs[1]);
                break;
            case "hreply":
                {
                    F.Out.Add("> " + line);
                    long ret = 0;
                    var items = new List<string>();
                    foreach (string p in fs[2..])
                    {
                        if (p.StartsWith("r=", StringComparison.Ordinal))
                        {
                            ret = long.Parse(p[2..], CultureInfo.InvariantCulture);
                            continue;
                        }
                        items.Add(p);
                    }
                    lock (Host.Mu)
                    {
                        Host.Replies.Add(((int)N(1), ret, items));
                    }
                    break;
                }
            case "hopenfail":
                F.Out.Add("> " + line);
                lock (Host.Mu)
                {
                    Host.OpenErr = (int)N(1);
                }
                break;
            default:
                F.Op(line);
                break;
        }
        foreach (string l in Host.Drain())
        {
            F.Out.Add("  h " + l);
        }
    }
}

[Collection(KernelFixtureCollection.Name)]
public sealed class RdmaproxyGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void UverbsMatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        IDeviceProxyHost old = DeviceProxyHost.Current;
        var f = new KernelTestFixture();
        var d = new RdmaproxyGoldenDriver(f);
        DeviceProxyHost.Current = d.Host;
        RdmaproxyPkg.ResetMadvPopulateWriteForTest();
        f.Init();
        try
        {
            string[] golden = Golden.Lines("rdmaproxy", "rdmaproxy.txt");
            d.Setup();
            f.Dump();
            int i = f.Out.Count;
            Assert.Equal(golden[..i], f.Out);
            while (i < golden.Length)
            {
                string line = golden[i];
                Assert.StartsWith("> ", line);
                int start = f.Out.Count;
                d.Op(line[2..]);
                for (int j = start; j < f.Out.Count; j++, i++)
                {
                    Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                    Assert.Equal(golden[i], f.Out[j]);
                }
            }
        }
        finally
        {
            if (f.K.TaskSet()!.Root.TaskWithID(1) is not null)
            {
                f.K.Kill(Linux.WaitStatusExit(0));
                f.K.WaitExited();
            }
            DeviceProxyHost.Current = old;
        }
    }
}
