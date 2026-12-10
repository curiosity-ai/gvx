// Replays tests/golden/tpuproxy (oracle/tpuproxygolden/tpuproxy_golden_test.go):
// the VFIO container, a TPU VFIO group and its PCI device, and two accel
// devices, driven on the kernel fixture against a scripted host. The scripted
// host mirrors the Go one, which answers shadow copies of tpuproxy/util,
// tpuproxy/accel, and tpuproxy/vfio.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Devices;
using Gvx.Sentry.Devices.Tpuproxy.Accel;
using Gvx.Sentry.Devices.Tpuproxy.Vfio;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using GasketPkg = Gvx.Abi.Gasket.Gasket;
using KTask = Gvx.Sentry.Kernel.Task;
using SentryEventfdPkg = Gvx.Sentry.Fsimpl.Eventfd.Eventfd;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Tests;

/// <summary>The scripted host of the tpuproxy golden (Go tpHost).</summary>
internal sealed class TpFakeHost : IDeviceProxyHost
{
    private readonly IDeviceProxyHost _real = new LinuxDeviceProxyHost();
    private readonly Lock _mu = new();
    private readonly Dictionary<int, string> _names = [];
    private readonly Dictionary<string, int> _opens = [];
    private List<string> _log = [];
    public readonly List<(int Errno, long Ret, bool HasRet, List<(int Off, byte[] Data)> Patches)> Replies = [];
    public int OpenErr;
    public ulong Scratch;

    public Lock Mu => _mu;

    private static uint U32(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt32LittleEndian(b[off..]);

    private static ulong U64(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt64LittleEndian(b[off..]);

    private static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>Formats bytes, replacing scratch addresses (Go tpOut).</summary>
    public static string Out(ReadOnlySpan<byte> b, ulong scratch)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < b.Length;)
        {
            if (i % 8 == 0 && i + 8 <= b.Length)
            {
                ulong v = U64(b, i);
                if (v >= scratch && v < scratch + 2 * 4096)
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
        uint h = Fnv32a(Encoding.ASCII.GetBytes(t));
        return $"len={b.Length},fnv={h:x8}";
    }

    private static uint Fnv32a(ReadOnlySpan<byte> data)
    {
        uint h = 2166136261;
        foreach (byte c in data)
        {
            h ^= c;
            h *= 16777619;
        }
        return h;
    }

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

    private static Span<byte> Mem(ulong p, int n) => HostMemory.Span((nint)p, n);

    // Formats the parameters of a host ioctl (Go describe).
    private string Describe(uint cmd, ulong arg, out ulong bufAddr, out int bufLen)
    {
        string Ptr(string name, ulong p, int n) => p == 0 ? $" {name}=nil" : $" {name}=" + Data(Mem(p, n), Scratch);
        bufAddr = arg;
        if (cmd == GasketPkg.GASKET_IOCTL_MAP_BUFFER.Value || cmd == GasketPkg.GASKET_IOCTL_UNMAP_BUFFER.Value)
        {
            bufLen = 32;
            byte[] c = Mem(arg, 32).ToArray();
            c.AsSpan(16, 8).Clear();
            var b = Mem(arg, 32);
            return Data(c, Scratch) + Ptr("p16", U64(b, 16), (int)U64(b, 8));
        }
        if (cmd == GasketPkg.GASKET_IOCTL_REGISTER_INTERRUPT.Value)
        {
            bufLen = 32;
            byte[] c = Mem(arg, 32).ToArray();
            c.AsSpan(8, 8).Fill(0xff);
            return Data(c, Scratch) + " fd8=" + FdName((long)U64(Mem(arg, 32), 8));
        }
        if (cmd == Linux.VFIO_IOMMU_MAP_DMA)
        {
            bufLen = 32;
            byte[] c = Mem(arg, 32).ToArray();
            c.AsSpan(8, 8).Clear();
            var b = Mem(arg, 32);
            return Data(c, Scratch) + Ptr("p8", U64(b, 8), (int)U64(b, 24));
        }
        if (cmd == Linux.VFIO_IOMMU_UNMAP_DMA)
        {
            bufLen = 24;
            return Data(Mem(arg, 24), Scratch);
        }
        if (cmd == Linux.VFIO_GROUP_SET_CONTAINER)
        {
            bufLen = 4;
            return "fd0=" + FdName((int)U32(Mem(arg, 4), 0));
        }
        if (cmd == Linux.VFIO_GROUP_GET_DEVICE_FD)
        {
            int n = 0;
            while (Mem(arg + (ulong)n, 1)[0] != 0)
            {
                n++;
            }
            bufLen = n + 1;
            return GoText.Quote(Mem(arg, n));
        }
        if (cmd == Linux.VFIO_DEVICE_GET_INFO || cmd == Linux.VFIO_DEVICE_GET_REGION_INFO)
        {
            bufLen = (int)U32(Mem(arg, 4), 0);
            return Data(Mem(arg, bufLen), Scratch);
        }
        if (cmd == Linux.VFIO_DEVICE_GET_IRQ_INFO)
        {
            bufLen = 16;
            return Data(Mem(arg, 16), Scratch);
        }
        if (cmd == Linux.VFIO_DEVICE_SET_IRQS)
        {
            var hd = Mem(arg, 20);
            uint flags = U32(hd, 4), count = U32(hd, 16);
            switch (flags & Linux.VFIO_IRQ_SET_DATA_TYPE_MASK)
            {
                case Linux.VFIO_IRQ_SET_DATA_BOOL:
                    bufLen = 20 + (int)count;
                    return Data(Mem(arg, bufLen), Scratch);
                case Linux.VFIO_IRQ_SET_DATA_EVENTFD:
                    {
                        bufLen = 20 + 4 * (int)count;
                        var b = Mem(arg, bufLen);
                        var fds = new List<string>();
                        for (int i = 0; i < (int)count; i++)
                        {
                            fds.Add(FdName((int)U32(b, 20 + 4 * i)));
                        }
                        return Data(hd, Scratch) + " fds=" + string.Join(',', fds);
                    }
            }
            bufLen = 20;
            return Data(hd, Scratch);
        }
        bufLen = 0;
        return "arg=" + Hex(arg);
    }

    public long Ioctl(int fd, ulong cmdArg, ulong arg)
    {
        lock (_mu)
        {
            uint cmd = (uint)cmdArg;
            string desc = Describe(cmd, arg, out ulong bufAddr, out int bufLen);
            string line = $"ioctl {FdName(fd)} {Hex(cmd)} {desc}";
            (int Errno, long Ret, bool HasRet, List<(int Off, byte[] Data)> Patches) r = (0, 0, false, []);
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
            foreach (var (off, data) in r.Patches)
            {
                data.CopyTo(Mem(bufAddr, bufLen)[off..]);
            }
            if (cmd == Linux.VFIO_GROUP_GET_DEVICE_FD && !r.HasRet)
            {
                int nfd = NewFD("pcidev");
                _log.Add($"{line} = {_names[nfd]}");
                return nfd;
            }
            _log.Add($"{line} = {r.Ret}");
            return r.Ret;
        }
    }

    public int Openat(string path, int flags)
    {
        lock (_mu)
        {
            if (OpenErr != 0)
            {
                int err = OpenErr;
                OpenErr = 0;
                _log.Add($"open {path} flags={Hex((ulong)flags)} = {-err}");
                return -err;
            }
            int fd = NewFD(System.IO.Path.GetFileName(path));
            _log.Add($"open {path} flags={Hex((ulong)flags)} = {_names[fd]}");
            return fd;
        }
    }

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

    public long Madvise(ulong addr, ulong length, int advice) => _real.Madvise(addr, length, advice);

    public long Pread(int fd, ulong buf, ulong count, long offset)
    {
        lock (_mu)
        {
            var p = Mem(buf, (int)count);
            for (int i = 0; i < p.Length; i++)
            {
                p[i] = (byte)((int)offset + i * 3);
            }
            _log.Add($"pread {FdName(fd)} off={offset} len={count}");
            return (long)count;
        }
    }

    public long Pwrite(int fd, ulong buf, ulong count, long offset)
    {
        lock (_mu)
        {
            _log.Add($"pwrite {FdName(fd)} off={offset} data={Convert.ToHexStringLower(Mem(buf, (int)count))}");
            return (long)count;
        }
    }

    public int Eventfd(uint initval, int flags) => _real.Eventfd(initval, flags);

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

/// <summary>The extra state of the tpuproxy golden (Go tpState).</summary>
internal sealed class TpuproxyGoldenDriver
{
    public const ulong SysOpen = 1000, SysIoctl = 1001, SysIoctlV = 1002, SysPread = 1003, SysPwrite = 1004;

    private static readonly string[] s_paths = ["vfio", "tpu7", "accel0", "accel1", "efd"];

    public readonly KernelTestFixture F;
    public readonly TpFakeHost Host = new();
    private readonly Lock _mu = new();
    private readonly Dictionary<int, (string In, int OutLen)> _pending = [];
    private readonly Dictionary<object, Addr> _scratch = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<string, int> _opens = [];

    public TpuproxyGoldenDriver(KernelTestFixture f)
    {
        F = f;
        f.Extra[SysOpen] = Fn(Open);
        f.Extra[SysIoctl] = Fn((t, a) => Ioctl(t, a, false));
        f.Extra[SysIoctlV] = Fn((t, a) => Ioctl(t, a, true));
        f.Extra[SysPread] = Fn(PRead);
        f.Extra[SysPwrite] = Fn(PWrite);
    }

    private static SyscallFn Fn(Func<KTask, SyscallArguments, (ulong, Errno)> fn) =>
        (KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        {
            ctrl = null;
            (rval, var err) = fn(t, args);
            return err;
        };

    private int Tid(KTask t) => F.K.TaskSet()!.Root.IDOfTask(t).Value;

    private void Name(FileDescription file, string bas)
    {
        lock (_mu)
        {
            int n = _opens.GetValueOrDefault(bas) + 1;
            _opens[bas] = n;
            F.SetName(file, $"{bas}#{n}");
        }
    }

    private (string In, int OutLen) Take(KTask t)
    {
        lock (_mu)
        {
            _pending.Remove(Tid(t), out var p);
            return p;
        }
    }

    private (ulong, Errno) Open(KTask t, SyscallArguments a)
    {
        string p = s_paths[a[0].Int()];
        FileDescription? file;
        Errno err;
        if (p == "efd")
        {
            err = SentryEventfdPkg.New(t, t.Kernel().VFS(), 0, false, Linux.O_RDWR, out file);
        }
        else
        {
            var root = t.FSContext().RootDirectory();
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
        }
        if (err != Errno.NOERRNO)
        {
            return (0, err);
        }
        try
        {
            Name(file!, p);
            err = t.NewFDFrom(0, file!, default, out int fd);
            return ((ulong)(long)fd, err);
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>Lays out an input description in a scratch block (Go tpParseIn).</summary>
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

    private Errno ScratchOf(KTask t, out Addr addr)
    {
        var mm = t.MemoryManager()!;
        lock (_mu)
        {
            if (_scratch.TryGetValue(mm, out addr))
            {
                return Errno.NOERRNO;
            }
        }
        Errno err = mm.MMap(t, new MMapOpts { Length = 2 * 4096, Private = true, Perms = AccessType.ReadWrite, MaxPerms = AccessType.AnyAccess }, out addr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        lock (_mu)
        {
            _scratch[mm] = addr;
        }
        return Errno.NOERRNO;
    }

    private (ulong, Errno) Ioctl(KTask t, SyscallArguments a, bool byValue)
    {
        var p = Take(t);
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            Errno err = ScratchOf(t, out Addr addr);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            err = t.CopyOutBytes(addr, new byte[2 * 4096], out _);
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
            if (!byValue)
            {
                args[2] = new Gvx.Sentry.Arch.SyscallArgument(addr.Value);
            }
            err = file.Ioctl(t, t.MemoryManager()!, 16, in args, out ulong r);
            if (err == Errno.NOERRNO && p.OutLen > 0)
            {
                var o = new byte[p.OutLen];
                err = t.CopyInBytes(addr, o, out _);
                if (err != Errno.NOERRNO)
                {
                    return (0, err);
                }
                F.SetResult(Tid(t), "out=" + TpFakeHost.Out(o, addr.Value));
            }
            if (err == Errno.NOERRNO && !byValue && a[1].Uint() == Linux.VFIO_GROUP_GET_DEVICE_FD)
            {
                var nf = t.GetFile((int)r);
                if (nf is not null)
                {
                    Name(nf, "pci");
                    nf.DecRef(t);
                }
            }
            return (r, err);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private (ulong, Errno) PRead(KTask t, SyscallArguments a)
    {
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            var buf = new byte[a[2].Int()];
            Errno err = file.PRead(t, IOSequence.OfBytes(buf), a[1].Int64(), default, out long n);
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

    private (ulong, Errno) PWrite(KTask t, SyscallArguments a)
    {
        var p = Take(t);
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            Errno err = file.PWrite(t, IOSequence.OfBytes(Convert.FromHexString(p.In)), a[1].Int64(), default, out long n);
            return ((ulong)n, err);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>
    /// Registers the devices and creates their nodes (Go setup); without
    /// accel, only the VFIO container and TPU group 7 (Go setupVFIO).
    /// </summary>
    public void Setup(bool accel = true)
    {
        var sctx = F.K.SupervisorContext();
        var vfsObj = F.K.VFS();
        Vfio.Register(vfsObj, false);
        Vfio.RegisterTPUDevice(vfsObj, 0, 7, false);
        uint major = Vfio.GetTPUDeviceMajor(vfsObj);
        if (accel)
        {
            Accel.RegisterTPUDevice(vfsObj, 0, false);
            Accel.RegisterTPUDevice(vfsObj, 1, true);
            F.Out.Add($"= drv register tpu={major} any={(Vfio.AnyDevicesOpen(vfsObj) ? "true" : "false")}");
        }
        var root = F.Task(1).FSContext().RootDirectory();
        try
        {
            var nodes = new (string, uint, uint)[]
            {
                ("/vfio", Linux.MISC_MAJOR, Vfio.VFIO_MINOR),
                ("/tpu7", major, 0),
                ("/accel0", Linux.ACCEL_MAJOR, 0),
                ("/accel1", Linux.ACCEL_MAJOR, 1),
            };
            foreach (var (path, dmajor, minor) in accel ? nodes : nodes[..2])
            {
                var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes(path)) };
                Errno err = vfsObj.MknodAt(sctx, F._creds, ref pop, new MknodOptions
                {
                    Mode = new Gvx.Abi.FileMode((ushort)(Linux.ModeCharacterDevice | 0x1B6)),
                    DevMajor = dmajor,
                    DevMinor = minor,
                });
                if (err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"MknodAt({path}): {err}");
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
        void Queue(string input, int outLen)
        {
            lock (_mu)
            {
                _pending[(int)N(1)] = (input, outLen);
            }
        }
        switch (fs[0])
        {
            case "topen":
                F.Out.Add("> " + line);
                F.Syscall((int)N(1), SysOpen, (ulong)(long)Array.IndexOf(s_paths, fs[2]), N(3));
                F.Dump();
                break;
            case "tioctl":
                F.Out.Add("> " + line);
                Queue(fs[4], int.Parse(fs[5], CultureInfo.InvariantCulture));
                F.Syscall((int)N(1), SysIoctl, N(2), N(3));
                F.Dump();
                break;
            case "tioctlv":
                F.Out.Add("> " + line);
                Queue("-", 0);
                F.Syscall((int)N(1), SysIoctlV, N(2), N(3), N(4));
                F.Dump();
                break;
            case "tpread":
                F.Out.Add("> " + line);
                F.Syscall((int)N(1), SysPread, N(2), N(3), N(4));
                F.Dump();
                break;
            case "tpwrite":
                F.Out.Add("> " + line);
                Queue(fs[4], 0);
                F.Syscall((int)N(1), SysPwrite, N(2), N(3));
                F.Dump();
                break;
            case "hreply":
                {
                    F.Out.Add("> " + line);
                    long ret = 0;
                    bool hasRet = false;
                    var patches = new List<(int, byte[])>();
                    foreach (string p in fs[2..])
                    {
                        if (p.StartsWith("r=", StringComparison.Ordinal))
                        {
                            ret = long.Parse(p[2..], CultureInfo.InvariantCulture);
                            hasRet = true;
                            continue;
                        }
                        string[] parts = p.Split(':');
                        patches.Add((int.Parse(parts[0], CultureInfo.InvariantCulture), Convert.FromHexString(parts[1])));
                    }
                    lock (Host.Mu)
                    {
                        Host.Replies.Add(((int)N(1), ret, hasRet, patches));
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
        HostLines(false);
    }

    /// <summary>Prints the host calls since the last print, sorted when the order is the encoder's.</summary>
    public void HostLines(bool sorted)
    {
        List<string> l = Host.Drain();
        if (sorted)
        {
            l.Sort(StringComparer.Ordinal);
        }
        foreach (string h in l)
        {
            F.Out.Add("  h " + h);
        }
    }
}

[Collection(KernelFixtureCollection.Name)]
public sealed class TpuproxyGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void DevicesMatchGo()
    {
        if (!Supported())
        {
            return;
        }
        IDeviceProxyHost old = DeviceProxyHost.Current;
        var f = new KernelTestFixture();
        var d = new TpuproxyGoldenDriver(f);
        DeviceProxyHost.Current = d.Host;
        Vfio.ResetTPUDeviceMajorForTest();
        f.Init();
        try
        {
            string[] golden = Golden.Lines("tpuproxy", "tpuproxy.txt");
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
            Vfio.ResetTPUDeviceMajorForTest();
        }
    }

    /// <summary>
    /// A checkpoint of open VFIO container, TPU group, and PCI device files
    /// encodes Go's graph and releases their host files; Go's checkpoint
    /// restores with TPU group 7 remapped to 9, reopening the container and
    /// group files; a kernel with an accel device fails to save as Go's does
    /// (tpuproxysave.txt, tpuproxysave.state, tpuproxysave.reload.state).
    /// </summary>
    [Fact]
    public void SaveRestoreMatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        // The checkpoints hold the recording host's floating point state.
        using FpuHostPin fpu = FpuHostPin.Recorded("tpuproxy");
        IDeviceProxyHost old = DeviceProxyHost.Current;
        using IDisposable zeros = Rand.UseLocalReader(new KernelSaveScenario.ZeroStream());
        var f = new KernelTestFixture { Sched = new KernelFakeScheduler() };
        var d = new TpuproxyGoldenDriver(f);
        DeviceProxyHost.Current = d.Host;
        Vfio.ResetTPUDeviceMajorForTest();
        f.Init(new KernelTestOptions { FeatureSet = ProcfsScenario.FeatureSet() });
        try
        {
            string[] golden = Golden.Lines("tpuproxy", "tpuproxysave.txt");
            d.Setup(accel: false);
            f.Dump();
            int i = f.Out.Count;
            Assert.Equal(golden[..i], f.Out);
            while (golden[i] != "> save")
            {
                d.Op(golden[i][2..]);
                for (; i < f.Out.Count; i++)
                {
                    Assert.Equal(golden[i], f.Out[i]);
                }
            }
            f.Quiesce();
            f.Out.Add("> save");
            byte[] saved = KernelSaveScenario.Save(f, graphEngine: false);
            d.HostLines(true);
            byte[] goState = Golden.Bytes("tpuproxy", "tpuproxysave.state");
            // The host fd numbers of the files' mappable views come from the
            // scripted host's eventfds (Go tpHostMask).
            Func<string, string, string, string?> mask = static (t, fld, text) => KernelSaveGoldenTests.ProcessGlobals(t, fld, text)
                ?? (fld == "fd" && t is "pkg/sentry/fsutil.MmapNoInternalFile" or "pkg/sentry/fsutil.MmapPreciseFile" ? "*" : null);
            KernelSaveGoldenTests.AssertCanon(StateCanon.KernelText(new MemoryStream(goState), mask), StateCanon.KernelText(new MemoryStream(saved), mask));

            f.Out.Add("> restore");
            var remap = new TPUDeviceRemapping();
            remap.NewGroupByOldGroup[7] = 9;
            KernelTestFixture r = KernelTestFixture.Restore(goState, f, ctx => Context.WithValue(ctx, Vfio.CtxTPUDeviceRemapping, remap));
            d.HostLines(false);
            f.Out.Add("> resave");
            byte[] resaved = KernelSaveScenario.Save(r, graphEngine: false);
            d.HostLines(true);
            byte[] goReload = Golden.Bytes("tpuproxy", "tpuproxysave.reload.state");
            KernelSaveGoldenTests.AssertCanon(StateCanon.KernelText(new MemoryStream(goReload), mask), StateCanon.KernelText(new MemoryStream(resaved), mask));

            f.Out.Add("> accel save");
            Accel.RegisterTPUDevice(f.K.VFS(), 0, false);
            var e = Assert.Throws<Gvx.State.StateException>(() => KernelSaveScenario.Save(f, graphEngine: false));
            f.Out.Add("= error " + e.Message);
            d.HostLines(true);
            f.Out.Add("> killall");
            f.K.Kill(Linux.WaitStatusExit(0));
            f.K.WaitExited();
            d.HostLines(false);
            Assert.Equal(golden, f.Out);

            // A C# checkpoint restores too.
            KernelTestFixture r2 = KernelTestFixture.Restore(saved, f, ctx => Context.WithValue(ctx, Vfio.CtxTPUDeviceRemapping, remap));
            Assert.Equal(["open /dev/vfio/vfio flags=0x20002 = vfio#3", "open /dev/vfio/9 flags=0x20002 = 9#2"], d.Host.Drain());
            Assert.NotNull(r2.K);
        }
        finally
        {
            if (f.K.TaskSet()!.Root.TaskWithID(1) is not null)
            {
                f.K.Kill(Linux.WaitStatusExit(0));
                f.K.WaitExited();
            }
            DeviceProxyHost.Current = old;
            Vfio.ResetTPUDeviceMajorForTest();
        }
    }
}
