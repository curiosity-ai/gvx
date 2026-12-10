// Replays tests/golden/nvproxy (oracle/nvproxygolden/nvproxy_golden_test.go):
// the driver ABI tables per version, and the frontend, UVM, and UVM tools
// devices driven on the kernel fixture against a scripted host. The scripted
// host mirrors the Go one, which answers the shadow copy of nvproxy.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Marshalling;
using Gvx.Sentry.Devices;
using Gvx.Sentry.Devices.Nvproxy;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using KTask = Gvx.Sentry.Kernel.Task;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;
using NvproxyPkg = Gvx.Sentry.Devices.Nvproxy.Nvproxy;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Tests;

/// <summary>The scripted host of the nvproxy golden (Go nvHost).</summary>
internal sealed class NvFakeHost : IDeviceProxyHost
{
    private readonly IDeviceProxyHost _real = new LinuxDeviceProxyHost();
    private readonly Lock _mu = new();
    private readonly Dictionary<int, string> _names = [];
    private readonly Dictionary<string, int> _opens = [];
    private List<string> _log = [];
    public readonly List<(int Errno, List<(int Target, int Off, byte[] Data)> Patches)> Replies = [];
    public int OpenErr;
    public ulong Scratch;

    public Lock Mu => _mu;

    // A field of a parameter block the host reads (Go nvField).
    internal sealed record Field(int Off, int Fd, Func<byte[], int>? Size = null, Func<byte[], Field[]>? Sub = null);

    private static uint U32(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt32LittleEndian(b[off..]);

    private static ulong U64(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt64LittleEndian(b[off..]);

    private static Func<byte[], int> Fixed(int n) => _ => n;

    private static Func<byte[], int> SizeAt32(int off, int mul) => b => (int)U32(b, off) * mul;

    private static int AllocSize(uint cls) => cls switch
    {
        NvgpuPkg.NV01_ROOT or NvgpuPkg.NV01_ROOT_NON_PRIV or NvgpuPkg.NV01_ROOT_CLIENT => 4,
        NvgpuPkg.NV01_DEVICE_0 => Marshaller.SizeBytes<NV0080_ALLOC_PARAMETERS>(),
        NvgpuPkg.NV20_SUBDEVICE_0 => Marshaller.SizeBytes<NV2080_ALLOC_PARAMETERS>(),
        NvgpuPkg.NV01_EVENT_OS_EVENT => Marshaller.SizeBytes<NV0005_ALLOC_PARAMETERS>(),
        NvgpuPkg.NV01_MEMORY_SYSTEM => Marshaller.SizeBytes<NV_MEMORY_ALLOCATION_PARAMS_V545>(),
        _ => -1,
    };

    private static Field[] CtrlFields(uint cmd)
    {
        switch (cmd)
        {
            case NvgpuPkg.NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION:
                {
                    var s = SizeAt32(0, 1);
                    return [new(8, 0, s), new(16, 0, s), new(24, 0, s)];
                }
            case NvgpuPkg.NV0080_CTRL_CMD_GPU_GET_CLASSLIST:
                return [new(8, 0, SizeAt32(0, 4))];
            case NvgpuPkg.NV83DE_CTRL_CMD_DEBUG_READ_MEMORY:
            case NvgpuPkg.NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY:
                return [new(16, 0, SizeAt32(4, 1))];
        }
        return [];
    }

    private static Field[] Fields(uint cmd, byte[] b)
    {
        if (((cmd >> 8) & 0xff) == NvgpuPkg.NV_IOCTL_MAGIC)
        {
            switch (cmd & 0xff)
            {
                case NvgpuPkg.NV_ESC_RM_CONTROL:
                    return [new(16, 0, SizeAt32(24, 1), _ => CtrlFields(U32(b, 8)))];
                case NvgpuPkg.NV_ESC_RM_ALLOC:
                    {
                        uint cls = U32(b, 12);
                        Func<byte[], Field[]>? sub = cls == NvgpuPkg.NV01_EVENT_OS_EVENT ? _ => [new(16, 8)] : null;
                        return [new(16, 0, Fixed(AllocSize(cls)), sub), new(24, 0, Fixed(4))];
                    }
                case NvgpuPkg.NV_ESC_RM_ALLOC_MEMORY:
                    if (U32(b, 12) == NvgpuPkg.NV01_MEMORY_SYSTEM_OS_DESCRIPTOR)
                    {
                        return [new(24, 0, x => (int)U64(x, 32) + 1)];
                    }
                    return [new(48, 4)];
                case NvgpuPkg.NV_ESC_RM_MAP_MEMORY:
                    return [new(48, 4)];
                case NvgpuPkg.NV_ESC_REGISTER_FD:
                    return [new(0, 4)];
                case NvgpuPkg.NV_ESC_ALLOC_OS_EVENT:
                case NvgpuPkg.NV_ESC_FREE_OS_EVENT:
                    return [new(8, 4)];
                case NvgpuPkg.NV_ESC_RM_GET_EVENT_DATA:
                    return [new(0, 0, Fixed(Marshaller.SizeBytes<NvUnixEvent>()))];
                case NvgpuPkg.NV_ESC_RM_VID_HEAP_CONTROL:
                    if (U32(b, 8) == NvgpuPkg.NVOS32_FUNCTION_ALLOC_SIZE)
                    {
                        return [new(40 + 80, 0, Fixed(8))];
                    }
                    break;
            }
            return [];
        }
        switch (cmd)
        {
            case NvgpuPkg.UVM_MM_INITIALIZE:
                return [new(0, 4)];
            case NvgpuPkg.UVM_REGISTER_GPU:
                return [new((int)Marshal.OffsetOf<UVM_REGISTER_GPU_PARAMS>(nameof(UVM_REGISTER_GPU_PARAMS.RMCtrlFD)), 4)];
            case NvgpuPkg.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE:
                return [new(0, 0, Fixed(NvgpuPkg.UVM_MAX_PROCESSORS_V1 * 16))];
            case NvgpuPkg.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_V2:
                return [new(0, 0, Fixed(NvgpuPkg.UVM_MAX_PROCESSORS * 16))];
        }
        return [];
    }

    private static readonly Dictionary<uint, int> s_uvmSizes = new()
    {
        [NvgpuPkg.UVM_INITIALIZE] = Marshaller.SizeBytes<UVM_INITIALIZE_PARAMS>(),
        [NvgpuPkg.UVM_MM_INITIALIZE] = Marshaller.SizeBytes<UVM_MM_INITIALIZE_PARAMS>(),
        [NvgpuPkg.UVM_PAGEABLE_MEM_ACCESS] = Marshaller.SizeBytes<UVM_PAGEABLE_MEM_ACCESS_PARAMS>(),
        [NvgpuPkg.UVM_REGISTER_GPU] = Marshaller.SizeBytes<UVM_REGISTER_GPU_PARAMS>(),
        [NvgpuPkg.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE] = Marshaller.SizeBytes<UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_PARAMS>(),
        [NvgpuPkg.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_V2] = Marshaller.SizeBytes<UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_PARAMS>(),
    };

    /// <summary>Formats guest or host data, replacing scratch addresses (Go nvOut).</summary>
    public static string Out(ReadOnlySpan<byte> b, ulong scratch)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < b.Length;)
        {
            if (i % 8 == 0 && i + 8 <= b.Length)
            {
                ulong v = U64(b, i);
                if (v >= scratch && v < scratch + 4096)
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
            h ^= (byte)c;
            h *= 16777619;
        }
        return string.Create(CultureInfo.InvariantCulture, $"len={b.Length},fnv={h:x8}");
    }

    private string FdName(ulong fd)
    {
        int k = (int)(uint)fd;
        return _names.TryGetValue(k, out string? n) ? n : k.ToString(CultureInfo.InvariantCulture);
    }

    private static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    private static byte[] Mem(ulong p, int n) => HostMemory.Span((nint)p, n).ToArray();

    private string Describe(string prefix, byte[] b, Field[] fields, List<string> output)
    {
        byte[] c = (byte[])b.Clone();
        var extra = new List<string>();
        foreach (Field f in fields)
        {
            if ((f.Off + 8 > c.Length && f.Fd != 4) || f.Off + 4 > c.Length)
            {
                continue;
            }
            if (f.Fd == 4)
            {
                extra.Add($"{prefix}fd{f.Off}={FdName(U32(b, f.Off))}");
                c.AsSpan(f.Off, 4).Fill(0xff);
                continue;
            }
            if (f.Fd == 8)
            {
                extra.Add($"{prefix}fd{f.Off}={FdName(U64(b, f.Off))}");
                c.AsSpan(f.Off, 8).Fill(0xff);
                continue;
            }
            ulong p = U64(b, f.Off);
            c.AsSpan(f.Off, 8).Clear();
            string name = $"{prefix}p{f.Off}";
            if (p == 0)
            {
                extra.Add(name + "=nil");
                continue;
            }
            int n = f.Size!(b);
            if (n < 0)
            {
                extra.Add(name + "=set");
                continue;
            }
            byte[] pointee = Mem(p, n);
            Field[] sub = f.Sub?.Invoke(pointee) ?? [];
            var subOut = new List<string>();
            string desc = Describe(name + ".", pointee, sub, subOut);
            extra.Add(name + "=" + desc);
            extra.AddRange(subOut);
        }
        output.AddRange(extra);
        return Data(c, Scratch);
    }

    private static void Regions(byte[] b, Field[] fields, List<(ulong Addr, int Len)> output)
    {
        foreach (Field f in fields)
        {
            if (f.Fd != 0 || f.Off + 8 > b.Length)
            {
                continue;
            }
            ulong p = U64(b, f.Off);
            int n = f.Size!(b);
            if (p == 0 || n < 0)
            {
                continue;
            }
            output.Add((p, n));
            if (f.Sub is not null)
            {
                byte[] pointee = Mem(p, n);
                Regions(pointee, f.Sub(pointee), output);
            }
        }
    }

    public long Ioctl(int fd, ulong cmdArg, ulong arg)
    {
        lock (_mu)
        {
            uint cmd = (uint)cmdArg;
            int size = ((cmd >> 8) & 0xff) == NvgpuPkg.NV_IOCTL_MAGIC ? (int)Linux.IOC_SIZE(cmd) : s_uvmSizes.GetValueOrDefault(cmd);
            string line = $"ioctl {FdName((ulong)fd)} {Hex(cmd)}";
            Field[] fields = [];
            byte[]? b = null;
            if (arg != 0 && size > 0)
            {
                b = Mem(arg, size);
                fields = Fields(cmd, b);
                var extra = new List<string>();
                line += " " + Describe("", b, fields, extra);
                if (extra.Count > 0)
                {
                    line += " " + string.Join(' ', extra);
                }
            }
            else if (arg == 0)
            {
                line += " nil";
            }
            (int Errno, List<(int Target, int Off, byte[] Data)> Patches) r = (0, []);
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
            if (b is not null)
            {
                var regions = new List<(ulong Addr, int Len)>();
                Regions(b, fields, regions);
                foreach (var (target, off, data) in r.Patches)
                {
                    Span<byte> dst = target == 0 ? HostMemory.Span((nint)arg, size) : HostMemory.Span((nint)regions[target - 1].Addr, regions[target - 1].Len);
                    data.CopyTo(dst[off..]);
                }
            }
            _log.Add($"{line} = 0");
            return 0;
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
            int fd = Posix.Eventfd(0, Linux.EFD_CLOEXEC | Linux.EFD_NONBLOCK);
            if (fd < 0)
            {
                throw new InvalidOperationException("eventfd failed");
            }
            string bas = System.IO.Path.GetFileName(path);
            int n = _opens.GetValueOrDefault(bas) + 1;
            _opens[bas] = n;
            string name = $"{bas}#{n}";
            _names[fd] = name;
            _log.Add($"open {path} flags={Hex((ulong)flags)} = {name}");
            return fd;
        }
    }

    public int Close(int fd)
    {
        lock (_mu)
        {
            _log.Add($"close {FdName((ulong)fd)}");
            _names.Remove(fd);
        }
        return Posix.Close(fd);
    }

    public long Mmap(ulong addr, ulong length, int prot, int flags, int fd, long offset)
    {
        lock (_mu)
        {
            _log.Add($"mmap len={Hex(length)} prot={Hex((ulong)prot)} flags={Hex((ulong)flags)} fd={FdName((ulong)(long)fd)}");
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
        return _real.Madvise(addr, length, advice);
    }

    public long Pread(int fd, ulong buf, ulong count, long offset) => _real.Pread(fd, buf, count, offset);

    public long Pwrite(int fd, ulong buf, ulong count, long offset) => _real.Pwrite(fd, buf, count, offset);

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

/// <summary>The extra state of the nvproxy golden (Go nvState).</summary>
internal sealed class NvproxyGoldenDriver
{
    public const ulong SysOpen = 1000, SysIoctl = 1001;

    private static readonly string[] s_paths = ["nvidiactl", "nvidia0", "nvidia1", "nvidia-uvm", "nvidia-uvm-tools", "null"];

    public readonly KernelTestFixture F;
    public readonly NvFakeHost Host = new();
    private readonly Lock _mu = new();
    private readonly Dictionary<int, (string In, int OutLen)> _pending = [];
    private readonly Dictionary<object, Addr> _scratch = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<string, int> _opens = [];

    public NvproxyGoldenDriver(KernelTestFixture f)
    {
        F = f;
        f.Extra[SysOpen] = Fn(Open);
        f.Extra[SysIoctl] = Fn(Ioctl);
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
        string name = s_paths[a[0].Int()];
        var root = t.FSContext().RootDirectory();
        try
        {
            var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes("/" + name)) };
            var opts = new OpenOptions { Flags = a[1].Uint() };
            Errno err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref opts, out FileDescription? file);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            try
            {
                lock (_mu)
                {
                    int n = _opens.GetValueOrDefault(name) + 1;
                    _opens[name] = n;
                    F.SetName(file!, $"{name}#{n}");
                }
                err = t.NewFDFrom(0, file!, default, out int fd);
                return ((ulong)(long)fd, err);
            }
            finally
            {
                file!.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
        }
    }

    /// <summary>Lays out an input description in a scratch block (Go nvParseIn).</summary>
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
                Errno merr = mm.MMap(t, new MMapOpts { Length = 4096, Private = true, Perms = AccessType.ReadWrite, MaxPerms = AccessType.AnyAccess }, out addr);
                if (merr != Errno.NOERRNO)
                {
                    return (0, merr);
                }
                lock (_mu)
                {
                    _scratch[mm] = addr;
                }
            }
            byte[] data = ParseIn(p.In, addr.Value);
            Errno err = t.CopyOutBytes(addr, new byte[4096], out _);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            err = t.CopyOutBytes(addr, data, out _);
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
            err = file.Ioctl(t, mm, 16, in args, out ulong r);
            if (err == Errno.NOERRNO && p.OutLen > 0)
            {
                var o = new byte[p.OutLen];
                err = t.CopyInBytes(addr, o, out _);
                if (err != Errno.NOERRNO)
                {
                    return (0, err);
                }
                F.SetResult(Tid(t), "out=" + NvFakeHost.Out(o, addr.Value));
            }
            return (r, err);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private static byte[] HexBytes(string s)
    {
        if (s == "-")
        {
            return [];
        }
        if (s.StartsWith("s:", StringComparison.Ordinal))
        {
            return Encoding.ASCII.GetBytes(s[2..]);
        }
        return Convert.FromHexString(s);
    }

    /// <summary>Registers nvproxy and creates device nodes (Go setup).</summary>
    public void Setup()
    {
        var sctx = F.K.SupervisorContext();
        var vfsObj = F.K.VFS();
        var caps = DriverCaps.CapCompute | DriverCaps.CapUtility | DriverCaps.CapProfiling;
        DriverVersion latest = NvproxyPkg.LatestDriver();
        DeviceInfo info = NvproxyPkg.Register(vfsObj, new Options
        {
            DriverVersion = latest,
            DriverCaps = caps,
            HostSettings = new HostSettings { ProcDriverNvidiaParams = "ModifyDeviceFiles: 1\nX: 2\n" },
        });
        F.Out.Add($"= drv register {latest} uvm={info.UVMDevMajor} tools={(info.HaveUVMTools ? "true" : "false")} caps={info.CapsDevMajor}");
        ProcfsInfo pi = NvproxyPkg.ProcfsInfoFromVFS(vfsObj)!;
        F.Out.Add("= drv procfs params=" + GoText.Quote(pi.StaticFiles["params"]));
        var root = F.Task(1).FSContext().RootDirectory();
        try
        {
            foreach (var (path, major, minor) in new (string, uint, uint)[]
            {
                ("/nvidiactl", NvgpuPkg.NV_MAJOR_DEVICE_NUMBER, NvgpuPkg.NV_MINOR_DEVICE_NUMBER_CONTROL_DEVICE),
                ("/nvidia0", NvgpuPkg.NV_MAJOR_DEVICE_NUMBER, 0),
                ("/nvidia1", NvgpuPkg.NV_MAJOR_DEVICE_NUMBER, 1),
                ("/nvidia-uvm", info.UVMDevMajor, NvgpuPkg.NVIDIA_UVM_PRIMARY_MINOR_NUMBER),
                ("/nvidia-uvm-tools", info.UVMDevMajor, NvgpuPkg.NVIDIA_UVM_TOOLS_MINOR_NUMBER),
                ("/null", NvgpuPkg.NV_MAJOR_DEVICE_NUMBER, 300),
            })
            {
                var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes(path)) };
                Errno err = vfsObj.MknodAt(sctx, F._creds, ref pop, new MknodOptions
                {
                    Mode = new Gvx.Abi.FileMode((ushort)(Linux.ModeCharacterDevice | 0x1B6)),
                    DevMajor = major,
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
        switch (fs[0])
        {
            case "nvopen":
                F.Out.Add("> " + line);
                F.Syscall((int)N(1), SysOpen, (ulong)(long)Array.IndexOf(s_paths, fs[2]), N(3));
                F.Dump();
                break;
            case "nvioctl":
                F.Out.Add("> " + line);
                lock (_mu)
                {
                    _pending[(int)N(1)] = (fs[4], int.Parse(fs[5], CultureInfo.InvariantCulture));
                }
                F.Syscall((int)N(1), SysIoctl, N(2), N(3));
                F.Dump();
                break;
            case "hreply":
                {
                    F.Out.Add("> " + line);
                    var patches = new List<(int, int, byte[])>();
                    foreach (string p in fs[2..])
                    {
                        string[] parts = p.Split(':');
                        patches.Add((int.Parse(parts[0], CultureInfo.InvariantCulture), int.Parse(parts[1], CultureInfo.InvariantCulture), HexBytes(parts[2])));
                    }
                    lock (Host.Mu)
                    {
                        Host.Replies.Add(((int)N(1), patches));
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
public sealed class NvproxyGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64 && Environment.SystemPageSize == 4096;

    private static string Caps(DriverCaps c) => "0x" + c.Value.ToString("x", CultureInfo.InvariantCulture);

    private static Dictionary<string, string> Table(DriverVersion v, Dictionary<string, string?> typeArgs)
    {
        DriverABI abi = NvproxyPkg.Abis()[v].Cons();
        var m = new Dictionary<string, string>();
        void Add(string key, Delegate? h, DriverCaps caps)
        {
            m[key] = $"{(h is null ? "<nil>" : HandlerErrors.GoName(h))} {Caps(caps)}";
            typeArgs[key] = h is null ? null : HandlerErrors.TypeArg(h);
        }
        foreach (var (k, h) in abi.FrontendIoctl)
        {
            Add($"fe {k:x8}", h.Handler, h.CapSet);
        }
        foreach (var (k, h) in abi.UvmIoctl)
        {
            Add($"uvm {k:x8}", h.Handler, h.CapSet);
        }
        foreach (var (k, h) in abi.ControlCmd)
        {
            Add($"ctrl {k:x8}", h.Handler, h.CapSet);
        }
        foreach (var (k, h) in abi.AllocationClass)
        {
            Add($"alloc {k.Value:x8}", h.Handler, h.CapSet);
        }
        return m;
    }

    private static void Delta(List<string> output, string prefix, Dictionary<string, string> prev, Dictionary<string, string> cur)
    {
        var keys = cur.Keys.Concat(prev.Keys.Where(k => !cur.ContainsKey(k))).ToList();
        keys.Sort(string.CompareOrdinal);
        foreach (string k in keys)
        {
            bool ok = cur.TryGetValue(k, out string? c);
            bool pok = prev.TryGetValue(k, out string? p);
            if (!ok)
            {
                output.Add($"{prefix}- {k}");
            }
            else if (!pok || p != c)
            {
                output.Add($"{prefix}+ {k} {c}");
            }
        }
    }

    [Fact]
    public void AbisMatchGo()
    {
        string[] golden = Golden.Lines("nvproxy", "abis.txt");
        var versions = NvproxyPkg.Abis().Keys.ToList();
        versions.Sort((a, b) => a.IsGreaterThan(b) ? 1 : b.IsGreaterThan(a) ? -1 : 0);
        var output = new List<string>();
        var prev = new Dictionary<string, string>();
        var typeArgs = new Dictionary<DriverVersion, Dictionary<string, string?>>();
        foreach (DriverVersion v in versions)
        {
            DriverABIEntry e = NvproxyPkg.Abis()[v];
            Checksums c = e.Checksums;
            output.Add($"v {v} supported={(e.Supported ? "true" : "false")} x86={c.X86_64} arm={c.ARM64} nopub={(c.NoPublicX86_64Installer ? "true" : "false")},{(c.NoPublicARM64Installer ? "true" : "false")}");
            var ta = new Dictionary<string, string?>();
            Dictionary<string, string> cur = Table(v, ta);
            typeArgs[v] = ta;
            Delta(output, "", prev, cur);
            prev = cur;
        }
        int typesStart = Array.FindIndex(golden, l => l.StartsWith("t ", StringComparison.Ordinal));
        Assert.Equal(golden[..typesStart], output);

        // The Go driver ABI info tables name the parameter structs of each
        // entry; every generic C# handler's type argument must be among them.
        var types = new Dictionary<string, string>();
        DriverVersion? cv = null;
        int checkedCount = 0;
        void Check()
        {
            if (cv is not { } ver)
            {
                return;
            }
            foreach (var (key, arg) in typeArgs[ver])
            {
                if (arg is not null && types.TryGetValue(key, out string? names))
                {
                    Assert.Contains(arg, names.Split(','));
                    checkedCount++;
                }
            }
        }
        foreach (string line in golden[typesStart..])
        {
            if (line.StartsWith("t ", StringComparison.Ordinal))
            {
                Check();
                cv = Nvconf.DriverVersionFrom(line[2..]);
            }
            else if (line.StartsWith("t+ ", StringComparison.Ordinal))
            {
                int sp = line.LastIndexOf(' ');
                types[line[3..sp]] = line[(sp + 1)..];
            }
            else if (line.StartsWith("t- ", StringComparison.Ordinal))
            {
                types.Remove(line[3..]);
            }
        }
        Check();
        Assert.True(checkedCount > 1000, $"checked {checkedCount} type arguments");
    }

    [Fact]
    public void FrontendMatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        IDeviceProxyHost old = DeviceProxyHost.Current;
        var f = new KernelTestFixture();
        var d = new NvproxyGoldenDriver(f);
        DeviceProxyHost.Current = d.Host;
        f.Init();
        try
        {
            string[] golden = Golden.Lines("nvproxy", "frontend.txt");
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

    // Waits until fdnotifier has cached the readiness of every frontend file
    // of task 1, as the Go oracle does (nvWaitCachedEvents): the scripted
    // host's eventfds are writable, so each file caches EventOut once, on the
    // notifier thread. Without the wait, a save races the delivery.
    private static void WaitCachedEvents(KernelTestFixture f)
    {
        IContext ctx = f.K.SupervisorContext();
        while (true)
        {
            bool ready = true;
            f.Task(1).FDTable()!.ForEach(ctx, (_, file, _) =>
            {
                if (file.Impl() is Gvx.Sentry.Devices.Nvproxy.FrontendFD ffd && ffd.SavedCachedEvents == 0)
                {
                    ready = false;
                }
                return true;
            });
            if (ready)
            {
                return;
            }
            Thread.Sleep(1);
        }
    }

    /// <summary>
    /// A checkpoint of open nvproxy files with a root client, a device, and
    /// a subdevice encodes Go's graph; Go's checkpoint restores with GPU
    /// minor 0 and device instance 0 remapped to 1, reopening the host files
    /// and replaying NV_ESC_RM_ALLOC as Go does (nvproxysave.txt,
    /// nvproxysave.state, nvproxysave.reload.state).
    /// </summary>
    [Fact]
    public void SaveRestoreMatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        // The checkpoints hold the recording host's floating point state.
        using FpuHostPin fpu = FpuHostPin.Recorded("nvproxy");
        IDeviceProxyHost old = DeviceProxyHost.Current;
        using IDisposable zeros = Rand.UseLocalReader(new KernelSaveScenario.ZeroStream());
        var f = new KernelTestFixture { Sched = new KernelFakeScheduler() };
        var d = new NvproxyGoldenDriver(f);
        DeviceProxyHost.Current = d.Host;
        f.Init(new KernelTestOptions { FeatureSet = ProcfsScenario.FeatureSet() });
        void HostLines()
        {
            List<string> l = d.Host.Drain();
            l.Sort(StringComparer.Ordinal);
            foreach (string h in l)
            {
                f.Out.Add("  h " + h);
            }
        }
        try
        {
            string[] golden = Golden.Lines("nvproxy", "nvproxysave.txt");
            d.Setup();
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
            WaitCachedEvents(f);
            f.Out.Add("> save");
            byte[] saved = KernelSaveScenario.Save(f, graphEngine: false);
            HostLines();
            // Host fd numbers come from the scripted host, parameter pointers
            // from the sentry heap (Go nvHostMask).
            Func<string, string, string, string?> mask = static (t, fld, text) => KernelSaveGoldenTests.ProcessGlobals(t, fld, text)
                ?? ((t, fld) switch
                {
                    ("pkg/sentry/devices/nvproxy.frontendFD" or "pkg/sentry/devices/nvproxy.uvmFD" or "pkg/sentry/devices/nvproxy.frontendFDMemmapFile", "hostFD") => "*",
                    ("pkg/sentry/fsutil.MmapPreciseFile", "fd") => "*",
                    ("pkg/abi/nvgpu.NVOS64_PARAMETERS", "PAllocParms" or "PRightsRequested") => "*",
                    _ => null,
                });
            byte[] goState = Golden.Bytes("nvproxy", "nvproxysave.state");
            KernelSaveGoldenTests.AssertCanon(StateCanon.KernelText(new MemoryStream(goState), mask), StateCanon.KernelText(new MemoryStream(saved), mask));

            DeviceRemapping remap = NvproxyPkg.MakeDeviceRemapping([new DeviceRemapID { Minor = 0, DeviceInstance = 0 }], [new DeviceRemapID { Minor = 1, DeviceInstance = 1 }])!;
            Func<IContext, IContext> rctx = ctx => Context.WithValue(ctx, NvproxyPkg.CtxDeviceRemapping, remap);
            f.Out.Add("> restore");
            KernelTestFixture r = KernelTestFixture.Restore(goState, f, rctx);
            HostLines();
            f.Out.Add("> resave");
            byte[] resaved = KernelSaveScenario.Save(r, graphEngine: false);
            HostLines();
            byte[] goReload = Golden.Bytes("nvproxy", "nvproxysave.reload.state");
            KernelSaveGoldenTests.AssertCanon(StateCanon.KernelText(new MemoryStream(goReload), mask), StateCanon.KernelText(new MemoryStream(resaved), mask));
            f.Out.Add("> killall");
            f.K.Kill(Linux.WaitStatusExit(0));
            f.K.WaitExited();
            HostLines();
            Assert.Equal(golden, f.Out);

            // A C# checkpoint restores too, replaying the same allocations.
            KernelTestFixture.Restore(saved, f, rctx);
            Assert.Equal(5, d.Host.Drain().Count);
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
