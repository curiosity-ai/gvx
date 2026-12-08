// Replays tests/golden/platform/platform.txt (oracle/golden_platform.go) for
// pkg/sentry/platform and pkg/pinring, and checks the host-dependent parts
// that the oracle cannot pin: the mmap_min_addr probe, CPUID emulation, and a
// real io_uring pin ring.

using System.Globalization;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Interop;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Platform;
using Gvx.Usermem;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using Plat = Gvx.Sentry.Platform.Platform;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Tests;

public sealed class PlatformGoldenTests
{
    private sealed class Ctor : IConstructor
    {
        public Exception? New(Options opts, out IPlatform? platform) => throw new NotImplementedException();

        public ISeccompInfo[] PrecompiledSeccompInfo() => throw new NotImplementedException();
    }

    private static string Nil(Exception? e) => e?.Message ?? "<nil>";

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void Replay()
    {
        var o = new List<string>();
        foreach (ulong a in new ulong[] { 0, 1, 0x1000, 0xdeadbeef, 1UL << 47, ulong.MaxValue })
        {
            o.Add($"segv {a:x} {new SegmentationFault(new Addr(a)).Message}");
        }
        o.Add($"unavailable {new AddressSpaceIOUnavailable().Message}");
        o.Add($"signal {Plat.ErrContextSignal.Message}");
        o.Add($"interrupt {Plat.ErrContextInterrupt.Message}");
        o.Add($"preempted {Plat.ErrContextCPUPreempted.Message}");
        o.Add($"sigint {Plat.SignalInterrupt.Value}");
        o.Add($"ctxerr nil {B(Plat.NewContextError(null, Errno.EIO) is null)}");
        var inner = new Exception("inner failure");
        ContextError ce = Plat.NewContextError(inner, Errno.EFAULT)!;
        o.Add($"ctxerr {ce.Message} {(int)ce.Errno} {B(ReferenceEquals(ce.InnerException, inner))}");
        ContextError io = Plat.NewIOContextError(inner)!;
        o.Add($"ioerr {io.Message} {(int)io.Errno}");
        foreach (string n in new[] { "hvr-zeta", "hvr-alpha", "hvr-Mid", "hvr-alpha", "hvr-beta" })
        {
            Plat.Register(n, new Ctor());
        }
        o.Add("list " + string.Join(',', Plat.List().Where(n => n.StartsWith("hvr-", StringComparison.Ordinal))));
        foreach (string n in new[] { "hvr-beta", "hvr-gamma", "" })
        {
            o.Add($"lookup \"{n}\" {Nil(Plat.Lookup(n, out _))}");
        }
        var s = new StaticSeccompInfo { PlatformName = "hvr", HotSyscalls = [0, 1, 202] };
        o.Add($"static {s.ConfigKey()} {B(s.Variables() is null)} [{string.Join(' ', s.HottestSyscalls()!)}]");
        foreach (int fd in new[] { -1, 0, 2, 3, 100 })
        {
            o.Add($"pinring {fd} exists={B(new PinRing { FD = fd }.Exists())}");
        }
        PinRing? nilRing = null;
        nilRing.Add(1);
        o.Add($"pinring nil exists={B(nilRing.Exists())} finalize={Nil(nilRing.FinalizeRing())}");
        var low = new PinRing { FD = 2 };
        low.Add(1);
        o.Add($"pinring low finalize={Nil(low.FinalizeRing())}");
        Assert.Equal(Golden.Lines("platform", "platform.txt"), o);
    }

    [Fact]
    public void PageRoundUpKeepsOverflowingAddresses()
    {
        Assert.Equal(0x1000UL, Plat.PageRoundUpMMapMinAddr(1));
        Assert.Equal(0x10000UL, Plat.PageRoundUpMMapMinAddr(0x10000));
        Assert.Equal(ulong.MaxValue - 5, Plat.PageRoundUpMMapMinAddr(ulong.MaxValue - 5));
        Assert.Equal(Plat.SystemMMapMinAddr(), MMapMinAddr.MinUserAddress());
    }

    // mmap_min_addr_measure_xplat_test.go: the probe agrees with the sysctl.
    [Fact]
    public void MeasureMMapMinAddrMatchesTheKernel()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        string status = File.ReadAllText("/proc/self/status");
        string capEff = status.Split('\n').First(l => l.StartsWith("CapEff:", StringComparison.Ordinal))[7..].Trim();
        if ((ulong.Parse(capEff, NumberStyles.HexNumber, CultureInfo.InvariantCulture) & (1UL << 17)) != 0)
        {
            return; // CAP_SYS_RAWIO maps below vm.mmap_min_addr.
        }
        ulong published = ulong.Parse(File.ReadAllText("/proc/sys/vm/mmap_min_addr").Trim(), CultureInfo.InvariantCulture);
        ulong page = (ulong)Environment.SystemPageSize;
        ulong want = Math.Min(Math.Max((published + page - 1) / page * page, page), Plat.ProbeMMapMinAddrLimit);
        Assert.Equal(want, Plat.MeasureMMapMinAddr());
    }

    private sealed class Mem(byte[] code, ulong at) : IMemoryManager
    {
        public Errno CopyIn(Gvx.IContext ctx, Addr addr, Span<byte> dst, IOOpts opts, out int n)
        {
            Assert.True(opts.IgnorePermissions);
            Assert.IsNotType<TaskStub>(ctx); // the emulation wraps the task context
            Assert.Same(s_marker, ctx.Value(s_markerKey));
            n = 0;
            if (addr.Value != at)
            {
                return Errno.EFAULT;
            }
            code.AsSpan(0, dst.Length).CopyTo(dst);
            n = dst.Length;
            return Errno.NOERRNO;
        }

        public Errno CopyOut(Gvx.IContext ctx, Addr addr, ReadOnlySpan<byte> src, IOOpts opts, out int n) => throw new NotImplementedException();

        public Errno ZeroOut(Gvx.IContext ctx, Addr addr, long toZero, IOOpts opts, out long n) => throw new NotImplementedException();

        public Errno CopyOutFrom(Gvx.IContext ctx, AddrRangeSeq ars, Gvx.Safemem.IReader src, IOOpts opts, out long n) => throw new NotImplementedException();

        public Errno CopyInTo(Gvx.IContext ctx, AddrRangeSeq ars, Gvx.Safemem.IWriter dst, IOOpts opts, out long n) => throw new NotImplementedException();

        public Errno SwapUint32(Gvx.IContext ctx, Addr addr, uint value, IOOpts opts, out uint old) => throw new NotImplementedException();

        public Errno CompareAndSwapUint32(Gvx.IContext ctx, Addr addr, uint old, uint value, IOOpts opts, out uint prev) => throw new NotImplementedException();

        public Errno LoadUint32(Gvx.IContext ctx, Addr addr, IOOpts opts, out uint value) => throw new NotImplementedException();

        public Errno MMap(Gvx.IContext ctx, Gvx.Sentry.Memmap.MMapOpts opts, out Addr addr) => throw new NotImplementedException();

        public IAddressSpace? AddressSpace() => null;

        public Errno FindVMAByName(AddrRange ar, string hint, out Addr addr, out ulong offset) => throw new NotImplementedException();

        public Errno WithPinnedMappings(Gvx.IContext ctx, Addr addr, long length, Func<Gvx.Safemem.BlockSeq, Errno> f) => throw new NotImplementedException();
    }

    private static readonly object s_markerKey = new();
    private static readonly object s_marker = new();

    private sealed class TaskStub(object fs) : NoTask, Gvx.IContext
    {
        public object? Value(object key) =>
            ReferenceEquals(key, X86.CtxFeatureSet) ? fs : ReferenceEquals(key, s_markerKey) ? s_marker : null;
    }

    [Fact]
    public void TryCPUIDEmulateQueriesTheContextFeatureSet()
    {
        var fn = new Static { [new In(7, 1)] = new Out(0x11, 0x22, 0x33, 0x44) };
        var ctx = new TaskStub(new FeatureSet(fn));
        var ac = new Amd64Context();
        ac.Regs.Rip = 0x401000;
        ac.Regs.Rax = 0xffff_ffff_0000_0007;
        ac.Regs.Rcx = 1;
        Assert.True(Plat.TryCPUIDEmulate(ctx, new Mem([0x0f, 0xa2], 0x401000), ac));
        Assert.Equal((0x11UL, 0x22UL, 0x33UL, 0x44UL, 0x401002UL), (ac.Regs.Rax, ac.Regs.Rbx, ac.Regs.Rcx, ac.Regs.Rdx, ac.Regs.Rip));
        Assert.False(Plat.TryCPUIDEmulate(ctx, new Mem([0x0f, 0x05], 0x401002), ac));
        Assert.False(Plat.TryCPUIDEmulate(ctx, new Mem([0x0f, 0xa2], 0x500000), ac));
        Assert.Equal(0x401002UL, ac.Regs.Rip);
        IArchContext arm = new Gvx.Sentry.Arch.Arm64.Context64();
        Assert.False(Plat.TryCPUIDEmulate(ctx, new Mem([0x0f, 0xa2], 0), arm));
    }

    [Fact]
    public void PinRingPinsIntoADisabledIOURing()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        if (PinRing.NewDisabledIOURing(out FD? ring) is { } err)
        {
            // Sandboxes often deny io_uring; the message must still follow Go.
            Assert.StartsWith("io_uring_setup: ", err.Message, StringComparison.Ordinal);
            return;
        }
        Assert.Equal(0, Posix.Pipe2(0, out int rfd, out int wfd));
        int[] fds = [rfd, wfd];
        var r = new PinRing { FD = ring!.Release() };
        r.Add(fds[0]);
        r.Add(fds[1]);
        Assert.Null(r.FinalizeRing());
        Assert.Null(r.FinalizeRing());
        Assert.Throws<InvalidOperationException>(() => r.Add(fds[0]));
        Posix.Close(fds[0]);
        Posix.Close(fds[1]);
    }
}
