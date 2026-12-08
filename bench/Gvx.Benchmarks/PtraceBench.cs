using BenchmarkDotNet.Attributes;
using Gvx.Interop;
using Gvx.Seccomp;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Ptrace;
using Gvx.Sentry.Platform.Ptrace.Stubfilter;
using Gvx.Tests;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using ArchKind = Gvx.Sentry.Arch.Arch;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_ptrace_test.go. BenchmarkDotNet runs setup and every
// iteration on the main thread of its child process, which outlives the
// traced stub threads, as the ptrace platform requires.

[Config(typeof(PortConfig))]
public class PtraceBench
{
    private PtraceHostCtx _ctx = null!;
    private PtraceMm _mm = null!;
    private PlatformContext _c = null!;
    private Amd64Context _ac = null!;
    private IAddressSpace? _as;
    private int _fd = -1;

    [Benchmark(Description = "Ptrace/StubfilterBuild")]
    public int StubfilterBuild() => Stubfilter.Program(SeccompAction.KillThread).Build(out _).Length;

    [GlobalSetup(Target = nameof(Switch))]
    public void SetupSwitch()
    {
        X86.Initialize();
        if (PTrace.New(out PTrace? p) is { } err)
        {
            throw err;
        }
        _fd = Posix.MemfdCreate("ptrace-bench\0"u8, 0);
        Posix.Ftruncate(_fd, 0x1000);
        // mov eax, 39; syscall
        Posix.Pwrite(_fd, [0xb8, 0x27, 0, 0, 0, 0x0f, 0x05], 0);
        if (p!.NewAddressSpace(default, out _as) is { } err2)
        {
            throw err2;
        }
        if (_as!.MapFile(new Addr(0x400000), new PtraceMemfdFile(_fd), new FileRange(0, 0x1000), AccessType.ReadExecute, false) is { } err3)
        {
            throw err3;
        }
        _ctx = new PtraceHostCtx();
        _mm = new PtraceMm { As = _as };
        _c = p.NewContext(_ctx);
        _ac = Amd64Context.New(ArchKind.AMD64);
    }

    [GlobalCleanup(Target = nameof(Switch))]
    public void CleanupSwitch()
    {
        _as?.Release();
        Posix.Close(_fd);
    }

    [Benchmark(Description = "Ptrace/Switch")]
    public ulong Switch()
    {
        _ac.Regs.Rip = 0x400000;
        if (_c.Switch(_ctx, _mm, _ac, 0, out _, out _) is { } err)
        {
            throw err;
        }
        return _ac.Regs.Rax;
    }
}
