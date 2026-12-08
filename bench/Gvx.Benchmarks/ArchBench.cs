using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Cpuid.Amd64;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Limits;
using Gvx.Usermem;
using ArchKind = Gvx.Sentry.Arch.Arch;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using X86 = Gvx.Cpuid.Amd64.Cpuid;
using X86Ctx = Gvx.Sentry.Arch.Amd64.Context64;
using X86Fpu = Gvx.Sentry.Arch.Fpu.Amd64.State;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_arch_test.go.

[Config(typeof(PortConfig))]
public class ArchBench
{
    private sealed class Discard : IWriter
    {
        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    private X86Ctx _c = null!;
    private Stack _st = null!;
    private FeatureSet _fs;
    private SigAction _act;
    private SignalStack _alt;
    private SignalInfo _info;
    private LimitSet _ls = null!;
    private readonly Discard _discard = new();

    [GlobalSetup]
    public void Setup()
    {
        X86.Initialize();
        _c = X86Ctx.New(ArchKind.AMD64);
        _c.FloatingPointData() = new X86Fpu(new byte[16384], 516);
        _c.FloatingPointData().Reset();
        _fs = new Static().ToFeatureSet();
        _st = new Stack(_c, new BytesIO(new byte[0x10000]), 0);
        _act = new SigAction { Handler = 0x1000, Flags = Linux.SA_RESTORER, Restorer = 0x2000 };
        _alt = new SignalStack { Flags = Linux.SS_DISABLE };
        _info.Signo = 10;
        _ls = LimitsPkg.NewLinuxLimitSet();
    }

    [Benchmark(Description = "Arch/SignalSetupRestore")]
    public Errno SignalSetupRestore()
    {
        _st.Bottom = 0xf000;
        _c.Regs.Rsp = 0xf000;
        Errno err = _c.SignalSetup(_st, in _act, ref _info, in _alt, 5, _fs);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _st.Bottom = _c.Regs.Rsp + 8;
        return _c.SignalRestore(_st, true, _fs, out _, out _);
    }

    [Benchmark(Description = "Arch/PtraceGetRegs")]
    public int PtraceGetRegs()
    {
        _c.PtraceGetRegs(_discard, out int n);
        return n;
    }

    [Benchmark(Description = "Arch/SyscallArgs")]
    public ulong SyscallArgs()
    {
        _c.Regs.Rdi++;
        SyscallArguments a = _c.SyscallArgs();
        return a[0].Value + a[3].Value + _c.SyscallNo();
    }

    [Benchmark(Description = "Arch/LimitsGet")]
    public ulong LimitsGet() => _ls.Get(LimitType.Stack).Cur + _ls.GetCapped(LimitType.NumberOfFiles, 100);
}
