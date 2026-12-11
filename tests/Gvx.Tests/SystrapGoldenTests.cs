// Replays tests/golden/systrap/filters.txt and sysmsg.txt
// (oracle/golden_systrap.go) for the stubfilter and sysmsg packages of
// pkg/sentry/platform/systrap.

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Gvx.Abi;
using Gvx.Bpf;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Platform.Systrap;
using Gvx.Sentry.Platform.Systrap.Sysmsg;
using BpfPkg = Gvx.Bpf.Bpf;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using SeccompProgram = Gvx.Seccomp.Program;
using StubfilterPkg = Gvx.Sentry.Platform.Systrap.Stubfilter.Stubfilter;
using SysmsgPkg = Gvx.Sentry.Platform.Systrap.Sysmsg.Sysmsg;
using ThreadState = Gvx.Sentry.Platform.Systrap.Sysmsg.ThreadState;

namespace Gvx.Tests;

public sealed class SystrapGoldenTests
{
    private static string Words(IEnumerable<uint> ws) => string.Join(",", ws.Select(w => w.ToString("x8", CultureInfo.InvariantCulture)));

    private static string VarOffsets(Dictionary<string, int[]?> m) =>
        string.Join(",", new[] { "-" }.Concat(m.Select(kv => kv.Key + string.Concat((kv.Value ?? []).Select(o => ":" + o))).Order(StringComparer.Ordinal)));

    private static string Insns(SeccompProgram p)
    {
        Instruction[] insns = p.Build(out _);
        string body = string.Join(",", insns.Select(i => $"{i.OpCode:x4}:{i.JumpIfTrue:x2}:{i.JumpIfFalse:x2}:{i.K:x8}"));
        return $"{insns.Length} {body}";
    }

    private static string Vars(Values? v) =>
        string.Join(",", new[] { "-" }.Concat((v ?? []).Select(kv => $"{kv.Key}={kv.Value:x}").Order(StringComparer.Ordinal)));

    [Fact]
    public void Filters()
    {
        Assert.SkipUnless(RuntimeInformation.ProcessArchitecture == Architecture.X64, "golden data is linux/amd64");
        var o = new List<string>();
        (string Name, Values? Vars, Func<Values, SeccompProgram> Fn)[] specs =
        [
            (StubfilterPkg.StubProcessName, StubfilterPkg.StubProcessVars(0, 0), StubfilterPkg.StubProcess),
            (StubfilterPkg.StubProcessName, StubfilterPkg.StubProcessVars(0x7f0012340000, 0x5000), StubfilterPkg.StubProcess),
            (StubfilterPkg.SysmsgThreadName, StubfilterPkg.SysmsgThreadVars(0, 0), StubfilterPkg.SysmsgThread),
            (StubfilterPkg.SysmsgThreadName, StubfilterPkg.SysmsgThreadVars(0xff0000000000, 0xff0000001000), StubfilterPkg.SysmsgThread),
            (StubfilterPkg.SyscallThreadName, null, StubfilterPkg.SyscallThread),
        ];
        foreach (var (name, vars, fn) in specs)
        {
            o.Add($"build {name} {Vars(vars)} {Insns(fn(vars ?? []))}");
        }
        foreach (PcsProgram p in StubfilterPkg.PrecompiledPrograms())
        {
            o.Add($"pre {p.Name} {VarOffsets(p.VarOffsets)} {Words(p.Bytecode32)}");
        }
        foreach (string name in new[] { StubfilterPkg.StubProcessName, StubfilterPkg.SysmsgThreadName, StubfilterPkg.SyscallThreadName, "nonexistent" })
        {
            if (!Precompiled.GetPrecompiled(name, out PcsProgram? p))
            {
                o.Add($"checkedin {name} false");
                continue;
            }
            o.Add($"checkedin {p!.Name} true {VarOffsets(p.VarOffsets)} {Words(p.Bytecode32)}");
        }
        Assert.Equal(Golden.Lines("systrap", "filters.txt"), o);
        Assert.True(Precompiled.Lookup(StubfilterPkg.SyscallThreadName, out _));
        Assert.False(Precompiled.Lookup("nonexistent", out _));
    }

    private static uint SysmsgFilterVerdict(ulong start, ulong ip, ulong op, ulong[] args)
    {
        SeccompProgram program = StubfilterPkg.SysmsgThread(StubfilterPkg.SysmsgThreadVars(start - 0x1000, start));
        Instruction[] insns = program.Build(out _);
        Gvx.Bpf.Program compiled = BpfPkg.Compile(insns, true);
        var data = new SeccompData
        {
            Nr = (int)Gvx.Host.Sysno.Futex,
            Arch = Gvx.Seccomp.Seccomp.LinuxAuditArch,
            InstructionPointer = ip,
        };
        for (int i = 0; i < 6; i++)
        {
            data.Args[i] = args[i];
        }
        data.Args[1] = op;
        return BpfPkg.Exec<NativeEndian>(compiled, MemoryMarshal.AsBytes(new ReadOnlySpan<SeccompData>(in data)));
    }

    // Mirrors TestSysmsgThreadMayWakeTheSentryWithAnyValue of stubfilter_test.go.
    [Fact]
    public void SysmsgThreadMayWakeTheSentryWithAnyValue()
    {
        const ulong start = 0xff00_0000_1000;
        foreach (ulong val3 in new ulong[] { 0, 1, 0x29a, 1UL << 40 })
        {
            uint got = SysmsgFilterVerdict(start, start + 0x40, (ulong)Linux.FUTEX_WAKE, [start + 0x8000, 0, 1, 0, 0, val3]);
            Assert.Equal(Linux.SECCOMP_RET_ALLOW, got);
        }
    }

    // Mirrors TestSysmsgThreadRefusesOtherFutexCalls of stubfilter_test.go.
    [Fact]
    public void SysmsgThreadRefusesOtherFutexCalls()
    {
        const ulong start = 0xff00_0000_1000;
        (ulong Ip, ulong Op, ulong[] Args)[] cases =
        [
            (start - 0x10, (ulong)Linux.FUTEX_WAKE, [start + 0x8000, 0, 1, 0, 0, 0]),
            (start + 0x40, (ulong)Linux.FUTEX_WAKE, [start + 0x8000, 0, 2, 0, 0, 0]),
            (start + 0x40, (ulong)Linux.FUTEX_WAKE, [start + 0x8000, 0, 1, 7, 0, 0]),
            (start + 0x40, (ulong)Linux.FUTEX_WAKE, [start - 0x10, 0, 1, 0, 0, 0]),
            (start + 0x40, (ulong)Linux.FUTEX_REQUEUE, [start + 0x8000, 0, 1, 0, 0, 0]),
        ];
        foreach (var (ip, op, args) in cases)
        {
            Assert.NotEqual(Linux.SECCOMP_RET_ALLOW, SysmsgFilterVerdict(start, ip, op, args));
        }
    }

    private static string Layout<T>(string name, params (string Name, int Offset, int Size)[] fields)
        where T : struct =>
        $"struct {name} {Unsafe.SizeOf<T>()}" + string.Concat(fields.Select(f => $" {f.Name}:{f.Offset}:{f.Size}"));

    private static (string, int, int) F<T, TF>(string name, string field)
        where T : struct
        where TF : struct => (name, (int)Marshal.OffsetOf<T>(field), Unsafe.SizeOf<TF>());

    private static (string, int, int) FT<TF>(string name, string field)
        where TF : struct
    {
        int tail = (int)Marshal.OffsetOf<ThreadContextAmd64>(nameof(ThreadContextAmd64.Tail));
        return (name, tail + (int)Marshal.OffsetOf<ThreadContextTail>(field), Unsafe.SizeOf<TF>());
    }

    [Fact]
    public void Sysmsg()
    {
        Assert.SkipUnless(RuntimeInformation.ProcessArchitecture == Architecture.X64, "golden data is linux/amd64");
        string[] lines = Golden.Lines("systrap", "sysmsg.txt");
        int n = 0;
        Assert.Equal(lines[n++], Layout<Msg>(
            "Msg",
            F<Msg, ulong>("Self", nameof(Msg.Self)),
            F<Msg, ulong>("RetAddr", nameof(Msg.RetAddr)),
            F<Msg, ulong>("Syshandler", nameof(Msg.Syshandler)),
            F<Msg, ulong>("SyshandlerStack", nameof(Msg.SyshandlerStack)),
            F<Msg, ulong>("AppStack", nameof(Msg.AppStack)),
            F<Msg, uint>("interrupt", nameof(Msg.Interrupt)),
            F<Msg, uint>("State", nameof(Msg.State)),
            F<Msg, ulong>("Context", nameof(Msg.Context)),
            F<Msg, int>("FaultJump", nameof(Msg.FaultJump)),
            F<Msg, int>("Err", nameof(Msg.Err)),
            F<Msg, int>("ErrAdditional", nameof(Msg.ErrAdditional)),
            F<Msg, int>("Line", nameof(Msg.Line)),
            F<Msg, ulong>("Debug", nameof(Msg.Debug)),
            F<Msg, uint>("ThreadID", nameof(Msg.ThreadID))));
        Assert.Equal(lines[n++], Layout<ThreadContextAmd64>(
            "ThreadContext",
            F<ThreadContextAmd64, FPStateBuffer>("FPState", nameof(ThreadContextAmd64.FPState)),
            F<ThreadContextAmd64, ulong>("FPStateChanged", nameof(ThreadContextAmd64.FPStateChanged)),
            F<ThreadContextAmd64, Gvx.Abi.Amd64.PtraceRegs>("Regs", nameof(ThreadContextAmd64.Regs)),
            FT<SignalInfo>("SignalInfo", nameof(ThreadContextTail.SignalInfo)),
            FT<long>("Signo", nameof(ThreadContextTail.Signo)),
            FT<uint>("State", nameof(ThreadContextTail.State)),
            FT<uint>("Interrupt", nameof(ThreadContextTail.Interrupt)),
            FT<uint>("ThreadID", nameof(ThreadContextTail.ThreadID)),
            FT<uint>("LastThreadID", nameof(ThreadContextTail.LastThreadID)),
            FT<uint>("SentryFastPath", nameof(ThreadContextTail.SentryFastPath)),
            FT<ulong>("AckedTime", nameof(ThreadContextTail.AckedTime)),
            FT<ulong>("StateChangedTime", nameof(ThreadContextTail.StateChangedTime)),
            FT<ulong>("TLS", nameof(ThreadContextTail.TLS)),
            FT<ulong>("GsUsedByApp", nameof(ThreadContextTail.GsUsedByApp)),
            FT<ulong>("Debug", nameof(ThreadContextTail.Debug)),
            FT<ulong>("SigError", nameof(ThreadContextTail.SigError))));
        Assert.Equal(lines[n++], $"const {SysmsgPkg.MaxFPStateLen} {SysmsgPkg.AllocatedSizeofThreadContextStruct} {SysmsgPkg.PerThreadMemSize} {SysmsgPkg.GuardSize} {SysmsgPkg.PerThreadPrivateStackOffset} {SysmsgPkg.PerThreadPrivateStackSize} {SysmsgPkg.PerThreadSharedStackSize} {SysmsgPkg.PerThreadSharedStackOffset} {SysmsgPkg.MsgOffsetFromSharedStack} {SysmsgPkg.SpinningQueueMemSize}");
        Assert.Equal(lines[n++], $"addr {SysmsgPkg.StackAddrToMsg(0x7f0000100000):x} {SysmsgPkg.StackAddrToSyshandlerStack(0x7f0000100000):x} {SysmsgPkg.MsgToStackAddr(0x7f0000106000):x}");
        Assert.Equal(lines[n++], "states " + string.Join(" ", Enum.GetValues<ThreadState>().Select(s => (uint)s)));
        Assert.Equal(lines[n++], "cstates " + string.Join(" ", Enum.GetValues<ContextState>().Select(s => (uint)s)));
        Assert.Equal(lines[n++], $"archstate {Unsafe.SizeOf<ArchStateAmd64>()} {default(ArchStateAmd64)}");
        while (lines[n].StartsWith("err ", StringComparison.Ordinal))
        {
            string[] f = lines[n++].Split(' ');
            var m = new Msg
            {
                Self = ulong.Parse(f[2], NumberStyles.HexNumber),
                AppStack = ulong.Parse(f[3], NumberStyles.HexNumber),
                Debug = ulong.Parse(f[9]),
            };
            m.Init(uint.Parse(f[6]));
            m.Err = int.Parse(f[1]);
            m.ErrAdditional = int.Parse(f[4]);
            m.Context = ulong.Parse(f[5], NumberStyles.HexNumber);
            m.State = (ThreadState)uint.Parse(f[7]);
            m.Line = int.Parse(f[8]);
            Gvx.Sentry.Platform.ContextError ce = m.ConvertSysmsgErr();
            Assert.Equal(int.Parse(f[10]), (int)ce.Errno);
            Assert.Equal(lines[n++], "msg " + ce.Err.Message);
        }
        var mi = default(Msg);
        mi.Init(9);
        Assert.Equal(lines[n++], $"init {mi.Err} {mi.ErrAdditional} {mi.Line} {mi.ThreadID} {mi.Context:x}");
        var c = default(ThreadContextAmd64);
        c.Init(5);
        Assert.Equal(lines[n++], $"cinit {c.FPStateChanged} {c.Tail.Signo} {(uint)c.Tail.State} {c.Tail.ThreadID}");
        Assert.Equal(lines[n++], $"blob {SysmsgPkg.SighandlerBlobAmd64.Length} {Convert.ToHexStringLower(SHA256.HashData(SysmsgPkg.SighandlerBlobAmd64))}");
        Assert.Equal(lines[n++], $"blobarm64 {SysmsgPkg.SighandlerBlobArm64.Length} {Convert.ToHexStringLower(SHA256.HashData(SysmsgPkg.SighandlerBlobArm64))}");
        SighandlerOffsets o = SysmsgPkg.OffsetsAmd64;
        Assert.Equal(lines[n++], $"offsets {o.ArchState:x} {o.ContextQueueAddr:x} {o.ContextRegion:x} {o.DeepSleepTimeout:x} {o.DisableSyscallPatching:x} {o.RestoreRt:x} {o.Sighandler:x} {o.SpinningQueueAddr:x} {o.StubStart:x} {o.Syshandler:x}");
        Assert.Equal(lines.Length, n);
    }

    [Fact]
    public void SysmsgStateAtomics()
    {
        var m = default(Msg);
        m.SetState(ThreadState.Asleep);
        Assert.False(m.CompareAndSwapState(ThreadState.Done, ThreadState.Prep));
        Assert.True(m.CompareAndSwapState(ThreadState.Asleep, ThreadState.Prep));
        Assert.Equal(ThreadState.Prep, m.GetState());
        var t = default(ThreadContextTail);
        t.SetState(ContextState.Fault);
        Assert.True(t.CompareAndSwapState(ContextState.Fault, ContextState.None));
        Assert.Equal(ContextState.None, t.GetState());
        Assert.True((int)SysmsgPkg.AllocatedSizeofThreadContextStruct >= Unsafe.SizeOf<ThreadContextArm64>());
        Assert.Equal(SysmsgPkg.Arm64Layout64K, SysmsgPkg.Arm64LayoutFor(1 << 16));
        Assert.Equal(default, SysmsgPkg.Arm64LayoutFor(1 << 14));
    }
}
