// Tests of the whpx and hvf engines beyond the golden replays: the arm64
// path of whpx over the scripted backend (Go builds it only for windows/arm64,
// so the oracle cannot record it), the platform registry, and end-to-end runs
// that need a real hypervisor and skip without one.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Hvf;
using Gvx.Sentry.Platform.Whpx;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using ArchKind = Gvx.Sentry.Arch.Arch;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using W = Gvx.Sentry.Platform.Whpx.Whpx;

namespace Gvx.Tests;

// Shares the amd64 page table globals with the ring0 tests.
[Collection(Ring0Collection.Name)]
public sealed class WhpxEngineTests
{
    private static WhpxOptions Arm64Opts(WhpxEmBackend b) => new()
    {
        Processors = 1,
        HostCounter = () =>
        {
            ulong v = b.Counter;
            b.Counter += 2;
            return v;
        },
        CounterCalibWait = () =>
        {
            Thread.Sleep(6);
            b.Counter += 1000;
        },
        Arm64 = true,
    };

    [Fact]
    public void Arm64BootAndSwitch()
    {
        WhpxEmBackend b = new(WhpxEmScenarios.IntelLayout());
        b.Feats = b.Feats with { Arm64Support = true, WindowsBuild = 26100, WindowsUBR = 3915, PhysicalAddressBits = 40 };
        try
        {
            Exception? err = WhpxPlatform.NewPlatform(b, Arm64Opts(b), out WhpxPlatform? p);
            Assert.Null(err);
            b.Plat = p;
            Assert.True(p!.Arm64);
            Assert.Equal(40u, p.GpaBits);
            Assert.True(p.SupportsHostVDSO());
            string log = b.Log.ToString();
            // Bring-up reads SCTLR_EL1 first, then sets the EL1 state, the
            // reload PC, and SP_EL1 at the CommPage.
            Assert.Contains($"be getRegs 0 {WhpxGoldenTests.X(W.A64RegSctlr)}", log, StringComparison.Ordinal);
            Assert.Contains($"{WhpxGoldenTests.X(W.A64RegSpEl1)}={WhpxGoldenTests.X(p.Kernel!.Layout.Comm(0))}", log, StringComparison.Ordinal);
            Assert.Equal(W.KernelBaseA64, p.Kernel.Layout.Base);

            Assert.Null(p.NewAddressSpace(default, out IAddressSpace? @as));
            PlatformContext c = p.NewContext(null!);
            Arm64Context ac = Arm64Context.New(ArchKind.ARM64);
            ac.Regs.Pc = 0x400000;
            ac.Regs.Sp = 0x7fff0000;
            ac.Regs.Regs[8] = 93;
            WhpxEmMM mm = new(@as);

            // An SVC is a system call.
            b.Script = [new("a64exc", 8, HV.ECSVC64 << HV.ESRECShift)];
            Assert.Null(c.Switch(null!, mm, ac, 0, out SignalInfo? sig, out _));
            Assert.Null(sig);
            Assert.Equal(0x400000ul, ac.Regs.Pc);
            Assert.Equal(ac.Regs.Regs[0], ac.OrigR0);

            // A BRK becomes SIGTRAP; a WFI is skipped and the run continues.
            b.Script = [new("a64exc", 8, HV.ECWFx << HV.ESRECShift), new("a64exc", 8, HV.ECBRK64 << HV.ESRECShift)];
            Assert.Same(Platform.ErrContextSignal, c.Switch(null!, mm, ac, 0, out sig, out _));
            Assert.Equal((int)Linux.SIGTRAP, sig!.Value.Signo);
            Assert.Equal(0x400004ul, ac.Regs.Pc);

            // An EL0 read of MIDR_EL1 is emulated and skipped.
            ulong mrsMidr = (HV.ECSysReg << HV.ESRECShift) | (3UL << 20) | (2UL << 5) | 1;
            b.Script = [new("a64exc", 8, mrsMidr), new("a64exc", 8, HV.ECSVC64 << HV.ESRECShift)];
            Assert.Null(c.Switch(null!, mm, ac, 0, out sig, out _));
            Assert.Equal(HV.DefaultMIDREL1, ac.Regs.Regs[2]);

            // An SError slot is SIGBUS; an unexpected slot is an error.
            b.Script = [new("a64exc", 11, 0)];
            Assert.Same(Platform.ErrContextSignal, c.Switch(null!, mm, ac, 0, out sig, out _));
            Assert.Equal((int)Linux.SIGBUS, sig!.Value.Signo);
            b.Script = [new("a64exc", 0, 0)];
            Exception? e = c.Switch(null!, mm, ac, 0, out _, out _);
            Assert.StartsWith("whpx: unexpected arm64 exception vector slot 0", e!.Message, StringComparison.Ordinal);

            // The FP state moves through the Q registers.
            Assert.Null(c.PullFullState(@as!, ac));
            c.Release();
            @as!.Release();
            Assert.Null(p.Close());
        }
        finally
        {
            b.Dispose();
        }
    }

    [Fact]
    public void Arm64RejectsOldWindows()
    {
        WhpxEmBackend b = new(WhpxEmScenarios.IntelLayout());
        b.Feats = b.Feats with { Arm64Support = true, WindowsBuild = 26100, WindowsUBR = 3914 };
        Exception? err = WhpxPlatform.NewPlatform(b, Arm64Opts(b), out _);
        Assert.Equal("whpx: Windows Hypervisor Platform is not available: windows/arm64 needs build 26100.3915 or newer, found 26100.3914", err!.Message);
        Assert.True(Gvx.Sentry.Platform.Hvcommon.ErrorChain.Is(err, W.ErrUnsupported));
        b.Dispose();
    }

    [Fact]
    public void PlatformsRegistersHostEngines()
    {
        Platforms.Register();
        foreach (string name in Platforms.Names())
        {
            Assert.Null(Platform.Lookup(name, out IConstructor? ctor));
            Assert.Equal(name, ctor!.PrecompiledSeccompInfo()[0].ConfigKey());
        }
        if (OperatingSystem.IsWindows())
        {
            Assert.Equal(["whpx"], Platforms.Names());
        }
        else if (OperatingSystem.IsMacOS())
        {
            Assert.Equal(["hvf"], Platforms.Names());
        }
        else
        {
            Assert.Equal(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64
                ? ["ptrace", "systrap", "kvm", "slimvm"] : ["ptrace", "systrap"], Platforms.Names());
        }
    }

    /// <summary>A transient file over host memory, for the end-to-end runs.</summary>
    private sealed class CodeFile(HostBuffer mem) : IFile, Gvx.Sentry.Platform.Whpx.IHostBlockFile
    {
        public Exception? HostBlocks(FileRange fr, AccessType at, out Gvx.Sentry.Platform.Hvcommon.HostBlock[] blocks)
        {
            ulong len = fr.End - fr.Start;
            blocks = [new((ulong)mem.Address + fr.Start, len, len)];
            return null;
        }

        public Errno MapInternal(FileRange fr, AccessType at, out Gvx.Safemem.BlockSeq bs)
        {
            bs = Gvx.Safemem.BlockSeq.Of(Gvx.Safemem.Block.FromSafePointer(mem.Address + (nint)fr.Start, (int)(fr.End - fr.Start)));
            return Errno.NOERRNO;
        }

        public void IncRef(FileRange fr, uint memCgID)
        {
        }

        public void DecRef(FileRange fr)
        {
        }

        public MemoryType MemoryType() => Gvx.MemoryType.WriteBack;

        public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotSupportedException();

        public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotSupportedException();

        public Errno DataFD(FileRange fr, out long fd) => throw new NotSupportedException();

        public long FD() => throw new NotSupportedException();
    }

    /// <summary>Runs "exit(60)" or "exit(93)" as a guest on a real platform and checks the system call.</summary>
    private static void RunExitGuest(IPlatform p)
    {
        bool arm = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;
        using HostBuffer code = HostBuffer.Allocate(0x10000, 0x10000);
        code.Span(0, 0x10000).Clear();
        if (arm)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(code.Span(0, 4), HV.MOVZ(8, 93));
            BinaryPrimitives.WriteUInt32LittleEndian(code.Span(4, 4), HV.SVC0);
        }
        else
        {
            byte[] insn = [0xB8, 0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05]; // MOV EAX, 60; SYSCALL
            insn.CopyTo(code.Span(0, insn.Length));
        }
        Assert.Null(p.NewAddressSpace(default, out IAddressSpace? @as));
        Assert.Null(@as!.MapFile(new Addr(0x400000), new CodeFile(code), new FileRange(0, 0x10000), new AccessType(true, false, true), false));
        PlatformContext c = p.NewContext(null!);
        WhpxEmMM mm = new(@as);
        if (arm)
        {
            Arm64Context ac = Arm64Context.New(ArchKind.ARM64);
            ac.Regs.Pc = 0x400000;
            Assert.Null(c.Switch(null!, mm, ac, 0, out _, out _));
            Assert.Equal(93ul, ac.Regs.Regs[8]);
            Assert.Equal(0x400008ul, ac.Regs.Pc);
        }
        else
        {
            Gvx.Cpuid.Amd64.Cpuid.Initialize();
            Amd64Context ac = Amd64Context.New(ArchKind.AMD64);
            ac.Regs.Rip = 0x400000;
            ac.Regs.Rcx = 0x400000;
            ac.Regs.R11 = ac.Regs.Eflags;
            Assert.Null(c.Switch(null!, mm, ac, 0, out _, out _));
            Assert.Equal(60ul, ac.Regs.Orig_rax);
            Assert.Equal(0x400007ul, ac.Regs.Rip);
        }
        c.Release();
        @as.Release();
    }

    [Fact]
    public void WhpxRunsAGuest()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("whpx needs a Windows host with the Windows Hypervisor Platform feature");
        }
        if (Whpx.New(out WhpxPlatform? p) is { } err)
        {
            Assert.Skip("the Windows Hypervisor Platform is not usable on this host: " + err.Message);
        }
        try
        {
            RunExitGuest(p!);
        }
        finally
        {
            Assert.Null(p!.Close());
        }
    }

    [Fact]
    public void HvfRunsAGuest()
    {
        if (!OperatingSystem.IsMacOS() || RuntimeInformation.ProcessArchitecture != Architecture.Arm64)
        {
            Assert.Skip("hvf needs a macOS host on Apple silicon");
        }
        if (Hvf.New(out HvfPlatform? p) is { } err)
        {
            Assert.Skip("Hypervisor.framework is not usable by this process (it needs the com.apple.security.hypervisor entitlement and a host that exposes the hypervisor): " + err.Message);
        }
        try
        {
            RunExitGuest(p!);
        }
        finally
        {
            Assert.Null(p!.Close());
        }
    }
}
