// Port of pkg/sentry/platform/whpx/vcpu_amd64.go: amd64 bring-up, the HLT
// auto-advance probe, and the register moves between arch.Context64, the
// CommPage, and the processor. Go builds this file for GOARCH=amd64 only; the
// port selects it at run time from WhpxPlatform.Arm64.

using Gvx.Abi;
using Gvx.Cpuid.Amd64;
using Gvx.Sentry.Platform.Hvcommon;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using L = Gvx.Abi.Linux;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    // Control register bits of the amd64 guest.
    internal const ulong X64Cr0PE = 1 << 0;
    internal const ulong X64Cr0MP = 1 << 1;
    internal const ulong X64Cr0ET = 1 << 4;
    internal const ulong X64Cr0NE = 1 << 5;
    internal const ulong X64Cr0WP = 1 << 16;
    internal const ulong X64Cr0PG = 1UL << 31;
    internal const ulong X64Cr4PAE = 1 << 5;
    internal const ulong X64Cr4OSFXSR = 1 << 9;
    internal const ulong X64Cr4OSXMMEXCPT = 1 << 10;
    internal const ulong X64Cr4FSGSBASE = 1 << 16;
    internal const ulong X64Cr4OSXSAVE = 1 << 18;
    internal const ulong X64EferSCE = 1 << 0;
    internal const ulong X64EferLME = 1 << 8;
    internal const ulong X64EferLMA = 1 << 10;
    internal const ulong X64EferNXE = 1 << 11;

    private static int s_archInit;

    /// <summary>Disables LA57 in the page table package once: the guest uses 4-level paging (archInit).</summary>
    internal static void ArchInit(bool arm64)
    {
        if (!arm64 && Interlocked.Exchange(ref s_archInit, 1) == 0)
        {
            Gvx.Ring0.Pagetables.Amd64.Pagetables.DisableLA57();
        }
    }

    /// <summary>The physical address width of the host CPU; 0 on arm64 (hostCPUPABits).</summary>
    internal static uint HostCPUPABits(bool arm64)
    {
        if (arm64)
        {
            return 0;
        }
        X86.Initialize();
        return X86.HostFeatureSet().PhysicalAddressBits();
    }

    /// <summary>Whether the host CPU has FSGSBASE; false on arm64 (hostSupportsFSGSBase).</summary>
    internal static bool HostSupportsFSGSBase(bool arm64)
    {
        if (arm64)
        {
            return false;
        }
        X86.Initialize();
        return X86.HostFeatureSet().HasFeature(Feature.X86FeatureFSGSBase);
    }

    internal static bool IsCanonicalX64(ulong addr) => (ulong)((long)addr << 16 >> 16) == addr;

    /// <summary>The XSAVE layout of the host CPU and the size of the Sentry image (hostVectorState).</summary>
    internal static (XsaveLayout Layout, int FpLimit) HostVectorState()
    {
        X86.Initialize();
        Native native = new();
        XsaveLayout layout = XsaveLayout.New(sub =>
        {
            Out o = native.Query(new In(0xD, sub));
            return (o.Eax, o.Ebx, o.Ecx);
        });
        FeatureSet fs = X86.HostFeatureSet();
        (ulong size, _) = fs.ExtendedStateSize();
        return (layout, (int)(size - fs.AMXExtendedStateSize()));
    }
}

public sealed partial class WhpxPlatform
{
    /// <summary>
    /// Tests whether WHP advances RIP past HLT and resumes without register
    /// writes (probeHaltAutoResume). Returns true when a timer cancel raced a
    /// non-cancel exit and the caller must recreate v.
    /// </summary>
    internal bool ProbeHaltAutoResume(Vcpu v)
    {
        ulong probePC = Kernel!.Layout.Code() + (ulong)Kernel.X64!.ProbeHalt;
        RegBatch b = v.Regs;
        b.Reset();
        b.Add64(Whpx.X64RegRip, probePC);
        b.Add64(Whpx.X64RegInternalActivity, 0);
        if (Be.SetRegs(v.Index, b) is not null)
        {
            v.St.Invalidate();
            return false;
        }
        (ExitInfo Ex, bool Ok, bool Sticky) RunWithTimeout()
        {
            object mu = new();
            bool done = false, fired = false;
            using ManualResetEventSlim cancelDone = new(false);
            using Timer t = new(_ =>
            {
                lock (mu)
                {
                    if (done)
                    {
                        return;
                    }
                    fired = true;
                }
                _ = Be.Cancel(v.Index);
                cancelDone.Set();
            }, null, 25, Timeout.Infinite);
            Exception? err = Be.Run(v.Index, v.Exit.Span);
            bool wasFired;
            lock (mu)
            {
                done = true;
                wasFired = fired;
            }
            t.Change(Timeout.Infinite, Timeout.Infinite);
            if (wasFired)
            {
                cancelDone.Wait();
            }
            if (err is not null)
            {
                return (default, false, wasFired);
            }
            if (Whpx.DecodeExitX64(v.Exit.Span, out ExitInfo ex) is not null)
            {
                return (default, false, wasFired);
            }
            if (ex.Kind != ExitKind.Stub)
            {
                return (default, false, wasFired && ex.Kind != ExitKind.Canceled);
            }
            return (ex, true, wasFired);
        }
        (ExitInfo ex1, bool ok1, bool sticky1) = RunWithTimeout();
        if (!ok1 || sticky1)
        {
            v.St.Invalidate();
            v.XsaveCurrent = false;
            return sticky1;
        }
        // A processor that WHP left halted or suspended would wait for the
        // 25 ms cancel, so skip the second run.
        b.Reset();
        b.Want(Whpx.X64RegInternalActivity);
        if (Be.GetRegs(v.Index, b) is null && b.U64(0) != 0)
        {
            v.St.Invalidate();
            v.XsaveCurrent = false;
            return false;
        }
        (ExitInfo ex2, bool ok2, bool sticky2) = RunWithTimeout();
        v.St.Invalidate();
        v.XsaveCurrent = false;
        if (!ok2 || sticky2)
        {
            return sticky2;
        }
        if (ex1.PC == probePC + 1 && ex2.PC == probePC + 2)
        {
            HaltAutoResume = true;
            HaltExitAtInsn = false;
        }
        else if (ex1.PC == probePC && ex2.PC == probePC + 1)
        {
            HaltAutoResume = true;
            HaltExitAtInsn = true;
        }
        return false;
    }
}

internal sealed partial class Vcpu
{
    /// <summary>Puts a new amd64 processor in 64-bit mode with the stub tables (archBringUp).</summary>
    private Exception? ArchBringUpAmd64()
    {
        WhpxPlatform p = P;
        KernelLayout layout = p.Kernel!.Layout;
        X64Stubs stubs = p.Kernel.X64!;
        RegBatch b = Regs;
        b.Reset();

        ulong cr0 = Whpx.X64Cr0PE | Whpx.X64Cr0MP | Whpx.X64Cr0ET | Whpx.X64Cr0NE | Whpx.X64Cr0WP | Whpx.X64Cr0PG;
        ulong cr4 = Whpx.X64Cr4PAE | Whpx.X64Cr4OSFXSR | Whpx.X64Cr4OSXMMEXCPT | Whpx.X64Cr4OSXSAVE;
        if (p.Fsgsbase)
        {
            cr4 |= Whpx.X64Cr4FSGSBASE;
        }
        b.Add64(Whpx.X64RegXcr0, p.Vec.Xcr0);
        b.Add64(Whpx.X64RegCr0, cr0);
        b.Add64(Whpx.X64RegCr3, p.Kernel.PT!.Root());
        b.Add64(Whpx.X64RegCr4, cr4);
        b.Add64(Whpx.X64RegEfer, Whpx.X64EferSCE | Whpx.X64EferLME | Whpx.X64EferLMA | Whpx.X64EferNXE);
        b.Add64(Whpx.X64RegStar, ((ulong)Whpx.X64StarUserBase << 48) | ((ulong)Whpx.X64SelKernelCS << 32));
        b.Add64(Whpx.X64RegLstar, layout.Code() + (ulong)stubs.Entry);
        b.Add64(Whpx.X64RegCstar, 0);
        b.Add64(Whpx.X64RegSfmask, Whpx.X64SfMask);
        b.AddTable(Whpx.X64RegGdtr, layout.Sys() + Whpx.X64SysOffGDT, Whpx.X64GDTLimit);
        b.AddTable(Whpx.X64RegIdtr, layout.Sys() + Whpx.X64SysOffIDT, Whpx.X64IDTLimit);
        b.AddSegment(Whpx.X64RegTr, new SegmentValue(CommVA + Whpx.CommTSSOff, Whpx.CommTSSSize - 1, Whpx.X64SelTR, Whpx.X64AttrTSS));
        AddParkRegsAmd64(b);
        b.Add64(Whpx.X64RegKernelGsBase, 0);
        b.AddSegment(Whpx.X64RegDs, new SegmentValue(0, Whpx.X64SegLimit, 0, 0));
        b.AddSegment(Whpx.X64RegEs, new SegmentValue(0, Whpx.X64SegLimit, 0, 0));
        b.AddSegment(Whpx.X64RegFs, new SegmentValue(0, Whpx.X64SegLimit, 0, 0));
        if (p.Be.SetRegs(Index, b) is { } err)
        {
            return err;
        }
        St.Invalidate();
        Xsave = Whpx.AlignedBuf(Whpx.XsaveInitialSize, Whpx.XsaveAlign);
        if (FetchXsave(out Memory<byte> state) is { } ferr)
        {
            return ferr;
        }
        Span<uint> offs = stackalloc uint[Whpx.XsaveComponents];
        return p.Vec.Layout!.CheckCompacted(state.Span, p.Vec.Xcr0, offs);
    }

    /// <summary>The registers that place the processor at the start of the reload path in kernel mode (addParkRegs).</summary>
    internal void AddParkRegsAmd64(RegBatch b)
    {
        X64Stubs stubs = P.Kernel!.X64!;
        b.Add64(Whpx.X64RegRip, P.Kernel.Layout.Code() + (ulong)stubs.Reload);
        b.Add64(Whpx.X64RegRflags, 2);
        b.Add64(Whpx.X64RegRsp, CommVA + Whpx.CommStackTop);
        b.AddSegment(Whpx.X64RegCs, Whpx.X64KernelCSValue());
        b.AddSegment(Whpx.X64RegSs, Whpx.X64KernelSSValue());
        b.AddSegment(Whpx.X64RegGs, new SegmentValue(CommVA, Whpx.X64SegLimit, 0, 0));
        b.Add64(Whpx.X64RegInternalActivity, 0);
    }

    /// <summary>The guest addresses of the entry, exception, and reload phases (stubRanges).</summary>
    internal (AddrRange64 Entry, AddrRange64 Exc, AddrRange64 Reload) StubRangesAmd64()
    {
        ulong code = P.Kernel!.Layout.Code();
        X64Stubs s = P.Kernel.X64!;
        return (new AddrRange64(code + (ulong)s.Entry, code + (ulong)s.HltSyscall),
            new AddrRange64(code + (ulong)s.ExcStubs, code + (ulong)s.HltException),
            new AddrRange64(code + (ulong)s.Reload, code + (ulong)s.ReloadEnd));
    }
}

internal sealed partial class WhpxContext
{
    private static RunResult SegvKernel(bool withAddr, ulong rip)
    {
        var info = new SignalInfo { Signo = (int)L.SIGSEGV, Code = L.SI_KERNEL };
        if (withAddr)
        {
            info.SetAddr(rip);
        }
        return new RunResult(info, default, Platform.ErrContextSignal);
    }

    /// <summary>
    /// Loads the registers of ac into the CommPage and arranges the processor
    /// to run the reload path next (prepareRun). done means the Sentry sees r
    /// without a run.
    /// </summary>
    private RunResult PrepareRunAmd64(Vcpu v, WhpxAddressSpace @as, Amd64Context ac, out bool done)
    {
        ref PtraceRegs r = ref ac.Regs;
        done = true;
        if (!Whpx.X64UserRIPValid(r.Rip))
        {
            return SegvKernel(false, 0);
        }
        bool csOK = Whpx.X64UserCSValue((ushort)r.Cs, out _);
        if (!csOK || (ushort)r.Ss != Whpx.X64SelUserSS)
        {
            return SegvKernel(true, r.Rip);
        }
        bool fsOK = Whpx.X64UserDataValue((ushort)r.Fs, r.Fs_base, out SegmentValue fsSeg);
        bool gsOK = Whpx.X64UserDataValue((ushort)r.Gs, r.Gs_base, out SegmentValue gsSeg);
        bool dsOK = Whpx.X64UserDataValue((ushort)r.Ds, 0, out SegmentValue dsSeg);
        bool esOK = Whpx.X64UserDataValue((ushort)r.Es, 0, out SegmentValue esSeg);
        if (!fsOK || !gsOK || !dsOK || !esOK)
        {
            return SegvKernel(true, r.Rip);
        }

        if (EnsureFP(v, ac.FloatingPointData().Bytes) is { } ferr)
        {
            return RunResult.Error(ferr);
        }

        ref CommPageData comm = ref v.Comm.D;
        ulong flags = Whpx.X64UserFlags(r.Eflags);
        bool fast = !ac.FullRestore() && flags == r.Eflags;
        comm.Regs[0] = r.Rax;
        comm.Regs[1] = r.Rcx;
        comm.Regs[2] = r.Rdx;
        comm.Regs[3] = r.Rbx;
        comm.Regs[5] = r.Rbp;
        comm.Regs[6] = r.Rsi;
        comm.Regs[7] = r.Rdi;
        comm.Regs[8] = r.R8;
        comm.Regs[9] = r.R9;
        comm.Regs[10] = r.R10;
        comm.Regs[11] = r.R11;
        comm.Regs[12] = r.R12;
        comm.Regs[13] = r.R13;
        comm.Regs[14] = r.R14;
        comm.Regs[15] = r.R15;
        comm.SP = r.Rsp;
        comm.PC = r.Rip;
        comm.Pstate = flags;
        comm.CS = r.Cs;
        comm.SS = r.Ss;
        comm.Root = @as.RootValue();
        uint cflags = 0;
        if (fast)
        {
            // SYSRET loads RIP from RCX and RFLAGS from R11.
            comm.Regs[1] = r.Rip;
            comm.Regs[11] = flags;
        }
        else
        {
            cflags |= Whpx.FlagFullRestore;
        }
        ref VpState st = ref v.St;
        ulong gen = @as.Gen;
        if (RootStale(in st, @as, gen))
        {
            cflags |= Whpx.FlagReloadRoot;
        }
        bool fsgsFast = v.P.Fsgsbase && st.Valid && st.Parked && !ParkDirty &&
            st.Ds == (ushort)r.Ds && st.Es == (ushort)r.Es && st.Fs == (ushort)r.Fs && st.Gs == (ushort)r.Gs &&
            Whpx.IsCanonicalX64(r.Fs_base) && Whpx.IsCanonicalX64(r.Gs_base);
        if (fsgsFast)
        {
            if (st.FsBase != r.Fs_base)
            {
                comm.TLS = r.Fs_base;
                cflags |= Whpx.FlagLoadFSBase;
            }
            if (st.GsBase != r.Gs_base)
            {
                comm.GSBase = r.Gs_base;
                cflags |= Whpx.FlagLoadGSBase;
            }
        }
        v.Comm.Flags = cflags;
        v.Comm.ExitReason = (uint)ExitReason.ExitNone;

        bool full = !fsgsFast && (!st.Valid || !st.Parked || ParkDirty ||
            st.FsBase != r.Fs_base || st.GsBase != r.Gs_base ||
            st.Ds != (ushort)r.Ds || st.Es != (ushort)r.Es || st.Fs != (ushort)r.Fs || st.Gs != (ushort)r.Gs);
        RegBatch b = v.Regs;
        b.Reset();
        // Write CR3 whenever the processor may hold another or an invalidated
        // root. When only the generation changed, the stub's MOV CR3 flushes.
        if (!st.Valid || st.AsID != @as.ID)
        {
            b.Add64(Whpx.X64RegCr3, @as.RootValue());
        }
        X64Stubs stubs = v.P.Kernel!.X64!;
        ulong code = v.P.Kernel.Layout.Code();
        ulong reloadVA = code + (ulong)stubs.Reload;
        if (full)
        {
            v.AddParkRegsAmd64(b);
            b.AddSegment(Whpx.X64RegDs, dsSeg);
            b.AddSegment(Whpx.X64RegEs, esSeg);
            b.AddSegment(Whpx.X64RegFs, fsSeg);
            b.Add64(Whpx.X64RegKernelGsBase, gsSeg.Base);
        }
        else
        {
            ulong wantSyscallPC = reloadVA;
            ulong wantExcPC = code + (ulong)stubs.ExcJump;
            if (v.P.HaltExitAtInsn)
            {
                wantSyscallPC = code + (ulong)stubs.HltSyscall;
                wantExcPC = code + (ulong)stubs.HltException;
            }
            if (!(v.P.HaltAutoResume && (st.ExitPC == wantSyscallPC || st.ExitPC == wantExcPC)))
            {
                b.Add64(Whpx.X64RegRip, reloadVA);
                b.Add64(Whpx.X64RegInternalActivity, 0);
            }
        }
        if (b.N > 0 && v.P.Be.SetRegs(v.Index, b) is { } serr)
        {
            st.Invalidate();
            return RunResult.Error(new WrappedError($"whpx: resume virtual processor {v.Index}: {serr.Message}", serr));
        }
        if (full)
        {
            st.FsBase = r.Fs_base;
            st.GsBase = r.Gs_base;
            st.Ds = (ushort)r.Ds;
            st.Es = (ushort)r.Es;
            st.Fs = (ushort)r.Fs;
            st.Gs = (ushort)r.Gs;
            ParkDirty = false;
        }
        else if (fsgsFast)
        {
            st.FsBase = r.Fs_base;
            st.GsBase = r.Gs_base;
        }
        st.Valid = true;
        st.Parked = true;
        st.ExitPC = reloadVA;
        st.AsID = @as.ID;
        st.AsGen = gen;
        done = false;
        return default;
    }

    /// <summary>Reads the CommPage after the stub halted the processor (onStubExit).</summary>
    private RunResult OnStubExitAmd64(Vcpu v, in ExitInfo ex, Amd64Context ac, out bool resume)
    {
        resume = false;
        ref CommPageData comm = ref v.Comm.D;
        ref PtraceRegs r = ref ac.Regs;
        var reason = (ExitReason)v.Comm.ExitReason;
        switch (reason)
        {
            case ExitReason.ExitSyscall or ExitReason.ExitException:
                r.Rax = comm.Regs[0];
                r.Rcx = comm.Regs[1];
                r.Rdx = comm.Regs[2];
                r.Rbx = comm.Regs[3];
                r.Rbp = comm.Regs[5];
                r.Rsi = comm.Regs[6];
                r.Rdi = comm.Regs[7];
                r.R8 = comm.Regs[8];
                r.R9 = comm.Regs[9];
                r.R10 = comm.Regs[10];
                r.R11 = comm.Regs[11];
                r.R12 = comm.Regs[12];
                r.R13 = comm.Regs[13];
                r.R14 = comm.Regs[14];
                r.R15 = comm.Regs[15];
                r.Rsp = comm.SP;
                if (v.P.Fsgsbase)
                {
                    r.Fs_base = comm.TLS;
                    r.Gs_base = comm.GSBase;
                    v.St.FsBase = comm.TLS;
                    v.St.GsBase = comm.GSBase;
                }
                v.St.Parked = true;
                // A cancel right after the ExitReason write can stop before
                // HLT; force prepareRun to rewrite RIP and InternalActivity.
                v.St.ExitPC = ex.Kind == ExitKind.Stub ? ex.PC : 0;
                break;
            default:
                v.St.Invalidate();
                return RunResult.Error(new Exception(
                    $"whpx: virtual processor {v.Index} halted with stub exit reason {(uint)reason}, rip 0x{comm.PC:x}, vector {comm.Vector}, error code 0x{comm.ESR:x}"));
        }
        if (v.P.CounterCheckDue && v.P.SwapCounterCheckDue())
        {
            v.P.CheckVPCounterDrift(v);
        }
        if (reason == ExitReason.ExitSyscall)
        {
            // SYSCALL stores the return address in RCX and the flags in R11.
            r.Rip = r.Rcx;
            r.Eflags = r.R11;
            r.Orig_rax = r.Rax;
            return default;
        }
        r.Rip = comm.PC;
        r.Eflags = comm.Pstate;
        r.Cs = comm.CS;
        r.Ss = comm.SS;
        if (Whpx.ClassifyX86(comm.Vector, comm.ESR, comm.FaultAddr, comm.PC, out Trap t) is { } err)
        {
            v.St.Invalidate();
            return RunResult.Error(err);
        }
        return t.Result();
    }

    /// <summary>Reads the registers of a processor that stopped in user mode (saveUserRegs).</summary>
    private Exception? SaveUserRegsAmd64(Vcpu v, Amd64Context ac)
    {
        ref PtraceRegs r = ref ac.Regs;
        RegBatch b = v.Regs;
        b.Reset();
        foreach (uint name in (ReadOnlySpan<uint>)
            [
                Whpx.X64RegRax, Whpx.X64RegRcx, Whpx.X64RegRdx, Whpx.X64RegRbx, Whpx.X64RegRsp, Whpx.X64RegRbp, Whpx.X64RegRsi, Whpx.X64RegRdi,
                Whpx.X64RegR8, Whpx.X64RegR9, Whpx.X64RegR10, Whpx.X64RegR11, Whpx.X64RegR12, Whpx.X64RegR13, Whpx.X64RegR14, Whpx.X64RegR15,
                Whpx.X64RegRip, Whpx.X64RegRflags,
            ])
        {
            b.Want(name);
        }
        if (v.P.Fsgsbase)
        {
            b.Want(Whpx.X64RegFs);
            b.Want(Whpx.X64RegGs);
        }
        if (v.P.Be.GetRegs(v.Index, b) is { } err)
        {
            return new WrappedError($"whpx: read user registers of virtual processor {v.Index}: {err.Message}", err);
        }
        r.Rax = b.U64(0);
        r.Rcx = b.U64(1);
        r.Rdx = b.U64(2);
        r.Rbx = b.U64(3);
        r.Rsp = b.U64(4);
        r.Rbp = b.U64(5);
        r.Rsi = b.U64(6);
        r.Rdi = b.U64(7);
        r.R8 = b.U64(8);
        r.R9 = b.U64(9);
        r.R10 = b.U64(10);
        r.R11 = b.U64(11);
        r.R12 = b.U64(12);
        r.R13 = b.U64(13);
        r.R14 = b.U64(14);
        r.R15 = b.U64(15);
        r.Rip = b.U64(16);
        r.Eflags = b.U64(17);
        if (v.P.Fsgsbase)
        {
            r.Fs_base = b.Segment(18).Base;
            r.Gs_base = b.Segment(19).Base;
            v.St.FsBase = r.Fs_base;
            v.St.GsBase = r.Gs_base;
        }
        return null;
    }

    /// <summary>Decides what to do after a cancelled run (onCancel).</summary>
    private Exception? OnCancelAmd64(Vcpu v, in ExitInfo ex, Amd64Context ac, out CancelAction action)
    {
        action = CancelAction.Interrupt;
        if (ex.Cpl == 3)
        {
            if (SaveUserRegsAmd64(v, ac) is { } err)
            {
                return err;
            }
            v.St.Parked = false;
            if (v.P.CounterCheckDue && v.P.SwapCounterCheckDue())
            {
                v.P.CheckVPCounterDrift(v);
            }
            return null;
        }
        (AddrRange64 entry, AddrRange64 exc, AddrRange64 reload) = v.StubRangesAmd64();
        ulong code = v.P.Kernel!.Layout.Code();
        X64Stubs s = v.P.Kernel.X64!;
        AddrRange64 excJump = new(code + (ulong)s.ExcJump, code + (ulong)s.ExcJumpEnd);
        ulong hltSyscall = code + (ulong)s.HltSyscall;
        ulong hltException = code + (ulong)s.HltException;
        if (entry.Contains(ex.PC) || exc.Contains(ex.PC))
        {
            action = CancelAction.Continue;
            return null;
        }
        if (reload.Contains(ex.PC) || excJump.Contains(ex.PC) || ex.PC == hltSyscall || ex.PC == hltException)
        {
            v.St.Invalidate();
            return null;
        }
        return new Exception($"whpx: virtual processor {v.Index} was cancelled at unknown kernel address 0x{ex.PC:x}");
    }
}

public sealed partial class WhpxPlatform
{
    /// <summary>The CPU features that guests can use (GuestFeatureSet); amd64 only.</summary>
    public FeatureSet GuestFeatureSet(FeatureSet host) =>
        host.RestrictXSAVE(Vec.Xcr0, [.. Whpx.HiddenFeatures(Info.XsaveFeatures, Vec.Xcr0)]);
}
