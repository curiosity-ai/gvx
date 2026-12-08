// Port of the register copies of pkg/sentry/platform/systrap/
// winsysmsg_amd64_xplat.go and winsysmsg_arm64_xplat.go: loadFrom,
// snapshot, storeTo, loadTLSFrom, the vector images (loadXsave, storeXsave,
// loadVector, storeVector), and winTrap.resumeState. The winSysmsg is a
// page that the Sentry and a stub map, so the copies work on its address.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Interop;
using Gvx.Sentry.Arch;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>A winSysmsg page at a host address (Go: *winSysmsg).</summary>
public readonly struct WinSysmsgPage(nint addr)
{
    /// <summary>The address of the page.</summary>
    public nint Addr => addr;

    /// <summary>The architecture-independent header.</summary>
    public ref WinSysmsgHeader Header => ref HostMemory.Ref<WinSysmsgHeader>(addr);

    /// <summary>The 64-bit word at off.</summary>
    public ref ulong Word(int off) => ref HostMemory.Ref<ulong>(addr + off);

    /// <summary>The 32-bit word at off.</summary>
    public ref uint Word32(int off) => ref HostMemory.Ref<uint>(addr + off);

    /// <summary>The bytes [off, off+len) of the page.</summary>
    public Span<byte> Bytes(int off, int len) => HostMemory.Span(addr + off, len);

    /// <summary>Reads the word at off with an atomic load (Go: atomic.LoadUint64).</summary>
    public ulong Load(int off) => Volatile.Read(ref Word(off));
}

/// <summary>The trap that a fast-path stop came from (Go: winTrap).</summary>
public readonly record struct WinTrap(ulong Site, ulong Ret, ulong Sp = 0);

/// <summary>The amd64 register block of a winSysmsg (Go: winRegs), in hardware order then RFLAGS and the bases.</summary>
[InlineArray(20)]
public struct WinRegsAmd64
{
    private ulong _e0;

    public const int Rax = 0;
    public const int Rcx = 1;
    public const int Rdx = 2;
    public const int Rbx = 3;
    public const int Rsp = 4;
    public const int Rbp = 5;
    public const int Rsi = 6;
    public const int Rdi = 7;
    public const int R8 = 8;
    public const int Rflags = 16;
    public const int FsBase = 17;
    public const int GsBase = 18;
    public const int GsMemBase = 19;
}

/// <summary>The arm64 register block of a winSysmsg (Go: winRegs): X0 to X30, SP, NZCV.</summary>
[InlineArray(33)]
public struct WinRegsArm64
{
    private ulong _e0;

    public const int SP = 31;
    public const int NZCV = 32;
}

/// <summary>The amd64 register and vector copies of a winSysmsg (Go: winsysmsg_amd64_xplat.go).</summary>
public static class WinSysmsgAmd64
{
    private static int Off(int i) => WinLayoutAmd64.OffRegBase + (8 * i);

    /// <summary>Copies the FS and GS bases of ac (Go: loadTLSFrom).</summary>
    public static void LoadTLSFrom(WinSysmsgPage m, IArchContext ac)
    {
        ref Gvx.Abi.Amd64.PtraceRegs g = ref ((Amd64Context)ac).StateData().Regs;
        m.Word(Off(WinRegsAmd64.FsBase)) = g.Fs_base;
        m.Word(Off(WinRegsAmd64.GsBase)) = g.Gs_base;
        m.Word(Off(WinRegsAmd64.GsMemBase)) = g.Gs_base == 0 ? WinLayoutAmd64.NonCanonGSBase : g.Gs_base;
    }

    /// <summary>Copies the guest registers of ac into the block (Go: loadFrom).</summary>
    public static void LoadFrom(WinSysmsgPage m, IArchContext ac)
    {
        ref Gvx.Abi.Amd64.PtraceRegs g = ref ((Amd64Context)ac).StateData().Regs;
        m.Word(Off(0)) = g.Rax;
        m.Word(Off(1)) = g.Rcx;
        m.Word(Off(2)) = g.Rdx;
        m.Word(Off(3)) = g.Rbx;
        m.Word(Off(4)) = g.Rsp;
        m.Word(Off(5)) = g.Rbp;
        m.Word(Off(6)) = g.Rsi;
        m.Word(Off(7)) = g.Rdi;
        m.Word(Off(8)) = g.R8;
        m.Word(Off(9)) = g.R9;
        m.Word(Off(10)) = g.R10;
        m.Word(Off(11)) = g.R11;
        m.Word(Off(12)) = g.R12;
        m.Word(Off(13)) = g.R13;
        m.Word(Off(14)) = g.R14;
        m.Word(Off(15)) = g.R15;
        m.Word(Off(WinRegsAmd64.Rflags)) = g.Eflags;
        LoadTLSFrom(m, ac);
    }

    /// <summary>Reads the block with atomic loads (Go: snapshot).</summary>
    public static WinRegsAmd64 Snapshot(WinSysmsgPage m)
    {
        WinRegsAmd64 r = default;
        for (int i = 0; i < 20; i++)
        {
            r[i] = m.Load(Off(i));
        }
        return r;
    }

    /// <summary>Copies the block into ac as the state after a SYSCALL at the site that returns to ret (Go: storeTo).</summary>
    public static void StoreTo(WinSysmsgPage m, IArchContext ac, ulong ret)
    {
        WinRegsAmd64 s = Snapshot(m);
        ref Gvx.Abi.Amd64.PtraceRegs g = ref ((Amd64Context)ac).StateData().Regs;
        g.Rax = s[0];
        g.Rdx = s[2];
        g.Rbx = s[3];
        g.Rsp = s[4];
        g.Rbp = s[5];
        g.Rsi = s[6];
        g.Rdi = s[7];
        g.R8 = s[8];
        g.R9 = s[9];
        g.R10 = s[10];
        g.R12 = s[12];
        g.R13 = s[13];
        g.R14 = s[14];
        g.R15 = s[15];
        g.Eflags = s[WinRegsAmd64.Rflags];
        g.Rip = ret;
        g.Rcx = ret;
        g.R11 = s[WinRegsAmd64.Rflags];
        g.Orig_rax = s[0];
    }

    /// <summary>The trap of a site (Go: newWinTrap).</summary>
    public static WinTrap NewTrap(ulong site) => new(site, WinLayoutAmd64.SiteReturn(site));

    /// <summary>RunHot when ac continues at the return address of the trap, else RunCold (Go: resumeState).</summary>
    public static uint ResumeState(WinTrap t, IArchContext ac) =>
        ((Amd64Context)ac).StateData().Regs.Rip == t.Ret ? WinLayout.StateRunHot : WinLayout.StateRunCold;

    /// <summary>Loads the vector state of ac and marks it dirty (Go: loadVector).</summary>
    public static void LoadVector(WinSysmsgPage m, IArchContext ac, ulong enabled)
    {
        LoadXsave(m, ((Amd64Context)ac).FloatingPointData().Bytes, enabled);
        Volatile.Write(ref m.Header.FPDirty, 1);
    }

    /// <summary>Writes the XSAVE image of the spill routine from the Linux image fp (Go: loadXsave).</summary>
    public static void LoadXsave(WinSysmsgPage m, ReadOnlySpan<byte> fp, ulong enabled)
    {
        Span<byte> xs = m.Bytes(WinLayoutAmd64.OffXsave, WinLayoutAmd64.XsaveSize);
        xs.Clear();
        fp[..Math.Min(fp.Length, XState.HeaderOffset)].CopyTo(xs);
        nint xsAddr = m.Addr + WinLayoutAmd64.OffXsave;
        ulong loaded = XState.LoadComponents(fp, enabled, c => HostMemory.Span(xsAddr + c.Offset, c.Size));
        ulong bv = 0;
        if (fp.Length >= XState.HeaderOffset + 8)
        {
            bv = BinaryPrimitives.ReadUInt64LittleEndian(fp[XState.HeaderOffset..]) & WinLayoutAmd64.XsaveLegacy;
        }
        bv |= WinLayoutAmd64.XsaveLegacy | loaded;
        BinaryPrimitives.WriteUInt64LittleEndian(xs[XState.HeaderOffset..], bv);
    }

    /// <summary>Copies the vector state of the page into ac (Go: storeVector).</summary>
    public static void StoreVector(WinSysmsgPage m, IArchContext ac) => StoreXsave(m, ((Amd64Context)ac).FloatingPointData().Bytes);

    /// <summary>Copies the XSAVE image of the page into the Linux image fp (Go: storeXsave).</summary>
    public static void StoreXsave(WinSysmsgPage m, Span<byte> fp)
    {
        byte[] snap = new byte[WinLayoutAmd64.XsaveSize];
        for (int i = 0; i < WinLayoutAmd64.XsaveSize / 8; i++)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(snap.AsSpan(i * 8), m.Load(WinLayoutAmd64.OffXsave + (i * 8)));
        }
        snap.AsSpan(0, Math.Min(fp.Length, XState.HeaderOffset)).CopyTo(fp);
        if (fp.Length < XState.HeaderOffset + 8)
        {
            return;
        }
        XState.MarkLegacyState(fp);
        ulong have = BinaryPrimitives.ReadUInt64LittleEndian(snap.AsSpan(XState.HeaderOffset));
        XState.StoreComponents(fp, ulong.MaxValue, have, c => snap.AsSpan(c.Offset, c.Size));
    }
}

/// <summary>The arm64 register and vector copies of a winSysmsg (Go: winsysmsg_arm64_xplat.go).</summary>
public static class WinSysmsgArm64
{
    private static int Off(int i) => WinLayoutArm64.OffX + (8 * i);

    /// <summary>Copies the guest registers of ac into the block (Go: loadFrom).</summary>
    public static void LoadFrom(WinSysmsgPage m, IArchContext ac)
    {
        ref Gvx.Sentry.Arch.Arm64.Registers regs = ref ((Arm64Context)ac).StateData().Regs;
        for (int i = 0; i < 31; i++)
        {
            m.Word(Off(i)) = regs.Regs[i];
        }
        m.Word(Off(WinRegsArm64.SP)) = regs.Sp;
        m.Word(Off(WinRegsArm64.NZCV)) = regs.Pstate & HostContextArm64.PstateNZCV;
    }

    /// <summary>Reads the block with atomic loads (Go: snapshot).</summary>
    public static WinRegsArm64 Snapshot(WinSysmsgPage m)
    {
        WinRegsArm64 r = default;
        for (int i = 0; i < 33; i++)
        {
            r[i] = m.Load(Off(i));
        }
        return r;
    }

    /// <summary>Copies the block into ac as the state after an svc that returns to ret (Go: storeTo).</summary>
    public static void StoreTo(WinSysmsgPage m, IArchContext ac, ulong ret)
    {
        WinRegsArm64 s = Snapshot(m);
        Gvx.Sentry.Arch.Arm64.State st = ((Arm64Context)ac).StateData();
        ref Gvx.Sentry.Arch.Arm64.Registers regs = ref st.Regs;
        for (int i = 0; i < 31; i++)
        {
            regs.Regs[i] = s[i];
        }
        regs.Sp = s[WinRegsArm64.SP];
        regs.Pc = ret;
        regs.Pstate = (regs.Pstate & ~(ulong)HostContextArm64.PstateNZCV) | (s[WinRegsArm64.NZCV] & HostContextArm64.PstateNZCV);
        st.OrigR0 = s[0];
    }

    /// <summary>The trap of a site with the stack pointer at the trap (Go: newWinTrap).</summary>
    public static WinTrap NewTrap(ulong site, ulong sp) => new(site, WinLayoutArm64.SiteReturn(site), sp);

    /// <summary>RunHot when ac continues at the return address with the same stack, else RunCold (Go: resumeState).</summary>
    public static uint ResumeState(WinTrap t, IArchContext ac)
    {
        ref Gvx.Sentry.Arch.Arm64.Registers regs = ref ((Arm64Context)ac).StateData().Regs;
        return regs.Pc == t.Ret && regs.Sp == t.Sp ? WinLayout.StateRunHot : WinLayout.StateRunCold;
    }

    /// <summary>Copies the vector state of the page into ac (Go: storeVector).</summary>
    public static void StoreVector(WinSysmsgPage m, IArchContext ac)
    {
        byte[] vec = new byte[32 * 16];
        for (int i = 0; i < vec.Length / 8; i++)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(vec.AsSpan(i * 8), m.Load(WinLayoutArm64.OffVec + (i * 8)));
        }
        uint fpsr = (uint)m.Load(WinLayoutArm64.OffFpsr);
        uint fpcr = (uint)m.Load(WinLayoutArm64.OffFpcr);
        HostContextArm64.CopyFPToArch((Arm64Context)ac, vec, fpsr, fpcr);
    }

    /// <summary>Loads the vector state of ac into the page and marks it dirty (Go: loadVector).</summary>
    public static void LoadVector(WinSysmsgPage m, IArchContext ac)
    {
        if (HostContextArm64.CopyFPFromArch(m.Bytes(WinLayoutArm64.OffVec, 32 * 16), (Arm64Context)ac, out uint fpsr, out uint fpcr))
        {
            m.Word(WinLayoutArm64.OffFpsr) = fpsr;
            m.Word(WinLayoutArm64.OffFpcr) = fpcr;
            Volatile.Write(ref m.Header.FPDirty, 1);
        }
    }
}
