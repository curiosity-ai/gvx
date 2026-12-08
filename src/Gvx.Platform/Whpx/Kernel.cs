// Port of pkg/sentry/platform/whpx/kernel.go: the guest memory that every
// address space shares, namely the stub code, the amd64 descriptor tables,
// and one CommPage per virtual processor. Its page tables are the shared
// upper half of every address space and are supervisor-only.

using Gvx.Interop;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Sentry.Platform.Whpx;

/// <summary>The shared kernel region (kernelRegion).</summary>
internal sealed class KernelRegion
{
    internal KernelLayout Layout;
    internal X64Stubs? X64;
    internal A64Stubs? A64;

    // codeMem holds the code page and the GDT/IDT page.
    internal nint CodeMem;
    internal ulong CodeGPA;
    internal ulong SysGPA;

    // commMem holds the CommPage of each slot.
    internal nint CommMem;
    internal ulong CommBytes;
    internal ulong CommGPA;
    internal int Slots;

    internal GuestTableAlloc? Alloc;
    internal GuestPageTables? PT;

    /// <summary>The most page-table pages that mapping the region can allocate.</summary>
    internal const int KernelPageCount = HV.KernelTablePages;

    /// <summary>Creates the shared kernel mappings for slots processors (buildKernelRegion).</summary>
    internal static Exception? Build(IBackend be, GpaAllocator gpa, PtPool pool, bool arm64, bool fsgsbase, int slots, out KernelRegion? kr)
    {
        KernelRegion k = new() { Layout = KernelLayout.New(arm64), Slots = slots };
        Exception? err = k.BuildLocked(be, gpa, pool, arm64, fsgsbase, slots);
        if (err is not null)
        {
            kr = null;
            return ErrorChain.Join(err, k.Release(be, gpa));
        }
        kr = k;
        return null;
    }

    private Exception? BuildLocked(IBackend be, GpaAllocator gpa, PtPool pool, bool arm64, bool fsgsbase, int slots)
    {
        if (arm64)
        {
            A64 = Whpx.BuildA64Stubs();
        }
        else if (Whpx.BuildX64StubsWithOptions(Layout.Base, fsgsbase, out X64) is { } serr)
        {
            return serr;
        }

        if (be.AllocHost(Whpx.PtSlabSize, out CodeMem) is { } aerr)
        {
            return new WrappedError("whpx: allocate stub memory: " + aerr.Message, aerr);
        }
        CommBytes = ((ulong)slots * Whpx.PageSize + Whpx.PtSlabSize - 1) & ~((ulong)Whpx.PtSlabSize - 1);
        if (be.AllocHost(CommBytes, out CommMem) is { } cerr)
        {
            return new WrappedError("whpx: allocate CommPage memory: " + cerr.Message, cerr);
        }

        Span<byte> codePage = HostMemory.Span(CodeMem, Whpx.PageSize);
        Span<byte> sysPage = HostMemory.Span(CodeMem + Whpx.PageSize, Whpx.PageSize);
        if (arm64)
        {
            A64!.Code.AsSpan(0, Math.Min(A64.Code.Length, Whpx.PageSize)).CopyTo(codePage);
        }
        else
        {
            X64!.Code.CopyTo(codePage);
            X64.Sys.CopyTo(sysPage);
        }
        for (int i = 0; i < slots; i++)
        {
            CommPage page = CommPageOf(i);
            ulong commVA = Layout.Comm(i);
            // The amd64 stub switches to this kernel stack. The arm64 stub
            // uses SP_EL1, which the Sentry sets to the CommPage address.
            if (!arm64)
            {
                page.D.Regs[4] = commVA + Whpx.CommStackTop;
                Whpx.X64InitTSS(page, commVA);
            }
        }

        if (gpa.AllocPage(out CodeGPA) is { } g1)
        {
            return g1;
        }
        if (be.MapGPA(CodeMem, CodeGPA, Whpx.PageSize, Whpx.MapFlagRead | Whpx.MapFlagExecute) is { } m1)
        {
            return new WrappedError("whpx: map stub code page: " + m1.Message, m1);
        }
        if (!arm64)
        {
            if (gpa.AllocPage(out SysGPA) is { } g2)
            {
                return g2;
            }
            if (be.MapGPA(CodeMem + Whpx.PageSize, SysGPA, Whpx.PageSize, Whpx.MapFlagRead) is { } m2)
            {
                return new WrappedError("whpx: map descriptor table page: " + m2.Message, m2);
            }
        }
        if (gpa.AllocRun(slots, out CommGPA) is { } g3)
        {
            return g3;
        }
        if (be.MapGPA(CommMem, CommGPA, (ulong)slots * Whpx.PageSize, Whpx.MapFlagRead | Whpx.MapFlagWrite) is { } m3)
        {
            return new WrappedError("whpx: map CommPages: " + m3.Message, m3);
        }

        Alloc = new GuestTableAlloc(pool, arm64);
        if (Alloc.Reserve(KernelPageCount) is { } rerr)
        {
            return rerr;
        }
        PT = GuestPageTables.New(Alloc);
        PT.Map(Layout.Code(), Whpx.PageSize, new AccessType(true, false, true), true, false, CodeGPA);
        // On arm64 the sys page maps GPA 0, which no RAM backs. An EL1 load
        // from it returns to the host after the stub spills state.
        PT.Map(Layout.Sys(), Whpx.PageSize, AccessType.ReadOnly, true, false, arm64 ? 0 : SysGPA);
        PT.Map(Layout.Comm(0), (ulong)slots * Whpx.PageSize, AccessType.ReadWrite, true, false, CommGPA);
        PT.MarkReadOnlyShared();
        return null;
    }

    /// <summary>The host view of the CommPage of a slot (commPage).</summary>
    internal CommPage CommPageOf(int slot) => new(CommMem + slot * Whpx.PageSize);

    /// <summary>Unmaps and frees the kernel memory; every processor must be stopped (release).</summary>
    internal Exception? Release(IBackend be, GpaAllocator gpa)
    {
        List<Exception?> errs = [];
        void Unmap(ulong at, ulong size)
        {
            if (at == 0)
            {
                return;
            }
            if (be.UnmapGPA(at, size) is { } err)
            {
                errs.Add(new WrappedError($"whpx: unmap kernel page 0x{at:x}: {err.Message}", err));
            }
        }
        Unmap(CodeGPA, Whpx.PageSize);
        Unmap(SysGPA, Whpx.PageSize);
        if (Slots > 0)
        {
            Unmap(CommGPA, (ulong)Slots * Whpx.PageSize);
        }
        Alloc?.Drain();
        if (CodeMem != 0)
        {
            errs.Add(be.FreeHost(CodeMem, Whpx.PtSlabSize));
        }
        if (CommMem != 0)
        {
            errs.Add(be.FreeHost(CommMem, CommBytes));
        }
        CodeMem = 0;
        CommMem = 0;
        return ErrorChain.Join([.. errs]);
    }
}
