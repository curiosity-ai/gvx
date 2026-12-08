// The guest page tables of the hypervisor engines over hvcommon.PTAllocator.
// Go builds pkg/ring0/pagetables for one architecture, the build's GOARCH.
// The port has both architectures, so the whpx and hvf engines pick one at
// run time through this wrapper. Tests drive the arm64 engine on an amd64
// host this way.

using A64Pt = Gvx.Ring0.Pagetables.Arm64;
using X86Pt = Gvx.Ring0.Pagetables.Amd64;

namespace Gvx.Sentry.Platform.Hvcommon;

/// <summary>A PTAllocator for one architecture (Go: hvcommon.PTAllocator).</summary>
internal sealed class GuestTableAlloc
{
    internal readonly PTAllocator? X86;
    internal readonly A64PTAllocator? A64;

    internal GuestTableAlloc(IPagePool pool, bool arm64)
    {
        if (arm64)
        {
            A64 = new A64PTAllocator(pool);
        }
        else
        {
            X86 = new PTAllocator(pool);
        }
    }

    internal Exception? Reserve(long n) => X86 is not null ? X86.Reserve(n) : A64!.Reserve(n);

    internal void Recycle()
    {
        if (X86 is not null)
        {
            X86.Recycle();
        }
        else
        {
            A64!.Recycle();
        }
    }

    internal int Quarantined() => X86 is not null ? X86.Quarantined() : A64!.Quarantined();

    internal void Drain()
    {
        if (X86 is not null)
        {
            X86.Drain();
        }
        else
        {
            A64!.Drain();
        }
    }
}

/// <summary>Page tables of one architecture (Go: *pagetables.PageTables).</summary>
internal sealed class GuestPageTables
{
    internal readonly X86Pt.PageTables? X86;
    internal readonly A64Pt.PageTables? A64;

    private GuestPageTables(X86Pt.PageTables? x86, A64Pt.PageTables? a64)
    {
        X86 = x86;
        A64 = a64;
    }

    /// <summary>pagetables.New.</summary>
    internal static GuestPageTables New(GuestTableAlloc a) => NewWithUpper(a, null, 0);

    /// <summary>pagetables.NewWithUpper.</summary>
    internal static GuestPageTables NewWithUpper(GuestTableAlloc a, GuestPageTables? upper, ulong upperStart) =>
        a.X86 is not null
            ? new GuestPageTables(X86Pt.PageTables.NewWithUpper(a.X86, upper?.X86, upperStart), null)
            : new GuestPageTables(null, A64Pt.PageTables.NewWithUpper(a.A64!, upper?.A64, upperStart));

    /// <summary>Maps length bytes at addr to physical; reports whether an entry was replaced.</summary>
    internal bool Map(ulong addr, ulong length, AccessType at, bool global, bool user, ulong physical) =>
        X86 is not null
            ? X86.Map(new Addr(addr), length, new X86Pt.MapOpts(at, global, user, default), physical)
            : A64!.Map(new Addr(addr), length, new A64Pt.MapOpts(at, global, user, default), physical);

    /// <summary>Unmaps a range; reports whether an entry went.</summary>
    internal bool Unmap(ulong addr, ulong length) =>
        X86 is not null ? X86.Unmap(new Addr(addr), length) : A64!.Unmap(new Addr(addr), length);

    internal void MarkReadOnlyShared()
    {
        if (X86 is not null)
        {
            X86.MarkReadOnlyShared();
        }
        else
        {
            A64!.MarkReadOnlyShared();
        }
    }

    /// <summary>CR3(false, 0) on amd64, TTBR0_EL1(false, 0) on arm64.</summary>
    internal ulong Root() => X86 is not null ? X86.CR3(false, 0) : A64!.TTBR0_EL1(false, 0);

    /// <summary>TTBR1_EL1(false, 0); arm64 only.</summary>
    internal ulong Ttbr1() => A64!.TTBR1_EL1(false, 0);
}
