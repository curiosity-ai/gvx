// Port of pkg/sentry/platform/kvm/address_space.go, address_space_amd64.go,
// and bluepill_allocator.go: application address spaces as page tables over
// guest physical memory, and the page table allocator whose pages the guest
// reaches through the physical map.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ring0.Pagetables.Amd64;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>
/// Allocates page table pages in host memory and names them by their guest
/// physical address (allocator). Go allocates the pages on its heap; the port
/// takes them from the pinned page slab, which the physical map covers too.
/// </summary>
internal sealed class KvmAllocator : IAllocator
{
    // pagetables.RuntimeAllocator: every page handed out, by host address,
    // and the free pages. Go keeps used pages to stop the collector.
    private readonly Dictionary<ulong, PTEs> _used = [];
    private readonly List<PTEs> _pool = [];
    private readonly List<PTEs> _freed = [];

    /// <summary>The vCPU to put in guest mode around page changes (cpu).</summary>
    internal Vcpu? Cpu;

    public PTEs NewPTEs()
    {
        PTEs ptes;
        int n = _pool.Count;
        if (n > 0)
        {
            ptes = _pool[n - 1];
            _pool.RemoveAt(n - 1);
        }
        else
        {
            ptes = PTEs.NewPinned();
            _used[(ulong)ptes.Host] = ptes;
        }
        if (Cpu is not null)
        {
            Kvm.Host.Bluepill(Cpu);
        }
        return ptes;
    }

    public ulong PhysicalFor(PTEs ptes)
    {
        if (!Kvm.TranslateToPhysical((ulong)ptes.Host, out ulong physical, out _))
        {
            throw new InvalidOperationException($"PhysicalFor failed for 0x{(ulong)ptes.Host:x}");
        }
        return physical;
    }

    public PTEs LookupPTEs(ulong physical)
    {
        int i = Kvm.CalculateBluepillFault(physical, out ulong virtualStart, out ulong physicalStart, out _);
        if (i < 0)
        {
            throw new InvalidOperationException($"LookupPTEs failed for 0x{physical:x}");
        }
        ulong host = virtualStart + (physical - physicalStart);
        // Go casts the host address to a page; a page of the shared upper
        // tables belongs to their allocator, which keeps it alive.
        return _used.TryGetValue(host, out PTEs? p) ? p : new PTEs((nint)host, physical, null);
    }

    public void FreePTEs(PTEs ptes)
    {
        _freed.Add(_used.TryGetValue((ulong)ptes.Host, out PTEs? p) ? p : ptes);
        if (Cpu is not null)
        {
            Kvm.Host.Bluepill(Cpu);
        }
    }

    public void Recycle()
    {
        _pool.AddRange(_freed);
        _freed.Clear();
    }

    /// <summary>Releases the pooled pages (base.Drain).</summary>
    internal void Drain()
    {
        Recycle();
        foreach (PTEs p in _pool)
        {
            _used.Remove((ulong)p.Host);
        }
        _pool.Clear();
    }
}

/// <summary>A host range to map (hostMapEntry).</summary>
internal record struct HostMapEntry(ulong Addr, ulong Length, MemoryType MemType);

/// <summary>An application address space (addressSpace).</summary>
internal sealed class KvmAddressSpace : IAddressSpace
{
    private readonly Lock _mu = new();
    internal readonly Machine Machine;
    internal readonly PageTables PageTables;
    internal readonly DirtySet DirtySet;

    internal KvmAddressSpace(Machine m, PageTables pt, DirtySet ds)
    {
        Machine = m;
        PageTables = pt;
        DirtySet = ds;
    }

    private KvmAllocator Allocator => (KvmAllocator)PageTables.Allocator;

    /// <summary>Interrupts the vCPUs that run this address space (Invalidate).</summary>
    public void Invalidate()
    {
        lock (_mu)
        {
            InvalidateLocked();
        }
    }

    private void InvalidateLocked() => DirtySet.ForEach(Machine, _bounceActive ??= BounceIfActive);

    // A cached callback, so that invalidation does not allocate.
    private Action<Vcpu>? _bounceActive;

    private void BounceIfActive(Vcpu c)
    {
        if (c.Active == this)
        {
            c.BounceToKernel();
        }
    }

    /// <summary>Marks c as possibly caching this address space; true if it was clean (Touch).</summary>
    internal bool Touch(Vcpu c) => DirtySet.Mark(c);

    private bool MapLocked(Addr addr, HostMapEntry m, AccessType at)
    {
        bool inv = false;
        while (m.Length > 0)
        {
            if (!Kvm.TranslateToPhysical(m.Addr, out ulong physical, out ulong length))
            {
                throw new InvalidOperationException("unable to translate segment");
            }
            if (length > m.Length)
            {
                length = m.Length;
            }
            Machine.MapPhysical(physical, length);
            inv = PageTables.Map(addr, length, new MapOpts(at, false, true, m.MemType), physical) || inv;
            m = m with { Addr = m.Addr + length, Length = m.Length - length };
            addr = new Addr(addr.Value + length);
        }
        return inv;
    }

    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit)
    {
        lock (_mu)
        {
            Errno e = f.MapInternal(fr, new AccessType(at.Read || at.Execute || precommit, at.Write, false), out BlockSeq bs);
            if (e != Errno.NOERRNO)
            {
                return new LinuxErrorException(e);
            }
            MemoryType mt = f.MemoryType();
            Allocator.Cpu = Machine.Get();
            try
            {
                bool inv = false;
                while (!bs.IsEmpty)
                {
                    Block b = bs.Head();
                    bs = bs.Tail();
                    if (precommit)
                    {
                        Span<byte> s = b.ToSpan();
                        for (int i = 0; i < s.Length; i += (int)Gvx.HostArch.PageSize)
                        {
                            _ = s[i];
                        }
                    }
                    Kvm.Host.Bluepill(Allocator.Cpu);
                    bool prev = MapLocked(addr, new HostMapEntry((ulong)b.Addr, (ulong)b.Len, mt), at);
                    inv = inv || prev;
                    addr = new Addr(addr.Value + (ulong)b.Len);
                }
                if (inv)
                {
                    InvalidateLocked();
                }
                return null;
            }
            finally
            {
                Machine.Put(Allocator.Cpu);
            }
        }
    }

    public void Unmap(Addr addr, ulong length)
    {
        lock (_mu)
        {
            Allocator.Cpu = Machine.Get();
            try
            {
                Kvm.Host.Bluepill(Allocator.Cpu);
                if (PageTables.Unmap(addr, length))
                {
                    InvalidateLocked();
                    PageTables.Allocator.Recycle();
                }
            }
            finally
            {
                Machine.Put(Allocator.Cpu);
            }
        }
    }

    public void Release()
    {
        Unmap(new Addr(0), ulong.MaxValue);
        Allocator.Drain();
        Machine.DropPageTables(PageTables);
    }

    public void PreFork()
    {
    }

    public void PostFork()
    {
    }

    public Exception? PrepareForPtrace(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? UserModifiedGS(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n) => NoAddressSpaceIO.CopyOut(out n);

    public Exception? CopyIn(Addr addr, Span<byte> dst, out int n) => NoAddressSpaceIO.CopyIn(out n);

    public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n) => NoAddressSpaceIO.ZeroOut(out n);

    public Exception? SwapUint32(Addr addr, uint value, out uint old) => NoAddressSpaceIO.SwapUint32(out old);

    public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) => NoAddressSpaceIO.CompareAndSwapUint32(out prev);

    public Exception? LoadUint32(Addr addr, out uint value) => NoAddressSpaceIO.LoadUint32(out value);
}
