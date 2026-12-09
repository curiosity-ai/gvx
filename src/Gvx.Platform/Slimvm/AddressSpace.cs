// Port of pkg/sentry/platform/slimvm/address_space.go and
// address_space_x86.go: application address spaces as page tables over
// guest physical memory.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ring0.Pagetables.Amd64;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Slimvm;

/// <summary>An application address space (addressSpace).</summary>
internal sealed class SlimvmAddressSpace : IAddressSpace
{
    private readonly Lock _mu = new();
    internal readonly Machine Machine;
    internal readonly PageTables PageTables;

    // A mutable struct: never readonly.
    private SlimvmDirtySet _dirtySet;

    /// <summary>The PCID of this address space; PcidMu guards changes from zero (pcid).</summary>
    internal ushort Pcid;

    internal SlimvmAddressSpace(Machine m, PageTables pt)
    {
        Machine = m;
        PageTables = pt;
    }

    private struct BounceIfActive(SlimvmAddressSpace @as) : IVcpuVisitor
    {
        public readonly void Visit(Vcpu c)
        {
            if (c.Active == @as)
            {
                c.BounceToKernel();
            }
        }
    }

    private void InvalidateLocked()
    {
        var v = new BounceIfActive(this);
        _dirtySet.ForEach(Machine, ref v);
    }

    /// <summary>Interrupts the vCPUs that run this address space (Invalidate).</summary>
    public void Invalidate()
    {
        lock (_mu)
        {
            InvalidateLocked();
        }
    }

    /// <summary>Marks c as possibly caching this address space; true if it was clean (Touch).</summary>
    internal bool Touch(Vcpu c) => _dirtySet.Mark(c);

    private bool MapHost(Addr addr, ulong hostAddr, ulong hostLength, AccessType at)
    {
        bool inv = false;
        while (hostLength > 0)
        {
            if (!Slimvm.TranslateToPhysical(hostAddr, out ulong physical, out ulong length))
            {
                throw new InvalidOperationException("unable to translate segment");
            }
            if (length > hostLength)
            {
                length = hostLength;
            }
            inv = PageTables.Map(addr, length, new MapOpts(at, false, true, default), physical) || inv;
            hostAddr += length;
            hostLength -= length;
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
                bool prev = MapHost(addr, (ulong)b.Addr, (ulong)b.Len, at);
                inv = inv || prev;
                addr = new Addr(addr.Value + (ulong)b.Len);
            }
            if (inv)
            {
                InvalidateLocked();
            }
            return null;
        }
    }

    public void Unmap(Addr addr, ulong length)
    {
        lock (_mu)
        {
            if (PageTables.Unmap(addr, length))
            {
                InvalidateLocked();
                PageTables.Allocator.Recycle();
            }
        }
    }

    public void Release()
    {
        Unmap(new Addr(0), ulong.MaxValue);
        ((SlimvmAllocator)PageTables.Allocator).Drain();
        Machine.DropPageTables(Pcid);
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
