// Fakes for running guest code through the ptrace platform, shared by
// PtraceGoldenTests and bench/Gvx.Benchmarks/PtraceBench.cs.

using Gvx.Errors;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform;
using Gvx.Usermem;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Tests;

/// <summary>A memmap.File over a memfd; the engine calls only DataFD.</summary>
internal sealed class PtraceMemfdFile(int fd) : IFile
{
    public void IncRef(FileRange fr, uint memCgID) => throw new NotImplementedException();

    public void DecRef(FileRange fr) => throw new NotImplementedException();

    public Errno MapInternal(FileRange fr, AccessType at, out Gvx.Safemem.BlockSeq bs) => throw new NotImplementedException();

    public MemoryType MemoryType() => Gvx.MemoryType.WriteBack;

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotImplementedException();

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotImplementedException();

    public Errno DataFD(FileRange fr, out long fd1)
    {
        fd1 = fd;
        return Errno.NOERRNO;
    }

    public long FD() => fd;
}

/// <summary>The memory manager of the scenario. CopyIn fails, so no fault is a CPUID instruction.</summary>
internal sealed class PtraceMm : IMemoryManager
{
    public IAddressSpace? As;

    public Errno CopyIn(Gvx.IContext ctx, Addr addr, Span<byte> dst, IOOpts opts, out int n)
    {
        n = 0;
        return Errno.EFAULT;
    }

    public Errno CopyOut(Gvx.IContext ctx, Addr addr, ReadOnlySpan<byte> src, IOOpts opts, out int n) => throw new NotImplementedException();

    public Errno ZeroOut(Gvx.IContext ctx, Addr addr, long toZero, IOOpts opts, out long n) => throw new NotImplementedException();

    public Errno CopyOutFrom(Gvx.IContext ctx, AddrRangeSeq ars, Gvx.Safemem.IReader src, IOOpts opts, out long n) => throw new NotImplementedException();

    public Errno CopyInTo(Gvx.IContext ctx, AddrRangeSeq ars, Gvx.Safemem.IWriter dst, IOOpts opts, out long n) => throw new NotImplementedException();

    public Errno SwapUint32(Gvx.IContext ctx, Addr addr, uint value, IOOpts opts, out uint old) => throw new NotImplementedException();

    public Errno CompareAndSwapUint32(Gvx.IContext ctx, Addr addr, uint old, uint value, IOOpts opts, out uint prev) => throw new NotImplementedException();

    public Errno LoadUint32(Gvx.IContext ctx, Addr addr, IOOpts opts, out uint value) => throw new NotImplementedException();

    public Errno MMap(Gvx.IContext ctx, MMapOpts opts, out Addr addr) => throw new NotImplementedException();

    public IAddressSpace? AddressSpace() => As;

    public Errno FindVMAByName(AddrRange ar, string hint, out Addr addr, out ulong offset) => throw new NotImplementedException();

    public Errno WithPinnedMappings(Gvx.IContext ctx, Addr addr, long length, Func<Gvx.Safemem.BlockSeq, Errno> f) => throw new NotImplementedException();
}

internal sealed class PtraceHostCtx : NoTask, Gvx.IContext
{
    public object? Value(object key) => ReferenceEquals(key, X86.CtxFeatureSet) ? X86.HostFeatureSet() : null;
}
