// Allocation and behavior tests for Gvx.Sentry.Mm hot paths and the parts
// of the port that differ from Go (see docs/port/divergences.md).

using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.Usermem;
using Xunit;
using LimitsPkg = Gvx.Sentry.Limits.Limits;

namespace Gvx.Tests;

public sealed class MmTests
{
    internal sealed class Setup : IDisposable
    {
        public readonly MemoryFile Mf;
        public readonly MemoryManager Mm;
        public readonly IpcTestContext Ctx;
        public readonly Addr Addr;

        public Setup()
        {
            Mf = PgallocGoldenTests.NewFile(false, MemoryLocked.NewMemoryLocked());
            Ctx = new IpcTestContext { Creds = IpcTestContext.MakeCreds()[0] };
            Ctx.Extra[LimitsPkg.CtxLimits] = new LimitSet();
            Assert.Null(MemoryManager.NewMemoryManager(new NopPlatform(), Mf, out MemoryManager? mm));
            Mm = mm!;
            Mm.SetLayoutForTest(new MmapLayout(0x10000, 0x7fffffff0000, 0x2aaaaaaab000, 0x7f0000000000, MmapDirection.MmapTopDown, 1));
            Assert.Equal(Errno.NOERRNO, Mm.MMap(Ctx, new MMapOpts
            {
                Length = 64 * HostArch.PageSize,
                Perms = AccessType.ReadWrite,
                MaxPerms = AccessType.AnyAccess,
                Private = true,
            }, out Addr));
            Assert.Equal(Errno.NOERRNO, Mm.EnsurePMAsExist(Ctx, Addr, 64 * (long)HostArch.PageSize, default, out _));
        }

        public void Dispose()
        {
            Mm.DecUsers(Ctx);
            Mf.Destroy();
        }
    }

    /// <summary>A platform whose address spaces ignore every call and allocate nothing.</summary>
    private sealed class NopPlatform : Gvx.Sentry.Platform.IPlatform
    {
        public bool SupportsAddressSpaceIO() => false;

        public bool DetectsCPUPreemption() => false;

        public bool HaveGlobalMemoryBarrier() => false;

        public ulong MapUnit() => 0;

        public Addr MinUserAddress() => 0x10000;

        public Addr MaxUserAddress() => 0x7fffffff0000;

        public Exception? NewAddressSpace(Gvx.Sentry.Platform.AddressSpaceOptions opts, out Gvx.Sentry.Platform.IAddressSpace? addressSpace)
        {
            addressSpace = new NopAddressSpace();
            return null;
        }

        public Gvx.Sentry.Platform.IContext NewContext(IContext ctx) => throw new NotSupportedException();

        public Exception? PreemptCPU(int cpu) => throw new NotSupportedException();

        public Exception? PreemptAllCPUs() => throw new NotSupportedException();

        public Exception? GlobalMemoryBarrier() => throw new NotSupportedException();

        public Gvx.Sentry.Platform.ISeccompInfo SeccompInfo() => throw new NotSupportedException();

        public long ConcurrencyCount() => 1;

        public bool HasCPUNumbers() => false;

        public long NumCPUs() => 1;
    }

    private sealed class NopAddressSpace : Gvx.Sentry.Platform.IAddressSpace
    {
        public int Maps;

        public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit)
        {
            Maps++;
            return null;
        }

        public void Unmap(Addr addr, ulong length)
        {
        }

        public void Release()
        {
        }

        public void PreFork()
        {
        }

        public void PostFork()
        {
        }

        public Exception? PrepareForPtrace(IContext ctx, Gvx.Sentry.Platform.IMemoryManager mm) => null;

        public Exception? UserModifiedGS(IContext ctx, Gvx.Sentry.Platform.IMemoryManager mm) => null;

        public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n) => throw new NotSupportedException();

        public Exception? CopyIn(Addr addr, Span<byte> dst, out int n) => throw new NotSupportedException();

        public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n) => throw new NotSupportedException();

        public Exception? SwapUint32(Addr addr, uint value, out uint old) => throw new NotSupportedException();

        public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) => throw new NotSupportedException();

        public Exception? LoadUint32(Addr addr, out uint value) => throw new NotSupportedException();
    }

    [Fact]
    public void FaultOnExistingVmaDoesNotAllocate()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        using var s = new Setup();
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 64; i++)
            {
                if (s.Mm.HandleUserFault(s.Ctx, s.Addr + (ulong)i * HostArch.PageSize, AccessType.WriteOnly, default) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("fault");
                }
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void CopyInAndOutDoNotAllocate()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        using var s = new Setup();
        byte[] buf = new byte[4096];
        byte[] back = new byte[4096];
        for (int i = 0; i < buf.Length; i++)
        {
            buf[i] = (byte)(i * 7);
        }
        long bytes = Alloc.Min(() =>
        {
            if (s.Mm.CopyOut(s.Ctx, s.Addr + 0x800UL, buf, default, out int n) != Errno.NOERRNO || n != 4096 ||
                s.Mm.CopyIn(s.Ctx, s.Addr + 0x800UL, back, default, out n) != Errno.NOERRNO || n != 4096)
            {
                throw new InvalidOperationException("copy");
            }
        });
        Assert.Equal(0, bytes);
        Assert.Equal(buf, back);
    }

    [Fact]
    public void MMapAndMUnmapDoNotAllocate()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        using var s = new Setup();
        var opts = new MMapOpts
        {
            Length = 16 * HostArch.PageSize,
            Perms = AccessType.ReadWrite,
            MaxPerms = AccessType.AnyAccess,
            Private = true,
        };
        long bytes = Alloc.Min(() =>
        {
            if (s.Mm.MMap(s.Ctx, opts, out Addr a) != Errno.NOERRNO || s.Mm.MUnmap(s.Ctx, a, opts.Length) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("mmap");
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void AioContextWaitChannelSignalsOnceDead()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        using var s = new Setup();
        Assert.Equal(Errno.NOERRNO, s.Mm.NewAIOContext(s.Ctx, 2, out ulong id));
        Assert.True(s.Mm.LookupAIOContext(s.Ctx, id, out AIOContext? c));
        Assert.Equal(Errno.NOERRNO, c!.Prepare());
        Gvx.Sync.Notification? ready = c.WaitChannel();
        Assert.NotNull(ready);
        c.FinishRequest("done");
        Assert.True(ready.TryReceive());

        // Go closes the channel once the context is dead and empty; the port
        // notifies it a last time and drops it.
        Assert.Same(c, s.Mm.DestroyAIOContext(s.Ctx, id));
        Assert.NotNull(c.WaitChannel());
        Assert.True(c.PopRequest(out object? data));
        Assert.Equal("done", data);
        Assert.Null(c.WaitChannel());
        Assert.True(ready.TryReceive());
        Assert.Equal(Errno.EINVAL, c.Prepare());
    }

    [Fact]
    public void FindVMAByNameReturnsEnoent()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        using var s = new Setup();
        Assert.Equal(Errno.NOERRNO, s.Mm.MMap(s.Ctx, new MMapOpts
        {
            Length = HostArch.PageSize,
            Perms = AccessType.ReadOnly,
            MaxPerms = AccessType.AnyAccess,
            Private = true,
            Name = "[vvar]",
        }, out Addr a));
        var all = new AddrRange(0x10000, 0x7fffffff0000);
        Assert.Equal(Errno.NOERRNO, s.Mm.FindVMAByName(all, "[vvar]", out Addr found, out ulong off));
        Assert.Equal(a, found);
        Assert.Equal(0UL, off);
        Assert.Equal(Errno.ENOENT, s.Mm.FindVMAByName(all, "[vdso]", out _, out _));
    }
}
