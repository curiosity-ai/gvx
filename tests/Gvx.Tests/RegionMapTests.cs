// Port-specific checks for pkg/sentry/platform/hvcommon/regions.go: the
// allocation-free lookup path, Go error wrapping, and HostBlocksFromSeq on
// blocks without a host address.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Tests;

public sealed class RegionMapTests
{
    private sealed class Backend : IStage2Backend
    {
        public Exception? MapHost(ulong host, ulong gpa, ulong size, bool writable) => null;

        public Exception? UnmapGPA(ulong gpa, ulong size) => null;

        public bool RefusedMemory(Exception err) => false;

        public Exception? AllocCopy(ulong size, out HostBuffer? mem)
        {
            mem = null;
            return new Exception("no copies");
        }

        public Exception? FreeCopy(HostBuffer mem) => null;
    }

    private sealed class File : IFile
    {
        public void IncRef(FileRange fr, uint memCgID) => throw new NotImplementedException();

        public void DecRef(FileRange fr) => throw new NotImplementedException();

        public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs) => throw new NotImplementedException();

        public MemoryType MemoryType() => throw new NotImplementedException();

        public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotImplementedException();

        public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotImplementedException();

        public Errno DataFD(FileRange fr, out long fd) => throw new NotImplementedException();

        public long FD() => throw new NotImplementedException();
    }

    [Fact]
    public void LookupOfMappedRegionDoesNotAllocate()
    {
        var m = new RegionMap(new Backend(), new RegionMapConfig
        {
            Granule = 4096,
            Base = 0x1_4000_0000,
            Limit = 0x1_4000_0000 + (1UL << 30),
            SeparateReadOnly = true,
        });
        var f = new File();
        var u = new RegionUser();
        var runs = new List<GPARun>();
        HostBlock[] blocks = new HostBlock[16];
        for (int i = 0; i < blocks.Length; i++)
        {
            ulong host = 0x7f00_0000_0000UL + ((ulong)i * 0x20000);
            Assert.Null(m.ResolveBlocks(u, f, [new HostBlock(host, 0x10000)], false, runs));
            blocks[i] = new HostBlock(host + 0x3000, 0x2000);
        }
        for (int i = 0; i < blocks.Length; i++)
        {
            m.ResolveBlocks(u, f, blocks.AsSpan(i, 1), false, runs);
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        ulong acc = 0;
        for (int k = 0; k < 1000; k++)
        {
            for (int i = 0; i < blocks.Length; i++)
            {
                m.ResolveBlocks(u, f, blocks.AsSpan(i, 1), false, runs);
                acc += runs[0].GPA;
            }
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.Equal(0, allocated);
        Assert.NotEqual(0UL, acc);
    }

    [Fact]
    public void ErrorChainFollowsEveryWrappedError()
    {
        var a = new Exception("a");
        var b = new Exception("b");
        var c = new Exception("c");
        var wrapped = new WrappedError("a: b", a, b);
        Assert.True(ErrorChain.Is(wrapped, a));
        Assert.True(ErrorChain.Is(wrapped, b));
        Assert.False(ErrorChain.Is(wrapped, c));
        Exception? joined = ErrorChain.Join(null, wrapped, null, c);
        Assert.Equal("a: b\nc", joined!.Message);
        Assert.True(ErrorChain.Is(joined, a));
        Assert.True(ErrorChain.Is(joined, c));
        Assert.Null(ErrorChain.Join(null, null));
        Assert.Equal("%!w(<nil>)", ErrorChain.W(null));
        Assert.True(ErrorChain.Is(new InvalidOperationException("x", c), c));
    }

    [Fact]
    public void HostBlocksFromSeqNeedsHostAddresses()
    {
        using HostBuffer buf = HostBuffer.Allocate(0x3000);
        BlockSeq seq = BlockSeq.FromSlice([Block.FromSafePointer(buf.Address, 0x1000), default, Block.FromSafePointer(buf.Address + 0x2000, 0x1000)]);
        HostBlock[] blocks = HV.HostBlocksFromSeq(seq);
        Assert.Equal([new HostBlock((ulong)buf.Address, 0x1000, 0x1000), new HostBlock((ulong)buf.Address + 0x2000, 0x1000, 0x1000)], blocks);
        Assert.Empty(HV.HostBlocksFromSeq(default));
        Assert.Throws<InvalidOperationException>(() => HV.HostBlocksFromSeq(BlockSeq.Of(Block.FromSafeSlice(new byte[16]))));
    }
}
