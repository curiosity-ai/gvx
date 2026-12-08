// Port of pkg/sentry/fsimpl/gofer/handle.go: a remote open file, made of an
// opened lisafs FD and optionally a host FD.
//
// Go reads and writes the lisafs FD through safemem.FromIOReader and
// FromIOWriter over a pooled handleReadWriter. The port inlines those
// adapters: blocks that need a safe copy go through a pooled buffer, as Go
// copies them through a temporary slice.

using System.Buffers;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Lisafs;
using Gvx.Safemem;
using HostfdPkg = Gvx.Sentry.Hostfd.Hostfd;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>A remote open file (Go gofer.handle). Not savable.</summary>
internal struct Handle
{
    /// <summary>The handle with no FDs (Go noHandle).</summary>
    public static readonly Handle NoHandle = new() { FdLisa = default, Fd = -1 };

    public ClientFD FdLisa;

    // Fd is the host FD, or -1 if unavailable.
    public int Fd;

    public Handle(ClientFD fdLisa, int fd)
    {
        FdLisa = fdLisa;
        Fd = fd;
    }

    /// <summary>Closes both FDs (Go handle.close).</summary>
    public void Close(IContext ctx)
    {
        if (FdLisa.Ok())
        {
            FdLisa.Close(true);
        }
        if (Fd >= 0)
        {
            Gvx.Interop.Posix.Close(Fd);
            Fd = -1;
        }
    }

    /// <summary>Go handle.readToBlocksAt.</summary>
    public readonly Errno ReadToBlocksAt(IContext ctx, BlockSeq dsts, ulong offset, out ulong n)
    {
        n = 0;
        if (dsts.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        if (Fd >= 0)
        {
            ctx.UninterruptibleSleepStart();
            Errno err = HostfdPkg.Preadv2(Fd, dsts, (long)offset, 0, out n);
            ctx.UninterruptibleSleepFinish();
            return err;
        }
        return ReadLisa(dsts, offset, out n);
    }

    /// <summary>Go handle.writeFromBlocksAt.</summary>
    public readonly Errno WriteFromBlocksAt(IContext ctx, BlockSeq srcs, ulong offset, out ulong n)
    {
        n = 0;
        if (srcs.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        if (Fd >= 0)
        {
            ctx.UninterruptibleSleepStart();
            Errno err = HostfdPkg.Pwritev2(Fd, srcs, (long)offset, 0, out n);
            ctx.UninterruptibleSleepFinish();
            return err;
        }
        return WriteLisa(srcs, offset, out n);
    }

    // Go safemem.FromIOReader{handleReadWriter}.ReadToBlocks.
    private readonly Errno ReadLisa(BlockSeq dsts, ulong off, out ulong done)
    {
        done = 0;
        while (!dsts.IsEmpty)
        {
            Block dst = dsts.Head();
            Errno err = ReadToBlock(dst, off, out int n);
            done += (ulong)n;
            off += (ulong)n;
            if (n != dst.Len)
            {
                return err;
            }
            dsts = dsts.Tail();
            if (err != Errno.NOERRNO)
            {
                return dsts.IsEmpty && err == GoErr.EOF ? Errno.NOERRNO : err;
            }
        }
        return Errno.NOERRNO;
    }

    private readonly Errno ReadToBlock(Block dst, ulong off, out int n)
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent(Math.Max(dst.Len, 1));
        try
        {
            Errno rerr = FdLisa.Read(buf.AsMemory(0, dst.Len), off, out ulong rn);
            Errno werr = Block.Copy(dst, Block.FromSafeSlice(buf, 0, (int)rn), out n);
            return werr != Errno.NOERRNO ? werr : rerr;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    // Go safemem.FromIOWriter{handleReadWriter}.WriteFromBlocks.
    private readonly Errno WriteLisa(BlockSeq srcs, ulong off, out ulong done)
    {
        done = 0;
        while (!srcs.IsEmpty)
        {
            Block src = srcs.Head();
            Errno err = WriteFromBlock(src, off, out int n);
            done += (ulong)n;
            off += (ulong)n;
            if (n != src.Len || err != Errno.NOERRNO)
            {
                return err;
            }
            srcs = srcs.Tail();
        }
        return Errno.NOERRNO;
    }

    private readonly Errno WriteFromBlock(Block src, ulong off, out int n)
    {
        n = 0;
        byte[] buf = ArrayPool<byte>.Shared.Rent(Math.Max(src.Len, 1));
        try
        {
            Errno rerr = Block.Copy(Block.FromSafeSlice(buf, 0, src.Len), src, out int bufn);
            Errno werr = FdLisa.Write(buf.AsMemory(0, bufn), off, out ulong wn);
            n = (int)wn;
            if (werr != Errno.NOERRNO)
            {
                return werr;
            }
            return rerr;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>Go handle.allocate.</summary>
    public readonly Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        if (FdLisa.Ok())
        {
            return FdLisa.Allocate(mode, offset, length);
        }
        if (Fd >= 0)
        {
            return HostErrno.FromResult(Gvx.Interop.Posix.Fallocate(Fd, (int)mode, (long)offset, (long)length));
        }
        return Errno.NOERRNO;
    }

    /// <summary>Go handle.sync.</summary>
    public readonly Errno Sync(IContext ctx)
    {
        // If we have a host FD, fsyncing it is likely to be faster than an
        // fsync RPC.
        if (Fd >= 0)
        {
            ctx.UninterruptibleSleepStart();
            Errno err = HostErrno.FromResult(Gvx.Interop.Posix.Fsync(Fd));
            ctx.UninterruptibleSleepFinish();
            return err;
        }
        if (FdLisa.Ok())
        {
            return FdLisa.Sync();
        }
        return Errno.NOERRNO;
    }

    /// <summary>Go handle.syncData.</summary>
    public readonly Errno SyncData(IContext ctx)
    {
        if (Fd >= 0)
        {
            ctx.UninterruptibleSleepStart();
            Errno err = GoferHost.Fdatasync(Fd);
            ctx.UninterruptibleSleepFinish();
            return err;
        }
        if (FdLisa.Ok())
        {
            // Fall back to Sync since lisafs doesn't support SyncData yet.
            return FdLisa.Sync();
        }
        return Errno.NOERRNO;
    }
}

/// <summary>Host system calls the gofer client makes that Gvx.Interop does not wrap.</summary>
internal static class GoferHost
{
    private static readonly bool s_x64 = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64;
    private static readonly long s_nrDup3 = s_x64 ? 292 : 24;
    private static readonly long s_nrFdatasync = s_x64 ? 75 : 83;
    private static readonly long s_nrTee = s_x64 ? 276 : 77;

    public static Errno Dup3(int oldfd, int newfd, int flags) =>
        HostErrno.FromResult(Gvx.Interop.Posix.Syscall6(s_nrDup3, (ulong)oldfd, (ulong)newfd, (ulong)flags, 0, 0, 0));

    public static Errno Fdatasync(int fd) =>
        HostErrno.FromResult(Gvx.Interop.Posix.Syscall6(s_nrFdatasync, (ulong)fd, 0, 0, 0, 0, 0));

    public static Errno Tee(int rfd, int wfd, ulong len, uint flags, out long n)
    {
        long r = Gvx.Interop.Posix.Syscall6(s_nrTee, (ulong)rfd, (ulong)wfd, len, flags, 0, 0);
        n = r < 0 ? 0 : r;
        return HostErrno.FromResult(r);
    }

    /// <summary>statx(fd, "", AT_EMPTY_PATH, STATX_SIZE) and returns stx_size.</summary>
    public static Errno StatxSize(int fd, out ulong size)
    {
        Span<byte> buf = stackalloc byte[256];
        int r = Gvx.Interop.Posix.Statx(fd, "\0"u8, 0x1000 /* AT_EMPTY_PATH */, 0x200 /* STATX_SIZE */, buf);
        size = 0;
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        // struct statx: stx_size is at offset 40.
        size = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(buf[40..]);
        return Errno.NOERRNO;
    }
}
