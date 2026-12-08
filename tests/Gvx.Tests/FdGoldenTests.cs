// Differential tests for Gvx.Fd (Go: pkg/fd) against tests/golden/fd.

using Gvx.Errors;
using Gvx.Fd;
using Gvx.Interop;

namespace Gvx.Tests;

public sealed class FdGoldenTests
{
    [Fact]
    public void Script() => HostScript.Run("fd", "script.txt", adjustWant: (cmd, want) =>
        // Divergence: HostHandle.ReadAt and WriteAt report a closed handle as
        // EBADF with a zero count; Go returns its unexported closed error.
        cmd.StartsWith("hhreadat", StringComparison.Ordinal) || cmd.StartsWith("hhwriteat", StringComparison.Ordinal)
            ? want.Replace("0 closed", "0 9", StringComparison.Ordinal)
            : want);

    [Fact]
    public void StringAndNegative()
    {
        FD f = FD.New(-5);
        Assert.Equal(-1, f.FD);
        Assert.Equal("FD: -1", f.ToString());
        Assert.Equal("FD: 7", new ReadWriter(7).ToString());
    }

    [Fact]
    public void PipeReadWriteDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() || OperatingSystem.IsMacOS(), "POSIX pipe");
        Assert.Equal(0, Posix.Pipe2(0, out int r, out int w));
        using FD rf = FD.New(r);
        using FD wf = FD.New(w);
        byte[] buf = new byte[64];
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                if (wf.Write(buf, out long n) != Errno.NOERRNO || n != 64 || rf.Read(buf, out n) != Errno.NOERRNO || n != 64)
                {
                    throw new InvalidOperationException();
                }
            }
        });
        Assert.Equal(0, bytes);
    }
}
