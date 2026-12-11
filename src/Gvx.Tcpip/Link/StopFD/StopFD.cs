// Port of pkg/tcpip/link/stopfd/stopfd.go.

using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Tcpip.Link.StopFD;

/// <summary>An eventfd that wakes up readers to stop them (stopfd.StopFD).</summary>
public struct StopFD
{
    /// <summary>The eventfd, or -1 (EFD).</summary>
    public int EFD;

    private const int EfdNonblock = 0x800;

    /// <summary>Creates a non-blocking eventfd (New). Throws with Go's message when the host has no eventfd.</summary>
    public static StopFD New()
    {
        int efd = OperatingSystem.IsLinux() || OperatingSystem.IsAndroid() ? Posix.Eventfd(0, EfdNonblock) : -38;
        if (efd < 0)
        {
            throw new IOException($"failed to create eventfd: {((Errno)(uint)(-efd)).Message()}");
        }
        return new StopFD { EFD = efd };
    }

    /// <summary>Signals the eventfd. Throws (Go panics) when the write fails (Stop).</summary>
    public readonly void Stop()
    {
        if (EFD < 0)
        {
            return;
        }
        ReadOnlySpan<byte> increment = [1, 0, 0, 0, 0, 0, 0, 0];
        long n = Posix.Write(EFD, increment);
        if (n != increment.Length)
        {
            throw new InvalidOperationException($"write(EFD) = ({Math.Max(n, -1)}, {(n < 0 ? ((Errno)(uint)(-n)).Message() : "<nil>")}), want ({increment.Length}, nil)");
        }
    }

    /// <summary>Closes the eventfd (Close).</summary>
    public void Close()
    {
        if (EFD < 0)
        {
            return;
        }
        _ = Posix.Close(EFD);
        EFD = -1;
    }
}
