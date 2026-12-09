// Port of the host reader of pkg/rand/rand_linux.go: getrandom(2), falling
// back to the library CSPRNG when the host kernel lacks the call.

using System.Security.Cryptography;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Host;

/// <summary>Installs getrandom(2) as the host source of <see cref="Gvx.Rand"/>.</summary>
public static class HostRandom
{
    private const long ENOSYS = 38;
    private const long EINTR = 4;

    private static int s_useGetrandom; // 0 unknown, 1 yes, -1 no

    /// <summary>
    /// Makes Rand read host randomness through getrandom(2) on Linux, as Go
    /// does. RandomNumberGenerator would initialize OpenSSL first, which
    /// costs milliseconds at start-up.
    /// </summary>
    public static void Install()
    {
        if (OperatingSystem.IsLinux())
        {
            Gvx.Rand.SetHostFill(Fill);
        }
    }

    private static void Fill(Span<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            if (Volatile.Read(ref s_useGetrandom) < 0)
            {
                RandomNumberGenerator.Fill(buffer);
                return;
            }
            long n = Posix.Getrandom(buffer);
            if (n == -ENOSYS)
            {
                Volatile.Write(ref s_useGetrandom, -1);
                continue;
            }
            if (n == -EINTR)
            {
                continue;
            }
            if (n < 0)
            {
                throw new IOException(HostErrno.FromResult(n).HostMessage());
            }
            Volatile.Write(ref s_useGetrandom, 1);
            buffer = buffer[(int)n..];
        }
    }
}
