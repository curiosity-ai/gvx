// Port of pkg/errors/linuxerr.
//
// Go returns *errors.Error values that wrap an errno and a message. The port
// returns the Errno enum directly: it is a 4-byte value, needs no allocation,
// and compares with ==. Errno.NOERRNO plays the role of a nil error.

namespace Gvx.Errors;

public static partial class LinuxErr
{
    /// <summary>
    /// Returns the linuxerr message for e ("bad address" for EFAULT).
    /// Returns "not a valid error" for values linuxerr does not define.
    /// </summary>
    public static string Message(this Errno e)
    {
        uint i = (uint)e;
        if (i < (uint)s_messages.Length && s_messages[i] is { } m)
        {
            return m;
        }
        return GoErr.MessageOf(e) ?? "not a valid error";
    }

    /// <summary>
    /// Returns Go's syscall.Errno text for e ("bad file descriptor" for
    /// EBADF), which os errors print. Other values give "errno N".
    /// </summary>
    public static string SyscallMessage(this Errno e)
    {
        uint i = (uint)e;
        return i < (uint)s_syscallMessages.Length ? s_syscallMessages[i] : "errno " + i.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>Reports whether e is a value that linuxerr defines.</summary>
    public static bool IsValid(this Errno e)
    {
        uint i = (uint)e;
        return i == 0 || (i < (uint)s_messages.Length && s_messages[i] is not null);
    }

    /// <summary>
    /// Port of ErrorFromUnix: maps a host errno to an Errno.
    /// Throws for values that linuxerr does not define, as Go panics.
    /// </summary>
    public static Errno FromUnix(int errno)
    {
        var e = (Errno)(uint)errno;
        if (!e.IsValid())
        {
            throw new InvalidOperationException($"invalid error requested with errno: {errno}");
        }
        return e;
    }

    /// <summary>Wraps a failing errno in an exception at an API boundary.</summary>
    public static LinuxErrorException ToException(this Errno e) => new(e);
}

/// <summary>
/// Exception form of an Errno. Use only at API boundaries (CLI, control
/// protocol); kernel paths return Errno values.
/// </summary>
public sealed class LinuxErrorException(Errno errno) : Exception(errno.Message())
{
    public Errno Errno { get; } = errno;
}
