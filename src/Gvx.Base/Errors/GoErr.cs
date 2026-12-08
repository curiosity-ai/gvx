// Go sentinel errors that are not Linux errnos (io.EOF and friends).
//
// Kernel paths return Errno. Go code there also returns a few non-errno
// sentinels, mostly io.EOF. They get Errno values above 0xFFFF so they fit
// the same return type, compare with ==, and never collide with Linux errnos.

namespace Gvx.Errors;

/// <summary>Go sentinel errors encoded as <see cref="Errno"/> values.</summary>
public static class GoErr
{
    /// <summary>The first sentinel value.</summary>
    public const uint Base = 0x10000;

    /// <summary>io.EOF.</summary>
    public const Errno EOF = (Errno)(Base + 1);

    /// <summary>io.ErrUnexpectedEOF.</summary>
    public const Errno UnexpectedEOF = (Errno)(Base + 2);

    /// <summary>io.ErrShortWrite.</summary>
    public const Errno ShortWrite = (Errno)(Base + 3);

    /// <summary>safemem.ErrEndOfBlockSeq.</summary>
    public const Errno EndOfBlockSeq = (Errno)(Base + 4);

    /// <summary>usermem.ErrEndOfIOSequence.</summary>
    public const Errno EndOfIOSequence = (Errno)(Base + 5);

    /// <summary>secio.ErrReachedLimit.</summary>
    public const Errno ReachedLimit = (Errno)(Base + 6);

    /// <summary>memmap.BufferedIOFallbackErr.</summary>
    public const Errno BufferedIOFallback = (Errno)(Base + 7);

    private static readonly string[] s_messages =
    [
        "", "EOF", "unexpected EOF", "short write", "write beyond end of BlockSeq", "write beyond end of IOSequence",
        "reached limit",
        "memmap.File.MapInternal() is unsupported, fall back to buffered R/W for internally-mapped I/O",
    ];

    /// <summary>Reports whether e is a Go sentinel rather than a Linux errno.</summary>
    public static bool IsSentinel(this Errno e) => (uint)e > Base;

    internal static string? MessageOf(Errno e)
    {
        uint i = (uint)e - Base;
        return (uint)e > Base && i < (uint)s_messages.Length ? s_messages[i] : null;
    }
}
