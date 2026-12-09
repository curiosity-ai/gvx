// Port of pkg/gvx/tty_linux.go, tty_darwin.go, tty_windows.go, and
// tty_export.go: the host terminal of a sandbox (raw mode, size, resize
// notification, and on macOS the terminal path that the Seatbelt profile
// allows). Each host keeps its calls behind a seam, so the tests replay the
// Go files over the same scripted terminals (golden gvxhost).

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Linux = Gvx.Abi.Linux;

namespace Gvx.Sdk;

/// <summary>The host terminal calls of one host OS (Go: the tty_GOOS.go functions).</summary>
internal abstract class HostTerminal
{
    /// <summary>The terminal of this host.</summary>
    public static readonly HostTerminal Current = Select();

    private static HostTerminal Select()
    {
        if (OperatingSystem.IsWindows())
        {
            return new WindowsHostTerminal(WindowsConsoleHost.Instance);
        }
        if (OperatingSystem.IsMacOS())
        {
            return new DarwinHostTerminal(DarwinTermiosHost.Instance);
        }
        return new LinuxHostTerminal();
    }

    /// <summary>
    /// The descriptor or handle under stream (Go: the *os.File type
    /// assertion): an open FileStream, or null.
    /// </summary>
    internal static long? Handle(object? stream)
    {
        if (stream is FileStream fs && !fs.SafeFileHandle.IsInvalid && !fs.SafeFileHandle.IsClosed)
        {
            return (long)fs.SafeFileHandle.DangerousGetHandle();
        }
        return null;
    }

    /// <summary>Go: isHostTerminal.</summary>
    public abstract bool IsTerminal(object? stream);

    /// <summary>Go: hostTerminalPath.</summary>
    public virtual string Path(object? input, object? output) => "";

    /// <summary>Go: hostTerminalSize.</summary>
    public abstract (ushort Rows, ushort Cols, bool Ok) Size(object? input, object? output);

    /// <summary>Go: enterHostRawMode.</summary>
    public abstract (Action Restore, bool Active) EnterRaw(object? input, object? output);

    /// <summary>Go: watchHostWinch; the returned function stops the watch.</summary>
    public abstract Action WatchWinch(object? input, object? output, Action<ushort, ushort> onResize);

    // Go: watchHostWinch of tty_linux.go and tty_darwin.go, over SIGWINCH.
    protected Action WatchSigwinch(object? input, object? output, Action<ushort, ushort> onResize)
    {
        if (!IsTerminal(input) && !IsTerminal(output))
        {
            return static () => { };
        }
        if (OperatingSystem.IsWindows())
        {
            return static () => { };
        }
        PosixSignalRegistration reg = PosixSignalRegistration.Create(PosixSignal.SIGWINCH, _ =>
        {
            (ushort rows, ushort cols, bool ok) = Size(input, output);
            if (ok)
            {
                onResize(rows, cols);
            }
        });
        return reg.Dispose;
    }
}

/// <summary>Go: tty_linux.go (TCGETS and TCSETS on the kernel termios).</summary>
internal sealed class LinuxHostTerminal : HostTerminal
{
    // The termios layout of the TCGETS ioctl: four flag words, the line
    // discipline, and NCCS control characters.
    private const int KernelTermiosBytes = 36;
    private const ulong IoctlTCGETS = 0x5401;
    private const ulong IoctlTCSETS = 0x5402;
    private const ulong IoctlTIOCGWINSZ = 0x5413;

    public override bool IsTerminal(object? stream)
    {
        if (Handle(stream) is not long fd)
        {
            return false;
        }
        Span<byte> t = stackalloc byte[KernelTermiosBytes];
        return Posix.Ioctl((int)fd, IoctlTCGETS, t) >= 0;
    }

    public override (ushort Rows, ushort Cols, bool Ok) Size(object? input, object? output)
    {
        Span<byte> ws = stackalloc byte[8];
        foreach (object? s in (object?[])[output, input])
        {
            if (Handle(s) is not long fd)
            {
                continue;
            }
            if (Posix.Ioctl((int)fd, IoctlTIOCGWINSZ, ws) >= 0)
            {
                ushort rows = BinaryPrimitives.ReadUInt16LittleEndian(ws);
                ushort cols = BinaryPrimitives.ReadUInt16LittleEndian(ws[2..]);
                if (rows > 0 && cols > 0)
                {
                    return (rows, cols, true);
                }
            }
        }
        return (0, 0, false);
    }

    public override (Action Restore, bool Active) EnterRaw(object? input, object? output)
    {
        if (Handle(input) is not long l)
        {
            return (static () => { }, false);
        }
        int fd = (int)l;
        byte[] orig = new byte[KernelTermiosBytes];
        if (Posix.Ioctl(fd, IoctlTCGETS, orig) < 0)
        {
            return (static () => { }, false);
        }
        byte[] raw = (byte[])orig.Clone();
        Span<byte> r = raw;
        uint iflag = BinaryPrimitives.ReadUInt32LittleEndian(r);
        uint oflag = BinaryPrimitives.ReadUInt32LittleEndian(r[4..]);
        uint cflag = BinaryPrimitives.ReadUInt32LittleEndian(r[8..]);
        uint lflag = BinaryPrimitives.ReadUInt32LittleEndian(r[12..]);
        iflag &= ~(uint)(Linux.IGNBRK | Linux.BRKINT | Linux.PARMRK | Linux.ISTRIP | Linux.INLCR | Linux.IGNCR | Linux.ICRNL | Linux.IXON);
        oflag &= ~(uint)Linux.OPOST;
        lflag &= ~(uint)(Linux.ECHO | Linux.ECHONL | Linux.ICANON | Linux.ISIG | Linux.IEXTEN);
        cflag &= ~(uint)(Linux.CSIZE | Linux.PARENB);
        cflag |= Linux.CS8;
        BinaryPrimitives.WriteUInt32LittleEndian(r, iflag);
        BinaryPrimitives.WriteUInt32LittleEndian(r[4..], oflag);
        BinaryPrimitives.WriteUInt32LittleEndian(r[8..], cflag);
        BinaryPrimitives.WriteUInt32LittleEndian(r[12..], lflag);
        r[17 + Linux.VMIN] = 1;
        r[17 + Linux.VTIME] = 0;
        if (Posix.Ioctl(fd, IoctlTCSETS, raw) < 0)
        {
            return (static () => { }, false);
        }
        return (() => Posix.Ioctl(fd, IoctlTCSETS, orig), true);
    }

    public override Action WatchWinch(object? input, object? output, Action<ushort, ushort> onResize) =>
        WatchSigwinch(input, output, onResize);
}

/// <summary>
/// The termios calls of macOS (Go: the unix calls of tty_darwin.go). Each
/// returns 0 or the host errno.
/// </summary>
internal interface IDarwinTermiosHost
{
    int GetTermios(long fd, ulong req, Span<byte> termios);

    int SetTermios(long fd, ulong req, ReadOnlySpan<byte> termios);

    int GetWinsize(long fd, ulong req, Span<byte> winsize);

    /// <summary>fcntl(fd, cmd, buf), with cmd F_GETPATH.</summary>
    int Fcntl(long fd, int cmd, Span<byte> buf);
}

/// <summary>The libSystem termios calls of the macOS host.</summary>
internal sealed class DarwinTermiosHost : IDarwinTermiosHost
{
    public static readonly DarwinTermiosHost Instance = new();

    private static int Err(int r) => r < 0 ? -r : 0;

    public int GetTermios(long fd, ulong req, Span<byte> termios) => Err(Posix.Ioctl((int)fd, req, termios));

    public int SetTermios(long fd, ulong req, ReadOnlySpan<byte> termios)
    {
        Span<byte> t = stackalloc byte[termios.Length];
        termios.CopyTo(t);
        return Err(Posix.Ioctl((int)fd, req, t));
    }

    public int GetWinsize(long fd, ulong req, Span<byte> winsize) => Err(Posix.Ioctl((int)fd, req, winsize));

    public int Fcntl(long fd, int cmd, Span<byte> buf) => Err(Posix.FcntlBuffer((int)fd, cmd, buf));
}

/// <summary>Go: tty_darwin.go (TIOCGETA and TIOCSETA on the 8-byte tcflag_t termios).</summary>
internal sealed class DarwinHostTerminal(IDarwinTermiosHost host) : HostTerminal
{
    // struct termios of internal/xsys/unix for darwin (golden gvxhost hostabi.txt).
    internal const int TermiosSize = 72;
    internal const int CcOffset = 32;
    internal const ulong TIOCGETA = 0x40487413;
    internal const ulong TIOCSETA = 0x80487414;
    internal const ulong TIOCGWINSZ = 0x40087468;
    internal const int F_GETPATH = 50;
    internal const int PathMax = 1024;
    internal const ulong IGNBRK = 0x1;
    internal const ulong BRKINT = 0x2;
    internal const ulong PARMRK = 0x8;
    internal const ulong ISTRIP = 0x20;
    internal const ulong INLCR = 0x40;
    internal const ulong IGNCR = 0x80;
    internal const ulong ICRNL = 0x100;
    internal const ulong IXON = 0x200;
    internal const ulong OPOST = 0x1;
    internal const ulong ECHO = 0x8;
    internal const ulong ECHONL = 0x10;
    internal const ulong ICANON = 0x100;
    internal const ulong ISIG = 0x80;
    internal const ulong IEXTEN = 0x400;
    internal const ulong CSIZE = 0x300;
    internal const ulong PARENB = 0x1000;
    internal const ulong CS8 = 0x300;
    internal const int VMIN = 16;
    internal const int VTIME = 17;

    public override bool IsTerminal(object? stream)
    {
        if (Handle(stream) is not long fd)
        {
            return false;
        }
        Span<byte> t = stackalloc byte[TermiosSize];
        return host.GetTermios(fd, TIOCGETA, t) == 0;
    }

    public override string Path(object? input, object? output)
    {
        byte[] buf = new byte[PathMax];
        foreach (object? s in (object?[])[input, output])
        {
            if (Handle(s) is not long fd || !IsTerminal(s))
            {
                continue;
            }
            Array.Clear(buf);
            if (host.Fcntl(fd, F_GETPATH, buf) != 0)
            {
                continue;
            }
            int n = Array.IndexOf(buf, (byte)0);
            string p = System.Text.Encoding.UTF8.GetString(buf, 0, n < 0 ? buf.Length : n);
            if (p.Length == 0)
            {
                continue;
            }
            if (HostFiles.EvalSymlinks(p, out string resolved) && resolved.Length != 0)
            {
                return resolved;
            }
            return p;
        }
        return "";
    }

    public override (ushort Rows, ushort Cols, bool Ok) Size(object? input, object? output)
    {
        Span<byte> ws = stackalloc byte[8];
        foreach (object? s in (object?[])[output, input])
        {
            if (Handle(s) is not long fd)
            {
                continue;
            }
            if (host.GetWinsize(fd, TIOCGWINSZ, ws) == 0)
            {
                ushort rows = BinaryPrimitives.ReadUInt16LittleEndian(ws);
                ushort cols = BinaryPrimitives.ReadUInt16LittleEndian(ws[2..]);
                if (rows > 0 && cols > 0)
                {
                    return (rows, cols, true);
                }
            }
        }
        return (0, 0, false);
    }

    /// <summary>The raw mode settings of tty_darwin.go applied to a termios record.</summary>
    internal static void MakeRaw(Span<byte> t)
    {
        ulong iflag = BinaryPrimitives.ReadUInt64LittleEndian(t);
        ulong oflag = BinaryPrimitives.ReadUInt64LittleEndian(t[8..]);
        ulong cflag = BinaryPrimitives.ReadUInt64LittleEndian(t[16..]);
        ulong lflag = BinaryPrimitives.ReadUInt64LittleEndian(t[24..]);
        iflag &= ~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
        oflag &= ~OPOST;
        lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
        cflag &= ~(CSIZE | PARENB);
        cflag |= CS8;
        BinaryPrimitives.WriteUInt64LittleEndian(t, iflag);
        BinaryPrimitives.WriteUInt64LittleEndian(t[8..], oflag);
        BinaryPrimitives.WriteUInt64LittleEndian(t[16..], cflag);
        BinaryPrimitives.WriteUInt64LittleEndian(t[24..], lflag);
        t[CcOffset + VMIN] = 1;
        t[CcOffset + VTIME] = 0;
    }

    public override (Action Restore, bool Active) EnterRaw(object? input, object? output)
    {
        if (Handle(input) is not long fd)
        {
            return (static () => { }, false);
        }
        byte[] orig = new byte[TermiosSize];
        if (host.GetTermios(fd, TIOCGETA, orig) != 0)
        {
            return (static () => { }, false);
        }
        byte[] raw = (byte[])orig.Clone();
        MakeRaw(raw);
        if (host.SetTermios(fd, TIOCSETA, raw) != 0)
        {
            return (static () => { }, false);
        }
        return (() => host.SetTermios(fd, TIOCSETA, orig), true);
    }

    public override Action WatchWinch(object? input, object? output, Action<ushort, ushort> onResize) =>
        WatchSigwinch(input, output, onResize);
}

/// <summary>
/// The console calls of Windows (Go: the windows calls of tty_windows.go).
/// Each returns 0 or the Win32 error code.
/// </summary>
internal interface IConsoleHost
{
    int GetMode(long handle, out uint mode);

    int SetMode(long handle, uint mode);

    /// <summary>GetConsoleScreenBufferInfo: the srWindow rectangle.</summary>
    int GetWindow(long handle, out short left, out short top, out short right, out short bottom);
}

/// <summary>The kernel32 console calls of the Windows host.</summary>
internal sealed class WindowsConsoleHost : IConsoleHost
{
    public static readonly WindowsConsoleHost Instance = new();

    public int GetMode(long handle, out uint mode)
    {
        if (!OperatingSystem.IsWindows())
        {
            mode = 0;
            return 1;
        }
        return Win32Gvx.GetConsoleMode((nint)handle, out mode);
    }

    public int SetMode(long handle, uint mode) =>
        OperatingSystem.IsWindows() ? Win32Gvx.SetConsoleMode((nint)handle, mode) : 1;

    public int GetWindow(long handle, out short left, out short top, out short right, out short bottom)
    {
        if (!OperatingSystem.IsWindows())
        {
            left = top = right = bottom = 0;
            return 1;
        }
        return Win32Gvx.GetConsoleWindow((nint)handle, out left, out top, out right, out bottom);
    }
}

/// <summary>Go: tty_windows.go (console modes, and a size poll every 250 ms).</summary>
internal sealed class WindowsHostTerminal(IConsoleHost host) : HostTerminal
{
    // golang.org/x/sys/windows (golden gvxhost hostabi.txt).
    internal const uint ENABLE_PROCESSED_INPUT = 0x1;
    internal const uint ENABLE_LINE_INPUT = 0x2;
    internal const uint ENABLE_ECHO_INPUT = 0x4;
    internal const uint ENABLE_VIRTUAL_TERMINAL_INPUT = 0x200;
    internal const uint ENABLE_PROCESSED_OUTPUT = 0x1;
    internal const uint ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x4;

    /// <summary>The poll period of WatchWinch.</summary>
    internal static readonly TimeSpan WinchPoll = TimeSpan.FromMilliseconds(250);

    public override bool IsTerminal(object? stream) =>
        Handle(stream) is long h && host.GetMode(h, out _) == 0;

    public override (ushort Rows, ushort Cols, bool Ok) Size(object? input, object? output)
    {
        foreach (object? s in (object?[])[output, input])
        {
            if (Handle(s) is not long h)
            {
                continue;
            }
            if (host.GetWindow(h, out short left, out short top, out short right, out short bottom) != 0)
            {
                continue;
            }
            // Go computes in int16 and wraps.
            short w = (short)(right - left + 1);
            short hgt = (short)(bottom - top + 1);
            if (w > 0 && hgt > 0)
            {
                return ((ushort)hgt, (ushort)w, true);
            }
        }
        return (0, 0, false);
    }

    public override (Action Restore, bool Active) EnterRaw(object? input, object? output)
    {
        if (Handle(input) is not long inHandle)
        {
            return (static () => { }, false);
        }
        if (host.GetMode(inHandle, out uint origIn) != 0)
        {
            return (static () => { }, false);
        }
        uint rawIn = origIn & ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
        rawIn |= ENABLE_VIRTUAL_TERMINAL_INPUT;
        if (host.SetMode(inHandle, rawIn) != 0)
        {
            return (static () => { }, false);
        }
        long outHandle = 0;
        uint origOut = 0;
        bool restoreOut = false;
        if (Handle(output) is long h && host.GetMode(h, out origOut) == 0)
        {
            uint rawOut = origOut | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING;
            if (host.SetMode(h, rawOut) == 0)
            {
                outHandle = h;
                restoreOut = true;
            }
        }
        return (() =>
        {
            _ = host.SetMode(inHandle, origIn);
            if (restoreOut)
            {
                _ = host.SetMode(outHandle, origOut);
            }
        }, true);
    }

    public override Action WatchWinch(object? input, object? output, Action<ushort, ushort> onResize)
    {
        (ushort lastRows, ushort lastCols, bool ok) = Size(input, output);
        if (!ok)
        {
            return static () => { };
        }
        var gate = new Lock();
        bool stopped = false;
        Timer? timer = null;
        timer = new Timer(_ =>
        {
            lock (gate)
            {
                if (stopped)
                {
                    return;
                }
                (ushort rows, ushort cols, bool ok2) = Size(input, output);
                if (ok2 && (rows != lastRows || cols != lastCols))
                {
                    lastRows = rows;
                    lastCols = cols;
                    onResize(rows, cols);
                }
            }
        }, null, WinchPoll, WinchPoll);
        return () =>
        {
            lock (gate)
            {
                stopped = true;
            }
            timer.Dispose();
        };
    }
}

public static partial class GvxSdk
{
    /// <summary>Reports whether stream is an interactive host terminal (Go: IsHostTerminal).</summary>
    public static bool IsHostTerminalStream(object? stream) => HostTerminal.Current.IsTerminal(stream);

    // Go: isHostTerminal.
    internal static bool IsHostTerminal(object? stream) => HostTerminal.Current.IsTerminal(stream);

    // Go: hostTerminalPath.
    internal static string HostTerminalPath(object? input, object? output) => HostTerminal.Current.Path(input, output);

    /// <summary>The rows and columns of a host terminal (Go: hostTerminalSize).</summary>
    internal static (ushort Rows, ushort Cols, bool Ok) HostTerminalSize(object? input, object? output) =>
        HostTerminal.Current.Size(input, output);

    /// <summary>
    /// Switches the host terminal to raw mode and returns the restore function
    /// and whether raw mode is on (Go: enterHostRawMode).
    /// </summary>
    internal static (Action Restore, bool Active) EnterHostRawMode(object? input, object? output) =>
        HostTerminal.Current.EnterRaw(input, output);

    /// <summary>
    /// Calls onResize when the host terminal size changes, until the returned
    /// function runs (Go: watchHostWinch).
    /// </summary>
    internal static Action WatchHostWinch(object? input, object? output, Action<ushort, ushort> onResize) =>
        HostTerminal.Current.WatchWinch(input, output, onResize);
}
