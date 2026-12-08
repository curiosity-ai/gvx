// Port of pkg/sighandling: sighandling.go, sighandling_linux_unsafe.go, and
// sighandling_darwin.go.
//
// Go forwards signals with signal.Notify. The port uses
// PosixSignalRegistration with raw signal numbers. The .NET runtime owns the
// synchronous fault signals and the glibc real-time signals, so those are not
// forwarded (see divergences.md).

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sync;

namespace Gvx.Sighandling;

/// <summary>A Go error from pkg/sighandling that is not an errno.</summary>
public sealed class SighandlingException(string message) : InvalidOperationException(message);

/// <summary>Host signal helpers (Go: package sighandling).</summary>
public static class Sighandling
{
    // The number of normal (non-realtime) signals on Linux.
    private const int NumSignals = 32;

    private const int SIGILL = 4, SIGTRAP = 5, SIGABRT = 6, SIGBUS = 7, SIGFPE = 8, SIGKILL = 9, SIGSEGV = 11;
    private const int SIGPIPE = 13, SIGCHLD = 17, SIGSTOP = 19, SIGURG = 23;
    private const ulong SA_NOCLDSTOP = 1;
    private const int SI_KERNEL = 0x80;

    // struct sigaction as the kernel sees it: handler, flags, restorer, mask.
    private const int SigActionSize = 32;
    private const int SignalSetSize = 8;

    /// <summary>
    /// Reports whether StartSignalForwarding forwards sig. Go skips SIGURG,
    /// SIGPIPE, and SIGCHLD; the port also skips signals that the .NET runtime
    /// or the kernel reserve.
    /// </summary>
    public static bool IsForwarded(int sig) => sig switch
    {
        < 1 or > NumSignals + 1 => false,
        SIGURG or SIGPIPE or SIGCHLD => false,
        SIGKILL or SIGSTOP => false,
        SIGILL or SIGTRAP or SIGABRT or SIGBUS or SIGFPE or SIGSEGV => false,
        >= 32 => false,
        _ => true,
    };

    /// <summary>
    /// Passes incoming signals to handler on a dedicated thread, one call at
    /// a time, and suppresses their default action. Returns a callback that
    /// stops forwarding and waits until no further handler call can start.
    /// Like Go's per-signal channel of capacity 1, repeated signals of one
    /// number may coalesce.
    /// </summary>
    public static Action StartSignalForwarding(Action<int> handler)
    {
        var pending = new int[NumSignals + 2];
        var wake = new Notification();
        var regs = new List<PosixSignalRegistration>();
        bool stop = false;
        for (int sig = 1; sig <= NumSignals + 1; sig++)
        {
            if (!IsForwarded(sig))
            {
                continue;
            }
            int s = sig;
            try
            {
                regs.Add(PosixSignalRegistration.Create((PosixSignal)s, ctx =>
                {
                    ctx.Cancel = true;
                    Volatile.Write(ref pending[s], 1);
                    wake.Notify();
                }));
            }
            catch (Exception e) when (e is PlatformNotSupportedException or ArgumentOutOfRangeException or IOException)
            {
                // Go's signal.Notify ignores signals the host cannot deliver.
            }
        }
        var done = new ManualResetEventSlim(false);
        var thread = new Thread(() =>
        {
            while (true)
            {
                wake.Receive();
                if (Volatile.Read(ref stop))
                {
                    done.Set();
                    return;
                }
                for (int sig = 1; sig < pending.Length; sig++)
                {
                    if (Interlocked.Exchange(ref pending[sig], 0) != 0)
                    {
                        handler(sig);
                    }
                }
            }
        })
        { IsBackground = true, Name = "sighandling" };
        thread.Start();
        return () =>
        {
            foreach (PosixSignalRegistration r in regs)
            {
                r.Dispose();
            }
            Volatile.Write(ref stop, true);
            wake.Notify();
            done.Wait();
        };
    }

    /// <summary>Sets SA_NOCLDSTOP on the SIGCHLD action, so stopped children send no SIGCHLD.</summary>
    public static Errno IgnoreChildStop()
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new SighandlingException(OperatingSystem.IsMacOS() ? "IgnoreChildStop not supported on Darwin" : "IgnoreChildStop not supported");
        }
        Span<byte> sa = stackalloc byte[SigActionSize];
        sa.Clear();
        long r = Posix.RawSyscall6(Sysno.RtSigaction, SIGCHLD, default, sa, SignalSetSize);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        BinaryPrimitives.WriteUInt64LittleEndian(sa[8..], BinaryPrimitives.ReadUInt64LittleEndian(sa[8..]) | SA_NOCLDSTOP);
        r = Posix.RawSyscall6(Sysno.RtSigaction, SIGCHLD, sa, default, SignalSetSize);
        return HostErrno.FromResult(r);
    }

    /// <summary>
    /// Installs the native function at handler for sig, bypassing the .NET
    /// runtime, and returns the previous handler. Throws
    /// <see cref="SighandlingException"/> if sig has no previous handler.
    /// </summary>
    public static Errno ReplaceSignalHandler(int sig, ulong handler, out ulong previous)
    {
        previous = 0;
        if (!OperatingSystem.IsLinux())
        {
            throw new SighandlingException(OperatingSystem.IsMacOS() ? "ReplaceSignalHandler not supported on Darwin" : "ReplaceSignalHandler not supported");
        }
        Span<byte> sa = stackalloc byte[SigActionSize];
        sa.Clear();
        long r = Posix.RawSyscall6(Sysno.RtSigaction, (ulong)sig, default, sa, SignalSetSize);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        ulong old = BinaryPrimitives.ReadUInt64LittleEndian(sa);
        if (old == 0)
        {
            throw new SighandlingException($"previous handler for signal {sig:x} isn't set");
        }
        previous = old;
        BinaryPrimitives.WriteUInt64LittleEndian(sa, handler);
        r = Posix.RawSyscall6(Sysno.RtSigaction, (ulong)sig, sa, default, SignalSetSize);
        return HostErrno.FromResult(r);
    }

    /// <summary>
    /// Sends SIGKILL to the current process with a kernel siginfo through
    /// rt_tgsigqueueinfo, which works even for the init process of a PID
    /// namespace. Returns only on failure.
    /// </summary>
    public static Errno KillItself()
    {
        int pid = Environment.ProcessId;
        long tid = Posix.RawSyscall6(Sysno.Gettid, 0, 0, 0, 0, 0, 0);
        Span<byte> info = stackalloc byte[128];
        info.Clear();
        BinaryPrimitives.WriteInt32LittleEndian(info[8..], SI_KERNEL);
        long r = Posix.RawSyscall6(Sysno.RtTgsigqueueinfo, (ulong)pid, (ulong)tid, SIGKILL, info);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        throw new InvalidOperationException("unreachable");
    }

    /// <summary>Reads the current action of sig: handler and flags (Linux). For tests.</summary>
    internal static Errno GetAction(int sig, out ulong handler, out ulong flags)
    {
        Span<byte> sa = stackalloc byte[SigActionSize];
        sa.Clear();
        long r = Posix.RawSyscall6(Sysno.RtSigaction, (ulong)sig, default, sa, SignalSetSize);
        handler = BinaryPrimitives.ReadUInt64LittleEndian(sa);
        flags = BinaryPrimitives.ReadUInt64LittleEndian(sa[8..]);
        return HostErrno.FromResult(r);
    }
}
