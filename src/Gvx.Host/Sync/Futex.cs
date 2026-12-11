// Port of pkg/sync/futex_xplat.go, futex_linux_xplat.go, futex_windows.go,
// and futex_darwin.go: wait and wake on a 32-bit word in host memory.
//
// Go takes a *uint32 on its non-moving heap. The port takes the host address
// of the word, which the caller keeps pinned (a mapping, native memory, or a
// pinned array) for as long as any thread waits on it.

using System.Diagnostics;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Sync;

/// <summary>Futex wait and wake on every host (Go: sync.FutexWait, FutexWake, FutexWakeAll).</summary>
public static class Futex
{
    /// <summary>Reports that the word did not equal the expected value (Go: ErrFutexAgain, syscall.EAGAIN).</summary>
    public static readonly GoError ErrFutexAgain = new("resource temporarily unavailable");

    /// <summary>Reports that FutexWait exceeded its timeout (Go: ErrFutexTimedOut, syscall.ETIMEDOUT).</summary>
    public static readonly GoError ErrFutexTimedOut = new(OperatingSystem.IsMacOS() ? "operation timed out" : "connection timed out");

    private static readonly GoError s_errNilFutexAddr = new("futex address is nil");

    private const int MaxFutexWake = int.MaxValue;

    // Darwin __ulock operations and errno values.
    private const uint UlCompareAndWait = 1;
    private const uint UlfWakeAll = 0x100;
    private const long MaxUlockTimeoutMicros = (1L << 32) - 1;
    private const int DarwinENOENT = 2;
    private const int DarwinEINTR = 4;
    private const int DarwinETIMEDOUT = 60;

    // Windows WaitOnAddress.
    private const uint Infinite = 0xFFFFFFFF;
    private const uint MaxWaitMillis = Infinite - 1;
    private const int ErrorTimeout = 1460;

    /// <summary>
    /// Blocks while the word at addr holds val, until a wake, a timeout (in
    /// nanoseconds; negative means none), or a spurious return that the host
    /// allows. Returns null, <see cref="ErrFutexAgain"/>, <see cref="ErrFutexTimedOut"/>,
    /// or another error.
    /// </summary>
    public static GoError? Wait(nint addr, uint val, long timeoutNs)
    {
        if (addr == 0)
        {
            return s_errNilFutexAddr;
        }
        if (OperatingSystem.IsWindows())
        {
            return WaitWindows(addr, val, timeoutNs);
        }
        if (OperatingSystem.IsMacOS())
        {
            return WaitDarwin(addr, val, timeoutNs);
        }
        if (OperatingSystem.IsLinux())
        {
            return WaitLinux(addr, val, timeoutNs);
        }
        throw new PlatformNotSupportedException("sync.FutexWait");
    }

    /// <summary>Wakes up to count waiters on addr and returns how many the host reported.</summary>
    public static long Wake(nint addr, long count)
    {
        if (addr == 0 || count <= 0)
        {
            return 0;
        }
        if (OperatingSystem.IsWindows())
        {
            long n = FutexWaiters.IssueWake(addr, count);
            for (long i = 0; i < n; i++)
            {
                FutexHost.WakeByAddressSingle(addr);
            }
            return n;
        }
        if (OperatingSystem.IsMacOS())
        {
            long woken = 0;
            while (woken < count)
            {
                int e = FutexHost.UlockWake(UlCompareAndWait, addr);
                if (e == -DarwinENOENT)
                {
                    break;
                }
                if (e < 0)
                {
                    throw WakePanic("__ulock_wake", addr, -e);
                }
                woken++;
            }
            return woken;
        }
        if (OperatingSystem.IsLinux())
        {
            long r = FutexHost.WakePrivate(addr, (int)Math.Min(count, MaxFutexWake));
            if (r < 0)
            {
                throw WakePanic("futex wake", addr, (int)-r);
            }
            return r;
        }
        throw new PlatformNotSupportedException("sync.FutexWake");
    }

    /// <summary>Wakes every waiter on addr (Go: FutexWakeAll).</summary>
    public static long WakeAll(nint addr)
    {
        if (addr == 0)
        {
            return 0;
        }
        if (OperatingSystem.IsWindows())
        {
            long n = FutexWaiters.IssueWake(addr, long.MaxValue);
            if (n > 0)
            {
                FutexHost.WakeByAddressAll(addr);
            }
            return n;
        }
        if (OperatingSystem.IsMacOS())
        {
            int e = FutexHost.UlockWake(UlCompareAndWait | UlfWakeAll, addr);
            return e switch
            {
                >= 0 => 1,
                -DarwinENOENT => 0,
                _ => throw WakePanic("__ulock_wake", addr, -e, ", ULF_WAKE_ALL"),
            };
        }
        return Wake(addr, MaxFutexWake);
    }

    [SupportedOSPlatform("linux")]
    private static GoError? WaitLinux(nint addr, uint val, long timeoutNs)
    {
        long deadline = timeoutNs >= 0 ? Now() + timeoutNs : 0;
        long rel = timeoutNs;
        while (true)
        {
            int e = FutexHost.WaitPrivate(addr, val, rel);
            switch ((Errno)e)
            {
                case Errno.NOERRNO:
                    return null;
                case Errno.EAGAIN:
                    return ErrFutexAgain;
                case Errno.ETIMEDOUT:
                    return ErrFutexTimedOut;
                case Errno.EINTR:
                    // A signal handler ended a timed FUTEX_WAIT; park again for the time left.
                    if (timeoutNs >= 0)
                    {
                        rel = deadline - Now();
                        if (rel <= 0)
                        {
                            return ErrFutexTimedOut;
                        }
                    }
                    break;
                default:
                    return Wrap("futex wait: ", ((Errno)e).HostMessage());
            }
        }
    }

    [SupportedOSPlatform("macos")]
    private static GoError? WaitDarwin(nint addr, uint val, long timeoutNs)
    {
        if (Volatile.Read(ref HostMemory.Ref<uint>(addr)) != val)
        {
            return ErrFutexAgain;
        }
        long deadline = timeoutNs >= 0 ? Now() + timeoutNs : 0;
        while (true)
        {
            // A timeout of zero microseconds means "no timeout" to __ulock_wait,
            // so a bounded wait always passes at least one microsecond.
            uint micros = 0;
            if (timeoutNs >= 0)
            {
                long remaining = deadline - Now();
                if (remaining <= 0)
                {
                    return ErrFutexTimedOut;
                }
                micros = (uint)Math.Min((remaining + 999) / 1000, MaxUlockTimeoutMicros);
            }
            int e = FutexHost.UlockWait(UlCompareAndWait, addr, val, micros);
            if (e >= 0)
            {
                return null;
            }
            if (e is -DarwinETIMEDOUT or -DarwinEINTR)
            {
                // ETIMEDOUT also fires for a clamped chunk of a very long wait.
                continue;
            }
            return Wrap("__ulock_wait: ", HostErrno.FromDarwin(-e).HostMessage());
        }
    }

    [SupportedOSPlatform("windows")]
    private static GoError? WaitWindows(nint addr, uint val, long timeoutNs)
    {
        if (Volatile.Read(ref HostMemory.Ref<uint>(addr)) != val)
        {
            return ErrFutexAgain;
        }
        // The waiter registers before it calls WaitOnAddress. A waker that stored a new
        // value before FutexWake either sees the registration or WaitOnAddress sees the new value.
        FutexWaiters.Register(addr);
        try
        {
            long deadline = timeoutNs >= 0 ? Now() + timeoutNs : 0;
            while (true)
            {
                uint millis = Infinite;
                if (timeoutNs >= 0)
                {
                    long remaining = deadline - Now();
                    if (remaining <= 0)
                    {
                        return ErrFutexTimedOut;
                    }
                    millis = (uint)Math.Min((remaining + 999_999) / 1_000_000, MaxWaitMillis);
                }
                int e = FutexHost.WaitOnAddress(addr, val, millis);
                if (e == 0)
                {
                    // WaitOnAddress also returns when a wake for another word in the
                    // same kernel hash bucket released this thread.
                    if (Volatile.Read(ref HostMemory.Ref<uint>(addr)) != val || FutexWaiters.ClaimWake(addr))
                    {
                        return null;
                    }
                    continue;
                }
                if (e != ErrorTimeout)
                {
                    return Wrap("WaitOnAddress: ", Win32.ErrorText((uint)e));
                }
                // ERROR_TIMEOUT also marks a clamped chunk of a very long wait.
            }
        }
        finally
        {
            FutexWaiters.Unregister(addr);
        }
    }

    /// <summary>Monotonic nanoseconds.</summary>
    private static long Now() => (long)((Int128)Stopwatch.GetTimestamp() * 1_000_000_000 / Stopwatch.Frequency);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static GoError Wrap(string prefix, string message) => new(prefix + message, new GoError(message));

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static InvalidOperationException WakePanic(string what, nint addr, int errno, string extra = "") =>
        new($"{what}(0x{((ulong)addr).ToString("x", CultureInfo.InvariantCulture)}{extra}): {HostErrno.FromHost(errno).HostMessage()}");
}

/// <summary>
/// The Windows waiter bookkeeping of futex_windows.go. WaitOnAddress returns
/// spuriously when a wake for another word shares its kernel hash bucket, so
/// wakes are counted per address and each waiter claims one.
/// </summary>
internal static class FutexWaiters
{
    private const int Shards = 64;

    private sealed class Word
    {
        // Threads parked on the address.
        public long Waiters;

        // Wake-ups that Wake and WakeAll issued and no waiter has used yet.
        public long Wakes;
    }

    private sealed class Shard
    {
        public readonly Lock Mu = new();
        public readonly Dictionary<nint, Word> Words = [];
    }

    private static readonly Shard[] s_shards = CreateShards();

    private static Shard[] CreateShards()
    {
        var s = new Shard[Shards];
        for (int i = 0; i < s.Length; i++)
        {
            s[i] = new Shard();
        }
        return s;
    }

    private static Shard ShardOf(nint addr) => s_shards[(int)(((ulong)addr >> 2) % Shards)];

    internal static void Register(nint addr)
    {
        Shard s = ShardOf(addr);
        lock (s.Mu)
        {
            if (!s.Words.TryGetValue(addr, out Word? w))
            {
                s.Words[addr] = w = new Word();
            }
            w.Waiters++;
        }
    }

    internal static void Unregister(nint addr)
    {
        Shard s = ShardOf(addr);
        lock (s.Mu)
        {
            if (!s.Words.TryGetValue(addr, out Word? w))
            {
                return;
            }
            w.Waiters--;
            if (w.Waiters <= 0)
            {
                s.Words.Remove(addr);
                return;
            }
            w.Wakes = Math.Min(w.Wakes, w.Waiters);
        }
    }

    internal static bool ClaimWake(nint addr)
    {
        Shard s = ShardOf(addr);
        lock (s.Mu)
        {
            if (!s.Words.TryGetValue(addr, out Word? w) || w.Wakes == 0)
            {
                return false;
            }
            w.Wakes--;
            return true;
        }
    }

    internal static long IssueWake(nint addr, long count)
    {
        Shard s = ShardOf(addr);
        lock (s.Mu)
        {
            if (!s.Words.TryGetValue(addr, out Word? w))
            {
                return 0;
            }
            long n = Math.Min(count, w.Waiters);
            w.Wakes = Math.Min(w.Wakes + n, w.Waiters);
            return n;
        }
    }

    /// <summary>The waiter and wake counts of addr, for tests.</summary>
    internal static (long Waiters, long Wakes) State(nint addr)
    {
        Shard s = ShardOf(addr);
        lock (s.Mu)
        {
            return s.Words.TryGetValue(addr, out Word? w) ? (w.Waiters, w.Wakes) : (0, 0);
        }
    }
}
