// Port of pkg/sentry/platform/systrap/context_queue.go and
// context_queue_unsafe.go. The queue lives in memory that the Sentry shares
// with the stub threads; the layout must stay byte-identical to
// context_queue in sysmsg/sysmsg_lib.c.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Interop;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>The ring buffer of a context queue.</summary>
[InlineArray((int)ContextQueue.MaxEntries)]
internal struct ContextRing
{
    private ulong _e0;
}

/// <summary>
/// The shared control words and ring buffer (Go: contextQueue). Words are
/// grouped by writer, one cache line each, to avoid false sharing.
/// </summary>
[StructLayout(LayoutKind.Explicit)]
internal struct ContextQueueData
{
    /// <summary>The index for new contexts; written only by the Sentry.</summary>
    [FieldOffset(0)] public uint End;

    /// <summary>The index for taking contexts; written only by stub threads.</summary>
    [FieldOffset(64)] public uint Start;

    /// <summary>Set by the Sentry to make stub threads sleep instead of spinning.</summary>
    [FieldOffset(128)] public uint FastPathDisabled;

    /// <summary>The number of awake contexts.</summary>
    [FieldOffset(132)] public uint NumAwakeContexts;

    /// <summary>How many stub threads run; changed only by stub threads.</summary>
    [FieldOffset(192)] public uint NumActiveThreads;

    /// <summary>How many stub threads wait for a context.</summary>
    [FieldOffset(196)] public uint NumSpinningThreads;

    /// <summary>The number of threads the Sentry asked to wake up; also the futex word.</summary>
    [FieldOffset(256)] public uint NumThreadsToWakeup;

    /// <summary>The number of running and waiting contexts.</summary>
    [FieldOffset(320)] public uint NumActiveContexts;

    /// <summary>Set by stub threads that took the fast path.</summary>
    [FieldOffset(324)] public uint UsedFastPath;

    /// <summary>The ring buffer, on its own cache line.</summary>
    [FieldOffset(384)] public ContextRing Ringbuffer;
}

/// <summary>A context queue at a Sentry address (Go: *contextQueue).</summary>
internal sealed class ContextQueue
{
    /// <summary>The size of the ring buffer (Go: maxContextQueueEntries).</summary>
    public const uint MaxEntries = Subprocess.MaxGuestContexts + 1;

    /// <summary>The shift of the index in a ring buffer element (Go: contextQueueIndexShift).</summary>
    public const int IndexShift = 32;

    /// <summary>The offset of NumThreadsToWakeup, the futex word of sleeping stub threads.</summary>
    private const int NumThreadsToWakeupOffset = 256;

    /// <summary>The Sentry address of the queue.</summary>
    public readonly nint Addr;

    public ContextQueue(nint addr) => Addr = addr;

    public ref ContextQueueData Data => ref HostMemory.Ref<ContextQueueData>(Addr);

    /// <summary>Initializes the queue (Go: init).</summary>
    public void Init()
    {
        ref ContextQueueData q = ref Data;
        for (int i = 0; i < MaxEntries; i++)
        {
            q.Ringbuffer[i] = Subprocess.InvalidContextID;
        }
        // Let tests trigger overflows of start and end.
        uint idx = uint.MaxValue - (MaxEntries * 4);
        Volatile.Write(ref q.Start, idx);
        Volatile.Write(ref q.End, idx);
        Volatile.Write(ref q.NumActiveThreads, 0);
        Volatile.Write(ref q.NumSpinningThreads, 0);
        Volatile.Write(ref q.NumThreadsToWakeup, 0);
        Volatile.Write(ref q.NumActiveContexts, 0);
        Volatile.Write(ref q.NumAwakeContexts, 0);
        Volatile.Write(ref q.FastPathDisabled, 1);
        Volatile.Write(ref q.UsedFastPath, 0);
    }

    public bool IsEmpty()
    {
        ref ContextQueueData q = ref Data;
        return Volatile.Read(ref q.Start) == Volatile.Read(ref q.End);
    }

    public uint QueuedContexts()
    {
        ref ContextQueueData q = ref Data;
        return (Volatile.Read(ref q.End) + MaxEntries - Volatile.Read(ref q.Start)) % MaxEntries;
    }

    /// <summary>
    /// Puts ctx onto the queue (Go: add). Returns false only when the queue
    /// counters show tampering.
    /// </summary>
    public bool Add(SharedContext ctx)
    {
        ctx.StartWaitingTS = LinuxStub.Cputicks();

        // Tell the fast path monitor that the platform works.
        FastPath.State.RecordActivity();

        SetFastPathDisabled(!FastPath.State.StubFastPath());
        uint contextID = ctx.ContextID;
        ref ContextQueueData q = ref Data;
        Interlocked.Increment(ref q.NumActiveContexts);
        uint next = Interlocked.Increment(ref q.End);
        if (next % MaxEntries == Volatile.Read(ref q.Start) % MaxEntries)
        {
            // Reachable only with corrupted memory.
            return false;
        }
        uint idx = next - 1;
        next = idx % MaxEntries;
        ulong v = ((ulong)idx << IndexShift) + contextID;
        Volatile.Write(ref q.Ringbuffer[(int)next], v);

        // Check before swapping: the write would invalidate the cache line
        // of stub threads even when the value does not change.
        if (Volatile.Read(ref q.UsedFastPath) != 0 && Interlocked.Exchange(ref q.UsedFastPath, 0) != 0)
        {
            FastPath.State.UsedStubFastPath = true;
        }
        return true;
    }

    /// <summary>
    /// Makes stub threads sleep or spin when no context is queued (Go:
    /// setFastPathDisabled). Stores only on a change; the flag is advisory.
    /// </summary>
    public void SetFastPathDisabled(bool disabled)
    {
        uint val = disabled ? 1u : 0u;
        ref uint f = ref Data.FastPathDisabled;
        if (Volatile.Read(ref f) != val)
        {
            Volatile.Write(ref f, val);
        }
    }

    public bool FastPathEnabled() => Volatile.Read(ref Data.FastPathDisabled) == 0;

    /// <summary>Wakes one sleeping stub thread (Go: wakeupSysmsgThread).</summary>
    public void WakeupSysmsgThread()
    {
        nint addr = Addr + NumThreadsToWakeupOffset;
        Posix.RawSyscall6(Nr.Futex, (ulong)addr, LinuxAbi.FUTEX_WAKE, 1, 0, 0, 0);
    }
}
