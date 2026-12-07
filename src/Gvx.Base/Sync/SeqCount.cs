// Port of pkg/sync/seqcount.go, plus the seqatomic template that go_generics
// instantiates per type (for example pkg/sentry/time/seqatomic_parameters_unsafe.go).

namespace Gvx.Sync;

/// <summary>Tracks writer critical sections in a SeqCount (Go: sync.SeqCountEpoch).</summary>
public readonly struct SeqCountEpoch : IEquatable<SeqCountEpoch>
{
    /// <summary>The raw epoch.</summary>
    public readonly uint Value;

    /// <summary>Wraps a raw epoch.</summary>
    public SeqCountEpoch(uint value) => Value = value;

    /// <inheritdoc/>
    public bool Equals(SeqCountEpoch other) => Value == other.Value;

    /// <inheritdoc/>
    public override bool Equals(object? obj) => obj is SeqCountEpoch e && Equals(e);

    /// <inheritdoc/>
    public override int GetHashCode() => (int)Value;

    /// <inheritdoc/>
    public override string ToString() => Value.ToString(System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Compares epochs.</summary>
    public static bool operator ==(SeqCountEpoch a, SeqCountEpoch b) => a.Value == b.Value;

    /// <summary>Compares epochs.</summary>
    public static bool operator !=(SeqCountEpoch a, SeqCountEpoch b) => a.Value != b.Value;
}

/// <summary>
/// Optimistic reader/writer synchronization for readers that can retry on
/// stale data (Go: sync.SeqCount). Readers never block writers. Writers must
/// be serialized by the caller. The zero value is ready. It must live in a
/// field or local, never in a readonly field, and must not be copied.
/// </summary>
/// <remarks>
/// Reader pattern:
/// <code>
/// SeqCountEpoch e;
/// do { e = seq.BeginRead(); /* idempotent reads */ } while (!seq.ReadOk(e));
/// </code>
/// <see cref="SeqAtomic"/> wraps this for copying a whole value.
/// </remarks>
public struct SeqCount
{
    // epoch is odd while a writer critical section is active. A read is
    // atomic iff epoch has the same even value before and after it.
    private uint _epoch;

    /// <summary>Creates a SeqCount at the given epoch, for tests.</summary>
    internal SeqCount(uint epoch) => _epoch = epoch;

    /// <summary>The raw epoch, for tests.</summary>
    internal uint Epoch => Volatile.Read(ref _epoch);

    /// <summary>
    /// Begins a reader critical section. It waits while a writer is active,
    /// then returns the epoch to pass to <see cref="ReadOk"/>.
    /// </summary>
    public SeqCountEpoch BeginRead()
    {
        uint epoch = Volatile.Read(ref _epoch);
        if ((epoch & 1) == 0)
        {
            return new SeqCountEpoch(epoch);
        }
        return BeginReadSlow();
    }

    private SeqCountEpoch BeginReadSlow()
    {
        // Go spins with runtime_doSpin while runtime_canSpin, then calls
        // goyield. SpinWait spins, then yields the thread.
        SpinWait spin = default;
        while (true)
        {
            spin.SpinOnce(sleep1Threshold: -1);
            uint epoch = Volatile.Read(ref _epoch);
            if ((epoch & 1) == 0)
            {
                return new SeqCountEpoch(epoch);
            }
        }
    }

    /// <summary>
    /// Reports whether the reader critical section that returned epoch did
    /// not race with a writer. It may be called any number of times.
    /// </summary>
    public bool ReadOk(SeqCountEpoch epoch)
    {
        // Go: MemoryFenceReads. Earlier data loads must not pass this load.
        Volatile.ReadBarrier();
        return Volatile.Read(ref _epoch) == epoch.Value;
    }

    /// <summary>
    /// Begins a writer critical section. Throws InvalidOperationException, as
    /// Go panics, if one is already active; the epoch is still incremented.
    /// </summary>
    public void BeginWrite()
    {
        if ((Interlocked.Increment(ref _epoch) & 1) == 0)
        {
            Throw("SeqCount.BeginWrite during writer critical section");
        }
    }

    /// <summary>
    /// Combines ReadOk and BeginWrite. If the reader critical section that
    /// returned epoch did not race with a writer, begins a writer critical
    /// section and returns true. Otherwise it does nothing and returns false.
    /// </summary>
    public bool BeginWriteOk(SeqCountEpoch epoch) =>
        Interlocked.CompareExchange(ref _epoch, epoch.Value + 1, epoch.Value) == epoch.Value;

    /// <summary>
    /// Ends a writer critical section. Throws InvalidOperationException, as
    /// Go panics, outside one; the epoch is still incremented.
    /// </summary>
    public void EndWrite()
    {
        if ((Interlocked.Increment(ref _epoch) & 1) != 0)
        {
            Throw("SeqCount.EndWrite outside writer critical section");
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void Throw(string msg) => throw new InvalidOperationException(msg);
}

/// <summary>
/// Atomic copies of SeqCount-protected values (Go: the seqatomic template,
/// SeqAtomicLoad&lt;T&gt; and friends). One generic replaces each go_generics
/// instantiation.
/// </summary>
public static class SeqAtomic
{
    /// <summary>Returns a copy of value that does not race with any writer critical section in seq.</summary>
    public static T Load<T>(ref SeqCount seq, ref T value)
    {
        while (true)
        {
            if (TryLoad(ref seq, seq.BeginRead(), ref value, out T val))
            {
                return val;
            }
        }
    }

    /// <summary>
    /// Copies value inside the reader critical section that returned epoch.
    /// Returns false, with an unspecified copy, if the read raced with a writer.
    /// </summary>
    public static bool TryLoad<T>(ref SeqCount seq, SeqCountEpoch epoch, ref T value, out T val)
    {
        val = value;
        return seq.ReadOk(epoch);
    }

    /// <summary>Sets value to val so that racing readers retry.</summary>
    public static void Store<T>(ref SeqCount seq, ref T value, T val)
    {
        seq.BeginWrite();
        StoreSeqed(ref value, val);
        seq.EndWrite();
    }

    /// <summary>Sets value to val. The caller must hold a writer critical section of its SeqCount.</summary>
    public static void StoreSeqed<T>(ref T value, T val) => value = val;
}
