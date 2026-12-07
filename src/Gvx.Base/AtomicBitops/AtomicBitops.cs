// Port of pkg/atomicbitops: atomicbitops.go, atomicbitops_noasm.go,
// 32b_64bit.go, aligned_64bit.go, atomicbitops_float64.go, and
// atomicbitops_float64_unsafe.go.
//
// Go atomics are sequentially consistent. Load maps to Volatile.Read, which is
// a plain load on x64 and LDAR on ARM64, as Go emits. Store maps to
// Interlocked.Exchange, which is XCHG on x64 and a full-barrier store on
// ARM64, as Go emits. Read-modify-write operations map to Interlocked.
//
// Each type is a mutable struct. Like Go's NoCopy types it must live in a
// field or local and never be copied after first use. Never store one in a
// readonly field: C# would silently call methods on a defensive copy.

using System.Diagnostics.CodeAnalysis;

namespace Gvx.AtomicBitops;

/// <summary>Package-level functions of pkg/atomicbitops.</summary>
public static class AtomicBitops
{
    /// <summary>Atomically applies bitwise AND to addr with val.</summary>
    public static void AndUint32(ref Uint32 addr, uint val) => Interlocked.And(ref addr.Ptr, val);

    /// <summary>Atomically applies bitwise OR to addr with val.</summary>
    public static void OrUint32(ref Uint32 addr, uint val) => Interlocked.Or(ref addr.Ptr, val);

    /// <summary>
    /// Atomically applies bitwise XOR to addr with val. .NET has no
    /// Interlocked.Xor, so this is a CAS loop, as in Go's noasm build.
    /// </summary>
    public static void XorUint32(ref Uint32 addr, uint val)
    {
        ref uint p = ref addr.Ptr;
        uint o = Volatile.Read(ref p);
        while (true)
        {
            uint prev = Interlocked.CompareExchange(ref p, o ^ val, o);
            if (prev == o)
            {
                return;
            }
            o = prev;
        }
    }

    /// <summary>
    /// Like sync/atomic.CompareAndSwapUint32, but returns the previous value
    /// instead of whether the swap happened.
    /// </summary>
    public static uint CompareAndSwapUint32(ref Uint32 addr, uint old, uint @new) =>
        Interlocked.CompareExchange(ref addr.Ptr, @new, old);

    /// <summary>Atomically applies bitwise AND to addr with val.</summary>
    public static void AndUint64(ref Uint64 addr, ulong val) => Interlocked.And(ref addr.Ptr, val);

    /// <summary>Atomically applies bitwise OR to addr with val.</summary>
    public static void OrUint64(ref Uint64 addr, ulong val) => Interlocked.Or(ref addr.Ptr, val);

    /// <summary>Atomically applies bitwise XOR to addr with val.</summary>
    public static void XorUint64(ref Uint64 addr, ulong val)
    {
        ref ulong p = ref addr.Ptr;
        ulong o = Volatile.Read(ref p);
        while (true)
        {
            ulong prev = Interlocked.CompareExchange(ref p, o ^ val, o);
            if (prev == o)
            {
                return;
            }
            o = prev;
        }
    }

    /// <summary>
    /// Like sync/atomic.CompareAndSwapUint64, but returns the previous value
    /// instead of whether the swap happened.
    /// </summary>
    public static ulong CompareAndSwapUint64(ref Uint64 addr, ulong old, ulong @new) =>
        Interlocked.CompareExchange(ref addr.Ptr, @new, old);

    /// <summary>Returns an Int32 initialized to v.</summary>
    public static Int32 FromInt32(int v) => new(v);

    /// <summary>Returns a Uint32 initialized to v.</summary>
    public static Uint32 FromUint32(uint v) => new(v);

    /// <summary>Returns an Int64 initialized to v.</summary>
    public static Int64 FromInt64(long v) => new(v);

    /// <summary>Returns a Uint64 initialized to v.</summary>
    public static Uint64 FromUint64(ulong v) => new(v);

    /// <summary>Returns a Bool initialized to v.</summary>
    public static Bool FromBool(bool v) => new(v);

    /// <summary>Returns a Float64 initialized to v.</summary>
    public static Float64 FromFloat64(double v) => new(v);
}

/// <summary>An atomic int32. The default value is zero.</summary>
public struct Int32
{
    private int _value;

    /// <summary>Creates an Int32 holding v (Go: FromInt32).</summary>
    public Int32(int v) => _value = v;

    /// <summary>Atomically loads the value (Go: atomic.LoadInt32).</summary>
    public int Load() => Volatile.Read(ref _value);

    /// <summary>Reads the value without synchronization.</summary>
    public readonly int RacyLoad() => _value;

    /// <summary>Atomically stores v (Go: atomic.StoreInt32).</summary>
    public void Store(int v) => Interlocked.Exchange(ref _value, v);

    /// <summary>Writes v without synchronization.</summary>
    public void RacyStore(int v) => _value = v;

    /// <summary>Atomically adds v and returns the new value.</summary>
    public int Add(int v) => Interlocked.Add(ref _value, v);

    /// <summary>Adds v without synchronization and returns the new value.</summary>
    public int RacyAdd(int v) => _value += v;

    /// <summary>Atomically stores v and returns the old value.</summary>
    public int Swap(int v) => Interlocked.Exchange(ref _value, v);

    /// <summary>Stores newVal if the value is oldVal. Reports whether it did.</summary>
    public bool CompareAndSwap(int oldVal, int newVal) =>
        Interlocked.CompareExchange(ref _value, newVal, oldVal) == oldVal;

    /// <summary>Returns a reference to the value (Go: ptr).</summary>
    [UnscopedRef]
    internal ref int Ptr => ref _value;
}

/// <summary>An atomic uint32. The default value is zero.</summary>
public struct Uint32
{
    private uint _value;

    /// <summary>Creates a Uint32 holding v (Go: FromUint32).</summary>
    public Uint32(uint v) => _value = v;

    /// <summary>Atomically loads the value (Go: atomic.LoadUint32).</summary>
    public uint Load() => Volatile.Read(ref _value);

    /// <summary>Reads the value without synchronization.</summary>
    public readonly uint RacyLoad() => _value;

    /// <summary>Atomically stores v (Go: atomic.StoreUint32).</summary>
    public void Store(uint v) => Interlocked.Exchange(ref _value, v);

    /// <summary>Writes v without synchronization.</summary>
    public void RacyStore(uint v) => _value = v;

    /// <summary>Atomically adds v and returns the new value.</summary>
    public uint Add(uint v) => Interlocked.Add(ref _value, v);

    /// <summary>Adds v without synchronization and returns the new value.</summary>
    public uint RacyAdd(uint v) => _value += v;

    /// <summary>Atomically stores v and returns the old value.</summary>
    public uint Swap(uint v) => Interlocked.Exchange(ref _value, v);

    /// <summary>Stores newVal if the value is oldVal. Reports whether it did.</summary>
    public bool CompareAndSwap(uint oldVal, uint newVal) =>
        Interlocked.CompareExchange(ref _value, newVal, oldVal) == oldVal;

    /// <summary>Returns a reference to the value (Go: ptr).</summary>
    [UnscopedRef]
    internal ref uint Ptr => ref _value;
}

/// <summary>An atomic int64. The default value is zero.</summary>
public struct Int64
{
    private long _value;

    /// <summary>Creates an Int64 holding v (Go: FromInt64).</summary>
    public Int64(long v) => _value = v;

    /// <summary>Atomically loads the value (Go: atomic.LoadInt64).</summary>
    public long Load() => Volatile.Read(ref _value);

    /// <summary>Reads the value without synchronization.</summary>
    public readonly long RacyLoad() => _value;

    /// <summary>Atomically stores v (Go: atomic.StoreInt64).</summary>
    public void Store(long v) => Interlocked.Exchange(ref _value, v);

    /// <summary>Writes v without synchronization.</summary>
    public void RacyStore(long v) => _value = v;

    /// <summary>Atomically adds v and returns the new value.</summary>
    public long Add(long v) => Interlocked.Add(ref _value, v);

    /// <summary>Adds v without synchronization and returns the new value.</summary>
    public long RacyAdd(long v) => _value += v;

    /// <summary>Atomically stores v and returns the old value.</summary>
    public long Swap(long v) => Interlocked.Exchange(ref _value, v);

    /// <summary>Stores newVal if the value is oldVal. Reports whether it did.</summary>
    public bool CompareAndSwap(long oldVal, long newVal) =>
        Interlocked.CompareExchange(ref _value, newVal, oldVal) == oldVal;

    /// <summary>Returns a reference to the value (Go: ptr).</summary>
    [UnscopedRef]
    internal ref long Ptr => ref _value;
}

/// <summary>An atomic uint64. The default value is zero.</summary>
public struct Uint64
{
    private ulong _value;

    /// <summary>Creates a Uint64 holding v (Go: FromUint64).</summary>
    public Uint64(ulong v) => _value = v;

    /// <summary>Atomically loads the value (Go: atomic.LoadUint64).</summary>
    public ulong Load() => Volatile.Read(ref _value);

    /// <summary>Reads the value without synchronization.</summary>
    public readonly ulong RacyLoad() => _value;

    /// <summary>Atomically stores v (Go: atomic.StoreUint64).</summary>
    public void Store(ulong v) => Interlocked.Exchange(ref _value, v);

    /// <summary>Writes v without synchronization.</summary>
    public void RacyStore(ulong v) => _value = v;

    /// <summary>
    /// Writes v without a barrier. Go documents it as an atomic store with
    /// relaxed ordering; a plain 64-bit store is single-copy atomic on every
    /// supported host.
    /// </summary>
    public void StoreRelaxed(ulong v) => _value = v;

    /// <summary>Atomically adds v and returns the new value.</summary>
    public ulong Add(ulong v) => Interlocked.Add(ref _value, v);

    /// <summary>Adds v without synchronization and returns the new value.</summary>
    public ulong RacyAdd(ulong v) => _value += v;

    /// <summary>Atomically stores v and returns the old value.</summary>
    public ulong Swap(ulong v) => Interlocked.Exchange(ref _value, v);

    /// <summary>Stores newVal if the value is oldVal. Reports whether it did.</summary>
    public bool CompareAndSwap(ulong oldVal, ulong newVal) =>
        Interlocked.CompareExchange(ref _value, newVal, oldVal) == oldVal;

    /// <summary>Returns a reference to the value (Go: ptr).</summary>
    [UnscopedRef]
    internal ref ulong Ptr => ref _value;
}

/// <summary>
/// An atomic bool stored as a Uint32. Any nonzero value reads as true. The
/// default value is false.
/// </summary>
public struct Bool
{
    /// <summary>The embedded word (Go: the embedded Uint32 field).</summary>
    public Uint32 Uint32;

    /// <summary>Creates a Bool holding v (Go: FromBool).</summary>
    public Bool(bool v) => Uint32 = new Uint32(B32(v));

    /// <summary>Atomically loads the value.</summary>
    public bool Load() => Uint32.Load() != 0;

    /// <summary>Reads the value without synchronization.</summary>
    public readonly bool RacyLoad() => Uint32.RacyLoad() != 0;

    /// <summary>Atomically stores v.</summary>
    public void Store(bool v) => Uint32.Store(B32(v));

    /// <summary>Writes v without synchronization.</summary>
    public void RacyStore(bool v) => Uint32.RacyStore(B32(v));

    /// <summary>Atomically stores v and returns the old value.</summary>
    public bool Swap(bool v) => Uint32.Swap(B32(v)) != 0;

    /// <summary>
    /// Stores newVal if the value is oldVal. Reports whether it did. Like Go,
    /// it compares the raw word, so a stored 2 never equals true.
    /// </summary>
    public bool CompareAndSwap(bool oldVal, bool newVal) => Uint32.CompareAndSwap(B32(oldVal), B32(newVal));

    private static uint B32(bool b) => b ? 1u : 0u;
}

/// <summary>
/// An atomic float64 stored as its IEEE 754 bits. CompareAndSwap compares
/// bits, so NaN can match itself and -0 does not match +0. The default value
/// is +0.
/// </summary>
public struct Float64
{
    private Uint64 _bits;

    /// <summary>Creates a Float64 holding v (Go: FromFloat64).</summary>
    public Float64(double v) => _bits = new Uint64(BitConverter.DoubleToUInt64Bits(v));

    /// <summary>Atomically loads the value.</summary>
    public double Load() => BitConverter.UInt64BitsToDouble(_bits.Load());

    /// <summary>Reads the value without synchronization.</summary>
    public readonly double RacyLoad() => BitConverter.UInt64BitsToDouble(_bits.RacyLoad());

    /// <summary>Atomically stores v.</summary>
    public void Store(double v) => _bits.Store(BitConverter.DoubleToUInt64Bits(v));

    /// <summary>Writes v without synchronization.</summary>
    public void RacyStore(double v) => _bits.RacyStore(BitConverter.DoubleToUInt64Bits(v));

    /// <summary>Atomically stores v and returns the old value.</summary>
    public double Swap(double v) => BitConverter.UInt64BitsToDouble(_bits.Swap(BitConverter.DoubleToUInt64Bits(v)));

    /// <summary>Stores newVal if the bits equal those of oldVal. Reports whether it did.</summary>
    public bool CompareAndSwap(double oldVal, double newVal) =>
        _bits.CompareAndSwap(BitConverter.DoubleToUInt64Bits(oldVal), BitConverter.DoubleToUInt64Bits(newVal));

    /// <summary>Atomically adds v. Unlike the integer types it returns nothing, as in Go.</summary>
    public void Add(double v)
    {
        // Go starts from a racy load and retries with an atomic one.
        double oldVal = RacyLoad();
        while (!CompareAndSwap(oldVal, oldVal + v))
        {
            oldVal = Load();
        }
    }
}
