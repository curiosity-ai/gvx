// Port of the package-level functions of pkg/sync that have a meaning outside
// the Go runtime: fence.go (MemoryFenceReads), runtime_unsafe.go (Goyield,
// Rand32, Rand64, RandUintptr). The rest of runtime_unsafe.go, race_unsafe.go,
// norace_unsafe.go, and checklocks_*.go reach into the Go scheduler or race
// detector and are not ported; see docs/port/divergences.md.

namespace Gvx.Sync;

/// <summary>Package-level functions of pkg/sync.</summary>
public static class Sync
{
    /// <summary>Orders every earlier memory load before every later one.</summary>
    public static void MemoryFenceReads() => Volatile.ReadBarrier();

    /// <summary>
    /// Yields the processor (Go: runtime.goyield, which only yields to
    /// goroutines already queued on the same P). The port yields the thread.
    /// </summary>
    public static void Goyield() => Thread.Yield();

    /// <summary>Returns a non-cryptographic random uint32.</summary>
    public static uint Rand32() => (uint)Random.Shared.NextInt64(1L << 32);

    /// <summary>Returns a non-cryptographic random uint64.</summary>
    public static ulong Rand64() => (ulong)Rand32() << 32 | Rand32();

    /// <summary>Returns a non-cryptographic random pointer-sized value. Every supported host is 64-bit.</summary>
    public static ulong RandUintptr() => Rand64();
}
