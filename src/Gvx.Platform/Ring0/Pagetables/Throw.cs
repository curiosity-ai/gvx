// Panic helper for the page table ports.

using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Gvx.Ring0.Pagetables;

/// <summary>Throws where Go panics, keeping exception construction out of hot frames.</summary>
internal static class Throw
{
    /// <summary>Throws InvalidOperationException with Go's panic message.</summary>
    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Panic(string message) => throw new InvalidOperationException(message);

    /// <summary>Throws IndexOutOfRangeException, as a Go index panic.</summary>
    [DoesNotReturn]
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void Index() => throw new IndexOutOfRangeException();
}
