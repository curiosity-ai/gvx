// Port of pkg/fspath/fspath.go.
//
// Go keeps substrings of the pathname in Path and Iterator. The port keeps
// borrowed spans, so both are ref structs: they cannot outlive the pathname
// bytes and cannot be stored on the heap. Parsing never allocates.

using System.Runtime.CompilerServices;

namespace Gvx.Fspath;

/// <summary>The information contained in a pathname (Go <c>fspath.Path</c>).</summary>
public readonly ref struct Path
{
    private const byte PathSep = (byte)'/';

    /// <summary>An iterator to the first component of the relative part of the path.</summary>
    public Iterator Begin { get; init; }

    /// <summary>True if lookup should begin at the filesystem root.</summary>
    public bool Absolute { get; init; }

    /// <summary>True if the pathname has trailing separators, so the last component must be a directory.</summary>
    public bool Dir { get; init; }

    /// <summary>
    /// Parses a pathname as path_resolution(7) describes, except that an empty
    /// pathname parses to a Path with Absolute, Dir, and HasComponents all
    /// false (needed for AT_EMPTY_PATH).
    /// </summary>
    public static Path Parse(ReadOnlySpan<byte> pathname)
    {
        if (pathname.IsEmpty)
        {
            return default;
        }
        // Plain loops beat the vectorized searches on short components.
        // Skip leading separators.
        int i = 0;
        while (pathname[i] == PathSep)
        {
            i++;
            if (i == pathname.Length)
            {
                // The pathname consists entirely of separators.
                return new Path { Absolute = true, Dir = true };
            }
        }
        // Skip trailing separators, as Iterator.Next requires. The loop stops
        // at or after i because pathname[i] is not a separator.
        int j = pathname.Length - 1;
        while (pathname[j] == PathSep)
        {
            j--;
        }
        // Find the end of the first component.
        ReadOnlySpan<byte> partial = pathname[i..(j + 1)];
        int firstEnd = 1;
        while (firstEnd < partial.Length && partial[firstEnd] != PathSep)
        {
            firstEnd++;
        }
        return new Path
        {
            Begin = new Iterator(partial, firstEnd),
            Absolute = i != 0,
            Dir = j != pathname.Length - 1,
        };
    }

    /// <summary>Reports whether the path has at least one component.</summary>
    public bool HasComponents() => Begin.Ok();

    /// <summary>
    /// Returns a pathname equivalent to this path, without redundant separators
    /// (Go <c>String</c>).
    /// </summary>
    public ByteString ToByteString()
    {
        int n = Absolute ? 1 : 0;
        bool sep = false;
        for (Iterator it = Begin; it.Ok(); it = it.Next())
        {
            n += (sep ? 1 : 0) + it.Component.Length;
            sep = true;
        }
        if (Dir && Begin.Ok())
        {
            n++;
        }
        if (n == 0)
        {
            return ByteString.Empty;
        }
        var b = new byte[n];
        int o = 0;
        if (Absolute)
        {
            b[o++] = PathSep;
        }
        sep = false;
        for (Iterator it = Begin; it.Ok(); it = it.Next())
        {
            if (sep)
            {
                b[o++] = PathSep;
            }
            it.Component.CopyTo(b.AsSpan(o));
            o += it.Component.Length;
            sep = true;
        }
        // Do not return "//" for Parse("/").
        if (Dir && Begin.Ok())
        {
            b[o] = PathSep;
        }
        return ByteString.FromOwned(b);
    }

    public override string ToString() => ToByteString().ToString();
}

/// <summary>
/// A path component in a Path, or a terminal iterator at the end of the path
/// (Go <c>fspath.Iterator</c>). The default value is terminal.
/// </summary>
public readonly ref struct Iterator
{
    private const byte PathSep = (byte)'/';

    // The pathname from the start of this component to the end of the last
    // component. Empty means terminal.
    private readonly ReadOnlySpan<byte> _partial;

    // Offset in _partial of the first byte after this component.
    private readonly int _end;

    internal Iterator(ReadOnlySpan<byte> partial, int end)
    {
        _partial = partial;
        _end = end;
    }

    /// <summary>Reports whether the iterator is not terminal.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Ok() => !_partial.IsEmpty;

    /// <summary>The component bytes (Go <c>String</c>). Precondition: Ok().</summary>
    public ReadOnlySpan<byte> Component
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _partial[.._end];
    }

    /// <summary>
    /// Returns an iterator to the next component, or a terminal iterator after
    /// the last one. Precondition: Ok().
    /// </summary>
    public Iterator Next()
    {
        if (_end == _partial.Length)
        {
            return default;
        }
        // Parse trims trailing separators, so another component follows.
        ReadOnlySpan<byte> partial = _partial;
        int i = _end + 1;
        while (partial[i] == PathSep)
        {
            i++;
        }
        ReadOnlySpan<byte> rest = partial[i..];
        int nextEnd = 1;
        while (nextEnd < rest.Length && rest[nextEnd] != PathSep)
        {
            nextEnd++;
        }
        return new Iterator(rest, nextEnd);
    }

    /// <summary>
    /// The pathname from the start of this component to the end of the last
    /// component, with trailing separators removed. Empty if terminal. Lets
    /// vfs.ResolvingPath copy the remaining path into storage it owns.
    /// </summary>
    public ReadOnlySpan<byte> Remaining => _partial;

    /// <summary>Equivalent to Next().Ok(), but faster. Precondition: Ok().</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool NextOk() => _end != _partial.Length;

    public override string ToString() => System.Text.Encoding.UTF8.GetString(Component);
}
