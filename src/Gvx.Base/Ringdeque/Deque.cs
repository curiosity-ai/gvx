// Port of pkg/ringdeque/ringdeque.go.
//
// A double-ended queue backed by a power-of-two ring buffer. Like the Go
// struct, Deque is a mutable value type: keep it in a field or local and call
// methods on that storage, not on a copy. The zero value is an empty deque.

using System.Runtime.CompilerServices;

namespace Gvx.Ringdeque;

/// <summary>A double-ended queue of T in a resizable ring buffer. Not safe for concurrent use.</summary>
public struct Deque<T>
{
    // Items [_off, _off+_len) modulo _buf.Length are valid.
    // Invariants: _buf.Length is 0 or a power of 2; if it is 0, _off == 0;
    // otherwise _off < _buf.Length.
    private ulong _off;
    private ulong _len;
    private T[]? _buf;

    // Preconditions: _len == _buf.Length.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void Expand()
    {
        T[] buf = _buf ?? [];
        int newLen = _len != 0 ? buf.Length * 2 : 2; // 2 is an arbitrary minimum
        var newBuf = new T[newLen];
        // By precondition, every element of buf is live.
        int off = (int)_off;
        buf.AsSpan(off).CopyTo(newBuf);
        buf.AsSpan(0, off).CopyTo(newBuf.AsSpan(buf.Length - off));
        _off = 0;
        _buf = newBuf;
    }

    // Index the buffer with int: a ulong index makes C# emit a checked
    // conversion on every access. Masked offsets are below _buf.Length.
    private readonly ulong Mask => (ulong)(_buf?.Length ?? 0) - 1;

    /// <summary>Reports whether the deque holds no values.</summary>
    public readonly bool Empty() => _len == 0;

    /// <summary>Returns the number of values in the deque.</summary>
    public readonly long Len() => (long)_len;

    /// <summary>Removes all values. Like Go, it keeps references in the buffer until they are overwritten.</summary>
    public void Clear() => _len = 0;

    /// <summary>Inserts x at the front.</summary>
    public void PushFront(T x)
    {
        if (_len == (ulong)(_buf?.Length ?? 0))
        {
            Expand();
        }
        ulong newOff = (_off - 1) & Mask;
        _buf![(int)newOff] = x;
        _off = newOff;
        _len++;
    }

    /// <summary>Inserts x at the back.</summary>
    public void PushBack(T x)
    {
        if (_len == (ulong)(_buf?.Length ?? 0))
        {
            Expand();
        }
        _buf![(int)((_off + _len) & Mask)] = x;
        _len++;
    }

    /// <summary>Returns the value at the front. Throws if the deque is empty.</summary>
    public readonly T PeekFront() => PeekFrontRef();

    /// <summary>
    /// Returns a reference to the value at the front (Go <c>PeekFrontPtr</c>).
    /// It is valid until the next mutation. Throws if the deque is empty.
    /// </summary>
    public readonly ref T PeekFrontRef()
    {
        if (_len == 0)
        {
            ThrowEmpty();
        }
        return ref _buf![(int)_off];
    }

    /// <summary>Returns the value at the back. Throws if the deque is empty.</summary>
    public readonly T PeekBack() => PeekBackRef();

    /// <summary>
    /// Returns a reference to the value at the back (Go <c>PeekBackPtr</c>).
    /// It is valid until the next mutation. Throws if the deque is empty.
    /// </summary>
    public readonly ref T PeekBackRef()
    {
        if (_len == 0)
        {
            ThrowEmpty();
        }
        return ref _buf![(int)((_off + _len - 1) & Mask)];
    }

    /// <summary>Removes the value at the front. Precondition: !Empty().</summary>
    public void RemoveFront()
    {
        _off = (_off + 1) & Mask;
        _len--;
    }

    /// <summary>Removes the value at the back. Precondition: !Empty().</summary>
    public void RemoveBack() => _len--;

    /// <summary>Removes and returns the value at the front. Throws if the deque is empty.</summary>
    public T PopFront()
    {
        T x = PeekFront();
        RemoveFront();
        return x;
    }

    /// <summary>Removes and returns the value at the back. Throws if the deque is empty.</summary>
    public T PopBack()
    {
        T x = PeekBack();
        RemoveBack();
        return x;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowEmpty() => throw new InvalidOperationException("peek of empty Deque");
}
