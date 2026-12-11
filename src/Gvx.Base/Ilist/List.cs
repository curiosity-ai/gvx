// Port of pkg/ilist/interface_list.go, the template behind every generated
// *_list.go in the Go tree.
//
// Go instantiates the template per element type with go_generics. The port
// is one generic: List<T, TLinker> where TLinker is a struct that maps an
// element to its Entry<T> links (Go's ElementMapper plus Linker). Because
// TLinker is a value type, the JIT compiles a specialized List per linker and
// inlines the link access, as the Go instantiations do. An element can sit in
// several lists at once by owning several Entry fields and linkers.

using System.Runtime.CompilerServices;

namespace Gvx.Ilist;

/// <summary>The links of an element in one intrusive list (Go <c>ilist.Entry</c>).</summary>
public struct Entry<T>
    where T : class
{
    /// <summary>The element that follows, or null.</summary>
    public T? Next;

    /// <summary>The element that precedes, or null.</summary>
    public T? Prev;
}

/// <summary>Maps an element to the Entry that links it into a given list.</summary>
public interface ILinker<T>
    where T : class
{
    /// <summary>Returns the links of elem. The reference must point into elem.</summary>
    static abstract ref Entry<T> Links(T elem);
}

/// <summary>An element that carries one default Entry.</summary>
public interface ILinked<T>
    where T : class, ILinked<T>
{
    /// <summary>The element's links. Implement as <c>ref _entry</c> over a field.</summary>
    ref Entry<T> Entry { get; }
}

/// <summary>Linker for elements that implement <see cref="ILinked{T}"/>.</summary>
public struct DefaultLinker<T> : ILinker<T>
    where T : class, ILinked<T>
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ref Entry<T> Links(T elem) => ref elem.Entry;
}

/// <summary>
/// An intrusive doubly linked list (Go <c>ilist.List</c>). Insertion and
/// removal take O(1) time and never allocate. The default value is an empty
/// list. List is a mutable value type: call methods on its storage, not on a
/// copy.
/// </summary>
/// <remarks>Iterate with <c>for (T? e = l.Front(); e != null; e = TLinker.Links(e).Next)</c>.</remarks>
public struct List<T, TLinker>
    where T : class
    where TLinker : struct, ILinker<T>
{
    private T? _head;
    private T? _tail;

    /// <summary>Empties the list without touching the elements' links.</summary>
    public void Reset()
    {
        _head = null;
        _tail = null;
    }

    /// <summary>Reports whether the list is empty.</summary>
    public readonly bool Empty() => _head is null;

    /// <summary>Returns the first element, or null.</summary>
    public readonly T? Front() => _head;

    /// <summary>Returns the last element, or null.</summary>
    public readonly T? Back() => _tail;

    /// <summary>Returns the number of elements. O(n).</summary>
    public readonly long Len()
    {
        long count = 0;
        for (T? e = _head; e is not null; e = TLinker.Links(e).Next)
        {
            count++;
        }
        return count;
    }

    /// <summary>Inserts e at the front.</summary>
    public void PushFront(T e)
    {
        ref Entry<T> linker = ref TLinker.Links(e);
        linker.Next = _head;
        linker.Prev = null;
        if (_head is not null)
        {
            TLinker.Links(_head).Prev = e;
        }
        else
        {
            _tail = e;
        }
        _head = e;
    }

    /// <summary>Inserts list m at the front and empties m.</summary>
    public void PushFrontList(ref List<T, TLinker> m)
    {
        if (_head is null)
        {
            _head = m._head;
            _tail = m._tail;
        }
        else if (m._head is not null)
        {
            TLinker.Links(_head).Prev = m._tail;
            TLinker.Links(m._tail!).Next = _head;
            _head = m._head;
        }
        m._head = null;
        m._tail = null;
    }

    /// <summary>Inserts e at the back.</summary>
    public void PushBack(T e)
    {
        ref Entry<T> linker = ref TLinker.Links(e);
        linker.Next = null;
        linker.Prev = _tail;
        if (_tail is not null)
        {
            TLinker.Links(_tail).Next = e;
        }
        else
        {
            _head = e;
        }
        _tail = e;
    }

    /// <summary>Inserts list m at the back and empties m.</summary>
    public void PushBackList(ref List<T, TLinker> m)
    {
        if (_head is null)
        {
            _head = m._head;
            _tail = m._tail;
        }
        else if (m._head is not null)
        {
            TLinker.Links(_tail!).Next = m._head;
            TLinker.Links(m._head).Prev = _tail;
            _tail = m._tail;
        }
        m._head = null;
        m._tail = null;
    }

    /// <summary>Inserts e after b.</summary>
    public void InsertAfter(T b, T e)
    {
        ref Entry<T> bLinker = ref TLinker.Links(b);
        ref Entry<T> eLinker = ref TLinker.Links(e);
        T? a = bLinker.Next;
        eLinker.Next = a;
        eLinker.Prev = b;
        bLinker.Next = e;
        if (a is not null)
        {
            TLinker.Links(a).Prev = e;
        }
        else
        {
            _tail = e;
        }
    }

    /// <summary>Inserts e before a.</summary>
    public void InsertBefore(T a, T e)
    {
        ref Entry<T> aLinker = ref TLinker.Links(a);
        ref Entry<T> eLinker = ref TLinker.Links(e);
        T? b = aLinker.Prev;
        eLinker.Next = a;
        eLinker.Prev = b;
        aLinker.Prev = e;
        if (b is not null)
        {
            TLinker.Links(b).Next = e;
        }
        else
        {
            _head = e;
        }
    }

    /// <summary>Removes e. An element outside the list with null links leaves the list unchanged.</summary>
    public void Remove(T e)
    {
        ref Entry<T> linker = ref TLinker.Links(e);
        T? prev = linker.Prev;
        T? next = linker.Next;
        if (prev is not null)
        {
            TLinker.Links(prev).Next = next;
        }
        else if (ReferenceEquals(_head, e))
        {
            _head = next;
        }
        if (next is not null)
        {
            TLinker.Links(next).Prev = prev;
        }
        else if (ReferenceEquals(_tail, e))
        {
            _tail = prev;
        }
        linker.Next = null;
        linker.Prev = null;
    }
}
