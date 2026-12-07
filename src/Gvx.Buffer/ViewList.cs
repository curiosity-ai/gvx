// Port of pkg/buffer/view_list.go (the ilist template instantiated for *View).
//
// The links live in View itself (ViewEntry), so the list never allocates.
// ViewList is a value type, as in Go: a copy shares the views but not later
// changes to head and tail.

using System.Runtime.CompilerServices;

namespace Gvx;

/// <summary>An intrusive doubly linked list of views (buffer.ViewList).</summary>
public struct ViewList
{
    private View? _head;
    private View? _tail;

    /// <summary>Empties the list without touching its elements.</summary>
    public void Reset()
    {
        _head = null;
        _tail = null;
    }

    /// <summary>Reports whether the list is empty.</summary>
    public readonly bool Empty => _head is null;

    /// <summary>The first view, or null.</summary>
    public readonly View? Front => _head;

    /// <summary>The last view, or null.</summary>
    public readonly View? Back => _tail;

    /// <summary>Counts the views. O(n).</summary>
    public readonly int Len()
    {
        int count = 0;
        for (View? e = _head; e is not null; e = e._next)
        {
            count++;
        }
        return count;
    }

    /// <summary>Inserts e at the front.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void PushFront(View e)
    {
        e._next = _head;
        e._prev = null;
        if (_head is not null)
        {
            _head._prev = e;
        }
        else
        {
            _tail = e;
        }
        _head = e;
    }

    /// <summary>Inserts m at the front, emptying m.</summary>
    public void PushFrontList(ref ViewList m)
    {
        if (_head is null)
        {
            _head = m._head;
            _tail = m._tail;
        }
        else if (m._head is not null)
        {
            _head._prev = m._tail;
            m._tail!._next = _head;
            _head = m._head;
        }
        m._head = null;
        m._tail = null;
    }

    /// <summary>Inserts e at the back.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void PushBack(View e)
    {
        e._next = null;
        e._prev = _tail;
        if (_tail is not null)
        {
            _tail._next = e;
        }
        else
        {
            _head = e;
        }
        _tail = e;
    }

    /// <summary>Inserts m at the back, emptying m.</summary>
    public void PushBackList(ref ViewList m)
    {
        if (_head is null)
        {
            _head = m._head;
            _tail = m._tail;
        }
        else if (m._head is not null)
        {
            _tail!._next = m._head;
            m._head._prev = _tail;
            _tail = m._tail;
        }
        m._head = null;
        m._tail = null;
    }

    /// <summary>Inserts e after b.</summary>
    public void InsertAfter(View b, View e)
    {
        View? a = b._next;
        e._next = a;
        e._prev = b;
        b._next = e;
        if (a is not null)
        {
            a._prev = e;
        }
        else
        {
            _tail = e;
        }
    }

    /// <summary>Inserts e before a.</summary>
    public void InsertBefore(View a, View e)
    {
        View? b = a._prev;
        e._next = a;
        e._prev = b;
        a._prev = e;
        if (b is not null)
        {
            b._next = e;
        }
        else
        {
            _head = e;
        }
    }

    /// <summary>Removes e from the list.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Remove(View e)
    {
        View? prev = e._prev;
        View? next = e._next;
        if (prev is not null)
        {
            prev._next = next;
        }
        else if (_head == e)
        {
            _head = next;
        }
        if (next is not null)
        {
            next._prev = prev;
        }
        else if (_tail == e)
        {
            _tail = prev;
        }
        e._next = null;
        e._prev = null;
    }

    /// <summary>Enumerates the views front to back. Do not remove the current view while enumerating.</summary>
    public readonly Enumerator GetEnumerator() => new(_head);

    /// <summary>Allocation-free enumerator over a view list.</summary>
    public struct Enumerator
    {
        private View? _next;
        private View? _current;

        internal Enumerator(View? head) => _next = head;

        /// <summary>The current view.</summary>
        public readonly View Current => _current!;

        /// <summary>Advances to the next view.</summary>
        public bool MoveNext()
        {
            _current = _next;
            if (_current is null)
            {
                return false;
            }
            _next = _current._next;
            return true;
        }
    }
}
