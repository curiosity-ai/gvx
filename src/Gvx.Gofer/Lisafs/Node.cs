// Port of pkg/lisafs/node.go and node_fd_refs.go (the nodeRefs reference
// count, as AtomicRefCount).

using System.Runtime.CompilerServices;
using Gvx.Ilist;
using Gvx.Refs;
using Gvx.Sync;

namespace Gvx.Lisafs;

/// <summary>Links a ControlFD into its node's list (Go: controlFDEntry).</summary>
internal struct ControlFDLinker : ILinker<ControlFD>
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ref Entry<ControlFD> Links(ControlFD elem) => ref elem.NodeEntry;
}

/// <summary>A callback run under a node's children mutex (Go: the fn of WithChildrenMu).</summary>
public interface IChildrenVisitor
{
    void Visit(Node n);
}

/// <summary>
/// A node of the filesystem tree (Go: lisafs.Node). One Node exists per tree
/// position on a Server; all ControlFDs opened there share it. Each node
/// holds a reference on its parent for its entire lifetime.
/// </summary>
public sealed class Node : ICheckedObject
{
    /// <summary>
    /// The number of children tracked without a map (Go: numStaticChildren).
    /// </summary>
    internal const int NumStaticChildren = 5;

    // The reference count is protected by the parent's childrenMu.
    private AtomicRefCount _refs;

    /// <summary>Synchronizes high level operations on this path (Go: opMu).</summary>
    internal RWMutex OpMu;

    // Accessed atomically; protected by OpMu.
    private int _deleted;

    /// <summary>The name in Parent; empty for the root. Protected by the rename mutex.</summary>
    internal ByteString Name;

    /// <summary>The parent node, or null for the root. Protected by the rename mutex.</summary>
    internal Node? Parent;

    /// <summary>Whether Parent tracks this node as a child. Protected by Parent's childrenMu.</summary>
    internal bool Linked;

    private readonly Lock _controlFDsMu = new();
    private List<ControlFD, ControlFDLinker> _controlFDs;

    /// <summary>Protects the children fields.</summary>
    internal readonly Lock ChildrenMu = new();
    private StaticChildren _staticChildren;
    private Dictionary<ByteString, Node>? _dynamicChildren;

    private struct StaticChild
    {
        public ByteString Name;
        public Node? Node;
    }

    [InlineArray(NumStaticChildren)]
    private struct StaticChildren
    {
        private StaticChild _e0;
    }

    /// <summary>Adds a reference.</summary>
    public void IncRef() => _refs.IncRef(this);

    /// <summary>The current reference count, for tests.</summary>
    internal long ReadRefs() => _refs.ReadRefs();

    /// <summary>
    /// Drops a reference (Go: Node.DecRef). The last reference unlinks the
    /// node from its parent and drops the parent's reference.
    /// </summary>
    /// <remarks>Precondition: the server's rename mutex is at least read locked.</remarks>
    public void DecRef()
    {
        Node? parent = Parent;
        if (parent is null)
        {
            _refs.DecRef(this);
            return;
        }
        // If this is the only ref on node then it will need to be destroyed.
        bool deleted = false;
        parent.ChildrenMu.Enter();
        try
        {
            if (_refs.DecRef(this))
            {
                if (Linked)
                {
                    parent.RemoveChildLocked(Name);
                }
                deleted = true;
            }
        }
        finally
        {
            parent.ChildrenMu.Exit();
        }
        if (deleted)
        {
            // Drop ref on parent. Keep the DecRef call lock free for scalability.
            parent.DecRef();
        }
    }

    /// <summary>
    /// Initializes the node with one reference owned by the caller and
    /// inserts it into parent (Go: InitLocked).
    /// </summary>
    /// <remarks>Precondition: parent's children mutex is held.</remarks>
    public void InitLocked(ByteString name, Node? parent)
    {
        _refs.InitRefs(this);
        Name = name;
        Parent = parent;
        if (parent is not null)
        {
            parent.IncRef();
            parent.InsertChildLocked(name, this);
        }
    }

    /// <summary>Returns the child named name, or null (Go: LookupChildLocked).</summary>
    /// <remarks>Precondition: the children mutex is held.</remarks>
    public Node? LookupChildLocked(ReadOnlySpan<byte> name)
    {
        if (_dynamicChildren is not null)
        {
            return _dynamicChildren.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out var n) ? n : null;
        }
        for (int i = 0; i < NumStaticChildren; i++)
        {
            ref var c = ref _staticChildren[i];
            if (c.Name.Span.SequenceEqual(name))
            {
                return c.Node;
            }
        }
        return null;
    }

    /// <summary>Runs fn with the children mutex held (Go: WithChildrenMu).</summary>
    public void WithChildrenMu(Action fn)
    {
        ChildrenMu.Enter();
        try
        {
            fn();
        }
        finally
        {
            ChildrenMu.Exit();
        }
    }

    /// <summary>Runs v.Visit(this) with the children mutex held, without a delegate.</summary>
    public void WithChildrenMu<TVisitor>(ref TVisitor v)
        where TVisitor : IChildrenVisitor, allows ref struct
    {
        ChildrenMu.Enter();
        try
        {
            v.Visit(this);
        }
        finally
        {
            ChildrenMu.Exit();
        }
    }

    /// <summary>
    /// Returns the absolute path of the backing file (Go: FilePath). The
    /// server's rename mutex must be at least read locked.
    /// </summary>
    public ByteString FilePath()
    {
        var res = default(Fspath.Builder);
        Node n = this;
        while (n.Parent is not null)
        {
            res.PrependComponent(n.Name);
            n = n.Parent;
        }
        res.PrependByte((byte)'/');
        return res.ToByteString();
    }

    internal bool IsDeleted() => Volatile.Read(ref _deleted) != 0;

    internal void RemoveFD(ControlFD fd)
    {
        lock (_controlFDsMu)
        {
            _controlFDs.Remove(fd);
        }
    }

    internal void InsertFD(ControlFD fd)
    {
        lock (_controlFDsMu)
        {
            _controlFDs.PushBack(fd);
        }
    }

    /// <summary>Calls cfd.Impl.Renamed and each open FD's Renamed with the control FD list locked.</summary>
    internal void NotifyFDsRenamed()
    {
        lock (_controlFDsMu)
        {
            for (ControlFD? fd = _controlFDs.Front(); fd is not null; fd = fd.NodeEntry.Next)
            {
                fd.Impl.Renamed();
                fd.NotifyOpenFDsRenamed();
            }
        }
    }

    /// <summary>
    /// Removes and returns the child named name, or null (Go: removeChildLocked).
    /// </summary>
    /// <remarks>Precondition: the children mutex is held.</remarks>
    internal Node? RemoveChildLocked(ByteString name)
    {
        if (_dynamicChildren is not null)
        {
            _dynamicChildren.Remove(name, out var toRemove);
            if (toRemove is not null)
            {
                toRemove.Linked = false;
            }
            return toRemove;
        }
        for (int i = 0; i < NumStaticChildren; i++)
        {
            ref var c = ref _staticChildren[i];
            if (c.Name == name)
            {
                var toRemove = c.Node;
                c.Name = default;
                c.Node = null;
                if (toRemove is not null)
                {
                    toRemove.Linked = false;
                }
                return toRemove;
            }
        }
        return null;
    }

    /// <summary>Inserts child without checking for duplicates (Go: insertChildLocked).</summary>
    /// <remarks>Precondition: the children mutex is held.</remarks>
    internal void InsertChildLocked(ByteString name, Node child)
    {
        child.Linked = true;
        // Try to insert statically first if staticChildren is still being used.
        if (_dynamicChildren is null)
        {
            for (int i = 0; i < NumStaticChildren; i++)
            {
                ref var c = ref _staticChildren[i];
                if (c.Node is null)
                {
                    c.Node = child;
                    c.Name = name;
                    return;
                }
            }
            // Ran out of static space. Shift everything to the map.
            _dynamicChildren = new Dictionary<ByteString, Node>(ByteStringComparer.Instance);
            for (int i = 0; i < NumStaticChildren; i++)
            {
                ref var c = ref _staticChildren[i];
                _dynamicChildren[c.Name] = c.Node!;
                c.Name = default;
                c.Node = null;
            }
        }
        _dynamicChildren[name] = child;
    }

    /// <summary>Calls fn on each child with the children mutex held (Go: forEachChild).</summary>
    internal void ForEachChild(Action<Node> fn)
    {
        lock (ChildrenMu)
        {
            if (_dynamicChildren is not null)
            {
                foreach (var child in _dynamicChildren.Values)
                {
                    fn(child);
                }
                return;
            }
            for (int i = 0; i < NumStaticChildren; i++)
            {
                if (_staticChildren[i].Node is { } child)
                {
                    fn(child);
                }
            }
        }
    }

    /// <summary>
    /// Marks the subtree deleted (Go: markDeletedRecursive). OpMu must be
    /// held for writing on the node the deletion starts at.
    /// </summary>
    internal void MarkDeletedRecursive()
    {
        Volatile.Write(ref _deleted, 1);
        // Children are not locked: a deleted directory should have no
        // children, and this is best effort for externally deleted subtrees.
        ForEachChild(static child => child.MarkDeletedRecursive());
    }

    public string RefType() => "lisafs.Node";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>Compares ByteStrings by content and supports span lookups.</summary>
internal sealed class ByteStringComparer : IEqualityComparer<ByteString>, IAlternateEqualityComparer<ReadOnlySpan<byte>, ByteString>
{
    public static readonly ByteStringComparer Instance = new();

    public bool Equals(ByteString x, ByteString y) => x.Span.SequenceEqual(y.Span);

    public int GetHashCode(ByteString obj) => GetHashCode(obj.Span);

    public bool Equals(ReadOnlySpan<byte> alternate, ByteString other) => alternate.SequenceEqual(other.Span);

    public int GetHashCode(ReadOnlySpan<byte> alternate)
    {
        var h = new HashCode();
        h.AddBytes(alternate);
        return h.ToHashCode();
    }

    public ByteString Create(ReadOnlySpan<byte> alternate) => new(alternate);
}
