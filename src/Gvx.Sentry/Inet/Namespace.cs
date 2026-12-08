// Port of pkg/sentry/inet/namespace.go, namespace_refs.go (through the nsfs
// inode), and namespace_restore_xplat.go. Save and restore hooks are not
// ported; RestoreAfterLoad is the body of Go's afterLoad.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Lock = System.Threading.Lock;
using NsfsInode = Gvx.Sentry.Fsimpl.Nsfs.Inode;

namespace Gvx.Sentry.Inet;

/// <summary>Creates network stacks for new network namespaces (Go NetworkStackCreator).</summary>
public interface INetworkStackCreator
{
    /// <summary>Creates a network stack for a network namespace.</summary>
    Errno CreateStack(out IStack? stack);
}

/// <summary>
/// An optional extension of INetworkStackCreator (Go
/// RestoreNetworkStackCreator). A restored namespace whose creator has it
/// gets its stack from CreateStackForRestore.
/// </summary>
public interface IRestoreNetworkStackCreator
{
    /// <summary>Creates the network stack of a restored network namespace.</summary>
    Errno CreateStackForRestore(out IStack? stack);
}

/// <summary>Stacks that supply a creator for new or restored namespaces (Go StackCreatorProvider).</summary>
public interface IStackCreatorProvider
{
    INetworkStackCreator? RestoreNetworkNamespaceCreator();
}

/// <summary>Stacks that can take over another stack's configuration (Go stackConfigReplacer).</summary>
public interface IStackConfigReplacer
{
    void ReplaceConfig(IStack other);
}

/// <summary>Child stacks that restore from their root stack (Go childStackRestorer).</summary>
public interface IChildStackRestorer
{
    void RestoreChildStack(IStack? rootStack);
}

/// <summary>Stacks that add a subscriber only once (Go interfaceEventSubscriberEnsurer).</summary>
public interface IInterfaceEventSubscriberEnsurer
{
    void EnsureInterfaceEventSubscriber(IInterfaceEventSubscriber sub);
}

/// <summary>Root stacks that drive child stacks on save and restore (Go childStackCallbackSetter).</summary>
public interface IChildStackCallbackSetter
{
    void SetChildStackCallbacks(Action pause, Action resume, Action restore);
}

/// <summary>A network namespace; see network_namespaces(7) (Go inet.Namespace).</summary>
public sealed partial class Namespace : INamespace
{
    private NsfsInode? _inode;

    // _stack is the network stack of this namespace.
    private IStack? _stack;

    // _creator creates the stacks of new network namespaces. If it is null,
    // no networking works in a namespaced network.
    private INetworkStackCreator? _creator;

    // _root is the owning root namespace of a non-root namespace.
    private Namespace? _root;

    private readonly bool _isRoot;

    private readonly UserNamespace _userNS;

    // _abstractSockets tracks abstract sockets in use.
    private readonly AbstractSocketNamespace _abstractSockets = new();

    // _netlinkMcastTable manages multicast group membership of netlink sockets.
    private McastTable? _netlinkMcastTable;

    private readonly Lock _childMu = new();
    private readonly List<Namespace> _children = [];
    private bool _restored;

    private Namespace(UserNamespace userNS, bool isRoot)
    {
        _userNS = userNS;
        _isRoot = isRoot;
    }

    /// <summary>
    /// Creates the root network namespace, whose creator makes the stacks of
    /// new namespaces. If creator is null, no networking works in a
    /// namespaced network (Go NewRootNamespace).
    /// </summary>
    public static Namespace NewRootNamespace(IStack? stack, INetworkStackCreator? creator, UserNamespace userNS)
    {
        var n = new Namespace(userNS, true)
        {
            _stack = stack,
            _creator = creator,
            _netlinkMcastTable = McastTable.NewNetlinkMcastTable(),
        };
        if (stack is IInterfaceEventPublisher eventPublishingStack)
        {
            eventPublishingStack.AddInterfaceEventSubscriber(n._netlinkMcastTable);
        }
        n.BindStackCallbacks();
        n._abstractSockets.Init();
        return n;
    }

    /// <summary>Creates a new network namespace from root (Go NewNamespace).</summary>
    public static Namespace NewNamespace(Namespace root, UserNamespace userNS)
    {
        Namespace? rootNS = root.RootNamespace();
        var n = new Namespace(userNS, false)
        {
            _creator = root.EffectiveCreator(),
            _root = rootNS,
            _netlinkMcastTable = McastTable.NewNetlinkMcastTable(),
        };
        n.Init(false);
        rootNS.RegisterChild(n);
        return n;
    }

    /// <summary>The user namespace of this namespace.</summary>
    public UserNamespace UserNamespace() => _userNS;

    /// <summary>Sets the nsfs inode of the namespace.</summary>
    public void SetInode(NsfsInode inode) => _inode = inode;

    /// <summary>The nsfs inode of the namespace.</summary>
    public NsfsInode? GetInode() => _inode;

    /// <summary>Implements INamespace.Destroy.</summary>
    public void Destroy(IContext ctx)
    {
        _root.UnregisterChild(this);
        Stack()?.Destroy();
    }

    /// <summary>Implements INamespace.Type.</summary>
    public string Type() => "net";

    /// <summary>Takes a reference through the nsfs inode.</summary>
    public void IncRef() => _inode!.IncRef();

    /// <summary>Drops a reference through the nsfs inode.</summary>
    public void DecRef(IContext ctx) => _inode!.DecRef(ctx);

    /// <summary>The network stack, or null if none is configured.</summary>
    public IStack? Stack() => _stack;

    /// <summary>Reports whether this is the root network namespace.</summary>
    public bool IsRoot() => _isRoot;

    /// <summary>Restores the namespace with stack. Only for kernel restore.</summary>
    public void RestoreRootStack(IStack? stack) => RestoreRootStackImpl(stack);

    /// <summary>Clears the stack. Only for kernel restore.</summary>
    public void ResetStack() => _stack = null;

    // Init creates the stack of a non-root namespace; restore is true for a
    // restored namespace.
    private void Init(bool restore)
    {
        // The root namespace gets its stack later.
        if (_isRoot)
        {
            return;
        }
        if (_stack is null && _creator is not null)
        {
            _stack = CreateFrom(_creator, restore);
            SubscribeInterfaceEvents();
        }
        EnsureInitialized();
    }

    private static IStack? CreateFrom(INetworkStackCreator creator, bool restore)
    {
        IStack? st;
        Errno err = restore && creator is IRestoreNetworkStackCreator rc ? rc.CreateStackForRestore(out st) : creator.CreateStack(out st);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.Message());
        }
        return st;
    }

    /// <summary>Runs Go's afterLoad hook: rebuilds what save does not keep.</summary>
    public void RestoreAfterLoad()
    {
        EnsureInitialized();
        if (_creator is null && _stack is not null)
        {
            _creator = CreatorFromStack(_stack);
        }
        if (_isRoot)
        {
            if (_stack is not null)
            {
                SubscribeInterfaceEvents();
                BindStackCallbacks();
            }
            return;
        }
        if (_root is not null)
        {
            _root.RegisterChild(this);
            _creator ??= _root.EffectiveCreator();
        }
        if (_stack is not null)
        {
            SubscribeInterfaceEvents();
            return;
        }
        if (_creator is not null)
        {
            _stack = CreateFrom(_creator, true);
            SubscribeInterfaceEvents();
        }
    }

    /// <summary>The abstract socket namespace.</summary>
    public AbstractSocketNamespace AbstractSockets() => _abstractSockets;

    /// <summary>The netlink multicast group table.</summary>
    public McastTable NetlinkMcastTable() => _netlinkMcastTable!;

    /// <summary>Reports whether ctx has capability cp in this namespace.</summary>
    public bool HasCapability(IContext ctx, Capability cp) => Auth.CredentialsFromContext(ctx).HasCapabilityIn(cp, _userNS);

    private void BindStackCallbacks()
    {
        if (!_isRoot || _stack is null)
        {
            return;
        }
        if (_stack is IChildStackCallbackSetter setter)
        {
            setter.SetChildStackCallbacks(PauseChildStacks, ResumeChildStacks, RestoreChildStacks);
        }
    }

    private Namespace RootNamespace() => _isRoot || _root is null ? this : _root;

    private void RegisterChild(Namespace child)
    {
        if (child._isRoot)
        {
            return;
        }
        lock (_childMu)
        {
            if (!_children.Contains(child))
            {
                _children.Add(child);
            }
        }
    }

    internal void UnregisterChildCore(Namespace child)
    {
        lock (_childMu)
        {
            _children.Remove(child);
        }
    }

    private Namespace[] ChildrenSlice()
    {
        lock (_childMu)
        {
            return [.. _children];
        }
    }

    private bool MarkRestored()
    {
        lock (_childMu)
        {
            if (_restored)
            {
                return false;
            }
            _restored = true;
            return true;
        }
    }

    /// <summary>Pauses the stacks of all child namespaces registered under this one.</summary>
    public void PauseChildStacks()
    {
        foreach (Namespace child in ChildrenSlice())
        {
            child.Stack()?.Pause();
        }
    }

    /// <summary>Resumes the stacks of all child namespaces registered under this one.</summary>
    public void ResumeChildStacks()
    {
        foreach (Namespace child in ChildrenSlice())
        {
            child.Stack()?.Resume();
        }
    }

    /// <summary>Restores the stacks of all child namespaces registered under this one.</summary>
    public void RestoreChildStacks()
    {
        foreach (Namespace child in ChildrenSlice())
        {
            child.RestoreChildFromRoot(_stack);
        }
    }

    private static INetworkStackCreator? CreatorFromStack(IStack? s)
    {
        if (s is null)
        {
            return null;
        }
        if (s is IStackCreatorProvider p && p.RestoreNetworkNamespaceCreator() is { } c)
        {
            return c;
        }
        return s as INetworkStackCreator;
    }

    private INetworkStackCreator? EffectiveCreator() => _creator ?? CreatorFromStack(_stack);

    /// <summary>The creator of this namespace's children.</summary>
    public INetworkStackCreator? Creator() => EffectiveCreator();

    /// <summary>Creates a child network namespace; a null userNS keeps this namespace's.</summary>
    public Namespace NewNetworkNamespace(UserNamespace? userNS) => NewNamespace(this, userNS ?? _userNS);

    private void EnsureInitialized()
    {
        if (!_abstractSockets.Initialized)
        {
            _abstractSockets.Init();
        }
        _netlinkMcastTable ??= McastTable.NewNetlinkMcastTable();
    }

    private void SubscribeInterfaceEvents()
    {
        if (_stack is null || _netlinkMcastTable is null)
        {
            return;
        }
        if (_stack is IInterfaceEventSubscriberEnsurer ensurer)
        {
            ensurer.EnsureInterfaceEventSubscriber(_netlinkMcastTable);
            return;
        }
        if (_stack is IInterfaceEventPublisher pub)
        {
            pub.AddInterfaceEventSubscriber(_netlinkMcastTable);
        }
    }

    private void RestoreRootStackImpl(IStack? stack)
    {
        EnsureInitialized();
        if (CreatorFromStack(stack) is { } c && _creator is null)
        {
            _creator = c;
        }
        if (_isRoot)
        {
            if (_stack is null)
            {
                _stack = stack;
                SubscribeInterfaceEvents();
                _stack?.Restore();
            }
            else if (stack is not null && !ReferenceEquals(_stack, stack))
            {
                if (_stack is IStackConfigReplacer replacer)
                {
                    _stack.ResetConfig();
                    replacer.ReplaceConfig(stack);
                    SubscribeInterfaceEvents();
                    _stack.Restore();
                }
                else
                {
                    _stack = stack;
                    SubscribeInterfaceEvents();
                    _stack.Restore();
                }
            }
            else
            {
                SubscribeInterfaceEvents();
                _stack?.Restore();
            }
            if (CreatorFromStack(_stack) is { } c2 && _creator is null)
            {
                _creator = c2;
            }
            BindStackCallbacks();
            RestoreChildStacks();
            return;
        }
        IStack? rootStack = stack;
        if (rootStack is null && _root is not null)
        {
            rootStack = _root._stack;
        }
        RestoreChildFromRoot(rootStack);
    }

    private void RestoreChildFromRoot(IStack? rootStack)
    {
        if (!MarkRestored())
        {
            return;
        }
        EnsureInitialized();
        if (CreatorFromStack(rootStack) is { } c && _creator is null)
        {
            _creator = c;
        }
        if (_stack is null && _creator is not null)
        {
            _stack = CreateFrom(_creator, true);
        }
        if (_stack is not null)
        {
            SubscribeInterfaceEvents();
            _stack.Restore();
            if (_stack is IChildStackRestorer restorer)
            {
                restorer.RestoreChildStack(rootStack);
            }
            _creator ??= CreatorFromStack(_stack);
        }
    }
}

/// <summary>Methods that Go defines on a possibly nil *Namespace.</summary>
internal static class NamespaceExtensions
{
    /// <summary>Removes child from n's children; a no-op on null.</summary>
    public static void UnregisterChild(this Namespace? n, Namespace child) => n?.UnregisterChildCore(child);
}

/// <summary>Creates TestStacks (Go testStackCreator).</summary>
internal sealed class TestStackCreator : INetworkStackCreator
{
    public Errno CreateStack(out IStack? stack)
    {
        stack = TestStack.NewTestStack();
        return Errno.NOERRNO;
    }
}
