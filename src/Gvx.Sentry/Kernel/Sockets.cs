// Port of the socket table of pkg/sentry/kernel/kernel.go (SocketRecord,
// RecordSocket, DeleteSocket, ListSockets), PIDNamespacedIDs from
// threads.go, and GetNetworkNamespace from task_net.go.

using Gvx.Sentry.Vfs;
using InetNamespace = Gvx.Sentry.Inet.Namespace;

namespace Gvx.Sentry.Kernel;

/// <summary>A socket in the system-wide socket table (Go: SocketRecord).</summary>
public sealed partial class SocketRecord
{
    internal Kernel? K;

    /// <summary>The socket. The table holds no reference on it.</summary>
    public FileDescription Sock = null!;

    /// <summary>The socket table entry number.</summary>
    public ulong ID;
}

public sealed partial class Kernel : UniqueId.IProvider
{
    private readonly Gvx.Sentry.Socket.Netlink.Port.Manager _netlinkPorts = new();

    /// <summary>The netlink port manager (Go: NetlinkPorts).</summary>
    public Gvx.Sentry.Socket.Netlink.Port.Manager NetlinkPorts() => _netlinkPorts;

    private readonly Dictionary<FileDescription, SocketRecord> _sockets = new(ReferenceEqualityComparer.Instance);
    private ulong _nextSocketRecord;

    /// <summary>
    /// Adds a socket to the system-wide socket table. The caller must hold a
    /// reference to sock; the table holds none.
    /// </summary>
    public void RecordSocket(FileDescription sock)
    {
        lock (_extMu)
        {
            if (_sockets.ContainsKey(sock))
            {
                throw new InvalidOperationException("Socket added twice");
            }
            ulong id = _nextSocketRecord++;
            _sockets[sock] = new SocketRecord { K = this, ID = id, Sock = sock };
        }
    }

    /// <summary>Removes a socket from the system-wide socket table.</summary>
    public void DeleteSocket(FileDescription sock)
    {
        lock (_extMu)
        {
            _sockets.Remove(sock);
        }
    }

    /// <summary>
    /// Returns a snapshot of all sockets. Go iterates a map; the port returns
    /// insertion order, one of Go's possible orders.
    /// </summary>
    public List<SocketRecord> ListSockets()
    {
        lock (_extMu)
        {
            return [.. _sockets.Values];
        }
    }
}

public sealed partial class ThreadGroup
{
    // Preconditions: Pidns.Owner.Mu is locked.
    internal Dictionary<PIDNamespace, ThreadID> PIDNamespacedIDsLocked()
    {
        var ids = new Dictionary<PIDNamespace, ThreadID>(ReferenceEqualityComparer.Instance);
        for (PIDNamespace? ns = Pidns; ns is not null; ns = ns.Parent)
        {
            if (!ns.Tgids.TryGetValue(this, out ThreadID id))
            {
                throw new InvalidOperationException("thread group not visible in its own or an ancestor PID namespace");
            }
            ids[ns] = id;
        }
        return ids;
    }
}

public sealed partial class PIDNamespace
{
    /// <summary>
    /// Maps each PID namespace in which the thread group tid (looked up in
    /// this namespace) is visible to its PID there, or returns null.
    /// </summary>
    public Dictionary<PIDNamespace, ThreadID>? PIDNamespacedIDs(ThreadID tid)
    {
        Owner.Mu.RLock();
        try
        {
            return ThreadGroupWithIDLocked(tid)?.PIDNamespacedIDsLocked();
        }
        finally
        {
            Owner.Mu.RUnlock();
        }
    }
}

public sealed partial class Task
{
    /// <summary>
    /// Maps each PID namespace in which t's thread group is visible to the
    /// thread group's PID there.
    /// </summary>
    public Dictionary<PIDNamespace, ThreadID> PIDNamespacedIDs()
    {
        ThreadGroup tg = Tg;
        tg.Pidns.Owner.Mu.RLock();
        try
        {
            return tg.PIDNamespacedIDsLocked();
        }
        finally
        {
            tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>Returns the network namespace with an extra reference, or null.</summary>
    public InetNamespace? GetNetworkNamespace()
    {
        lock (Mu)
        {
            InetNamespace? netns = _netns;
            netns?.IncRef();
            return netns;
        }
    }
}

public sealed partial class Task
{
    /// <summary>The network stack of the task's network namespace (Go: NetworkContext).</summary>
    public Inet.IStack? NetworkContext() => NetworkNamespace()?.Stack();
}

public sealed partial class Task : Gvx.Tcpip.IPacketOwner
{
    /// <summary>The filesystem KUID, as the owner of packets (Go: Task.KUID).</summary>
    public uint KUID() => Credentials().FilesystemKUID.Value;

    /// <summary>The filesystem KGID, as the owner of packets (Go: Task.KGID).</summary>
    public uint KGID() => Credentials().FilesystemKGID.Value;
}
