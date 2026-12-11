// Port of pkg/sentry/kernel/uts_namespace.go, ipc_namespace.go, and
// ipc_namespace_xplat.go.

using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using MqRegistry = Gvx.Sentry.Kernel.Mq.Registry;
using MqfsPkg = Gvx.Sentry.Fsimpl.Mqfs.RegistryImpl;
using MsgqueueRegistry = Gvx.Sentry.Kernel.Msgqueue.Registry;
using NsfsInode = Gvx.Sentry.Fsimpl.Nsfs.Inode;
using SemaphoreRegistry = Gvx.Sentry.Kernel.Semaphore.Registry;
using ShmRegistry = Gvx.Sentry.Kernel.Shm.Registry;

namespace Gvx.Sentry.Kernel;

/// <summary>A user namespace as an nsfs namespace (Go: *auth.UserNamespace implements vfs.Namespace).</summary>
internal sealed class UserNamespaceAdapter(UserNamespace ns) : INamespace
{
    public string Type() => ns.Type();

    public void Destroy(IContext ctx) => ns.Destroy(ctx);

    public UserNamespace UserNamespace() => ns;
}

/// <summary>A UTS namespace (Go: UTSNamespace).</summary>
public sealed partial class UTSNamespace : INamespace
{
    private readonly Lock _mu = new();
    private string _hostName;
    private bool _hostNameChanged;
    private string _domainName;
    private bool _domainNameChanged;
    private UserNamespace _userns = null!;
    private NsfsInode? _inode;

    /// <summary>Returns a namespace (Go: NewUTSNamespace).</summary>
    public UTSNamespace(string hostName, string domainName, UserNamespace userns)
    {
        _hostName = hostName;
        _domainName = domainName;
        _userns = userns;
    }

    /// <summary>The host name.</summary>
    public string HostName()
    {
        lock (_mu)
        {
            return _hostName;
        }
    }

    /// <summary>Sets the host name.</summary>
    public void SetHostName(string host)
    {
        lock (_mu)
        {
            _hostName = host;
            _hostNameChanged = true;
        }
    }

    /// <summary>The domain name.</summary>
    public string DomainName()
    {
        lock (_mu)
        {
            return _domainName;
        }
    }

    /// <summary>Sets the domain name.</summary>
    public void SetDomainName(string domain)
    {
        lock (_mu)
        {
            _domainName = domain;
            _domainNameChanged = true;
        }
    }

    public UserNamespace UserNamespace() => _userns;

    public string Type() => "uts";

    public void Destroy(IContext ctx)
    {
    }

    /// <summary>Sets the nsfs inode.</summary>
    public void SetInode(NsfsInode inode)
    {
        lock (_mu)
        {
            _inode = inode;
        }
    }

    /// <summary>The nsfs inode.</summary>
    public NsfsInode? GetInode()
    {
        lock (_mu)
        {
            return _inode;
        }
    }

    public void IncRef()
    {
        lock (_mu)
        {
            _inode!.IncRef();
        }
    }

    public void DecRef(IContext ctx)
    {
        lock (_mu)
        {
            _inode!.DecRef(ctx);
        }
    }

    /// <summary>Returns a copy owned by userns (Go: Clone).</summary>
    public UTSNamespace Clone(UserNamespace userns)
    {
        lock (_mu)
        {
            return new UTSNamespace(_hostName, _domainName, userns)
            {
                _hostNameChanged = _hostNameChanged,
                _domainNameChanged = _domainNameChanged,
            };
        }
    }

    /// <summary>Restores spec values unless the guest changed them (Go: RestoreSpecValues).</summary>
    public void RestoreSpecValues(string hostName, string domainName)
    {
        lock (_mu)
        {
            if (!_hostNameChanged)
            {
                _hostName = hostName;
            }
            if (!_domainNameChanged)
            {
                _domainName = domainName;
            }
        }
    }
}

/// <summary>An IPC namespace (Go: IPCNamespace).</summary>
public sealed partial class IPCNamespace : INamespace, Gvx.Sentry.Fsimpl.Mqfs.IIpcNamespace
{
    private NsfsInode? _inode;
    private UserNamespace _userNS = null!;
    private MsgqueueRegistry _queues = null!;
    private SemaphoreRegistry _semaphores = null!;
    private ShmRegistry _shms = null!;
    private MqRegistry? _posixQueues;

    /// <summary>Returns a namespace (Go: NewIPCNamespace).</summary>
    public IPCNamespace(UserNamespace userNS)
    {
        _userNS = userNS;
        _queues = new MsgqueueRegistry(userNS);
        _semaphores = new SemaphoreRegistry(userNS);
        _shms = new ShmRegistry(userNS);
    }

    public string Type() => "ipc";

    public void Destroy(IContext ctx)
    {
        _shms.Release(ctx);
        _posixQueues?.Destroy(ctx);
    }

    public void SetInode(NsfsInode inode) => _inode = inode;

    public NsfsInode? GetInode() => _inode;

    public UserNamespace UserNamespace() => _userNS;

    public MsgqueueRegistry MsgqueueRegistry() => _queues;

    public SemaphoreRegistry SemaphoreRegistry() => _semaphores;

    public ShmRegistry ShmRegistry() => _shms;

    /// <summary>Creates the mqueue registry (Go: InitPosixQueues).</summary>
    public Errno InitPosixQueues(IContext ctx, VirtualFilesystem vfsObj, Credentials creds)
    {
        if (_posixQueues is not null)
        {
            throw new InvalidOperationException("IPCNamespace.InitPosixQueues: already initialized");
        }
        var err = MqfsPkg.NewRegistryImpl(ctx, vfsObj, creds, out var impl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _posixQueues = new MqRegistry(_userNS, impl!);
        return Errno.NOERRNO;
    }

    public MqRegistry? PosixQueues() => _posixQueues;

    public void IncRef() => _inode!.IncRef();

    public void DecRef(IContext ctx) => _inode!.DecRef(ctx);
}
