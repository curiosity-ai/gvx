// Port of pkg/lisafs/fd.go, the reference counts of control_fd_refs.go,
// open_fd_refs.go, and bound_socket_fd_refs.go (as AtomicRefCount), and the
// lists of control_fd_list.go and open_fd_list.go (as Gvx.Ilist lists).
//
// Go's callback parameters (recordStat, recordDirent, getLinkBuf, and
// getValueBuf) become the ref structs StatRecorder, DirentRecorder, and
// PayloadGetter, so handlers pass them without allocating.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ilist;
using Gvx.Refs;
using Gvx.Sync;
using AbiLinux = Gvx.Abi.Linux;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Lisafs;

/// <summary>Any FD a connection tracks (Go: genericFD, a refs.RefCounter).</summary>
public interface IGenericFD
{
    void IncRef();

    void DecRef();
}

/// <summary>Links an OpenFD into its control FD's list (Go: openFDEntry).</summary>
internal struct OpenFDLinker : ILinker<OpenFD>
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ref Entry<OpenFD> Links(OpenFD elem) => ref elem.ControlEntry;
}

/// <summary>
/// The gateway to a node of the backing filesystem tree (Go:
/// lisafs.ControlFD). Path-based operations go through it. Each control FD
/// holds a reference on its node for its entire lifetime. Implementations
/// usually derive from it and pass themselves to Init, as Go embeds it.
/// </summary>
public class ControlFD : IGenericFD, ICheckedObject
{
    private AtomicRefCount _refs;

    /// <summary>Links in the node's control FD list; protected by the node's controlFDsMu.</summary>
    internal Entry<ControlFD> NodeEntry;

    private Node _node = null!;

    private RWMutex _openFDsMu;

    // All FDs opened on this FD. Each holds a reference on this FD.
    private Ilist.List<OpenFD, OpenFDLinker> _openFDs;

    private Connection _conn = null!;
    private ushort _ftype;
    private IControlFDImpl _impl = null!;

    /// <summary>The implementation that owns this FD.</summary>
    public IControlFDImpl Impl => _impl;

    internal Node NodeRef => _node;

    /// <summary>Adds a reference.</summary>
    public void IncRef() => _refs.IncRef(this);

    /// <summary>The current reference count, for tests.</summary>
    public long ReadRefs() => _refs.ReadRefs();

    /// <summary>
    /// Drops a reference (Go: ControlFD.DecRef). The last one takes the
    /// server's rename mutex for reading and destroys the FD.
    /// </summary>
    public void DecRef()
    {
        if (_refs.DecRef(this))
        {
            ref var renameMu = ref _conn.Srv.RenameMu;
            renameMu.RLock();
            try
            {
                DestroyLocked();
            }
            finally
            {
                renameMu.RUnlock();
            }
        }
    }

    /// <summary>Drops a reference with the rename mutex already held for reading (Go: DecRefLocked).</summary>
    public void DecRefLocked()
    {
        if (_refs.DecRef(this))
        {
            DestroyLocked();
        }
    }

    private void DestroyLocked()
    {
        // Update node's control FD list.
        _node.RemoveFD(this);
        // Drop ref on node.
        _node.DecRef();
        // Let the FD implementation clean up.
        _impl.Close();
    }

    /// <summary>
    /// Inserts the FD into the tree with one reference owned by the caller
    /// (Go: ControlFD.Init). The caller's reference on node moves to the FD.
    /// The rename mutex must be held for reading.
    /// </summary>
    public void Init(Connection c, Node node, FileMode mode, IControlFDImpl impl)
    {
        _conn = c;
        _node = node;
        _impl = impl;
        _ftype = mode.FileType().Value;
        _refs.InitRefs(this);
        node.InsertFD(this);
    }

    /// <summary>The connection of this FD.</summary>
    public Connection Conn() => _conn;

    /// <summary>The file type bits of the backing file.</summary>
    public FileMode FileType() => new(_ftype);

    public bool IsDir() => _ftype == AbiLinux.S_IFDIR;

    public bool IsRegular() => _ftype == AbiLinux.S_IFREG;

    public bool IsSymlink() => _ftype == AbiLinux.S_IFLNK;

    public bool IsSocket() => _ftype == AbiLinux.S_IFSOCK;

    /// <summary>The node this FD was opened on.</summary>
    public Node Node() => _node;

    /// <summary>Drops the caller's reference to an unpublished FD (Go: RemoveFromConn, deprecated).</summary>
    public void RemoveFromConn() => DecRefLocked();

    internal void AddOpenFD(OpenFD fd)
    {
        _openFDsMu.Lock();
        _openFDs.PushBack(fd);
        _openFDsMu.Unlock();
    }

    internal void RemoveOpenFD(OpenFD fd)
    {
        _openFDsMu.Lock();
        _openFDs.Remove(fd);
        _openFDsMu.Unlock();
    }

    /// <summary>Calls Renamed on each open FD with the list read locked (Go: forEachOpenFD).</summary>
    internal void NotifyOpenFDsRenamed()
    {
        _openFDsMu.RLock();
        try
        {
            for (OpenFD? ofd = _openFDs.Front(); ofd is not null; ofd = ofd.ControlEntry.Next)
            {
                ofd.Impl.Renamed();
            }
        }
        finally
        {
            _openFDsMu.RUnlock();
        }
    }

    // The safelyRead, safelyWrite, and safelyGlobal lock sequences of Go.

    internal void EnterRead()
    {
        _conn.Srv.RenameMu.RLock();
        _node.OpMu.RLock();
    }

    internal void ExitRead()
    {
        _node.OpMu.RUnlock();
        _conn.Srv.RenameMu.RUnlock();
    }

    internal void EnterWrite()
    {
        _conn.Srv.RenameMu.RLock();
        _node.OpMu.Lock();
    }

    internal void ExitWrite()
    {
        _node.OpMu.Unlock();
        _conn.Srv.RenameMu.RUnlock();
    }

    public string RefType() => "lisafs.ControlFD";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>
/// An open file descriptor on the protocol (Go: lisafs.OpenFD). It holds a
/// reference on the control FD it was opened on.
/// </summary>
public class OpenFD : IGenericFD, ICheckedObject
{
    private AtomicRefCount _refs;

    /// <summary>Links in the control FD's open FD list; protected by its openFDsMu.</summary>
    internal Entry<OpenFD> ControlEntry;

    private ControlFD _controlFD = null!;
    private bool _readable;
    private bool _writable;
    private IOpenFDImpl _impl = null!;

    /// <summary>The implementation that owns this FD.</summary>
    public IOpenFDImpl Impl => _impl;

    internal ControlFD Control => _controlFD;

    internal bool Readable => _readable;

    internal bool Writable => _writable;

    /// <summary>The implementation of the control FD this FD was opened on (Go: OpenFD.ControlFD).</summary>
    public IControlFDImpl ControlFD() => _controlFD.Impl;

    public void IncRef() => _refs.IncRef(this);

    public long ReadRefs() => _refs.ReadRefs();

    /// <summary>Drops a reference; the last one unlinks the FD and releases its control FD.</summary>
    public void DecRef()
    {
        if (_refs.DecRef(this))
        {
            _controlFD.RemoveOpenFD(this);
            _controlFD.DecRef(); // Drop the ref on the control FD.
            _impl.Close();
        }
    }

    /// <summary>Initializes the FD with one reference owned by the caller (Go: OpenFD.Init).</summary>
    public void Init(ControlFD cfd, uint flags, IOpenFDImpl impl)
    {
        _refs.InitRefs(this);
        _controlFD = cfd;
        uint accessMode = flags & AbiLinux.O_ACCMODE;
        _readable = accessMode == AbiLinux.O_RDONLY || accessMode == AbiLinux.O_RDWR;
        _writable = accessMode == AbiLinux.O_WRONLY || accessMode == AbiLinux.O_RDWR;
        _impl = impl;
        cfd.IncRef(); // Holds a ref on cfd for its lifetime.
        cfd.AddOpenFD(this);
    }

    public string RefType() => "lisafs.OpenFD";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>
/// A socket bound on the server (Go: lisafs.BoundSocketFD). It holds a
/// reference on the control FD it is bound to.
/// </summary>
public class BoundSocketFD : IGenericFD, ICheckedObject
{
    private AtomicRefCount _refs;
    private ControlFD _controlFD = null!;
    private IBoundSocketFDImpl _impl = null!;

    /// <summary>The implementation that owns this FD.</summary>
    public IBoundSocketFDImpl Impl => _impl;

    internal ControlFD Control => _controlFD;

    /// <summary>The implementation of the control FD this FD was bound on.</summary>
    public IControlFDImpl ControlFD() => _controlFD.Impl;

    public void IncRef() => _refs.IncRef(this);

    public long ReadRefs() => _refs.ReadRefs();

    public void DecRef()
    {
        if (_refs.DecRef(this))
        {
            _controlFD.DecRef(); // Drop the ref on the control FD.
            _impl.Close();
        }
    }

    /// <summary>Initializes the FD with one reference owned by the caller.</summary>
    public void Init(ControlFD cfd, IBoundSocketFDImpl impl)
    {
        _refs.InitRefs(this);
        _controlFD = cfd;
        _impl = impl;
        cfd.IncRef(); // Holds a ref on cfd for its lifetime.
    }

    public string RefType() => "lisafs.BoundSocketFD";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>
/// Collects WalkStat results into the response payload (Go: the
/// recordStat callback).
/// </summary>
public ref struct StatRecorder
{
    private readonly Span<byte> _buf;
    private int _pos;
    private ushort _num;

    internal StatRecorder(Span<byte> buf, int pos)
    {
        _buf = buf;
        _pos = pos;
    }

    internal readonly int Pos => _pos;

    internal readonly ushort Count => _num;

    /// <summary>Appends one stat result.</summary>
    public void Record(in Statx s)
    {
        _pos += s.MarshalUnsafe(_buf[_pos..]);
        _num++;
    }
}

/// <summary>
/// Collects Getdent64 results into the response payload, growing it as
/// needed (Go: the recordDirent callback).
/// </summary>
public ref struct DirentRecorder
{
    /// <summary>The maximum size of a host dirent on amd64 (Go: unixDirentMaxSize).</summary>
    internal const uint UnixDirentMaxSize = 280;

    private readonly ICommunicator _comm;
    private Span<byte> _buf;
    private uint _pos;
    private ushort _num;

    internal DirentRecorder(ICommunicator comm, uint pos)
    {
        _comm = comm;
        _pos = pos;
        // Request enough space for 10 dirents; Record extends it when needed.
        _buf = comm.PayloadBuf(pos + 10 * UnixDirentMaxSize);
    }

    internal readonly uint Pos => _pos;

    internal readonly ushort Count => _num;

    internal readonly Span<byte> Buf => _buf;

    /// <summary>Appends one dirent.</summary>
    public void Record(in Dirent64 d)
    {
        int size = d.SizeBytes();
        if (_pos + size > _buf.Length)
        {
            // Ask for 10 large dirents worth of more space.
            _buf = _comm.PayloadBuf(_pos + 10 * UnixDirentMaxSize);
        }
        d.MarshalBytes(_buf[(int)_pos..]);
        _pos += (uint)size;
        _num++;
    }
}

/// <summary>
/// Hands out the response area after a fixed prefix (Go: the getLinkBuf
/// and getValueBuf callbacks).
/// </summary>
public readonly ref struct PayloadGetter
{
    private readonly ICommunicator _comm;
    private readonly uint _meta;

    internal PayloadGetter(ICommunicator comm, uint meta)
    {
        _comm = comm;
        _meta = meta;
    }

    /// <summary>Returns a buffer of size bytes for the response data.</summary>
    public Span<byte> Get(uint size) => _comm.PayloadBuf(size + _meta)[(int)_meta..];
}

// There are four concurrency guarantees for these methods:
//
// none: the method may run concurrently with any other method on any FD.
//
// read: the method excludes any write or global operation that mutates the
// tree at this node, but may run concurrently with other read methods.
//
// write: the method excludes any read, write, or global operation on this
// node. Write operations elsewhere in the tree may run concurrently.
//
// global: the method excludes every read, write, or global operation.
//
// Read and write methods run with the server's rename mutex held for reading
// and the node's opMu held for reading or writing. Global methods hold the
// rename mutex for writing. Per-method exceptions are noted below.

/// <summary>
/// The implementation of a ControlFD (Go: lisafs.ControlFDImpl). Methods
/// that create FDs transfer one reference on each to the caller. Names are
/// path components the server has checked.
/// </summary>
public interface IControlFDImpl
{
    /// <summary>The ControlFD this implementation owns.</summary>
    ControlFD FD();

    /// <summary>Releases resources when the last reference goes. No guarantee.</summary>
    void Close();

    /// <summary>stat(2) results for this FD. Read guarantee.</summary>
    Errno Stat(out Statx stat);

    /// <summary>
    /// Sets the attributes stat.Mask names. Returns the mask of attributes
    /// that failed and one of their errors in failureErr. Write guarantee.
    /// </summary>
    uint SetStat(in SetStatReq stat, out Errno failureErr);

    /// <summary>Walks one component and opens a ControlFD on it. Read guarantee.</summary>
    Errno Walk(ByteString name, out ControlFD? child, out Statx childStat);

    /// <summary>
    /// Walks several components and records each stat in order, stopping
    /// after a symlink. An empty first component records this directory.
    /// Read guarantee.
    /// </summary>
    Errno WalkStat(StringArray path, ref StatRecorder recordStat);

    /// <summary>Opens this file with open(2) flags; hostFD is -1 if none. Read guarantee.</summary>
    Errno Open(uint flags, out OpenFD? openFD, out int hostFD);

    /// <summary>Creates and opens a regular file in this directory. Write guarantee.</summary>
    Errno OpenCreate(FileMode mode, uint uid, uint gid, ByteString name, uint flags, out ControlFD? child, out Statx childStat, out OpenFD? openFD, out int hostFD);

    /// <summary>Creates a directory. Write guarantee.</summary>
    Errno Mkdir(FileMode mode, uint uid, uint gid, ByteString name, out ControlFD? child, out Statx childStat);

    /// <summary>Creates a file of the type in mode. Write guarantee.</summary>
    Errno Mknod(FileMode mode, uint uid, uint gid, ByteString name, uint minor, uint major, out ControlFD? child, out Statx childStat);

    /// <summary>Creates a symlink to target. Write guarantee.</summary>
    Errno Symlink(ByteString name, ByteString target, uint uid, uint gid, out ControlFD? child, out Statx childStat);

    /// <summary>
    /// Creates a hard link to this file in dir. Write guarantee for dir,
    /// read guarantee for this file.
    /// </summary>
    Errno Link(IControlFDImpl dir, ByteString name, out ControlFD? child, out Statx childStat);

    /// <summary>File system information. Read guarantee.</summary>
    Errno StatFS(out StatFS statFS);

    /// <summary>Writes the symlink target into getLinkBuf's buffer and returns its length. Read guarantee.</summary>
    Errno Readlink(PayloadGetter getLinkBuf, out ushort n);

    /// <summary>Connects to this Unix socket; returns a non-blocking host socket. Read guarantee.</summary>
    Errno Connect(uint sockType, out int sockFD);

    /// <summary>Connect with the given effective IDs. Read guarantee.</summary>
    Errno ConnectWithCreds(uint sockType, uint uid, uint gid, out int sockFD);

    /// <summary>ConnectWithCreds with supplementary groups. Read guarantee.</summary>
    Errno ConnectWithGroups(uint sockType, uint uid, uint gid, uint[] groups, out int sockFD);

    /// <summary>
    /// Creates and binds a host Unix socket. Returns its ControlFD, a
    /// BoundSocketFD, and a host FD for event notifications. Write guarantee.
    /// </summary>
    Errno BindAt(ByteString name, uint sockType, FileMode mode, uint uid, uint gid, out ControlFD? child, out Statx childStat, out BoundSocketFD? boundSocketFD, out int hostFD);

    /// <summary>Removes name with unlinkat(2) flags. Write guarantee.</summary>
    Errno Unlink(ByteString name, uint flags);

    /// <summary>Renames oldName in this directory to newName in newDir. Global guarantee.</summary>
    Errno RenameAt(ByteString oldName, IControlFDImpl newDir, ByteString newName);

    /// <summary>RenameAt with renameat2(2) flags. Global guarantee.</summary>
    Errno RenameAt2(ByteString oldName, IControlFDImpl newDir, ByteString newName, uint flags);

    /// <summary>Tells the implementation the file was renamed. Global guarantee.</summary>
    void Renamed();

    /// <summary>
    /// Writes an extended attribute into getValueBuf's buffer and returns
    /// its length. size may be 0; the server caps it at XATTR_SIZE_MAX.
    /// Read guarantee.
    /// </summary>
    Errno GetXattr(ByteString name, uint size, PayloadGetter getValueBuf, out ushort n);

    /// <summary>Sets an extended attribute. Write guarantee.</summary>
    Errno SetXattr(ByteString name, ByteString value, uint flags);

    /// <summary>Lists extended attribute names; the server caps size at XATTR_LIST_MAX. Read guarantee.</summary>
    Errno ListXattr(ulong size, out StringArray names);

    /// <summary>Removes an extended attribute. Write guarantee.</summary>
    Errno RemoveXattr(ByteString name);
}

/// <summary>
/// The implementation of an OpenFD (Go: lisafs.OpenFDImpl). These methods
/// neither traverse nor modify the tree.
/// </summary>
public interface IOpenFDImpl
{
    /// <summary>The OpenFD this implementation owns.</summary>
    OpenFD FD();

    /// <summary>Releases resources when the last reference goes. No guarantee.</summary>
    void Close();

    /// <summary>stat(2) results. Read guarantee.</summary>
    Errno Stat(out Statx stat);

    /// <summary>fsync(2). Read guarantee.</summary>
    Errno Sync();

    /// <summary>Writes buf at off and returns the count written. Write guarantee.</summary>
    Errno Write(ReadOnlySpan<byte> buf, ulong off, out ulong n);

    /// <summary>Reads into buf from off and returns the count read. Read guarantee.</summary>
    Errno Read(Span<byte> buf, ulong off, out ulong n);

    /// <summary>fallocate(2). Write guarantee.</summary>
    Errno Allocate(ulong mode, ulong off, ulong length);

    /// <summary>Implementation-specific cleanup. Read guarantee.</summary>
    Errno Flush();

    /// <summary>
    /// Reads directory entries, recording each; seek0 restarts at the
    /// beginning. Read guarantee.
    /// </summary>
    Errno Getdent64(uint count, bool seek0, ref DirentRecorder recordDirent);

    /// <summary>Tells the implementation the file was renamed. Global guarantee.</summary>
    void Renamed();
}

/// <summary>A host socket the sandbox bound (Go: lisafs.BoundSocketFDImpl).</summary>
public interface IBoundSocketFDImpl
{
    /// <summary>The BoundSocketFD this implementation owns.</summary>
    BoundSocketFD FD();

    /// <summary>listen(2). Read guarantee.</summary>
    Errno Listen(int backlog);

    /// <summary>Accepts a connection; returns its host FD and peer address. Read guarantee.</summary>
    Errno Accept(out int fd, out ByteString peerAddr);

    /// <summary>Releases resources when the last reference goes. No guarantee.</summary>
    void Close();
}
