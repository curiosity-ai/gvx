// Port of pkg/lisafs/handlers.go.
//
// Go wraps each locked section in safelyRead, safelyWrite, or safelyGlobal
// closures; the port inlines the same lock sequences. Go's error handling
// quirks are kept: ReadLinkAt and FListXattr ignore the deleted-node check's
// error, and Listen and Accept never drop their bound socket reference.

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using AbiLinux = Gvx.Abi.Linux;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Lisafs;

public static partial class Lisafs
{
    private const uint AllowedOpenFlags = AbiLinux.O_ACCMODE | AbiLinux.O_TRUNC;

    private const uint SetStatSupportedMask = AbiLinux.STATX_MODE | AbiLinux.STATX_UID | AbiLinux.STATX_GID |
        AbiLinux.STATX_SIZE | AbiLinux.STATX_ATIME | AbiLinux.STATX_MTIME;

    /// <summary>The handlers indexed by MID (Go: handlers).</summary>
    public static RPCHandler?[] DefaultHandlers =>
    [
        ErrorHandler,
        MountHandler,
        ChannelHandler,
        FStatHandler,
        SetStatHandler,
        WalkHandler,
        WalkStatHandler,
        OpenAtHandler,
        OpenCreateAtHandler,
        CloseHandler,
        FSyncHandler,
        PWriteHandler,
        PReadHandler,
        MkdirAtHandler,
        MknodAtHandler,
        SymlinkAtHandler,
        LinkAtHandler,
        FStatFSHandler,
        FAllocateHandler,
        ReadLinkAtHandler,
        FlushHandler,
        ConnectHandler,
        UnlinkAtHandler,
        RenameAtHandler,
        Getdents64Handler,
        FGetXattrHandler,
        FSetXattrHandler,
        FListXattrHandler,
        FRemoveXattrHandler,
        BindAtHandler,
        ListenHandler,
        AcceptHandler,
        ConnectWithCredsHandler,
        RenameAt2Handler,
        ConnectWithGroupsHandler,
    ];

    /// <summary>Handles Error; the client never sends it.</summary>
    public static Errno ErrorHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        return Errno.EINVAL;
    }

    /// <summary>Handles Mount. A connection is mounted only once.</summary>
    public static Errno MountHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (!c.TryMount())
        {
            Log.Warningf($"received Mount request on a connection which is mounted or is being mounted, mountPath = {GoText.Quote(c.MountPath)}");
            return Errno.EBUSY;
        }
        ControlFD? mountPointFD = null;
        int mountPointHostFD = -1;
        Statx mountPointStat = default;
        Errno err;
        var s = c.Srv;
        Node mountNode = s.Root;
        s.RenameMu.RLock();
        try
        {
            // Keep an extra ref on mountNode so it exists during the walk.
            mountNode.IncRef();
            try
            {
                err = MountWalk(c, ref mountNode, out mountPointFD, out mountPointStat, out mountPointHostFD);
            }
            finally
            {
                // Drop the extra ref on whatever mountNode is now.
                mountNode.DecRef();
            }
        }
        finally
        {
            s.RenameMu.RUnlock();
        }
        if (err != Errno.NOERRNO)
        {
            c.ClearMounted();
            return err;
        }
        if (mountPointHostFD >= 0)
        {
            comm.DonateFD(mountPointHostFD);
        }
        var resp = new MountResp
        {
            Root = new Inode { ControlFD = c.PublishFD(mountPointFD!), Stat = mountPointStat },
            SupportedMs = c.Impl().SupportedMessages(),
            MaxMessageSize = c.MaxMessageSize,
        };
        respLen = (uint)resp.SizeBytes();
        resp.MarshalBytes(comm.PayloadBuf(respLen));
        return Errno.NOERRNO;
    }

    private static Errno MountWalk(Connection c, ref Node mountNode, out ControlFD? fd, out Statx stat, out int hostFD)
    {
        fd = null;
        stat = default;
        hostFD = -1;
        // Walk to the mount point.
        var pit = Fspath.Path.Parse(c.MountPath).Begin;
        while (pit.Ok())
        {
            var curName = pit.Component;
            var e = CheckSafeName(curName);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            mountNode.OpMu.RLock();
            if (mountNode.IsDeleted())
            {
                mountNode.OpMu.RUnlock();
                return Errno.ENOENT;
            }
            Node? next;
            lock (mountNode.ChildrenMu)
            {
                next = mountNode.LookupChildLocked(curName);
                if (next is null)
                {
                    next = new Node();
                    next.InitLocked(new ByteString(curName), mountNode);
                }
                else
                {
                    next.IncRef();
                }
            }
            mountNode.OpMu.RUnlock();
            // next has an extra ref as needed. Drop the extra ref on mountNode.
            mountNode.DecRef();
            pit = pit.Next();
            mountNode = next;
        }
        // Provide Mount with read concurrency guarantee.
        mountNode.OpMu.RLock();
        try
        {
            if (mountNode.IsDeleted())
            {
                return Errno.ENOENT;
            }
            return c.Impl().Mount(c, mountNode, out fd, out stat, out hostFD);
        }
        finally
        {
            mountNode.OpMu.RUnlock();
        }
    }

    /// <summary>Handles Channel.</summary>
    public static Errno ChannelHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var e = c.CreateChannel(c.MaxMessageSize, out var ch, out var desc, out int fdSock);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        // Service the channel on its own thread.
        c.StartService(ch!);
        int clientDataFD = Posix.Dup(desc.FD);
        if (clientDataFD < 0)
        {
            Posix.Close(fdSock);
            ch!.Shutdown();
            return HostErrno.FromResult(clientDataFD);
        }
        // Respond with the new channel.
        comm.DonateFD(clientDataFD);
        comm.DonateFD(fdSock);
        var resp = new ChannelResp { DataOffset = desc.Offset, DataLength = (ulong)desc.Length };
        respLen = ChannelResp.EncodedSize;
        resp.MarshalUnsafe(comm.PayloadBuf(respLen));
        return Errno.NOERRNO;
    }

    /// <summary>Handles FStat.</summary>
    public static Errno FStatHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(StatReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            Statx resp;
            switch (fd)
            {
                case ControlFD t:
                    t.EnterRead();
                    try
                    {
                        err = t.Impl.Stat(out resp);
                    }
                    finally
                    {
                        t.ExitRead();
                    }
                    break;
                case OpenFD t:
                    t.Control.EnterRead();
                    try
                    {
                        err = t.Impl.Stat(out resp);
                    }
                    finally
                    {
                        t.Control.ExitRead();
                    }
                    break;
                default:
                    throw new InvalidOperationException($"unknown fd type {fd!.GetType()}");
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            respLen = Statx.EncodedSize;
            resp.MarshalUnsafe(comm.PayloadBuf(respLen));
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles SetStat.</summary>
    public static Errno SetStatHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(SetStatReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupControlFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((req.Mask & ~SetStatSupportedMask) != 0)
            {
                return Errno.EPERM;
            }
            var resp = default(SetStatResp);
            fd!.EnterWrite();
            try
            {
                if (fd.NodeRef.IsDeleted() && !c.Opts.SetAttrOnDeleted)
                {
                    return Errno.EINVAL;
                }
                resp.FailureMask = fd.Impl.SetStat(in req, out var failureErr);
                if (failureErr != Errno.NOERRNO)
                {
                    resp.FailureErrNo = (uint)ExtractErrno(failureErr);
                }
            }
            finally
            {
                fd.ExitWrite();
            }
            respLen = SetStatResp.EncodedSize;
            resp.MarshalUnsafe(comm.PayloadBuf(respLen));
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles Walk.</summary>
    public static Errno WalkHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(WalkReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupControlFD(req.DirFD, out var startDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!startDir!.IsDir())
            {
                return Errno.ENOTDIR;
            }
            return Walk(c, comm, startDir, req.Path.Strings ?? [], out respLen);
        }
        finally
        {
            startDir!.DecRef();
        }
    }

    private static Errno Walk(Connection c, ICommunicator comm, ControlFD startDir, byte[][] path, out uint respLen)
    {
        respLen = 0;
        // Marshal the inodes straight into the payload in WalkResp's format.
        const int respMetaSize = 3;
        const int inodeSize = Inode.EncodedSize;
        long maxPayloadSize = respMetaSize + (long)path.Length * inodeSize;
        if (maxPayloadSize > c.MaxMessageSize)
        {
            // Too much to walk, can't do.
            return Errno.EIO;
        }
        var payloadBuf = comm.PayloadBuf((uint)maxPayloadSize);
        int payloadPos = respMetaSize;
        ushort numInodes = 0;
        byte status = WalkSuccess;
        // Each child belongs to this walk until the response is ready.
        var children = path.Length == 0 ? [] : ArrayPool<ControlFD?>.Shared.Rent(path.Length);
        int first = 0, count = 0;
        try
        {
            var s = c.Srv;
            s.RenameMu.RLock();
            try
            {
                var curDir = startDir;
                foreach (var name in path)
                {
                    var e = CheckSafeName(name);
                    if (e != Errno.NOERRNO)
                    {
                        return e;
                    }
                    // Symlinks end the walk. The client gets the symlink inode
                    // and must walk again with the resolved path.
                    if (curDir.IsSymlink())
                    {
                        status = WalkComponentSymlink;
                        break;
                    }
                    var node = curDir.NodeRef;
                    node.OpMu.RLock();
                    if (node.IsDeleted())
                    {
                        // A deleted directory may have been replaced with a
                        // malicious symlink, so walking it is not safe.
                        node.OpMu.RUnlock();
                        status = WalkComponentDoesNotExist;
                        break;
                    }
                    e = curDir.Impl.Walk(ByteString.FromOwned(name), out var child, out var childStat);
                    node.OpMu.RUnlock();
                    if (e == Errno.ENOENT)
                    {
                        status = WalkComponentDoesNotExist;
                        break;
                    }
                    if (e != Errno.NOERRNO)
                    {
                        return e;
                    }
                    children[count++] = child;
                    // Leave room for the FDID at the start of each Inode.
                    childStat.MarshalUnsafe(payloadBuf[(payloadPos + 8)..]);
                    payloadPos += inodeSize;
                    numInodes++;
                    curDir = child!;
                }
            }
            finally
            {
                s.RenameMu.RUnlock();
            }
            for (int pos = respMetaSize; first < count; pos += inodeSize)
            {
                ulong id = c.PublishFD(children[first]!);
                children[first++] = null;
                Wire.PutU64(payloadBuf[pos..], id);
            }
        }
        finally
        {
            for (; first < count; first++)
            {
                children[first]!.DecRef();
                children[first] = null;
            }
            if (children.Length != 0)
            {
                ArrayPool<ControlFD?>.Shared.Return(children);
            }
        }
        // WalkResp starts with the status and the number of inodes.
        payloadBuf[0] = status;
        Wire.PutU16(payloadBuf[1..], numInodes);
        respLen = (uint)payloadPos;
        return Errno.NOERRNO;
    }

    /// <summary>Handles WalkStat.</summary>
    public static Errno WalkStatHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(WalkReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupControlFD(req.DirFD, out var startDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return WalkStat(c, comm, startDir!, req.Path, out respLen);
        }
        finally
        {
            startDir!.DecRef();
        }
    }

    private static Errno WalkStat(Connection c, ICommunicator comm, ControlFD startDir, StringArray pathArr, out uint respLen)
    {
        respLen = 0;
        var path = pathArr.Strings ?? [];
        // This FD may be a non-directory when the only component is "" (self).
        if (!startDir.IsDir())
        {
            if (path.Length > 1 || (path.Length == 1 && path[0].Length > 0))
            {
                return Errno.ENOTDIR;
            }
        }
        for (int i = 0; i < path.Length; i++)
        {
            // The first component may be "".
            if (i == 0 && path[i].Length == 0)
            {
                continue;
            }
            var e = CheckSafeName(path[i]);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
        }
        // Marshal the stats straight into the payload in WalkStatResp's format.
        long maxPayloadSize = 2 + (long)path.Length * Statx.EncodedSize;
        if (maxPayloadSize > c.MaxMessageSize)
        {
            // Too much to walk, can't do.
            return Errno.EIO;
        }
        var payloadBuf = comm.PayloadBuf((uint)maxPayloadSize);
        var rec = new StatRecorder(payloadBuf, 2);

        if (c.Opts.WalkStatSupported)
        {
            Errno we;
            startDir.EnterRead();
            try
            {
                we = startDir.Impl.WalkStat(pathArr, ref rec);
            }
            finally
            {
                startDir.ExitRead();
            }
            if (we != Errno.NOERRNO)
            {
                return we;
            }
            // WalkStatResp starts with the number of stats.
            Wire.PutU16(payloadBuf, rec.Count);
            respLen = (uint)rec.Pos;
            return Errno.NOERRNO;
        }

        var s = c.Srv;
        s.RenameMu.RLock();
        try
        {
            int start = 0;
            if (path.Length > 0 && path[0].Length == 0)
            {
                var node = startDir.NodeRef;
                node.OpMu.RLock();
                var e = startDir.Impl.Stat(out var stat);
                node.OpMu.RUnlock();
                if (e != Errno.NOERRNO)
                {
                    return e;
                }
                rec.Record(in stat);
                start = 1;
            }
            var parent = startDir;
            try
            {
                for (int i = start; i < path.Length; i++)
                {
                    var node = parent.NodeRef;
                    node.OpMu.RLock();
                    if (node.IsDeleted())
                    {
                        // A deleted directory may have been replaced with a
                        // malicious symlink, so walking it is not safe.
                        node.OpMu.RUnlock();
                        break;
                    }
                    var e = parent.Impl.Walk(ByteString.FromOwned(path[i]), out var child, out var childStat);
                    node.OpMu.RUnlock();
                    if (e != Errno.NOERRNO)
                    {
                        if (e == Errno.ENOENT)
                        {
                            break;
                        }
                        return e;
                    }
                    // Move to the next generation.
                    if (parent != startDir)
                    {
                        parent.DecRefLocked();
                    }
                    parent = child!;
                    rec.Record(in childStat);
                    // Symlinks end the walk. The client gets the symlink stat
                    // and must walk again with the resolved path.
                    if ((childStat.Mode & AbiLinux.S_IFMT) == AbiLinux.S_IFLNK)
                    {
                        break;
                    }
                }
            }
            finally
            {
                if (parent != startDir)
                {
                    parent.DecRefLocked();
                }
            }
        }
        finally
        {
            s.RenameMu.RUnlock();
        }
        Wire.PutU16(payloadBuf, rec.Count);
        respLen = (uint)rec.Pos;
        return Errno.NOERRNO;
    }

    private static uint FilterOpenFlags(uint flags)
    {
        uint allowedFlags = flags & AllowedOpenFlags;
        if (allowedFlags != flags)
        {
            Log.Debugf($"discarding open flags that are not allowed: old open flags = {flags}, new open flags = {allowedFlags}");
        }
        return allowedFlags;
    }

    /// <summary>Handles OpenAt.</summary>
    public static Errno OpenAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(OpenAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        // Only keep allowed open flags.
        uint flags = FilterOpenFlags(req.Flags);
        uint accessMode = flags & AbiLinux.O_ACCMODE;
        bool trunc = (flags & AbiLinux.O_TRUNC) != 0;
        if (c.Opts.Readonly && (accessMode != AbiLinux.O_RDONLY || trunc))
        {
            return Errno.EROFS;
        }
        var err = c.LookupControlFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            // A directory is not truncatable and must be opened O_RDONLY.
            if (fd!.IsDir() && (accessMode != AbiLinux.O_RDONLY || trunc))
            {
                return Errno.EISDIR;
            }
            OpenFD? openFD;
            int hostOpenFD;
            fd.EnterRead();
            try
            {
                if ((fd.NodeRef.IsDeleted() && !c.Opts.OpenOnDeleted) || fd.IsSymlink())
                {
                    return Errno.EINVAL;
                }
                err = fd.Impl.Open(flags, out openFD, out hostOpenFD);
            }
            finally
            {
                fd.ExitRead();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (hostOpenFD >= 0)
            {
                comm.DonateFD(hostOpenFD);
            }
            var resp = new OpenAtResp { OpenFD = c.PublishFD(openFD!) };
            respLen = OpenAtResp.EncodedSize;
            resp.MarshalUnsafe(comm.PayloadBuf(respLen));
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles OpenCreateAt.</summary>
    public static Errno OpenCreateAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(OpenCreateAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        // Only keep allowed open flags.
        uint flags = FilterOpenFlags(req.Flags);
        var name = Bs(req.Name);
        var err = CheckSafeName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = c.LookupControlFD(req.Common.DirFD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!fd!.IsDir())
            {
                return Errno.ENOTDIR;
            }
            ControlFD? childFD;
            Statx childStat;
            OpenFD? openFD;
            int hostOpenFD;
            fd.EnterWrite();
            try
            {
                if (fd.NodeRef.IsDeleted())
                {
                    return Errno.EINVAL;
                }
                err = fd.Impl.OpenCreate(new FileMode(req.Common.Mode), req.Common.UID, req.Common.GID, name, flags, out childFD, out childStat, out openFD, out hostOpenFD);
            }
            finally
            {
                fd.ExitWrite();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (hostOpenFD >= 0)
            {
                comm.DonateFD(hostOpenFD);
            }
            ulong newFD = c.PublishFD(openFD!);
            var resp = new OpenCreateAtResp
            {
                NewFD = newFD,
                Child = new Inode { ControlFD = c.PublishFD(childFD!), Stat = childStat },
            };
            respLen = OpenCreateAtResp.EncodedSize;
            resp.MarshalUnsafe(comm.PayloadBuf(respLen));
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles Close. It has no response payload.</summary>
    public static Errno CloseHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(CloseReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        foreach (ulong fd in req.FDs.FDs ?? [])
        {
            c.RemoveFD(fd);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Handles FSync. It syncs every FD and returns the first error.</summary>
    public static Errno FSyncHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(FsyncReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var retErr = Errno.NOERRNO;
        foreach (ulong fdid in req.FDs.FDs ?? [])
        {
            var e = FsyncFD(c, fdid);
            if (e != Errno.NOERRNO && retErr == Errno.NOERRNO)
            {
                retErr = e;
            }
        }
        return retErr;
    }

    private static Errno FsyncFD(Connection c, ulong id)
    {
        var err = c.LookupOpenFD(id, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            fd!.Control.EnterRead();
            try
            {
                return fd.Impl.Sync();
            }
            finally
            {
                fd.Control.ExitRead();
            }
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles PWrite. The data is read in place from the request payload.</summary>
    public static Errno PWriteHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        // PWriteReq.CheckedUnmarshal without the copy of the data.
        var payload = comm.PayloadBuf(payloadLen);
        if (payload.Length < 20)
        {
            return Errno.EIO;
        }
        ulong offset = Wire.U64(payload);
        ulong fdid = Wire.U64(payload[8..]);
        uint numBytes = Wire.U32(payload[16..]);
        if (numBytes > (uint)(payload.Length - 20))
        {
            return Errno.EIO;
        }
        var err = c.LookupOpenFD(fdid, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!fd!.Writable)
            {
                return Errno.EBADF;
            }
            ulong count;
            fd.Control.EnterWrite();
            try
            {
                err = fd.Impl.Write(payload.Slice(20, (int)numBytes), offset, out count);
            }
            finally
            {
                fd.Control.ExitWrite();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var resp = new PWriteResp { Count = count };
            respLen = PWriteResp.EncodedSize;
            resp.MarshalUnsafe(comm.PayloadBuf(respLen));
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles PRead. The data is read straight into the response payload.</summary>
    public static Errno PReadHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(PReadReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupOpenFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!fd!.Readable)
            {
                return Errno.EBADF;
            }
            const uint respMetaSize = 8;
            // Compute in 64 bits so a large count cannot wrap.
            if ((ulong)respMetaSize + req.Count > c.MaxMessageSize)
            {
                return Errno.ENOBUFS;
            }
            var payloadBuf = comm.PayloadBuf(respMetaSize + req.Count);
            ulong n;
            fd.Control.EnterRead();
            try
            {
                err = fd.Impl.Read(payloadBuf[(int)respMetaSize..], req.Offset, out n);
            }
            finally
            {
                fd.Control.ExitRead();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // The data already follows the metadata.
            Wire.PutU64(payloadBuf, n);
            respLen = respMetaSize + (uint)n;
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>The shared tail of the creation handlers: checks, the locked call, and the response.</summary>
    private delegate Errno CreateFunc<TReq>(ControlFD dir, ref TReq req, ByteString name, out ControlFD? child, out Statx stat);

    private static Errno CreateCommon<TReq>(Connection c, ICommunicator comm, ref TReq req, ulong dirFD, ByteString name, CreateFunc<TReq> create, out uint respLen)
    {
        respLen = 0;
        var err = CheckSafeName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = c.LookupControlFD(dirFD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!fd!.IsDir())
            {
                return Errno.ENOTDIR;
            }
            ControlFD? child;
            Statx stat;
            fd.EnterWrite();
            try
            {
                if (fd.NodeRef.IsDeleted())
                {
                    return Errno.EINVAL;
                }
                err = create(fd, ref req, name, out child, out stat);
            }
            finally
            {
                fd.ExitWrite();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // MkdirAtResp, MknodAtResp, and SymlinkAtResp are each one Inode.
            var resp = new Inode { ControlFD = c.PublishFD(child!), Stat = stat };
            respLen = Inode.EncodedSize;
            resp.MarshalUnsafe(comm.PayloadBuf(respLen));
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles MkdirAt.</summary>
    public static Errno MkdirAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(MkdirAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        return CreateCommon(c, comm, ref req, req.Common.DirFD, Bs(req.Name), s_mkdir, out respLen);
    }

    private static readonly CreateFunc<MkdirAtReq> s_mkdir = static (ControlFD dir, ref MkdirAtReq req, ByteString name, out ControlFD? child, out Statx stat) =>
        dir.Impl.Mkdir(new FileMode(req.Common.Mode), req.Common.UID, req.Common.GID, name, out child, out stat);

    /// <summary>Handles MknodAt.</summary>
    public static Errno MknodAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(MknodAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        return CreateCommon(c, comm, ref req, req.Common.DirFD, Bs(req.Name), s_mknod, out respLen);
    }

    private static readonly CreateFunc<MknodAtReq> s_mknod = static (ControlFD dir, ref MknodAtReq req, ByteString name, out ControlFD? child, out Statx stat) =>
        dir.Impl.Mknod(new FileMode(req.Common.Mode), req.Common.UID, req.Common.GID, name, req.Minor, req.Major, out child, out stat);

    /// <summary>Handles SymlinkAt.</summary>
    public static Errno SymlinkAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(SymlinkAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        return CreateCommon(c, comm, ref req, req.DirFD, Bs(req.Name), s_symlink, out respLen);
    }

    private static readonly CreateFunc<SymlinkAtReq> s_symlink = static (ControlFD dir, ref SymlinkAtReq req, ByteString name, out ControlFD? child, out Statx stat) =>
        dir.Impl.Symlink(name, Bs(req.Target), req.UID, req.GID, out child, out stat);

    /// <summary>Handles LinkAt.</summary>
    public static Errno LinkAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(LinkAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var name = Bs(req.Name);
        var err = CheckSafeName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = c.LookupControlFD(req.DirFD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!fd!.IsDir())
            {
                return Errno.ENOTDIR;
            }
            err = c.LookupControlFD(req.Target, out var targetFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                if (targetFD!.IsDir())
                {
                    // Can not create hard link to directory.
                    return Errno.EPERM;
                }
                ControlFD? link;
                Statx linkStat;
                fd.EnterWrite();
                try
                {
                    if (fd.NodeRef.IsDeleted())
                    {
                        return Errno.EINVAL;
                    }
                    // targetFD is not a directory while fd is, so it is a
                    // descendant of fd or elsewhere in the tree. Locking fd
                    // first and targetFD second cannot form a cycle.
                    var tnode = targetFD.NodeRef;
                    tnode.OpMu.RLock();
                    try
                    {
                        if (tnode.IsDeleted())
                        {
                            return Errno.EINVAL;
                        }
                        err = targetFD.Impl.Link(fd.Impl, name, out link, out linkStat);
                    }
                    finally
                    {
                        tnode.OpMu.RUnlock();
                    }
                }
                finally
                {
                    fd.ExitWrite();
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                var resp = new LinkAtResp { Link = new Inode { ControlFD = c.PublishFD(link!), Stat = linkStat } };
                respLen = LinkAtResp.EncodedSize;
                resp.MarshalUnsafe(comm.PayloadBuf(respLen));
                return Errno.NOERRNO;
            }
            finally
            {
                targetFD!.DecRef();
            }
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles FStatFS.</summary>
    public static Errno FStatFSHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(FStatFSReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupControlFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            StatFS resp;
            fd!.EnterRead();
            try
            {
                err = fd.Impl.StatFS(out resp);
            }
            finally
            {
                fd.ExitRead();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            respLen = StatFS.EncodedSize;
            resp.MarshalUnsafe(comm.PayloadBuf(respLen));
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles FAllocate.</summary>
    public static Errno FAllocateHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(FAllocateReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupOpenFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!fd!.Writable)
            {
                return Errno.EBADF;
            }
            var cfd = fd.Control;
            cfd.EnterWrite();
            try
            {
                if (cfd.NodeRef.IsDeleted() && !c.Opts.AllocateOnDeleted)
                {
                    return Errno.EINVAL;
                }
                return fd.Impl.Allocate(req.Mode, req.Offset, req.Length);
            }
            finally
            {
                cfd.ExitWrite();
            }
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>
    /// Handles ReadLinkAt. As in Go, the error of the deleted-node check is
    /// dropped: a deleted symlink yields an empty target.
    /// </summary>
    public static Errno ReadLinkAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(ReadLinkAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupControlFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!fd!.IsSymlink())
            {
                return Errno.EINVAL;
            }
            // ReadLinkAtResp is one SizedString: let Readlink write the data
            // and put the length before it.
            const uint respMetaSize = 2;
            ushort n = 0;
            fd.EnterRead();
            try
            {
                if (!fd.NodeRef.IsDeleted())
                {
                    err = fd.Impl.Readlink(new PayloadGetter(comm, respMetaSize), out n);
                }
            }
            finally
            {
                fd.ExitRead();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Wire.PutU16(comm.PayloadBuf(respMetaSize), n);
            respLen = respMetaSize + n;
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles Flush.</summary>
    public static Errno FlushHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(FlushReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupOpenFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            fd!.Control.EnterRead();
            try
            {
                return fd.Impl.Flush();
            }
            finally
            {
                fd.Control.ExitRead();
            }
        }
        finally
        {
            fd!.DecRef();
        }
    }

    private delegate Errno ConnectFunc<TReq>(IControlFDImpl impl, ref TReq req, out int sock);

    private static Errno ConnectCommon<TReq>(Connection c, ICommunicator comm, ulong id, ref TReq req, ConnectFunc<TReq> connect)
    {
        var err = c.LookupControlFD(id, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!fd!.IsSocket())
            {
                return Errno.ENOTSOCK;
            }
            int sock;
            fd.EnterRead();
            try
            {
                if (fd.NodeRef.IsDeleted())
                {
                    return Errno.EINVAL;
                }
                err = connect(fd.Impl, ref req, out sock);
            }
            finally
            {
                fd.ExitRead();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            comm.DonateFD(sock);
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles Connect.</summary>
    public static Errno ConnectHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(ConnectReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        return ConnectCommon(c, comm, req.FD, ref req, s_connect);
    }

    private static readonly ConnectFunc<ConnectReq> s_connect = static (IControlFDImpl impl, ref ConnectReq req, out int sock) =>
        impl.Connect(req.SockType, out sock);

    /// <summary>Handles ConnectWithCreds.</summary>
    public static Errno ConnectWithCredsHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(ConnectWithCredsReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        return ConnectCommon(c, comm, req.ConnectReq.FD, ref req, s_connectWithCreds);
    }

    private static readonly ConnectFunc<ConnectWithCredsReq> s_connectWithCreds = static (IControlFDImpl impl, ref ConnectWithCredsReq req, out int sock) =>
        impl.ConnectWithCreds(req.ConnectReq.SockType, req.UID, req.GID, out sock);

    /// <summary>Handles ConnectWithGroups.</summary>
    public static Errno ConnectWithGroupsHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(ConnectWithGroupsReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        return ConnectCommon(c, comm, req.Creds.ConnectReq.FD, ref req, s_connectWithGroups);
    }

    private static readonly ConnectFunc<ConnectWithGroupsReq> s_connectWithGroups = static (IControlFDImpl impl, ref ConnectWithGroupsReq req, out int sock) =>
        impl.ConnectWithGroups(req.Creds.ConnectReq.SockType, req.Creds.UID, req.Creds.GID, req.Groups.GIDs ?? [], out sock);

    /// <summary>Handles BindAt.</summary>
    public static Errno BindAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(BindAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var name = Bs(req.Name);
        var err = CheckSafeName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = c.LookupControlFD(req.Common.DirFD, out var dir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!dir!.IsDir())
            {
                return Errno.ENOTDIR;
            }
            ControlFD? childFD;
            Statx childStat;
            BoundSocketFD? boundSocketFD;
            int hostSocketFD;
            dir.EnterWrite();
            try
            {
                if (dir.NodeRef.IsDeleted())
                {
                    return Errno.EINVAL;
                }
                err = dir.Impl.BindAt(name, req.SockType, new FileMode(req.Common.Mode), req.Common.UID, req.Common.GID, out childFD, out childStat, out boundSocketFD, out hostSocketFD);
            }
            finally
            {
                dir.ExitWrite();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            comm.DonateFD(hostSocketFD);
            ulong childID = c.PublishFD(childFD!);
            var resp = new BindAtResp
            {
                Child = new Inode { ControlFD = childID, Stat = childStat },
                BoundSocketFD = c.PublishFD(boundSocketFD!),
            };
            respLen = BindAtResp.EncodedSize;
            resp.MarshalUnsafe(comm.PayloadBuf(respLen));
            return Errno.NOERRNO;
        }
        finally
        {
            dir!.DecRef();
        }
    }

    /// <summary>Handles Listen. As in Go, the bound socket reference taken by the lookup is never dropped.</summary>
    public static Errno ListenHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(ListenReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupBoundSocketFD(req.FD, out var sock);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var cfd = sock!.Control;
        cfd.EnterRead();
        try
        {
            if (cfd.NodeRef.IsDeleted())
            {
                return Errno.EINVAL;
            }
            return sock.Impl.Listen(req.Backlog);
        }
        finally
        {
            cfd.ExitRead();
        }
    }

    /// <summary>Handles Accept. As in Go, the bound socket reference taken by the lookup is never dropped.</summary>
    public static Errno AcceptHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(AcceptReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupBoundSocketFD(req.FD, out var sock);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int newSock;
        ByteString peerAddr;
        var cfd = sock!.Control;
        cfd.EnterRead();
        try
        {
            if (cfd.NodeRef.IsDeleted())
            {
                return Errno.EINVAL;
            }
            err = sock.Impl.Accept(out newSock, out peerAddr);
        }
        finally
        {
            cfd.ExitRead();
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        comm.DonateFD(newSock);
        var resp = new SizedString(peerAddr.Span.ToArray());
        respLen = (uint)resp.SizeBytes();
        resp.MarshalBytes(comm.PayloadBuf(respLen));
        return Errno.NOERRNO;
    }

    /// <summary>Handles UnlinkAt.</summary>
    public static Errno UnlinkAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(UnlinkAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var name = Bs(req.Name);
        var err = CheckSafeName(name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = c.LookupControlFD(req.DirFD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (!fd!.IsDir())
            {
                return Errno.ENOTDIR;
            }
            fd.EnterWrite();
            try
            {
                return Unlink(fd, name, req.Flags);
            }
            finally
            {
                fd.ExitWrite();
            }
        }
        finally
        {
            fd!.DecRef();
        }
    }

    private static Errno Unlink(ControlFD fd, ByteString name, uint flags)
    {
        var dirNode = fd.NodeRef;
        if (dirNode.IsDeleted())
        {
            return Errno.EINVAL;
        }
        Node? childNode;
        lock (dirNode.ChildrenMu)
        {
            childNode = dirNode.LookupChildLocked(name);
            childNode?.IncRef();
        }
        if (childNode is null)
        {
            return UnlinkLocked(fd, dirNode, null, name, flags);
        }
        try
        {
            // Wait for operations in flight on the child before the unlink.
            // Locking deeper in the hierarchy cannot form a cycle.
            childNode.OpMu.Lock();
            try
            {
                return UnlinkLocked(fd, dirNode, childNode, name, flags);
            }
            finally
            {
                childNode.OpMu.Unlock();
            }
        }
        finally
        {
            childNode.DecRef();
        }
    }

    private static Errno UnlinkLocked(ControlFD fd, Node dirNode, Node? childNode, ByteString name, uint flags)
    {
        var err = fd.Impl.Unlink(name, flags);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Node? removed;
        lock (dirNode.ChildrenMu)
        {
            removed = dirNode.RemoveChildLocked(name);
        }
        childNode?.MarkDeletedRecursive();
        if (removed is not null && removed != childNode)
        {
            removed.OpMu.Lock();
            removed.MarkDeletedRecursive();
            removed.OpMu.Unlock();
        }
        return Errno.NOERRNO;
    }

    /// <summary>Handles RenameAt2.</summary>
    public static Errno RenameAt2Handler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(RenameAt2Req);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var r = req.Rename;
        return RenameAtCommon(c, r.OldDir, r.NewDir, Bs(r.OldName), Bs(r.NewName), req.Flags);
    }

    /// <summary>Handles RenameAt.</summary>
    public static Errno RenameAtHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(RenameAtReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        return RenameAtCommon(c, req.OldDir, req.NewDir, Bs(req.OldName), Bs(req.NewName), 0);
    }

    private static Errno RenameAtCommon(Connection c, ulong oldDirFD, ulong newDirFD, ByteString oldName, ByteString newName, uint flags)
    {
        var err = CheckSafeName(oldName);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CheckSafeName(newName);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = c.LookupControlFD(oldDirFD, out var oldDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = c.LookupControlFD(newDirFD, out var newDir);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                if (!oldDir!.IsDir() || !newDir!.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                // Hold the rename mutex for writing during the rename.
                ref var renameMu = ref c.Srv.RenameMu;
                renameMu.Lock();
                try
                {
                    return RenameLocked(oldDir, newDir, oldName, newName, flags);
                }
                finally
                {
                    renameMu.Unlock();
                }
            }
            finally
            {
                newDir!.DecRef();
            }
        }
        finally
        {
            oldDir!.DecRef();
        }
    }

    private static Errno RenameLocked(ControlFD oldDir, ControlFD newDir, ByteString oldName, ByteString newName, uint flags)
    {
        var oldNode = oldDir.NodeRef;
        var newNode = newDir.NodeRef;
        if (oldNode.IsDeleted() || newNode.IsDeleted())
        {
            return Errno.EINVAL;
        }
        if (oldNode == newNode && oldName == newName)
        {
            // Nothing to do.
            return Errno.NOERRNO;
        }
        // RenameAt2 with flags 0 is RenameAt.
        var err = flags == 0
            ? oldDir.Impl.RenameAt(oldName, newDir.Impl, newName)
            : oldDir.Impl.RenameAt2(oldName, newDir.Impl, newName, flags);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // Update the node tree. The global guarantee means nothing else can
        // change it concurrently. A file replaced by the rename is detached
        // and marked deleted.
        Node? replaced, renamed;
        lock (newNode.ChildrenMu)
        {
            replaced = newNode.RemoveChildLocked(newName);
        }
        lock (oldNode.ChildrenMu)
        {
            renamed = oldNode.RemoveChildLocked(oldName);
        }
        if (replaced is not null)
        {
            if ((flags & AbiLinux.RENAME_EXCHANGE) == 0)
            {
                replaced.OpMu.Lock();
                replaced.MarkDeletedRecursive();
                replaced.OpMu.Unlock();
            }
            else
            {
                // Move the replaced node to the right position.
                MoveNode(replaced, oldNode, oldName);
            }
        }
        // Move the renamed node to the right position.
        if (renamed is not null)
        {
            MoveNode(renamed, newNode, newName);
        }
        return Errno.NOERRNO;
    }

    private static void MoveNode(Node n, Node newParent, ByteString name)
    {
        n.Parent!.DecRef();
        n.Parent = newParent;
        newParent.IncRef();
        n.Name = name;
        lock (newParent.ChildrenMu)
        {
            newParent.InsertChildLocked(name, n);
        }
        // Update all FDs under the subtree rooted at n.
        NotifyRenameRecursive(n);
    }

    private static void NotifyRenameRecursive(Node n)
    {
        n.NotifyFDsRenamed();
        n.ForEachChild(static child => NotifyRenameRecursive(child));
    }

    /// <summary>Handles Getdents64.</summary>
    public static Errno Getdents64Handler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(Getdents64Req);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupOpenFD(req.DirFD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            var cfd = fd!.Control;
            if (!cfd.IsDir())
            {
                return Errno.ENOTDIR;
            }
            bool seek0 = false;
            int count = req.Count;
            if (count < 0)
            {
                seek0 = true;
                count = -count;
            }
            // Marshal Getdents64Resp by hand: the count, then the dirents.
            var rec = new DirentRecorder(comm, 2);
            cfd.EnterRead();
            try
            {
                if (cfd.NodeRef.IsDeleted())
                {
                    return Errno.EINVAL;
                }
                err = fd.Impl.Getdent64((uint)count, seek0, ref rec);
            }
            finally
            {
                cfd.ExitRead();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // The number of dirents goes at the beginning of the payload.
            Wire.PutU16(rec.Buf, rec.Count);
            respLen = rec.Pos;
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles FGetXattr.</summary>
    public static Errno FGetXattrHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(FGetXattrReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupControlFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            // FGetXattrResp is one SizedString; marshal it by hand.
            const uint respMetaSize = 2;
            // Linux's fs/xattr.c:do_getxattr() caps the value at XATTR_SIZE_MAX.
            uint bufSize = Math.Min(req.BufSize, (uint)AbiLinux.XATTR_SIZE_MAX);
            ushort n;
            fd!.EnterRead();
            try
            {
                if (fd.NodeRef.IsDeleted())
                {
                    return Errno.EINVAL;
                }
                err = fd.Impl.GetXattr(Bs(req.Name), bufSize, new PayloadGetter(comm, respMetaSize), out n);
            }
            finally
            {
                fd.ExitRead();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Wire.PutU16(comm.PayloadBuf(respMetaSize), n);
            respLen = respMetaSize + n;
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles FSetXattr.</summary>
    public static Errno FSetXattrHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(FSetXattrReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupControlFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            fd!.EnterWrite();
            try
            {
                if (fd.NodeRef.IsDeleted())
                {
                    return Errno.EINVAL;
                }
                return fd.Impl.SetXattr(Bs(req.Name), Bs(req.Value), req.Flags);
            }
            finally
            {
                fd.ExitWrite();
            }
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>
    /// Handles FListXattr. As in Go, the error of the deleted-node check is
    /// dropped: a deleted file lists no attributes.
    /// </summary>
    public static Errno FListXattrHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        var req = default(FListXattrReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupControlFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            var resp = default(FListXattrResp);
            fd!.EnterRead();
            try
            {
                if (!fd.NodeRef.IsDeleted())
                {
                    // Linux's fs/xattr.c:listxattr() caps the list at XATTR_LIST_MAX.
                    err = fd.Impl.ListXattr(Math.Min(req.Size, (ulong)AbiLinux.XATTR_LIST_MAX), out resp.Xattrs);
                }
            }
            finally
            {
                fd.ExitRead();
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            respLen = (uint)resp.SizeBytes();
            resp.MarshalBytes(comm.PayloadBuf(respLen));
            return Errno.NOERRNO;
        }
        finally
        {
            fd!.DecRef();
        }
    }

    /// <summary>Handles FRemoveXattr.</summary>
    public static Errno FRemoveXattrHandler(Connection c, ICommunicator comm, uint payloadLen, out uint respLen)
    {
        respLen = 0;
        if (c.Opts.Readonly)
        {
            return Errno.EROFS;
        }
        var req = default(FRemoveXattrReq);
        if (!req.CheckedUnmarshal(comm.PayloadBuf(payloadLen), out _))
        {
            return Errno.EIO;
        }
        var err = c.LookupControlFD(req.FD, out var fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            fd!.EnterWrite();
            try
            {
                if (fd.NodeRef.IsDeleted())
                {
                    return Errno.EINVAL;
                }
                return fd.Impl.RemoveXattr(Bs(req.Name));
            }
            finally
            {
                fd.ExitWrite();
            }
        }
        finally
        {
            fd!.DecRef();
        }
    }

    private static ByteString Bs(SizedString s) => ByteString.FromOwned(s.Bytes ?? []);

    /// <summary>Returns EINVAL unless name is a single path component (Go: checkSafeName).</summary>
    internal static Errno CheckSafeName(ReadOnlySpan<byte> name)
    {
        if (name.Length != 0 && name.IndexOf((byte)'/') < 0 && !name.SequenceEqual("."u8) && !name.SequenceEqual(".."u8))
        {
            return Errno.NOERRNO;
        }
        return Errno.EINVAL;
    }

    /// <summary>Extracts an errno, best effort (Go: ExtractErrno).</summary>
    public static Errno ExtractErrno(Errno err) => TryExtractErrno(err, out _);

    /// <summary>
    /// Extracts an errno and reports whether it was one (Go:
    /// TryExtractErrno). Go sentinels such as io.EOF become EIO.
    /// </summary>
    public static Errno TryExtractErrno(Errno err, out bool ok)
    {
        if (!err.IsSentinel())
        {
            ok = true;
            return err;
        }
        Log.Warningf($"unknown error: {err.Message()}");
        ok = false;
        return Errno.EIO;
    }

    /// <summary>Go's TryExtractErrno for an error that is not an errno: EIO.</summary>
    public static Errno ExtractErrno(GoError err)
    {
        Log.Warningf($"unknown error: {err.Message}");
        return Errno.EIO;
    }
}
