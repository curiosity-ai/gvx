// Port of pkg/sentry/fsimpl/proc/task_files.go.

using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using AuxEntry = Gvx.Sentry.Arch.AuxEntry;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using KTask = Gvx.Sentry.Kernel.Task;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using NsfsInode = Gvx.Sentry.Fsimpl.Nsfs.Inode;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>Process metadata kinds exposed through proc (Go MetadataType).</summary>
public enum MetadataType
{
    /// <summary>/proc/[pid]/cmdline.</summary>
    Cmdline,

    /// <summary>/proc/[pid]/environ.</summary>
    Environ,
}

/// <summary>Writes copied blocks into a buffer (Go bufferWriter).</summary>
internal sealed class BufferWriter(ArrayBufferWriter<byte> buf) : IWriter
{
    /// <inheritdoc/>
    public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
    {
        n = srcs.NumBytes;
        while (!srcs.IsEmpty)
        {
            buf.Write(srcs.Head().ToSpan());
            srcs = srcs.Tail();
        }
        return Errno.NOERRNO;
    }
}

/// <summary>Per-task file helpers (Go task_files.go package functions).</summary>
public static class TaskFilesPkg
{
    // "There is an (arbitrary) limit on the number of lines in the file. As
    // at Linux 3.18, the limit is five lines." - user_namespaces(7)
    internal const int MaxIDMapLines = 5;

    /// <summary>
    /// Writes the process metadata of type t from mm into buf (Go
    /// GetMetadata).
    /// </summary>
    public static Errno GetMetadata(IContext ctx, MemoryManager mm, ArrayBufferWriter<byte> buf, MetadataType t)
    {
        // Figure out the bounds of the exec arg we are trying to read.
        AddrRange ar = t switch
        {
            MetadataType.Cmdline => new AddrRange(mm.ArgvStart(), mm.ArgvEnd()),
            MetadataType.Environ => new AddrRange(mm.EnvvStart(), mm.EnvvEnd()),
            _ => throw new InvalidOperationException($"unknown exec arg type {t}"),
        };
        if (ar.Start.Value == 0 || ar.End.Value == 0)
        {
            // Don't attempt to read before the start/end are set up.
            return GoErr.EOF;
        }

        // N.B. Technically this should be usermem.IOOpts.IgnorePermissions =
        // true until Linux 4.9 (272ddc8b3735 "proc: don't use FOLL_FORCE for
        // reading cmdline and environment").
        var writer = new BufferWriter(buf);
        int before = buf.WrittenCount;
        Errno err = mm.CopyInTo(ctx, AddrRangeSeq.Of(ar), writer, default, out long n);
        if (n == 0 || err != Errno.NOERRNO)
        {
            // Nothing to copy or something went wrong.
            return err;
        }

        // On Linux, if the NULL byte at the end of the argument vector has
        // been overwritten, it continues reading the environment vector as
        // part of the argument vector.
        if (t == MetadataType.Cmdline && buf.WrittenSpan[^1] != 0)
        {
            int end = buf.WrittenSpan[before..].IndexOf((byte)0);
            if (end != -1)
            {
                // If we found a NULL character somewhere else in argv,
                // truncate the return up to the NULL terminator (including
                // it).
                Truncate(buf, before + end);
                return Errno.NOERRNO;
            }

            // There is no NULL terminator in the string, return into envp.
            var arEnvv = new AddrRange(mm.EnvvStart(), mm.EnvvEnd());

            // Upstream limits the returned amount to one page of slop. We'll
            // return one page total between argv and envp because of the
            // above page restrictions.
            int len = buf.WrittenCount - before;
            if (len >= (int)HostArch.PageSize)
            {
                // Returned at least one page already, nothing else to add.
                return Errno.NOERRNO;
            }
            int remaining = (int)HostArch.PageSize - len;
            if ((long)arEnvv.Length() > remaining)
            {
                Addr end2 = arEnvv.Start.AddLength((ulong)remaining, out bool ok);
                if (!ok)
                {
                    return Errno.EFAULT;
                }
                arEnvv = new AddrRange(arEnvv.Start, end2);
            }
            err = mm.CopyInTo(ctx, AddrRangeSeq.Of(arEnvv), writer, default, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            // Linux will return envp up to and including the first NULL
            // character, so find it.
            int envStart = before + (int)ar.Length();
            int nullIdx = buf.WrittenSpan[envStart..].IndexOf((byte)0);
            if (nullIdx != -1)
            {
                Truncate(buf, envStart + nullIdx);
            }
        }
        return Errno.NOERRNO;
    }

    // Truncates buf to n bytes (Go bytes.Buffer.Truncate).
    private static void Truncate(ArrayBufferWriter<byte> buf, int n)
    {
        if (n == buf.WrittenCount)
        {
            return;
        }
        byte[] keep = buf.WrittenSpan[..n].ToArray();
        buf.ResetWrittenCount();
        buf.Write(keep);
    }

    /// <summary>
    /// Interprets src as text encoding a vector of int32 and returns the
    /// number of bytes read (Go ParseInt32Vec). The numbers parsed before an
    /// error are stored.
    /// </summary>
    public static Errno ParseInt32Vec(IContext ctx, IOSequence src, Span<int> buf, out long n)
    {
        n = 0;
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        // Limit input size so as not to impact performance if input size is
        // large.
        src = src.TakeFirst((long)HostArch.PageSize - 1);
        return UsermemFuncs.CopyInt32StringsInVec(ctx, src.IO, src.Addrs, buf, src.Opts, out n);
    }

    // Copies the first span of src as a string of at most PageSize-1 bytes,
    // as Go's oomScoreAdj and coredumpFilterData writes do.
    internal static Errno CopyWriteString(IContext ctx, ref IOSequence src, out string str)
    {
        str = "";
        // Limit input size so as not to impact performance if input size is
        // large.
        src = src.TakeFirst((long)HostArch.PageSize - 1);
        AddrRange head = src.Addrs.Head();
        Errno err = UsermemFuncs.CopyStringIn(ctx, src.IO, head.Start, (int)head.Length(), src.Opts, out ByteString s);
        if (err != Errno.NOERRNO && err != Errno.ENAMETOOLONG)
        {
            return err;
        }
        str = Encoding.Latin1.GetString(s.Span);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/[pid]/auxv data (Go auxvData).</summary>
internal sealed class AuxvData(MemoryManager? mm) : IDynamicBytesSource
{
    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        MemoryManager? m = mm;
        if (m is null || !m.IncUsers())
        {
            // Return empty file.
            return Errno.NOERRNO;
        }
        try
        {
            AuxEntry[] auxv = m.Auxv();
            // Space for buffer with AT_NULL (0) terminator at the end.
            Span<byte> tmp = buf.GetSpan((auxv.Length + 1) * 16);
            int off = 0;
            foreach (AuxEntry e in auxv)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(tmp[off..], e.Key);
                BinaryPrimitives.WriteUInt64LittleEndian(tmp[(off + 8)..], e.Value.Value);
                off += 16;
            }
            tmp.Slice(off, 16).Clear();
            buf.Advance(off + 16);
            return Errno.NOERRNO;
        }
        finally
        {
            m.DecUsers(ctx);
        }
    }
}

/// <summary>/proc/[pid]/cmdline (Go cmdlineData).</summary>
internal sealed partial class CmdlineData(KTask task) : DynamicInode
{
    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (task.ExitState() == TaskExitState.TaskExitDead)
        {
            return Errno.ESRCH;
        }
        MemoryManager? m = TaskHelpers.GetMMIncRef(task);
        if (m is null)
        {
            // Return empty file.
            return Errno.NOERRNO;
        }
        try
        {
            return TaskFilesPkg.GetMetadata(ctx, m, buf, MetadataType.Cmdline);
        }
        finally
        {
            m.DecUsers(ctx);
        }
    }
}

/// <summary>/proc/[pid]/environ data (Go environData).</summary>
internal sealed class EnvironData(MemoryManager? mm) : IDynamicBytesSource
{
    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        MemoryManager? m = mm;
        if (m is null || !m.IncUsers())
        {
            // Return empty file.
            return Errno.NOERRNO;
        }
        try
        {
            return TaskFilesPkg.GetMetadata(ctx, m, buf, MetadataType.Environ);
        }
        finally
        {
            m.DecUsers(ctx);
        }
    }
}

/// <summary>The /proc/[pid]/comm inode (Go commInode).</summary>
internal sealed partial class CommInode : DynamicBytesFile
{
    private readonly KTask _task;

    private CommInode(KTask task) => _task = task;

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, ulong ino, uint perm)
    {
        var inode = new CommInode(task);
        inode.Init(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, ino, new CommData(task), new FileMode((ushort)perm));
        return inode;
    }

    /// <inheritdoc/>
    public override Errno CheckPermissions(IContext ctx, Credentials creds, AccessTypes ats)
    {
        // This file can always be read or written by members of the same
        // thread group. See fs/proc/base.c:proc_tid_comm_permission.
        KTask? t = KernelT.TaskFromContext(ctx);
        if (t is not null && t.ThreadGroup() == _task.ThreadGroup() && (ats & AccessTypes.MayExec) == 0)
        {
            return Errno.NOERRNO;
        }
        return base.CheckPermissions(ctx, creds, ats);
    }
}

/// <summary>/proc/[pid]/comm data (Go commData).</summary>
internal sealed partial class CommData(KTask task) : IWritableDynamicBytesSource
{
    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ProcText.WriteString(buf, task.Name());
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        long srclen = src.NumBytes;
        long nameLen = Math.Min((long)Linux.TASK_COMM_LEN - 1, srclen);
        var name = new byte[nameLen];
        Errno err = src.CopyIn(ctx, name, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // Only allow writes from the same thread group, otherwise return
        // EINVAL. See fs/proc/base.c:comm_write.
        //
        // Note that this check exists in addition to the same-thread-group
        // check in CheckPermissions.
        KTask? t = KernelT.TaskFromContext(ctx);
        if (t is null || t.ThreadGroup() != task.ThreadGroup())
        {
            return Errno.EINVAL;
        }
        task.SetName(Encoding.UTF8.GetString(name));
        n = srclen;
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/[pid]/{gid_map|uid_map} (Go idMapData).</summary>
internal sealed partial class IdMapData(KTask task, bool gids) : DynamicInode, IWritableDynamicBytesSource
{
    internal KTask SavedTask => task;

    internal bool SavedGids => gids;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        IDMapEntry[] entries = gids ? task.UserNamespace().GIDMap() : task.UserNamespace().UIDMap();
        foreach (IDMapEntry e in entries)
        {
            ProcText.WriteUintPadded(buf, e.FirstID, 10);
            ProcText.WriteByte(buf, (byte)' ');
            ProcText.WriteUintPadded(buf, e.FirstParentID, 10);
            ProcText.WriteByte(buf, (byte)' ');
            ProcText.WriteUintPadded(buf, e.Length, 10);
            ProcText.WriteByte(buf, (byte)'\n');
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        // "In addition, the number of bytes written to the file must be less
        // than the system page size, and the write must be performed at the
        // start of the file ..." - user_namespaces(7)
        long srclen = src.NumBytes;
        if (srclen >= (long)HostArch.PageSize || offset != 0)
        {
            return Errno.EINVAL;
        }
        var b = new byte[srclen];
        Errno err = src.CopyIn(ctx, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // Truncate from the first NULL byte.
        long nul = Array.IndexOf(b, (byte)0);
        if (nul == -1)
        {
            nul = srclen;
        }
        ReadOnlySpan<byte> s = b.AsSpan(0, (int)nul);
        // Remove the last \n.
        if (nul >= 1 && s[(int)nul - 1] == '\n')
        {
            s = s[..((int)nul - 1)];
        }
        string[] lines = Encoding.Latin1.GetString(s).Split('\n', TaskFilesPkg.MaxIDMapLines + 1);
        if (lines.Length > TaskFilesPkg.MaxIDMapLines)
        {
            return Errno.EINVAL;
        }

        var entries = new IDMapEntry[lines.Length];
        for (int i = 0; i < lines.Length; i++)
        {
            if (!GoScanIDMapEntry(lines[i], out entries[i]))
            {
                return Errno.EINVAL;
            }
        }
        UserNamespace ns = task.UserNamespace();
        err = gids ? ns.SetGIDMap(ctx, entries) : ns.SetUIDMap(ctx, entries);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // On success, Linux's kernel/user_namespace.c:map_write() always
        // returns count, even if fewer bytes were used.
        n = srclen;
        return Errno.NOERRNO;
    }

    // Go fmt.Sscan(l, &e.FirstID, &e.FirstParentID, &e.Length): three
    // space-separated unsigned 32-bit integers. Newlines count as space.
    // Extra text after the third number is ignored.
    private static bool GoScanIDMapEntry(string l, out IDMapEntry e)
    {
        e = default;
        Span<uint> v = stackalloc uint[3];
        int pos = 0;
        for (int i = 0; i < 3; i++)
        {
            while (pos < l.Length && char.IsWhiteSpace(l[pos]))
            {
                pos++;
            }
            int start = pos;
            if (pos < l.Length && l[pos] == '+')
            {
                pos++;
            }
            while (pos < l.Length && l[pos] >= '0' && l[pos] <= '9')
            {
                pos++;
            }
            if (!GoText.TryParseUint(Encoding.Latin1.GetBytes(l[start..pos]), 10, out ulong x, 32))
            {
                return false;
            }
            v[i] = (uint)x;
        }
        e = new IDMapEntry(v[0], v[1], v[2]);
        return true;
    }
}

/// <summary>/proc/[pid]/setgroups (Go setgroupsData).</summary>
internal sealed partial class SetgroupsData(KTask task) : DynamicInode, IWritableDynamicBytesSource
{
    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        buf.Write(task.UserNamespace().SetgroupsAllowed() ? "allow\n"u8 : "deny\n"u8);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        long srclen = src.NumBytes;
        if (srclen >= (long)HostArch.PageSize || offset != 0)
        {
            return Errno.EINVAL;
        }
        var b = new byte[srclen];
        Errno err = src.CopyIn(ctx, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> s = b;
        int nul = s.IndexOf((byte)0);
        if (nul >= 0)
        {
            s = s[..nul];
        }
        s = s.TrimEnd(" \t\n\v\f\r"u8);
        if (s.SequenceEqual("allow"u8))
        {
            err = task.UserNamespace().SetSetgroupsAllowed(ctx, true);
        }
        else if (s.SequenceEqual("deny"u8))
        {
            err = task.UserNamespace().SetSetgroupsAllowed(ctx, false);
        }
        else
        {
            return Errno.EINVAL;
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = srclen;
        return Errno.NOERRNO;
    }
}

/// <summary>The /proc/[pid]/mem inode (Go memInode).</summary>
internal sealed partial class MemInode : KInode
{
    private readonly KTask _task;
    internal readonly FileLocks Locks = new();

    private MemInode(KTask task) => _task = task;

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, ulong ino, uint perm)
    {
        // Note: credentials are overridden by taskOwnedInode.
        var inode = new MemInode(task);
        if ((perm & ~Linux.PermissionsMask) != 0)
        {
            throw new InvalidOperationException($"Only permission mask must be set: {perm & Linux.PermissionsMask:x}");
        }
        inode.InitAttrs(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, ino, new FileMode((ushort)(Linux.ModeRegular | perm)));
        return new TaskOwnedInode(inode, task);
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        MemoryManager? m = TaskHelpers.GetMM(_task);
        while (true)
        {
            // TODO(gvisor.dev/issue/260): Permission to read this file is
            // governed by PTRACE_MODE_ATTACH_FSCREDS, which checks the
            // filesystem IDs; this uses the real IDs of
            // PTRACE_MODE_ATTACH_REALCREDS instead.
            if (!ProcfsContext.ContextCanTrace(ctx, _task, true))
            {
                return Errno.EACCES;
            }
            // Check that the task still has the same mm (hasn't called execve).
            MemoryManager? m2 = TaskHelpers.GetMM(_task);
            if (m == m2)
            {
                break;
            }
            m = m2;
        }
        Errno err = TaskHelpers.CheckTaskState(_task);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // The file must use the mm that the access check above was performed
        // against: a concurrent execve may have already substituted a new,
        // possibly non-dumpable mm that the check did not apply to.
        var mfd = new MemFD(m);
        err = mfd.Init(rp.Mount(), d, this, opts.Flags, rp.Credentials());
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = mfd.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;
}

/// <summary>The file description of /proc/[pid]/mem (Go memFD).</summary>
internal sealed partial class MemFD(MemoryManager? mm) : FileDescriptionImpl
{
    internal MemoryManager? MM => mm;

    private readonly FileDescription _vfsfd = new();
    private MemInode _inode = null!;
    private readonly System.Threading.Lock _mu = new();
    private long _offset;

    public Errno Init(Mount m, KDentry d, MemInode inode, uint flags, Credentials creds)
    {
        InitLocks(inode.Locks);
        Errno err = _vfsfd.Init(this, flags, creds, m, d.VFSDentry(), default);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _inode = inode;
        return Errno.NOERRNO;
    }

    public FileDescription VFSFileDescription() => _vfsfd;

    /// <inheritdoc/>
    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (_mu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    break;
                case Linux.SEEK_CUR:
                    offset += _offset;
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            _offset = offset;
            result = offset;
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        if (mm is null || !mm.IncUsers())
        {
            return Errno.NOERRNO;
        }
        try
        {
            // Buffer the write data because of MM locks.
            var buf = new byte[src.NumBytes];
            Errno readErr = src.CopyIn(ctx, buf, out int c);
            if (c > 0)
            {
                Errno err = mm.CopyOut(ctx, new Addr((ulong)offset), buf.AsSpan(0, c), new IOOpts(IgnorePermissions: true), out int w);
                if (err != Errno.NOERRNO)
                {
                    return Errno.EFAULT;
                }
                n = w;
                return Errno.NOERRNO;
            }
            return readErr != Errno.NOERRNO ? Errno.EIO : Errno.NOERRNO;
        }
        finally
        {
            mm.DecUsers(ctx);
        }
    }

    /// <inheritdoc/>
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        if (mm is null || !mm.IncUsers())
        {
            return Errno.NOERRNO;
        }
        try
        {
            // Buffer the read data because of MM locks.
            var buf = new byte[dst.NumBytes];
            Errno readErr = mm.CopyIn(ctx, new Addr((ulong)offset), buf, new IOOpts(IgnorePermissions: true), out int c);
            if (c > 0)
            {
                if (dst.CopyOut(ctx, buf.AsSpan(0, c), out _) != Errno.NOERRNO)
                {
                    return Errno.EFAULT;
                }
                n = c;
                return Errno.NOERRNO;
            }
            return readErr != Errno.NOERRNO ? Errno.EIO : Errno.NOERRNO;
        }
        finally
        {
            mm.DecUsers(ctx);
        }
    }

    /// <inheritdoc/>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PWrite(ctx, src, _offset, opts, out n);
            _offset += n;
            return err;
        }
    }

    /// <inheritdoc/>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PRead(ctx, dst, _offset, opts, out n);
            _offset += n;
            return err;
        }
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        _inode.Stat(ctx, _vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Errno.EPERM;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
    }
}

/// <summary>/proc/[pid]/limits (Go limitsData).</summary>
internal sealed partial class LimitsData(KTask task) : DynamicInode
{
    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        LimitSet taskLimits = task.Limits();
        // Formatting matches the kernel output from
        // linux/fs/proc/base.c:proc_pid_limits().
        buf.Write("Limit                     Soft Limit           Hard Limit           Units     \n"u8);
        foreach (LimitType lt in LimitsPkg.AllLimitTypes)
        {
            ProcText.WritePadded(buf, Encoding.ASCII.GetBytes(lt.Name()), 25, left: true);
            ProcText.WriteByte(buf, (byte)' ');

            Limit l = taskLimits.Get(lt);
            if (l.Cur == LimitsPkg.Infinity)
            {
                ProcText.WritePadded(buf, "unlimited"u8, 20, left: true);
            }
            else
            {
                ProcText.WriteUintPadded(buf, l.Cur, 20, left: true);
            }
            ProcText.WriteByte(buf, (byte)' ');

            if (l.Max == LimitsPkg.Infinity)
            {
                ProcText.WritePadded(buf, "unlimited"u8, 20, left: true);
            }
            else
            {
                ProcText.WriteUintPadded(buf, l.Max, 20, left: true);
            }
            ProcText.WriteByte(buf, (byte)' ');
            string u = lt.Unit();
            if (u.Length != 0)
            {
                ProcText.WritePadded(buf, Encoding.ASCII.GetBytes(u), 10, left: true);
            }
            ProcText.WriteByte(buf, (byte)'\n');
        }
        return Errno.NOERRNO;
    }
}

/// <summary>The kinds of files linked with a process mm (Go mmFileType).</summary>
internal enum MmFileType
{
    Maps,
    Smaps,
    Auxv,
    Environ,
    Cmdline,
}

/// <summary>A file whose data comes from a process mm (Go mmFile).</summary>
internal sealed partial class MmFile(KTask task, MmFileType ftype) : DynamicInode, IDataSourceProvider
{
    internal KTask SavedTask => task;

    internal MmFileType SavedFtype => ftype;

    /// <inheritdoc/>
    public override void InitDynamic(IContext ctx, Credentials creds, uint devMajor, uint devMinor, ulong ino, FileMode perm)
    {
        Init(ctx, creds, devMajor, devMinor, ino, null, perm);
        SetDataSourceProvider(this);
    }

    /// <inheritdoc/>
    public Errno DataSource(IContext ctx, out IDynamicBytesSource? source)
    {
        source = null;
        MemoryManager? m = TaskHelpers.GetMM(task);
        while (true)
        {
            if (!ProcfsContext.ContextCanTrace(ctx, task, false))
            {
                return Errno.EACCES;
            }
            // Check that the task still has the same mm (hasn't called execve).
            MemoryManager? m2 = TaskHelpers.GetMM(task);
            if (m == m2)
            {
                break;
            }
            m = m2;
        }
        source = ftype switch
        {
            MmFileType.Maps => new MapsData(m),
            MmFileType.Smaps => new SmapsData(m),
            MmFileType.Environ => new EnvironData(m),
            MmFileType.Auxv => new AuxvData(m),
            _ => throw new InvalidOperationException($"unknown file type: {(int)ftype}"),
        };
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf) => throw new InvalidOperationException("unreachable");
}

/// <summary>/proc/[pid]/maps data (Go mapsData).</summary>
internal sealed class MapsData(MemoryManager? mm) : IDynamicBytesSource
{
    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (mm is null || !mm.IncUsers())
        {
            return Errno.NOERRNO;
        }
        try
        {
            mm.ReadMapsDataInto(ctx, buf);
            return Errno.NOERRNO;
        }
        finally
        {
            mm.DecUsers(ctx);
        }
    }
}

/// <summary>/proc/[pid]/smaps data (Go smapsData).</summary>
internal sealed class SmapsData(MemoryManager? mm) : IDynamicBytesSource
{
    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (mm is null || !mm.IncUsers())
        {
            return Errno.NOERRNO;
        }
        try
        {
            mm.ReadSmapsDataInto(ctx, buf);
            return Errno.NOERRNO;
        }
        finally
        {
            mm.DecUsers(ctx);
        }
    }
}

/// <summary>/proc/[pid]/stat (Go taskStatData).</summary>
internal sealed partial class TaskStatData(KTask task, PIDNamespace pidns, bool tgstats) : DynamicInode
{
    internal KTask SavedTask => task;

    internal PIDNamespace SavedPidns => pidns;

    internal bool SavedTgstats => tgstats;

    // If tgstats is true, accumulate fault stats (not implemented) and CPU
    // time across all tasks in the thread group. pidns is the PID namespace
    // of the proc filesystem that includes the file.

    private static void Num(ArrayBufferWriter<byte> buf, long v)
    {
        ProcText.WriteInt(buf, v);
        ProcText.WriteByte(buf, (byte)' ');
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        int pid = pidns.IDOfTask(task).Value;
        if (pid == 0)
        {
            // Linux returns ESRCH for /proc/[pid]/stat once the task is gone.
            return Errno.ESRCH;
        }
        Num(buf, pid);
        ProcText.WriteByte(buf, (byte)'(');
        ProcText.WriteString(buf, task.Name());
        buf.Write(") "u8);
        ProcText.WriteByte(buf, (byte)task.StateStatus()[0]);
        ProcText.WriteByte(buf, (byte)' ');
        long ppid = 0;
        if (task.Parent() is { } parent)
        {
            ppid = pidns.IDOfThreadGroup(parent.ThreadGroup()).Value;
        }
        Num(buf, ppid);
        ThreadGroup tg = task.ThreadGroup();
        ProcessGroup? pg = tg.ProcessGroup();
        Num(buf, pg is null ? 0 : pidns.IDOfProcessGroup(pg).Value);
        Session? s = pg?.Session();
        Num(buf, s is null ? 0 : pidns.IDOfSession(s).Value);
        (uint ttyNr, ProcessGroupID tpgidID) = tg.ControllingTTYStat(pidns);
        int tpgid = tpgidID.Value;
        ProcText.WriteUint(buf, ttyNr);
        ProcText.WriteByte(buf, (byte)' ');
        ProcText.WriteInt(buf, tpgid);
        ProcText.WriteByte(buf, (byte)' ');
        long flags = 0;
        if (task.ExitState() >= TaskExitState.TaskExitInitiated)
        {
            flags |= Linux.PF_EXITING;
        }
        Num(buf, flags);
        buf.Write("0 0 0 0 "u8); // minflt cminflt majflt cmajflt
        CPUStats cputime = tgstats ? tg.CPUStats() : task.CPUStats();
        Num(buf, Linux.ClockTFromDuration(cputime.UserTime).Value);
        Num(buf, Linux.ClockTFromDuration(cputime.SysTime).Value);
        cputime = tg.JoinedChildCPUStats();
        Num(buf, Linux.ClockTFromDuration(cputime.UserTime).Value);
        Num(buf, Linux.ClockTFromDuration(cputime.SysTime).Value);
        Num(buf, task.Priority());
        Num(buf, task.Niceness());
        Num(buf, tg.Count());

        // itrealvalue. Since kernel 2.6.17, this field is no longer
        // maintained, and is hard coded as 0.
        buf.Write("0 "u8);

        // Start time is relative to boot time, expressed in clock ticks.
        Num(buf, Linux.ClockTFromDuration(task.StartTime().Sub(task.Kernel().Timekeeper()!.BootTime())).Value);

        ulong vss = 0, rss = 0;
        if (TaskHelpers.GetMM(task) is { } mm)
        {
            vss = mm.VirtualMemorySize();
            rss = mm.ResidentSetSize();
        }
        ProcText.WriteUint(buf, vss);
        ProcText.WriteByte(buf, (byte)' ');
        ProcText.WriteUint(buf, rss >> HostArch.PageShift);
        ProcText.WriteByte(buf, (byte)' ');

        // rsslim.
        ProcText.WriteUint(buf, tg.Limits().Get(LimitType.Rss).Cur);
        ProcText.WriteByte(buf, (byte)' ');

        buf.Write("0 0 0 0 0 "u8); // startcode endcode startstack kstkesp kstkeip
        buf.Write("0 0 0 0 0 "u8); // signal blocked sigignore sigcatch wchan
        buf.Write("0 0 "u8); // nswap cnswap
        long terminationSignal = 0;
        if (task == tg.Leader())
        {
            terminationSignal = tg.TerminationSignal().Value;
        }
        Num(buf, terminationSignal);
        buf.Write("0 0 0 "u8); // processor rt_priority policy
        buf.Write("0 0 0 "u8); // delayacct_blkio_ticks guest_time cguest_time
        buf.Write("0 0 0 0 0 0 0 "u8); // start_data end_data start_brk arg_start arg_end env_start env_end
        buf.Write("0\n"u8); // exit_code
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/[pid]/statm (Go statmData).</summary>
internal sealed partial class StatmData(KTask task) : DynamicInode
{
    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        ulong vss = 0, rss = 0;
        if (TaskHelpers.GetMM(task) is { } mm)
        {
            vss = mm.VirtualMemorySize();
            rss = mm.ResidentSetSize();
        }
        ProcText.WriteUint(buf, vss >> HostArch.PageShift);
        ProcText.WriteByte(buf, (byte)' ');
        ProcText.WriteUint(buf, rss >> HostArch.PageShift);
        buf.Write(" 0 0 0 0 0\n"u8);
        return Errno.NOERRNO;
    }
}

/// <summary>The /proc/[pid]/status inode (Go statusInode).</summary>
internal sealed partial class StatusInode : KInode
{
    internal readonly KTask Task;
    internal readonly PIDNamespace Pidns;
    internal readonly FileLocks Locks = new();

    private StatusInode(KTask task, PIDNamespace pidns)
    {
        Task = task;
        Pidns = pidns;
    }

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, PIDNamespace pidns, ulong ino, uint perm)
    {
        // Note: credentials are overridden by taskOwnedInode.
        var inode = new StatusInode(task, pidns);
        inode.InitAttrs(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, ino, new FileMode((ushort)(Linux.ModeRegular | perm)));
        return new TaskOwnedInode(inode, task);
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var sfd = new StatusFD(this, rp.Credentials().UserNamespace);
        Errno err = sfd.Init(rp, d, opts.Flags);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = sfd.VFSFileDescription();
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;
}

/// <summary>
/// The file description of /proc/[pid]/status, which is its own data source
/// (Go statusFD). The user namespace is that of the opener
/// (struct file::f_cred::user_ns).
/// </summary>
internal sealed partial class StatusFD(StatusInode inode, UserNamespace userns) : DynamicBytesFileDescriptionImpl, IDynamicBytesSource, IGoLineWrites
{
    internal StatusInode Inode => inode;

    internal UserNamespace UserNS => userns;

    private readonly FileDescription _vfsfd = new();

    public Errno Init(ResolvingPath rp, KDentry d, uint flags)
    {
        InitLocks(inode.Locks);
        Errno err = _vfsfd.Init(this, flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), default);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Init(_vfsfd, this);
        return Errno.NOERRNO;
    }

    public FileDescription VFSFileDescription() => _vfsfd;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        inode.Stat(ctx, _vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Errno.EPERM;

    private static void Hex16(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> name, ulong v)
    {
        buf.Write(name);
        ProcText.WriteHex(buf, v, 16);
        ProcText.WriteByte(buf, (byte)'\n');
    }

    private static void Kb(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> name, ulong v)
    {
        buf.Write(name);
        ProcText.WriteUint(buf, v >> 10);
        buf.Write(" kB\n"u8);
    }

    /// <inheritdoc/>
    public Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        KTask task = inode.Task;
        PIDNamespace pidns = inode.Pidns;
        buf.Write("Name:\t"u8);
        ProcText.WriteString(buf, task.Name());
        buf.Write("\nState:\t"u8);
        ProcText.WriteString(buf, task.StateStatus());
        buf.Write("\nTgid:\t"u8);
        ProcText.WriteInt(buf, pidns.IDOfThreadGroup(task.ThreadGroup()).Value);
        buf.Write("\nPid:\t"u8);
        ProcText.WriteInt(buf, pidns.IDOfTask(task).Value);

        long ppid = 0;
        if (task.Parent() is { } parent)
        {
            ppid = pidns.IDOfThreadGroup(parent.ThreadGroup()).Value;
        }
        buf.Write("\nPPid:\t"u8);
        ProcText.WriteInt(buf, ppid);

        long tpid = 0;
        if (task.Tracer() is { } tracer)
        {
            tpid = pidns.IDOfTask(tracer).Value;
        }
        buf.Write("\nTracerPid:\t"u8);
        ProcText.WriteInt(buf, tpid);
        ProcText.WriteByte(buf, (byte)'\n');

        Credentials creds = task.Credentials();
        int fds = 0;
        lock (task.Mu)
        {
            if (task.FDTable() is { } fdTable)
            {
                fds = fdTable.CurrentMaxFDs();
            }
        }
        buf.Write("Uid:\t"u8);
        ProcText.WriteUint(buf, creds.RealKUID.In(userns).OrOverflow().Value);
        ProcText.WriteByte(buf, (byte)'\t');
        ProcText.WriteUint(buf, creds.EffectiveKUID.In(userns).OrOverflow().Value);
        ProcText.WriteByte(buf, (byte)'\t');
        ProcText.WriteUint(buf, creds.SavedKUID.In(userns).OrOverflow().Value);
        ProcText.WriteByte(buf, (byte)'\t');
        ProcText.WriteUint(buf, creds.FilesystemKUID.In(userns).OrOverflow().Value);
        buf.Write("\nGid:\t"u8);
        ProcText.WriteUint(buf, creds.RealKGID.In(userns).OrOverflow().Value);
        ProcText.WriteByte(buf, (byte)'\t');
        ProcText.WriteUint(buf, creds.EffectiveKGID.In(userns).OrOverflow().Value);
        ProcText.WriteByte(buf, (byte)'\t');
        ProcText.WriteUint(buf, creds.SavedKGID.In(userns).OrOverflow().Value);
        ProcText.WriteByte(buf, (byte)'\t');
        ProcText.WriteUint(buf, creds.FilesystemKGID.In(userns).OrOverflow().Value);
        buf.Write("\nFDSize:\t"u8);
        ProcText.WriteInt(buf, fds);
        buf.Write("\nGroups:\t"u8);
        // There is a space between each pair of supplemental GIDs, as well as
        // an unconditional trailing space that some applications actually
        // depend on.
        bool first = true;
        foreach (KGID kgid in creds.ExtraKGIDs)
        {
            if (!first)
            {
                ProcText.WriteByte(buf, (byte)' ');
            }
            first = false;
            ProcText.WriteUint(buf, kgid.In(userns).OrOverflow().Value);
        }
        buf.Write(" \n"u8);

        // A task without an mm, such as an exited thread group leader, has no
        // Vm* lines.
        if (TaskHelpers.GetMM(task) is { } mm)
        {
            // Read ResidentSetSize before MaxResidentSetSize so VmHWM >= VmRSS.
            ulong rss = mm.ResidentSetSize();
            Kb(buf, "VmSize:\t"u8, mm.VirtualMemorySize());
            Kb(buf, "VmHWM:\t"u8, mm.MaxResidentSetSize());
            Kb(buf, "VmRSS:\t"u8, rss);
            Kb(buf, "VmData:\t"u8, mm.VirtualDataSize());
        }

        ThreadGroup tg = task.ThreadGroup();
        buf.Write("Threads:\t"u8);
        ProcText.WriteInt(buf, tg.Count());
        ProcText.WriteByte(buf, (byte)'\n');
        // Signal masks are rendered as in Linux's fs/proc/array.c:task_sig().
        // SigQ is omitted since the sentry does not account queued signals
        // per user.
        Hex16(buf, "SigPnd:\t"u8, task.TaskPendingSignals().Value);
        Hex16(buf, "ShdPnd:\t"u8, tg.PendingSignalSet().Value);
        Hex16(buf, "SigBlk:\t"u8, task.SignalMask().Value);
        (SignalSet ignored, SignalSet caught) = tg.IgnoredAndCaughtSignals();
        Hex16(buf, "SigIgn:\t"u8, ignored.Value);
        Hex16(buf, "SigCgt:\t"u8, caught.Value);
        Hex16(buf, "CapInh:\t"u8, creds.InheritableCaps.Value);
        Hex16(buf, "CapPrm:\t"u8, creds.PermittedCaps.Value);
        Hex16(buf, "CapEff:\t"u8, creds.EffectiveCaps.Value);
        Hex16(buf, "CapBnd:\t"u8, creds.BoundingCaps.Value);
        Hex16(buf, "CapAmb:\t"u8, creds.AmbientCaps.Value);
        buf.Write(task.GetNoNewPrivs() ? "NoNewPrivs:\t1\n"u8 : "NoNewPrivs:\t0\n"u8);
        buf.Write("Seccomp:\t"u8);
        ProcText.WriteInt(buf, task.SeccompMode());
        ProcText.WriteByte(buf, (byte)'\n');
        // We unconditionally report a single NUMA node. See
        // pkg/sentry/syscalls/linux/sys_mempolicy.go.
        buf.Write("Mems_allowed:\t1\n"u8);
        buf.Write("Mems_allowed_list:\t0\n"u8);
        buf.Write("voluntary_ctxt_switches:\t"u8);
        ProcText.WriteUint(buf, task.CPUStats().VoluntarySwitches);
        ProcText.WriteByte(buf, (byte)'\n');
        // Involuntary context switches are unsupported because runtime
        // preemption events are not exposed to gVisor.
        buf.Write("nonvoluntary_ctxt_switches:\t0\n"u8);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/[pid]/io and /proc/[pid]/task/[tid]/io (Go ioData).</summary>
internal sealed partial class IoData(KTask task, bool isThreadGroup) : DynamicInode
{
    internal KTask SavedTask => task;

    internal bool SavedIsThreadGroup => isThreadGroup;

    private static void Line(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> name, ulong v)
    {
        buf.Write(name);
        ProcText.WriteUint(buf, v);
        ProcText.WriteByte(buf, (byte)'\n');
    }

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        Errno err = ProcfsContext.CheckLandlockTaskAccess(ctx, task);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var io = new IO();
        io.Accumulate(isThreadGroup ? task.ThreadGroup().IOUsage() : task.IoUsage);

        Line(buf, "rchar: "u8, io.CharsRead.RacyLoad());
        Line(buf, "wchar: "u8, io.CharsWritten.RacyLoad());
        Line(buf, "syscr: "u8, io.ReadSyscalls.RacyLoad());
        Line(buf, "syscw: "u8, io.WriteSyscalls.RacyLoad());
        Line(buf, "read_bytes: "u8, io.BytesRead.RacyLoad());
        Line(buf, "write_bytes: "u8, io.BytesWritten.RacyLoad());
        Line(buf, "cancelled_write_bytes: "u8, io.BytesWriteCancelled.RacyLoad());
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/[pid]/oom_score_adj (Go oomScoreAdj).</summary>
internal sealed partial class OomScoreAdj(KTask task) : DynamicInode, IWritableDynamicBytesSource
{
    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (task.ExitState() == TaskExitState.TaskExitDead)
        {
            return Errno.ESRCH;
        }
        ProcText.WriteInt(buf, task.OOMScoreAdj());
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        Errno err = TaskFilesPkg.CopyWriteString(ctx, ref src, out string str);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        str = GoText.TrimSpace(str);
        if (!GoText.TryParseInt(Encoding.Latin1.GetBytes(str), 0, out long v, 32))
        {
            return Errno.EINVAL;
        }
        if (task.ExitState() == TaskExitState.TaskExitDead)
        {
            return Errno.ESRCH;
        }
        err = task.SetOOMScoreAdj((int)v);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        n = src.NumBytes;
        return Errno.NOERRNO;
    }
}

/// <summary>The /proc/[pid]/exe symlink (Go exeSymlink).</summary>
internal sealed partial class ExeSymlink : ProcSymlinkInode
{
    private readonly ProcFilesystem _fs;
    private readonly KTask _task;

    private ExeSymlink(ProcFilesystem fs, KTask task)
    {
        _fs = fs;
        _task = task;
    }

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, ulong ino)
    {
        var inode = new ExeSymlink(fs, task);
        inode.InitSymlink(ctx, TaskHelpers.TaskOwnerCreds(task), fs.DevMinor, ino);
        return inode;
    }

    /// <inheritdoc/>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target) =>
        SymlinkPaths.ReadlinkVia(ctx, _fs, Getlink(ctx, mnt, out VirtualDentry vd, out _), vd, out target);

    /// <inheritdoc/>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        target = default;
        if (!ProcfsContext.ContextCanTrace(ctx, _task, false))
        {
            return Errno.EACCES;
        }
        Errno err = TaskHelpers.CheckTaskState(_task);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        MemoryManager? mm = TaskHelpers.GetMM(_task);
        if (mm is null)
        {
            return Errno.EACCES;
        }

        // The MemoryManager may be destroyed, in which case
        // MemoryManager.destroy will simply set the executable to null (with
        // locks held).
        FileDescription? exec = mm.Executable();
        if (exec is null)
        {
            return Errno.ESRCH;
        }
        try
        {
            vd = exec.VirtualDentry();
            vd.IncRef();
            return Errno.NOERRNO;
        }
        finally
        {
            exec.DecRef(ctx);
        }
    }
}

/// <summary>Shared Readlink of the cwd, root, and exe symlinks.</summary>
internal static class SymlinkPaths
{
    /// <summary>Returns the path of vd relative to the root of ctx, dropping the reference on vd.</summary>
    public static Errno ReadlinkVia(IContext ctx, ProcFilesystem fs, Errno getlinkErr, VirtualDentry vd, out ByteString target)
    {
        target = default;
        if (getlinkErr != Errno.NOERRNO)
        {
            return getlinkErr;
        }
        try
        {
            VirtualDentry root = Gvx.Sentry.Vfs.Vfs.RootFromContext(ctx);
            if (!root.Ok())
            {
                throw new InvalidOperationException("procfs Readlink requires context with root value");
            }
            try
            {
                VirtualFilesystem vfsObj = vd.Mount.Filesystem().VirtualFilesystem();
                vfsObj.PathnameWithDeleted(ctx, root, vd, out target);
                return Errno.NOERRNO;
            }
            finally
            {
                fs.SafeDecRef(ctx, root);
            }
        }
        finally
        {
            fs.SafeDecRef(ctx, vd);
        }
    }
}

/// <summary>The /proc/[pid]/cwd symlink (Go cwdSymlink).</summary>
internal sealed partial class CwdSymlink : ProcSymlinkInode
{
    private readonly ProcFilesystem _fs;
    private readonly KTask _task;

    private CwdSymlink(ProcFilesystem fs, KTask task)
    {
        _fs = fs;
        _task = task;
    }

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, ulong ino)
    {
        var inode = new CwdSymlink(fs, task);
        inode.InitSymlink(ctx, TaskHelpers.TaskOwnerCreds(task), fs.DevMinor, ino);
        return inode;
    }

    /// <inheritdoc/>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target) =>
        SymlinkPaths.ReadlinkVia(ctx, _fs, Getlink(ctx, mnt, out VirtualDentry vd, out _), vd, out target);

    /// <inheritdoc/>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        target = default;
        if (!ProcfsContext.ContextCanTrace(ctx, _task, false))
        {
            return Errno.EACCES;
        }
        Errno err = TaskHelpers.CheckTaskState(_task);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        VirtualDentry cwd = _task.FSContext().WorkingDirectory();
        if (!cwd.Ok())
        {
            // It could have raced with process deletion.
            return Errno.ESRCH;
        }
        // The reference is transferred to the caller.
        vd = cwd;
        return Errno.NOERRNO;
    }
}

/// <summary>The /proc/[pid]/root symlink (Go rootSymlink).</summary>
internal sealed partial class RootSymlink : ProcSymlinkInode
{
    private readonly ProcFilesystem _fs;
    private readonly KTask _task;

    private RootSymlink(ProcFilesystem fs, KTask task)
    {
        _fs = fs;
        _task = task;
    }

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, ulong ino)
    {
        var inode = new RootSymlink(fs, task);
        inode.InitSymlink(ctx, TaskHelpers.TaskOwnerCreds(task), fs.DevMinor, ino);
        return inode;
    }

    /// <inheritdoc/>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target) =>
        SymlinkPaths.ReadlinkVia(ctx, _fs, Getlink(ctx, mnt, out VirtualDentry vd, out _), vd, out target);

    /// <inheritdoc/>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        target = default;
        if (!ProcfsContext.ContextCanTrace(ctx, _task, false))
        {
            return Errno.EACCES;
        }
        Errno err = TaskHelpers.CheckTaskState(_task);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        VirtualDentry root = _task.FSContext().RootDirectory();
        if (!root.Ok())
        {
            // It could have raced with process deletion.
            return Errno.ESRCH;
        }
        // The reference is transferred to the caller.
        vd = root;
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/[pid]/mountinfo (Go mountInfoData).</summary>
internal sealed partial class MountInfoData(ProcFilesystem fs, KTask task) : DynamicInode, IPollableDynamicBytesSource
{
    internal ProcFilesystem SavedFs => fs;

    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        FSContext? fsctx;
        lock (task.Mu)
        {
            fsctx = task.FSContext();
        }
        if (fsctx is null)
        {
            // The task has been destroyed. Nothing to show here.
            return Errno.NOERRNO;
        }
        VirtualDentry rootDir = fsctx.RootDirectory();
        if (!rootDir.Ok())
        {
            // Root has been destroyed. Don't try to read mounts.
            return Errno.NOERRNO;
        }
        try
        {
            var sb = new StringBuilder();
            Errno err = task.Kernel().VFS().GenerateProcMountInfo(ctx, rootDir, sb);
            ProcText.WriteBuilder(buf, sb);
            return err;
        }
        finally
        {
            fs.SafeDecRef(ctx, rootDir);
        }
    }

    /// <inheritdoc/>
    public DynamicBytesPoller GetDynamicBytesPoller(IContext ctx) => task.MountNamespace()?.Poller!;
}

/// <summary>/proc/[pid]/mounts (Go mountsData).</summary>
internal sealed partial class MountsData(ProcFilesystem fs, KTask task) : DynamicInode, IPollableDynamicBytesSource
{
    internal ProcFilesystem SavedFs => fs;

    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        FSContext? fsctx;
        lock (task.Mu)
        {
            fsctx = task.FSContext();
        }
        if (fsctx is null)
        {
            // The task has been destroyed. Nothing to show here.
            return Errno.NOERRNO;
        }
        VirtualDentry rootDir = fsctx.RootDirectory();
        if (!rootDir.Ok())
        {
            // Root has been destroyed. Don't try to read mounts.
            return Errno.NOERRNO;
        }
        try
        {
            var sb = new StringBuilder();
            Errno err = task.Kernel().VFS().GenerateProcMounts(ctx, rootDir, sb);
            ProcText.WriteBuilder(buf, sb);
            return err;
        }
        finally
        {
            fs.SafeDecRef(ctx, rootDir);
        }
    }

    /// <inheritdoc/>
    public DynamicBytesPoller GetDynamicBytesPoller(IContext ctx) => task.MountNamespace()?.Poller!;
}

/// <summary>A /proc/[pid]/ns/* symlink (Go namespaceSymlink).</summary>
internal sealed partial class NamespaceSymlink : StaticSymlink
{
    private readonly KTask _task;
    private readonly int _nsType;

    private NamespaceSymlink(KTask task, int nsType)
    {
        _task = task;
        _nsType = nsType;
    }

    public static KInode New(IContext ctx, ProcFilesystem fs, KTask task, ulong ino, ulong nsType)
    {
        var inode = new NamespaceSymlink(task, (int)nsType);
        // Note: credentials are overridden by taskOwnedInode.
        inode.Init(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, ino, default);
        return new TaskOwnedInode(inode, task);
    }

    /// <summary>
    /// Returns a fake namespace symlink whose target holds the symlink inode
    /// number in place of the namespace inode (Go newFakeNamespaceSymlink).
    /// </summary>
    public static KInode NewFake(IContext ctx, ProcFilesystem fs, KTask task, ulong ino, string ns)
    {
        var inode = new NamespaceSymlink(task, 0);
        inode.Init(ctx, TaskHelpers.TaskOwnerCreds(task), Linux.UNNAMED_MAJOR, fs.DevMinor, ino, ByteString.FromString($"{ns}:[{ino}]"));
        return new TaskOwnedInode(inode, task);
    }

    // Returns the nsfs inode of the namespace with a reference, or null.
    private NsfsInode? GetInode(KTask t)
    {
        NsfsInode? inode;
        switch ((ulong)_nsType)
        {
            case Linux.CLONE_NEWNET:
                inode = t.NetworkNamespace()?.GetInode();
                break;
            case Linux.CLONE_NEWIPC:
                inode = t.IPCNamespace()?.GetInode();
                break;
            case Linux.CLONE_NEWUTS:
                inode = t.UTSNamespace()?.GetInode();
                break;
            case Linux.CLONE_NEWCGROUP:
                if (!t.Kernel().Cgroup2EverMounted())
                {
                    return null;
                }
                // Go takes a namespace reference here that it never drops;
                // the port takes only the inode reference below.
                inode = t.CgroupNamespace()?.GetInode();
                break;
            case Linux.CLONE_NEWNS:
                inode = t.MountNamespace()?.Refs as NsfsInode;
                break;
            case Linux.CLONE_NEWPID:
                inode = t.PIDNamespace().GetInode();
                break;
            case Linux.CLONE_NEWUSER:
                return t.UserNamespace().TryGetInode() as NsfsInode;
            default:
                throw new InvalidOperationException("unknown namespace");
        }
        if (inode is not null && !inode.TryIncRef())
        {
            return null;
        }
        return inode;
    }

    /// <inheritdoc/>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target)
    {
        target = default;
        Errno err = ProcfsContext.CheckLandlockTaskAccess(ctx, _task);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = TaskHelpers.CheckTaskState(_task);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (_nsType != 0)
        {
            NsfsInode? inode = GetInode(_task);
            if (inode is null)
            {
                return Errno.ENOENT;
            }
            target = ByteString.FromString(inode.Name());
            inode.DecRef(ctx);
            return Errno.NOERRNO;
        }
        return base.Readlink(ctx, mnt, out target);
    }

    /// <inheritdoc/>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        target = default;
        Errno err = ProcfsContext.CheckLandlockTaskAccess(ctx, _task);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = TaskHelpers.CheckTaskState(_task);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        if (_nsType != 0)
        {
            NsfsInode? inode = GetInode(_task);
            if (inode is null)
            {
                return Errno.ENOENT;
            }
            try
            {
                vd = inode.VirtualDentry();
                return Errno.NOERRNO;
            }
            finally
            {
                inode.DecRef(ctx);
            }
        }
        // Create a synthetic inode to represent the namespace.
        var fs = (ProcFilesystem)mnt.Filesystem().Impl();
        var nsInode = new NamespaceInode();
        nsInode.Init(ctx, AuthPkg.CredentialsFromContext(ctx), Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), 0x124 /* 0444 */);
        var dentry = new KDentry();
        dentry.Init(fs, nsInode);
        vd = new VirtualDentry(mnt, dentry.VFSDentry());
        // Only IncRef vd.Mount() because vd.Dentry() already holds a ref of 1.
        mnt.IncRef();
        return Errno.NOERRNO;
    }
}

/// <summary>A synthetic inode for a namespace in /proc/[pid]/ns/* (Go namespaceInode).</summary>
internal sealed partial class NamespaceInode : KInode
{
    internal readonly FileLocks Locks = new();

    /// <summary>Initializes a namespace inode.</summary>
    public void Init(IContext ctx, Credentials creds, uint devMajor, uint devMinor, ulong ino, uint perm)
    {
        if ((perm & ~Linux.PermissionsMask) != 0)
        {
            throw new InvalidOperationException($"Only permission mask must be set: {perm & Linux.PermissionsMask:x}");
        }
        InitAttrs(ctx, creds, devMajor, devMinor, ino, new FileMode((ushort)(Linux.ModeRegular | perm)));
    }

    /// <inheritdoc/>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        var nfd = new NamespaceFD(this);
        IncRef();
        fd = nfd.Init(rp, d, opts.Flags);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs) => ProcStatFS.StatFS(out statfs);
}

/// <summary>A synthetic file for a namespace in /proc/[pid]/ns/* (Go namespaceFD).</summary>
internal sealed partial class NamespaceFD(NamespaceInode inode) : FileDescriptionImpl
{
    internal NamespaceInode Inode => inode;

    private readonly FileDescription _vfsfd = new();

    public FileDescription Init(ResolvingPath rp, KDentry d, uint flags)
    {
        InitLocks(inode.Locks);
        _vfsfd.Init(this, flags, rp.Credentials(), rp.Mount(), d.VFSDentry(), default);
        return _vfsfd;
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        inode.Stat(ctx, _vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) =>
        inode.SetStat(ctx, _vfsfd.VirtualDentry().Mount.Filesystem(), AuthPkg.CredentialsFromContext(ctx), opts);

    /// <inheritdoc/>
    public override void Release(IContext ctx) => inode.DecRef(ctx);
}

/// <summary>/proc/[pid]/cgroup (Go taskCgroupData).</summary>
internal sealed partial class TaskCgroupData(KTask task) : DynamicInodeSetAttr
{
    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        bool v2Mounted = KernelT.KernelFromContext(ctx)!.Cgroup2EverMounted();

        // When a task is exiting on Linux, a task's cgroup set is cleared and
        // reset to the initial cgroup set. The sentry removes tasks from
        // cgroups during the exit process, so once a task has left its
        // cgroups, return an error.
        if (task.ExitState() >= TaskExitState.TaskExitInitiated && !v2Mounted)
        {
            return Errno.ESRCH;
        }

        var sb = new StringBuilder();
        task.GenerateProcTaskCgroup(sb);
        if (v2Mounted)
        {
            // The path is relative to the cgroup namespace of the reader, as
            // in Linux's proc_cgroup_show().
            CgroupNamespace? readerNS = KernelT.TaskFromContext(ctx)?.CgroupNamespace();
            sb.Append("0::").Append(task.GetCgroup2Entry(readerNS).Path).Append('\n');
        }
        ProcText.WriteBuilder(buf, sb);
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/[pid]/task/[tid]/children (Go childrenData).</summary>
internal sealed partial class ChildrenData(KTask task, PIDNamespace pidns) : DynamicInode
{
    internal KTask SavedTask => task;

    internal PIDNamespace SavedPidns => pidns;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        var tids = new List<int>();
        foreach (KTask child in task.Children())
        {
            int tid = pidns.IDOfTask(child).Value;
            if (tid == 0)
            {
                // Reaped children have tid 0. Linux never reports 0 here.
                continue;
            }
            tids.Add(tid);
        }

        // The TIDs need to be in sorted order in accordance with the Linux
        // implementation.
        tids.Sort();
        foreach (int tid in tids)
        {
            // A space-separated list of child tasks of the task.
            ProcText.WriteInt(buf, tid);
            ProcText.WriteByte(buf, (byte)' ');
        }
        return Errno.NOERRNO;
    }
}

/// <summary>/proc/[pid]/coredump_filter (Go coredumpFilterData).</summary>
internal sealed partial class CoredumpFilterData(KTask task) : DynamicInode, IWritableDynamicBytesSource
{
    internal KTask SavedTask => task;

    /// <inheritdoc/>
    public override Errno Generate(IContext ctx, ArrayBufferWriter<byte> buf)
    {
        if (task.ExitState() == TaskExitState.TaskExitDead)
        {
            return Errno.ESRCH;
        }
        ProcText.WriteHex(buf, task.ThreadGroup().CoredumpFilter.Load(), 8);
        ProcText.WriteByte(buf, (byte)'\n');
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        n = 0;
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        Errno err = TaskFilesPkg.CopyWriteString(ctx, ref src, out string str);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        str = GoText.TrimSpace(str);
        int @base = 0;
        if (str.StartsWith("0x", StringComparison.Ordinal))
        {
            str = str[2..];
            @base = 16;
        }
        if (!GoText.TryParseUint(Encoding.Latin1.GetBytes(str), @base, out ulong v, 32))
        {
            return Errno.EINVAL;
        }
        if (task.ExitState() == TaskExitState.TaskExitDead)
        {
            return Errno.ESRCH;
        }
        task.ThreadGroup().CoredumpFilter.Store((uint)v);
        n = src.NumBytes;
        return Errno.NOERRNO;
    }
}
