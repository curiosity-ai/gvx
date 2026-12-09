// Port of pkg/sentry/fsimpl/hostfs/rename_flags.go: the renameat2(2) flags
// RENAME_EXCHANGE and RENAME_WHITEOUT, plus createWhiteoutLocked of
// special_node.go. The host calls of rename_flags_unix.go and
// rename_flags_windows.go are HostRoot.Exchange and WinHostRoot.Exchange.
//
// RENAME_EXCHANGE swaps two entries. The host does it in one call when
// WorkspaceCaps.NativeRenameSwap is set: renameat2 on Linux and renameatx_np
// on macOS. Windows has no such call. There the swap takes three renames
// through a file named "~gvx~swap.<id>" in the directory of the first entry,
// and Workspace.Mu keeps every guest call out while it runs.
//
// A swap leaves the stored name of every entry as it was. The records of
// .gvx_meta, the stored-name table, the pinned directory handles, and the
// open-handle registry follow the objects.
//
// RENAME_WHITEOUT moves the source and leaves a whiteout at the old name. The
// whiteout is a character device 0:0.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Hostfs;

public sealed partial class Workspace
{
    // swapSeq makes the names of swap files unique in one process.
    private static ulong _swapSeq;

    // swapScratch is a guest path that no entry can have, because it holds a
    // NUL byte. The stored-name table uses it as the middle step of a swap.
    private const string SwapScratch = "\0swap";

    /// <summary>newSwapLeaf: the name of a swap file in the internal namespace.</summary>
    private static string NewSwapLeaf() =>
        $"{EphemeralSwapPrefix}{Environment.ProcessId:x}.{Interlocked.Increment(ref _swapSeq):x}";

    /// <summary>
    /// checkRenameFlags: the combination rules of renameat2(2).
    /// RENAME_NOREPLACE and RENAME_WHITEOUT exclude RENAME_EXCHANGE. Unknown
    /// bits are invalid.
    /// </summary>
    internal static Errno CheckRenameFlags(uint flags)
    {
        const uint known = Linux.RENAME_NOREPLACE | Linux.RENAME_EXCHANGE | Linux.RENAME_WHITEOUT;
        if ((flags & ~known) != 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & Linux.RENAME_EXCHANGE) != 0 && (flags & (Linux.RENAME_NOREPLACE | Linux.RENAME_WHITEOUT)) != 0)
        {
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// createWhiteoutLocked (special_node.go): a character device node with
    /// the device number 0:0 and no permission bits. Callers hold Mu for
    /// writing.
    /// </summary>
    private Errno CreateWhiteoutLocked(string rel) => MknodLocked(rel, Linux.S_IFCHR, 0, 0, 0);

    /// <summary>
    /// renameWhiteout: moves oldRel to newRel and leaves a whiteout at oldRel
    /// in one critical section of Mu. A failure to create the whiteout moves
    /// the source back.
    /// </summary>
    internal Errno RenameWhiteout(string oldRel, string newRel, out List<DemotedSymlink>? demoted)
    {
        WatchNoteRel(oldRel);
        WatchNoteRel(newRel);
        MaybeRefreshMeta(false);
        demoted = null;
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(oldRel, newRel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (PermModeValue == PermHost)
            {
                return ErrHostUnsupported;
            }
            long whiteoutBytes = Rec.Overhead + (long)oldRel.Length * 2;
            err = CheckMetaRoomBytes(whiteoutBytes);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = RenameLocked(oldRel, newRel, whiteoutBytes, out demoted);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CreateWhiteoutLocked(oldRel);
            if (err == Errno.NOERRNO)
            {
                return Errno.NOERRNO;
            }
            Errno backErr = RenameLocked(newRel, oldRel, 0, out List<DemotedSymlink>? backDemoted);
            if (backErr != Errno.NOERRNO)
            {
                // The VFS tree aborts back to oldRel, so demotions anchored at
                // newRel would be wrong.
                demoted = null;
                return err;
            }
            if (demoted is not null)
            {
                for (int i = 0; i < demoted.Count; i++)
                {
                    DemotedSymlink d = demoted[i];
                    string rel = d.Rel;
                    if (rel == newRel)
                    {
                        rel = oldRel;
                    }
                    else if (rel.StartsWith(newRel + "/", StringComparison.Ordinal))
                    {
                        rel = oldRel + rel[newRel.Length..];
                    }
                    Entry e = d.Entry;
                    (RecKey vk, Rec? vr) = VirtualAtLocked(rel);
                    if (vr is not null)
                    {
                        e = VirtualEntry(vk, vr);
                    }
                    demoted[i] = new DemotedSymlink(rel, e);
                }
            }
            if (backDemoted is not null)
            {
                (demoted ??= []).AddRange(backDemoted);
            }
            return err;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>exchange: swaps the entries aRel and bRel. Both must exist.</summary>
    internal Errno Exchange(string aRel, string bRel, out List<DemotedSymlink>? demoted)
    {
        WatchNoteRel(aRel);
        WatchNoteRel(bRel);
        MaybeRefreshMeta(false);
        Mu.Lock();
        try
        {
            return ExchangeLocked(aRel, bRel, out demoted);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // refreshExchangeEntryLocked: resolves rel live under the cross-sandbox
    // metadata lock through a freshly verified parent pin. leaf is the
    // current host leaf, empty for a virtual symlink.
    private Errno RefreshExchangeEntryLocked(string rel, out Entry e, out string leaf)
    {
        e = default;
        leaf = "";
        if (Meta.HasNames())
        {
            (RecKey vkey, Rec? vr) = VirtualAtLocked(rel);
            if (vr is not null)
            {
                e = VirtualEntry(vkey, vr);
                return Errno.NOERRNO;
            }
        }
        (string parent, string name) = SplitParent(rel);
        Errno err = AcquireFreshPin(parent, out DirPin? pin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = LocateIn(parent, name, pin!, out HostProbe probe);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!probe.Found || probe.Hidden)
            {
                return probe.MissingError();
            }
            err = EntryFromInfoAt(rel, probe.Leaf, pin, probe.Info, out e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            leaf = probe.Leaf;
            return Errno.NOERRNO;
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    private static bool BelowDir(in Entry a, string aRel, string bRel) =>
        a.IsDir() && bRel.StartsWith(aRel + "/", StringComparison.Ordinal);

    // exchangeLocked: exchange for a caller that holds Mu for writing.
    private Errno ExchangeLocked(string aRel, string bRel, out List<DemotedSymlink>? demoted)
    {
        demoted = null;
        Errno err = CheckWritableLocked(aRel, bRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (aRel == "." || bRel == ".")
        {
            return ErrInvalid;
        }
        err = LookupLocked(aRel, out Entry a);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = LookupLocked(bRel, out Entry b);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (aRel == bRel)
        {
            return Errno.NOERRNO;
        }
        if (BelowDir(a, aRel, bRel) || BelowDir(b, bRel, aRel))
        {
            return ErrInvalidMove;
        }
        if (!a.Virtual && !b.Virtual && a.Info.Id == b.Info.Id && !a.IsDir())
        {
            // Two names of one file: the swap changes nothing.
            return Errno.NOERRNO;
        }
        if (a.Virtual && b.Virtual)
        {
            SwapVirtualLocked(a, b, aRel, bRel);
            return Errno.NOERRNO;
        }
        List<DemotedSymlink>? outDemoted = null;
        err = WithMetaExclusiveLocked(lf =>
        {
            Errno serr = SyncMetaIfChangedLocked(lf);
            if (serr != Errno.NOERRNO)
            {
                return serr;
            }
            Errno rerr = RefreshExchangeEntryLocked(aRel, out a, out string aLeaf);
            if (rerr != Errno.NOERRNO)
            {
                return rerr;
            }
            rerr = RefreshExchangeEntryLocked(bRel, out b, out string bLeaf);
            if (rerr != Errno.NOERRNO)
            {
                return rerr;
            }
            if (BelowDir(a, aRel, bRel) || BelowDir(b, bRel, aRel))
            {
                return ErrInvalidMove;
            }
            if (!a.Virtual && !b.Virtual && a.Info.Id == b.Info.Id && !a.IsDir())
            {
                return Errno.NOERRNO;
            }
            if (a.Virtual && b.Virtual)
            {
                SwapVirtualLocked(a, b, aRel, bRel);
                FlushMetaLocked(lf);
                return Errno.NOERRNO;
            }
            (string aParent, string aName) = SplitParent(aRel);
            (string bParent, string bName) = SplitParent(bRel);
            bool bDestOK = ExchangeDestLeafLocked(bRel, b, bLeaf, out string bDestLeaf);
            bool aDestOK = ExchangeDestLeafLocked(aRel, a, aLeaf, out string aDestLeaf);
            HashSet<string>? badDstLeaf = null;
            if (!bDestOK || bDestLeaf != bName)
            {
                badDstLeaf = new HashSet<string>(StringComparer.Ordinal) { bRel };
            }
            if (!aDestOK || aDestLeaf != aName)
            {
                (badDstLeaf ??= new HashSet<string>(StringComparer.Ordinal)).Add(aRel);
            }
            var overrides = new Dictionary<string, string>(StringComparer.Ordinal) { [bRel] = aRel, [aRel] = bRel };
            var preCands = new List<HostSymlinkCandidate>();
            bool demoteA = false, demoteB = false;
            if (!a.Virtual && a.IsSymlink())
            {
                demoteA = !bDestOK || !HostSymlinkKeptAtLocked(bRel, bDestLeaf, a.Attr.Symlink, overrides, badDstLeaf);
                if (demoteA)
                {
                    preCands.Add(new HostSymlinkCandidate(aRel, bRel, aParent, aName, aLeaf, a.Attr.Symlink, a.Info, a.Attr, a.Key));
                }
            }
            if (!b.Virtual && b.IsSymlink())
            {
                demoteB = !aDestOK || !HostSymlinkKeptAtLocked(aRel, aDestLeaf, b.Attr.Symlink, overrides, badDstLeaf);
                if (demoteB)
                {
                    preCands.Add(new HostSymlinkCandidate(bRel, aRel, bParent, bName, bLeaf, b.Attr.Symlink, b.Info, b.Attr, b.Key));
                }
            }
            // Scan any host directories being swapped before mutating anything.
            if (!a.Virtual && a.IsDir())
            {
                Errno scanErr = ScanDirHostSymlinksLocked(aRel, bRel, overrides, badDstLeaf, out List<HostSymlinkCandidate>? cands);
                if (scanErr != Errno.NOERRNO)
                {
                    return scanErr;
                }
                preCands.AddRange(cands!);
            }
            if (!b.Virtual && b.IsDir())
            {
                Errno scanErr = ScanDirHostSymlinksLocked(bRel, aRel, overrides, badDstLeaf, out List<HostSymlinkCandidate>? cands);
                if (scanErr != Errno.NOERRNO)
                {
                    return scanErr;
                }
                preCands.AddRange(cands!);
            }
            Errno derr = DemoteCandidatesInPlaceLocked(preCands, 0, out List<DemotedRecord>? demotedRecs, out List<DemotedSymlink>? partial);
            if (derr != Errno.NOERRNO)
            {
                outDemoted = partial;
                return derr;
            }
            // Refresh a and b if either top-level symlink was demoted.
            if (demoteA)
            {
                Errno ferr = LookupLocked(aRel, out Entry fresh);
                if (ferr != Errno.NOERRNO)
                {
                    outDemoted = RollbackDemotedLocked(demotedRecs);
                    return ferr;
                }
                a = fresh;
            }
            if (demoteB)
            {
                Errno ferr = LookupLocked(bRel, out Entry fresh);
                if (ferr != Errno.NOERRNO)
                {
                    outDemoted = RollbackDemotedLocked(demotedRecs);
                    return ferr;
                }
                b = fresh;
            }
            Errno swapErr = Errno.NOERRNO;
            List<DemotedSymlink>? innerDemoted = null;
            if (a.Virtual && b.Virtual)
            {
                SwapVirtualLocked(a, b, aRel, bRel);
            }
            else if (a.Virtual)
            {
                swapErr = ExchangeVirtualLocked(bRel, aRel, true, lf, out innerDemoted);
            }
            else if (b.Virtual)
            {
                swapErr = ExchangeVirtualLocked(aRel, bRel, true, lf, out innerDemoted);
            }
            else
            {
                swapErr = ExchangeHostLocked(a, b, aRel, bRel);
            }
            if (swapErr != Errno.NOERRNO)
            {
                List<DemotedSymlink>? rolled = RollbackDemotedLocked(demotedRecs);
                outDemoted = Concat(rolled, innerDemoted);
                return swapErr;
            }
            bool haveRecs = demotedRecs is { Count: > 0 };
            if (haveRecs || a.Virtual || b.Virtual)
            {
                FlushMetaLocked(lf);
            }
            if (haveRecs)
            {
                outDemoted = FinalizeDemotedLocked(demotedRecs!);
            }
            outDemoted = Concat(outDemoted, innerDemoted);
            return Errno.NOERRNO;
        });
        demoted = outDemoted;
        return err;
    }

    private static List<DemotedSymlink>? Concat(List<DemotedSymlink>? a, List<DemotedSymlink>? b)
    {
        if (b is null || b.Count == 0)
        {
            return a;
        }
        if (a is null)
        {
            return b;
        }
        a.AddRange(b);
        return a;
    }

    // exchangeDestLeafLocked: the stored host leaf a host symlink occupies
    // after swapping into destRel. It returns false when dest is virtual and a
    // host entry collides with destRel.
    private bool ExchangeDestLeafLocked(string destRel, in Entry dest, string destLiveLeaf, out string leaf)
    {
        (_, string destName) = SplitParent(destRel);
        if (dest.Virtual)
        {
            leaf = "";
            if (DstVirtualHostCollidesLocked(destRel))
            {
                return false;
            }
            return Codec.LeafForm(destName, out leaf) == Errno.NOERRNO;
        }
        leaf = destLiveLeaf;
        return destLiveLeaf != "";
    }

    // exchangeVirtualLocked: swaps the host entry hostRel with the virtual
    // symbolic link virtRel. The link exists only in .gvx_meta, so the host
    // entry moves to the name of the link, and the link takes the old name of
    // the host entry.
    private Errno ExchangeVirtualLocked(string hostRel, string virtRel, bool haveLock, int lf, out List<DemotedSymlink>? demoted)
    {
        demoted = null;
        (RecKey virtKey, Rec? saved) = VirtualAtLocked(virtRel);
        if (saved is null)
        {
            return ErrNotExist;
        }
        Errno err = NameKeyLocked(hostRel, out RecKey hostVirtKey);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Meta.Del(virtKey);
        err = RenameLocked(hostRel, virtRel, 0, out demoted, haveLock, lf);
        if (err != Errno.NOERRNO)
        {
            Meta.Put(virtKey, saved);
            return err;
        }
        PutRec(hostVirtKey, saved.Attr, hostRel);
        return Errno.NOERRNO;
    }

    // swapVirtualLocked: swaps two virtual symbolic links by exchanging their
    // records.
    private void SwapVirtualLocked(in Entry a, in Entry b, string aRel, string bRel)
    {
        POSIXAttr aAttr = a.Attr, bAttr = b.Attr;
        PutRec(a.Key, bAttr, aRel);
        PutRec(b.Key, aAttr, bRel);
    }

    // exchangeHostLocked: swaps two host entries.
    private Errno ExchangeHostLocked(in Entry a, in Entry b, string aRel, string bRel)
    {
        bool aDir = a.IsDir(), bDir = b.IsDir();
        (string aParent, string aName) = SplitParent(aRel);
        (string bParent, string bName) = SplitParent(bRel);
        Errno err = HostPath(aRel, out string aHost);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = HostPath(bRel, out string bHost);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // A pinned descriptor follows its directory to the other name, and
        // Windows refuses to move a directory with an open handle below it.
        QuiescedTree? qa = null, qb = null;
        if (aDir)
        {
            CloseSubtreeHandlesLocked(aRel);
            qa = Handles?.Quiesce(aRel);
        }
        if (bDir)
        {
            CloseSubtreeHandlesLocked(bRel);
            qb = Handles?.Quiesce(bRel);
        }
        err = HostExchange(aHost, bHost);
        if (err != Errno.NOERRNO)
        {
            qa?.Finish(false, "");
            qb?.Finish(false, "");
            return err;
        }
        // The stored names stay in their directories, so the listing
        // snapshots of the parents stay valid. The names mark the guest
        // mutation for the host watcher.
        WatchNoteName(aParent, aName);
        WatchNoteName(bParent, bName);
        DropDirNamesLocked(aRel);
        DropDirNamesLocked(bRel);
        MoveAltTree(aRel, SwapScratch);
        MoveAltTree(bRel, aRel);
        MoveAltTree(SwapScratch, bRel);
        // The open handles follow their files. A file keeps its handles, and
        // a directory moves the handles below it.
        Handles?.SwapFiles(aRel, bRel);
        qa?.Finish(true, bRel);
        qb?.Finish(true, aRel);
        SwapRecordsLocked(a, b, aRel, bRel);
        return Errno.NOERRNO;
    }

    // hostExchange: the native swap, or three renames when the volume has no
    // such call.
    private Errno HostExchange(string aHost, string bHost)
    {
        if (Caps.NativeRenameSwap)
        {
            Errno err = Host.Exchange(aHost, bHost);
            bool unsupported = err != Errno.NOERRNO && (err == ErrHostUnsupported || (HostErrno(err, out Errno m) && m == Errno.EOPNOTSUPP));
            if (!unsupported)
            {
                return err;
            }
        }
        return SwapThroughTemp(aHost, bHost);
    }

    // swapThroughTemp: three renames through a swap file in the directory of
    // the first entry. No rename replaces anything, and a failure puts the
    // entries back. The caller holds Mu for writing.
    private Errno SwapThroughTemp(string aHost, string bHost)
    {
        (string dir, _) = SplitParent(aHost);
        string tmp = HostChild(dir, NewSwapLeaf());
        Errno err = Host.Rename(aHost, tmp);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Host.Rename(bHost, aHost);
        if (err != Errno.NOERRNO)
        {
            Host.Rename(tmp, aHost);
            return err;
        }
        err = Host.Rename(tmp, bHost);
        if (err != Errno.NOERRNO)
        {
            Host.Rename(aHost, bHost);
            Host.Rename(tmp, aHost);
            return err;
        }
        return Errno.NOERRNO;
    }

    // swapRecordsLocked: updates the table after the host swapped a and b. A
    // record that keys on an identity follows its file. A table with path
    // records swaps the path records of both trees.
    private void SwapRecordsLocked(in Entry a, in Entry b, string aRel, string bRel)
    {
        if (Meta.HasPathRecs())
        {
            Meta.SwapTree(aRel, bRel);
        }
        SwapRecordLocked(a.Key, bRel);
        SwapRecordLocked(b.Key, aRel);
    }

    private void SwapRecordLocked(RecKey key, string now)
    {
        if (key.IsPath)
        {
            return;
        }
        Rec? r = Meta.Get(key);
        if (r is not null)
        {
            (FileKey parent, string leaf) = LocOf(now);
            Meta.Put(key, r.WithLoc(now, parent, leaf));
        }
    }
}

internal sealed partial class HostfsFilesystem
{
    // exchangeAt: RenameAt with RENAME_EXCHANGE. The caller holds the
    // filesystem lock and a write reference on the mount.
    private Errno ExchangeAt(IContext ctx, ResolvingPath rp, HostfsDentry newParent, string newName, HostfsDentry oldParent, string oldName, in RenameOptions opts)
    {
        Credentials creds = rp.Credentials();
        Errno err = oldParent.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = LookupChildLocked(oldParent, oldName, out HostfsDentry? a);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = MayDelete(creds, oldParent.Inode, a!.Inode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = newParent.Inode.CheckPermissions(creds, AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Both names must exist. ENOENT stands for a missing new name.
        err = LookupChildLocked(newParent, newName, out HostfsDentry? b);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = MayDelete(creds, newParent.Inode, b!.Inode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((opts.MustBeDir && !a.Inode.IsDir()) || (rp.MustBeDir() && !b.Inode.IsDir()))
        {
            return Errno.ENOTDIR;
        }
        if (ReferenceEquals(a, b) || (ReferenceEquals(a.Inode, b.Inode) && !a.Inode.IsDir()))
        {
            // A name swapped with itself, or with another name of the same
            // file, changes nothing.
            return Errno.NOERRNO;
        }
        // A directory cannot move below itself, in either direction.
        if ((a.Inode.IsDir() && IsAncestorLocked(a, newParent)) || (b.Inode.IsDir() && IsAncestorLocked(b, oldParent)))
        {
            return Errno.EINVAL;
        }
        if (!ReferenceEquals(oldParent, newParent))
        {
            // Moving a directory to another parent changes its entry "..",
            // which needs write permission on the directory.
            if (a.Inode.IsDir())
            {
                err = a.Inode.CheckPermissions(creds, AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            if (b.Inode.IsDir())
            {
                err = b.Inode.CheckPermissions(creds, AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        if (oldParent.Dead || newParent.Dead)
        {
            return Errno.ENOENT;
        }
        string oldRel = Workspace.JoinRelPath(oldParent.RelPath, oldName);
        string newRel = Workspace.JoinRelPath(newParent.RelPath, newName);
        VirtualFilesystem vfsObj = rp.VirtualFilesystem();
        MountNamespace mntns = VfsPkg.MountNamespaceFromContext(ctx)!;
        try
        {
            err = vfsObj.PrepareRenameDentry(mntns, a.Vfsd, b.Vfsd, out RenameHandle handle);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            vfsObj.RenameBegin(ref handle);
            err = Ws.Exchange(oldRel, newRel, out List<DemotedSymlink>? demoted);
            if (err != Errno.NOERRNO)
            {
                ApplyDemotedSymlinksLocked(demoted);
                vfsObj.AbortRenameDentry(ref handle, a.Vfsd, b.Vfsd);
                return TranslateHostError(err);
            }
            // Both objects, and both parents, change times. The names stay taken.
            a.Inode.InvalidateMeta();
            b.Inode.InvalidateMeta();
            oldParent.Inode.InvalidateMeta();
            newParent.Inode.InvalidateMeta();
            ExchangeDentriesLocked(a, b, oldRel, newRel);
            ApplyDemotedSymlinksLocked(demoted);
            Ws.WatchNoteInode(a.Inode);
            Ws.WatchNoteInode(b.Inode);
            vfsObj.CommitRenameExchangeDentry(ref handle, a.Vfsd, b.Vfsd);
            VfsPkg.InotifyRename(ctx, a.Inode.Watches, oldParent.Inode.Watches, newParent.Inode.Watches,
                HostRoot.CName(oldName).AsSpan(0, oldName.Length), HostRoot.CName(newName).AsSpan(0, newName.Length), a.Inode.IsDir());
            VfsPkg.InotifyRename(ctx, b.Inode.Watches, newParent.Inode.Watches, oldParent.Inode.Watches,
                HostRoot.CName(newName).AsSpan(0, newName.Length), HostRoot.CName(oldName).AsSpan(0, oldName.Length), b.Inode.IsDir());
            return Errno.NOERRNO;
        }
        finally
        {
            mntns.DecRef(ctx);
        }
    }

    // exchangeDentriesLocked: swaps the places of two dentries in the tree.
    // The cached paths of the descendants follow.
    private void ExchangeDentriesLocked(HostfsDentry a, HostfsDentry b, string aRel, string bRel)
    {
        HostfsDentry pa = a.Parent!, pb = b.Parent!;
        string na = a.Name, nb = b.Name;
        if (pa.Children is { } ca && ca.TryGetValue(na, out HostfsDentry? curA) && ReferenceEquals(curA, a))
        {
            ca.Remove(na);
        }
        if (pb.Children is { } cb && cb.TryGetValue(nb, out HostfsDentry? curB) && ReferenceEquals(curB, b))
        {
            cb.Remove(nb);
        }
        pa.Children ??= new Dictionary<string, HostfsDentry>(StringComparer.Ordinal);
        pb.Children ??= new Dictionary<string, HostfsDentry>(StringComparer.Ordinal);
        pb.Children[nb] = a;
        pa.Children[na] = b;
        // Each dentry holds a reference on its parent. The new references
        // come before the old ones drop, so no parent dies in between.
        pa.AddRef();
        pb.AddRef();
        AncestryMu.Lock();
        a.Parent = pb;
        a.Name = nb;
        b.Parent = pa;
        b.Name = na;
        RewritePathLocked(a, bRel);
        RewritePathLocked(b, aRel);
        AncestryMu.Unlock();
        pa.DecRefLocked();
        pb.DecRefLocked();
    }
}
