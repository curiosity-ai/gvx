// Port of pkg/sentry/fsimpl/kernfs/fstree.go (generated from
// pkg/sentry/vfs/genericfstree).

using Gvx.Errors;
using Gvx.Sentry.Vfs;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Kernfs;

/// <summary>Generic dentry tree helpers over kernfs dentries.</summary>
internal static class Fstree
{
    /// <summary>The parent of d, or d itself if it has none.</summary>
    public static Dentry ParentOrSelf(Dentry d) => d.Parent() ?? d;

    /// <summary>Replaces d's parent and name atomically with respect to observers.</summary>
    public static void SetParentAndName(Filesystem fs, Dentry d, Dentry newParent, ByteString newName)
    {
        fs.AncestryMu.Lock();
        try
        {
            d.SetParentRaw(newParent);
            d.Name = newName;
        }
        finally
        {
            fs.AncestryMu.Unlock();
        }
    }

    /// <summary>Reports whether d is a strict ancestor of d2.</summary>
    public static bool IsAncestorDentry(Filesystem fs, Dentry d, Dentry d2) =>
        !ReferenceEquals(d, d2) && IsDescendant(fs, d.VFSDentry(), d2);

    /// <summary>Reports whether d is vfsroot or one of its descendants.</summary>
    public static bool IsDescendant(Filesystem fs, VfsDentry? vfsroot, Dentry? d)
    {
        fs.AncestryMu.RLock();
        try
        {
            while (d is not null && !ReferenceEquals(d.VFSDentry(), vfsroot))
            {
                d = d.Parent();
            }
            return d is not null;
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }

    /// <summary>Calls visit on d and its ancestors up to the root, stopping when visit returns false.</summary>
    public static void WalkAncestors(Filesystem fs, Dentry? d, Func<VfsDentry, bool> visit)
    {
        fs.AncestryMu.RLock();
        try
        {
            for (; d is not null; d = d.Parent())
            {
                if (!visit(d.VFSDentry()))
                {
                    return;
                }
            }
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }

    /// <summary>The generic FilesystemImpl.PrependPath.</summary>
    public static Errno PrependPath(Filesystem fs, VirtualDentry vfsroot, Mount? mnt, Dentry d, ref Fspath.Builder b)
    {
        Mount? rootMnt = vfsroot.MountOrNull;
        VfsDentry? rootD = rootMnt is null ? null : vfsroot.Dentry;
        fs.AncestryMu.RLock();
        try
        {
            while (true)
            {
                if (ReferenceEquals(mnt, rootMnt) && ReferenceEquals(d.VFSDentry(), rootD))
                {
                    return VfsFns.PrependPathAtVFSRootError;
                }
                if (mnt is not null && ReferenceEquals(d.VFSDentry(), mnt.Root()))
                {
                    return Errno.NOERRNO;
                }
                Dentry? parent = d.Parent();
                if (parent is null)
                {
                    return VfsFns.PrependPathAtNonMountRootError;
                }
                b.PrependComponent(d.Name.Span);
                d = parent;
            }
        }
        finally
        {
            fs.AncestryMu.RUnlock();
        }
    }

    /// <summary>A path to d relative to its filesystem root, for debugging.</summary>
    public static string DebugPathname(Filesystem fs, Dentry d)
    {
        var b = new Fspath.Builder();
        _ = PrependPath(fs, default, null, d, ref b);
        return b.ToString();
    }
}
