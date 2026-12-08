// Port of pkg/sentry/fsimpl/gofer/xattr.go and the dentry xattr methods of
// gofer.go.

using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>Cached xattrs of an inode (Go xattrCache).</summary>
internal sealed class XattrCache
{
    // The overlayfs opaque xattr. The gofer does not support the trusted
    // namespace.
    private const string XattrOverlayOpaque = "user.overlay.opaque";

    // Values caches existing extended attributes.
    private Dictionary<string, ByteString>? _values;

    // Negatives tracks xattrs known not to exist (ENODATA).
    private HashSet<string>? _negatives;

    // OverlayOpaqueNegative tracks whether "user.overlay.opaque" is known not
    // to exist, avoiding the negatives set in the common case.
    private bool _overlayOpaqueNegative;

    // List caches the full list of names; null if not cached.
    private List<string>? _list;

    public bool Get(string name, out ByteString val, out bool negative)
    {
        negative = false;
        if (_values is not null && _values.TryGetValue(name, out val))
        {
            return true;
        }
        val = default;
        if (name == XattrOverlayOpaque && _overlayOpaqueNegative)
        {
            negative = true;
            return true;
        }
        if (_negatives is not null && _negatives.Contains(name))
        {
            negative = true;
            return true;
        }
        return false;
    }

    public void Add(string name, ByteString value)
    {
        _values ??= [];
        _values[name] = value;
        if (name == XattrOverlayOpaque)
        {
            _overlayOpaqueNegative = false;
        }
        _negatives?.Remove(name);
        if (_list is not null && !_list.Contains(name))
        {
            _list.Add(name);
        }
    }

    public void AddNegative(string name)
    {
        _values?.Remove(name);
        if (name == XattrOverlayOpaque)
        {
            _overlayOpaqueNegative = true;
        }
        else
        {
            _negatives ??= [];
            _negatives.Add(name);
        }
        _list?.RemoveAll(n => n == name);
    }

    /// <summary>Returns a copy of the cached list, if any.</summary>
    public bool GetList(out List<string>? names)
    {
        if (_list is null)
        {
            names = null;
            return false;
        }
        names = [.. _list];
        return true;
    }

    public void SetList(List<string>? names) => _list = names is null || names.Count == 0 ? [] : [.. names];
}

internal sealed partial class Dentry
{
    /// <summary>Go dentry.listXattr. Preconditions: Fs.RenameMu is locked for reading.</summary>
    public Errno ListXattr(IContext ctx, ulong size, out List<string>? names)
    {
        names = null;
        if (Inode.IsSynthetic())
        {
            return Errno.NOERRNO;
        }
        lock (Inode.MetadataMu)
        {
            if (Inode.CachedMetadataAuthoritative() && Inode.XattrCache.GetList(out names))
            {
                return Errno.NOERRNO;
            }
            Errno err = Inode.ListXattrImpl(ctx, size, this, out names);
            if (err != Errno.NOERRNO)
            {
                names = null;
                return err;
            }
            if (Inode.CachedMetadataAuthoritative())
            {
                Inode.XattrCache.SetList(names);
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Go dentry.getXattr. Preconditions: Fs.RenameMu is locked for reading.</summary>
    public Errno GetXattr(IContext ctx, Credentials creds, in GetXattrOptions opts, out ByteString value)
    {
        value = default;
        if (Inode.IsSynthetic())
        {
            return Errno.ENODATA;
        }
        lock (Inode.MetadataMu)
        {
            Errno err = CheckXattrPermissions(creds, opts.Name, AccessTypes.MayRead);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (Inode.CachedMetadataAuthoritative() && Inode.XattrCache.Get(opts.Name, out ByteString val, out bool negative))
            {
                if (negative)
                {
                    return Errno.ENODATA;
                }
                value = val;
                return Errno.NOERRNO;
            }
            err = Inode.GetXattrImpl(ctx, opts, this, out value);
            if (err != Errno.NOERRNO)
            {
                if (Inode.CachedMetadataAuthoritative() && err == Errno.ENODATA)
                {
                    Inode.XattrCache.AddNegative(opts.Name);
                }
                value = default;
                return err;
            }
            if (Inode.CachedMetadataAuthoritative())
            {
                Inode.XattrCache.Add(opts.Name, value);
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Go dentry.setXattr. Preconditions: Fs.RenameMu is locked for reading.</summary>
    public Errno SetXattr(IContext ctx, Credentials creds, in SetXattrOptions opts)
    {
        if (Inode.IsSynthetic())
        {
            return Errno.EPERM;
        }
        lock (Inode.MetadataMu)
        {
            Errno err = CheckXattrPermissions(creds, opts.Name, AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = Inode.SetXattrImpl(ctx, opts, this);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (Inode.CachedMetadataAuthoritative())
            {
                Inode.XattrCache.Add(opts.Name, new ByteString(opts.Value));
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Go dentry.removeXattr. Preconditions: Fs.RenameMu is locked for reading.</summary>
    public Errno RemoveXattr(IContext ctx, Credentials creds, string name)
    {
        if (Inode.IsSynthetic())
        {
            return Errno.EPERM;
        }
        lock (Inode.MetadataMu)
        {
            Errno err = CheckXattrPermissions(creds, name, AccessTypes.MayWrite);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = Inode.RemoveXattrImpl(ctx, name, this);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (Inode.CachedMetadataAuthoritative())
            {
                Inode.XattrCache.AddNegative(name);
            }
            return Errno.NOERRNO;
        }
    }
}
