// Port of pkg/sentry/vfs/memxattr/xattr.go.
//
// memxattr_state_autogen.go is not ported; Gvx.Sentry does not use the
// stateify generator yet (see docs/port/divergences.md).

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sync;
using FileMode = Gvx.Abi.FileMode;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using VfsPerm = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Vfs.Memxattr;

/// <summary>
/// Extended attributes held in a map of names to values (Go:
/// memxattr.SimpleExtendedAttributes). Its methods call
/// CheckXattrPermissions, so callers need not.
/// </summary>
public sealed partial class SimpleExtendedAttributes
{
    private static readonly Capability CapSysAdmin = new(Linux.CAP_SYS_ADMIN);

    // Mutable struct: never readonly.
    private RWMutex _mu;

    // null until the first successful SetXattr, as Go's nil map.
    private Dictionary<string, ByteString>? _xattrs;

    /// <summary>Returns the value of opts.Name.</summary>
    public Errno GetXattr(Credentials creds, FileMode mode, KUID kuid, in GetXattrOptions opts, out ByteString value)
    {
        value = default;
        Errno err = VfsPerm.CheckXattrPermissions(creds, AccessTypes.MayRead, mode, kuid, opts.Name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ByteString v = default;
        bool ok;
        _mu.RLock();
        try
        {
            ok = _xattrs is not null && _xattrs.TryGetValue(opts.Name, out v);
        }
        finally
        {
            _mu.RUnlock();
        }
        if (!ok)
        {
            return Errno.ENODATA;
        }
        // The getxattr(2) buffer must be large enough for the value.
        if (opts.Size != 0 && (ulong)v.Length > opts.Size)
        {
            return Errno.ERANGE;
        }
        if (opts.Name == Linux.XATTR_SECURITY_CAPABILITY && !opts.RawCapability)
        {
            err = AuthPkg.FixupVfsCapDataOnGet(creds, v.Span, out byte[] fixedUp);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            value = ByteString.FromOwned(fixedUp);
            return Errno.NOERRNO;
        }
        value = v;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Sets opts.Name to opts.Value. As in Go, a security.capability value
    /// is rewritten in opts.Value before it is stored.
    /// </summary>
    public Errno SetXattr(Credentials creds, FileMode mode, KUID kuid, KGID kgid, ref SetXattrOptions opts)
    {
        Errno err = VfsPerm.CheckXattrPermissions(creds, AccessTypes.MayWrite, mode, kuid, opts.Name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _mu.Lock();
        try
        {
            if (_xattrs is null)
            {
                if ((opts.Flags & Linux.XATTR_REPLACE) != 0)
                {
                    return Errno.ENODATA;
                }
                _xattrs = new Dictionary<string, ByteString>(StringComparer.Ordinal);
            }
            bool ok = _xattrs.ContainsKey(opts.Name);
            if (ok && (opts.Flags & Linux.XATTR_CREATE) != 0)
            {
                return Errno.EEXIST;
            }
            if (!ok && (opts.Flags & Linux.XATTR_REPLACE) != 0)
            {
                return Errno.ENODATA;
            }
            if (opts.Name == Linux.XATTR_SECURITY_CAPABILITY)
            {
                // Go assigns the result before checking the error.
                err = AuthPkg.FixupVfsCapDataOnSet(creds, opts.Value, kuid, kgid, out byte[] fixedUp);
                opts.Value = fixedUp;
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            _xattrs[opts.Name] = new ByteString(opts.Value);
            return Errno.NOERRNO;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>
    /// Returns every visible name. Names in the trusted namespace are hidden
    /// without CAP_SYS_ADMIN. Go returns map order; this returns insertion order.
    /// </summary>
    public Errno ListXattr(Credentials creds, ulong size, out List<string>? names)
    {
        // The listxattr(2) buffer needs each name plus a NUL terminator.
        long listSize = 0;
        _mu.RLock();
        try
        {
            names = new List<string>(_xattrs?.Count ?? 0);
            bool haveCap = creds.HasRootCapability(CapSysAdmin);
            if (_xattrs is not null)
            {
                foreach (string n in _xattrs.Keys)
                {
                    // Linux's fs/xattr.c:simple_xattr_list() hides trusted names likewise.
                    if (!haveCap && n.StartsWith(Linux.XATTR_TRUSTED_PREFIX, StringComparison.Ordinal))
                    {
                        continue;
                    }
                    names.Add(n);
                    listSize += Encoding.UTF8.GetByteCount(n) + 1;
                }
            }
        }
        finally
        {
            _mu.RUnlock();
        }
        if (size != 0 && (ulong)listSize > size)
        {
            names = null;
            return Errno.ERANGE;
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Removes security.capability if present. The kernel drops privileges
    /// on its own behalf, so no permission check applies.
    /// </summary>
    public void KillPriv()
    {
        _mu.Lock();
        _xattrs?.Remove(Linux.XATTR_SECURITY_CAPABILITY);
        _mu.Unlock();
    }

    /// <summary>Removes name.</summary>
    public Errno RemoveXattr(Credentials creds, FileMode mode, KUID kuid, string name)
    {
        Errno err = VfsPerm.CheckXattrPermissions(creds, AccessTypes.MayWrite, mode, kuid, name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _mu.Lock();
        try
        {
            return _xattrs is not null && _xattrs.Remove(name) ? Errno.NOERRNO : Errno.ENODATA;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Returns a copy of the map for serialization, or null if it was never created. No permission checks.</summary>
    public Dictionary<string, ByteString>? RawXattrs()
    {
        _mu.RLock();
        try
        {
            return _xattrs is null ? null : new Dictionary<string, ByteString>(_xattrs, StringComparer.Ordinal);
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Replaces the map with deserialized data and takes ownership of it. No permission checks.</summary>
    public void SetRawXattrs(Dictionary<string, ByteString>? xattrs)
    {
        _mu.Lock();
        _xattrs = xattrs;
        _mu.Unlock();
    }
}
