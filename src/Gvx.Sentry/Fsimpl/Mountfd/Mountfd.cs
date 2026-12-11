// Port of pkg/sentry/fsimpl/mountfd/mountfd.go: the file description that
// fsmount(2) and open_tree(2) return, holding an anonymous mount namespace.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;

namespace Gvx.Sentry.Fsimpl.Mountfd;

/// <summary>A mount file description (Go: mountfd.Fd).</summary>
public sealed class Fd : FileDescriptionImpl
{
    private readonly FileDescription _vfsfd = new();
    private readonly MountNamespace _anonNS;

    private Fd(MountNamespace anonNS) => _anonNS = anonNS;

    /// <summary>The anonymous mount namespace the file holds.</summary>
    public MountNamespace AnonNS => _anonNS;

    /// <summary>
    /// Returns a file description over the root of anonNS, which must be
    /// anonymous; the file takes over the caller's reference (Go: New).
    /// On failure the reference is dropped.
    /// </summary>
    public static Errno New(IContext ctx, MountNamespace anonNS, uint fileFlags, out FileDescription? file)
    {
        file = null;
        if (!anonNS.IsAnon())
        {
            throw new InvalidOperationException("mountfd created with a non-anonymous namespace");
        }
        var fd = new Fd(anonNS);
        VirtualDentry root = anonNS.Root(ctx);
        try
        {
            Errno err = fd._vfsfd.Init(fd, fileFlags, Auth.CredentialsFromContext(ctx), root.Mount, root.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
            });
            if (err != Errno.NOERRNO)
            {
                anonNS.DecRef(ctx);
                return err;
            }
            file = fd._vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            root.DecRef(ctx);
        }
    }

    public override void Release(IContext ctx) => _anonNS.DecRef(ctx);

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();
}
