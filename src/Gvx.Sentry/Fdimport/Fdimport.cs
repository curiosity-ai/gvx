// Port of pkg/sentry/fdimport: fdimport.go and console.go. Imports the
// host fds of a container into its first process, and exposes the console
// TTY in /dev/pts.
//
// Errors that Go builds with fmt.Errorf are thrown as VfsException with
// Go's message.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Devpts;
using Gvx.Sentry.Fsimpl.Host;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FD = Gvx.Fd.FD;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sentry.Fdimport;

/// <summary>Options of Import (Go ImportOptions).</summary>
public struct ImportOptions
{
    public bool Console;
    public bool Restorable;
    public KUID UID;
    public KGID GID;
    public string ContainerName;

    /// <summary>Whether TTYs other than the console are imported as TTYs.</summary>
    public bool SupportTTYs;
}

/// <summary>Package functions of fdimport.</summary>
public static class Fdimport
{
    // The path at which the console is exposed (Go devptsPath).
    private const string DevptsPath = "/dev/pts";

    /// <summary>
    /// Imports host fds into fdTable at their application fd numbers (Go
    /// Import). With Console, stdin, stdout, and stderr share one TTY file.
    /// Used fds are released to the sandbox; the caller may close the rest.
    /// Returns the console TTY file, or null.
    /// </summary>
    public static Errno Import(IContext ctx, FDTable fdTable, IReadOnlyDictionary<int, FD> fds, ImportOptions opts, out TTYFileDescription? tty)
    {
        tty = null;
        var k = KernelT.KernelFromContext(ctx) ?? throw new VfsException("cannot find kernel from context", Errno.EINVAL);
        Mount mnt = k.HostMount()!;

        // Collect flags first: fds may share a file, and importing may
        // change flags.
        var fdFlags = new Dictionary<FD, FDFlags>(ReferenceEqualityComparer.Instance);
        foreach (var hostFD in fds.Values)
        {
            fdFlags[hostFD] = GetFDFlags(hostFD);
        }

        // Sorted order keeps startup deterministic.
        var toDecRef = new List<FileDescription>();
        try
        {
            FileDescription? ttyFile = null;
            var appFDs = fds.Keys.ToList();
            appFDs.Sort();
            foreach (int appFD in appFDs)
            {
                FD hostFD = fds[appFD];
                var fdOpts = new NewFDOptions
                {
                    Savable = true,
                    Restorable = opts.Restorable,
                };
                if (opts.UID.Value != AuthPkg.NoID || opts.GID.Value != AuthPkg.NoID)
                {
                    fdOpts.VirtualOwner = true;
                    fdOpts.UID = opts.UID;
                    fdOpts.GID = opts.GID;
                }
                fdOpts.RestoreKey = HostPkg.MakeResourceID(opts.ContainerName ?? "", appFD);
                FileDescription appFile;
                if (opts.Console && appFD < 3)
                {
                    if (ttyFile is null)
                    {
                        // Import the file as a host TTY.
                        fdOpts.IsTTY = true;
                        Errno err = HostPkg.NewFD(ctx, mnt, (int)hostFD.FD, fdOpts, out FileDescription? f);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        toDecRef.Add(f!);
                        hostFD.Release(); // The host file owns the fd now.
                        // The other stdio fds share this file, and so the
                        // TTY state such as the foreground process group.
                        ttyFile = f!;
                        appFile = f!;
                    }
                    else
                    {
                        appFile = ttyFile;
                    }
                }
                else
                {
                    fdOpts.IsTTY = opts.SupportTTYs && HostPkg.IsTTY((int)hostFD.FD);
                    Errno err = HostPkg.NewFD(ctx, mnt, (int)hostFD.FD, fdOpts, out FileDescription? f);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    toDecRef.Add(f!);
                    hostFD.Release();
                    appFile = f!;
                }

                Errno nerr = fdTable.NewFDAt(ctx, appFD, appFile, fdFlags[hostFD], out FileDescription? df);
                if (nerr != Errno.NOERRNO)
                {
                    return nerr;
                }
                if (df is not null)
                {
                    df.DecRef(ctx);
                    throw new VfsException($"app FD {appFD} displaced while importing FDs", Errno.EINVAL);
                }
            }
            tty = (TTYFileDescription?)ttyFile?.Impl();
            return Errno.NOERRNO;
        }
        finally
        {
            for (int i = toDecRef.Count - 1; i >= 0; i--)
            {
                toDecRef[i].DecRef(ctx);
            }
        }
    }

    // Go getFDFlags.
    private static FDFlags GetFDFlags(FD f)
    {
        int r = Interop.Posix.Fcntl((int)f.FD, 1 /* F_GETFD */, 0);
        if (r < 0)
        {
            throw new VfsException(string.Create(CultureInfo.InvariantCulture, $"failed to get fd flags for fd {f} (errno={-r})"), Errno.EINVAL);
        }
        // Go tests the F_GETFD result against O_CLOEXEC, not FD_CLOEXEC, so
        // imported fds never get close-on-exec. Keep that behavior.
        return new FDFlags((r & Linux.O_CLOEXEC) != 0);
    }

    /// <summary>
    /// Exposes the console TTY returned by Import as a replica node in the
    /// devpts filesystem at /dev/pts of mntns, so applications can find its
    /// name with ttyname(3) (Go ExposeConsole). The stdio fds of fdTable
    /// that refer to ttyFile are replaced with fds opened through the node.
    /// Returns their TTY file. The credentials of ctx own the node.
    /// </summary>
    public static TTYFileDescription ExposeConsole(IContext ctx, MountNamespace mntns, FDTable fdTable, TTYFileDescription ttyFile)
    {
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        VirtualDentry root = mntns.Root(ctx);
        try
        {
            VirtualFilesystem vfsObj = root.Mount.Filesystem().VirtualFilesystem();
            var pop = new PathOperation
            {
                Root = root,
                Start = root,
                Path = Fspath.Path.Parse(System.Text.Encoding.ASCII.GetBytes(DevptsPath)),
                FollowFinalSymlink = true,
            };
            Errno err = vfsObj.GetDentryAt(ctx, creds, ref pop, new GetDentryOptions(), out VirtualDentry ptsVD);
            if (err != Errno.NOERRNO)
            {
                throw new VfsException($"finding {DevptsPath}: {err.Message()}", err);
            }
            try
            {
                err = ExternalReplica.AddExternalReplica(ctx, ptsVD, creds, ttyFile.TTY(), out ExternalReplica? node);
                if (err != Errno.NOERRNO)
                {
                    throw new VfsException($"adding console to {DevptsPath}: {err.Message()}", err);
                }
                ttyFile.SetTTYNode(new ExternalReplicaNode(node!));
                bool done = false;
                try
                {
                    var result = ReplaceConsoleFDs(ctx, vfsObj, creds, root, ptsVD, fdTable, ttyFile, node!);
                    done = true;
                    return result;
                }
                finally
                {
                    if (!done)
                    {
                        ttyFile.SetTTYNode(null);
                        node!.Remove(ctx);
                    }
                }
            }
            finally
            {
                ptsVD.DecRef(ctx);
            }
        }
        finally
        {
            root.DecRef(ctx);
        }
    }

    private static TTYFileDescription ReplaceConsoleFDs(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root, VirtualDentry ptsVD, FDTable fdTable, TTYFileDescription ttyFile, ExternalReplica node)
    {
        // The stdio fds of the console share one file description, and so
        // its status flags. Replace it with one new file description.
        var consoleFDs = new SortedDictionary<int, FDFlags>();
        uint statusFlags = 0;
        for (int fd = 0; fd < 3; fd++)
        {
            FileDescription? file = fdTable.Get(fd, out FDFlags flags);
            if (file is null)
            {
                continue;
            }
            if (file.Impl() == ttyFile)
            {
                consoleFDs[fd] = flags;
                statusFlags = file.StatusFlags();
            }
            file.DecRef(ctx);
        }
        if (consoleFDs.Count == 0)
        {
            throw new VfsException("console is not a stdio FD", Errno.EINVAL);
        }
        var pop = new PathOperation
        {
            Root = root,
            Start = ptsVD,
            Path = Fspath.Path.Parse(System.Text.Encoding.ASCII.GetBytes(node.Index().ToString(CultureInfo.InvariantCulture))),
        };
        var opts = new OpenOptions { Flags = statusFlags | Linux.O_NOCTTY };
        Errno err = vfsObj.OpenAt(ctx, creds, ref pop, ref opts, out FileDescription? newFile);
        if (err != Errno.NOERRNO)
        {
            throw new VfsException($"opening console in {DevptsPath}: {err.Message()}", err);
        }
        try
        {
            // A mount over the node may name another file.
            if (newFile!.Impl() is not TTYFileDescription newTTYFile || newTTYFile.TTY() != ttyFile.TTY())
            {
                throw new VfsException($"{DevptsPath}/{node.Index()} is not the console", Errno.EINVAL);
            }
            // Go ranges over a map; the replacement order is not observable.
            foreach (var (fd, flags) in consoleFDs)
            {
                err = fdTable.NewFDAt(ctx, fd, newFile, flags, out FileDescription? displaced);
                if (err != Errno.NOERRNO)
                {
                    throw new VfsException($"replacing FD {fd}: {err.Message()}", err);
                }
                displaced?.DecRef(ctx);
            }
            return newTTYFile;
        }
        finally
        {
            newFile!.DecRef(ctx);
        }
    }

    // Adapts an ExternalReplica to host.TTYNode; Go passes the node itself.
    private sealed class ExternalReplicaNode(ExternalReplica node) : ITTYNode
    {
        public void Remove(IContext ctx) => node.Remove(ctx);
    }
}
