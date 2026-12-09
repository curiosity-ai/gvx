// Host file operations of the kernelsave scenarios: the "host <op>" lines
// of oracle/kernelgolden/kernel_savehost_test.go. Imported host fds sit at
// fixed numbers, because the checkpoint holds the number.

using System.Globalization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Fdimport;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FD = Gvx.Fd.FD;
using FdimportPkg = Gvx.Sentry.Fdimport.Fdimport;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using ResourceID = Gvx.Sentry.Checkpoint.ResourceID;

namespace Gvx.Tests;

/// <summary>Runs the "host" lines of the kernelsave scenarios (Go kernelHostOp).</summary>
internal static class KernelSaveHost
{
    // The content of the pipes a restore gives (Go kernelHostRestoreData).
    private static readonly byte[] s_restoreData = "rs"u8.ToArray();

    private static int HostFD(int app) => 4000 + app;

    private static int RestoreFD(int app) => 4100 + app;

    // Moves fd to the fixed number to. A kernel of an earlier test may hold
    // to; that kernel is not used again.
    private static int Pin(int fd, int to)
    {
        if (FdnotifierPkg.HasFD(to))
        {
            FdnotifierPkg.RemoveFD(to);
        }
        if (Posix.Dup2(fd, to) < 0)
        {
            throw new InvalidOperationException("dup2 failed");
        }
        Posix.Close(fd);
        return to;
    }

    // Creates a host file of kind holding data at host fd to (Go kernelHostFile).
    private static int File(string kind, ReadOnlySpan<byte> data, int to)
    {
        switch (kind)
        {
            case "pipe":
            {
                if (Posix.Pipe2(0x80000 /* O_CLOEXEC */, out int r, out int w) < 0)
                {
                    throw new InvalidOperationException("pipe2 failed");
                }
                if (data.Length > 0)
                {
                    Posix.Write(w, data);
                }
                // The write end stays open, so reads past the data block.
                return Pin(r, to);
            }
            case "file":
            {
                int mfd = Posix.MemfdCreate("kernel-golden-host"u8, 1 /* MFD_CLOEXEC */);
                if (mfd < 0)
                {
                    throw new InvalidOperationException("memfd_create failed");
                }
                Posix.Write(mfd, data);
                Posix.Lseek(mfd, 0, 0);
                return Pin(mfd, to);
            }
            default:
                throw new InvalidOperationException($"unknown host file kind {kind}");
        }
    }

    /// <summary>Runs one host operation and prints it and its result.</summary>
    public static void Op(KernelTestFixture f, string line)
    {
        f.Out.Add("> host " + line);
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var sctx = f.K.SupervisorContext();
        switch (fs[0])
        {
            case "setup":
            {
                VirtualFilesystem vfsObj = f.K.VFS();
                if (HostPkg.NewFilesystem(vfsObj, out var hostFS) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("host.NewFilesystem failed");
                }
                f.K.SetHostMount(vfsObj.NewDisconnectedMount(hostFS!, null, new MountOptions()));
                hostFS!.DecRef(sctx);
                f.Out.Add("= ok");
                break;
            }
            case "pipe":
            case "file":
            {
                int app = int.Parse(fs[1], CultureInfo.InvariantCulture);
                int hfd = File(fs[0], Convert.FromHexString(fs[2]), HostFD(app));
                var fds = new Dictionary<int, FD> { [app] = FD.New(hfd) };
                Errno err = FdimportPkg.Import(sctx, f.Task(1).FDTable()!, fds,
                    new ImportOptions { Restorable = true, UID = new KUID(AuthPkg.NoID), GID = new KGID(AuthPkg.NoID) }, out _);
                f.Out.Add(err == Errno.NOERRNO ? "= ok" : $"= {err}");
                break;
            }
            default:
                throw new InvalidOperationException($"unknown host op {line}");
        }
    }

    /// <summary>
    /// The context of a restore of the scenario: ctx with a new host file for
    /// each host file the script imported (Go kernelRestoreContext).
    /// </summary>
    public static IContext RestoreContext(string[] script, IContext ctx)
    {
        Dictionary<ResourceID, int>? fdmap = null;
        foreach (string line in script)
        {
            string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fs.Length < 4 || fs[0] != "host" || (fs[1] != "pipe" && fs[1] != "file"))
            {
                continue;
            }
            int app = int.Parse(fs[2], CultureInfo.InvariantCulture);
            byte[] data = fs[1] == "pipe" ? s_restoreData : Convert.FromHexString(fs[3]);
            fdmap ??= [];
            fdmap[HostPkg.MakeResourceID("", app)] = File(fs[1], data, RestoreFD(app));
        }
        return fdmap is null ? ctx : Context.WithValue(ctx, Vfs.CtxRestoreFilesystemFDMap, (IReadOnlyDictionary<ResourceID, int>)fdmap);
    }
}
