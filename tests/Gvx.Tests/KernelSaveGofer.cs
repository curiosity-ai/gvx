// Gofer mounts of the kernelsave scenarios: the "gofer <op>" lines of
// oracle/kernelgolden/kernel_savegofer_test.go, and the restore FD map of
// their checkpoints.
//
// "mount" serves a new tree of the memfs fixture (LisafsMemFS.cs, the twin
// of oracle/lisafs_memfs_test.go) over a lisafs connection; "dmount" serves
// a new host directory with the real gofer server, mounted in directfs
// mode. A restore
// connects a new server to the tree as the scenario's save left it. Go
// restores onto the tree of the fixture it saved; the C# restore context
// builds and saves the scenario again, which leaves the same tree, so that
// every test restores onto a tree that no earlier restore changed.

using Gvx.Errors;
using Gvx.Lisafs;
using Gvx.Sentry.Checkpoint;
using Gvx.Sentry.Vfs;
using GoferPkg = Gvx.Sentry.Fsimpl.Gofer.Gofer;
using UnetSocket = Gvx.Unet.Socket;

namespace Gvx.Tests;

/// <summary>Runs the "gofer" lines of the kernelsave scenarios (Go kernelGoferOp).</summary>
internal static class KernelSaveGofer
{
    // The trees each fixture serves, in "gofer mount" order: a MemFS or a
    // host directory path.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<KernelTestFixture, List<object>> s_trees = new();

    private static readonly string s_dir = Path.Combine(Path.GetTempPath(), "gfr-kernelsave-" + Guid.NewGuid().ToString("N"));

    static KernelSaveGofer() =>
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            try
            {
                Directory.Delete(s_dir, true);
            }
            catch (IOException)
            {
            }
        };

    // Makes the host directory of a "gofer dmount" (Go kernelGoferHostTree):
    // hfile (0644, "hostdata"), hdir (0755), and hdir/inner (0600, "in").
    private static string HostTree()
    {
        string root = Path.Combine(s_dir, Guid.NewGuid().ToString("N"), "goferhost");
        Directory.CreateDirectory(root);
        File.WriteAllText(Path.Combine(root, "hfile"), "hostdata");
        Directory.CreateDirectory(Path.Combine(root, "hdir"));
        File.WriteAllText(Path.Combine(root, "hdir", "inner"), "in");
        if (OperatingSystem.IsWindows())
        {
            return root;
        }
        File.SetUnixFileMode(root, (UnixFileMode)0x1ed);
        File.SetUnixFileMode(Path.Combine(root, "hfile"), (UnixFileMode)0x1a4);
        File.SetUnixFileMode(Path.Combine(root, "hdir"), (UnixFileMode)0x1ed);
        File.SetUnixFileMode(Path.Combine(root, "hdir", "inner"), (UnixFileMode)0x180);
        return root;
    }

    // The unique ID of the n-th gofer mount of a fixture.
    private static ResourceID UniqueID(int n) => new("", "/gofer" + n.ToString(System.Globalization.CultureInfo.InvariantCulture));

    // Returns the client FD of a new lisafs connection to tree.
    private static int Connect(object tree)
    {
        var server = new Server();
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? clientSock, out UnetSocket? serverSock));
        Connection? conn;
        if (tree is MemFS fs)
        {
            Assert.Equal(Errno.NOERRNO, server.CreateConnection(serverSock!, "/", default, new MemConnImpl(fs, 1 << 20, MemConnImpl.AllMIDs()), out conn));
        }
        else
        {
            var config = new Gvx.Runsc.Gofer.Fs.Config
            {
                HostUDS = Gvx.Runsc.HostUDS.All,
                HostFifo = Gvx.Runsc.HostFifo.Open,
                RUID = Gvx.Interop.Posix.Getuid(),
                EUID = Gvx.Interop.Posix.Geteuid(),
                RGID = Gvx.Interop.Posix.Getgid(),
                EGID = Gvx.Interop.Posix.Getegid(),
                Groups = [0],
                DonateMountPointFD = true,
            };
            Assert.Equal(Errno.NOERRNO, server.CreateConnection(serverSock!, (string)tree, Gvx.Runsc.Gofer.Fs.Fs.ConnectionOpts(false), Gvx.Runsc.Gofer.Fs.Fs.NewConnectionImpl(config), out conn));
        }
        server.StartConnection(conn!);
        Assert.Equal(Errno.NOERRNO, clientSock!.Release(out int fd));
        return fd;
    }

    /// <summary>Runs one gofer operation and prints it and its result.</summary>
    public static void Op(KernelTestFixture f, string line)
    {
        f.Out.Add("> gofer " + line);
        if (line is not ("mount" or "dmount"))
        {
            throw new InvalidOperationException($"unknown gofer op {line}");
        }
        KernelSaveFs.RegisterType(f, GoferPkg.Name);
        List<object> trees = s_trees.GetOrCreateValue(f);
        int n = trees.Count;
        object tree;
        string data = "";
        if (line == "mount")
        {
            tree = MemFS.NewServerFS();
        }
        else
        {
            tree = HostTree();
            if (Gvx.Runsc.Gofer.Fs.Fs.ProcSelfFD() < 0)
            {
                Gvx.Runsc.Gofer.Fs.Fs.OpenProcSelfFD("/proc/self/fd");
            }
            GoferPkg.SetProcSelfFD(Gvx.Runsc.Gofer.Fs.Fs.ProcSelfFD());
            data = ",virtual_inode_numbers,directfs";
        }
        trees.Add(tree);
        int fd = Connect(tree);
        string output = "";
        f.Run(1, t =>
        {
            var opts = new MountOptions
            {
                GetFilesystemOptions = new GetFilesystemOptions
                {
                    InternalMount = true,
                    Data = $"trans=fd,rfdno={fd},wfdno={fd}" + data,
                    InternalData = new Gvx.Sentry.Fsimpl.Gofer.InternalFilesystemOptions { UniqueID = UniqueID(n) },
                },
            };
            Errno merr = f.K.VFS().MountDisconnected(t, t.Credentials(), "", GoferPkg.Name, opts, out Mount? mnt);
            output = merr != Errno.NOERRNO
                ? (-(long)Gvx.Sentry.Kernel.Task.ExtractErrno(merr)).ToString(System.Globalization.CultureInfo.InvariantCulture)
                : KernelSaveFs.AddMount(f, mnt!).ToString(System.Globalization.CultureInfo.InvariantCulture);
        });
        f.Out.Add("= " + output);
    }

    /// <summary>
    /// Returns a function that adds a connection to each gofer tree of the
    /// scenario, as its save leaves the tree, to the restore FD map of a
    /// context (Go kernelGoferRestoreFDs).
    /// </summary>
    public static Func<IContext, IContext> RestoreContext(string name, string[] script)
    {
        if (!script.Any(static l => l.StartsWith("gofer ", StringComparison.Ordinal)))
        {
            return static ctx => ctx;
        }
        KernelTestFixture f = KernelSaveScenario.Build(name, out IDisposable scope);
        List<object> trees;
        using (scope)
        {
            KernelSaveScenario.Save(f, graphEngine: false);
            trees = s_trees.GetOrCreateValue(f);
        }
        return ctx =>
        {
            var fdmap = new Dictionary<ResourceID, int>();
            if (ctx.Value(Vfs.CtxRestoreFilesystemFDMap) is IReadOnlyDictionary<ResourceID, int> prev)
            {
                foreach ((ResourceID id, int fd) in prev)
                {
                    fdmap[id] = fd;
                }
            }
            for (int i = 0; i < trees.Count; i++)
            {
                fdmap[UniqueID(i)] = Connect(trees[i]);
            }
            return Context.WithValue(ctx, Vfs.CtxRestoreFilesystemFDMap, (IReadOnlyDictionary<ResourceID, int>)fdmap);
        };
    }
}
