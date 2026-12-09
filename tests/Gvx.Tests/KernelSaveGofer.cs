// Gofer mounts of the kernelsave scenarios: the "gofer <op>" lines of
// oracle/kernelgolden/kernel_savegofer_test.go, and the restore FD map of
// their checkpoints.
//
// Each mount serves a new tree of the memfs fixture (LisafsMemFS.cs, the
// twin of oracle/lisafs_memfs_test.go) over a lisafs connection. A restore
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
    // The trees each fixture serves, in "gofer mount" order.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<KernelTestFixture, List<MemFS>> s_trees = new();

    // The unique ID of the n-th gofer mount of a fixture.
    private static ResourceID UniqueID(int n) => new("", "/gofer" + n.ToString(System.Globalization.CultureInfo.InvariantCulture));

    // Returns the client FD of a new lisafs connection to fs.
    private static int Connect(MemFS fs)
    {
        var server = new Server();
        Assert.Equal(Errno.NOERRNO, UnetSocket.SocketPair(false, out UnetSocket? clientSock, out UnetSocket? serverSock));
        Assert.Equal(Errno.NOERRNO, server.CreateConnection(serverSock!, "/", default, new MemConnImpl(fs, 1 << 20, MemConnImpl.AllMIDs()), out Connection? conn));
        server.StartConnection(conn!);
        Assert.Equal(Errno.NOERRNO, clientSock!.Release(out int fd));
        return fd;
    }

    /// <summary>Runs one gofer operation and prints it and its result.</summary>
    public static void Op(KernelTestFixture f, string line)
    {
        f.Out.Add("> gofer " + line);
        if (line != "mount")
        {
            throw new InvalidOperationException($"unknown gofer op {line}");
        }
        KernelSaveFs.RegisterType(f, GoferPkg.Name);
        List<MemFS> trees = s_trees.GetOrCreateValue(f);
        int n = trees.Count;
        MemFS tree = MemFS.NewServerFS();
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
                    Data = $"trans=fd,rfdno={fd},wfdno={fd}",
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
        if (!script.Contains("gofer mount"))
        {
            return static ctx => ctx;
        }
        KernelTestFixture f = KernelSaveScenario.Build(name, out IDisposable scope);
        List<MemFS> trees;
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
