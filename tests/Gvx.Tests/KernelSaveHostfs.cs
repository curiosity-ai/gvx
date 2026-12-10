// Hostfs workspaces of the kernelsave scenarios: the "hostfs <op>" lines of
// oracle/kernelgolden/kernel_savehostfs_test.go, and the restore workspace
// map of their checkpoints.
//
// "mount" opens a workspace on a new host directory (the tree of the gofer
// dmount) and mounts it. PrepareSave stages each open unlinked file under a
// name that holds the process ID; the C# saves stage under the names of
// Go's committed stream, so both checkpoints name the same file. A restore
// opens a workspace in restore mode on the directory as the scenario's save
// left it: the restore context builds and saves the scenario again, so that
// every test restores onto a directory that no earlier restore changed.

using System.Globalization;
using System.Text.RegularExpressions;
using Gvx.Sentry.Checkpoint;
using Gvx.Sentry.Fsimpl.Hostfs;
using Gvx.Sentry.Vfs;

namespace Gvx.Tests;

/// <summary>Runs the "hostfs" lines of the kernelsave scenarios (Go kernelHostfsOp).</summary>
internal static partial class KernelSaveHostfs
{
    // Midnight UTC 2000-01-01, where synctest bubbles start.
    private const long BubbleEpoch = 946684800_000000000;

    private sealed class Mounts
    {
        public readonly List<(string Dir, Workspace Ws)> List = [];
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<KernelTestFixture, Mounts> s_mounts = new();

    private static readonly string s_dir = Path.Combine(Path.GetTempPath(), "hfs-kernelsave-" + Guid.NewGuid().ToString("N"));

    static KernelSaveHostfs() =>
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

    [GeneratedRegex(@"\.gvx_tmp_[0-9a-f]+\.[0-9a-f]+\.[0-9a-f]+")]
    private static partial Regex TmpName();

    // Makes the host directory of a mount (Go kernelGoferHostTree).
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

    // The unique ID of the n-th hostfs mount of a fixture.
    private static ResourceID UniqueID(int n) => new("kernelsave", "/hostfs" + n.ToString(CultureInfo.InvariantCulture));

    /// <summary>
    /// Stages the open unlinked files of this thread's saves under the
    /// sorted names that Go's committed stream of the scenario holds.
    /// </summary>
    public static void PinStagedNames(string name)
    {
        if (!KernelSaveScenario.Script(name).Any(static l => l.StartsWith("hostfs ", StringComparison.Ordinal)))
        {
            Workspace.UnlinkedTmpLeafForTest = null;
            return;
        }
        var names = TmpName().Matches(System.Text.Encoding.Latin1.GetString(Golden.Bytes("kernelsave", name + ".state")))
            .Select(static m => m.Value).Distinct().Order(StringComparer.Ordinal).ToList();
        int next = 0;
        Workspace.UnlinkedTmpLeafForTest = names.Count == 0 ? null : () => names[next++ % names.Count];
    }

    /// <summary>Runs one hostfs operation and prints it and its result.</summary>
    public static void Op(KernelTestFixture f, string line)
    {
        f.Out.Add("> hostfs " + line);
        if (line != "mount")
        {
            throw new InvalidOperationException($"unknown hostfs op {line}");
        }
        KernelSaveFs.RegisterType(f, Workspace.Name);
        Mounts mounts = s_mounts.GetOrCreateValue(f);
        int n = mounts.List.Count;
        string dir = HostTree();
        string? werr = Workspace.TryOpenWorkspace(dir, new WorkspaceOpenOptions(), out Workspace? ws);
        Assert.Null(werr);
        // Guest times come from Go's synctest bubble clock.
        ws!.WallClockForTest = () => BubbleEpoch + (f.Sched?.Now ?? 0);
        mounts.List.Add((dir, ws));
        string output = "";
        f.Run(1, t =>
        {
            var opts = new MountOptions
            {
                GetFilesystemOptions = new GetFilesystemOptions
                {
                    InternalMount = true,
                    InternalData = new InternalFilesystemOptions { Workspace = ws, UniqueID = UniqueID(n) },
                },
            };
            Errors.Errno merr = f.K.VFS().MountDisconnected(t, t.Credentials(), "", Workspace.Name, opts, out Mount? mnt);
            output = merr != Errors.Errno.NOERRNO
                ? (-(long)Gvx.Sentry.Kernel.Task.ExtractErrno(merr)).ToString(CultureInfo.InvariantCulture)
                : KernelSaveFs.AddMount(f, mnt!).ToString(CultureInfo.InvariantCulture);
        });
        f.Out.Add("= " + output);
    }

    /// <summary>
    /// Returns a function that adds a workspace, opened in restore mode on
    /// each host directory of the scenario as its save leaves it, to the
    /// restore workspace map of a context (Go kernelHostfsRestoreContext).
    /// </summary>
    public static Func<IContext, IContext> RestoreContext(string name, string[] script)
    {
        if (!script.Any(static l => l.StartsWith("hostfs ", StringComparison.Ordinal)))
        {
            return static ctx => ctx;
        }
        KernelTestFixture f = KernelSaveScenario.Build(name, out IDisposable scope);
        List<string> dirs;
        using (scope)
        {
            KernelSaveScenario.Save(f, graphEngine: false);
            Mounts mounts = s_mounts.GetOrCreateValue(f);
            dirs = [.. mounts.List.Select(static m => m.Dir)];
            // The saved sandbox exits.
            foreach ((_, Workspace ws) in mounts.List)
            {
                _ = ws.Close();
            }
        }
        return ctx =>
        {
            var map = new Dictionary<ResourceID, Workspace>();
            if (Workspace.RestoreWorkspacesFromContext(ctx) is { } prev)
            {
                foreach ((ResourceID id, Workspace ws) in prev)
                {
                    map[id] = ws;
                }
            }
            for (int i = 0; i < dirs.Count; i++)
            {
                Assert.Null(Workspace.OpenWorkspaceForRestore(dirs[i], false, out Workspace? ws));
                ws!.WallClockForTest = static () => BubbleEpoch;
                map[UniqueID(i)] = ws!;
            }
            return Workspace.WithRestoreWorkspaces(ctx, map);
        };
    }
}
