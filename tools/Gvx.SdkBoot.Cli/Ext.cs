// The recording extension of the -ext flag (Go: oracle/gvxbootdriver/ext.go).
// SPEC is NAME[:OPT,...] with helper, topo, and validatefail.

using System.Text;
using Gvx;
using Gvx.Sdk;
using Gvx.Sentry.Fsimpl.Sys;

internal static class ExtRecorder
{
    private static readonly Lock s_mu = new();
    private static readonly List<string> s_events = [];
    private static readonly List<RecBound> s_bounds = [];

    private static string B(bool b) => b ? "true" : "false";

    public static void Event(string name, string text)
    {
        lock (s_mu)
        {
            s_events.Add($"gvxbootdriver: ext {name}: {text}");
        }
    }

    public static IExtension Parse(string spec)
    {
        int c = spec.IndexOf(':', StringComparison.Ordinal);
        string name = c < 0 ? spec : spec[..c];
        string[] opts = c < 0 ? [] : spec[(c + 1)..].Split(',');
        return new RecExt(name, opts.Contains("helper"), opts.Contains("topo"), opts.Contains("validatefail"));
    }

    public static void Add(RecBound b)
    {
        lock (s_mu)
        {
            s_bounds.Add(b);
        }
    }

    /// <summary>Prints the events and the exit of each helper (Go: printExtEvents).</summary>
    public static void Print(Stream stderr)
    {
        RecBound[] bounds;
        lock (s_mu)
        {
            bounds = [.. s_bounds];
        }
        foreach (RecBound b in bounds)
        {
            if (b.Helper is null)
            {
                continue;
            }
            Exception? err = b.Helper.Wait();
            Event(b.Ext.ExtName, "helper exit " + (err?.Message ?? "<nil>"));
        }
        lock (s_mu)
        {
            foreach (string e in s_events)
            {
                stderr.Write(Encoding.UTF8.GetBytes(e + "\n"));
            }
        }
        stderr.Flush();
    }

    internal sealed class RecExt(string name, bool helper, bool topo, bool validateFail) : IExtension
    {
        public string ExtName => name;

        public bool Helper => helper;

        public bool Topo => topo;

        public string Name() => name;

        public void Validate(ValidationEnv env)
        {
            Event(name, $"validate goos={env.GOOS} platform={env.Platform} network={env.NetworkMode} checkpoint={B(env.HasCheckpoint)} restore={B(env.IsRestore)}");
            if (validateFail)
            {
                throw new GvxException("refused by the test");
            }
        }

        public IBoundExtension? OpenPreLockdown(CancellationToken ct, PreLockdownEnv env)
        {
            Event(name, $"open platform={env.PlatformName} align={env.HostMappingAlign} ram={B(env.HostRAMBytes > 0)} shm={B(env.SharedMemory is not null)}");
            var b = new RecBound(this);
            if (helper)
            {
                HelperProcess hp = env.SpawnHelper!(ct, new HelperSpec { Path = "/bin/sleep", Args = ["30"] });
                Event(name, $"helper name={hp.Name()} pid={B(hp.PID() > 0)}");
                b.Helper = hp;
            }
            Add(b);
            return b;
        }
    }

    internal sealed class RecBound(RecExt ext) : IBoundExtension
    {
        private bool _aborted;

        public RecExt Ext => ext;

        public HelperProcess? Helper { get; set; }

        public bool NeedsHelperSpawn() => ext.Helper;

        public ExtensionLockdown LockdownRequirements() => new();

        public CheckpointPolicy CheckpointPolicy() => Gvx.Sdk.CheckpointPolicy.CheckpointUnsupported;

        public IReadOnlyList<TopologyAddition>? SysfsTopologies() => !ext.Topo ? null :
        [
            new TopologyAddition
            {
                Class =
                [
                    new NodeSpec
                    {
                        Name = "gvxext",
                        Kind = NodeKind.NodeDir,
                        Children =
                        [
                            new NodeSpec
                            {
                                Name = ext.ExtName,
                                Kind = NodeKind.NodeDir,
                                Children = [new NodeSpec { Name = "hello", Kind = NodeKind.NodeFile, Content = "hi " + ext.ExtName + "\n" }],
                            },
                        ],
                    },
                ],
            },
        ];

        public void AttachKernel(CancellationToken ct, KernelEnv kenv) =>
            Event(ext.ExtName, $"attach vfs={B(kenv.VFS is not null)} shm={B(kenv.SharedMemory is not null)}");

        public void AbortPending()
        {
            bool first;
            lock (s_mu)
            {
                first = !_aborted;
                _aborted = true;
            }
            if (first)
            {
                Event(ext.ExtName, "abort");
            }
        }

        public Exception? Close(bool guestUnmapped)
        {
            Event(ext.ExtName, $"close guestUnmapped={B(guestUnmapped)}");
            return null;
        }

        public byte[]? Inspect() => Encoding.UTF8.GetBytes($"{{\"name\":\"{ext.ExtName}\"}}");

        public byte[]? Stats() => null;
    }
}
