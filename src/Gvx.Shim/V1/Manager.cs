// Port of pkg/shim/v1/manager.go: the shim manager that starts the serving
// shim (start), stops a container after the shim died (delete), and reports
// the runtime's features (-info).

using Google.Protobuf.WellKnownTypes;
using Gvx.Containerd;
using Gvx.Containerd.Types.Proto;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Runsc.Donation;
using SU = Gvx.Runsc.Specutils.Specutils;
using Gvx.Shim.V1.Runsccmd;
using Gvx.Specs;
using Gvx.Time;
using RunscOptions = Gvx.Shim.V1.Runsc.Options;
using RunscState = Gvx.Shim.V1.Runsc.State;
using ShimUtils = Gvx.Shim.V1.Utils.Utils;

namespace Gvx.Shim.V1;

/// <summary>The runsc shim manager (Go: manager).</summary>
public sealed class ShimManager(string name) : IManager
{
    /// <summary>The OOM score adjustment of the serving shim (Go: oomScoreMax).</summary>
    public const int OomScoreMax = -999;

    /// <summary>The time runsc delete may take before cleanup still runs (Go: stopRunscTimeout).</summary>
    internal static TimeSpan StopRunscTimeout = TimeSpan.FromSeconds(30);

    /// <summary>Unmounts the rootfs (Go: unmountRootfs); tests replace it.</summary>
    internal static Action<string, int> UnmountRootfs = Gvx.Containerd.Mount.UnmountAll;

    /// <summary>The executable the shim re-executes; tests replace it (Go: os.Executable).</summary>
    internal static Func<string> Executable = () => Environment.ProcessPath ?? GoProcess.Args[0];

    /// <summary>Go: NewShimManager.</summary>
    public static ShimManager NewShimManager(string name) => new(name);

    public string Name => name;

    // Go: newCommand: the serving shim's command, in its own process group.
    private static ExecCmd NewCommand(ShimContext ctx, string id, string containerdAddress, bool debug)
    {
        string ns = Namespaces.NamespaceRequired(ctx);
        string self = Executable();
        string cwd = Directory.GetCurrentDirectory();
        var args = new List<string> { "-namespace", ns, "-address", containerdAddress, "-id", id };
        if (debug)
        {
            args.Add("-debug");
        }
        ExecCmd cmd = ExecCmd.Command(self, args);
        cmd.Dir = cwd;
        cmd.Env = [.. GoOs.Environ(), "GOMAXPROCS=2"];
        cmd.SysProcAttr = new SysProcAttr { Setpgid = true };
        return cmd;
    }

    /// <summary>
    /// The grouping key from the spec's annotations: the containerd sandbox
    /// id, then the CRI-O one, else id (Go: resolveGrouping).
    /// </summary>
    public static string ResolveGrouping(string id, IReadOnlyDictionary<string, string>? annotations)
    {
        if (annotations is not null)
        {
            if (annotations.TryGetValue(ShimRedirector.KubernetesGroupAnnotation, out string? g))
            {
                Gvx.Log.Debugf($"group label found {ShimRedirector.KubernetesGroupAnnotation}: {g}");
                return g;
            }
            if (annotations.TryGetValue(SU.CRIOSandboxIDAnnotation, out g))
            {
                Gvx.Log.Debugf($"group label found {SU.CRIOSandboxIDAnnotation}: {g}");
                return g;
            }
        }
        return id;
    }

    // Go: json.NewDecoder(config.json).Decode(&spec) for the annotations only.
    private static Dictionary<string, string>? ReadAnnotations()
    {
        GoFile f;
        try
        {
            f = GoOs.OpenFile("config.json", 0, 0);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"failed to read config.json when starting shim: {e.Message}", e);
        }
        using (f)
        {
            byte[] data = GoOs.ReadAll(f.Fd, "config.json");
            var spec = new AnnotationsOnly();
            if (SpecJson.Unmarshal(data, spec) is { } err)
            {
                throw new RunscException(err);
            }
            return spec.Annotations;
        }
    }

    /// <summary>Go: spec, which decodes only the annotations of config.json.</summary>
    [GoName("v1.spec")]
    private sealed class AnnotationsOnly : GoStruct
    {
#pragma warning disable CS0649 // Set by SpecJson.
        [Json("annotations,omitempty")] public Dictionary<string, string>? Annotations;
#pragma warning restore CS0649
    }

    /// <summary>
    /// Creates the shim socket, re-executes this binary to serve on it as
    /// fd 3, and records its pid and address (Go: Start). When a grouped
    /// shim already serves the socket, returns its address.
    /// </summary>
    public BootstrapParams Start(ShimContext ctx, string id, StartOpts opts)
    {
        string grouping = id;
        if (GetEnableGrouping())
        {
            grouping = ResolveGrouping(id, ReadAnnotations());
        }
        ExecCmd cmd = NewCommand(ctx, id, opts.Address, opts.Debug);
        string address = ShimUtil.SocketAddress(ctx, opts.Address, grouping, opts.Debug);
        int socket;
        try
        {
            socket = ShimUtil.NewSocket(address);
        }
        catch (RunscException e)
        {
            if (!ShimUtil.SocketEaddrinuse(e))
            {
                throw new RunscException($"create new shim socket: {e.Message}", e);
            }
            if (ShimUtil.CanConnect(address))
            {
                try
                {
                    WriteAddress("address", address);
                }
                catch (Exception we) when (we is IOException or RunscException)
                {
                    throw new RunscException($"write existing socket for shim: {we.Message}", we);
                }
                return new BootstrapParams(3, address, "ttrpc");
            }
            try
            {
                ShimUtil.RemoveSocket(address);
            }
            catch (IOException re)
            {
                throw new RunscException($"remove pre-existing socket: {re.Message}", re);
            }
            try
            {
                socket = ShimUtil.NewSocket(address);
            }
            catch (RunscException e2)
            {
                throw new RunscException($"try create new shim socket 2x: {e2.Message}", e2);
            }
        }
        bool ok = false;
        bool started = false;
        try
        {
            WriteAddress("address", address);
            GoFile f = GoFile.NewFile(socket, "socket");
            socket = -1;
            cmd.ExtraFiles.Add(f);
            try
            {
                cmd.Start();
                started = true;
            }
            finally
            {
                f.Dispose();
            }
            int pid = cmd.Pid;
            var waiter = new Thread(() => cmd.Wait()) { IsBackground = true, Name = "shim-wait" };
            waiter.Start();
            ShimUtil.WritePidFile("shim.pid", pid);
            WriteAddress(ShimRedirector.ShimAddressPath, address);
            try
            {
                ShimUtil.SetOOMScore(pid, OomScoreMax);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"failed to set OOM Score on shim: {e.Message}", e);
            }
            ok = true;
            return new BootstrapParams(3, address, "ttrpc");
        }
        finally
        {
            if (!ok)
            {
                if (socket >= 0)
                {
                    Gvx.Interop.Posix.Close(socket);
                }
                ShimUtil.TryRemoveSocket(address);
                if (started)
                {
                    Gvx.Interop.Posix.Kill(cmd.Pid, 9);
                }
            }
        }
    }

    /// <summary>
    /// Force-deletes the container with runsc, then unmounts its rootfs
    /// under the cleanup lease, and reports exit status 137 (Go: Stop).
    /// </summary>
    public StopStatus Stop(ShimContext callerCtx, string id)
    {
        using ShimContext ctx = ShimContext.WithTimeout(callerCtx, StopRunscTimeout);
        Gvx.Log.Debugf($"StopShim, id: {id}");
        string path = Directory.GetCurrentDirectory();
        string ns = Namespaces.NamespaceRequired(ctx);
        var st = new RunscState();
        st.Load(path);
        Runsccmd.Runsc r = Proc.Init.NewRunsc(st.Options.Root, path, ns, st.Options.BinaryName, null, null);
        Exception? stopErr = null;
        try
        {
            r.Delete(ctx.Token, id, new DeleteOpts { Force = true });
        }
        catch (Exception e) when (Proc.Init.IsErr(e))
        {
            Exception err = ctx.Cause() ?? e;
            stopErr = new RunscException($"delete runsc container: {err.Message}", err);
        }
        using ShimContext cleanupCtx = ShimContext.WithTimeout(callerCtx, StopRunscTimeout);
        Action<string, int> unmount = UnmountRootfs;
        string rootfs = st.Rootfs;
        try
        {
            new Utils.Cleanup().Run(cleanupCtx.Token, ShimUtils.CleanupLockPath(r.Root, id), () => unmount(rootfs, 0));
        }
        catch (Exception e) when (Proc.Init.IsErr(e))
        {
            var ce = new RunscException($"cleanup rootfs mount: {e.Message}", e);
            stopErr = stopErr is null ? ce : new RunscException(stopErr.Message + "\n" + ce.Message, stopErr);
        }
        if (stopErr is not null)
        {
            throw stopErr;
        }
        return new StopStatus(0, 128 + 9 /* SIGKILL */, GoTime.Now());
    }

    private static bool GetEnableGrouping() => RunscOptions.GetRuntimeOptions().Grouping;

    /// <summary>The type URL of runtime-spec features (Go: the typeurl registration of features.Features).</summary>
    public const string FeaturesTypeURL = "types.containerd.io/opencontainers/runtime-spec/1/features/Features";

    /// <summary>The runtime's name, version, and features as JSON in an Any (Go: Info).</summary>
    public RuntimeInfo Info(ShimContext ctx, Stream options)
    {
        var info = new RuntimeInfo
        {
            Name = name,
            Version = new RuntimeVersion { Version = "v1.0.0" },
        };
        Features feat = SU.Features();
        info.Features = new Any
        {
            TypeUrl = FeaturesTypeURL,
            Value = Google.Protobuf.ByteString.CopyFrom(SpecJson.Marshal(feat)),
        };
        return info;
    }

    private static void WriteAddress(string path, string address) =>
        GoOs.WriteFile(path, System.Text.Encoding.UTF8.GetBytes(address), 0x1a4 /* 0644 */);
}
