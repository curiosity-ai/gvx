// Port of runsc/cmd/do.go, portforward.go, sandboxexec.go, and tar.go.

using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Container;
using Gvx.Runsc.Subcommands;
using Gvx.Specs;
using OciSpec = Gvx.Specs.Spec;
using RunscConsole = Gvx.Runsc.Console.Console;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Cmd;

/// <summary>ID mappings "containerID hostID size", comma separated (Go: idMapSlice).</summary>
public sealed class IdMapSlice : List<LinuxIDMapping>, Flag.IGetter
{
    /// <summary>Reports whether the flag was ever set (Go: a non-nil slice).</summary>
    public bool IsSet { get; private set; }

    public string String() => string.Join(',', this.Select(m => $"{m.ContainerID} {m.HostID} {m.Size}"));

    public object? Get() => this;

    public Exception? Set(string s)
    {
        foreach (string idMap in s.Split(','))
        {
            string[] fs = idMap.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fs.Length != 3)
            {
                return new RunscException($"invalid mapping: {idMap}");
            }
            if (!GoText.TryParseUint(fs[0], 10, 32, out ulong cid, out string? err))
            {
                return new RunscException($"invalid container ID in mapping {GoText.Quote(idMap)}: {err}");
            }
            if (!GoText.TryParseUint(fs[1], 10, 32, out ulong hid, out err))
            {
                return new RunscException($"invalid host ID in mapping {GoText.Quote(idMap)}: {err}");
            }
            if (!GoText.TryParseUint(fs[2], 10, 32, out ulong size, out err))
            {
                return new RunscException($"invalid size in mapping {GoText.Quote(idMap)}: {err}");
            }
            Add(new LinuxIDMapping { ContainerID = (uint)cid, HostID = (uint)hid, Size = (uint)size });
            IsSet = true;
        }
        return null;
    }
}

/// <summary>Volumes "SRC[:DST]" (Go: volumes).</summary>
public sealed class Volumes : List<string>, Flag.IGetter
{
    public string String() => string.Join(',', this);

    public object? Get() => this;

    public Exception? Set(string value)
    {
        Add(value);
        return null;
    }
}

/// <summary>Implements the "do" command (Go: cmd.Do).</summary>
public sealed class Do : ISubCommand
{
    private readonly StringValue _root = new();
    private readonly StringValue _cwd = new();
    private readonly StringValue _erofs = new();
    private readonly StringValue _ip = new();
    private readonly BoolValue _quiet = new();
    private readonly BoolValue _overlay = new();
    private readonly IdMapSlice _uidMap = new();
    private readonly IdMapSlice _gidMap = new();
    private readonly Volumes _volumes = new();
    private OciSpec? _spec;
    private string _cid = "";

    public string Name() => "do";

    public string Synopsis() => "Simplistic way to execute a command inside the sandbox. It's to be used for testing only.";

    public string Usage() => """
        do [flags] <cmd> - runs a command.

        This command starts a sandbox with host filesystem mounted inside as readonly,
        with a writable tmpfs overlay on top of it. The given command is executed inside
        the sandbox. It's to be used to quickly test applications without having to
        install or run docker. It doesn't give nearly as many options and it's to be
        used for testing only.

        """;

    public void SetFlags(FlagSet f)
    {
        f.StringVar(_root, "root", "/", "path to the root directory, defaults to \"/\"");
        f.StringVar(_cwd, "cwd", ".", "path to the current directory, defaults to the current directory");
        f.StringVar(_erofs, "erofs", "", "path to the erofs root image");
        f.StringVar(_ip, "ip", "192.168.10.2", "IPv4 address for the sandbox");
        f.BoolVar(_quiet, "quiet", false, "suppress runsc messages to stdout. Application output is still sent to stdout and stderr");
        f.BoolVar(_overlay, "force-overlay", true, "use an overlay. WARNING: disabling gives the command write access to the host");
        f.Var(_uidMap, "uid-map", "Add a user id mapping [ContainerID, HostID, Size]");
        f.Var(_gidMap, "gid-map", "Add a group id mapping [ContainerID, HostID, Size]");
        f.Var(_volumes, "volume", "Add a volume path SRC[:DST]. This option can be used multiple times to add several volumes.");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f)
    {
        if (_spec is not null)
        {
            return (_cid, _spec);
        }
        string hostname = System.Net.Dns.GetHostName();
        conf.Overlay = false;
        ConfigText.Set(_overlay.Value ? "all:memory" : "none", ref conf.Overlay2);
        string absRoot;
        string absCwd;
        try
        {
            absRoot = ResolvePath(_root.Value);
        }
        catch (RunscException e)
        {
            throw new RunscException($"error resolving root: {e.Message}", e);
        }
        try
        {
            absCwd = ResolvePath(_cwd.Value);
        }
        catch (RunscException e)
        {
            throw new RunscException($"error resolving current directory: {e.Message}", e);
        }
        _cid = $"runsc-{Random.Shared.Next(1000000):D6}";
        _spec = new OciSpec
        {
            Root = new Root { Path = absRoot },
            Process = new Process
            {
                Cwd = absCwd,
                Args = [.. f.Args()],
                Env = GoOs.Environ(),
                Capabilities = SU.AllCapabilities(),
                Terminal = RunscConsole.StdioIsPty(),
            },
            Hostname = hostname,
        };
        if (_erofs.Value.Length != 0)
        {
            _spec.Annotations = new Dictionary<string, string>
            {
                ["dev.gvisor.spec.rootfs.source"] = _erofs.Value,
                ["dev.gvisor.spec.rootfs.type"] = "erofs",
                ["dev.gvisor.spec.rootfs.overlay"] = "memory",
            };
        }
        foreach (string v in _volumes)
        {
            string[] parts = v.Split(':', 2);
            (string src, string dst) = parts.Length == 2 ? (parts[0], parts[1]) : (v, v);
            (_spec.Mounts ??= []).Add(new Mount { Type = "bind", Source = src, Destination = dst });
        }
        if (_uidMap.IsSet || _gidMap.IsSet)
        {
            AddNamespace(_spec, new LinuxNamespace { Type = "user" });
            _spec.Linux!.UIDMappings = _uidMap.IsSet ? [.. _uidMap] : null;
            _spec.Linux.GIDMappings = _gidMap.IsSet ? [.. _gidMap] : null;
        }
        return (_cid, _spec);
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.Args().Length == 0)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        if (conf.Rootless)
        {
            throw CmdFuncs.Unported("specutils.MaybeRunAsRoot (runsc/specutils/namespace.go)");
        }
        try
        {
            FetchSpec(conf, f);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"FetchSpec failed: {e.Message}");
        }
        throw CmdFuncs.Unported("do: network setup and container.New (runsc/cmd/do.go, runsc/container/container.go)");
    }

    private static void AddNamespace(OciSpec spec, LinuxNamespace ns)
    {
        spec.Linux ??= new Linux();
        (spec.Linux.Namespaces ??= []).Add(ns);
    }

    // Returns the absolute, clean form of path, which must exist (Go: resolvePath).
    private static string ResolvePath(string path)
    {
        if (!GoPath.IsAbs(path))
        {
            path = GoPath.Join(Directory.GetCurrentDirectory(), path);
        }
        path = GoPath.Clean(path);
        int r = Gvx.Interop.Posix.Access(GoOs.CString(path), 0);
        if (r < 0)
        {
            throw new RunscException($"unable to access {GoText.Quote(path)}: {HostErrno.FromResult(r).HostMessage()}");
        }
        return path;
    }

    /// <summary>The next address after ip's last octet, wrapping 255 to 1 (Go: calculatePeerIP).</summary>
    internal static string CalculatePeerIP(string ip)
    {
        string[] parts = ip.Split('.');
        if (parts.Length != 4)
        {
            throw new RunscException($"invalid IP format {GoText.Quote(ip)}");
        }
        if (!GoText.TryAtoi(parts[3], out long n, out string? err))
        {
            throw new RunscException($"invalid IP format {GoText.Quote(ip)}: {err}");
        }
        n++;
        if (n > 255)
        {
            n = 1;
        }
        return $"{parts[0]}.{parts[1]}.{parts[2]}.{n}";
    }
}

/// <summary>Implements the "port-forward" command (Go: cmd.PortForward).</summary>
public sealed class PortForward : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly StringValue _stream = new();

    public string Name() => "port-forward";

    public string Synopsis() => "port forward to a secure container";

    public string Usage() => """
        port-forward CONTAINER_ID [LOCAL_PORT:]REMOTE_PORT - port forward to gvisor container.

        Port forwarding has two modes. Local mode opens a local port and forwards
        connections to another port inside the specified container. Stream mode
        forwards a single connection on a UDS to the specified port in the container.

        EXAMPLES:

        The following will forward connections on local port 8080 to port 80 in the
        container named 'nginx':

        	# runsc port-forward nginx 8080:80

        The following will forward a single new connection on the unix domain socket at
        /tmp/pipe to port 80 in the container named 'nginx':

        	# runsc port-forward --stream /tmp/pipe nginx 80

        OPTIONS:

        """;

    public void SetFlags(FlagSet f) => f.StringVar(_stream, "stream", "", "Stream mode - a Unix domain socket");

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        var conf = (Config)args[0]!;
        if (f.NArg() != 2)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        string portStr = f.Arg(1);
        CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { ReadOnly = true });
        if (_stream.Value.Length != 0)
        {
            if (!GoText.TryAtoi(portStr, out long portNum, out string? perr))
            {
                RunscUtil.Fatalf($"doStream: invalid port string {GoText.Quote(portStr)}: {perr}");
            }
            if (portNum < 0 || portNum > ushort.MaxValue)
            {
                RunscUtil.Fatalf($"doStream: invalid port {portNum}: <nil>");
            }
            throw CmdFuncs.Unported("Container.PortForward (runsc/container/container.go and runsc/sandbox/sandbox.go)");
        }
        string[] ports = portStr.Split(':');
        if (ports.Length != 2)
        {
            RunscUtil.Fatalf($"invalid port string {GoText.Quote(portStr)}");
        }
        if (!GoText.TryAtoi(ports[0], out _, out string? err))
        {
            RunscUtil.Fatalf($"invalid port string {GoText.Quote(portStr)}: {err}");
        }
        if (!GoText.TryAtoi(ports[1], out long remote, out err))
        {
            RunscUtil.Fatalf($"invalid port string {GoText.Quote(portStr)}: {err}");
        }
        if (remote <= 0 || remote > ushort.MaxValue)
        {
            RunscUtil.Fatalf($"invalid port {remote}: <nil>");
        }
        throw CmdFuncs.Unported("Container.PortForward (runsc/container/container.go and runsc/sandbox/sandbox.go)");
    }
}

/// <summary>Implements the "sandboxexec" command (Go: cmd.SandboxExec).</summary>
public sealed class SandboxExec : ISubCommand
{
    private readonly StringValue _optionsFile = new();

    public string Name() => "sandboxexec";

    public string Synopsis() => "Run a command in a sandbox with options defined in a proto.";

    public string Usage() => """
        sandboxexec [flags] <cmd> [args...] - runs a command in a sandbox.

        This command starts a sandbox using configuration options provided via a
        SandboxOptions proto message.

        """;

    public void SetFlags(FlagSet f) => f.StringVar(_optionsFile, "options", "", "path to the SandboxOptions proto file (binary or textproto)");

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("sandboxexec-dummy", null);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.Args().Length == 0)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        throw CmdFuncs.Unported("sandboxexec: SandboxOptions textproto parsing and container.New (runsc/cmd/sandboxexec.go, runsc/container/container.go)");
    }
}

/// <summary>Implements the "tar" command (Go: cmd.Tar).</summary>
public sealed class Tar : ISubCommand
{
    public string Name() => "tar";

    public string Synopsis() => "creates tar archives from container filesystems";

    public string Usage()
    {
        var buf = new StringWriter(new StringBuilder("Usage: tar <flags> <subcommand> <subcommand args>\n\n"));
        Commander cdr = CreateCommander(new FlagSet("", ErrorHandling.ContinueOnError));
        cdr.VisitGroups(grp => cdr.ExplainGroup(buf, grp));
        return buf.ToString();
    }

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args) => CreateCommander(f).Execute(args);

    private static Commander CreateCommander(FlagSet f)
    {
        var cdr = new Commander(f, "tar");
        cdr.Register(cdr.HelpCommand(), "");
        cdr.Register(cdr.FlagsCommand(), "");
        cdr.Register(new RootfsUpper(), "");
        return cdr;
    }
}

/// <summary>Implements "tar rootfs-upper" (Go: cmd.RootfsUpper).</summary>
public sealed class RootfsUpper : ICommand
{
    private readonly StringValue _file = new();

    public string Name() => "rootfs-upper";

    public string Synopsis() => "extracts the upper layer of a container's rootfs into a tar archive";

    public string Usage() => "rootfs-upper <flags> <container id>\n";

    public void SetFlags(FlagSet f) => f.StringVar(_file, "file", "", "output file path, if empty, output to stdout");

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            RunscUtil.Fatalf("container id must be provided");
        }
        string id = f.Arg(0);
        var conf = (Config)args[0]!;
        RunscContainer c = null!;
        try
        {
            c = RunscContainer.Load(conf.RootDir, new FullID { ContainerID = id }, new LoadOpts { ReadOnly = true });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"error loading container: {e.Message}");
        }
        RunscUtil.Infof($"Serializing rootfs upper layer into a tar archive for container: {id}, sandbox: {c.Sandbox!.ID}");
        if (_file.Value.Length != 0)
        {
            int flags = Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_TRUNC;
            if (!SU.IsProcFDPath(_file.Value))
            {
                flags |= Gvx.Abi.Linux.O_NOFOLLOW;
            }
            try
            {
                using GoFile output = GoOs.OpenFile(_file.Value, flags, 0x1a4);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"failed to open output file: {e.Message}");
            }
        }
        throw CmdFuncs.Unported("Container.TarRootfsUpperLayer (runsc/container/container.go and runsc/sandbox/sandbox.go)");
    }
}
