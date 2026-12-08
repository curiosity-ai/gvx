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
        var waitStatus = (WaitStatusRef)args[1]!;
        if (conf.Rootless)
        {
            try
            {
                SU.MaybeRunAsRoot();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"Error executing inside namespace: {e.Message}");
            }
            // Execution will continue here if no more capabilities are needed...
        }
        string cid;
        OciSpec spec;
        try
        {
            (cid, OciSpec? fetched) = FetchSpec(conf, f);
            spec = fetched!;
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"FetchSpec failed: {e.Message}");
        }

        Action? clean = null;
        if (conf.Network == NetworkType.None)
        {
            AddNamespace(spec, new LinuxNamespace { Type = "network" });
        }
        else if (conf.Rootless)
        {
            if (conf.Network == NetworkType.Sandbox)
            {
                NotifyUser("*** Warning: sandbox network isn't supported with --rootless, switching to host ***");
                conf.Network = NetworkType.Host;
            }
        }
        else
        {
            try
            {
                clean = SetupNet(cid, spec);
            }
            catch (NoDefaultInterfaceException)
            {
                Log.Warningf($"Network interface not found, using internal network");
                AddNamespace(spec, new LinuxNamespace { Type = "network" });
                conf.Network = NetworkType.Host;
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"Error setting up network: {e.Message}");
            }
        }
        try
        {
            return StartContainerAndWait(spec, conf, cid, waitStatus);
        }
        finally
        {
            clean?.Invoke();
        }
    }

    // The error setupNet returns when no network interface is available (Go: errNoDefaultInterface).
    private sealed class NoDefaultInterfaceException() : RunscException("no default interface found");

    private void NotifyUser(string msg)
    {
        if (!_quiet.Value)
        {
            GoProcess.Stdout.Write(msg + "\n");
        }
        Log.Warningf($"{msg}");
    }

    // Runs a command line split on spaces, as setupNet and cleanupNet do.
    // Returns null on success, or Go's exec error text.
    private static string? RunLine(string line)
    {
        Log.Debugf($"Run {GoText.Quote(line)}");
        (int code, _, string stderr) = RunscContainer.RunCapture(line.Split(' '));
        if (code == 0)
        {
            return null;
        }
        return code < 0 ? stderr : $"exit status {code}";
    }

    /// <summary>
    /// Sets up the sandbox network: a network namespace, a veth pair, and
    /// iptables rules that forward the traffic. Returns a function that tears
    /// the network down (Go: setupNet).
    /// </summary>
    private Action SetupNet(string cid, OciSpec spec)
    {
        string dev;
        try
        {
            dev = DefaultDevice();
        }
        catch (RunscException)
        {
            throw new NoDefaultInterfaceException();
        }
        long mtu = Gvx.Runsc.Sandbox.HostNet.InterfaceByName(dev).MTU;
        string peerIP = CalculatePeerIP(_ip.Value);
        (string veth, string peer) = DeviceNames(cid);
        string ip = _ip.Value;
        string[] cmds =
        [
            $"ip link add {veth} mtu {mtu} type veth peer name {peer}",

            // Setup device outside the namespace.
            $"ip addr add {peerIP}/24 dev {peer}",
            $"ip link set {peer} up",

            // Setup device inside the namespace.
            $"ip netns add {cid}",
            $"ip link set {veth} netns {cid}",
            $"ip netns exec {cid} ip addr add {ip}/24 dev {veth}",
            $"ip netns exec {cid} ip link set {veth} up",
            $"ip netns exec {cid} ip link set lo up",
            $"ip netns exec {cid} ip route add default via {peerIP}",

            // Enable network access.
            "sysctl -w net.ipv4.ip_forward=1",
            $"iptables -t nat -A POSTROUTING -s {ip} -o {dev} -m comment --comment runsc-{peer} -j MASQUERADE",
            $"iptables -A FORWARD -i {dev} -o {peer} -j ACCEPT",
            $"iptables -A FORWARD -o {dev} -i {peer} -j ACCEPT",
        ];
        foreach (string cmd in cmds)
        {
            if (RunLine(cmd) is { } err)
            {
                CleanupNet(cid, dev, "", "", "");
                throw new RunscException($"failed to run {GoText.Quote(cmd)}: {err}");
            }
        }
        string resolvPath;
        string hostnamePath;
        string hostsPath;
        try
        {
            resolvPath = MakeFile("/etc/resolv.conf", "nameserver 8.8.8.8\n", spec);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            CleanupNet(cid, dev, "", "", "");
            throw;
        }
        try
        {
            hostnamePath = MakeFile("/etc/hostname", cid + "\n", spec);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            CleanupNet(cid, dev, resolvPath, "", "");
            throw;
        }
        try
        {
            hostsPath = MakeFile("/etc/hosts", $"127.0.0.1\tlocalhost\n{ip}\t{cid}\n", spec);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            CleanupNet(cid, dev, resolvPath, hostnamePath, "");
            throw;
        }
        AddNamespace(spec, new LinuxNamespace { Type = "network", Path = GoPath.Join("/var/run/netns", cid) });
        return () => CleanupNet(cid, dev, resolvPath, hostnamePath, hostsPath);
    }

    // Tears down what SetupNet set up, logging what fails (Go: cleanupNet).
    private void CleanupNet(string cid, string dev, string resolvPath, string hostnamePath, string hostsPath)
    {
        (_, string peer) = DeviceNames(cid);
        string ip = _ip.Value;
        string[] cmds =
        [
            $"ip link delete {peer}",
            $"ip netns delete {cid}",
            $"iptables -t nat -D POSTROUTING -s {ip} -o {dev} -m comment --comment runsc-{peer} -j MASQUERADE",
            $"iptables -D FORWARD -i {dev} -o {peer} -j ACCEPT",
            $"iptables -D FORWARD -o {dev} -i {peer} -j ACCEPT",
        ];
        foreach (string cmd in cmds)
        {
            if (RunLine(cmd) is { } err)
            {
                Log.Warningf($"Failed to run {GoText.Quote(cmd)}: {err}");
            }
        }
        TryRemove(resolvPath);
        TryRemove(hostnamePath);
        TryRemove(hostsPath);
    }

    // Device names are limited to 15 letters (Go: deviceNames).
    private static (string Veth, string Peer) DeviceNames(string cid) => ("ve-" + cid, "vp-" + cid);

    // The device of the default route (Go: defaultDevice).
    private static string DefaultDevice()
    {
        (int code, string stdout, string stderr) = RunscContainer.RunCapture(["ip", "route", "list", "default"]);
        if (code != 0)
        {
            throw new RunscException(code < 0 ? stderr : $"exit status {code}");
        }
        string output = stdout + stderr;
        string[] parts = output.Split(' ');
        if (parts.Length < 5)
        {
            throw new RunscException($"malformed {GoText.Quote("ip route list default")} output: {GoText.Quote(output)}");
        }
        return parts[4];
    }

    // Writes content to a temporary file and bind-mounts it read-only at dest (Go: makeFile).
    private static string MakeFile(string dest, string content, OciSpec spec)
    {
        string tmp = Environment.GetEnvironmentVariable("TMPDIR") is { Length: > 0 } t ? t : "/tmp";
        using GoFile tmpFile = RunscContainer.CreateTemp(tmp, GoPath.Base(dest));
        string name = tmpFile.Name;
        try
        {
            GoOs.WriteAll(tmpFile.Fd, name, Encoding.UTF8.GetBytes(content));
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            TryRemove(name);
            throw;
        }
        (spec.Mounts ??= []).Add(new Mount { Source = name, Destination = dest, Type = "bind", Options = ["ro"] });
        return name;
    }

    private static void TryRemove(string path)
    {
        if (path.Length == 0)
        {
            return;
        }
        long r = Gvx.Interop.Posix.Unlinkat(Gvx.Abi.Linux.AT_FDCWD, GoOs.CString(path), 0);
        if (r < 0)
        {
            Log.Warningf($"Failed to remove {GoText.Quote(path)}: {new GoPathError("remove", path, HostErrno.FromResult(r)).Message}");
        }
    }

    // Creates the container, starts it, and waits for it (Go: startContainerAndWait).
    private static ExitStatus StartContainerAndWait(OciSpec spec, Config conf, string cid, WaitStatusRef waitStatus)
    {
        SU.LogSpecDebug(spec, conf.OCISeccomp);
        byte[] output = SpecJson.Marshal(spec);
        string tmpDir;
        try
        {
            tmpDir = Directory.CreateTempSubdirectory("runsc-do").FullName;
        }
        catch (IOException e)
        {
            return RunscUtil.Errorf($"Error to create tmp dir: {e.Message}");
        }
        try
        {
            Log.Infof($"Changing configuration RootDir to {GoText.Quote(tmpDir)}");
            conf.RootDir = tmpDir;
            string cfgPath = GoPath.Join(tmpDir, "config.json");
            try
            {
                GoOs.WriteFile(cfgPath, output, 0x1ed);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"Error write spec: {e.Message}");
            }
            var containerArgs = new Gvx.Runsc.Container.Args
            {
                ID = cid,
                Spec = spec,
                BundleDir = tmpDir,
                Attached = true,
            };
            RunscContainer ct;
            try
            {
                ct = RunscContainer.New(conf, containerArgs);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"creating container: {e.Message}");
            }
            try
            {
                try
                {
                    ct.Start(conf);
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    return RunscUtil.Errorf($"starting container: {e.Message}");
                }
                // Forward signals to init in the container. Thus if we get
                // SIGINT from ^C, the container gracefully exit, and we can
                // clean up.
                Action stopForwarding = ct.ForwardSignals(0, spec.Process!.Terminal);
                try
                {
                    waitStatus.Value = new GoWaitStatus(ct.Wait());
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    return RunscUtil.Errorf($"waiting for container: {e.Message}");
                }
                finally
                {
                    stopForwarding();
                }
                return ExitStatus.ExitSuccess;
            }
            finally
            {
                try
                {
                    ct.Destroy();
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                }
            }
        }
        finally
        {
            SU.UnmountNullNetNS(tmpDir);
            try
            {
                Directory.Delete(tmpDir, recursive: true);
            }
            catch (IOException)
            {
            }
        }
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
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { ReadOnly = true });
        if (_stream.Value.Length != 0)
        {
            try
            {
                DoStream(portStr, c);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"doStream: {e.Message}");
            }
            return ExitStatus.ExitSuccess;
        }

        // Allow forwarding to a local port.
        string[] ports = portStr.Split(':');
        if (ports.Length != 2)
        {
            RunscUtil.Fatalf($"invalid port string {GoText.Quote(portStr)}");
        }
        if (!GoText.TryAtoi(ports[0], out long localPort, out string? err))
        {
            RunscUtil.Fatalf($"invalid port string {GoText.Quote(portStr)}: {err}");
        }
        if (!GoText.TryAtoi(ports[1], out long portNum, out err))
        {
            RunscUtil.Fatalf($"invalid port string {GoText.Quote(portStr)}: {err}");
        }
        if (portNum <= 0 || portNum > ushort.MaxValue)
        {
            RunscUtil.Fatalf($"invalid port {portNum}: <nil>");
        }

        // Start port forwarding with the local port.
        using var cts = new CancellationTokenSource();
        var forwarder = new Thread(() =>
        {
            try
            {
                // Print message to local user.
                GoProcess.Stdout.Write($"Forwarding local port {localPort} to {portNum}...\n");
                try
                {
                    LocalForward(cts.Token, c, (int)localPort, (ushort)portNum);
                }
                catch (Exception e) when (e is RunscException or IOException or System.Net.Sockets.SocketException or OperationCanceledException)
                {
                    Log.Warningf($"port forwarding: {(e is OperationCanceledException ? "context canceled" : e.Message)}");
                }
            }
            finally
            {
                cts.Cancel();
            }
        })
        { IsBackground = true, Name = "runsc-portforward" };
        forwarder.Start();

        // Exit port forwarding if the container exits.
        new Thread(() =>
        {
            // Cancel port forwarding after Wait returns regardless of return
            // value as err may indicate sandbox has terminated already.
            try
            {
                c.Wait();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
            }
            GoProcess.Stdout.Write($"Container {GoText.Quote(c.ID)} stopped. Exiting...\n");
            Cancel(cts);
        })
        { IsBackground = true }.Start();

        // Wait for ^C from the user.
        Action stopSignals = Gvx.Sighandling.Sighandling.StartSignalForwarding(sig =>
        {
            if (sig is 2 /* SIGINT */ or 3 /* SIGQUIT */ or 15 /* SIGTERM */)
            {
                GoProcess.Stdout.Write($"Got {SignalText(sig)}, Exiting...\n");
                Cancel(cts);
            }
        });
        try
        {
            // Wait for port forwarding to clean up before exiting.
            forwarder.Join();
        }
        finally
        {
            stopSignals();
        }
        return ExitStatus.ExitSuccess;
    }

    private static void Cancel(CancellationTokenSource cts)
    {
        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    // Go's os.Signal text for the signals waitSignal handles.
    private static string SignalText(int sig) => sig switch
    {
        2 => "interrupt",
        3 => "quit",
        15 => "terminated",
        _ => $"signal {sig}",
    };

    // Starts port forwarding from the given local port (Go: localForward).
    private static void LocalForward(CancellationToken ct, RunscContainer c, int localPort, ushort containerPort)
    {
        using var l = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetworkV6, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
        l.DualMode = true;
        l.Bind(new System.Net.IPEndPoint(System.Net.IPAddress.IPv6Any, localPort));
        l.Listen(512);
        using CancellationTokenRegistration reg = ct.Register(l.Close);
        while (true)
        {
            System.Net.Sockets.Socket localConn;
            try
            {
                localConn = l.Accept();
            }
            catch (Exception e) when (e is System.Net.Sockets.SocketException or ObjectDisposedException)
            {
                ct.ThrowIfCancellationRequested();
                Log.Warningf($"accepting local connection: {e.Message}");
                continue;
            }
            // Dispatch a new thread to handle the new connection.
            new Thread(() =>
            {
                using (localConn)
                {
                    GoProcess.Stdout.Write("Forwarding new connection...\n");
                    try
                    {
                        PortCopy(ct, c, localConn, containerPort);
                    }
                    catch (Exception e) when (e is RunscException or IOException or System.Net.Sockets.SocketException or OperationCanceledException)
                    {
                        Log.Warningf($"port forwarding: {(e is OperationCanceledException ? "context canceled" : e.Message)}");
                    }
                    GoProcess.Stdout.Write("Finished forwarding connection...\n");
                }
            })
            { IsBackground = true }.Start();
        }
    }

    // Forwards a single connection on the --stream UDS (Go: doStream).
    private void DoStream(string port, RunscContainer c)
    {
        if (!GoText.TryAtoi(port, out long portNum, out string? err))
        {
            throw new RunscException($"invalid port string {GoText.Quote(port)}: {err}");
        }
        if (portNum < 0 || portNum > ushort.MaxValue)
        {
            throw new RunscException($"invalid port {portNum}: <nil>");
        }
        Microsoft.Win32.SafeHandles.SafeFileHandle f;
        try
        {
            f = OpenStream(_stream.Value);
        }
        catch (RunscException e)
        {
            throw new RunscException($"opening uds stream: {e.Message}", e);
        }
        using (f)
        {
            try
            {
                c.PortForward(new Gvx.Runsc.Boot.Sentryapi.PortForwardOpts { Port = (ushort)portNum, ContainerID = c.ID, Files = [f] });
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw new RunscException($"PortForward: {e.Message}", e);
            }
        }
    }

    // Creates a UDS and copies data between it and the local connection (Go: portCopy).
    private static void PortCopy(CancellationToken ct, RunscContainer c, System.Net.Sockets.Socket localConn, ushort port)
    {
        // Create a new path address for the UDS.
        string addr = TmpUDSAddr();

        // Create the UDS and Listen on it.
        using var l = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.Unix, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Unspecified);
        l.Bind(new System.Net.Sockets.UnixDomainSocketEndPoint(addr));
        l.Listen(1);

        // Open the UDS as a File so it can be donated to the sentry.
        Microsoft.Win32.SafeHandles.SafeFileHandle streamFile;
        try
        {
            streamFile = OpenStream(addr);
        }
        catch (RunscException e)
        {
            throw new RunscException($"opening uds stream: {e.Message}", e);
        }
        using (streamFile)
        {
            // Request port forwarding from the sentry. This request will
            // return immediately after port forwarding is started and
            // connection state is handled via the UDS from then on.
            try
            {
                c.PortForward(new Gvx.Runsc.Boot.Sentryapi.PortForwardOpts { Port = port, Files = [streamFile] });
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw new RunscException($"PortForward: {e.Message}", e);
            }

            // We have already opened a single connection on the UDS and passed
            // the client end to the sentry. We accept the connection now in
            // order to get the other half of the connection.
            using System.Net.Sockets.Socket conn = l.Accept();
            using var toConn = new System.Net.Sockets.NetworkStream(conn, ownsSocket: false);
            using var toLocal = new System.Net.Sockets.NetworkStream(localConn, ownsSocket: false);
            Task to = Task.Run(() => CopyAndClose(toConn, toLocal, conn, localConn));
            Task from = Task.Run(() => CopyAndClose(toLocal, toConn, conn, localConn));
            try
            {
                Task.WaitAll([to, from], ct);
            }
            catch (OperationCanceledException)
            {
                Log.Debugf($"Port forwarding connection canceled for {GoText.Quote(localConn.LocalEndPoint?.ToString() ?? "")}: context canceled");
                throw;
            }
        }
    }

    // io.Copy from src to dst, then closes both connections.
    private static void CopyAndClose(Stream src, Stream dst, System.Net.Sockets.Socket a, System.Net.Sockets.Socket b)
    {
        try
        {
            src.CopyTo(dst);
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException)
        {
        }
        finally
        {
            a.Close();
            b.Close();
        }
    }

    // A temporary UDS address: a fresh temporary file's name (Go: tmpUDSAddr).
    private static string TmpUDSAddr()
    {
        string tmp = Environment.GetEnvironmentVariable("TMPDIR") is { Length: > 0 } t ? t : "/tmp";
        using GoFile tmpFile = RunscContainer.CreateTemp(tmp, "runsc-port-forward");
        string path = tmpFile.Name;
        // Remove the tempfile and just use its name.
        Gvx.Interop.Posix.Unlinkat(Gvx.Abi.Linux.AT_FDCWD, GoOs.CString(path), 0);
        return path;
    }

    // Connects a new stream socket to the UDS name (Go: openStream).
    private static Microsoft.Win32.SafeHandles.SafeFileHandle OpenStream(string name)
    {
        int e = Gvx.Interop.UnixSocket.Socket(false, out int fd);
        if (e != 0)
        {
            throw new RunscException(((Errno)e).HostMessage());
        }
        // We are acting as a client so we will connect to the socket.
        e = Gvx.Interop.UnixSocket.Connect(fd, name);
        if (e != 0)
        {
            Gvx.Interop.UnixSocket.Close(fd);
            throw new RunscException(((Errno)e).HostMessage());
        }
        return new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true);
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
        var conf = (Config)args[0]!;
        var opts = new Gvx.Sandboxexec.Proto.SandboxOptions();
        if (_optionsFile.Value.Length != 0)
        {
            byte[] data;
            try
            {
                data = GoOs.ReadFile(_optionsFile.Value);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"reading options file: {e.Message}");
            }
            if (ParseOptions(data, opts) is { } err)
            {
                return RunscUtil.Errorf($"parsing proto (tried textproto and binary): {err}");
            }
        }
        else if (GoOs.TryStat("/proc/self/fd/0", out GoFileInfo stat) == Errno.NOERRNO && (stat.Mode & 0xf000) != 0x2000 /* S_IFCHR */)
        {
            byte[]? data = null;
            try
            {
                using var ms = new MemoryStream();
                GoProcess.Stdin.CopyTo(ms);
                data = ms.ToArray();
            }
            catch (IOException)
            {
            }
            if (data is { Length: > 0 } && ParseOptions(data, opts) is { } err)
            {
                return RunscUtil.Errorf($"parsing proto from stdin: {err}");
            }
        }

        // Construct Spec
        string cid = $"runsc-{Random.Shared.Next(1000000):D6}";
        OciSpec spec;
        try
        {
            spec = CreateSpec(opts, f.Args(), conf);
        }
        catch (RunscException e)
        {
            return RunscUtil.Errorf($"creating spec: {e.Message}");
        }

        // Start Container
        string tmpDir;
        try
        {
            tmpDir = Directory.CreateTempSubdirectory("runsc-sandboxexec").FullName;
        }
        catch (IOException e)
        {
            return RunscUtil.Errorf($"creating tmp dir: {e.Message}");
        }
        try
        {
            GoOs.Mkdir(GoPath.Join(tmpDir, "rootfs"), 0x1ed);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"creating rootfs dir: {e.Message}");
        }
        try
        {
            GoOs.WriteFile(GoPath.Join(tmpDir, "config.json"), SpecJson.Marshal(spec), 0x1a4);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"writing config.json: {e.Message}");
        }

        var toClose = new List<GoFile>();
        try
        {
            GoFile devNull;
            try
            {
                devNull = GoOs.OpenFile("/dev/null", Gvx.Abi.Linux.O_RDWR, 0x1a4);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"opening /dev/null: {e.Message}");
            }
            toClose.Add(devNull);
            var passFiles = new Dictionary<int, FileStream>();
            int outFlags = Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_TRUNC;
            if (opts.StdoutFile.Length != 0)
            {
                try
                {
                    GoFile o = GoOs.OpenFile(opts.StdoutFile, outFlags, 0x1a4);
                    toClose.Add(o);
                    passFiles[1] = o;
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    return RunscUtil.Errorf($"opening stdout file: {e.Message}");
                }
            }
            else
            {
                passFiles[1] = devNull;
            }
            if (opts.StderrFile.Length != 0)
            {
                try
                {
                    GoFile o = GoOs.OpenFile(opts.StderrFile, outFlags, 0x1a4);
                    toClose.Add(o);
                    passFiles[2] = o;
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    return RunscUtil.Errorf($"opening stderr file: {e.Message}");
                }
            }
            else
            {
                passFiles[2] = devNull;
            }

            var containerArgs = new Gvx.Runsc.Container.Args
            {
                ID = cid,
                Spec = spec,
                BundleDir = tmpDir,
                Attached = false, // Run in background
                PassFiles = passFiles,
            };
            RunscContainer cont;
            try
            {
                cont = RunscContainer.New(conf, containerArgs);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"creating container: {e.Message}");
            }
            try
            {
                cont.Start(conf);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                try
                {
                    cont.Destroy();
                }
                catch (Exception de) when (de is RunscException or IOException)
                {
                }
                return RunscUtil.Errorf($"starting container: {e.Message}");
            }

            // Return PID and Control Socket Path
            GoProcess.Stdout.Write($"PID: {cont.SandboxPid()}\n");
            GoProcess.Stdout.Write($"Control Socket: {cont.Sandbox!.GetControlSocketPath()}\n");
            return ExitStatus.ExitSuccess;
        }
        finally
        {
            foreach (GoFile file in toClose)
            {
                file.Dispose();
            }
        }
    }

    // Decodes options as textproto, then as binary; returns the binary error (Go: prototext.Unmarshal, then proto.Unmarshal).
    private static string? ParseOptions(byte[] data, Gvx.Sandboxexec.Proto.SandboxOptions opts)
    {
        if (Gvx.Proto.ProtoTextDecoder.Unmarshal(data, opts) is null)
        {
            return null;
        }
        try
        {
            var parsed = Gvx.Sandboxexec.Proto.SandboxOptions.Parser.ParseFrom(data);
            // Go: proto.Unmarshal resets the message the failed text parse filled.
            foreach (Google.Protobuf.Reflection.FieldDescriptor fd in Gvx.Sandboxexec.Proto.SandboxOptions.Descriptor.Fields.InFieldNumberOrder())
            {
                fd.Accessor.Clear(opts);
            }
            opts.MergeFrom(parsed);
            return null;
        }
        catch (Google.Protobuf.InvalidProtocolBufferException)
        {
            // Google.Protobuf's messages differ; Go reports this for malformed wire data.
            return "proto: cannot parse invalid wire-format data";
        }
    }

    /// <summary>Builds the container spec from the options (Go: createSpec).</summary>
    internal static OciSpec CreateSpec(Gvx.Sandboxexec.Proto.SandboxOptions opts, string[] args, Config conf)
    {
        var spec = new OciSpec
        {
            Root = new Root { Path = "rootfs" },
            Process = new Process
            {
                Cwd = ".",
                Args = [.. args],
                Capabilities = SU.AllCapabilities(),
            },
        };
        if (conf.Rootless)
        {
            spec.Linux ??= new Linux();
            (spec.Linux.Namespaces ??= []).Add(new LinuxNamespace { Type = "user" });
            spec.Linux.UIDMappings = [new LinuxIDMapping { ContainerID = 0, HostID = (uint)Gvx.Interop.Posix.Getuid(), Size = 1 }];
            spec.Linux.GIDMappings = [new LinuxIDMapping { ContainerID = 0, HostID = (uint)Gvx.Interop.Posix.Getgid(), Size = 1 }];
        }

        var envMap = new Dictionary<string, string>();
        foreach (Gvx.Sandboxexec.Proto.EnvVar ev in opts.EnvVars)
        {
            string name = ev.Name;
            switch (ev.PolicyOrValueCase)
            {
                case Gvx.Sandboxexec.Proto.EnvVar.PolicyOrValueOneofCase.Value:
                    envMap[name] = ev.Value;
                    break;
                case Gvx.Sandboxexec.Proto.EnvVar.PolicyOrValueOneofCase.Policy:
                    switch (ev.Policy)
                    {
                        case Gvx.Sandboxexec.Proto.EnvVar.Types.EnvVarPolicy.Forward:
                            if (Environment.GetEnvironmentVariable(name) is { } val)
                            {
                                envMap[name] = val;
                            }
                            break;
                        case Gvx.Sandboxexec.Proto.EnvVar.Types.EnvVarPolicy.Unset:
                            envMap.Remove(name);
                            break;
                    }
                    break;
            }
        }
        // Go walks the map in random order; this port sorts by name.
        List<string>? env = null;
        foreach (string k in envMap.Keys.Order(StringComparer.Ordinal))
        {
            (env ??= []).Add($"{k}={envMap[k]}");
        }
        spec.Process.Env = env;

        spec.Mounts =
        [
            new Mount { Destination = "/proc", Type = "proc" },
            new Mount { Destination = "/sys", Type = "sysfs" },
            new Mount { Destination = "/dev", Type = "devtmpfs" },
            new Mount { Destination = "/dev/pts", Type = "devpts" },
            new Mount { Destination = "/sys/fs/cgroup", Type = "cgroupfs" },
            new Mount { Destination = "/tmp", Type = "tmpfs" },
        ];
        foreach (Gvx.Sandboxexec.Proto.Mount m in opts.Mounts)
        {
            var specMount = new Mount { Destination = m.Target };
            switch (m.MountCase)
            {
                case Gvx.Sandboxexec.Proto.Mount.MountOneofCase.HostMount:
                    specMount.Type = "bind";
                    specMount.Source = m.HostMount.HostPath;
                    break;
                case Gvx.Sandboxexec.Proto.Mount.MountOneofCase.SandboxTmpfsMount:
                    specMount.Type = "tmpfs";
                    specMount.Source = "tmpfs";
                    break;
            }
            spec.Mounts.Add(specMount);
        }
        if (opts.NetworkingOptions is { } netOpts)
        {
            conf.Network = netOpts.EnableExternalNetworking ? NetworkType.Sandbox : NetworkType.None;
        }

        // Use memory overlay for root to avoid permission denied on host root,
        // but allow submounts to be writable if they are bind mounts.
        if (ConfigText.Set("root:memory", ref conf.Overlay2) is { } oerr)
        {
            throw new RunscException($"failed to set Overlay2 to root:memory: {oerr}");
        }
        return spec;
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
        FileStream output = GoFile.Stdio(1);
        if (_file.Value.Length != 0)
        {
            int flags = Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_TRUNC;
            if (!SU.IsProcFDPath(_file.Value))
            {
                flags |= Gvx.Abi.Linux.O_NOFOLLOW;
            }
            try
            {
                output = GoOs.OpenFile(_file.Value, flags, 0x1a4);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"failed to open output file: {e.Message}");
            }
        }
        using (output)
        {
            try
            {
                c.TarRootfsUpperLayer(output);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"TarRootfsUpperLayer failed: {e.Message}");
            }
        }
        return ExitStatus.ExitSuccess;
    }
}
