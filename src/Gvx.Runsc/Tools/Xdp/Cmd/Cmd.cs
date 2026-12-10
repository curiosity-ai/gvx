// Port of tools/xdp/cmd (cmd.go, drop.go, pass.go, redirect_host.go,
// tunnel.go, tcpdump.go): the subcommands of xdp_loader, which attach the
// embedded eBPF programs to a host device. github.com/cilium/ebpf is
// replaced by the loader subset in Gvx.Host/Xdp/Ebpf.

using Gvx.Runsc.Sandbox;
using Gvx.Runsc;
using Gvx.Runsc.Cmd;
using Gvx.Runsc.Subcommands;
using Gvx.Xdp.Ebpf;
using XdpPkg = Gvx.Xdp.Xdp;

namespace Gvx.Tools.Xdp.Cmd;

/// <summary>The eBPF objects that tools/xdp/cmd embeds (go:embed bpf/*.o).</summary>
public static class Objects
{
    /// <summary>Returns the embedded object called name, such as "drop_ebpf.o".</summary>
    public static ReadOnlySpan<byte> Get(string name)
    {
        using Stream s = typeof(Objects).Assembly.GetManifestResourceStream("xdpcmd/" + name)
            ?? throw new InvalidOperationException($"missing embedded {name}");
        var b = new byte[s.Length];
        s.ReadExactly(b);
        return b;
    }
}

/// <summary>Package-level functions of tools/xdp/cmd.</summary>
public static class XdpCmd
{
    /// <summary>The interface named device, or the one with index deviceIndex (Go: getIface).</summary>
    internal static HostInterface GetIface(string device, long deviceIndex)
    {
        if (device != "" && deviceIndex != 0)
        {
            throw new InvalidOperationException("device specified twice");
        }
        if (device != "")
        {
            return InterfaceBy(i => i.Name == device) ??
                throw new InvalidOperationException($"unknown device {GoText.Quote(device)}: route ip+net: no such network interface");
        }
        if (deviceIndex != 0)
        {
            return InterfaceBy(i => i.Index == deviceIndex) ??
                throw new InvalidOperationException($"unknown device with index {deviceIndex}: route ip+net: no such network interface");
        }
        throw new InvalidOperationException("no device specified");
    }

    private static HostInterface? InterfaceBy(Func<HostInterface, bool> match)
    {
        try
        {
            return HostNet.Interfaces().FirstOrDefault(match);
        }
        catch (RunscException e)
        {
            throw new InvalidOperationException(e.Message, e);
        }
    }

    /// <summary>
    /// Attaches program to the XDP hook of iface, trying offload, driver, then
    /// generic mode (Go: attach). The caller disposes the link to detach.
    /// </summary>
    internal static EbpfLink Attach(EbpfProgram program, int ifindex, Action<string> logf)
    {
        foreach ((string name, uint flag) in (ReadOnlySpan<(string, uint)>)[("offload", EbpfLink.XDPOffloadMode), ("driver", EbpfLink.XDPDriverMode), ("generic", EbpfLink.XDPGenericMode)])
        {
            try
            {
                EbpfLink l = EbpfLink.AttachXDP(program, ifindex, flag);
                logf($"attached with mode {GoText.Quote(name)}");
                return l;
            }
            catch (EbpfException e)
            {
                logf($"failed to attach with mode {GoText.Quote(name)}: {e.Message}");
            }
        }
        throw new InvalidOperationException("failed to attach program");
    }

    /// <summary>Loads an object and returns the named program and, when mapName is set, the named map (LoadAndAssign).</summary>
    internal static (EbpfProgram Program, EbpfMap? Map) LoadAndAssign(ReadOnlySpan<byte> obj, string program, string? mapName)
    {
        CollectionSpec spec;
        try
        {
            spec = CollectionSpec.Load(obj);
        }
        catch (EbpfException e)
        {
            throw new InvalidOperationException($"failed to load spec: {e.Message}", e);
        }
        try
        {
            using Collection c = Collection.New(spec);
            EbpfMap? m = mapName is null ? null : c.TakeMap(mapName);
            return (c.TakeProgram(program), m);
        }
        catch (EbpfException e)
        {
            throw new InvalidOperationException($"failed to load program: {e.Message}", e);
        }
    }

    // Go: runBasicProgram.
    internal static void RunBasicProgram(ReadOnlySpan<byte> progData, string device, long deviceIndex)
    {
        HostInterface iface = GetIface(device, deviceIndex);
        (EbpfProgram prog, _) = LoadAndAssign(progData, "xdp_prog", null);
        using (prog)
        {
            EbpfLink link;
            try
            {
                link = Attach(prog, iface.Index, GoStdLog.Printf);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to attach: {e.Message}", e);
            }
            using (link)
            {
                WaitForever();
            }
        }
    }

    // Go: waitForever.
    internal static void WaitForever()
    {
        GoStdLog.Printf("Successfully attached! Press CTRL-C to quit and remove the program from the device.");
        while (true)
        {
            Thread.Sleep(Timeout.Infinite);
        }
    }

    /// <summary>Go: installProgramAndMapOpts.</summary>
    internal sealed record InstallOpts(byte[] Program, HostInterface Iface, bool Unpin, string PinDir, string MapPath, string ProgramPath, string LinkPath);

    // Go: installProgramAndMap.
    internal static void InstallProgramAndMap(InstallOpts opts)
    {
        if (opts.Unpin)
        {
            Unpin(opts.MapPath, opts.ProgramPath, opts.LinkPath);
            return;
        }
        (EbpfProgram prog, EbpfMap? sockMap) = LoadAndAssign(opts.Program, "xdp_prog", "sock_map");
        try
        {
            EbpfLink attached;
            try
            {
                attached = Attach(prog, opts.Iface.Index, GoStdLog.Printf);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to attach: {e.Message}", e);
            }
            using (attached)
            {
                try
                {
                    Directory.CreateDirectory(opts.PinDir);
                }
                catch (IOException e)
                {
                    throw new InvalidOperationException($"failed to create directory for pinning at {opts.PinDir}: {e.Message}", e);
                }
                PinOrThrow(() => sockMap!.Pin(opts.MapPath), $"failed to pin map at {opts.MapPath}");
                GoStdLog.Printf($"Pinned map at {opts.MapPath}");
                PinOrThrow(() => prog.Pin(opts.ProgramPath), $"failed to pin program at {opts.ProgramPath}");
                GoStdLog.Printf($"Pinned program at {opts.ProgramPath}");
                // Pinning the link keeps the program attached after exit.
                PinOrThrow(() => attached.Pin(opts.LinkPath), $"failed to pin link at {opts.LinkPath}");
                GoStdLog.Printf($"Pinned link at {opts.LinkPath}");
            }
        }
        finally
        {
            prog.Dispose();
            sockMap?.Dispose();
        }
    }

    private static void PinOrThrow(Action pin, string message)
    {
        try
        {
            pin();
        }
        catch (EbpfException e)
        {
            throw new InvalidOperationException(message, e);
        }
    }

    // Go: unpin. Tries all three and joins the errors.
    internal static void Unpin(string mapPath, string programPath, string linkPath)
    {
        var errs = new List<string>();
        void One(Func<BpfObject> load, string what, string path)
        {
            try
            {
                using BpfObject o = load();
                try
                {
                    o.Unpin();
                }
                catch (EbpfException e)
                {
                    errs.Add($"failed to unpin {what} {path}: {e.Message}");
                    return;
                }
                GoStdLog.Printf($"Unpinned {what} at {path}");
            }
            catch (EbpfException e)
            {
                errs.Add($"failed to load pinned {what} at {path} for unpinning: {e.Message}");
            }
        }
        One(() => EbpfMap.LoadPinned(mapPath), "map", mapPath);
        One(() => EbpfProgram.LoadPinned(programPath), "program", programPath);
        One(() => EbpfLink.LoadPinned(linkPath), "link", linkPath);
        if (errs.Count > 0)
        {
            throw new InvalidOperationException(string.Join('\n', errs));
        }
    }
}

/// <summary>Drops all packets to the kernel network stack (Go: DropCommand).</summary>
public sealed class DropCommand : ICommand
{
    private readonly StringValue _device = new();
    private readonly IntValue _deviceIndex = new();

    public string Name() => "drop";

    public string Synopsis() => "Drop all packets to the kernel network stack.";

    public string Usage() => "drop -device <device> or -devidx <device index>";

    public void SetFlags(FlagSet fs)
    {
        fs.StringVar(_device, "device", "", "which device to attach to");
        fs.IntVar(_deviceIndex, "devidx", 0, "which device to attach to");
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        try
        {
            XdpCmd.RunBasicProgram(Objects.Get("drop_ebpf.o"), _device.Value, _deviceIndex.Value);
        }
        catch (InvalidOperationException e)
        {
            GoStdLog.Printf(e.Message);
            return ExitStatus.ExitFailure;
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Passes all packets to the kernel network stack (Go: PassCommand).</summary>
public sealed class PassCommand : ICommand
{
    private readonly StringValue _device = new();
    private readonly IntValue _deviceIndex = new();

    public string Name() => "pass";

    public string Synopsis() => "Pass all packets to the kernel network stack.";

    public string Usage() => "pass -device <device> or -devidx <device index>";

    public void SetFlags(FlagSet fs)
    {
        fs.StringVar(_device, "device", "", "which device to attach to");
        fs.IntVar(_deviceIndex, "devidx", 0, "which device to attach to");
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        try
        {
            XdpCmd.RunBasicProgram(Objects.Get("pass_ebpf.o"), _device.Value, _deviceIndex.Value);
        }
        catch (InvalidOperationException e)
        {
            GoStdLog.Printf(e.Message);
            return ExitStatus.ExitFailure;
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Redirects non-SSH traffic to an AF_XDP socket through a pinned map (Go: RedirectHostCommand).</summary>
public sealed class RedirectHostCommand : ICommand
{
    private readonly StringValue _device = new();
    private readonly IntValue _deviceIndex = new();
    private readonly BoolValue _unpin = new();

    public string Name() => "redirect";

    public string Synopsis() => "Redirect incoming packets to an AF_XDP socket. Pins eBPF objects in /sys/fs/bpf/<interface name>/.";

    public string Usage() => "redirect {-device <device> | -device-idx <device index>} [--unpin]";

    public void SetFlags(FlagSet fs)
    {
        fs.StringVar(_device, "device", "", "which device to attach to");
        fs.IntVar(_deviceIndex, "device-idx", 0, "which device to attach to");
        fs.BoolVar(_unpin, "unpin", false, "unpin the map and program instead of pinning new ones; useful to reset state");
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        try
        {
            HostInterface iface = XdpCmd.GetIface(_device.Value, _deviceIndex.Value);
            XdpCmd.InstallProgramAndMap(new XdpCmd.InstallOpts(Objects.Get("redirect_host_ebpf.o").ToArray(), iface, _unpin.Value,
                XdpPkg.RedirectPinDir(iface.Name), XdpPkg.RedirectMapPath(iface.Name), XdpPkg.RedirectProgramPath(iface.Name), XdpPkg.RedirectLinkPath(iface.Name)));
        }
        catch (InvalidOperationException e)
        {
            GoProcess.Stdout.Write(e.Message + "\n");
            return ExitStatus.ExitFailure;
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Tunnels packets between two interfaces using AF_XDP (Go: TunnelCommand).</summary>
public sealed class TunnelCommand : ICommand
{
    private readonly StringValue _device = new();
    private readonly IntValue _deviceIndex = new();
    private readonly BoolValue _unpin = new();

    public string Name() => "tunnel";

    public string Synopsis() => "Tunnel packets between two interfaces using AF_XDP. Pins eBPF objects in /sys/fs/bpf/<interface name>/.";

    public string Usage() => "tunnel {-device <device> | -device-idx <device index>} [--unpin]";

    public void SetFlags(FlagSet fs)
    {
        fs.StringVar(_device, "device", "", "which host device to attach to");
        fs.IntVar(_deviceIndex, "device-idx", 0, "which host device to attach to");
        fs.BoolVar(_unpin, "unpin", false, "unpin the map and program instead of pinning new ones; useful to reset state");
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        try
        {
            HostInterface iface;
            try
            {
                iface = XdpCmd.GetIface(_device.Value, _deviceIndex.Value);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to get host iface: {e.Message}", e);
            }
            // Go pins the tunnel objects in the redirect pin directory.
            XdpCmd.InstallProgramAndMap(new XdpCmd.InstallOpts(Objects.Get("tunnel_host_ebpf.o").ToArray(), iface, _unpin.Value,
                XdpPkg.RedirectPinDir(iface.Name), XdpPkg.TunnelHostMapPath(iface.Name), XdpPkg.TunnelHostProgramPath(iface.Name), XdpPkg.TunnelHostLinkPath(iface.Name)));
        }
        catch (InvalidOperationException e)
        {
            GoProcess.Stdout.Write(e.Message + "\n");
            return ExitStatus.ExitFailure;
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Prints incoming packets, which it takes from the kernel stack (Go: TcpdumpCommand).</summary>
public sealed class TcpdumpCommand : ICommand
{
    private readonly StringValue _device = new();
    private readonly IntValue _deviceIndex = new();

    public string Name() => "tcpdump";

    public string Synopsis() => "Run tcpdump-like program that blocks incoming packets.";

    public string Usage() => "tcpdump -device <device> or -devidx <device index>";

    public void SetFlags(FlagSet fs)
    {
        fs.StringVar(_device, "device", "", "which device to attach to");
        fs.IntVar(_deviceIndex, "devidx", 0, "which device to attach to");
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        try
        {
            Run();
        }
        catch (InvalidOperationException e)
        {
            GoProcess.Stdout.Write(e.Message);
            return ExitStatus.ExitFailure;
        }
        return ExitStatus.ExitSuccess;
    }

    private void Run()
    {
        HostInterface iface = XdpCmd.GetIface(_device.Value, _deviceIndex.Value);
        (EbpfProgram prog, EbpfMap? sockMap) = XdpCmd.LoadAndAssign(Objects.Get("tcpdump_ebpf.o"), "xdp_prog", "sock_map");
        using (prog)
        using (sockMap)
        {
            EbpfLink link;
            try
            {
                link = XdpCmd.Attach(prog, iface.Index, GoStdLog.Printf);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to attach: {e.Message}", e);
            }
            using (link)
            {
                Gvx.Xdp.ControlBlock cb;
                try
                {
                    cb = XdpPkg.New((uint)iface.Index, 0, XdpPkg.DefaultOpts());
                }
                catch (Exception e) when (e is InvalidOperationException or IOException)
                {
                    throw new InvalidOperationException($"failed to create socket: {e.Message}", e);
                }
                uint val = cb.UMEM.SockFD();
                try
                {
                    sockMap!.Update(0, val, 0);
                }
                catch (EbpfException e)
                {
                    throw new InvalidOperationException($"failed to insert socket into BPF map: {e.Message}", e);
                }
                GoStdLog.Printf($"updated key 0 to value {val}");
                cb.UMEM.Lock();
                cb.Fill.FillAll(cb.UMEM);
                cb.UMEM.Unlock();
                var t = new Thread(() => Receive(cb)) { IsBackground = true, Name = "xdp-tcpdump" };
                t.Start();
                XdpCmd.WaitForever();
            }
        }
    }

    private static void Receive(Gvx.Xdp.ControlBlock cb)
    {
        cb.UMEM.Lock();
        try
        {
            Span<Gvx.Interop.PollEvent> pfd = stackalloc Gvx.Interop.PollEvent[1];
            while (true)
            {
                pfd[0] = new Gvx.Interop.PollEvent { FD = (int)cb.UMEM.SockFD(), Events = 1 /* POLLIN */ };
                long r = Gvx.Interop.Posix.Poll(pfd, -1);
                if (r < 0)
                {
                    if (r == -(long)Gvx.Errors.Errno.EINTR)
                    {
                        continue;
                    }
                    throw new InvalidOperationException($"poll failed: {Gvx.Errors.LinuxErr.HostMessage(Gvx.Host.HostErrno.FromResult(r))}");
                }
                uint n = cb.RX.Peek(out uint rxIndex);
                if (n == 0)
                {
                    continue;
                }
                cb.Fill.FillAll(cb.UMEM);
                for (uint i = 0; i < n; i++)
                {
                    Gvx.Xdp.XDPDesc d = cb.RX.Get(rxIndex + i);
                    Span<byte> data = cb.UMEM.Get(d);
                    var pkt = Gvx.Tcpip.Stack.PacketBuffer.NewPacketBuffer(new Gvx.Tcpip.Stack.PacketBufferOptions
                    {
                        Payload = Gvx.Buffer.MakeWithData(data[Gvx.Tcpip.Header.Header.EthernetMinimumSize..]),
                    });
                    // XDP sees only ingress packets.
                    Gvx.Tcpip.Link.Sniffer.Sniffer.LogPacket("", Gvx.Tcpip.Link.Sniffer.Direction.DirectionRecv,
                        new Gvx.Tcpip.Header.Ethernet(data.ToArray()).Type(), pkt);
                    pkt.DecRef();
                    cb.UMEM.FreeFrame(d.Addr);
                }
                cb.RX.Release(n);
            }
        }
        finally
        {
            cb.UMEM.Unlock();
        }
    }
}
