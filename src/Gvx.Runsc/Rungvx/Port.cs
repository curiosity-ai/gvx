// Port of pkg/rungvx/port.go: `rungvx port ls|add|rm` and `rungvx
// port-forward`.

using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Gvx.GvxControl;
using Gvx.Runsc;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;
using ControlStream = Gvx.GvxControl.Stream;
using IoStream = System.IO.Stream;

namespace Gvx.Rungvx;

/// <summary>boundTunnelInfo: one bound port-forward listener.</summary>
[GoName("rungvx.boundTunnelInfo")]
internal sealed class BoundTunnelInfo : GoStruct
{
    [Json("listen")]
    public string Listen = "";

    [Json("guest_ip", omitEmpty: true)]
    public string GuestIP = "";

    [Json("guest_port")]
    public ushort GuestPort;
}

/// <summary>tunnelSpec: one parsed port-forward specification.</summary>
internal sealed record TunnelSpec(string Network, string ListenAddr, string GuestIP, ushort GuestPort);

public static partial class Rungvx
{
    private static IEnumerable<Command> PortCommands()
    {
        yield return new Command("port", [], "Manage published host-to-guest ports of a running sandbox (ls, add, rm).",
            ["rungvx port <ls|add|rm> -S <socket>|-n <name> [flags] [args...]"], PortGroupSubcommand);
        yield return new Command("port-forward", ["pf"], "Forward local TCP or Unix sockets into a sandbox over its control socket (alias: pf).",
            ["rungvx port-forward -S <socket>|-n <name> [--address 127.0.0.1] [--guest-ip IP] SPEC [SPEC...]"], PortForwardSubcommand);
    }

    private static int PortGroupSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            Fprintln(args.Length == 0 ? streams.Stderr : streams.Stdout, "Usage: rungvx port <ls|add|rm> -S <socket>|-n <name> [flags] [args...]");
            return args.Length == 0 ? 2 : 0;
        }
        return args[0] switch
        {
            "ls" or "list" => PortListSubcommand(ctx, args[1..], streams.Stdout, streams.Stderr),
            "add" => PortAddSubcommand(ctx, args[1..], streams.Stdout, streams.Stderr),
            "rm" or "remove" => PortRemoveSubcommand(ctx, args[1..], streams.Stdout, streams.Stderr),
            _ => ControlUsageError(streams.Stderr, "port", $"unknown subcommand {GoText.Quote(args[0])} (want ls, add, or rm)"),
        };
    }

    internal static string FormatPortHostEndpoint(PortRuleInfo p) =>
        p.HostSocket.Length != 0 ? "unix:" + p.HostSocket : GoNet.JoinHostPort(p.HostIP, p.HostPort.ToString(CultureInfo.InvariantCulture));

    internal static string FormatPortGuestColumn(PortRuleInfo p) =>
        p.GuestSocket.Length != 0 ? "unix:" + p.GuestSocket : GoNet.JoinHostPort(p.GuestIP, p.GuestPort.ToString(CultureInfo.InvariantCulture));

    internal static string FormatPortGuestSummary(PortRuleInfo p) =>
        p.GuestSocket.Length != 0 ? "unix:" + p.GuestSocket : $"{p.GuestPort}/{p.Proto}";

    private static int PortListSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "port ls";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        var quiet = new BoolValue();
        fs.BoolVar(quiet, "q", false, "Print only bound host endpoints");
        fs.BoolVar(quiet, "quiet", false, "Print only bound host endpoints");
        StringValue format = AddFormatFlag(fs, "Format output using table (default), json, or a Go template");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            var resp = new PortListResponse();
            Call(target, ctx, client, Method.PortList, null, resp);
            List<PortRuleInfo> ports = resp.Ports ?? [];
            if (quiet.Value)
            {
                var sb = new StringBuilder();
                foreach (PortRuleInfo p in ports)
                {
                    sb.Append(FormatPortHostEndpoint(p)).Append('\n');
                }
                Fprintf(stdout, sb.ToString());
                return 0;
            }
            string? usageErr = RenderListFormat(stdout, format.Value, ports, w =>
            {
                var tw = new TabWriter(8, 2, (byte)' ');
                tw.Write("PROTO\tHOST\tGUEST\tSOURCE\n");
                foreach (PortRuleInfo p in ports)
                {
                    tw.Write($"{p.Proto}\t{FormatPortHostEndpoint(p)}\t{FormatPortGuestColumn(p)}\t{p.Source}\n");
                }
                Fprintf(w, tw.Flush());
            });
            return usageErr is not null ? ControlUsageError(stderr, cmdName, usageErr) : 0;
        });
    }

    private static int PortAddSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "port add";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        BoolValue replace = fs.Bool("replace", false, "Replace an existing dynamic or auto port rule on the same host endpoint");
        StringValue format = AddFormatFlag(fs, "Format newly bound rules using table (default), json, or a Go template");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ControlUsageError(stderr, cmdName, "specify at least one port spec ([IP:][HOST:]GUEST[/tcp|udp])");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            var resp = new PortAddResponse();
            Call(target, ctx, client, Method.PortAdd, new PortAddRequest { Specs = [.. fs.Args()], Replace = replace.Value }, resp);
            List<PortRuleInfo> ports = resp.Ports ?? [];
            string? usageErr = RenderListFormat(stdout, format.Value, ports, w =>
            {
                var sb = new StringBuilder();
                foreach (PortRuleInfo p in ports)
                {
                    sb.Append($"{FormatPortHostEndpoint(p)} -> {FormatPortGuestSummary(p)} ({p.Source})\n");
                }
                Fprintf(w, sb.ToString());
            });
            return usageErr is not null ? ControlUsageError(stderr, cmdName, usageErr) : 0;
        });
    }

    private static int PortRemoveSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "port rm";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        BoolValue allDynamic = fs.Bool("all-dynamic", false, "Remove all dynamically added port rules");
        var force = new BoolValue();
        fs.BoolVar(force, "f", false, "Allow removing static startup -p port rules");
        fs.BoolVar(force, "force", false, "Allow removing static startup -p port rules");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (!allDynamic.Value && fs.NArg() == 0)
        {
            return ControlUsageError(stderr, cmdName, "specify port specs or --all-dynamic");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            var resp = new PortRemoveResponse();
            Call(target, ctx, client, Method.PortRemove, new PortRemoveRequest { Specs = fs.NArg() == 0 ? null : [.. fs.Args()], AllDynamic = allDynamic.Value, Force = force.Value }, resp);
            var sb = new StringBuilder();
            foreach (PortRuleInfo p in resp.Removed ?? [])
            {
                sb.Append($"removed {FormatPortHostEndpoint(p)} -> {FormatPortGuestSummary(p)}\n");
            }
            Fprintf(stdout, sb.ToString());
            return 0;
        });
    }

    /// <summary>parseTunnelSpec. Throws RungvxException with Go's text.</summary>
    internal static TunnelSpec ParseTunnelSpec(string spec, string defaultBindIP, string defaultGuestIP)
    {
        string s = GoText.TrimSpace(spec);
        if (s.Length == 0)
        {
            throw new RungvxException("empty port-forward specification");
        }
        if (s.StartsWith("unix:", StringComparison.Ordinal))
        {
            string rest = s["unix:".Length..];
            int idx = rest.LastIndexOf(':');
            if (idx <= 0 || idx == rest.Length - 1)
            {
                throw new RungvxException($"invalid unix port-forward {GoText.Quote(spec)} (want unix:/path:GUEST_PORT)");
            }
            return new TunnelSpec("unix", rest[..idx], defaultGuestIP, ParsePortNumber(rest[(idx + 1)..]));
        }
        List<string> parts;
        try
        {
            parts = SplitTunnelTokens(s);
        }
        catch (RungvxException e)
        {
            throw new RungvxException($"invalid port-forward spec {GoText.Quote(spec)}: {e.Message}", e);
        }
        string Hp(string host, ushort port) => GoNet.JoinHostPort(host, port.ToString(CultureInfo.InvariantCulture));
        switch (parts.Count)
        {
            case 1:
            {
                ushort gp = ParsePortNumber(parts[0]);
                return new TunnelSpec("tcp", Hp(defaultBindIP, gp), defaultGuestIP, gp);
            }
            case 2:
            {
                ushort hp = ParseListenPortNumber(parts[0]);
                ushort gp = ParsePortNumber(parts[1]);
                return new TunnelSpec("tcp", Hp(defaultBindIP, hp), defaultGuestIP, gp);
            }
            case 3:
                if (GoNetIPParses(parts[1]))
                {
                    ushort hp = ParseListenPortNumber(parts[0]);
                    ushort gp = ParsePortNumber(parts[2]);
                    return new TunnelSpec("tcp", Hp(defaultBindIP, hp), parts[1], gp);
                }
                else
                {
                    ushort hp = ParseListenPortNumber(parts[1]);
                    ushort gp = ParsePortNumber(parts[2]);
                    return new TunnelSpec("tcp", Hp(parts[0], hp), defaultGuestIP, gp);
                }
            case 4:
            {
                ushort hp = ParseListenPortNumber(parts[1]);
                ushort gp = ParsePortNumber(parts[3]);
                return new TunnelSpec("tcp", Hp(parts[0], hp), parts[2], gp);
            }
            default:
                throw new RungvxException($"invalid port-forward spec {GoText.Quote(spec)}");
        }
    }

    // net.ParseIP: an IPv4 or IPv6 literal without a zone.
    private static bool GoNetIPParses(string s)
    {
        if (s.Contains('%'))
        {
            return false;
        }
        try
        {
            GoNetip.ParseAddr(s);
            return true;
        }
        catch (GoNetipException)
        {
            return false;
        }
    }

    internal static List<string> SplitTunnelTokens(string s)
    {
        var parts = new List<string>();
        while (s.Length > 0)
        {
            if (s[0] == '[')
            {
                int end = s.IndexOf(']');
                if (end < 0)
                {
                    throw new RungvxException("missing closing bracket in IPv6 address");
                }
                parts.Add(s[1..end]);
                s = s[(end + 1)..];
                if (s.Length == 0)
                {
                    break;
                }
                if (s[0] != ':')
                {
                    throw new RungvxException("expected ':' after closing bracket");
                }
                s = s[1..];
                if (s.Length == 0)
                {
                    parts.Add("");
                }
                continue;
            }
            int idx = s.IndexOf(':');
            if (idx < 0)
            {
                parts.Add(s);
                break;
            }
            parts.Add(s[..idx]);
            s = s[(idx + 1)..];
            if (s.Length == 0)
            {
                parts.Add("");
            }
        }
        return parts;
    }

    internal static ushort ParsePortNumber(string s)
    {
        if (!GoText.TryAtoi(GoText.TrimSpace(s), out long n, out _) || n < 1 || n > 65535)
        {
            throw new RungvxException($"invalid guest port {GoText.Quote(s)}");
        }
        return (ushort)n;
    }

    internal static ushort ParseListenPortNumber(string s)
    {
        if (GoText.TrimSpace(s).Length == 0)
        {
            return 0;
        }
        if (!GoText.TryAtoi(GoText.TrimSpace(s), out long n, out _) || n < 0 || n > 65535)
        {
            throw new RungvxException($"invalid host port {GoText.Quote(s)}");
        }
        return (ushort)n;
    }

    private sealed record ActiveListener(Socket Ln, TunnelSpec Spec);

    private static int PortForwardSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        const string cmdName = "port-forward";
        FlagSet fs = NewImageFlagSet(cmdName, streams.Stderr);
        ControlTargetFlags target = AddControlFlags(fs, 0);
        var bindAddr = new StringValue();
        fs.StringVar(bindAddr, "b", "127.0.0.1", "Host listen IP address (e.g. 127.0.0.1 or 0.0.0.0)");
        fs.StringVar(bindAddr, "address", "127.0.0.1", "Host listen IP address (e.g. 127.0.0.1 or 0.0.0.0)");
        StringValue guestIP = fs.String("guest-ip", "", "Target guest IP address (default eth0 with loopback fallback)");
        StringValue format = AddFormatFlag(fs, "Print bound endpoints as json or plain text");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() == 0)
        {
            return ControlUsageError(streams.Stderr, cmdName, "specify at least one port-forward SPEC ([HOST:]GUEST)");
        }
        string fmtMode = GoText.TrimSpace(format.Value).ToLowerInvariant();
        if (fmtMode is not "" and not "json" and not "table" and not "text")
        {
            return ControlUsageError(streams.Stderr, cmdName, $"unsupported --format {GoText.Quote(format.Value)} (want json or text)");
        }
        var specs = new List<TunnelSpec>();
        foreach (string raw in fs.Args())
        {
            try
            {
                specs.Add(ParseTunnelSpec(raw, GoText.TrimSpace(bindAddr.Value), GoText.TrimSpace(guestIP.Value)));
            }
            catch (RungvxException e)
            {
                return ControlUsageError(streams.Stderr, cmdName, e.Message);
            }
        }
        return WithClient(ctx, target, streams.Stderr, cmdName, client =>
        {
            if (!client.HasCapability(Cap.NetDial))
            {
                return ControlFail(streams.Stderr, cmdName, ProtoException.New(ErrorCode.ForbiddenByPolicy, "sandbox disabled net.dial capability"));
            }
            var listeners = new List<ActiveListener>();
            try
            {
                var bound = new List<BoundTunnelInfo>();
                foreach (TunnelSpec ts in specs)
                {
                    Socket ln;
                    try
                    {
                        ln = ListenTunnel(ts);
                    }
                    catch (RungvxException e)
                    {
                        return ControlFail(streams.Stderr, cmdName, e);
                    }
                    listeners.Add(new ActiveListener(ln, ts));
                    string addr = ts.Network == "unix" ? "unix:" + ts.ListenAddr : FormatEndPoint((IPEndPoint)ln.LocalEndPoint!);
                    bound.Add(new BoundTunnelInfo { Listen = addr, GuestIP = ts.GuestIP, GuestPort = ts.GuestPort });
                }
                if (fmtMode == "json")
                {
                    var w = new System.Buffers.ArrayBufferWriter<byte>();
                    SpecJson.WriteValue(w, bound, new GoSlice(GoTypes.StructOf(typeof(BoundTunnelInfo)), typeof(List<BoundTunnelInfo>)));
                    Fprintf(streams.Stdout, JsonNoHtmlEscape(w.WrittenSpan) + "\n");
                }
                else
                {
                    var sb = new StringBuilder();
                    foreach (BoundTunnelInfo b in bound)
                    {
                        sb.Append($"Forwarding {b.Listen} -> {b.GuestPort}/tcp\n");
                    }
                    Fprintf(streams.Stdout, sb.ToString());
                }
                using var tunnelCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
                CancellationToken tunnelCtx = tunnelCts.Token;
                var closer = new Thread(() =>
                {
                    WaitHandle.WaitAny([tunnelCtx.WaitHandle, client.Done.WaitHandle]);
                    tunnelCts.Cancel();
                    foreach (ActiveListener al in listeners)
                    {
                        al.Ln.Dispose();
                    }
                })
                { IsBackground = true };
                closer.Start();
                var safeStderr = new SyncWriter(streams.Stderr);
                var acceptors = new List<Thread>();
                foreach (ActiveListener al in listeners)
                {
                    var t = new Thread(() =>
                    {
                        var conns = new List<Thread>();
                        while (true)
                        {
                            Socket conn;
                            try
                            {
                                conn = al.Ln.Accept();
                            }
                            catch (Exception e) when (e is SocketException or ObjectDisposedException)
                            {
                                break;
                            }
                            var ct = new Thread(() =>
                            {
                                using (conn)
                                {
                                    ProxyTunnelConn(tunnelCtx, client, conn, al.Spec, safeStderr);
                                }
                            })
                            { IsBackground = true };
                            ct.Start();
                            conns.Add(ct);
                        }
                        JoinAll(conns);
                    })
                    { IsBackground = true, Name = "rungvx-pf" };
                    t.Start();
                    acceptors.Add(t);
                }
                JoinAll(acceptors);
                return 0;
            }
            finally
            {
                foreach (ActiveListener al in listeners)
                {
                    al.Ln.Dispose();
                    if (al.Spec.Network == "unix")
                    {
                        try
                        {
                            File.Delete(al.Spec.ListenAddr);
                        }
                        catch (IOException)
                        {
                        }
                    }
                }
            }
        });
    }

    private static string FormatEndPoint(IPEndPoint ep)
    {
        IPAddress a = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
        return GoNet.JoinHostPort(a.ToString(), ep.Port.ToString(CultureInfo.InvariantCulture));
    }

    private static Socket ListenTunnel(TunnelSpec ts)
    {
        if (ts.Network == "unix")
        {
            var fi = new FileInfo(ts.ListenAddr);
            if (fi.Exists || Directory.Exists(ts.ListenAddr) || fi.LinkTarget is not null)
            {
                if ((fi.Attributes & FileAttributes.Directory) != 0 || !IsSocketFile(ts.ListenAddr))
                {
                    throw new RungvxException($"unix socket path {GoText.Quote(ts.ListenAddr)} already exists and is not a socket");
                }
                try
                {
                    using Socket probe = DialUnixTimeout(ts.ListenAddr, 100);
                    throw new RungvxException($"unix socket {GoText.Quote(ts.ListenAddr)} is already in use");
                }
                catch (Exception e) when (e is SocketException or OperationCanceledException)
                {
                }
                try
                {
                    File.Delete(ts.ListenAddr);
                }
                catch (IOException e)
                {
                    throw new RungvxException($"remove stale unix socket {GoText.Quote(ts.ListenAddr)}: {e.Message}", e);
                }
            }
            var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                s.Bind(new UnixDomainSocketEndPoint(ts.ListenAddr));
                s.Listen(512);
                return s;
            }
            catch (SocketException e)
            {
                s.Dispose();
                throw new RungvxException($"listen unix {ts.ListenAddr}: listen unix {ts.ListenAddr}: bind: {e.Message}", e);
            }
        }
        if (!GoNet.SplitHostPort(ts.ListenAddr, out string host, out string port, out string? serr))
        {
            throw new RungvxException($"listen tcp {ts.ListenAddr}: {serr}");
        }
        IPAddress ip = host.Length == 0 ? IPAddress.IPv6Any : IPAddress.TryParse(host, out IPAddress? parsed) ? parsed : throw new RungvxException($"listen tcp {ts.ListenAddr}: listen tcp: lookup {host}: no such host");
        var sock = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (ip.Equals(IPAddress.IPv6Any))
            {
                sock.DualMode = true;
            }
            sock.Bind(new IPEndPoint(ip, int.Parse(port, CultureInfo.InvariantCulture)));
            sock.Listen(512);
            return sock;
        }
        catch (SocketException e)
        {
            sock.Dispose();
            throw new RungvxException($"listen tcp {ts.ListenAddr}: listen tcp {ts.ListenAddr}: bind: {e.Message}", e);
        }
    }

    private static bool IsSocketFile(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            return true;
        }
        try
        {
            return (Gvx.Runsc.GoOs.Stat(path, follow: false).Mode & 0xf000) == 0xc000;
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            return false;
        }
    }

    private static Socket DialUnixTimeout(string path, int ms)
    {
        var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            using var cts = new CancellationTokenSource(ms);
            s.ConnectAsync(new UnixDomainSocketEndPoint(path), cts.Token).AsTask().GetAwaiter().GetResult();
            return s;
        }
        catch
        {
            s.Dispose();
            throw;
        }
    }

    private static void ProxyTunnelConn(CancellationToken ctx, ControlClient client, Socket local, TunnelSpec ts, IoStream stderr)
    {
        using CancellationTokenRegistration reg = ctx.Register(() => local.Dispose());
        ControlStream stream;
        try
        {
            stream = client.OpenStream(ctx, Method.NetDial, new NetDialRequest
            {
                Proto = "tcp",
                GuestIP = ts.GuestIP,
                GuestPort = ts.GuestPort,
                LoopbackFallback = ts.GuestIP.Length == 0,
            });
        }
        catch (Exception e) when (IsCliError(e))
        {
            if (!ctx.IsCancellationRequested)
            {
                Fprintf(stderr, $"rungvx port-forward: dial guest {ts.GuestPort}: {e.Message}\n");
            }
            return;
        }
        try
        {
            try
            {
                stream.WaitResponse(ctx, new NetDialResponse());
            }
            catch (Exception e) when (IsCliError(e))
            {
                if (!ctx.IsCancellationRequested)
                {
                    Fprintf(stderr, $"rungvx port-forward: dial guest {ts.GuestPort}: {e.Message}\n");
                }
                return;
            }
            RelaySocket(ctx, local, stream);
        }
        finally
        {
            stream.Close();
        }
    }
}
