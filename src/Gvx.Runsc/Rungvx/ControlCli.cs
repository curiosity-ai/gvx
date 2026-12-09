// Port of pkg/rungvx/control_client.go, ops_cmd.go, pause.go, and update.go:
// the commands that talk to a running sandbox over its control socket.

using System.Globalization;
using System.Text;
using Gvx.GvxControl;
using Gvx.Runsc;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sdk;
using ControlStream = Gvx.GvxControl.Stream;
using IoStream = System.IO.Stream;

namespace Gvx.Rungvx;

/// <summary>controlTargetFlags: how a command reaches a sandbox.</summary>
internal sealed class ControlTargetFlags
{
    public StringValue Socket = new();
    public StringValue Name = new();
    public StringValue Token = new();
    public StringValue TokenFile = new();
    public DurationValue Timeout = new();

    public string ResolveEndpoint(string inlineName)
    {
        string s = GoText.TrimSpace(Socket.Value);
        if (s.Length != 0)
        {
            return s;
        }
        string name = GoText.TrimSpace(Name.Value);
        if (name.Length == 0)
        {
            name = GoText.TrimSpace(inlineName);
        }
        if (name.Length != 0)
        {
            return Endpoint.NamedSocketPath(name);
        }
        string env = GoText.TrimSpace(Environment.GetEnvironmentVariable(Rungvx.EnvControlSocket) ?? "");
        if (env.Length != 0)
        {
            return env;
        }
        throw new RungvxException("specify -control-socket=<path>, -S <path>, -n <name>, or set " + Rungvx.EnvControlSocket);
    }

    public string ResolveToken()
    {
        string t = GoText.TrimSpace(Token.Value);
        return t.Length != 0 ? t : GoText.TrimSpace(Environment.GetEnvironmentVariable(Rungvx.EnvControlToken) ?? "");
    }

    public long HandshakeTimeout() => Timeout.Value > 0 ? Timeout.Value : 10_000_000_000;

    public ControlClient Dial(CancellationToken ctx, string inlineName)
    {
        string endpoint = ResolveEndpoint(inlineName);
        return ControlClient.Dial(ctx, new DialOptions
        {
            Endpoint = endpoint,
            Token = ResolveToken(),
            TokenFile = GoText.TrimSpace(TokenFile.Value),
            ClientName = "rungvx",
            HandshakeTimeout = HandshakeTimeout(),
        });
    }

    /// <summary>callContext: the parent with the RPC timeout, if any.</summary>
    public CancellationTokenSource CallContext(CancellationToken parent)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(parent);
        if (Timeout.Value > 0)
        {
            cts.CancelAfter(TimeSpan.FromTicks(Timeout.Value / 100));
        }
        return cts;
    }
}

public static partial class Rungvx
{
    internal const string EnvControlSocket = "GVX_CONTROL_SOCKET";
    internal const string EnvControlToken = "GVX_CONTROL_TOKEN";

    private const long Second = 1_000_000_000;

    internal static ControlTargetFlags AddControlFlags(FlagSet fs, long defaultTimeout)
    {
        var f = new ControlTargetFlags();
        fs.StringVar(f.Socket, "control-socket", "", "Control socket path or loopback TCP address (env: " + EnvControlSocket + ")");
        fs.StringVar(f.Socket, "S", "", "Control socket path or loopback TCP address (env: " + EnvControlSocket + ")");
        fs.StringVar(f.Name, "name", "", "Sandbox name launched with --control");
        fs.StringVar(f.Name, "n", "", "Sandbox name launched with --control");
        fs.StringVar(f.Token, "token", "", "Control authentication token (env: " + EnvControlToken + ")");
        fs.StringVar(f.TokenFile, "token-file", "", "Path to a control authentication token file");
        fs.DurationVar(f.Timeout, "timeout", defaultTimeout, "Connection and unary RPC timeout (0 disables RPC timeout)");
        return f;
    }

    internal static int ControlErrorExitCode(Exception err)
    {
        for (Exception? e = err; e is not null; e = e.InnerException)
        {
            if (e is ProtoException pe)
            {
                return pe.Error.Code is ErrorCode.Unauthorized or ErrorCode.ForbiddenByPolicy or ErrorCode.LockdownDenied ? 126 : 1;
            }
        }
        return 1;
    }

    internal static int ControlFail(IoStream stderr, string cmdName, Exception err)
    {
        Fprintf(stderr, $"rungvx {cmdName}: {ErrText(err)}\n");
        return ControlErrorExitCode(err);
    }

    internal static int ControlUsageError(IoStream stderr, string cmdName, string msg)
    {
        Fprintf(stderr, $"rungvx {cmdName}: {msg}\n");
        return 2;
    }

    internal static string HumanBytes(ulong n)
    {
        const ulong unit = 1024;
        if (n < unit)
        {
            return n.ToString(CultureInfo.InvariantCulture) + "B";
        }
        ulong div = unit;
        int exp = 0;
        for (ulong v = n / unit; v >= unit && exp < 4; v /= unit)
        {
            div *= unit;
            exp++;
        }
        string[] suffixes = ["KiB", "MiB", "GiB", "TiB", "PiB"];
        return GoText.FormatFixed((double)n / div, 1) + suffixes[exp];
    }

    internal static string DurationString(long d) => new Gvx.Time.Duration(d).ToString();

    internal static long Truncate(long d, long m) => m <= 0 ? d : d - (d % m);

    internal static string FormatUptime(long d) =>
        d < Second ? (d / 1_000_000).ToString(CultureInfo.InvariantCulture) + "ms" : DurationString(Truncate(d, Second));

    internal static string FormatLimitBytes(long n) => n <= 0 ? "unlimited" : HumanBytes((ulong)n);

    internal static string FormatBandwidth(ulong bps) => bps == 0 ? "unlimited" : bps.ToString(CultureInfo.InvariantCulture) + " bps";

    /// <summary>Runs body with a dialed client; dial and RPC errors become controlFail.</summary>
    private static int WithClient(CancellationToken ctx, ControlTargetFlags target, IoStream stderr, string cmdName, Func<ControlClient, int> body)
    {
        ControlClient client;
        try
        {
            client = target.Dial(ctx, "");
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(stderr, cmdName, e);
        }
        try
        {
            return body(client);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(stderr, cmdName, e);
        }
        finally
        {
            client.Close();
        }
    }

    private static void Call(ControlTargetFlags target, CancellationToken ctx, ControlClient client, string method, object? @params, Gvx.Specs.GoStruct? @out)
    {
        using CancellationTokenSource cts = target.CallContext(ctx);
        client.Call(cts.Token, method, @params, @out);
    }

    // ------------------------------------------------------------ ops_cmd.go

    private static IEnumerable<Command> OpsCommands()
    {
        yield return new Command("status", [], "Inspect a running sandbox over its control socket.",
            ["rungvx status -S <socket>|-n <name> [-f|--format table|json|TEMPLATE]"],
            (ctx, args, s) => StatusSubcommand(ctx, "status", args, s.Stdout, s.Stderr));
        yield return new Command("sandbox", [], "Inspect a running sandbox (subcommand: inspect).",
            ["rungvx sandbox inspect -S <socket>|-n <name> [-f|--format table|json|TEMPLATE]"],
            SandboxGroupSubcommand);
        yield return new Command("stats", [], "Display live CPU, memory, network, block I/O, and PID statistics.",
            ["rungvx stats -S <socket>|-n <name> [--no-stream] [--interval 1s] [-f|--format SPEC]"],
            (ctx, args, s) => StatsSubcommand(ctx, args, s.Stdout, s.Stderr));
        yield return new Command("top", [], "Display running processes inside a sandbox.",
            ["rungvx top -S <socket>|-n <name> [-f|--format table|json|TEMPLATE]"],
            (ctx, args, s) => TopSubcommand(ctx, args, s.Stdout, s.Stderr));
        yield return new Command("kill", [], "Send a POSIX signal to a sandbox or a specific guest PID.",
            ["rungvx kill -S <socket>|-n <name> [-s|--signal SIGKILL] [--pid PID] [--all]"],
            (ctx, args, s) => KillSubcommand(ctx, args, s.Stderr));
        yield return new Command("stop", [], "Gracefully stop a running sandbox with a timeout before SIGKILL.",
            ["rungvx stop -S <socket>|-n <name> [-t|--time 10s] [-s|--signal SIGTERM]"],
            (ctx, args, s) => StopSubcommand(ctx, args, s.Stderr));
        yield return new Command("dmesg", [], "Read or follow the guest kernel log ring.",
            ["rungvx dmesg -S <socket>|-n <name> [-f|--follow] [--tail N] [--level N] [--clear]"],
            (ctx, args, s) => DmesgSubcommand(ctx, args, s.Stdout, s.Stderr));
        yield return new Command("events", [], "Stream real-time lifecycle events from a running sandbox.",
            ["rungvx events -S <socket>|-n <name> [--filter key=val]... [-f|--format json|table]"],
            (ctx, args, s) => EventsSubcommand(ctx, args, s.Stdout, s.Stderr));
        yield return new Command("ping", [], "Verify control socket liveness and advertised capabilities.",
            ["rungvx ping -S <socket>|-n <name> [--wait DURATION] [-f|--format json|table]"],
            (ctx, args, s) => PingSubcommand(ctx, args, s.Stdout, s.Stderr));
        yield return new Command("debug", [], "Adjust runtime diagnostics for a sandbox.",
            ["rungvx debug -S <socket>|-n <name> --log-level warning|info|debug"],
            (ctx, args, s) => DebugSubcommand(ctx, args, s.Stderr));
    }

    private static int SandboxGroupSubcommand(CancellationToken ctx, string[] args, CliIO streams)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            Fprintln(args.Length == 0 ? streams.Stderr : streams.Stdout, "Usage: rungvx sandbox inspect -S <socket>|-n <name> [-f|--format table|json|TEMPLATE]");
            return args.Length == 0 ? 2 : 0;
        }
        if (args[0] == "inspect")
        {
            return StatusSubcommand(ctx, "sandbox inspect", args[1..], streams.Stdout, streams.Stderr);
        }
        return ControlUsageError(streams.Stderr, "sandbox", $"unknown subcommand {GoText.Quote(args[0])} (want inspect)");
    }

    private static StringValue AddFormatFlag(FlagSet fs, string usage)
    {
        var format = new StringValue();
        fs.StringVar(format, "f", "", usage);
        fs.StringVar(format, "format", "", usage);
        return format;
    }

    private static int StatusSubcommand(CancellationToken ctx, string cmdName, string[] args, IoStream stdout, IoStream stderr)
    {
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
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
            var info = new InspectResponse();
            Call(target, ctx, client, Method.Inspect, null, info);
            string? usageErr = RenderSingleFormat(stdout, format.Value, info, w =>
            {
                var tw = new TabWriter(18, 2, (byte)' ');
                tw.Write($"Sandbox:\t{info.ID}\n");
                tw.Write($"State:\t{info.State}\n");
                tw.Write($"Uptime:\t{FormatUptime(info.UptimeNanos)}\n");
                tw.Write($"Platform:\t{info.Platform} ({info.Architecture})\n");
                tw.Write($"Lockdown:\t{GoBool(info.LockdownApplied)} ({info.SyscallIsolation})\n");
                tw.Write($"Network:\t{info.NetworkMode} (eth0={info.Eth0IP} mtu={info.Eth0MTU} isolate-lan={GoBool(info.Resources.IsolateLAN)})\n");
                if (info.NetworkMode == NetworkMode.NAT && client.HasFeature(ControlProtocol.FeatureNetQoS))
                {
                    tw.Write($"Network TX:\t{FormatBandwidth(info.Resources.NetTXBPS)}\n");
                    tw.Write($"Network RX:\t{FormatBandwidth(info.Resources.NetRXBPS)}\n");
                }
                tw.Write($"Memory:\t{HumanBytes(info.MemoryUsedBytes)} / {FormatLimitBytes(info.Resources.MemoryBytes)}\n");
                tw.Write($"CPU:\t{info.Resources.GuestCPUs} guest CPUs (quota={info.Resources.CPUQuotaUSec}us period={info.Resources.CPUPeriodUSec}us)\n");
                tw.Write($"PIDs:\t{info.PIDCount} (limit={info.Resources.PidsLimit})\n");
                tw.Write($"Exec Sessions:\t{info.ActiveExecSessions}\n");
                tw.Write($"Ports:\t{info.Ports?.Count ?? 0}\n");
                if (info.DynamicBindAddrs is { Count: > 0 })
                {
                    tw.Write($"Dynamic Bind:\t{string.Join(", ", info.DynamicBindAddrs)}\n");
                }
                if (info.AutoPublishAddr.Length != 0)
                {
                    tw.Write($"Auto Publish:\t{info.AutoPublishAddr}\n");
                }
                tw.Write($"Mounts:\t{info.Mounts?.Count ?? 0}\n");
                tw.Write($"Capabilities:\t{string.Join(", ", info.Capabilities ?? [])}\n");
                Fprintf(w, tw.Flush());
            });
            return usageErr is not null ? ControlUsageError(stderr, cmdName, usageErr) : 0;
        });
    }

    internal static string GoBool(bool b) => b ? "true" : "false";

    private static int StatsSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "stats";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 0);
        BoolValue noStream = fs.Bool("no-stream", false, "Print a single stats snapshot and exit");
        DurationValue interval = fs.Duration("interval", Second, "Sampling interval for streaming stats");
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
            var tw = new StatsTable();
            if (noStream.Value)
            {
                var sample = new StatsSample();
                Call(target, ctx, client, Method.Stats, new StatsRequest { Stream = false }, sample);
                return PrintStatsSample(stdout, tw, stderr, cmdName, format.Value, sample, true);
            }
            ControlStream stream = client.OpenStream(ctx, Method.Stats, new StatsRequest { Stream = true, IntervalMS = interval.Value / 1_000_000 });
            try
            {
                var first = new StatsSample();
                stream.WaitResponse(ctx, first);
                int c = PrintStatsSample(stdout, tw, stderr, cmdName, format.Value, first, true);
                if (c != 0)
                {
                    return c;
                }
                while (true)
                {
                    EventEnvelope? ev;
                    try
                    {
                        ev = stream.RecvEvent(ctx);
                    }
                    catch (RunscException e) when (RunscException.Is(e, ControlErrors.Canceled))
                    {
                        return 0;
                    }
                    if (ev is null)
                    {
                        return 0;
                    }
                    if (ev.Type != "stats")
                    {
                        continue;
                    }
                    var sample = new StatsSample();
                    if (ControlJson.Unmarshal(ev.Data ?? [], sample) is not null)
                    {
                        continue;
                    }
                    c = PrintStatsSample(stdout, tw, stderr, cmdName, format.Value, sample, false);
                    if (c != 0)
                    {
                        return c;
                    }
                }
            }
            finally
            {
                stream.Close();
            }
        });
    }

    private static int PrintStatsSample(IoStream stdout, StatsTable tw, IoStream stderr, string cmdName, string format, StatsSample s, bool header)
    {
        string spec = GoText.TrimSpace(format);
        if (spec == "json")
        {
            Fprintf(stdout, JsonLine(s));
            return 0;
        }
        if (spec is not "" and not "table")
        {
            string? usageErr = RenderSingleFormat(stdout, spec, s, _ => { });
            return usageErr is not null ? ControlUsageError(stderr, cmdName, usageErr) : 0;
        }
        ulong rx = 0, tx = 0;
        foreach (NetStatsSample n in s.Network ?? [])
        {
            rx += n.RxBytes;
            tx += n.TxBytes;
        }
        if (header)
        {
            tw.Tw.Write("CPU_USER\tCPU_SYS\tMEM_USAGE / LIMIT\tNET_IO\tPIDS\n");
        }
        string limitStr = s.Memory.LimitBytes > 0 ? HumanBytes(s.Memory.LimitBytes) : "unlimited";
        tw.Tw.Write($"{DurationString(Truncate(s.CPU.UserNanos, 1_000_000))}\t{DurationString(Truncate(s.CPU.SystemNanos, 1_000_000))}\t{HumanBytes(s.Memory.TotalBytes)} / {limitStr}\t{HumanBytes(rx)} / {HumanBytes(tx)}\t{s.PIDs}\n");
        // Go flushes one tabwriter per stream; each flush writes only the new rows.
        string all = tw.Tw.Flush();
        Fprintf(stdout, all[tw.Written..]);
        tw.Written = all.Length;
        return 0;
    }

    /// <summary>A tabwriter whose Flush output accumulates; Written counts what was printed.</summary>
    private sealed class StatsTable
    {
        public TabWriter Tw { get; } = new(12, 2, (byte)' ');

        public int Written;
    }

    private static int TopSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "top";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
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
            var resp = new ProcListResponse();
            Call(target, ctx, client, Method.ProcList, null, resp);
            List<ProcessInfo> procs = resp.Processes ?? [];
            string? usageErr = RenderListFormat(stdout, format.Value, procs, w =>
            {
                var tw = new TabWriter(6, 2, (byte)' ');
                tw.Write("PID\tPPID\tUID\tSTATE\tTHR\tCPU\tRSS\tCOMMAND\n");
                foreach (ProcessInfo p in procs)
                {
                    string cmd = p.Cmdline is { Count: > 0 } ? string.Join(" ", p.Cmdline) : p.Comm;
                    tw.Write($"{p.PID}\t{p.PPID}\t{p.UID}\t{p.State}\t{p.Threads}\t{DurationString(Truncate(p.CPUNanos, 1_000_000))}\t{HumanBytes(p.RSSBytes)}\t{cmd}\n");
                }
                Fprintf(w, tw.Flush());
            });
            return usageErr is not null ? ControlUsageError(stderr, cmdName, usageErr) : 0;
        });
    }

    private static int KillSubcommand(CancellationToken ctx, string[] args, IoStream stderr)
    {
        const string cmdName = "kill";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        var sig = new StringValue();
        fs.StringVar(sig, "s", "SIGKILL", "Signal name or number (default SIGKILL)");
        fs.StringVar(sig, "signal", "SIGKILL", "Signal name or number (default SIGKILL)");
        IntValue pid = fs.Int("pid", 0, "Target guest PID (0 targets PID 1)");
        BoolValue all = fs.Bool("all", false, "Send the signal to all processes in the sandbox");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        if (pid.Value < 0)
        {
            return ControlUsageError(stderr, cmdName, "--pid must be non-negative");
        }
        if (all.Value && pid.Value > 0)
        {
            return ControlUsageError(stderr, cmdName, "--pid cannot be combined with --all");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            Call(target, ctx, client, Method.ProcSignal, new ProcSignalRequest { Signal = GoText.TrimSpace(sig.Value), PID = (int)pid.Value, All = all.Value }, null);
            return 0;
        });
    }

    private static int StopSubcommand(CancellationToken ctx, string[] args, IoStream stderr)
    {
        const string cmdName = "stop";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 0);
        var sig = new StringValue();
        fs.StringVar(sig, "s", "SIGTERM", "Graceful stop signal (default SIGTERM)");
        fs.StringVar(sig, "signal", "SIGTERM", "Graceful stop signal (default SIGTERM)");
        var grace = new DurationValue();
        fs.DurationVar(grace, "t", 10 * Second, "Wait duration before sending SIGKILL");
        fs.DurationVar(grace, "time", 10 * Second, "Wait duration before sending SIGKILL");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        if (grace.Value < 0)
        {
            return ControlUsageError(stderr, cmdName, "-t/--time must be non-negative");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            long timeoutMS = grace.Value / 1_000_000;
            Call(target, ctx, client, Method.Stop, new StopRequest { Signal = GoText.TrimSpace(sig.Value), TimeoutMS = timeoutMS }, null);
            return 0;
        });
    }

    private static int DmesgSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "dmesg";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 0);
        var follow = new BoolValue();
        var clearBuf = new BoolValue();
        fs.BoolVar(follow, "f", false, "Follow new kernel log entries");
        fs.BoolVar(follow, "follow", false, "Follow new kernel log entries");
        IntValue tail = fs.Int("tail", 0, "Show only the last N buffered entries");
        IntValue level = fs.Int("level", 0, "Maximum syslog severity level (1..8, 0 means all)");
        fs.BoolVar(clearBuf, "c", false, "Clear the kernel log ring after reading");
        fs.BoolVar(clearBuf, "clear", false, "Clear the kernel log ring after reading");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        if (tail.Value < 0)
        {
            return ControlUsageError(stderr, cmdName, "--tail must be non-negative");
        }
        if (level.Value is < 0 or > 8)
        {
            return ControlUsageError(stderr, cmdName, "--level must be between 0 and 8");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            var req = new KernelLogRequest { Follow = follow.Value, Tail = tail.Value, MaxLevel = level.Value, Clear = clearBuf.Value };
            if (!follow.Value)
            {
                var resp = new KernelLogResponse();
                Call(target, ctx, client, Method.KernelLog, req, resp);
                foreach (KernelLogRecord r in resp.Records ?? [])
                {
                    WriteKernelLogRecord(stdout, r);
                }
                return 0;
            }
            ControlStream stream = client.OpenStream(ctx, Method.KernelLog, req);
            try
            {
                var initial = new KernelLogResponse();
                stream.WaitResponse(ctx, initial);
                foreach (KernelLogRecord r in initial.Records ?? [])
                {
                    WriteKernelLogRecord(stdout, r);
                }
                while (true)
                {
                    EventEnvelope? ev;
                    try
                    {
                        ev = stream.RecvEvent(ctx);
                    }
                    catch (RunscException e) when (RunscException.Is(e, ControlErrors.Canceled))
                    {
                        return 0;
                    }
                    if (ev is null)
                    {
                        return 0;
                    }
                    if (ev.Type != "log")
                    {
                        continue;
                    }
                    var r = new KernelLogRecord();
                    if (ControlJson.Unmarshal(ev.Data ?? [], r) is null)
                    {
                        WriteKernelLogRecord(stdout, r);
                    }
                }
            }
            finally
            {
                stream.Close();
            }
        });
    }

    internal static void WriteKernelLogRecord(IoStream w, KernelLogRecord r)
    {
        long sec = r.USec / 1_000_000;
        long rem = r.USec % 1_000_000;
        if (rem < 0)
        {
            rem = -rem;
        }
        Fprintf(w, $"[{sec,5}.{rem:D6}] <{r.Level}> {r.Text}\n");
    }

    private static int EventsSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "events";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 0);
        var filters = new ListFlag();
        fs.Var(filters, "filter", "Filter events (e.g. type=exec, action=pause; repeatable)");
        StringValue format = AddFormatFlag(fs, "Output format: table (default) or json");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        string fmtMode = GoText.TrimSpace(format.Value).ToLowerInvariant();
        if (fmtMode is not "" and not "table" and not "json")
        {
            return ControlUsageError(stderr, cmdName, $"unsupported --format {GoText.Quote(format.Value)} (want table or json)");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            ControlStream stream = client.OpenStream(ctx, Method.Events, new EventsRequest { Filters = filters.Items.Count == 0 ? null : [.. filters.Items] });
            try
            {
                stream.WaitResponse(ctx, null);
                while (true)
                {
                    EventEnvelope? ev;
                    try
                    {
                        ev = stream.RecvEvent(ctx);
                    }
                    catch (RunscException e) when (RunscException.Is(e, ControlErrors.Canceled))
                    {
                        return 0;
                    }
                    if (ev is null)
                    {
                        return 0;
                    }
                    if (ev.Type != "event")
                    {
                        continue;
                    }
                    var se = new Gvx.GvxControl.SandboxEvent();
                    if (ControlJson.Unmarshal(ev.Data ?? [], se) is not null)
                    {
                        continue;
                    }
                    if (fmtMode == "json")
                    {
                        Fprintf(stdout, JsonLine(se));
                        continue;
                    }
                    var attrs = new List<string>();
                    foreach ((string k, string v) in se.Attributes ?? [])
                    {
                        attrs.Add(k + "=" + v);
                    }
                    attrs.Sort(string.CompareOrdinal);
                    Fprintf(stdout, $"{Gvx.Time.GoTimeLayout.Format(se.Timestamp, "2006-01-02T15:04:05Z07:00")} {se.Type} {se.Action} {string.Join(" ", attrs)}\n");
                }
            }
            finally
            {
                stream.Close();
            }
        });
    }

    private static int PingSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "ping";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        DurationValue waitDur = fs.Duration("wait", 0, "Retry connecting until the sandbox responds or duration elapses");
        StringValue format = AddFormatFlag(fs, "Output format: table (default), json, or a Go template");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        if (waitDur.Value < 0)
        {
            return ControlUsageError(stderr, cmdName, "--wait must be non-negative");
        }
        try
        {
            string endpoint = target.ResolveEndpoint("");
            Endpoint.ParseEndpoint(endpoint);
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlUsageError(stderr, cmdName, e.Message);
        }
        DateTime deadline = DateTime.UtcNow.AddTicks(waitDur.Value / 100);
        ControlClient client;
        while (true)
        {
            using var dialCts = CancellationTokenSource.CreateLinkedTokenSource(ctx);
            if (waitDur.Value > 0)
            {
                TimeSpan left = deadline - DateTime.UtcNow;
                dialCts.CancelAfter(left > TimeSpan.Zero ? left : TimeSpan.Zero);
            }
            try
            {
                client = target.Dial(dialCts.Token, "");
                break;
            }
            catch (Exception e) when (IsCliError(e))
            {
                if (IsProtoError(e) || waitDur.Value <= 0 || DateTime.UtcNow > deadline)
                {
                    return ControlFail(stderr, cmdName, e);
                }
            }
            if (ctx.WaitHandle.WaitOne(100))
            {
                return ControlFail(stderr, cmdName, ControlErrors.Canceled);
            }
        }
        try
        {
            var resp = new PingResponse();
            Call(target, ctx, client, Method.Ping, null, resp);
            string? usageErr = RenderSingleFormat(stdout, format.Value, resp, w =>
                Fprintf(w, $"ok sandbox={resp.SandboxID} state={resp.State} version={resp.Version} uptime={FormatUptime(resp.UptimeNanos)} capabilities={resp.Capabilities?.Count ?? 0}\n"));
            return usageErr is not null ? ControlUsageError(stderr, cmdName, usageErr) : 0;
        }
        catch (Exception e) when (IsCliError(e))
        {
            return ControlFail(stderr, cmdName, e);
        }
        finally
        {
            client.Close();
        }
    }

    private static bool IsProtoError(Exception e)
    {
        for (Exception? x = e; x is not null; x = x.InnerException)
        {
            if (x is ProtoException)
            {
                return true;
            }
        }
        return false;
    }

    private static int DebugSubcommand(CancellationToken ctx, string[] args, IoStream stderr)
    {
        const string cmdName = "debug";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        StringValue logLevel = fs.String("log-level", "", "Sentry log level: warning, info, or debug");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        string lvl = GoText.TrimSpace(logLevel.Value);
        if (lvl.Length == 0)
        {
            return ControlUsageError(stderr, cmdName, "specify --log-level warning|info|debug");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            Call(target, ctx, client, Method.DebugLogLevel, new DebugLogLevelRequest { Level = lvl }, null);
            return 0;
        });
    }

    // ------------------------------------------------------------- pause.go

    private static IEnumerable<Command> PauseCommands()
    {
        yield return new Command("pause", [], "Pause all guest tasks in a running sandbox.",
            ["rungvx pause -S <socket>|-n <name> [--quiesce-net=true|false]"],
            (ctx, args, s) => PauseSubcommand(ctx, args, s.Stderr));
        yield return new Command("unpause", [], "Resume guest tasks in a paused sandbox.",
            ["rungvx unpause -S <socket>|-n <name>"],
            (ctx, args, s) => UnpauseSubcommand(ctx, args, s.Stderr));
    }

    private static int PauseSubcommand(CancellationToken ctx, string[] args, IoStream stderr)
    {
        FlagSet fs = NewImageFlagSet("pause", stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        BoolValue quiesceNet = fs.Bool("quiesce-net", true, "Quiesce host network forwarders while paused");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, "pause", $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        return WithClient(ctx, target, stderr, "pause", client =>
        {
            Call(target, ctx, client, Method.Pause, new PauseRequest { QuiesceNet = quiesceNet.Value }, null);
            return 0;
        });
    }

    private static int UnpauseSubcommand(CancellationToken ctx, string[] args, IoStream stderr)
    {
        FlagSet fs = NewImageFlagSet("unpause", stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, "unpause", $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        return WithClient(ctx, target, stderr, "unpause", client =>
        {
            Call(target, ctx, client, Method.Unpause, null, null);
            return 0;
        });
    }

    // ------------------------------------------------------------ update.go

    private static Command UpdateCommand() => new(
        "update",
        [],
        "Update live resource limits, NAT settings, or mutable tunables of a running sandbox.",
        ["rungvx update -S <socket>|-n <name> [-m SIZE] [--cpus N] [--cpu-quota USEC] [--cpu-period USEC] [--pids-limit N] [--isolate-lan=BOOL] [--net-tx-bps BPS] [--net-rx-bps BPS] [--tune KEY=VAL]..."],
        (ctx, args, s) => UpdateSubcommand(ctx, args, s.Stdout, s.Stderr));

    internal static (Uint64Value Tx, Uint64Value Rx) RegisterNetworkBandwidthFlags(FlagSet fs) => (
        fs.Uint64("net-tx-bps", 0, "NAT bandwidth from guest to host in bits per second (0 for unlimited)"),
        fs.Uint64("net-rx-bps", 0, "NAT bandwidth from host to guest in bits per second (0 for unlimited)"));

    private static int UpdateSubcommand(CancellationToken ctx, string[] args, IoStream stdout, IoStream stderr)
    {
        const string cmdName = "update";
        FlagSet fs = NewImageFlagSet(cmdName, stderr);
        ControlTargetFlags target = AddControlFlags(fs, 10 * Second);
        var memory = new StringValue();
        fs.StringVar(memory, "m", "", "Memory limit (e.g. 512m, 2g, or 0 for unlimited)");
        fs.StringVar(memory, "memory", "", "Memory limit (e.g. 512m, 2g, or 0 for unlimited)");
        BoolValue forceMemory = fs.Bool("force-memory", false, "Allow lowering -m below current sandbox memory usage");
        StringValue cpus = fs.String("cpus", "", "CPU bandwidth quota (e.g. 0.5, 2.0, or 0 for unlimited)");
        Int64Value cpuPeriod = fs.Int64("cpu-period", 0, "CFS CPU bandwidth period in microseconds (1000..1000000)");
        StringValue cpuQuotaStr = fs.String("cpu-quota", "", "CFS CPU quota per period in microseconds (-1 or max for unlimited)");
        StringValue pidsLimit = fs.String("pids-limit", "", "Maximum guest processes/tasks (0 or -1 for unlimited)");
        BoolValue isolateLAN = fs.Bool("isolate-lan", false, "Block RFC1918 and loopback LAN destinations in NAT mode");
        (Uint64Value netTX, Uint64Value netRX) = RegisterNetworkBandwidthFlags(fs);
        var tunePairs = new ListFlag();
        fs.Var(tunePairs, "tune", "Update a mutable host-side tunable (KEY=VALUE, repeatable)");
        StringValue format = AddFormatFlag(fs, "Format applied snapshot using table, json, or a Go template");
        if (ParseImageFlags(fs, args, out int code))
        {
            return code;
        }
        if (fs.NArg() > 0)
        {
            return ControlUsageError(stderr, cmdName, $"unexpected argument {GoText.Quote(fs.Arg(0))}");
        }
        var req = new ResourceUpdateRequest { ForceMemory = forceMemory.Value };
        bool changed = false;
        if (FlagVisited(fs, "m") || FlagVisited(fs, "memory"))
        {
            try
            {
                req.MemoryBytes = GvxSdk.ParseMemory(memory.Value);
            }
            catch (GvxException e)
            {
                return ControlUsageError(stderr, cmdName, "-m: " + e.Message);
            }
            changed = true;
        }
        bool hasCPUs = FlagVisited(fs, "cpus");
        bool hasQuota = FlagVisited(fs, "cpu-quota");
        bool hasPeriod = FlagVisited(fs, "cpu-period");
        if (hasCPUs && (hasQuota || hasPeriod))
        {
            return ControlUsageError(stderr, cmdName, "--cpus cannot be combined with --cpu-quota or --cpu-period");
        }
        if (hasCPUs)
        {
            try
            {
                req.CPUMillis = GvxSdk.ParseCPUs(cpus.Value, Environment.ProcessorCount);
            }
            catch (GvxException e)
            {
                return ControlUsageError(stderr, cmdName, "--cpus: " + e.Message);
            }
            changed = true;
        }
        if (hasPeriod)
        {
            if (cpuPeriod.Value is < 1000 or > 1_000_000)
            {
                return ControlUsageError(stderr, cmdName, "--cpu-period must be between 1000 and 1000000 microseconds");
            }
            req.CPUPeriodUSec = cpuPeriod.Value;
            changed = true;
        }
        if (hasQuota)
        {
            string qRaw = GoText.TrimSpace(cpuQuotaStr.Value).ToLowerInvariant();
            long q = 0;
            if (qRaw is not "max" and not "-1" and not "0")
            {
                if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(qRaw), 10, out long parsed) || parsed < 1000)
                {
                    return ControlUsageError(stderr, cmdName, "--cpu-quota must be >= 1000, -1, or max");
                }
                q = parsed;
            }
            req.CPUQuotaUSec = q;
            changed = true;
        }
        if (FlagVisited(fs, "pids-limit"))
        {
            string raw = GoText.TrimSpace(pidsLimit.Value).ToLowerInvariant();
            long limit = 0;
            if (raw is not "max" and not "-1" and not "0")
            {
                if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(raw), 10, out long parsed) || parsed < 0)
                {
                    return ControlUsageError(stderr, cmdName, "--pids-limit must be >= 0, -1, or max");
                }
                limit = parsed;
            }
            req.PidsLimit = limit;
            changed = true;
        }
        if (FlagVisited(fs, "isolate-lan"))
        {
            req.IsolateLAN = isolateLAN.Value;
            changed = true;
        }
        if (FlagVisited(fs, "net-tx-bps"))
        {
            req.NetTXBPS = netTX.Value;
            changed = true;
        }
        if (FlagVisited(fs, "net-rx-bps"))
        {
            req.NetRXBPS = netRX.Value;
            changed = true;
        }
        if (tunePairs.Items.Count > 0)
        {
            req.Tuning = [];
            foreach (string pair in tunePairs.Items)
            {
                int eq = pair.IndexOf('=');
                if (eq < 0 || GoText.TrimSpace(pair[..eq]).Length == 0)
                {
                    return ControlUsageError(stderr, cmdName, $"--tune {GoText.Quote(pair)}: want KEY=VALUE");
                }
                req.Tuning[GoText.TrimSpace(pair[..eq])] = GoText.TrimSpace(pair[(eq + 1)..]);
            }
            changed = true;
        }
        if (!changed)
        {
            return ControlUsageError(stderr, cmdName, "specify at least one setting to update");
        }
        return WithClient(ctx, target, stderr, cmdName, client =>
        {
            var snap = new ResourceSnapshot();
            Call(target, ctx, client, Method.ResourceUpdate, req, snap);
            if (GoText.TrimSpace(format.Value).Length == 0)
            {
                return 0;
            }
            string? usageErr = RenderSingleFormat(stdout, format.Value, snap, w =>
            {
                var tw = new TabWriter(16, 2, (byte)' ');
                tw.Write($"Memory Limit:\t{FormatLimitBytes(snap.MemoryBytes)}\n");
                tw.Write($"CPU Quota:\t{snap.CPUQuotaUSec} us / {snap.CPUPeriodUSec} us ({snap.CPUMillis} mCPU, {snap.GuestCPUs} guest CPUs)\n");
                tw.Write($"PIDs Limit:\t{snap.PidsLimit}\n");
                tw.Write($"Isolate LAN:\t{GoBool(snap.IsolateLAN)}\n");
                if (client.HasFeature(ControlProtocol.FeatureNetQoS))
                {
                    tw.Write($"Network TX:\t{FormatBandwidth(snap.NetTXBPS)}\n");
                    tw.Write($"Network RX:\t{FormatBandwidth(snap.NetRXBPS)}\n");
                }
                Fprintf(w, tw.Flush());
            });
            return usageErr is not null ? ControlUsageError(stderr, cmdName, usageErr) : 0;
        });
    }
}
