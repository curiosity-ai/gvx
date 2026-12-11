// Replays tests/golden/strace (oracle/golden_strace.go): the strace format
// table of both architectures, and scripts that drive real syscalls through
// the strace hooks (oracle/syscallsgolden/strace_golden_test.go).

using System.Globalization;
using Google.Protobuf;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Strace;
using StraceEv = Gvx.Sentry.Strace.Proto.Strace;
using StracePkg = Gvx.Sentry.Strace.Strace;

namespace Gvx.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class StraceCollection
{
    public const string Name = "strace";
}

[Collection(StraceCollection.Name)]
public sealed class StraceGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void TableMatchesGo()
    {
        var outp = new List<string>();
        foreach (var (a, name) in new[] { (Gvx.Sentry.Arch.Arch.AMD64, "amd64"), (Gvx.Sentry.Arch.Arch.ARM64, "arm64") })
        {
            Assert.True(StracePkg.Lookup(OS.Linux, a, out var m));
            outp.Add("table " + name);
            foreach (var (n, info) in m!.Entries.OrderBy(kv => kv.Key))
            {
                outp.Add(string.Create(CultureInfo.InvariantCulture,
                    $"{n} {info.Name} [{string.Join(' ', info.Format.Select(f => ((int)f).ToString(CultureInfo.InvariantCulture)))}]"));
            }
        }
        Assert.Equal(Golden.Lines("strace", "table.txt"), outp);
    }

    /// <summary>
    /// With strace and seccheck off, the kernel's syscall dispatch adds no
    /// allocation to getpid (BenchmarkStrace/SyscallEntryDisabled).
    /// </summary>
    [Fact]
    public void DisabledSyscallEntryDoesNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new SyscallsTestFixture();
        f.Init();
        try
        {
            long n = -1;
            f.Run(1, t =>
            {
                var args = default(Gvx.Sentry.Arch.SyscallArguments);
                t.ExecuteSyscall(39, args, out _, out _);
                n = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        t.ExecuteSyscall(39, args, out _, out _);
                    }
                });
            });
            Assert.Equal(0, n);
        }
        finally
        {
            f.Close();
        }
    }

    // Collects task log lines and strace events while a script runs.
    private static readonly Lock s_mu = new();
    private static List<string>? s_capture;

    private static void Add(string s)
    {
        lock (s_mu)
        {
            s_capture?.Add(s);
        }
    }

    private static List<string> Take()
    {
        lock (s_mu)
        {
            var l = s_capture!;
            s_capture = [];
            return l;
        }
    }

    private sealed class LogCapture : IEmitter
    {
        public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
        {
            if (message.StartsWith('['))
            {
                Add("L " + message);
            }
        }
    }

    // Hangs up once closed, so the event channel drops it on the next
    // message and other tests see no emitters.
    private sealed class EventCapture : Gvx.Eventchannel.IEmitter
    {
        public volatile bool Closed;

        public GoError? Emit(IMessage msg, out bool hangup)
        {
            hangup = Closed;
            if (Closed)
            {
                return null;
            }
            if (msg is StraceEv ev)
            {
                Add(EventText(ev));
            }
            return null;
        }

        public GoError? Close() => null;
    }

    // The oracle's straceEventText.
    private static string EventText(StraceEv ev)
    {
        string head = string.Create(CultureInfo.InvariantCulture,
            $"{GoText.Quote(ev.Process)} {GoText.Quote(ev.Function)} {ev.Tid} [{string.Join(' ', ev.Args.Select(GoText.Quote))}]");
        return ev.InfoCase switch
        {
            StraceEv.InfoOneofCase.Enter => "E enter " + head,
            StraceEv.InfoOneofCase.Exit => string.Create(CultureInfo.InvariantCulture,
                $"E exit {head} ret={GoText.Quote(ev.Exit.Return)} elapsed={ev.Exit.ElapsedNs} err={GoText.Quote(ev.Exit.Error)} errno={ev.Exit.ErrNo}"),
            _ => "E unknown " + head,
        };
    }

    // The oracle's straceOp.
    private static bool StraceOp(SyscallsTestFixture f, string line)
    {
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        switch (fs[0])
        {
            case "strace":
                {
                    var sink = fs[1] == "event" ? SinkType.SinkTypeEvent : SinkType.SinkTypeLog;
                    switch (fs[2])
                    {
                        case "all":
                            StracePkg.EnableAll(sink);
                            break;
                        case "off":
                            StracePkg.Disable(sink);
                            break;
                        default:
                            if (StracePkg.Enable(fs[2].Split(','), sink) is { } err)
                            {
                                f.Out.Add("err " + err);
                            }
                            break;
                    }
                    return true;
                }
            case "logsize":
                StracePkg.LogMaximumSize = ulong.Parse(fs[1], CultureInfo.InvariantCulture);
                return true;
            case "eventsize":
                StracePkg.EventMaximumSize = ulong.Parse(fs[1], CultureInfo.InvariantCulture);
                return true;
            case "appdata":
                StracePkg.LogAppDataAllowed = fs[1] == "1";
                return true;
            case "name":
                f.Run(int.Parse(fs[1], CultureInfo.InvariantCulture), t => t.SetName(fs[2]));
                return true;
            default:
                return false;
        }
    }

    public static TheoryData<string> Scripts()
    {
        var data = new TheoryData<string>();
        foreach (string line in Golden.Lines("strace", "strace.txt"))
        {
            if (line.StartsWith("# ", StringComparison.Ordinal))
            {
                data.Add(line[2..]);
            }
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(Scripts))]
    public void ScriptMatchesGo(string name)
    {
        if (!Supported())
        {
            return;
        }
        string[] all = Golden.Lines("strace", "strace.txt");
        int start = Array.IndexOf(all, "# " + name) + 1;
        int end = start;
        while (end < all.Length && !all[end].StartsWith("# ", StringComparison.Ordinal))
        {
            end++;
        }
        var golden = all[start..end];

        var oldTarget = Log.Current.Emitter;
        var f = new SyscallsTestFixture { Sched = new KernelFakeScheduler() };
        f.Init();
        lock (s_mu)
        {
            s_capture = [];
        }
        var events = new EventCapture();
        Gvx.Eventchannel.Eventchannel.AddEmitter(events);
        Log.SetTarget(new LogCapture());
        StracePkg.ClockOverride = () => 0;
        StracePkg.UtcOverride = true;
        StracePkg.Initialize();
        try
        {
            int i = 0;
            while (i < golden.Length)
            {
                string line = golden[i];
                Assert.True(line.StartsWith("> ", StringComparison.Ordinal), $"{name} line {start + i + 1}: C# printed nothing for golden line \"{line}\"");
                int first = f.Out.Count;
                int rets = 0;
                while (i + 1 + rets < golden.Length && golden[i + 1 + rets].StartsWith("= ", StringComparison.Ordinal))
                {
                    rets++;
                }
                f.ExpectedReturns = rets;
                if (StraceOp(f, line[2..]))
                {
                    f.Out.Insert(first, line);
                }
                else
                {
                    f.Op(line[2..]);
                }
                foreach (string l in Take())
                {
                    f.Out.Add(l);
                }
                for (int j = first; j < f.Out.Count; j++, i++)
                {
                    Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                    Assert.Equal(golden[i], f.Out[j]);
                }
            }
        }
        finally
        {
            StracePkg.Disable(SinkType.SinkTypeLog | SinkType.SinkTypeEvent);
            StracePkg.LogMaximumSize = StracePkg.DefaultLogMaximumSize;
            StracePkg.EventMaximumSize = 0;
            StracePkg.LogAppDataAllowed = true;
            StracePkg.ClockOverride = null;
            StracePkg.UtcOverride = false;
            Log.SetTarget(oldTarget);
            events.Closed = true;
            Gvx.Eventchannel.Eventchannel.Emit(new StraceEv());
            lock (s_mu)
            {
                s_capture = null;
            }
            f.Close();
        }
    }
}
