// Replays tests/golden/kernfeat (oracle/syscallsgolden/kernfeat_golden_test.go):
// vsyscall emulation, the kcov state machine, mount promises, seccomp without
// user notification, and the pidfd, seccomp, and cgroup fields of procfs.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using EventchannelPkg = Gvx.Eventchannel.Eventchannel;
using EventEmitter = Gvx.Eventchannel.IEmitter;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Google.Protobuf;
using KcovT = Gvx.Sentry.Kernel.Kcov;
using KTask = Gvx.Sentry.Kernel.Task;
using MountPromiseBlockEvent = Gvx.Sentry.Vfs.Proto.SentryMountPromiseBlockEvent;

namespace Gvx.Tests;

/// <summary>
/// Records mount promise block events (Go: kfEmitter). Each test adds its
/// own and hangs it up at the end, because other tests check that no
/// emitter is configured.
/// </summary>
internal sealed class KernfeatEmitter : EventEmitter
{
    public static KernfeatEmitter? Current;

    public volatile bool Closed;

    public readonly System.Collections.Concurrent.BlockingCollection<string> Events = [];

    public GoError? Emit(IMessage msg, out bool hangup)
    {
        hangup = Closed;
        if (!Closed && msg is MountPromiseBlockEvent m)
        {
            Events.Add(m.Path);
        }
        return null;
    }

    public GoError? Close() => null;
}

internal sealed partial class SyscallsTestFixture
{
    private readonly Dictionary<string, KcovT> _kcovs = [];

    /// <summary>Runs one kernfeat line, or a fixture line (Go: kfState.op).</summary>
    public void KfOp(string line)
    {
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var ci = CultureInfo.InvariantCulture;
        switch (fs[0])
        {
            case "vsys":
                {
                    Out.Add("> " + line);
                    int tid = (int)N(fs[1]);
                    ulong sp0 = 0;
                    Run(tid, t =>
                    {
                        ulong sp = t.Arch().Stack() - 8;
                        if (fs.Length > 5 && fs[5] == "badsp")
                        {
                            sp = 8;
                        }
                        else
                        {
                            CopyOut(tid, sp, [0x00, 0x01, 0x40, 0, 0, 0, 0, 0]);
                        }
                        t.Arch().SetStack(sp);
                        sp0 = sp;
                    });
                    var c = Plat.Ctx(Task(tid))!;
                    c.QueueFault(N(fs[2]), N(fs[3]), N(fs[4]));
                    Quiesce();
                    if (c.TakeRet(out ulong r))
                    {
                        Out.Add((long)r > 1 << 20
                            ? string.Create(ci, $"= {tid} large")
                            : string.Create(ci, $"= {tid} {(long)r}"));
                    }
                    KTask? kt = K.TaskSet()!.Root.TaskWithID(tid);
                    if (kt is null || kt.ExitState() != Gvx.Sentry.Kernel.TaskExitState.TaskExitNone)
                    {
                        Out.Add("exited");
                        return;
                    }
                    Run(tid, t => Out.Add(string.Create(ci, $"ip={X(t.Arch().IP())} dsp={(long)(t.Arch().Stack() - sp0)}")));
                    break;
                }
            case "kcov":
                {
                    Out.Add("> " + line);
                    int tid = (int)N(fs[1]);
                    string name = fs[3];
                    Errno err = Errno.NOERRNO;
                    Run(tid, t =>
                    {
                        _kcovs.TryGetValue(name, out KcovT? kc);
                        switch (fs[2])
                        {
                            case "new":
                                _kcovs[name] = t.Kernel().NewKcov();
                                break;
                            case "init":
                                err = kc!.InitTrace(N(fs[4]));
                                break;
                            case "mmap":
                                {
                                    var opts = new MMapOpts
                                    {
                                        Length = N(fs[4]),
                                        Offset = N(fs[5]),
                                        Addr = new Addr(0x20000000),
                                        Fixed = true,
                                        Unmap = true,
                                        Perms = AccessType.ReadWrite,
                                        MaxPerms = AccessType.AnyAccess,
                                    };
                                    err = kc!.ConfigureMMap(t, opts);
                                    if (err != Errno.NOERRNO)
                                    {
                                        return;
                                    }
                                    err = t.MemoryManager()!.MMap(t, opts, out _);
                                    opts.MappingIdentity?.DecRef(t);
                                    break;
                                }
                            case "enable":
                                err = kc!.EnableTrace(t, (byte)N(fs[4]));
                                break;
                            case "disable":
                                err = kc!.DisableTrace(t);
                                break;
                            case "clear":
                                kc!.Clear(t);
                                break;
                            default:
                                throw new InvalidOperationException($"bad kcov op {line}");
                        }
                    });
                    Out.Add(string.Create(ci, $"err {KTask.ExtractErrno(err)}"));
                    break;
                }
            case "promise":
                {
                    Out.Add("> " + line);
                    int tid = (int)N(fs[1]);
                    Run(tid, t =>
                    {
                        VirtualDentry root = t.FSContext().RootDirectory();
                        try
                        {
                            var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(fs[2])) };
                            Errno err = t.Kernel().VFS().GetDentryAt(t, t.Credentials(), ref pop, new GetDentryOptions(), out VirtualDentry vd);
                            if (err != Errno.NOERRNO)
                            {
                                Out.Add(string.Create(ci, $"err {KTask.ExtractErrno(err)}"));
                                return;
                            }
                            // The promise keeps vd's reference, as its owner would.
                            try
                            {
                                t.Kernel().VFS().RegisterMountPromise(vd, new MountPromiseOptions
                                {
                                    Timeout = (long)N(fs[3]) * 1_000_000,
                                    TimeoutAction = (MountPromiseTimeoutAction)N(fs[4]),
                                });
                            }
                            catch (InvalidOperationException e)
                            {
                                vd.DecRef(t);
                                Out.Add("error " + e.Message.Replace(vd.ToString()!, "VD", StringComparison.Ordinal));
                                return;
                            }
                            Out.Add("ok");
                        }
                        finally
                        {
                            root.DecRef(t);
                        }
                    });
                    break;
                }
            case "sysq":
                {
                    Out.Add("> " + line);
                    var args = new ulong[fs.Length - 3];
                    for (int i = 3; i < fs.Length; i++)
                    {
                        args[i - 3] = N(fs[i]);
                    }
                    Syscall((int)N(fs[1]), N(fs[2]), args);
                    break;
                }
            case "waitevent":
                {
                    Out.Add("> " + line);
                    if (!KernfeatEmitter.Current!.Events.TryTake(out string? p, TimeSpan.FromSeconds(20)))
                    {
                        throw new InvalidOperationException("no mount promise event");
                    }
                    Out.Add("event " + GoText.Quote(p));
                    break;
                }
            case "lines":
                {
                    Out.Add("> " + line);
                    int tid = (int)N(fs[1]);
                    PrintLines(tid, N(fs[2]), (int)Math.Max(0, _lastRet.GetValueOrDefault(tid)), fs.Length > 3 ? fs[3] : null);
                    break;
                }
            case "rdlines":
                {
                    // Reads without printing the count, which may follow the
                    // host (VmRSS in status).
                    Out.Add("> " + line);
                    int tid = (int)N(fs[1]);
                    if (ReadNoCount(tid, N(fs[2]), N(fs[3]), line) is { } n)
                    {
                        PrintLines(tid, N(fs[3]), n, fs.Length > 4 ? fs[4] : null);
                    }
                    break;
                }
            case "enable" when fs[1] == "devpts":
                Out.Add("> " + line);
                K.VFS().MustRegisterFilesystemType(Gvx.Sentry.Fsimpl.Devpts.Devpts.Name, new Gvx.Sentry.Fsimpl.Devpts.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
                break;
            case "rdfields":
                {
                    // Prints fields first to last (1-based) of the first line,
                    // as /proc/[pid]/stat's times follow the host.
                    Out.Add("> " + line);
                    int tid = (int)N(fs[1]);
                    if (ReadNoCount(tid, N(fs[2]), N(fs[3]), line) is not { } n)
                    {
                        break;
                    }
                    var b = new byte[n];
                    if (Task(tid).MemoryManager()!.CopyIn(K.SupervisorContext(), new Addr(N(fs[3])), b, default, out _) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException($"CopyIn {fs[3]}");
                    }
                    string text = System.Text.Encoding.Latin1.GetString(b);
                    int nl = text.IndexOf('\n', StringComparison.Ordinal);
                    string first = nl < 0 ? text : text[..nl];
                    string[] fields = first.Split(' ');
                    Out.Add(GoText.Quote(string.Join(' ', fields[(int)(N(fs[4]) - 1)..(int)N(fs[5])])));
                    break;
                }
            default:
                Op(line);
                break;
        }
    }

    // Reads up to 4096 bytes of fd into addr without printing the count.
    // Returns the count, or null after printing an error.
    private int? ReadNoCount(int tid, ulong fd, ulong addr, string line)
    {
        var c = Plat.Ctx(Task(tid))!;
        Syscall(tid, 0, [fd, addr, 4096]);
        Quiesce();
        var deadline = DateTime.UtcNow.AddSeconds(20);
        ulong r;
        while (!c.TakeRet(out r))
        {
            if (DateTime.UtcNow > deadline)
            {
                throw new InvalidOperationException($"no return for {line}");
            }
            Thread.Sleep(2);
        }
        if ((long)r < 0)
        {
            Out.Add(string.Create(CultureInfo.InvariantCulture, $"err {-(long)r}"));
            return null;
        }
        return (int)r;
    }

    // Prints the n bytes at addr of tid as quoted lines, only those that
    // contain filter if given (Go: kfState.printLines).
    private void PrintLines(int tid, ulong addr, int n, string? filter)
    {
        var b = new byte[n];
        if (Task(tid).MemoryManager()!.CopyIn(K.SupervisorContext(), new Addr(addr), b, default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"CopyIn {addr:x}");
        }
        string s = System.Text.Encoding.Latin1.GetString(b);
        int at = 0;
        while (at < s.Length)
        {
            int nl = s.IndexOf('\n', at);
            int end = nl < 0 ? s.Length : nl + 1;
            string l = s[at..end];
            at = end;
            if (filter is not null && !l.Contains(filter, StringComparison.Ordinal))
            {
                continue;
            }
            Out.Add(GoText.Quote(l));
        }
    }
}

// Joins the kernel fixture collection: its tests check that no event
// emitter is configured, and these add one.
[Collection(KernelFixtureCollection.Name)]
public sealed class KernfeatGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    public static TheoryData<string> Scripts()
    {
        var data = new TheoryData<string>();
        foreach (string line in Golden.Lines("kernfeat", "kernfeat.txt"))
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
        string[] all = Golden.Lines("kernfeat", "kernfeat.txt");
        int start = Array.IndexOf(all, "# " + name) + 1;
        int end = start;
        while (end < all.Length && !all[end].StartsWith("# ", StringComparison.Ordinal))
        {
            end++;
        }
        var events = new KernfeatEmitter();
        KernfeatEmitter.Current = events;
        EventchannelPkg.AddEmitter(events);
        var f = new SyscallsTestFixture();
        f.Init();
        try
        {
            string[] golden = all[start..end];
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
                f.KfOp(line[2..]);
                for (int j = first; j < f.Out.Count; j++, i++)
                {
                    Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                    Assert.Equal(golden[i], f.Out[j]);
                }
            }
        }
        finally
        {
            f.Close();
            // Hang up: the next emit removes the emitter.
            events.Closed = true;
            EventchannelPkg.Emit(new MountPromiseBlockEvent());
        }
    }
}
