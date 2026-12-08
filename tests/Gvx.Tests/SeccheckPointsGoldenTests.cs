// Replays tests/golden/seccheckpoints (oracle/golden_seccheckpoints.go):
// real syscalls with seccheck points enabled, recorded by a sink that prints
// the deterministic proto encoding of every call
// (oracle/syscallsgolden/seccheck_points_golden_test.go).

using System.Globalization;
using Google.Protobuf;
using Gvx.Errors;
using Gvx.Proto;
using Gvx.Sentry.Seccheck;
using Gvx.Sentry.Seccheck.Points.Proto;
using SeccheckPkg = Gvx.Sentry.Seccheck.Seccheck;
using PbSyscall = Gvx.Sentry.Seccheck.Points.Proto.Syscall;
using PbTaskExit = Gvx.Sentry.Seccheck.Points.Proto.TaskExit;

namespace Gvx.Tests;

[Collection(StraceCollection.Name)]
public sealed class SeccheckPointsGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    private static readonly Lock s_mu = new();
    private static readonly List<string> s_lines = [];

    private static GoError? Record(string method, int typ, IMessage msg)
    {
        lock (s_mu)
        {
            s_lines.Add(string.Create(CultureInfo.InvariantCulture, $"P {method} {typ} {Convert.ToHexStringLower(msg.ToDeterministicByteArray())}"));
        }
        return null;
    }

    private static List<string> Take()
    {
        lock (s_mu)
        {
            var l = new List<string>(s_lines);
            s_lines.Clear();
            return l;
        }
    }

    // The oracle's pointsSink.
    private sealed class GoldenSink : SinkDefaults
    {
        public override string Name() => "golden";

        public override GoError? Clone(IContext? ctx, FieldSet fields, CloneInfo info) => Record("clone", 0, info);

        public override GoError? Execve(IContext? ctx, FieldSet fields, ExecveInfo info) => Record("execve", 0, info);

        public override GoError? ExitNotifyParent(IContext? ctx, FieldSet fields, ExitNotifyParentInfo info) => Record("exit_notify_parent", 0, info);

        public override GoError? TaskExit(IContext? ctx, FieldSet fields, PbTaskExit info) => Record("task_exit", 0, info);

        public override GoError? Mmap(IContext? ctx, FieldSet fields, MmapInfo info) => Record("mmap", 0, info);

        public override GoError? Syscall(IContext? ctx, FieldSet fields, ContextData? ctxData, MessageType msgType, IMessage msg) =>
            Record("syscall", (int)msgType, msg);

        public override GoError? RawSyscall(IContext? ctx, FieldSet fields, PbSyscall info) => Record("raw", 0, info);
    }

    // The oracle's pointsOp.
    private static bool PointsOp(string line)
    {
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fs[0] != "seccheck")
        {
            return false;
        }
        if (fs[1] == "off")
        {
            SeccheckPkg.Global.ClearSink();
            return true;
        }
        var reqs = new List<PointReq>();
        foreach (string s in fs[1..])
        {
            string spec = s;
            string[] local = [], ctx = [];
            int at = spec.IndexOf('@', StringComparison.Ordinal);
            if (at >= 0)
            {
                ctx = spec[(at + 1)..].Split(',');
                spec = spec[..at];
            }
            int colon = spec.IndexOf(':', StringComparison.Ordinal);
            if (colon >= 0)
            {
                local = spec[(colon + 1)..].Split(',');
                spec = spec[..colon];
            }
            var desc = SeccheckPkg.Points[spec];
            var fields = default(FieldSet);
            foreach (string name in local)
            {
                fields.Local.Add(desc.OptionalFields!.Single(f => f.Name == name).ID);
            }
            foreach (string name in ctx)
            {
                fields.Context.Add(desc.ContextFields!.Single(f => f.Name == name).ID);
            }
            reqs.Add(new PointReq(desc.ID, fields));
        }
        SeccheckPkg.Global.SetupExecveHashCache(512, reqs);
        SeccheckPkg.Global.AppendSink(new GoldenSink(), reqs);
        return true;
    }

    public static TheoryData<string> Scripts()
    {
        var data = new TheoryData<string>();
        foreach (string line in Golden.Lines("seccheckpoints", "points.txt"))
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
        Assert.True(SeccheckPkg.Initialize(false));
        string[] all = Golden.Lines("seccheckpoints", "points.txt");
        int start = Array.IndexOf(all, "# " + name) + 1;
        int end = start;
        while (end < all.Length && !all[end].StartsWith("# ", StringComparison.Ordinal))
        {
            end++;
        }
        var golden = all[start..end];
        var f = new SyscallsTestFixture { Sched = new KernelFakeScheduler() };
        f.Init();
        Take();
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
                if (PointsOp(line[2..]))
                {
                    f.Out.Add(line);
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
            SeccheckPkg.Global.ClearSink();
            f.Close();
        }
    }
}
