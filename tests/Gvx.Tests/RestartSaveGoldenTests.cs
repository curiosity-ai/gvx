// Differential tests of checkpoints that hold syscall restart blocks, against
// oracle/syscallsgolden/restart_save_golden_test.go (tests/golden/restartsave).

using System.Globalization;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.State;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using MemutilPkg = Gvx.Memutil.Memutil;
using SmCpuid = Gvx.Sentry.StateModel.Cpuid;
using SmKernel = Gvx.Sentry.StateModel.Sentry.Kernel;
using StateT = Gvx.State.State;
using SyscallsLinux = Gvx.Sentry.Syscalls.Linux.Linux;

namespace Gvx.Tests;

/// <summary>Save and restore of the restartsave scenarios (Go: rsSave, rsRestore).</summary>
internal sealed partial class SyscallsTestFixture
{
    /// <summary>The operations of each scenario before the save (Go rsScenarios).</summary>
    public static string[] RestartSaveScript(string name) => name switch
    {
        "restart" =>
        [
            "sys 1 22 0x10006000", "sys 1 57", "sys 1 57", "sys 1 57", "sys 1 57", "sys 1 57",
            "u64 2 0x10003100 5 0", "sys 2 35 0x10003100 0x10003200",
            "u32 3 0x10005000 7", "u64 3 0x10005100 3 0", "sys 3 202 0x10005000 128 7 0x10005100 0 0",
            "u64 4 0x10007000 0x100000003", "sys 4 7 0x10007000 1 4000",
            "u64 5 0x10003100 6 0", "sys 5 35 0x10003100 0", "sys 1 62 5 19",
            "u64 6 0x10003100 7 0", "sys 6 230 7 0 0x10003100 0x10003200",
            "sleep 1000000000",
        ],
        "restartcpu" =>
        [
            "sys 1 57", "sys 1 57", "sys 1 57",
            "u64 2 0x10003100 5 0", "sys 2 230 2 0 0x10003100 0x10003200",
            "u64 3 0x10003100 6 0", "sys 3 230 -38 0 0x10003100 0x10003200",
            "u64 4 0x10003100 7 0", "sys 4 230 -19 0 0x10003100 0x10003200",
            "sleep 1000000000",
        ],
        _ => throw new ArgumentException(name),
    };

    /// <summary>
    /// Prints and runs one line (Go: rsOp): "sleep ns" advances the
    /// scheduler and prints the returns, "regs tid" prints rax, orig_rax,
    /// and rip of a running task; other lines are those of Op.
    /// </summary>
    public void RestartSaveOp(string line)
    {
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        switch (fs[0])
        {
            case "sleep":
                Out.Add("> " + line);
                Sched!.Sleep(long.Parse(fs[1], CultureInfo.InvariantCulture), Quiesce);
                Returns();
                break;
            case "regs":
            {
                Out.Add("> " + line);
                ulong rax = 0, orig = 0, rip = 0;
                Run(int.Parse(fs[1], CultureInfo.InvariantCulture), t =>
                {
                    var regs = ((Amd64Context)t.Arch()).Regs;
                    (rax, orig, rip) = (regs.Rax, regs.Orig_rax, regs.Rip);
                });
                Out.Add(string.Create(CultureInfo.InvariantCulture, $"rax={X(rax)} orig_rax={X(orig)} rip={X(rip)}"));
                break;
            }
            default:
                Op(line);
                break;
        }
    }

    /// <summary>Builds the fixture of a scenario and runs its script; dispose the scope after use.</summary>
    public static SyscallsTestFixture BuildRestartSave(string name, out IDisposable randomScope)
    {
        randomScope = Rand.UseLocalReader(new KernelSaveScenario.ZeroStream());
        var f = new SyscallsTestFixture { Sched = new KernelFakeScheduler(), FeatureSet = ProcfsScenario.FeatureSet() };
        f.Init();
        foreach (string line in RestartSaveScript(name))
        {
            f.RestartSaveOp(line);
        }
        f.Quiesce();
        return f;
    }

    /// <summary>Pauses the kernel and returns its SaveTo output.</summary>
    public byte[] Save(bool graphEngine)
    {
        K.Pause();
        try
        {
            var w = new MemoryStream();
            K.SaveTo(K.SupervisorContext(), w, graphEngine);
            return w.ToArray();
        }
        finally
        {
            K.Unpause();
        }
    }

    /// <summary>
    /// Loads state into a fresh kernel with Kernel.LoadFrom on the
    /// scheduler of from (Go: rsRestore). The restored tasks do not run
    /// until K.Start.
    /// </summary>
    public static SyscallsTestFixture Restore(byte[] state, KernelFakeScheduler sched)
    {
        var f = new SyscallsTestFixture { Sched = sched };
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        MemutilPkg.CreateMemFD("syscalls-golden-restore", 0, out long memfd);
        if (MemoryFile.NewMemoryFile(memfd, new MemoryFileOpts { Accounting = MemoryLocked.NewMemoryLocked() }, out var mf) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile failed");
        }
        f.K = new KernelT(f.Plat);
        // Go's CPU meters and budgets read the bubble's clock.
        f.K.BandwidthClock = BandwidthClock.FromScheduler(() => sched.Now, sched);
        SyscallsLinux.Bind();
        TestSyscallRouter.Use(f.K, SyscallsLinux.AMD64);
        f.K.SetMemoryFile(mf!);
        f.K.LoadFrom(f.K.SupervisorContext(), new MemoryStream(state), new BubbleClocks(sched), sched);
        return f;
    }
}

[Collection(StraceCollection.Name)]
public sealed class RestartSaveGoldenTests : IDisposable
{
    // The checkpoints hold the recording host's floating point state.
    private readonly FpuHostPin _fpu = FpuHostPin.Recorded("restartsave");

    public void Dispose() => _fpu.Dispose();

    public static readonly TheoryData<string> Scenarios = ["restart", "restartcpu"];

    private static bool Supported() => KernelSaveScenario.Supported();

    /// <summary>The state model holds every field Go saves, restart blocks included.</summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void ModelRoundTrip(string name)
    {
        byte[] golden = Golden.Bytes("restartsave", name + ".state");
        var r = new MemoryStream(golden);
        var fs = new SmCpuid.FeatureSet();
        StateT.Load(r, fs);
        var k = new SmKernel.Kernel();
        StateT.Load(r, k);
        var w = new MemoryStream();
        StateT.SaveLegacy(w, fs);
        StateT.SaveLegacy(w, k);
        r.CopyTo(w);
        KernelSaveGoldenTests.AssertCanon(StateCanon.KernelText(new MemoryStream(golden)), StateCanon.KernelText(new MemoryStream(w.ToArray())));
    }

    /// <summary>The C# fixture, saved with the wire engine, encodes the graph of Go's save.</summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void SaveMatchesGo(string name)
    {
        if (!Supported())
        {
            return;
        }
        byte[] golden = Golden.Bytes("restartsave", name + ".state");
        byte[] saved = Save(name, graphEngine: false);
        KernelSaveGoldenTests.AssertCanon(Canon(golden), Canon(saved));
    }

    /// <summary>The graph engine saves the same graph (see KernelSaveGoldenTests.GraphEngineSaveLoads).</summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void GraphEngineSaveLoads(string name)
    {
        if (!Supported())
        {
            return;
        }
        byte[] golden = Golden.Bytes("restartsave", name + ".state");
        byte[] saved = Save(name, graphEngine: true);
        var r = new MemoryStream(saved);
        var fs = new SmCpuid.FeatureSet();
        StateT.Load(r, fs);
        var k = new SmKernel.Kernel();
        StateT.Load(r, k);
        var w = new MemoryStream();
        StateT.SaveLegacy(w, fs);
        StateT.SaveLegacy(w, k);
        var rest = new MemoryStream();
        r.CopyTo(rest);
        KernelSaveGoldenTests.AssertCanon(
            Canon(KernelSaveGoldenTests.ThroughGraph(golden)),
            Canon([.. w.ToArray(), .. KernelSaveGoldenTests.LegacyTail(rest.ToArray())]));
    }

    /// <summary>The C# kernel loads Go's checkpoint and saves what Go's load-then-save gives.</summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void LoadResaveMatchesGo(string name)
    {
        if (!Supported())
        {
            return;
        }
        byte[] golden = Golden.Bytes("restartsave", name + ".state");
        byte[] want = Golden.Bytes("restartsave", name + ".reload.state");
        // Go restores at the time of the save, on the bubble's clock.
        SyscallsTestFixture orig = SyscallsTestFixture.BuildRestartSave(name, out IDisposable scope);
        using (scope)
        {
            SyscallsTestFixture f = SyscallsTestFixture.Restore(golden, orig.Sched!);
            KernelSaveGoldenTests.AssertCanon(Canon(want), Canon(f.Save(graphEngine: false)));
        }
    }

    /// <summary>
    /// The tasks of Go's checkpoint, restored and started, restart their
    /// syscalls through the restored blocks as Go's do (restore.txt).
    /// </summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void RestoredTasksMatchGo(string name)
    {
        if (!Supported())
        {
            return;
        }
        SyscallsTestFixture orig = SyscallsTestFixture.BuildRestartSave(name, out IDisposable scope);
        using (scope)
        {
            Replay(SyscallsTestFixture.Restore(Golden.Bytes("restartsave", name + ".state"), orig.Sched!), name);
        }
    }

    /// <summary>A C# checkpoint of the scenario restores into the C# kernel, whose tasks run as Go's do.</summary>
    [Theory]
    [MemberData(nameof(Scenarios))]
    public void CSharpCheckpointRestores(string name)
    {
        if (!Supported())
        {
            return;
        }
        SyscallsTestFixture orig = SyscallsTestFixture.BuildRestartSave(name, out IDisposable scope);
        using (scope)
        {
            byte[] state = orig.Save(graphEngine: true);
            Replay(SyscallsTestFixture.Restore(state, orig.Sched!), name);
        }
    }

    private static string Canon(byte[] state) =>
        StateCanon.KernelText(new MemoryStream(state), KernelSaveGoldenTests.ProcessGlobals);

    private static byte[] Save(string name, bool graphEngine)
    {
        SyscallsTestFixture f = SyscallsTestFixture.BuildRestartSave(name, out IDisposable scope);
        using (scope)
        {
            return f.Save(graphEngine);
        }
    }

    // Starts the restored kernel and replays the golden lines of restore.txt,
    // waiting for the returns each line shows.
    private static void Replay(SyscallsTestFixture f, string name)
    {
        string[] golden = Golden.Lines("restartsave", name + ".restore.txt");
        Assert.Null(f.K.Start());
        int i = 0;
        while (i < golden.Length)
        {
            string line = golden[i];
            Assert.True(line.StartsWith("> ", StringComparison.Ordinal), $"line {i + 1}: C# printed nothing for golden line \"{line}\"");
            int first = f.Out.Count;
            int rets = 0;
            while (i + 1 + rets < golden.Length && golden[i + 1 + rets].StartsWith("= ", StringComparison.Ordinal))
            {
                rets++;
            }
            f.ExpectedReturns = rets;
            f.RestartSaveOp(line[2..]);
            for (int j = first; j < f.Out.Count; j++, i++)
            {
                Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                Assert.Equal(golden[i], f.Out[j]);
            }
        }
        Assert.Equal(golden.Length, f.Out.Count);
    }
}
