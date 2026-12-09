// Stress test of the shim's orphan reaper (src/Gvx.Shim/Containerd/Reaper.cs)
// against commands that wait for their own pids: ExecCommand used directly,
// go-runc's default monitor, and Reaper.Start. ReapOrphans runs in a loop
// meanwhile, as the shim's SIGCHLD loop does. Before ExecCmd.OwnsChild, the
// loop reaped commands outside Reaper.Start and their Wait failed with
// ECHILD ("no child processes").
//
// ReapOrphans steals the exits of children that System.Diagnostics.Process
// waits for, so the stress runs only in a child process of the test binary.

using System.Diagnostics;
using System.Threading.Channels;
using Gvx.Containerd;
using Gvx.Interop;
using Gvx.Shim.GoRunc;

namespace Gvx.Tests;

public sealed class ReaperStressTests
{
    private const string ChildEnv = "GVX_REAPER_STRESS_CHILD";

    private static bool InChild => Environment.GetEnvironmentVariable(ChildEnv) == "1";

    [Fact]
    public async Task StressInChildProcess()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the reaper runs on Linux");
        Assert.SkipWhen(InChild, "this is the child process");
        string dll = typeof(ReaperStressTests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var psi = new ProcessStartInfo(host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in (ReadOnlySpan<string>)[dll, "-class", typeof(ReaperStressTests).FullName!])
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment[ChildEnv] = "1";
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        using Process child = Process.Start(psi)!;
        Task<string> err = child.StandardError.ReadToEndAsync(timeout.Token);
        Task<string> output = child.StandardOutput.ReadToEndAsync(timeout.Token);
        try
        {
            await child.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            child.Kill(entireProcessTree: true);
            throw;
        }
        string text = await output + await err;
        // The child skips only this launcher.
        Assert.True(child.ExitCode == 0 && text.Contains("Errors: 0, Failed: 0, Skipped: 1,", StringComparison.Ordinal),
            $"reaper stress in the child exited {child.ExitCode}:\n{text}");
    }

    [Fact]
    public void CommandsKeepTheirExitsWhileOrphansAreReaped()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the reaper runs on Linux");
        Assert.SkipUnless(InChild, $"runs in its own process through {nameof(StressInChildProcess)}");
        var reaper = new Reaper();
        using var stop = new CancellationTokenSource();
        var loop = new Thread(() =>
        {
            while (!stop.IsCancellationRequested)
            {
                reaper.ReapOrphans();
            }
        })
        { IsBackground = true, Name = "stress-reap" };
        loop.Start();
        var errors = new System.Collections.Concurrent.ConcurrentQueue<string>();
        try
        {
            var workers = new Thread[8];
            for (int w = 0; w < workers.Length; w++)
            {
                int id = w;
                workers[w] = new Thread(() =>
                {
                    for (int i = 0; i < 60; i++)
                    {
                        try
                        {
                            long got = (i % 3) switch
                            {
                                0 => Direct(),
                                1 => Monitored(DefaultMonitor.Instance),
                                _ => Monitored(reaper),
                            };
                            if (got != 3)
                            {
                                errors.Enqueue($"worker {id} run {i} kind {i % 3}: status {got}");
                            }
                        }
                        catch (Exception e)
                        {
                            errors.Enqueue($"worker {id} run {i} kind {i % 3}: {e.GetType().Name}: {e.Message}");
                        }
                    }
                })
                { Name = "stress-worker" };
                workers[w].Start();
            }
            foreach (Thread t in workers)
            {
                t.Join();
            }
        }
        finally
        {
            stop.Cancel();
            loop.Join();
        }
        Assert.True(errors.IsEmpty, string.Join("\n", errors));
    }

    [Fact]
    public void OrphansAreReapedAndBroadcast()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the reaper runs on Linux");
        Assert.SkipUnless(InChild, $"runs in its own process through {nameof(StressInChildProcess)}");
        var reaper = new Reaper();
        Channel<Exit> c = reaper.Subscribe();
        try
        {
            // A child no ExecCmd owns stands in for a reparented orphan.
            int pid = ForkExec.Start(new ForkExecArgs { Path = "/bin/sh", Argv = ["sh", "-c", "kill -9 $$"], Files = [-1, -1, -1] });
            Assert.True(pid > 0, $"fork: {pid}");
            long deadline = Environment.TickCount64 + 30_000;
            while (Environment.TickCount64 < deadline)
            {
                reaper.ReapOrphans();
                while (c.Reader.TryRead(out Exit e))
                {
                    if (e.Pid == pid)
                    {
                        Assert.Equal(128 + 9, e.Status);
                        return;
                    }
                }
                Thread.Sleep(5);
            }
            Assert.Fail($"the orphan {pid} was not reaped");
        }
        finally
        {
            reaper.Unsubscribe(c);
        }
    }

    private static long Direct()
    {
        ExecCommand cmd = ExecCommand.CommandContext(CancellationToken.None, "/bin/sh", ["-c", "exit 3"]);
        cmd.Start();
        ExecWaitResult r = cmd.Wait(out int ws);
        return r == ExecWaitResult.ExitError ? ExecCommand.ExitStatus(ws) : -100 - (long)r;
    }

    private static long Monitored(IProcessMonitor m)
    {
        ExecCommand cmd = ExecCommand.CommandContext(CancellationToken.None, "/bin/sh", ["-c", "exit 3"]);
        ChannelReader<Exit> ec = m.Start(cmd);
        return m.Wait(cmd, ec);
    }
}
