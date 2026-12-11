// Keeps the forking thread of a child with a parent death signal alive while
// the child lives. Go has no file for this: a Go thread never exits, and
// runsc/specutils/namespace.go relies on that (startInNS locks its goroutine
// to a thread, and that thread returns to the runtime's pool afterwards).

using Gvx.Interop;

namespace Gvx.Runsc.Donation;

/// <summary>
/// Linux sends a child's parent death signal when the thread that forked it
/// exits, not when the process does. .NET retires idle pool threads and ends
/// dedicated threads when their body returns, so a child started with
/// <see cref="SysProcAttr.Pdeathsig"/> must be forked on a thread that lives
/// until the child exits.
/// </summary>
public static class PdeathsigThread
{
    [ThreadStatic]
    private static bool t_keeper;

    /// <summary>
    /// True when the current thread may fork a child with a parent death
    /// signal: the main thread, or a thread that holds its children with
    /// <see cref="HoldUntilExit"/>.
    /// </summary>
    public static bool CurrentThreadKeeps => t_keeper || Environment.CurrentManagedThreadId == MainThreadId;

    // The main thread of a .NET process has managed id 1.
    private const int MainThreadId = 1;

    /// <summary>Marks the current thread as one that holds its children (see <see cref="HoldUntilExit"/>).</summary>
    public static void MarkKeeper() => t_keeper = true;

    /// <summary>
    /// Runs fork, which returns a pid or a negated errno. When the current
    /// thread cannot keep a child alive, fork runs on a new dedicated thread
    /// that then waits for the child to exit.
    /// </summary>
    public static int Fork(Func<int> fork)
    {
        if (CurrentThreadKeeps)
        {
            return fork();
        }
        int pid = 0;
        Exception? err = null;
        using var started = new ManualResetEventSlim(false);
        var t = new Thread(() =>
        {
            t_keeper = true;
            try
            {
                pid = fork();
            }
            catch (Exception e)
            {
                err = e;
            }
            finally
            {
                started.Set();
            }
            if (pid > 0)
            {
                HoldUntilExit(pid);
            }
        })
        {
            IsBackground = true,
            Name = "runsc-pdeathsig",
        };
        t.Start();
        started.Wait();
        if (err is not null)
        {
            throw err;
        }
        return pid;
    }

    /// <summary>
    /// Blocks until process pid exits, without reaping it, so the owner can
    /// still wait for it. Returns at once if pid is already gone.
    /// </summary>
    public static void HoldUntilExit(int pid)
    {
        const long sysPidfdOpen = 434; // Same number on amd64 and arm64.
        long fd = Posix.Syscall6(sysPidfdOpen, (ulong)pid, 0, 0, 0, 0, 0);
        if (fd < 0)
        {
            // ESRCH: the child is gone already. ENOSYS (before Linux 5.3):
            // poll its /proc entry instead.
            while (fd != -3 /* ESRCH */ && Directory.Exists($"/proc/{pid}") && !IsZombie(pid))
            {
                Thread.Sleep(100);
            }
            return;
        }
        try
        {
            Span<PollEvent> pfd = [new PollEvent { FD = (int)fd, Events = 1 /* POLLIN */ }];
            while (true)
            {
                int n = Posix.Poll(pfd, -1);
                if (n > 0 || (n < 0 && n != -4 /* EINTR */))
                {
                    return;
                }
            }
        }
        finally
        {
            Posix.Close((int)fd);
        }
    }

    private static bool IsZombie(int pid)
    {
        try
        {
            string stat = File.ReadAllText($"/proc/{pid}/stat");
            int i = stat.LastIndexOf(')');
            return i < 0 || i + 2 >= stat.Length || stat[i + 2] is 'Z' or 'X';
        }
        catch (IOException)
        {
            return true;
        }
    }
}
