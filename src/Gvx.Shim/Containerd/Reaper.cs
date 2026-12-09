// Port of containerd/v2 pkg/sys/reaper (reaper_unix.go): the process
// monitor that broadcasts every child exit to its subscribers.
//
// Go's shim reaps with wait4(-1) on SIGCHLD and matches exits to commands by
// pid. In .NET, ExecCmd and System.Diagnostics.Process wait for their own
// pids, so a wait4(-1) would steal their exits. Here Start waits for the
// command's own pid on a thread and broadcasts its exit, and ReapOrphans
// reaps only zombie children that no command owns: processes that were
// reparented to a subreaper shim. Exit statuses follow the reaper: the exit
// code, or 128 plus the signal.

using System.Threading.Channels;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Shim.GoRunc;
using Gvx.Time;

namespace Gvx.Containerd;

/// <summary>Broadcasts child exits (Go: reaper.Monitor).</summary>
public sealed class Reaper : IProcessMonitor, Gvx.Shim.V1.Proc.IProcessMonitor
{
    /// <summary>Go: reaper.ErrNoSuchProcess.</summary>
    public static readonly RunscException ErrNoSuchProcess = new("no such process");

    /// <summary>Go: reaper.Default.</summary>
    public static readonly Reaper Default = new();

    private readonly Lock _mu = new();
    private readonly HashSet<Channel<Exit>> _subscribers = [];
    private readonly HashSet<int> _owned = [];

    /// <summary>Subscribes to every exit (Go: Subscribe).</summary>
    public Channel<Exit> Subscribe()
    {
        var c = Channel.CreateUnbounded<Exit>(new UnboundedChannelOptions { SingleReader = true });
        lock (_mu)
        {
            _subscribers.Add(c);
        }
        return c;
    }

    /// <summary>Unsubscribes and closes c (Go: Unsubscribe).</summary>
    public void Unsubscribe(Channel<Exit> c)
    {
        lock (_mu)
        {
            if (_subscribers.Remove(c))
            {
                c.Writer.TryComplete();
            }
        }
    }

    /// <summary>Sends e to every subscriber (Go: notify).</summary>
    public void Notify(Exit e)
    {
        lock (_mu)
        {
            foreach (Channel<Exit> c in _subscribers)
            {
                c.Writer.TryWrite(e);
            }
        }
    }

    /// <summary>
    /// Subscribes, then starts cmd and waits for it on a thread that
    /// broadcasts its exit (Go: Monitor.Start with the SIGCHLD reaper).
    /// </summary>
    public ChannelReader<Exit> Start(ExecCommand cmd)
    {
        Channel<Exit> ec = Subscribe();
        try
        {
            lock (_mu)
            {
                cmd.Start();
                _owned.Add(cmd.Pid);
            }
        }
        catch
        {
            Unsubscribe(ec);
            throw;
        }
        var t = new Thread(() =>
        {
            int ws;
            try
            {
                cmd.Wait(out ws);
            }
            catch (RunscException)
            {
                ws = 0xff00;
            }
            lock (_mu)
            {
                _owned.Remove(cmd.Pid);
            }
            Notify(new Exit(GoTime.Now(), cmd.Pid, ExitStatus(ws)));
        })
        { IsBackground = true, Name = "reaper-wait" };
        t.Start();
        _ = ec;
        return new ReaderWithOwner(ec).Reader;
    }

    /// <summary>Waits for cmd's exit on ec (Go: Monitor.Wait). Throws ErrNoSuchProcess if ec closes first.</summary>
    public long Wait(ExecCommand cmd, ChannelReader<Exit> ec)
    {
        Channel<Exit> owner = ReaderWithOwner.Owner(ec);
        try
        {
            while (ec.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
            {
                while (ec.TryRead(out Exit e))
                {
                    if (e.Pid == cmd.Pid)
                    {
                        return e.Status;
                    }
                }
            }
        }
        finally
        {
            Unsubscribe(owner);
        }
        throw ErrNoSuchProcess;
    }

    /// <summary>The reaper's status of a wait status: 128 plus the signal for a signaled process.</summary>
    public static long ExitStatus(int ws) => (ws & 0x7f) == 0 ? (ws >> 8) & 0xff : 128 + (ws & 0x7f);

    /// <summary>
    /// Reaps exited children that no command started through this monitor
    /// owns and broadcasts their exits (Go: Reap, limited to orphans).
    /// </summary>
    public void ReapOrphans()
    {
        GoTime now = GoTime.Now();
        foreach (int pid in ChildPids())
        {
            lock (_mu)
            {
                if (_owned.Contains(pid))
                {
                    continue;
                }
            }
            if (!IsZombie(pid))
            {
                continue;
            }
            long r = Posix.Wait4(pid, out int ws, 1 /* WNOHANG */);
            if (r == pid)
            {
                Notify(new Exit(now, pid, ExitStatus(ws)));
            }
        }
    }

    private static List<int> ChildPids()
    {
        var pids = new List<int>();
        try
        {
            foreach (string task in Directory.EnumerateDirectories("/proc/self/task"))
            {
                string text;
                try
                {
                    text = File.ReadAllText(Path.Combine(task, "children"));
                }
                catch (IOException)
                {
                    continue;
                }
                foreach (string f in text.Split(' ', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (int.TryParse(f, System.Globalization.CultureInfo.InvariantCulture, out int pid))
                    {
                        pids.Add(pid);
                    }
                }
            }
        }
        catch (IOException)
        {
        }
        return pids;
    }

    private static bool IsZombie(int pid)
    {
        try
        {
            string stat = File.ReadAllText($"/proc/{pid}/stat");
            int i = stat.LastIndexOf(')');
            return i >= 0 && i + 2 < stat.Length && stat[i + 2] == 'Z';
        }
        catch (IOException)
        {
            return false;
        }
    }

    // Wait must unsubscribe the channel Start subscribed; the reader alone
    // does not name it, so remember the pairing.
    private sealed class ReaderWithOwner(Channel<Exit> c)
    {
        private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<ChannelReader<Exit>, Channel<Exit>> s_owners = new();

        public ChannelReader<Exit> Reader
        {
            get
            {
                s_owners.AddOrUpdate(c.Reader, c);
                return c.Reader;
            }
        }

        public static Channel<Exit> Owner(ChannelReader<Exit> r) => s_owners.TryGetValue(r, out Channel<Exit>? c) ? c : throw new InvalidOperationException("reader not from Reaper.Start");
    }
}
