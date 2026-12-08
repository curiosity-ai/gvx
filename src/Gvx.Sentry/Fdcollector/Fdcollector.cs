// Port of pkg/sentry/fdcollector/fdcollector.go: collects everything read
// from a file description, such as a process's output, in a background
// thread.

using System.Text;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Usermem;
using Gvx.Waiter;

namespace Gvx.Sentry.Fdcollector;

/// <summary>
/// Reads a file description to its end and keeps the bytes (Go: Agent).
/// The agent takes over the caller's reference on the file.
/// </summary>
public sealed class Agent
{
    private readonly IContext _ctx;
    private readonly FileDescription _rfd;
    private readonly string _desc;
    private readonly Notification _stop = new();
    private volatile bool _stopped;
    private readonly Lock _mu = new();
    private readonly MemoryStream _buf = new();
    private readonly Thread _thread;

    private Agent(IContext ctx, FileDescription rfd, string desc)
    {
        _ctx = ctx;
        _rfd = rfd;
        _desc = desc;
        _thread = new Thread(Run) { IsBackground = true, Name = "fdcollector" };
    }

    /// <summary>Starts collecting from rfd; desc names it in log messages (Go: NewAgent).</summary>
    public static Agent NewAgent(IContext ctx, FileDescription rfd, string desc)
    {
        var c = new Agent(ctx, rfd, desc);
        c._thread.Start();
        return c;
    }

    private void Run()
    {
        try
        {
            byte[] buf = new byte[4096]; // arbitrary size
            IOSequence dst = IOSequence.OfBytes(buf);
            Entry e = Entry.NewChannelEntry(EventMask.EventIn | EventMask.EventErr | EventMask.EventHUp, out Notification ch);
            Errno rerr = _rfd.EventRegister(e);
            if (rerr != Errno.NOERRNO)
            {
                Log.Warningf($"Error registering for events from {_desc}: {rerr.Message()}");
                return;
            }
            try
            {
                while (true)
                {
                    Errno err = _rfd.Read(_ctx, dst, default, out long n);
                    if (n != 0)
                    {
                        lock (_mu)
                        {
                            _buf.Write(buf, 0, (int)n);
                        }
                    }
                    if (err == Errno.NOERRNO)
                    {
                        continue;
                    }
                    if (err == Errno.EWOULDBLOCK)
                    {
                        if (Notification.ReceiveAny(ch, _stop, -1) == 1 || _stopped)
                        {
                            return;
                        }
                        continue;
                    }
                    if (err == GoErr.EOF)
                    {
                        Log.Debugf($"Finished reading output from {_desc}");
                        return;
                    }
                    Log.Warningf($"Error reading output from {_desc}: {err.Message()}");
                    return;
                }
            }
            finally
            {
                _rfd.EventUnregister(e);
            }
        }
        finally
        {
            _rfd.DecRef(_ctx);
        }
    }

    /// <summary>Stops the agent and waits for its thread (Go: Stop).</summary>
    public void Stop()
    {
        _stopped = true;
        _stop.Notify();
        _thread.Join();
    }

    /// <summary>Returns everything read so far (Go: String).</summary>
    public override string ToString()
    {
        lock (_mu)
        {
            return Encoding.UTF8.GetString(_buf.GetBuffer(), 0, (int)_buf.Length);
        }
    }

    /// <summary>Returns everything read so far as bytes; Go strings hold bytes.</summary>
    public byte[] Bytes()
    {
        lock (_mu)
        {
            return _buf.ToArray();
        }
    }
}
