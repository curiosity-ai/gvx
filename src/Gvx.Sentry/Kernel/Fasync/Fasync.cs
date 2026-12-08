// Port of pkg/sentry/kernel/fasync/fasync.go: asynchronous I/O signals
// (F_SETOWN, F_SETSIG, O_ASYNC).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using static Gvx.Abi.Linux;

namespace Gvx.Sentry.Kernel.Fasync;

/// <summary>Sends a signal when a registered file is ready for I/O (Go: FileAsync).</summary>
public sealed class FileAsync : IFileAsync, IEventListener
{
    // Go: bandTable, from fs/fcntl.c:band_table.
    private static readonly (EventMask Mask, long Band)[] s_bandTable =
    [
        (EventMask.EventIn, EPOLLIN | EPOLLRDNORM),
        (EventMask.EventOut, EPOLLOUT | EPOLLWRNORM | EPOLLWRBAND),
        (EventMask.EventErr, EPOLLERR),
        (EventMask.EventPri, EPOLLPRI | EPOLLRDBAND),
        (EventMask.EventHUp, EPOLLHUP | EPOLLERR),
    ];

    private readonly Entry _e = new();
    private readonly int _fd;
    private readonly Lock _regMu = new();
    private readonly Lock _mu = new();
    private Credentials? _requester;
    private bool _registered;
    private Signal _signal;
    private ProcessGroup? _recipientPG;
    private ThreadGroup? _recipientTG;
    private Task? _recipientT;

    private FileAsync(int fd) => _fd = fd;

    /// <summary>A factory of FileAsync for fd (Go: New).</summary>
    public static Func<IFileAsync> New(int fd) => () => new FileAsync(fd);

    /// <summary>Sends the signal to the owner (Go: NotifyEvent).</summary>
    public void NotifyEvent(EventMask mask)
    {
        Task? t;
        ThreadGroup? tg;
        Credentials? creds;
        Signal sig;
        lock (_mu)
        {
            if (!_registered)
            {
                return;
            }
            t = _recipientT;
            tg = _recipientTG;
            creds = _requester;
            sig = _signal;
            if (_recipientPG is not null)
            {
                tg = _recipientPG.Originator();
            }
        }
        if (tg is not null)
        {
            t = tg.Leader();
        }
        if (t is null || creds is null)
        {
            return;
        }
        var tCreds = t.Credentials();
        bool permCheck = creds.EffectiveKUID.Value == 0 ||
            creds.EffectiveKUID == tCreds.SavedKUID ||
            creds.EffectiveKUID == tCreds.RealKUID ||
            creds.RealKUID == tCreds.SavedKUID ||
            creds.RealKUID == tCreds.RealKUID;
        if (!permCheck)
        {
            return;
        }
        var info = new SignalInfo { Signo = (int)SIGIO, Code = (int)SI_KERNEL };
        if (sig.Value != 0)
        {
            info.Signo = (int)sig.Value;
            info.SetFD((uint)_fd);
            long band = 0;
            foreach (var (m, code) in s_bandTable)
            {
                if ((m & mask) != 0)
                {
                    band |= code;
                }
            }
            info.SetBand(band);
        }
        if (tg is not null)
        {
            t.SendGroupSignal(info);
        }
        else
        {
            t.SendSignal(info);
        }
    }

    /// <summary>Registers with w (Go: Register).</summary>
    public Errno Register(IWaitable w)
    {
        lock (_regMu)
        {
            lock (_mu)
            {
                if (_registered)
                {
                    throw new InvalidOperationException("registering already registered file");
                }
                _e.Init(this, EventMask.ReadableEvents | EventMask.WritableEvents | EventMask.EventErr | EventMask.EventHUp);
            }
            var err = w.EventRegister(_e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            lock (_mu)
            {
                _registered = true;
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Unregisters from w (Go: Unregister).</summary>
    public void Unregister(IWaitable w)
    {
        lock (_regMu)
        {
            lock (_mu)
            {
                if (!_registered)
                {
                    throw new InvalidOperationException("unregistering unregistered file");
                }
                _registered = false;
            }
            w.EventUnregister(_e);
        }
    }

    /// <summary>The owner: a task, a thread group, or a process group (Go: Owner).</summary>
    public (Task? T, ThreadGroup? TG, ProcessGroup? PG) Owner()
    {
        lock (_mu)
        {
            return (_recipientT, _recipientTG, _recipientPG);
        }
    }

    /// <summary>Go: SetOwnerTask.</summary>
    public void SetOwnerTask(Task requester, Task recipient)
    {
        lock (_mu)
        {
            _requester = requester.Credentials();
            _recipientT = recipient;
            _recipientTG = null;
            _recipientPG = null;
        }
    }

    /// <summary>Go: SetOwnerThreadGroup.</summary>
    public void SetOwnerThreadGroup(Task requester, ThreadGroup recipient)
    {
        lock (_mu)
        {
            _requester = requester.Credentials();
            _recipientT = null;
            _recipientTG = recipient;
            _recipientPG = null;
        }
    }

    /// <summary>Go: SetOwnerProcessGroup.</summary>
    public void SetOwnerProcessGroup(Task requester, ProcessGroup recipient)
    {
        lock (_mu)
        {
            _requester = requester.Credentials();
            _recipientT = null;
            _recipientTG = null;
            _recipientPG = recipient;
        }
    }

    /// <summary>Go: ClearOwner.</summary>
    public void ClearOwner()
    {
        lock (_mu)
        {
            _requester = null;
            _recipientT = null;
            _recipientTG = null;
            _recipientPG = null;
        }
    }

    /// <summary>Go: Signal.</summary>
    public Signal Signal()
    {
        lock (_mu)
        {
            return _signal;
        }
    }

    /// <summary>Go: SetSignal.</summary>
    public Errno SetSignal(Signal signal)
    {
        if (signal.Value != 0 && !signal.IsValid())
        {
            return Errno.EINVAL;
        }
        lock (_mu)
        {
            _signal = signal;
        }
        return Errno.NOERRNO;
    }
}
