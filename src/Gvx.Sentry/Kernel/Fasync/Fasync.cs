// Port of pkg/sentry/kernel/fasync: fasync.go, file_mutex.go, and
// reg_mutex.go. FIOASYNC and F_SETOWN: signals when a file is ready for I/O.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using Lock = System.Threading.Lock;

namespace Gvx.Sentry.Kernel.Fasync;

/// <summary>Package functions of fasync.</summary>
public static class Fasync
{
    // Waiter event masks to si_band codes, from fs/fcntl.c:band_table (Go
    // bandTable). Go ranges over a map; OR is order-independent.
    internal static readonly (EventMask Mask, long Band)[] BandTable =
    [
        (EventMask.EventIn, Linux.EPOLLIN | Linux.EPOLLRDNORM),
        (EventMask.EventOut, Linux.EPOLLOUT | Linux.EPOLLWRNORM | Linux.EPOLLWRBAND),
        (EventMask.EventErr, Linux.EPOLLERR),
        (EventMask.EventPri, Linux.EPOLLPRI | Linux.EPOLLRDBAND),
        (EventMask.EventHUp, Linux.EPOLLHUP | Linux.EPOLLERR),
    ];

    /// <summary>Returns a function that creates a FileAsync for fd (Go New).</summary>
    public static Func<IFileAsync> New(int fd) => () => new FileAsync(fd);
}

/// <summary>Sends signals when the registered file is ready for I/O (Go FileAsync).</summary>
public sealed class FileAsync : IFileAsync, IEventListener
{
    // Reinitialized for each registration. Protected by _regMu.
    private readonly Entry _e = new();

    // The fd passed in siginfo.si_fd. Immutable, as in fs/fcntl.c:fasync_helper.
    private readonly int _fd;

    // Protects registration decisions through the registration itself.
    // Lock order: _regMu, then _mu. Waiter queue locks precede _mu, since
    // notifications take _mu.
    private readonly Lock _regMu = new();
    private readonly Lock _mu = new();

    private Credentials? _requester;
    private bool _registered;

    // The signal to deliver; 0 means the default, SIGIO.
    private Signal _signal;

    // At most one recipient is set.
    private ProcessGroup? _recipientPG;
    private ThreadGroup? _recipientTG;
    private Task? _recipientT;

    /// <summary>Creates a FileAsync for fd.</summary>
    public FileAsync(int fd) => _fd = fd;

    /// <summary>Signals the owner for the events in mask (Go NotifyEvent).</summary>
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
        if (t is null)
        {
            // No recipient is registered.
            return;
        }
        Credentials tCreds = t.Credentials();
        // sigio_perm in fs/fcntl.c.
        bool permCheck = creds!.EffectiveKUID.Value == 0 ||
            creds.EffectiveKUID == tCreds.SavedKUID ||
            creds.EffectiveKUID == tCreds.RealKUID ||
            creds.RealKUID == tCreds.SavedKUID ||
            creds.RealKUID == tCreds.RealKUID;
        if (!permCheck)
        {
            return;
        }
        var signalInfo = new SignalInfo
        {
            Signo = (int)Linux.SIGIO,
            Code = (int)Linux.SI_KERNEL,
        };
        if (sig.Value != 0)
        {
            signalInfo.Signo = (int)sig.Value;
            signalInfo.SetFD((uint)_fd);
            long band = 0;
            foreach (var (m, bandCode) in Fasync.BandTable)
            {
                if ((m & mask) != 0)
                {
                    band |= bandCode;
                }
            }
            signalInfo.SetBand(band);
        }
        if (tg is not null)
        {
            t.SendGroupSignal(signalInfo);
        }
        else
        {
            t.SendSignal(signalInfo);
        }
    }

    /// <summary>Starts monitoring w, which must not be registered (Go Register).</summary>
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
            Errno err = w.EventRegister(_e);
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

    /// <summary>Stops monitoring w, which must be registered (Go Unregister).</summary>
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

    /// <summary>Who receives signals; all null if no one (Go Owner).</summary>
    public (Task? T, ThreadGroup? Tg, ProcessGroup? Pg) Owner()
    {
        lock (_mu)
        {
            return (_recipientT, _recipientTG, _recipientPG);
        }
    }

    /// <summary>Makes recipient the only receiver (Go SetOwnerTask).</summary>
    public void SetOwnerTask(Task requester, Task? recipient)
    {
        lock (_mu)
        {
            _requester = requester.Credentials();
            _recipientT = recipient;
            _recipientTG = null;
            _recipientPG = null;
        }
    }

    /// <summary>Makes the thread group recipient the only receiver (Go SetOwnerThreadGroup).</summary>
    public void SetOwnerThreadGroup(Task requester, ThreadGroup? recipient)
    {
        lock (_mu)
        {
            _requester = requester.Credentials();
            _recipientT = null;
            _recipientTG = recipient;
            _recipientPG = null;
        }
    }

    /// <summary>Makes the process group recipient the only receiver (Go SetOwnerProcessGroup).</summary>
    public void SetOwnerProcessGroup(Task requester, ProcessGroup? recipient)
    {
        lock (_mu)
        {
            _requester = requester.Credentials();
            _recipientT = null;
            _recipientTG = null;
            _recipientPG = recipient;
        }
    }

    /// <summary>Clears the receiver (Go ClearOwner).</summary>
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

    /// <summary>The signal to send; 0 means SIGIO (Go Signal).</summary>
    public Signal Signal()
    {
        lock (_mu)
        {
            return _signal;
        }
    }

    /// <summary>Overrides the signal; 0 restores SIGIO (Go SetSignal).</summary>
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
