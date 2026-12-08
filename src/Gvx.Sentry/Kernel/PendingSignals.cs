// Port of pkg/sentry/kernel/pending_signals.go and signal_handlers.go.
//
// Go queues *linux.SignalInfo pointers. The port copies the 128-byte
// SignalInfo into pooled queue nodes, so enqueue and dequeue do not
// allocate once the pool is warm.

using System.Numerics;
using Gvx.Abi;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;

namespace Gvx.Sentry.Kernel;

/// <summary>The timer side of a queued timer signal (Go: *IntervalTimer in pendingSignal).</summary>
public interface ISignalTimer
{
    /// <summary>Called when the timer's signal is dequeued; may update info.</summary>
    void UpdateDequeuedSignalLocked(ref SignalInfo info);

    /// <summary>Called when the timer's signal is discarded.</summary>
    void SignalRejectedLocked();
}

/// <summary>A queued signal (Go: pendingSignal).</summary>
internal sealed class PendingSignal
{
    public SignalInfo Info;
    public ISignalTimer? Timer;
    public PendingSignal? Next;

    [ThreadStatic]
    private static PendingSignal? t_free;

    [ThreadStatic]
    private static int t_freeCount;

    public static PendingSignal Get()
    {
        var p = t_free;
        if (p is null)
        {
            return new PendingSignal();
        }
        t_free = p.Next;
        t_freeCount--;
        p.Next = null;
        return p;
    }

    public static void Put(PendingSignal p)
    {
        if (t_freeCount >= 64)
        {
            return;
        }
        p.Timer = null;
        p.Next = t_free;
        t_free = p;
        t_freeCount++;
    }
}

/// <summary>A FIFO of queued signals of one number (Go: pendingSignalQueue).</summary>
internal struct PendingSignalQueue
{
    public PendingSignal? Head;
    public PendingSignal? Tail;
    public int Length;
}

/// <summary>Queued signals of a task or thread group (Go: pendingSignals).</summary>
public sealed partial class PendingSignals
{
    // The most queued standard and realtime signals of one number.
    private const int StdSignalCap = 1;
    private const int RtSignalCap = 32;

    private readonly PendingSignalQueue[] _signals = new PendingSignalQueue[Linux.SignalMaximum];

    /// <summary>The set of signals with queued entries (Go: pendingSet).</summary>
    internal AtomicUint64 PendingSet;

    /// <summary>Queues a signal; false if its queue is full.</summary>
    internal bool Enqueue(in SignalInfo info, ISignalTimer? timer)
    {
        var sig = new Signal(info.Signo);
        ref PendingSignalQueue q = ref _signals[sig.Index()];
        if (sig.IsStandard())
        {
            if (q.Length >= StdSignalCap)
            {
                return false;
            }
        }
        else if (q.Length >= RtSignalCap)
        {
            return false;
        }
        var ps = PendingSignal.Get();
        ps.Info = info;
        ps.Timer = timer;
        if (q.Tail is null)
        {
            q.Head = ps;
        }
        else
        {
            q.Tail.Next = ps;
        }
        q.Tail = ps;
        q.Length++;
        PendingSet.Store(PendingSet.RacyLoad() | Linux.SignalSetOf(sig).Value);
        return true;
    }

    /// <summary>Dequeues the lowest pending signal not in mask.</summary>
    internal bool Dequeue(SignalSet mask, out SignalInfo info)
    {
        int lowest = BitOperations.TrailingZeroCount(PendingSet.RacyLoad() & ~mask.Value);
        if (lowest >= Linux.SignalMaximum)
        {
            info = default;
            return false;
        }
        return DequeueSpecific(new Signal(lowest + 1), out info);
    }

    /// <summary>Dequeues the first queued sig.</summary>
    internal bool DequeueSpecific(Signal sig, out SignalInfo info)
    {
        ref PendingSignalQueue q = ref _signals[sig.Index()];
        var ps = q.Head;
        if (ps is null)
        {
            info = default;
            return false;
        }
        q.Head = ps.Next;
        if (q.Head is null)
        {
            q.Tail = null;
        }
        q.Length--;
        if (q.Length == 0)
        {
            PendingSet.Store(PendingSet.RacyLoad() & ~Linux.SignalSetOf(sig).Value);
        }
        info = ps.Info;
        ps.Timer?.UpdateDequeuedSignalLocked(ref info);
        PendingSignal.Put(ps);
        return true;
    }

    /// <summary>Discards every queued sig.</summary>
    internal void DiscardSpecific(Signal sig)
    {
        ref PendingSignalQueue q = ref _signals[sig.Index()];
        for (var ps = q.Head; ps is not null;)
        {
            ps.Timer?.SignalRejectedLocked();
            var next = ps.Next;
            PendingSignal.Put(ps);
            ps = next;
        }
        q = default;
        PendingSet.Store(PendingSet.RacyLoad() & ~Linux.SignalSetOf(sig).Value);
    }

    /// <summary>Returns copies of the queued entries of sig, oldest first.</summary>
    internal List<SignalInfo> Snapshot(Signal sig)
    {
        var list = new List<SignalInfo>();
        for (var ps = _signals[sig.Index()].Head; ps is not null; ps = ps.Next)
        {
            list.Add(ps.Info);
        }
        return list;
    }
}

/// <summary>The signal actions of a thread group (Go: SignalHandlers).</summary>
public sealed partial class SignalHandlers
{
    /// <summary>Protects actions and the signal state of every task that uses these handlers (Go: mu).</summary>
    internal readonly Lock Mu = new();

    // Go keeps a map; signals index an array, and a missing key reads as the zero action.
    internal readonly SigAction[] Actions = new SigAction[Linux.SignalMaximum + 1];

    // Which signals have a map entry, for Go's "ok" lookups.
    internal ulong Present;

    /// <summary>Returns a new set of default handlers (Go: NewSignalHandlers).</summary>
    public static SignalHandlers New() => new();

    /// <summary>Returns a copy (Go: Fork).</summary>
    public SignalHandlers Fork()
    {
        lock (Mu)
        {
            var sh = new SignalHandlers { Present = Present };
            Actions.CopyTo(sh.Actions, 0);
            return sh;
        }
    }

    /// <summary>Returns a copy with every handler reset to SIG_DFL except SIG_IGN (Go: Reset).</summary>
    public SignalHandlers Reset()
    {
        lock (Mu)
        {
            var sh = new SignalHandlers { Present = Present };
            for (int i = 1; i <= Linux.SignalMaximum; i++)
            {
                if (HasEntry(i))
                {
                    ulong h = Actions[i].Handler == Linux.SIG_IGN ? (ulong)Linux.SIG_IGN : (ulong)Linux.SIG_DFL;
                    sh.Actions[i] = new SigAction { Handler = h };
                }
            }
            return sh;
        }
    }

    internal SignalHandlers CopyForExecLocked()
    {
        var sh = new SignalHandlers();
        for (int i = 1; i <= Linux.SignalMaximum; i++)
        {
            if (HasEntry(i) && Actions[i].Handler == Linux.SIG_IGN)
            {
                sh.Actions[i] = new SigAction { Handler = Linux.SIG_IGN };
                sh.Present |= 1UL << (i - 1);
            }
        }
        return sh;
    }

    /// <summary>Reports whether sig is ignored (Go: IsIgnored).</summary>
    public bool IsIgnored(Signal sig)
    {
        lock (Mu)
        {
            return HasEntry((int)sig.Value) && Actions[sig.Value].Handler == Linux.SIG_IGN;
        }
    }

    internal bool HasEntry(int sig) => (Present & (1UL << (sig - 1))) != 0;

    internal SigAction Get(Signal sig) => sig.IsValid() ? Actions[sig.Value] : default;

    internal bool TryGet(Signal sig, out SigAction act)
    {
        if (sig.IsValid() && HasEntry((int)sig.Value))
        {
            act = Actions[sig.Value];
            return true;
        }
        act = default;
        return false;
    }

    internal void Set(Signal sig, in SigAction act)
    {
        Actions[sig.Value] = act;
        Present |= 1UL << (int)(sig.Value - 1);
    }

    internal void Delete(Signal sig)
    {
        Actions[sig.Value] = default;
        Present &= ~(1UL << (int)(sig.Value - 1));
    }

    internal SigAction DequeueAction(Signal sig)
    {
        var act = Get(sig);
        if ((act.Flags & Linux.SA_RESETHAND) != 0)
        {
            Delete(sig);
        }
        return act;
    }
}

/// <summary>Signal action helpers (Go: computeAction, defaultActions).</summary>
public static class SignalActions
{
    private static readonly SignalAction[] s_default = BuildDefaults();

    private static SignalAction[] BuildDefaults()
    {
        // Signals without a Go map entry read as the zero value, SignalActionTerm.
        var d = new SignalAction[Linux.SignalMaximum + 1];
        void S(long sig, SignalAction a) => d[sig] = a;
        S(Linux.SIGQUIT, SignalAction.SignalActionCore);
        S(Linux.SIGILL, SignalAction.SignalActionCore);
        S(Linux.SIGABRT, SignalAction.SignalActionCore);
        S(Linux.SIGFPE, SignalAction.SignalActionCore);
        S(Linux.SIGSEGV, SignalAction.SignalActionCore);
        S(Linux.SIGCHLD, SignalAction.SignalActionIgnore);
        S(Linux.SIGCONT, SignalAction.SignalActionIgnore);
        S(Linux.SIGSTOP, SignalAction.SignalActionStop);
        S(Linux.SIGTSTP, SignalAction.SignalActionStop);
        S(Linux.SIGTTIN, SignalAction.SignalActionStop);
        S(Linux.SIGTTOU, SignalAction.SignalActionStop);
        S(Linux.SIGBUS, SignalAction.SignalActionCore);
        S(Linux.SIGSYS, SignalAction.SignalActionCore);
        S(Linux.SIGTRAP, SignalAction.SignalActionCore);
        S(Linux.SIGURG, SignalAction.SignalActionIgnore);
        S(Linux.SIGXCPU, SignalAction.SignalActionCore);
        S(Linux.SIGXFSZ, SignalAction.SignalActionCore);
        S(Linux.SIGWINCH, SignalAction.SignalActionIgnore);
        return d;
    }

    /// <summary>The disposition of sig under act (Go: computeAction).</summary>
    public static SignalAction ComputeAction(Signal sig, in SigAction act)
    {
        if (sig.Value == Linux.SIGSTOP)
        {
            return SignalAction.SignalActionStop;
        }
        if (sig.Value == Linux.SIGKILL)
        {
            return SignalAction.SignalActionTerm;
        }
        if (sig.Value == 0)
        {
            return SignalAction.SignalActionIgnore;
        }
        if (act.Handler == Linux.SIG_DFL)
        {
            return sig.Value > 0 && sig.Value <= Linux.SignalMaximum ? s_default[sig.Value] : SignalAction.SignalActionTerm;
        }
        return act.Handler == Linux.SIG_IGN ? SignalAction.SignalActionIgnore : SignalAction.SignalActionHandler;
    }

    /// <summary>Whether an unkillable init discards sig (Go: initSignalDiscarded).</summary>
    internal static bool InitSignalDiscarded(Signal sig, in SigAction act, bool forced)
    {
        switch (ComputeAction(sig, default))
        {
            case SignalAction.SignalActionTerm or SignalAction.SignalActionCore or SignalAction.SignalActionStop:
                if (sig.Value == Linux.SIGKILL || sig.Value == Linux.SIGSTOP)
                {
                    return !forced;
                }
                return ComputeAction(sig, act) != SignalAction.SignalActionHandler;
            default:
                return false;
        }
    }

    /// <summary>Whether a pending set holds a fatal unblocked signal (Go: anyFatalPending).</summary>
    internal static bool AnyFatalPending(ulong pendingSet, SignalSet mask, SignalHandlers sh)
    {
        ulong set = pendingSet & ~mask.Value;
        while (set != 0)
        {
            var sig = new Signal(BitOperations.TrailingZeroCount(set) + 1L);
            if (sig.Value == Linux.SIGKILL)
            {
                return true;
            }
            var act = sh.Get(sig);
            if (act.Handler == Linux.SIG_DFL && ComputeAction(sig, act) == SignalAction.SignalActionTerm)
            {
                return true;
            }
            set &= set - 1;
        }
        return false;
    }
}
