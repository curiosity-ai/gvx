// Port of pkg/hostlockdown/netbroker_windows.go.

using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Runtime.Versioning;
using Gvx.Interop;
using static Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Hostlockdown;

/// <summary>
/// Fixed pools of Low-integrity socket-broker threads, started before Apply
/// lowers primary to Untrusted integrity (Go: winNetBroker). Each worker
/// attaches its own duplicated token and closes the handle at once.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WinNetBroker
{
    private const uint TokenImpersonate = 0x4;
    private const uint TokenQuery = 0x8;

    private BlockingCollection<Action>? _dial;
    private readonly BlockingCollection<Action> _accept = new();
    private readonly CancellationTokenSource _stop = new();
    private bool _allowLoopbackBind;
    private NetipAddr[] _allowedBindAddrs = [];

    private static volatile WinNetBroker? s_active;

    internal static WinNetBroker? Active
    {
        get => s_active;
        set => s_active = value;
    }

    public static WinNetBroker Start(nint primary, TokenIdentity id, bool allowOutbound, long preboundListeners, bool allowLoopbackBind, NetipAddr[]? allowedBindAddrs, long dynamicListeners)
    {
        nint netTok = WinLockdown.CreateNetBrokerToken(primary, id);
        try
        {
            var b = new WinNetBroker
            {
                _allowLoopbackBind = allowOutbound && allowLoopbackBind,
                _allowedBindAddrs = allowOutbound && allowedBindAddrs is { Length: > 0 } ? (NetipAddr[])allowedBindAddrs.Clone() : [],
            };
            if (allowOutbound)
            {
                b._dial = new BlockingCollection<Action>();
                try
                {
                    StartWorkerPool(netTok, DefaultNetDialWorkers, b._dial, b._stop.Token);
                }
                catch
                {
                    b._stop.Cancel();
                    throw;
                }
            }
            long totalListeners = preboundListeners;
            if ((b._allowLoopbackBind || b._allowedBindAddrs.Length > 0) && dynamicListeners > 0)
            {
                totalListeners += dynamicListeners;
            }
            try
            {
                StartWorkerPool(netTok, (int)Math.Max(totalListeners, MinNetAcceptWorkers), b._accept, b._stop.Token);
            }
            catch
            {
                b._stop.Cancel();
                throw;
            }
            return b;
        }
        finally
        {
            Win32Lockdown.Close(netTok);
        }
    }

    private static void StartWorkerPool(nint baseTok, int count, BlockingCollection<Action> work, CancellationToken stop)
    {
        var ready = new List<Task<Exception?>>(count);
        try
        {
            for (int i = 0; i < count; i++)
            {
                int err = Win32Lockdown.DuplicateImpersonation(baseTok, TokenImpersonate | TokenQuery, out nint dup);
                if (err != 0)
                {
                    throw new LockdownException($"hostlockdown: DuplicateTokenEx(net broker): {WinLockdown.WinErrText(err)}");
                }
                var tcs = new TaskCompletionSource<Exception?>();
                ready.Add(tcs.Task);
                var t = new Thread(() =>
                {
                    uint tid = WinLockdown.ExcludeCurrentThread();
                    int setErr = Win32Lockdown.SetThreadToken(0, dup);
                    Win32Lockdown.Close(dup);
                    if (setErr != 0)
                    {
                        WinLockdown.UnexcludeThread(tid);
                        tcs.SetResult(new LockdownException($"hostlockdown: SetThreadToken(net broker): {WinLockdown.WinErrText(setErr)}"));
                        return;
                    }
                    tcs.SetResult(null);
                    try
                    {
                        foreach (Action fn in work.GetConsumingEnumerable(stop))
                        {
                            fn();
                        }
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    WinLockdown.UnexcludeThread(tid);
                })
                { IsBackground = true, Name = "hostlockdown net broker" };
                t.Start();
            }
        }
        finally
        {
            Exception? first = null;
            foreach (Task<Exception?> r in ready)
            {
                first ??= r.GetAwaiter().GetResult();
            }
            if (first is not null)
            {
                throw first;
            }
        }
    }

    public void Stop() => _stop.Cancel();

    public bool HasDial => _dial is not null;

    public bool AllowLoopbackBind => _allowLoopbackBind;

    private static T Run<T>(BlockingCollection<Action> work, Func<T> fn)
    {
        T? result = default;
        Exception? failure = null;
        using var done = new ManualResetEventSlim();
        work.Add(() =>
        {
            try
            {
                result = fn();
            }
            catch (Exception e)
            {
                failure = e;
            }
            done.Set();
        });
        done.Wait();
        if (failure is not null)
        {
            throw failure;
        }
        return result!;
    }

    public T RunDial<T>(Func<T> fn) => Run(_dial!, fn);

    public T RunAccept<T>(Func<T> fn) => Run(_accept, fn);

    public bool AllowsBind(string address)
    {
        NetipAddr addr;
        try
        {
            addr = ParseBindHostAddr(address);
        }
        catch (LockdownException)
        {
            return false;
        }
        return (addr.IsLoopback && _allowLoopbackBind) || Array.IndexOf(_allowedBindAddrs, addr) >= 0;
    }
}

internal static partial class WinLockdown
{
    internal static nint CreateNetBrokerToken(nint primary, TokenIdentity id) => CreateNetBrokerImpersonationToken(primary, id);
}

public static partial class Hostlockdown
{
    [SupportedOSPlatform("windows")]
    private static bool TryBrokerDial(string network, string address, CancellationToken ct, out Socket? conn)
    {
        conn = null;
        WinNetBroker? b = WinNetBroker.Active;
        if (b is not null && b.HasDial && IsAllowedNetBrokerNetwork(network))
        {
            // The connect runs on the locked broker thread, so the socket
            // handle is created under the broker token.
            conn = b.RunDial(() => DialHost(network, address, ct));
            return true;
        }
        if (IsLockedDown())
        {
            TryBindThread();
        }
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static bool TryBrokerAccept(Socket ln, out Socket? conn)
    {
        conn = null;
        WinNetBroker? b = WinNetBroker.Active;
        if (b is not null)
        {
            conn = b.RunAccept(ln.Accept);
            return true;
        }
        if (IsLockedDown())
        {
            TryBindThread();
        }
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static bool TryBrokerListen(string network, string address, bool stream, bool loopback, out Socket? s)
    {
        s = null;
        WinNetBroker? b = WinNetBroker.Active;
        if (b is not null)
        {
            if (loopback && (!b.AllowLoopbackBind || !b.HasDial))
            {
                throw new LockdownException("hostlockdown: loopback bind is disabled");
            }
            if (!loopback && (!b.AllowsBind(address) || !b.HasDial))
            {
                throw new LockdownException($"hostlockdown: bind address {GoText.Quote(address)} is not allowed under host lockdown");
            }
            s = b.RunDial(() => ListenHost(network, address, stream));
            return true;
        }
        if (IsLockedDown())
        {
            TryBindThread();
        }
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static void TryBindThread()
    {
        try
        {
            WinLockdown.BindThread();
        }
        catch (LockdownException)
        {
        }
    }
}
