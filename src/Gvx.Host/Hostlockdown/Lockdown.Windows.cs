// Port of pkg/hostlockdown/lockdown_windows.go. Go pins goroutines to OS
// threads with runtime.LockOSThread; here the brokers, the sweeper, and the
// probes run on dedicated threads, and the thread pool takes the role of
// Go's idle M threads that bindProcessThreads pre-warms.

using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using Gvx.Interop;
using static Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Hostlockdown;

public static partial class Hostlockdown
{
    [SupportedOSPlatform("windows")]
    private static Status ApplyWindows(Options opts) => WinLockdown.Apply(opts);

    [SupportedOSPlatform("windows")]
    private static void BindThreadWindows() => WinLockdown.BindThread();

    /// <summary>The sealed file broker started by Apply, or null before Apply succeeds (Windows only).</summary>
    public static IWindowsFileBroker? ActiveWindowsFileBroker() =>
        OperatingSystem.IsWindows() ? WinLockdown.ActiveFileBroker : null;
}

internal static partial class WinLockdown
{
    private const uint ThreadSetThreadToken = 0x80;
    private const uint ThreadQueryInformation = 0x40;
    private const int ErrorNoToken = 1008;

    private static readonly Lock s_handlesMu = new();
    private static nint s_restrictedToken;
    private static nint s_containmentJob;
    private static readonly Lazy<Exception?> s_boundTlsSlot = new(InitBoundTLSSlot);
    private static uint s_boundTlsSlotPlusOne;
    private static bool s_hasNtGetNextThread;

    // threadBindMu serializes initial peer-thread binding with background sweeps.
    private static readonly Lock s_threadBindMu = new();
    private static readonly HashSet<uint> s_excludedTids = [];
    private static readonly Lock s_excludedMu = new();
    private static readonly Gvx.Sync.Notification s_wakeThreadSweep = new();

    private static volatile WinMountBroker? s_activeFileBroker;

    internal static IWindowsFileBroker? ActiveFileBroker => s_activeFileBroker;

    internal static uint ExcludeCurrentThread()
    {
        uint tid = Win32Lockdown.CurrentThreadId;
        lock (s_excludedMu)
        {
            s_excludedTids.Add(tid);
        }
        return tid;
    }

    internal static void UnexcludeThread(uint tid)
    {
        lock (s_excludedMu)
        {
            s_excludedTids.Remove(tid);
        }
    }

    private static bool IsExcludedThread(uint tid)
    {
        lock (s_excludedMu)
        {
            return s_excludedTids.Contains(tid);
        }
    }

    private static Exception? InitBoundTLSSlot()
    {
        s_hasNtGetNextThread = Win32Lockdown.HasNtGetNextThread;
        uint slot = Win32Lockdown.TlsAlloc();
        if (slot == TlsOutOfIndexes)
        {
            return new LockdownException($"hostlockdown: TlsAlloc: {WinErrText(System.Runtime.InteropServices.Marshal.GetLastPInvokeError())}");
        }
        Volatile.Write(ref s_boundTlsSlotPlusOne, slot + 1);
        return null;
    }

    private static void MarkCurrentThreadBound(nint token)
    {
        uint plusOne = Volatile.Read(ref s_boundTlsSlotPlusOne);
        if (plusOne != 0 && token != 0)
        {
            Win32Lockdown.TlsSetValue(plusOne - 1, token);
        }
    }

    private static bool IsCurrentThreadBound(nint token)
    {
        uint plusOne = Volatile.Read(ref s_boundTlsSlotPlusOne);
        return plusOne != 0 && token != 0 && Win32Lockdown.TlsGetValue(plusOne - 1) == token;
    }

    /// <summary>
    /// The Windows lockdown sequence, in order, without modifying any DACL or
    /// mandatory label on the host file system.
    /// </summary>
    internal static Status Apply(Options opts)
    {
        if (s_boundTlsSlot.Value is { } tlsErr)
        {
            throw tlsErr;
        }
        Win32Lockdown.WsaStartup();
        if (opts.AllowOutboundNet || opts.PrewarmNetwork)
        {
            PrewarmWinsock();
        }
        nint primary = OpenPrimaryToken();
        var cleanup = new Stack<Action>();
        bool keep = false;
        try
        {
            TokenIdentity id = ReadTokenIdentity(primary);
            GrantDefaultDACL(primary, id);

            // Step 1: resolve and pin mount handles without changing NTFS ACLs.
            (SealedMountSet sealedMounts, List<string> mountsReal) = PinHostMounts(opts.Mounts ?? []);
            cleanup.Push(sealedMounts.Close);

            // Step 2: remove every privilege from the live primary token.
            RemoveAllTokenPrivileges(primary);

            // Step 3: start the file broker, the thread sweeper, and the
            // optional network broker before primary drops to Untrusted.
            WinMountBroker fileBroker = WinMountBroker.Start(primary, sealedMounts, CreateBrokerImpersonationToken);
            cleanup.Push(fileBroker.Stop);
            ThreadSweeper sweeper = ThreadSweeper.Prepare(primary, id);
            cleanup.Push(sweeper.Stop);
            WinNetBroker? netBroker = null;
            if (opts.AllowOutboundNet || opts.PreboundListeners > 0)
            {
                NetipAddr[]? bindAddrs = ParseAllowedBindAddrs(opts.AllowedBindAddrs);
                netBroker = WinNetBroker.Start(primary, id, opts.AllowOutboundNet, opts.PreboundListeners, opts.AllowLoopbackBind, bindAddrs, opts.DynamicListeners);
                cleanup.Push(netBroker.Stop);
            }

            // Step 4: build the Untrusted NULL_SID restricted token and verify
            // that unlisted file opens and raw WSASocket calls fail with it.
            nint restricted = CreateRestrictedImpersonationToken(primary, id);
            cleanup.Push(() => Win32Lockdown.Close(restricted));
            ProbeRestrictedOpenBlocked(restricted, mountsReal);
            ProbeRestrictedSocketBlocked(restricted);

            // Steps 5 to 7: create and assign the containment job.
            nint job = CreateContainmentJob(opts.CPUQuotaMillis);
            cleanup.Push(() => Win32Lockdown.Close(job));

            // Step 8: disallow win32k system calls.
            DisableWin32kSystemCalls();

            // Step 9: pre-warm threads, bind all non-broker threads to
            // restricted, and lower primary to Untrusted integrity.
            BindProcessThreads(primary, restricted);

            if (netBroker is not null)
            {
                WinNetBroker.Active = netBroker;
            }
            s_activeFileBroker = fileBroker;
            lock (s_handlesMu)
            {
                Volatile.Write(ref s_restrictedToken, restricted);
                s_containmentJob = job;
            }
            sweeper.Activate(restricted);
            keep = true;
            return new Status
            {
                NetworkOutboundBlocked = !opts.AllowOutboundNet,
                SubprocessBlocked = true,
                CPUQuotaEnforced = opts.CPUQuotaMillis > 0,
                Win32kBlocked = true,
                IntegrityDowngraded = true,
                UnboundFileOpenBlocked = true,
            };
        }
        finally
        {
            if (!keep)
            {
                while (cleanup.Count > 0)
                {
                    cleanup.Pop()();
                }
            }
            Win32Lockdown.Close(primary);
        }
    }

    /// <summary>
    /// Initializes Winsock, ConnectEx, and the completion port before the
    /// restricted token blocks DLL file opens in System32.
    /// </summary>
    private static void PrewarmWinsock()
    {
        try
        {
            using var ln = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            ln.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            ln.Listen(1);
            Task<Socket> accept = ln.AcceptAsync();
            using (var c = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                c.ConnectAsync(ln.LocalEndPoint!).Wait(TimeSpan.FromSeconds(1));
            }
            if (accept.Wait(TimeSpan.FromSeconds(1)))
            {
                accept.Result.Dispose();
            }
        }
        catch (Exception e) when (e is SocketException or AggregateException or ObjectDisposedException)
        {
        }
        try
        {
            using var pc = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            pc.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        }
        catch (SocketException)
        {
        }
    }

    /// <summary>
    /// Parks n worker threads, runs onParked, then releases them. The thread
    /// pool keeps its minimum number of threads, as Go keeps idle Ms.
    /// </summary>
    private static void PrewarmThreads(int n, Action onParked)
    {
        ThreadPool.GetMinThreads(out int workers, out int io);
        ThreadPool.SetMinThreads(Math.Max(workers, n), io);
        using var ready = new CountdownEvent(n);
        using var release = new ManualResetEventSlim();
        using var done = new CountdownEvent(n);
        for (int i = 0; i < n; i++)
        {
            ThreadPool.UnsafeQueueUserWorkItem(_ =>
            {
                ready.Signal();
                release.Wait();
                done.Signal();
            }, null);
        }
        ready.Wait();
        try
        {
            onParked();
        }
        finally
        {
            release.Set();
            done.Wait();
        }
    }

    private static void BindProcessThreads(nint primary, nint token)
    {
        uint pid = Win32Lockdown.CurrentProcessId;
        uint selfTid = Win32Lockdown.CurrentThreadId;
        int targetThreads = Math.Max(Environment.ProcessorCount * PrewarmThreadsPerCPU, MinPrewarmedThreads);
        PrewarmThreads(targetThreads, () => BindPeerThreadsOnce(pid, selfTid, token));
        BindPeerThreadsOnce(pid, selfTid, token);
        LowerTokenIntegrityToUntrusted(primary);
        BindPeerThreadsOnce(pid, selfTid, token);
        int err = Win32Lockdown.SetThreadToken(0, token);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: SetThreadToken(current thread): {WinErrText(err)}");
        }
        MarkCurrentThreadBound(token);
    }

    private static void BindPeerThreadsOnce(uint pid, uint selfTid, nint token)
    {
        lock (s_threadBindMu)
        {
            var threads = new List<(uint Tid, uint Pid)>();
            int err = Win32Lockdown.SnapshotThreads(threads);
            if (err != 0)
            {
                throw new LockdownException($"hostlockdown: CreateToolhelp32Snapshot: {WinErrText(err)}");
            }
            var peers = new List<nint>();
            try
            {
                foreach ((uint tid, uint owner) in threads)
                {
                    if (owner != pid || tid == selfTid || IsExcludedThread(tid))
                    {
                        continue;
                    }
                    if (Win32Lockdown.OpenThread(ThreadSetThreadToken, tid, out nint h) == 0)
                    {
                        peers.Add(h);
                    }
                }
                foreach (nint h in peers)
                {
                    err = Win32Lockdown.SetThreadToken(h, token);
                    if (err != 0)
                    {
                        throw new LockdownException($"hostlockdown: SetThreadToken(peer thread): {WinErrText(err)}");
                    }
                }
            }
            finally
            {
                foreach (nint h in peers)
                {
                    Win32Lockdown.Close(h);
                }
            }
        }
    }

    /// <summary>
    /// One dedicated thread that attaches a Low-integrity NULL_SID token
    /// before Apply lowers primary, then binds new peer threads every 2 ms
    /// (Go: winThreadSweeper).
    /// </summary>
    private sealed class ThreadSweeper
    {
        private readonly TaskCompletionSource<nint> _activate = new();
        private readonly CancellationTokenSource _stop = new();

        public static ThreadSweeper Prepare(nint primary, TokenIdentity id)
        {
            nint tok = CreateSweeperImpersonationToken(primary, id);
            var s = new ThreadSweeper();
            uint pid = Win32Lockdown.CurrentProcessId;
            var ready = new TaskCompletionSource<Exception?>();
            var t = new Thread(() => s.Run(tok, pid, ready)) { IsBackground = true, Name = "hostlockdown thread sweeper" };
            t.Start();
            Exception? e = ready.Task.GetAwaiter().GetResult();
            if (e is not null)
            {
                throw e;
            }
            return s;
        }

        private void Run(nint tok, uint pid, TaskCompletionSource<Exception?> ready)
        {
            uint tid = ExcludeCurrentThread();
            int setErr = Win32Lockdown.SetThreadToken(0, tok);
            Win32Lockdown.Close(tok);
            if (setErr != 0)
            {
                UnexcludeThread(tid);
                ready.SetResult(new LockdownException($"hostlockdown: SetThreadToken(thread sweeper): {WinErrText(setErr)}"));
                return;
            }
            ready.SetResult(null);
            nint restricted;
            try
            {
                restricted = _activate.Task.WaitAsync(_stop.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                UnexcludeThread(tid);
                return;
            }
            while (!_stop.IsCancellationRequested)
            {
                SweepUnboundPeerThreads(pid, tid, restricted);
                s_wakeThreadSweep.Receive((int)(ThreadSweepIntervalNanos / 1_000_000));
            }
            UnexcludeThread(tid);
        }

        public void Activate(nint restricted) => _activate.TrySetResult(restricted);

        public void Stop() => _stop.Cancel();
    }

    private static void SweepUnboundPeerThreads(uint pid, uint selfTid, nint token)
    {
        lock (s_threadBindMu)
        {
            if (s_hasNtGetNextThread && SweepViaNtGetNextThread(selfTid, token))
            {
                return;
            }
            SweepViaToolhelp(pid, selfTid, token);
        }
    }

    private static bool SweepViaNtGetNextThread(uint selfTid, nint token)
    {
        nint prev = 0;
        int visited = 0;
        while (true)
        {
            uint st = Win32Lockdown.NtGetNextThread(prev, ThreadSetThreadToken | ThreadQueryInformation, out nint next);
            if (prev != 0)
            {
                Win32Lockdown.Close(prev);
                prev = 0;
            }
            if (st != 0 || next == 0)
            {
                return visited > 0;
            }
            visited++;
            uint tid = Win32Lockdown.GetThreadId(next);
            if (tid != 0 && tid != selfTid && !IsExcludedThread(tid))
            {
                AttachIfUnbound(next, token);
            }
            prev = next;
        }
    }

    private static void SweepViaToolhelp(uint pid, uint selfTid, nint token)
    {
        var threads = new List<(uint Tid, uint Pid)>();
        if (Win32Lockdown.SnapshotThreads(threads) != 0)
        {
            return;
        }
        foreach ((uint tid, uint owner) in threads)
        {
            if (owner != pid || tid == selfTid || IsExcludedThread(tid))
            {
                continue;
            }
            if (Win32Lockdown.OpenThread(ThreadSetThreadToken | ThreadQueryInformation, tid, out nint h) != 0)
            {
                continue;
            }
            AttachIfUnbound(h, token);
            Win32Lockdown.Close(h);
        }
    }

    private static void AttachIfUnbound(nint thread, nint token)
    {
        const uint tokenQuery = 0x8;
        int err = Win32Lockdown.OpenThreadToken(thread, tokenQuery, true, out nint existing);
        if (err == 0)
        {
            Win32Lockdown.Close(existing);
            return;
        }
        if (err != ErrorNoToken)
        {
            return;
        }
        Win32Lockdown.SetThreadToken(thread, token);
    }

    /// <summary>
    /// Attaches the process-lifetime restricted token to the calling thread.
    /// Call it at the start of every vCPU thread.
    /// </summary>
    internal static void BindThread()
    {
        nint token = Volatile.Read(ref s_restrictedToken);
        if (token == 0)
        {
            throw new LockdownException("hostlockdown: Apply has not succeeded", LockdownErrorKind.NotLockedDown);
        }
        if (IsCurrentThreadBound(token))
        {
            return;
        }
        int err = Win32Lockdown.SetThreadToken(0, token);
        if (err != 0)
        {
            throw new LockdownException($"hostlockdown: SetThreadToken: {WinErrText(err)}");
        }
        MarkCurrentThreadBound(token);
        s_wakeThreadSweep.Notify();
    }
}
