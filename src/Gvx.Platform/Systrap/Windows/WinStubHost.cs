// Port of pkg/sentry/platform/systrap/stubhost_windows.go and the event reply
// of fastpath_windows.go: the stub host, a child process of the Sentry that
// creates the confined stub processes, attaches them to the Sentry's debug
// object, and duplicates their handles into the Sentry. The Sentry talks to
// it over its standard input and output with fixed-size records.

using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Threading.Channels;
using Gvx.Interop;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>The confinement of the stubs (Go: confinement).</summary>
[Flags]
public enum Confine : uint
{
    /// <summary>A restricted low-integrity token in a one-process job.</summary>
    Token = 1,

    /// <summary>Win32k system calls are disabled.</summary>
    Win32k = 2,

    /// <summary>Strict handle checks, extension points disabled.</summary>
    Strict = 4,

    /// <summary>Fonts and remote images are disabled.</summary>
    ImageLoad = 8,
}

/// <summary>The handles of a new stub in the Sentry (Go: stubHandles).</summary>
public struct StubHandles
{
    public uint Pid;
    public uint Tid;
    public nint Proc;
    public nint Thread;
    public Confine Level;
    public EventHandles Events;
}

/// <summary>The wire protocol between the Sentry and the stub host (Go: the constants of stubhost_windows.go).</summary>
public static class StubHostProtocol
{
    /// <summary>The environment variable that makes a process the stub host; its value is the Sentry pid.</summary>
    public const string HostEnv = "GVX_SYSTRAP_STUBHOST";

    /// <summary>"GSH1".</summary>
    public const uint HostMagic = 0x31485347;

    public const uint OpNewStub = 1;
    public const uint OpSetDebug = 2;
    public const uint OpRelease = 3;
    public const uint OpNewEvents = 4;
    public const int ReqSize = 16;
    public const uint ProtocolVersion = 1;
    public const int RspSize = 72;

    /// <summary>Encodes a request.</summary>
    public static byte[] Request(uint op, ulong arg)
    {
        byte[] req = new byte[ReqSize];
        BinaryPrimitives.WriteUInt32LittleEndian(req, HostMagic);
        BinaryPrimitives.WriteUInt32LittleEndian(req.AsSpan(4), op);
        BinaryPrimitives.WriteUInt64LittleEndian(req.AsSpan(8), arg);
        return req;
    }

    /// <summary>Encodes a reply with the handles of a stub (Go: writeHostReply).</summary>
    public static byte[] HostReply(uint errno, StubHandles? sh, Confine level)
    {
        byte[] rsp = new byte[RspSize];
        BinaryPrimitives.WriteUInt32LittleEndian(rsp, HostMagic);
        BinaryPrimitives.WriteUInt32LittleEndian(rsp.AsSpan(4), errno);
        if (sh is { } s)
        {
            level = s.Level;
            BinaryPrimitives.WriteUInt32LittleEndian(rsp.AsSpan(8), s.Pid);
            BinaryPrimitives.WriteUInt32LittleEndian(rsp.AsSpan(12), s.Tid);
            BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(16), (ulong)s.Proc);
            BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(24), (ulong)s.Thread);
            BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(40), (ulong)s.Events.StubGuest);
            BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(48), (ulong)s.Events.StubHost);
            BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(56), (ulong)s.Events.Guest);
            BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(64), (ulong)s.Events.Host);
        }
        BinaryPrimitives.WriteUInt32LittleEndian(rsp.AsSpan(32), (uint)level);
        return rsp;
    }

    /// <summary>Encodes a reply with the handles of new events (Go: writeEventsReply).</summary>
    public static byte[] EventsReply(uint errno, EventHandles ev)
    {
        byte[] rsp = new byte[RspSize];
        BinaryPrimitives.WriteUInt32LittleEndian(rsp, HostMagic);
        BinaryPrimitives.WriteUInt32LittleEndian(rsp.AsSpan(4), errno);
        BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(8), (ulong)ev.StubGuest);
        BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(16), (ulong)ev.StubHost);
        BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(24), (ulong)ev.Guest);
        BinaryPrimitives.WriteUInt64LittleEndian(rsp.AsSpan(32), (ulong)ev.Host);
        return rsp;
    }

    /// <summary>Decodes a reply with the handles of a stub (Go: stubHost.newStub).</summary>
    public static StubHandles ParseHostReply(ReadOnlySpan<byte> rsp) => new()
    {
        Pid = BinaryPrimitives.ReadUInt32LittleEndian(rsp[8..]),
        Tid = BinaryPrimitives.ReadUInt32LittleEndian(rsp[12..]),
        Proc = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[16..]),
        Thread = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[24..]),
        Level = (Confine)BinaryPrimitives.ReadUInt32LittleEndian(rsp[32..]),
        Events = new EventHandles
        {
            StubGuest = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[40..]),
            StubHost = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[48..]),
            Guest = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[56..]),
            Host = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[64..]),
        },
    };

    /// <summary>Decodes a reply with the handles of new events (Go: stubHost.newEvents).</summary>
    public static EventHandles ParseEventsReply(ReadOnlySpan<byte> rsp) => new()
    {
        StubGuest = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[8..]),
        StubHost = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[16..]),
        Guest = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[24..]),
        Host = (nint)BinaryPrimitives.ReadUInt64LittleEndian(rsp[32..]),
    };

    /// <summary>The restricting SIDs of every stub besides the private SID (Go: stubBaseRestrictingSIDs).</summary>
    public static readonly string[] BaseRestrictingSIDs = ["S-1-1-0", "S-1-5-32-545", "S-1-5-12"];

    /// <summary>Formats a random private SID S-1-9-a-b-c-d from 16 bytes (Go: randomStubPrivateSID).</summary>
    public static string PrivateSID(ReadOnlySpan<byte> raw) =>
        $"S-1-9-{BinaryPrimitives.ReadUInt32LittleEndian(raw)}-{BinaryPrimitives.ReadUInt32LittleEndian(raw[4..])}-{BinaryPrimitives.ReadUInt32LittleEndian(raw[8..])}-{BinaryPrimitives.ReadUInt32LittleEndian(raw[12..])}";

    /// <summary>Whether a group SID keeps its rights in the stub token (Go: isStubAllowedGroupSID), from the SID string.</summary>
    public static bool IsAllowedGroupSID(string sid) => sid is "S-1-1-0" or "S-1-5-11" or "S-1-5-32-544" or "S-1-5-32-545";
}

/// <summary>The Sentry's side of the stub host (Go: stubHost).</summary>
[SupportedOSPlatform("windows")]
internal sealed class StubHost
{
    private const int HostExitTimeoutMs = 10000;

    private readonly Lock _mu = new();
    private readonly Process _proc;
    private readonly Stream _in;
    private readonly Stream _out;
    private nint _wait;

    /// <summary>The confinement that the host reported.</summary>
    public Confine Level;

    private StubHost(Process proc)
    {
        _proc = proc;
        _in = proc.StandardInput.BaseStream;
        _out = proc.StandardOutput.BaseStream;
    }

    /// <summary>Starts the stub host and gives it the debug object (Go: spawnStubHost).</summary>
    public static StubHost Spawn(nint debug)
    {
        string exe = Environment.ProcessPath ?? throw new Exception("find the Sentry executable: no process path");
        var psi = new ProcessStartInfo(exe)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = !WinDebugTrace.TraceEvents,
            UseShellExecute = false,
        };
        foreach (string a in StubHostArgs)
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment[StubHostProtocol.HostEnv] = Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture);
        Process proc;
        try
        {
            proc = Process.Start(psi) ?? throw new Exception("no process");
        }
        catch (Exception e)
        {
            throw WinErrors.Wrap("start the stub host", e);
        }
        var h = new StubHost(proc);
        byte[] rsp = new byte[StubHostProtocol.RspSize];
        try
        {
            h._out.ReadExactly(rsp);
        }
        catch (Exception e)
        {
            h.Close();
            throw WinErrors.Wrap("the stub host did not report ready", e);
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(rsp) != StubHostProtocol.HostMagic || BinaryPrimitives.ReadUInt32LittleEndian(rsp.AsSpan(4)) != 0)
        {
            h.Close();
            throw new Exception("the stub host sent a malformed ready message");
        }
        h.Level = (Confine)BinaryPrimitives.ReadUInt32LittleEndian(rsp.AsSpan(32));
        int err = Nt.OpenProcess(0x0040, false, (uint)proc.Id, out nint hostProc); // PROCESS_DUP_HANDLE
        if (err != 0)
        {
            h.Close();
            throw WinErrors.Wrap("open the stub host", new Win32Error(err));
        }
        try
        {
            err = Nt.DuplicateHandleTo(Nt.CurrentProcess(), debug, hostProc, 0, 2, out nint dup); // DUPLICATE_SAME_ACCESS
            if (err != 0)
            {
                h.Close();
                throw WinErrors.Wrap("give the debug object to the stub host", new Win32Error(err));
            }
            try
            {
                h._in.Write(StubHostProtocol.Request(StubHostProtocol.OpSetDebug, (ulong)dup));
                h._in.Flush();
            }
            catch (Exception e)
            {
                h.Close();
                throw WinErrors.Wrap("send the debug object to the stub host", e);
            }
            try
            {
                h._out.ReadExactly(rsp);
            }
            catch (Exception e)
            {
                h.Close();
                throw WinErrors.Wrap("the stub host did not accept the debug object", e);
            }
        }
        finally
        {
            Win32.Close(hostProc);
        }
        err = Nt.OpenProcess(0x00100000 | 0x1000, false, (uint)proc.Id, out nint wait); // SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
        if (err != 0)
        {
            h.Close();
            throw WinErrors.Wrap("open the stub host for waiting", new Win32Error(err));
        }
        h._wait = wait;
        return h;
    }

    /// <summary>The arguments of the stub host process; empty, as Go runs the executable without arguments.</summary>
    public static string[] StubHostArgs { get; set; } = [];

    private byte[] RoundTrip(uint op, ulong arg)
    {
        try
        {
            _in.Write(StubHostProtocol.Request(op, arg));
            _in.Flush();
        }
        catch (Exception e)
        {
            throw WinErrors.Wrap("send to the stub host", e);
        }
        byte[] rsp = new byte[StubHostProtocol.RspSize];
        try
        {
            _out.ReadExactly(rsp);
        }
        catch (Exception e)
        {
            throw WinErrors.Wrap("read from the stub host", e);
        }
        if (BinaryPrimitives.ReadUInt32LittleEndian(rsp) != StubHostProtocol.HostMagic)
        {
            throw new Exception("the stub host sent a malformed reply");
        }
        return rsp;
    }

    /// <summary>Asks for a new stub (Go: newStub).</summary>
    public StubHandles NewStub()
    {
        lock (_mu)
        {
            byte[] rsp = RoundTrip(StubHostProtocol.OpNewStub, 0);
            uint errno = BinaryPrimitives.ReadUInt32LittleEndian(rsp.AsSpan(4));
            if (errno != 0)
            {
                throw WinErrors.Wrap("the stub host could not create a stub", new Win32Error((int)errno));
            }
            StubHandles sh = StubHostProtocol.ParseHostReply(rsp);
            Level = sh.Level;
            return sh;
        }
    }

    /// <summary>Asks for the events of another fast slot of a stub (Go: newEvents).</summary>
    public EventHandles NewEvents(uint pid)
    {
        lock (_mu)
        {
            byte[] rsp = RoundTrip(StubHostProtocol.OpNewEvents, pid);
            uint errno = BinaryPrimitives.ReadUInt32LittleEndian(rsp.AsSpan(4));
            if (errno != 0)
            {
                throw WinErrors.Wrap("the stub host could not create events", new Win32Error((int)errno));
            }
            return StubHostProtocol.ParseEventsReply(rsp);
        }
    }

    /// <summary>Tells the host that a stub ended (Go: release).</summary>
    public void Release(uint pid)
    {
        lock (_mu)
        {
            try
            {
                RoundTrip(StubHostProtocol.OpRelease, pid);
            }
            catch (Exception)
            {
            }
        }
    }

    /// <summary>Closes the pipe and waits for the host to exit (Go: close).</summary>
    public void Close()
    {
        try
        {
            _in.Close();
        }
        catch (Exception)
        {
        }
        try
        {
            if (_wait == 0)
            {
                _proc.WaitForExit();
                return;
            }
            uint ev = Nt.WaitForSingleObject(_wait, HostExitTimeoutMs, out int err);
            if (err != 0)
            {
                throw WinErrors.Wrap("wait for the stub host", new Win32Error(err));
            }
            if (ev != WinNt.WaitObject0)
            {
                throw new Exception("the stub host did not exit after its pipe closed");
            }
        }
        finally
        {
            if (_wait != 0)
            {
                Win32.Close(_wait);
                _wait = 0;
            }
            _out.Close();
        }
    }
}

/// <summary>A stub that the host started and that waits for the debug object (Go: preparedStub).</summary>
[SupportedOSPlatform("windows")]
internal sealed class PreparedStub
{
    public Nt.ProcessInformation Pi;
    public Confine Level;
    public nint Job;
    public nint EvGuest;
    public nint EvHost;
    public nint StubGuest;
    public nint StubHost;

    public void Destroy()
    {
        if (EvGuest != 0)
        {
            Win32.Close(EvGuest);
        }
        if (EvHost != 0)
        {
            Win32.Close(EvHost);
        }
        if (Pi.Process != 0)
        {
            Nt.TerminateProcessWin32(Pi.Process, 1);
        }
        if (Pi.Thread != 0)
        {
            Win32.Close(Pi.Thread);
        }
        if (Job != 0)
        {
            Win32.Close(Job);
        }
        if (Pi.Process != 0)
        {
            Nt.WaitForSingleObject(Pi.Process, 1000, out _);
            Win32.Close(Pi.Process);
        }
    }
}

/// <summary>The stub host process: it serves the requests of the Sentry (Go: stubHostLoop and runStubHost).</summary>
[SupportedOSPlatform("windows")]
public sealed class StubHostLoop
{
    private const int PoolDepth = 12;
    private const int PoolWorkers = 2;
    private const uint EventStubAccess = 0x100002; // EVENT_MODIFY_STATE | SYNCHRONIZE

    private nint _sentry;
    private Confine _level;
    private string _exe = "";
    private readonly Lock _imageMu = new();
    private StubImageFile? _image;
    private readonly Dictionary<uint, nint> _jobs = [];
    private readonly Dictionary<uint, nint> _procs = [];
    private nint _debug;
    private int _poolStarted;
    private Channel<PreparedStub>? _ready;
    private CancellationTokenSource? _stopPool;
    private readonly List<Thread> _poolThreads = [];

    /// <summary>
    /// Runs the stub host when GVX_SYSTRAP_STUBHOST is set and exits the
    /// process with its code; returns otherwise. Call it first in Main (Go:
    /// the init function of stubhost_windows.go).
    /// </summary>
    public static void MaybeRun()
    {
        string? v = Environment.GetEnvironmentVariable(StubHostProtocol.HostEnv);
        if (v is null || !OperatingSystem.IsWindows())
        {
            return;
        }
        if (!uint.TryParse(v, out uint pid))
        {
            Environment.Exit(2);
        }
        Environment.Exit(new StubHostLoop().Run(pid, Console.OpenStandardInput(), Console.OpenStandardOutput()));
    }

    /// <summary>Serves the requests of the Sentry (Go: runStubHost).</summary>
    public int Run(uint sentryPID, Stream input, Stream output)
    {
        if (Nt.OpenProcess(0x0040, false, sentryPID, out _sentry) != 0)
        {
            return 3;
        }
        string? exe = Environment.ProcessPath;
        if (exe is null)
        {
            return 4;
        }
        _exe = exe;
        try
        {
            using StubIdentity id = StubIdentity.New();
            _level = id.Level;
        }
        catch (Exception)
        {
            return 5;
        }
        try
        {
            _image = StubImageFile.Create(Path.GetTempPath());
        }
        catch (Exception e)
        {
            if (WinDebugTrace.TraceEvents)
            {
                WinDebugTrace.Tracef($"stub host: no stub image, the stubs run the executable of the host: {e.Message}");
            }
        }
        try
        {
            output.Write(StubHostProtocol.HostReply(0, null, _level));
            output.Flush();
            byte[] req = new byte[StubHostProtocol.ReqSize];
            while (true)
            {
                try
                {
                    input.ReadExactly(req);
                }
                catch (Exception)
                {
                    return 0;
                }
                if (BinaryPrimitives.ReadUInt32LittleEndian(req) != StubHostProtocol.HostMagic)
                {
                    return 7;
                }
                ulong arg = BinaryPrimitives.ReadUInt64LittleEndian(req.AsSpan(8));
                byte[] rsp;
                switch (BinaryPrimitives.ReadUInt32LittleEndian(req.AsSpan(4)))
                {
                    case StubHostProtocol.OpSetDebug:
                        _debug = (nint)arg;
                        StartPool();
                        rsp = StubHostProtocol.HostReply(0, null, _level);
                        break;
                    case StubHostProtocol.OpRelease:
                        Release((uint)arg);
                        rsp = StubHostProtocol.HostReply(0, null, _level);
                        break;
                    case StubHostProtocol.OpNewEvents:
                    {
                        uint errno = 0;
                        EventHandles ev = default;
                        try
                        {
                            ev = NewEvents((uint)arg);
                        }
                        catch (Exception e)
                        {
                            errno = ErrnoOf(e);
                        }
                        rsp = StubHostProtocol.EventsReply(errno, ev);
                        break;
                    }
                    case StubHostProtocol.OpNewStub:
                    {
                        uint errno = 0;
                        StubHandles? sh = null;
                        try
                        {
                            sh = NewStub();
                        }
                        catch (Exception e)
                        {
                            errno = ErrnoOf(e);
                        }
                        rsp = StubHostProtocol.HostReply(errno, sh, _level);
                        break;
                    }
                    default:
                        return 7;
                }
                try
                {
                    output.Write(rsp);
                    output.Flush();
                }
                catch (Exception)
                {
                    return 6;
                }
            }
        }
        catch (Exception)
        {
            return 6;
        }
        finally
        {
            Shutdown();
            lock (_imageMu)
            {
                _image?.Close();
            }
        }
    }

    // ERROR_GEN_FAILURE unless the error carries a Win32 code.
    private static uint ErrnoOf(Exception e) => WinErrors.As<Win32Error>(e) is { } w ? (uint)w.Code : 31;

    private void Release(uint pid)
    {
        if (_jobs.Remove(pid, out nint job))
        {
            Win32.Close(job);
        }
        if (_procs.Remove(pid, out nint proc))
        {
            Win32.Close(proc);
        }
    }

    private void StartPool()
    {
        if (Interlocked.Exchange(ref _poolStarted, 1) != 0)
        {
            return;
        }
        _ready = Channel.CreateBounded<PreparedStub>(PoolDepth);
        _stopPool = new CancellationTokenSource();
        for (int i = 0; i < PoolWorkers; i++)
        {
            var t = new Thread(FillPool) { IsBackground = true };
            _poolThreads.Add(t);
            t.Start();
        }
    }

    private void FillPool()
    {
        int backoff = 10;
        CancellationToken stop = _stopPool!.Token;
        while (!stop.IsCancellationRequested)
        {
            PreparedStub prep;
            try
            {
                prep = PrepareStub();
            }
            catch (Exception)
            {
                if (stop.WaitHandle.WaitOne(backoff))
                {
                    return;
                }
                backoff = Math.Min(2 * backoff, 2000);
                continue;
            }
            backoff = 10;
            try
            {
                _ready!.Writer.WriteAsync(prep, stop).AsTask().GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                prep.Destroy();
                return;
            }
        }
    }

    // attachPrepared takes a prepared stub and attaches the debug object (Go: attachPrepared).
    private PreparedStub AttachPrepared()
    {
        if (_ready is not null && _ready.Reader.TryRead(out PreparedStub? p))
        {
            if (Nt.DebugActiveProcess(p.Pi.Process, _debug) < 0x80000000)
            {
                return p;
            }
            p.Destroy();
        }
        PreparedStub prep = PrepareStub();
        uint st = Nt.DebugActiveProcess(prep.Pi.Process, _debug);
        if (WinNt.Check("NtDebugActiveProcess", st) is { } err)
        {
            prep.Destroy();
            throw err;
        }
        return prep;
    }

    private void Shutdown()
    {
        if (_stopPool is not null)
        {
            _stopPool.Cancel();
            foreach (Thread t in _poolThreads)
            {
                t.Join();
            }
            while (_ready!.Reader.TryRead(out PreparedStub? p))
            {
                p.Destroy();
            }
            _stopPool = null;
        }
        foreach (nint job in _jobs.Values)
        {
            Win32.Close(job);
        }
        _jobs.Clear();
        foreach (nint proc in _procs.Values)
        {
            Nt.WaitForSingleObject(proc, 1000, out _);
            Win32.Close(proc);
        }
        _procs.Clear();
    }

    // newEvents creates the two events of another fast slot of a stub (Go: newEvents).
    private EventHandles NewEvents(uint pid)
    {
        if (!_procs.TryGetValue(pid, out nint proc))
        {
            throw new Win32Error(1168); // ERROR_NOT_FOUND
        }
        var o = new EventHandles();
        var inSentry = new List<nint>();
        nint self = Nt.CurrentProcess();
        try
        {
            for (int i = 0; i < 2; i++)
            {
                nint ev = WinNt.CreateAutoResetEvent();
                try
                {
                    int err = Nt.DuplicateHandleTo(self, ev, proc, EventStubAccess, 0, out nint stub);
                    if (err != 0)
                    {
                        throw WinErrors.Wrap("DuplicateHandle(event to the stub)", new Win32Error(err));
                    }
                    err = Nt.DuplicateHandleTo(self, ev, _sentry, 0, 2, out nint sentry);
                    if (err != 0)
                    {
                        throw WinErrors.Wrap("DuplicateHandle(event to the Sentry)", new Win32Error(err));
                    }
                    inSentry.Add(sentry);
                    if (i == 0)
                    {
                        o.StubGuest = stub;
                        o.Guest = sentry;
                    }
                    else
                    {
                        o.StubHost = stub;
                        o.Host = sentry;
                    }
                }
                finally
                {
                    Win32.Close(ev);
                }
            }
            return o;
        }
        catch (Exception)
        {
            foreach (nint h in inSentry)
            {
                Nt.CloseRemoteHandle(_sentry, h);
            }
            throw;
        }
    }

    // prepareStub starts a suspended stub in a job with its two events (Go: prepareStub).
    private PreparedStub PrepareStub()
    {
        (Nt.ProcessInformation pi, Confine level) = StartStubProcess();
        var prep = new PreparedStub { Pi = pi, Level = level };
        try
        {
            prep.Job = CreateStubJob();
            int err = Nt.AssignProcessToJobObject(prep.Job, pi.Process);
            if (err != 0)
            {
                throw WinErrors.Wrap("AssignProcessToJobObject", new Win32Error(err));
            }
            nint self = Nt.CurrentProcess();
            prep.EvGuest = WinNt.CreateAutoResetEvent();
            err = Nt.DuplicateHandleTo(self, prep.EvGuest, pi.Process, EventStubAccess, 0, out prep.StubGuest);
            if (err != 0)
            {
                throw WinErrors.Wrap("DuplicateHandle(event to the stub)", new Win32Error(err));
            }
            prep.EvHost = WinNt.CreateAutoResetEvent();
            err = Nt.DuplicateHandleTo(self, prep.EvHost, pi.Process, EventStubAccess, 0, out prep.StubHost);
            if (err != 0)
            {
                throw WinErrors.Wrap("DuplicateHandle(event to the stub)", new Win32Error(err));
            }
            return prep;
        }
        catch (Exception)
        {
            prep.Destroy();
            throw;
        }
    }

    // newStub attaches a prepared stub and duplicates its handles into the Sentry (Go: newStub).
    private StubHandles NewStub()
    {
        if (_debug == 0)
        {
            throw new Exception("the Sentry sent no debug object");
        }
        PreparedStub prep = AttachPrepared();
        var inSentry = new List<nint>();
        bool ok = false;
        try
        {
            nint self = Nt.CurrentProcess();
            nint Dup(nint src)
            {
                int err = Nt.DuplicateHandleTo(self, src, _sentry, 0, 2, out nint dst);
                if (err != 0)
                {
                    throw WinErrors.Wrap("DuplicateHandle(to the Sentry)", new Win32Error(err));
                }
                inSentry.Add(dst);
                return dst;
            }
            nint proc = Dup(prep.Pi.Process);
            nint thread = Dup(prep.Pi.Thread);
            nint guest = Dup(prep.EvGuest);
            nint host = Dup(prep.EvHost);
            Win32.Close(prep.Pi.Thread);
            prep.Pi.Thread = 0;
            Win32.Close(prep.EvGuest);
            prep.EvGuest = 0;
            Win32.Close(prep.EvHost);
            prep.EvHost = 0;
            _jobs[prep.Pi.ProcessId] = prep.Job;
            _procs[prep.Pi.ProcessId] = prep.Pi.Process;
            ok = true;
            return new StubHandles
            {
                Pid = prep.Pi.ProcessId,
                Tid = prep.Pi.ThreadId,
                Proc = proc,
                Thread = thread,
                Level = prep.Level,
                Events = new EventHandles { StubGuest = prep.StubGuest, StubHost = prep.StubHost, Guest = guest, Host = host },
            };
        }
        finally
        {
            if (!ok)
            {
                foreach (nint h in inSentry)
                {
                    Nt.CloseRemoteHandle(_sentry, h);
                }
                prep.Destroy();
            }
        }
    }

    // startStubProcess starts the stub image, or the executable of the host (Go: startStubProcess).
    private (Nt.ProcessInformation, Confine) StartStubProcess()
    {
        StubImageFile? img;
        lock (_imageMu)
        {
            img = _image;
        }
        if (img is null)
        {
            return CreateProcessFor(_exe);
        }
        try
        {
            return CreateProcessFor(img.Path);
        }
        catch (Exception err)
        {
            lock (_imageMu)
            {
                if (_image == img && _image is not null)
                {
                    if (WinDebugTrace.TraceEvents)
                    {
                        WinDebugTrace.Tracef($"stub host: the stub image {_image.Path} did not start, the stubs run the executable of the host: {err.Message}");
                    }
                    _image.Close();
                    _image = null;
                }
            }
            try
            {
                return CreateProcessFor(_exe);
            }
            catch (Exception exeErr)
            {
                throw new WinWrapError($"{exeErr.Message} (the stub image failed first: {err.Message})", exeErr);
            }
        }
    }

    private (Nt.ProcessInformation, Confine) CreateProcessFor(string path)
    {
        const ulong baseStrict = StubIdentity.MitigationWin32kSystemCallDisable | StubIdentity.MitigationStrictHandleChecks | StubIdentity.MitigationExtensionPointDisable;
        const ulong imageHardening = StubIdentity.MitigationFontDisable | StubIdentity.MitigationImageLoadNoRemote;
        (ulong Bits, Confine Level)[] policies =
        [
            (baseStrict | imageHardening, Confine.Token | Confine.Win32k | Confine.Strict | Confine.ImageLoad),
            (baseStrict, Confine.Token | Confine.Win32k | Confine.Strict),
            (StubIdentity.MitigationWin32kSystemCallDisable, Confine.Token | Confine.Win32k),
            (0, Confine.Token),
        ];
        using StubIdentity id = StubIdentity.New();
        Exception? lastErr = null;
        foreach ((ulong bits, Confine level) in policies)
        {
            const uint flags = 0x00000004 | 0x08000000; // CREATE_SUSPENDED | CREATE_NO_WINDOW
            int err = Nt.CreateProcessAsUser(id.Token, $"\"{path}\" stub", flags, bits, out Nt.ProcessInformation pi, out string call);
            if (err == 0)
            {
                return (pi, level);
            }
            lastErr = WinErrors.Wrap(call, new Win32Error(err));
            if (WinDebugTrace.TraceEvents)
            {
                WinDebugTrace.Tracef($"stub host: policy {WinNt.Hex(bits)} failed: {lastErr.Message}");
            }
        }
        throw lastErr!;
    }

    // createStubJob creates the job of one stub: one process, killed on close, no UI (Go: createStubJob).
    private static nint CreateStubJob()
    {
        int err = Nt.CreateJobObject(out nint job);
        if (err != 0)
        {
            throw WinErrors.Wrap("CreateJobObject", new Win32Error(err));
        }
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION: LimitFlags at 16, ActiveProcessLimit at 32; 144 bytes.
        byte[] ext = new byte[144];
        BinaryPrimitives.WriteUInt32LittleEndian(ext.AsSpan(16), 0x00000008 | 0x00002000); // ACTIVE_PROCESS | KILL_ON_JOB_CLOSE
        BinaryPrimitives.WriteUInt32LittleEndian(ext.AsSpan(32), 1);
        err = Nt.SetInformationJobObject(job, 9, ext);
        if (err != 0)
        {
            Win32.Close(job);
            throw WinErrors.Wrap("SetInformationJobObject(limits)", new Win32Error(err));
        }
        byte[] ui = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(ui, 0xFF);
        err = Nt.SetInformationJobObject(job, 4, ui);
        if (err != 0)
        {
            Win32.Close(job);
            throw WinErrors.Wrap("SetInformationJobObject(UI restrictions)", new Win32Error(err));
        }
        return job;
    }
}

/// <summary>The restricted token and object security of one stub (Go: newStubIdentity).</summary>
[SupportedOSPlatform("windows")]
internal sealed class StubIdentity : IDisposable
{
    public const ulong MitigationStrictHandleChecks = 1UL << 24;
    public const ulong MitigationWin32kSystemCallDisable = 1UL << 28;
    public const ulong MitigationExtensionPointDisable = 1UL << 32;
    public const ulong MitigationFontDisable = 1UL << 48;
    public const ulong MitigationImageLoadNoRemote = 1UL << 52;

    private const uint SeGroupEnabled = 0x4;
    private const uint SeGroupUseForDenyOnly = 0x10;
    private const uint SeGroupLogonId = 0xC0000000;
    private const uint SeGroupIntegrity = 0x20;

    public nint Token;
    public Confine Level;
    private nint _sd;
    private readonly List<nint> _sids = [];

    public void Dispose()
    {
        if (Token != 0)
        {
            Win32.Close(Token);
            Token = 0;
        }
        Nt.Free(_sd);
        foreach (nint s in _sids)
        {
            Nt.Free(s);
        }
        _sids.Clear();
    }

    private nint Sid(string sddl)
    {
        int err = Nt.StringToSid(sddl, out nint sid);
        if (err != 0)
        {
            throw WinErrors.Wrap($"restricting SID {sddl}", new Win32Error(err));
        }
        _sids.Add(sid);
        return sid;
    }

    /// <summary>A restricted, low-integrity token with a private SID (Go: newStubIdentity).</summary>
    public static StubIdentity New()
    {
        byte[] raw = RandomNumberGenerator.GetBytes(16);
        string privSID = StubHostProtocol.PrivateSID(raw);
        var id = new StubIdentity();
        try
        {
            id.Build(privSID, [privSID, .. StubHostProtocol.BaseRestrictingSIDs]);
            return id;
        }
        catch (Exception)
        {
            id.Dispose();
            throw;
        }
    }

    private void Build(string privateSID, string[] restrictingSIDs)
    {
        // TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | TOKEN_ADJUST_PRIVILEGES
        int err = Nt.OpenProcessToken(0x0002 | 0x0008 | 0x0001 | 0x0080 | 0x0100 | 0x0020, out nint self);
        if (err != 0)
        {
            throw WinErrors.Wrap("OpenProcessToken", new Win32Error(err));
        }
        try
        {
            var restrict = new List<(nint, uint)>();
            foreach (string s in restrictingSIDs)
            {
                restrict.Add((Sid(s), 0));
            }
            err = Nt.GetTokenInformation(self, 1, out byte[] userInfo); // TokenUser
            if (err != 0)
            {
                throw WinErrors.Wrap("GetTokenUser", new Win32Error(err));
            }
            err = Nt.GetTokenInformation(self, 2, out byte[] groups); // TokenGroups
            if (err != 0)
            {
                throw WinErrors.Wrap("GetTokenGroups", new Win32Error(err));
            }
            var deny = DenyOnlySIDs(groups);
            err = Nt.CreateRestrictedToken(self, 0x1, [.. deny], [.. restrict], out Token); // DISABLE_MAX_PRIVILEGE
            if (err != 0)
            {
                throw WinErrors.Wrap("CreateRestrictedToken", new Win32Error(err));
            }
            nint userSid = (nint)BitConverter.ToUInt64(userInfo, 0);
            string sddl = "D:P(A;;GA;;;" + Nt.SidToString(userSid) + ")(A;;GA;;;SY)(A;;GA;;;" + privateSID + ")";
            err = Nt.SecurityDescriptorFromString(sddl, out _sd);
            if (err != 0)
            {
                throw WinErrors.Wrap("build the security descriptor of the stub", new Win32Error(err));
            }
            SetDefaultDacl();
            err = Nt.RemoveAllPrivileges(Token, out uint remaining, out string call);
            if (err != 0)
            {
                throw WinErrors.Wrap(call, new Win32Error(err));
            }
            if (remaining != 0)
            {
                throw new Exception($"stub token retained {remaining} privileges after removal");
            }
            SetLowIntegrity();
            Level = Confine.Token;
        }
        finally
        {
            Win32.Close(self);
        }
    }

    // stubDenyOnlySIDs marks every enabled group but the allowed ones deny-only (Go: stubDenyOnlySIDs).
    private static List<(nint, uint)> DenyOnlySIDs(byte[] groups)
    {
        var o = new List<(nint, uint)>();
        uint count = BitConverter.ToUInt32(groups, 0);
        // TOKEN_GROUPS: GroupCount, padding, then SID_AND_ATTRIBUTES of 16 bytes.
        for (int i = 0; i < count; i++)
        {
            int off = 8 + (i * 16);
            nint sid = (nint)BitConverter.ToUInt64(groups, off);
            uint attrs = BitConverter.ToUInt32(groups, off + 8);
            if ((attrs & SeGroupIntegrity) != 0 || (attrs & SeGroupUseForDenyOnly) != 0 ||
                (attrs & SeGroupLogonId) == SeGroupLogonId || (attrs & SeGroupEnabled) == 0)
            {
                continue;
            }
            if (Nt.SidValid(sid) && StubHostProtocol.IsAllowedGroupSID(Nt.SidToString(sid)))
            {
                continue;
            }
            o.Add((sid, SeGroupUseForDenyOnly));
        }
        return o;
    }

    private void SetDefaultDacl()
    {
        int err = Nt.SecurityDescriptorDacl(_sd, out nint acl);
        if (err != 0)
        {
            throw WinErrors.Wrap("read the default DACL of the stub token", new Win32Error(err));
        }
        err = Nt.SetTokenDefaultDacl(Token, acl);
        if (err != 0)
        {
            throw WinErrors.Wrap("SetTokenInformation(TokenDefaultDacl)", new Win32Error(err));
        }
    }

    private void SetLowIntegrity()
    {
        nint sid = Sid("S-1-16-4096");
        int err = Nt.SetTokenIntegrity(Token, sid, SeGroupIntegrity);
        if (err != 0)
        {
            throw WinErrors.Wrap("SetTokenInformation(TokenIntegrityLevel)", new Win32Error(err));
        }
    }
}
