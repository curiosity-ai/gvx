// The parts of Go's os/exec.Cmd and syscall.SysProcAttr that runsc uses to
// start the sandbox, gofer, and sidecar processes (Go: os/exec, syscall).

using Gvx.Errors;
using Gvx.Interop;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Runsc.Donation;

/// <summary>Credentials of a child process (Go: syscall.Credential).</summary>
public sealed class Credential
{
    public uint Uid { get; set; }

    public uint Gid { get; set; }

    public List<uint> Groups { get; set; } = [];

    public bool NoSetGroups { get; set; }
}

/// <summary>Linux process attributes (Go: syscall.SysProcAttr).</summary>
public sealed class SysProcAttr
{
    public bool Setsid { get; set; }

    public bool Setctty { get; set; }

    public bool Setpgid { get; set; }

    public int Pgid { get; set; }

    public int Ctty { get; set; }

    public ulong Cloneflags { get; set; }

    public int Pdeathsig { get; set; }

    public bool UseCgroupFD { get; set; }

    public int CgroupFD { get; set; }

    public List<IdMap>? UidMappings { get; set; }

    public List<IdMap>? GidMappings { get; set; }

    public bool GidMappingsEnableSetgroups { get; set; }

    public Credential? Credential { get; set; }

    public List<ulong> AmbientCaps { get; set; } = [];

    /// <summary>Stops the child at exec under ptrace (Go: SysProcAttr.Ptrace).</summary>
    public bool Ptrace { get; set; }
}

/// <summary>Thrown when a process cannot start (Go: the error of exec.Cmd.Start).</summary>
public sealed class ExecException(string message, Errno errno = Errno.NOERRNO) : RunscException(message)
{
    public Errno Errno { get; } = errno;
}

public sealed partial class ExecCmd
{
    /// <summary>
    /// Replaces process creation in tests: it receives the command and
    /// returns the pid to record, or throws. Null starts real processes.
    /// </summary>
    internal static Func<ExecCmd, int>? TestStarter { get; set; }

    // Children that an ExecCmd started and has not reaped yet, with a count
    // per pid: a reaped pid can be reused by the next fork before its first
    // waiter drops it. Forks hold the read side of s_forkLock until the pid
    // is registered, so OwnsChild sees every child forked before it.
    private static readonly ReaderWriterLockSlim s_forkLock = new();
    private static readonly Lock s_childMu = new();
    private static readonly Dictionary<int, int> s_children = [];
    private bool _registered;

    /// <summary>
    /// Whether pid is a child that an ExecCmd started and has not reaped.
    /// Waits for forks in flight, so a pid listed as a child before the call
    /// is either registered or not an ExecCmd child. Orphan reapers must skip
    /// these pids, or Wait fails with ECHILD.
    /// </summary>
    public static bool OwnsChild(int pid)
    {
        s_forkLock.EnterWriteLock();
        s_forkLock.ExitWriteLock();
        lock (s_childMu)
        {
            return s_children.ContainsKey(pid);
        }
    }

    private static void AddChild(int pid)
    {
        lock (s_childMu)
        {
            s_children[pid] = s_children.GetValueOrDefault(pid) + 1;
        }
    }

    private static void RemoveChild(int pid)
    {
        lock (s_childMu)
        {
            if (s_children.TryGetValue(pid, out int n))
            {
                if (n <= 1)
                {
                    s_children.Remove(pid);
                }
                else
                {
                    s_children[pid] = n - 1;
                }
            }
        }
    }

    /// <summary>The environment; null inherits the current one (Go: Cmd.Env).</summary>
    public List<string>? Env { get; set; }

    /// <summary>The working directory; empty inherits it.</summary>
    public string Dir { get; set; } = "";

    /// <summary>Standard input; null is /dev/null.</summary>
    public FileStream? Stdin { get; set; }

    /// <summary>Standard output; null is /dev/null.</summary>
    public FileStream? Stdout { get; set; }

    /// <summary>Standard error; null is /dev/null.</summary>
    public FileStream? Stderr { get; set; }

    /// <summary>Linux process attributes.</summary>
    public SysProcAttr? SysProcAttr { get; set; }

    /// <summary>The pid after Start, or 0.</summary>
    public int Pid { get; private set; }

    /// <summary>The wait status after Wait.</summary>
    public int WaitStatus { get; private set; }

    /// <summary>Go: exec.Command. A name without a slash is looked up in PATH.</summary>
    public static ExecCmd Command(string name, params IEnumerable<string> args)
    {
        var cmd = new ExecCmd { Path = name };
        if (!name.Contains('/'))
        {
            cmd.Path = LookPath(name) ?? name;
        }
        cmd.Args.Add(name);
        cmd.Args.AddRange(args);
        return cmd;
    }

    /// <summary>Go: exec.LookPath, without its error; null when not found.</summary>
    public static string? LookPath(string file)
    {
        foreach (string dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(':'))
        {
            string p = GoPath.Join(dir.Length == 0 ? "." : dir, file);
            if (GoOs.TryStat(p, out GoFileInfo fi) == Errno.NOERRNO && !fi.IsDir && (fi.Mode & 0x49 /* 0o111 */) != 0)
            {
                return p;
            }
        }
        return null;
    }

    /// <summary>The command line, as Go's Cmd.String prints it.</summary>
    public override string ToString() => string.Join(' ', [Path, .. Args.Skip(1)]);

    /// <summary>Starts the process (Go: Cmd.Start). Throws ExecException on failure.</summary>
    public void Start()
    {
        if (Pid != 0)
        {
            throw new ExecException("exec: already started");
        }
        if (TestStarter is { } t)
        {
            Pid = t(this);
            return;
        }
        var opened = new List<SafeFileHandle>();
        try
        {
            int Std(FileStream? f, FileAccess access)
            {
                if (f is not null)
                {
                    return GoFile.FdOf(f);
                }
                SafeFileHandle h = File.OpenHandle("/dev/null", FileMode.Open, access);
                opened.Add(h);
                return (int)h.DangerousGetHandle();
            }

            var files = new List<int> { Std(Stdin, FileAccess.Read), Std(Stdout, FileAccess.Write), Std(Stderr, FileAccess.Write) };
            foreach (FileStream f in ExtraFiles)
            {
                files.Add(GoFile.FdOf(f));
            }
            SysProcAttr sys = SysProcAttr ?? new SysProcAttr();
            var a = new ForkExecArgs
            {
                Path = Path,
                Argv = Args,
                Env = Env ?? [.. Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>().Select(e => $"{e.Key}={e.Value}")],
                Files = files,
                Dir = Dir.Length == 0 ? null : Dir,
                Cloneflags = sys.Cloneflags,
                Setsid = sys.Setsid,
                Setctty = sys.Setctty,
                Setpgid = sys.Setpgid,
                Pgid = sys.Pgid,
                Ctty = sys.Ctty,
                Pdeathsig = sys.Pdeathsig,
                UseCgroupFD = sys.UseCgroupFD,
                CgroupFD = sys.CgroupFD,
                UidMappings = sys.UidMappings,
                GidMappings = sys.GidMappings,
                GidMappingsEnableSetgroups = sys.GidMappingsEnableSetgroups,
                HasCredential = sys.Credential is not null,
                Uid = sys.Credential?.Uid ?? 0,
                Gid = sys.Credential?.Gid ?? 0,
                Groups = sys.Credential?.Groups ?? [],
                NoSetGroups = sys.Credential?.NoSetGroups ?? false,
                AmbientCaps = sys.AmbientCaps,
                Ptrace = sys.Ptrace,
            };
            int pid;
            s_forkLock.EnterReadLock();
            try
            {
                pid = a.Pdeathsig != 0 ? PdeathsigThread.Fork(() => ForkExec.Start(a)) : ForkExec.Start(a);
                if (pid > 0)
                {
                    AddChild(pid);
                    _registered = true;
                }
            }
            finally
            {
                s_forkLock.ExitReadLock();
            }
            if (pid < 0)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(pid);
                throw new ExecException($"fork/exec {Path}: {e.HostMessage()}", e);
            }
            Pid = pid;
        }
        finally
        {
            foreach (SafeFileHandle h in opened)
            {
                h.Dispose();
            }
        }
    }

    /// <summary>Waits for the process and returns its wait status (Go: Cmd.Wait, without the exit error).</summary>
    public int Wait()
    {
        if (Pid == 0)
        {
            throw new ExecException("exec: not started");
        }
        while (true)
        {
            long r = Posix.Wait4(Pid, out int status, 0);
            if (r == -(long)Errno.EINTR)
            {
                continue;
            }
            if (_registered)
            {
                _registered = false;
                RemoveChild(Pid);
            }
            if (r < 0)
            {
                throw new ExecException($"wait: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}", Gvx.Host.HostErrno.FromResult(r));
            }
            WaitStatus = status;
            return status;
        }
    }
}
