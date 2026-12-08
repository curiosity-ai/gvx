// Port of runsc/gvisorbinaries/gvisorbinaries.go: resolves and executes the
// sidecar binaries that runsc needs at run time.
//
// A sidecar lives in a "gvisor-bin/" directory next to the main binary.
// GVISOR_ENFORCE_RELEASE makes release skew between runsc and a sidecar
// obvious: "<label>" panics in the sidecar on any other build label; "SKIP"
// or "SKIP:<expected>" only warns; "TESTONLY_SKIP[:<expected>]" logs at
// info level. Spawning a sidecar always sets the variable in its
// environment.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Donation;
using RunscVersion = Gvx.Runsc.Version.Version;

namespace Gvx.Runsc.Gvisorbinaries;

/// <summary>Options to execute a sidecar binary with (Go: gvisorbinaries.Options).</summary>
public sealed class Options
{
    /// <summary>The arguments; Argv[0] is the invoked name. Empty means the resolved path alone.</summary>
    public List<string> Argv { get; set; } = [];

    /// <summary>The environment of the process.</summary>
    public List<string> Envv { get; set; } = [];

    /// <summary>Descriptors for a forked process; entry i becomes descriptor i. ForkExec only.</summary>
    public List<int> Files { get; set; } = [];

    /// <summary>Linux process attributes. ForkExec only.</summary>
    public SysProcAttr? SysProcAttr { get; set; }

    /// <summary>The argv in Go's %v form.</summary>
    public override string ToString() => "[" + string.Join(' ', Argv) + "]";
}

/// <summary>A sidecar binary (Go: gvisorbinaries.Binary).</summary>
public sealed class Binary(string name)
{
    /// <summary>The file name of the binary.</summary>
    public string Name { get; } = name;

    /// <summary>The path of a usable copy of the binary. Throws if it is missing or not executable.</summary>
    public string Path()
    {
        string dir = Gvisorbinaries.Dir();
        string p = GoPath.Join(dir, Name);
        GoFileInfo fi = GoOs.Stat(p);
        if ((fi.Mode & 0xf000) != 0x8000)
        {
            throw new RunscException($"{GoText.Quote(p)} is not a regular file");
        }
        if ((fi.Mode & 0x49 /* 0o111 */) == 0)
        {
            throw new RunscException($"{GoText.Quote(p)} is not executable");
        }
        return p;
    }

    /// <summary>Path, or null with the error.</summary>
    public string? TryPath(out Exception? err)
    {
        try
        {
            err = null;
            return Path();
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            err = e;
            return null;
        }
    }

    private string ExpectedPath() => GoPath.Join(Gvisorbinaries.Dir(), Name);

    private RunscException NotAvailableError() =>
        new($"sidecar binary {GoText.Quote(Name)} not found (expected at {GoText.Quote(ExpectedPath())}); install it per https://gvisor.dev/docs/user_guide/install/ instructions");

    /// <summary>Replaces the current process with the binary. Returns only by throwing.</summary>
    public void Exec(Options opts)
    {
        opts.Envv = Gvisorbinaries.WithEnforceRelease(opts.Envv);
        if (TryPath(out _) is { } p)
        {
            Log.Infof($"sidecar {GoText.Quote(Name)} found: executing {p} ({opts})");
            Gvisorbinaries.ExecDisk(p, opts);
        }
        throw NotAvailableError();
    }

    /// <summary>Runs the binary in a new process and returns its pid.</summary>
    public int ForkExec(Options opts)
    {
        opts.Envv = Gvisorbinaries.WithEnforceRelease(opts.Envv);
        if (TryPath(out _) is { } p)
        {
            Log.Infof($"sidecar {GoText.Quote(Name)}: executing {p} ({opts})");
            return Gvisorbinaries.ForkExecDisk(p, opts);
        }
        throw NotAvailableError();
    }
}

/// <summary>Sidecar binary resolution (Go: package gvisorbinaries).</summary>
public static class Gvisorbinaries
{
    private const string BinDirName = "gvisor-bin";
    private const string SidecarBinariesDirEnv = "GVISOR_SIDECAR_BINARIES_DIR";
    private const string EnforceReleaseEnv = "GVISOR_ENFORCE_RELEASE";
    private const string EnforceReleaseSkip = "SKIP";
    private const string EnforceReleaseTestonlySkip = "TESTONLY_SKIP";
    private const string BuildkiteTestVersion = "buildkite-test-branch-dirty";

    /// <summary>Whether Exec and ForkExec enforce the release of sidecars. Set from the config flag.</summary>
    public static SidecarReleasePolicy ReleaseEnforcementPolicy { get; set; } = SidecarReleasePolicy.Never;

    /// <summary>The runsc metric-server sidecar.</summary>
    public static readonly Binary MetricServer = new("runsc-metric-server");

    /// <summary>The checkpoint gofer sidecar.</summary>
    public static readonly Binary CheckpointGofer = new("checkpointgofer");

    /// <summary>The netgofer sidecar.</summary>
    public static readonly Binary Netgofer = new("runsc-netgofer");

    /// <summary>The sentry (kernel) sidecar.</summary>
    public static readonly Binary GvisorSentry = new("gvisor_sentry");

    /// <summary>The sentry with a plugin network stack. Not part of All.</summary>
    public static readonly Binary GvisorSentryPluginStack = new("gvisor_sentry_plugin_stack");

    /// <summary>The C binary that runs ahead of GvisorSentry.</summary>
    public static readonly Binary GvisorSentryPrewarmer = new("gvisor-sentry-prewarmer");

    /// <summary>The C binary that holds the pin ring until the sandbox exits.</summary>
    public static readonly Binary FDParking = new("runsc-fd-parking");

    /// <summary>The C binary that unmounts /proc for the gofer and the sentry.</summary>
    public static readonly Binary ProcUmounter = new("gvisor-proc-umounter");

    /// <summary>Every sidecar of a standard installation.</summary>
    public static readonly IReadOnlyList<Binary> All = [MetricServer, CheckpointGofer, Netgofer, GvisorSentry, GvisorSentryPrewarmer, FDParking, ProcUmounter];

    private static Lazy<string> s_dir = new(() => DirForExecutable(Specutils.Specutils.ExePath));

    private static bool CutSkip(string val, string prefix, out string want)
    {
        if (val == prefix)
        {
            want = "";
            return true;
        }
        if (val.StartsWith(prefix + ":", StringComparison.Ordinal))
        {
            want = val[(prefix.Length + 1)..];
            return true;
        }
        want = val;
        return false;
    }

    /// <summary>Returns envv with GVISOR_ENFORCE_RELEASE set for a sidecar process.</summary>
    public static List<string> WithEnforceRelease(List<string> envv) =>
        WithEnforceRelease(envv, Environment.GetEnvironmentVariable(EnforceReleaseEnv) ?? "");

    internal static List<string> WithEnforceRelease(List<string> envv, string val)
    {
        string prefix = "", want = "";
        if (CutSkip(val, EnforceReleaseTestonlySkip, out string w))
        {
            (prefix, want) = (EnforceReleaseTestonlySkip, w);
        }
        else if (CutSkip(val, EnforceReleaseSkip, out w))
        {
            (prefix, want) = (EnforceReleaseSkip, w);
        }
        else if (!ReleaseEnforcementPolicy.Applies())
        {
            prefix = EnforceReleaseSkip;
        }
        string value = RunscVersion.Get();
        if (prefix.Length != 0)
        {
            if (want.Length == 0)
            {
                want = RunscVersion.Get();
            }
            value = prefix + ":" + want;
        }
        var outv = new List<string>(envv.Count + 1);
        foreach (string kv in envv)
        {
            if (!kv.StartsWith(EnforceReleaseEnv + "=", StringComparison.Ordinal))
            {
                outv.Add(kv);
            }
        }
        outv.Add(EnforceReleaseEnv + "=" + value);
        return outv;
    }

    /// <summary>
    /// Throws (Go: panics) if GVISOR_ENFORCE_RELEASE is set and does not
    /// match this binary's build label. b is the running sidecar, or null
    /// for runsc itself.
    /// </summary>
    public static void VerifyMatchingRelease(Binary? b) =>
        VerifyMatchingRelease(b, Environment.GetEnvironmentVariable(EnforceReleaseEnv) ?? "");

    internal static void VerifyMatchingRelease(Binary? b, string val)
    {
        string got = RunscVersion.Get();
        string who = b is null ? "" : $" in sidecar {GoText.Quote(b.Name)}";
        if (val.Length == 0)
        {
            if (b is not null)
            {
                Log.Warningf($"Release match check not enforced{who} (did you start this sidecar binary manually?); this build is {GoText.Quote(got)}.");
            }
            return;
        }
        bool skip = CutSkip(val, EnforceReleaseSkip, out string want);
        bool testOnly = CutSkip(val, EnforceReleaseTestonlySkip, out string wantTest);
        if (testOnly)
        {
            (want, skip) = (wantTest, true);
        }
        if (!skip)
        {
            if (got != val)
            {
                string errMsg = $"this binary's build label {GoText.Quote(got)}{who} does not match the expected release {GoText.Quote(val)}; all gVisor binaries must come from the same release (fix your gVisor installation deployment, or disable enforcement with `--sidecar-release-enforcement-policy=...` at your own risk)";
                Log.Warningf($"Release check: {errMsg}.");
                throw new InvalidOperationException(errMsg);
            }
            if (b is not null)
            {
                Log.Infof($"[Sidecar release match check] Build label {GoText.Quote(got)} matches the expected release{who}.");
            }
            else
            {
                Log.Infof($"[Release match check] Build label {GoText.Quote(got)} matches the expected release{who}.");
            }
            return;
        }
        if (b is null)
        {
            return;
        }
        if (got == BuildkiteTestVersion)
        {
            Log.Infof($"Sidecar release match check not enforced{who}; this build is {GoText.Quote(got)}.");
            return;
        }
        string msg;
        bool info = testOnly;
        if (want.Length == 0)
        {
            msg = $"Sidecar release match check not enforced{who}; this build is {GoText.Quote(got)}.";
        }
        else if (want == got)
        {
            msg = $"Sidecar release match check not enforced{who}; build label {GoText.Quote(got)} matches the expected release.";
            info = true;
        }
        else
        {
            msg = $"Sidecar release match check not enforced{who}; this build is {GoText.Quote(got)} but the expected release is {GoText.Quote(want)}.";
        }
        if (info)
        {
            Log.Infof($"{msg}");
        }
        else
        {
            Log.Warningf($"{msg}");
        }
    }

    /// <summary>The sidecar directory for the given runsc executable.</summary>
    public static string DirForExecutable(string executable) =>
        DirForExecutable(executable, Environment.GetEnvironmentVariable(SidecarBinariesDirEnv) ?? "");

    internal static string DirForExecutable(string executable, string envDir)
    {
        if (envDir.Length != 0)
        {
            return envDir;
        }
        string dir = GoPath.Join(GoPath.Dir(executable), BinDirName);
        if (GoOs.TryStat(dir, out GoFileInfo fi) == Errno.NOERRNO && fi.IsDir)
        {
            return dir;
        }
        string exe;
        try
        {
            exe = GoOs.EvalSymlinks(executable);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"cannot resolve path to runsc binary {GoText.Quote(executable)}: {e.Message}", e);
        }
        return GoPath.Join(GoPath.Dir(exe), BinDirName);
    }

    /// <summary>The sidecar directory, resolved once. It may not exist.</summary>
    public static string Dir() => s_dir.Value;

    /// <summary>Forgets the resolved directory. Tests only.</summary>
    internal static void ResetDir(string? dir = null) => s_dir = dir is null ? new(() => DirForExecutable(Specutils.Specutils.ExePath)) : new(dir);

    internal static void ExecDisk(string path, Options opts)
    {
        List<string> argv = opts.Argv.Count == 0 ? [path] : opts.Argv;
        Errno e = Execve(path, argv, opts.Envv);
        throw new RunscException($"cannot exec {GoText.Quote(path)}: {e.HostMessage()}", new GoSyscallError(e));
    }

    internal static int ForkExecDisk(string path, Options opts)
    {
        List<string> argv = opts.Argv.Count == 0 ? [path] : opts.Argv;
        SysProcAttr sys = opts.SysProcAttr ?? new SysProcAttr();
        var a = new ForkExecArgs
        {
            Path = path,
            Argv = argv,
            Env = opts.Envv,
            Files = opts.Files,
            Cloneflags = sys.Cloneflags,
            Setsid = sys.Setsid,
            Setctty = sys.Setctty,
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
        };
        // A child with a parent death signal dies with its forking thread.
        int pid = a.Pdeathsig != 0 ? PdeathsigThread.Fork(() => Interop.ForkExec.Start(a)) : Interop.ForkExec.Start(a);
        if (pid < 0)
        {
            throw new GoSyscallError(Gvx.Host.HostErrno.FromResult(pid));
        }
        return pid;
    }

    /// <summary>execve(2) through Gvx.Interop.ForkExec's layout. Returns the errno on failure.</summary>
    private static Errno Execve(string path, List<string> argv, List<string> envv)
    {
        long r = Interop.ForkExec.Execve(path, argv, envv);
        return Gvx.Host.HostErrno.FromResult(r);
    }
}
