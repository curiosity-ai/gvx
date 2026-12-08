// Ports of the small files of runsc/boot: strace.go, compat.go, seccheck.go,
// and seccomp.go.
//
// pkg/sentry/strace is not ported: strace fails when enabled and the
// compatibility log only logs that it is off.

using Gvx.Specs;
using SeccheckPkg = Gvx.Sentry.Seccheck.Seccheck;

namespace Gvx.Runsc.Boot;

/// <summary>Go: strace.go.</summary>
internal static class Strace
{
    /// <summary>Enables syscall tracing if configured (Go: enableStrace).</summary>
    public static void EnableStrace(Config conf)
    {
        if (!conf.Strace)
        {
            return;
        }
        throw new InvalidOperationException("enabling strace: pkg/sentry/strace is not ported");
    }
}

/// <summary>Go: compat.go.</summary>
internal static class Compat
{
    /// <summary>
    /// Sets up the unimplemented syscall log (Go: initCompatLogs). It needs
    /// the strace syscall name tables, which are not ported.
    /// </summary>
    public static void InitCompatLogs(int fd)
    {
        Log.Debugf($"Compatibility log is not ported; unimplemented syscalls are not reported (user log fd {fd})");
    }
}

/// <summary>Go: seccheck.go.</summary>
internal static class BootSeccheck
{
    /// <summary>Reads the pod init config and creates its trace session (Go: setupSeccheck).</summary>
    public static void SetupSeccheck(int configFD, int[] sinkFDs)
    {
        byte[] data;
        using (var config = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(configFD, ownsHandle: true), FileAccess.Read))
        using (var ms = new MemoryStream())
        {
            config.CopyTo(ms);
            data = ms.ToArray();
        }
        Sentryapi.InitConfig initConf = Sentryapi.Sentryapi.ReadInitConfig(data);
        CreateInitConfig(initConf, sinkFDs);
    }

    // Go: createInitConfig.
    private static void CreateInitConfig(Sentryapi.InitConfig c, int[] sinkFDs)
    {
        for (int i = 0; i < sinkFDs.Length; i++)
        {
            if (sinkFDs[i] >= 0)
            {
                c.TraceSession.Sinks![i].FD = new FDSinkEndpoint(sinkFDs[i]);
            }
        }
        if (SeccheckPkg.Create(c.TraceSession, false) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
    }
}

/// <summary>Go: seccomp.go.</summary>
internal static class OciSeccomp
{
    // Maps the hash of an OCI seccomp profile to its built filter. Containers
    // in a pod usually share one profile, so the sandbox builds it once.
    // SyscallFilter is immutable, so tasks can share it (Go: ociSeccompCache).
    private static readonly Lock s_cacheMu = new();
    private static readonly Dictionary<string, Gvx.Sentry.Kernel.SyscallFilter> s_cache = [];

    /// <summary>Builds the OCI seccomp filter of a spec, or null (Go: buildOCISeccompFilter).</summary>
    public static Gvx.Sentry.Kernel.SyscallFilter? BuildOCISeccompFilter(Config conf, Spec spec)
    {
        if (!conf.OCISeccomp)
        {
            if (spec.Linux?.Seccomp is not null)
            {
                Log.Warningf($"Seccomp spec is being ignored because oci-seccomp is disabled");
            }
            return null;
        }
        if (spec.Linux?.Seccomp is not { } profile)
        {
            return null;
        }
        string key = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(SpecJson.Marshal(profile)));
        Gvx.Sentry.Kernel.SyscallFilter filter;
        bool ok;
        lock (s_cacheMu)
        {
            ok = s_cache.TryGetValue(key, out filter);
        }
        if (!ok)
        {
            try
            {
                filter = Gvx.Runsc.Specutils.Seccomp.OciSeccomp.BuildFilter(profile);
            }
            catch (Gvx.Runsc.Specutils.Seccomp.OciSeccompException e)
            {
                throw new InvalidOperationException($"building seccomp filter: {e.Message}", e);
            }
            lock (s_cacheMu)
            {
                s_cache[key] = filter;
            }
        }
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"Installing OCI seccomp filter\n{filter}");
        }
        return filter;
    }
}

/// <summary>
/// The registrations that Go's runsc binary makes in package init
/// functions: the syscall tables, the platforms, and the socket providers.
/// </summary>
public static class BootRegistry
{
    private static readonly Lock s_mu = new();
    private static bool s_done;

    /// <summary>Registers everything once. Idempotent.</summary>
    public static void Register()
    {
        lock (s_mu)
        {
            if (s_done)
            {
                return;
            }
            Gvx.Sentry.Syscalls.Linux.Linux.Register();
            Gvx.Sentry.Platform.Platforms.Register();
            Gvx.Sentry.Socket.Unix.Unix.Register();
            Gvx.Sentry.Socket.Netstack.Netstack.Register();
            Gvx.Sentry.Socket.Netlink.Netlink.Register();
            s_done = true;
        }
    }
}
