// Port of pkg/gvx/platform_systrap_linux.go (the shared Linux systrap
// platform and probeStub), platform_systrap_native.go (the gvx systrap
// engine of Windows and macOS), and stub_probe.go.

using Gvx.Sentry.Platform.Systrap;
using Gvx.Sentry.Platform.Systrap.Windows;
using PlatformOptions = Gvx.Sentry.Platform.Options;

namespace Gvx.Sdk;

/// <summary>The systrap stub that ProbeStub started (Go: StubInfo).</summary>
public sealed record StubInfo
{
    /// <summary>The guest architecture, such as "amd64".</summary>
    public string Arch { get; init; } = "";

    public long HostPageSize { get; init; }

    public long PID { get; init; }

    public uint ProtocolVersion { get; init; }

    /// <summary>The mean guest system call round trip in nanoseconds.</summary>
    public long RoundTrip { get; init; }

    public ulong UserMin { get; init; }

    public ulong UserMax { get; init; }
}

public static partial class GvxSdk
{
    // Go: linuxSystrapName.
    private const string LinuxSystrapName = "systrap";

    // Go: sharedSystrap. Every sandbox of the process shares the first
    // platform, which keeps the memory file of the stub pool.
    private static readonly Lazy<(SystrapPlatform? Plat, Exception? Err)> s_sharedSystrap = new(() =>
    {
        Gvx.Sentry.Platform.Platforms.Register();
        Exception? err = SystrapPlatform.New(new PlatformOptions(), out SystrapPlatform? p);
        return (p, err);
    });

    /// <summary>
    /// Starts the upstream systrap platform (Go: openSystrap). New calls it
    /// before the host lockdown, because the platform forks its first stub.
    /// </summary>
    internal static Exception? OpenSystrap(out object? plat, out string name)
    {
        if (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
        {
            // Go: platform_systrap_native.go.
            plat = null;
            name = "";
            Exception? nerr = XplatSystrap.New(out Gvx.Sentry.Platform.IPlatform? np);
            if (nerr is not null)
            {
                return SystrapError(nerr);
            }
            plat = np;
            name = XplatSystrap.PlatformName;
            return null;
        }
        (SystrapPlatform? p, Exception? err) = s_sharedSystrap.Value;
        if (err is not null)
        {
            plat = null;
            name = "";
            return GvxErrors.Errorf($"gvx: {LinuxSystrapName} backend: {err.Message}", err);
        }
        plat = p;
        name = LinuxSystrapName;
        return null;
    }

    /// <summary>
    /// Starts the systrap engine and reports the host facts; the Linux engine
    /// exposes no stub process ID or handshake timing (Go: ProbeStub).
    /// </summary>
    public static StubInfo ProbeStub(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
        {
            if (XplatSystrap.Probe(out ProbeInfo info) is { } perr)
            {
                throw SystrapError(perr);
            }
            return new StubInfo
            {
                Arch = info.Arch,
                HostPageSize = info.PageSize,
                PID = info.StubPID,
                ProtocolVersion = info.ProtocolVersion,
                RoundTrip = info.RoundTrip,
                UserMin = info.UserMin,
                UserMax = info.UserMax,
            };
        }
        if (OpenSystrap(out _, out _) is { } err)
        {
            throw err;
        }
        return new StubInfo { Arch = HostFiles.Goarch, HostPageSize = Environment.SystemPageSize };
    }

    // Go: systrapError. An engine error that reports a host without an
    // engine also wraps ErrPlatformUnavailable.
    private static GvxException SystrapError(Exception err)
    {
        if (err is ErrUnavailable)
        {
            err = GvxErrors.Errorf($"{GvxErrors.ErrPlatformUnavailable.Message}: {err.Message}", GvxErrors.ErrPlatformUnavailable, err);
        }
        return GvxErrors.Errorf($"gvx: {XplatSystrap.PlatformName} backend: {err.Message}", err);
    }
}
