// The host seams of openPlatform and probeExecutionBackends (pkg/gvx
// sandbox.go and system_info.go) and of installHostLockdownBridges
// (lockdown_bridge_windows.go). The real hosts open the engines; the tests
// replay the Go functions over scripted backends (golden gvxhost).

using Gvx.Errors;
using HostlockdownPkg = Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Sdk;

/// <summary>The execution backends that openPlatform and probeExecutionBackends start.</summary>
internal interface IBackendHost
{
    /// <summary>whpx.NewWithOptions; threadInit binds vCPU threads to the lockdown token.</summary>
    Exception? NewWHPX(bool threadInit, out object? plat);

    /// <summary>hvf.New.</summary>
    Exception? NewHVF(out object? plat);

    /// <summary>Closes a platform that NewWHPX or NewHVF returned.</summary>
    void Close(object plat);

    /// <summary>Go: openSystrap.</summary>
    Exception? OpenSystrap(out object? plat, out string name);

    /// <summary>Go: openKVM.</summary>
    Exception? OpenKVM(bool lockdown, out object? plat, out string name);

    /// <summary>Go: probeStub; null when the engine started.</summary>
    Exception? ProbeStub();

    /// <summary>Go: probeKVMInfo.</summary>
    (bool Available, string Detail) ProbeKVM();

    /// <summary>Go: platformFailureHint.</summary>
    string Hint(string goos, Exception err);
}

/// <summary>The engines of this host.</summary>
internal sealed class BackendHost : IBackendHost
{
    public const string WHPXName = Gvx.Sentry.Platform.Whpx.Whpx.PlatformName;
    public const string HVFName = Gvx.Sentry.Platform.Hvf.Hvf.PlatformName;

    public static readonly BackendHost Real = new();

    public Exception? NewWHPX(bool threadInit, out object? plat)
    {
        var opts = new Gvx.Sentry.Platform.Whpx.WhpxOptions();
        if (threadInit)
        {
            opts.ThreadInit = Sandbox.BindThreadError;
        }
        Exception? err = Gvx.Sentry.Platform.Whpx.Whpx.NewWithOptions(opts, out Gvx.Sentry.Platform.Whpx.WhpxPlatform? p);
        plat = p;
        return err;
    }

    public Exception? NewHVF(out object? plat)
    {
        Exception? err = Gvx.Sentry.Platform.Hvf.Hvf.New(out Gvx.Sentry.Platform.Hvf.HvfPlatform? p);
        plat = p;
        return err;
    }

    public void Close(object plat)
    {
        switch (plat)
        {
            case Gvx.Sentry.Platform.Whpx.WhpxPlatform w:
                _ = w.Close();
                break;
            case Gvx.Sentry.Platform.Hvf.HvfPlatform h:
                _ = h.Close();
                break;
        }
    }

    public Exception? OpenSystrap(out object? plat, out string name) => GvxSdk.OpenSystrap(out plat, out name);

    public Exception? OpenKVM(bool lockdown, out object? plat, out string name)
    {
        // The kvm backend is not ported (docs/port/divergences.md): fail as
        // openKVM does, with the error of an unregistered platform on Linux
        // and the text of platform_kvm_other.go elsewhere.
        _ = lockdown;
        plat = null;
        name = "";
        if (HostFiles.Goos == "linux")
        {
            return GvxErrors.Errorf($"gvx: kvm backend: {GvxErrors.ErrPlatformUnavailable.Message}: unknown platform: {PlatformType.KVM}", GvxErrors.ErrPlatformUnavailable);
        }
        return GvxErrors.Errorf($"{GvxErrors.ErrPlatformUnavailable.Message}: the {GoText.Quote(PlatformType.KVM)} backend runs on linux, not {HostFiles.Goos}", GvxErrors.ErrPlatformUnavailable);
    }

    public Exception? ProbeStub()
    {
        try
        {
            _ = GvxSdk.ProbeStub(CancellationToken.None);
            return null;
        }
        catch (GvxException e)
        {
            return e;
        }
    }

    public (bool Available, string Detail) ProbeKVM() => GvxSdk.ProbeKVMInfo();

    public string Hint(string goos, Exception err) => GvxSdk.PlatformFailureHint(goos, err);
}

/// <summary>The calls of installHostLockdownBridges (lockdown_bridge_windows.go).</summary>
internal interface IBridgeHost
{
    /// <summary>hostlockdown.ActiveWindowsFileBroker; null without one.</summary>
    object? ActiveWindowsFileBroker();

    /// <summary>fd.InstallWindowsFileBroker.</summary>
    void InstallWindowsFileBroker(object broker);

    /// <summary>fd.RegisterThreadBinder(hostlockdown.BindThread).</summary>
    void RegisterThreadBinder();
}

/// <summary>The Windows lockdown bridges of this process.</summary>
internal sealed class WindowsBridgeHost : IBridgeHost
{
    public static readonly WindowsBridgeHost Instance = new();

    public object? ActiveWindowsFileBroker() =>
        HostlockdownPkg.ActiveWindowsFileBroker();

    public void InstallWindowsFileBroker(object broker)
    {
        if (OperatingSystem.IsWindows() && broker is Gvx.Hostlockdown.IWindowsFileBroker b)
        {
            Gvx.Fd.WindowsFileBroker.Install(new Gvx.Sentry.Fsimpl.Hostfs.WindowsFileBrokerBridge(b));
        }
    }

    public void RegisterThreadBinder() => Gvx.Fd.WindowsFileBroker.RegisterThreadBinder(HostlockdownPkg.BindThread);
}
