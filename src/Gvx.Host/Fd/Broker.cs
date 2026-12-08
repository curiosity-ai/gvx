// Port of pkg/fd/broker_windows.go: the hook through which a sealed host
// lockdown (pkg/hostlockdown) hands pkg/fd and hostfs a file broker, and a
// per-thread binder that OpenHostPath runs before it opens a path.
//
// The registry itself is portable, so it builds on every host; only Windows
// code installs or uses a broker.

namespace Gvx.Fd;

/// <summary>
/// Opens and changes files relative to directory handles without following
/// reparse points (Go: fd.WindowsFileBroker). Handles are Win32 HANDLE values.
/// Methods throw with Go's error text where Go returns an error.
/// </summary>
public interface IWindowsFileBroker
{
    /// <summary>Opens one component relative to dir without following reparse points.</summary>
    nint OpenAt(nint dir, string name, uint access, uint fileAttrs, uint disposition, uint options);

    /// <summary>Opens an overlapped directory handle for dir.</summary>
    nint OpenWatchHandle(nint dir);

    /// <summary>Deletes name inside dir with POSIX unlink or rmdir semantics.</summary>
    void RemoveAt(nint dir, string name, bool wantDir);

    /// <summary>Renames or hard-links oldName in oldDir to newName in newDir.</summary>
    void SetTargetNameAt(nint oldDir, string oldName, nint newDir, string newName, uint access, uint flags, uint infoClass);

    /// <summary>Reports whether a file with the 128-bit NTFS FileID still lies at or below root.</summary>
    bool ExistsByID(nint root, ReadOnlySpan<byte> id);

    /// <summary>Returns the stored leaf name of handle inside dir.</summary>
    string FinalPathLeaf(nint dir, nint handle);
}

/// <summary>The broker and thread binder registry (Go: broker_windows.go).</summary>
public static class WindowsFileBroker
{
    private sealed class BrokerHolder(IWindowsFileBroker broker)
    {
        public readonly IWindowsFileBroker Broker = broker;
    }

    private sealed class BinderHolder(Action bind)
    {
        public readonly Action Bind = bind;
    }

    private static BrokerHolder? s_broker;
    private static BinderHolder? s_binder;

    /// <summary>Installs b once; later calls and a null b do nothing (Go: InstallWindowsFileBroker).</summary>
    public static void Install(IWindowsFileBroker? b)
    {
        if (b is null)
        {
            return;
        }
        Interlocked.CompareExchange(ref s_broker, new BrokerHolder(b), null);
    }

    /// <summary>The installed broker, or null before Install (Go: ActiveWindowsFileBroker).</summary>
    public static IWindowsFileBroker? Active => Volatile.Read(ref s_broker)?.Broker;

    /// <summary>
    /// Installs bind once; OpenHostPath runs it on each call so a thread that
    /// a lockdown token confines stays bound (Go: RegisterThreadBinder).
    /// Errors from bind are ignored, as in Go.
    /// </summary>
    public static void RegisterThreadBinder(Action? bind)
    {
        if (bind is null)
        {
            return;
        }
        Interlocked.CompareExchange(ref s_binder, new BinderHolder(bind), null);
    }

    /// <summary>Runs the registered binder, if any (Go: bindThreadIfLocked).</summary>
    internal static void BindThreadIfLocked()
    {
        BinderHolder? h = Volatile.Read(ref s_binder);
        if (h is null)
        {
            return;
        }
        try
        {
            h.Bind();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            // Go discards the binder's error.
        }
    }
}
