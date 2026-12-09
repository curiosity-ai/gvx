// The bridge of pkg/gvx/lockdown_bridge_windows.go: in Go the sealed file
// broker of pkg/hostlockdown implements fd.WindowsFileBroker directly. The
// port has two interfaces (UTF-8 names with WinError results in
// Gvx.Hostlockdown, UTF-16 names with exceptions in Gvx.Fd); this adapter
// joins them. Errors become HostHandleException with the errno that hostfs
// derives from the Win32 error or NTSTATUS.

using System.Text;
using Gvx.Errors;
using Gvx.Fd;
using LockdownBroker = Gvx.Hostlockdown.IWindowsFileBroker;
using WinError = Gvx.Hostlockdown.WinError;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>Adapts the host lockdown file broker to the hostfs broker interface.</summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class WindowsFileBrokerBridge(LockdownBroker b) : IWindowsFileBroker
{
    private static byte[] U8(string s) => Encoding.UTF8.GetBytes(s);

    private static void Check(WinError e)
    {
        if (e.IsNil)
        {
            return;
        }
        Errno errno = e.Code == 0 ? Errno.EIO : e.IsNtStatus ? WinHost.Nt(e.Code) : WinHost.Win((int)e.Code);
        throw new HostHandleException(e.ToString(), errno);
    }

    public nint OpenAt(nint dir, string name, uint access, uint fileAttrs, uint disposition, uint options)
    {
        Check(b.OpenAt(dir, U8(name), access, fileAttrs, disposition, options, out nint h));
        return h;
    }

    public nint OpenWatchHandle(nint dir)
    {
        Check(b.OpenWatchHandle(dir, out nint h));
        return h;
    }

    public void RemoveAt(nint dir, string name, bool wantDir) => Check(b.RemoveAt(dir, U8(name), wantDir));

    public void SetTargetNameAt(nint oldDir, string oldName, nint newDir, string newName, uint access, uint flags, uint infoClass) =>
        Check(b.SetTargetNameAt(oldDir, U8(oldName), newDir, U8(newName), access, flags, infoClass));

    public bool ExistsByID(nint root, ReadOnlySpan<byte> id)
    {
        Check(b.ExistsByID(root, id, out bool present));
        return present;
    }

    public string FinalPathLeaf(nint dir, nint handle)
    {
        Check(b.FinalPathLeaf(dir, handle, out string leaf));
        return leaf;
    }
}
