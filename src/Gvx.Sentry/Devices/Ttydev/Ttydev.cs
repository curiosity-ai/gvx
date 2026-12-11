// Port of pkg/sentry/devices/ttydev/ttydev.go: /dev/tty.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sentry.Devices.Ttydev;

/// <summary>Package functions of ttydev.</summary>
public static class Ttydev
{
    // See drivers/tty/tty_io.c:tty_init().
    internal const uint TtyDevMinor = 0;
    internal const uint ConsoleDevMinor = 1;

    /// <summary>Registers /dev/tty in vfsObj (Go Register).</summary>
    public static void Register(VirtualFilesystem vfsObj) =>
        vfsObj.RegisterDevice(DeviceKind.CharDevice, Linux.TTYAUX_MAJOR, TtyDevMinor, new TtyDevice(), new RegisterDeviceOptions
        {
            GroupName = "tty",
            Pathname = "tty",
            FilePerms = 0x1B6, // 0666
        });
}

/// <summary>The /dev/tty device: the caller's controlling terminal (Go ttyDevice).</summary>
internal sealed class TtyDevice : IDevice
{
    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var t = KernelT.TaskFromContext(ctx);
        if (t is null)
        {
            return Errno.ENXIO;
        }
        var tty = t.ThreadGroup().GetTTY();
        if (tty is null)
        {
            return Errno.ENXIO;
        }
        try
        {
            // Opening /dev/tty does not set the controlling terminal (tty_open).
            opts.Flags |= Linux.O_NOCTTY;
            return tty.OpenTTY(ctx, mnt, d, opts, out fd);
        }
        finally
        {
            tty.DecRef(ctx);
        }
    }
}
