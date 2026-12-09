// Port of pkg/sentry/devices/tpuproxy/tpuproxy.go and tpuproxy/util
// (util.go, ioctl_unsafe.go): TPU device registration and host ioctls.

using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using AccelPkg = Gvx.Sentry.Devices.Tpuproxy.Accel.Accel;
using Credentials = Gvx.Sentry.Kernel.Auth.Credentials;
using TpuAbi = Gvx.Abi.Tpu.Tpu;
using VfioPkg = Gvx.Sentry.Devices.Tpuproxy.Vfio.Vfio;

namespace Gvx.Sentry.Devices.Tpuproxy;

/// <summary>Host ioctls of the TPU proxy (Go: tpuproxy/util).</summary>
public static class Util
{
    /// <summary>
    /// Invokes a host ioctl with an integer argument (Go: IOCTLInvoke). Go
    /// makes the call with unix.RawSyscall, so it skips the GC transition too.
    /// </summary>
    public static Errno IOCTLInvoke(int hostFd, ulong cmd, ulong arg, out ulong n)
    {
        long r = DeviceProxyHost.Current.IoctlRaw(hostFd, cmd, arg);
        if (r < 0)
        {
            n = ulong.MaxValue;
            return DeviceProxyHost.Err(r);
        }
        n = (ulong)r;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Invokes a host ioctl with a pointer to a copy of p, then copies the
    /// host's result back into p (Go: IOCTLInvokePtrArg).
    /// </summary>
    public static Errno IOCTLInvokePtrArg<T>(int hostFd, ulong cmd, ref T p, out ulong n) where T : unmanaged
    {
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> s = a.Put(in p, out ulong addr);
        Errno err = IOCTLInvoke(hostFd, cmd, addr, out n);
        p = MemoryMarshal.Read<T>(s);
        a.Reset(mark);
        return err;
    }

    /// <summary>IOCTLInvokePtrArg over a byte buffer, which receives the host's result.</summary>
    public static Errno IOCTLInvokePtrArg(int hostFd, ulong cmd, Span<byte> buf, out ulong n)
    {
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> s = a.Alloc(buf.Length, out ulong addr);
        buf.CopyTo(s);
        Errno err = IOCTLInvoke(hostFd, cmd, addr, out n);
        s.CopyTo(buf);
        a.Reset(mark);
        return err;
    }
}

public static partial class Tpuproxy
{
    /// <summary>Matches TPUv4 device paths (Go: TPUv4DeviceRegex).</summary>
    public static readonly Regex TPUv4DeviceRegex = new(@"/dev/accel([0-9]+)", RegexOptions.CultureInvariant);

    /// <summary>Matches TPUv5 device paths (Go: TPUv5DeviceRegex).</summary>
    public static readonly Regex TPUv5DeviceRegex = new(@"/dev/vfio/([0-9]+)", RegexOptions.CultureInvariant);

    /// <summary>
    /// Registers a TPUv4 device; the PCI device ID in host sysfs selects the
    /// lite variant (Go: RegisterTPUv4Device). Throws with Go's error text.
    /// </summary>
    public static void RegisterTPUv4Device(IContext ctx, Credentials creds, VirtualDentry root, VirtualFilesystem vfsObj, string devPath, uint minorNum)
    {
        // The link /sys/class/accel/accelN has the form
        // "../../devices/pci0000:*/**/accel/accelN".
        string bas = GoPath.Base(devPath);
        string linkPath = GoPath.Join("/sys/class/accel", bas);
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(linkPath)) };
        Errno err = vfsObj.ReadlinkAt(ctx, creds, ref pop, out ByteString linkTarget);
        string linkContent = System.Text.Encoding.UTF8.GetString(linkTarget.Span);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"reading link {GoText.Quote(linkPath)}: {err.Message()}");
        }
        // Exclude the ../../devices prefix and the accel/accelN suffix.
        string pciPath = linkContent.StartsWith("../../devices", StringComparison.Ordinal) ? linkContent["../../devices".Length..] : linkContent;
        string suffix = "accel/" + bas;
        if (pciPath.EndsWith(suffix, StringComparison.Ordinal))
        {
            pciPath = pciPath[..^suffix.Length];
        }
        string pciDeviceIDPath = GoPath.Join("/sys/devices", pciPath, "device");
        int fd = DeviceProxyHost.Current.Openat(pciDeviceIDPath, Nvproxy.Nvproxy.HostONofollow);
        if (fd < 0)
        {
            throw new InvalidOperationException(DeviceProxyHost.Err(fd).Message());
        }
        string content;
        using (var stream = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true), FileAccess.Read))
        using (var reader = new StreamReader(stream))
        {
            content = reader.ReadToEnd();
        }
        string deviceIDStr = content.Replace("0x", "", StringComparison.Ordinal).Trim();
        if (!GoText.TryParseInt(System.Text.Encoding.UTF8.GetBytes(deviceIDStr), 16, 64, out long deviceID, out string? perr))
        {
            throw new InvalidOperationException($"parsing PCI device ID: {perr}");
        }
        try
        {
            AccelPkg.RegisterTPUDevice(vfsObj, minorNum, deviceID == TpuAbi.TPUV4liteDeviceID);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"registering TPU driver: {e.Message}", e);
        }
    }

    /// <summary>Registers a TPUv5 device (Go: RegisterTPUv5Device). Throws with Go's error text.</summary>
    public static void RegisterTPUv5Device(VirtualFilesystem vfsObj, string devPath, uint minorNum)
    {
        string num = GoPath.Base(devPath);
        if (!GoText.TryParseInt(System.Text.Encoding.UTF8.GetBytes(num), 10, 32, out long deviceNum, out string? perr))
        {
            throw new InvalidOperationException($"parsing device path number: {perr}");
        }
        try
        {
            VfioPkg.RegisterTPUDevice(vfsObj, minorNum, (uint)deviceNum, true);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"registering TPU driver: {e.Message}", e);
        }
    }
}
