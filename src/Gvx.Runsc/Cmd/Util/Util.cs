// Port of runsc/cmd/util/util.go and tpu.go: helpers shared by runsc
// commands.

using System.Text;
using System.Text.RegularExpressions;
using Gvx.Runsc.Subcommands;
using Gvx.Specs;
using Gvx.Time;
using OciSpec = Gvx.Specs.Spec;
using TpuConsts = Gvx.Abi.Tpu.Tpu;

namespace Gvx.Runsc.Cmd.Util;

/// <summary>
/// A command that can fetch the spec of the container it targets
/// (Go: util.SubCommand). Errors are thrown.
/// </summary>
public interface ISubCommand : ICommand
{
    /// <summary>Returns the container ID and spec, or ("", null) if the command does not target a container.</summary>
    (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f);
}

/// <summary>A command for internal use that has no flags or spec (Go: util.InternalCommand).</summary>
public interface IInternalCommand
{
    (string Id, OciSpec? Spec) InternalFetchSpec();
}

/// <summary>Implements FetchSpec for internal commands (Go: util.InternalSubCommand, embedded).</summary>
public abstract class InternalSubCommand : ISubCommand, IInternalCommand
{
    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => InternalFetchSpec();

    public virtual (string Id, OciSpec? Spec) InternalFetchSpec() => ("", null);

    public abstract string Name();

    public abstract string Synopsis();

    public abstract string Usage();

    public abstract void SetFlags(FlagSet f);

    public abstract ExitStatus Execute(FlagSet f, params object?[] args);
}

/// <summary>Writes to the log and stdout (Go: util.Writer).</summary>
public sealed class Writer : Stream
{
    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Write(byte[] buffer, int offset, int count)
    {
        Log.Infof($"{Encoding.UTF8.GetString(buffer, offset, count)}");
        GoProcess.Stdout.Write(Encoding.UTF8.GetString(buffer, offset, count));
        GoProcess.Stdout.Flush();
    }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();
}

/// <summary>Package-level functions of runsc/cmd/util.</summary>
public static partial class Util
{
    /// <summary>subcommands.ExitFailure.</summary>
    public const ExitStatus ExitFailure = ExitStatus.ExitFailure;

    /// <summary>Where Errorf also writes errors as JSON, if set.</summary>
    public static Stream? ErrorLogger { get; set; }

    /// <summary>Logs msg and prints it to stdout.</summary>
    public static void Infof(string msg)
    {
        Log.Infof($"{msg}");
        GoProcess.Stdout.Write(msg + "\n");
        GoProcess.Stdout.Flush();
    }

    /// <summary>The JSON line Errorf writes to ErrorLogger (Go: jsonError).</summary>
    public static string JsonError(string msg, GoTime time)
    {
        var sb = new StringBuilder("{\"msg\":");
        GoText.AppendJsonString(sb, msg);
        sb.Append(",\"level\":\"error\",\"time\":").Append(time.MarshalJson()).Append('}');
        return sb.ToString();
    }

    /// <summary>Logs and prints msg as an error. Returns ExitFailure.</summary>
    public static ExitStatus Errorf(string msg)
    {
        Log.Warningf($"FATAL ERROR: {msg}");
        GoProcess.Stderr.Write(msg + "\n");
        GoProcess.Stderr.Flush();
        if (ErrorLogger is { } w)
        {
            w.Write(Encoding.UTF8.GetBytes(JsonError(msg, GoTime.Now())));
            w.Flush();
        }
        return ExitFailure;
    }

    /// <summary>Errorf, then exits with status 128.</summary>
    public static void Fatalf(string msg)
    {
        Errorf(msg);
        GoProcess.Exit(128);
    }

    // ---------------------------------------------------------------- tpu.go

    private const ulong GoogleVendorID = 0x1AE0;
    private const string AccelSysfsFormat = "/sys/class/accel/accel{0}/device/{1}";
    private const string IommuGroupSysfsFormat = "/sys/kernel/iommu_groups/{0}/devices";
    private const string VendorFile = "vendor";
    private const string DeviceFile = "device";
    private const int PciAddressMaxLength = 13;

    private static readonly HashSet<ulong> s_tpuV4DeviceIDs = [TpuConsts.TPUV4DeviceID, TpuConsts.TPUV4liteDeviceID];

    private static readonly HashSet<ulong> s_tpuVFIODeviceIDs =
    [
        TpuConsts.TPUV4DeviceID, TpuConsts.TPUV4liteDeviceID, TpuConsts.TPUV5eDeviceID, TpuConsts.TPUV5pDeviceID,
        TpuConsts.TPUV6eDeviceID, TpuConsts.TPUV7xDeviceID, TpuConsts.TPUV6ePFDeviceID, TpuConsts.TPUV7xPFDeviceID,
    ];

    /// <summary>The TPU device IDs that IsPCIDeviceDirTPU may allow (all VFIO TPU IDs).</summary>
    public static IReadOnlySet<ulong> TPUVFIODeviceIDs => s_tpuVFIODeviceIDs;

    // tpu.PCIDeviceRegexPattern, with the POSIX class [[:xdigit:]] spelled
    // out for .NET.
    private static readonly Regex s_pciDeviceRegex = new(TpuConsts.PCIDeviceRegexPattern.Replace("[[:xdigit:]]", "[0-9A-Fa-f]", StringComparison.Ordinal), RegexOptions.CultureInvariant);

    [GeneratedRegex(@"^/dev/accel([0-9]+)\z", RegexOptions.CultureInvariant)]
    private static partial Regex AccelDevicePathRegex();

    /// <summary>
    /// Reports whether the PCI device directory sysfsPath is a Google TPU
    /// whose device ID is in allowedDeviceIDs.
    /// </summary>
    public static bool IsPCIDeviceDirTPU(string sysfsPath, IReadOnlySet<ulong> allowedDeviceIDs)
    {
        string dir = GoPath.Base(sysfsPath);
        if (!s_pciDeviceRegex.IsMatch(dir) || dir.Length > PciAddressMaxLength)
        {
            return false;
        }
        if (!TryReadHexInt(GoPath.Join(sysfsPath, VendorFile), out ulong vendor, out _) || vendor != GoogleVendorID)
        {
            return false;
        }
        return TryReadHexInt(GoPath.Join(sysfsPath, DeviceFile), out ulong deviceID, out _) && allowedDeviceIDs.Contains(deviceID);
    }

    /// <summary>Reports whether path is a TPU device: an accel device of a TPU v4, or a VFIO group of a TPU.</summary>
    public static bool IsTPUDeviceValid(string path)
    {
        bool valid = TpuV4DeviceValid(path);
        return valid || TpuVFIODeviceValid(path);
    }

    private static bool TpuV4DeviceValid(string devPath)
    {
        Match matches = AccelDevicePathRegex().Match(devPath);
        if (!matches.Success)
        {
            return false;
        }
        if (!GoText.TryParseUint(matches.Groups[1].Value, 10, 32, out ulong devNum, out string? err))
        {
            throw new RunscException(err!);
        }
        string devStr = devNum.ToString(System.Globalization.CultureInfo.InvariantCulture);
        if (!TryReadHexInt(string.Format(System.Globalization.CultureInfo.InvariantCulture, AccelSysfsFormat, devStr, VendorFile), out ulong vendor, out Exception? e))
        {
            throw e!;
        }
        if (vendor != GoogleVendorID)
        {
            return false;
        }
        if (!TryReadHexInt(string.Format(System.Globalization.CultureInfo.InvariantCulture, AccelSysfsFormat, devStr, DeviceFile), out ulong deviceID, out e))
        {
            throw e!;
        }
        return s_tpuV4DeviceIDs.Contains(deviceID);
    }

    private static bool TpuVFIODeviceValid(string devPath)
    {
        // Go globs /sys/kernel/iommu_groups/<group>/devices/*.
        string devicesDir = string.Format(System.Globalization.CultureInfo.InvariantCulture, IommuGroupSysfsFormat, GoPath.Base(devPath));
        List<string> paths = Directory.Exists(devicesDir)
            ? [.. Directory.EnumerateFileSystemEntries(devicesDir).Order(StringComparer.Ordinal)]
            : [];
        if (paths.Count != 1)
        {
            throw new RunscException($"found {paths.Count} paths for {devPath}");
        }
        string sysfsPath = paths[0];
        if (!TryReadHexInt(GoPath.Join(sysfsPath, VendorFile), out ulong vendor, out Exception? e))
        {
            throw e!;
        }
        if (vendor != GoogleVendorID)
        {
            return false;
        }
        if (!TryReadHexInt(GoPath.Join(sysfsPath, DeviceFile), out ulong deviceID, out e))
        {
            throw e!;
        }
        return s_tpuVFIODeviceIDs.Contains(deviceID);
    }

    /// <summary>Reads a hexadecimal number, with or without "0x", from a sysfs file.</summary>
    public static bool TryReadHexInt(string path, out ulong value, out Exception? err)
    {
        value = 0;
        byte[] data;
        try
        {
            data = GoOs.ReadFile(path);
        }
        catch (GoPathError e)
        {
            err = e;
            return false;
        }
        string s = Encoding.UTF8.GetString(data);
        if (s.StartsWith("0x", StringComparison.Ordinal))
        {
            s = s[2..];
        }
        string numStr = GoText.TrimSpace(s).Trim('\0');
        if (!GoText.TryParseUint(numStr, 16, 64, out value, out string? perr))
        {
            err = new RunscException(perr!);
            return false;
        }
        err = null;
        return true;
    }
}
