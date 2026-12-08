// Port of pkg/sentry/platform/whpx/backend_windows.go: the backend over
// WinHvPlatform.dll. Calls go through Gvx.Interop.WinHvPlatform.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Gvx.Interop;
using Gvx.Sentry.Platform.Hvcommon;

namespace Gvx.Sentry.Platform.Whpx;

/// <summary>The backend over WinHvPlatform.dll (winBackend).</summary>
[SupportedOSPlatform("windows")]
internal sealed class WinBackend : IBackend
{
    /// <summary>WHvRegisterInternalActivityState.</summary>
    private const uint WhvRegInternalActivityState = 0x80000005;

    /// <summary>HV_STATUS_ACCESS_DENIED as WinHvPlatform returns it.</summary>
    private const uint HvStatusAccessDenied = 0xc0350006;

    private nint _partition;

    // Entry points of the hot Switch path, resolved once.
    private readonly nint _runAddr;
    private readonly nint _cancelAddr;
    private readonly nint _getRegsAddr;
    private readonly nint _setRegsAddr;

    // Set after the hypervisor refused a write to
    // WHvRegisterInternalActivityState. The backend then omits the register.
    private volatile bool _activityDenied;

    private WinBackend()
    {
        _runAddr = Resolve("WHvRunVirtualProcessor");
        _cancelAddr = Resolve("WHvCancelRunVirtualProcessor");
        _getRegsAddr = Resolve("WHvGetVirtualProcessorRegisters");
        _setRegsAddr = Resolve("WHvSetVirtualProcessorRegisters");
    }

    private static nint Resolve(string name) => WinHvPlatform.Find(name, out nint fn, out _) == 0 ? fn : 0;

    /// <summary>The Go DLLError text of a failed load or lookup.</summary>
    private static string DllErrorText(string proc, int code, bool loadFailed) =>
        loadFailed
            ? $"Failed to load {WinHvPlatform.DllName}: {Win32.ErrorText((uint)code)}"
            : $"Failed to find {proc} procedure in {WinHvPlatform.DllName}: {Win32.ErrorText((uint)code)}";

    /// <summary>Loads WinHvPlatform.dll (newBackend).</summary>
    internal static Exception? New(out IBackend? be)
    {
        be = null;
        int err = WinHvPlatform.Load();
        if (err != 0)
        {
            return new WrappedError(
                $"{Whpx.ErrUnsupported.Message}: load {WinHvPlatform.DllName}: {DllErrorText("", err, true)}", Whpx.ErrUnsupported);
        }
        be = new WinBackend();
        return null;
    }

    /// <summary>Finds a procedure the way Go's call does; returns the error text of a failed lookup.</summary>
    private static Exception? Proc(string name, string op, out nint fn)
    {
        int err = WinHvPlatform.Find(name, out fn, out bool loadFailed);
        return err == 0 ? null : new Exception($"{op}: {DllErrorText(name, err, loadFailed)}");
    }

    private static Exception? Hr(string op, int hr) => Whpx.HresultFailed((uint)hr) ? new HresultError(op, (uint)hr) : null;

    private static Exception? GetCapability(uint code, Span<byte> buf)
    {
        if (Proc("WHvGetCapability", "WHvGetCapability", out nint fn) is { } err)
        {
            return err;
        }
        return Hr("WHvGetCapability", WinHvPlatform.GetCapability(fn, code, buf));
    }

    private static Exception? GetCapability32(uint code, out uint v)
    {
        Span<byte> b = stackalloc byte[4];
        b.Clear();
        Exception? err = GetCapability(code, b);
        v = BinaryPrimitives.ReadUInt32LittleEndian(b);
        return err;
    }

    private static Exception? GetCapability64(uint code, out ulong v)
    {
        Span<byte> b = stackalloc byte[8];
        b.Clear();
        Exception? err = GetCapability(code, b);
        v = BinaryPrimitives.ReadUInt64LittleEndian(b);
        return err;
    }

    private static Exception? SetProperty32(nint h, string op, uint code, uint v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, v);
        return SetProperty(h, op, code, b);
    }

    private static Exception? SetProperty64(nint h, string op, uint code, ulong v)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, v);
        return SetProperty(h, op, code, b);
    }

    public Exception? Features(out HostFeatures f)
    {
        f = default;
        if (GetCapability32(Whpx.CapCodeHypervisorPresent, out uint present) is { } err)
        {
            return err;
        }
        f.HypervisorPresent = present != 0;
        if (!f.HypervisorPresent)
        {
            return null;
        }
        if (GetCapability64(Whpx.CapCodeFeatures, out ulong feats) is { } err2)
        {
            return err2;
        }
        f.Arm64Support = (feats & Whpx.FeatArm64Support) != 0;
        if (GetCapability32(Whpx.CapCodePhysicalAddressWidth, out uint paBits) is null)
        {
            f.PhysicalAddressBits = paBits;
        }
        if (Whpx.HostArm64)
        {
            if (WindowsVersion(out uint build, out uint ubr) is { } verr)
            {
                return verr;
            }
            f.WindowsBuild = build;
            f.WindowsUBR = ubr;
            return null;
        }
        if (GetCapability64(Whpx.CapCodeXsaveFeatures, out ulong xs) is { } err3)
        {
            return err3;
        }
        f.XsaveFeatures = xs;
        if (GetCapability64(Whpx.CapCodeProcessorFeatures, out ulong procFeats) is null)
        {
            f.FsgsbaseSupport = (procFeats & Whpx.ProcFeatRdWrFsGs) != 0;
        }
        return null;
    }

    /// <summary>The build number and the update build revision (windowsVersion).</summary>
    private static Exception? WindowsVersion(out uint build, out uint ubr)
    {
        build = (uint)Environment.OSVersion.Version.Build;
        ubr = 0;
        Microsoft.Win32.RegistryKey? key;
        try
        {
            key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        }
        catch (Exception e)
        {
            build = 0;
            return new Exception("open CurrentVersion registry key: " + e.Message, e);
        }
        if (key is null)
        {
            build = 0;
            return new Exception("open CurrentVersion registry key: " + Win32.ErrorText(2));
        }
        using (key)
        {
            object? v = key.GetValue("UBR");
            if (v is not int i)
            {
                build = 0;
                return new Exception("read UBR: " + (v is null ? Win32.ErrorText(2) : "unexpected key value type"));
            }
            ubr = (uint)i;
        }
        return null;
    }

    public Exception? CreatePartition(PartitionConfig cfg, out PartitionInfo info)
    {
        info = default;
        if (Proc("WHvCreatePartition", "WHvCreatePartition", out nint fn) is { } perr)
        {
            return perr;
        }
        if (Hr("WHvCreatePartition", WinHvPlatform.CreatePartition(fn, out nint h)) is { } cerr)
        {
            return cerr;
        }
        _partition = h;
        Exception? err = CreatePartitionLocked(h, cfg, ref info);
        if (err is not null)
        {
            err = ErrorChain.Join(err, ClosePartition());
        }
        return err;
    }

    private Exception? CreatePartitionLocked(nint h, PartitionConfig cfg, ref PartitionInfo info)
    {
        uint vpCount = cfg.VpCount;
        if (SetProperty32(h, "WHvSetPartitionProperty(ProcessorCount)", Whpx.PropCodeProcessorCount, vpCount) is { } e1)
        {
            return e1;
        }
        if (!Whpx.HostArm64)
        {
            if (SetVectorProperties(h, cfg) is { } e2)
            {
                return e2;
            }
            info.PhysicalAddressBits = cfg.PhysicalAddressBits;
        }
        else
        {
            if (cfg.PhysicalAddressBits > Whpx.MinGPABits)
            {
                uint paWidth = cfg.PhysicalAddressBits;
                info.PhysicalAddressBits =
                    SetProperty32(h, "WHvSetPartitionProperty(PhysicalAddressWidth)", Whpx.PropCodePhysicalAddressWidth, paWidth) is null
                        ? paWidth
                        : Whpx.MinGPABits;
            }
            else
            {
                info.PhysicalAddressBits = Whpx.MinGPABits;
            }
            if (GetCapability32(Whpx.CapCodeGicLpiIntIdBits, out uint lpiBits) is { } e3)
            {
                return e3;
            }
            A64ICParameters ic = new()
            {
                EmulationMode = 1,
                Distributor = Whpx.A64GicDistributor,
                Translator = Whpx.A64GicTranslator,
                LPIBits = lpiBits,
                TimerPPI = 27,
                PMUPPI = 23,
            };
            if (SetProperty(h, "WHvSetPartitionProperty(Arm64IcParameters)", Whpx.PropCodeArm64IcParameters,
                MemoryMarshal.AsBytes(new ReadOnlySpan<A64ICParameters>(in ic))) is { } e4)
            {
                return e4;
            }
        }
        if (Proc("WHvSetupPartition", "WHvSetupPartition", out nint setup) is { } e5)
        {
            return e5;
        }
        if (Hr("WHvSetupPartition", WinHvPlatform.PartitionCall(setup, h)) is { } e6)
        {
            return e6;
        }
        info.VpCount = vpCount;
        if (!Whpx.HostArm64)
        {
            const string op = "WHvGetPartitionProperty(ProcessorXsaveFeatures)";
            if (Proc("WHvGetPartitionProperty", op, out nint get) is { } e7)
            {
                return e7;
            }
            Span<byte> xs = stackalloc byte[8];
            xs.Clear();
            if (Hr(op, WinHvPlatform.GetPartitionProperty(get, h, Whpx.PropCodeXsaveFeatures, xs)) is { } e8)
            {
                return e8;
            }
            info.XsaveFeatures = BinaryPrimitives.ReadUInt64LittleEndian(xs);
        }
        return null;
    }

    private static Exception? SetProperty(nint h, string op, uint code, ReadOnlySpan<byte> buf)
    {
        if (Proc("WHvSetPartitionProperty", op, out nint fn) is { } err)
        {
            return err;
        }
        return Hr(op, WinHvPlatform.SetPartitionProperty(fn, h, code, buf));
    }

    /// <summary>Sets the CPUID features of the vector state before setup (setVectorProperties).</summary>
    private static Exception? SetVectorProperties(nint h, PartitionConfig cfg)
    {
        if (SetProperty64(h, "WHvSetPartitionProperty(ProcessorXsaveFeatures)", Whpx.PropCodeXsaveFeatures, cfg.XsaveFeatures) is { } err)
        {
            return err;
        }
        if (cfg.ClearProcFeatures == 0)
        {
            return null;
        }
        if (GetCapability64(Whpx.CapCodeProcessorFeatures, out ulong pf) is { } err2)
        {
            return err2;
        }
        if ((pf & cfg.ClearProcFeatures) == 0)
        {
            return null;
        }
        pf &= ~cfg.ClearProcFeatures;
        return SetProperty64(h, "WHvSetPartitionProperty(ProcessorFeatures)", Whpx.PropCodeProcessorFeatures, pf);
    }

    public Exception? ClosePartition()
    {
        if (_partition == 0)
        {
            return null;
        }
        nint h = _partition;
        _partition = 0;
        if (Proc("WHvDeletePartition", "WHvDeletePartition", out nint fn) is { } err)
        {
            return err;
        }
        return Hr("WHvDeletePartition", WinHvPlatform.PartitionCall(fn, h));
    }

    public Exception? AllocHost(ulong size, out nint mem)
    {
        int err = WinHvPlatform.VirtualAlloc((nuint)size, out mem);
        return err == 0 ? null
            : new Exception($"VirtualAlloc({size.ToString(CultureInfo.InvariantCulture)}): {Win32.ErrorText((uint)err)}");
    }

    public Exception? FreeHost(nint mem, ulong size)
    {
        if (size == 0)
        {
            return null;
        }
        int err = WinHvPlatform.VirtualFree(mem);
        return err == 0 ? null : new Exception("VirtualFree: " + Win32.ErrorText((uint)err));
    }

    public Exception? MapGPA(nint host, ulong gpa, ulong size, uint flags)
    {
        if (Proc("WHvMapGpaRange", "WHvMapGpaRange", out nint fn) is { } err)
        {
            return err;
        }
        return Hr("WHvMapGpaRange", WinHvPlatform.MapGpaRange(fn, _partition, host, gpa, size, flags));
    }

    public Exception? UnmapGPA(ulong gpa, ulong size)
    {
        if (Proc("WHvUnmapGpaRange", "WHvUnmapGpaRange", out nint fn) is { } err)
        {
            return err;
        }
        return Hr("WHvUnmapGpaRange", WinHvPlatform.UnmapGpaRange(fn, _partition, gpa, size));
    }

    public Exception? CreateVP(uint index)
    {
        if (Proc("WHvCreateVirtualProcessor", "WHvCreateVirtualProcessor", out nint fn) is { } err)
        {
            return err;
        }
        return Hr("WHvCreateVirtualProcessor", WinHvPlatform.VPCall(fn, _partition, index, 0));
    }

    public Exception? DeleteVP(uint index)
    {
        if (Proc("WHvDeleteVirtualProcessor", "WHvDeleteVirtualProcessor", out nint fn) is { } err)
        {
            return err;
        }
        return Hr("WHvDeleteVirtualProcessor", WinHvPlatform.DeleteVirtualProcessor(fn, _partition, index));
    }

    public Exception? Run(uint index, Span<byte> exit)
    {
        uint size = Whpx.HostArm64 ? Whpx.ExitCtxSizeA64 : Whpx.ExitCtxSizeX64;
        nint fn = _runAddr;
        if (fn == 0 && Proc("WHvRunVirtualProcessor", "WHvRunVirtualProcessor", out fn) is { } err)
        {
            return err;
        }
        return Hr("WHvRunVirtualProcessor", WinHvPlatform.RunVirtualProcessor(fn, _partition, index, exit, size));
    }

    public Exception? Cancel(uint index)
    {
        nint fn = _cancelAddr;
        if (fn == 0 && Proc("WHvCancelRunVirtualProcessor", "WHvCancelRunVirtualProcessor", out fn) is { } err)
        {
            return err;
        }
        return Hr("WHvCancelRunVirtualProcessor", WinHvPlatform.VPCall(fn, _partition, index, 0));
    }

    public void FlushProcessWriteBuffers() => WinHvPlatform.FlushProcessWriteBuffers();

    public Exception? GetRegs(uint index, RegBatch b)
    {
        if (b.N == 0)
        {
            return null;
        }
        nint fn = _getRegsAddr;
        if (fn == 0 && Proc("WHvGetVirtualProcessorRegisters", "WHvGetVirtualProcessorRegisters", out fn) is { } err)
        {
            return err;
        }
        return Hr("WHvGetVirtualProcessorRegisters", WinHvPlatform.Registers(fn, _partition, index, b.ViewNames, b.ViewValues));
    }

    public Exception? GetXsave(uint index, Span<byte> buf, out int n)
    {
        Exception? err;
        uint written;
        if (WinHvPlatform.Find("WHvGetVirtualProcessorState", out nint state, out _) == 0)
        {
            const string op = "WHvGetVirtualProcessorState(XsaveState)";
            err = Hr(op, WinHvPlatform.GetState(state, _partition, index, Whpx.VpStateTypeXsave, buf, out written));
        }
        else
        {
            const string op = "WHvGetVirtualProcessorXsaveState";
            if (Proc(op, op, out nint fn) is { } perr)
            {
                n = 0;
                return perr;
            }
            err = Hr(op, WinHvPlatform.GetXsaveState(fn, _partition, index, buf, out written));
        }
        n = (int)written;
        if (HresultError.As(err, out uint hr) && hr == Whpx.HrInsufficientBuffer)
        {
            return new WrappedError(
                $"{Whpx.ErrXsaveBufferSmall.Message}: {written.ToString(CultureInfo.InvariantCulture)} bytes needed", Whpx.ErrXsaveBufferSmall);
        }
        return err;
    }

    public Exception? SetXsave(uint index, ReadOnlySpan<byte> buf)
    {
        if (WinHvPlatform.Find("WHvSetVirtualProcessorState", out nint state, out _) == 0)
        {
            return Hr("WHvSetVirtualProcessorState(XsaveState)",
                WinHvPlatform.SetState(state, _partition, index, Whpx.VpStateTypeXsave, buf));
        }
        const string op = "WHvSetVirtualProcessorXsaveState";
        if (Proc(op, op, out nint fn) is { } err)
        {
            return err;
        }
        return Hr(op, WinHvPlatform.SetXsaveState(fn, _partition, index, buf));
    }

    private Exception? SetRegsCall(uint index, ReadOnlySpan<uint> names, Span<byte> vals)
    {
        nint fn = _setRegsAddr;
        if (fn == 0 && Proc("WHvSetVirtualProcessorRegisters", "WHvSetVirtualProcessorRegisters", out fn) is { } err)
        {
            return err;
        }
        return Hr("WHvSetVirtualProcessorRegisters", WinHvPlatform.Registers(fn, _partition, index, names, vals));
    }

    public Exception? SetRegs(uint index, RegBatch b)
    {
        if (_activityDenied)
        {
            b.Remove(WhvRegInternalActivityState);
        }
        if (b.N == 0)
        {
            return null;
        }
        Exception? err = SetRegsCall(index, b.ViewNames, b.ViewValues);
        if (err is not null && HresultError.As(err, out uint hr) && hr == HvStatusAccessDenied && b.Remove(WhvRegInternalActivityState))
        {
            _activityDenied = true;
            if (b.N == 0)
            {
                return null;
            }
            err = SetRegsCall(index, b.ViewNames, b.ViewValues);
        }
        if (err is null || b.N == 1)
        {
            return err;
        }
        // The batch call reports one status for every register. Setting them
        // one by one names each register that the hypervisor refuses.
        List<string>? refused = null;
        ReadOnlySpan<uint> names = b.ViewNames;
        Span<byte> vals = b.ViewValues;
        for (int i = 0; i < names.Length; i++)
        {
            if (SetRegsCall(index, names.Slice(i, 1), vals.Slice(i * Whpx.RegValueSize, Whpx.RegValueSize)) is not null)
            {
                (refused ??= []).Add("0x" + names[i].ToString("x", CultureInfo.InvariantCulture));
            }
        }
        if (refused is not null)
        {
            return new WrappedError($"{err.Message} (registers refused one by one: {string.Join(' ', refused)})", err);
        }
        return err;
    }
}
