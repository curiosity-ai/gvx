// Port of pkg/sentry/platform/whpx/backend.go and backend_other.go: the
// narrow WinHvPlatform.dll surface that the platform uses. The Windows
// implementation is WinBackend; tests substitute a scripted one, so the logic
// above this seam runs on every host.

using System.Runtime.InteropServices;
using Gvx.Sentry.Platform.Hvcommon;

namespace Gvx.Sentry.Platform.Whpx;

/// <summary>The backend seam (Go: backend). Methods return a Go error value: null on success.</summary>
internal interface IBackend
{
    /// <summary>Returns the capability bits that gate startup.</summary>
    Exception? Features(out HostFeatures f);

    /// <summary>Creates, configures, and sets up the partition.</summary>
    Exception? CreatePartition(PartitionConfig cfg, out PartitionInfo info);

    /// <summary>Deletes the partition. Every virtual processor must be gone.</summary>
    Exception? ClosePartition();

    /// <summary>Returns zeroed committed host memory aligned to 64 KiB; size is a page multiple.</summary>
    Exception? AllocHost(ulong size, out nint mem);

    /// <summary>Releases memory from AllocHost.</summary>
    Exception? FreeHost(nint mem, ulong size);

    /// <summary>Maps size bytes of host memory at host into guest physical space at gpa.</summary>
    Exception? MapGPA(nint host, ulong gpa, ulong size, uint flags);

    /// <summary>Removes the mapping that MapGPA made at gpa.</summary>
    Exception? UnmapGPA(ulong gpa, ulong size);

    Exception? CreateVP(uint index);

    Exception? DeleteVP(uint index);

    /// <summary>Enters the virtual processor and fills exit with the exit context.</summary>
    Exception? Run(uint index, Span<byte> exit);

    /// <summary>Asks a running processor to leave Run; a cancel while it is not running ends the next run.</summary>
    Exception? Cancel(uint index);

    /// <summary>Makes every thread of the process pass a memory barrier.</summary>
    void FlushProcessWriteBuffers();

    Exception? GetRegs(uint index, RegBatch b);

    Exception? SetRegs(uint index, RegBatch b);

    /// <summary>Reads the compacted XSAVE state into buf. A small buffer gives ErrXsaveBufferSmall with the size in n.</summary>
    Exception? GetXsave(uint index, Span<byte> buf, out int n);

    /// <summary>Loads a compacted XSAVE state.</summary>
    Exception? SetXsave(uint index, ReadOnlySpan<byte> buf);
}

/// <summary>The capability facts that gate startup (hostFeatures).</summary>
internal record struct HostFeatures(
    bool HypervisorPresent,
    bool Arm64Support,
    uint WindowsBuild,
    uint WindowsUBR,
    uint PhysicalAddressBits,
    ulong XsaveFeatures,
    bool FsgsbaseSupport);

/// <summary>The properties that CreatePartition sets before WHvSetupPartition (partitionConfig).</summary>
internal record struct PartitionConfig(uint VpCount, uint PhysicalAddressBits, ulong XsaveFeatures, ulong ClearProcFeatures);

/// <summary>Facts about a created partition (partitionInfo).</summary>
internal record struct PartitionInfo(uint VpCount, uint PhysicalAddressBits, ulong XsaveFeatures);

/// <summary>A failed WinHvPlatform call (hresultError).</summary>
internal sealed class HresultError(string op, uint hr) : Exception($"{op} failed with HRESULT 0x{hr:x8}")
{
    public string Op { get; } = op;

    public uint Hr { get; } = hr;

    /// <summary>The HRESULT of the first HresultError that err is or wraps (errors.As).</summary>
    internal static bool As(Exception? err, out uint hr)
    {
        switch (err)
        {
            case HresultError he:
                hr = he.Hr;
                return true;
            case WrappedError w:
                foreach (Exception e in w.Wrapped)
                {
                    if (As(e, out hr))
                    {
                        return true;
                    }
                }
                break;
        }
        hr = 0;
        return false;
    }
}

public static partial class Whpx
{
    /// <summary>The host cannot run the WHPX backend (ErrUnsupported). New wraps it with the reason.</summary>
    public static readonly Exception ErrUnsupported = new("whpx: Windows Hypervisor Platform is not available");

    /// <summary>GetXsave needs a larger buffer (errXsaveBufferSmall).</summary>
    internal static readonly Exception ErrXsaveBufferSmall = new("whpx: XSAVE state buffer is too small");

    /// <summary>A Switch or address space operation on a closed platform (errClosed).</summary>
    internal static readonly Exception ErrClosed = new("whpx: platform is closed");

    /// <summary>Returns the backend of this host (newBackend).</summary>
    internal static Exception? NewBackend(out IBackend? be)
    {
        if (!OperatingSystem.IsWindows())
        {
            be = null;
            return new WrappedError($"{ErrUnsupported.Message}: the host is not Windows", ErrUnsupported);
        }
        return WinBackend.New(out be);
    }

    /// <summary>A pinned buffer of n bytes aligned to align, a power of two (alignedBuf).</summary>
    internal static Memory<byte> AlignedBuf(int n, int align)
    {
        byte[] buf = GC.AllocateArray<byte>(n + align, pinned: true);
        nint addr = Marshal.UnsafeAddrOfPinnedArrayElement(buf, 0);
        int rem = (int)(addr & (align - 1));
        int off = rem == 0 ? 0 : align - rem;
        return buf.AsMemory(off, n);
    }
}
