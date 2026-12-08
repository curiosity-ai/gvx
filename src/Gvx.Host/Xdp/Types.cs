// Port of the AF_XDP types and constants that pkg/xdp takes from
// internal/xsys/unix (ztypes_linux.go and zerrors_linux.go).

using System.Runtime.InteropServices;

namespace Gvx.Xdp;

/// <summary>An AF_XDP ring descriptor (unix.XDPDesc, struct xdp_desc).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct XDPDesc
{
    /// <summary>The UMEM offset of the packet.</summary>
    public ulong Addr;

    /// <summary>The packet length.</summary>
    public uint Len;

    /// <summary>Descriptor options (XDP_PKT_CONTD).</summary>
    public uint Options;

    /// <summary>Creates a descriptor.</summary>
    public XDPDesc(ulong addr, uint len, uint options = 0)
    {
        Addr = addr;
        Len = len;
        Options = options;
    }

    /// <summary>Formats the descriptor as Go's %+v does.</summary>
    public override readonly string ToString() => $"{{Addr:{Addr} Len:{Len} Options:{Options}}}";
}

/// <summary>Offsets of one ring's fields in its mapping (unix.XDPRingOffset).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct XDPRingOffset
{
    /// <summary>Offset of the producer index.</summary>
    public ulong Producer;

    /// <summary>Offset of the consumer index.</summary>
    public ulong Consumer;

    /// <summary>Offset of the first descriptor.</summary>
    public ulong Desc;

    /// <summary>Offset of the flags word.</summary>
    public ulong Flags;
}

/// <summary>The ring offsets returned by XDP_MMAP_OFFSETS (unix.XDPMmapOffsets).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct XDPMmapOffsets
{
    /// <summary>The RX ring.</summary>
    public XDPRingOffset Rx;

    /// <summary>The TX ring.</summary>
    public XDPRingOffset Tx;

    /// <summary>The fill ring.</summary>
    public XDPRingOffset Fr;

    /// <summary>The completion ring.</summary>
    public XDPRingOffset Cr;
}

/// <summary>The XDP_UMEM_REG argument (unix.XDPUmemReg).</summary>
[StructLayout(LayoutKind.Sequential)]
public struct XDPUmemReg
{
    /// <summary>The UMEM start address.</summary>
    public ulong Addr;

    /// <summary>The UMEM length.</summary>
    public ulong Len;

    /// <summary>The frame size.</summary>
    public uint Size;

    /// <summary>The headroom before each packet.</summary>
    public uint Headroom;

    /// <summary>XDP_UMEM_* flags.</summary>
    public uint Flags;

    /// <summary>The TX metadata length.</summary>
    public uint TxMetadataLen;
}

/// <summary>AF_XDP constants from internal/xsys/unix.</summary>
public static class XdpConsts
{
    /// <summary>AF_XDP.</summary>
    public const int AF_XDP = 0x2c;

    /// <summary>SOL_XDP.</summary>
    public const int SOL_XDP = 0x11b;

    /// <summary>XDP_MMAP_OFFSETS.</summary>
    public const int XDP_MMAP_OFFSETS = 0x1;

    /// <summary>XDP_RX_RING.</summary>
    public const int XDP_RX_RING = 0x2;

    /// <summary>XDP_TX_RING.</summary>
    public const int XDP_TX_RING = 0x3;

    /// <summary>XDP_UMEM_REG.</summary>
    public const int XDP_UMEM_REG = 0x4;

    /// <summary>XDP_UMEM_FILL_RING.</summary>
    public const int XDP_UMEM_FILL_RING = 0x5;

    /// <summary>XDP_UMEM_COMPLETION_RING.</summary>
    public const int XDP_UMEM_COMPLETION_RING = 0x6;

    /// <summary>XDP_PGOFF_RX_RING.</summary>
    public const ulong XDP_PGOFF_RX_RING = 0x0;

    /// <summary>XDP_PGOFF_TX_RING.</summary>
    public const ulong XDP_PGOFF_TX_RING = 0x80000000;

    /// <summary>XDP_UMEM_PGOFF_FILL_RING.</summary>
    public const ulong XDP_UMEM_PGOFF_FILL_RING = 0x100000000;

    /// <summary>XDP_UMEM_PGOFF_COMPLETION_RING.</summary>
    public const ulong XDP_UMEM_PGOFF_COMPLETION_RING = 0x180000000;

    /// <summary>XDP_RING_NEED_WAKEUP.</summary>
    public const uint XDP_RING_NEED_WAKEUP = 0x1;

    /// <summary>XDP_SHARED_UMEM.</summary>
    public const ushort XDP_SHARED_UMEM = 0x1;

    /// <summary>XDP_COPY.</summary>
    public const ushort XDP_COPY = 0x2;

    /// <summary>XDP_ZEROCOPY.</summary>
    public const ushort XDP_ZEROCOPY = 0x4;

    /// <summary>XDP_USE_NEED_WAKEUP.</summary>
    public const ushort XDP_USE_NEED_WAKEUP = 0x8;
}
