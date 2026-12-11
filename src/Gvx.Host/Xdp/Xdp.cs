// Port of pkg/xdp/xdp.go, xdp_unsafe.go (socket calls), and pin.go.

using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Memutil;

namespace Gvx.Xdp;

/// <summary>
/// The control structures needed to use an AF_XDP socket (xdp.ControlBlock).
/// Use it with one RX thread and one TX thread.
/// </summary>
public sealed class ControlBlock
{
    /// <summary>The shared packet memory.</summary>
    public Umem UMEM = null!;

    /// <summary>The fill queue.</summary>
    public FillQueue Fill;

    /// <summary>The RX queue.</summary>
    public RXQueue RX;

    /// <summary>The TX queue.</summary>
    public TXQueue TX;

    /// <summary>The completion queue.</summary>
    public CompletionQueue Completion;
}

/// <summary>Options of an AF_XDP socket (xdp.Opts).</summary>
public struct Opts
{
    /// <summary>The number of UMEM frames.</summary>
    public uint NFrames;

    /// <summary>The frame size: 2048 or 4096.</summary>
    public uint FrameSize;

    /// <summary>The number of descriptors of each queue, a power of 2.</summary>
    public uint NDescriptors;

    /// <summary>Whether to bind the socket.</summary>
    public bool Bind;

    /// <summary>Whether to bind with XDP_USE_NEED_WAKEUP.</summary>
    public bool UseNeedWakeup;
}

/// <summary>Functions of package xdp.</summary>
public static class Xdp
{
    private const int PROT_READ = 0x1;
    private const int PROT_WRITE = 0x2;
    private const int MAP_SHARED = 0x1;
    private const int MAP_PRIVATE = 0x2;
    private const int MAP_ANONYMOUS = 0x20;
    private const int MAP_POPULATE = 0x8000;
    private const int SOCK_RAW = 3;
    private const int RLIMIT_MEMLOCK = 8;

    /// <summary>Returns the recommended options (DefaultOpts).</summary>
    public static Opts DefaultOpts() => new() { NFrames = 4096, FrameSize = 4096, NDescriptors = 2048 };

    /// <summary>Creates an AF_XDP socket bound to an interface and queue (New).</summary>
    public static ControlBlock New(uint ifaceIdx, uint queueID, Opts opts)
    {
        int sockfd = Posix.Socket(XdpConsts.AF_XDP, SOCK_RAW, 0);
        if (sockfd < 0)
        {
            throw new IOException($"failed to create AF_XDP socket: {HostErrno.FromResult(sockfd).HostMessage()}");
        }
        return NewFromSocket(sockfd, ifaceIdx, queueID, opts);
    }

    /// <summary>
    /// Initializes an AF_XDP socket and binds it to an interface and queue
    /// (NewFromSocket). Errors throw IOException with Go's message.
    /// </summary>
    public static ControlBlock NewFromSocket(int sockfd, uint ifaceIdx, uint queueID, Opts opts)
    {
        if (opts.FrameSize != 2048 && opts.FrameSize != 4096)
        {
            throw new IOException($"invalid frame size {opts.FrameSize}: must be either 2048 or 4096");
        }
        if (BitOperations.PopCount(opts.NDescriptors) != 1)
        {
            throw new IOException($"invalid number of descriptors {opts.NDescriptors}: must be a power of 2");
        }

        var cleanup = new List<HostSlice>();
        try
        {
            ControlBlock cb = Setup(sockfd, ifaceIdx, queueID, opts, cleanup);
            cleanup.Clear();
            return cb;
        }
        finally
        {
            foreach (HostSlice s in cleanup)
            {
                Gvx.Memutil.Memutil.UnmapSlice(s);
            }
        }
    }

    private static HostSlice Map(ulong size, int prot, int flags, ulong fd, ulong offset, string what, List<HostSlice> cleanup)
    {
        Errno err = Gvx.Memutil.Memutil.MapSlice(0, size, (ulong)prot, (ulong)flags, fd, offset, out HostSlice s);
        if (err != Errno.NOERRNO)
        {
            throw new IOException($"failed to mmap {what}: {err.HostMessage()}");
        }
        cleanup.Add(s);
        return s;
    }

    private static ControlBlock Setup(int sockfd, uint ifaceIdx, uint queueID, Opts opts, List<HostSlice> cleanup)
    {
        var cb = new ControlBlock();
        // The UMEM is mmapped, so it is page aligned and packets never spill between pages.
        HostSlice umemMemory = Map(opts.NFrames * opts.FrameSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
            ulong.MaxValue, 0, "umem", cleanup);
        if (umemMemory.Address % Posix.Getpagesize() != 0)
        {
            throw new IOException($"UMEM is not page aligned (address 0x{umemMemory.Address:x})");
        }
        cb.UMEM = new Umem(umemMemory.Address, umemMemory.Length, (uint)sockfd, opts.NFrames, opts.FrameSize);

        // Check whether we're likely to fail due to RLIMIT_MEMLOCK.
        int r = Posix.Getrlimit(RLIMIT_MEMLOCK, out ulong cur, out ulong max);
        if (r < 0)
        {
            throw new IOException($"failed to get rlimit for memlock: {HostErrno.FromResult(r).HostMessage()}");
        }
        if (cur < umemMemory.Length)
        {
            Log.Infof($"UMEM size ({umemMemory.Length}) may exceed RLIMIT_MEMLOCK ({{Cur:{cur} Max:{max}}}) and cause registration to fail");
        }

        var reg = new XDPUmemReg
        {
            Addr = (ulong)umemMemory.Address,
            Len = umemMemory.Length,
            Size = opts.FrameSize,
        };
        r = Posix.Setsockopt(sockfd, XdpConsts.SOL_XDP, XdpConsts.XDP_UMEM_REG, MemoryMarshal.AsBytes(new ReadOnlySpan<XDPUmemReg>(in reg)));
        if (r < 0)
        {
            throw new IOException($"failed to register UMEM: failed to setsockopt(XDP_UMEM_REG): errno {-r}");
        }

        SetRingSize(sockfd, XdpConsts.XDP_UMEM_FILL_RING, opts.NDescriptors, "failed to register fill ring");
        SetRingSize(sockfd, XdpConsts.XDP_UMEM_COMPLETION_RING, opts.NDescriptors, "failed to register completion ring");
        SetRingSize(sockfd, XdpConsts.XDP_RX_RING, opts.NDescriptors, "failed to register RX queue");
        SetRingSize(sockfd, XdpConsts.XDP_TX_RING, opts.NDescriptors, "failed to register TX queue");

        XDPMmapOffsets off = GetOffsets(sockfd);

        HostSlice fill = Map(off.Fr.Desc + (ulong)opts.NDescriptors * 8, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
            (ulong)sockfd, XdpConsts.XDP_UMEM_PGOFF_FILL_RING, "fill queue", cleanup);
        cb.Fill.Init(fill.Address, fill.Length, in off.Fr, opts.NDescriptors);

        HostSlice completion = Map(off.Cr.Desc + (ulong)opts.NDescriptors * 8, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
            (ulong)sockfd, XdpConsts.XDP_UMEM_PGOFF_COMPLETION_RING, "completion queue", cleanup);
        cb.Completion.Init(completion.Address, completion.Length, in off.Cr, opts.NDescriptors);

        HostSlice rx = Map(off.Rx.Desc + (ulong)opts.NDescriptors * 16, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
            (ulong)sockfd, XdpConsts.XDP_PGOFF_RX_RING, "RX queue", cleanup);
        cb.RX.Init(rx.Address, rx.Length, in off.Rx, opts.NDescriptors);

        HostSlice tx = Map(off.Tx.Desc + (ulong)opts.NDescriptors * 16, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
            (ulong)sockfd, XdpConsts.XDP_PGOFF_TX_RING, "tx queue", cleanup);
        cb.TX.Init((uint)sockfd, tx.Address, tx.Length, in off.Tx, opts.NDescriptors);

        // Without Bind, another process with the same socket binds for us.
        if (opts.Bind)
        {
            Errno err = Bind(sockfd, ifaceIdx, queueID, opts.UseNeedWakeup);
            if (err != Errno.NOERRNO)
            {
                throw new IOException($"failed to bind to interface {ifaceIdx}: {err.HostMessage()}");
            }
        }
        return cb;
    }

    private static void SetRingSize(int sockfd, int opt, uint n, string what)
    {
        Span<byte> v = stackalloc byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(v, (int)n);
        int r = Posix.Setsockopt(sockfd, XdpConsts.SOL_XDP, opt, v);
        if (r < 0)
        {
            throw new IOException($"{what}: {HostErrno.FromResult(r).HostMessage()}");
        }
    }

    private static XDPMmapOffsets GetOffsets(int fd)
    {
        XDPMmapOffsets off = default;
        Span<byte> b = MemoryMarshal.AsBytes(new Span<XDPMmapOffsets>(ref off));
        int r = Posix.Getsockopt(fd, XdpConsts.SOL_XDP, XdpConsts.XDP_MMAP_OFFSETS, b, out int size);
        if (r < 0)
        {
            throw new IOException($"failed to get offsets: failed to get offsets: {HostErrno.FromResult(r).HostMessage()}");
        }
        if (size != b.Length)
        {
            throw new IOException($"failed to get offsets: expected optlen of {b.Length}, but found {size}");
        }
        return off;
    }

    /// <summary>Binds a socket to a network interface and queue (Bind).</summary>
    public static Errno Bind(int sockfd, uint ifindex, uint queueID, bool useNeedWakeup)
    {
        ushort flags = 0;
        if (useNeedWakeup)
        {
            flags |= XdpConsts.XDP_USE_NEED_WAKEUP;
        }
        // struct sockaddr_xdp. Neither XDP_COPY nor XDP_ZEROCOPY: the kernel
        // uses zerocopy if available and falls back to copy mode.
        Span<byte> sa = stackalloc byte[16];
        BinaryPrimitives.WriteUInt16LittleEndian(sa, XdpConsts.AF_XDP);
        BinaryPrimitives.WriteUInt16LittleEndian(sa[2..], flags);
        BinaryPrimitives.WriteUInt32LittleEndian(sa[4..], ifindex);
        BinaryPrimitives.WriteUInt32LittleEndian(sa[8..], queueID);
        BinaryPrimitives.WriteUInt32LittleEndian(sa[12..], 0);
        return HostErrno.FromResult(Posix.BindRaw(sockfd, sa));
    }

    // pin.go.

    private const string BpffsDirPath = "/sys/fs/bpf/";

    /// <summary>The directory where xdp_loader pins eBPF objects for iface (RedirectPinDir).</summary>
    public static string RedirectPinDir(string iface) => GoPath.Join(BpffsDirPath, iface);

    /// <summary>The pinned eBPF map path of the redirect program (RedirectMapPath).</summary>
    public static string RedirectMapPath(string iface) => GoPath.Join(RedirectPinDir(iface), "redirect_ip_map");

    /// <summary>The pinned eBPF program path of the redirect program (RedirectProgramPath).</summary>
    public static string RedirectProgramPath(string iface) => GoPath.Join(RedirectPinDir(iface), "redirect_program");

    /// <summary>The pinned eBPF link path of the redirect program (RedirectLinkPath).</summary>
    public static string RedirectLinkPath(string iface) => GoPath.Join(RedirectPinDir(iface), "redirect_link");

    /// <summary>The directory where xdp_loader pins tunnel eBPF objects for iface (TunnelPinDir).</summary>
    public static string TunnelPinDir(string iface) => GoPath.Join(BpffsDirPath, iface);

    /// <summary>The pinned host map path of the tunnel program (TunnelHostMapPath).</summary>
    public static string TunnelHostMapPath(string iface) => GoPath.Join(TunnelPinDir(iface), "tunnel_host_map");

    /// <summary>The pinned host program path of the tunnel program (TunnelHostProgramPath).</summary>
    public static string TunnelHostProgramPath(string iface) => GoPath.Join(TunnelPinDir(iface), "tunnel_host_program");

    /// <summary>The pinned host link path of the tunnel program (TunnelHostLinkPath).</summary>
    public static string TunnelHostLinkPath(string iface) => GoPath.Join(TunnelPinDir(iface), "tunnel_host_link");

    /// <summary>The pinned veth map path of the tunnel program (TunnelVethMapPath).</summary>
    public static string TunnelVethMapPath(string iface) => GoPath.Join(TunnelPinDir(iface), "tunnel_veth_map");

    /// <summary>The pinned veth program path of the tunnel program (TunnelVethProgramPath).</summary>
    public static string TunnelVethProgramPath(string iface) => GoPath.Join(TunnelPinDir(iface), "tunnel_veth_program");

    /// <summary>The pinned veth link path of the tunnel program (TunnelVethLinkPath).</summary>
    public static string TunnelVethLinkPath(string iface) => GoPath.Join(TunnelPinDir(iface), "tunnel_veth_link");
}
