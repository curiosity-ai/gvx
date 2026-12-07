// Port of the computed package variables of pkg/abi/linux (aio, ebpf, epoll,
// file, fs, fuse, futex, ioctl, ioctl_tun, netdevice, netfilter, limits,
// socket, tty, vfio). TaskSize probing belongs to the platform layer.

using System.Collections.Frozen;
using Gvx.Marshalling;

namespace Gvx.Abi;

public static partial class Linux
{
    private static int Sz<T>() where T : unmanaged => Marshaller.SizeBytes<T>();

    /// <summary>Size of struct io_event.</summary>
    public static readonly int IOEventSize = Sz<IOEvent>();

    /// <summary>Size of union bpf_attr as gvx defines it.</summary>
    public static readonly int BPF_ATTR_SIZE = Math.Max(Sz<BPFAttrProgLoad>(), Math.Max(Sz<BPFAttrProgQuery>(), Sz<BPFAttrProgAttach>()));

    /// <summary>Size of struct epoll_event for the guest architecture.</summary>
    public static readonly int SizeOfEpollEvent = Arch.IsArm64 ? Sz<global::Gvx.Abi.Arm64.EpollEvent>() : Sz<global::Gvx.Abi.Amd64.EpollEvent>();

    /// <summary>Size of struct stat for the guest architecture.</summary>
    public static readonly int SizeOfStat = Arch.IsArm64 ? Sz<global::Gvx.Abi.Arm64.Stat>() : Sz<global::Gvx.Abi.Amd64.Stat>();

    /// <summary>Size of struct statx.</summary>
    public static readonly int SizeOfStatx = Sz<Statx>();

    /// <summary>The largest read or write count: MaxInt32 rounded down to a page.</summary>
    public static readonly long MAX_RW_COUNT = (long)HostArch.PageRoundDown((uint)int.MaxValue);

    /// <summary>Size of struct fuse_in_header.</summary>
    public static readonly uint SizeOfFUSEHeaderIn = (uint)Sz<FUSEHeaderIn>();

    /// <summary>Size of struct fuse_out_header.</summary>
    public static readonly uint SizeOfFUSEHeaderOut = (uint)Sz<FUSEHeaderOut>();

    /// <summary>Size of struct fuse_write_in.</summary>
    public static readonly uint SizeOfFUSEWriteIn = (uint)Sz<FUSEWriteIn>();

    /// <summary>Size of struct robust_list_head.</summary>
    public static readonly int SizeOfRobustListHead = Sz<RobustListHead>();

    /// <summary>Size of struct ifreq.</summary>
    public static readonly int SizeOfIFReq = Sz<IFReq>();

    /// <summary>Size of struct ifconf.</summary>
    public static readonly int SizeOfIFConf = Sz<IFConf>();

    /// <summary>Size of struct in_addr (Go: InetAddr is [4]byte).</summary>
    public static readonly uint SizeOfInetAddr = 4u;

    /// <summary>Size of struct tcp_info.</summary>
    public static readonly int SizeOfTCPInfo = Sz<TCPInfo>();

    /// <summary>Size of struct cmsghdr.</summary>
    public static readonly int SizeOfControlMessageHeader = Sz<ControlMessageHeader>();

    /// <summary>Size of struct ucred.</summary>
    public static readonly int SizeOfControlMessageCredentials = Sz<ControlMessageCredentials>();

    /// <summary>Size of struct icmp6_filter.</summary>
    public static readonly int ICMP6FilterSize = Sz<ICMP6Filter>();

    /// <summary>Size of struct sockaddr_in.</summary>
    public static readonly int SockAddrInetSize = Sz<SockAddrInet>();

    /// <summary>Size of struct sockaddr_in6.</summary>
    public static readonly int SockAddrInet6Size = Sz<SockAddrInet6>();

    /// <summary>Size of struct sockaddr_ll.</summary>
    public static readonly int SockAddrLinkSize = Sz<SockAddrLink>();

    /// <summary>TPACKET_HDRLEN from include/uapi/linux/if_packet.h.</summary>
    public static readonly uint TPACKET_HDRLEN = TPacketAlign((uint)Sz<TpacketHdr>() + (uint)Sz<SockAddrLink>());

    /// <summary>TPACKET2_HDRLEN from include/uapi/linux/if_packet.h.</summary>
    public static readonly uint TPACKET2_HDRLEN = TPacketAlign((uint)Sz<Tpacket2Hdr>() + (uint)Sz<SockAddrLink>());

    /// <summary>Kcov ioctls.</summary>
    public static readonly uint KCOV_INIT_TRACE = IOR('c', 1, 8), KCOV_ENABLE = IO('c', 100), KCOV_DISABLE = IO('c', 101);

    /// <summary>File clone and dedup ioctls.</summary>
    public static readonly uint FICLONE = IOW(0x94, 9, 4), FICLONERANGE = IOW(0x94, 13, 32), FIDEDUPERANGE = IOWR(0x94, 54, 24);

    /// <summary>FUSE_DEV_IOC_CLONE.</summary>
    public static readonly uint FUSE_DEV_IOC_CLONE = IOR(229, 0, 4);

    /// <summary>TUN ioctls.</summary>
    public static readonly uint TUNSETIFF = IOW('T', 202, 4), TUNSETPERSIST = IOW('T', 203, 4), TUNGETIFF = IOR('T', 210, 4);

    /// <summary>VFIO ioctls.</summary>
    public static readonly uint
        VFIO_CHECK_EXTENSION = IO(VFIO_TYPE, VFIO_BASE + 1),
        VFIO_SET_IOMMU = IO(VFIO_TYPE, VFIO_BASE + 2),
        VFIO_GROUP_SET_CONTAINER = IO(VFIO_TYPE, VFIO_BASE + 4),
        VFIO_GROUP_UNSET_CONTAINER = IO(VFIO_TYPE, VFIO_BASE + 5),
        VFIO_GROUP_GET_DEVICE_FD = IO(VFIO_TYPE, VFIO_BASE + 6),
        VFIO_DEVICE_GET_INFO = IO(VFIO_TYPE, VFIO_BASE + 7),
        VFIO_DEVICE_GET_REGION_INFO = IO(VFIO_TYPE, VFIO_BASE + 8),
        VFIO_DEVICE_GET_IRQ_INFO = IO(VFIO_TYPE, VFIO_BASE + 9),
        VFIO_DEVICE_SET_IRQS = IO(VFIO_TYPE, VFIO_BASE + 10),
        VFIO_DEVICE_RESET = IO(VFIO_TYPE, VFIO_BASE + 11),
        VFIO_IOMMU_MAP_DMA = IO(VFIO_TYPE, VFIO_BASE + 13),
        VFIO_IOMMU_UNMAP_DMA = IO(VFIO_TYPE, VFIO_BASE + 14);

    /// <summary>Names of the standard iptables verdicts.</summary>
    public static readonly FrozenDictionary<int, string> VerdictStrings = new Dictionary<int, string>
    {
        [-NF_DROP - 1] = "DROP",
        [-NF_ACCEPT - 1] = "ACCEPT",
        [-NF_QUEUE - 1] = "QUEUE",
        [NF_RETURN] = "RETURN",
    }.ToFrozenDictionary();

    /// <summary>The initial resource limits of the first task.</summary>
    public static readonly FrozenDictionary<long, RLimit> InitRLimits = new Dictionary<long, RLimit>
    {
        [RLIMIT_CPU] = new() { Cur = RLimInfinity, Max = RLimInfinity },
        [RLIMIT_FSIZE] = new() { Cur = RLimInfinity, Max = RLimInfinity },
        [RLIMIT_DATA] = new() { Cur = RLimInfinity, Max = RLimInfinity },
        [RLIMIT_STACK] = new() { Cur = DefaultStackSoftLimit, Max = RLimInfinity },
        [RLIMIT_CORE] = new() { Cur = 0, Max = RLimInfinity },
        [RLIMIT_RSS] = new() { Cur = RLimInfinity, Max = RLimInfinity },
        [RLIMIT_NPROC] = new() { Cur = DefaultNprocLimit, Max = DefaultNprocLimit },
        [RLIMIT_NOFILE] = new() { Cur = DefaultNofileSoftLimit, Max = DefaultNofileHardLimit },
        [RLIMIT_MEMLOCK] = new() { Cur = DefaultMemlockLimit, Max = DefaultMemlockLimit },
        [RLIMIT_AS] = new() { Cur = RLimInfinity, Max = RLimInfinity },
        [RLIMIT_LOCKS] = new() { Cur = RLimInfinity, Max = RLimInfinity },
        [RLIMIT_SIGPENDING] = new() { Cur = 0, Max = 0 },
        [RLIMIT_MSGQUEUE] = new() { Cur = DefaultMsgqueueLimit, Max = DefaultMsgqueueLimit },
        [RLIMIT_NICE] = new() { Cur = 0, Max = 0 },
        [RLIMIT_RTPRIO] = new() { Cur = 0, Max = 0 },
        [RLIMIT_RTTIME] = new() { Cur = RLimInfinity, Max = RLimInfinity },
    }.ToFrozenDictionary();

    /// <summary>The default control characters of a new terminal.</summary>
    public static ReadOnlySpan<byte> DefaultControlCharacters =>
    [
        (byte)('C' - 'A' + 1), (byte)('\\' - 'A' + 1), 0x7f, (byte)('U' - 'A' + 1), (byte)('D' - 'A' + 1),
        0, 1, 0, (byte)('Q' - 'A' + 1), (byte)('S' - 'A' + 1), (byte)('Z' - 'A' + 1), 0,
        (byte)('R' - 'A' + 1), (byte)('O' - 'A' + 1), (byte)('W' - 'A' + 1), (byte)('V' - 'A' + 1), 0,
        0, 0,
    ];

    /// <summary>The termios of a pseudoterminal master.</summary>
    public static KernelTermios MasterTermios
    {
        get
        {
            var t = new KernelTermios
            {
                ControlFlags = B38400 | CS8 | CREAD,
                InputSpeed = 38400,
                OutputSpeed = 38400,
            };
            DefaultControlCharacters.CopyTo(t.ControlCharacters);
            return t;
        }
    }

    /// <summary>The default termios of a pseudoterminal replica.</summary>
    public static KernelTermios DefaultReplicaTermios
    {
        get
        {
            var t = new KernelTermios
            {
                InputFlags = ICRNL | IXON,
                OutputFlags = OPOST | ONLCR,
                ControlFlags = B38400 | CS8 | CREAD,
                LocalFlags = ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN,
                InputSpeed = 38400,
                OutputSpeed = 38400,
            };
            DefaultControlCharacters.CopyTo(t.ControlCharacters);
            return t;
        }
    }
}
