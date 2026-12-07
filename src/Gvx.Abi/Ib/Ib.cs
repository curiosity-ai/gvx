// Port of the computed variables of pkg/abi/ib/ib.go. Constants and structs
// are generated.

using Gvx.Marshalling;

namespace Gvx.Abi.Ib;

public static partial class Ib
{
    /// <summary>Size of struct ib_uverbs_ioctl_hdr.</summary>
    public static readonly uint SizeofUverbsIoctlHdr = (uint)Marshaller.SizeBytes<UverbsIoctlHdr>();

    /// <summary>Size of struct ib_uverbs_attr.</summary>
    public static readonly uint SizeofUverbsAttr = (uint)Marshaller.SizeBytes<UverbsAttr>();

    /// <summary>RDMA_VERBS_IOCTL, the single ioctl command of the modern uverbs interface.</summary>
    public static readonly uint RDMAVerbsIoctl = Linux.IOWR(0x1b, 1, SizeofUverbsIoctlHdr);
}
