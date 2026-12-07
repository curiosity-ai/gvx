// Port of pkg/abi/linux/{netlink_rdma,netlink_netfilter,nf_tables}.go and
// the ptrace register accessors.

namespace Gvx.Abi;

public static partial class Linux
{
    /// <summary>Returns the RDMA netlink type for an NLDEV operation.</summary>
    public static ushort RDMANetlinkTypeFor(ushort op) => (ushort)((RDMA_NL_NLDEV << 10) | (op & 0x3ff));

    /// <summary>Encodes a device number in the kernel's huge_encode_dev format.</summary>
    public static ulong HugeEncodeDev(uint major, uint minor) =>
        (ulong)(minor & 0xff) | ((ulong)major << 8) | ((ulong)(minor & ~0xffu) << 12);

    internal static readonly string[] s_nfTableMsgTypeStrings =
    [
        "NFT_MSG_NEWTABLE", "NFT_MSG_GETTABLE", "NFT_MSG_DELTABLE", "NFT_MSG_NEWCHAIN", "NFT_MSG_GETCHAIN",
        "NFT_MSG_DELCHAIN", "NFT_MSG_NEWRULE", "NFT_MSG_GETRULE", "NFT_MSG_DELRULE", "NFT_MSG_NEWSET",
        "NFT_MSG_GETSET", "NFT_MSG_DELSET", "NFT_MSG_NEWSETELEM", "NFT_MSG_GETSETELEM", "NFT_MSG_DELSETELEM",
        "NFT_MSG_NEWGEN", "NFT_MSG_GETGEN", "NFT_MSG_TRACE", "NFT_MSG_NEWOBJ", "NFT_MSG_GETOBJ",
        "NFT_MSG_DELOBJ", "NFT_MSG_GETOBJ_RESET", "NFT_MSG_NEWFLOWTABLE", "NFT_MSG_GETFLOWTABLE",
        "NFT_MSG_DELFLOWTABLE", "NFT_MSG_GETRULE_RESET", "NFT_MSG_DESTROYTABLE", "NFT_MSG_DESTROYCHAIN",
        "NFT_MSG_DESTROYRULE", "NFT_MSG_DESTROYSET", "NFT_MSG_DESTROYSETELEM", "NFT_MSG_DESTROYOBJ",
        "NFT_MSG_DESTROYFLOWTABLE", "NFT_MSG_GETSETELEM_RESET", "NFT_MSG_MAX",
    ];
}

public partial struct NetlinkMessageHeader
{
    /// <summary>Returns the RDMA netlink client.</summary>
    public readonly ushort RDMANetlinkClient() => (ushort)((Type >> 10) & 0x3f);

    /// <summary>Returns the RDMA netlink operation.</summary>
    public readonly ushort RDMANetlinkOp() => (ushort)(Type & 0x3ff);

    /// <summary>Returns the netfilter subsystem ID.</summary>
    public readonly ushort NetFilterSubsysID() => (ushort)((Type & 0xff00) >> 8);

    /// <summary>Returns the netfilter message type.</summary>
    public readonly NfTableMsgType NetFilterMsgType() => new((ushort)(Type & 0x00ff));
}

public readonly partial record struct NfTableMsgType
{
    /// <summary>Returns the NFT_MSG_ name, or UNKNOWN.</summary>
    public override string ToString() =>
        Value < Linux.s_nfTableMsgTypeStrings.Length ? Linux.s_nfTableMsgTypeStrings[Value] : "UNKNOWN";
}
