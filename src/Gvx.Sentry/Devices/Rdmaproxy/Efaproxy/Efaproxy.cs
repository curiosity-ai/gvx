// Port of pkg/sentry/devices/rdmaproxy/efaproxy/efaproxy.go: the AWS EFA
// plug-in. EFA CQ and QP creates carry no buffers to mirror; it models the
// EFA MR query method.

using Gvx.Errors;
using IbAbi = Gvx.Abi.Ib.Ib;
using KTask = Gvx.Sentry.Kernel.Task;
using RdmaproxyPkg = Gvx.Sentry.Devices.Rdmaproxy.Rdmaproxy;

namespace Gvx.Sentry.Devices.Rdmaproxy.Efaproxy;

// The EFA plug-in (Go: efaDriver).
internal sealed class EfaDriver : IDriver
{
    // The host PCI driver name of EFA devices.
    private const string DriverName = "efa";

    public string Name() => DriverName;

    public Errno PrepareCreateDMA(KTask t, Span<byte> uhwIn, out PinnedDMABufs? bufs)
    {
        bufs = null;
        return Errno.NOERRNO;
    }

    public Dictionary<uint, MethodSchema>? Schemas() => new()
    {
        [RdmaproxyPkg.SchemaKey(IbAbi.UVERBS_OBJECT_MR, IbAbi.EFA_IB_METHOD_MR_QUERY)] = new MethodSchema
        {
            Attrs = new()
            {
                [IbAbi.EFA_IB_ATTR_QUERY_MR_HANDLE] = AttrType.Idr,
                [IbAbi.EFA_IB_ATTR_QUERY_MR_RESP_IC_ID_VALIDITY] = AttrType.PtrOut,
                [IbAbi.EFA_IB_ATTR_QUERY_MR_RESP_RECV_IC_ID] = AttrType.PtrOut,
                [IbAbi.EFA_IB_ATTR_QUERY_MR_RESP_RDMA_READ_IC_ID] = AttrType.PtrOut,
                [IbAbi.EFA_IB_ATTR_QUERY_MR_RESP_RDMA_RECV_IC_ID] = AttrType.PtrOut,
            },
        },
    };
}

/// <summary>Package-level declarations of rdmaproxy/efaproxy.</summary>
public static class Efaproxy
{
    /// <summary>Registers the EFA plug-in (Go: Init).</summary>
    public static void Init() => RdmaproxyPkg.RegisterDriver(new EfaDriver());
}
