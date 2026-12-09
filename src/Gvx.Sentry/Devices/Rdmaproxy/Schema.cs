// Port of pkg/sentry/devices/rdmaproxy/schema.go: the allowlist of UVERBS
// (object, method) pairs, how each attribute is translated, and the legacy
// write commands INVOKE_WRITE may forward.

using IbAbi = Gvx.Abi.Ib.Ib;

namespace Gvx.Sentry.Devices.Rdmaproxy;

/// <summary>How the proxy translates one attribute's data field (Go: AttrType).</summary>
public enum AttrType : byte
{
    /// <summary>An input: inline when len is at most 8, else a guest pointer staged in the sentry.</summary>
    PtrIn,

    /// <summary>An output buffer, always a guest pointer, staged and copied back.</summary>
    PtrOut,

    /// <summary>An inline scalar a method handler reads; a pointer (len over 8) is rejected.</summary>
    Inline,

    /// <summary>An object handle (len 0), passed through.</summary>
    Idr,

    /// <summary>An input fd of a proxied RDMA event file, translated to its host fd.</summary>
    FdIn,

    /// <summary>An output fd the host kernel installs (len 0).</summary>
    FdNew,

    /// <summary>A raw dma-buf fd (len 0), translated when non-negative.</summary>
    RawFd,

    /// <summary>A modeled but rejected attribute.</summary>
    Unsupported,
}

/// <summary>The DMA or fd pre- and post-processing of a method (Go: DmaKind).</summary>
public enum DmaKind : byte
{
    /// <summary>No processing.</summary>
    None,

    /// <summary>Mirrors the REG_MR pages and tracks the MR handle.</summary>
    MRReg,

    /// <summary>Tracks the DMABUF MR handle.</summary>
    MRRegDMABuf,

    /// <summary>Releases the MR mirror.</summary>
    MRDestroy,

    /// <summary>Mirrors CQ buffers through the driver plug-in.</summary>
    CQCreate,

    /// <summary>Mirrors QP buffers through the driver plug-in.</summary>
    QPCreate,

    /// <summary>Mirrors SRQ buffers through the driver plug-in.</summary>
    SRQCreate,

    /// <summary>Releases the CQ mirrors.</summary>
    CQDestroy,

    /// <summary>Releases the QP mirrors.</summary>
    QPDestroy,

    /// <summary>Releases the SRQ mirrors.</summary>
    SRQDestroy,

    /// <summary>Wraps the new async-event host fd.</summary>
    AsyncAlloc,

    /// <summary>Handles the legacy write ABI wrapped in INVOKE_WRITE.</summary>
    InvokeWrite,
}

/// <summary>The modeled attributes of one (object, method) pair (Go: MethodSchema).</summary>
public sealed class MethodSchema
{
    /// <summary>The DMA or fd processing of the method.</summary>
    public DmaKind Dma;

    /// <summary>The attribute carrying the object's handle, for resource tracking.</summary>
    public ushort HandleAttr;

    /// <summary>
    /// Whether rdma-core retries the method through the legacy write
    /// interface after EPROTONOSUPPORT; unsupported attributes then fail
    /// with EINVAL instead.
    /// </summary>
    public bool WriteFallback;

    /// <summary>Attribute id to type; any other attribute is rejected.</summary>
    public Dictionary<ushort, AttrType> Attrs = [];
}

// How INVOKE_WRITE treats a legacy write command (Go: invokeWriteDisposition).
internal enum InvokeWriteDisposition
{
    Rejected,
    RegMR,
    DeregMR,
    CompChannel,
    Opaque,
}

public static partial class Rdmaproxy
{
    private static readonly Lazy<Dictionary<uint, MethodSchema>> s_schemas = new(BuildSchemas);

    /// <summary>The key of an (object, method) pair (Go: SchemaKey).</summary>
    public static uint SchemaKey(ushort obj, ushort method) => (uint)obj << 16 | method;

    /// <summary>Returns the schema of an (object, method) pair, or null (Go: lookupSchema).</summary>
    internal static MethodSchema? LookupSchema(ushort obj, ushort method) => s_schemas.Value.GetValueOrDefault(SchemaKey(obj, method));

    private static Dictionary<uint, MethodSchema> BuildSchemas()
    {
        var m = new Dictionary<uint, MethodSchema>
        {
            [SchemaKey(IbAbi.UVERBS_OBJECT_DEVICE, IbAbi.UVERBS_METHOD_INVOKE_WRITE)] = new MethodSchema
            {
                Dma = DmaKind.InvokeWrite,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_CORE_IN] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CORE_OUT] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_WRITE_CMD] = AttrType.Inline,
                    [IbAbi.UVERBS_ATTR_UHW_IN] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_UHW_OUT] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_DEVICE, IbAbi.UVERBS_METHOD_GET_CONTEXT)] = new MethodSchema
            {
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_GET_CONTEXT_NUM_COMP_VECTORS] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_GET_CONTEXT_CORE_SUPPORT] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_GET_CONTEXT_FD_ARR] = AttrType.Unsupported,
                    [IbAbi.UVERBS_ATTR_UHW_IN] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_UHW_OUT] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_DEVICE, IbAbi.UVERBS_METHOD_QUERY_CONTEXT)] = new MethodSchema
            {
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_QUERY_CONTEXT_NUM_COMP_VECTORS] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_QUERY_CONTEXT_CORE_SUPPORT] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_DEVICE, IbAbi.UVERBS_METHOD_QUERY_PORT)] = new MethodSchema
            {
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_QUERY_PORT_PORT_NUM] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_QUERY_PORT_RESP] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_DEVICE, IbAbi.UVERBS_METHOD_QUERY_GID_TABLE)] = new MethodSchema
            {
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_QUERY_GID_TABLE_ENTRY_SIZE] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_QUERY_GID_TABLE_FLAGS] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_QUERY_GID_TABLE_RESP_ENTRIES] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_QUERY_GID_TABLE_RESP_NUM_ENTRIES] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_DEVICE, IbAbi.UVERBS_METHOD_QUERY_GID_ENTRY)] = new MethodSchema
            {
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_QUERY_GID_ENTRY_PORT] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_QUERY_GID_ENTRY_GID_INDEX] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_QUERY_GID_ENTRY_FLAGS] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_QUERY_GID_ENTRY_RESP_ENTRY] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_PD, IbAbi.UVERBS_METHOD_PD_DESTROY)] = new MethodSchema
            {
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_DESTROY_PD_HANDLE] = AttrType.Idr,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_AH, IbAbi.UVERBS_METHOD_AH_DESTROY)] = new MethodSchema
            {
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_DESTROY_AH_HANDLE] = AttrType.Idr,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_MR, IbAbi.UVERBS_METHOD_REG_MR)] = new MethodSchema
            {
                Dma = DmaKind.MRReg, HandleAttr = IbAbi.UVERBS_ATTR_REG_MR_HANDLE,
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_REG_MR_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_REG_MR_PD_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_REG_MR_DMA_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_REG_MR_IOVA] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_REG_MR_ADDR] = AttrType.Inline,
                    [IbAbi.UVERBS_ATTR_REG_MR_LENGTH] = AttrType.Inline,
                    [IbAbi.UVERBS_ATTR_REG_MR_ACCESS_FLAGS] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_REG_MR_FD] = AttrType.RawFd,
                    [IbAbi.UVERBS_ATTR_REG_MR_FD_OFFSET] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_REG_MR_RESP_LKEY] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_REG_MR_RESP_RKEY] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_MR, IbAbi.UVERBS_METHOD_REG_DMABUF_MR)] = new MethodSchema
            {
                Dma = DmaKind.MRRegDMABuf, HandleAttr = IbAbi.UVERBS_ATTR_REG_DMABUF_MR_HANDLE,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_REG_DMABUF_MR_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_REG_DMABUF_MR_PD_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_REG_DMABUF_MR_OFFSET] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_REG_DMABUF_MR_LENGTH] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_REG_DMABUF_MR_IOVA] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_REG_DMABUF_MR_FD] = AttrType.Inline,
                    [IbAbi.UVERBS_ATTR_REG_DMABUF_MR_ACCESS_FLAGS] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_REG_DMABUF_MR_RESP_LKEY] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_REG_DMABUF_MR_RESP_RKEY] = AttrType.PtrOut,
                    [IbAbi.MLX5_IB_ATTR_REG_DMABUF_MR_ACCESS_FLAGS] = AttrType.Inline,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_MR, IbAbi.UVERBS_METHOD_MR_DESTROY)] = new MethodSchema
            {
                Dma = DmaKind.MRDestroy, HandleAttr = IbAbi.UVERBS_ATTR_DESTROY_MR_HANDLE,
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_DESTROY_MR_HANDLE] = AttrType.Idr,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_SRQ, IbAbi.UVERBS_METHOD_SRQ_CREATE)] = new MethodSchema
            {
                Dma = DmaKind.SRQCreate, HandleAttr = IbAbi.UVERBS_ATTR_CREATE_SRQ_HANDLE,
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_PD_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_XRCD_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_CQ_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_USER_HANDLE] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_MAX_WR] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_MAX_SGE] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_LIMIT] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_MAX_NUM_TAGS] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_TYPE] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_EVENT_FD] = AttrType.FdIn,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_RESP_MAX_WR] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_RESP_MAX_SGE] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_CREATE_SRQ_RESP_SRQ_NUM] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_UHW_IN] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_UHW_OUT] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_SRQ, IbAbi.UVERBS_METHOD_SRQ_DESTROY)] = new MethodSchema
            {
                Dma = DmaKind.SRQDestroy, HandleAttr = IbAbi.UVERBS_ATTR_DESTROY_SRQ_HANDLE,
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_DESTROY_SRQ_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_DESTROY_SRQ_RESP] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_CQ, IbAbi.UVERBS_METHOD_CQ_CREATE)] = new MethodSchema
            {
                Dma = DmaKind.CQCreate, HandleAttr = IbAbi.UVERBS_ATTR_CREATE_CQ_HANDLE,
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_CQE] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_USER_HANDLE] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_COMP_CHANNEL] = AttrType.FdIn,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_COMP_VECTOR] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_FLAGS] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_RESP_CQE] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_EVENT_FD] = AttrType.FdIn,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_BUFFER_VA] = AttrType.Unsupported,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_BUFFER_LENGTH] = AttrType.Unsupported,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_BUFFER_FD] = AttrType.Unsupported,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_BUFFER_OFFSET] = AttrType.Unsupported,
                    [IbAbi.UVERBS_ATTR_CREATE_CQ_BUF_UMEM] = AttrType.Unsupported,
                    [IbAbi.UVERBS_ATTR_UHW_IN] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_UHW_OUT] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_CQ, IbAbi.UVERBS_METHOD_CQ_DESTROY)] = new MethodSchema
            {
                Dma = DmaKind.CQDestroy, HandleAttr = IbAbi.UVERBS_ATTR_DESTROY_CQ_HANDLE,
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_DESTROY_CQ_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_DESTROY_CQ_RESP] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_QP, IbAbi.UVERBS_METHOD_QP_CREATE)] = new MethodSchema
            {
                Dma = DmaKind.QPCreate, HandleAttr = IbAbi.UVERBS_ATTR_CREATE_QP_HANDLE,
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_CREATE_QP_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_XRCD_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_PD_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_SRQ_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_SEND_CQ_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_RECV_CQ_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_IND_TABLE_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_USER_HANDLE] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_CAP] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_TYPE] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_FLAGS] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_SOURCE_QPN] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_EVENT_FD] = AttrType.FdIn,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_RESP_CAP] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_RESP_QP_NUM] = AttrType.PtrOut,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_BUF_UMEM] = AttrType.Unsupported,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_RQ_BUF_UMEM] = AttrType.Unsupported,
                    [IbAbi.UVERBS_ATTR_CREATE_QP_SQ_BUF_UMEM] = AttrType.Unsupported,
                    [IbAbi.UVERBS_ATTR_UHW_IN] = AttrType.PtrIn,
                    [IbAbi.UVERBS_ATTR_UHW_OUT] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_QP, IbAbi.UVERBS_METHOD_QP_DESTROY)] = new MethodSchema
            {
                Dma = DmaKind.QPDestroy, HandleAttr = IbAbi.UVERBS_ATTR_DESTROY_QP_HANDLE,
                WriteFallback = true,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_DESTROY_QP_HANDLE] = AttrType.Idr,
                    [IbAbi.UVERBS_ATTR_DESTROY_QP_RESP] = AttrType.PtrOut,
                },
            },
            [SchemaKey(IbAbi.UVERBS_OBJECT_ASYNC_EVENT, IbAbi.UVERBS_METHOD_ASYNC_EVENT_ALLOC)] = new MethodSchema
            {
                Dma = DmaKind.AsyncAlloc, HandleAttr = IbAbi.UVERBS_ATTR_ASYNC_EVENT_ALLOC_FD_HANDLE,
                Attrs = new()
                {
                    [IbAbi.UVERBS_ATTR_ASYNC_EVENT_ALLOC_FD_HANDLE] = AttrType.FdNew,
                },
            },
        };
        // Merge the driver-namespace pairs each registered plug-in models.
        RangeDrivers(d =>
        {
            foreach (var (k, s) in d.Schemas() ?? [])
            {
                m[k] = s;
            }
        });
        return m;
    }

    // The legacy write commands INVOKE_WRITE forwards as-is.
    private static readonly HashSet<uint> s_invokeWriteAllowlist =
    [
        IbAbi.IB_USER_VERBS_CMD_QUERY_DEVICE,
        IbAbi.IB_USER_VERBS_CMD_QUERY_PORT,
        IbAbi.IB_USER_VERBS_CMD_ALLOC_PD,
        IbAbi.IB_USER_VERBS_CMD_DEALLOC_PD,
        IbAbi.IB_USER_VERBS_CMD_CREATE_AH,
        IbAbi.IB_USER_VERBS_CMD_DESTROY_AH,
        IbAbi.IB_USER_VERBS_CMD_ALLOC_MW,
        IbAbi.IB_USER_VERBS_CMD_DEALLOC_MW,
        IbAbi.IB_USER_VERBS_CMD_REQ_NOTIFY_CQ,
        IbAbi.IB_USER_VERBS_CMD_QUERY_QP,
        IbAbi.IB_USER_VERBS_CMD_MODIFY_QP,
        IbAbi.IB_USER_VERBS_CMD_ATTACH_MCAST,
        IbAbi.IB_USER_VERBS_CMD_DETACH_MCAST,
        IbAbi.IB_USER_VERBS_CMD_MODIFY_SRQ,
        IbAbi.IB_USER_VERBS_CMD_QUERY_SRQ,
        IbAbi.IB_USER_VERBS_CMD_CLOSE_XRCD,
        IbAbi.IB_USER_VERBS_CMD_OPEN_QP,
        IbAbi.IB_USER_VERBS_CMD_FLAG_EXTENDED | IbAbi.IB_USER_VERBS_CMD_QUERY_DEVICE,
        IbAbi.IB_USER_VERBS_CMD_FLAG_EXTENDED | IbAbi.IB_USER_VERBS_CMD_MODIFY_QP,
    ];

    // Go: classifyInvokeWrite.
    internal static InvokeWriteDisposition ClassifyInvokeWrite(uint cmd) => cmd switch
    {
        IbAbi.IB_USER_VERBS_CMD_REG_MR => InvokeWriteDisposition.RegMR,
        IbAbi.IB_USER_VERBS_CMD_DEREG_MR => InvokeWriteDisposition.DeregMR,
        IbAbi.IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL => InvokeWriteDisposition.CompChannel,
        _ when s_invokeWriteAllowlist.Contains(cmd) => InvokeWriteDisposition.Opaque,
        _ => InvokeWriteDisposition.Rejected,
    };
}
