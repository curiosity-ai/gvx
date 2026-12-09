// Port of pkg/sentry/devices/rdmaproxy/cxproxy/cxproxy.go: the ConnectX
// (mlx5) plug-in, which mirrors the work-queue buffer and doorbell page of
// mlx5 CQ, QP, and SRQ creates, and models the mlx5 UAR objects.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Abi.Ib;
using Gvx.Errors;
using Gvx.Marshalling;
using IbAbi = Gvx.Abi.Ib.Ib;
using KTask = Gvx.Sentry.Kernel.Task;
using RdmaproxyPkg = Gvx.Sentry.Devices.Rdmaproxy.Rdmaproxy;

namespace Gvx.Sentry.Devices.Rdmaproxy.Cxproxy;

// The mlx5 plug-in (Go: cxDriver).
internal sealed class CxDriver : IDriver
{
    // The host PCI driver name of ConnectX devices.
    private const string DriverName = "mlx5_core";

    public string Name() => DriverName;

    public Errno PrepareCreateDMA(KTask t, Span<byte> uhwIn, out PinnedDMABufs? bufs)
    {
        bufs = null;
        int size = Marshaller.SizeBytes<Mlx5CreatePrefix>();
        if (uhwIn.Length < size)
        {
            return Errno.NOERRNO;
        }
        var prefix = MemoryMarshal.Read<Mlx5CreatePrefix>(uhwIn);
        var b = new PinnedDMABufs();
        bool done = false;
        try
        {
            if (prefix.BufAddr != 0)
            {
                Errno err = t.MemoryManager()!.FindVMARange(new Addr(prefix.BufAddr), out AddrRange vmaRange);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                ulong length = vmaRange.End.Value - prefix.BufAddr;
                err = RdmaproxyPkg.MirrorAppPages(t, prefix.BufAddr, length, out MirroredPages? mp, out ulong sentryVA);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                b.Buf = mp;
                prefix.BufAddr = sentryVA;
            }
            if (prefix.DBAddr != 0)
            {
                Errno err = RdmaproxyPkg.MirrorAppPages(t, prefix.DBAddr, HostArch.PageSize, out MirroredPages? mp, out ulong sentryVA);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                b.DB = mp;
                prefix.DBAddr = sentryVA;
            }
            done = true;
            MemoryMarshal.Write(uhwIn, in prefix);
            bufs = b;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!done)
            {
                // Go's cleanup releases the doorbell first, then the buffer.
                b.DB?.Release(t);
                b.Buf?.Release(t);
            }
        }
    }

    public Dictionary<uint, MethodSchema>? Schemas() => new()
    {
        [RdmaproxyPkg.SchemaKey(IbAbi.UVERBS_OBJECT_DEVICE, IbAbi.MLX5_IB_METHOD_GET_DATA_DIRECT_SYSFS_PATH)] = new MethodSchema
        {
            Attrs = new()
            {
                [IbAbi.MLX5_IB_ATTR_GET_DATA_DIRECT_SYSFS_PATH] = AttrType.PtrOut,
            },
        },
        [RdmaproxyPkg.SchemaKey(IbAbi.MLX5_IB_OBJECT_UAR, IbAbi.MLX5_IB_METHOD_UAR_OBJ_ALLOC)] = new MethodSchema
        {
            Attrs = new()
            {
                [IbAbi.MLX5_IB_ATTR_UAR_OBJ_ALLOC_HANDLE] = AttrType.Idr,
                [IbAbi.MLX5_IB_ATTR_UAR_OBJ_ALLOC_TYPE] = AttrType.PtrIn,
                [IbAbi.MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_OFFSET] = AttrType.PtrOut,
                [IbAbi.MLX5_IB_ATTR_UAR_OBJ_ALLOC_MMAP_LENGTH] = AttrType.PtrOut,
                [IbAbi.MLX5_IB_ATTR_UAR_OBJ_ALLOC_PAGE_ID] = AttrType.PtrOut,
            },
        },
        [RdmaproxyPkg.SchemaKey(IbAbi.MLX5_IB_OBJECT_UAR, IbAbi.MLX5_IB_METHOD_UAR_OBJ_DESTROY)] = new MethodSchema
        {
            Attrs = new()
            {
                [IbAbi.MLX5_IB_ATTR_UAR_OBJ_DESTROY_HANDLE] = AttrType.Idr,
            },
        },
    };
}

/// <summary>Package-level declarations of rdmaproxy/cxproxy.</summary>
public static class Cxproxy
{
    /// <summary>Registers the mlx5 plug-in (Go: Init).</summary>
    public static void Init() => RdmaproxyPkg.RegisterDriver(new CxDriver());
}
