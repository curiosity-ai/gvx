// Port of pkg/sentry/devices/rdmaproxy/ioctl.go and ioctl_unsafe.go: the
// RDMA_VERBS_IOCTL translation, DMA page mirroring, and event FD wrapping.
// The forwarded request and its staged buffers live in the pinned per-thread
// HostArena, so their addresses stay fixed across the host call.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Abi.Ib;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using IbAbi = Gvx.Abi.Ib.Ib;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Sentry.Devices.Rdmaproxy;

internal sealed partial class UverbsFD
{
    // The attribute cap; no modeled method has more than about 20.
    private const int MaxNumAttrs = 64;

    // One rewritten attribute, restored (and copied back) after the call
    // (Go: xlat). OutAddr is the staged PTR_OUT buffer, if OutLen > 0.
    private struct Xlat
    {
        public int Attr;
        public ulong Orig;
        public ulong OutAddr;
        public int OutLen;
    }

    // A staged attribute buffer (an entry of Go's staged map).
    private struct Staged
    {
        public ushort Id;
        public ulong Addr;
        public int Len;
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        uint cmd = args[1].Uint();
        Addr argPtr = args[2].Pointer();
        KTask? t = KernelT.TaskFromContext(ctx);
        if (t is null)
        {
            Log.Warningf($"rdmaproxy: ioctl called without task context");
            return Errno.EINVAL;
        }
        if (cmd != IbAbi.RDMAVerbsIoctl)
        {
            Log.Warningf($"rdmaproxy: unsupported ioctl cmd={cmd:x}");
            return Errno.ENOTTY;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            return HandleRDMAVerbsIoctl(t, argPtr, a, out result);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    // Translates and forwards one RDMA_VERBS_IOCTL request (Go:
    // handleRDMAVerbsIoctl).
    private Errno HandleRDMAVerbsIoctl(KTask t, Addr argPtr, HostArena arena, out ulong result)
    {
        result = 0;
        Errno err = Marshaller.CopyIn(t, argPtr, out UverbsIoctlHdr hdr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (hdr.NumAttrs > MaxNumAttrs)
        {
            Log.Warningf($"rdmaproxy: too many attrs: {hdr.NumAttrs} (max {MaxNumAttrs})");
            return Errno.EINVAL;
        }
        int hdrSize = (int)IbAbi.SizeofUverbsIoctlHdr;
        int expectedLen = hdrSize + hdr.NumAttrs * (int)IbAbi.SizeofUverbsAttr;
        if (hdr.Length != expectedLen)
        {
            Log.Warningf($"rdmaproxy: bad ioctl length={hdr.Length} expected={expectedLen} (numAttrs={hdr.NumAttrs})");
            return Errno.EINVAL;
        }
        MethodSchema? schema = Rdmaproxy.LookupSchema(hdr.ObjectID, hdr.MethodID);
        if (schema is null)
        {
            Log.Warningf($"rdmaproxy: unsupported ioctl object={hdr.ObjectID} method={hdr.MethodID}");
            return Errno.EPROTONOSUPPORT;
        }

        // The forwarded request: the header, then the attributes, which are
        // translated in place.
        Span<byte> buf = arena.Alloc(hdr.Length, out ulong bufAddr);
        MemoryMarshal.Write(buf, in hdr);
        Addr attrsAddr = argPtr + (ulong)hdrSize;
        err = t.CopyInBytes(attrsAddr, buf[hdrSize..], out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Span<UverbsAttr> attrs = MemoryMarshal.Cast<byte, UverbsAttr>(buf[hdrSize..]);

        Span<Staged> staged = stackalloc Staged[MaxNumAttrs];
        int nStaged = 0;
        Span<Xlat> xlats = stackalloc Xlat[MaxNumAttrs + 1];
        int nXlats = 0;
        // Files whose host fds the request carries; released on return.
        List<FileDescription>? files = null;
        MirroredPages? mrMirror = null;
        PinnedDMABufs? cqqpMirror = null;
        // Whether a mirror still belongs to this call (Go: dmaCleanup).
        bool dmaOwned = false;
        try
        {
            for (int i = 0; i < attrs.Length; i++)
            {
                ref UverbsAttr at = ref attrs[i];
                if (!schema.Attrs.TryGetValue(at.AttrID, out AttrType typ) || typ == AttrType.Unsupported)
                {
                    Log.Warningf($"rdmaproxy: unsupported attr id={at.AttrID:x} on object={hdr.ObjectID} method={hdr.MethodID}");
                    if ((at.Flags & IbAbi.UVERBS_ATTR_F_MANDATORY) != 0 && !schema.WriteFallback)
                    {
                        return Errno.EPROTONOSUPPORT;
                    }
                    return Errno.EINVAL;
                }
                switch (typ)
                {
                    case AttrType.PtrIn:
                        if (at.Len > 8)
                        {
                            Span<byte> sb = arena.Alloc(at.Len, out ulong sbAddr);
                            err = t.CopyInBytes(new Addr(at.Data), sb, out _);
                            if (err != Errno.NOERRNO)
                            {
                                return err;
                            }
                            xlats[nXlats++] = new Xlat { Attr = i, Orig = at.Data };
                            at.Data = sbAddr;
                            staged[nStaged++] = new Staged { Id = at.AttrID, Addr = sbAddr, Len = at.Len };
                        }
                        break;

                    case AttrType.PtrOut:
                        if (at.Len == 0)
                        {
                            // No output buffer: forward a null pointer.
                            xlats[nXlats++] = new Xlat { Attr = i, Orig = at.Data };
                            at.Data = 0;
                            break;
                        }
                        {
                            Span<byte> sb = arena.Alloc(at.Len, out ulong sbAddr);
                            sb.Clear();
                            xlats[nXlats++] = new Xlat { Attr = i, Orig = at.Data, OutAddr = sbAddr, OutLen = at.Len };
                            at.Data = sbAddr;
                            staged[nStaged++] = new Staged { Id = at.AttrID, Addr = sbAddr, Len = at.Len };
                        }
                        break;

                    case AttrType.Inline:
                        if (at.Len > 8)
                        {
                            return Errno.EINVAL;
                        }
                        break;

                    case AttrType.Idr:
                    case AttrType.FdNew:
                        if (at.Len != 0)
                        {
                            return Errno.EINVAL;
                        }
                        break;

                    case AttrType.FdIn:
                        {
                            if (at.Len != 0)
                            {
                                return Errno.EINVAL;
                            }
                            err = TranslateInputFD(t, (int)at.Data, out int hostFD, out FileDescription? file);
                            if (err != Errno.NOERRNO)
                            {
                                return err;
                            }
                            (files ??= []).Add(file!);
                            xlats[nXlats++] = new Xlat { Attr = i, Orig = at.Data };
                            at.Data = (uint)hostFD;
                            break;
                        }

                    case AttrType.RawFd:
                        if (at.Len != 0)
                        {
                            return Errno.EINVAL;
                        }
                        // data_s64; a negative value means no fd.
                        if ((long)at.Data >= 0)
                        {
                            err = TranslateDMABufFD(t, (int)at.Data, out int hostFD, out FileDescription? file);
                            if (err != Errno.NOERRNO)
                            {
                                return err;
                            }
                            (files ??= []).Add(file!);
                            xlats[nXlats++] = new Xlat { Attr = i, Orig = at.Data };
                            at.Data = (uint)hostFD;
                        }
                        break;

                    default:
                        Log.Warningf($"rdmaproxy: unsupported attr type {(int)typ} for id={at.AttrID:x} on object={hdr.ObjectID} method={hdr.MethodID}");
                        return Errno.EINVAL;
                }
            }

            // Method-specific DMA and fd pre-processing.
            switch (schema.Dma)
            {
                case DmaKind.MRReg:
                    err = PrepareMRReg(t, attrs, xlats, ref nXlats, out mrMirror);
                    if (err != Errno.NOERRNO)
                    {
                        Log.Warningf($"rdmaproxy: REG_MR page mirroring: {err.Message()}");
                        return err;
                    }
                    dmaOwned = mrMirror is not null;
                    break;

                case DmaKind.MRRegDMABuf:
                    {
                        int fi = FindAttr(attrs, IbAbi.UVERBS_ATTR_REG_DMABUF_MR_FD);
                        if (fi < 0)
                        {
                            return Errno.EINVAL;
                        }
                        ref UverbsAttr fa = ref attrs[fi];
                        err = TranslateDMABufFD(t, (int)fa.Data, out int hostFD, out FileDescription? file);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        (files ??= []).Add(file!);
                        xlats[nXlats++] = new Xlat { Attr = fi, Orig = fa.Data };
                        fa.Data = (uint)hostFD;
                        break;
                    }

                case DmaKind.CQCreate:
                case DmaKind.QPCreate:
                case DmaKind.SRQCreate:
                    if (schema.Dma == DmaKind.QPCreate)
                    {
                        err = ValidateQPCreate(attrs);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                    if (FindStaged(staged[..nStaged], IbAbi.UVERBS_ATTR_UHW_IN) is { Len: > 0 } uhw)
                    {
                        err = Driver.PrepareCreateDMA(t, Gvx.Interop.HostMemory.Span((nint)uhw.Addr, uhw.Len), out cqqpMirror);
                        if (err != Errno.NOERRNO)
                        {
                            Log.Warningf($"rdmaproxy: CQ/QP/SRQ CREATE page mirroring: {err.Message()}");
                            return err;
                        }
                        dmaOwned = cqqpMirror is not null;
                    }
                    break;

                case DmaKind.InvokeWrite:
                    {
                        uint wcmd = InvokeWriteCmd(attrs);
                        switch (Rdmaproxy.ClassifyInvokeWrite(wcmd))
                        {
                            case InvokeWriteDisposition.RegMR:
                                err = PrepareInvokeWriteRegMR(t, staged[..nStaged], out mrMirror);
                                if (err != Errno.NOERRNO)
                                {
                                    Log.Warningf($"rdmaproxy: INVOKE_WRITE REG_MR page mirroring: {err.Message()}");
                                    return err;
                                }
                                dmaOwned = mrMirror is not null;
                                break;
                            case InvokeWriteDisposition.DeregMR:
                                break;
                            case InvokeWriteDisposition.CompChannel:
                                // The kernel commits the fd before copying the
                                // response, so a short buffer would leak it.
                                if ((FindStaged(staged[..nStaged], IbAbi.UVERBS_ATTR_CORE_OUT)?.Len ?? 0) < Marshaller.SizeBytes<UverbsCreateCompChannelResp>())
                                {
                                    Log.Warningf($"rdmaproxy: CREATE_COMP_CHANNEL with short response buffer");
                                    return Errno.EINVAL;
                                }
                                break;
                            case InvokeWriteDisposition.Opaque:
                                break;
                            default:
                                Log.Warningf($"rdmaproxy: unsupported INVOKE_WRITE cmd={wcmd:x}");
                                return Errno.EINVAL;
                        }
                        break;
                    }
            }

            // Forward the request. RDMA_VERBS_IOCTL is _IOWR: the kernel writes
            // outputs (handles, fds) back into the attribute data fields.
            long n = DeviceProxyHost.Current.Ioctl(HostFD, IbAbi.RDMAVerbsIoctl, bufAddr);
            Errno errno = n < 0 ? DeviceProxyHost.Err(n) : Errno.NOERRNO;

            // The async-event or comp-channel fd installed below, removed if
            // the final copy-out fails.
            int installedFD = -1;
            if (errno == Errno.NOERRNO)
            {
                int hi = FindAttr(attrs, schema.HandleAttr);
                bool haveHandle = hi >= 0;
                uint handle = haveHandle ? (uint)attrs[hi].Data : 0;
                switch (schema.Dma)
                {
                    case DmaKind.MRReg:
                        if (mrMirror is not null)
                        {
                            dmaOwned = false;
                            if (haveHandle)
                            {
                                Pinned.AddMR(handle, mrMirror);
                            }
                            else
                            {
                                Log.Warningf($"rdmaproxy: REG_MR succeeded but handle attr missing; leaking mirror");
                            }
                        }
                        break;
                    case DmaKind.MRRegDMABuf:
                        if (haveHandle)
                        {
                            // No pages; track a sentinel so DEREG matches.
                            Pinned.AddMR(handle, new MirroredPages());
                        }
                        break;
                    case DmaKind.MRDestroy:
                        if (haveHandle)
                        {
                            Pinned.RemoveMR(handle)?.Release(t);
                        }
                        break;
                    case DmaKind.CQCreate:
                    case DmaKind.QPCreate:
                    case DmaKind.SRQCreate:
                        if (cqqpMirror is not null)
                        {
                            dmaOwned = false;
                            if (haveHandle)
                            {
                                Pinned.AddDMABufs(handle, cqqpMirror);
                            }
                            else
                            {
                                Log.Warningf($"rdmaproxy: CQ/QP/SRQ CREATE succeeded but handle attr missing; leaking mirror");
                            }
                        }
                        break;
                    case DmaKind.CQDestroy:
                    case DmaKind.QPDestroy:
                    case DmaKind.SRQDestroy:
                        if (haveHandle)
                        {
                            Pinned.RemoveDMABufs(handle)?.Release(t);
                        }
                        break;
                    case DmaKind.AsyncAlloc:
                        if (!haveHandle)
                        {
                            Log.Warningf($"rdmaproxy: async event fd wrap: ASYNC_EVENT_ALLOC response missing fd attr");
                        }
                        else
                        {
                            installedFD = WrapAsyncEventFD(t, ref attrs[hi]);
                        }
                        break;
                    case DmaKind.InvokeWrite:
                        PostInvokeWrite(t, attrs, staged[..nStaged], mrMirror, ref dmaOwned, ref installedFD);
                        break;
                }
            }

            // Copy PTR_OUT buffers back and restore every rewritten field so
            // the guest sees only its own values.
            for (int i = 0; i < nXlats; i++)
            {
                ref Xlat x = ref xlats[i];
                if (errno == Errno.NOERRNO && x.OutLen > 0)
                {
                    // Best effort: the guest pointer was checked on the way in.
                    t.CopyOutBytes(new Addr(x.Orig), Gvx.Interop.HostMemory.Span((nint)x.OutAddr, x.OutLen), out _);
                }
                attrs[x.Attr].Data = x.Orig;
            }
            // Only the attributes are copied back; the kernel never changes
            // the header.
            err = t.CopyOutBytes(attrsAddr, buf[hdrSize..], out _);
            if (err != Errno.NOERRNO)
            {
                // The guest never learned the installed fd number.
                if (installedFD >= 0 && t.FDTable()!.Remove(t, installedFD) is { } f)
                {
                    f.DecRef(t);
                }
                return err;
            }
            if (errno != Errno.NOERRNO)
            {
                result = (ulong)n;
                return errno;
            }
            result = (ulong)n;
            return Errno.NOERRNO;
        }
        finally
        {
            if (dmaOwned)
            {
                mrMirror?.Release(t);
                cqqpMirror?.Release(t);
            }
            if (files is not null)
            {
                foreach (FileDescription f in files)
                {
                    f.DecRef(t);
                }
            }
        }
    }

    // The INVOKE_WRITE post-processing of a successful call.
    private void PostInvokeWrite(KTask t, Span<UverbsAttr> attrs, ReadOnlySpan<Staged> staged, MirroredPages? mrMirror, ref bool dmaOwned, ref int installedFD)
    {
        switch (InvokeWriteCmd(attrs))
        {
            case IbAbi.IB_USER_VERBS_CMD_CREATE_COMP_CHANNEL:
                if (FindStaged(staged, IbAbi.UVERBS_ATTR_CORE_OUT) is { } coreOut)
                {
                    installedFD = WrapCompChannelFD(t, Gvx.Interop.HostMemory.Span((nint)coreOut.Addr, coreOut.Len));
                }
                else
                {
                    Log.Warningf($"rdmaproxy: comp channel fd wrap: CREATE_COMP_CHANNEL response buffer too short");
                }
                break;
            case IbAbi.IB_USER_VERBS_CMD_REG_MR:
                if (mrMirror is not null)
                {
                    // The MR references the mirrored pages; keep the mirror.
                    dmaOwned = false;
                    int respSize = Marshaller.SizeBytes<UverbsRegMRResp>();
                    if (FindStaged(staged, IbAbi.UVERBS_ATTR_CORE_OUT) is { } co && co.Len >= respSize)
                    {
                        var resp = MemoryMarshal.Read<UverbsRegMRResp>(Gvx.Interop.HostMemory.Span((nint)co.Addr, respSize));
                        Pinned.AddMR(resp.MRHandle, mrMirror);
                    }
                    else
                    {
                        Log.Warningf($"rdmaproxy: write REG_MR succeeded but no CORE_OUT handle; leaking mirror");
                    }
                }
                break;
            case IbAbi.IB_USER_VERBS_CMD_DEREG_MR:
                {
                    // ib_uverbs_dereg_mr is {u32 mr_handle}: inline when CORE_IN
                    // is at most 8 bytes, else the first u32 of the staged buffer.
                    int ci = FindAttr(attrs, IbAbi.UVERBS_ATTR_CORE_IN);
                    if (ci >= 0)
                    {
                        UverbsAttr a = attrs[ci];
                        uint mrHandle = (uint)a.Data;
                        bool ok = a.Len <= 8;
                        if (a.Len > 8 && FindStaged(staged, IbAbi.UVERBS_ATTR_CORE_IN) is { Len: >= 4 } sb)
                        {
                            mrHandle = BinaryPrimitives.ReadUInt32LittleEndian(Gvx.Interop.HostMemory.Span((nint)sb.Addr, 4));
                            ok = true;
                        }
                        if (ok)
                        {
                            Pinned.RemoveMR(mrHandle)?.Release(t);
                        }
                    }
                    break;
                }
        }
    }

    // Go: validateQPCreate.
    private static Errno ValidateQPCreate(Span<UverbsAttr> attrs)
    {
        foreach (ref readonly UverbsAttr a in attrs)
        {
            switch (a.AttrID)
            {
                case IbAbi.UVERBS_ATTR_CREATE_QP_TYPE:
                    if (a.Len != 8)
                    {
                        return Errno.EINVAL;
                    }
                    if (a.Data == IbAbi.IB_UVERBS_QPT_RAW_PACKET)
                    {
                        return Errno.EOPNOTSUPP;
                    }
                    break;
                case IbAbi.UVERBS_ATTR_CREATE_QP_SOURCE_QPN:
                    return Errno.EOPNOTSUPP;
            }
        }
        return Errno.NOERRNO;
    }

    // Resolves an app fd of a proxied RDMA event file to its host fd; the
    // caller owns a reference on file (Go: translateInputFD).
    private static Errno TranslateInputFD(KTask t, int appFD, out int hostFD, out FileDescription? file)
    {
        hostFD = 0;
        file = null;
        if (appFD < 0)
        {
            return Errno.EBADF;
        }
        FileDescription? f = t.GetFile(appFD);
        if (f is null)
        {
            return Errno.EBADF;
        }
        if (f.Impl() is not EventFD afd)
        {
            Log.Warningf($"rdmaproxy: unsupported input fd={appFD} type {f.Impl()?.GetType().Name} (not a proxied RDMA fd)");
            f.DecRef(t);
            return Errno.EINVAL;
        }
        hostFD = afd.HostFD;
        file = f;
        return Errno.NOERRNO;
    }

    // Resolves an app fd wrapping a host dma-buf to its host fd; the caller
    // owns a reference on file (Go: translateDMABufFD).
    private static Errno TranslateDMABufFD(KTask t, int appFD, out int hostFD, out FileDescription? file)
    {
        hostFD = 0;
        file = null;
        if (appFD < 0)
        {
            return Errno.EBADF;
        }
        FileDescription? f = t.GetFile(appFD);
        if (f is null)
        {
            return Errno.EBADF;
        }
        if (f.Impl() is not IDMABufProvider dp)
        {
            Log.Warningf($"rdmaproxy: unsupported fd={appFD} type {f.Impl()?.GetType().Name} (not a dma-buf)");
            f.DecRef(t);
            return Errno.EINVAL;
        }
        hostFD = dp.DMABufHostFD();
        file = f;
        return Errno.NOERRNO;
    }

    // Returns the index of the attribute with the given id, or -1 (Go: findAttr).
    private static int FindAttr(Span<UverbsAttr> attrs, ushort id)
    {
        for (int i = 0; i < attrs.Length; i++)
        {
            if (attrs[i].AttrID == id)
            {
                return i;
            }
        }
        return -1;
    }

    // Returns the staged buffer of an attribute id; a later entry replaces an
    // earlier one, as Go's map assignment does.
    private static Staged? FindStaged(ReadOnlySpan<Staged> staged, ushort id)
    {
        for (int i = staged.Length - 1; i >= 0; i--)
        {
            if (staged[i].Id == id)
            {
                return staged[i];
            }
        }
        return null;
    }

    // The inline WRITE_CMD value, or uint.MaxValue (Go: invokeWriteCmd).
    private static uint InvokeWriteCmd(Span<UverbsAttr> attrs)
    {
        int i = FindAttr(attrs, IbAbi.UVERBS_ATTR_WRITE_CMD);
        return i < 0 ? uint.MaxValue : (uint)attrs[i].Data;
    }

    // Mirrors the MR pages of a legacy write REG_MR and rewrites the start
    // field of the staged CORE_IN (Go: prepareInvokeWriteRegMR).
    private static Errno PrepareInvokeWriteRegMR(KTask t, ReadOnlySpan<Staged> staged, out MirroredPages? mp)
    {
        mp = null;
        int size = Marshaller.SizeBytes<UverbsRegMR>();
        if (FindStaged(staged, IbAbi.UVERBS_ATTR_CORE_IN) is not { } coreIn || coreIn.Len < size)
        {
            return Errno.NOERRNO;
        }
        Span<byte> b = Gvx.Interop.HostMemory.Span((nint)coreIn.Addr, size);
        var cmd = MemoryMarshal.Read<UverbsRegMR>(b);
        if (cmd.Length == 0)
        {
            return Errno.NOERRNO;
        }
        Errno err = Rdmaproxy.MirrorAppPages(t, cmd.Start, cmd.Length, out mp, out ulong sentryVA);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        cmd.Start = sentryVA;
        MemoryMarshal.Write(b, in cmd);
        return Errno.NOERRNO;
    }

    // Mirrors the REG_MR ADDR/LENGTH pages and rewrites ADDR (Go: prepareMRReg).
    private static Errno PrepareMRReg(KTask t, Span<UverbsAttr> attrs, Span<Xlat> xlats, ref int nXlats, out MirroredPages? mp)
    {
        mp = null;
        int ai = FindAttr(attrs, IbAbi.UVERBS_ATTR_REG_MR_ADDR);
        int li = FindAttr(attrs, IbAbi.UVERBS_ATTR_REG_MR_LENGTH);
        if (ai < 0 || attrs[ai].Len == 0 || li < 0 || attrs[li].Len == 0 || attrs[li].Data == 0)
        {
            return Errno.NOERRNO;
        }
        Errno err = Rdmaproxy.MirrorAppPages(t, attrs[ai].Data, attrs[li].Data, out mp, out ulong sentryVA);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        xlats[nXlats++] = new Xlat { Attr = ai, Orig = attrs[ai].Data };
        attrs[ai].Data = sentryVA;
        return Errno.NOERRNO;
    }

    // Wraps the async-event host fd the kernel wrote into a and rewrites a to
    // the app fd; returns the app fd, or -1 (Go: wrapAsyncEventFD).
    private static int WrapAsyncEventFD(KTask t, ref UverbsAttr a)
    {
        int hostFD = (int)a.Data;
        if (hostFD < 0)
        {
            Log.Warningf($"rdmaproxy: async event fd wrap: kernel returned invalid async event fd {hostFD}");
            return -1;
        }
        Errno err = Rdmaproxy.NewEventFD(t, hostFD, "[rdma-async-event]", out int sentryFD, out string? text);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"rdmaproxy: async event fd wrap: {text ?? err.Message()}");
            return -1;
        }
        a.Data = (uint)sentryFD;
        Log.Infof($"rdmaproxy: installed async event fd -> app fd {sentryFD}");
        return sentryFD;
    }

    // Wraps the comp-channel host fd in the staged CREATE_COMP_CHANNEL
    // response and rewrites it to the app fd; returns the app fd, or -1 (Go:
    // wrapCompChannelFD).
    private static int WrapCompChannelFD(KTask t, Span<byte> coreOut)
    {
        int size = Marshaller.SizeBytes<UverbsCreateCompChannelResp>();
        if (coreOut.Length < size)
        {
            Log.Warningf($"rdmaproxy: comp channel fd wrap: CREATE_COMP_CHANNEL response buffer too short");
            return -1;
        }
        var resp = MemoryMarshal.Read<UverbsCreateCompChannelResp>(coreOut);
        int hostFD = (int)resp.FD;
        if (hostFD < 0)
        {
            Log.Warningf($"rdmaproxy: comp channel fd wrap: kernel returned invalid comp channel fd {hostFD}");
            return -1;
        }
        Errno err = Rdmaproxy.NewEventFD(t, hostFD, "[rdma-comp-channel]", out int sentryFD, out string? text);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"rdmaproxy: comp channel fd wrap: {text ?? err.Message()}");
            return -1;
        }
        resp.FD = (uint)sentryFD;
        MemoryMarshal.Write(coreOut, in resp);
        Log.Infof($"rdmaproxy: installed comp channel fd -> app fd {sentryFD}");
        return sentryFD;
    }
}

public static partial class Rdmaproxy
{
    // The largest mirrored range, a sanity bound.
    private const ulong MaxMirrorLen = 64UL << 30;

    // MADV_POPULATE_WRITE (Linux 5.14).
    private const int MadvPopulateWrite = 23;

    // Set once MADV_POPULATE_WRITE fails; the failure is permanent.
    private static int s_madvPopulateWriteDisabled;

    /// <summary>
    /// Pins the application range [addr, addr+length) and maps it
    /// contiguously into the sentry, returning the sentry address of addr
    /// (Go: MirrorAppPages).
    /// </summary>
    public static Errno MirrorAppPages(KTask t, ulong addr, ulong length, out MirroredPages? mp, out ulong sentryVA)
    {
        mp = null;
        sentryVA = 0;
        if (length == 0 || length > MaxMirrorLen)
        {
            return Errno.EINVAL;
        }
        Addr alignedStart = new Addr(addr).RoundDown();
        Addr alignedEnd = new Addr(addr + length).RoundUp(out bool ok);
        if (!ok || alignedEnd.Value <= addr)
        {
            return Errno.EINVAL;
        }
        ulong alignedLen = alignedEnd.Value - alignedStart.Value;
        AddrRange appAR = alignedStart.ToRange(alignedLen, out ok);
        if (!ok)
        {
            return Errno.EINVAL;
        }
        Errno err = t.MemoryManager()!.Pin(t, appAR, AccessType.ReadWrite, false, out PinnedRange[] prs);
        bool done = false;
        ulong m = 0;
        bool mOwned = false;
        try
        {
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // Prefer a single internal mapping if the pinned range is one
            // contiguous run.
            if (prs.Length == 1)
            {
                PinnedRange pr = prs[0];
                err = pr.File.MapInternal(pr.FileRange(), AccessType.ReadWrite, out BlockSeq ims);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (ims.NumBlocks() == 1)
                {
                    m = (ulong)ims.Head().Addr;
                }
            }
            // Otherwise reserve a sentry range and remap each internal
            // mapping into it.
            if (m == 0)
            {
                long r = DeviceProxyHost.Current.Mmap(0, alignedLen, (int)Linux.PROT_NONE, (int)(Linux.MAP_PRIVATE | Linux.MAP_ANONYMOUS), -1, 0);
                if (r < 0)
                {
                    return DeviceProxyHost.Err(r);
                }
                m = (ulong)r;
                mOwned = true;
                ulong sentryAddr = m;
                foreach (PinnedRange pr in prs)
                {
                    err = pr.File.MapInternal(pr.FileRange(), AccessType.ReadWrite, out BlockSeq ims);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    while (!ims.IsEmpty)
                    {
                        Block im = ims.Head();
                        r = DeviceProxyHost.Current.Mremap((ulong)im.Addr, 0, (ulong)im.Len, (int)(Linux.MREMAP_MAYMOVE | Linux.MREMAP_FIXED), sentryAddr);
                        if (r < 0)
                        {
                            return DeviceProxyHost.Err(r);
                        }
                        sentryAddr += (ulong)im.Len;
                        ims = ims.Tail();
                    }
                }
            }
            // Best-effort pre-fault, so the first DMA does not contend on
            // mmap_lock.
            if (Volatile.Read(ref s_madvPopulateWriteDisabled) == 0)
            {
                long r = DeviceProxyHost.Current.Madvise(m, alignedLen, MadvPopulateWrite);
                if (r < 0 && Interlocked.Exchange(ref s_madvPopulateWriteDisabled, 1) == 0)
                {
                    Log.Infof($"PERF: rdmaproxy: disabling MADV_POPULATE_WRITE pre-fault: {DeviceProxyHost.Err(r).Message()}");
                }
            }
            mp = new MirroredPages { Prs = prs };
            if (mOwned)
            {
                mp.M = m;
                mp.Len = alignedLen;
            }
            done = true;
            sentryVA = m + (addr - alignedStart.Value);
            return Errno.NOERRNO;
        }
        finally
        {
            if (!done)
            {
                if (mOwned)
                {
                    DeviceProxyHost.Current.Munmap(m, alignedLen);
                }
                Gvx.Sentry.Mm.Mm.Unpin(prs);
            }
        }
    }

    /// <summary>Resets the MADV_POPULATE_WRITE fallback, for tests.</summary>
    internal static void ResetMadvPopulateWriteForTest() => Volatile.Write(ref s_madvPopulateWriteDisabled, 0);
}
