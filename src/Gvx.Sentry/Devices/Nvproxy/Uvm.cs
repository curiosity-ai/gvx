// Port of pkg/sentry/devices/nvproxy/uvm.go, uvm_unsafe.go, uvm_mmap.go, and
// uvm_tools.go: /dev/nvidia-uvm and /dev/nvidia-uvm-tools.

using System.Runtime.InteropServices;
using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Safemem;
using Gvx.Sentry.Fsutil;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using MemmapPkgAlias = Gvx.Sentry.Memmap.Memmap;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Sentry.Devices.Nvproxy;

/// <summary>/dev/nvidia-uvm (Go: uvmDevice).</summary>
internal sealed class UvmDevice(NvidiaProxy nvp) : IDevice
{
    public readonly NvidiaProxy Nvp = nvp;

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var impl = new UvmFD(this);
        Errno err = Nvproxy.OpenHostDevFile(ctx, "nvidia-uvm", Nvp.UseDevGofer, opts.Flags, out impl.HostFD, out impl.ContainerName);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FdnotifierPkg.AddFD(impl.HostFD, impl.Queue);
        if (err != Errno.NOERRNO)
        {
            DeviceProxyHost.Current.Close(impl.HostFD);
            return err;
        }
        err = impl.Vfsfd.Init(impl, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, d, new FileDescriptionOptions
        {
            UseDentryMetadata = true,
            SpecialFile = true,
        });
        if (err != Errno.NOERRNO)
        {
            FdnotifierPkg.RemoveFD(impl.HostFD);
            DeviceProxyHost.Current.Close(impl.HostFD);
            return err;
        }
        impl.MemmapFile.SetFD(impl.HostFD);
        impl.MemmapFile.Inner.RequireAddrEqualsFileOffset();
        fd = impl.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>A /dev/nvidia-uvm file description (Go: uvmFD).</summary>
internal sealed class UvmFD(UvmDevice dev) : FileDescriptionImpl, IMappable, INvidiaDeviceFD
{
    public readonly FileDescription Vfsfd = new();
    public readonly UvmDevice Dev = dev;
    public string ContainerName = "";
    public int HostFD;
    public readonly UvmFDMemmapFile MemmapFile = new();
    public readonly Queue Queue = new();

    // True if the host VA space is in multi-process sharing mode only because
    // UvmInitialize added the flag to the application's flags.
    public volatile bool MultiProcessSharingAdded;

    public void IsNvidiaDeviceFD()
    {
    }

    public override void Release(IContext ctx)
    {
        FdnotifierPkg.RemoveFD(HostFD);
        Queue.Notify(EventMask.EventHUp);
        MemmapFile.MappableRelease();
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Gvx.Abi.Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override Errno EventRegister(Entry e)
    {
        Queue.EventRegister(e);
        Errno err = FdnotifierPkg.UpdateFD(HostFD);
        if (err != Errno.NOERRNO)
        {
            Queue.EventUnregister(e);
        }
        return err;
    }

    public override void EventUnregister(Entry e)
    {
        Queue.EventUnregister(e);
        Errno err = FdnotifierPkg.UpdateFD(HostFD);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException("UpdateFD:" + err.Message());
        }
    }

    public override EventMask Readiness(EventMask mask) => FdnotifierPkg.NonBlockingPoll(HostFD, mask);

    public override bool Epollable() => true;

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result) =>
        Nvproxy.UvmIoctl(ctx, Dev.Nvp, HostFD, this, null, args, out result);

    // UVM_VALIDATE_VA_RANGE and probably other ioctls expect application
    // mmaps of /dev/nvidia-uvm to be immediately visible to the driver.
    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts) =>
        Gvx.Sentry.Vfs.Vfs.GenericProxyDeviceConfigureMMap(Vfsfd, this, opts);

    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable) => Errno.NOERRNO;

    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
    }

    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) => Errno.NOERRNO;

    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        busError = false;
        ts = [new Translation(optional, MemmapFile, optional.Start, AccessType.AnyAccess)];
        return Errno.NOERRNO;
    }

    public bool MayUseHugepages() => false;

    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;
}

/// <summary>
/// MmapPreciseFile with buffered I/O through UVM ioctls as a fallback (Go:
/// uvmFDMemmapFile).
/// </summary>
internal sealed class UvmFDMemmapFile : IMmapFile
{
    public readonly MmapPreciseFile Inner = new();

    public void SetFD(long fd) => Inner.SetFD(fd);

    public void MappableRelease() => Inner.MappableRelease();

    public void IncRef(FileRange fr, uint memCgID) => Inner.IncRef(fr, memCgID);

    public void DecRef(FileRange fr) => Inner.DecRef(fr);

    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
    {
        Errno err = Inner.MapInternal(fr, at, out bs);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"PERF: uvmFDMemmapFile.MapInternal({fr}) failed: {err.Message()}; falling back to buffered I/O");
            bs = default;
            return MemmapPkgAlias.BufferedIOFallback;
        }
        return Errno.NOERRNO;
    }

    public MemoryType MemoryType() => Inner.MemoryType();

    public Errno DataFD(FileRange fr, out long fd) => Inner.DataFD(fr, out fd);

    public long FD() => Inner.FD();

    // The UVM driver has no read or write file operations, so UVM data can
    // only be accessed through ioctls.
    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) =>
        BufferIO(NvgpuPkg.UVM_TOOLS_READ_PROCESS_MEMORY, off, dst, "UVM_TOOLS_READ_PROCESS_MEMORY", "bytes", out n);

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) =>
        BufferIO(NvgpuPkg.UVM_TOOLS_WRITE_PROCESS_MEMORY, off, MemoryMarshal.CreateSpan(ref MemoryMarshal.GetReference(src), src.Length), "UVM_TOOLS_WRITE_PROCESS_MEMORY", "bytes", out n);

    private Errno BufferIO(uint cmd, ulong off, Span<byte> buf, string name, string unit, out ulong n)
    {
        n = 0;
        if (buf.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            // UVM_TOOLS_READ_PROCESS_MEMORY_PARAMS and the write variant share a layout.
            Span<byte> hbuf = a.Alloc(buf.Length, out ulong bufAddr);
            bool write = cmd == NvgpuPkg.UVM_TOOLS_WRITE_PROCESS_MEMORY;
            if (write)
            {
                buf.CopyTo(hbuf);
            }
            var p = new UVM_TOOLS_READ_PROCESS_MEMORY_PARAMS { Buffer = bufAddr, Size = (ulong)buf.Length, TargetVA = off };
            Span<byte> ps = a.Put(in p, out ulong paddr);
            long r = DeviceProxyHost.Current.Ioctl((int)FD(), cmd, paddr);
            if (r < 0)
            {
                return DeviceProxyHost.Err(r);
            }
            p = MemoryMarshal.Read<UVM_TOOLS_READ_PROCESS_MEMORY_PARAMS>(ps);
            if (!write)
            {
                hbuf.Slice(0, (int)Math.Min(p.BytesRead, (ulong)buf.Length)).CopyTo(buf);
            }
            if (p.RMStatus != NvgpuPkg.NV_OK)
            {
                Log.Warningf($"nvproxy: {name}(targetVa={Nvproxy.GoHex(off)}, len={buf.Length}) returned status {p.RMStatus}");
                n = p.BytesRead;
                return Errno.EINVAL;
            }
            if (p.BytesRead != (ulong)buf.Length)
            {
                Log.Warningf($"nvproxy: {name}(targetVa={Nvproxy.GoHex(off)}, len={buf.Length}) returned {p.BytesRead} {unit}");
                n = p.BytesRead;
                return Errno.EINVAL;
            }
            n = p.BytesRead;
            return Errno.NOERRNO;
        }
        finally
        {
            a.Reset(mark);
        }
    }

    public override string ToString() => "uvmFDMemmapFile";
}

/// <summary>/dev/nvidia-uvm-tools (Go: uvmToolsDevice).</summary>
internal sealed class UvmToolsDevice(NvidiaProxy nvp) : IDevice
{
    public readonly NvidiaProxy Nvp = nvp;

    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var impl = new UvmToolsFD(this);
        Errno err = Nvproxy.OpenHostDevFile(ctx, "nvidia-uvm-tools", Nvp.UseDevGofer, opts.Flags, out impl.HostFD, out impl.ContainerName);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FdnotifierPkg.AddFD(impl.HostFD, impl.Queue);
        if (err != Errno.NOERRNO)
        {
            DeviceProxyHost.Current.Close(impl.HostFD);
            return err;
        }
        err = impl.Vfsfd.Init(impl, opts.Flags, AuthPkg.CredentialsFromContext(ctx), mnt, d, new FileDescriptionOptions
        {
            UseDentryMetadata = true,
            SpecialFile = true,
        });
        if (err != Errno.NOERRNO)
        {
            FdnotifierPkg.RemoveFD(impl.HostFD);
            DeviceProxyHost.Current.Close(impl.HostFD);
            return err;
        }
        fd = impl.Vfsfd;
        return Errno.NOERRNO;
    }
}

/// <summary>A /dev/nvidia-uvm-tools file description (Go: uvmToolsFD).</summary>
internal sealed class UvmToolsFD(UvmToolsDevice dev) : FileDescriptionImpl, INvidiaDeviceFD
{
    public readonly FileDescription Vfsfd = new();
    public readonly UvmToolsDevice Dev = dev;
    public string ContainerName = "";
    public int HostFD;
    public readonly Queue Queue = new();

    public readonly Lock MirrorsMu = new();
    public List<AppMirror>? Mirrors;

    public void IsNvidiaDeviceFD()
    {
    }

    public override void Release(IContext ctx)
    {
        FdnotifierPkg.RemoveFD(HostFD);
        Queue.Notify(EventMask.EventHUp);
        DeviceProxyHost.Current.Close(HostFD);
        lock (MirrorsMu)
        {
            if (Mirrors is not null)
            {
                foreach (AppMirror m in Mirrors)
                {
                    m.Release(ctx);
                }
            }
            Mirrors = null;
        }
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Gvx.Abi.Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override Errno EventRegister(Entry e)
    {
        Queue.EventRegister(e);
        Errno err = FdnotifierPkg.UpdateFD(HostFD);
        if (err != Errno.NOERRNO)
        {
            Queue.EventUnregister(e);
        }
        return err;
    }

    public override void EventUnregister(Entry e)
    {
        Queue.EventUnregister(e);
        Errno err = FdnotifierPkg.UpdateFD(HostFD);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException("UpdateFD:" + err.Message());
        }
    }

    public override EventMask Readiness(EventMask mask) => FdnotifierPkg.NonBlockingPoll(HostFD, mask);

    public override bool Epollable() => true;

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result) =>
        Nvproxy.UvmIoctl(ctx, Dev.Nvp, HostFD, null, this, args, out result);
}

/// <summary>The state of a UVM ioctl (Go: uvmIoctlState).</summary>
internal struct UvmIoctlState
{
    public NvidiaProxy Nvp;
    public int HostFD;
    public uint Cmd;

    // The /dev/nvidia-uvm FD the ioctl was issued on, or null if it was
    // issued on /dev/nvidia-uvm-tools (ToolsFD).
    public UvmFD? Fd;
    public UvmToolsFD? ToolsFD;
    public IContext Ctx;
    public KTask T;
    public Addr IoctlParamsAddr;
}

public static partial class Nvproxy
{
    internal static Errno UvmIoctl(IContext ctx, NvidiaProxy nvp, int hostFD, UvmFD? fd, UvmToolsFD? toolsFD, in SyscallArguments args, out ulong result)
    {
        uint cmd = args[1].Uint();
        Addr argPtr = args[2].Pointer();
        KTask t = KernelT.TaskFromContext(ctx) ?? throw new InvalidOperationException("Ioctl should be called from a task context");
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: uvm ioctl {cmd} = {GoHex(cmd)}");
        }
        var ui = new UvmIoctlState
        {
            Nvp = nvp,
            HostFD = hostFD,
            Fd = fd,
            ToolsFD = toolsFD,
            Ctx = ctx,
            T = t,
            Cmd = cmd,
            IoctlParamsAddr = argPtr,
        };
        nvp.Abi.UvmIoctl.TryGetValue(cmd, out UvmIoctlHandler h);
        Errno err = h.Handle(ref ui, out result, out string? herr);
        if (err != Errno.NOERRNO && herr is not null)
        {
            Log.Warningf($"nvproxy: {herr} for uvm ioctl {cmd} = {GoHex(cmd)}");
            result = 0;
            return Errno.EINVAL;
        }
        return err;
    }

    /// <summary>Go: uvmIoctlInvoke.</summary>
    internal static Errno UvmIoctlInvoke<T>(ref UvmIoctlState ui, ref T p, out ulong n) where T : unmanaged, IHasStatus
    {
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> s = a.Put(in p, out ulong addr);
        Errno err = HostRet(DeviceProxyHost.Current.Ioctl(ui.HostFD, ui.Cmd, addr), out n);
        p = MemoryMarshal.Read<T>(s);
        a.Reset(mark);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (Log.IsLogging(LogLevel.Debug) && p.GetStatus() != NvgpuPkg.NV_OK)
        {
            Log.Debugf($"nvproxy: uvm ioctl failed: status={GoHex(p.GetStatus())}");
        }
        return Errno.NOERRNO;
    }

    /// <summary>Go: uvmIoctlNoParams.</summary>
    internal static Errno UvmIoctlNoParams(ref UvmIoctlState ui, out ulong n) =>
        HostRet(DeviceProxyHost.Current.Ioctl(ui.HostFD, ui.Cmd, 0), out n);

    /// <summary>Go: uvmIoctlSimple.</summary>
    internal static Errno UvmIoctlSimple<T>(ref UvmIoctlState ui, out ulong n) where T : unmanaged, IHasStatus
    {
        n = 0;
        Errno err = CopyIn(ui.T, ui.IoctlParamsAddr, out T p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = UvmIoctlInvoke(ref ui, ref p, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(ui.T, ui.IoctlParamsAddr, in p);
    }

    /// <summary>Go: uvmInitialize.</summary>
    internal static Errno UvmInitialize(ref UvmIoctlState ui, out ulong n)
    {
        n = 0;
        Errno err = CopyIn(ui.T, ui.IoctlParamsAddr, out UVM_INITIALIZE_PARAMS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong origFlags = p.Flags;
        // Needed to share the host UVM FD between sentry and application
        // processes.
        p.Flags |= NvgpuPkg.UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE;
        err = UvmIoctlInvoke(ref ui, ref p, out n);
        // Only expose MULTI_PROCESS_SHARING_MODE if it was already present.
        p.Flags &= ~(~origFlags & NvgpuPkg.UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (p.RMStatus == NvgpuPkg.NV_OK && ui.Fd is not null)
        {
            ui.Fd.MultiProcessSharingAdded = (origFlags & NvgpuPkg.UVM_INIT_FLAGS_MULTI_PROCESS_SHARING_MODE) == 0;
        }
        return CopyOut(ui.T, ui.IoctlParamsAddr, in p);
    }

    /// <summary>Go: uvmMMInitialize.</summary>
    internal static Errno UvmMMInitialize(ref UvmIoctlState ui, out ulong n)
    {
        n = 0;
        Errno err = CopyIn(ui.T, ui.IoctlParamsAddr, out UVM_MM_INITIALIZE_PARAMS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        FileDescription? uvmFileGeneric = GetFile(ui.T, p.UvmFD);
        if (uvmFileGeneric is null)
        {
            return UvmFailWithStatus(ref ui, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
        }
        try
        {
            if (uvmFileGeneric.Impl() is not UvmFD uvmFile)
            {
                return UvmFailWithStatus(ref ui, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
            }
            int origFD = p.UvmFD;
            p.UvmFD = uvmFile.HostFD;
            err = UvmIoctlInvoke(ref ui, ref p, out n);
            p.UvmFD = origFD;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // If the VA space is in multi-process sharing mode only because
            // UvmInitialize added the flag, the driver returns
            // NV_WARN_NOTHING_TO_DO; return NV_OK as it does by default.
            if (p.RMStatus == NvgpuPkg.NV_WARN_NOTHING_TO_DO && uvmFile.MultiProcessSharingAdded)
            {
                p.RMStatus = NvgpuPkg.NV_OK;
            }
            return CopyOut(ui.T, ui.IoctlParamsAddr, in p);
        }
        finally
        {
            uvmFileGeneric.DecRef(ui.Ctx);
        }
    }

    /// <summary>Go: uvmIoctlHasFrontendFD.</summary>
    internal static Errno UvmIoctlHasFrontendFD<T>(ref UvmIoctlState ui, out ulong n) where T : unmanaged, IHasFrontendFD, IHasStatus
    {
        n = 0;
        Errno err = CopyIn(ui.T, ui.IoctlParamsAddr, out T p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int origFD = p.GetFrontendFD();
        if (origFD < 0)
        {
            err = UvmIoctlInvoke(ref ui, ref p, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(ui.T, ui.IoctlParamsAddr, in p);
        }
        FileDescription? ctlFileGeneric = GetFile(ui.T, origFD);
        if (ctlFileGeneric is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (ctlFileGeneric.Impl() is not FrontendFD ctlFile)
            {
                return Errno.EINVAL;
            }
            p.SetFrontendFD(ctlFile.HostFD);
            err = UvmIoctlInvoke(ref ui, ref p, out n);
            p.SetFrontendFD(origFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(ui.T, ui.IoctlParamsAddr, in p);
        }
        finally
        {
            ctlFileGeneric.DecRef(ui.Ctx);
        }
    }

    private static Errno UvmFailWithStatus<T>(ref UvmIoctlState ui, ref T p, uint status) where T : unmanaged, IHasStatus =>
        FailWithStatus(ui.T, ui.IoctlParamsAddr, ref p, status);

    /// <summary>
    /// UVM_TOOLS_GET_PROCESSOR_UUID_TABLE(_V2), for which the driver copies
    /// up to UVM_MAX_PROCESSORS(_V1) entries to TablePtr (Go:
    /// uvmToolsGetProcessorUUIDTable).
    /// </summary>
    internal static Errno UvmToolsGetProcessorUUIDTable(ref UvmIoctlState ui, out ulong n)
    {
        n = 0;
        Errno err = CopyIn(ui.T, ui.IoctlParamsAddr, out UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_PARAMS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int count = ui.Cmd == NvgpuPkg.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_V2 ? NvgpuPkg.UVM_MAX_PROCESSORS : NvgpuPkg.UVM_MAX_PROCESSORS_V1;
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> table = a.Alloc(count * 16, out ulong tableAddr);
            ulong origTablePtr = p.TablePtr;
            p.TablePtr = tableAddr;
            err = UvmIoctlInvoke(ref ui, ref p, out n);
            p.TablePtr = origTablePtr;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (p.RMStatus == NvgpuPkg.NV_OK && ui.T.CopyOutBytes(new Addr(origTablePtr), table, out _) != Errno.NOERRNO)
            {
                p.RMStatus = NvgpuPkg.NV_ERR_INVALID_ADDRESS;
            }
            return CopyOut(ui.T, ui.IoctlParamsAddr, in p);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>
    /// UVM_TOOLS_INIT_EVENT_TRACKER(_V2), whose queue and control buffers
    /// are application memory the driver pins (Go: uvmToolsInitEventTracker).
    /// </summary>
    internal static Errno UvmToolsInitEventTracker(ref UvmIoctlState ui, out ulong n)
    {
        n = 0;
        if (ui.ToolsFD is null)
        {
            UVM_TOOLS_INIT_EVENT_TRACKER_PARAMS zero = default;
            return UvmIoctlInvoke(ref ui, ref zero, out n);
        }
        Errno err = CopyIn(ui.T, ui.IoctlParamsAddr, out UVM_TOOLS_INIT_EVENT_TRACKER_PARAMS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        FileDescription? uvmFileGeneric = GetFile(ui.T, (int)p.UvmFD);
        if (uvmFileGeneric is null)
        {
            return UvmFailWithStatus(ref ui, ref p, NvgpuPkg.NV_ERR_INSUFFICIENT_PERMISSIONS);
        }
        var mirrors = new List<AppMirror>();
        bool keep = false;
        try
        {
            if (uvmFileGeneric.Impl() is not UvmFD uvmFile)
            {
                return UvmFailWithStatus(ref ui, ref p, NvgpuPkg.NV_ERR_INSUFFICIENT_PERMISSIONS);
            }
            UVM_TOOLS_INIT_EVENT_TRACKER_PARAMS hostParams = p;
            ulong controlSize = (ulong)NvgpuPkg.UVM_TOTAL_COUNTERS * 8;
            ulong count = p.QueueBufferSize;
            if (count != 0)
            {
                if (count > uint.MaxValue || count < 2 || (count & (count - 1)) != 0)
                {
                    return UvmFailWithStatus(ref ui, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
                }
                ulong entrySize = (ulong)(ui.Cmd == NvgpuPkg.UVM_TOOLS_INIT_EVENT_TRACKER_V2 ? Marshaller.SizeBytes<UvmEventEntry_V2>() : Marshaller.SizeBytes<UvmEventEntry>());
                uint status = Mirror(ref ui, mirrors, ref hostParams.QueueBuffer, count * entrySize);
                if (status != NvgpuPkg.NV_OK)
                {
                    return UvmFailWithStatus(ref ui, ref p, status);
                }
                controlSize = (ulong)Marshaller.SizeBytes<UvmToolsEventControlData>();
            }
            else
            {
                hostParams.QueueBuffer = 0;
            }
            uint cstatus = Mirror(ref ui, mirrors, ref hostParams.ControlBuffer, controlSize);
            if (cstatus != NvgpuPkg.NV_OK)
            {
                return UvmFailWithStatus(ref ui, ref p, cstatus);
            }
            hostParams.UvmFD = (uint)uvmFile.HostFD;

            err = UvmIoctlInvoke(ref ui, ref hostParams, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (hostParams.RMStatus == NvgpuPkg.NV_OK)
            {
                lock (ui.ToolsFD!.MirrorsMu)
                {
                    (ui.ToolsFD.Mirrors ??= []).AddRange(mirrors);
                }
                keep = true;
            }
            hostParams.QueueBuffer = p.QueueBuffer;
            hostParams.ControlBuffer = p.ControlBuffer;
            hostParams.UvmFD = p.UvmFD;
            return CopyOut(ui.T, ui.IoctlParamsAddr, in hostParams);
        }
        finally
        {
            if (!keep)
            {
                foreach (AppMirror m in mirrors)
                {
                    m.Release(ui.Ctx);
                }
            }
            uvmFileGeneric.DecRef(ui.Ctx);
        }
    }

    // Mirrors the application buffer at *addr of the given size and replaces
    // *addr with the mirror's address (Go: the mirror closure of
    // uvmToolsInitEventTracker).
    private static uint Mirror(ref UvmIoctlState ui, List<AppMirror> mirrors, ref ulong addr, ulong size)
    {
        var start = new Addr(addr);
        ulong length = HostArch.PageRoundUp(size, out bool ok);
        if (!ok || start.Value == 0 || !start.IsPageAligned())
        {
            return NvgpuPkg.NV_ERR_INVALID_ADDRESS;
        }
        AddrRange ar = start.ToRange(length, out ok);
        if (!ok)
        {
            return NvgpuPkg.NV_ERR_INVALID_ADDRESS;
        }
        Errno err = MirrorAppRange(ui.Ctx, ui.T, ar, AccessType.ReadWrite, out AppMirror am, out ulong m);
        if (err != Errno.NOERRNO)
        {
            bool inaccessible = err == Errno.EFAULT || err == Errno.EPERM;
            if (inaccessible && ui.T.MemoryManager()!.VirtualMemorySizeRange(ar) == ar.Length())
            {
                return NvgpuPkg.NV_ERR_INVALID_ADDRESS;
            }
            return NvgpuPkg.NV_ERR_INVALID_ARGUMENT;
        }
        mirrors.Add(am);
        addr = m;
        return NvgpuPkg.NV_OK;
    }
}
