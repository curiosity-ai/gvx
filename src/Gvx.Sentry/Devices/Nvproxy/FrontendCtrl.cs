// Port of the NV_ESC_RM_CONTROL handlers of
// pkg/sentry/devices/nvproxy/frontend.go and frontend_unsafe.go.

using System.Runtime.InteropServices;
using Gvx.Abi.Nvgpu;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Vfs;
using KTaskAlias = Gvx.Sentry.Kernel.Task;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;

namespace Gvx.Sentry.Devices.Nvproxy;

public static partial class Nvproxy
{
    /// <summary>NV_ESC_RM_CONTROL (Go: rmControl).</summary>
    internal static Errno RmControl(ref FrontendIoctlState fi, out ulong n)
    {
        n = 0;
        if (fi.IoctlParamsSize != NvgpuPkg.SizeofNVOS54Parameters)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, fi.IoctlParamsAddr, out NVOS54_PARAMETERS p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Cmd determines the type of Params.
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"nvproxy: control command {GoHex(p.Cmd)}, object {GoHex(p.HObject.Val)}");
        }
        if ((p.Cmd & NvgpuPkg.RM_GSS_LEGACY_MASK) != 0)
        {
            // Legacy GSS controls are implemented by the GPU System Processor,
            // so their parameters cannot reasonably contain pointers.
            return RmControlSimple(ref fi, ref p, out n);
        }
        if (((p.Cmd >> 16) & 0xffff) == NvgpuPkg.NV2081_BINAPI)
        {
            // NV2081_BINAPI forwards all control commands to the GSP.
            return RmControlSimple(ref fi, ref p, out n);
        }
        fi.Fd.Dev.Nvp.Abi.ControlCmd.TryGetValue(p.Cmd, out ControlCmdHandler h);
        err = h.Handle(ref fi, ref p, out n, out string? herr);
        if (err != Errno.NOERRNO && herr is not null)
        {
            Log.Warningf($"nvproxy: {herr} for control command {GoHex(p.Cmd)} (paramsSize={p.ParamsSize})");
            // rs_resource.c:resControlLookup_IMPL() when pEntry is null.
            p.Status = NvgpuPkg.NV_ERR_NOT_SUPPORTED;
            n = 0;
            return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
        }
        return err;
    }

    /// <summary>
    /// Invokes NV_ESC_RM_CONTROL with control parameters at host address
    /// ctrlAddr, then copies the ioctl parameters out (Go: rmControlInvoke).
    /// </summary>
    internal static Errno RmControlInvokeAt(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, ulong ctrlAddr, out ulong n)
    {
        ulong origParams = p.Params;
        p.Params = ctrlAddr;
        Errno err = FrontendIoctlInvoke(ref fi, ref p, out n);
        p.Params = origParams;
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, fi.IoctlParamsAddr, in p);
    }

    /// <summary>Go: rmControlInvoke with typed control parameters.</summary>
    internal static Errno RmControlInvoke<T>(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, ref T ctrl, out ulong n) where T : unmanaged
    {
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        Span<byte> s = a.Put(in ctrl, out ulong addr);
        Errno err = RmControlInvokeAt(ref fi, ref p, addr, out n);
        ctrl = MemoryMarshal.Read<T>(s);
        a.Reset(mark);
        return err;
    }

    /// <summary>A control command whose parameters need no translation (Go: rmControlSimple).</summary>
    internal static Errno RmControlSimple(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (p.ParamsSize == 0)
        {
            if (p.Params != 0)
            {
                return Errno.EINVAL;
            }
            return RmControlInvokeAt(ref fi, ref p, 0, out n);
        }
        if (p.Params == 0)
        {
            return Errno.EINVAL;
        }
        if (p.ParamsSize > NvgpuPkg.RMAPI_PARAM_COPY_MAX_PARAMS_SIZE)
        {
            return Errno.EINVAL;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> ctrl = a.Alloc((int)p.ParamsSize, out ulong addr);
            Errno err = fi.T.CopyInBytes(AddrFromP64(p.Params), ctrl, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = RmControlInvokeAt(ref fi, ref p, addr, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return fi.T.CopyOutBytes(AddrFromP64(p.Params), ctrl, out _);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>A control command whose parameters hold a frontend FD (Go: ctrlHasFrontendFD).</summary>
    internal static Errno CtrlHasFrontendFD<T>(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n) where T : unmanaged, IHasFrontendFD
    {
        n = 0;
        if (Marshaller.SizeBytes<T>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out T ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int origFD = ctrl.GetFrontendFD();
        FileDescription? file = GetFile(fi.T, origFD);
        if (file is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (file.Impl() is not FrontendFD ctlFile)
            {
                return Errno.EINVAL;
            }
            ctrl.SetFrontendFD(ctlFile.HostFD);
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.SetFrontendFD(origFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            file.DecRef(fi.Ctx);
        }
    }

    /// <summary>
    /// Translates cgroupFd (Go: ctrlOsUnixMemacctGetLimits). Compare
    /// os.c:cliresCtrlCmdOsUnixMemacctGetLimits_IMPL().
    /// </summary>
    internal static Errno CtrlOsUnixMemacctGetLimits(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV0000_CTRL_OS_UNIX_MEMACCT_GET_LIMITS_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV0000_CTRL_OS_UNIX_MEMACCT_GET_LIMITS_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int origCgroupFD = ctrl.CgroupFD;
        if (origCgroupFD != NvgpuPkg.NV0000_CTRL_CMD_OS_UNIX_MEMACCT_CURRENT_PROCESS)
        {
            // The driver only accepts cgroup v2 directory FDs.
            if (fi.T.GetCgroup2NodeFromFD((ulong)(long)origCgroupFD, out _) != Errno.NOERRNO)
            {
                return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
            }
            // The sentry's cgroup is the nearest host ancestor of every
            // sandbox cgroup, and is what the driver uses for CURRENT_PROCESS.
            ctrl.CgroupFD = NvgpuPkg.NV0000_CTRL_CMD_OS_UNIX_MEMACCT_CURRENT_PROCESS;
        }
        err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
        ctrl.CgroupFD = origCgroupFD;
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
    }

    /// <summary>Go: ctrlMemoryMulticastFabricAttachGPU.</summary>
    internal static Errno CtrlMemoryMulticastFabricAttachGPU(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV00FD_CTRL_ATTACH_GPU_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV00FD_CTRL_ATTACH_GPU_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong origDevDescriptor = ctrl.DevDescriptor;
        FileDescription? file = GetFile(fi.T, (int)origDevDescriptor);
        if (file is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            if (file.Impl() is not FrontendFD devDesc)
            {
                return Errno.EINVAL;
            }
            ctrl.DevDescriptor = (ulong)devDesc.HostFD;
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            // The parameters are input-only, so they are not copied out.
            return err;
        }
        finally
        {
            file.DecRef(fi.Ctx);
        }
    }

    /// <summary>
    /// Checks a parameter size against the copy-in limit (Go:
    /// rmapiParamsSizeCheck). Compare param_copy.c:rmapiParamsAcquire().
    /// </summary>
    internal static bool RmapiParamsSizeCheck(uint numElems, uint sizeOfElem)
    {
        if (numElems == 0)
        {
            // Implementations return NV_ERR_INVALID_ARGUMENT when numElems is 0.
            return false;
        }
        return (ulong)numElems * sizeOfElem <= NvgpuPkg.RMAPI_PARAM_COPY_MAX_PARAMS_SIZE;
    }

    /// <summary>Go: ctrlClientSystemGetBuildVersion.</summary>
    internal static Errno CtrlClientSystemGetBuildVersion(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV0000_CTRL_SYSTEM_GET_BUILD_VERSION_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV0000_CTRL_SYSTEM_GET_BUILD_VERSION_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (ctrl.PDriverVersionBuffer == 0 || ctrl.PVersionBuffer == 0 || ctrl.PTitleBuffer == 0)
        {
            // No strings are written if any are null.
            return CtrlClientSystemGetBuildVersionInvoke(ref fi, ref p, ref ctrl, 0, 0, 0, out n);
        }
        if (ctrl.SizeOfStrings == 0)
        {
            return Errno.EINVAL;
        }
        // The driver uses NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION_V2, whose
        // strings are limited; extra buffer space is ignored.
        ctrl.SizeOfStrings = Math.Min(ctrl.SizeOfStrings, NvgpuPkg.NV0000_CTRL_SYSTEM_GET_BUILD_VERSION_V2_MAX_STRING_SIZE);
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            int size = (int)ctrl.SizeOfStrings;
            Span<byte> driverVersionBuf = a.Alloc(size, out ulong dvAddr);
            Span<byte> versionBuf = a.Alloc(size, out ulong vAddr);
            Span<byte> titleBuf = a.Alloc(size, out ulong tAddr);
            err = CtrlClientSystemGetBuildVersionInvoke(ref fi, ref p, ref ctrl, dvAddr, vAddr, tAddr, out n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = fi.T.CopyOutBytes(AddrFromP64(ctrl.PDriverVersionBuffer), driverVersionBuf, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = fi.T.CopyOutBytes(AddrFromP64(ctrl.PVersionBuffer), versionBuf, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return fi.T.CopyOutBytes(AddrFromP64(ctrl.PTitleBuffer), titleBuf, out _);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    private static Errno CtrlClientSystemGetBuildVersionInvoke(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, ref NV0000_CTRL_SYSTEM_GET_BUILD_VERSION_PARAMS ctrl, ulong dv, ulong v, ulong t, out ulong n)
    {
        ulong origDv = ctrl.PDriverVersionBuffer, origV = ctrl.PVersionBuffer, origT = ctrl.PTitleBuffer;
        ctrl.PDriverVersionBuffer = dv;
        ctrl.PVersionBuffer = v;
        ctrl.PTitleBuffer = t;
        Errno err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
        ctrl.PDriverVersionBuffer = origDv;
        ctrl.PVersionBuffer = origV;
        ctrl.PTitleBuffer = origT;
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
    }

    /// <summary>Go: ctrlGetNvU32List.</summary>
    internal static Errno CtrlGetNvU32List(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<RmapiParamNvU32List>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out RmapiParamNvU32List ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> list = default;
            ulong listAddr = 0;
            if (ctrl.List != 0)
            {
                if (!RmapiParamsSizeCheck(ctrl.NumElems, 4))
                {
                    return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
                }
                list = a.Alloc((int)ctrl.NumElems * 4, out listAddr);
                err = fi.T.CopyInBytes(AddrFromP64(ctrl.List), list, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            ulong origList = ctrl.List;
            ctrl.List = list.IsEmpty ? 0 : listAddr;
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.List = origList;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!list.IsEmpty)
            {
                err = fi.T.CopyOutBytes(AddrFromP64(ctrl.List), list, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>Go: ctrlDevGetCaps.</summary>
    internal static Errno CtrlDevGetCaps(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV0080_CTRL_GET_CAPS_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV0080_CTRL_GET_CAPS_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!RmapiParamsSizeCheck(ctrl.CapsTblSize, 1))
        {
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            // Callers skip the copy-in and zero the buffer
            // (embedded_param_copy.c:embeddedParamCopyIn()).
            Span<byte> capsTbl = a.Alloc((int)ctrl.CapsTblSize, out ulong capsAddr);
            ulong origCapsTbl = ctrl.CapsTbl;
            ctrl.CapsTbl = capsAddr;
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.CapsTbl = origCapsTbl;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = fi.T.CopyOutBytes(AddrFromP64(ctrl.CapsTbl), capsTbl, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>Go: ctrlRegisterVASpace.</summary>
    internal static Errno CtrlRegisterVASpace(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV503C_CTRL_REGISTER_VA_SPACE_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV503C_CTRL_REGISTER_VA_SPACE_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        RootClient? client = fi.Fd.Dev.Nvp.GetClientWithLock(fi.Ctx, p.HClient);
        if (client is null)
        {
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
        }
        try
        {
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            if (err == Errno.NOERRNO && p.Status == NvgpuPkg.NV_OK)
            {
                // third_party_p2p.c:CliAddThirdPartyP2PVASpace() => refAddDependant().
                client.ObjAddDep(p.HObject, ctrl.HVASpace);
            }
        }
        finally
        {
            client.ObjsMu.Exit();
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
    }

    /// <summary>Translates the embedded timestamp buffer (Go: ctrlNvencSwSessionUpdateInfo).</summary>
    internal static Errno CtrlNvencSwSessionUpdateInfo(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NVA0BC_CTRL_NVENC_SW_SESSION_UPDATE_INFO_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NVA0BC_CTRL_NVENC_SW_SESSION_UPDATE_INFO_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // rmapiParamsAcquire() requires the pointer and size to be both zero
        // or both nonzero.
        if (ctrl.TimestampBufferSize > NvgpuPkg.NVA0BC_CTRL_CMD_NVENC_MAX_BUFFER_ENTRIES ||
            (ctrl.TimestampBufferSize == 0) != (ctrl.TimestampBuffer == 0))
        {
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> ts = default;
            ulong tsAddr = 0;
            ulong origTimestampBuffer = ctrl.TimestampBuffer;
            if (ctrl.TimestampBufferSize != 0)
            {
                ts = a.Alloc((int)ctrl.TimestampBufferSize * Marshaller.SizeBytes<NVA0BC_CTRL_NVENC_TIMESTAMP>(), out tsAddr);
                err = fi.T.CopyInBytes(AddrFromP64(origTimestampBuffer), ts, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            ctrl.TimestampBuffer = tsAddr;
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.TimestampBuffer = origTimestampBuffer;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!ts.IsEmpty)
            {
                err = fi.T.CopyOutBytes(AddrFromP64(origTimestampBuffer), ts, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>Go: ctrlSubdevFIFODisableChannels.</summary>
    internal static Errno CtrlSubdevFIFODisableChannels(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV2080_CTRL_FIFO_DISABLE_CHANNELS_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV2080_CTRL_FIFO_DISABLE_CHANNELS_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // This pointer must be NULL
        // (kernel_fifo_ctrl.c:subdeviceCtrlCmdFifoDisableChannels_IMPL()).
        if (ctrl.PRunlistPreemptEvent != 0)
        {
            return Errno.EINVAL;
        }
        err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
    }

    /// <summary>Go: ctrlGpuGetIDInfo.</summary>
    internal static Errno CtrlGpuGetIDInfo(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV0000_CTRL_GPU_GET_ID_INFO_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV0000_CTRL_GPU_GET_ID_INFO_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // szName is unused by the driver, so set it to null.
        ctrl.SzName = 0;
        err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
    }

    /// <summary>A control command with an NVXXXX_CTRL_XXX_INFO list (Go: ctrlIoctlHasInfoList).</summary>
    internal static Errno CtrlIoctlHasInfoList<T>(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n) where T : unmanaged, IHasCtrlInfoList
    {
        n = 0;
        if (Marshaller.SizeBytes<T>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out T ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> infoList = default;
            ulong infoAddr = 0;
            uint listSize = ctrl.ListSize();
            if (listSize > 0)
            {
                if (!RmapiParamsSizeCheck(listSize, NvgpuPkg.CtrlXxxInfoSize))
                {
                    return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
                }
                infoList = a.Alloc((int)(listSize * NvgpuPkg.CtrlXxxInfoSize), out infoAddr);
                err = fi.T.CopyInBytes(AddrFromP64(ctrl.CtrlInfoList()), infoList, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            P64 origInfoList = ctrl.CtrlInfoList();
            ctrl.SetCtrlInfoList(infoAddr);
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.SetCtrlInfoList(origInfoList);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (listSize > 0)
            {
                err = fi.T.CopyOutBytes(AddrFromP64(origInfoList), infoList, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>Go: ctrlGpuExecRegOps.</summary>
    internal static Errno CtrlGpuExecRegOps(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV2080_CTRL_GPU_EXEC_REG_OPS_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV2080_CTRL_GPU_EXEC_REG_OPS_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> regOps = default;
            ulong regOpsAddr = 0;
            if (ctrl.RegOps != 0)
            {
                if (!RmapiParamsSizeCheck(ctrl.RegOpCount, NvgpuPkg.CtrlGpuRegOpSize))
                {
                    return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
                }
                regOps = a.Alloc((int)((ulong)ctrl.RegOpCount * NvgpuPkg.CtrlGpuRegOpSize), out regOpsAddr);
                err = fi.T.CopyInBytes(AddrFromP64(ctrl.RegOps), regOps, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            ulong origRegOps = ctrl.RegOps;
            ctrl.RegOps = regOps.IsEmpty ? 0 : regOpsAddr;
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.RegOps = origRegOps;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!regOps.IsEmpty)
            {
                err = fi.T.CopyOutBytes(AddrFromP64(ctrl.RegOps), regOps, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    private const uint DebugMemoryMaxLength = 1 << 30; // 1 GiB

    /// <summary>Go: ctrlDebugReadMemory.</summary>
    internal static Errno CtrlDebugReadMemory(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV83DE_CTRL_DEBUG_READ_MEMORY_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV83DE_CTRL_DEBUG_READ_MEMORY_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (ctrl.Length > DebugMemoryMaxLength)
        {
            Log.Warningf($"nvproxy: NV83DE_CTRL_CMD_DEBUG_READ_MEMORY length {ctrl.Length} exceeds limit {DebugMemoryMaxLength}");
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> buffer = default;
            ulong bufAddr = 0;
            if (ctrl.Buffer != 0 && ctrl.Length != 0)
            {
                buffer = a.Alloc((int)ctrl.Length, out bufAddr);
            }
            ulong origBuffer = ctrl.Buffer;
            ctrl.Buffer = buffer.IsEmpty ? 0 : bufAddr;
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.Buffer = origBuffer;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // The driver copies the buffer out even if the control failed
            // (embedded_param_copy.c:embeddedParamCopyOut()).
            if (!buffer.IsEmpty)
            {
                err = fi.T.CopyOutBytes(AddrFromP64(origBuffer), buffer, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>Go: ctrlDebugWriteMemory.</summary>
    internal static Errno CtrlDebugWriteMemory(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV83DE_CTRL_DEBUG_WRITE_MEMORY_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV83DE_CTRL_DEBUG_WRITE_MEMORY_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (ctrl.Length > DebugMemoryMaxLength)
        {
            Log.Warningf($"nvproxy: NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY length {ctrl.Length} exceeds limit {DebugMemoryMaxLength}");
            return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            Span<byte> buffer = default;
            ulong bufAddr = 0;
            if (ctrl.Buffer != 0 && ctrl.Length != 0)
            {
                buffer = a.Alloc((int)ctrl.Length, out bufAddr);
                err = fi.T.CopyInBytes(AddrFromP64(ctrl.Buffer), buffer, out _);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            RootClient? client = fi.Fd.Dev.Nvp.GetClientWithLock(fi.Ctx, p.HClient);
            if (client is null)
            {
                return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_CLIENT);
            }
            try
            {
                NvObject? memory = client.GetObject(fi.Ctx, new Handle { Val = ctrl.HMemory });
                if (memory is null)
                {
                    return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_OBJECT_HANDLE);
                }
                // The driver's kernel mapping can bypass the pin's write
                // permissions. OS descriptor duplicates keep their class but do
                // not own the pin, so only the original osDescMem can permit
                // writes to application memory.
                bool writable = false;
                if (memory is OsDescMem mem)
                {
                    writable = mem.PinnedWritable;
                }
                else
                {
                    switch (memory.Class.Value)
                    {
                        case NvgpuPkg.NV01_MEMORY_SYSTEM:
                        case NvgpuPkg.NV01_MEMORY_LOCAL_USER:
                        case NvgpuPkg.NV01_MEMORY_DEVICELESS:
                        case NvgpuPkg.NV_MEMORY_EXTENDED_USER:
                            writable = true;
                            break;
                    }
                }
                if (!writable)
                {
                    return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INSUFFICIENT_PERMISSIONS);
                }
                ulong origBuffer = ctrl.Buffer;
                ctrl.Buffer = buffer.IsEmpty ? 0 : bufAddr;
                err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
                ctrl.Buffer = origBuffer;
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
            }
            finally
            {
                client.ObjsMu.Exit();
            }
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>Go: ctrlDevFIFOGetChannelList.</summary>
    internal static Errno CtrlDevFIFOGetChannelList(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV0080_CTRL_FIFO_GET_CHANNELLIST_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV0080_CTRL_FIFO_GET_CHANNELLIST_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!RmapiParamsSizeCheck(ctrl.NumChannels, 4))
        {
            // Compare kernel_fifo_ctrl.c:deviceCtrlCmdFifoGetChannelList_IMPL().
            return Errno.EINVAL;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            int size = (int)ctrl.NumChannels * 4;
            Span<byte> handles = a.Alloc(size, out ulong handlesAddr);
            err = fi.T.CopyInBytes(AddrFromP64(ctrl.PChannelHandleList), handles, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Span<byte> channels = a.Alloc(size, out ulong channelsAddr);
            err = fi.T.CopyInBytes(AddrFromP64(ctrl.PChannelList), channels, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong origHandles = ctrl.PChannelHandleList, origChannels = ctrl.PChannelList;
            ctrl.PChannelHandleList = handlesAddr;
            ctrl.PChannelList = channelsAddr;
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.PChannelHandleList = origHandles;
            ctrl.PChannelList = origChannels;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = fi.T.CopyOutBytes(AddrFromP64(origHandles), handles, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = fi.T.CopyOutBytes(AddrFromP64(origChannels), channels, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    // Allocates the host copy of a P2P caps array (Go:
    // ctrlClientSystemGetP2PCapsInitializeArray). The driver copies nothing
    // when the array is null.
    private static bool P2PCapsInitializeArray(HostArena a, ulong origArr, uint gpuCount, out ulong arr, out int len)
    {
        arr = 0;
        len = 0;
        if (origArr == 0)
        {
            return true;
        }
        ulong numEntries = (ulong)gpuCount * gpuCount;
        if (numEntries == 0 || numEntries > NvgpuPkg.RMAPI_PARAM_COPY_MAX_PARAMS_SIZE / 4)
        {
            return false;
        }
        len = (int)numEntries * 4;
        a.Alloc(len, out arr);
        return true;
    }

    private static Errno CopyOutHost(KTaskAlias t, ulong dst, ulong src, int len)
    {
        if (len == 0)
        {
            return Errno.NOERRNO;
        }
        return t.CopyOutBytes(AddrFromP64(dst), Gvx.Interop.HostMemory.Span((nint)src, len), out _);
    }

    /// <summary>Go: ctrlClientSystemGetP2PCaps.</summary>
    internal static Errno CtrlClientSystemGetP2PCaps(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV0000_CTRL_SYSTEM_GET_P2P_CAPS_PARAMS>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV0000_CTRL_SYSTEM_GET_P2P_CAPS_PARAMS ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            ulong origBusPeerIDs = ctrl.BusPeerIDs;
            if (!P2PCapsInitializeArray(a, origBusPeerIDs, ctrl.GpuCount, out ulong busPeerIDs, out int busLen))
            {
                return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
            }
            ctrl.BusPeerIDs = busPeerIDs;
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.BusPeerIDs = origBusPeerIDs;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CopyOutHost(fi.T, origBusPeerIDs, busPeerIDs, busLen);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            a.Reset(mark);
        }
    }

    /// <summary>Go: ctrlClientSystemGetP2PCapsV550.</summary>
    internal static Errno CtrlClientSystemGetP2PCapsV550(ref FrontendIoctlState fi, ref NVOS54_PARAMETERS p, out ulong n)
    {
        n = 0;
        if (Marshaller.SizeBytes<NV0000_CTRL_SYSTEM_GET_P2P_CAPS_PARAMS_V550>() != (int)p.ParamsSize)
        {
            return Errno.EINVAL;
        }
        Errno err = CopyIn(fi.T, AddrFromP64(p.Params), out NV0000_CTRL_SYSTEM_GET_P2P_CAPS_PARAMS_V550 ctrl);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        HostArena a = HostArena.Get();
        int mark = a.Mark;
        try
        {
            ulong origBusPeerIDs = ctrl.NV0000_CTRL_SYSTEM_GET_P2P_CAPS_PARAMS.BusPeerIDs;
            if (!P2PCapsInitializeArray(a, origBusPeerIDs, ctrl.NV0000_CTRL_SYSTEM_GET_P2P_CAPS_PARAMS.GpuCount, out ulong busPeerIDs, out int busLen))
            {
                return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
            }
            ctrl.NV0000_CTRL_SYSTEM_GET_P2P_CAPS_PARAMS.BusPeerIDs = busPeerIDs;
            ulong origBusEgmPeerIDs = ctrl.BusEgmPeerIDs;
            if (!P2PCapsInitializeArray(a, origBusEgmPeerIDs, ctrl.NV0000_CTRL_SYSTEM_GET_P2P_CAPS_PARAMS.GpuCount, out ulong busEgmPeerIDs, out int egmLen))
            {
                return FrontendFailWithStatus(ref fi, ref p, NvgpuPkg.NV_ERR_INVALID_ARGUMENT);
            }
            ctrl.BusEgmPeerIDs = busEgmPeerIDs;
            err = RmControlInvoke(ref fi, ref p, ref ctrl, out n);
            ctrl.NV0000_CTRL_SYSTEM_GET_P2P_CAPS_PARAMS.BusPeerIDs = origBusPeerIDs;
            ctrl.BusEgmPeerIDs = origBusEgmPeerIDs;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CopyOutHost(fi.T, origBusPeerIDs, busPeerIDs, busLen);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CopyOutHost(fi.T, origBusEgmPeerIDs, busEgmPeerIDs, egmLen);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOut(fi.T, AddrFromP64(p.Params), in ctrl);
        }
        finally
        {
            a.Reset(mark);
        }
    }
}
