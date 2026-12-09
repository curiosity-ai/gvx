// Port of pkg/sentry/devices/nvproxy/seccomp_filters.go.

using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using Gvx.Seccomp;
using LinuxAbi = Gvx.Abi.Linux;
using NvgpuPkg = Gvx.Abi.Nvgpu.Nvgpu;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Devices.Nvproxy;

public static partial class Nvproxy
{
    private static List<ISyscallRule> FrontendIoctlFilters(DriverCaps enabledCaps)
    {
        // For ioctls taking arbitrary size.
        ulong notIocSizeMask = ~(((1UL << LinuxAbi.IOC_SIZEBITS) - 1) << LinuxAbi.IOC_SIZESHIFT);
        DriverCaps graphicsVideo = DriverCaps.CapGraphics | DriverCaps.CapVideo;
        (IValueMatcher Arg1, DriverCaps Caps)[] ioctls =
        [
            (SeccompPkg.MaskedEqual(notIocSizeMask, FrontendIoctlCmd(NvgpuPkg.NV_ESC_CARD_INFO, 0)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_CHECK_VERSION_STR, NvgpuPkg.SizeofRMAPIVersion)), CompUtil),
            (SeccompPkg.MaskedEqual(notIocSizeMask, FrontendIoctlCmd(NvgpuPkg.NV_ESC_ATTACH_GPUS_TO_FD, 0)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_REGISTER_FD, NvgpuPkg.SizeofIoctlRegisterFD)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_ALLOC_OS_EVENT, NvgpuPkg.SizeofIoctlAllocOSEvent)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_FREE_OS_EVENT, NvgpuPkg.SizeofIoctlFreeOSEvent)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_SYS_PARAMS, NvgpuPkg.SizeofIoctlSysParams)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_WAIT_OPEN_COMPLETE, NvgpuPkg.SizeofIoctlWaitOpenComplete)), CompUtil),
            (SeccompPkg.MaskedEqual(notIocSizeMask, FrontendIoctlCmd(NvgpuPkg.NV_ESC_EXPORT_TO_DMABUF_FD, 0)), DriverCaps.CapRDMA),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_ALLOC_MEMORY, NvgpuPkg.SizeofIoctlNVOS02ParametersWithFD)), CompUtil | DriverCaps.CapGraphics),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_FREE, NvgpuPkg.SizeofNVOS00Parameters)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_CONTROL, NvgpuPkg.SizeofNVOS54Parameters)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_ALLOC, NvgpuPkg.SizeofNVOS64Parameters)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_DUP_OBJECT, NvgpuPkg.SizeofNVOS55Parameters)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_SHARE, NvgpuPkg.SizeofNVOS57Parameters)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_IDLE_CHANNELS, NvgpuPkg.SizeofNVOS30Parameters)), DriverCaps.CapGraphics),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_VID_HEAP_CONTROL, NvgpuPkg.SizeofNVOS32Parameters)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_MAP_MEMORY, NvgpuPkg.SizeofIoctlNVOS33ParametersWithFD)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_UNMAP_MEMORY, NvgpuPkg.SizeofNVOS34Parameters)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_GET_EVENT_DATA, NvgpuPkg.SizeofNVOS41Parameters)), CompUtil),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_ALLOC_CONTEXT_DMA2, NvgpuPkg.SizeofNVOS39Parameters)), DriverCaps.CapGraphics),
            (SeccompPkg.MaskedEqual(notIocSizeMask, FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_MAP_MEMORY_DMA, 0)), graphicsVideo),
            (SeccompPkg.MaskedEqual(notIocSizeMask, FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_UNMAP_MEMORY_DMA, 0)), graphicsVideo),
            (new EqualTo(FrontendIoctlCmd(NvgpuPkg.NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO, NvgpuPkg.SizeofNVOS56Parameters)), CompUtil),
        ];
        var rules = new List<ISyscallRule>();
        foreach (var (arg1, caps) in ioctls)
        {
            if ((caps & enabledCaps).Value != 0)
            {
                rules.Add(new PerArg(new NonNegativeFD(), arg1));
            }
        }
        return rules;
    }

    private static List<ISyscallRule> UvmIoctlFilters(DriverCaps enabledCaps)
    {
        (uint Cmd, DriverCaps Caps)[] ioctls =
        [
            (NvgpuPkg.UVM_INITIALIZE, CompUtil),
            (NvgpuPkg.UVM_MM_INITIALIZE, CompUtil),
            (NvgpuPkg.UVM_DEINITIALIZE, CompUtil),
            (NvgpuPkg.UVM_CREATE_RANGE_GROUP, CompUtil),
            (NvgpuPkg.UVM_DESTROY_RANGE_GROUP, CompUtil),
            (NvgpuPkg.UVM_REGISTER_GPU_VASPACE, CompUtil),
            (NvgpuPkg.UVM_UNREGISTER_GPU_VASPACE, CompUtil),
            (NvgpuPkg.UVM_REGISTER_CHANNEL, CompUtil),
            (NvgpuPkg.UVM_UNREGISTER_CHANNEL, CompUtil),
            (NvgpuPkg.UVM_ENABLE_PEER_ACCESS, CompUtil),
            (NvgpuPkg.UVM_DISABLE_PEER_ACCESS, CompUtil),
            (NvgpuPkg.UVM_SET_RANGE_GROUP, CompUtil),
            (NvgpuPkg.UVM_MAP_EXTERNAL_ALLOCATION, CompUtil),
            (NvgpuPkg.UVM_FREE, CompUtil),
            (NvgpuPkg.UVM_REGISTER_GPU, CompUtil),
            (NvgpuPkg.UVM_UNREGISTER_GPU, CompUtil),
            (NvgpuPkg.UVM_PAGEABLE_MEM_ACCESS, CompUtil),
            (NvgpuPkg.UVM_SET_PREFERRED_LOCATION, CompUtil),
            (NvgpuPkg.UVM_UNSET_PREFERRED_LOCATION, CompUtil),
            (NvgpuPkg.UVM_ENABLE_READ_DUPLICATION, CompUtil),
            (NvgpuPkg.UVM_DISABLE_READ_DUPLICATION, CompUtil),
            (NvgpuPkg.UVM_SET_ACCESSED_BY, CompUtil),
            (NvgpuPkg.UVM_UNSET_ACCESSED_BY, CompUtil),
            (NvgpuPkg.UVM_MIGRATE, CompUtil),
            (NvgpuPkg.UVM_MIGRATE_RANGE_GROUP, CompUtil),
            (NvgpuPkg.UVM_TOOLS_READ_PROCESS_MEMORY, DriverCaps.ValidCapabilities),
            (NvgpuPkg.UVM_TOOLS_WRITE_PROCESS_MEMORY, DriverCaps.ValidCapabilities),
            (NvgpuPkg.UVM_MAP_DYNAMIC_PARALLELISM_REGION, CompUtil),
            (NvgpuPkg.UVM_UNMAP_EXTERNAL, CompUtil),
            (NvgpuPkg.UVM_PAGEABLE_MEM_ACCESS_ON_GPU, DriverCaps.CapVideo),
            (NvgpuPkg.UVM_ALLOC_SEMAPHORE_POOL, CompUtil),
            (NvgpuPkg.UVM_VALIDATE_VA_RANGE, CompUtil),
            (NvgpuPkg.UVM_CREATE_EXTERNAL_RANGE, CompUtil),
            (NvgpuPkg.UVM_MAP_EXTERNAL_SPARSE, CompUtil),
            (NvgpuPkg.UVM_TOOLS_INIT_EVENT_TRACKER, DriverCaps.CapProfiling),
            (NvgpuPkg.UVM_TOOLS_SET_NOTIFICATION_THRESHOLD, DriverCaps.CapProfiling),
            (NvgpuPkg.UVM_TOOLS_EVENT_QUEUE_ENABLE_EVENTS, DriverCaps.CapProfiling),
            (NvgpuPkg.UVM_TOOLS_EVENT_QUEUE_DISABLE_EVENTS, DriverCaps.CapProfiling),
            (NvgpuPkg.UVM_TOOLS_ENABLE_COUNTERS, DriverCaps.CapProfiling),
            (NvgpuPkg.UVM_TOOLS_DISABLE_COUNTERS, DriverCaps.CapProfiling),
            (NvgpuPkg.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE, DriverCaps.CapProfiling),
            (NvgpuPkg.UVM_TOOLS_FLUSH_EVENTS, DriverCaps.CapProfiling),
            (NvgpuPkg.UVM_TOOLS_INIT_EVENT_TRACKER_V2, DriverCaps.CapProfiling),
            (NvgpuPkg.UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_V2, DriverCaps.CapProfiling),
        ];
        var rules = new List<ISyscallRule>();
        foreach (var (cmd, caps) in ioctls)
        {
            if ((caps & enabledCaps).Value != 0)
            {
                rules.Add(new PerArg(new NonNegativeFD(), new EqualTo(cmd)));
            }
        }
        return rules;
    }

    /// <summary>Returns the seccomp rules for this package with the given capabilities (Go: Filters).</summary>
    public static SyscallRules Filters(DriverCaps enabledCaps)
    {
        var ioctlRules = new List<ISyscallRule>();
        ioctlRules.AddRange(FrontendIoctlFilters(enabledCaps));
        ioctlRules.AddRange(UvmIoctlFilters(enabledCaps));
        return new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.Ioctl] = new Or([.. ioctlRules]),
            [(ulong)Sysno.Mmap] = new PerArg(
                new AnyValue(),
                new AnyValue(),
                new AnyValue(),
                new EqualTo((ulong)(LinuxAbi.MAP_SHARED | LinuxAbi.MAP_FIXED_NOREPLACE))),
            [(ulong)Sysno.Mremap] = new PerArg(
                new AnyValue(),
                new EqualTo(0), /* old_size */
                new AnyValue(),
                new EqualTo((ulong)(LinuxAbi.MREMAP_MAYMOVE | LinuxAbi.MREMAP_FIXED)),
                new AnyValue(),
                new EqualTo(0)),
        });
    }
}
