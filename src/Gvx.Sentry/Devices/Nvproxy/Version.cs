// Port of pkg/sentry/devices/nvproxy/version.go: the registry of supported
// driver ABIs. The tables were converted mechanically from Go's Init. The
// DriverABIInfo tables (getInfo, SupportedIoctls) are not ported; only
// tools read them.

using Gvx.Abi.Nvgpu;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using static Gvx.Abi.Nvgpu.Nvgpu;

namespace Gvx.Sentry.Devices.Nvproxy;

public static partial class Nvproxy
{
    /// <summary>Marks an architecture without an NVIDIA .run installer (Go: ChecksumNoDriver).</summary>
    public const string ChecksumNoDriver = Checksums.ChecksumNoDriver;

    // Shorthand for compute+utility capabilities (Go: compUtil).
    private static readonly DriverCaps CompUtil = DriverCaps.CapCompute | DriverCaps.CapUtility;

    private static readonly Lock s_abisMu = new();
    private static Dictionary<DriverVersion, DriverABIEntry>? s_abis;

    internal static Dictionary<DriverVersion, DriverABIEntry> Abis()
    {
        Init();
        return s_abis!;
    }

    private static FrontendIoctlHandler Fe(FrontendIoctlFn h, DriverCaps caps) => new(h, caps);

    private static ControlCmdHandler Ctrl(ControlCmdFn h, DriverCaps caps) => new(h, caps);

    private static AllocationClassHandler Alloc(AllocationClassFn h, DriverCaps caps) => new(h, caps);

    private static UvmIoctlHandler Uvm(UvmIoctlFn h, DriverCaps caps) => new(h, caps);

    private static Func<DriverABI> AddDriverABI(int major, int minor, int patch, string checksumX86_64, string checksumARM64, Func<DriverABI> cons) =>
        AddDriverABIWithChecksums(major, minor, patch, Checksums.New(checksumX86_64, checksumARM64), cons);

    private static Func<DriverABI> AddDriverABIWithChecksums(int major, int minor, int patch, Checksums checksums, Func<DriverABI> cons)
    {
        s_abis![new DriverVersion(major, minor, patch)] = new DriverABIEntry(cons, checksums, true);
        return cons;
    }

    private static Func<DriverABI> AddUnsupportedDriverABI(int major, int minor, int patch, Func<DriverABI> cons)
    {
        s_abis![new DriverVersion(major, minor, patch)] = new DriverABIEntry(cons, default, false);
        return cons;
    }

    /// <summary>Calls f on all supported drivers (Go: ForEachSupportDriver).</summary>
    public static void ForEachSupportDriver(Action<DriverVersion, Checksums> f)
    {
        foreach (var (version, abi) in Abis())
        {
            if (abi.Supported)
            {
                f(version, abi.Checksums);
            }
        }
    }

    /// <summary>Returns the latest supported driver (Go: LatestDriver).</summary>
    public static DriverVersion LatestDriver()
    {
        DriverVersion ret = default;
        foreach (var (version, abi) in Abis())
        {
            if (abi.Supported && version.IsGreaterThan(ret))
            {
                ret = version;
            }
        }
        return ret;
    }

    /// <summary>Returns all supported drivers, oldest first (Go: SupportedDrivers).</summary>
    public static List<DriverVersion> SupportedDrivers()
    {
        var ret = new List<DriverVersion>();
        foreach (var (version, abi) in Abis())
        {
            if (abi.Supported)
            {
                ret.Add(version);
            }
        }
        // Versions are distinct, so the order does not depend on the sort.
        ret.Sort((a, b) => a.IsGreaterThan(b) ? 1 : b.IsGreaterThan(a) ? -1 : 0);
        return ret;
    }

    /// <summary>Returns the expected checksum for a version (Go: ExpectedDriverChecksum).</summary>
    public static bool ExpectedDriverChecksum(DriverVersion version, out Checksums checksums)
    {
        if (!Abis().TryGetValue(version, out DriverABIEntry abi) || !abi.Supported)
        {
            checksums = Checksums.New(ChecksumNoDriver, ChecksumNoDriver);
            return false;
        }
        checksums = abi.Checksums;
        return true;
    }

    /// <summary>Returns the ioctl numbers nvproxy supports at a version (Go: SupportedIoctlsNumbers).</summary>
    public static bool SupportedIoctlsNumbers(DriverVersion version, out HashSet<uint> frontendIoctls, out HashSet<uint> uvmIoctls, out HashSet<uint> controlCmds, out HashSet<uint> allocClasses)
    {
        frontendIoctls = uvmIoctls = controlCmds = allocClasses = null!;
        if (!Abis().TryGetValue(version, out DriverABIEntry entry))
        {
            return false;
        }
        DriverABI abi = entry.Cons();
        frontendIoctls = [.. abi.FrontendIoctl.Keys];
        uvmIoctls = [.. abi.UvmIoctl.Keys];
        controlCmds = [.. abi.ControlCmd.Keys];
        allocClasses = [.. abi.AllocationClass.Keys.Select(c => c.Value)];
        return true;
    }

    /// <summary>Initializes the ABI registry (Go: Init).</summary>
    public static void Init()
    {
        lock (s_abisMu)
        {
            if (s_abis is not null)
            {
                return;
            }
            s_abis = [];
            InitLocked();
        }
    }

    private static void InitLocked()
    {
        var v535_104_05 = AddUnsupportedDriverABI(535, 104, 05, () =>
        {
            // Since there is no parent to inherit from, the driverABI needs to be
            // constructed with the entirety of the nvproxy functionality.
            return new DriverABI
            {
                FrontendIoctl = new()
                {
                    [NV_ESC_CARD_INFO] = Fe(FrontendIoctlBytes, CompUtil), // nv_ioctl_card_info_t array
                    [NV_ESC_CHECK_VERSION_STR] = Fe(FrontendIoctlSimpleNoStatus<RMAPIVersion>, CompUtil),
                    [NV_ESC_IOCTL_XFER_CMD] = Fe(FrontendIoctlXfer, DriverCaps.ValidCapabilities),
                    [NV_ESC_ATTACH_GPUS_TO_FD] = Fe(FrontendIoctlBytes, CompUtil), // NvU32 array containing GPU IDs
                    [NV_ESC_SYS_PARAMS] = Fe(FrontendIoctlSimpleNoStatus<IoctlSysParams>, CompUtil),
                    [NV_ESC_RM_DUP_OBJECT] = Fe(RmDupObject, CompUtil),
                    [NV_ESC_RM_SHARE] = Fe(FrontendIoctlSimple<NVOS57_PARAMETERS>, CompUtil),
                    [NV_ESC_RM_UNMAP_MEMORY] = Fe(FrontendIoctlSimple<NVOS34_PARAMETERS>, CompUtil),
                    [NV_ESC_RM_GET_EVENT_DATA] = Fe(RmGetEventData, CompUtil),
                    [NV_ESC_RM_MAP_MEMORY_DMA] = Fe(FrontendIoctlSimple<NVOS46_PARAMETERS>, DriverCaps.CapGraphics|DriverCaps.CapVideo),
                    [NV_ESC_RM_UNMAP_MEMORY_DMA] = Fe(FrontendIoctlSimple<NVOS47_PARAMETERS>, DriverCaps.CapGraphics|DriverCaps.CapVideo),
                    [NV_ESC_RM_UPDATE_DEVICE_MAPPING_INFO] = Fe(FrontendIoctlSimple<NVOS56_PARAMETERS>, CompUtil),
                    [NV_ESC_REGISTER_FD] = Fe(FrontendRegisterFD, CompUtil),
                    [NV_ESC_ALLOC_OS_EVENT] = Fe(FrontendIoctlHasFD<IoctlAllocOSEvent>, CompUtil),
                    [NV_ESC_FREE_OS_EVENT] = Fe(FrontendIoctlHasFD<IoctlFreeOSEvent>, CompUtil),
                    [NV_ESC_NUMA_INFO] = Fe(RmNumaInfo, CompUtil),
                    [NV_ESC_EXPORT_TO_DMABUF_FD] = Fe(FrontendExportToDMABufFD<IoctlExportToDMABufFD>, DriverCaps.CapRDMA),
                    [NV_ESC_RM_ALLOC_CONTEXT_DMA2] = Fe(RmAllocContextDMA2, DriverCaps.CapGraphics),
                    [NV_ESC_RM_ALLOC_MEMORY] = Fe(RmAllocMemory, CompUtil|DriverCaps.CapGraphics),
                    [NV_ESC_RM_FREE] = Fe(RmFree, CompUtil),
                    [NV_ESC_RM_CONTROL] = Fe(RmControl, CompUtil),
                    [NV_ESC_RM_ALLOC] = Fe(RmAlloc, CompUtil),
                    [NV_ESC_RM_IDLE_CHANNELS] = Fe(RmIdleChannels, DriverCaps.CapGraphics),
                    [NV_ESC_RM_VID_HEAP_CONTROL] = Fe(RmVidHeapControl, CompUtil),
                    [NV_ESC_RM_MAP_MEMORY] = Fe(RmMapMemory, CompUtil),
                },
                UvmIoctl = new()
                {
                    [UVM_INITIALIZE] = Uvm(UvmInitialize, CompUtil),
                    [UVM_DEINITIALIZE] = Uvm(UvmIoctlNoParams, CompUtil),
                    [UVM_CREATE_RANGE_GROUP] = Uvm(UvmIoctlSimple<UVM_CREATE_RANGE_GROUP_PARAMS>, CompUtil),
                    [UVM_DESTROY_RANGE_GROUP] = Uvm(UvmIoctlSimple<UVM_DESTROY_RANGE_GROUP_PARAMS>, CompUtil),
                    [UVM_REGISTER_GPU_VASPACE] = Uvm(UvmIoctlHasFrontendFD<UVM_REGISTER_GPU_VASPACE_PARAMS>, CompUtil),
                    [UVM_UNREGISTER_GPU_VASPACE] = Uvm(UvmIoctlSimple<UVM_UNREGISTER_GPU_VASPACE_PARAMS>, CompUtil),
                    [UVM_REGISTER_CHANNEL] = Uvm(UvmIoctlHasFrontendFD<UVM_REGISTER_CHANNEL_PARAMS>, CompUtil),
                    [UVM_UNREGISTER_CHANNEL] = Uvm(UvmIoctlSimple<UVM_UNREGISTER_CHANNEL_PARAMS>, CompUtil),
                    [UVM_ENABLE_PEER_ACCESS] = Uvm(UvmIoctlSimple<UVM_ENABLE_PEER_ACCESS_PARAMS>, CompUtil),
                    [UVM_DISABLE_PEER_ACCESS] = Uvm(UvmIoctlSimple<UVM_DISABLE_PEER_ACCESS_PARAMS>, CompUtil),
                    [UVM_SET_RANGE_GROUP] = Uvm(UvmIoctlSimple<UVM_SET_RANGE_GROUP_PARAMS>, CompUtil),
                    [UVM_MAP_EXTERNAL_ALLOCATION] = Uvm(UvmIoctlHasFrontendFD<UVM_MAP_EXTERNAL_ALLOCATION_PARAMS>, CompUtil),
                    [UVM_FREE] = Uvm(UvmIoctlSimple<UVM_FREE_PARAMS>, CompUtil),
                    [UVM_REGISTER_GPU] = Uvm(UvmIoctlHasFrontendFD<UVM_REGISTER_GPU_PARAMS>, CompUtil),
                    [UVM_UNREGISTER_GPU] = Uvm(UvmIoctlSimple<UVM_UNREGISTER_GPU_PARAMS>, CompUtil),
                    [UVM_PAGEABLE_MEM_ACCESS] = Uvm(UvmIoctlSimple<UVM_PAGEABLE_MEM_ACCESS_PARAMS>, CompUtil),
                    [UVM_SET_PREFERRED_LOCATION] = Uvm(UvmIoctlSimple<UVM_SET_PREFERRED_LOCATION_PARAMS>, CompUtil),
                    [UVM_UNSET_PREFERRED_LOCATION] = Uvm(UvmIoctlSimple<UVM_UNSET_PREFERRED_LOCATION_PARAMS>, CompUtil),
                    [UVM_ENABLE_READ_DUPLICATION] = Uvm(UvmIoctlSimple<UVM_ENABLE_READ_DUPLICATION_PARAMS>, CompUtil),
                    [UVM_DISABLE_READ_DUPLICATION] = Uvm(UvmIoctlSimple<UVM_DISABLE_READ_DUPLICATION_PARAMS>, CompUtil),
                    [UVM_SET_ACCESSED_BY] = Uvm(UvmIoctlSimple<UVM_SET_ACCESSED_BY_PARAMS>, CompUtil),
                    [UVM_UNSET_ACCESSED_BY] = Uvm(UvmIoctlSimple<UVM_UNSET_ACCESSED_BY_PARAMS>, CompUtil),
                    [UVM_MIGRATE] = Uvm(UvmIoctlSimple<UVM_MIGRATE_PARAMS>, CompUtil),
                    [UVM_MIGRATE_RANGE_GROUP] = Uvm(UvmIoctlSimple<UVM_MIGRATE_RANGE_GROUP_PARAMS>, CompUtil),
                    [UVM_MAP_DYNAMIC_PARALLELISM_REGION] = Uvm(UvmIoctlSimple<UVM_MAP_DYNAMIC_PARALLELISM_REGION_PARAMS>, CompUtil),
                    [UVM_UNMAP_EXTERNAL] = Uvm(UvmIoctlSimple<UVM_UNMAP_EXTERNAL_PARAMS>, CompUtil),
                    [UVM_ALLOC_SEMAPHORE_POOL] = Uvm(UvmIoctlSimple<UVM_ALLOC_SEMAPHORE_POOL_PARAMS>, CompUtil),
                    [UVM_PAGEABLE_MEM_ACCESS_ON_GPU] = Uvm(UvmIoctlSimple<UVM_PAGEABLE_MEM_ACCESS_ON_GPU_PARAMS>, DriverCaps.CapVideo),
                    [UVM_VALIDATE_VA_RANGE] = Uvm(UvmIoctlSimple<UVM_VALIDATE_VA_RANGE_PARAMS>, CompUtil),
                    [UVM_CREATE_EXTERNAL_RANGE] = Uvm(UvmIoctlSimple<UVM_CREATE_EXTERNAL_RANGE_PARAMS>, CompUtil),
                    [UVM_MAP_EXTERNAL_SPARSE] = Uvm(UvmIoctlSimple<UVM_MAP_EXTERNAL_SPARSE_PARAMS>, CompUtil),
                    [UVM_MM_INITIALIZE] = Uvm(UvmMMInitialize, CompUtil),
                },
                ControlCmd = new()
                {
                    [NV0000_CTRL_CMD_CLIENT_GET_ADDR_SPACE_TYPE] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_CLIENT_SET_INHERITED_SHARE_POLICY] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_EVENT_SET_NOTIFICATION] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_GET_ATTACHED_IDS] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_GET_DEVICE_IDS] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics),
                    [NV0000_CTRL_CMD_GPU_GET_ID_INFO_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_GET_PROBED_IDS] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_ATTACH_IDS] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_DETACH_IDS] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_GET_PCI_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_GET_UUID_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_GET_UUID_FROM_GPU_ID] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics),
                    [NV0000_CTRL_CMD_GPU_QUERY_DRAIN_STATE] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_GET_MEMOP_ENABLE] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GSYNC_GET_ATTACHED_IDS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV0000_CTRL_CMD_NVD_GET_TIMESTAMP] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_SYNC_GPU_BOOST_GROUP_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_SYSTEM_GET_CPU_INFO] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics),
                    [NV0000_CTRL_CMD_SYSTEM_GET_P2P_CAPS_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_SYSTEM_GET_FABRIC_STATUS] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_SYSTEM_GET_P2P_CAPS_MATRIX] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_SYSTEM_GET_FEATURES] = Ctrl(RmControlSimple, CompUtil),
                    [NV0080_CTRL_CMD_DMA_ADV_SCHED_GET_VA_CAPS] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics),
                    [NV0080_CTRL_CMD_DMA_GET_CAPS] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics),
                    [NV0080_CTRL_CMD_FB_GET_CAPS_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV0080_CTRL_CMD_GPU_GET_NUM_SUBDEVICES] = Ctrl(RmControlSimple, CompUtil),
                    [NV0080_CTRL_CMD_GPU_QUERY_SW_STATE_PERSISTENCE] = Ctrl(RmControlSimple, CompUtil),
                    [NV0080_CTRL_CMD_GPU_GET_VIRTUALIZATION_MODE] = Ctrl(RmControlSimple, CompUtil),
                    [UNKNOWN_CONTROL_COMMAND_80028B] = Ctrl(RmControlSimple, CompUtil), // unknown, paramsSize == 1
                    [NV0080_CTRL_CMD_GPU_GET_CLASSLIST_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV0080_CTRL_CMD_HOST_GET_CAPS_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV0080_CTRL_CMD_BSP_GET_CAPS_V2] = Ctrl(RmControlSimple, DriverCaps.CapGraphics|DriverCaps.CapVideo),
                    [NV0080_CTRL_CMD_NVJPG_GET_CAPS_V2] = Ctrl(RmControlSimple, DriverCaps.CapVideo),
                    [NV0080_CTRL_CMD_FIFO_GET_ENGINE_CONTEXT_PROPERTIES] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV0090_CTRL_CMD_PROGRAM_VIDMEM_PROMOTE] = Ctrl(RmControlSimple, CompUtil),
                    [NV_SEMAPHORE_SURFACE_CTRL_CMD_BIND_CHANNEL] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV00F8_CTRL_CMD_GET_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV00F8_CTRL_CMD_DESCRIBE] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement),
                    [NV00F8_CTRL_CMD_ATTACH_MEM] = Ctrl(RmControlSimple, CompUtil),
                    [NV00F8_CTRL_CMD_DETACH_MEM] = Ctrl(RmControlSimple, CompUtil),
                    [NV00FD_CTRL_CMD_GET_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV00FD_CTRL_CMD_ATTACH_MEM] = Ctrl(RmControlSimple, CompUtil),
                    [NV00FD_CTRL_CMD_DETACH_MEM] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_BUS_GET_PCI_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_BUS_GET_PCI_BAR_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_BUS_GET_INFO] = Ctrl(CtrlIoctlHasInfoList<NvxxxCtrlXxxGetInfoParams>, CompUtil|DriverCaps.CapVideo),
                    [NV2080_CTRL_CMD_BUS_GET_INFO_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_BUS_GET_PCIE_SUPPORTED_GPU_ATOMICS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_BUS_GET_C2C_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_CE_GET_CE_PCE_MASK] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_CE_GET_CAPS_V2] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_CE_GET_ALL_CAPS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_ECC_GET_CLIENT_EXPOSED_COUNTERS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_EVENT_SET_NOTIFICATION] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_FB_GET_INFO_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_FB_GET_REMAPPED_ROWS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_FB_GET_ROW_REMAPPER_HISTOGRAM] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_FB_GET_FS_INFO] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV2080_CTRL_CMD_FB_GET_GPU_CACHE_INFO] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_FB_GET_FB_REGION_INFO] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_FB_GET_SEMAPHORE_SURFACE_LAYOUT] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_GPU_GET_INFO_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_EXEC_REG_OPS] = Ctrl(CtrlGpuExecRegOps, DriverCaps.CapProfiling),
                    [NV2080_CTRL_CMD_FLCN_GET_CTX_BUFFER_SIZE] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_NAME_STRING] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_SHORT_NAME_STRING] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_SIMULATION_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_QUERY_ECC_STATUS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_QUERY_COMPUTE_MODE_RULES] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_ID] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_GPU_QUERY_ECC_CONFIGURATION] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_OEM_BOARD_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_ACQUIRE_COMPUTE_MODE_RESERVATION] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_RELEASE_COMPUTE_MODE_RESERVATION] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_ENGINE_PARTNERLIST] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_GPU_GET_GID_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_INFOROM_OBJECT_VERSION] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_INFOROM_IMAGE_VERSION] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_QUERY_INFOROM_ECC_SUPPORT] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_ENCODER_CAPACITY] = Ctrl(RmControlSimple, DriverCaps.CapVideo),
                    [NV2080_CTRL_CMD_GPU_GET_PES_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_ENGINES_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_PARTITIONS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_PARTITION_CAPACITY] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_DESCRIBE_PARTITIONS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_ACTIVE_PARTITION_IDS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_PIDS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_PID_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_COMPUTE_POLICY_CONFIG] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GET_GPU_FABRIC_PROBE_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_RESET_STATUS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_DRAIN_AND_RESET_STATUS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_FLA_GET_FABRIC_MEM_STATS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_ZCULL_INFO] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_GR_CTXSW_ZCULL_BIND] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_GR_SET_CTXSW_PREEMPTION_MODE] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_CTX_BUFFER_SIZE] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_GLOBAL_SM_ORDER] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_CAPS_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_INFO_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_GPC_MASK] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_TPC_MASK] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_SM_ISSUE_RATE_MODIFIER] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_GFX_GPC_AND_TPC_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_SM_TO_GPC_TPC_MAPPINGS] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV2080_CTRL_CMD_GR_FECS_BIND_EVTBUF_FOR_UID] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV2080_CTRL_CMD_EVENT_VIDEO_BIND_EVTBUF] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV_EVENT_BUFFER_CTRL_CMD_ENABLE_EVENTS] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV_EVENT_BUFFER_CTRL_CMD_UPDATE_GET] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV_EVENT_BUFFER_CTRL_CMD_FLUSH] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV2080_CTRL_CMD_GRMGR_GET_GR_FS_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_OS_UNIX_VIDMEM_PERSISTENCE_STATUS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_GSP_GET_FEATURES] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_MC_GET_ARCH_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_MC_SERVICE_INTERRUPTS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_NVLINK_GET_NVLINK_CAPS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_NVLINK_GET_NVLINK_STATUS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_NVLINK_GET_POWER_STATE] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_NVLINK_GET_L1_THRESHOLD] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_PERF_BOOST] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_PERF_GET_GPUMON_PERFMON_UTIL_SAMPLES_V2] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_RC_GET_WATCHDOG_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_RC_RELEASE_WATCHDOG_REQUESTS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_RC_SOFT_DISABLE_WATCHDOG] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_TIMER_GET_TIME] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_TIMER_GET_GPU_CPU_TIME_CORRELATION_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_TIMER_SET_GR_TICK_FREQ] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_GPU_GET_ENGINES] = Ctrl(CtrlGetNvU32List, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_BIOS_GET_INFO] = Ctrl(CtrlIoctlHasInfoList<NvxxxCtrlXxxGetInfoParams>, CompUtil),
                    [NV2080_CTRL_CMD_FIFO_DISABLE_CHANNELS] = Ctrl(CtrlSubdevFIFODisableChannels, CompUtil),
                    [NV2080_CTRL_CMD_GR_GET_INFO] = Ctrl(CtrlIoctlHasInfoList<NV2080_CTRL_GR_GET_INFO_PARAMS>, CompUtil),
                    [NV2080_CTRL_CMD_FB_GET_INFO] = Ctrl(CtrlIoctlHasInfoList<NvxxxCtrlXxxGetInfoParams>, DriverCaps.CapGraphics),
                    [NV503C_CTRL_CMD_REGISTER_VIDMEM] = Ctrl(RmControlSimple, CompUtil),
                    [NV503C_CTRL_CMD_UNREGISTER_VA_SPACE] = Ctrl(RmControlSimple, CompUtil),
                    [NV503C_CTRL_CMD_UNREGISTER_VIDMEM] = Ctrl(RmControlSimple, CompUtil),
                    [NV83DE_CTRL_CMD_DEBUG_SET_MODE_MMU_DEBUG] = Ctrl(RmControlSimple, CompUtil),
                    [NV83DE_CTRL_CMD_DEBUG_SET_EXCEPTION_MASK] = Ctrl(RmControlSimple, CompUtil),
                    [NV83DE_CTRL_CMD_DEBUG_READ_SINGLE_SM_ERROR_STATE] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV83DE_CTRL_CMD_DEBUG_READ_ALL_SM_ERROR_STATES] = Ctrl(RmControlSimple, CompUtil),
                    [NV83DE_CTRL_CMD_DEBUG_CLEAR_ALL_SM_ERROR_STATES] = Ctrl(RmControlSimple, CompUtil),
                    [NV83DE_CTRL_CMD_DEBUG_READ_MEMORY] = Ctrl(CtrlDebugReadMemory, CompUtil),
                    [NV83DE_CTRL_CMD_DEBUG_WRITE_MEMORY] = Ctrl(CtrlDebugWriteMemory, DriverCaps.CapProfiling),
                    [NV83DE_CTRL_CMD_DEBUG_SUSPEND_CONTEXT] = Ctrl(RmControlSimple, CompUtil),
                    [NV83DE_CTRL_CMD_DEBUG_RESUME_CONTEXT] = Ctrl(RmControlSimple, CompUtil),
                    [NV83DE_CTRL_CMD_DEBUG_EXEC_REG_OPS] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV83DE_CTRL_CMD_DEBUG_SET_MODE_ERRBAR_DEBUG] = Ctrl(RmControlSimple, CompUtil),
                    [NV83DE_CTRL_CMD_DEBUG_SET_SINGLE_SM_SINGLE_STEP] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV83DE_CTRL_CMD_DEBUG_READ_MMU_FAULT_INFO] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV906F_CTRL_GET_CLASS_ENGINEID] = Ctrl(RmControlSimple, CompUtil),
                    [NV906F_CTRL_CMD_RESET_CHANNEL] = Ctrl(RmControlSimple, CompUtil),
                    [NV906F_CTRL_CMD_GET_MMU_FAULT_INFO] = Ctrl(RmControlSimple, CompUtil),
                    [NV9096_CTRL_CMD_GET_ZBC_CLEAR_TABLE_SIZE] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV9096_CTRL_CMD_GET_ZBC_CLEAR_TABLE_ENTRY] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV9096_CTRL_CMD_SET_ZBC_DEPTH_CLEAR] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV9096_CTRL_CMD_SET_ZBC_STENCIL_CLEAR] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV90CC_CTRL_CMD_POWER_REQUEST_FEATURES] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV90CC_CTRL_CMD_POWER_RELEASE_FEATURES] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_RESERVE_HWPM_LEGACY] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_RELEASE_HWPM_LEGACY] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_RESERVE_PM_AREA_SMPC] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_RELEASE_PM_AREA_SMPC] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_ALLOC_PMA_STREAM] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_FREE_PMA_STREAM] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_BIND_PM_RESOURCES] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_UNBIND_PM_RESOURCES] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_PMA_STREAM_UPDATE_GET_PUT] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_EXEC_REG_OPS] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_RESERVE_PM_AREA_PC_SAMPLER] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_RELEASE_PM_AREA_PC_SAMPLER] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_GET_TOTAL_HS_CREDITS] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_SET_HS_CREDITS] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_RESERVE_HES] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_POWER_REQUEST_FEATURES] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVB0CC_CTRL_CMD_POWER_RELEASE_FEATURES] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV_COUNTER_COLLECTION_UNIT_CTRL_CMD_SUBSCRIBE] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV_COUNTER_COLLECTION_UNIT_CTRL_CMD_UNSUBSCRIBE] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV_COUNTER_COLLECTION_UNIT_CTRL_CMD_SET_STREAM_STATE] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV_COUNTER_COLLECTION_UNIT_CTRL_CMD_GET_STREAM_STATE] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV90E6_CTRL_CMD_MASTER_GET_VIRTUAL_FUNCTION_ERROR_CONT_INTR_MASK] = Ctrl(RmControlSimple, CompUtil),
                    [NVC36F_CTRL_GET_CLASS_ENGINEID] = Ctrl(RmControlSimple, CompUtil),
                    [NVC36F_CTRL_CMD_GPFIFO_GET_WORK_SUBMIT_TOKEN] = Ctrl(RmControlSimple, CompUtil),
                    [NVC36F_CTRL_CMD_GPFIFO_SET_WORK_SUBMIT_TOKEN_NOTIF_INDEX] = Ctrl(RmControlSimple, DriverCaps.CapGraphics|DriverCaps.CapVideo),
                    [NV_CONF_COMPUTE_CTRL_CMD_SYSTEM_GET_CAPABILITIES] = Ctrl(RmControlSimple, CompUtil),
                    [NV_CONF_COMPUTE_CTRL_CMD_SYSTEM_GET_GPUS_STATE] = Ctrl(RmControlSimple, CompUtil),
                    [NV_CONF_COMPUTE_CTRL_CMD_GPU_GET_VIDMEM_SIZE] = Ctrl(RmControlSimple, CompUtil),
                    [NV_CONF_COMPUTE_CTRL_CMD_GPU_GET_NUM_SECURE_CHANNELS] = Ctrl(RmControlSimple, CompUtil),
                    [NVA06C_CTRL_CMD_GPFIFO_SCHEDULE] = Ctrl(RmControlSimple, CompUtil),
                    [NVA06C_CTRL_CMD_SET_TIMESLICE] = Ctrl(RmControlSimple, CompUtil),
                    [NVA06C_CTRL_CMD_GET_TIMESLICE] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NVA06C_CTRL_CMD_PREEMPT] = Ctrl(RmControlSimple, CompUtil),
                    [NVA06F_CTRL_CMD_GPFIFO_SCHEDULE] = Ctrl(RmControlSimple, CompUtil),
                    [NVA06F_CTRL_CMD_BIND] = Ctrl(RmControlSimple, DriverCaps.CapGraphics|DriverCaps.CapVideo),
                    [NVA06F_CTRL_CMD_SET_ERROR_NOTIFIER] = Ctrl(RmControlSimple, CompUtil),
                    [NVC56F_CTRL_CMD_GET_KMB] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPU_GET_ID_INFO] = Ctrl(CtrlGpuGetIDInfo, CompUtil),
                    [NV0000_CTRL_CMD_SYSTEM_GET_BUILD_VERSION] = Ctrl(CtrlClientSystemGetBuildVersion, CompUtil),
                    [NV0080_CTRL_CMD_GPU_GET_CLASSLIST] = Ctrl(CtrlGetNvU32List, CompUtil),
                    [NV0080_CTRL_CMD_GR_GET_CAPS] = Ctrl(CtrlDevGetCaps, DriverCaps.CapGraphics),
                    [NV0080_CTRL_CMD_GR_GET_CAPS_V2] = Ctrl(RmControlSimple, DriverCaps.CapGraphics|DriverCaps.CapVideo),
                    [NV0080_CTRL_CMD_GR_SET_TPC_PARTITION_MODE] = Ctrl(RmControlSimple, CompUtil),
                    [NV0080_CTRL_CMD_GR_GET_INFO] = Ctrl(CtrlIoctlHasInfoList<NvxxxCtrlXxxGetInfoParams>, DriverCaps.CapGraphics),
                    [NV0080_CTRL_CMD_FB_GET_CAPS] = Ctrl(CtrlDevGetCaps, DriverCaps.CapGraphics),
                    [NV0080_CTRL_CMD_FIFO_GET_CAPS] = Ctrl(CtrlDevGetCaps, DriverCaps.CapGraphics),
                    [NV0080_CTRL_CMD_FIFO_GET_CAPS_V2] = Ctrl(RmControlSimple, DriverCaps.CapVideo),
                    [NV0080_CTRL_CMD_FIFO_GET_CHANNELLIST] = Ctrl(CtrlDevFIFOGetChannelList, CompUtil),
                    [NV0080_CTRL_CMD_MSENC_GET_CAPS] = Ctrl(CtrlDevGetCaps, DriverCaps.CapGraphics|DriverCaps.CapVideo),
                    [NV0000_CTRL_CMD_SYSTEM_GET_P2P_CAPS] = Ctrl(CtrlClientSystemGetP2PCaps, CompUtil),
                    [NV0000_CTRL_CMD_OS_UNIX_EXPORT_OBJECT_TO_FD] = Ctrl(CtrlHasFrontendFD<NV0000_CTRL_OS_UNIX_EXPORT_OBJECT_TO_FD_PARAMS>, CompUtil),
                    [NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECT_FROM_FD] = Ctrl(CtrlHasFrontendFD<NV0000_CTRL_OS_UNIX_IMPORT_OBJECT_FROM_FD_PARAMS>, CompUtil),
                    [NV0000_CTRL_CMD_OS_UNIX_GET_EXPORT_OBJECT_INFO] = Ctrl(CtrlHasFrontendFD<NV0000_CTRL_OS_UNIX_GET_EXPORT_OBJECT_INFO_PARAMS>, CompUtil),
                    [NV0000_CTRL_CMD_OS_UNIX_EXPORT_OBJECTS_TO_FD] = Ctrl(CtrlHasFrontendFD<NV0000_CTRL_OS_UNIX_EXPORT_OBJECTS_TO_FD_PARAMS>, CompUtil),
                    [NV0000_CTRL_CMD_OS_UNIX_IMPORT_OBJECTS_FROM_FD] = Ctrl(CtrlHasFrontendFD<NV0000_CTRL_OS_UNIX_IMPORT_OBJECTS_FROM_FD_PARAMS>, CompUtil),
                    [NV0041_CTRL_CMD_GET_SURFACE_INFO] = Ctrl(CtrlIoctlHasInfoList<NvxxxCtrlXxxGetInfoParams>, CompUtil),
                    [NV0041_CTRL_CMD_GET_MEM_PAGE_SIZE] = Ctrl(RmControlSimple, CompUtil),
                    [NV00FD_CTRL_CMD_ATTACH_GPU] = Ctrl(CtrlMemoryMulticastFabricAttachGPU, CompUtil),
                    [NV503C_CTRL_CMD_REGISTER_VA_SPACE] = Ctrl(CtrlRegisterVASpace, CompUtil),
                    [NV208F_CTRL_CMD_GPU_VERIFY_INFOROM] = Ctrl(RmControlSimple, CompUtil),
                    [NV0000_CTRL_CMD_GPUACCT_GET_ACCOUNTING_STATE] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_GPU_GET_NVENC_SW_SESSION_STATS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_GPU_GET_NVFBC_SW_SESSION_STATS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_GPU_GET_CHIP_DETAILS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_BUS_GET_PEX_COUNTERS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_BUS_GET_PEX_LANE_COUNTERS] = Ctrl(RmControlSimple, CompUtil),
                    [NV2080_CTRL_CMD_BUS_GET_PEX_UTIL_COUNTERS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_BUS_GET_PCIE_REQ_ATOMICS_CAPS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_FB_GET_OFFLINED_PAGES] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                    [NV2080_CTRL_CMD_FB_FLUSH_GPU_CACHE] = Ctrl(RmControlSimple, DriverCaps.CapProfiling),
                    [NV9096_CTRL_CMD_SET_ZBC_COLOR_CLEAR] = Ctrl(RmControlSimple, DriverCaps.CapGraphics),
                },
                AllocationClass = new()
                {
                    [NV01_ROOT] = Alloc(RmAllocRootClient, CompUtil),
                    [NV01_ROOT_NON_PRIV] = Alloc(RmAllocRootClient, CompUtil),
                    [NV01_CONTEXT_DMA] = Alloc(RmAllocContextDMA, DriverCaps.CapVideo),
                    [NV01_MEMORY_SYSTEM] = Alloc(RmAllocSimple<NV_MEMORY_ALLOCATION_PARAMS>, CompUtil),
                    [NV01_MEMORY_LOCAL_USER] = Alloc(RmAllocSimple<NV_MEMORY_ALLOCATION_PARAMS>, CompUtil),
                    [NV01_MEMORY_DEVICELESS] = Alloc(RmAllocSimple<NV_MEMORY_ALLOCATION_PARAMS>, CompUtil),
                    [NV01_ROOT_CLIENT] = Alloc(RmAllocRootClient, CompUtil),
                    [NV01_EVENT_OS_EVENT] = Alloc(RmAllocEventOSEvent, CompUtil),
                    [NV_EVENT_BUFFER] = Alloc(RmAllocEventBuffer, DriverCaps.CapProfiling),
                    [NV01_MEMORY_VIRTUAL] = Alloc(RmAllocMemoryVirtual, DriverCaps.CapGraphics|DriverCaps.CapVideo),
                    [NV01_DEVICE_0] = Alloc(RmAllocSimple<NV0080_ALLOC_PARAMETERS>, CompUtil),
                    [NV_SEMAPHORE_SURFACE] = Alloc(RmAllocSimple<NV_SEMAPHORE_SURFACE_ALLOC_PARAMETERS>, DriverCaps.CapGraphics),
                    [RM_USER_SHARED_DATA] = Alloc(RmAllocSimple<NV00DE_ALLOC_PARAMETERS>, CompUtil),
                    [NV_MEMORY_FABRIC] = Alloc(RmAllocSimple<NV00F8_ALLOCATION_PARAMETERS>, CompUtil),
                    [NV_MEMORY_MULTICAST_FABRIC] = Alloc(RmAllocMulticastFabric<NV00FD_ALLOCATION_PARAMETERS>, CompUtil),
                    [NV_MEMORY_MAPPER] = Alloc(RmAllocSimple<NV_MEMORY_MAPPER_ALLOCATION_PARAMS>, DriverCaps.CapGraphics),
                    [NV20_SUBDEVICE_0] = Alloc(RmAllocSimple<NV2080_ALLOC_PARAMETERS>, CompUtil),
                    [NV2081_BINAPI] = Alloc(RmAllocSimple<NV2081_ALLOC_PARAMETERS>, CompUtil),
                    [NV50_MEMORY_VIRTUAL] = Alloc(RmAllocSimple<NV_MEMORY_ALLOCATION_PARAMS>, CompUtil),
                    [NV50_P2P] = Alloc(RmAllocSimple<NV503B_ALLOC_PARAMETERS>, CompUtil),
                    [NV50_THIRD_PARTY_P2P] = Alloc(RmAllocSimple<NV503C_ALLOC_PARAMETERS>, CompUtil),
                    [GF100_PROFILER] = Alloc(RmAllocNoParams, DriverCaps.CapProfiling),
                    [MAXWELL_PROFILER_DEVICE] = Alloc(RmAllocSimple<NVB2CC_ALLOC_PARAMETERS>, DriverCaps.CapProfiling),
                    [NV_COUNTER_COLLECTION_UNIT] = Alloc(RmAllocNoParams, DriverCaps.CapProfiling),
                    [MPS_COMPUTE] = Alloc(RmAllocNoParams, CompUtil),
                    [GT200_DEBUGGER] = Alloc(RmAllocSMDebuggerSession, CompUtil),
                    [FERMI_TWOD_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics),
                    [FERMI_CONTEXT_SHARE_A] = Alloc(RmAllocContextShare, CompUtil),
                    [GF100_DISP_SW] = Alloc(RmAllocSimple<NV9072_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics),
                    [GF100_ZBC_CLEAR] = Alloc(RmAllocNoParams, DriverCaps.CapGraphics),
                    [GF100_SUBDEVICE_INFOROM] = Alloc(RmAllocNoParams, DriverCaps.CapGraphics),
                    [FERMI_VASPACE_A] = Alloc(RmAllocSimple<NV_VASPACE_ALLOCATION_PARAMETERS>, CompUtil),
                    [KEPLER_CHANNEL_GROUP_A] = Alloc(RmAllocChannelGroup, CompUtil),
                    [KEPLER_INLINE_TO_MEMORY_B] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics),
                    [VOLTA_USERMODE_A] = Alloc(RmAllocNoParams, DriverCaps.CapGraphics|DriverCaps.CapVideo),
                    [TURING_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannel, CompUtil),
                    [NVB8B0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC4B0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC6B0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC7B0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC9B0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC4B7_VIDEO_ENCODER] = Alloc(RmAllocSimple<NV_MSENC_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC7B7_VIDEO_ENCODER] = Alloc(RmAllocSimple<NV_MSENC_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC9B7_VIDEO_ENCODER] = Alloc(RmAllocSimple<NV_MSENC_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVB8D1_VIDEO_NVJPG] = Alloc(RmAllocSimple<NV_NVJPG_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC4D1_VIDEO_NVJPG] = Alloc(RmAllocSimple<NV_NVJPG_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC9D1_VIDEO_NVJPG] = Alloc(RmAllocSimple<NV_NVJPG_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVB8FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC6FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC7FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [NVC9FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo),
                    [AMPERE_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannel, CompUtil),
                    [HOPPER_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannel, CompUtil),
                    [TURING_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics),
                    [AMPERE_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics),
                    [AMPERE_B] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics),
                    [ADA_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics),
                    [HOPPER_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics),
                    [TURING_DMA_COPY_A] = Alloc(RmAllocSimple<NVB0B5_ALLOCATION_PARAMETERS>, CompUtil),
                    [AMPERE_DMA_COPY_A] = Alloc(RmAllocSimple<NVB0B5_ALLOCATION_PARAMETERS>, CompUtil),
                    [AMPERE_DMA_COPY_B] = Alloc(RmAllocSimple<NVB0B5_ALLOCATION_PARAMETERS>, CompUtil),
                    [HOPPER_DMA_COPY_A] = Alloc(RmAllocSimple<NVB0B5_ALLOCATION_PARAMETERS>, CompUtil),
                    [TURING_COMPUTE_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, CompUtil),
                    [AMPERE_COMPUTE_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, CompUtil),
                    [AMPERE_COMPUTE_B] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, CompUtil),
                    [ADA_COMPUTE_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, CompUtil),
                    [NV_CONFIDENTIAL_COMPUTE] = Alloc(RmAllocSimple<NV_CONFIDENTIAL_COMPUTE_ALLOC_PARAMS>, CompUtil),
                    [HOPPER_COMPUTE_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, CompUtil),
                    [HOPPER_USERMODE_A] = Alloc(RmAllocSimple<NV_HOPPER_USERMODE_A_PARAMS>, CompUtil),
                    [GF100_SUBDEVICE_MASTER] = Alloc(RmAllocNoParams, CompUtil),
                    [TURING_USERMODE_A] = Alloc(RmAllocNoParams, CompUtil),
                    [HOPPER_SEC2_WORK_LAUNCH_A] = Alloc(RmAllocNoParams, CompUtil),
                    [NV04_DISPLAY_COMMON] = Alloc(RmAllocNoParams, DriverCaps.CapGraphics),
                    [NV20_SUBDEVICE_DIAG] = Alloc(RmAllocNoParams, CompUtil),
                },

            };
        });

        // 535.113.01 is an intermediate unqualified version from the main branch.
        var v535_113_01 = AddUnsupportedDriverABI(535, 113, 01, v535_104_05);

        // The following versions exist on the "535" branch, which was branched
        // from the main branch at 535.113.01.
        var v535_129_03 = AddDriverABI(535, 129, 03, "e6dca5626a2608c6bb2a046cfcb7c1af338b9e961a7dd90ac09bb8a126ff002e", "8ba8d961457a241bcdf91b76d6fe2f36cb473c8bbdb02fb6650a622ce2e85b33", v535_113_01); // Internal use.
        var v535_183_06 = AddDriverABI(535, 183, 06, "c7bb0a0569c5347845479ed4e3e4d885c6ee3b8adf068c3401cdf754d5ba3d3b", ChecksumNoDriver, v535_129_03);                                                   // Internal use.
        var v535_247_01 = AddDriverABI(535, 247, 01, "c250e686494cb0c1b5eeea58ba2003707510b2766df05b06ba20b11b3445466b", "bd8ea5c3747a588ff1a29b4f59300d2eba69402a605cb95fce10a30f535993d0", v535_183_06);
        var v535_261_03 = AddDriverABI(535, 261, 03, "d74b61d11e9c9b9052f4042d6ec4437f13d1def30e964e232d47e5d659d11d68", "9a412d3ac01c99d2ca02100a7139597fce8804c52bf533d11b60437286834a93", v535_247_01);
        var v535_274_02 = AddDriverABI(535, 274, 02, "3b4ef54f06991e6dfff7868dde797fad9a451fee68d5267df87ca2be8e7f293b", "3e01dcaea19fe04fadb67a61a3e37c48ab0c4319d99f6f5f7df1d719b780c51c", v535_261_03);
        var v535_288_01 = AddDriverABI(535, 288, 01, "f20c32fd6ecd1f705c6df2797c0c084253ecf7ff48f2c347f82a39619882ece1", "d9ddd163353e5b8b92ea652fa423427e855c00903f69eacdc26ed76e0d18241a", v535_274_02);
        _ = AddDriverABI(535, 309, 01, "288b4902ea79b017b49a9226a84f7eaa3e6b49ca0146ae50277c2fe19dd39803", "2b69c9699e42681ebea96d013d151163c1a8983ed8c17d27473abcd9f67d48b1", v535_288_01);

        // 545.23.06 is an intermediate unqualified version from the main branch.
        var v545_23_06 = AddUnsupportedDriverABI(545, 23, 06, () =>
        {
            var abi = v535_113_01();
            abi.ControlCmd[NV0000_CTRL_CMD_OS_UNIX_GET_EXPORT_OBJECT_INFO] = Ctrl(CtrlHasFrontendFD<NV0000_CTRL_OS_UNIX_GET_EXPORT_OBJECT_INFO_PARAMS_V545>, CompUtil);
            abi.ControlCmd[NV0000_CTRL_CMD_GPU_GET_ACTIVE_DEVICE_IDS] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV00DE_CTRL_CMD_REQUEST_DATA_POLL] = Ctrl(RmControlSimple, CompUtil);
            abi.AllocationClass[RM_USER_SHARED_DATA] = Alloc(RmAllocSimple<NV00DE_ALLOC_PARAMETERS_V545>, CompUtil);
            abi.AllocationClass[NV_MEMORY_EXPORT] = Alloc(RmAllocSimple<NV00E0_ALLOCATION_PARAMETERS>, DriverCaps.CapFabricIMEXManagement);
            abi.AllocationClass[NV_MEMORY_MULTICAST_FABRIC] = Alloc(RmAllocMulticastFabric<NV00FD_ALLOCATION_PARAMETERS_V545>, CompUtil);
            abi.AllocationClass[NV01_MEMORY_SYSTEM] = Alloc(RmAllocSimple<NV_MEMORY_ALLOCATION_PARAMS_V545>, CompUtil);
            abi.AllocationClass[NV01_MEMORY_LOCAL_USER] = Alloc(RmAllocSimple<NV_MEMORY_ALLOCATION_PARAMS_V545>, CompUtil);
            abi.AllocationClass[NV01_MEMORY_DEVICELESS] = Alloc(RmAllocSimple<NV_MEMORY_ALLOCATION_PARAMS_V545>, CompUtil);
            abi.AllocationClass[NV50_MEMORY_VIRTUAL] = Alloc(RmAllocSimple<NV_MEMORY_ALLOCATION_PARAMS_V545>, CompUtil);
            abi.AllocationClass[NVB8FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS_V545>, DriverCaps.CapVideo);
            abi.AllocationClass[NVC6FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS_V545>, DriverCaps.CapVideo);
            abi.AllocationClass[NVC7FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS_V545>, DriverCaps.CapVideo);
            abi.AllocationClass[NVC9FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS_V545>, DriverCaps.CapVideo);


            return abi;
        });

        // 550.40.07 is an intermediate unqualified version from the main branch.
        var v550_40_07 = AddUnsupportedDriverABI(550, 40, 07, () =>
        {
            var abi = v545_23_06();
            abi.FrontendIoctl[NV_ESC_WAIT_OPEN_COMPLETE] = Fe(FrontendIoctlSimple<IoctlWaitOpenComplete>, CompUtil);
            abi.FrontendIoctl[NV_ESC_RM_UNMAP_MEMORY_DMA] = Fe(FrontendIoctlSimple<NVOS47_PARAMETERS_V550>, DriverCaps.CapGraphics|DriverCaps.CapVideo);
            abi.ControlCmd[NV0000_CTRL_CMD_GPU_ASYNC_ATTACH_ID] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV0000_CTRL_CMD_GPU_WAIT_ATTACH_ID] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV0080_CTRL_CMD_PERF_CUDA_LIMIT_SET_CONTROL] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV00E0_CTRL_CMD_IMPORT_MEM] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV00F1_CTRL_CMD_GET_FABRIC_EVENTS] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV00F1_CTRL_CMD_FINISH_MEM_UNIMPORT] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV00F1_CTRL_CMD_DISABLE_IMPORTERS] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV00FB_CTRL_CMD_VALIDATE] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV00FD_CTRL_CMD_ATTACH_REMOTE_GPU] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV00FD_CTRL_CMD_SET_FAILURE] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV2080_CTRL_CMD_ECC_GET_ECI_COUNTERS] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_PERF_GET_CURRENT_PSTATE] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_PERF_GET_VID_ENG_PERFMON_SAMPLE] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV0000_CTRL_CMD_SYSTEM_GET_P2P_CAPS] = Ctrl(CtrlClientSystemGetP2PCapsV550, CompUtil);
            abi.ControlCmd[NV00FE_CTRL_CMD_SUBMIT_OPERATIONS] = Ctrl(RmControlSimple, CompUtil);
            abi.UvmIoctl[UVM_SET_PREFERRED_LOCATION] = Uvm(UvmIoctlSimple<UVM_SET_PREFERRED_LOCATION_PARAMS_V550>, CompUtil);
            abi.UvmIoctl[UVM_MIGRATE] = Uvm(UvmIoctlSimple<UVM_MIGRATE_PARAMS_V550>, CompUtil);
            abi.AllocationClass[NV_IMEX_SESSION] = Alloc(RmAllocIMEXSession, DriverCaps.CapFabricIMEXManagement);
            abi.AllocationClass[NV_MEMORY_FABRIC_IMPORTED_REF] = Alloc(RmAllocSimple<NV00FB_ALLOCATION_PARAMETERS>, DriverCaps.CapFabricIMEXManagement);
            abi.AllocationClass[NVENC_SW_SESSION] = Alloc(RmAllocSimple<NVA0BC_ALLOC_PARAMETERS>, DriverCaps.CapVideo);
            abi.ControlCmd[NVA0BC_CTRL_CMD_NVENC_SW_SESSION_UPDATE_INFO] = Ctrl(CtrlNvencSwSessionUpdateInfo, DriverCaps.CapVideo);
            abi.AllocationClass[NV_MEMORY_MAPPER] = Alloc(RmAllocSimple<NV_MEMORY_MAPPER_ALLOCATION_PARAMS_V550>, DriverCaps.CapVideo);


            return abi;
        });

        var v550_54_14 = AddUnsupportedDriverABI(550, 54, 14, () =>
        {
            var abi = v550_40_07();
            abi.UvmIoctl[UVM_ALLOC_SEMAPHORE_POOL] = Uvm(UvmIoctlSimple<UVM_ALLOC_SEMAPHORE_POOL_PARAMS_V550>, CompUtil);
            abi.UvmIoctl[UVM_MAP_EXTERNAL_ALLOCATION] = Uvm(UvmIoctlHasFrontendFD<UVM_MAP_EXTERNAL_ALLOCATION_PARAMS_V550>, CompUtil);


            return abi;
        });

        var v550_90_07 = AddUnsupportedDriverABI(550, 90, 07, () =>
        {
            var abi = v550_54_14();
            abi.ControlCmd[NV_CONF_COMPUTE_CTRL_CMD_GPU_GET_KEY_ROTATION_STATE] = Ctrl(RmControlSimple, CompUtil);


            return abi;
        });

        // This version does not belong on any branch, but it is a child of 550.90.07.
        _ = AddDriverABI(550, 90, 12, "391883846713b9e700af2ae87f8ac671f5527508ce3f9f60058deb363e05162a", ChecksumNoDriver, v550_90_07); // Internal use.

        // 555.42.02 is an intermediate unqualified version.
        var v555_42_02 = AddUnsupportedDriverABI(555, 42, 02, () =>
        {
            var abi = v550_90_07();
            abi.AllocationClass[NV_MEMORY_MAPPER] = Alloc(RmAllocSimple<NV_MEMORY_MAPPER_ALLOCATION_PARAMS_V555>, DriverCaps.CapVideo);
            abi.ControlCmd[NV90E7_CTRL_CMD_BBX_GET_LAST_FLUSH_TIME] = Ctrl(RmControlSimple, DriverCaps.CapGraphics);
            abi.ControlCmd[NV00FE_CTRL_CMD_RESIZE_QUEUE] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_COUNTERS_V2] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd.Remove(NVC36F_CTRL_GET_CLASS_ENGINEID);
            return abi;
        });

        // 560.28.03 is an intermediate unqualified version from the main branch.
        var v560_28_03 = AddUnsupportedDriverABI(560, 28, 03, () =>
        {
            var abi = v555_42_02();
            abi.AllocationClass[NVCDB0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVCDD1_VIDEO_NVJPG] = Alloc(RmAllocSimple<NV_NVJPG_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVCDFA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS_V545>, DriverCaps.CapVideo);
            abi.AllocationClass[BLACKWELL_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannel, CompUtil);
            abi.AllocationClass[BLACKWELL_DMA_COPY_A] = Alloc(RmAllocSimple<NVB0B5_ALLOCATION_PARAMETERS>, CompUtil);
            abi.AllocationClass[BLACKWELL_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics);
            abi.AllocationClass[BLACKWELL_COMPUTE_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, CompUtil);
            abi.AllocationClass[BLACKWELL_INLINE_TO_MEMORY_A] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics);
            abi.ControlCmd[NV_SEMAPHORE_SURFACE_CTRL_CMD_UNBIND_CHANNEL] = Ctrl(RmControlSimple, DriverCaps.CapGraphics);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_PLATFORM_INFO] = Ctrl(RmControlSimple, DriverCaps.CapGraphics|DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV2080_CTRL_CMD_BUS_GET_PCIE_CPL_ATOMICS_CAPS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics);
            abi.ControlCmd[NVB0CC_CTRL_CMD_GET_CHIPLET_HS_CREDIT_POOL] = Ctrl(RmControlSimple, DriverCaps.CapProfiling);
            abi.ControlCmd[NVB0CC_CTRL_CMD_GET_HS_CREDITS_MAPPING] = Ctrl(RmControlSimple, DriverCaps.CapProfiling);
            abi.ControlCmd[NV2080_CTRL_CMD_CE_GET_LCE_SHIM_INFO] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_SUPPORTED_COUNTERS] = Ctrl(RmControlSimple, CompUtil);
            return abi;
        });

        // 565.57.01 is an intermediate unqualified version from the main branch.
        var v565_57_01 = AddUnsupportedDriverABI(565, 57, 01, () =>
        {
            var abi = v560_28_03();
            abi.ControlCmd[NV2080_CTRL_CMD_GPU_GET_RECOVERY_ACTION] = Ctrl(RmControlSimple, DriverCaps.CapGraphics);
            abi.AllocationClass[MAXWELL_PROFILER_CONTEXT] = Alloc(RmAllocSimple<NVB1CC_ALLOC_PARAMETERS>, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_INIT_EVENT_TRACKER] = Uvm(UvmToolsInitEventTracker, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_SET_NOTIFICATION_THRESHOLD] = Uvm(UvmIoctlSimple<UVM_TOOLS_SET_NOTIFICATION_THRESHOLD_PARAMS>, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_EVENT_QUEUE_ENABLE_EVENTS] = Uvm(UvmIoctlSimple<UVM_TOOLS_TYPE_FLAGS_PARAMS>, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_EVENT_QUEUE_DISABLE_EVENTS] = Uvm(UvmIoctlSimple<UVM_TOOLS_TYPE_FLAGS_PARAMS>, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_ENABLE_COUNTERS] = Uvm(UvmIoctlSimple<UVM_TOOLS_TYPE_FLAGS_PARAMS>, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_DISABLE_COUNTERS] = Uvm(UvmIoctlSimple<UVM_TOOLS_TYPE_FLAGS_PARAMS>, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_GET_PROCESSOR_UUID_TABLE] = Uvm(UvmToolsGetProcessorUUIDTable, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_FLUSH_EVENTS] = Uvm(UvmIoctlSimple<UVM_TOOLS_FLUSH_EVENTS_PARAMS>, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_INIT_EVENT_TRACKER_V2] = Uvm(UvmToolsInitEventTracker, DriverCaps.CapProfiling);
            abi.UvmIoctl[UVM_TOOLS_GET_PROCESSOR_UUID_TABLE_V2] = Uvm(UvmToolsGetProcessorUUIDTable, DriverCaps.CapProfiling);
            return abi;
        });

        var v570_86_15 = AddUnsupportedDriverABI(570, 86, 15, () =>
        {
            var abi = v565_57_01();
            // GET_BW_MODE is implemented in 565.57.01, but its handler there
            // does not check for GPUs without NVLink.
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_BW_MODE] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_L1_TOGGLE] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_EVENT_SET_TRIGGER_FIFO] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV83DE_CTRL_CMD_DEBUG_SET_MODE_MMU_GCC_DEBUG] = Ctrl(RmControlSimple, DriverCaps.CapProfiling);
            abi.ControlCmd[NV2080_CTRL_CMD_GPU_GET_COMPUTE_PROFILE_CAPACITY] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NVB0CC_CTRL_CMD_RESERVE_CCU_PROF] = Ctrl(RmControlSimple, DriverCaps.CapProfiling);
            abi.ControlCmd[NV2080_CTRL_CMD_FB_QUERY_DRAM_ENCRYPTION_INFOROM_SUPPORT] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_FB_QUERY_DRAM_ENCRYPTION_STATUS] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_FB_QUERY_DRAM_ENCRYPTION_PENDING_CONFIGURATION] = Ctrl(RmControlSimple, DriverCaps.CapGraphics);
            abi.ControlCmd[NV0090_CTRL_CMD_SET_LG_SECTOR_PROMOTION] = Ctrl(RmControlSimple, CompUtil);
            abi.AllocationClass[TURING_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannelV570, CompUtil);
            abi.AllocationClass[AMPERE_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannelV570, CompUtil);
            abi.AllocationClass[HOPPER_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannelV570, CompUtil);
            abi.AllocationClass[BLACKWELL_DMA_COPY_B] = Alloc(RmAllocSimple<NVB0B5_ALLOCATION_PARAMETERS>, CompUtil);
            abi.AllocationClass[BLACKWELL_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannelV570, CompUtil);
            abi.AllocationClass[BLACKWELL_CHANNEL_GPFIFO_B] = Alloc(RmAllocChannelV570, CompUtil);
            abi.AllocationClass[BLACKWELL_B] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, DriverCaps.CapGraphics);
            abi.AllocationClass[BLACKWELL_COMPUTE_B] = Alloc(RmAllocSimple<NV_GR_ALLOCATION_PARAMETERS>, CompUtil);
            abi.AllocationClass[BLACKWELL_USERMODE_A] = Alloc(RmAllocSimple<NV_HOPPER_USERMODE_A_PARAMS>, CompUtil);
            abi.AllocationClass[NVCFB7_VIDEO_ENCODER] = Alloc(RmAllocSimple<NV_MSENC_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVCFB0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVCFD1_VIDEO_NVJPG] = Alloc(RmAllocSimple<NV_NVJPG_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVCFFA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS_V545>, DriverCaps.CapVideo);
            abi.FrontendIoctl[NV_ESC_EXPORT_TO_DMABUF_FD] = Fe(FrontendExportToDMABufFD<IoctlExportToDMABufFD_V570>, DriverCaps.CapRDMA);
            return abi;
        });

        var v570_124_06 = AddDriverABI(570, 124, 06, "1818c90657d17e510de9fa032385ff7e99063e848e901cb4636ee71c8b339313", ChecksumNoDriver, v570_86_15);
        var v570_133_20 = AddDriverABI(570, 133, 20, "1253d17b1528e8a24bf1f34a8ac6591c924b98ad7a32344bde253aa622ac1605", ChecksumNoDriver, v570_124_06);

        // The following versions exist on the "570" branch, which was branched
        // from the main branch at 570.133.20.
        var v570_172_08 = AddDriverABI(570, 172, 8, "0256867e082caf93d7b25fa7c8e69b316062a9c6c72c6e228fad7b238c6fa17d", "15547216f2b514ace7724a5ab4c3327669904a41cafb8d4d9048d3c9b60963d8", v570_133_20);
        _ = AddDriverABI(570, 195, 03, "d47de81d9a513496a60adc9cfa72fe9e162c65f2722fb960c4f531bd7ac5dc1e", "a38ae007abe8f82bfdd25272c28bc8c950114464b7475e73610523f9fd67cd64", v570_172_08);

        // 575.51.02 is an intermediate unqualified version from the main branch.
        var v575_51_02 = AddUnsupportedDriverABI(575, 51, 02, () =>
        {
            var abi = v570_133_20();
            abi.ControlCmd.Remove(NV2080_CTRL_CMD_FB_QUERY_DRAM_ENCRYPTION_INFOROM_SUPPORT);
            abi.ControlCmd.Remove(NV2080_CTRL_CMD_FB_QUERY_DRAM_ENCRYPTION_STATUS);
            abi.ControlCmd[NV2080_CTRL_CMD_FB_QUERY_DRAM_ENCRYPTION_INFOROM_SUPPORT_V575] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_FB_QUERY_DRAM_ENCRYPTION_STATUS_V575] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_THERMAL_SYSTEM_EXECUTE_V2] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_GR_GET_SM_ISSUE_RATE_MODIFIER_V2] = Ctrl(RmControlSimple, CompUtil);
            return abi;
        });

        var v580_65_06 = AddDriverABI(580, 65, 06, "04b10867af585e765cfbfdcf39ed5f4bd112375bebab0172eaa187c6aa5024ff", "e02acdc0d20d4a541aa5026bfddb1b9b4fc6bc64ae3b04ff9cb9c892700cf9c4", () =>
        {
            var abi = v575_51_02();
            abi.ControlCmd[NV2080_CTRL_NVLINK_GET_FIRMWARE_VERSION_INFO] = Ctrl(RmControlSimple, CompUtil);
            abi.FrontendIoctl[NV_ESC_RM_MAP_MEMORY_DMA] = Fe(FrontendIoctlSimple<NVOS46_PARAMETERS_V580>, DriverCaps.CapGraphics|DriverCaps.CapVideo);
            abi.AllocationClass[FERMI_VASPACE_A] = Alloc(RmAllocSimple<NV_VASPACE_ALLOCATION_PARAMETERS_V580>, CompUtil);
            abi.AllocationClass[NVCEB7_VIDEO_ENCODER] = Alloc(RmAllocSimple<NV_MSENC_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVD1B7_VIDEO_ENCODER] = Alloc(RmAllocSimple<NV_MSENC_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVCEB0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVD1B0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVCEFA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS_V545>, DriverCaps.CapVideo);
            abi.AllocationClass[NVD1FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS_V545>, DriverCaps.CapVideo);
            abi.ControlCmd[NV2080_CTRL_CMD_GPU_GET_SKYLINE_INFO] = Ctrl(RmControlSimple, CompUtil|DriverCaps.CapGraphics);
            abi.ControlCmd[NV2080_CTRL_CMD_ECC_GET_REPAIR_STATUS] = Ctrl(RmControlSimple, DriverCaps.CapGraphics);
            abi.ControlCmd[NV2080_CTRL_CMD_GR_GET_SM_ISSUE_THROTTLE_CTRL] = Ctrl(RmControlSimple, DriverCaps.CapProfiling);
            abi.FrontendIoctl[NV_ESC_EXPORT_TO_DMABUF_FD] = Fe(FrontendExportToDMABufFD<IoctlExportToDMABufFD_V580>, DriverCaps.CapRDMA);

            return abi;
        });

        var v580_95_05 = AddDriverABI(580, 95, 05, "849ef0ef8e842b9806b2cde9f11c1303d54f1a9a769467e4e5d961b2fe1182a7", "ccb4426e98a29367c60daf9df34c2a577655d54d5be25463ccd409b0b2e52029", v580_65_06);
        var v580_105_08 = AddDriverABI(580, 105, 8, "d9c6e8188672f3eb74dd04cfa69dd58479fa1d0162c8c28c8d17625763293475", ChecksumNoDriver, v580_95_05);

        // The following versions exist on the "580" branch, which was branched
        // from the main branch at 580.105.08.
        var v580_126_09 = AddDriverABI(580, 126, 9, "4cac53e48f8adff661d47c8788ed24059a248c9fd8098ceafd088a498986ec26", "7393c42b112fd6f0a498e1d2a33127b821be58b7570dc9f8d5589a51688da4ad", v580_105_08);
        var v580_126_20 = AddDriverABI(580, 126, 20, "a055dbeae72438f20335b41929a060148c82c69d2147c0d922660e8c5a265eb1", ChecksumNoDriver, v580_126_09);
        var v580_159_03 = AddDriverABI(580, 159, 03, "32c85d99b0f640c9501f61b39ddad208fd0288d015c4fbc5fd0435c07783fa77", "545445863f84183f4d4769bd35cc00dde269d97f7923d6dff2031b7b52a907d8", () =>
        {
            var abi = v580_126_20();
            abi.ControlCmd[NV2080_CTRL_CMD_ECC_GET_UNREPAIRABLE_MEMORY_FLAG] = Ctrl(RmControlSimple, CompUtil);

            return abi;
        });
        var v580_159_04 = AddDriverABI(580, 159, 04, "c1e66761b088d17b3adf6cb6979de9af38be2684d102b001a176dcfafabdca1e", "8912f2623bc7c839765f36fcee3db4a3531834a2caff3aa5d49c1259b2372aeb", v580_159_03);
        var v580_167_08 = AddDriverABI(580, 167, 8, "eeaf59b4939aa7283e7883e208fb874a3f71f5a3479df324d500d1abf1bc9cef", ChecksumNoDriver, v580_159_04);
        var v580_173_02 = AddDriverABI(580, 173, 02, "8d8eb9001e05a9a8a663d3d5d304feb64ef2844ee185ccdfd952786820f46e1b", "d65bd56087ef4d78f04a808da7883c35a5901c5fd37e95d150a7602eba97aa80", v580_167_08);
        var v580_173_10 = AddDriverABIWithChecksums(580, 173, 10, new Checksums
        {
            X86_64 = ChecksumNoDriver,
            ARM64 = "01756a4a5a239e07be1a042ef423829fc0dd66f3688e72060f97ae527f353000",
            NoPublicARM64Installer = true,
        }, v580_173_02);
        // Drivers only handle the application-provided flags and attributes of
        // NVOS32_FUNCTION_ALLOC_OS_DESCRIPTOR safely starting with 580.178.04 in
        // the 580 branch, 595.91.07 in the 595 branch, and 610.57.04 in the 610
        // branch.
        var v580_178_04 = AddDriverABI(580, 178, 04, "5975a86ee45bffcb626f51ae33d1169b108186a2ea47ad651e72f13fa4b6d6f9", "ef59ec5d24850e12d6f7550ec1f7cf84db53a84ce9c63eb3ba55ef5ed0c4f049", () =>
        {
            var abi = v580_173_10();
            abi.FrontendIoctl[NV_ESC_RM_VID_HEAP_CONTROL] = Fe(RmVidHeapControlWithOSDescriptor, CompUtil);
            return abi;
        });
        // BUS_GET_PCI_INFO_V2 is in 580.196.07, 595.104.02, and 615.71.09 and
        // later, but not in 590.48.01, 595.71.05 or the 610 branch.
        _ = AddDriverABI(580, 196, 07, "0aab0518db53cf73c412dc7f32bbc850ca95e839d8923d0de4bff42c1c9169ce", "5b7d2319a1e5228cb47a67e07733a5abfb614cd8d4350a750211022343d27eed", () =>
        {
            var abi = v580_178_04();
            abi.ControlCmd[NV2080_CTRL_CMD_BUS_GET_PCI_INFO_V2] = Ctrl(RmControlSimple, CompUtil);
            return abi;
        });

        var v590_44_01 = AddUnsupportedDriverABI(590, 44, 01, () =>
        {
            var abi = v580_105_08();
            abi.UvmIoctl[UVM_UNREGISTER_CHANNEL] = Uvm(UvmIoctlSimple<UVM_UNREGISTER_CHANNEL_PARAMS_V590>, CompUtil);
            abi.UvmIoctl[UVM_FREE] = Uvm(UvmIoctlSimple<UVM_FREE_PARAMS_V590>, CompUtil);
            abi.AllocationClass[NV50_P2P] = Alloc(RmAllocSimple<NV503B_ALLOC_PARAMETERS_V590>, CompUtil);
            abi.AllocationClass[NV_MEMORY_MULTICAST_FABRIC] = Alloc(RmAllocMulticastFabric<NV00FD_ALLOCATION_PARAMETERS_V590>, CompUtil);
            abi.ControlCmd[NV2080_CTRL_CMD_FB_GET_UGPU_MEMORY_INFO] = Ctrl(RmControlSimple, CompUtil);
            // Also added in the 580 branch at 580.159.03, after 590 branched off.
            abi.ControlCmd[NV2080_CTRL_CMD_ECC_GET_UNREPAIRABLE_MEMORY_FLAG] = Ctrl(RmControlSimple, CompUtil);

            return abi;
        });
        var v590_48_01 = AddDriverABI(590, 48, 01, "b9e2f80693781431cc87f4cd29109e133dcecb50a50d6b68d4b3bf2d696bd689", "14ecfb7faa56d4d18cd9fef891b3fa2db3628f12a3e59b59d3c6e6d1a0befd80", v590_44_01);

        // GET_REMAPPED_BANKS is declared in 590.44.01, but its handler first
        // appears in 595.44.02. In the 580 branch, 0x20801361 instead selects
        // GET_CPU_COHERENT_RANGE.
        var v595_44_02 = AddUnsupportedDriverABI(595, 44, 02, () =>
        {
            var abi = v590_48_01();
            abi.ControlCmd[NV2080_CTRL_CMD_FB_GET_REMAPPED_BANKS] = Ctrl(RmControlSimple, CompUtil);
            abi.ControlCmd[NV90E7_CTRL_CMD_BBX_GET_TIME_DATA] = Ctrl(RmControlSimple, DriverCaps.CapGraphics);
            return abi;
        });
        var v595_71_05 = AddUnsupportedDriverABI(595, 71, 05, v595_44_02);

        // The following versions exist on the "595" branch, which was branched
        // from the main branch at 595.71.05. 595.91.07 is not registered
        // because it has unfixed security issues.
        DriverABI v595_91_07()
        {
            var abi = v595_71_05();
            abi.FrontendIoctl[NV_ESC_RM_VID_HEAP_CONTROL] = Fe(RmVidHeapControlWithOSDescriptor, CompUtil);
            return abi;
        }
        _ = AddDriverABI(595, 112, 07, "1a38ecd538a2da6232a7330184063af59e9fc946c908cca555bd07909848b9f0", "eea42e38a5fdc52ff0a4a6be6c43aab12d9eb898c9bb5f36be5fba514e9bc51d", v595_91_07);

        var v610_43_02 = AddUnsupportedDriverABI(610, 43, 02, () =>
        {
            var abi = v595_71_05();
            // UVM range groups were removed in 610.43.02.
            abi.UvmIoctl.Remove(UVM_CREATE_RANGE_GROUP);
            abi.UvmIoctl.Remove(UVM_DESTROY_RANGE_GROUP);
            abi.UvmIoctl.Remove(UVM_SET_RANGE_GROUP);
            abi.UvmIoctl.Remove(UVM_MIGRATE_RANGE_GROUP);

            abi.AllocationClass[TURING_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannelV610, CompUtil);
            abi.AllocationClass[AMPERE_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannelV610, CompUtil);
            abi.AllocationClass[HOPPER_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannelV610, CompUtil);
            abi.AllocationClass[BLACKWELL_CHANNEL_GPFIFO_A] = Alloc(RmAllocChannelV610, CompUtil);
            abi.AllocationClass[BLACKWELL_CHANNEL_GPFIFO_B] = Alloc(RmAllocChannelV610, CompUtil);
            abi.AllocationClass[NVD2B0_VIDEO_DECODER] = Alloc(RmAllocSimple<NV_BSP_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVD2D1_VIDEO_NVJPG] = Alloc(RmAllocSimple<NV_NVJPG_ALLOCATION_PARAMETERS>, DriverCaps.CapVideo);
            abi.AllocationClass[NVD2FA_VIDEO_OFA] = Alloc(RmAllocSimple<NV_OFA_ALLOCATION_PARAMETERS_V545>, DriverCaps.CapVideo);
            abi.ControlCmd[NV0000_CTRL_OS_UNIX_CMD_MEMACCT_GET_LIMITS] = Ctrl(CtrlOsUnixMemacctGetLimits, CompUtil);

            return abi;
        });
        var v610_57_04 = AddDriverABI(610, 57, 04, "b2e935c66b83bb00c0c857bc8e0ee0fd52de9286b40c9cc1eec29a7ce7eb116d", "40279facc0429a93b0b8ec97bf59391a3d2207609894f8271b7253a14c3f8f9e", () =>
        {
            var abi = v610_43_02();
            abi.FrontendIoctl[NV_ESC_RM_VID_HEAP_CONTROL] = Fe(RmVidHeapControlWithOSDescriptor, CompUtil);
            return abi;
        });

        // 615.15.00 and 615.62.00 are pre-release builds without public source.
        // 615.71.09's ABI changes likely apply to them too, but are only
        // introduced at 615.71.09 until that can be verified.
        var v615_15_00 = AddDriverABIWithChecksums(615, 15, 00, new Checksums
        {
            X86_64 = ChecksumNoDriver,
            ARM64 = "d5a40daa72e011395721f2a3de8598b77c3271eec057948de9b3d1755d8d02bc",
            NoPublicARM64Installer = true,
        }, v610_57_04);
        var v615_62_00 = AddDriverABIWithChecksums(615, 62, 00, new Checksums
        {
            X86_64 = ChecksumNoDriver,
            ARM64 = "2f59d8a7b8901269e8df57e9ab968d4749959bf0a90a8637f248b1df8c4a2fdc",
            NoPublicARM64Installer = true,
        }, v615_15_00);
        var v615_71_09 = AddDriverABI(615, 71, 9, "cdceed22bbeb61248d1a6deabc2596673e3a6501698ee71ac8d2fdc28f3b70fe", "21b7a442113b7057e69cf65a2d8f4d0d8705ec2a0d67ed906fbb1177810e8163", () =>
        {
            var abi = v615_62_00();
            abi.ControlCmd[NV2080_CTRL_CMD_BUS_GET_PCI_INFO_V2] = Ctrl(RmControlSimple, CompUtil);
            abi.AllocationClass[KEPLER_CHANNEL_GROUP_A] = Alloc(RmAllocChannelGroupV615, CompUtil);
            abi.ControlCmd[NV0000_CTRL_OS_UNIX_CMD_MEMACCT_GET_IMPL] = Ctrl(RmControlSimple, CompUtil);

            return abi;
        });

        // The following versions exist on the "615" branch, which was branched
        // from the main branch at 615.71.09.
        _ = AddDriverABIWithChecksums(615, 71, 10, new Checksums
        {
            X86_64 = "fbaa4207968510e9c80b19a3388d1332b033054be7fcdc99ecf9ccfc8a25e67e",
            ARM64 = "7821a5a7fe4f4eaaedb3d5d63bb97055177dbdbb48bafe6b5a6876f7470e5aa5",
            NoPublicARM64Installer = true,
        }, v615_71_09);
        _ = AddDriverABIWithChecksums(615, 78, 8, new Checksums
        {
            X86_64 = "3e3f6dddc2ee767a08185300af7be3cb286ece76698d2dde3524599782d07ffe",
            ARM64 = "5076011350181e81a031f0fd012fe35fe4be37c7820d651fb7aaa894af447a37",
            NoPublicX86_64Installer = true,
        }, v615_71_09);

        var v620_06_00 = AddDriverABIWithChecksums(620, 6, 0, new Checksums
        {
            X86_64 = ChecksumNoDriver,
            ARM64 = "95b94e43fd0cb0fb409fd523be491ac7248fec6d1cf82543fa4119cdcbad05b3",
            NoPublicARM64Installer = true,
        }, () =>
        {
            var abi = v615_71_09();
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_LOCK_REMAP_TABLE_AND_MSE] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_SETUP_NVLE_ENCRYPTION_KEY] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_REMAP_TABLE_INFO_V2] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_UPDATE_NVLE_LIDS_V2] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_UPDATE_NVLE_LIDS_V3] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);

            return abi;
        });
        var v620_30_00 = AddDriverABIWithChecksums(620, 30, 0, new Checksums
        {
            X86_64 = ChecksumNoDriver,
            ARM64 = "d7f6cad7861c3b4faea8b539af72da98a5a72c60665f4779ca0c6f1e1660856d",
            NoPublicARM64Installer = true,
        }, () =>
        {
            var abi = v620_06_00();
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_SET_NVLE_READY] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);

            return abi;
        });
        var v620_32_00 = AddDriverABIWithChecksums(620, 32, 00, new Checksums
        {
            X86_64 = ChecksumNoDriver,
            ARM64 = "48b576150f3d25219162912a4a1e457c678ab13761350ef770f6ef6e8c44483b",
            NoPublicARM64Installer = true,
        }, v620_30_00);
        var v620_47_00 = AddDriverABIWithChecksums(620, 47, 00, new Checksums
        {
            X86_64 = ChecksumNoDriver,
            ARM64 = "866b5775ee3bb95c07b90252fa238b538aeabda038a0566590c16b13e16193cc",
            NoPublicARM64Installer = true,
        }, v620_32_00);
        var v620_51_00 = AddDriverABIWithChecksums(620, 51, 0, new Checksums
        {
            X86_64 = ChecksumNoDriver,
            ARM64 = "cf761f39bffc561f6529171e342b5ecfdb4fabcc8dff4159f9400432bf7dc2e8",
            NoPublicARM64Installer = true,
        }, () =>
        {
            var abi = v620_47_00();
            abi.AllocationClass[NV_MNCC_SESSION] = Alloc(RmAllocMNCCSession, DriverCaps.CapFabricIMEXManagement);

            return abi;
        });
        var v620_51_03 = AddDriverABIWithChecksums(620, 51, 03, new Checksums
        {
            X86_64 = ChecksumNoDriver,
            ARM64 = "7c7f4e71ec27a6c050ed3d074eda4bd3c10a0c2d3f330cd1bf9485e5265a569e",
            NoPublicARM64Installer = true,
        }, v620_51_00);
        // 620.06.00 through 620.51.03 are pre-release builds without public
        // source. 620.70.06's ABI changes may apply to some of them too, but are
        // only introduced at 620.70.06 until that can be verified.
        var v620_70_06 = AddDriverABI(620, 70, 06, "29118e3abd08c07559bcca3d9c76238d039490af0362a2e5bcfcbe7204afd4b1", "3fa65a9271e0dde2a4e58c4965c38885a02a3a42accdcb26fc817410607f3e03", () =>
        {
            var abi = v620_51_03();
            abi.AllocationClass[FERMI_CONTEXT_SHARE_A] = Alloc(RmAllocContextShareV620, CompUtil);
            abi.AllocationClass[KEPLER_CHANNEL_GROUP_A] = Alloc(RmAllocChannelGroupV620, CompUtil);
            abi.ControlCmd.Remove(NV2080_CTRL_CMD_NVLINK_GET_REMAP_TABLE_INFO_V2);
            abi.ControlCmd.Remove(NV2080_CTRL_CMD_NVLINK_GET_UPDATE_NVLE_LIDS_V2);
            abi.ControlCmd.Remove(NV2080_CTRL_CMD_NVLINK_GET_UPDATE_NVLE_LIDS_V3);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_REMAP_TABLE_INFO_V2_V620] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);
            abi.ControlCmd[NV2080_CTRL_CMD_NVLINK_GET_UPDATE_NVLE_LIDS_V2_V620] = Ctrl(RmControlSimple, DriverCaps.CapFabricIMEXManagement);

            return abi;
        });
        _ = AddDriverABI(620, 70, 10, "bbb776fd040c92504af9dfd286f1f7c4dca50740ce1b60042985b7251a099154", "69f650a209aa0358b63691875b58e2f98d00843c6ee1be57b64020758b08488c", v620_70_06);
    }
}
