// Port of the hand-written part of pkg/abi/nvgpu (nvgpu.go, classes.go,
// ctrl.go, frontend.go): interfaces, String methods, the NV_ESC_RM_ALLOC
// parameter conversions, and struct sizes. Constants, structs, and field
// accessors are generated.

using System.Globalization;
using Gvx.Marshalling;

namespace Gvx.Abi.Nvgpu;

/// <summary>A parameter struct with an NV_STATUS field (Go: HasStatus).</summary>
public interface IHasStatus
{
    /// <summary>Returns the status.</summary>
    uint GetStatus();

    /// <summary>Sets the status.</summary>
    void SetStatus(uint status);
}

/// <summary>A parameter struct with a frontend FD field (Go: HasFrontendFD).</summary>
public interface IHasFrontendFD
{
    /// <summary>Returns the frontend FD.</summary>
    int GetFrontendFD();

    /// <summary>Sets the frontend FD.</summary>
    void SetFrontendFD(int fd);
}

/// <summary>An allocation parameter struct with an optional pOsEvent FD (Go: HasPOsEvent).</summary>
public interface IHasPOsEvent
{
    /// <summary>Returns pOsEvent.</summary>
    P64 GetPOsEvent();

    /// <summary>Sets pOsEvent.</summary>
    void SetPOsEvent(P64 posEvent);
}

/// <summary>A parameter struct holding a list of NVXXXX_CTRL_XXX_INFO (Go: HasCtrlInfoList).</summary>
public interface IHasCtrlInfoList
{
    /// <summary>Returns the number of list entries.</summary>
    uint ListSize();

    /// <summary>Sets the list pointer.</summary>
    void SetCtrlInfoList(P64 ptr);

    /// <summary>Returns the list pointer.</summary>
    P64 CtrlInfoList();
}

/// <summary>
/// A parameter type of NV_ESC_RM_ALLOC (Go: RmAllocParamType). Go also requires
/// marshal.Marshallable and GetPointer; C# callers use Marshaller and spans instead.
/// </summary>
public interface IRmAllocParamType : IHasStatus
{
    /// <summary>Returns hClass.</summary>
    ClassID GetHClass();

    /// <summary>Returns pAllocParms.</summary>
    P64 GetPAllocParms();

    /// <summary>Returns pRightsRequested, or 0 if the type has none.</summary>
    P64 GetPRightsRequested();

    /// <summary>Sets pAllocParms.</summary>
    void SetPAllocParms(P64 p);

    /// <summary>Sets pRightsRequested.</summary>
    void SetPRightsRequested(P64 p);

    /// <summary>Copies the common fields from other.</summary>
    void FromOS64(NVOS64_PARAMETERS other);

    /// <summary>Converts to NVOS64_PARAMETERS.</summary>
    NVOS64_PARAMETERS ToOS64();
}

public static partial class Nvgpu
{
    /// <summary>
    /// Returns a new, zeroed NV_ESC_RM_ALLOC parameter object. The struct is
    /// boxed, so interface calls mutate the returned object as Go's pointer does.
    /// </summary>
    public static IRmAllocParamType GetRmAllocParamObj(bool isNVOS64) =>
        isNVOS64 ? new NVOS64_PARAMETERS() : new NVOS21_PARAMETERS();

    private static uint Sz<T>() where T : unmanaged => (uint)Marshaller.SizeBytes<T>();

    /// <summary>sizeof(NVXXXX_CTRL_XXX_INFO).</summary>
    public static readonly uint CtrlXxxInfoSize = Sz<NVXXXX_CTRL_XXX_INFO>();

    /// <summary>sizeof(NV2080_CTRL_GPU_REG_OP).</summary>
    public static readonly uint CtrlGpuRegOpSize = Sz<NV2080_CTRL_GPU_REG_OP>();

    /// <summary>Frontend ioctl parameter struct sizes.</summary>
    public static readonly uint
        SizeofIoctlRegisterFD = Sz<IoctlRegisterFD>(),
        SizeofIoctlAllocOSEvent = Sz<IoctlAllocOSEvent>(),
        SizeofIoctlFreeOSEvent = Sz<IoctlFreeOSEvent>(),
        SizeofRMAPIVersion = Sz<RMAPIVersion>(),
        SizeofIoctlSysParams = Sz<IoctlSysParams>(),
        SizeofIoctlWaitOpenComplete = Sz<IoctlWaitOpenComplete>(),
        SizeofIoctlNVOS02ParametersWithFD = Sz<IoctlNVOS02ParametersWithFD>(),
        SizeofNVOS00Parameters = Sz<NVOS00_PARAMETERS>(),
        SizeofNVOS21Parameters = Sz<NVOS21_PARAMETERS>(),
        SizeofIoctlNVOS33ParametersWithFD = Sz<IoctlNVOS33ParametersWithFD>(),
        SizeofNVOS30Parameters = Sz<NVOS30_PARAMETERS>(),
        SizeofNVOS32Parameters = Sz<NVOS32_PARAMETERS>(),
        SizeofNVOS34Parameters = Sz<NVOS34_PARAMETERS>(),
        SizeofNVOS39Parameters = Sz<NVOS39_PARAMETERS>(),
        SizeofNVOS41Parameters = Sz<NVOS41_PARAMETERS>(),
        SizeofNVOS54Parameters = Sz<NVOS54_PARAMETERS>(),
        SizeofNVOS55Parameters = Sz<NVOS55_PARAMETERS>(),
        SizeofNVOS56Parameters = Sz<NVOS56_PARAMETERS>(),
        SizeofNVOS57Parameters = Sz<NVOS57_PARAMETERS>(),
        SizeofNVOS64Parameters = Sz<NVOS64_PARAMETERS>();
}

public partial struct Handle
{
    /// <summary>Formats the handle as Go's %#x does.</summary>
    public override readonly string ToString() => "0x" + Val.ToString("x", CultureInfo.InvariantCulture);
}

public readonly partial record struct ClassID
{
    /// <summary>Formats the class ID with leading zeroes, as g_allclasses.h does.</summary>
    public override string ToString() => "0x" + Value.ToString("x8", CultureInfo.InvariantCulture);

    /// <summary>Reports whether the class ID is a root client class.</summary>
    public bool IsRootClient() => Value is Nvgpu.NV01_ROOT or Nvgpu.NV01_ROOT_NON_PRIV or Nvgpu.NV01_ROOT_CLIENT;
}

public partial struct NVOS21_PARAMETERS
{
    /// <summary>Returns 0: NVOS21 has no pRightsRequested.</summary>
    public readonly P64 GetPRightsRequested() => 0UL;

    /// <summary>Throws, as Go panics: NVOS21 has no pRightsRequested.</summary>
    public readonly void SetPRightsRequested(P64 p) => throw new InvalidOperationException("impossible");

    /// <summary>Copies the fields NVOS21 shares with other.</summary>
    public void FromOS64(NVOS64_PARAMETERS other)
    {
        HRoot = other.HRoot;
        HObjectParent = other.HObjectParent;
        HObjectNew = other.HObjectNew;
        HClass = other.HClass;
        PAllocParms = other.PAllocParms;
        ParamsSize = other.ParamsSize;
        Status = other.Status;
    }

    /// <summary>Converts to NVOS64_PARAMETERS with zero pRightsRequested and flags.</summary>
    public readonly NVOS64_PARAMETERS ToOS64() => new()
    {
        HRoot = HRoot,
        HObjectParent = HObjectParent,
        HObjectNew = HObjectNew,
        HClass = HClass,
        PAllocParms = PAllocParms,
        ParamsSize = ParamsSize,
        Status = Status,
    };
}

public partial struct NVOS64_PARAMETERS
{
    /// <summary>Copies other, padding included.</summary>
    public void FromOS64(NVOS64_PARAMETERS other) => this = other;

    /// <summary>Returns a copy.</summary>
    public readonly NVOS64_PARAMETERS ToOS64() => this;
}
