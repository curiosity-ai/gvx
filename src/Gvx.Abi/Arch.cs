using System.Runtime.InteropServices;

namespace Gvx.Abi;

/// <summary>
/// Guest architecture. gvx runs guests of the host architecture, so the
/// guest ABI follows the process architecture.
/// </summary>
public static class Arch
{
    public static readonly bool IsArm64 = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;
}
