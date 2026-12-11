// Pins the architecture checks of the Sentry state model
// (src/Gvx.Sentry/StateModel/StateModelArch.cs). Go saves registers,
// floating point state, and the CPUID feature set with other fields on
// arm64; a build's model follows its GvxStateArch, and a save or restore on
// a host of the other architecture fails with an error instead of writing
// or reading the wrong layout (docs/port/arm64-vm.md).

using System.Runtime.InteropServices;
using Gvx.Sentry.StateModel;
using Gvx.State;
using ArchKind = Gvx.Sentry.Arch.Arch;
using ArmFs = Gvx.Cpuid.Arm64.FeatureSet;

namespace Gvx.Tests;

public sealed class StateModelArchTests
{
    [Fact]
    public void ModelMatchesTheTestBuild()
    {
        // The test binary builds without GvxStateArch, so its model is amd64.
        Assert.Equal(ArchKind.AMD64, StateModelArch.Model);
        if (RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            StateModelArch.Check();
        }
        else
        {
            StateException e = Assert.Throws<StateException>(StateModelArch.Check);
            Assert.Equal("the state model of this build is linux/amd64, not linux/arm64: build Gvx.Sentry with GvxStateArch=arm64", e.Message);
        }
    }

    [Fact]
    public void ContextOfTheOtherArchitectureIsRefused()
    {
        Assert.Null(StateModelArch.Mismatch<Gvx.Sentry.Arch.Amd64.Context64>(null));
        var arm = Gvx.Sentry.Arch.Arm64.Context64.New(ArchKind.ARM64);
        StateException e = Assert.Throws<StateException>(() => StateModelArch.Mismatch<Gvx.Sentry.Arch.Amd64.Context64>(arm));
        Assert.Equal("the state model of this build is linux/amd64, not linux/arm64: build Gvx.Sentry with GvxStateArch=arm64", e.Message);
    }

    [Fact]
    public void Arm64FeatureSetStateRoundTrips()
    {
        // Go's arm64 cpuid.FeatureSet saves hwCap, cpuFreqMHz, and the
        // signature fields (cpuid_arm64_state_autogen.go).
        ArmFs fs = ArmFs.FromState(0x1234, 0x56, 2000.5, 0x41, 8, 0x1, 0xd0c, 1);
        var s = fs.SaveState();
        Assert.Equal((0x1234UL, 0x56UL, 2000.5, 0x41UL, 8UL, 0x1UL, 0xd0cUL, 1UL), s);
        Assert.Equal(0x41, fs.CPUImplementer());
        Assert.Equal(0xd0c, fs.CPUPartnum());
        Assert.Equal(2000.5, fs.CPUFreqMHz());
    }
}
