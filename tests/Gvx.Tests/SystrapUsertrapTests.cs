// Mirrors pkg/sentry/platform/systrap/usertrap/rewrite_xplat_amd64_test.go
// and checks the trampoline layout that addTrapLocked documents.

using Gvx.Sentry.Platform.Systrap.Usertrap;
using UT = Gvx.Sentry.Platform.Systrap.Usertrap.Usertrap;

namespace Gvx.Tests;

public sealed class SystrapUsertrapTests
{
    private sealed class PinnedSiteMM(params byte[][] blocks) : IPinnedSite
    {
        public Exception? PinErr;
        public int Pins;
        public ulong Addr;
        public int Length;

        public void WithPinnedMappings(ulong addr, int length, Action<IReadOnlyList<Memory<byte>>> f)
        {
            Pins++;
            Addr = addr;
            Length = length;
            if (PinErr is not null)
            {
                throw PinErr;
            }
            f([.. blocks.Select(b => new Memory<byte>(b))]);
        }
    }

    [Fact]
    public void PatchSyscallSiteWritesJumpAcrossSplitBlocksInOnePin()
    {
        byte[] orig = UT.OrigSyscallCode(39);
        byte[] frameA = orig[..3], frameB = orig[3..];
        var mm = new PinnedSiteMM(frameA, frameB);
        byte[] want = UT.JumpCode(0x60050);
        Assert.True(UT.PatchSyscallSite(mm, 0x401ffd, 39, want));
        Assert.Equal(1, mm.Pins);
        Assert.Equal(0x401ffdUL, mm.Addr);
        Assert.Equal(UT.JmpInstLen, mm.Length);
        byte[] got = [.. frameA, .. frameB];
        Assert.Equal(want, got);
        Assert.True(UT.IsPatchedWith(got, 0x60050));
    }

    [Fact]
    public void PatchSyscallSiteSkipsModifiedSiteWithoutWriting()
    {
        byte[] modified = UT.OrigSyscallCode(60);
        byte[] backing = (byte[])modified.Clone();
        var mm = new PinnedSiteMM(backing);
        Assert.False(UT.PatchSyscallSite(mm, 0x402000, 39, UT.JumpCode(0x60050)));
        Assert.Equal(modified, backing);
    }

    [Fact]
    public void UnpatchSyscallSiteRestoresOriginalCodeAndPropagatesPinError()
    {
        byte[] patched = UT.JumpCode(0x600a0);
        byte[] frameA = patched[..4], frameB = patched[4..];
        var mm = new PinnedSiteMM(frameA, frameB);
        byte[] want = UT.OrigSyscallCode(1);
        UT.UnpatchSyscallSite(mm, 0x403ffc, 0x600a0, want);
        Assert.Equal(1, mm.Pins);
        Assert.Equal(want, (byte[])[.. frameA, .. frameB]);

        byte[] reused = UT.JumpCode(0x60140);
        byte[] reusedBacking = (byte[])reused.Clone();
        UT.UnpatchSyscallSite(new PinnedSiteMM(reusedBacking), 0x403ffc, 0x600a0, want);
        Assert.Equal(reused, reusedBacking);

        var errPin = new InvalidOperationException("unmapped page");
        var failMM = new PinnedSiteMM { PinErr = errPin };
        Assert.Same(errPin, Assert.Throws<InvalidOperationException>(() => UT.UnpatchSyscallSite(failMM, 0x403ffc, 0x600a0, want)));
    }

    [Fact]
    public void IsPatchedWithAcceptsAnInterruptedPatch()
    {
        byte[] code = UT.JumpCode(0x60050);
        code[0] = UT.MovInstOpcode;
        Assert.True(UT.IsPatchedWith(code, 0x60050));
        Assert.False(UT.IsPatchedWith(code, 0x60051));
        code[0] = 0x90;
        Assert.False(UT.IsPatchedWith(code, 0x60050));
    }

    [Fact]
    public void TrapLayout()
    {
        byte[] trap = UT.BuildTrap(0x60050, 0x401234, 39);
        Assert.Equal(UT.TrapSize - 10, trap.Length);
        Assert.Equal(0x60058UL, BitConverter.ToUInt64(trap, 0));
        Assert.Equal(0x401234UL, BitConverter.ToUInt64(trap, UT.TrapRetAddrOffset));
        Assert.Equal(39u, BitConverter.ToUInt32(trap, UT.TrapSysnoOffset));
        // The gs offsets are those of sysmsg.Msg: State 44, AppStack 32,
        // SyshandlerStack 24, RetAddr 8, Syshandler 16.
        Assert.Equal(44u, BitConverter.ToUInt32(trap, 12));
        Assert.Equal(2u, BitConverter.ToUInt32(trap, 16));
        Assert.Equal(32u, BitConverter.ToUInt32(trap, 25));
        Assert.Equal(24u, BitConverter.ToUInt32(trap, 34));
        Assert.Equal(8u, BitConverter.ToUInt32(trap, 53));
        Assert.Equal(16u, BitConverter.ToUInt32(trap, 66));
        Assert.Equal(0x60000UL + (80UL * 3), UT.TrapAddr(0x60000, 3));
    }
}
