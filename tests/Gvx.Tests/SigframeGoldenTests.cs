// Checks Gvx.Sigframe against tests/golden/sigframe (oracle/golden_sigframe.go):
// the frame layout that pkg/sigframe builds on amd64.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using SignalContext64 = Gvx.Sentry.Arch.Amd64.SignalContext64;
using UContext64 = Gvx.Sentry.Arch.Amd64.UContext64;
using SigframePkg = Gvx.Sigframe.Sigframe;

namespace Gvx.Tests;

public sealed class SigframeGoldenTests
{
    private static Dictionary<string, ulong> Layout() =>
        Golden.Lines("sigframe", "layout.txt").Select(l => l.Split(' ')).ToDictionary(f => f[1], f => ulong.Parse(f[2]));

    [Fact]
    public void LayoutMatchesGo()
    {
        Dictionary<string, ulong> l = Layout();
        Assert.Equal(l["size"], (ulong)Marshal.SizeOf<UContext64>());
        Assert.Equal(l["ctxoffset"], SigframePkg.CtxOffset);
        Assert.True(l["minstack"] == SigframePkg.MinStackSize);
        Assert.Equal(l["stack"], (ulong)Marshal.OffsetOf<UContext64>(nameof(UContext64.Stack)));
        Assert.Equal(l["sigset"], (ulong)Marshal.OffsetOf<UContext64>(nameof(UContext64.Sigset)));
        ulong mc = (ulong)Marshal.OffsetOf<UContext64>(nameof(UContext64.MContext));
        Assert.Equal(l["rax"], mc + (ulong)Marshal.OffsetOf<SignalContext64>(nameof(SignalContext64.Rax)));
        Assert.Equal(l["fpstate"], mc + (ulong)Marshal.OffsetOf<SignalContext64>(nameof(SignalContext64.Fpstate)));
    }

    [Fact]
    public void FrameAddressAndContents()
    {
        ulong off = Layout()["ctxoffset"];
        var small = new SignalStack { Addr = 0x10000, Size = off + 4095 };
        Assert.Equal(Errno.ENOMEM, SigframePkg.FrameAddress(small, out _));
        var ok = new SignalStack { Addr = 0x10000, Size = off + 4096, Flags = 2 };
        Assert.Equal(Errno.NOERRNO, SigframePkg.FrameAddress(ok, out ulong frame));
        Assert.Equal(0x10000 + 4096UL, frame);
        var uc = default(UContext64);
        uc.MContext.Fpstate = 0xdead;
        uc.MContext.Rbx = 7;
        var mask = new SignalSet(0x123);
        SigframePkg.BuildFrame(ref uc, ok, mask, 99);
        Assert.Equal(99UL, uc.MContext.Rax);
        Assert.Equal(0UL, uc.MContext.Fpstate);
        Assert.Equal(7UL, uc.MContext.Rbx);
        Assert.Equal(ok.Size, uc.Stack.Size);
        Assert.Equal(ok.Flags, uc.Stack.Flags);
        Assert.Equal(mask, uc.Sigset);
        Assert.Throws<PlatformNotSupportedException>(() => SigframePkg.CallWithSignalFrame(ok, 0, mask, 0));
    }
}
