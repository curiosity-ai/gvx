// Port of pkg/sigframe/sigframe.go and sigframe_amd64_unsafe.go: building a
// signal frame on an alternate signal stack.
//
// Go's CallWithSignalFrame blocks signals, builds a UContext64 at the top of
// the signal stack, and then switches to that stack in assembly
// (sigframe_amd64.s) to run a handler that may rt_sigreturn through the
// frame. The stack switch and Sigreturn have no managed form; the port
// keeps the frame layout and construction, which callers use to prepare a
// frame for a host-side trampoline. See docs/port/divergences.md.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using UContext64 = Gvx.Sentry.Arch.Amd64.UContext64;

namespace Gvx.Sigframe;

/// <summary>Signal frame helpers (Go: package sigframe, amd64).</summary>
public static class Sigframe
{
    /// <summary>The smallest stack left below the frame: one page.</summary>
    public const ulong MinStackSize = 4096;

    /// <summary>The frame size rounded up to 8 bytes (Go: ctxOffset).</summary>
    public static readonly ulong CtxOffset = ((ulong)Marshal.SizeOf<UContext64>() + 7) & ~7UL;

    /// <summary>
    /// Returns the address of the frame at the top of signalStack, or ENOMEM
    /// when the stack cannot hold the frame plus a page (Go:
    /// CallWithSignalFrame's layout).
    /// </summary>
    public static Errno FrameAddress(in SignalStack signalStack, out ulong frame)
    {
        frame = 0;
        if (CtxOffset + MinStackSize > signalStack.Size)
        {
            return Errno.ENOMEM;
        }
        frame = signalStack.Addr + signalStack.Size - CtxOffset;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Fills the fields of the frame that CallWithSignalFrame sets: the
    /// saved RAX, the signal stack, the old signal mask, and a null FP state.
    /// Other fields keep their contents, as in Go.
    /// </summary>
    public static void BuildFrame(ref UContext64 frame, in SignalStack signalStack, SignalSet oldMask, ulong rax)
    {
        frame.MContext.Rax = rax;
        frame.Stack = signalStack;
        frame.Sigset = oldMask;
        frame.MContext.Fpstate = 0;
    }

    /// <summary>
    /// Runs a handler on a signal frame (Go: CallWithSignalFrame). The port
    /// cannot switch stacks from managed code; it throws.
    /// </summary>
    public static Errno CallWithSignalFrame(in SignalStack signalStack, nint handlerAddr, in SignalSet sigmask, ulong rax) =>
        throw new PlatformNotSupportedException("sigframe: switching to a signal stack needs assembly that the port does not have");
}
