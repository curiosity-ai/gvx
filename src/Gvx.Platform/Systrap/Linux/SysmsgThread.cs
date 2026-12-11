// Port of pkg/sentry/platform/systrap: sysmsg_thread.go and
// sysmsg_thread_unsafe.go. A sysmsg thread is an untraced stub thread that
// runs guest code and talks to the Sentry through the sysmsg protocol.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using LinuxAbi = Gvx.Abi.Linux;
using Msg = Gvx.Sentry.Platform.Systrap.Sysmsg.Msg;
using SysmsgPkg = Gvx.Sentry.Platform.Systrap.Sysmsg.Sysmsg;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>A sysmsg stub thread (Go: sysmsgThread).</summary>
internal sealed class SysmsgThread
{
    /// <summary>The subprocess of the thread.</summary>
    public readonly Subprocess Subproc;

    /// <summary>The thread.</summary>
    public readonly StubThread Thread;

    /// <summary>The sysmsg stack in the memory file.</summary>
    public readonly FileRange StackRange;

    /// <summary>The Sentry address of the shared Msg.</summary>
    public nint MsgAddr;

    public SysmsgThread(Subprocess subproc, StubThread thread, FileRange stackRange)
    {
        Subproc = subproc;
        Thread = thread;
        StackRange = stackRange;
    }

    /// <summary>The shared Msg (Go: msg).</summary>
    public ref Msg Msg => ref HostMemory.Ref<Msg>(MsgAddr);

    /// <summary>The address of the per-thread memory in the stub (Go: sysmsgPerThreadMemAddr).</summary>
    public ulong SysmsgPerThreadMemAddr() => LinuxStub.SysmsgStack + (SysmsgPkg.PerThreadMemSize * Thread.SysmsgStackID);

    /// <summary>Maps the sysmsg stack into the stub (Go: mapStack).</summary>
    public Errno MapStack(ulong addr, bool readOnly)
    {
        ulong prot = LinuxAbi.PROT_READ;
        if (!readOnly)
        {
            prot |= LinuxAbi.PROT_WRITE;
        }
        return Thread.SyscallIgnoreInterrupt(in Thread.InitRegs, Nr.Mmap,
            [addr, StackRange.Length(), prot, (ulong)(LinuxAbi.MAP_SHARED | LinuxAbi.MAP_FIXED), (ulong)Subproc.MemoryFile.FD(), StackRange.Start], out _);
    }

    /// <summary>Maps a private stack into the stub (Go: mapPrivateStack).</summary>
    public Errno MapPrivateStack(ulong addr, ulong size) =>
        Thread.SyscallIgnoreInterrupt(in Thread.InitRegs, Nr.Mmap,
            [addr, size, LinuxAbi.PROT_READ | LinuxAbi.PROT_WRITE, (ulong)(LinuxAbi.MAP_PRIVATE | LinuxAbi.MAP_ANONYMOUS | LinuxAbi.MAP_FIXED), 0, 0], out _);

    /// <summary>
    /// Maps the private stack of the thread, aligned to host pages (Go:
    /// mapHostPrivateStack of subblock_xplat.go).
    /// </summary>
    public Errno MapHostPrivateStack(ulong addr, ulong size)
    {
        ulong start = addr & ~(LinuxStub.HostPageSize - 1);
        ulong end = (addr + size + LinuxStub.HostPageSize - 1) & ~(LinuxStub.HostPageSize - 1);
        return MapPrivateStack(start, end - start);
    }

    /// <summary>Unmaps the stack from the Sentry (Go: unmapStackFromSentry).</summary>
    public void UnmapStackFromSentry()
    {
        long r = Posix.RawSyscall6(Nr.Munmap, SysmsgPkg.MsgToStackAddr((ulong)MsgAddr), SysmsgPkg.PerThreadSharedStackSize, 0, 0, 0, 0);
        if (r != 0)
        {
            throw new InvalidOperationException("failed to unmap: " + HostErrno.FromResult(r).Message());
        }
    }

    /// <summary>Points the thread at its Msg (Go: setMsg).</summary>
    public void SetMsg(ulong addr) => MsgAddr = (nint)addr;

    /// <summary>Sets the signal stack of the thread (Go: init).</summary>
    public Errno Init(nint sentryAddr, ulong guestAddr)
    {
        // The stack is read-only in the stub, so other stub threads cannot
        // change the sigaltstack argument.
        ref SignalStack alt = ref HostMemory.Ref<SignalStack>(sentryAddr);
        alt = default;
        alt.Addr = guestAddr;
        alt.Size = SysmsgPkg.MsgOffsetFromSharedStack;
        Errno e = Thread.SyscallIgnoreInterrupt(in Thread.InitRegs, Nr.Sigaltstack, [guestAddr, 0, 0, 0, 0, 0], out _);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"sigaltstack: {SystrapErr.Text(e)}");
        }
        return e;
    }
}
