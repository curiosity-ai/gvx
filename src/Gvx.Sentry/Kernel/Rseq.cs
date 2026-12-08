// Port of pkg/sentry/kernel/rseq.go: restartable sequences, both the
// upstream rseq(2) interface and the older interface of
// https://lwn.net/Articles/650333/ ("old rseq").

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Usermem;

namespace Gvx.Sentry.Kernel;

/// <summary>An old rseq critical region (Go: OldRSeqCriticalRegion).</summary>
public sealed partial record class OldRSeqCriticalRegion
{
    /// <summary>
    /// When a task of the group is preempted, or enters a signal handler,
    /// with its instruction pointer in CriticalSection, the pointer moves to
    /// Restart, and r10 (amd64) receives the former pointer.
    /// </summary>
    public AddrRange CriticalSection { get; init; }

    /// <summary>The restart address.</summary>
    public Addr Restart { get; init; }

    internal static readonly OldRSeqCriticalRegion Empty = new();
}

public sealed partial class ThreadGroup
{
    // The group's old rseq critical region (Go: oldRSeqCritical).
    internal OldRSeqCriticalRegion OldRSeqCritical = OldRSeqCriticalRegion.Empty;
}

public sealed partial class Task
{
    // The userspace rseq structure and its signature; exclusive to the task
    // goroutine (Go: rseqAddr, rseqSignature).
    internal Addr RseqAddr;
    internal uint RseqSignature;

    // The userspace old rseq CPU variable (Go: oldRSeqCPUAddr).
    internal Addr OldRSeqCPUAddr;

    // Set when the platform preempted the task's CPU (Go: rseqPreempted).
    internal bool RseqPreempted;

    /// <summary>Whether t supports restartable sequences (Go: RSeqAvailable).</summary>
    public bool RSeqAvailable() => K.Platform.HasCPUNumbers() && K.Platform.DetectsCPUPreemption();

    /// <summary>Registers addr as the thread's rseq structure (Go: SetRSeq). Runs on the task goroutine.</summary>
    public Errno SetRSeq(Addr addr, uint length, uint signature)
    {
        if (RseqAddr.Value != 0)
        {
            if (RseqAddr != addr || RseqSignature != signature)
            {
                return Errno.EINVAL;
            }
            return Errno.EBUSY;
        }
        // rseq must be aligned and correctly sized.
        if ((addr.Value & (Linux.AlignOfRSeq - 1)) != 0 || length != Linux.SizeOfRSeq)
        {
            return Errno.EINVAL;
        }
        if (!MemoryManager()!.CheckIORange(addr, Linux.SizeOfRSeq, out _))
        {
            return Errno.EFAULT;
        }
        RseqAddr = addr;
        RseqSignature = signature;
        // Initialize the CPU ID, as Linux does on return to userspace.
        if (RseqUpdateCPU() != Errno.NOERRNO)
        {
            RseqAddr = default;
            RseqSignature = 0;
            ForceSegv();
            return Errno.EFAULT;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Unregisters addr as the thread's rseq structure (Go: ClearRSeq). Runs on the task goroutine.</summary>
    public Errno ClearRSeq(Addr addr, uint length, uint signature)
    {
        if (RseqAddr.Value == 0 || RseqAddr != addr || length != Linux.SizeOfRSeq)
        {
            return Errno.EINVAL;
        }
        if (RseqSignature != signature)
        {
            return Errno.EPERM;
        }
        var err = RseqClearCPU();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        RseqAddr = default;
        RseqSignature = 0;
        if (OldRSeqCPUAddr.Value == 0)
        {
            RseqCPU = -1;
        }
        return Errno.NOERRNO;
    }

    /// <summary>The group's old rseq critical region (Go: OldRSeqCriticalRegion).</summary>
    public OldRSeqCriticalRegion OldRSeqCriticalRegion() => Volatile.Read(ref Tg.OldRSeqCritical);

    /// <summary>Replaces the group's old rseq critical region (Go: SetOldRSeqCriticalRegion).</summary>
    public Errno SetOldRSeqCriticalRegion(OldRSeqCriticalRegion r)
    {
        // More lenient than Linux, which requires a non-empty section and a
        // restart outside it even when the section is disabled.
        if (r.CriticalSection.Start.Value == 0)
        {
            Volatile.Write(ref Tg.OldRSeqCritical, r with { CriticalSection = default, Restart = default });
            return Errno.NOERRNO;
        }
        if (r.CriticalSection.Start >= r.CriticalSection.End || r.CriticalSection.Contains(r.Restart))
        {
            return Errno.EINVAL;
        }
        Volatile.Write(ref Tg.OldRSeqCritical, r);
        return Errno.NOERRNO;
    }

    /// <summary>The address old rseq keeps updated with the CPU number (Go: OldRSeqCPUAddr).</summary>
    public Addr GetOldRSeqCPUAddr() => OldRSeqCPUAddr;

    /// <summary>Replaces the old rseq CPU address (Go: SetOldRSeqCPUAddr). Runs on the task goroutine.</summary>
    public Errno SetOldRSeqCPUAddr(Addr addr)
    {
        OldRSeqCPUAddr = addr;
        // Check that addr is writable. A bad rseq address fails here too.
        if (RseqUpdateCPU() != Errno.NOERRNO)
        {
            OldRSeqCPUAddr = default;
            return Errno.EINVAL; // EINVAL, not EFAULT, as Go does.
        }
        return Errno.NOERRNO;
    }

    private void ForceSegv()
    {
        ForceSignal(new Signal(Linux.SIGSEGV), false);
        SendSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGSEGV)));
    }

    private Errno RseqUpdateCPU()
    {
        if (RseqAddr.Value == 0 && OldRSeqCPUAddr.Value == 0)
        {
            RseqCPU = -1;
            return Errno.NOERRNO;
        }
        RseqCPU = CPU();
        // Update both, even if one fails.
        var rerr = RseqCopyOutCPU();
        var oerr = OldRSeqCopyOutCPU();
        return rerr != Errno.NOERRNO ? rerr : oerr;
    }

    internal Errno OldRSeqCopyOutCPU()
    {
        if (OldRSeqCPUAddr.Value == 0)
        {
            return Errno.NOERRNO;
        }
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, (uint)RseqCPU);
        return CopyOutBytes(OldRSeqCPUAddr, buf, out _);
    }

    internal Errno RseqCopyOutCPU()
    {
        if (RseqAddr.Value == 0)
        {
            return Errno.NOERRNO;
        }
        // CPUIDStart and CPUID are the first two fields of linux.RSeq. The
        // write is not atomic, but userspace reads each with one instruction.
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, (uint)RseqCPU);
        BinaryPrimitives.WriteUInt32LittleEndian(buf[4..], (uint)RseqCPU);
        return CopyOutBytes(RseqAddr, buf, out _);
    }

    private Errno RseqClearCPU()
    {
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(buf[4..], Linux.RSEQ_CPU_ID_UNINITIALIZED);
        return CopyOutBytes(RseqAddr, buf, out _);
    }

    // Aborts an rseq critical section that contains the instruction pointer
    // (Go: rseqAddrInterrupt; kernel/rseq.c:rseq_ip_fixup).
    private void RseqAddrInterrupt()
    {
        if (RseqAddr.Value == 0)
        {
            return;
        }
        var critAddrAddr = RseqAddr.AddLength(Linux.OffsetOfRSeqCriticalSection, out bool ok);
        if (!ok)
        {
            throw new InvalidOperationException($"t.rseqAddr ({RseqAddr}) not large enough");
        }
        if (Arch().Width() != 8)
        {
            // Only 64-bit rseq is supported.
            ForceSegv();
            return;
        }
        Span<byte> buf = stackalloc byte[8];
        if (CopyInBytes(critAddrAddr, buf, out _) != Errno.NOERRNO)
        {
            ForceSegv();
            return;
        }
        var critAddr = new Addr(BinaryPrimitives.ReadUInt64LittleEndian(buf));
        if (critAddr.Value == 0)
        {
            return;
        }
        RSeqCriticalSection cs = default;
        if (CopyInBytes(critAddr, MemoryMarshal.AsBytes(new Span<RSeqCriticalSection>(ref cs)), out _) != Errno.NOERRNO || cs.Version != 0)
        {
            ForceSegv();
            return;
        }
        var critRange = new Addr(cs.Start).ToRange(cs.PostCommitOffset, out ok);
        if (!ok)
        {
            ForceSegv();
            return;
        }
        var abort = new Addr(cs.Abort);
        if (critRange.Contains(abort))
        {
            ForceSegv();
            return;
        }
        // Verify the signature that precedes the abort address.
        var sigAddr = new Addr(abort.Value - Linux.SizeOfRSeqSignature);
        Span<byte> sigBuf = stackalloc byte[Linux.SizeOfRSeqSignature];
        if (CopyInBytes(sigAddr, sigBuf, out _) != Errno.NOERRNO ||
            BinaryPrimitives.ReadUInt32LittleEndian(sigBuf) != RseqSignature)
        {
            ForceSegv();
            return;
        }
        // No rseq flags are supported, so a restart always clears the
        // critical section address.
        if (MemoryManager()!.ZeroOut(this, critAddrAddr, (long)Arch().Width(), default(IOOpts), out _) != Errno.NOERRNO)
        {
            ForceSegv();
            return;
        }
        if (!critRange.Contains(new Addr(Arch().IP())))
        {
            return;
        }
        Arch().SetIP(cs.Abort);
    }

    private void OldRSeqInterrupt()
    {
        var r = Volatile.Read(ref Tg.OldRSeqCritical);
        ulong ip = Arch().IP();
        if (r.CriticalSection.Contains(new Addr(ip)))
        {
            Arch().SetIP(r.Restart.Value);
            Arch().SetOldRSeqInterruptedIP(ip);
        }
    }

    // Interrupts restartable sequences (Go: rseqInterrupt). Runs on the task goroutine.
    internal void RseqInterrupt()
    {
        RseqAddrInterrupt();
        OldRSeqInterrupt();
    }

    // Applies restartable sequences after a CPU preemption (from Go's
    // runApp.execute). Returns false when a signal must be delivered first.
    internal bool RseqApplyPreempted()
    {
        if (!RseqPreempted)
        {
            return true;
        }
        RseqPreempted = false;
        if (RseqAddr.Value != 0 || OldRSeqCPUAddr.Value != 0)
        {
            RseqCPU = CPU();
            if (RseqCopyOutCPU() != Errno.NOERRNO || OldRSeqCopyOutCPU() != Errno.NOERRNO)
            {
                ForceSegv();
                return false;
            }
        }
        RseqInterrupt();
        return true;
    }
}
