// Port of the pure parts of pkg/sentry/platform/systrap/usertrap:
// usertrap.go, the encodings and constants of usertrap_amd64.go, the
// trampoline bytes of addTrapLocked in usertrap_amd64_unsafe.go, and
// rewrite_xplat_amd64.go over plain byte blocks. UsertrapState
// (Linux/UsertrapState.cs) ports the State over kernel tasks.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Sentry.Platform.Systrap.Sysmsg;
using ThreadState = Gvx.Sentry.Platform.Systrap.Sysmsg.ThreadState;

namespace Gvx.Sentry.Platform.Systrap.Usertrap;

/// <summary>The pinned frames that back a patch site, in address order (Go: safemem.BlockSeq of WithPinnedMappings).</summary>
public interface IPinnedSite
{
    /// <summary>
    /// Runs f with the blocks that back [addr, addr+length) while unmap and
    /// remap calls wait (Go: memoryManager.WithPinnedMappings).
    /// </summary>
    void WithPinnedMappings(ulong addr, int length, Action<IReadOnlyList<Memory<byte>>> f);
}

/// <summary>Package-level values of usertrap (Go: package usertrap).</summary>
public static class Usertrap
{
    /// <summary>The message of ErrFaultRestart.</summary>
    public const string ErrFaultRestart = "need to restart stub thread";

    /// <summary>The message of ErrFaultSyscall.</summary>
    public const string ErrFaultSyscall = "need to handle as syscall";

    /// <summary>The maximum number of traps in the trap table.</summary>
    public const int TrapNR = 256;

    /// <summary>The size of one trap.</summary>
    public const int TrapSize = 80;

    /// <summary>The offset of the return address in a trap.</summary>
    public const int TrapRetAddrOffset = 40;

    /// <summary>The offset of the syscall number in a trap.</summary>
    public const int TrapSysnoOffset = 58;

    /// <summary>The length of "jmp *addr".</summary>
    public const int JmpInstLen = 7;

    /// <summary>The length of the opcode part of "jmp *addr".</summary>
    public const int JmpInstOpcodeLen = 3;

    /// <summary>The first byte of "mov sysno, %eax".</summary>
    public const byte MovInstOpcode = 0xb8;

    /// <summary>The one-byte invalid instruction.</summary>
    public const byte FaultInst = 0x6;

    /// <summary>The offset of the syscall instruction in a patch site.</summary>
    public const int FaultInstOffset = 5;

    /// <summary>The range where a trap table can be placed (Go: trapTableAddrRange).</summary>
    public static readonly AddrRange TrapTableAddrRange = new(new Addr(0x60000), new Addr(0x70000));

    /// <summary>The size of the trap table.</summary>
    public const ulong TrapTableSize = TrapNR * TrapSize;

    /// <summary>The name of the trap table VMA.</summary>
    public const string TableVMAName = "[usertrap]";

    /// <summary>"jmp *addr" with a zero address (Go: jmpInst).</summary>
    public static ReadOnlySpan<byte> JmpInst => [0xff, 0x24, 0x25, 0, 0, 0, 0];

    /// <summary>The maximum size of a trap table on arm64 (Go: TrapTableSize).</summary>
    public static ulong TrapTableSizeArm64() => TrapNR * TrapSize;

    /// <summary>The address of trap number trap in a table at tableAddr (Go: trapAddr).</summary>
    public static ulong TrapAddr(ulong tableAddr, uint trap) => tableAddr + ((ulong)TrapSize * trap);

    /// <summary>
    /// The "mov sysno, %eax; syscall" instructions that a patch replaces and
    /// an unpatch restores (Go: origSyscallCode).
    /// </summary>
    public static byte[] OrigSyscallCode(uint sysno)
    {
        var code = new byte[JmpInstLen];
        code[0] = MovInstOpcode;
        BinaryPrimitives.WriteUInt32LittleEndian(code.AsSpan(1), sysno);
        code[5] = 0x0f;
        code[6] = 0x05;
        return code;
    }

    /// <summary>The "jmp *trapAddr" that replaces a syscall.</summary>
    public static byte[] JumpCode(uint trapAddr)
    {
        var code = new byte[JmpInstLen];
        JmpInst[..JmpInstOpcodeLen].CopyTo(code);
        BinaryPrimitives.WriteUInt32LittleEndian(code.AsSpan(JmpInstOpcodeLen), trapAddr);
        return code;
    }

    /// <summary>
    /// Reports whether code is a syscall patched to jump to trapAddr (Go:
    /// isPatchedWith). The first byte can still be the mov opcode of an
    /// interrupted patch.
    /// </summary>
    public static bool IsPatchedWith(ReadOnlySpan<byte> code, ulong trapAddr)
    {
        if (code[0] != JmpInst[0] && code[0] != MovInstOpcode)
        {
            return false;
        }
        for (int i = 1; i < JmpInstOpcodeLen; i++)
        {
            if (code[i] != JmpInst[i])
            {
                return false;
            }
        }
        return BinaryPrimitives.ReadUInt32LittleEndian(code[JmpInstOpcodeLen..]) == (uint)trapAddr;
    }

    /// <summary>
    /// The trampoline of a trap at trapAddr for a syscall at ip-7 (Go: the
    /// trap bytes of addTrapLocked). It locks the sysmsg, switches to the
    /// syshandler stack, stores the return address, and jumps to the
    /// syshandler.
    /// </summary>
    public static byte[] BuildTrap(ulong trapAddr, ulong ip, uint sysno)
    {
        byte[] trap =
        [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            /*08*/ 0x65, 0xc7, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov $X, %gs:OFFSET
            /*20*/ 0x65, 0x48, 0x89, 0x24, 0x25, 0x20, 0x00, 0x00, 0x00, // mov %rsp,%gs:0x20
            /*29*/ 0x65, 0x48, 0x8b, 0x24, 0x25, 0x18, 0x00, 0x00, 0x00, // mov %gs:0x18,%rsp
            /*38*/ 0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs $ret_addr, %rax
            /*48*/ 0x65, 0x48, 0x89, 0x04, 0x25, 0x08, 0x00, 0x00, 0x00, // mov %rax,%gs:0x8
            /*57*/ 0xb8, 0x00, 0x00, 0x00, 0x00, // mov sysno,%eax
            /*62*/ 0x65, 0xff, 0x24, 0x25, 0x10, 0x00, 0x00, 0x00, // jmpq *%gs:0x10
        ];
        Span<byte> t = trap;
        BinaryPrimitives.WriteUInt64LittleEndian(t[40..], ip);
        BinaryPrimitives.WriteUInt32LittleEndian(t[58..], sysno);
        BinaryPrimitives.WriteUInt64LittleEndian(t, trapAddr + 8);
        BinaryPrimitives.WriteUInt32LittleEndian(t[12..], (uint)Marshal.OffsetOf<Msg>(nameof(Msg.State)));
        BinaryPrimitives.WriteUInt32LittleEndian(t[16..], (uint)ThreadState.Prep);
        BinaryPrimitives.WriteUInt32LittleEndian(t[25..], (uint)Marshal.OffsetOf<Msg>(nameof(Msg.AppStack)));
        BinaryPrimitives.WriteUInt32LittleEndian(t[34..], (uint)Marshal.OffsetOf<Msg>(nameof(Msg.SyshandlerStack)));
        BinaryPrimitives.WriteUInt32LittleEndian(t[53..], (uint)Marshal.OffsetOf<Msg>(nameof(Msg.RetAddr)));
        BinaryPrimitives.WriteUInt32LittleEndian(t[66..], (uint)Marshal.OffsetOf<Msg>(nameof(Msg.Syshandler)));
        return trap;
    }

    /// <summary>
    /// Writes each step in order to the frames that back addr in one pinned
    /// pass (Go: rewriteSite). When allow is set, it checks the current bytes
    /// first and returns false without writing when allow refuses them.
    /// </summary>
    public static bool RewriteSite(IPinnedSite mm, ulong addr, Func<byte[], bool>? allow, params (int Off, byte[] Data)[] writes)
    {
        bool matched = true;
        mm.WithPinnedMappings(addr, JmpInstLen, blocks =>
        {
            if (allow is not null)
            {
                var current = new byte[JmpInstLen];
                CopyFrom(blocks, 0, current);
                if (!allow(current))
                {
                    matched = false;
                    return;
                }
            }
            foreach (var (off, data) in writes)
            {
                CopyTo(blocks, off, data);
            }
        });
        return matched;
    }

    // CopyFrom reads dst.Length bytes at offset off of the block sequence.
    private static void CopyFrom(IReadOnlyList<Memory<byte>> blocks, int off, Span<byte> dst)
    {
        foreach (Memory<byte> b in blocks)
        {
            if (dst.Length == 0)
            {
                return;
            }
            if (off >= b.Length)
            {
                off -= b.Length;
                continue;
            }
            int n = Math.Min(b.Length - off, dst.Length);
            b.Span.Slice(off, n).CopyTo(dst);
            dst = dst[n..];
            off = 0;
        }
    }

    // CopyTo writes src at offset off of the block sequence.
    private static void CopyTo(IReadOnlyList<Memory<byte>> blocks, int off, ReadOnlySpan<byte> src)
    {
        foreach (Memory<byte> b in blocks)
        {
            if (src.Length == 0)
            {
                return;
            }
            if (off >= b.Length)
            {
                off -= b.Length;
                continue;
            }
            int n = Math.Min(b.Length - off, src.Length);
            src[..n].CopyTo(b.Span[off..]);
            src = src[n..];
            off = 0;
        }
    }

    /// <summary>
    /// Writes newCode over a verified syscall sequence at patchAddr: 0x06 at
    /// the syscall, then bytes 1 to 6, then byte 0 (Go: patchSyscallSite).
    /// </summary>
    public static bool PatchSyscallSite(IPinnedSite mm, ulong patchAddr, ulong sysno, byte[] newCode)
    {
        byte[] prev = OrigSyscallCode((uint)sysno);
        return RewriteSite(mm, patchAddr, cur => cur.AsSpan().SequenceEqual(prev),
            (FaultInstOffset, [FaultInst]),
            (1, newCode[1..]),
            (0, newCode[..1]));
    }

    /// <summary>
    /// Restores origCode at patchAddr when the bytes still jump to trapAddr:
    /// 0x06 at offset 0, then bytes 1 to 6, then byte 0 (Go: unpatchSyscallSite).
    /// </summary>
    public static void UnpatchSyscallSite(IPinnedSite mm, ulong patchAddr, ulong trapAddr, byte[] origCode) =>
        RewriteSite(mm, patchAddr, cur => IsPatchedWith(cur, trapAddr),
            (0, [FaultInst]),
            (1, origCode[1..]),
            (0, origCode[..1]));
}
