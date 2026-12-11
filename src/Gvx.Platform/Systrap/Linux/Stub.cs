// Port of pkg/sentry/platform/systrap: stub_unsafe.go (stubInit and the
// seccomp rule copy), hostpage_xplat.go, stub_defs.go, the address space
// globals of subprocess.go and systrap.go, sysmsgSigactions of
// sysmsg_thread_unsafe.go, cputicks of lib_amd64.s, and cputicks, getCNTFRQ,
// and initStubArchGlobals of the arm64 files (lib_arm64.s, systrap_arm64.go).
//
// The engine runs on linux/amd64 and linux/arm64 hosts. Go runs initStubProcess from its own
// text segment; the port copies the bytes of LinuxStubCode, which the tests
// compare with Go's assembler output.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Platform.Systrap.Sysmsg;
using LinuxAbi = Gvx.Abi.Linux;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using StubfilterPkg = Gvx.Sentry.Platform.Systrap.Stubfilter.Stubfilter;
using SysmsgPkg = Gvx.Sentry.Platform.Systrap.Sysmsg.Sysmsg;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>Host system call numbers of linux/amd64 that the engine uses.</summary>
internal static class NrAmd64
{
    public const long Read = 0;
    public const long Mmap = 9;
    public const long Mprotect = 10;
    public const long Munmap = 11;
    public const long RtSigaction = 13;
    public const long RtSigprocmask = 14;
    public const long Ioctl = 16;
    public const long SchedYield = 24;
    public const long Nanosleep = 35;
    public const long Getpid = 39;
    public const long Clone = 56;
    public const long Exit = 60;
    public const long Wait4 = 61;
    public const long Kill = 62;
    public const long Ptrace = 101;
    public const long Getppid = 110;
    public const long Setsid = 112;
    public const long Sigaltstack = 131;
    public const long Getpriority = 140;
    public const long Setpriority = 141;
    public const long Prctl = 157;
    public const long ArchPrctl = 158;
    public const long Gettid = 186;
    public const long Futex = 202;
    public const long ExitGroup = 231;
    public const long Tgkill = 234;
    public const long Waitid = 247;
    public const long RtTgsigqueueinfo = 297;
    public const long Seccomp = 317;
    public const long Rseq = 334;
    public const long Mseal = 462;
}

/// <summary>A system call number of the host; it converts to both integer types that host calls take.</summary>
internal readonly record struct HostSysno(long Value)
{
    public static implicit operator HostSysno(long v) => new(v);

    public static implicit operator long(HostSysno n) => n.Value;

    public static implicit operator ulong(HostSysno n) => (ulong)n.Value;
}

/// <summary>Host system call numbers of the host architecture that the engine uses.</summary>
internal static class Nr
{
    public static readonly HostSysno Read = LinuxArch.IsArm64 ? NrArm64.Read : NrAmd64.Read;
    public static readonly HostSysno Mmap = LinuxArch.IsArm64 ? NrArm64.Mmap : NrAmd64.Mmap;
    public static readonly HostSysno Mprotect = LinuxArch.IsArm64 ? NrArm64.Mprotect : NrAmd64.Mprotect;
    public static readonly HostSysno Munmap = LinuxArch.IsArm64 ? NrArm64.Munmap : NrAmd64.Munmap;
    public static readonly HostSysno RtSigaction = LinuxArch.IsArm64 ? NrArm64.RtSigaction : NrAmd64.RtSigaction;
    public static readonly HostSysno RtSigprocmask = LinuxArch.IsArm64 ? NrArm64.RtSigprocmask : NrAmd64.RtSigprocmask;
    public static readonly HostSysno Ioctl = LinuxArch.IsArm64 ? NrArm64.Ioctl : NrAmd64.Ioctl;
    public static readonly HostSysno SchedYield = LinuxArch.IsArm64 ? NrArm64.SchedYield : NrAmd64.SchedYield;
    // Not on arm64.
    public static readonly HostSysno Nanosleep = LinuxArch.IsArm64 ? -1 : NrAmd64.Nanosleep;
    public static readonly HostSysno Getpid = LinuxArch.IsArm64 ? NrArm64.Getpid : NrAmd64.Getpid;
    public static readonly HostSysno Clone = LinuxArch.IsArm64 ? NrArm64.Clone : NrAmd64.Clone;
    public static readonly HostSysno Exit = LinuxArch.IsArm64 ? NrArm64.Exit : NrAmd64.Exit;
    public static readonly HostSysno Wait4 = LinuxArch.IsArm64 ? NrArm64.Wait4 : NrAmd64.Wait4;
    public static readonly HostSysno Kill = LinuxArch.IsArm64 ? NrArm64.Kill : NrAmd64.Kill;
    public static readonly HostSysno Ptrace = LinuxArch.IsArm64 ? NrArm64.Ptrace : NrAmd64.Ptrace;
    public static readonly HostSysno Getppid = LinuxArch.IsArm64 ? NrArm64.Getppid : NrAmd64.Getppid;
    public static readonly HostSysno Setsid = LinuxArch.IsArm64 ? NrArm64.Setsid : NrAmd64.Setsid;
    public static readonly HostSysno Sigaltstack = LinuxArch.IsArm64 ? NrArm64.Sigaltstack : NrAmd64.Sigaltstack;
    public static readonly HostSysno Getpriority = LinuxArch.IsArm64 ? NrArm64.Getpriority : NrAmd64.Getpriority;
    public static readonly HostSysno Setpriority = LinuxArch.IsArm64 ? NrArm64.Setpriority : NrAmd64.Setpriority;
    public static readonly HostSysno Prctl = LinuxArch.IsArm64 ? NrArm64.Prctl : NrAmd64.Prctl;
    // Not on arm64.
    public static readonly HostSysno ArchPrctl = LinuxArch.IsArm64 ? -1 : NrAmd64.ArchPrctl;
    public static readonly HostSysno Gettid = LinuxArch.IsArm64 ? NrArm64.Gettid : NrAmd64.Gettid;
    public static readonly HostSysno Futex = LinuxArch.IsArm64 ? NrArm64.Futex : NrAmd64.Futex;
    public static readonly HostSysno ExitGroup = LinuxArch.IsArm64 ? NrArm64.ExitGroup : NrAmd64.ExitGroup;
    public static readonly HostSysno Tgkill = LinuxArch.IsArm64 ? NrArm64.Tgkill : NrAmd64.Tgkill;
    public static readonly HostSysno Waitid = LinuxArch.IsArm64 ? NrArm64.Waitid : NrAmd64.Waitid;
    public static readonly HostSysno RtTgsigqueueinfo = LinuxArch.IsArm64 ? NrArm64.RtTgsigqueueinfo : NrAmd64.RtTgsigqueueinfo;
    public static readonly HostSysno Seccomp = LinuxArch.IsArm64 ? NrArm64.Seccomp : NrAmd64.Seccomp;
    public static readonly HostSysno Rseq = LinuxArch.IsArm64 ? NrArm64.Rseq : NrAmd64.Rseq;
    public static readonly HostSysno Mseal = LinuxArch.IsArm64 ? NrArm64.Mseal : NrAmd64.Mseal;
}

/// <summary>The stub memory region and the address space layout (Go: the stub globals).</summary>
internal static class LinuxStub
{
    /// <summary>The value of RBX when a new stub process is created (Go: _NEW_STUB).</summary>
    public const ulong NewStub = 1;

    /// <summary>The value of RBX when the syscall loop runs (Go: _RUN_SYSCALL_LOOP).</summary>
    public const ulong RunSyscallLoop = 5;

    /// <summary>The value of RBX when the seccomp notification loop runs (Go: _RUN_SECCOMP_LOOP).</summary>
    public const ulong RunSeccompLoop = 6;

    private const ulong MapFixedNoReplace = 0x100000;

    /// <summary>The page size of the host kernel (Go: hostPageSize).</summary>
    public static readonly ulong HostPageSize = Math.Max((ulong)Environment.SystemPageSize, 4096UL);

    /// <summary>The offset of the stub message of a syscall thread from its sentry message (Go: syscallStubMessageOff).</summary>
    public static readonly ulong SyscallStubMessageOff = Math.Max(4096UL, HostPageSize);

    /// <summary>The length of the shared memory of a syscall thread (Go: syscallThreadMessageLen).</summary>
    public static readonly ulong SyscallThreadMessageLen = 2 * SyscallStubMessageOff;

    /// <summary>The largest possible user address (Go: maximumUserAddress).</summary>
    public static ulong MaximumUserAddress => Ptrace.TaskSize.Value;

    /// <summary>The maximum offset that randomizes the stub address (Go: maxRandomOffsetOfStubAddress).</summary>
    public static ulong MaxRandomOffsetOfStubAddress => (MaximumUserAddress >> 7) & ~(HostPageSize - 1);

    /// <summary>The largest user address of the guest (Go: maxStubUserAddress).</summary>
    public static ulong MaxStubUserAddress => MaximumUserAddress - MaxRandomOffsetOfStubAddress;

    /// <summary>The link address of the stub; valid after Init (Go: stubStart).</summary>
    public static ulong Start;

    /// <summary>The address of initStubProcess (Go: stubInitProcess).</summary>
    public static ulong InitProcess;

    /// <summary>The per-thread stacks (Go: stubSysmsgStack).</summary>
    public static ulong SysmsgStack;

    /// <summary>The sysmsg code (Go: stubSysmsgStart).</summary>
    public static ulong SysmsgStart;

    /// <summary>The context queue region (Go: stubContextQueueRegion).</summary>
    public static ulong ContextQueueRegion;

    /// <summary>The length of the context queue region.</summary>
    public static ulong ContextQueueRegionLen;

    /// <summary>The thread context region (Go: stubContextRegion).</summary>
    public static ulong ContextRegion;

    /// <summary>The length of the thread context region.</summary>
    public static ulong ContextRegionLen;

    /// <summary>The precompiled rules of the sysmsg threads.</summary>
    public static ulong SysmsgRules;

    /// <summary>The length of the sysmsg thread rules area.</summary>
    public static ulong SysmsgRulesLen;

    /// <summary>The precompiled rules of the syscall threads.</summary>
    public static ulong SyscallRules;

    /// <summary>The length of the syscall thread rules area.</summary>
    public static ulong SyscallRulesLen;

    /// <summary>The spinning thread queue (Go: stubSpinningThreadQueueAddr).</summary>
    public static ulong SpinningThreadQueueAddr;

    /// <summary>The end of the read-only part of the stub region (Go: stubROMapEnd).</summary>
    public static ulong ROMapEnd;

    /// <summary>The first byte past the stub (Go: stubEnd).</summary>
    public static ulong End;

    /// <summary>The page with the fork trampoline and cputicks; Sentry-private.</summary>
    public static nint Trampoline;

    private static nint s_cputicks;
    private static nint s_cntfrq;
    private static nint s_flushICache;

    /// <summary>
    /// Makes [addr, addr+length) visible to instruction fetch through every
    /// mapping of the same memory (Go: flushICache). Does nothing on amd64.
    /// </summary>
    public static void FlushICache(nint addr, ulong length)
    {
        if (s_flushICache != 0)
        {
            NativeCode.CallLeaf2(s_flushICache, (ulong)addr, length);
        }
    }

    /// <summary>The frequency of the counter that Cputicks reads (Go: cputicksFreq).</summary>
    public static ulong CputicksFreq()
    {
        if (!LinuxArch.IsArm64)
        {
            // The nominal TSC frequency (Go: nominalTSCFreq on amd64).
            return 2UL * 1000 * 1000 * 1000;
        }
        MapTrampoline();
        return SystrapArm64.CputicksFreq(NativeCode.CallLeaf(s_cntfrq));
    }

    public static ulong HostPageRoundUp(ulong x) => (x + HostPageSize - 1) & ~(HostPageSize - 1);

    public static ulong HostPageRoundDown(ulong x) => x & ~(HostPageSize - 1);

    /// <summary>Reads the TSC, or the virtual counter on arm64 (Go: cputicks).</summary>
    public static long Cputicks() => NativeCode.CallLeaf(s_cputicks);

    /// <summary>A crypto-random 64-bit value (Go: rand.Uint64).</summary>
    private static ulong RandUint64()
    {
        Span<byte> b = stackalloc byte[8];
        RandomNumberGenerator.Fill(b);
        return BinaryPrimitives.ReadUInt64LittleEndian(b);
    }

    /// <summary>
    /// Returns the regions of [stubAreaStart, stubAreaEnd] that /proc/self/maps
    /// leaves free and that hold at least minLen bytes (Go: parseMaps).
    /// </summary>
    public static List<MapsRegion> ParseMaps(string data, ulong stubAreaStart, ulong stubAreaEnd, ulong minLen)
    {
        var regions = new List<MapsRegion>();
        ulong rstart = stubAreaStart;
        foreach (string line in data.Split('\n'))
        {
            if (line.Length == 0)
            {
                continue;
            }
            string[] fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 1)
            {
                continue;
            }
            string[] addrRange = fields[0].Split('-');
            if (addrRange.Length != 2)
            {
                continue;
            }
            ulong start = ulong.Parse(addrRange[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            ulong end = ulong.Parse(addrRange[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            if (end < rstart)
            {
                continue;
            }
            if (start > stubAreaEnd)
            {
                break;
            }
            if (rstart + minLen < start)
            {
                regions.Add(new MapsRegion(rstart, start));
            }
            rstart = end;
        }
        if (rstart + minLen <= stubAreaEnd)
        {
            regions.Add(new MapsRegion(rstart, stubAreaEnd));
        }
        return regions;
    }

    private static void Mprotect(ulong addr, ulong len, int prot)
    {
        long r = Posix.RawSyscall6(Nr.Mprotect, addr, len, (ulong)prot, 0, 0, 0);
        if (r != 0)
        {
            throw new InvalidOperationException("mprotect failed: " + HostErrno.FromResult(r).Message());
        }
    }

    /// <summary>
    /// Allocates and initializes the stub memory region (Go: stubInit): the
    /// stub code, the sysmsg signal handler, the precompiled seccomp rules,
    /// and room for the per-thread stacks, the context queue, and the thread
    /// contexts. It also maps the Sentry-private trampoline page.
    /// </summary>
    public static void Init(long maxChildThreads, bool disableSyscallPatching, ulong deepSleepTimeout)
    {
        ReadOnlySpan<byte> procStub = LinuxStubCode.InitStubProcess;
        ReadOnlySpan<byte> blob = SysmsgPkg.SighandlerBlob;
        SighandlerOffsets offsets = SysmsgPkg.Offsets;

        // Every region boundary is a host page boundary.
        ulong mapLen = HostPageRoundUp((ulong)procStub.Length);
        ulong sysmsgStart = mapLen;
        mapLen = HostPageRoundUp(mapLen + (ulong)blob.Length);
        ulong execMapEnd = mapLen;

        ulong sysmsgRules = mapLen;
        SysmsgRulesLen = HostPageRoundUp(4096 * 2);
        mapLen += SysmsgRulesLen;
        ulong syscallRules = mapLen;
        SyscallRulesLen = HostPageRoundUp(4096);
        mapLen += SyscallRulesLen;

        ulong roMapEnd = mapLen;
        // A guard page.
        mapLen += HostPageSize;
        ulong sysmsgStack = mapLen;

        // One more stack than threads, because each per-thread stack is
        // aligned to PerThreadMemSize (see sysmsg_addr of sighandler.c).
        mapLen = HostPageRoundUp(mapLen + (SysmsgPkg.PerThreadMemSize * (ulong)(maxChildThreads + 1)));

        ulong contextQueueRegion = mapLen;
        ContextQueueRegionLen = HostPageRoundUp((ulong)Unsafe.SizeOf<ContextQueueData>());
        mapLen += ContextQueueRegionLen;

        ulong spinningQueue = mapLen;
        mapLen += HostPageRoundUp(SysmsgPkg.SpinningQueueMemSize);

        ulong contextRegion = mapLen;
        ContextRegionLen = HostPageRoundUp(SysmsgPkg.AllocatedSizeofThreadContextStruct * (Subprocess.MaxGuestContexts + 1));
        mapLen = HostPageRoundUp(mapLen + ContextRegionLen);

        // Try a few times, in case new mappings appear meanwhile.
        ulong start = 0;
        for (int i = 0; i < 32; i++)
        {
            if (i == 0)
            {
                // Randomize the stub address.
                ulong randomOffset = RandUint64() * 4096;
                ulong maxRandomOffset = MaxRandomOffsetOfStubAddress - mapLen;
                start = HostPageRoundDown(MaxStubUserAddress + (randomOffset % maxRandomOffset));
            }
            else
            {
                List<MapsRegion> regions = ParseMaps(File.ReadAllText("/proc/self/maps"), MaxStubUserAddress, MaximumUserAddress - mapLen + roMapEnd, roMapEnd);
                if (regions.Count == 0)
                {
                    throw new InvalidOperationException("failed to map stub code");
                }
                MapsRegion r = regions[(int)(RandUint64() % (ulong)regions.Count)];
                start = HostPageRoundUp(r.Start);
                if (r.End > start + roMapEnd)
                {
                    start += HostPageRoundDown(RandUint64() * HostPageSize % (r.End - start - roMapEnd));
                }
            }
            long addr = Posix.RawSyscall6(Nr.Mmap, start, roMapEnd, LinuxAbi.PROT_WRITE | LinuxAbi.PROT_READ,
                (ulong)(LinuxAbi.MAP_PRIVATE | LinuxAbi.MAP_ANONYMOUS) | MapFixedNoReplace, 0, 0);
            if ((ulong)addr == start)
            {
                break;
            }
            start = 0;
        }
        if (start == 0)
        {
            // Only when the whole address space is exhausted.
            throw new InvalidOperationException("failed to map stub");
        }

        // Randomize the stack region.
        ulong gap = 0;
        if (start + mapLen < MaximumUserAddress)
        {
            ulong avail = MaximumUserAddress - start - mapLen;
            gap = HostPageRoundDown(RandUint64() * HostPageSize % avail);
        }
        sysmsgStack += gap;
        contextQueueRegion += gap;
        spinningQueue += gap;
        contextRegion += gap;

        Posix.SpanAt((nint)start, procStub.Length).Clear();
        procStub.CopyTo(Posix.SpanAt((nint)start, procStub.Length));
        InitProcess = start;

        SysmsgStart = sysmsgStart + start;
        SysmsgStack = sysmsgStack + start;
        ROMapEnd = roMapEnd + start;
        execMapEnd += start;
        ContextQueueRegion = contextQueueRegion + start;
        SpinningThreadQueueAddr = spinningQueue + start;
        ContextRegion = contextRegion + start;

        // Align the stacks to the per-thread size.
        if (SysmsgStack % SysmsgPkg.PerThreadMemSize is var off && off != 0)
        {
            SysmsgStack += SysmsgPkg.PerThreadMemSize - off;
        }
        SysmsgRules = sysmsgRules + start;
        SyscallRules = syscallRules + start;
        Start = start;

        Span<byte> target = Posix.SpanAt((nint)SysmsgStart, blob.Length);
        blob.CopyTo(target);

        // Initialize the stub globals.
        BinaryPrimitives.WriteUInt64LittleEndian(target[(int)offsets.DeepSleepTimeout..], deepSleepTimeout);
        BinaryPrimitives.WriteUInt64LittleEndian(target[(int)offsets.ContextRegion..], ContextRegion);
        BinaryPrimitives.WriteUInt64LittleEndian(target[(int)offsets.StubStart..], Start);
        if (LinuxArch.IsArm64)
        {
            HostMemory.Ref<ArchStateArm64>((nint)(SysmsgStart + offsets.ArchState)).Init(Gvx.Cpuid.Arm64.Cpuid.HostFeatureSet());
            // Go: initStubArchGlobals of systrap_arm64.go.
            BinaryPrimitives.WriteUInt64LittleEndian(target[(int)offsets.PerThreadMemSize..], SysmsgPkg.PerThreadMemSize);
            BinaryPrimitives.WriteUInt64LittleEndian(target[(int)offsets.PageSize..], (ulong)Environment.SystemPageSize);
        }
        else
        {
            HostMemory.Ref<ArchStateAmd64>((nint)(SysmsgStart + offsets.ArchState)).Init(X86.HostFeatureSet());
        }
        BinaryPrimitives.WriteUInt64LittleEndian(target[(int)offsets.ContextQueueAddr..], ContextQueueRegion);
        BinaryPrimitives.WriteUInt64LittleEndian(target[(int)offsets.SpinningQueueAddr..], SpinningThreadQueueAddr);
        if (disableSyscallPatching)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(target[(int)offsets.DisableSyscallPatching..], 1);
        }

        PrepareSeccompRules();

        // Make the stub executable.
        Mprotect(Start, execMapEnd - Start, LinuxAbi.PROT_EXEC | LinuxAbi.PROT_READ);
        Mprotect(execMapEnd, ROMapEnd - execMapEnd, LinuxAbi.PROT_READ);
        long e = Posix.RawSyscall6(Nr.Mseal, Start, ROMapEnd - Start, 0, 0, 0, 0);
        if (e != 0)
        {
            Errno errno = HostErrno.FromResult(e);
            if (errno != Errno.ENOSYS && errno != Errno.EPERM)
            {
                throw new InvalidOperationException("mseal failed: " + errno.Message());
            }
        }

        End = Start + mapLen + gap;
        InitTrampoline();
        Log.Debugf($"stubStart {Start:x} stubSysmsgStart {SysmsgStart:x} stubSysmsgStack {SysmsgStack:x}, stubContextQueue {ContextQueueRegion:x}, stubThreadContextRegion {ContextRegion:x}, mapLen {mapLen:x}");
    }

    /// <summary>
    /// Maps the trampoline page and its helpers, once. On arm64 the sleep
    /// timeouts need CNTFRQ_EL0 before the stub exists.
    /// </summary>
    public static void MapTrampoline()
    {
        if (Trampoline != 0)
        {
            return;
        }
        long r = Posix.RawSyscall6(Nr.Mmap, 0, HostPageSize, LinuxAbi.PROT_WRITE | LinuxAbi.PROT_READ,
            (ulong)(LinuxAbi.MAP_PRIVATE | LinuxAbi.MAP_ANONYMOUS), 0, 0);
        if (r < 0)
        {
            throw new InvalidOperationException("mmap of the fork trampoline failed: " + HostErrno.FromResult(r).Message());
        }
        ReadOnlySpan<byte> code = LinuxStubCode.ForkTrampoline;
        code.CopyTo(Posix.SpanAt((nint)r, code.Length));
        Mprotect((ulong)r, HostPageSize, LinuxAbi.PROT_EXEC | LinuxAbi.PROT_READ);
        s_cputicks = (nint)r + LinuxStubCode.HostCputicksOffset;
        if (LinuxArch.IsArm64)
        {
            s_cntfrq = (nint)r + ForkTrampolineArm64.Cntfrq;
            s_flushICache = (nint)r + ForkTrampolineArm64.FlushIcache;
            // Go: dcZvaBlockSize of substore_xplat_arm64.go.
            StoreArm64.DcZvaBlockSize = StoreArm64.ComputeDCZVABlockSize((ulong)NativeCode.CallLeaf((nint)r + ForkTrampolineArm64.Dczid));
        }
        Trampoline = (nint)r;
    }

    /// <summary>Fills the sysmsg sigaction of the trampoline page (Go: sysmsgSigactions).</summary>
    private static void InitTrampoline()
    {
        MapTrampoline();
        ulong page = (ulong)Trampoline;
        Mprotect(page, HostPageSize, LinuxAbi.PROT_WRITE | LinuxAbi.PROT_READ);
        SighandlerOffsets offsets = SysmsgPkg.Offsets;
        Span<byte> act = Posix.SpanAt(Trampoline + LinuxStubCode.HostSigactionOffset, 32);
        BinaryPrimitives.WriteUInt64LittleEndian(act, SysmsgStart + offsets.Sighandler);
        BinaryPrimitives.WriteUInt64LittleEndian(act[8..], (ulong)(LinuxAbi.SA_ONSTACK | LinuxAbi.SA_RESTORER | LinuxAbi.SA_SIGINFO));
        BinaryPrimitives.WriteUInt64LittleEndian(act[16..], SysmsgStart + offsets.RestoreRt);
        BinaryPrimitives.WriteUInt64LittleEndian(act[24..], (1UL << ((int)LinuxAbi.SIGCHLD - 1)) | (1UL << ((int)LinuxAbi.SIGSYS - 1)));
        Mprotect(page, HostPageSize, LinuxAbi.PROT_EXEC | LinuxAbi.PROT_READ);
    }

    /// <summary>Renders the stub filters into the stub region (Go: prepareSeccompRules).</summary>
    private static void PrepareSeccompRules()
    {
        Bpf.Instruction[] instrs = RenderStubFilter(StubfilterPkg.SysmsgThreadName, StubfilterPkg.SysmsgThreadVars(Start, SysmsgStart));
        CopySeccompRulesToStub(instrs, SysmsgRules, SysmsgRulesLen);
        instrs = RenderStubFilter(StubfilterPkg.SyscallThreadName, new Values());
        CopySeccompRulesToStub(instrs, SyscallRules, SyscallRulesLen);
    }

    /// <summary>Renders the precompiled stub program name (Go: renderStubFilter).</summary>
    public static Bpf.Instruction[] RenderStubFilter(string name, Values vars)
    {
        if (!Precompiled.Lookup(name, out PcsProgram? program))
        {
            throw new InvalidOperationException($"precompiled seccomp program {GoText.Quote(name)} not found");
        }
        try
        {
            return program!.RenderInstructions(vars);
        }
        catch (Gvx.Seccomp.SeccompException e)
        {
            throw new InvalidOperationException($"cannot render precompiled seccomp program {GoText.Quote(name)}: {e.Message}", e);
        }
    }

    /// <summary>Writes a sock_fprog and its program at stubAddr, then makes the area read-only (Go: copySeccompRulesToStub).</summary>
    private static void CopySeccompRulesToStub(Bpf.Instruction[] instrs, ulong stubAddr, ulong size)
    {
        const int sockFprogSize = 16;
        int progLen = instrs.Length * 8;
        if ((ulong)(progLen + sockFprogSize) > size)
        {
            throw new InvalidOperationException("not enough space for sysmsg seccomp rules");
        }
        ulong progPtr = stubAddr + sockFprogSize;
        MemoryMarshal.AsBytes(instrs.AsSpan()).CopyTo(Posix.SpanAt((nint)progPtr, progLen));
        Span<byte> hdr = Posix.SpanAt((nint)stubAddr, sockFprogSize);
        hdr.Clear();
        BinaryPrimitives.WriteUInt16LittleEndian(hdr, (ushort)instrs.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(hdr[8..], progPtr);
        Mprotect(stubAddr, size, LinuxAbi.PROT_READ);
    }
}
