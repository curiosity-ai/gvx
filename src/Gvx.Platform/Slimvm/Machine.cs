// Port of pkg/sentry/platform/slimvm/machine.go, machine_unsafe.go,
// allocator.go, and pcids_x86.go: the VM, its vCPUs and their state
// machine, the page table allocator, and the PCID cache.
//
// A vCPU's state word lives in pinned memory so that the host can wait on it
// with futex(2), as Go does with &c.state; its configuration block is pinned
// too, because the module reads and writes it during the run ioctl.

using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ring0.Amd64;
using Gvx.Ring0.Pagetables.Amd64;
using Gvx.Sync;
using Gvx.Timing;
using KernelT = Gvx.Ring0.Amd64.Kernel;
using L = Gvx.Abi.Linux;
using PageTablesT = Gvx.Ring0.Pagetables.Amd64.PageTables;
using PtraceRegs = Gvx.Abi.Amd64.PtraceRegs;
using R0 = Gvx.Ring0.Amd64.Ring0;

namespace Gvx.Sentry.Platform.Slimvm;

/// <summary>A virtual CPU (vCPU).</summary>
public sealed partial class Vcpu : IHooks
{
    /// <summary>The vCPU is ready to be acquired (vCPUReady).</summary>
    public const uint StateReady = 0;

    /// <summary>The vCPU is in or about to enter user mode (vCPUUser).</summary>
    public const uint StateUser = 1 << 0;

    /// <summary>The vCPU runs in guest mode (vCPUGuest).</summary>
    public const uint StateGuest = 1 << 1;

    /// <summary>A waiter wants a notification (vCPUWaiter).</summary>
    public const uint StateWaiter = 1 << 2;

    // [0] is the state word; [2..4) is the guest handle (Self); [4..6) the
    // FP state handle.
    private readonly uint[] _cell = GC.AllocateArray<uint>(16, pinned: true);

    // The slimvmConfig block, 8-byte aligned.
    private readonly ulong[] _config = GC.AllocateArray<ulong>(SlimvmConfig.Size / 8, pinned: true);

    /// <summary>The PCIDs active on this vCPU (activePCIDs). A mutable struct: never readonly.</summary>
    internal SlimvmPcidBitmap ActivePCIDs;

    /// <summary>The ring0 CPU.</summary>
    public readonly CPU CPU = new();

    internal readonly Machine Machine;

    private ulong _tid;
    private ulong _userExits;
    private ulong _guestExits;
    private SlimvmAddressSpace? _active;

    /// <summary>CPUID faulting is on (or unsupported) for this vCPU (cpuidFaultingEnable).</summary>
    internal long CpuidFaultingEnable;

    /// <summary>ENOMEM exits in the last minute (OOMCount, OOMLastTS).</summary>
    internal long OOMCount;

    internal long OOMLastTS;

    /// <summary>The next entry must restore through iret (FullRestore).</summary>
    internal bool FullRestore;

    internal Vcpu(Machine m, int id)
    {
        Machine = m;
        Id = id;
    }

    /// <summary>The vCPU number.</summary>
    public int Id { get; }

    /// <summary>
    /// The value that stands for this vCPU in guest registers. Go stores the
    /// address of the vCPU (and of its embedded ring0.CPU); the port stores
    /// the address of a pinned word owned by the vCPU.
    /// </summary>
    public ulong Self => (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_cell, 2);

    /// <summary>The value that stands for the FP state in a signal frame (context.Fpstate).</summary>
    public ulong FpStateAddress => (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_cell, 4);

    /// <summary>The address of the state word, for futex(2).</summary>
    public ulong StateAddress => (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_cell, 0);

    /// <summary>The address of the configuration block (&amp;c.vmxConfig).</summary>
    public ulong ConfigAddress => (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_config, 0);

    /// <summary>The configuration block (vmxConfig).</summary>
    public ref SlimvmConfig Config => ref MemoryMarshal.AsRef<SlimvmConfig>(MemoryMarshal.AsBytes(_config.AsSpan()));

    public uint LoadState() => Volatile.Read(ref _cell[0]);

    public void StoreState(uint v) => Volatile.Write(ref _cell[0], v);

    public ulong Tid
    {
        get => Volatile.Read(ref _tid);
        set => Volatile.Write(ref _tid, value);
    }

    public ulong UserExits => Volatile.Read(ref _userExits);

    public ulong GuestExits => Volatile.Read(ref _guestExits);

    internal void AddUserExit() => Interlocked.Increment(ref _userExits);

    internal void AddGuestExit() => Interlocked.Increment(ref _guestExits);

    internal SlimvmAddressSpace? Active
    {
        get => Volatile.Read(ref _active);
        set => Volatile.Write(ref _active, value);
    }

    internal bool CompareAndSwapState(uint old, uint value) => Interlocked.CompareExchange(ref _cell[0], value, old) == old;

    internal uint SwapState(uint value) => Interlocked.Exchange(ref _cell[0], value);

    /// <summary>Marks the vCPU in use (lock).</summary>
    internal void Lock() => Interlocked.Or(ref _cell[0], StateUser);

    /// <summary>Releases the vCPU (unlock).</summary>
    internal void Unlock()
    {
        uint origState = Interlocked.CompareExchange(ref _cell[0], StateGuest, StateUser | StateGuest);
        if (origState == (StateUser | StateGuest))
        {
            return;
        }
        while (true)
        {
            uint state = Interlocked.CompareExchange(ref _cell[0], origState & ~StateUser, origState);
            if (state == origState)
            {
                break;
            }
            origState = state;
        }
        switch (origState)
        {
            case StateUser:
                break;
            case StateUser | StateGuest | StateWaiter:
            case StateUser | StateWaiter:
                Interlocked.And(ref _cell[0], ~StateWaiter);
                Notify();
                break;
            default:
                ThrowInvalidState();
                break;
        }
    }

    private static void ThrowInvalidState() => throw new InvalidOperationException("invalid state");

    /// <summary>Wakes every waiter on the state word (notify).</summary>
    internal void Notify()
    {
        if (Slimvm.Host.FutexWake(StateAddress) != Errno.NOERRNO)
        {
            throw new SlimvmThrowException("futex wake error");
        }
    }

    /// <summary>Waits up to a second for the state word to leave state; true on a timeout (waitUntilNot).</summary>
    internal bool WaitUntilNot(uint state)
    {
        if (LoadState() != state)
        {
            return false;
        }
        Errno errno = Slimvm.Host.FutexWait(StateAddress, state, 1);
        if (errno != Errno.NOERRNO && errno != Errno.EINTR && errno != Errno.EAGAIN && errno != Errno.ETIMEDOUT)
        {
            throw new InvalidOperationException("futex wait error");
        }
        return errno == Errno.ETIMEDOUT;
    }

    /// <summary>Forces a transition to the kernel (NotifyInterrupt).</summary>
    public void NotifyInterrupt() => BounceToKernel();

    /// <summary>Delivers the bounce signal, retrying on EAGAIN; a gone thread needs none (part of sendSignal and bounce).</summary>
    private void Kill()
    {
        while (true)
        {
            _ = CPU.PrefaultIDT();
            Errno err = Slimvm.Host.Tgkill(Slimvm.Pid, (int)Tid, Slimvm.BounceSignal);
            if (err == Errno.NOERRNO || err == Errno.ESRCH)
            {
                return;
            }
            if (err == Errno.EAGAIN)
            {
                continue;
            }
            throw new InvalidOperationException($"unexpected tgkill error: {err.HostMessage()}");
        }
    }

    /// <summary>Forces a return to the kernel, or with forceGuestExit to the host (bounce).</summary>
    private void Bounce(bool forceGuestExit)
    {
        ulong origGuestExits = GuestExits;
        ulong origUserExits = UserExits;
        int timeouts = 0;
        while (true)
        {
            uint state = LoadState();
            switch (state)
            {
                case StateReady:
                case StateWaiter:
                    return;
                case StateUser:
                    CompareAndSwapState(state, state | StateWaiter);
                    break;
                case StateUser | StateWaiter:
                    if (WaitUntilNot(state))
                    {
                        timeouts++;
                    }
                    break;
                case StateGuest:
                    if (!forceGuestExit)
                    {
                        return;
                    }
                    Kill();
                    break;
                case StateUser | StateGuest:
                    CompareAndSwapState(state, state | StateWaiter);
                    Kill();
                    break;
                case StateGuest | StateWaiter:
                case StateUser | StateGuest | StateWaiter:
                    if (state == (StateGuest | StateWaiter) && !forceGuestExit)
                    {
                        return;
                    }
                    if (WaitUntilNot(state))
                    {
                        timeouts++;
                    }
                    break;
                default:
                    ThrowInvalidState();
                    break;
            }
            ulong newGuestExits = GuestExits;
            ulong newUserExits = UserExits;
            if (newUserExits != origUserExits && (!forceGuestExit || newGuestExits != origGuestExits))
            {
                return;
            }
            if (timeouts > 0)
            {
                Kill();
            }
        }
    }

    /// <summary>Ensures a transition into the kernel (BounceToKernel).</summary>
    public void BounceToKernel() => Bounce(false);

    /// <summary>Ensures a transition into the host (BounceToHost).</summary>
    public void BounceToHost() => Bounce(true);

    /// <summary>Handles a system call taken in guest ring 0 (KernelSyscall).</summary>
    public void KernelSyscall()
    {
        ref PtraceRegs regs = ref CPU.Registers();
        if (regs.Rax != ulong.MaxValue)
        {
            regs.Rip -= 2;
        }
        Slimvm.Host.HaltAndWriteFSBase(ref regs);
    }

    /// <summary>Handles an exception taken in guest ring 0 (KernelException).</summary>
    public void KernelException(Vector vector)
    {
        ref PtraceRegs regs = ref CPU.Registers();
        if (vector == (Vector)Slimvm.Bounce)
        {
            regs.Eflags &= ~R0.KernelFlagsClear;
            regs.Eflags |= R0.KernelFlagsSet;
            return;
        }
        Slimvm.Host.HaltAndWriteFSBase(ref regs);
    }

    /// <summary>Records the host thread and its segment bases (loadSegments).</summary>
    internal void LoadSegments(ulong tid)
    {
        CPU.Registers().Fs_base = Slimvm.Host.ArchPrctlGet(L.ARCH_GET_FS, out Errno errno);
        if (errno != Errno.NOERRNO)
        {
            throw new SlimvmThrowException("getting FS segment");
        }
        CPU.Registers().Gs_base = Slimvm.Host.ArchPrctlGet(L.ARCH_GET_GS, out errno);
        if (errno != Errno.NOERRNO)
        {
            throw new SlimvmThrowException("getting GS segment");
        }
        Tid = tid;
    }

    /// <summary>Hands the vCPU to the module (createVCPU).</summary>
    internal ulong CreateVCPU(SlimvmMemoryRegion[] memoryRegions, out Errno errno)
    {
        ref SlimvmConfig cfg = ref Config;
        cfg.MemoryRegionNum = (ulong)memoryRegions.Length;
        // Go takes &memoryRegions[0], which panics on an empty slice.
        cfg.MemoryRegionAddr = (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(memoryRegions, 0);
        _ = memoryRegions[0];
        return Slimvm.Host.Ioctl(Slimvm.SlimvmFD, SlimvmConst.SLIMVM_CREATE_VCPU, ConfigAddress, out errno);
    }
}

/// <summary>The VM (machine).</summary>
public sealed partial class Machine
{
    internal PageTablesT UpperSharedPageTables = null!;
    internal readonly KernelT Kernel = new();

    // mappingCache: the guest physical starts already in MemoryRegions.
    private readonly ConcurrentDictionary<ulong, bool> _mappingCache = new();

    internal RWMutex Mu;
    private readonly object _availLock = new();
    private int _availWaiters;
    private ulong _availGen;

    /// <summary>The vCPUs by host thread id (vCPUs).</summary>
    internal readonly Dictionary<ulong, Vcpu> VCPUs = [];

    /// <summary>The vCPU ids in use (allocatedVCPUIDs). A mutable struct: never readonly.</summary>
    internal Bitmap AllocatedVCPUIDs = new(SlimvmConst.SLIMVM_NR_VCPUS);

    internal int MaxVCPUs;
    internal long ApplicationCores;
    internal readonly List<SlimvmMemoryRegion> MemoryRegions = [];
    private SlimvmMemoryRegion[] _pinnedRegions = [];
    internal long SandboxID;

    /// <summary>Waits for a vCPU to become available (available.Wait); mu is held for writing.</summary>
    private void WaitAvailable()
    {
        ulong gen;
        lock (_availLock)
        {
            gen = _availGen;
            _availWaiters++;
        }
        Mu.Unlock();
        lock (_availLock)
        {
            while (gen == _availGen)
            {
                Monitor.Wait(_availLock);
            }
            _availWaiters--;
        }
        Mu.Lock();
    }

    private void SignalAvailable()
    {
        if (Volatile.Read(ref _availWaiters) == 0)
        {
            return;
        }
        lock (_availLock)
        {
            _availGen++;
            Monitor.Pulse(_availLock);
        }
    }

    /// <summary>The memory regions in pinned memory, for the module.</summary>
    private SlimvmMemoryRegion[] PinnedRegions()
    {
        if (_pinnedRegions.Length != MemoryRegions.Count)
        {
            SlimvmMemoryRegion[] a = GC.AllocateArray<SlimvmMemoryRegion>(MemoryRegions.Count, pinned: true);
            MemoryRegions.CopyTo(a);
            _pinnedRegions = a;
        }
        return _pinnedRegions;
    }

    /// <summary>Creates a vCPU, or returns null at the limit (newVCPU). The caller holds mu.</summary>
    internal Vcpu? NewVCPU()
    {
        if (!AllocateVCPUID(out int id))
        {
            return null;
        }
        bool allocatedID = true;
        Vcpu? c = null;
        try
        {
            c = new Vcpu(this, id);
            c.CPU.Init(Kernel, c.Id, c);
            c.CPU.EnableVMCALL();
            if (c.InitArchState() is { } err)
            {
                throw new InvalidOperationException($"error initialization vCPU state: {err.Message}");
            }
            Slimvm.VcpusBySelf[c.Self] = c;
            ulong hostID = c.CreateVCPU(PinnedRegions(), out Errno errno);
            if (errno != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"error creating new vCPU: {errno.HostMessage()}");
            }
            c.Config.Vcpu = hostID;
            c.Config.SandboxID = SandboxID;
            allocatedID = false;
            return c;
        }
        finally
        {
            if (allocatedID)
            {
                FreeVCPUID(id);
                if (c is not null)
                {
                    Slimvm.VcpusBySelf.TryRemove(c.Self, out _);
                }
            }
        }
    }

    /// <summary>Takes the lowest free vCPU id below the limit (allocateVCPUID). The caller holds mu.</summary>
    internal bool AllocateVCPUID(out int id)
    {
        id = 0;
        if (!AllocatedVCPUIDs.TryFirstZero(0, out uint bit) || bit >= (uint)MaxVCPUs)
        {
            return false;
        }
        AllocatedVCPUIDs.Add(bit);
        id = (int)bit;
        return true;
    }

    /// <summary>Frees a vCPU id (freeVCPUID). The caller holds mu.</summary>
    internal void FreeVCPUID(int id)
    {
        if (id < 0 || id >= SlimvmConst.SLIMVM_NR_VCPUS)
        {
            throw new InvalidOperationException($"invalid vCPU ID: {id}");
        }
        AllocatedVCPUIDs.Remove((uint)id);
    }

    /// <summary>Creates a machine (newMachine).</summary>
    internal static Exception? New(long sandboxID, long applicationCores, Gvx.Timing.Timer? timer, out Machine? machine)
    {
        machine = null;
        var m = new Machine
        {
            SandboxID = sandboxID,
            ApplicationCores = applicationCores,
        };
        m.GetMaxVCPU();
        // Go fills the IDT with the addresses of its assembly handlers; the
        // port has no guest code, so the gates stay empty.
        m.Kernel.Init(m.MaxVCPUs, new Dictionary<Vector, ulong>());
        Slimvm.OnKernelInit?.Invoke(m);
        m.UpperSharedPageTables = PageTablesT.New(new SlimvmAllocator());
        m.MapUpperHalf(m.UpperSharedPageTables);
        ((SlimvmAllocator)m.UpperSharedPageTables.Allocator).Drain();
        m.UpperSharedPageTables.MarkReadOnlyShared();
        m.Kernel.PageTables = PageTablesT.NewWithUpper(new SlimvmAllocator(), m.UpperSharedPageTables, R0.KernelStartAddress);
        timer.Reached("slimvm page tables created");
        foreach (SlimvmPhysicalRegion pr in Slimvm.PhysicalRegions)
        {
            m.Kernel.PageTables.Map(new Addr(pr.Virtual), pr.Length, new MapOpts(AccessType.AnyAccess, false, false, default), pr.Physical);
            m.MapPhysical(pr.Physical, pr.Length);
        }
        timer.Reached("slimvm physical regions mapped");
        if (m.InitArchState() is { } err)
        {
            m.Destroy();
            return err;
        }
        timer.Reached("slimvm arch state initialized");
        machine = m;
        return null;
    }

    /// <summary>Records the memory regions that back [physical, physical+length) (mapPhysical).</summary>
    internal void MapPhysical(ulong physical, ulong length)
    {
        for (ulong end = physical + length; physical < end;)
        {
            if (!Slimvm.CalculateBluepillFault(physical, out ulong virtualStart, out ulong physicalStart, out ulong plen))
            {
                throw new InvalidOperationException("mapPhysical on unknown physical address");
            }
            if (_mappingCache.TryAdd(physicalStart, true))
            {
                MemoryRegions.Add(new SlimvmMemoryRegion
                {
                    GuestPhysAddr = physicalStart,
                    MemorySize = plen,
                    UserspaceAddr = virtualStart,
                });
            }
            physical = physicalStart + plen;
        }
    }

    /// <summary>Releases the machine (Destroy).</summary>
    public void Destroy()
    {
        // Disable VMCALL forwarding first, so that a vCPU parked in a
        // forwarded system call takes the HLT path and can be bounced.
        foreach (Vcpu c in VCPUs.Values)
        {
            c.CPU.DisableVMCALL();
        }
        foreach (Vcpu c in VCPUs.Values)
        {
            c.BounceToHost();
            Slimvm.VcpusBySelf.TryRemove(c.Self, out _);
        }
        if (Slimvm.SlimvmFile?.Close() is { } e && e != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"error closing VM fd: {e.HostMessage()}");
        }
    }

    /// <summary>Acquires a vCPU for the calling thread (Get).</summary>
    public Vcpu Get()
    {
        Mu.RLock();
        ulong tid = Slimvm.Host.Tid();
        if (VCPUs.TryGetValue(tid, out Vcpu? c))
        {
            c.Lock();
            Mu.RUnlock();
            return c;
        }
        Mu.RUnlock();
        return GetSlow();
    }

    private Vcpu GetSlow()
    {
        Mu.Lock();
        ulong tid = Slimvm.Host.Tid();
        if (VCPUs.TryGetValue(tid, out Vcpu? c))
        {
            c.Lock();
            Mu.Unlock();
            return c;
        }
        while (true)
        {
            c = NewVCPU();
            if (c is not null)
            {
                c.Lock();
                VCPUs[tid] = c;
                Mu.Unlock();
                c.LoadSegments(tid);
                return c;
            }
            // Go walks the map in random order; the port takes the first
            // free vCPU in dictionary order.
            foreach ((ulong origTID, Vcpu v) in VCPUs)
            {
                if (v.CompareAndSwapState(Vcpu.StateReady, Vcpu.StateUser))
                {
                    VCPUs.Remove(origTID);
                    VCPUs[tid] = v;
                    Mu.Unlock();
                    v.LoadSegments(tid);
                    return v;
                }
            }
            WaitAvailable();
        }
    }

    /// <summary>Releases a vCPU (Put).</summary>
    public void Put(Vcpu c)
    {
        c.Unlock();
        Mu.RLock();
        SignalAvailable();
        Mu.RUnlock();
    }

    /// <summary>Drops pcid from every vCPU and returns it to the cache (dropPageTables).</summary>
    internal void DropPageTables(ushort pcid)
    {
        Mu.Lock();
        try
        {
            foreach (Vcpu c in VCPUs.Values)
            {
                c.ActivePCIDs.Clear(pcid);
            }
            Slimvm.DropPCID(pcid);
        }
        finally
        {
            Mu.Unlock();
        }
    }
}

/// <summary>The vCPUs that may cache translations of an address space (dirtySet).</summary>
internal struct SlimvmDirtySet
{
    private VcpuBits _vCPUs;

    [System.Runtime.CompilerServices.InlineArray((SlimvmConst.SLIMVM_NR_VCPUS + 63) / 64)]
    private struct VcpuBits
    {
        private ulong _e;
    }

    /// <summary>Calls fn for each marked vCPU of m and clears the set (forEach).</summary>
    public void ForEach<TVisitor>(Machine m, ref TVisitor fn)
        where TVisitor : struct, IVcpuVisitor
    {
        Span<ulong> localSet = stackalloc ulong[(SlimvmConst.SLIMVM_NR_VCPUS + 63) / 64];
        Span<ulong> bits = _vCPUs;
        bool any = false;
        for (int index = 0; index < bits.Length; index++)
        {
            localSet[index] = Interlocked.Exchange(ref bits[index], 0);
            any |= localSet[index] != 0;
        }
        m.Mu.RLock();
        try
        {
            if (!any)
            {
                return;
            }
            foreach (Vcpu c in m.VCPUs.Values)
            {
                int index = c.Id / 64;
                ulong bit = 1UL << (c.Id % 64);
                if ((localSet[index] & bit) != 0)
                {
                    fn.Visit(c);
                }
            }
        }
        finally
        {
            m.Mu.RUnlock();
        }
    }

    /// <summary>Marks c; returns true if it was clean (mark).</summary>
    public bool Mark(Vcpu c)
    {
        Span<ulong> bits = _vCPUs;
        int index = c.Id / 64;
        ulong bit = 1UL << (c.Id % 64);
        if ((Volatile.Read(ref bits[index]) & bit) != 0)
        {
            return false;
        }
        Interlocked.Or(ref bits[index], bit);
        return true;
    }
}

/// <summary>One bit per PCID (pcidBitmap).</summary>
internal struct SlimvmPcidBitmap
{
    private Words _w;

    [System.Runtime.CompilerServices.InlineArray((Slimvm.LimitPCID + 63) / 64)]
    private struct Words
    {
        private ulong _e;
    }

    /// <summary>The word that holds PCIDs [64*i, 64*i+64).</summary>
    public ulong Word(int i) => Volatile.Read(ref _w[i]);

    public void Set(ushort pcid) => Interlocked.Or(ref _w[pcid / 64], 1UL << (pcid % 64));

    public void Clear(ushort pcid) => Interlocked.And(ref _w[pcid / 64], ~(1UL << (pcid % 64)));

    public bool Test(ushort pcid) => (Volatile.Read(ref _w[pcid / 64]) & (1UL << (pcid % 64))) != 0;
}

/// <summary>A callback over vCPUs (Go: func(c *vCPU)).</summary>
internal interface IVcpuVisitor
{
    void Visit(Vcpu c);
}

/// <summary>
/// Allocates page table pages in host memory and names them by their guest
/// physical address (allocator). Go allocates the pages on its heap; the port
/// takes them from the pinned page slab, which the physical map covers too.
/// </summary>
internal sealed class SlimvmAllocator : IAllocator
{
    // pagetables.RuntimeAllocator: every page handed out, by host address,
    // and the free pages.
    private readonly Dictionary<ulong, PTEs> _used = [];
    private readonly List<PTEs> _pool = [];
    private readonly List<PTEs> _freed = [];

    public PTEs NewPTEs()
    {
        int n = _pool.Count;
        if (n > 0)
        {
            PTEs p = _pool[n - 1];
            _pool.RemoveAt(n - 1);
            return p;
        }
        PTEs ptes = PTEs.NewPinned();
        _used[(ulong)ptes.Host] = ptes;
        return ptes;
    }

    public ulong PhysicalFor(PTEs ptes)
    {
        if (!Slimvm.TranslateToPhysical((ulong)ptes.Host, out ulong physical, out _))
        {
            throw new InvalidOperationException($"PhysicalFor failed for 0x{(ulong)ptes.Host:x}");
        }
        return physical;
    }

    public PTEs LookupPTEs(ulong physical)
    {
        if (!Slimvm.CalculateBluepillFault(physical, out ulong virtualStart, out ulong physicalStart, out _))
        {
            throw new InvalidOperationException($"LookupPTEs failed for 0x{physical:x}");
        }
        ulong host = virtualStart + (physical - physicalStart);
        // A page of the shared upper tables belongs to their allocator,
        // which keeps it alive.
        return _used.TryGetValue(host, out PTEs? p) ? p : new PTEs((nint)host, physical, null);
    }

    public void FreePTEs(PTEs ptes) => _freed.Add(_used.TryGetValue((ulong)ptes.Host, out PTEs? p) ? p : ptes);

    public void Recycle()
    {
        _pool.AddRange(_freed);
        _freed.Clear();
    }

    /// <summary>Releases the pooled pages (base.Drain).</summary>
    internal void Drain()
    {
        Recycle();
        foreach (PTEs p in _pool)
        {
            _used.Remove((ulong)p.Host);
        }
        _pool.Clear();
    }
}

public static partial class Slimvm
{
    // pcids_x86.go.
    internal const int LimitPCID = 4096;
    internal const ushort FixedKernelPCID = 1;

    /// <summary>The free PCIDs (pcidCache).</summary>
    internal static readonly List<ushort> PcidCache = [];

    private static readonly Lock PcidMu = new();

    /// <summary>Fills the PCID cache when the guest has PCIDs (initPCIDs).</summary>
    internal static void InitPCIDs()
    {
        if (!HasGuestPCID)
        {
            return;
        }
        for (int pcid = FixedKernelPCID + 1; pcid < LimitPCID; pcid++)
        {
            PcidCache.Add((ushort)pcid);
        }
    }

    /// <summary>Gives *pcid a PCID from the cache if it has none (assignPCID).</summary>
    internal static ushort AssignPCID(ref ushort pcid)
    {
        lock (PcidMu)
        {
            if (pcid == 0 && PcidCache.Count > 0)
            {
                pcid = PcidCache[^1];
                PcidCache.RemoveAt(PcidCache.Count - 1);
            }
            return pcid;
        }
    }

    /// <summary>Returns pcid to the cache (dropPCID).</summary>
    internal static void DropPCID(ushort pcid)
    {
        if (pcid == 0)
        {
            return;
        }
        lock (PcidMu)
        {
            PcidCache.Add(pcid);
        }
    }
}
