// Port of pkg/sentry/platform/kvm/machine.go, machine_unsafe.go,
// bluepill_fault.go (mapMemorySlot), atomicptr_machine_unsafe.go, and the
// dirty sets of address_space.go: the VM, its vCPUs, their state machine,
// and the memory slots that back guest physical memory.
//
// A vCPU's state word lives in pinned memory so that the host can wait on
// it with futex(2), as Go does with &c.state.

using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ring0.Amd64;
using Gvx.Sync;
using Gvx.Timing;
using KernelT = Gvx.Ring0.Amd64.Kernel;
using L = Gvx.Abi.Linux;
using PageTablesT = Gvx.Ring0.Pagetables.Amd64.PageTables;
using PCIDsT = Gvx.Ring0.Pagetables.Amd64.PCIDs;
using MapOpts = Gvx.Ring0.Pagetables.Amd64.MapOpts;
using R0 = Gvx.Ring0.Amd64.Ring0;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>The state of a dying vCPU (dieState).</summary>
internal struct DieState
{
    public string Message;
    public UserRegs GuestRegs;
}

/// <summary>A virtual CPU (vCPU).</summary>
public sealed partial class Vcpu : IHooks
{
    /// <summary>The vCPU is ready to be acquired (vCPUReady).</summary>
    public const uint StateReady = 0;

    /// <summary>The vCPU is held by a task (vCPUUser).</summary>
    public const uint StateUser = 1 << 0;

    /// <summary>The vCPU runs in guest mode (vCPUGuest).</summary>
    public const uint StateGuest = 1 << 1;

    /// <summary>A waiter wants a notification (vCPUWaiter).</summary>
    public const uint StateWaiter = 1 << 2;

    // [0] is the state word; [2..4) is the guest handle (Self).
    private readonly uint[] _cell = GC.AllocateArray<uint>(16, pinned: true);

    /// <summary>The ring0 CPU.</summary>
    public readonly CPU CPU = new();

    internal readonly Machine Machine;

    private ulong _tid;
    private ulong _userExits;
    private ulong _guestExits;
    internal uint Faults;

    internal RunData RunData;

    private KvmAddressSpace? _active;

    internal PCIDsT? PCIDs;

    /// <summary>The alternate signal stack of the thread (vCPUArchState.signalStack).</summary>
    internal SignalStack SignalStack;

    internal DieState DieState;

    private KvmContext? _lastCtx;

    internal Vcpu(Machine m, int id, int fd)
    {
        Machine = m;
        Id = id;
        Fd = fd;
    }

    /// <summary>The vCPU number.</summary>
    public int Id { get; }

    /// <summary>The vCPU descriptor.</summary>
    public int Fd { get; }

    /// <summary>
    /// The value that stands for this vCPU in guest registers. Go stores the
    /// address of the vCPU (and of its embedded ring0.CPU); the port stores
    /// the address of a pinned word owned by the vCPU.
    /// </summary>
    public ulong Self => (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_cell, 2);

    /// <summary>The address of the state word, for futex(2).</summary>
    public ulong StateAddress => (ulong)Marshal.UnsafeAddrOfPinnedArrayElement(_cell, 0);

    /// <summary>The state word.</summary>
    public ref uint State => ref _cell[0];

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

    internal KvmAddressSpace? Active
    {
        get => Volatile.Read(ref _active);
        set => Volatile.Write(ref _active, value);
    }

    internal KvmContext? LastCtx
    {
        get => Volatile.Read(ref _lastCtx);
        set => Volatile.Write(ref _lastCtx, value);
    }

    internal KvmContext? SwapLastCtx(KvmContext? c) => Interlocked.Exchange(ref _lastCtx, c);

    internal string DieMessage => DieState.Message ?? "";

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
                throw new InvalidOperationException("invalid state");
        }
    }

    /// <summary>Wakes every waiter on the state word (notify).</summary>
    internal void Notify()
    {
        if (Kvm.Host.FutexWake(this) != Errno.NOERRNO)
        {
            throw new KvmThrowException("futex wake error");
        }
    }

    /// <summary>Waits until the state word changes from state (waitUntilNot).</summary>
    internal void WaitUntilNot(uint state)
    {
        Errno errno = Kvm.Host.FutexWait(this, state);
        if (errno != Errno.NOERRNO && errno != Errno.EINTR && errno != Errno.EAGAIN)
        {
            throw new InvalidOperationException("futex wait error");
        }
    }

    /// <summary>Forces a transition to the kernel (NotifyInterrupt).</summary>
    public void NotifyInterrupt() => BounceToKernel();

    private bool CasState(uint old, uint value) => Interlocked.CompareExchange(ref _cell[0], value, old) == old;

    internal bool CompareAndSwapState(uint old, uint value) => CasState(old, value);

    internal uint SwapState(uint value) => Interlocked.Exchange(ref _cell[0], value);

    /// <summary>Forces a return to the kernel, or with forceGuestExit to the host (bounce).</summary>
    private void Bounce(bool forceGuestExit)
    {
        ulong origGuestExits = GuestExits;
        ulong origUserExits = UserExits;
        while (true)
        {
            uint state = LoadState();
            switch (state)
            {
                case StateReady:
                case StateWaiter:
                    return;
                case StateUser:
                    CasState(state, state | StateWaiter);
                    break;
                case StateUser | StateWaiter:
                    WaitUntilNot(state);
                    break;
                case StateGuest:
                case StateUser | StateGuest:
                    if (state == StateGuest && !forceGuestExit)
                    {
                        return;
                    }
                    if (!CasState(state, state | StateWaiter))
                    {
                        break;
                    }
                    while (true)
                    {
                        Errno err = Kvm.Host.Tgkill(Kvm.Pid, (int)Tid, Kvm.BounceSignal);
                        if (err == Errno.NOERRNO)
                        {
                            break;
                        }
                        if (err == Errno.EAGAIN)
                        {
                            continue;
                        }
                        throw new InvalidOperationException($"unexpected tgkill error: {err.HostMessage()}");
                    }
                    break;
                case StateGuest | StateWaiter:
                case StateUser | StateGuest | StateWaiter:
                    if (state == (StateGuest | StateWaiter) && !forceGuestExit)
                    {
                        return;
                    }
                    WaitUntilNot(state);
                    break;
                default:
                    throw new InvalidOperationException("invalid state");
            }
            ulong newGuestExits = GuestExits;
            ulong newUserExits = UserExits;
            if (newUserExits != origUserExits && (!forceGuestExit || newGuestExits != origGuestExits))
            {
                return;
            }
        }
    }

    /// <summary>Ensures a transition into the kernel (BounceToKernel).</summary>
    public void BounceToKernel() => Bounce(false);

    /// <summary>Ensures a transition into the host (BounceToHost).</summary>
    public void BounceToHost() => Bounce(true);

    /// <summary>Blocks every signal but the bounce signal during KVM_RUN (setSignalMask).</summary>
    internal Exception? SetSignalMask()
    {
        var data = new SignalMaskArg
        {
            Length = 8,
            Mask1 = ~(uint)(Kvm.BounceSignalMask & 0xffffffff),
            Mask2 = ~(uint)(Kvm.BounceSignalMask >> 32),
        };
        Errno errno = Kvm.Host.IoctlBuf(Fd, KvmConst.KVM_SET_SIGNAL_MASK, KvmBytes.Of(ref data));
        if (errno != Errno.NOERRNO)
        {
            return new Exception($"error setting signal mask: {errno.HostMessage()}");
        }
        return null;
    }

    /// <summary>Records the exits of the current state (setSystemTimeLegacy).</summary>
    internal Exception? SetSystemTimeLegacy()
    {
        const int minIterations = 10;
        ulong minimum = 0;
        for (int iter = 0; ; iter++)
        {
            ulong start = Kvm.Host.Rdtsc();
            if (SetTSC(start + (minimum / 2) + Machine.TscOffset) is { } err)
            {
                return err;
            }
            ulong end = Kvm.Host.Rdtsc();
            if (end < start)
            {
                continue;
            }
            ulong current = end - start;
            if (current < minimum || iter == 0)
            {
                minimum = current;
            }
            ulong upperThreshold = ((minimum << 3) + minimum) >> 3;
            if (iter >= minIterations && current <= upperThreshold)
            {
                return null;
            }
        }
    }
}

/// <summary>The VM (machine).</summary>
public sealed partial class Machine
{
    internal readonly int Fd;
    internal uint MachinePoolIndex;
    private uint _nextSlot;
    internal PageTablesT UpperSharedPageTables = null!;
    internal readonly KernelT Kernel = new();
    internal long ApplicationCores;

    internal RWMutex Mu;
    private readonly object _availLock = new();
    private int _availWaiters;
    private ulong _availGen;

    internal readonly Dictionary<ulong, Vcpu> VCPUsByTID = [];
    internal Vcpu[] VCPUsByID = [];
    internal int UsedVCPUs;
    internal int MaxVCPUs;
    internal int MaxSlots;
    internal bool TscControl;
    internal ulong[] UsedSlots = [];
    internal bool UseCPUNums;
    internal ulong TscOffset;
    internal ulong TscFrequency;
    internal byte[]? ShadowVDSO;
    private bool _destroyed;

    internal Machine(int fd) => Fd = fd;

    internal uint NextSlot
    {
        get => Volatile.Read(ref _nextSlot);
        set => Volatile.Write(ref _nextSlot, value);
    }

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

    /// <summary>Creates vCPU id (createVCPU). The caller holds mu.</summary>
    internal Exception? CreateVCPU(int id, out Vcpu? vcpu)
    {
        vcpu = null;
        ulong fd = Kvm.Host.Ioctl(Fd, KvmConst.KVM_CREATE_VCPU, (ulong)id, out Errno errno);
        if (errno != Errno.NOERRNO)
        {
            return new Exception($"error creating new vCPU(id={id}): {errno.HostMessage()}");
        }
        var c = new Vcpu(this, id, (int)fd);
        c.CPU.Init(Kernel, c.Id, c);
        VCPUsByID[c.Id] = c;
        Kvm.VcpusBySelf[c.Self] = c;
        if (c.SetSignalMask() is { } err)
        {
            throw new InvalidOperationException($"error setting signal mask for vCPU(id={id}): {err.Message}");
        }
        if (Kvm.MapRunData((int)fd, out RunData run) is { } merr)
        {
            throw new InvalidOperationException($"error mapping run data for vCPU(id={id}): {merr.Message}");
        }
        c.RunData = run;
        if (c.InitArchState() is { } aerr)
        {
            throw new InvalidOperationException($"error initializing vCPU(id={id}) state: {aerr.Message}");
        }
        vcpu = c;
        return null;
    }

    /// <summary>Creates a machine on VM descriptor vm (newMachine).</summary>
    internal static Exception? New(int vm, KvmConfig config, out Machine? machine)
    {
        machine = null;
        var m = new Machine(vm)
        {
            ApplicationCores = config.ApplicationCores,
            UseCPUNums = config.UseCPUNums,
            TscOffset = config.TSCOffset,
        };
        m.GetMaxVCPU();
        Gvx.Log.Debugf($"The maximum number of vCPUs is {m.MaxVCPUs}.");
        m.VCPUsByID = new Vcpu[m.MaxVCPUs];
        // Go fills the IDT with the addresses of its assembly handlers; the
        // port has no guest code, so the gates stay empty.
        m.Kernel.Init(m.MaxVCPUs, new Dictionary<Vector, ulong>());
        Kvm.OnKernelInit?.Invoke(m);

        ulong maxSlots = Kvm.Host.Ioctl(m.Fd, KvmConst.KVM_CHECK_EXTENSION, KvmConst.KVM_CAP_MAX_MEMSLOTS, out Errno errno);
        m.MaxSlots = errno != Errno.NOERRNO ? KvmConst.KVM_NR_MEMSLOTS : (int)maxSlots;
        Gvx.Log.Debugf($"The maximum number of slots is {m.MaxSlots}.");
        m.UsedSlots = new ulong[m.MaxSlots];

        ulong hasTSCControl = Kvm.Host.Ioctl(m.Fd, KvmConst.KVM_CHECK_EXTENSION, KvmConst.KVM_CAP_TSC_CONTROL, out errno);
        m.TscControl = errno == Errno.NOERRNO && hasTSCControl == 1;
        Gvx.Log.Debugf($"TSC scaling support: {(m.TscControl ? "true" : "false")}.");

        if (m.TscOffset != 0)
        {
            // initShadowVDSO and the guest-aliased TSC offset page patch the
            // host vDSO for the guest; the port does not have them.
            Kvm.Host.Close(m.Fd);
            return new NotSupportedException("kvm: a guest TSC offset needs the shadow vDSO, which the port does not have");
        }

        m.UpperSharedPageTables = PageTablesT.New(new KvmAllocator());
        m.MapUpperHalf(m.UpperSharedPageTables);
        ((KvmAllocator)m.UpperSharedPageTables.Allocator).Base.Drain();
        m.UpperSharedPageTables.MarkReadOnlyShared();
        m.Kernel.PageTables = PageTablesT.NewWithUpper(new KvmAllocator(), m.UpperSharedPageTables, R0.KernelStartAddress);
        Kvm.OnKernelTables?.Invoke(m);
        config.StartupTimer?.Reached("kvm page tables created");

        bool mapEntireAddressSpace = Kvm.ForceMappingEntireAddressSpace || Kvm.MapEntireAddressSpaceDefault;
        if (mapEntireAddressSpace)
        {
            Kvm.ArchOverrideFaultBlocks();
        }
        else
        {
            Kvm.SeccompMmapRules(m);
        }
        config.StartupTimer?.Reached("kvm seccomp mmap rules installed");

        foreach (PhysicalRegion pr in Kvm.PhysicalRegions)
        {
            m.Kernel.PageTables.Map(new Addr(pr.Virtual), pr.Length, new MapOpts(AccessType.ReadWrite, false, false, default), pr.Physical);
        }
        config.StartupTimer?.Reached("kvm physical regions mapped");

        Kvm.DisableAsyncPreemption();
        Exception? verr = Kvm.ApplyVirtualRegions(vr =>
        {
            if (Kvm.ExcludeVirtualRegion(vr))
            {
                return false;
            }
            if (vr.Filename == "[stack]")
            {
                vr = vr with { Region = new KvmRegion(vr.Virtual - (1 << 20), vr.Length + (1 << 20)) };
            }
            m.MapRegion(vr);
            return false;
        });
        _ = verr;
        m.MapTSCOffsetAlias();
        if (mapEntireAddressSpace)
        {
            foreach (PhysicalRegion r in Kvm.PhysicalRegions)
            {
                m.MapPhysical(r.Physical, r.Length);
            }
        }
        Kvm.EnableAsyncPreemption();
        config.StartupTimer?.Reached("kvm virtual regions mapped");

        if (m.InitArchState() is { } err)
        {
            m.Destroy();
            return err;
        }
        config.StartupTimer?.Reached("kvm arch state initialized");
        machine = m;
        return null;
    }

    private void MapRegion(VirtualRegion vr)
    {
        for (ulong @virtual = vr.Virtual; @virtual < vr.Virtual + vr.Length;)
        {
            ulong translateVirt = @virtual;
            if (!Kvm.TranslateToPhysical(translateVirt, out ulong physical, out ulong length))
            {
                return;
            }
            if (@virtual + length > vr.Virtual + vr.Length)
            {
                length = vr.Virtual + vr.Length - @virtual;
            }
            if (vr.AccessType.Execute)
            {
                if (vr.AccessType.Write)
                {
                    throw new InvalidOperationException($"executable mapping can't be writable: {vr}");
                }
                Kernel.PageTables!.Map(new Addr(@virtual), length, new MapOpts(vr.AccessType, false, false, default), physical);
            }
            MapPhysical(physical, length);
            @virtual += length;
        }
    }

    /// <summary>Reports whether a slot maps physical (hasSlot).</summary>
    internal bool HasSlot(ulong physical)
    {
        int slotLen = (int)NextSlot;
        if (slotLen == -1)
        {
            slotLen = MaxSlots;
        }
        for (int i = 0; i < slotLen; i++)
        {
            if (Volatile.Read(ref UsedSlots[i]) == physical)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Maps [physical, physical+length) into memory slots (mapPhysical).</summary>
    internal void MapPhysical(ulong physical, ulong length)
    {
        for (ulong end = physical + length; physical < end;)
        {
            int i = Kvm.CalculateBluepillFault(physical, out ulong virtualStart, out ulong physicalStart, out ulong plen);
            if (i < 0)
            {
                throw new KvmThrowException("mapPhysical on unknown physical address");
            }
            PhysicalRegion pr = Kvm.PhysicalRegions[i];
            if (!pr.Mmio && !HasSlot(physicalStart))
            {
                MapMemorySlot(virtualStart, physicalStart, plen, pr.ReadOnly);
            }
            physical = physicalStart + plen;
        }
    }

    /// <summary>Installs a memory slot (mapMemorySlot).</summary>
    internal void MapMemorySlot(ulong virtualStart, ulong physicalStart, ulong length, bool readOnly)
    {
        uint slot = Interlocked.Exchange(ref _nextSlot, uint.MaxValue);
        while (slot == uint.MaxValue)
        {
            Kvm.Yield();
            slot = Interlocked.Exchange(ref _nextSlot, uint.MaxValue);
        }
        uint flags = KvmConst.KVM_MEM_FLAGS_NONE;
        if (readOnly)
        {
            flags |= KvmConst.KVM_MEM_READONLY;
        }
        Errno errno = SetMemoryRegion((int)slot, physicalStart, length, virtualStart, flags);
        if (errno == Errno.NOERRNO)
        {
            Volatile.Write(ref UsedSlots[slot], physicalStart);
            NextSlot = slot + 1;
            return;
        }
        NextSlot = slot;
        if (errno == Errno.EEXIST)
        {
            return;
        }
        if (errno == Errno.EINVAL)
        {
            throw new KvmThrowException("set memory region failed; out of slots");
        }
        if (errno == Errno.ENOMEM)
        {
            throw new KvmThrowException("set memory region failed: out of memory");
        }
        if (errno == Errno.EFAULT)
        {
            throw new KvmThrowException("set memory region failed: invalid physical range");
        }
        Kvm.PrintHex("set memory region failed:"u8, (ulong)(int)errno);
        throw new KvmThrowException("set memory region failed: unknown reason");
    }

    /// <summary>Calls KVM_SET_USER_MEMORY_REGION (setMemoryRegion).</summary>
    internal Errno SetMemoryRegion(int slot, ulong physical, ulong length, ulong @virtual, uint flags)
    {
        var r = new UserMemoryRegion
        {
            Slot = (uint)slot,
            Flags = flags,
            GuestPhysAddr = physical,
            MemorySize = length,
            UserspaceAddr = @virtual,
        };
        return Kvm.Host.IoctlBuf(Fd, KvmConst.KVM_SET_USER_MEMORY_REGION, KvmBytes.Of(ref r));
    }

    /// <summary>Maps the guest-aliased TSC offset page (mapTSCOffsetAlias); the port never has one.</summary>
    private void MapTSCOffsetAlias()
    {
    }

    /// <summary>Releases the VM (Destroy).</summary>
    public void Destroy()
    {
        if (_destroyed)
        {
            return;
        }
        _destroyed = true;
        foreach (Vcpu? c in VCPUsByID)
        {
            if (c is null)
            {
                continue;
            }
            Kvm.VcpusBySelf.TryRemove(c.Self, out _);
            c.BounceToHost();
            if (c.RunData.Address != 0)
            {
                if (Kvm.UnmapRunData(c.RunData) is { } err)
                {
                    throw new InvalidOperationException($"error unmapping rundata: {err.Message}");
                }
            }
            if (Kvm.Host.Close(c.Fd) is var e && e != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"error closing vCPU fd: {e.HostMessage()}");
            }
        }
        Kvm.MachinePoolStore(MachinePoolIndex, null);
        Kvm.SeccompMmapSync();
        if (Kvm.Host.Close(Fd) is var ve && ve != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"error closing VM fd: {ve.HostMessage()}");
        }
    }

    /// <summary>Acquires a vCPU for the calling thread (Get).</summary>
    public Vcpu Get()
    {
        Mu.RLock();
        ulong tid = Kvm.Host.Tid();
        if (VCPUsByTID.TryGetValue(tid, out Vcpu? c))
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
        while (true)
        {
            ulong tid = Kvm.Host.Tid();
            if (VCPUsByTID.TryGetValue(tid, out Vcpu? c))
            {
                c.Lock();
                Mu.Unlock();
                return c;
            }
            if (UsedVCPUs < MaxVCPUs)
            {
                c = VCPUsByID[UsedVCPUs];
                UsedVCPUs++;
                c.Lock();
                VCPUsByTID[tid] = c;
                Mu.Unlock();
                c.LoadSegments(tid);
                return c;
            }
            // Go walks the map in random order; the port takes the first
            // free vCPU in dictionary order.
            foreach ((ulong origTID, Vcpu v) in VCPUsByTID)
            {
                if (v.CompareAndSwapState(Vcpu.StateReady, Vcpu.StateUser))
                {
                    VCPUsByTID.Remove(origTID);
                    VCPUsByTID[tid] = v;
                    Mu.Unlock();
                    v.LoadSegments(tid);
                    return v;
                }
            }
            foreach ((ulong origTID, Vcpu v) in VCPUsByTID)
            {
                if (!v.CompareAndSwapState(Vcpu.StateGuest, Vcpu.StateGuest | Vcpu.StateWaiter))
                {
                    continue;
                }
                while (true)
                {
                    v.WaitUntilNot(Vcpu.StateGuest | Vcpu.StateWaiter);
                    if (v.CompareAndSwapState(Vcpu.StateReady, Vcpu.StateUser))
                    {
                        break;
                    }
                }
                VCPUsByTID.Remove(origTID);
                VCPUsByTID[tid] = v;
                Mu.Unlock();
                v.LoadSegments(tid);
                return v;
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

    /// <summary>A dirty set sized for this machine (newDirtySet).</summary>
    internal DirtySet NewDirtySet() => new((MaxVCPUs + 63) / 64);

    /// <summary>Drops the PCIDs of pt on every vCPU (dropPageTables).</summary>
    internal void DropPageTables(PageTablesT pt)
    {
        Mu.Lock();
        try
        {
            foreach (Vcpu? c in VCPUsByID)
            {
                c?.PCIDs?.Drop(pt);
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }
}

/// <summary>The vCPUs that may cache translations of an address space (dirtySet).</summary>
internal sealed class DirtySet(int words)
{
    internal readonly ulong[] VCPUMasks = new ulong[words];

    /// <summary>Calls fn for each marked vCPU and clears the set (forEach).</summary>
    public void ForEach(Machine m, Action<Vcpu> fn)
    {
        for (int index = 0; index < VCPUMasks.Length; index++)
        {
            ulong mask = Interlocked.Exchange(ref VCPUMasks[index], 0);
            if (mask == 0)
            {
                continue;
            }
            for (int bit = 0; bit < 64; bit++)
            {
                if ((mask & (1UL << bit)) == 0)
                {
                    continue;
                }
                fn(m.VCPUsByID[(64 * index) + bit]);
            }
        }
    }

    /// <summary>Marks c; returns true if it was clean (mark).</summary>
    public bool Mark(Vcpu c)
    {
        int index = c.Id / 64;
        ulong bit = 1UL << (c.Id % 64);
        ulong oldValue = Volatile.Read(ref VCPUMasks[index]);
        if ((oldValue & bit) != 0)
        {
            return false;
        }
        Interlocked.Or(ref VCPUMasks[index], bit);
        return true;
    }
}

public static partial class Kvm
{
    // bluepill.go.
    internal const int BounceSignal = 17; // SIGCHLD
    internal const ulong BounceSignalMask = 1UL << (BounceSignal - 1);
    internal const uint Bounce = (uint)Vector.VirtualizationException;

    internal static int Pid => Host.Getpid();

    /// <summary>The size of the kvm_run mapping (runDataSize).</summary>
    internal static ulong RunDataSize;

    /// <summary>machine_nocgo_xplat.go: the gvx build maps the whole address space.</summary>
    internal static bool ForceMappingEntireAddressSpace;

    // machine_amd64.go.
    internal const bool MapEntireAddressSpaceDefault = false;

    /// <summary>Test hooks that see the ring0 kernel and the kernel page tables as newMachine creates them.</summary>
    internal static Action<Machine>? OnKernelInit;

    internal static Action<Machine>? OnKernelTables;

    /// <summary>Maps the kvm_run structure of a vCPU (mapRunData).</summary>
    internal static Exception? MapRunData(int fd, out RunData run)
    {
        const int protRW = 3, mapShared = 1;
        ulong r = Host.Mmap(0, RunDataSize, protRW, mapShared, fd, 0, out Errno errno);
        run = default;
        if (errno != Errno.NOERRNO)
        {
            return new Exception($"error mapping runData: {errno.HostMessage()}");
        }
        run = new RunData((nint)r);
        return null;
    }

    /// <summary>Unmaps a kvm_run structure (unmapRunData).</summary>
    internal static Exception? UnmapRunData(RunData r)
    {
        Errno errno = Host.Munmap((ulong)r.Address, RunDataSize);
        if (errno != Errno.NOERRNO)
        {
            return new Exception($"error unmapping runData: {errno.HostMessage()}");
        }
        return null;
    }

    internal static void Yield() => Host.SchedYield();

    // machine.go: machinePool and the mmap trap.
    internal const int MachinePoolSize = 16;
    private static readonly Machine?[] MachinePool = new Machine?[MachinePoolSize];
    private static uint _machinePoolLen;
    private static readonly Lock MachinePoolMu = new();
    private static int _seccompMmapRulesOnce;
    private static long _seccompMmapHandlerCnt;

    internal static uint MachinePoolLen => Volatile.Read(ref _machinePoolLen);

    internal static Machine? MachinePoolLoad(uint i) => Volatile.Read(ref MachinePool[i]);

    internal static void MachinePoolStore(uint i, Machine? m) => Volatile.Write(ref MachinePool[i], m);

    internal static void ResetMmapTrapOnce() => Interlocked.Exchange(ref _seccompMmapRulesOnce, 0);

    /// <summary>Consumes the once of seccompMmapRules without installing the trap.</summary>
    internal static void SeccompMmapRulesOnceDone() => Interlocked.Exchange(ref _seccompMmapRulesOnce, 1);

    /// <summary>Installs the mmap trap once and adds m to the machine pool (seccompMmapRules).</summary>
    internal static void SeccompMmapRules(Machine m)
    {
        if (Interlocked.Exchange(ref _seccompMmapRulesOnce, 1) == 0)
        {
            Host.InstallMmapTrap();
        }
        lock (MachinePoolMu)
        {
            uint n = MachinePoolLen;
            uint i = 0;
            for (; i < n; i++)
            {
                if (MachinePoolLoad(i) is null)
                {
                    break;
                }
            }
            if (i == n)
            {
                if (i == MachinePoolSize)
                {
                    throw new InvalidOperationException("machinePool is full");
                }
                Interlocked.Increment(ref _machinePoolLen);
            }
            MachinePoolStore(i, m);
            m.MachinePoolIndex = i;
        }
        Host.TraceMachinePool(m.MachinePoolIndex);
    }

    internal static void ResetMachinePool()
    {
        lock (MachinePoolMu)
        {
            Array.Clear(MachinePool);
            _machinePoolLen = 0;
        }
    }

    /// <summary>Waits for running mmap trap handlers (seccompMmapSync).</summary>
    internal static void SeccompMmapSync()
    {
        while (Interlocked.Read(ref _seccompMmapHandlerCnt) != 0)
        {
            Thread.Yield();
        }
    }

    /// <summary>
    /// Maps a host mmap result into every pooled machine
    /// (seccomp_mmap_unsafe.go seccompMmapHandler, after the trapped call).
    /// </summary>
    internal static void SeccompMmapMapped(ulong addr, ulong length)
    {
        Interlocked.Increment(ref _seccompMmapHandlerCnt);
        for (uint i = 0; i < MachinePoolLen; i++)
        {
            Machine? m = MachinePoolLoad(i);
            if (m is null)
            {
                continue;
            }
            for (ulong @virtual = addr; @virtual < addr + length;)
            {
                if (!TranslateToPhysical(@virtual, out ulong physical, out ulong plen))
                {
                    return;
                }
                if (@virtual + plen > addr + length)
                {
                    plen = addr + length - @virtual;
                }
                m.MapPhysical(physical, plen);
                @virtual += plen;
            }
        }
        Interlocked.Decrement(ref _seccompMmapHandlerCnt);
    }

    /// <summary>Blocks SIGURG on this thread (disableAsyncPreemption).</summary>
    internal static void DisableAsyncPreemption()
    {
        Errno errno = Host.Sigprocmask(L.SIG_BLOCK, 1UL << ((int)L.SIGURG - 1));
        if (errno != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"sigprocmask failed: {(int)errno}");
        }
    }

    /// <summary>Unblocks SIGURG on this thread (enableAsyncPreemption).</summary>
    internal static void EnableAsyncPreemption()
    {
        Errno errno = Host.Sigprocmask(L.SIG_UNBLOCK, 1UL << ((int)L.SIGURG - 1));
        if (errno != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"sigprocmask failed: {(int)errno}");
        }
    }
}
