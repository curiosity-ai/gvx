// Port of pkg/sentry/blockdev/registry_xplat.go.
//
// Go keys the registry of each VFS by a weak pointer and removes the entry in
// a runtime cleanup; a ConditionalWeakTable gives the same lifetime.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Sync;

namespace Gvx.Sentry.Blockdev;

/// <summary>
/// Identifies a registered sector-capacity callback (Go:
/// blockdev.SectorsHandlerID). Zero selects the static capacity.
/// </summary>
public readonly record struct SectorsHandlerID(uint Value)
{
    /// <summary>Selects the fixed sector capacity stored on Device.</summary>
    public static readonly SectorsHandlerID SectorsStatic = default;
}

/// <summary>Receives per-task block I/O events for a VFS (Go: blockdev.IOAccountant).</summary>
public interface IIOAccountant
{
    void AccountIO(IContext ctx, uint major, uint minor, Op op, ulong bytes, ulong ios);
}

/// <summary>Describes a disk for Registry.TryAdd (Go: blockdev.Options).</summary>
public struct Options
{
    /// <summary>The counters. The owner of the host file does the counting.</summary>
    public Stats? Stats;

    /// <summary>The static capacity in sectors of 512 bytes.</summary>
    public ulong SectorsCount;

    /// <summary>A registered capacity callback. Leave zero to report SectorsCount.</summary>
    public SectorsHandlerID SectorsHandler;

    /// <summary>Computes the initial static capacity when SectorsCount and SectorsHandler are zero.</summary>
    public Func<ulong>? Sectors;

    /// <summary>Marks a disk that the Sentry never writes.</summary>
    public bool ReadOnly;
}

/// <summary>A disk (Go: blockdev.Device). Its name and numbers never change.</summary>
public sealed partial class Device
{
    /// <summary>The kernel name of the disk, such as vda.</summary>
    public string Name = "";

    /// <summary>The device numbers that the files on the disk report as st_dev.</summary>
    public uint Major, Minor;

    /// <summary>True for a disk that the Sentry never writes.</summary>
    public bool ReadOnly;

    /// <summary>The counters of the disk.</summary>
    public Stats? Stats;

    internal Registry? Reg;
    internal long Index;
    private ulong _sectors;
    private SectorsHandlerID _sectorsHandler;

    internal Device(ulong sectors, SectorsHandlerID handler)
    {
        _sectors = sectors;
        _sectorsHandler = handler;
    }

    /// <summary>Reports a block I/O operation on the disk for the task in ctx.</summary>
    public void AccountIO(IContext? ctx, Op op, ulong bytes, ulong ios)
    {
        if (Reg is null || ctx is null || (bytes == 0 && ios == 0))
        {
            return;
        }
        Reg.AccountIO(ctx, Major, Minor, op, bytes, ios);
    }

    /// <summary>Returns the capacity of the disk in sectors of 512 bytes.</summary>
    public ulong Sectors()
    {
        if (_sectorsHandler != SectorsHandlerID.SectorsStatic)
        {
            Func<Device, ulong>? fn = Blockdev.LookupSectorsHandler(_sectorsHandler);
            if (fn is not null)
            {
                return fn(this);
            }
        }
        return _sectors;
    }

    /// <summary>Updates the static sector count and handler of the disk.</summary>
    public void SetSectors(ulong sectors, SectorsHandlerID handler)
    {
        _sectors = sectors;
        _sectorsHandler = handler;
    }
}

/// <summary>Lists the disks of one kernel (Go: blockdev.Registry).</summary>
public sealed partial class Registry : IDevice
{
    private readonly Lock _mu = new();
    private WeakReference<VirtualFilesystem>? _vfs;

    // Sorted by index.
    private List<Device> _devices = [];
    private IIOAccountant? _accountant;
    private int _attached;

    /// <summary>Returns a registry bound to no VFS.</summary>
    public Registry()
    {
    }

    internal Registry(VirtualFilesystem v) => _vfs = new WeakReference<VirtualFilesystem>(v);

    internal IIOAccountant? Accountant
    {
        get => Volatile.Read(ref _accountant);
        set => Volatile.Write(ref _accountant, value);
    }

    /// <summary>Registers or clears the per-task I/O accountant.</summary>
    public void SetIOAccountant(IIOAccountant? a) => Accountant = a;

    /// <summary>Forwards a block I/O event on major:minor to the accountant, if any.</summary>
    public void AccountIO(IContext? ctx, uint major, uint minor, Op op, ulong bytes, ulong ios)
    {
        if (ctx is null || (bytes == 0 && ios == 0))
        {
            return;
        }
        Accountant?.AccountIO(ctx, major, minor, op, bytes, ios);
    }

    /// <summary>
    /// Implements vfs.Device.Open so the registry can sit in the VFS device
    /// map without a /dev node. Always ENXIO.
    /// </summary>
    public Errno Open(IContext ctx, Mount mnt, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        return Errno.ENXIO;
    }

    /// <summary>
    /// Restores the back pointers after a load (Go: afterLoad). Rebinds the
    /// registry to its VFS.
    /// </summary>
    public void AfterLoad()
    {
        foreach (Device d in _devices)
        {
            d.Reg = this;
            if (d.Stats is not null)
            {
                d.Stats.Dev = d;
            }
        }
        VirtualFilesystem? v = Vfs();
        if (v is not null)
        {
            Blockdev.Bind(v, this);
        }
    }

    internal VirtualFilesystem? Vfs()
    {
        lock (_mu)
        {
            return _vfs is not null && _vfs.TryGetTarget(out VirtualFilesystem? v) ? v : null;
        }
    }

    internal bool Attached => Volatile.Read(ref _attached) != 0;

    internal void AttachToVfs(VirtualFilesystem? v)
    {
        if (v is null || Attached)
        {
            return;
        }
        lock (_mu)
        {
            if (Attached)
            {
                return;
            }
            _vfs = new WeakReference<VirtualFilesystem>(v);
        }
        bool ok = false;
        try
        {
            if (v.IsDeviceRegistered(DeviceKind.BlockDevice, Blockdev.Major, Blockdev.RegistryDeviceMinor))
            {
                ok = true;
            }
            else
            {
                v.RegisterDevice(DeviceKind.BlockDevice, Blockdev.Major, Blockdev.RegistryDeviceMinor, this, new RegisterDeviceOptions());
                ok = true;
            }
        }
        catch (InvalidOperationException)
        {
            // Go recovers a panic from RegisterDevice.
        }
        if (ok)
        {
            Volatile.Write(ref _attached, 1);
        }
    }

    /// <summary>
    /// Creates a disk with the lowest free index; the first disk is vda.
    /// Returns false when all disk names are in use (Go: ErrFull).
    /// </summary>
    public bool TryAdd(Options opts, out Device? d)
    {
        AttachToVfs(Vfs());
        lock (_mu)
        {
            long index = 0;
            int pos = 0;
            for (; pos < _devices.Count; pos++)
            {
                if (_devices[pos].Index != index)
                {
                    break;
                }
                index++;
            }
            if (index >= Blockdev.MaxDisks)
            {
                d = null;
                return false;
            }
            ulong sectors = opts.SectorsCount;
            if (sectors == 0 && opts.SectorsHandler == SectorsHandlerID.SectorsStatic && opts.Sectors is not null)
            {
                sectors = opts.Sectors();
            }
            d = new Device(sectors, opts.SectorsHandler)
            {
                Name = Blockdev.DiskName(index),
                Major = Blockdev.Major,
                Minor = (uint)(index << Blockdev.PartitionBits),
                ReadOnly = opts.ReadOnly,
                Stats = opts.Stats,
                Reg = this,
                Index = index,
            };
            if (opts.Stats is not null)
            {
                opts.Stats.Dev = d;
            }
            // Go appends and sorts by index; the new index is the first gap.
            _devices.Insert(pos, d);
            return true;
        }
    }

    /// <summary>Deletes the disk d. A second call has no effect.</summary>
    public void Remove(Device d)
    {
        lock (_mu)
        {
            _devices.RemoveAll(o => ReferenceEquals(o, d));
        }
    }

    /// <summary>Returns the disks in the order of their device numbers.</summary>
    public Device[] Devices()
    {
        lock (_mu)
        {
            return [.. _devices];
        }
    }

    /// <summary>Returns the disk with the name, or null.</summary>
    public Device? Find(string name)
    {
        lock (_mu)
        {
            foreach (Device d in _devices)
            {
                if (d.Name == name)
                {
                    return d;
                }
            }
            return null;
        }
    }
}

public static partial class Blockdev
{
    /// <summary>The block major of the disks. Linux gives virtio disks a dynamic major, often 254.</summary>
    public const uint Major = 254;

    /// <summary>The size of the unit that FirstTouch tracks: a page of the Linux page cache.</summary>
    public const ulong PageSize = 4096;

    /// <summary>The text of Go's ErrFull, which Registry.TryAdd reports by returning false.</summary>
    public const string ErrFullText = "blockdev: no free disk name";

    // The number of minor bits that a disk keeps for its partitions.
    internal const int PartitionBits = 4;

    // The number of disks that fit in the 20 bits of a minor.
    internal const long MaxDisks = 1 << (20 - PartitionBits);

    // The minor that anchors a Registry in the VFS device map.
    internal const uint RegistryDeviceMinor = uint.MaxValue;

    private static RWMutex s_handlersMu;
    private static Dictionary<SectorsHandlerID, Func<Device, ulong>>? s_handlers;

    private static readonly Lock s_registriesMu = new();
    private static readonly ConditionalWeakTable<VirtualFilesystem, Registry> s_registries = [];

    /// <summary>Returns counters that read time from clock. A null clock selects the process clock.</summary>
    public static Stats NewStats(Clock? clock) => Stats.NewStats(clock);

    /// <summary>Returns an empty FirstTouch set for an image of size bytes.</summary>
    public static FirstTouch NewFirstTouch(ulong size) => FirstTouch.NewFirstTouch(size);

    /// <summary>
    /// Binds id to fn so restored devices resolve dynamic capacity. Throws
    /// for id zero or a null fn, as Go panics.
    /// </summary>
    public static void RegisterSectorsHandler(SectorsHandlerID id, Func<Device, ulong> fn)
    {
        if (id == SectorsHandlerID.SectorsStatic)
        {
            throw new InvalidOperationException("blockdev: cannot register SectorsStatic handler ID 0");
        }
        if (fn is null)
        {
            throw new InvalidOperationException("blockdev: nil sectors handler");
        }
        s_handlersMu.Lock();
        try
        {
            s_handlers ??= [];
            s_handlers[id] = fn;
        }
        finally
        {
            s_handlersMu.Unlock();
        }
    }

    internal static Func<Device, ulong>? LookupSectorsHandler(SectorsHandlerID id)
    {
        s_handlersMu.RLock();
        try
        {
            return s_handlers is not null && s_handlers.TryGetValue(id, out Func<Device, ulong>? fn) ? fn : null;
        }
        finally
        {
            s_handlersMu.RUnlock();
        }
    }

    /// <summary>
    /// Returns the name of the virtio disk with the given index, as
    /// virtblk_name_format: vda to vdz, then vdaa, vdab, and so on.
    /// </summary>
    internal static string DiskName(long index)
    {
        Span<char> letters = stackalloc char[16];
        int i = letters.Length;
        for (long n = index; n >= 0; n = (n / 26) - 1)
        {
            letters[--i] = (char)('a' + (n % 26));
        }
        return string.Concat("vd", letters[i..]);
    }

    /// <summary>Reports a block I/O event on major:minor for vfsObj.</summary>
    public static void AccountIO(IContext? ctx, VirtualFilesystem? vfsObj, uint major, uint minor, Op op, ulong bytes, ulong ios)
    {
        if (vfsObj is null || ctx is null || (bytes == 0 && ios == 0))
        {
            return;
        }
        Of(vfsObj).AccountIO(ctx, major, minor, op, bytes, ios);
    }

    /// <summary>Returns the registry of v. Every file system of a kernel shares it.</summary>
    public static Registry Of(VirtualFilesystem v)
    {
        Registry r;
        lock (s_registriesMu)
        {
            if (!s_registries.TryGetValue(v, out r!))
            {
                r = new Registry(v);
                s_registries.Add(v, r);
            }
        }
        r.AttachToVfs(v);
        return r;
    }

    /// <summary>
    /// Associates r with v so later Of(v) calls return r. Restore paths call
    /// it after loading a saved Registry.
    /// </summary>
    public static void Bind(VirtualFilesystem? v, Registry? r)
    {
        if (v is null || r is null)
        {
            return;
        }
        lock (s_registriesMu)
        {
            if (s_registries.TryGetValue(v, out Registry? prev) && !ReferenceEquals(prev, r) && r.Accountant is null)
            {
                IIOAccountant? a = prev.Accountant;
                if (a is not null)
                {
                    r.Accountant = a;
                }
            }
            s_registries.AddOrUpdate(v, r);
        }
        r.AttachToVfs(v);
    }
}
